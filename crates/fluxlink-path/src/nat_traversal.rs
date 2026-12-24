//! What the coordinated traversals of one host share: the profile of its NAT, and the limits on
//! the time and the packets that they take.
//!
//! Measurements and searches disturb each other's predictions, so only one runs at a time. The
//! permit for that is scarce, and any peer with a ticket can ask for it. How often one peer gets
//! it is therefore limited by peer, not by ticket.

use std::collections::HashMap;
use std::fmt;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant as Clock};

use fluxlink_proto::nat::{
    FilteringBehavior, MappingBehavior, NatFinding, NatObservationScope, NatProfile, PortAllocation,
};
use fluxlink_proto::ticket::PeerId;
use fluxlink_sock::bind_udp_socket;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::time::Instant;

use crate::nat_probe::{check_observers, random};
use crate::native::{ExternalPorts, SessionGuards};
use crate::rpk::Identity;
use crate::{
    NatProbeConfig, NatProbeError, NatProbeObserver, PathError, collect_nat_profile,
    observe_external_address,
};

/// Enough for a round trip of about 200 milliseconds to the RV.
const PROFILE_BUDGET: Duration = Duration::from_secs(20);
const PROFILE_VALIDITY: Duration = Duration::from_secs(600);
/// For a profile that does not tell how the NAT chooses ports, perhaps after packet loss.
const INCOMPLETE_VALIDITY: Duration = Duration::from_secs(120);
/// Shortest time that a NAT keeps an unused UDP mapping: RFC 4787, REQ-5.
const LEDGER_SPAN: Duration = Duration::from_secs(120);
/// Smallest entry in the ledger, and at least as many peer addresses may be answered: each
/// answer can take a mapping, too.
pub(crate) const MIN_ENTRY: usize = 256;
const MIN_MAX_PAIRS: u16 = 1024;
const FIRST_WAIT: Duration = Duration::from_secs(30);
const MAX_WAIT: Duration = Duration::from_secs(300);
/// From the end of a wait until its record is dropped.
const FORGET: Duration = Duration::from_secs(300);
const BUSY_WAIT: Duration = Duration::from_secs(5);
const MAX_BUSY_WAIT: Duration = Duration::from_secs(60);

/// How the sockets for probes and searches are bound. They must take the same way out as the
/// sockets of the sessions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalBinding {
    /// A specific address, as in [`NatProbeConfig::local_ip`].
    pub local_ip: IpAddr,
    /// Interface to bind to, as in [`bind_udp_socket`].
    pub interface_index: Option<u32>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NatTraversalConfig {
    /// One RV, or two, as for [`collect_nat_profile`].
    pub observers: Vec<NatProbeObserver>,
    pub binding: LocalBinding,
    /// Least [modelled chance](crate::TraversalPlan::estimated_success) that is worth a search,
    /// from 0 to 1.
    pub min_success: f64,
    /// Most pairs of socket and target within two minutes, over all sessions, and at least
    /// 1024. A NAT with a port per destination spends one port on each, and a router that
    /// tracks connections one entry, whatever its NAT type. Attempts that peers have initiated
    /// get at most half of this, and a single attempt a quarter.
    pub max_pairs: u16,
}

impl NatTraversalConfig {
    pub const DEFAULT_MIN_SUCCESS: f64 = 0.2;
    pub const DEFAULT_MAX_PAIRS: u16 = 16 * 1024;

    pub const fn new(observers: Vec<NatProbeObserver>, binding: LocalBinding) -> Self {
        Self {
            observers,
            binding,
            min_success: Self::DEFAULT_MIN_SUCCESS,
            max_pairs: Self::DEFAULT_MAX_PAIRS,
        }
    }
}

/// Lets relayed sessions look for a direct path by predicting ports, coordinated with the peer
/// over the session itself. Share one handle between all sessions on the same way out.
///
/// It tells every authorized peer that asks the type of this host's NAT and how it assigns
/// ports. Two handles are equal if they are the same.
#[derive(Clone)]
pub struct NatTraversal(Arc<Shared>);

impl fmt::Debug for NatTraversal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NatTraversal").finish_non_exhaustive()
    }
}

impl PartialEq for NatTraversal {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for NatTraversal {}

struct Shared {
    observers: Vec<NatProbeObserver>,
    min_success: f64,
    max_pairs: usize,
    /// First come, first served.
    permit: Semaphore,
    state: Mutex<State>,
}

struct State {
    binding: LocalBinding,
    /// Counts the networks of this host.
    generation: u64,
    profile: Option<(Profile, Instant)>,
    ledger: Vec<Entry>,
    entries: u64,
    peers: HashMap<PeerId, Record>,
}

struct Entry {
    id: u64,
    pairs: usize,
    inbound: bool,
    /// End of the search, or `None` before it.
    ended: Option<Instant>,
}

/// When a peer may have the permit again.
#[derive(Default)]
struct Record {
    wait: Duration,
    until: Option<Instant>,
    busy: u32,
    busy_until: Option<Instant>,
    /// The peer has caused a measurement without a result so far. It could otherwise take the
    /// permit again and again by ending its session in time.
    survey_wait: Duration,
    survey_until: Option<Instant>,
}

/// Which side has asked for an attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Role {
    Initiator,
    Responder,
}

/// What a peer needs to know about a NAT besides an address. `Conflicting` counts as `Unknown`:
/// both sides must plan with the same values, and the difference does not matter to a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Profile {
    pub(crate) mapping: NatFinding<MappingBehavior>,
    pub(crate) filtering: NatFinding<FilteringBehavior>,
    pub(crate) allocation: NatFinding<PortAllocation>,
}

fn known<T: Clone>(finding: NatFinding<&T>) -> NatFinding<T> {
    match finding {
        NatFinding::Observed(value) => NatFinding::Observed(value.clone()),
        NatFinding::Unknown | NatFinding::Conflicting => NatFinding::Unknown,
    }
}

impl Profile {
    fn new(profile: &NatProfile, scope: NatObservationScope, now: Duration) -> Self {
        Self {
            mapping: known(profile.mapping.finding_at(scope, now)),
            filtering: known(profile.filtering.finding_at(scope, now)),
            allocation: known(profile.port_alloc.finding_at(scope, now)),
        }
    }

    pub(crate) fn at(&self, observed: SocketAddr) -> ExternalPorts {
        ExternalPorts {
            observed,
            other_addresses: Vec::new(),
            mapping: self.mapping,
            filtering: self.filtering,
            allocation: self.allocation.clone(),
        }
    }

    /// Filtering does not matter here: not every RV can measure it.
    fn is_complete(&self) -> bool {
        match self.mapping {
            NatFinding::Observed(MappingBehavior::Eim) => true,
            NatFinding::Observed(_) => self.allocation != NatFinding::Unknown,
            NatFinding::Unknown | NatFinding::Conflicting => false,
        }
    }
}

/// A profile and the network on which it was measured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Survey {
    pub(crate) profile: Profile,
    pub(crate) generation: u64,
}

fn after(now: Instant, wait: Duration) -> Option<Instant> {
    now.checked_add(wait)
}

/// The wait that follows after `wait`.
fn longer(wait: Duration) -> Duration {
    wait.saturating_mul(3).clamp(FIRST_WAIT, MAX_WAIT)
}

fn is_over(at: Option<Instant>, now: Instant) -> bool {
    at.is_none_or(|at| at <= now)
}

impl NatTraversal {
    pub fn new(config: NatTraversalConfig) -> Result<Self, NatProbeError> {
        let NatTraversalConfig {
            observers,
            binding,
            min_success,
            max_pairs,
        } = config;
        check_observers(&observers, binding.local_ip)?;
        if !(0.0..=1.0).contains(&min_success) {
            return Err(NatProbeError::Configuration("a chance from 0 to 1"));
        }
        if max_pairs < MIN_MAX_PAIRS {
            return Err(NatProbeError::Configuration("at least 1024 pairs"));
        }
        Ok(Self(Arc::new(Shared {
            observers,
            min_success,
            max_pairs: usize::from(max_pairs),
            permit: Semaphore::new(1),
            state: Mutex::new(State {
                binding,
                generation: 0,
                profile: None,
                ledger: Vec::new(),
                entries: 0,
                peers: HashMap::new(),
            }),
        })))
    }

    /// This host has changed its network. Call this before
    /// [`network_changed`](crate::native::NativeSession::network_changed) on each session.
    pub fn network_changed(&self, binding: LocalBinding) {
        let mut state = self.lock();
        state.binding = binding;
        state.generation = state.generation.wrapping_add(1);
        state.profile = None;
        state.peers.clear();
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.lock().generation
    }

    pub(crate) fn local_ip(&self) -> IpAddr {
        self.lock().binding.local_ip
    }

    pub(crate) fn accepts(&self, chance: f64) -> bool {
        chance >= self.0.min_success
    }

    /// Most pairs of a single attempt.
    pub(crate) fn max_attempt(&self) -> usize {
        self.0.max_pairs / 4
    }

    fn cached(&self) -> Option<Survey> {
        let state = self.lock();
        let (profile, until) = state.profile.as_ref()?;
        (Instant::now() < *until).then(|| Survey {
            profile: profile.clone(),
            generation: state.generation,
        })
    }

    /// As if `profile` had just been measured.
    #[cfg(test)]
    pub(crate) fn remember(&self, profile: Profile) {
        self.lock().profile = after(Instant::now(), PROFILE_VALIDITY).map(|until| (profile, until));
    }

    /// Whether `peer` may cause a measurement now, which is noted if so.
    fn may_measure(&self, peer: PeerId) -> bool {
        let mut allowed = false;
        self.lock().update(peer, |record, now| {
            if is_over(record.survey_until, now) {
                allowed = true;
                record.survey_wait = longer(record.survey_wait);
                record.survey_until = after(now, record.survey_wait);
            }
        });
        allowed
    }

    fn probe_config(&self) -> (NatProbeConfig, u64) {
        let state = self.lock();
        let config = NatProbeConfig {
            local_ip: state.binding.local_ip,
            interface_index: state.binding.interface_index,
            scope: NatObservationScope {
                network_generation: state.generation,
                socket_generation: 0,
            },
            origin: Clock::now(),
            validity: PROFILE_VALIDITY,
            budget: PROFILE_BUDGET,
        };
        (config, state.generation)
    }

    /// The profile of the current network. Callers wait for one common measurement. If the one
    /// that measures is dropped, the next one starts again. `None` if it fails, or if the peer
    /// that has `asked` for it did so too often without waiting for the result.
    pub(crate) async fn survey(
        &self,
        identity: &Identity,
        guards: &SessionGuards,
        asked: Option<PeerId>,
    ) -> Option<Survey> {
        loop {
            if let Some(survey) = self.cached() {
                return Some(survey);
            }
            let _permit = self.acquire().await.ok()?;
            if let Some(survey) = self.cached() {
                return Some(survey);
            }
            if asked.is_some_and(|peer| !self.may_measure(peer)) {
                return None;
            }
            let (config, generation) = self.probe_config();
            let measuring = collect_nat_profile(identity, guards, &self.0.observers, &config);
            let measured = measuring.await.ok()?;
            let profile = Profile::new(&measured, config.scope, config.origin.elapsed());
            let validity = if profile.is_complete() {
                PROFILE_VALIDITY
            } else {
                INCOMPLETE_VALIDITY
            };
            let mut state = self.lock();
            // Otherwise it describes a network that this host has left.
            if state.generation == generation {
                if let Some(record) = asked.and_then(|peer| state.peers.get_mut(&peer)) {
                    (record.survey_wait, record.survey_until) = (Duration::ZERO, None);
                }
                state.profile =
                    after(Instant::now(), validity).map(|until| (profile.clone(), until));
                return Some(Survey {
                    profile,
                    generation,
                });
            }
        }
    }

    /// The newest external port, for a NAT whose ports move.
    pub(crate) async fn observe(
        &self,
        identity: &Identity,
        guards: &SessionGuards,
    ) -> Result<Option<SocketAddr>, NatProbeError> {
        let Some(observer) = self.0.observers.first() else {
            return Ok(None);
        };
        let (config, _) = self.probe_config();
        observe_external_address(identity, guards, *observer, &config).await
    }

    pub(crate) fn bind(&self, count: usize) -> Result<Vec<UdpSocket>, NatProbeError> {
        let LocalBinding {
            local_ip,
            interface_index,
        } = self.lock().binding;
        (0..count)
            .map(|_| {
                Ok(bind_udp_socket(
                    SocketAddr::new(local_ip, 0),
                    interface_index,
                )?)
            })
            .collect()
    }

    pub(crate) async fn acquire(&self) -> Result<Permit<'_>, PathError> {
        let permit = self.0.permit.acquire().await;
        Ok(Permit {
            shared: self,
            _permit: permit.map_err(|_| PathError::StaleConnection)?,
        })
    }

    pub(crate) fn try_acquire(&self) -> Option<Permit<'_>> {
        Some(Permit {
            shared: self,
            _permit: self.0.permit.try_acquire().ok()?,
        })
    }

    /// Takes room for `pairs` in the ledger, or `None` if there is not enough.
    pub(crate) fn reserve(&self, pairs: usize, role: Role) -> Option<Reservation<'_>> {
        let now = Instant::now();
        let mut state = self.lock();
        state.ledger.retain(|entry| {
            entry
                .ended
                .is_none_or(|ended| now.saturating_duration_since(ended) < LEDGER_SPAN)
        });
        let inbound = role == Role::Responder;
        let pairs = pairs.max(MIN_ENTRY);
        let sum = |only_inbound: bool| {
            state
                .ledger
                .iter()
                .filter(|entry| entry.inbound || !only_inbound)
                .fold(pairs, |sum, entry| sum.saturating_add(entry.pairs))
        };
        if sum(false) > self.0.max_pairs || (inbound && sum(true) > self.0.max_pairs / 2) {
            return None;
        }
        let id = state.entries;
        state.entries = state.entries.wrapping_add(1);
        state.ledger.push(Entry {
            id,
            pairs,
            inbound,
            ended: None,
        });
        Some(Reservation {
            shared: self,
            id,
            used: false,
        })
    }

    /// End of the current wait for `peer`, if any. The pause after a "busy" binds only this
    /// host's own attempts: otherwise two hosts that ask each other would keep meeting it.
    pub(crate) fn wait_for(&self, peer: PeerId, role: Role) -> Option<Instant> {
        let now = Instant::now();
        let state = self.lock();
        let record = state.peers.get(&peer)?;
        let busy = record.busy_until.filter(|_| role == Role::Initiator);
        record.until.max(busy).filter(|until| *until > now)
    }

    /// `peer`, or this host's own ledger, had no room for an attempt.
    pub(crate) fn note_busy(&self, peer: PeerId) {
        let jitter = random::<2>().map_or(u16::MAX, u16::from_be_bytes);
        let spread = BUSY_WAIT.mul_f64(f64::from(jitter) / f64::from(u16::MAX));
        self.lock().update(peer, |record, now| {
            let wait = BUSY_WAIT
                .saturating_add(spread)
                .saturating_mul(2_u32.saturating_pow(record.busy))
                .min(MAX_BUSY_WAIT);
            record.busy = record.busy.saturating_add(1);
            record.busy_until = after(now, wait);
        });
    }
}

impl State {
    fn update(&mut self, peer: PeerId, change: impl FnOnce(&mut Record, Instant)) {
        let now = Instant::now();
        self.peers.retain(|_, record| {
            let end = record.until.max(record.busy_until).max(record.survey_until);
            !is_over(end.and_then(|end| after(end, FORGET)), now)
        });
        change(self.peers.entry(peer).or_default(), now);
    }
}

/// The right to measure or to search.
pub(crate) struct Permit<'a> {
    shared: &'a NatTraversal,
    _permit: SemaphorePermit<'a>,
}

impl<'a> Permit<'a> {
    /// Starts an attempt with `peer` on the network of `generation`. A `repeat` is a later
    /// round of one that has been counted.
    pub(crate) fn attempt(self, peer: PeerId, generation: u64, repeat: bool) -> Attempt<'a> {
        Attempt {
            generation,
            permit: self,
            peer,
            repeat,
            counts: true,
        }
    }
}

/// Holds the permit during an attempt. Before that is released, the attempt is counted, however
/// it has ended: a peer could also take the permit by making and closing direct paths.
pub(crate) struct Attempt<'a> {
    permit: Permit<'a>,
    peer: PeerId,
    generation: u64,
    repeat: bool,
    counts: bool,
}

impl Attempt<'_> {
    /// The peer had no room and said so at once.
    pub(crate) fn was_refused(mut self) {
        self.counts = false;
        self.permit.shared.note_busy(self.peer);
    }
}

impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        let mut state = self.permit.shared.lock();
        // A change of the network has cancelled the attempt and reset all records.
        if !self.counts || state.generation != self.generation {
            return;
        }
        state.update(self.peer, |record, now| {
            if !self.repeat || record.wait.is_zero() {
                record.wait = longer(record.wait);
            }
            record.busy = 0;
            record.until = after(now, record.wait);
        });
    }
}

/// An entry in the ledger. It is given back unless a search has used it.
pub(crate) struct Reservation<'a> {
    shared: &'a NatTraversal,
    id: u64,
    used: bool,
}

impl Reservation<'_> {
    /// Call this before the first probe.
    pub(crate) const fn spend(&mut self) {
        self.used = true;
    }
}

impl Drop for Reservation<'_> {
    fn drop(&mut self) {
        let mut state = self.shared.lock();
        if self.used {
            if let Some(entry) = state.ledger.iter_mut().find(|entry| entry.id == self.id) {
                entry.ended = Some(Instant::now());
            }
        } else {
            state.ledger.retain(|entry| entry.id != self.id);
        }
    }
}

#[cfg(test)]
mod tests;
