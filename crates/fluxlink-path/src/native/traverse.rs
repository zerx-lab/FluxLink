//! Direct paths through NATs whose external port has to be guessed.
//!
//! Both sides send small authenticated probes until one pair of socket and address works in
//! both directions. Only then does QUIC start, on exactly that pair. A probe locates a path.
//! It is no proof of identity: QUIC still authenticates the peer and its ticket.

use std::collections::HashSet;
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use fluxlink_proto::control::ObservabilityEventKind;
use fluxlink_proto::nat::{
    Candidate, CandidateKind, FilteringBehavior, MappingBehavior, NatFinding, NatProfile,
    PortAllocation,
};
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket};
use fluxlink_proto::wire::{ProbeKind, ProbePacket};
use fluxlink_sock::LowTtlGuard;
use fluxlink_sock::socket::is_ipv6_only;
use noq::{Connection, PathStatus};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use self::estimate::Side;
use super::punch::{State, canonical, reachable, send_raw};
use super::session::Live;
use super::socket::{Guarded, ProbePort, Tap};
use super::{NativeEndpoint, NativeError, NativeSession, RelayLink, bounded, unix_time};
use crate::events::EventKeys;
use crate::nat_probe::random;
use crate::nat_traversal::MIN_ENTRY;
use crate::relay_control::to_ipv6;
use crate::{ConnectionPath, PathError, ProtocolVersion, SessionAuthorization};

mod estimate;

/// Most sockets that one traversal may use.
pub const MAX_TRAVERSAL_SOCKETS: usize = 256;
/// Most addresses that one traversal may try.
pub const MAX_TRAVERSAL_TARGETS: usize = 4096;

const LIMIT: Duration = Duration::from_secs(15);
/// At most 1600 packets of 20 bytes per second.
const TICK: Duration = Duration::from_millis(5);
const BATCH: usize = 8;
/// Between two passes over all pairs, the first of which often finds the other side closed.
const PASS_GAP: Duration = Duration::from_millis(300);
const PASSES: u32 = 6;
/// Most pairs that get a warm-up packet, which takes one second.
const MAX_WARM_UP: usize = 1600;
/// From the last warm-up packet to the first pass, for the peer's packets to come first.
const WARM_UP_HOLD: Duration = Duration::from_secs(1);
/// Most pairs of one plan. Probing each of them once takes 12.5 seconds, which leaves the rest
/// of [`LIMIT`] to select a path and to start QUIC, if there is no warm-up.
pub(super) const MAX_PAIRS: usize = 20_000;
/// Most pairs of a search with a warm-up, which takes up to two seconds of [`LIMIT`]. Probing
/// each of them once takes 10.5 seconds, so as much time is left as after [`MAX_PAIRS`].
const MAX_WARMED_PAIRS: usize = 16_800;
/// Wait for a later peer after the last pass, unless the search lasts until [`LIMIT`].
const LAST_WAIT: Duration = Duration::from_secs(2);
const SELECT_INTERVAL: Duration = Duration::from_millis(100);
const SELECT_TRIES: u32 = 10;
/// For QUIC to validate the path that the probes have found.
const OPEN_LIMIT: Duration = Duration::from_secs(5);
/// Covers two lost confirmations before the socket is given to QUIC.
const LINGER: Duration = Duration::from_millis(300);
/// Datagrams examined per wakeup, so that a flood cannot stall the task.
const RECEIVE_BURST: usize = 64;
const INBOX: usize = 64;

/// Set by the initiator of the ticket, so that no frame can be reflected to its sender.
const FROM_INITIATOR: u8 = 1;
/// The initiator has chosen this path.
const SELECT: u8 = 2;
/// Exporter context of a search that the host has arranged. Its probes cannot be mistaken for
/// those of a search that the library arranges, which count from one.
const MANUAL_ATTEMPT: u32 = 0;

const SEQUENTIAL_SOCKETS: usize = 8;
const SEQUENTIAL_WINDOW: usize = 64;
const BLOCK_SOCKETS: usize = 64;
const BLOCK_TARGETS: usize = 128;
/// For each address of a NAT with [`PortAllocation::FullRandom`].
const RANDOM_TARGETS: usize = 1024;
const FIRST_DYNAMIC_PORT: u16 = 1024;
/// Distance from the observed port within which half of the [`RANDOM_TARGETS`] lie.
const NEAR_SPAN: u16 = 1024;
/// Most addresses of one side that a plan covers.
const MAX_EXTERNAL_ADDRESSES: usize = 4;
/// Most entries of [`ExternalPorts::other_addresses`] that are looked at. The peer supplies
/// them, in any number.
const MAX_LISTED_ADDRESSES: usize = 64;
const ALIGNED_TARGETS: usize = 512;
/// Uncertainty about the peer's first port in [`Pairing::Aligned`], in steps. The estimated
/// success is fitted to it.
const ALIGNED_SPREAD: usize = 8;

/// What one side knows about its external ports. The peers exchange this through the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalPorts {
    /// Address that a rendezvous has observed for the endpoint's own socket. If the ports
    /// [move](Self::moves), the newest one of any socket, because prediction starts there:
    /// see [`crate::observe_external_address`].
    pub observed: SocketAddr,
    /// Further public addresses that the trusted rendezvous has seen for this side. Fill this
    /// if its NAT takes new mappings from a pool of addresses, as those of carriers may do, and
    /// leave it empty if nothing is known. The peer then tries the ports on each address, which
    /// costs as many times the packets.
    ///
    /// Both peers must plan with the same list in the same order. Every address must be
    /// authorized by the trusted rendezvous, as [`Traversal::targets`] demands: never take one
    /// on the peer's word alone. A plan uses at most four addresses, with the observed one, and
    /// ignores repeated and unspecified ones and those of another family.
    pub other_addresses: Vec<IpAddr>,
    pub mapping: NatFinding<MappingBehavior>,
    /// Only for [`TraversalPlan::estimated_success`]. Without a conclusion, the NAT counts as
    /// one that admits only the addresses to which this side has sent.
    pub filtering: NatFinding<FilteringBehavior>,
    /// A host that knows only that the port moves, but not how, should state
    /// [`PortAllocation::FullRandom`]. Its targets also suit NATs that count or that hand out
    /// ports in blocks, while without a finding only the observed port is tried.
    pub allocation: NatFinding<PortAllocation>,
}

fn owned<T: Clone>(finding: NatFinding<&T>) -> NatFinding<T> {
    match finding {
        NatFinding::Observed(value) => NatFinding::Observed(value.clone()),
        NatFinding::Conflicting => NatFinding::Conflicting,
        NatFinding::Unknown => NatFinding::Unknown,
    }
}

impl ExternalPorts {
    /// Takes the current findings of `profile` for the scope in which it was collected. The
    /// profile names no [other addresses](Self::other_addresses): add them afterwards.
    pub fn from_profile(
        observed: SocketAddr,
        profile: &NatProfile,
        scope: fluxlink_proto::nat::NatObservationScope,
        now: Duration,
    ) -> Self {
        Self {
            observed,
            other_addresses: Vec::new(),
            mapping: owned(profile.mapping.finding_at(scope, now)),
            filtering: owned(profile.filtering.finding_at(scope, now)),
            allocation: owned(profile.port_alloc.finding_at(scope, now)),
        }
    }

    /// Whether a new destination gets a new external port that can be guessed.
    pub fn moves(&self) -> bool {
        self.moving().is_some()
    }

    /// Whether every new pair of socket and destination port takes the next port.
    fn counts_pairs(&self) -> bool {
        self.mapping == NatFinding::Observed(MappingBehavior::Apdm)
            && matches!(self.moving(), Some(PortAllocation::Sequential { .. }))
    }

    /// How new external ports are chosen, or `None` if the observed one is worth trying alone:
    /// it stays the same for every destination, or nothing better is known.
    fn moving(&self) -> Option<&PortAllocation> {
        match (&self.mapping, &self.allocation) {
            (
                NatFinding::Observed(MappingBehavior::Adm | MappingBehavior::Apdm),
                NatFinding::Observed(allocation),
            ) if *allocation != PortAllocation::Preserve => Some(allocation),
            _ => None,
        }
    }

    /// Where the external ports may be, the observed address first.
    fn addresses(&self) -> Vec<IpAddr> {
        let observed = self.observed.ip().to_canonical();
        let mut addresses = Vec::with_capacity(MAX_EXTERNAL_ADDRESSES);
        addresses.push(observed);
        for address in self.other_addresses.iter().take(MAX_LISTED_ADDRESSES) {
            if addresses.len() >= MAX_EXTERNAL_ADDRESSES {
                break;
            }
            let address = address.to_canonical();
            if address.is_ipv4() == observed.is_ipv4()
                && !address.is_unspecified()
                && !addresses.contains(&address)
            {
                addresses.push(address);
            }
        }
        addresses
    }

    fn sockets(&self) -> usize {
        match self.moving() {
            None | Some(PortAllocation::Preserve) => 0,
            Some(PortAllocation::Sequential { .. }) => SEQUENTIAL_SOCKETS,
            Some(PortAllocation::BlockRandom { .. }) => BLOCK_SOCKETS,
            Some(PortAllocation::FullRandom) => MAX_TRAVERSAL_SOCKETS,
        }
    }
}

/// How a [`Traversal`] combines its sockets with its targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pairing {
    /// Every socket tries every target.
    #[default]
    Grid,
    /// Each target is tried once, by the next socket in turn. For two NATs that both take the
    /// next port for each pair: a grid would use up ports far faster than its targets advance,
    /// so the two sides could never meet.
    ///
    /// Such a search ends after about six seconds, and both sides must start within two. If it
    /// fails, a new [`TraversalPlan`] from newly [observed](ExternalPorts::observed) ports has
    /// the same chance again.
    Aligned,
}

/// Size of one side's part of the search.
pub(super) struct Layout {
    pub(super) sockets: usize,
    targets: usize,
    pub(super) pairing: Pairing,
}

impl Layout {
    /// The part of `local`, and the modelled chance of the whole search. `budget` is not zero.
    pub(super) fn estimate(
        local: &ExternalPorts,
        remote: &ExternalPorts,
        budget: usize,
    ) -> (Self, Option<f64>) {
        let budget = budget.min(MAX_PAIRS);
        let ours = Self::new(local, remote, budget);
        let sides =
            Side::new(local, &ours).zip(Side::new(remote, &Self::new(remote, local, budget)));
        let chance = sides.map(|(local, remote)| estimate::success(local, remote));
        (ours, chance)
    }

    pub(super) fn pairs(&self) -> usize {
        match self.pairing {
            Pairing::Grid => self.sockets.max(1).saturating_mul(self.targets),
            Pairing::Aligned => self.targets,
        }
    }

    /// `budget` is not zero.
    fn new(local: &ExternalPorts, remote: &ExternalPorts, budget: usize) -> Self {
        if local.counts_pairs() && remote.counts_pairs() {
            let targets = budget.min(ALIGNED_TARGETS);
            return Self {
                sockets: SEQUENTIAL_SOCKETS.min(targets),
                targets,
                pairing: Pairing::Aligned,
            };
        }
        let mut sockets = local.sockets();
        let ports = match remote.moving() {
            None | Some(PortAllocation::Preserve) => 1_usize,
            Some(PortAllocation::Sequential { .. }) => SEQUENTIAL_WINDOW,
            Some(PortAllocation::BlockRandom { .. }) => BLOCK_TARGETS,
            Some(PortAllocation::FullRandom) => RANDOM_TARGETS,
        };
        let wanted = ports.saturating_mul(remote.addresses().len());
        if sockets.max(1).saturating_mul(wanted) > budget {
            // Collisions grow with the product, so split the budget evenly between both.
            let side = budget.isqrt().max(1);
            if wanted <= side {
                sockets = sockets.min(budget.checked_div(wanted).unwrap_or(1));
            } else if sockets > side {
                sockets = side;
            }
        }
        let targets = budget
            .checked_div(sockets.max(1))
            .unwrap_or(1)
            .clamp(1, wanted);
        Self {
            sockets,
            targets,
            pairing: Pairing::Grid,
        }
    }
}

/// What this side should do. The peer derives its own part from the same two inputs.
#[derive(Debug, Clone, PartialEq)]
pub struct TraversalPlan {
    /// Extra sockets to bind. Zero means the endpoint's own socket.
    pub sockets: usize,
    /// Addresses of the peer, most likely first.
    pub targets: Vec<SocketAddr>,
    pub pairing: Pairing,
    /// Modelled chance from 0 to 1 that one search with this plan finds a path. `None` if the
    /// evidence does not tell how one of the NATs chooses its ports, or contradicts itself:
    /// that is not a low chance.
    ///
    /// Use it to skip a search that is hardly worth its time and packets, and stay on the
    /// relay or choose another peer. From the same two inputs and budget, both peers get the
    /// same value up to rounding, which differs between platforms. A search needs both, so let
    /// one of them decide and tell the other.
    ///
    /// This is no measured rate. The model takes the findings as correct, both sides as
    /// starting together, the delay as at most 40 milliseconds one way, and the network as free
    /// of loss and other traffic. Such traffic matters most for ports that are taken in
    /// sequence.
    pub estimated_success: Option<f64>,
}

impl TraversalPlan {
    /// Keeps the number of pairs within `budget`, the ticket's punch budget, and within what
    /// one search can probe in its time.
    pub fn new(
        local: &ExternalPorts,
        remote: &ExternalPorts,
        budget: u16,
    ) -> Result<Self, NativeError> {
        if budget == 0 {
            return Err(NativeError::PunchBudget);
        }
        let (ours, estimated_success) = Layout::estimate(local, remote, usize::from(budget));
        Ok(Self {
            sockets: ours.sockets,
            targets: match ours.pairing {
                Pairing::Grid => remote.predict(ours.targets)?,
                Pairing::Aligned => remote.predict_aligned(ours.targets)?,
            },
            pairing: ours.pairing,
            estimated_success,
        })
    }

    /// Pairs of socket and target that this side tries.
    pub(super) fn pairs(&self) -> usize {
        Layout {
            sockets: self.sockets,
            targets: self.targets.len(),
            pairing: self.pairing,
        }
        .pairs()
    }
}

impl ExternalPorts {
    /// The ports from which a NAT with a random `allocation` chooses, without the observed one,
    /// which is taken.
    fn random_ports(&self, allocation: &PortAllocation) -> impl Iterator<Item = u16> {
        let range = match allocation {
            PortAllocation::BlockRandom { blocks } => {
                let low = blocks.iter().map(|block| *block.start()).min();
                let high = blocks.iter().map(|block| *block.end()).max();
                low.unwrap_or(1).max(1)..=high.unwrap_or(0)
            }
            _ => FIRST_DYNAMIC_PORT..=u16::MAX,
        };
        range.filter(move |port| {
            *port != self.observed.port()
                && match allocation {
                    // The peer supplies the blocks. They may overlap, in any number.
                    PortAllocation::BlockRandom { blocks } => {
                        blocks.iter().any(|block| block.contains(port))
                    }
                    _ => true,
                }
        })
    }

    /// How many [`Self::random_ports`] there are. Does not walk over them, because a peer can
    /// have them counted at any rate.
    fn count_random_ports(&self, allocation: &PortAllocation) -> usize {
        let mut ranges: Vec<(u16, u16)> = match allocation {
            PortAllocation::BlockRandom { blocks } => blocks
                .iter()
                .map(|block| (*block.start(), *block.end()))
                .collect(),
            _ => vec![(FIRST_DYNAMIC_PORT, u16::MAX)],
        };
        ranges.sort_unstable();
        let observed = usize::from(self.observed.port());
        let mut count = 0_usize;
        // The lowest port that no earlier range has covered.
        let mut next = 1_usize;
        for (low, high) in ranges {
            let new = usize::from(low).max(next)..usize::from(high).saturating_add(1);
            if new.is_empty() {
                continue;
            }
            count = count
                .saturating_add(new.len())
                .saturating_sub(usize::from(new.contains(&observed)));
            next = new.end;
        }
        count
    }

    /// The port that the NAT will probably have reached at each step. The guess for step `n`
    /// spreads with `n`: other traffic of the peer takes ports as well, so its NAT runs ahead.
    fn predict_aligned(&self, count: usize) -> Result<Vec<SocketAddr>, NativeError> {
        let Some(PortAllocation::Sequential { delta }) = self.moving() else {
            return self.predict(count);
        };
        let mut seen = HashSet::new();
        let mut targets = Vec::with_capacity(count);
        for step in 1..=count {
            let spread = ALIGNED_SPREAD.saturating_add(step);
            let back = spread.checked_div(4).unwrap_or(0);
            let port_at = |offset: usize| {
                let ahead = step.saturating_add(offset).saturating_sub(back);
                i32::try_from(ahead.max(1))
                    .ok()
                    .and_then(|ahead| ahead.checked_mul(i32::from(*delta)))
                    .and_then(|offset| offset.checked_add(i32::from(self.observed.port())))
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port != 0)
            };
            // A repeated target would not take a port, which shifts all later steps.
            let mut free = None;
            for _ in 0..ALIGNED_SPREAD {
                free = port_at(below(spread)?).filter(|port| seen.insert(*port));
                if free.is_some() {
                    break;
                }
            }
            // All guesses can be taken by chance. The range has more ports than earlier steps
            // took, so only the end of the port numbers leaves a step without one.
            let free = free.or_else(|| {
                (0..spread)
                    .filter_map(port_at)
                    .find(|port| seen.insert(*port))
            });
            if let Some(port) = free {
                targets.push(SocketAddr::new(self.observed.ip(), port));
            }
        }
        if targets.is_empty() {
            targets.push(self.observed);
        }
        Ok(targets)
    }

    /// Up to `count` distinct targets. The observed one comes first. Every address gets the same
    /// ports, and each port is tried on all of them before the next one, so that a cut list
    /// still covers them evenly.
    fn predict(&self, count: usize) -> Result<Vec<SocketAddr>, NativeError> {
        let addresses = self.addresses();
        let ports = self.predict_ports(count.div_ceil(addresses.len().max(1)))?;
        Ok(ports
            .iter()
            .flat_map(|port| addresses.iter().map(move |ip| SocketAddr::new(*ip, *port)))
            .take(count)
            .collect())
    }

    /// Up to `count` distinct ports, at most as many as [`Layout::new`] wants per address. The
    /// observed one comes first.
    fn predict_ports(&self, count: usize) -> Result<Vec<u16>, NativeError> {
        let mut ports = vec![self.observed.port()];
        match self.moving() {
            None | Some(PortAllocation::Preserve) => {}
            Some(PortAllocation::Sequential { delta }) => {
                let mut port = i32::from(self.observed.port());
                while ports.len() < count && *delta != 0 {
                    port = port.saturating_add(i32::from(*delta));
                    let Ok(port) = u16::try_from(port) else {
                        break;
                    };
                    if port == 0 {
                        break;
                    }
                    ports.push(port);
                }
            }
            Some(allocation @ PortAllocation::BlockRandom { .. }) => {
                let candidates: Vec<u16> = self.random_ports(allocation).collect();
                sample(&candidates, count, &mut ports)?;
            }
            Some(PortAllocation::FullRandom) => return spread(self.observed.port(), count),
        }
        Ok(ports)
    }
}

/// `count` distinct ports, from one to [`RANDOM_TARGETS`]: the observed one, then in turn one
/// near it and one from the whole range.
///
/// Against truly random ports, any distinct ports have the same chance. But a NAT that counts,
/// or that gives each subscriber a block, hands out neighbouring ports. An even spacing cannot
/// miss those, while random guesses can.
fn spread(observed: u16, count: usize) -> Result<Vec<u16>, NativeError> {
    let others = count.saturating_sub(1);
    let far = others / 2;
    let near = others.saturating_sub(far);
    let width = NEAR_SPAN.saturating_mul(2);
    // Shifted at the ends of the range, not shortened.
    let low = observed
        .saturating_sub(NEAR_SPAN)
        .clamp(FIRST_DYNAMIC_PORT, u16::MAX.saturating_sub(width));

    let mut taken = HashSet::with_capacity(count);
    taken.insert(observed);
    let near = comb(low, low.saturating_add(width), near, &mut taken)?;
    let far = comb(FIRST_DYNAMIC_PORT, u16::MAX, far, &mut taken)?;
    let mut far = far.into_iter();
    let mut ports = Vec::with_capacity(count);
    ports.push(observed);
    for port in near {
        ports.push(port);
        ports.extend(far.next());
    }
    Ok(ports)
}

/// `count` evenly spaced ports from `low` to `high` with a random phase, in random order. Odd
/// and even ports alternate, so that a NAT that counts by two cannot slip through. No gap is
/// longer than the spacing, rounded up to an odd number.
///
/// Where a port is already `taken`, the next free one is added instead, so the gaps stay as
/// they are. The range must have more ports than `count` and those `taken` together.
fn comb(
    low: u16,
    high: u16,
    count: usize,
    taken: &mut HashSet<u16>,
) -> Result<Vec<u16>, NativeError> {
    let width = (low..=high).len();
    // Leaves room at the end for the step that corrects the parity.
    let phase = below(width.saturating_sub(count))?;
    let mut ports = Vec::with_capacity(count);
    for index in 0..count {
        let place = index
            .saturating_mul(width)
            .saturating_add(phase)
            .checked_div(count)
            .unwrap_or(0);
        let offset = place.saturating_add((place ^ index ^ phase) & 1);
        let mut port = low.saturating_add(u16::try_from(offset).unwrap_or(0));
        while !taken.insert(port) {
            port = if port >= high {
                low
            } else {
                port.saturating_add(1)
            };
        }
        // Shuffles while filling. Both positions exist.
        ports.push(port);
        let other = below(ports.len())?;
        ports.swap(index, other);
    }
    Ok(ports)
}

/// A random number below `end`, or zero. The bias of the remainder does not matter here.
fn below(end: usize) -> Result<usize, NativeError> {
    let random = usize::try_from(u32::from_be_bytes(random()?)).unwrap_or(0);
    Ok(random.checked_rem(end).unwrap_or(0))
}

/// Adds random entries of the distinct `candidates`, none of which is in `chosen` yet, until
/// that has `count` or none is left.
fn sample(candidates: &[u16], count: usize, chosen: &mut Vec<u16>) -> Result<(), NativeError> {
    let mut seen = HashSet::new();
    let available = candidates.len().saturating_add(chosen.len());
    while chosen.len() < count.min(available) {
        let Some(port) = candidates.get(below(candidates.len())?) else {
            break;
        };
        if seen.insert(*port) {
            chosen.push(*port);
        }
    }
    Ok(())
}

/// Input of one [`NativeEndpoint::traverse`] or [`NativeSession::traverse`] call.
#[derive(Debug)]
pub struct Traversal {
    /// Unused sockets, bound by the host like the endpoint's own one. The one that finds a
    /// path keeps the session, the others are closed. If empty, the endpoint's own socket
    /// probes: the peer knows only the external address of that one.
    pub sockets: Vec<std::net::UdpSocket>,
    /// See [`TraversalPlan::targets`]. Only addresses that the trusted rendezvous has
    /// authorized for this peer, with other ports at most. Probes from other IP addresses
    /// are ignored.
    pub targets: Vec<SocketAddr>,
    /// See [`TraversalPlan::pairing`].
    pub pairing: Pairing,
    /// Hop limit of one extra first packet per pair, which opens the local NAT but expires
    /// before it reaches the peer's. Some NATs block a source after an unexpected packet.
    /// With this, the peer's packets leave first, so that ours are expected at its NAT.
    ///
    /// Useful for the side with many sockets when the peer has a single known port. The limit
    /// must be high enough to pass the NAT of the own carrier and too low to reach the peer's,
    /// e.g. 3 to 5. `None` sends no such packets.
    ///
    /// Delays this side's first normal probes by up to two seconds of the search: up to one
    /// to send the packets, for the first 1600 pairs at most, and one to wait for the peer.
    /// Probes that arrive in that second are answered at once. To make up for the delay, only
    /// the first 16800 pairs are tried and paid for, fewer than a plan may have.
    ///
    /// Needs `sockets`, because the limit would also apply to QUIC on a shared socket.
    /// Ignored for [`Pairing::Aligned`]: it would use up the ports that the peer predicts, and
    /// both sides have to start together.
    pub warmup_ttl: Option<u32>,
}

impl Traversal {
    /// The hop limit of the warm-up, or `None` if there will be none.
    fn warm_up_ttl(&self) -> Option<u32> {
        let possible = !self.sockets.is_empty() && self.pairing == Pairing::Grid;
        self.warmup_ttl.filter(|_| possible)
    }
}

/// Seals and opens the probes of one search.
struct Codec {
    key: [u8; 32],
    tag: [u8; 6],
    role: u8,
}

impl Codec {
    /// For peers that have no session yet.
    fn of_ticket(ticket: &SignedTicket, initiator: bool) -> Self {
        let [t0, t1, t2, t3, t4, t5, ..] = ticket.payload.ticket_id.0;
        Self {
            key: ProbePacket::punch_key(&ticket.signature),
            tag: [t0, t1, t2, t3, t4, t5],
            role: if initiator { FROM_INITIATOR } else { 0 },
        }
    }

    /// Unlike the ticket, which it also holds, the relay cannot know this key. A renewal
    /// does not change it.
    fn of_session(connection: &Connection, attempt: u32) -> Result<Self, PathError> {
        let export = |out: &mut [u8], label: &[u8]| {
            connection
                .export_keying_material(out, label, &attempt.to_be_bytes())
                .map_err(|_| PathError::StaleConnection)
        };
        let (mut key, mut tag) = ([0; 32], [0; 6]);
        export(&mut key, b"EXPORTER-FluxLink-v2-traverse-key")?;
        export(&mut tag, b"EXPORTER-FluxLink-v2-traverse-tag")?;
        Ok(Self {
            key,
            tag,
            role: if connection.side().is_client() {
                FROM_INITIATOR
            } else {
                0
            },
        })
    }

    fn frame(&self, kind: ProbeKind, select: bool, nonce: u32) -> [u8; 20] {
        let flags = self.role | if select { SELECT } else { 0 };
        ProbePacket::new_authenticated(&self.key, kind, flags, self.tag, nonce).encode()
    }

    /// Whether the frame selects a path, or `None` if it is not from this peer.
    fn open(&self, packet: &ProbePacket) -> Option<bool> {
        let select = packet.flags & SELECT != 0;
        let expected = (self.role ^ FROM_INITIATOR) | if select { SELECT } else { 0 };
        (packet.session_tag == self.tag
            && packet.flags == expected
            && packet.verify_e2e_mac(&self.key))
        .then_some(select)
    }
}

/// The peer can seal a probe with any source address, and each answer may take a NAT mapping.
struct Sources {
    allowed: HashSet<IpAddr>,
    seen: HashSet<Hit>,
    limit: usize,
}

impl Sources {
    fn new(pairs: &[(usize, SocketAddr)]) -> Self {
        Self {
            allowed: pairs.iter().map(|(_, target)| target.ip()).collect(),
            seen: HashSet::new(),
            limit: pairs.len().max(MIN_ENTRY),
        }
    }

    /// Whether `from` may be answered. Its address must be canonical, as those of the pairs.
    fn admit(&mut self, from: Hit) -> bool {
        self.allowed.contains(&from.remote.ip())
            && (self.seen.contains(&from)
                || (self.seen.len() < self.limit && self.seen.insert(from)))
    }
}

type Probe = (usize, SocketAddr, ProbePacket);

/// The sockets that probe.
enum Lanes<'a> {
    Main {
        port: &'a ProbePort,
        ipv6: bool,
        inbox: mpsc::Receiver<(SocketAddr, ProbePacket)>,
        _tap: Tap,
    },
    Pool(Vec<UdpSocket>),
}

impl Lanes<'_> {
    /// A failed send, e.g. for want of a route, only loses this packet.
    async fn send(&self, lane: usize, to: SocketAddr, frame: &[u8]) {
        match self {
            Self::Main { port, ipv6, .. } => {
                let mut sender = port.sender().await;
                let _lost = send_raw(&mut sender, *ipv6, to, frame).await;
            }
            Self::Pool(sockets) => {
                if let Some(socket) = sockets.get(lane) {
                    let _lost = socket.send_to(frame, to).await;
                }
            }
        }
    }

    async fn receive(&mut self) -> Result<Probe, NativeError> {
        match self {
            Self::Main { inbox, .. } => inbox
                .recv()
                .await
                .map(|(from, packet)| (0, from, packet))
                .ok_or_else(|| PathError::StaleConnection.into()),
            Self::Pool(sockets) => Ok(receive_any(sockets).await),
        }
    }
}

async fn receive_any(sockets: &[UdpSocket]) -> Probe {
    poll_fn(|cx| {
        let mut left = RECEIVE_BURST;
        for (lane, socket) in sockets.iter().enumerate() {
            // One byte more than a probe, to tell longer datagrams apart.
            let mut buf = [0; 21];
            loop {
                let mut read = ReadBuf::new(&mut buf);
                let received = socket.poll_recv_from(cx, &mut read);
                if let Poll::Ready(Ok(from)) = received
                    && let Ok(packet) = ProbePacket::decode(read.filled())
                {
                    return Poll::Ready((lane, canonical(from), packet));
                }
                if received.is_pending() {
                    break;
                }
                // Foreign datagram, or an ICMP error for an earlier send.
                let Some(rest) = left.checked_sub(1) else {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };
                left = rest;
            }
        }
        Poll::Pending
    })
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
struct Hit {
    lane: usize,
    remote: SocketAddr,
}

struct Selecting {
    hit: Hit,
    nonce: u32,
    tries: u32,
    due: Instant,
}

struct Search<'a> {
    lanes: Lanes<'a>,
    codec: Codec,
    sources: Sources,
    pairs: Vec<(usize, SocketAddr)>,
    /// Ends soon after the last pass. Otherwise the peer may start late.
    prompt: bool,
    /// Of the first pass. Later than now only after a warm-up.
    start: Instant,
    first_nonce: u32,
    issued: u32,
}

impl<'a> Search<'a> {
    /// `port` and `local` are those of the shared socket, which probes if `sockets` is empty.
    /// Sends the warm-up, so the pairs must be paid for and the caller's deadline and
    /// authorization must cover this call. Without a warm-up it does not wait. `warm_up_ttl`
    /// is that of [`Traversal::warm_up_ttl`].
    async fn new(
        codec: Codec,
        (port, local): (&'a ProbePort, SocketAddr),
        sockets: Vec<std::net::UdpSocket>,
        (mut pairs, pairing): (Vec<(usize, SocketAddr)>, Pairing),
        warm_up_ttl: Option<u32>,
    ) -> Result<Self, NativeError> {
        let first_nonce = u32::from_be_bytes(random()?);
        let mut issued = 0;
        let mut start = Instant::now();
        let lanes = if sockets.is_empty() {
            // Listens before the first packet leaves, to hear every answer.
            let (inbox, tap) = port.taps().listen(codec.tag, INBOX);
            Lanes::Main {
                port,
                ipv6: local.is_ipv6(),
                inbox,
                _tap: tap,
            }
        } else {
            for socket in &sockets {
                socket.set_nonblocking(true)?;
            }
            if let Some(ttl) = warm_up_ttl {
                // All packets share one nonce. An answer to any of them proves its path.
                let frame = codec.frame(ProbeKind::Request, false, first_nonce);
                issued = 1;
                warm_up(&sockets, &mut pairs, ttl, &frame).await;
                let now = Instant::now();
                start = now.checked_add(WARM_UP_HOLD).unwrap_or(now);
            }
            let pool: Result<_, _> = sockets.into_iter().map(UdpSocket::from_std).collect();
            Lanes::Pool(pool?)
        };
        Ok(Self {
            lanes,
            codec,
            sources: Sources::new(&pairs),
            pairs,
            prompt: pairing == Pairing::Aligned,
            start,
            first_nonce,
            issued,
        })
    }

    /// The socket that has found the path, or `None` if that was the shared one. Closes the
    /// others, which releases their descriptors and NAT entries.
    async fn winner(&mut self, hit: Hit) -> Result<Option<UdpSocket>, NativeError> {
        let Lanes::Pool(pool) = &mut self.lanes else {
            return Ok(None);
        };
        if hit.lane >= pool.len() {
            return Err(PathError::InvalidPathState.into());
        }
        let socket = pool.swap_remove(hit.lane);
        pool.clear();
        if self.codec.role != FROM_INITIATOR {
            linger(&socket, hit.lane, &self.codec, &mut self.sources).await;
        }
        Ok(Some(socket))
    }

    fn nonce(&mut self) -> u32 {
        let nonce = self.first_nonce.wrapping_add(self.issued);
        self.issued = self.issued.saturating_add(1);
        nonce
    }

    fn issued(&self, nonce: u32) -> bool {
        nonce.wrapping_sub(self.first_nonce) < self.issued
    }

    async fn request(&mut self, hit: Hit) {
        let nonce = self.nonce();
        let frame = self.codec.frame(ProbeKind::Request, false, nonce);
        self.lanes.send(hit.lane, hit.remote, &frame).await;
    }

    async fn respond(&self, hit: Hit, select: bool, nonce: u32) {
        let frame = self.codec.frame(ProbeKind::Response, select, nonce);
        self.lanes.send(hit.lane, hit.remote, &frame).await;
    }

    /// Runs until both sides agree on a path. The caller sets the deadline, before which only
    /// a prompt search gives up.
    async fn run(&mut self) -> Result<Hit, NativeError> {
        let initiator = self.codec.role == FROM_INITIATOR;
        let mut ticks = interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut cursor = 0_usize;
        let mut passes = 0;
        let mut resume = self.start;
        let mut selecting: Option<Selecting> = None;
        loop {
            tokio::select! {
                received = self.lanes.receive() => {
                    let (lane, from, packet) = received?;
                    let Some(select) = self.codec.open(&packet) else {continue};
                    let hit = Hit { lane, remote: from };
                    if !self.sources.admit(hit) {
                        continue;
                    }
                    match packet.kind {
                        ProbeKind::Request => {
                            self.respond(hit, select, packet.seq_nonce).await;
                            if select && !initiator {
                                return Ok(hit);
                            }
                            if initiator && selecting.is_none() {
                                // The peer reaches this socket from an address that need not
                                // be among the predicted ones.
                                self.request(hit).await;
                            }
                        }
                        ProbeKind::Response if initiator && self.issued(packet.seq_nonce) => {
                            match &selecting {
                                Some(chosen) if select => {
                                    if chosen.hit == hit && chosen.nonce == packet.seq_nonce {
                                        return Ok(hit);
                                    }
                                }
                                Some(_) => {}
                                None => {
                                    selecting = Some(Selecting {
                                        hit,
                                        nonce: self.nonce(),
                                        tries: 0,
                                        due: Instant::now(),
                                    });
                                }
                            }
                        }
                        ProbeKind::Response => {}
                    }
                }
                _ = ticks.tick() => {
                    let now = Instant::now();
                    if let Some(chosen) = &mut selecting {
                        if now < chosen.due {
                            continue;
                        }
                        if chosen.tries < SELECT_TRIES {
                            chosen.tries = chosen.tries.saturating_add(1);
                            chosen.due = now.checked_add(SELECT_INTERVAL).unwrap_or(now);
                            let (hit, nonce) = (chosen.hit, chosen.nonce);
                            let frame = self.codec.frame(ProbeKind::Request, true, nonce);
                            self.lanes.send(hit.lane, hit.remote, &frame).await;
                            continue;
                        }
                        selecting = None;
                    }
                    if passes >= PASSES {
                        if self.prompt && now.saturating_duration_since(resume) >= LAST_WAIT {
                            return Err(NativeError::PunchTimeout);
                        }
                        continue;
                    }
                    if now < resume {
                        continue;
                    }
                    for _ in 0..BATCH {
                        let Some(&(lane, remote)) = self.pairs.get(cursor) else {
                            cursor = 0;
                            passes = passes.saturating_add(1);
                            resume = now.checked_add(PASS_GAP).unwrap_or(now);
                            break;
                        };
                        cursor = cursor.saturating_add(1);
                        self.request(Hit { lane, remote }).await;
                    }
                }
            }
        }
    }

    /// Confirms the selection again if the peer repeats it. Ends only by an error.
    async fn answer(&mut self) -> Result<(), NativeError> {
        loop {
            let (lane, remote, packet) = self.lanes.receive().await?;
            let hit = Hit { lane, remote };
            if packet.kind == ProbeKind::Request
                && let Some(select) = self.codec.open(&packet)
                && self.sources.admit(hit)
            {
                self.respond(hit, select, packet.seq_nonce).await;
            }
        }
    }
}

/// Repeats the confirmation until QUIC arrives, which stays in the socket's queue.
async fn linger(socket: &UdpSocket, lane: usize, codec: &Codec, sources: &mut Sources) {
    let answering = async {
        loop {
            let mut buf = [0; 21];
            // Windows reports an error for a datagram that is longer than the buffer.
            let Ok((len, from)) = socket.peek_from(&mut buf).await else {
                return;
            };
            let probe = buf
                .get(..len)
                .and_then(|bytes| ProbePacket::decode(bytes).ok());
            let Some(packet) = probe else {
                return;
            };
            let _read = socket.try_recv_from(&mut buf);
            let remote = canonical(from);
            if packet.kind == ProbeKind::Request
                && let Some(select) = codec.open(&packet)
                && sources.admit(Hit { lane, remote })
            {
                let frame = codec.frame(ProbeKind::Response, select, packet.seq_nonce);
                let _lost = socket.send_to(&frame, from).await;
            }
        }
    };
    let _quiet = timeout(LINGER, answering).await;
}

/// Sends one packet per pair, for the first [`MAX_WARM_UP`], that opens this side's NAT only.
/// Failure costs only the benefit. Reorders pairs within a batch, which leaves in one go.
async fn warm_up(
    sockets: &[std::net::UdpSocket],
    pairs: &mut [(usize, SocketAddr)],
    ttl: u32,
    frame: &[u8],
) {
    let mut ticks = interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let count = pairs.len().min(MAX_WARM_UP);
    let warmed = pairs.get_mut(..count).unwrap_or_default();
    for batch in warmed.chunks_mut(BATCH) {
        ticks.tick().await;
        // One change of the hop limit per socket.
        batch.sort_by_key(|(lane, _)| *lane);
        for group in batch.chunk_by(|(left, _), (right, _)| left == right) {
            send_low(sockets, group, ttl, frame);
        }
    }
}

/// Sends to all targets of one socket. Not async, because the guard must not live across an
/// await: it locks the whole process and is not `Send`.
fn send_low(
    sockets: &[std::net::UdpSocket],
    group: &[(usize, SocketAddr)],
    ttl: u32,
    frame: &[u8],
) {
    let socket = group.first().and_then(|(lane, _)| sockets.get(*lane));
    let Some(socket) = socket else {
        return;
    };
    let Ok(_guard) = LowTtlGuard::enter(socket, ttl) else {
        return;
    };
    for (_, target) in group {
        let _lost = socket.send_to(frame, target);
    }
}

impl NativeEndpoint {
    /// Finds a direct path to a peer when either side's NAT gives each destination another
    /// external port. Both peers call this at about the same time with the same ticket, each
    /// with its own part of the plan. See [`TraversalPlan`].
    ///
    /// Debits one signed punch attempt per pair of socket and target, from the same ledger as
    /// [`Self::punch`]. Pairs beyond the budget are left out. A pair is probed up to six
    /// times, after one packet more with [`Traversal::warmup_ttl`]. The call ends after 15
    /// seconds at the latest, warm-up included.
    ///
    /// This is expensive for NATs on the way, and its success is a matter of chance. Try
    /// [`Self::punch`] first.
    pub async fn traverse(
        &self,
        remote: PeerId,
        ticket: SignedTicket,
        traversal: Traversal,
    ) -> Result<NativeSession, NativeError> {
        let started = Instant::now();
        let deadline = started.checked_add(LIMIT).ok_or(NativeError::Clock)?;
        let state = self.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let peers = self.punch_peers(remote, &ticket);
        let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
        let route = ConnectionPath::Direct;
        let auth = self
            .guards
            .authorize_session(route, ticket, peers, version)?;
        let keys = EventKeys::from(auth.payload());
        // Boxed to keep the caller's future small.
        let session = Box::pin(self.traverse_authorized(state, auth, traversal, deadline))
            .await
            .inspect_err(|error| self.guards.rejected(keys, error))?;
        self.guards
            .emit(keys, || ObservabilityEventKind::PathSelected {
                strategy: "port-prediction".to_owned(),
                elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            });
        Ok(session)
    }

    async fn traverse_authorized(
        &self,
        state: &State,
        auth: SessionAuthorization,
        traversal: Traversal,
        deadline: Instant,
    ) -> Result<NativeSession, NativeError> {
        let warm_up_ttl = traversal.warm_up_ttl();
        let Traversal {
            sockets,
            targets,
            pairing,
            ..
        } = traversal;
        let peers = auth.peers();
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        let local = self.local_addr()?;
        let mut pairs = pairs((local, self.ipv6_only), &sockets, &targets, pairing)?;
        if warm_up_ttl.is_some() {
            pairs.truncate(MAX_WARMED_PAIRS);
        }
        pairs.truncate(state.reserve(ticket, peers.remote, pairs.len())?);
        self.guards.require_udp()?;
        let initiator = peers.initiator != peers.remote;
        let codec = Codec::of_ticket(ticket, initiator);
        let shared = (&state.port, local);
        let pairs = (pairs, pairing);
        let route = ConnectionPath::Direct;
        let searching = self.guards.while_authorized(route, Some(&auth), async {
            let mut search = Search::new(codec, shared, sockets, pairs, warm_up_ttl).await?;
            let hit = search.run().await?;
            Ok((search, hit))
        });
        let (mut search, hit) = bounded(deadline, NativeError::PunchTimeout, searching).await?;
        // QUIC continues on a pair that has been paid for.
        state.refund(ticket);

        let candidate = [Candidate {
            kind: CandidateKind::ServerReflexive,
            addr: hit.remote,
            local_source_v6: None,
            priority: 0,
            verified_reachable: true,
        }];
        let Some(socket) = search.winner(hit).await? else {
            let racing = self.race(state, auth, &candidate, deadline);
            return tokio::select! {
                raced = racing => raced.map(|(_, session)| session),
                stopped = search.answer(), if !initiator => {
                    stopped.and(Err(PathError::StaleConnection.into()))
                }
            };
        };
        let endpoint = self.promote(socket)?;
        let state = endpoint.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let (_, session) = endpoint.race(state, auth, &candidate, deadline).await?;
        Ok(session)
    }

    /// A direct endpoint like this one, on the socket that has found the path.
    fn promote(&self, socket: UdpSocket) -> Result<Self, NativeError> {
        let socket = socket.into_std()?;
        let ipv6_only = is_ipv6_only(&socket)?;
        let mut endpoint = Self::bind_shared(
            |runtime| runtime.wrap_udp_socket(socket),
            self.identity.share(),
            Arc::clone(&self.guards),
            self.config.clone(),
            ConnectionPath::Direct,
            None,
        )?;
        endpoint.ipv6_only = ipv6_only;
        Ok(endpoint)
    }
}

/// The usable pairs of socket and target, likeliest target first. `shared` is the address of
/// the only lane if there are no `sockets`, and whether it is IPv6 only.
fn pairs(
    shared: (SocketAddr, bool),
    sockets: &[std::net::UdpSocket],
    targets: &[SocketAddr],
    pairing: Pairing,
) -> Result<Vec<(usize, SocketAddr)>, NativeError> {
    if sockets.len() > MAX_TRAVERSAL_SOCKETS || targets.len() > MAX_TRAVERSAL_TARGETS {
        return Err(NativeError::TooManyCandidates);
    }
    let lanes = if sockets.is_empty() {
        vec![(canonical(shared.0), shared.1)]
    } else {
        sockets
            .iter()
            .map(|socket| Ok((canonical(socket.local_addr()?), is_ipv6_only(socket)?)))
            .collect::<Result<Vec<_>, NativeError>>()?
    };
    let mut seen = HashSet::new();
    let pairs: Vec<_> = targets
        .iter()
        .map(|target| canonical(*target))
        .filter(|target| seen.insert(*target))
        .enumerate()
        .flat_map(|(index, target)| {
            let turn = index.checked_rem(lanes.len());
            lanes
                .iter()
                .enumerate()
                .filter(move |(lane, _)| pairing == Pairing::Grid || turn == Some(*lane))
                .filter(move |(_, (local, ipv6_only))| reachable(*local, *ipv6_only, target))
                .map(move |(lane, _)| (lane, target))
        })
        .collect();
    if pairs.is_empty() {
        return Err(NativeError::NoCandidates);
    }
    Ok(pairs)
}

impl NativeSession {
    /// Address that the relay observes for the socket which this session shares with its
    /// relay connection. This is the socket that a [`Traversal`] without `sockets` uses.
    pub fn external_address(&self) -> Option<SocketAddr> {
        self.live.relay.as_ref()?.external_address()
    }

    /// As [`NativeEndpoint::traverse`], for a session that runs over a relay. The session
    /// continues on the path that is found, with its streams, and keeps the relay according
    /// to its [`crate::SessionPolicy`].
    ///
    /// A relayed session already tries the addresses that both sides observe. Use this when
    /// it stays on the relay. Both sides can agree on the time and exchange their
    /// [`ExternalPorts`] over the session itself. With [`crate::PeerConnConfig::traversal`]
    /// the library does all of that, and this fails.
    ///
    /// Uses the punch budget of the session's first ticket beyond the eight attempts that
    /// belong to the automatic search. If this fails, the session stays on the relay.
    pub async fn traverse(&self, traversal: Traversal) -> Result<(), NativeError> {
        let started = Instant::now();
        let relay = self.live.relay.as_ref();
        let relay = relay.ok_or(PathError::InvalidPathState)?;
        if self.live.peer.borrow().traversal().is_some() {
            return Err(PathError::InvalidPathState.into());
        }
        let _turn = self.live.traversing.lock().await;
        if self.route()? == ConnectionPath::Direct {
            return Ok(());
        }
        let beside = Beside {
            attempt: MANUAL_ATTEMPT,
            prompt: traversal.pairing == Pairing::Aligned,
            pay: |wanted| relay.gate.take_spare(wanted),
        };
        // Boxed to keep the caller's future small.
        let searching = Box::pin(self.guarded(self.live.search(relay, traversal, beside)));
        if searching.await? == Ending::Nothing {
            return Err(NativeError::PunchTimeout);
        }
        let keys = EventKeys::from(&self.ticket()?.payload);
        self.live
            .guards
            .emit(keys, || ObservabilityEventKind::PathSelected {
                strategy: "port-prediction".to_owned(),
                elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            });
        Ok(())
    }
}

/// How a search beside a relayed session differs by who has arranged it.
pub(super) struct Beside<P> {
    /// Number of the search within the session. Both sides must use the same one.
    pub(super) attempt: u32,
    pub(super) prompt: bool,
    /// Pays for up to the given number of pairs and returns how many may be tried.
    pub(super) pay: P,
}

/// How a search beside a relayed session has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Ending {
    /// The session is on the path that the search has found.
    Found,
    /// The session was on another direct path before any probe came through.
    Overtaken,
    /// No probe came through.
    Nothing,
}

impl Live {
    pub(super) async fn search(
        &self,
        relay: &RelayLink,
        traversal: Traversal,
        beside: Beside<impl FnOnce(usize) -> usize>,
    ) -> Result<Ending, NativeError> {
        let warm_up_ttl = traversal.warm_up_ttl();
        let Traversal {
            sockets,
            targets,
            pairing,
            ..
        } = traversal;
        let deadline = Instant::now().checked_add(LIMIT);
        let deadline = deadline.ok_or(NativeError::Clock)?;
        let local = relay.gate.local();
        let mut pairs = pairs((local, false), &sockets, &targets, pairing)?;
        if warm_up_ttl.is_some() {
            pairs.truncate(MAX_WARMED_PAIRS);
        }
        pairs.truncate((beside.pay)(pairs.len()));
        if pairs.is_empty() {
            return Err(NativeError::PunchBudget);
        }
        let codec = Codec::of_session(&self.connection, beside.attempt)?;
        let initiator = codec.role == FROM_INITIATOR;
        let shared = (&*relay.port, local);
        let pairs = (pairs, pairing);
        let prompt = beside.prompt;
        let searching = bounded(deadline, NativeError::PunchTimeout, async {
            let mut search = Search::new(codec, shared, sockets, pairs, warm_up_ttl).await?;
            search.prompt = prompt;
            let hit = search.run().await?;
            Ok((search, hit))
        });
        let (mut search, hit) = tokio::select! {
            // The automatic search can still be faster.
            () = self.on_direct_path() => return Ok(Ending::Overtaken),
            found = searching => match found {
                Err(NativeError::PunchTimeout) => return Ok(Ending::Nothing),
                found => found?,
            },
        };

        let Some(socket) = search.winner(hit).await? else {
            relay.gate.grant(hit.remote);
            let opening = self.open_beside(to_ipv6(hit.remote));
            return tokio::select! {
                opened = opening => opened.map(|()| Ending::Found),
                stopped = search.answer(), if !initiator => {
                    stopped.and(Err(PathError::StaleConnection.into()))
                }
            };
        };
        let socket = socket.into_std()?;
        let remote = if socket.local_addr()?.is_ipv6() {
            to_ipv6(hit.remote)
        } else {
            hit.remote
        };
        let socket = noq::default_runtime()
            .ok_or(NativeError::NoRuntime)?
            .wrap_udp_socket(socket)?;
        let network = Arc::clone(&self.guards.network);
        let attached = relay.side.attach(
            Box::new(Guarded::new(socket, ConnectionPath::Direct, network)),
            remote,
        );
        let opened = self.open_beside(attached.peer()).await;
        opened.map(|()| Ending::Found)
    }

    pub(super) async fn on_direct_path(&self) {
        loop {
            let changed = self.path_changed.notified();
            if self.peer.borrow().route() == ConnectionPath::Direct {
                return;
            }
            changed.await;
        }
    }

    /// Waits until the session prefers a direct path. The dialing side opens the one to `peer`.
    async fn open_beside(&self, peer: SocketAddr) -> Result<(), NativeError> {
        if self.connection.side().is_client() {
            // Dropping the future does not cancel the attempt. The upgrade task takes over.
            drop(self.connection.open_path(peer, PathStatus::Backup));
        }
        timeout(OPEN_LIMIT, self.on_direct_path())
            .await
            .map_err(|_| NativeError::PunchTimeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn random_ports_are_counted_as_they_are_listed() -> Result<(), Box<dyn std::error::Error>> {
        #[expect(
            clippy::reversed_empty_ranges,
            clippy::single_range_in_vec_init,
            reason = "a peer's word, and lists of ranges"
        )]
        let blocks = [
            vec![],
            vec![0..=0],
            vec![9..=9],
            vec![1..=u16::MAX],
            vec![0..=u16::MAX, 5..=20],
            vec![100..=199, 300..=399],
            vec![150..=250, 100..=199],
            vec![100..=300, 120..=130, 125..=400],
            vec![20..=10, 5..=12],
            vec![u16::MAX..=u16::MAX, 100..=200],
        ];
        let blocks = blocks.map(|blocks| PortAllocation::BlockRandom { blocks });
        for allocation in blocks.iter().chain([&PortAllocation::FullRandom]) {
            for port in [1, 9, 125, 150, 200, 1024, 40_000, u16::MAX] {
                let external = ExternalPorts {
                    observed: SocketAddr::new("192.0.2.1".parse()?, port),
                    other_addresses: Vec::new(),
                    mapping: NatFinding::Unknown,
                    filtering: NatFinding::Unknown,
                    allocation: NatFinding::Unknown,
                };
                assert_eq!(
                    external.count_random_ports(allocation),
                    external.random_ports(allocation).count(),
                    "{port} {allocation:?}"
                );
            }
        }
        Ok(())
    }

    /// Most ports in a row, from `first` in steps of `step`, that are not in `ports`.
    fn longest_miss(ports: &HashSet<u16>, first: u16, step: usize) -> usize {
        let (mut longest, mut missed) = (0, 0);
        for port in (first..=u16::MAX).step_by(step) {
            missed = if ports.contains(&port) { 0 } else { missed + 1 };
            longest = longest.max(missed);
        }
        longest
    }

    #[test]
    fn spread_ports_miss_no_run_of_neighbours() -> Result<(), Box<dyn std::error::Error>> {
        let ends = [1023, 1024, 1025, 2047, 2048, 63_487, 64_512, 65_534, 65_535];
        for observed in (1..=u16::MAX).step_by(4999).chain(ends) {
            for count in [1, 2, 64, 1024] {
                let ports = spread(observed, count)?;
                assert_eq!(ports.first(), Some(&observed));
                assert!(ports.iter().skip(1).all(|port| *port >= 1024));
                let distinct: HashSet<u16> = ports.iter().copied().collect();
                assert_eq!((ports.len(), distinct.len()), (count, count), "{observed}");
                if count < 1024 {
                    continue;
                }
                for (first, step) in [(1024, 1), (1024, 2), (1025, 2)] {
                    let missed = longest_miss(&distinct, first, step);
                    assert!(missed < 256, "{missed} from {first} by {step}: {observed}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn a_search_answers_a_limited_number_of_sources() -> Result<(), Box<dyn std::error::Error>> {
        let target: SocketAddr = "192.0.2.1:9".parse()?;
        let mut sources = Sources::new(&[(0, target)]);
        let from = |port| Hit {
            lane: 0,
            remote: SocketAddr::new(target.ip(), port),
        };
        assert!((1..=256).all(|port| sources.admit(from(port))));
        assert!(!sources.admit(from(257)));
        // A known source does not count again.
        assert!(sources.admit(from(256)));
        let mut fresh = Sources::new(&[(0, target)]);
        assert!(!fresh.admit(Hit {
            lane: 0,
            remote: "192.0.2.2:9".parse()?,
        }));
        Ok(())
    }
}
