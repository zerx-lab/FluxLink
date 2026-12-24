//! Arranges traversals over a relayed session, so that a host has to configure them only once.
//!
//! The initiator of the ticket decides when to try. It learns the peer's NAT profile, estimates
//! the chance, and proposes a search. The responder checks the proposal by its own limits. Each
//! side asks the relay for the peer's address: a peer's word alone could aim the probes of this
//! host at a third party.

use std::future::pending;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::{Mutex, PoisonError};
use std::time::Duration;

use fluxlink_proto::control::{ObservabilityEventKind, TraversalOutcome};
use fluxlink_proto::nat::NatFinding;
use fluxlink_proto::ticket::{PeerId, RelayTarget};
use noq::PathId;
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until, timeout};

use super::session::{Live, Moves};
use super::traverse::{Beside, Ending, Layout, MAX_PAIRS, Pairing, Traversal, TraversalPlan};
use super::{NativeError, RelayLink, reachable};
use crate::nat_traversal::{Attempt, NatTraversal, Profile, Reservation, Role, Survey};
use crate::{ConnectionPath, ExternalPorts, relay_control};

mod signal;

use signal::Reason;
pub(super) use signal::Signal;

/// An honest peer leaves at most three signals unread.
pub(super) const INBOX: usize = 4;

/// The automatic search needs about four seconds for its first round.
const SETTLE: Duration = Duration::from_secs(5);
/// The peer may have to measure first.
const SURVEY_LIMIT: Duration = Duration::from_secs(30);
const RELAY_LIMIT: Duration = Duration::from_secs(2);
/// Covers [`ACCEPT_LIMIT`] and a round trip.
const LAUNCH_LIMIT: Duration = Duration::from_secs(6);
const ACCEPT_LIMIT: Duration = Duration::from_secs(4);
/// The responder never waits before it says that it is busy. A later answer may be meant to
/// hold this side's permit.
const PROMPT_ANSWER: Duration = Duration::from_secs(2);
const DECLINE_LIMIT: Duration = Duration::from_secs(1);
const MAX_LEAD: Duration = Duration::from_millis(500);
/// Searches of [`Pairing::Aligned`], each with new guesses.
const ROUNDS: u8 = 3;
/// From one round to the proposal of the next, which takes about 25 seconds at most. A peer
/// could otherwise save up rounds and take the permit for all of them in a row.
const ROUND_LIMIT: Duration = Duration::from_secs(60);
const FIRST_RETRY: Duration = Duration::from_secs(30);
const MAX_RETRY: Duration = Duration::from_secs(300);

/// Progress of the search for a direct path by port prediction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TraversalState {
    /// Not configured, or this session cannot use it.
    Off,
    /// Waiting for the automatic search or for the peer, measuring, or searching.
    Working,
    /// No further attempt until either side changes its network.
    Stopped(TraversalOutcome),
    /// The last attempt has failed. Another one follows.
    Waiting(TraversalOutcome),
    Direct,
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Serves the peer's signals, and on the initiator's side starts attempts. Ends only with a
/// violation of the protocol.
///
/// Boxed because every session has one, and most never use it.
pub(super) fn run(
    live: &Live,
    inbox: mpsc::Receiver<Signal>,
) -> Boxed<'_, Result<(), NativeError>> {
    Box::pin(serve(live, inbox))
}

async fn serve(live: &Live, mut inbox: mpsc::Receiver<Signal>) -> Result<(), NativeError> {
    let traversal = configured(live);
    let party = Party::new(live, traversal.as_ref());
    if !live.connection.side().is_client() {
        return respond(live, party, &mut inbox).await;
    }
    let question = Question::default();
    let asking = async {
        match party {
            Some(party) => Initiator::new(party, &question).run().await,
            None => pending().await,
        }
    };
    tokio::select! {
        result = question.listen(&mut inbox) => result,
        result = asking => result,
    }
}

pub(super) fn state(live: &Live) -> TraversalState {
    let traversal = configured(live);
    let Some(party) = Party::new(live, traversal.as_ref()) else {
        return TraversalState::Off;
    };
    if live.peer.borrow().route() == ConnectionPath::Direct {
        TraversalState::Direct
    } else if !live.connection.side().is_client() && party.budget().is_none() {
        TraversalState::Off
    } else {
        *live.traversal.borrow()
    }
}

fn configured(live: &Live) -> Option<NatTraversal> {
    live.peer.borrow().traversal().cloned()
}

async fn send(live: &Live, signal: &Signal) -> Result<(), NativeError> {
    let (kind, body) = signal.encode();
    live.send_control(kind, body).await
}

async fn decline(live: &Live, attempt: u32, reason: Reason) {
    let declined = Signal::Declined { attempt, reason };
    // If this does not get through, the peer's own limit ends its wait.
    let _lost = timeout(DECLINE_LIMIT, send(live, &declined)).await;
}

/// `None` once the session is on a direct path, which makes the rest pointless.
async fn unless_direct<T>(live: &Live, operation: impl Future<Output = T>) -> Option<T> {
    tokio::select! {
        biased;
        () = live.on_direct_path() => None,
        result = operation => Some(result),
    }
}

/// Returns once this side has changed its network since the count was `own`.
async fn moved(moves: &mut watch::Receiver<Moves>, own: u32) {
    if moves.wait_for(|moves| moves.own != own).await.is_err() {
        pending::<()>().await;
    }
}

/// Whether `ip` has a meaning only within one network, but beyond a single host.
pub(super) fn is_internal(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(v4) => {
            let [a, b, ..] = v4.octets();
            // 100.64.0.0/10 is shared between the customers of a carrier.
            let shared = a == 100 && (64..128).contains(&b);
            v4.is_private() || v4.is_link_local() || shared
        }
        IpAddr::V6(v6) => v6.is_unique_local() || v6.is_unicast_link_local(),
    }
}

fn is_global(ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    !(is_internal(ip) || ip.is_loopback() || ip.is_unspecified())
}

/// Whether a search is worth its cost. An unknown NAT is not a low chance, so that comes first.
fn worth(
    traversal: &NatTraversal,
    near: &ExternalPorts,
    far: &ExternalPorts,
    chance: Option<f64>,
) -> Result<(), TraversalOutcome> {
    let chance = chance.ok_or(TraversalOutcome::UnknownNat)?;
    if !near.moves() && !far.moves() {
        return Err(TraversalOutcome::NothingToGuess);
    }
    if !traversal.accepts(chance) {
        return Err(TraversalOutcome::LowChance);
    }
    Ok(())
}

/// Keeps the automatic search from taking ports.
struct Pause<'a>(&'a Live);

impl<'a> Pause<'a> {
    fn new(live: &'a Live) -> Self {
        live.paused.store(true, Ordering::Release);
        Self(live)
    }
}

impl Drop for Pause<'_> {
    fn drop(&mut self) {
        self.0.paused.store(false, Ordering::Release);
    }
}

/// Everything that a search holds from its preparation to its end.
struct Prepared<'a> {
    number: u32,
    plan: TraversalPlan,
    sockets: Vec<UdpSocket>,
    paid: usize,
    reservation: Reservation<'a>,
    pause: Pause<'a>,
    /// Counts the attempt when dropped, and releases the permit.
    attempt: Attempt<'a>,
}

/// This side of a session that can use coordinated traversals.
#[derive(Clone, Copy)]
struct Party<'a> {
    live: &'a Live,
    relay: &'a RelayLink,
    traversal: &'a NatTraversal,
    remote: PeerId,
}

impl<'a> Party<'a> {
    fn new(live: &'a Live, traversal: Option<&'a NatTraversal>) -> Option<Self> {
        let relay = live.relay.as_ref()?;
        let peer = live.peer.borrow();
        let auth = peer.authorization();
        // A member relay may be in league with the peer. A tunnel has no budget at its gate.
        let trusted = matches!(auth.payload().relay_target, RelayTarget::Rv { .. });
        (trusted && relay.gate.can_traverse()).then_some(Self {
            live,
            relay,
            traversal: traversal?,
            remote: auth.peers().remote,
        })
    }

    /// Most pairs for which this side can pay in one attempt.
    fn budget(&self) -> Option<NonZeroU16> {
        let spare = self.relay.gate.spare();
        let pairs = spare.min(self.traversal.max_attempt()).min(MAX_PAIRS);
        NonZeroU16::new(u16::try_from(pairs).unwrap_or(u16::MAX))
    }

    /// `asked` is the peer if the survey is for it.
    async fn survey(self, asked: Option<PeerId>) -> Option<Survey> {
        let (identity, guards) = (&self.relay.identity, &self.live.guards);
        self.traversal.survey(identity, guards, asked).await
    }

    /// The external address from which a search starts: of the shared socket if its port
    /// stays the same, otherwise the newest one.
    async fn observe(&self, profile: &Profile) -> Option<SocketAddr> {
        let shared = self.relay.external_address()?;
        if !profile.at(shared).moves() {
            return Some(shared);
        }
        let (identity, guards) = (&self.relay.identity, &self.live.guards);
        self.traversal.observe(identity, guards).await.ok()?
    }

    /// The peer's address, of which the relay has proof.
    async fn attested(&self) -> Option<SocketAddr> {
        let asking = relay_control::peer_address(self.relay);
        timeout(RELAY_LIMIT, asking).await.ok()?.ok()
    }

    /// Whether probes may go to `attested`, from the NAT that has been measured.
    fn may_search(&self, observed: SocketAddr, attested: SocketAddr) -> bool {
        let shared = self.relay.external_address();
        let same_exit = shared.is_some_and(|shared| shared.ip() == observed.ip());
        // A private address that the relay sees can be another host in this side's network.
        let same_scope = !is_global(observed.ip()) || is_global(attested.ip());
        let local = SocketAddr::new(self.traversal.local_ip(), 0);
        same_exit && same_scope && reachable(local, false, attested)
    }

    async fn search(&self, prepared: Prepared<'_>) -> Result<Ending, NativeError> {
        let Prepared {
            number,
            plan,
            sockets,
            paid,
            mut reservation,
            pause: _pause,
            attempt: _attempt,
        } = prepared;
        let traversal = Traversal {
            sockets,
            targets: plan.targets,
            pairing: plan.pairing,
            warmup_ttl: None,
        };
        let beside = Beside {
            attempt: number,
            prompt: true,
            pay: |wanted: usize| wanted.min(paid),
        };
        reservation.spend();
        self.live.search(self.relay, traversal, beside).await
    }
}

/// How an attempt of the initiator ends without a direct path of its own.
enum Stop {
    Ended(TraversalOutcome),
    /// There is nothing to report: the session has become direct, or has to wait first.
    Idle,
    Violation,
}

impl From<TraversalOutcome> for Stop {
    fn from(outcome: TraversalOutcome) -> Self {
        Self::Ended(outcome)
    }
}

impl From<Reason> for TraversalOutcome {
    fn from(reason: Reason) -> Self {
        match reason {
            Reason::Disabled => Self::PeerDisabled,
            Reason::Busy => Self::Busy,
            Reason::LowChance => Self::LowChance,
            Reason::UnknownNat => Self::UnknownNat,
            Reason::Unattested => Self::Unattested,
            Reason::Unavailable => Self::Unavailable,
        }
    }
}

/// The initiator's request that waits for an answer.
#[derive(Default)]
struct Question(Mutex<Option<(Signal, oneshot::Sender<Signal>)>>);

impl Question {
    /// Late answers are ignored.
    async fn listen(&self, inbox: &mut mpsc::Receiver<Signal>) -> Result<(), NativeError> {
        while let Some(signal) = inbox.recv().await {
            if matches!(signal, Signal::Survey { .. } | Signal::Launch { .. }) {
                return Err(NativeError::Quarantine);
            }
            let asked = {
                let mut question = self.0.lock().unwrap_or_else(PoisonError::into_inner);
                question.take_if(|(request, _)| signal.answers(request))
            };
            if let Some((_, reply)) = asked {
                let _cancelled = reply.send(signal);
            }
        }
        pending().await
    }

    /// `None` if no answer arrives in time.
    async fn ask(&self, live: &Live, request: Signal, limit: Duration) -> Option<Signal> {
        let (reply, answer) = oneshot::channel();
        let (kind, body) = request.encode();
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some((request, reply));
        let asking = async {
            live.send_control(kind, body).await.ok()?;
            answer.await.ok()
        };
        timeout(limit, asking).await.ok()?
    }
}

struct Initiator<'a> {
    party: Party<'a>,
    question: &'a Question,
    /// Number of the last request.
    asked: u32,
    /// The proposal of which the responder has to hear if this side gives it up, and why.
    proposed: Option<(u32, Reason)>,
    /// Network changes that have been taken into account.
    seen: Moves,
    /// Start of the current stay on the relay, or the last network change.
    settled: Option<Instant>,
    /// Wait after failures that did not take the permit.
    retry: Duration,
    retry_at: Option<Instant>,
    chance: Option<f64>,
    rounds: u8,
    /// The attempt has taken the permit, so the shared record tells when to try again.
    counted: bool,
    was_busy: bool,
}

/// What the initiator knows once the responder has answered the survey.
struct Terms {
    own: Survey,
    peer: Profile,
    /// May be out of date once this side has the permit.
    attested: SocketAddr,
}

impl<'a> Initiator<'a> {
    fn new(party: Party<'a>, question: &'a Question) -> Self {
        Self {
            party,
            question,
            asked: 0,
            proposed: None,
            seen: Moves::default(),
            settled: None,
            retry: Duration::ZERO,
            retry_at: None,
            chance: None,
            rounds: 0,
            counted: false,
            was_busy: false,
        }
    }

    async fn run(mut self) -> Result<(), NativeError> {
        let live = self.party.live;
        let mut moves = live.moves.subscribe();
        loop {
            self.wait(&mut moves).await;
            let before = live.traversal.send_replace(TraversalState::Working);
            let started = Instant::now();
            (self.chance, self.rounds, self.counted) = (None, 0, false);
            let own = self.seen.own;
            let ended = tokio::select! {
                biased;
                () = moved(&mut moves, own) => Err(Stop::Idle),
                ended = self.attempt() => ended,
            };
            if let Some((attempt, reason)) = self.proposed.take() {
                decline(live, attempt, reason).await;
            }
            match ended {
                Ok(()) => self.finish(TraversalOutcome::Direct, started),
                Err(Stop::Ended(outcome)) => self.finish(outcome, started),
                Err(Stop::Idle) => {
                    live.traversal.send_replace(before);
                }
                Err(Stop::Violation) => return Err(NativeError::Quarantine),
            }
        }
    }

    /// Returns when an attempt may start.
    async fn wait(&mut self, moves: &mut watch::Receiver<Moves>) {
        let Party {
            live,
            traversal,
            remote,
            ..
        } = self.party;
        loop {
            let changed = live.path_changed.notified();
            let direct = live.peer.borrow().route() == ConnectionPath::Direct;
            // A change during the last attempt takes effect now. The peer controls its own
            // changes, so they do not reset the limits on its use of the permit.
            let latest = *moves.borrow_and_update();
            if direct || latest != self.seen {
                self.seen = latest;
                self.settled = None;
                self.retry = Duration::ZERO;
                self.retry_at = None;
                live.traversal.send_replace(TraversalState::Working);
            }
            if direct {
                changed.await;
                continue;
            }
            let now = Instant::now();
            let due = self
                .settled
                .get_or_insert(now)
                .checked_add(SETTLE)
                .max(self.retry_at)
                .max(traversal.wait_for(remote, Role::Initiator));
            let stopped = matches!(*live.traversal.borrow(), TraversalState::Stopped(_));
            if !stopped && due.is_none_or(|due| due <= now) {
                return;
            }
            let ready = async {
                match due {
                    Some(due) if !stopped => sleep_until(due).await,
                    _ => pending().await,
                }
            };
            tokio::select! {
                () = changed => {}
                Ok(()) = moves.changed() => {}
                () = ready => {}
            }
        }
    }

    fn finish(&mut self, outcome: TraversalOutcome, started: Instant) {
        let live = self.party.live;
        let state = match outcome {
            TraversalOutcome::Direct => TraversalState::Working,
            TraversalOutcome::LowChance
            | TraversalOutcome::NothingToGuess
            | TraversalOutcome::PeerDisabled
            | TraversalOutcome::BudgetSpent => TraversalState::Stopped(outcome),
            TraversalOutcome::UnknownNat
            | TraversalOutcome::Unattested
            | TraversalOutcome::TimedOut
            | TraversalOutcome::Unavailable
            | TraversalOutcome::Busy => TraversalState::Waiting(outcome),
        };
        live.traversal.send_replace(state);
        let busy = outcome == TraversalOutcome::Busy;
        if !self.counted && !busy {
            self.retry = self.retry.saturating_mul(3).clamp(FIRST_RETRY, MAX_RETRY);
            self.retry_at = Instant::now().checked_add(self.retry);
        }
        if busy && self.was_busy {
            return;
        }
        self.was_busy = busy;
        let (rounds, chance) = (self.rounds, self.chance);
        live.report(|_| ObservabilityEventKind::TraversalFinished {
            outcome,
            chance_permille: chance.map(permille),
            rounds,
            elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
        });
    }

    fn next(&mut self) -> u32 {
        self.asked = self.asked.saturating_add(1);
        self.asked
    }

    /// Succeeds if a search has moved the session to a direct path.
    async fn attempt(&mut self) -> Result<(), Stop> {
        let live = self.party.live;
        let terms = unless_direct(live, self.meet()).await.ok_or(Stop::Idle)??;
        for round in 0..ROUNDS {
            let agreed = unless_direct(live, self.agree(&terms, round)).await;
            let prepared = agreed.ok_or(Stop::Idle)??;
            self.rounds = round.saturating_add(1);
            let aligned = prepared.plan.pairing == Pairing::Aligned;
            let ending = self.party.search(prepared).await;
            // After any other end, the responder would go on alone.
            if matches!(
                ending,
                Ok(Ending::Found | Ending::Nothing) | Err(NativeError::PunchTimeout)
            ) {
                self.proposed = None;
            }
            match ending {
                Ok(Ending::Found | Ending::Overtaken) => return Ok(()),
                Ok(Ending::Nothing) if aligned => {}
                Ok(Ending::Nothing) | Err(NativeError::PunchTimeout) => break,
                Err(_) => return Err(TraversalOutcome::Unavailable.into()),
            }
        }
        Err(TraversalOutcome::TimedOut.into())
    }

    /// Learns the peer's profile and address. Fails if a search is not worth its cost.
    async fn meet(&mut self) -> Result<Terms, Stop> {
        let party = self.party;
        let budget = party.budget().ok_or(TraversalOutcome::BudgetSpent)?;
        let attempt = self.next();
        let request = Signal::Survey { attempt };
        // Both sides may have to measure, so they do it at the same time.
        let measuring = async {
            let own = party.survey(None).await;
            let own = own.ok_or(TraversalOutcome::Unavailable)?;
            if own.profile.mapping == NatFinding::Unknown {
                return Err(TraversalOutcome::UnknownNat);
            }
            Ok(own)
        };
        let asking = async {
            let answer = self.question.ask(party.live, request, SURVEY_LIMIT).await;
            match answer {
                Some(Signal::Surveyed { profile, .. }) => Ok(profile),
                Some(Signal::Declined { reason, .. }) => Err(reason.into()),
                _ => Err(TraversalOutcome::TimedOut),
            }
        };
        // An answer never cancels the measurement, which would have to start again next time.
        let (own, peer) = tokio::join!(measuring, asking);
        if peer == Err(TraversalOutcome::Busy) {
            // Not an honest answer to a survey, but it must not lead to the next one at once.
            party.traversal.note_busy(party.remote);
        }
        let (peer, own) = (peer?, own?);
        let (attested, shared) = (party.attested().await, party.relay.external_address());
        let (Some(attested), Some(shared)) = (attested, shared) else {
            return Err(TraversalOutcome::Unavailable.into());
        };
        let (near, far) = (own.profile.at(shared), peer.at(attested));
        let (_, chance) = Layout::estimate(&near, &far, budget.get().into());
        self.chance = chance;
        worth(party.traversal, &near, &far, chance)?;
        Ok(Terms {
            own,
            peer,
            attested,
        })
    }

    /// Takes the permit and agrees with the responder on one search.
    async fn agree(&mut self, terms: &Terms, round: u8) -> Result<Prepared<'a>, Stop> {
        let Terms {
            own: Survey {
                profile: own,
                generation,
            },
            peer,
            attested,
        } = terms;
        let party = self.party;
        let Party {
            live,
            relay,
            traversal,
            remote,
        } = party;
        let first = round == 0;
        let permit = traversal.acquire().await;
        let permit = permit.map_err(|_| TraversalOutcome::Unavailable)?;
        // Other sessions with this peer may have waited for the permit as well, and the host
        // may have left the network that has been measured.
        if (first && traversal.wait_for(remote, Role::Initiator).is_some())
            || traversal.generation() != *generation
        {
            return Err(Stop::Idle);
        }
        let budget = party.budget().ok_or(TraversalOutcome::BudgetSpent)?;
        let shared = relay.external_address();
        let shared = shared.ok_or(TraversalOutcome::Unavailable)?;
        let (near, far) = (own.at(shared), peer.at(*attested));
        let (layout, _) = Layout::estimate(&near, &far, budget.get().into());
        let reserved = layout.pairs();
        let Some(reservation) = traversal.reserve(reserved, Role::Initiator) else {
            if first {
                traversal.note_busy(remote);
                return Err(TraversalOutcome::Busy.into());
            }
            return Err(TraversalOutcome::TimedOut.into());
        };
        self.counted = true;
        let attempt = permit.attempt(remote, *generation, !first);
        let pause = Pause::new(live);
        // Asks again, because the wait for the permit has no limit.
        let (attested, observed) = tokio::join!(party.attested(), party.observe(own));
        let (Some(attested), Some(observed)) = (attested, observed) else {
            return Err(TraversalOutcome::Unavailable.into());
        };
        if !party.may_search(observed, attested) {
            return Err(TraversalOutcome::Unattested.into());
        }

        let number = self.next();
        self.proposed = Some((number, Reason::Unavailable));
        let asked = Instant::now();
        let request = Signal::Launch {
            attempt: number,
            observed,
            profile: own.clone(),
            budget,
        };
        let answer = self.question.ask(live, request, LAUNCH_LIMIT).await;
        let (theirs, agreed) = match answer {
            Some(Signal::Start {
                observed,
                budget: agreed,
                ..
            }) if agreed <= budget => (observed, agreed),
            Some(Signal::Start { .. }) => return Err(Stop::Violation),
            Some(Signal::Declined { reason, .. }) => {
                self.proposed = None;
                if reason != Reason::Busy {
                    return Err(TraversalOutcome::from(reason).into());
                }
                if first && asked.elapsed() < PROMPT_ANSWER {
                    attempt.was_refused();
                    return Err(TraversalOutcome::Busy.into());
                }
                return Err(TraversalOutcome::TimedOut.into());
            }
            _ => return Err(TraversalOutcome::TimedOut.into()),
        };
        if theirs.ip() != attested.ip() {
            return Err(TraversalOutcome::Unattested.into());
        }
        let (near, far) = (own.at(observed), peer.at(theirs));
        let plan = TraversalPlan::new(&near, &far, agreed.get());
        let plan = plan.map_err(|_| TraversalOutcome::Unavailable)?;
        self.chance = plan.estimated_success;
        if let Err(outcome) = worth(traversal, &near, &far, plan.estimated_success) {
            self.proposed = Some((number, Reason::LowChance));
            return Err(outcome.into());
        }
        let sockets = traversal.bind(plan.sockets);
        let sockets = sockets.map_err(|_| TraversalOutcome::Unavailable)?;
        let paid = relay.gate.take_spare(plan.pairs().min(reserved));
        Ok(Prepared {
            number,
            plan,
            sockets,
            paid,
            reservation,
            pause,
            attempt,
        })
    }
}

fn permille(chance: f64) -> u16 {
    // The model keeps the chance between 0 and 1.
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "at most 1000 after the clamp"
    )]
    let permille = (chance.clamp(0.0, 1.0) * 1000.0).round() as u16;
    permille
}

/// Searches that the responder has accepted under one survey.
#[derive(Default)]
struct Accepted {
    survey: u32,
    aligned: bool,
    count: u8,
    last: Option<Instant>,
}

/// The profile that the responder has sent, with the number of the survey. Every search that
/// follows uses exactly this one, so that both sides plan alike.
type Snapshot = (u32, Survey);

struct Proposal {
    number: u32,
    theirs: ExternalPorts,
    budget: NonZeroU16,
}

/// What the responder is doing about a request.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Work {
    /// Sends the result of a survey.
    Answer,
    Launch,
    Refusal,
}

/// The newest request counts. It ends the work on an older one, but not a measurement, which
/// the peer could otherwise restart at will.
async fn respond(
    live: &Live,
    party: Option<Party<'_>>,
    inbox: &mut mpsc::Receiver<Signal>,
) -> Result<(), NativeError> {
    let accepted = Mutex::new(Accepted::default());
    let mut moves = live.moves.subscribe();
    let mut own = moves.borrow().own;
    let mut asked = 0;
    let mut advance = |attempt: u32| {
        let newer = attempt > asked;
        asked = attempt;
        if newer {
            Ok(())
        } else {
            Err(NativeError::Quarantine)
        }
    };
    let mut snapshot: Option<Snapshot> = None;
    let mut wanted: Option<u32> = None;
    let mut measuring: Option<Boxed<'_, Option<Survey>>> = None;
    let mut task: Option<(u32, Work, Boxed<'_, ()>)> = None;
    loop {
        tokio::select! {
            Some(signal) = inbox.recv() => match signal {
                Signal::Survey { attempt } => {
                    advance(attempt)?;
                    task = None;
                    if let Some(party) = party.filter(|party| party.budget().is_some()) {
                        wanted = Some(attempt);
                        measuring.get_or_insert_with(|| Box::pin(party.survey(Some(party.remote))));
                    } else {
                        let refusal = decline(live, attempt, Reason::Disabled);
                        task = Some((attempt, Work::Refusal, Box::pin(refusal)));
                    }
                }
                Signal::Launch { attempt, observed, profile, budget } => {
                    advance(attempt)?;
                    wanted = None;
                    let proposal = Proposal {
                        number: attempt,
                        theirs: profile.at(observed),
                        budget,
                    };
                    // Drops the old one, which may hold the permit, before the new one starts.
                    task = Some(if let Some(party) = party {
                        let launching = launch(party, &accepted, snapshot.clone(), proposal);
                        (attempt, Work::Launch, Box::pin(launching))
                    } else {
                        let refusal = decline(live, attempt, Reason::Disabled);
                        (attempt, Work::Refusal, Box::pin(refusal))
                    });
                }
                Signal::Declined { attempt, .. } => {
                    task.take_if(|(number, ..)| *number == attempt);
                }
                Signal::Surveyed { .. } | Signal::Start { .. } => {
                    return Err(NativeError::Quarantine);
                }
            },
            survey = async {
                match &mut measuring {
                    Some(measuring) => measuring.await,
                    None => pending().await,
                }
            } => {
                measuring = None;
                if let Some(attempt) = wanted.take() {
                    snapshot = survey.map(|survey| (attempt, survey));
                    task = Some(if let Some((_, survey)) = &snapshot {
                        let profile = survey.profile.clone();
                        (attempt, Work::Answer, Box::pin(async move {
                            let answer = Signal::Surveyed { attempt, profile };
                            let _closed = send(live, &answer).await;
                        }))
                    } else {
                        let refusal = decline(live, attempt, Reason::Unavailable);
                        (attempt, Work::Refusal, Box::pin(refusal))
                    });
                }
            }
            () = async {
                match &mut task {
                    Some((.., task)) => task.await,
                    None => pending().await,
                }
            } => task = None,
            () = moved(&mut moves, own) => {
                own = moves.borrow().own;
                snapshot = None;
                // The peer still waits for an answer.
                match task.take() {
                    Some((attempt, Work::Answer, _)) => wanted = Some(attempt),
                    Some((attempt, Work::Launch, _)) => {
                        let refusal = decline(live, attempt, Reason::Unavailable);
                        task = Some((attempt, Work::Refusal, Box::pin(refusal)));
                    }
                    other => task = other,
                }
                measuring = match (wanted, party) {
                    // It is not the peer that causes this measurement.
                    (Some(_), Some(party)) => Some(Box::pin(party.survey(None))),
                    _ => None,
                };
            }
        }
    }
}

/// Carries out or declines one proposal.
async fn launch(
    party: Party<'_>,
    accepted: &Mutex<Accepted>,
    snapshot: Option<Snapshot>,
    proposal: Proposal,
) {
    let live = party.live;
    let number = proposal.number;
    let accepting = accept(party, accepted, snapshot, proposal);
    match unless_direct(live, accepting).await {
        Some(Ok(prepared)) => {
            // The initiator starts once it has the answer.
            let round_trip = live.connection.rtt(PathId::ZERO).unwrap_or_default();
            sleep((round_trip / 2).min(MAX_LEAD)).await;
            // The initiator learns the result from its own search.
            let _ended = party.search(prepared).await;
        }
        Some(Err(reason)) => decline(live, number, reason).await,
        None => decline(live, number, Reason::Unavailable).await,
    }
}

async fn accept<'a>(
    party: Party<'a>,
    accepted: &Mutex<Accepted>,
    snapshot: Option<Snapshot>,
    proposal: Proposal,
) -> Result<Prepared<'a>, Reason> {
    let Party {
        live,
        relay,
        traversal,
        remote,
    } = party;
    let Proposal {
        number,
        theirs,
        budget,
    } = proposal;
    let budget = party.budget().ok_or(Reason::Disabled)?.min(budget);
    let current = |(_, survey): &Snapshot| survey.generation == traversal.generation();
    let (survey, own) = snapshot.filter(current).ok_or(Reason::Unavailable)?;
    let Survey {
        profile: own,
        generation,
    } = own;
    let shared = relay.external_address().ok_or(Reason::Unavailable)?;
    let near = own.at(shared);
    let (layout, chance) = Layout::estimate(&near, &theirs, budget.get().into());
    worth(traversal, &near, &theirs, chance).map_err(|outcome| match outcome {
        TraversalOutcome::UnknownNat => Reason::UnknownNat,
        _ => Reason::LowChance,
    })?;

    let repeat = {
        let last = accepted.lock().unwrap_or_else(PoisonError::into_inner);
        let recent = last.last.is_some_and(|last| last.elapsed() < ROUND_LIMIT);
        last.survey == survey && last.aligned && last.count < ROUNDS && recent
    };
    let has_to_wait = || !repeat && traversal.wait_for(remote, Role::Responder).is_some();
    if has_to_wait() {
        return Err(Reason::Busy);
    }
    let permit = traversal.try_acquire().ok_or(Reason::Busy)?;
    if has_to_wait() {
        return Err(Reason::Busy);
    }
    let reservation = traversal.reserve(layout.pairs(), Role::Responder);
    let reservation = reservation.ok_or(Reason::Busy)?;
    {
        let mut last = accepted.lock().unwrap_or_else(PoisonError::into_inner);
        *last = Accepted {
            survey,
            aligned: layout.pairing == Pairing::Aligned,
            count: if repeat {
                last.count.saturating_add(1)
            } else {
                1
            },
            last: Some(Instant::now()),
        };
    }
    let attempt = permit.attempt(remote, generation, repeat);
    // A failure here must neither cost budget nor leave the initiator searching alone. The plan
    // will have the same number: only the profiles and the budget decide it.
    let sockets = traversal.bind(layout.sockets);
    let sockets = sockets.map_err(|_| Reason::Unavailable)?;
    // Before anything that reaches the relay or the RV, so that requests cannot do so for free.
    let paid = relay.gate.take_spare(layout.pairs());
    let pause = Pause::new(live);
    let answering = async {
        let (attested, observed) = tokio::join!(party.attested(), party.observe(&own));
        let (Some(attested), Some(observed)) = (attested, observed) else {
            return Err(Reason::Unavailable);
        };
        if theirs.observed.ip() != attested.ip() || !party.may_search(observed, attested) {
            return Err(Reason::Unattested);
        }
        let plan = TraversalPlan::new(&own.at(observed), &theirs, budget.get());
        let plan = plan.map_err(|_| Reason::Unavailable)?;
        let start = Signal::Start {
            attempt: number,
            observed,
            budget,
        };
        let sent = send(live, &start).await;
        sent.map(|()| plan).map_err(|_| Reason::Unavailable)
    };
    let answered = timeout(ACCEPT_LIMIT, answering).await;
    let plan = answered.map_err(|_| Reason::Unavailable)??;
    Ok(Prepared {
        number,
        plan,
        sockets,
        paid,
        reservation,
        pause,
        attempt,
    })
}

#[cfg(test)]
mod tests;
