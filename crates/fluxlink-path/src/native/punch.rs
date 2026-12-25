//! Bidirectional NAT opening on the same UDP socket that will carry the session.

use std::cmp::Reverse;
use std::collections::{HashMap, VecDeque};
use std::future::poll_fn;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::Poll;
use std::time::Duration;

use fluxlink_proto::control::ObservabilityEventKind;
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket, TicketId};
use fluxlink_sock::MappedAddr;
use noq::udp::Transmit;
use noq::{Connection, Endpoint, Incoming, UdpSender};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::socket::ProbePort;
use super::{
    Admission, Dialed, NativeEndpoint, NativeError, NativeSession, bounded, quarantine_transport,
    unix_time,
};
use crate::events::EventKeys;
use crate::rendezvous::{SourceSlot, Sources, source_network};
use crate::{PathError, PeerPair, ProtocolVersion, SessionAuthorization, rpk_sni_for_peer};

const MAX_INPUT: usize = crate::nat64::MAX_CANDIDATES;
const MAX_PARALLEL: usize = 8;
const MAX_TICKETS: usize = 1024;
// Ledger entries last until their ticket expires, even for cancelled races.
const PEER_TICKETS: usize = MAX_TICKETS / 4;
// Handshake slots that one race may hold, over all of its addresses. An initiator dials
// at most MAX_PARALLEL candidates; the rest covers attempts that lost their packets.
const RACE_SHARE: usize = 2 * MAX_PARALLEL;
// The same for all races with one peer, which may hold several tickets.
const PEER_SHARE: usize = MAX_INPUT / 2;
// Below this total, a network without a pending handshake gets a slot beyond those shares:
// a race may list the address of a peer that it does not concern.
const SPARE_LIMIT: usize = MAX_INPUT / 4 * 3;
// Attempts of one source network that accept() calls work on at a time. A peer needs no
// ticket to hold such a call until its time runs out.
const ACCEPT_SHARE: usize = 4;
const RACE_LIMIT: Duration = Duration::from_secs(8);
// During a race, give accept() and late registration half the initial QUIC PTO (~1 s).
// noq buffers retransmissions by Initial DCID even if the source port changes.
// Release unclaimed DCIDs before that first retransmission can arrive.
const ACCEPT_GRACE: Duration = Duration::from_millis(500);
// Private RFC 9443 range. A one-way marker: no identity, token, address or request
// for a response. Receipt is never evidence of reachability or authentication.
const OPEN_MAPPING: &[u8] = &[0x0e];

pub(super) type Sender = Pin<Box<dyn UdpSender>>;
pub(super) type Raced<T> = (CandidateKind, T);

struct RaceRoute {
    id: u64,
    remote: PeerId,
    signature: [u8; 64],
    candidate: CandidateKind,
    sender: mpsc::Sender<Raced<Admission>>,
}

struct Queued {
    request: Incoming,
    expires: Instant,
}

#[derive(Default)]
struct Queues {
    races: HashMap<SocketAddr, Vec<RaceRoute>>,
    accepts: VecDeque<Queued>,
    /// Admissions from an address of a race, by a peer that the race does not concern.
    strays: VecDeque<Admission>,
    /// Admissions by a peer of a race, with a ticket that no race runs for, and their
    /// source, oldest first. Each side learns of a ticket on its own, so the dial can
    /// come first.
    early: VecDeque<(SocketAddr, Admission)>,
    closed: bool,
}

/// What `accept()` continues with.
pub(super) enum Inbound {
    /// On a direct path with the share of its source network, to hold until the attempt ends.
    Request(Incoming, Option<SourceSlot>),
    /// Ends at once without a valid ticket, so it needs no share.
    Admission(Admission),
}

/// A ticket's use of its punch budget.
struct Spent {
    remote: PeerId,
    expires: i64,
    count: u16,
}

#[derive(Default)]
struct Routes {
    queues: StdMutex<Queues>,
    available: Notify,
    registered: Notify,
    next_race: AtomicU64,
}

/// One direct endpoint's inbound ownership. A single dispatcher task drains the QUIC
/// endpoint's incoming queue and routes each attempt by canonical source address to a
/// registered race; everything else waits in the accept queue. A race's addresses are only
/// its peer's claim, so an attempt that authenticates another peer goes to `accept()` too.
pub(super) struct State {
    pub(super) port: ProbePort,
    used: StdMutex<HashMap<TicketId, Spent>>,
    accepting: Arc<Sources>,
    routes: Arc<Routes>,
    dispatcher: JoinHandle<()>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.dispatcher.abort();
    }
}

impl State {
    pub(super) fn new(port: ProbePort, endpoint: &Endpoint, auth_timeout: Duration) -> Self {
        let routes = Arc::new(Routes::default());
        let dispatcher_routes = Arc::clone(&routes);
        let dispatcher_endpoint = Endpoint::clone(endpoint);
        let dispatcher = tokio::spawn(async move {
            dispatch_loop(dispatcher_endpoint, dispatcher_routes, auth_timeout).await;
        });
        Self {
            port,
            used: StdMutex::default(),
            accepting: Arc::default(),
            routes,
            dispatcher,
        }
    }

    /// Returns one attempt, for a dial to a destination that is already paid for.
    pub(super) fn refund(&self, ticket: &SignedTicket) {
        if let Ok(mut used) = self.used.lock()
            && let Some(spent) = used.get_mut(&ticket.payload.ticket_id)
        {
            spent.count = spent.count.saturating_sub(1);
        }
    }

    pub(super) async fn next_accept(&self) -> Option<Inbound> {
        loop {
            let available = self.routes.available.notified();
            {
                let mut queues = self.routes.queues.lock().ok()?;
                let Queues {
                    races,
                    accepts,
                    strays,
                    closed,
                    ..
                } = &mut *queues;
                if *closed {
                    return None;
                }
                let now = Instant::now();
                if let Some(stray) = strays.pop_front() {
                    drop(queues);
                    if stray.deadline > now {
                        return Some(Inbound::Admission(stray));
                    }
                    super::close_denied(&stray.connection, &NativeError::AuthorizationTimeout);
                    continue;
                }
                if let Some(index) = accepts.iter().position(|entry| {
                    races.is_empty()
                        || (entry.expires > now
                            && !races.contains_key(&canonical(entry.request.remote_address())))
                }) {
                    let request = accepts.remove(index)?.request;
                    drop(queues);
                    if !request.remote_address_validated() {
                        // A forged source would hold the caller for the whole handshake limit.
                        // During a race the source may also be a race peer's rewritten port:
                        // accepting would bind its DCID here and capture the retransmission
                        // from the registered address. Retry keeps no state until this source
                        // proves reachable.
                        let _retry = request.retry();
                        continue;
                    }
                    let ip = request.remote_address().ip();
                    let share = SourceSlot::acquire(&self.accepting, ip, ACCEPT_SHARE);
                    if share.is_some() {
                        return Some(Inbound::Request(request, share));
                    }
                    // An honest peer behind the same address repeats its Initial, and by then
                    // there may be room.
                    request.ignore();
                    continue;
                }
            }
            available.await;
        }
    }

    fn register(
        &self,
        selected: &[Ranked],
        remote: PeerId,
        ticket: &SignedTicket,
    ) -> (Registration, mpsc::Receiver<Raced<Admission>>) {
        let id = self.routes.next_race.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(MAX_PARALLEL);
        // Held dials of this ticket that this race does not take.
        let mut refused = Vec::new();
        // Without a dispatcher, drop the sender so that the race ends at once.
        if let Ok(mut queues) = self.routes.queues.lock()
            && !queues.closed
        {
            // Before the first race, ordinary accepts have no deadline. Start a
            // fresh grace period for any Initial that arrived before registration.
            if queues.races.is_empty()
                && !selected.is_empty()
                && let Some(expires) = Instant::now().checked_add(ACCEPT_GRACE)
            {
                for entry in &mut queues.accepts {
                    entry.expires = expires;
                }
            }
            for entry in selected {
                queues.races.entry(entry.addr).or_default().push(RaceRoute {
                    id,
                    remote,
                    signature: ticket.signature,
                    candidate: entry.kind,
                    sender: mpsc::Sender::clone(&tx),
                });
            }
            for (address, admission) in std::mem::take(&mut queues.early) {
                // A race without an address has no route, so its ticket stays unclaimed.
                if selected.is_empty() || admission.ticket.signature != ticket.signature {
                    queues.early.push_back((address, admission));
                } else if admission.remote == remote
                    && let Some(entry) = selected.iter().find(|entry| entry.addr == address)
                {
                    // The channel has room for all that one peer may have waiting.
                    let _sent = tx.try_send((entry.kind, admission));
                } else {
                    refused.push(admission);
                }
            }
        }
        for admission in refused {
            super::close_denied(&admission.connection, &NativeError::Quarantine);
        }
        self.routes.registered.notify_one();
        (
            Registration {
                routes: Arc::clone(&self.routes),
                id,
                addresses: selected.iter().map(|entry| entry.addr).collect(),
            },
            rx,
        )
    }

    // Reserve before sending, not after success. Cancellation and concurrent calls
    // must not replenish the same signed ticket on this endpoint.
    pub(super) fn reserve(
        &self,
        ticket: &SignedTicket,
        remote: PeerId,
        requested: usize,
    ) -> Result<usize, NativeError> {
        let p = &ticket.payload;
        let full = |used: &HashMap<TicketId, Spent>| {
            used.len() >= MAX_TICKETS
                || used.values().filter(|spent| spent.remote == remote).count() >= PEER_TICKETS
        };
        let mut used = self.used.lock().map_err(|_| NativeError::PunchLedgerFull)?;
        if !used.contains_key(&p.ticket_id) && full(&used) {
            let now = unix_time()?;
            used.retain(|_, spent| spent.expires > now);
            if full(&used) {
                return Err(NativeError::PunchLedgerFull);
            }
        }
        let Spent { expires, count, .. } = used.entry(p.ticket_id).or_insert(Spent {
            remote,
            expires: p.expires_at,
            count: 0,
        });
        let available = p.punch_budget.saturating_sub(*count);
        if available == 0 {
            return Err(NativeError::PunchBudget);
        }
        let n =
            available.min(u16::try_from(requested).map_err(|_| NativeError::TooManyCandidates)?);
        *count = count.saturating_add(n);
        *expires = (*expires).max(p.expires_at);
        Ok(usize::from(n))
    }
}

struct Registration {
    routes: Arc<Routes>,
    id: u64,
    addresses: Vec<SocketAddr>,
}

impl Drop for Registration {
    fn drop(&mut self) {
        if let Ok(mut queues) = self.routes.queues.lock() {
            let races = &mut queues.races;
            for address in &self.addresses {
                let empty = if let Some(list) = races.get_mut(address) {
                    list.retain(|route| route.id != self.id);
                    list.is_empty()
                } else {
                    false
                };
                if empty {
                    races.remove(address);
                }
            }
            if !queues.accepts.is_empty() {
                // A request reserved for this race may now be available to accept().
                drop(queues);
                self.routes.available.notify_waiters();
                self.routes.registered.notify_one();
            }
        }
    }
}

// Only the dispatcher appends, so deadlines are ordered even when a consumer
// takes an entry from the middle. Remove under the same lock as next_accept(),
// then release noq's DCID without holding the queue lock.
fn expire_accepts(routes: &Routes) -> Option<Instant> {
    loop {
        let mut queues = routes.queues.lock().ok()?;
        if queues.races.is_empty() {
            return None;
        }
        let index = queues.accepts.iter().position(|entry| {
            !queues
                .races
                .contains_key(&canonical(entry.request.remote_address()))
        })?;
        let expires = queues.accepts.get(index)?.expires;
        if expires > Instant::now() {
            return Some(expires);
        }
        let entry = queues.accepts.remove(index)?;
        drop(queues);
        entry.request.ignore();
    }
}

// Without an accept() call or a race nothing else would close these connections.
fn expire_admissions(routes: &Routes) -> Option<Instant> {
    loop {
        let mut queues = routes.queues.lock().ok()?;
        let now = Instant::now();
        let Queues { strays, early, .. } = &mut *queues;
        let expired = if let Some(index) = strays.iter().position(|stray| stray.deadline <= now) {
            strays.remove(index)?
        } else if let Some(index) = early.iter().position(|(_, held)| held.deadline <= now) {
            early.remove(index)?.1
        } else {
            let early = early.iter().map(|(_, held)| held.deadline);
            return strays.iter().map(|stray| stray.deadline).chain(early).min();
        };
        drop(queues);
        super::close_denied(&expired.connection, &NativeError::AuthorizationTimeout);
    }
}

async fn dispatch_loop(endpoint: Endpoint, routes: Arc<Routes>, auth_timeout: Duration) {
    let mut pending = Vec::new();
    // Owner of each pending handshake, in no particular order.
    let mut charged: Vec<Owner> = Vec::new();
    loop {
        let expiry = [expire_accepts(&routes), expire_admissions(&routes)]
            .into_iter()
            .flatten()
            .min();
        let incoming = tokio::select! {
            () = async {
                match expiry {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => continue,
            (address, owner, result) = next_attempt(&mut pending), if !pending.is_empty() => {
                if let Some(index) = charged.iter().position(|entry| *entry == owner) {
                    charged.swap_remove(index);
                }
                if let Ok(admission) = result {
                    deliver(&routes, address, owner, admission);
                }
                continue;
            }
            () = routes.registered.notified() => {
                // A dial can reach the socket before its responder starts punching.
                let Some(request) = queued_race(&routes) else {continue};
                routes.registered.notify_one();
                request
            }
            request = endpoint.accept() => {
                let Some(request) = request else {break};
                if let Ok(mut queues) = routes.queues.lock()
                    && !queues.races.contains_key(&canonical(request.remote_address()))
                {
                    if queues.accepts.len() < MAX_INPUT
                        && let Some(expires) = Instant::now().checked_add(ACCEPT_GRACE)
                    {
                        queues.accepts.push_back(Queued { request, expires });
                        drop(queues);
                        routes.available.notify_waiters();
                    } else {
                        drop(queues);
                        request.ignore();
                    }
                    continue;
                }
                request
            }
        };
        let address = canonical(incoming.remote_address());
        if !incoming.remote_address_validated() {
            let _retry = incoming.retry();
        } else if pending.len() < MAX_INPUT
            && let Some(owner) = charge(&routes, address, &charged)
        {
            charged.push(owner);
            pending.push(Box::pin(async move {
                let result = Admission::read(incoming, auth_timeout).await;
                (address, owner, result)
            }));
        } else {
            incoming.ignore();
        }
    }
    if let Ok(mut queues) = routes.queues.lock() {
        queues.closed = true;
        // Dropping the senders wakes every responder race.
        queues.races.clear();
        routes.available.notify_waiters();
    }
}

/// The race, and its peer, that a pending handshake is charged to, and its source network.
type Owner = (u64, PeerId, IpAddr);

// A peer that stalls its handshakes must not use up the slots of other races, whatever
// number of addresses it advertises. The ticket is still unknown here, so an attempt from
// an address of several races is charged to the one with the fewest pending attempts. It
// stays charged to that race until it completes, even if the race ends first.
fn charge(routes: &Routes, address: SocketAddr, charged: &[Owner]) -> Option<Owner> {
    let network = source_network(address.ip());
    let spare = charged.len() < SPARE_LIMIT && charged.iter().all(|(.., held)| *held != network);
    let queues = routes.queues.lock().ok()?;
    queues
        .races
        .get(&address)?
        .iter()
        .filter_map(|route| {
            let race = charged.iter().filter(|(id, ..)| *id == route.id).count();
            let peer = charged.iter().filter(|(_, peer, _)| *peer == route.remote);
            let full = race >= RACE_SHARE || peer.count() >= PEER_SHARE;
            (!full || spare).then_some(((full, race), (route.id, route.remote, network)))
        })
        .min_by_key(|(order, _)| *order)
        .map(|(_, owner)| owner)
}

fn queued_race(routes: &Routes) -> Option<Incoming> {
    let mut queues = routes.queues.lock().ok()?;
    let index = queues.accepts.iter().position(|entry| {
        queues
            .races
            .contains_key(&canonical(entry.request.remote_address()))
    })?;
    queues.accepts.remove(index).map(|entry| entry.request)
}

fn deliver(routes: &Routes, address: SocketAddr, owner: Owner, mut admission: Admission) {
    if let Ok(mut queues) = routes.queues.lock() {
        // The race may have ended since. Its peer is still not one for accept().
        let mut raced = owner.1 == admission.remote;
        for route in queues.races.get(&address).into_iter().flatten() {
            if route.remote != admission.remote {
                continue;
            }
            raced = true;
            if route.signature != admission.ticket.signature {
                continue;
            }
            admission = match route.sender.try_send((route.candidate, admission)) {
                Ok(()) => return,
                Err(TrySendError::Full((_, request)) | TrySendError::Closed((_, request))) => {
                    request
                }
            };
        }
        if !raced {
            let strays = &mut queues.strays;
            let held = strays
                .iter()
                .filter(|stray| stray.remote == admission.remote);
            if strays.len() < MAX_INPUT && held.count() < MAX_PARALLEL {
                strays.push_back(admission);
                drop(queues);
                routes.available.notify_waiters();
                return;
            }
        } else if !queues
            .races
            .values()
            .flatten()
            .any(|route| route.signature == admission.ticket.signature)
        {
            // Another ticket for the same peer. Its race may be about to start here. A
            // race that already runs has registered, so it would never take the dial.
            let early = &mut queues.early;
            early.retain(|(_, held)| held.connection.close_reason().is_none());
            let remote = admission.remote;
            let of_peer = |(_, held): &(SocketAddr, Admission)| held.remote == remote;
            // At its limit, a peer gives up its own oldest place: late dials of an ended
            // race must not keep out the dial for its next ticket.
            if early.iter().filter(|entry| of_peer(entry)).count() >= MAX_PARALLEL
                && let Some((_, oldest)) = early
                    .iter()
                    .position(of_peer)
                    .and_then(|index| early.remove(index))
            {
                early.push_back((address, admission));
                admission = oldest;
            } else if early.len() < MAX_INPUT {
                early.push_back((address, admission));
                return;
            }
        }
    }
    super::close_denied(&admission.connection, &NativeError::Quarantine);
}

pub(crate) fn canonical(mut addr: SocketAddr) -> SocketAddr {
    addr.set_ip(addr.ip().to_canonical());
    if let SocketAddr::V6(v6) = &mut addr {
        v6.set_flowinfo(0);
        v6.set_scope_id(0);
    }
    addr
}

fn eligible(local: SocketAddr, ipv6_only: bool, target: SocketAddr, candidate: &Candidate) -> bool {
    candidate
        .local_source_v6
        .is_none_or(|ip| !ip.is_unspecified() && target.is_ipv6())
        && reachable(local, ipv6_only, target)
}

/// Whether a socket bound to `local` may send to the canonical address `target` at all.
pub(crate) fn reachable(local: SocketAddr, ipv6_only: bool, target: SocketAddr) -> bool {
    if target.port() == 0
        || target == local
        || MappedAddr::is_in_mapped_prefix(target)
        || target.ip().is_unspecified()
        || target.ip().is_multicast()
        || (target.ip().is_loopback() && !local.ip().is_loopback())
    {
        return false;
    }
    match target.ip() {
        IpAddr::V4(ip) => {
            !ip.is_broadcast()
                && !ip.is_link_local()
                && (local.is_ipv4() || (local.ip().is_unspecified() && !ipv6_only))
        }
        IpAddr::V6(ip) => local.is_ipv6() && !ip.is_unicast_link_local(),
    }
}

#[derive(Clone, Copy)]
struct Ranked {
    addr: SocketAddr,
    kind: CandidateKind,
}

fn rank(
    local: SocketAddr,
    ipv6_only: bool,
    candidates: &[Candidate],
) -> Result<Vec<Ranked>, NativeError> {
    if candidates.len() > MAX_INPUT {
        return Err(NativeError::TooManyCandidates);
    }
    let mut ranked = Vec::with_capacity(candidates.len());
    for (index, candidate) in candidates.iter().enumerate() {
        let addr = canonical(candidate.addr);
        if eligible(local, ipv6_only, addr, candidate) {
            ranked.push((
                Reverse((candidate.priority, candidate.verified_reachable)),
                index,
                Ranked {
                    addr,
                    kind: candidate.kind,
                },
            ));
        }
    }
    ranked.sort_unstable_by_key(|(rank, index, _)| (*rank, *index));
    let mut distinct: Vec<Ranked> = Vec::with_capacity(ranked.len());
    for (_, _, entry) in ranked {
        if !distinct.iter().any(|existing| existing.addr == entry.addr) {
            distinct.push(entry);
        }
    }
    // Keep one address per candidate kind ahead of budget truncation so a
    // rendezvous-observed or static address is not squeezed out by host candidates.
    let mut ordered = Vec::with_capacity(distinct.len());
    let mut kinds = Vec::new();
    let mut deferred = Vec::new();
    for entry in distinct {
        if kinds.contains(&entry.kind) {
            deferred.push(entry);
        } else {
            kinds.push(entry.kind);
            ordered.push(entry);
        }
    }
    ordered.extend(deferred);
    Ok(ordered)
}

const fn strategy(candidate: CandidateKind) -> &'static str {
    match candidate {
        CandidateKind::Host => "host",
        CandidateKind::ServerReflexive => "server-reflexive",
        CandidateKind::PortMapped => "port-mapped",
        CandidateKind::Nat64Synthesized => "nat64",
        CandidateKind::StaticEndpoint => "static",
    }
}

/// Sends one datagram from the endpoint's own port. `ipv6` tells the socket's family.
pub(super) async fn send_raw(
    sender: &mut Sender,
    ipv6: bool,
    to: SocketAddr,
    contents: &[u8],
) -> std::io::Result<()> {
    // Match noq's IPv4 mapping on dual-stack endpoints.
    let destination = match to {
        SocketAddr::V4(v4) if ipv6 => SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port()),
        _ => to,
    };
    let tx = Transmit {
        destination,
        contents,
        ecn: None,
        segment_size: None,
        src_ip: None,
    };
    poll_fn(|cx| sender.as_mut().poll_send(&tx, cx)).await
}

// The set is tiny and bounded. Poll in priority order, stop immediately at the
// first completion, and drop remaining handshakes synchronously on cancellation.
async fn next_attempt<F: Future>(pending: &mut Vec<Pin<Box<F>>>) -> F::Output {
    poll_fn(|cx| {
        let mut done = None;
        pending.retain_mut(|attempt| {
            if done.is_none()
                && let Poll::Ready(result) = attempt.as_mut().poll(cx)
            {
                done = Some(result);
                return false;
            }
            true
        });
        done.map_or(Poll::Pending, Poll::Ready)
    })
    .await
}

impl NativeEndpoint {
    /// Race authenticated direct paths to one peer. Both peers call this with the same
    /// signed ticket, on the *same endpoint* used to gather their advertised candidates.
    /// Supply only addresses the trusted rendezvous has authorized for this peer and
    /// network generation. No addresses or ports are inferred. An IPv6 source lock
    /// describes the advertising endpoint's own socket binding and does not filter
    /// which local socket the remote may use.
    ///
    /// Each endpoint debits one signed punch attempt per selected destination (at
    /// most eight per call, from at most 64 input entries). QUIC recovery stays on
    /// those destinations. Repeated calls share the endpoint's ticket ledger. The
    /// host must not reset the budget by reusing the ticket on a fresh endpoint.
    /// A direct accept loop may run concurrently; inbound attempts from the selected
    /// addresses belong to the race and other attempts wait briefly for `accept()`
    /// while a race is active. Without races the ordinary accept queue has no deadline.
    pub async fn punch(
        &self,
        remote: PeerId,
        ticket: SignedTicket,
        candidates: &[Candidate],
    ) -> Result<NativeSession, NativeError> {
        let started = Instant::now();
        let deadline = started.checked_add(RACE_LIMIT).ok_or(NativeError::Clock)?;
        let state = self.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let peers = self.punch_peers(remote, &ticket);
        let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
        let auth = self
            .guards
            .authorize_session(self.route, ticket, peers, version)?;
        let keys = EventKeys::from(auth.payload());
        let (candidate, session) = self
            .race(state, auth, candidates, deadline)
            .await
            .inspect_err(|error| self.guards.rejected(keys, error))?;
        self.guards
            .emit(keys, || ObservabilityEventKind::PathSelected {
                strategy: strategy(candidate).to_owned(),
                elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            });
        Ok(session)
    }

    /// Roles in a race, in which both sides start alike. The ticket decides who dials.
    pub(super) fn punch_peers(&self, remote: PeerId, ticket: &SignedTicket) -> PeerPair {
        let local = self.identity.peer_id();
        let (initiator, responder) = if local == ticket.payload.initiator_pk {
            (local, remote)
        } else {
            (remote, local)
        };
        PeerPair {
            initiator,
            responder,
            remote,
        }
    }

    pub(super) async fn race(
        &self,
        state: &State,
        auth: SessionAuthorization,
        candidates: &[Candidate],
        deadline: Instant,
    ) -> Result<Raced<NativeSession>, NativeError> {
        let PeerPair {
            initiator, remote, ..
        } = auth.peers();
        if auth.payload().punch_budget == 0 {
            return Err(NativeError::PunchBudget);
        }
        let local_addr = canonical(self.local_addr()?);
        let mut selected = rank(local_addr, self.ipv6_only, candidates)?;
        selected.truncate(MAX_PARALLEL);
        if initiator != remote {
            // Each dial watches the authorization itself, to close with its denial code.
            let dialing = self.dial_candidates(state, remote, &auth, &mut selected);
            let (candidate, dialed) = bounded(deadline, NativeError::PunchTimeout, dialing).await?;
            return Ok((candidate, self.finish_dial(dialed, auth)?));
        }
        let expected = self.reserve_attempts(state, &auth, &mut selected)?;
        let (registration, mut incoming) = state.register(&selected, remote, expected);
        let mut admitting = Vec::new();
        let listening = async {
            self.open_mappings(state, &auth, &mut selected).await?;
            self.listen_candidates(
                state,
                &auth,
                expected,
                &mut selected,
                &mut incoming,
                &mut admitting,
            )
            .await
        };
        let result = bounded(
            deadline,
            NativeError::PunchTimeout,
            self.guards
                .while_authorized(self.route, Some(&auth), listening),
        )
        .await;
        drop(registration);
        // The denial has already dropped the admissions, which would close with code 0.
        if let Err(error @ NativeError::Path(PathError::AuthorizationDenied { .. })) = &result {
            for connection in &admitting {
                super::close_denied(connection, error);
            }
            // Admissions delivered after the last receive. Only the verified ticket learns why.
            incoming.close();
            while let Ok((_, admission)) = incoming.try_recv() {
                let error = if &admission.ticket == expected {
                    error
                } else {
                    &NativeError::Quarantine
                };
                super::close_denied(&admission.connection, error);
            }
        }
        result
    }

    // Debits the signed budget and reports the destinations it paid for.
    fn reserve_attempts<'a>(
        &self,
        state: &State,
        auth: &'a SessionAuthorization,
        selected: &mut Vec<Ranked>,
    ) -> Result<&'a SignedTicket, NativeError> {
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        selected.truncate(state.reserve(ticket, auth.peers().remote, selected.len())?);
        for entry in selected.iter() {
            self.guards.emit(EventKeys::from(&ticket.payload), || {
                ObservabilityEventKind::PunchAttempted {
                    candidate: entry.kind,
                }
            });
        }
        Ok(ticket)
    }

    async fn dial_candidates(
        &self,
        state: &State,
        remote: PeerId,
        auth: &SessionAuthorization,
        selected: &mut Vec<Ranked>,
    ) -> Result<Raced<Dialed>, NativeError> {
        let encoded = self.encode_ticket(auth)?;
        let sni = rpk_sni_for_peer(remote)?;
        let tls = self.identity.client_config(
            remote,
            quarantine_transport(self.route, false, &self.config.congestion)?,
        )?;
        self.reserve_attempts(state, auth, selected)?;
        let mut pending = Vec::with_capacity(selected.len());
        let mut failure = NativeError::NoCandidates;
        // noq consumes the configuration. Only extra attempts need another set
        // of shared TLS and encoded-ticket handles; the last takes ownership.
        let handles = std::iter::repeat_n((tls, encoded), selected.len());
        for (&Ranked { addr, kind }, (tls, encoded)) in selected.iter().zip(handles) {
            self.guards.require_udp()?;
            auth.check(unix_time()?, self.guards.policy.as_ref())?;
            match self.endpoint.connect_with(tls, addr, &sni.to_str()) {
                Ok(connecting) => pending.push(Box::pin(async move {
                    let dialed = self.dial(connecting, remote, auth, encoded).await?;
                    Ok((kind, dialed))
                })),
                Err(error) => failure = error.into(),
            }
        }
        while !pending.is_empty() {
            match next_attempt(&mut pending).await {
                Ok(dialed) => return Ok(dialed),
                Err(error) => failure = error,
            }
        }
        Err(failure)
    }

    async fn open_mappings(
        &self,
        state: &State,
        auth: &SessionAuthorization,
        selected: &mut Vec<Ranked>,
    ) -> Result<(), NativeError> {
        // The socket family decides, not the canonical address: a socket bound to an
        // IPv4-mapped address still takes IPv6 destinations.
        let ipv6 = self.local_addr()?.is_ipv6();
        let mut sender = state.port.sender().await;
        let mut failure = NativeError::NoCandidates;
        for Ranked { addr, .. } in selected.iter_mut() {
            self.guards.require_udp()?;
            auth.check(unix_time()?, self.guards.policy.as_ref())?;
            // while_authorized also checks both gates on every wake from poll_send.
            if let Err(error) = send_raw(&mut sender, ipv6, *addr, OPEN_MAPPING).await {
                failure = error.into();
                addr.set_port(0);
            }
        }
        selected.retain(|entry| entry.addr.port() != 0);
        if selected.is_empty() {
            return Err(failure);
        }
        Ok(())
    }

    async fn listen_candidates(
        &self,
        state: &State,
        auth: &SessionAuthorization,
        expected: &SignedTicket,
        openers: &mut Vec<Ranked>,
        incoming: &mut mpsc::Receiver<Raced<Admission>>,
        admitting: &mut Vec<Connection>,
    ) -> Result<Raced<NativeSession>, NativeError> {
        let mut pending = Vec::with_capacity(openers.len().min(MAX_PARALLEL));
        let mut opener_gap = Duration::from_millis(200);
        let mut opener_due = Instant::now()
            .checked_add(opener_gap)
            .ok_or(NativeError::Clock)?;
        loop {
            tokio::select! {
                biased;
                result = next_attempt(&mut pending), if !pending.is_empty() => {
                    // A failed handshake, including another valid ticket, must not
                    // preempt a matching connection still in flight.
                    if let Ok(won) = result {
                        return Ok(won);
                    }
                }
                incoming = incoming.recv(), if pending.len() < MAX_PARALLEL => {
                    let (candidate, incoming) = incoming.ok_or(PathError::StaleConnection)?;
                    if &incoming.ticket == expected {
                        admitting.retain(|open: &Connection| open.close_reason().is_none());
                        admitting.push(Connection::clone(&incoming.connection));
                        pending.push(Box::pin(async move {
                            let session = self.admit(incoming).await?;
                            Ok::<_, NativeError>((candidate, session))
                        }));
                    } else {
                        super::close_denied(&incoming.connection, &NativeError::Quarantine);
                    }
                }
                () = tokio::time::sleep_until(opener_due) => {
                    self.open_mappings(state, auth, openers).await?;
                    opener_gap = if opener_gap == Duration::from_millis(200) {
                        Duration::from_millis(300)
                    } else if opener_gap == Duration::from_millis(300) {
                        Duration::from_millis(500)
                    } else {
                        Duration::from_secs(1)
                    };
                    opener_due = Instant::now()
                        .checked_add(opener_gap)
                        .ok_or(NativeError::Clock)?;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, SocketAddrV6};

    use fluxlink_proto::nat::{Candidate, CandidateKind};
    use fluxlink_proto::ticket::PeerId;

    use super::{
        Owner, PEER_SHARE, RACE_SHARE, RaceRoute, Ranked, Routes, charge, eligible, mpsc, rank,
    };

    fn candidate(kind: CandidateKind, addr: SocketAddr, priority: u32) -> Candidate {
        Candidate {
            kind,
            addr,
            local_source_v6: None,
            priority,
            verified_reachable: false,
        }
    }

    fn addresses(ranked: &[Ranked]) -> Vec<SocketAddr> {
        ranked.iter().map(|entry| entry.addr).collect()
    }

    #[test]
    fn handshakes_are_charged_to_one_race_and_bounded_per_race_and_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        let routes = Routes::default();
        let [shared, own, elsewhere] =
            [1, 2, 3].map(|port| SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
        let [greedy, honest] = [PeerId([1; 32]), PeerId([2; 32])];
        let race = |address: SocketAddr, id: u64, remote: PeerId| {
            let mut queues = routes.queues.lock().map_err(|_| "routes lock")?;
            queues.races.entry(address).or_default().push(RaceRoute {
                id,
                remote,
                signature: [0; 64],
                candidate: CandidateKind::Host,
                sender: mpsc::channel(1).0,
            });
            Ok::<_, &str>(())
        };
        let fill = |address: SocketAddr, charged: &mut Vec<Owner>| {
            while let Some(owner) = charge(&routes, address, charged) {
                charged.push(owner);
            }
        };
        race(shared, 1, greedy)?;
        race(own, 1, greedy)?;
        let mut charged = Vec::new();
        assert_eq!(charge(&routes, elsewhere, &charged), None);
        // All addresses of a race share one limit.
        fill(own, &mut charged);
        fill(shared, &mut charged);
        let local = shared.ip();
        assert_eq!(charged, vec![(1, greedy, local); RACE_SHARE]);
        // Another network that the race lists still gets one slot.
        let listed = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 1), 4));
        race(listed, 1, greedy)?;
        charged.push(charge(&routes, listed, &charged).ok_or("no spare slot")?);
        assert_eq!(charge(&routes, listed, &charged), None);
        charged.pop();
        // An attempt from a shared address goes to the race that still has room.
        race(shared, 2, honest)?;
        assert_eq!(charge(&routes, shared, &charged), Some((2, honest, local)));
        // More tickets for the same peer do not multiply its slots.
        for id in 3..8 {
            race(own, id, greedy)?;
        }
        fill(own, &mut charged);
        assert_eq!(charged.len(), PEER_SHARE);
        assert_eq!(charge(&routes, own, &charged), None);
        assert_eq!(charge(&routes, shared, &charged), Some((2, honest, local)));
        // A completed attempt returns its slot.
        charged.swap_remove(0);
        assert!(charge(&routes, own, &charged).is_some_and(|(_, peer, _)| peer == greedy));
        Ok(())
    }

    #[test]
    fn server_reflexive_candidate_survives_budget_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 5030));
        let host_a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 5030));
        let host_b = SocketAddr::from((Ipv4Addr::new(172, 16, 0, 2), 5030));
        let srflx = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 9), 5030));
        let ranked = rank(
            local,
            false,
            &[
                candidate(CandidateKind::Host, host_a, 126),
                candidate(CandidateKind::Host, host_b, 126),
                candidate(CandidateKind::ServerReflexive, srflx, 0),
            ],
        )?;
        assert_eq!(ranked.len(), 3);
        let budgeted: Vec<SocketAddr> = addresses(&ranked).into_iter().take(2).collect();
        assert!(
            budgeted.contains(&srflx),
            "server-reflexive must survive truncation"
        );
        Ok(())
    }

    #[test]
    fn ipv6_host_candidate_usable_by_remote_socket() -> Result<(), Box<dyn std::error::Error>> {
        let advertised: Ipv6Addr = "2001:db8:1::2".parse()?;
        let remote: Ipv6Addr = "2001:db8:2::2".parse()?;
        let target = SocketAddr::V6(SocketAddrV6::new(advertised, 5030, 0, 0));
        let remote_socket = SocketAddr::V6(SocketAddrV6::new(remote, 5040, 0, 0));
        let wildcard = SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::UNSPECIFIED, 5040, 0, 0));
        let mut locked = candidate(CandidateKind::Host, target, 126);
        locked.local_source_v6 = Some(advertised);
        assert!(eligible(remote_socket, false, target, &locked));
        assert!(eligible(wildcard, false, target, &locked));
        assert!(eligible(wildcard, true, target, &locked));

        let mut unspecified_lock = candidate(CandidateKind::Host, target, 126);
        unspecified_lock.local_source_v6 = Some(Ipv6Addr::UNSPECIFIED);
        assert!(!eligible(remote_socket, false, target, &unspecified_lock));

        let v4_target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 5030));
        let mut v4_with_lock = candidate(CandidateKind::Host, v4_target, 126);
        v4_with_lock.local_source_v6 = Some(advertised);
        assert!(!eligible(
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 5040)),
            false,
            v4_target,
            &v4_with_lock
        ));

        // A dual-stack wildcard socket reaches IPv4, an IPv6-only one does not.
        let v4 = candidate(CandidateKind::Host, v4_target, 126);
        assert!(eligible(wildcard, false, v4_target, &v4));
        assert!(!eligible(wildcard, true, v4_target, &v4));
        Ok(())
    }
}
