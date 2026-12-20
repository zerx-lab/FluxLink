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

use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket, TicketId};
use fluxlink_sock::MappedAddr;
use noq::udp::Transmit;
use noq::{Endpoint, Incoming, UdpSender};
use tokio::sync::mpsc::error::TrySendError;
use tokio::sync::{Mutex, Notify, mpsc};
use tokio::task::JoinHandle;
use tokio::time::Instant;

use super::{
    Admission, Dialed, NativeEndpoint, NativeError, NativeSession, bounded, quarantine_transport,
    unix_time,
};
use crate::{PathError, PeerPair, ProtocolVersion, SessionAuthorization, rpk_sni_for_peer};

const MAX_INPUT: usize = 64;
const MAX_PARALLEL: usize = 8;
const MAX_TICKETS: usize = 1024;
const RACE_LIMIT: Duration = Duration::from_secs(8);
// During a race, give accept() and late registration half the initial QUIC PTO (~1 s).
// noq buffers retransmissions by Initial DCID even if the source port changes.
// Release unclaimed DCIDs before that first retransmission can arrive.
const ACCEPT_GRACE: Duration = Duration::from_millis(500);
// Private RFC 9443 range. A one-way marker: no identity, token, address or request
// for a response. Receipt is never evidence of reachability or authentication.
const OPEN_MAPPING: &[u8] = &[0x0e];

type Sender = Pin<Box<dyn UdpSender>>;

struct RaceRoute {
    id: u64,
    remote: PeerId,
    signature: [u8; 64],
    sender: mpsc::Sender<Admission>,
}

struct Queued {
    request: Incoming,
    expires: Instant,
}

#[derive(Default)]
struct Queues {
    races: HashMap<SocketAddr, Vec<RaceRoute>>,
    accepts: VecDeque<Queued>,
    closed: bool,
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
/// registered race; everything else waits in the accept queue.
pub(super) struct State {
    sender: Mutex<Sender>,
    used: StdMutex<HashMap<TicketId, (i64, u16)>>,
    routes: Arc<Routes>,
    dispatcher: JoinHandle<()>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.dispatcher.abort();
    }
}

impl State {
    pub(super) fn new(sender: Sender, endpoint: &Endpoint, auth_timeout: Duration) -> Self {
        let routes = Arc::new(Routes::default());
        let dispatcher_routes = Arc::clone(&routes);
        let dispatcher_endpoint = Endpoint::clone(endpoint);
        let dispatcher = tokio::spawn(async move {
            dispatch_loop(dispatcher_endpoint, dispatcher_routes, auth_timeout).await;
        });
        Self {
            sender: Mutex::new(sender),
            used: StdMutex::default(),
            routes,
            dispatcher,
        }
    }

    pub(super) async fn next_accept(&self) -> Option<Incoming> {
        loop {
            let available = self.routes.available.notified();
            {
                let mut queues = self.routes.queues.lock().ok()?;
                let Queues {
                    races,
                    accepts,
                    closed,
                } = &mut *queues;
                if *closed {
                    return None;
                }
                let now = Instant::now();
                if let Some(index) = accepts.iter().position(|entry| {
                    races.is_empty()
                        || (entry.expires > now
                            && !races.contains_key(&canonical(entry.request.remote_address())))
                }) {
                    return accepts.remove(index).map(|entry| entry.request);
                }
            }
            available.await;
        }
    }

    fn register(
        &self,
        addresses: &[SocketAddr],
        remote: PeerId,
        ticket: &SignedTicket,
    ) -> (Registration, mpsc::Receiver<Admission>) {
        let id = self.routes.next_race.fetch_add(1, Ordering::Relaxed);
        let (tx, rx) = mpsc::channel(MAX_PARALLEL);
        if let Ok(mut queues) = self.routes.queues.lock() {
            // Before the first race, ordinary accepts have no deadline. Start a
            // fresh grace period for any Initial that arrived before registration.
            if queues.races.is_empty()
                && !addresses.is_empty()
                && let Some(expires) = Instant::now().checked_add(ACCEPT_GRACE)
            {
                for entry in &mut queues.accepts {
                    entry.expires = expires;
                }
            }
            for address in addresses {
                queues.races.entry(*address).or_default().push(RaceRoute {
                    id,
                    remote,
                    signature: ticket.signature,
                    sender: mpsc::Sender::clone(&tx),
                });
            }
        }
        self.routes.registered.notify_one();
        (
            Registration {
                routes: Arc::clone(&self.routes),
                id,
                addresses: addresses.to_vec(),
            },
            rx,
        )
    }

    // Reserve before sending, not after success. Cancellation and concurrent calls
    // must not replenish the same signed ticket on this endpoint.
    fn reserve(&self, ticket: &SignedTicket, requested: usize) -> Result<usize, NativeError> {
        let p = &ticket.payload;
        let mut used = self.used.lock().map_err(|_| NativeError::PunchLedgerFull)?;
        if used.len() >= MAX_TICKETS {
            let now = unix_time()?;
            used.retain(|_, (expires, _)| *expires > now);
            if used.len() >= MAX_TICKETS && !used.contains_key(&p.ticket_id) {
                return Err(NativeError::PunchLedgerFull);
            }
        }
        let (expires, count) = used.entry(p.ticket_id).or_insert((p.expires_at, 0));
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

async fn dispatch_loop(endpoint: Endpoint, routes: Arc<Routes>, auth_timeout: Duration) {
    let mut pending = Vec::new();
    loop {
        let expiry = expire_accepts(&routes);
        let incoming = tokio::select! {
            () = async {
                match expiry {
                    Some(deadline) => tokio::time::sleep_until(deadline).await,
                    None => std::future::pending().await,
                }
            } => continue,
            result = next_attempt(&mut pending), if !pending.is_empty() => {
                if let Ok((address, admission)) = result {
                    deliver(&routes, address, admission);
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
        if !incoming.remote_address_validated() {
            let _retry = incoming.retry();
        } else if pending.len() >= MAX_INPUT {
            incoming.ignore();
        } else {
            let address = canonical(incoming.remote_address());
            pending.push(Box::pin(async move {
                let admission = Admission::read(incoming, auth_timeout).await?;
                Ok::<_, NativeError>((address, admission))
            }));
        }
    }
    if let Ok(mut queues) = routes.queues.lock() {
        queues.closed = true;
        routes.available.notify_waiters();
    }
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

fn deliver(routes: &Routes, address: SocketAddr, mut admission: Admission) {
    if let Ok(queues) = routes.queues.lock()
        && let Some(list) = queues.races.get(&address)
    {
        for route in list {
            if route.remote != admission.remote || route.signature != admission.ticket.signature {
                continue;
            }
            admission = match route.sender.try_send(admission) {
                Ok(()) => return,
                Err(TrySendError::Full(request) | TrySendError::Closed(request)) => request,
            };
        }
    }
    super::close_denied(&admission.connection, &NativeError::Quarantine);
}

fn canonical(mut addr: SocketAddr) -> SocketAddr {
    addr.set_ip(addr.ip().to_canonical());
    if let SocketAddr::V6(v6) = &mut addr {
        v6.set_flowinfo(0);
        v6.set_scope_id(0);
    }
    addr
}

fn eligible(local: SocketAddr, target: SocketAddr, candidate: &Candidate) -> bool {
    if target.port() == 0
        || target == local
        || MappedAddr::is_in_mapped_prefix(target)
        || target.ip().is_unspecified()
        || target.ip().is_multicast()
        || (target.ip().is_loopback() && !local.ip().is_loopback())
        || candidate
            .local_source_v6
            .is_some_and(|ip| ip.is_unspecified() || target.is_ipv4())
    {
        return false;
    }
    match target.ip() {
        IpAddr::V4(ip) => {
            !ip.is_broadcast()
                && !ip.is_link_local()
                && (local.is_ipv4() || local.ip().is_unspecified())
        }
        IpAddr::V6(ip) => local.is_ipv6() && !ip.is_unicast_link_local(),
    }
}

#[derive(Clone, Copy)]
struct Ranked {
    addr: SocketAddr,
    kind: CandidateKind,
}

fn rank(local: SocketAddr, candidates: &[Candidate]) -> Result<Vec<Ranked>, NativeError> {
    if candidates.len() > MAX_INPUT {
        return Err(NativeError::TooManyCandidates);
    }
    let mut ranked = Vec::with_capacity(candidates.len());
    for (index, candidate) in candidates.iter().enumerate() {
        let addr = canonical(candidate.addr);
        if eligible(local, addr, candidate) {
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
        let deadline = Instant::now()
            .checked_add(RACE_LIMIT)
            .ok_or(NativeError::Clock)?;
        let state = self.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let local = self.identity.peer_id();
        let initiator = local == ticket.payload.initiator_pk;
        let peers = if initiator {
            PeerPair {
                initiator: local,
                responder: remote,
                remote,
            }
        } else {
            PeerPair {
                initiator: remote,
                responder: local,
                remote,
            }
        };
        let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
        let auth = self.guards.authorize(ticket, peers, version)?;
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        if ticket.payload.punch_budget == 0 {
            return Err(NativeError::PunchBudget);
        }
        let local_addr = canonical(self.local_addr()?);
        let ranked = rank(local_addr, candidates)?;
        let mut selected: Vec<SocketAddr> = ranked
            .iter()
            .take(MAX_PARALLEL)
            .map(|entry| entry.addr)
            .collect();
        if initiator {
            let dialing = self.dial_candidates(state, remote, &auth, &mut selected);
            let dialed = bounded(
                deadline,
                NativeError::PunchTimeout,
                self.guards.while_authorized(Some(&auth), dialing),
            )
            .await?;
            return self.finish_dial(dialed, auth);
        }
        let expected = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        selected.truncate(state.reserve(expected, selected.len())?);
        let (registration, incoming) = state.register(&selected, remote, expected);
        let listening = async {
            self.open_mappings(state, &auth, &mut selected).await?;
            self.listen_candidates(state, &auth, expected, &mut selected, incoming)
                .await
        };
        let result = bounded(
            deadline,
            NativeError::PunchTimeout,
            self.guards.while_authorized(Some(&auth), listening),
        )
        .await;
        drop(registration);
        result
    }

    async fn dial_candidates(
        &self,
        state: &State,
        remote: PeerId,
        auth: &SessionAuthorization,
        selected: &mut Vec<SocketAddr>,
    ) -> Result<Dialed, NativeError> {
        let encoded = self.encode_ticket(auth)?;
        let sni = rpk_sni_for_peer(remote)?;
        let tls = self
            .identity
            .client_config(remote, quarantine_transport(self.route, false)?)?;
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        selected.truncate(state.reserve(ticket, selected.len())?);
        let mut pending = Vec::with_capacity(selected.len());
        let mut failure = NativeError::NoCandidates;
        // noq consumes the configuration. Only extra attempts need another set
        // of shared TLS and encoded-ticket handles; the last takes ownership.
        let handles = std::iter::repeat_n((tls, encoded), selected.len());
        for (&address, (tls, encoded)) in selected.iter().zip(handles) {
            self.guards.require_udp()?;
            auth.check(unix_time()?, self.guards.policy.as_ref())?;
            match self.endpoint.connect_with(tls, address, &sni.to_str()) {
                Ok(connecting) => {
                    pending.push(Box::pin(self.dial(connecting, remote, auth, encoded)));
                }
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
        selected: &mut Vec<SocketAddr>,
    ) -> Result<(), NativeError> {
        let local = canonical(self.local_addr()?);
        let mut guard = state.sender.lock().await;
        let sender: &mut Sender = &mut guard;
        let mut failure = NativeError::NoCandidates;
        for address in selected.iter_mut() {
            // Match noq's IPv4 mapping on dual-stack endpoints.
            let destination = match *address {
                SocketAddr::V4(v4) if local.is_ipv6() => {
                    SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port())
                }
                _ => *address,
            };
            let tx = Transmit {
                destination,
                contents: OPEN_MAPPING,
                ecn: None,
                segment_size: None,
                src_ip: None,
            };
            self.guards.require_udp()?;
            auth.check(unix_time()?, self.guards.policy.as_ref())?;
            // while_authorized also checks both gates on every wake from poll_send.
            if let Err(error) = poll_fn(|cx| sender.as_mut().poll_send(&tx, cx)).await {
                failure = error.into();
                address.set_port(0);
            }
        }
        selected.retain(|addr| addr.port() != 0);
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
        openers: &mut Vec<SocketAddr>,
        mut incoming: mpsc::Receiver<Admission>,
    ) -> Result<NativeSession, NativeError> {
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
                    if let Ok(session) = result {
                        return Ok(session);
                    }
                }
                incoming = incoming.recv(), if pending.len() < MAX_PARALLEL => {
                    let incoming = incoming.ok_or(PathError::StaleConnection)?;
                    if &incoming.ticket == expected {
                        pending.push(Box::pin(self.admit(incoming)));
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

    use super::{Ranked, eligible, rank};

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
    fn server_reflexive_candidate_survives_budget_truncation()
    -> Result<(), Box<dyn std::error::Error>> {
        let local = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 2), 5030));
        let host_a = SocketAddr::from((Ipv4Addr::new(10, 0, 0, 2), 5030));
        let host_b = SocketAddr::from((Ipv4Addr::new(172, 16, 0, 2), 5030));
        let srflx = SocketAddr::from((Ipv4Addr::new(198, 51, 100, 9), 5030));
        let ranked = rank(
            local,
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
        assert!(eligible(remote_socket, target, &locked));
        assert!(eligible(wildcard, target, &locked));

        let mut unspecified_lock = candidate(CandidateKind::Host, target, 126);
        unspecified_lock.local_source_v6 = Some(Ipv6Addr::UNSPECIFIED);
        assert!(!eligible(remote_socket, target, &unspecified_lock));

        let v4_target = SocketAddr::from((Ipv4Addr::new(192, 0, 2, 10), 5030));
        let mut v4_with_lock = candidate(CandidateKind::Host, v4_target, 126);
        v4_with_lock.local_source_v6 = Some(advertised);
        assert!(!eligible(
            SocketAddr::from((Ipv4Addr::new(192, 0, 2, 11), 5040)),
            v4_target,
            &v4_with_lock
        ));
        Ok(())
    }
}
