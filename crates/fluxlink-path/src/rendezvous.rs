//! Mutual-RPK rendezvous for direct-only tickets. The observer handles one bounded
//! exchange per QUIC connection. It has no data relay or caller-supplied candidate field.

use std::collections::{HashMap, hash_map::Entry};
use std::fmt;
use std::future::poll_fn;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::pin::pin;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::BufMut;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketId};
use fluxlink_sock::MappedAddr;
use noq::{Endpoint, Incoming, SendStream, TransportConfig, VarInt};
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{Instant, timeout_at};

use crate::authorization::{check_policy, deny, verify_ticket};
use crate::community::MAX_CLOCK_ROLLBACK_SECS;
use crate::events::EventKeys;
use crate::native::socket::Guarded;
use crate::native::{NativeEndpoint, NativeError, SessionGuards, denial_code, unix_time};
use crate::rpk::{Identity, authenticated_peer};
use crate::{
    ConnectionPath, PathError, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};

// Stream zero: a distinct operation byte, canonical ticket and FIN. The response
// is exactly one IPv6 address (IPv4 mapped if needed) and a big-endian port, then FIN.
/// Stream-zero operation for a direct-only registration, never a relay attach.
pub const REGISTER: u8 = 2;
/// QUIC application close for an expired observer operation, not a policy rejection.
pub const OBSERVER_TIMEOUT: u32 = 0x464C_0100;
const MAX_REQUEST: usize = 16 * 1024 + 1;
pub(crate) const ADDRESS_LEN: usize = 18;
// Bounds an unauthenticated or ticketless handshake before any rendezvous slot exists.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(2);
// A paired client has nothing left to wait for. It only has to acknowledge the reply.
const REPLY_TIMEOUT: Duration = Duration::from_secs(2);
// ICE-like priority below Host (126): observed but not externally verified reachability.
const OBSERVED_PRIORITY: u32 = 100;

#[derive(Debug, thiserror::Error)]
pub enum RendezvousError {
    #[error("invalid rendezvous capacity or deadline")]
    Configuration,
    #[error("rendezvous timed out")]
    Timeout,
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Worker(#[from] tokio::task::JoinError),
}

impl RendezvousError {
    /// True when the observer closed the control connection for policy denial,
    /// including a revocation.
    pub fn is_policy_denied(&self) -> bool {
        self.denied_code().is_some()
    }

    /// The governance code with which the observer refused the registration.
    pub fn denied_code(&self) -> Option<AppErrorCode> {
        let code = u32::try_from(self.close_code()?.into_inner()).ok()?;
        AppErrorCode::from_u32(code).filter(|code| {
            matches!(
                code,
                AppErrorCode::PolicyDenied
                    | AppErrorCode::ContentRevoked
                    | AppErrorCode::MappingRevoked
            )
        })
    }

    fn close_code(&self) -> Option<VarInt> {
        match self {
            Self::Native(
                NativeError::Connection(noq::ConnectionError::ApplicationClosed(close))
                | NativeError::Read(noq::ReadError::ConnectionLost(
                    noq::ConnectionError::ApplicationClosed(close),
                ))
                | NativeError::Write(noq::WriteError::ConnectionLost(
                    noq::ConnectionError::ApplicationClosed(close),
                )),
            ) => Some(close.error_code),
            _ => None,
        }
    }
}

fn transport(server: bool) -> Result<TransportConfig, PathError> {
    let mut config = build_transport_config(false, ConnectionPath::Direct)?;
    let window = VarInt::from_u32(if server { 16 * 1024 + 2 } else { 19 });
    config
        .max_concurrent_bidi_streams(VarInt::from(u8::from(server)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(window)
        .stream_receive_window(window);
    Ok(config)
}

fn deadline(timeout: Duration) -> Result<Instant, RendezvousError> {
    Instant::now()
        .checked_add(timeout)
        .filter(|_| !timeout.is_zero())
        .ok_or(RendezvousError::Configuration)
}

pub(crate) fn unicast(addr: SocketAddr) -> Result<SocketAddr, NativeError> {
    let ip = addr.ip().to_canonical();
    if addr.port() == 0
        || ip.is_unspecified()
        || ip.is_multicast()
        || MappedAddr::is_in_mapped_prefix(addr)
        || matches!(ip, IpAddr::V4(v4) if v4.is_broadcast() || v4.is_link_local())
        || matches!(ip, IpAddr::V6(v6) if v6.is_unicast_link_local())
    {
        return Err(PathError::InvalidPathState.into());
    }
    Ok(SocketAddr::new(ip, addr.port()))
}

pub(crate) fn encode_address(addr: SocketAddr) -> [u8; ADDRESS_LEN] {
    let ip = match addr.ip() {
        IpAddr::V4(v4) => v4.to_ipv6_mapped(),
        IpAddr::V6(v6) => v6,
    };
    let mut wire = [0; ADDRESS_LEN];
    let mut dst = wire.as_mut_slice();
    dst.put_slice(&ip.octets());
    dst.put_u16(addr.port());
    wire
}

pub(crate) fn decode_address(wire: &[u8]) -> Result<SocketAddr, NativeError> {
    let [octets @ .., hi, lo] = wire else {
        return Err(NativeError::Quarantine);
    };
    let ip: [u8; 16] = octets.try_into().map_err(|_| NativeError::Quarantine)?;
    unicast(SocketAddr::new(
        Ipv6Addr::from(ip).into(),
        u16::from_be_bytes([*hi, *lo]),
    ))
}

// Borrow the ticket so the client can pass it on to the data handshake unchanged.
struct Permit<'a> {
    guards: &'a SessionGuards,
    ticket: &'a SignedTicket,
    until: Instant,
}

impl Permit<'_> {
    fn authorize(&self, participant: PeerId, observer: bool) -> Result<(), NativeError> {
        let p = &self.ticket.payload;
        p.validate_window()?;
        if p.relay_target != RelayTarget::Direct || p.punch_budget == 0 {
            return Err(deny("direct rendezvous not permitted by ticket").into());
        }
        let other = if participant == p.initiator_pk {
            p.responder_pk
        } else if participant == p.responder_pk {
            p.initiator_pk
        } else {
            return Err(deny("identity absent from rendezvous ticket").into());
        };
        // The observer verifies the actual TLS client. On the client the host
        // authorizes the intended data peer, as it does for the direct handshake.
        let presented = if observer { participant } else { other };
        verify_ticket(self.ticket, presented, self.guards.authorizer.as_ref())
            .map_err(|refusal| self.guards.refused(EventKeys::from(p), refusal))?;
        self.check_within(0)
    }

    /// Call only after `authorize` has verified the ticket.
    fn check(&self) -> Result<(), NativeError> {
        self.check_within(MAX_CLOCK_ROLLBACK_SECS)
    }

    fn check_within(&self, rollback: i64) -> Result<(), NativeError> {
        self.check_current(rollback).inspect_err(|error| {
            self.guards
                .rejected(EventKeys::from(&self.ticket.payload), error);
        })
    }

    fn check_current(&self, rollback: i64) -> Result<(), NativeError> {
        self.guards.require_udp()?;
        let p = &self.ticket.payload;
        let now = unix_time()?;
        if p.policy_epoch < self.guards.min_policy_epoch || !p.is_active_at(now.max(p.issued_at)) {
            return Err(deny("stale rendezvous authorization").into());
        }
        check_policy(self.ticket, self.guards.policy.as_ref())?;
        // Passes once this clock has caught up with the issuer's.
        if p.issued_at.saturating_sub(now) > rollback {
            return Err(PathError::AuthorizationDenied {
                code: AppErrorCode::Unavailable,
                reason: "rendezvous ticket is not valid yet".into(),
            }
            .into());
        }
        if Instant::now() >= self.until {
            return Err(NativeError::AuthorizationTimeout);
        }
        Ok(())
    }

    async fn watch<T>(
        &self,
        operation: impl Future<Output = Result<T, NativeError>>,
    ) -> Result<T, NativeError> {
        let mut operation = pin!(operation);
        // SessionGuards supplies the periodic wakeup even when QUIC is idle.
        self.guards
            .while_authorized(
                ConnectionPath::Direct,
                None,
                poll_fn(|cx| {
                    self.check()?;
                    operation.as_mut().poll(cx)
                }),
            )
            .await
    }
}

/// Register from the very endpoint that will conduct the direct handshake. The
/// host supplies a trusted observer address and public key. Dropping this future
/// closes the control connection without shutting down the shared endpoint.
/// An observation is a transient candidate, never proof of peer reachability.
pub async fn rendezvous(
    endpoint: &NativeEndpoint,
    server_addr: SocketAddr,
    server_key: PeerId,
    ticket: &SignedTicket,
    timeout: Duration,
) -> Result<Candidate, RendezvousError> {
    let until = deadline(timeout)?;
    let (quic, identity, guards) = endpoint.direct_control()?;
    let permit = Permit {
        guards,
        ticket,
        until,
    };
    permit.authorize(identity.peer_id(), false)?;
    let encoded = ticket.encode();
    if encoded.len() >= MAX_REQUEST {
        return Err(NativeError::TooLong.into());
    }
    let exchange = async {
        let addr = unicast(server_addr)?;
        let sni = rpk_sni_for_peer(server_key)?;
        let tls = identity.client_config(server_key, transport(false)?)?;
        let connection = quic.connect_with(tls, addr, &sni.to_str())?.await?;
        connection.handshake_confirmed().await?;
        if authenticated_peer(&connection)? != server_key {
            return Err(NativeError::Quarantine);
        }
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&[REGISTER]).await?;
        send.write_chunk(encoded).await?;
        send.finish()?;
        let addr = decode_address(&recv.read_to_end(ADDRESS_LEN).await?)?;
        permit.check()?;
        Ok(Candidate {
            kind: CandidateKind::ServerReflexive,
            addr,
            local_source_v6: None,
            priority: OBSERVED_PRIORITY,
            verified_reachable: false,
        })
    };
    match timeout_at(until, permit.watch(exchange)).await {
        Err(_) | Ok(Err(NativeError::AuthorizationTimeout)) => Err(RendezvousError::Timeout),
        Ok(result) => result.map_err(|error| {
            let error = RendezvousError::Native(error);
            match error.close_code().map(VarInt::into_inner) {
                Some(code) if code == u64::from(OBSERVER_TIMEOUT) => RendezvousError::Timeout,
                Some(code) if code == u64::from(AppErrorCode::Unavailable.as_u32()) => {
                    NativeError::ListenerBusy.into()
                }
                _ => error,
            }
        }),
    }
}

/// Bounded observer. `Debug` intentionally omits addresses, peer keys and tickets.
pub struct RendezvousServer {
    endpoint: Endpoint,
    guards: Arc<SessionGuards>,
    table: Arc<RendezvousTable>,
    timeout: Duration,
}

impl fmt::Debug for RendezvousServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousServer")
            .field("capacity", &self.table.capacity)
            .field("timeout", &self.timeout)
            .finish_non_exhaustive()
    }
}

impl RendezvousServer {
    /// Use a dedicated observer socket. `capacity` limits parked registrations; a
    /// short internal deadline bounds unauthenticated handshakes and stream-zero reads.
    /// `timeout` bounds pairing and reply after a complete request. The host authorizer
    /// must verify the issuer signature and application claims.
    pub fn bind(
        socket: UdpSocket,
        identity: &Identity,
        guards: SessionGuards,
        capacity: usize,
        timeout: Duration,
    ) -> Result<Self, RendezvousError> {
        let per_peer = (capacity / 4).clamp(1, 16);
        let per_ip = (capacity / 2).clamp(2, 32).min(capacity);
        let table = Arc::new(RendezvousTable::build(capacity, per_peer, per_ip, false)?);
        deadline(timeout)?;
        let endpoint = bind_observer(socket, identity, &guards, capacity)?;
        Ok(Self {
            endpoint,
            guards: Arc::new(guards),
            table,
            timeout,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, RendezvousError> {
        Ok(self.endpoint.local_addr().map_err(NativeError::from)?)
    }

    /// Serve until cancelled or a local failure. Dropping this future terminates
    /// all admissions, including partially paired registrations.
    pub async fn serve(self) -> Result<(), RendezvousError> {
        let mut workers = JoinSet::new();
        // Parked entries own `capacity` and untaken replies `reply_limit`; short-lived
        // handshake workers use the rest, so neither can keep new clients out.
        let worker_limit = reply_limit(self.table.capacity).saturating_mul(2);
        // Registration has its own per-IP limit, which a source that never sends a
        // ticket would not reach. Keep it from occupying every worker.
        let per_source = worker_limit / 8;
        let sources = Arc::new(Sources::default());
        loop {
            tokio::select! {
                biased;
                joined = workers.join_next(), if !workers.is_empty() => {
                    if let Some(Err(error)) = joined {
                        return Err(RendezvousError::Worker(error));
                    }
                }
                incoming = self.endpoint.accept() => {
                    let incoming = incoming.ok_or(NativeError::Path(PathError::StaleConnection))?;
                    self.guards.require_udp().map_err(NativeError::from)?;
                    if workers.len() >= worker_limit {
                        incoming.refuse();
                        continue;
                    }
                    if !incoming.remote_address_validated() {
                        let _retry = incoming.retry();
                        continue;
                    }
                    let ip = incoming.remote_address().ip();
                    let Some(source) = SourceSlot::acquire(&sources, ip, per_source) else {
                        incoming.refuse();
                        continue;
                    };
                    let guards = Arc::clone(&self.guards);
                    let table = Arc::clone(&self.table);
                    let timeout = self.timeout;
                    workers.spawn(async move {
                        handle(incoming, source, &guards, &table, timeout).await
                    });
                }
            }
        }
    }
}

impl Drop for RendezvousServer {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
    }
}

fn bind_observer(
    socket: UdpSocket,
    identity: &Identity,
    guards: &SessionGuards,
    capacity: usize,
) -> Result<Endpoint, NativeError> {
    guards.require_udp()?;
    let runtime = noq::default_runtime().ok_or(NativeError::NoRuntime)?;
    let mut server = identity.server_config(None, transport(true)?)?;
    let per_attempt = 16 * 1024;
    let total = u64::try_from(capacity)
        .map_err(|_| PathError::InvalidPathState)?
        .saturating_mul(per_attempt);
    server
        .migration(false)
        .max_incoming(capacity)
        .incoming_buffer_size(per_attempt)
        .incoming_buffer_size_total(total);
    socket.set_nonblocking(true)?;
    let guarded = Guarded::new(
        runtime.wrap_udp_socket(socket)?,
        ConnectionPath::Direct,
        Arc::clone(&guards.network),
    );
    Ok(Endpoint::new_with_abstract_socket(
        build_endpoint_config(),
        Some(server),
        Box::new(guarded),
        runtime,
    )?)
}

/// Attempts without a complete request, counted by source network.
pub(crate) type Sources = Mutex<HashMap<IpAddr, usize>>;

/// One counted attempt. Dropping it on any path returns the share.
pub(crate) struct SourceSlot {
    sources: Arc<Sources>,
    network: IpAddr,
}

impl SourceSlot {
    pub(crate) fn acquire(sources: &Arc<Sources>, ip: IpAddr, limit: usize) -> Option<Self> {
        let network = source_network(ip);
        let mut counts = sources.lock().ok()?;
        let count = counts.get(&network).copied().unwrap_or(0);
        if count >= limit {
            return None;
        }
        counts.insert(network, count.saturating_add(1));
        drop(counts);
        Some(Self {
            sources: Arc::clone(sources),
            network,
        })
    }
}

impl Drop for SourceSlot {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.sources.lock()
            && let Entry::Occupied(mut entry) = counts.entry(self.network)
        {
            if *entry.get() > 1 {
                *entry.get_mut() = entry.get().saturating_sub(1);
            } else {
                entry.remove();
            }
        }
    }
}

/// One IPv6 host usually controls a whole /64, so its addresses share one count.
pub(crate) fn source_network(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(v6) => IpAddr::V6(Ipv6Addr::from_bits(v6.to_bits() & (u128::MAX << 64))),
        v4 @ IpAddr::V4(_) => v4,
    }
}

async fn handle(
    incoming: Incoming,
    source: SourceSlot,
    guards: &SessionGuards,
    table: &RendezvousTable,
    timeout: Duration,
) -> Result<(), NativeError> {
    let addr = incoming.remote_address();
    let handshake_until = Instant::now()
        .checked_add(timeout.min(HANDSHAKE_TIMEOUT))
        .ok_or(NativeError::Clock)?;
    let connection = timeout_at(handshake_until, async {
        let connection = incoming.await?;
        connection.handshake_confirmed().await?;
        Ok::<_, NativeError>(connection)
    })
    .await
    .map_err(|_| NativeError::AuthorizationTimeout)??;
    let result = async {
        let peer = authenticated_peer(&connection)?;
        let (send, wire) = timeout_at(handshake_until, async {
            let (send, mut recv) = connection.accept_bi().await?;
            if u64::from(recv.id()) != 0 || recv.is_0rtt() {
                return Err(NativeError::Quarantine);
            }
            let wire = recv.read_to_end(MAX_REQUEST).await?;
            Ok::<_, NativeError>((send, wire))
        })
        .await
        .map_err(|_| NativeError::AuthorizationTimeout)??;
        // The table bounds registrations by peer and IP from here on.
        drop(source);
        let until = Instant::now()
            .checked_add(timeout)
            .ok_or(NativeError::Clock)?;
        table.register(guards, peer, addr, send, wire, until).await
    }
    .await;
    if let Err(error) = &result {
        let code = match error {
            NativeError::AuthorizationTimeout => OBSERVER_TIMEOUT,
            NativeError::ListenerBusy => AppErrorCode::Unavailable.as_u32(),
            _ => denial_code(error).as_u32(),
        };
        connection.close(VarInt::from_u32(code), b"refused");
    }
    result
}

/// Bounded stream-zero observer shared by dedicated and multiplexed listeners.
/// Each listener owns a distinct table; no relay allocation or hop keys are involved.
pub struct RendezvousTable {
    waiting: Table,
    capacity: usize,
    per_peer: usize,
    per_ip: usize,
    // When true the owner cancels revoked waiters synchronously with retain_pending,
    // so parked waiters need no per-poll policy check. Standalone observers poll.
    managed: bool,
}

impl fmt::Debug for RendezvousTable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RendezvousTable")
            .field("capacity", &self.capacity)
            .field("per_peer", &self.per_peer)
            .field("per_ip", &self.per_ip)
            .finish_non_exhaustive()
    }
}

impl RendezvousTable {
    pub fn new(capacity: usize, per_peer: usize) -> Result<Self, RendezvousError> {
        let per_ip = (capacity / 2).clamp(2, 32).min(capacity);
        Self::build(capacity, per_peer, per_ip, false)
    }

    /// The owner drives cancellation synchronously through `retain_pending`
    /// (policy apply and timer prune), so parked waiters do not poll the policy guard.
    pub fn managed(
        capacity: usize,
        per_peer: usize,
        per_ip: usize,
    ) -> Result<Self, RendezvousError> {
        Self::build(capacity, per_peer, per_ip, true)
    }

    fn build(
        capacity: usize,
        per_peer: usize,
        per_ip: usize,
        managed: bool,
    ) -> Result<Self, RendezvousError> {
        if capacity < 2 || per_peer == 0 || per_ip == 0 || per_ip > capacity {
            return Err(RendezvousError::Configuration);
        }
        Ok(Self {
            waiting: Mutex::default(),
            capacity,
            per_peer,
            per_ip,
            managed,
        })
    }

    /// Cancel disallowed waiters synchronously on a policy transition. Dropping
    /// their offer channel latches even a revocation cleared before the next poll.
    /// The predicate must not re-enter the table. Returns the remaining wait count.
    pub fn retain_pending(
        &self,
        mut allowed: impl FnMut(&SignedTicket) -> bool,
    ) -> Result<usize, NativeError> {
        let mut state = self
            .waiting
            .lock()
            .map_err(|_| PathError::StaleConnection)?;
        let mut count = 0;
        for first in state.entries.values_mut() {
            if first.offer.is_some() {
                if allowed(&first.ticket) {
                    count += 1;
                } else {
                    first.offer = None;
                }
            }
        }
        Ok(count)
    }

    /// Call only for a confirmed mutual-RPK connection with Retry-validated `addr`,
    /// migration disabled, and a complete non-0-RTT stream-zero request. `peer`
    /// must be the authenticated TLS client, not an identity from the ticket.
    pub async fn register(
        &self,
        guards: &SessionGuards,
        peer: PeerId,
        addr: SocketAddr,
        mut send: SendStream,
        wire: Vec<u8>,
        until: Instant,
    ) -> Result<(), NativeError> {
        if wire.len() > MAX_REQUEST || u64::from(send.id()) != 0 {
            return Err(NativeError::Quarantine);
        }
        let addr = unicast(addr)?;
        let ticket = Arc::new(SignedTicket::decode(
            wire.strip_prefix(&[REGISTER])
                .ok_or(NativeError::Quarantine)?,
        )?);
        drop(wire);
        let permit = Permit {
            guards,
            ticket: &ticket,
            until,
        };
        permit.authorize(peer, true)?;
        let arrival = arrive(
            &self.waiting,
            &ticket,
            peer,
            addr,
            self.capacity,
            self.per_peer,
            self.per_ip,
        )?;
        let exchange = async {
            let (remote, _replying) = tokio::select! {
                biased;
                _ = send.stopped() => return Err(NativeError::Quarantine),
                result = arrival.exchange(Observation { addr, until }) => match result {
                    Ok(remote) => remote,
                    Err(error) => {
                        // A policy change may have cancelled the wait. Prefer its code.
                        permit.check()?;
                        return Err(error);
                    }
                },
            };
            permit.check()?;
            if Instant::now() >= remote.until {
                return Err(NativeError::AuthorizationTimeout);
            }
            let reply = async {
                send.write_all(&encode_address(remote.addr)).await?;
                send.finish()?;
                // Dropping the last connection handle before ACK can discard the reply.
                match send.stopped().await {
                    Ok(None) => Ok(()),
                    _ => Err(NativeError::Quarantine),
                }
            };
            tokio::time::timeout(REPLY_TIMEOUT, reply)
                .await
                .map_err(|_| NativeError::AuthorizationTimeout)?
        };
        if self.managed {
            timeout_at(until, exchange)
                .await
                .map_err(|_| NativeError::AuthorizationTimeout)?
        } else {
            timeout_at(until, permit.watch(exchange))
                .await
                .map_err(|_| NativeError::AuthorizationTimeout)?
        }
    }
}

type Table = Mutex<TableState>;

#[derive(Default)]
struct TableState {
    entries: HashMap<TicketId, Waiting>,
    /// Paired peers that have not taken their reply yet, once per registration, and their
    /// source networks.
    replying: Vec<(PeerId, IpAddr)>,
    next_token: u64,
}

struct Waiting {
    peer: PeerId,
    ip: IpAddr,
    ticket: Arc<SignedTicket>,
    token: u64,
    offer: Option<oneshot::Sender<Offer>>,
}

struct Observation {
    addr: SocketAddr,
    until: Instant,
}

struct Offer {
    observation: Observation,
    confirm: oneshot::Sender<Observation>,
}

// The first worker owns the slot and remains the only remover, even if it is
// cancelled between receiving an offer and confirming that it is still live.
struct Slot<'a> {
    table: &'a Table,
    id: TicketId,
    token: u64,
}

impl Slot<'_> {
    fn holds(&self, state: &TableState) -> bool {
        state
            .entries
            .get(&self.id)
            .is_some_and(|waiting| waiting.token == self.token)
    }
}

impl Drop for Slot<'_> {
    fn drop(&mut self) {
        if let Ok(mut table) = self.table.lock()
            && self.holds(&table)
        {
            table.entries.remove(&self.id);
        }
    }
}

/// One entry of `TableState::replying`. Never drop it while holding the table's lock.
struct Replying<'a> {
    table: &'a Table,
    client: (PeerId, IpAddr),
}

impl<'a> Replying<'a> {
    fn enter(
        table: &'a Table,
        replying: &mut Vec<(PeerId, IpAddr)>,
        peer: PeerId,
        ip: IpAddr,
    ) -> Self {
        let client = (peer, source_network(ip));
        replying.push(client);
        Self { table, client }
    }
}

impl Drop for Replying<'_> {
    fn drop(&mut self) {
        if let Ok(mut state) = self.table.lock()
            && let Some(index) = state.replying.iter().position(|held| *held == self.client)
        {
            state.replying.swap_remove(index);
        }
    }
}

enum Arrival<'a> {
    First(Slot<'a>, oneshot::Receiver<Offer>),
    Second(Replying<'a>, oneshot::Sender<Offer>),
}

/// How many paired clients may hold a worker until they take their reply. One network may
/// use three quarters of it.
fn reply_limit(capacity: usize) -> usize {
    capacity.max(8).saturating_mul(2)
}

fn arrive<'a>(
    table: &'a Table,
    ticket: &Arc<SignedTicket>,
    peer: PeerId,
    addr: SocketAddr,
    capacity: usize,
    per_peer: usize,
    per_ip: usize,
) -> Result<Arrival<'a>, NativeError> {
    let mut state = table.lock().map_err(|_| PathError::StaleConnection)?;
    let TableState {
        entries,
        replying,
        next_token,
    } = &mut *state;
    // Pairing frees the waiting slot, but a client that never takes its reply still holds
    // a worker. Allow for replies whose acknowledgement is on its way.
    let own = replying.iter().filter(|(other, _)| *other == peer);
    if own.count() >= per_peer.saturating_mul(2) {
        return Err(NativeError::ListenerBusy);
    }
    // Several identities must not add up to all workers. A waiter whose offer is taken is
    // about to reply as well.
    let network = source_network(addr.ip());
    let limit = reply_limit(capacity);
    let (mut total, mut here) = (0_usize, 0_usize);
    let paired = entries.values().filter(|waiting| waiting.offer.is_none());
    for held in replying
        .iter()
        .map(|(_, held)| *held)
        .chain(paired.map(|waiting| source_network(waiting.ip)))
    {
        total = total.saturating_add(1);
        here = here.saturating_add(usize::from(held == network));
    }
    if total >= limit || here >= limit / 4 * 3 {
        return Err(NativeError::ListenerBusy);
    }
    let id = ticket.payload.ticket_id;
    let previous = entries.get(&id);
    if previous.is_none()
        && (entries.len() >= capacity
            || entries.values().filter(|w| w.peer == peer).count() >= per_peer)
    {
        return Err(NativeError::ListenerBusy);
    }
    // Only new waiters and same-peer moves consume a slot at this IP.
    let ip = addr.ip();
    if previous.is_none_or(|first| first.peer == peer && first.ip != ip && &first.ticket == ticket)
        && entries.values().filter(|w| w.ip == ip).count() >= per_ip
    {
        return Err(NativeError::ListenerBusy);
    }
    match entries.entry(id) {
        Entry::Vacant(entry) => {
            let (offer, receive) = oneshot::channel();
            let token = next_token.wrapping_add(1);
            *next_token = token;
            entry.insert(Waiting {
                peer,
                ip: addr.ip(),
                ticket: Arc::clone(ticket),
                token,
                offer: Some(offer),
            });
            Ok(Arrival::First(Slot { table, id, token }, receive))
        }
        Entry::Occupied(mut entry) => {
            let first = entry.get_mut();
            if &first.ticket != ticket {
                return Err(NativeError::Quarantine);
            }
            if first.peer == peer {
                // A fresh TLS-authenticated registration from the same peer replaces
                // the stale parking slot (Wi-Fi switch or NAT rebinding).
                let (offer, receive) = oneshot::channel();
                let token = next_token.wrapping_add(1);
                *next_token = token;
                first.ip = addr.ip();
                first.token = token;
                // Dropping the old sender wakes the stale worker, whose Slot::drop
                // sees a different token and leaves the replacement intact.
                first.offer = Some(offer);
                return Ok(Arrival::First(Slot { table, id, token }, receive));
            }
            // Already taken if this peer registers again before the first one has noticed.
            let offer = first.offer.take().ok_or(NativeError::ListenerBusy)?;
            let replying = Replying::enter(table, replying, peer, addr.ip());
            Ok(Arrival::Second(replying, offer))
        }
    }
}

impl<'a> Arrival<'a> {
    /// Fails with `ListenerBusy` if a newer registration replaced one of the two, or if the
    /// other peer left. Neither is a denial, so the caller may retry with the same ticket.
    async fn exchange(
        self,
        observation: Observation,
    ) -> Result<(Observation, Replying<'a>), NativeError> {
        let addr = observation.addr;
        let (remote, replying) = match self {
            Self::First(slot, receive) => {
                let received = receive.await;
                let mut table = slot.table.lock().map_err(|_| PathError::StaleConnection)?;
                let Some(waiting) = table
                    .entries
                    .get(&slot.id)
                    .filter(|waiting| waiting.token == slot.token)
                else {
                    return Err(NativeError::ListenerBusy);
                };
                let (peer, ip) = (waiting.peer, waiting.ip);
                // The slot is still ours, so the table's owner cancelled the wait.
                let offer = received.map_err(|_| NativeError::Quarantine)?;
                offer
                    .confirm
                    .send(observation)
                    .map_err(|_| NativeError::ListenerBusy)?;
                let replying = Replying::enter(slot.table, &mut table.replying, peer, ip);
                (offer.observation, replying)
            }
            Self::Second(replying, sender) => {
                let (confirm, receive) = oneshot::channel();
                sender
                    .send(Offer {
                        observation,
                        confirm,
                    })
                    .map_err(|_| NativeError::ListenerBusy)?;
                let remote = receive.await.map_err(|_| NativeError::ListenerBusy)?;
                (remote, replying)
            }
        };
        // Both ends make this check. Two peers cannot share one address.
        if remote.addr == addr {
            return Err(NativeError::Quarantine);
        }
        Ok((remote, replying))
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::registry::AppScope;
    use fluxlink_proto::ticket::{
        AuditTraceId, PROTOCOL_VERSION, SignedTicket, TicketFlags, TicketId, TicketPayload,
    };

    use super::*;

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn signed(id: u8) -> Arc<SignedTicket> {
        Arc::new(SignedTicket::sign(
            "issuer".into(),
            TicketPayload {
                version: PROTOCOL_VERSION,
                ticket_id: TicketId([id; 16]),
                audit_trace_id: AuditTraceId([0; 16]),
                app_id: 1,
                policy_epoch: 1,
                flags: TicketFlags::empty(),
                initiator_pk: PeerId([1; 32]),
                responder_pk: PeerId([2; 32]),
                relay_target: RelayTarget::Direct,
                relay_instance: [0; 16],
                relay_quota_bytes: 0,
                punch_budget: 1,
                issued_at: 0,
                expires_at: 1,
                app_scope: AppScope::P2SP,
                app_claims: Vec::new(),
                binding: None,
            },
            &SigningKey::from_bytes(&[9; 32]),
        ))
    }

    fn addr(port: u16) -> SocketAddr {
        SocketAddr::from(([127, 0, 0, 1], port))
    }

    fn first<'a>(
        table: &'a Table,
        ticket: &Arc<SignedTicket>,
        peer: u8,
        port: u16,
        capacity: usize,
        per_peer: usize,
        per_ip: usize,
    ) -> Test<(Slot<'a>, oneshot::Receiver<Offer>)> {
        match arrive(
            table,
            ticket,
            PeerId([peer; 32]),
            addr(port),
            capacity,
            per_peer,
            per_ip,
        )? {
            Arrival::First(slot, receive) => Ok((slot, receive)),
            Arrival::Second(..) => Err("expected first registration".into()),
        }
    }

    #[test]
    fn source_slots_group_networks_and_leave_no_entry_behind() -> Test {
        let sources = Arc::new(Sources::default());
        let acquire = |ip: &str| -> Test<Option<SourceSlot>> {
            Ok(SourceSlot::acquire(&sources, ip.parse()?, 2))
        };
        let first = acquire("2001:db8::1")?.ok_or("first slot")?;
        let second = acquire("2001:db8::ffff:1")?.ok_or("second slot")?;
        assert!(acquire("2001:db8::2")?.is_none());
        let other = acquire("2001:db8:0:1::1")?.ok_or("another /64")?;
        drop(first);
        let third = acquire("2001:db8::3")?.ok_or("released slot")?;
        let v4 = acquire("192.0.2.1")?.ok_or("IPv4 slot")?;
        let mapped = acquire("::ffff:192.0.2.1")?.ok_or("mapped slot")?;
        assert!(acquire("192.0.2.1")?.is_none());
        assert!(acquire("192.0.2.2")?.is_some());
        drop((second, other, third, v4, mapped));
        assert!(sources.lock().map_err(|_| "poisoned")?.is_empty());
        Ok(())
    }

    #[test]
    fn untaken_replies_of_many_identities_are_bounded_per_network_and_in_total() -> Test {
        let table = Table::default();
        let pair = |id: u8, host: u8| {
            let ticket = signed(id);
            let from = SocketAddr::from(([192, 0, 2, host], 1));
            let arrive = |peer| arrive(&table, &ticket, PeerId([peer; 32]), from, 8, 2, 4);
            // Only the second client is left without its reply.
            let _first = arrive(id)?;
            match arrive(id.saturating_add(100))? {
                Arrival::Second(replying, _) => Ok(replying),
                Arrival::First(..) => Err(NativeError::Quarantine),
            }
        };
        let mut held = Vec::new();
        for id in 0..12 {
            held.push(pair(id, 1)?);
        }
        assert!(matches!(pair(12, 1), Err(NativeError::ListenerBusy)));
        for id in 12..16 {
            held.push(pair(id, 2)?);
        }
        assert!(matches!(pair(16, 3), Err(NativeError::ListenerBusy)));
        // Taking a reply returns its share.
        held.swap_remove(0);
        drop(pair(16, 1)?);
        drop(held);
        assert_eq!(table.lock().map_err(|_| "table lock")?.replying, []);
        Ok(())
    }

    struct AllowAll;

    impl crate::PolicyGuard for AllowAll {
        fn check_ticket(&self, _: &SignedTicket) -> crate::PolicyDecision {
            crate::PolicyDecision::Allow
        }

        fn check_content(&self, _: &fluxlink_proto::control::ContentId) -> crate::PolicyDecision {
            crate::PolicyDecision::Allow
        }
    }

    impl crate::SessionAuthorizer for AllowAll {
        fn authorize(&self, _: &SignedTicket, _: PeerId) -> crate::AuthDecision {
            crate::AuthDecision::Allow
        }
    }

    /// The observer's clock may be behind the issuer's, or was set back. Waiting helps then.
    #[test]
    fn a_ticket_from_the_future_is_a_temporary_refusal_unlike_an_expired_one() -> Test {
        let guards = SessionGuards {
            network: Arc::new(fluxlink_sock::DefaultNetworkPolicy),
            policy: Arc::new(AllowAll),
            authorizer: Arc::new(AllowAll),
            min_policy_epoch: 0,
            events: None,
        };
        let now = unix_time()?;
        for (issued, code) in [
            (now.saturating_add(3), Some(AppErrorCode::Unavailable)),
            (now.saturating_add(30), Some(AppErrorCode::Unavailable)),
            (now.saturating_sub(60), Some(AppErrorCode::PolicyDenied)),
            (now, None),
        ] {
            let mut payload = Arc::unwrap_or_clone(signed(1)).payload;
            payload.issued_at = issued;
            payload.expires_at = issued.saturating_add(60);
            payload.binding = Some(fluxlink_proto::ticket::ContentBinding {
                content_id: fluxlink_proto::control::ContentId {
                    blake3_root_hash: [9; 32],
                    total_bytes: 1024,
                },
                mapping_id: [10; 16],
            });
            let ticket =
                SignedTicket::sign("issuer".into(), payload, &SigningKey::from_bytes(&[9; 32]));
            let permit = Permit {
                guards: &guards,
                ticket: &ticket,
                until: Instant::now()
                    .checked_add(Duration::from_secs(5))
                    .ok_or("clock")?,
            };
            let refused = permit.authorize(PeerId([1; 32]), true).err();
            assert_eq!(refused.as_ref().map(denial_code), code, "{refused:?}");
        }
        Ok(())
    }

    #[test]
    fn replacement_cannot_move_into_a_full_ip() -> Test {
        let table = Mutex::new(TableState::default());
        let moving = signed(1);
        let occupied = signed(2);
        let (original, mut receive) = first(&table, &moving, 1, 1001, 4, 2, 1)?;
        let full = SocketAddr::from(([127, 0, 0, 2], 1002));
        let holder = arrive(&table, &occupied, PeerId([2; 32]), full, 4, 2, 1)?;
        assert!(matches!(
            arrive(&table, &moving, PeerId([1; 32]), full, 4, 2, 1),
            Err(NativeError::ListenerBusy)
        ));
        assert!(matches!(
            receive.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        drop(holder);
        let replacement = arrive(&table, &moving, PeerId([1; 32]), full, 4, 2, 1)?;
        assert!(matches!(replacement, Arrival::First(..)));
        assert!(matches!(
            receive.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        drop(original);
        Ok(())
    }

    #[tokio::test]
    async fn only_a_cancelled_wait_is_a_denial_not_a_replaced_one() -> Test {
        let table = Table::default();
        let ticket = signed(1);
        let seen = |port| {
            Ok::<_, &str>(Observation {
                addr: addr(port),
                until: Instant::now()
                    .checked_add(Duration::from_secs(1))
                    .ok_or("clock")?,
            })
        };
        let arrive = |peer, port| arrive(&table, &ticket, PeerId([peer; 32]), addr(port), 4, 4, 4);

        // Replaced before the other peer arrived.
        let old = arrive(1, 1001)?;
        let fresh = arrive(1, 1002)?;
        assert!(matches!(
            old.exchange(seen(1001)?).await,
            Err(NativeError::ListenerBusy)
        ));

        // Replaced between the other peer's offer and its confirmation.
        let mut second = pin!(arrive(2, 2001)?.exchange(seen(2001)?));
        let offered = poll_fn(|cx| std::task::Poll::Ready(second.as_mut().poll(cx))).await;
        assert!(offered.is_pending());
        let newest = arrive(1, 1003)?;
        assert!(matches!(
            fresh.exchange(seen(1002)?).await,
            Err(NativeError::ListenerBusy)
        ));
        assert!(matches!(second.await, Err(NativeError::ListenerBusy)));

        // Cancelled by the owner of the table, as after a revocation.
        for waiting in table.lock().map_err(|_| "table lock")?.entries.values_mut() {
            waiting.offer = None;
        }
        assert!(matches!(
            newest.exchange(seen(1003)?).await,
            Err(NativeError::Quarantine)
        ));

        // The second peer moved before the first one's task noticed its offer.
        let first = arrive(1, 1001)?;
        let moved = arrive(2, 2001)?;
        assert!(matches!(arrive(2, 2002), Err(NativeError::ListenerBusy)));
        drop((moved, first));

        // Two peers cannot share one address.
        let first = arrive(1, 1001)?;
        let second = arrive(2, 1001)?;
        let both = tokio::join!(first.exchange(seen(1001)?), second.exchange(seen(1001)?));
        assert!(matches!(
            both,
            (Err(NativeError::Quarantine), Err(NativeError::Quarantine))
        ));
        Ok(())
    }

    #[test]
    fn parked_capacity_peer_ip_limits_and_replacement_tokens_hold() -> Test {
        let peers: Table = Mutex::new(TableState::default());
        let a = signed(1);
        let b = signed(2);
        let c = signed(3);
        let (peer_slot, _) = first(&peers, &a, 1, 1001, 4, 1, 4)?;
        assert!(matches!(
            first(&peers, &b, 1, 1002, 4, 1, 4),
            Err(error) if matches!(error.downcast_ref::<NativeError>(), Some(NativeError::ListenerBusy))
        ));
        drop(peer_slot);

        let by_ip: Table = Mutex::new(TableState::default());
        let (ip_slot, _) = first(&by_ip, &a, 1, 1001, 4, 4, 1)?;
        assert!(matches!(
            first(&by_ip, &b, 2, 1002, 4, 4, 1),
            Err(error) if matches!(error.downcast_ref::<NativeError>(), Some(NativeError::ListenerBusy))
        ));
        drop(ip_slot);

        let capacity: Table = Mutex::new(TableState::default());
        let (keep_a, _) = first(&capacity, &a, 1, 1001, 2, 2, 2)?;
        let (keep_b, _) = first(&capacity, &b, 2, 1002, 2, 2, 2)?;
        assert!(matches!(
            first(&capacity, &c, 3, 1003, 2, 2, 2),
            Err(error) if matches!(error.downcast_ref::<NativeError>(), Some(NativeError::ListenerBusy))
        ));
        drop((keep_a, keep_b));

        let stale: Table = Mutex::new(TableState::default());
        let (old, mut old_rx) = first(&stale, &a, 1, 1001, 4, 1, 4)?;
        let (fresh, fresh_rx) = first(&stale, &a, 1, 1003, 4, 1, 4)?;
        assert!(matches!(
            old_rx.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
        drop(old);
        assert!(
            stale
                .lock()
                .map_err(|_| "table lock")?
                .entries
                .contains_key(&TicketId([1; 16]))
        );
        drop((fresh, fresh_rx));
        assert!(stale.lock().map_err(|_| "table lock")?.entries.is_empty());
        Ok(())
    }
}
