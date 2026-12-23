use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, TcpListener, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use fluxlink_path::PathError;
use fluxlink_path::mux::multiplex;
use fluxlink_path::nat_probe::{PROBE, ProbeMode};
use fluxlink_path::native::{NativeError, SessionGuards};
use fluxlink_path::relay_control::{
    ATTACH, AddressChallenge, HopKeys, MAX_ATTACH, MOVED, PEER, PeerAddress, RENEW,
};
use fluxlink_path::rendezvous::{OBSERVER_TIMEOUT, REGISTER};
use fluxlink_path::rpk::{Identity, authenticated_peer};
use fluxlink_path::{ConnectionPath, build_endpoint_config, build_transport_config};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketFlags};
use fluxlink_proto::wire::FRAME_NAT_PROBE;
use fluxlink_relay::{AuditSink, RelayError, RelaySessionId};
use fluxlink_sock::MappedAddr;
use noq::{
    AsyncUdpSocket, Connection, Endpoint, Incoming, PathId, ReadError, ReadExactError,
    ReadToEndError, RecvStream, SendStream, VarInt, WriteError,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, sleep, timeout};

use crate::control::{Command, MAX_COMMAND, activation_instance};
use crate::nat_probe::{Alternates, MAX_GRANTS, Probes};
use crate::registry::{MAX_PENDING, Registration, Registry, Shared, at_capacity};
use crate::tunnel::{self, Egress};
use crate::{ConfigError, NatProbeListen, RvConfig, ServiceError, WsCertificate};

const HANDSHAKES: usize = 64;
// Leave slots for other peers and the controller when one source never registers.
const HANDSHAKES_PER_SOURCE: usize = HANDSHAKES / 4;
const CONTROLLERS: usize = 4;
/// Room for the largest command and one excess byte, so that it needs no further credit.
const COMMAND_WINDOW: u32 = 1024 * 1024 + 1;
const _: () = assert!(COMMAND_WINDOW as usize > MAX_COMMAND);
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_TIMEOUT: Duration = Duration::from_secs(8);
/// Pause after a refused request. It bounds the signature checks and address challenges
/// that a peer can cause.
const REFUSAL_BACKOFF: Duration = Duration::from_secs(1);
/// Time for a peer to return the nonce from its new address.
const CHALLENGE_TIMEOUT: Duration = Duration::from_secs(1);
/// Time for the endpoint to say goodbye before the tunnels under it close.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(1);

/// Aggregate diagnostics only. No address, identity, ticket or key is retained here.
#[derive(Debug, Default)]
pub struct ServerStats {
    forwarded: AtomicU64,
    dropped: AtomicU64,
    refused: AtomicU64,
    probed: AtomicU64,
}

impl ServerStats {
    pub fn forwarded_packets(&self) -> u64 {
        self.forwarded.load(Ordering::Relaxed)
    }
    pub fn dropped_packets(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    /// QUIC connections, and `WebSocket` tunnels that failed or were over a limit.
    pub fn refused_connections(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
    pub(crate) fn count_refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }
    /// Replies to NAT probe frames, from any listener. Refused frames count as dropped.
    pub fn nat_probe_replies(&self) -> u64 {
        self.probed.load(Ordering::Relaxed)
    }
}

/// Admissions by source. Every entry is held by at least one global slot, so the map never
/// outgrows their number.
pub(crate) struct Sources {
    counts: Mutex<HashMap<IpAddr, usize>>,
    /// Largest count of one source.
    limit: usize,
}

impl Sources {
    pub(crate) fn new(limit: usize) -> Self {
        Self {
            counts: Mutex::default(),
            limit,
        }
    }
}

/// One source is an IPv4 address or an IPv6 /64, the usual allocation to one host.
pub(crate) fn source(addr: SocketAddr) -> IpAddr {
    match addr.ip().to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// A global slot and the source's share of them, released together on drop.
pub(crate) struct Admission {
    sources: Arc<Sources>,
    source: IpAddr,
    _slot: OwnedSemaphorePermit,
}

impl Admission {
    pub(crate) fn acquire(
        slots: &Arc<Semaphore>,
        sources: &Arc<Sources>,
        addr: SocketAddr,
    ) -> Option<Self> {
        let slot = Arc::clone(slots).try_acquire_owned().ok()?;
        let source = source(addr);
        let mut counts = sources.counts.lock().ok()?;
        let count = counts.entry(source).or_default();
        if *count >= sources.limit {
            return None;
        }
        *count = count.saturating_add(1);
        drop(counts);
        Some(Self {
            sources: Arc::clone(sources),
            source,
            _slot: slot,
        })
    }
}

impl Drop for Admission {
    fn drop(&mut self) {
        if let Ok(mut counts) = self.sources.counts.lock()
            && let Entry::Occupied(mut entry) = counts.entry(self.source)
        {
            if *entry.get() <= 1 {
                entry.remove();
            } else {
                *entry.get_mut() = entry.get().saturating_sub(1);
            }
        }
    }
}

/// Passive until a pinned controller activates this specific TLS connection with a
/// current signed snapshot. Losing the in-memory ledger requires a new activation.
pub struct RelayServer {
    endpoint: Endpoint,
    /// Listeners for NAT probes on another port and on another address.
    alternate_port: Option<Endpoint>,
    alternate_ip: Option<Endpoint>,
    probes: Arc<Probes>,
    /// The primary socket and the tunnels, for frames that are not QUIC.
    outbound: Egress,
    /// Accepts tunnels to the primary endpoint.
    tunnel_listener: Option<tunnel::Listener>,
    pub(crate) registry: Shared,
    controller: PeerId,
    identity: PeerId,
    stats: Arc<ServerStats>,
    worker_limit: usize,
}

/// Which requests a listener serves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    Primary,
    /// NAT probes only. The data plane and every other operation belong to the primary.
    Alternate,
}

/// State shared by all connection workers.
struct Workers {
    controller: PeerId,
    controllers: Arc<Semaphore>,
    registry: Shared,
    guards: SessionGuards,
    probes: Arc<Probes>,
    outbound: Egress,
}

fn wrap(socket: UdpSocket) -> Result<Box<dyn AsyncUdpSocket>, ServiceError> {
    let runtime = noq::default_runtime().ok_or(ServiceError::Unavailable)?;
    Ok(runtime.wrap_udp_socket(socket)?)
}

fn listen(
    socket: Box<dyn AsyncUdpSocket>,
    identity: &Identity,
    receive: impl FnMut(SocketAddr, &mut [u8]) + Send + Sync + 'static,
) -> Result<Endpoint, ServiceError> {
    let runtime = noq::default_runtime().ok_or(ServiceError::Unavailable)?;
    let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
    let window = VarInt::from_u32(16 * 1024 + 2);
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(1))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        // The connection window bounds every peer until `manage` admits a controller.
        .receive_window(window)
        // Tells a peer its external address, which it can offer for a direct path.
        .send_observed_address_reports(true)
        .stream_receive_window(VarInt::from_u32(COMMAND_WINDOW));
    // Clients may change their address. That moves only the control connection: `register`,
    // NAT probes and relayed data stay with the address that was proved for them.
    let mut server = identity.server_config(None, transport)?;
    server
        .max_incoming(HANDSHAKES)
        .incoming_buffer_size(16 * 1024)
        .incoming_buffer_size_total(1024 * 1024);
    let (socket, _) = multiplex(socket, receive);
    Ok(Endpoint::new_with_abstract_socket(
        build_endpoint_config(),
        Some(server),
        socket,
        runtime,
    )?)
}

async fn accept(endpoint: Option<&Endpoint>) -> Option<Incoming> {
    match endpoint {
        Some(endpoint) => endpoint.accept().await,
        None => std::future::pending().await,
    }
}

impl fmt::Debug for RelayServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelayServer")
            .field("stats", &self.stats)
            .finish_non_exhaustive()
    }
}

impl RelayServer {
    /// Use a dedicated UDP socket. `audit` must be bounded, nonblocking and non-reentrant.
    pub fn new(
        config: RvConfig,
        socket: UdpSocket,
        identity: &Identity,
        audit: Box<dyn AuditSink>,
    ) -> Result<Self, ServiceError> {
        config.validate()?;
        let controller = config.controller.ok_or(ConfigError::InvalidConfiguration(
            "a relay requires a pinned controller",
        ))?;
        if controller == identity.peer_id() || socket.local_addr()? != config.udp_listen {
            return Err(ConfigError::InvalidConfiguration(
                "controller must be distinct and socket must match udp-listen",
            )
            .into());
        }
        let worker_limit = config
            .max_sessions
            .saturating_mul(2)
            .saturating_add(HANDSHAKES + CONTROLLERS + 2 * MAX_PENDING + MAX_GRANTS);
        let registry = Arc::new(Mutex::new(Registry::new(config, identity.peer_id(), audit)));
        let stats = Arc::new(ServerStats::default());
        let probes = Arc::new(Probes::default());
        socket.set_nonblocking(true)?;
        let probing = socket.try_clone()?;
        let (socket, outbound) = tunnel::bridge(socket.try_clone()?, wrap(socket)?);
        let frames = outbound.try_clone()?;
        let route = Arc::clone(&registry);
        let counts = Arc::clone(&stats);
        let answers = Arc::clone(&probes);
        let endpoint = listen(socket, identity, move |src, frame| {
            let (served, counter) = if frame.first() == Some(&FRAME_NAT_PROBE) {
                let now = std::time::Instant::now();
                // A tunnel has no NAT to probe, and its address must not reach the socket.
                let served = !MappedAddr::is_in_mapped_prefix(src)
                    && answers.answer(&probing, src, frame, now);
                (served, &counts.probed)
            } else {
                (forward(&route, &frames, src, frame), &counts.forwarded)
            };
            let counter = if served { counter } else { &counts.dropped };
            counter.fetch_add(1, Ordering::Relaxed);
        })?;
        Ok(Self {
            endpoint,
            alternate_port: None,
            alternate_ip: None,
            probes,
            outbound,
            tunnel_listener: None,
            registry,
            controller,
            identity: identity.peer_id(),
            stats,
            worker_limit,
        })
    }

    /// Also answer NAT probes from `port`, bound to another port of the primary address, and
    /// from `ip`, bound to another address. The sockets must satisfy [`NatProbeListen`] and
    /// `identity` must be the one of this server. Without this call, clients still learn their
    /// observed address, but no filtering behavior. Like the primary listener, a listener that
    /// fails ends [`Self::run`].
    pub fn with_nat_probe(
        mut self,
        identity: &Identity,
        port: UdpSocket,
        ip: Option<UdpSocket>,
    ) -> Result<Self, ServiceError> {
        NatProbeListen {
            alternate_port: port.local_addr()?,
            alternate_ip: ip.as_ref().map(UdpSocket::local_addr).transpose()?,
        }
        .validate(self.endpoint.local_addr()?)?;
        if identity.peer_id() != self.identity || self.alternate_port.is_some() {
            return Err(ConfigError::InvalidConfiguration(
                "NAT probe listeners require the relay's identity and one call",
            )
            .into());
        }
        port.set_nonblocking(true)?;
        if let Some(ip) = &ip {
            ip.set_nonblocking(true)?;
        }
        let alternates = Alternates {
            port: port.try_clone()?,
            ip: ip.as_ref().map(UdpSocket::try_clone).transpose()?,
        };
        // Private frames are for the primary socket. Here they would reveal nothing new.
        self.alternate_port = Some(listen(wrap(port)?, identity, |_, _| {})?);
        self.alternate_ip = ip
            .map(|ip| listen(wrap(ip)?, identity, |_, _| {}))
            .transpose()?;
        self.probes
            .alternates
            .set(alternates)
            .map_err(|_| ServiceError::Unavailable)?;
        Ok(self)
    }

    /// Also accept relay tunnels over `WebSocket` from `listener`, for peers that cannot use
    /// UDP. A tunnel carries only the attachment to a relay session and its data, with the
    /// same authentication as over UDP. Its peer may use either.
    ///
    /// Without `tls`, the listener must have a loopback address and belongs behind a proxy
    /// that terminates TLS. All clients then share the proxy's address, so that the proxy
    /// must limit the connections of each one.
    pub fn with_ws_relay(
        mut self,
        listener: TcpListener,
        tls: Option<&WsCertificate>,
    ) -> Result<Self, ServiceError> {
        crate::config::validate_ws(listener.local_addr()?, tls.is_some())?;
        if self.tunnel_listener.is_some() {
            return Err(
                ConfigError::InvalidConfiguration("only one WebSocket listener is served").into(),
            );
        }
        self.tunnel_listener = Some(tunnel::Listener::new(listener, tls)?);
        Ok(self)
    }

    pub fn stats(&self) -> Arc<ServerStats> {
        Arc::clone(&self.stats)
    }

    /// Serve until shutdown or a fatal local error. A failed peer admission never
    /// terminates the listener. Cancelling this future also revokes every allocation.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ServiceError> {
        let handshakes = Arc::new(Semaphore::new(HANDSHAKES));
        let sources = Arc::new(Sources::new(HANDSHAKES_PER_SOURCE));
        let tunnels = self.outbound.tunnels();
        let (stop, stopping) = watch::channel(());
        let tunnelling = async {
            match &self.tunnel_listener {
                Some(listener) => listener.serve(tunnels, &self.stats, stopping).await,
                None => std::future::pending().await,
            }
        };
        tokio::pin!(tunnelling);
        let shared = Arc::new(Workers {
            controller: self.controller,
            controllers: Arc::new(Semaphore::new(CONTROLLERS)),
            registry: Arc::clone(&self.registry),
            guards: Registry::direct_guards(&self.registry),
            probes: Arc::clone(&self.probes),
            outbound: self.outbound.try_clone()?,
        });
        let mut workers = JoinSet::new();
        let mut clock = interval(Duration::from_secs(1));
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        loop {
            let (offered, role) = tokio::select! {
                () = &mut shutdown => break,
                _ = clock.tick() => {
                    let pruned = self
                        .registry
                        .lock()
                        .map_err(|_| ServiceError::Unavailable)?
                        .prune(now()?);
                    match pruned {
                        // Every operation is refused until the clock catches up. Stopping
                        // here would lose the ledger and invalidate all issued tickets.
                        Ok(_) | Err(ServiceError::Relay(RelayError::ClockRollback)) => {}
                        Err(error) => return Err(error),
                    }
                    continue;
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    if matches!(joined, Some(Err(_))) { return Err(ServiceError::Unavailable); }
                    continue;
                }
                offered = self.endpoint.accept() => (offered, Role::Primary),
                offered = accept(self.alternate_port.as_ref()) => (offered, Role::Alternate),
                offered = accept(self.alternate_ip.as_ref()) => (offered, Role::Alternate),
                // It ends only on request.
                () = &mut tunnelling => return Err(ServiceError::Unavailable),
            };
            let incoming = offered.ok_or(ServiceError::Unavailable)?;
            let addr = incoming.remote_address();
            // TCP has already proved the address of a tunnel.
            if !incoming.remote_address_validated() && !MappedAddr::is_in_mapped_prefix(addr) {
                let _retry = incoming.retry();
                continue;
            }
            // All listeners share one budget, so that probes cannot add to the load.
            let admission = tunnels
                .origin(addr)
                .and_then(|origin| Admission::acquire(&handshakes, &sources, origin))
                .filter(|_| workers.len() < self.worker_limit);
            let Some(admission) = admission else {
                self.stats.refused.fetch_add(1, Ordering::Relaxed);
                incoming.refuse();
                continue;
            };
            let shared = Arc::clone(&shared);
            let stats = Arc::clone(&self.stats);
            workers.spawn(async move {
                if handle(incoming, admission, &shared, role).await.is_err() {
                    stats.refused.fetch_add(1, Ordering::Relaxed);
                }
            });
        }
        self.close();
        workers.shutdown().await;
        if self.tunnel_listener.is_some() {
            let _busy = timeout(CLOSE_TIMEOUT, self.endpoint.wait_idle()).await;
            drop(stop);
            let _abandoned = timeout(tunnel::DRAIN_TIMEOUT, tunnelling).await;
        }
        Ok(())
    }

    fn close(&self) {
        let alternates = [&self.alternate_port, &self.alternate_ip];
        for endpoint in alternates.into_iter().flatten().chain([&self.endpoint]) {
            endpoint.close(VarInt::from_u32(0), b"shutdown");
        }
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.close();
        if let Ok(mut registry) = self.registry.lock() {
            registry.shutdown();
        }
    }
}

pub(crate) fn validate_controller(controller: PeerId) -> Result<(), ConfigError> {
    if VerifyingKey::from_bytes(controller.as_bytes())
        .is_ok_and(|key| !key.is_weak() && key.to_edwards().compress().to_bytes() == controller.0)
    {
        Ok(())
    } else {
        Err(ConfigError::InvalidConfiguration(
            "invalid Ed25519 controller key",
        ))
    }
}

pub(crate) fn now() -> Result<i64, ServiceError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .ok_or(ServiceError::Unavailable)
}

fn forward(registry: &Shared, outbound: &Egress, src: SocketAddr, frame: &mut [u8]) -> bool {
    // Never stall the QUIC receive loop on policy verification. Keep the lock through
    // the nonblocking send so a completed policy update is also a forwarding barrier.
    let (Ok(mut state), Ok(time)) = (registry.try_lock(), now()) else {
        return false;
    };
    let Ok(dst) = state.route(src, frame, time) else {
        return false;
    };
    outbound.send(frame, dst)
}

async fn handle(
    incoming: Incoming,
    admission: Admission,
    shared: &Workers,
    role: Role,
) -> Result<(), ServiceError> {
    let addr = incoming.remote_address();
    let connection = timeout(HANDSHAKE_TIMEOUT, async {
        let connection = incoming.await.map_err(|_| ServiceError::Transport)?;
        connection
            .handshake_confirmed()
            .await
            .map_err(|_| ServiceError::Transport)?;
        Ok::<_, ServiceError>(connection)
    })
    .await
    .map_err(|_| ServiceError::Timeout)??;
    let peer = authenticated_peer(&connection)?;
    // Keeps the tunnel open under this connection.
    let _user = shared.outbound.tunnels().enter(addr);
    let result = if role == Role::Primary && peer == shared.controller {
        let _supervisor = shared
            .controllers
            .try_acquire()
            .map_err(|_| ServiceError::Unavailable)?;
        drop(admission);
        manage(&connection, &shared.registry).await
    } else {
        participate(&connection, peer, addr, admission, shared, role).await
    };
    if let Err(error) = &result {
        refuse(&connection, error);
    } else {
        connection.close(VarInt::from_u32(0), b"detached");
    }
    result
}

fn refuse(connection: &Connection, error: &ServiceError) {
    connection.close(VarInt::from_u32(close_code(error)), b"refused");
}

fn registration_error(error: NativeError) -> ServiceError {
    match error {
        NativeError::AuthorizationTimeout => ServiceError::Timeout,
        NativeError::ListenerBusy => ServiceError::Unavailable,
        NativeError::Path(denied @ PathError::AuthorizationDenied { .. }) => denied.into(),
        _ => ServiceError::Rejected,
    }
}

fn close_code(error: &ServiceError) -> u32 {
    match error {
        ServiceError::Timeout => OBSERVER_TIMEOUT,
        // A ticket is in use until its previous session has closed, so a retry can succeed.
        // Likewise the relay serves again once the clock has caught up with a rollback.
        ServiceError::Unavailable
        | ServiceError::Relay(RelayError::TicketInUse | RelayError::ClockRollback) => {
            AppErrorCode::Unavailable.as_u32()
        }
        ServiceError::Relay(error) if at_capacity(error) => AppErrorCode::Unavailable.as_u32(),
        // Both are decided only after the ticket's signature has been verified.
        ServiceError::Relay(RelayError::Revoked { code, .. })
        | ServiceError::Path(PathError::AuthorizationDenied { code, .. }) => code.as_u32(),
        _ => AppErrorCode::PolicyDenied.as_u32(),
    }
}

async fn participate(
    connection: &Connection,
    peer: PeerId,
    addr: SocketAddr,
    admission: Admission,
    shared: &Workers,
    role: Role,
) -> Result<(), ServiceError> {
    let registry = &shared.registry;
    let (mut send, message) = timeout(HANDSHAKE_TIMEOUT, async {
        let (send, mut receive) = connection
            .accept_bi()
            .await
            .map_err(|_| ServiceError::Transport)?;
        if u64::from(receive.id()) != 0 || receive.is_0rtt() {
            return Err(ServiceError::Rejected);
        }
        let message = receive
            .read_to_end(MAX_ATTACH)
            .await
            .map_err(|_| ServiceError::InvalidCommand)?;
        Ok::<_, ServiceError>((send, message))
    })
    .await
    .map_err(|_| ServiceError::Timeout)??;
    // Every other operation is about the peer's UDP address, which a tunnel does not have.
    if MappedAddr::is_in_mapped_prefix(addr) && message.first() != Some(&ATTACH) {
        return Err(ServiceError::Rejected);
    }
    if message.first() == Some(&PROBE) {
        let mode = ProbeMode::decode(&message).ok_or(ServiceError::InvalidCommand)?;
        // Stay passive until activation, as for every other operation.
        registry
            .lock()
            .map_err(|_| ServiceError::Unavailable)?
            .rendezvous()?;
        let primary = role == Role::Primary;
        return crate::nat_probe::serve(
            &shared.probes,
            connection,
            addr,
            admission,
            &mut send,
            mode,
            primary,
        )
        .await;
    }
    if role == Role::Alternate {
        return Err(ServiceError::Rejected);
    }
    if message.first() == Some(&REGISTER) {
        // An inactive registry has no trusted policy yet. This is a denial,
        // not a full observer table; only register() can report slot pressure.
        let observer = registry
            .lock()
            .map_err(|_| ServiceError::Unavailable)?
            .rendezvous()
            .map_err(|_| ServiceError::Rejected)?;
        // The observer bounds registrations separately. Do not let parked clients
        // consume the handshake slots needed for live controller updates.
        drop(admission);
        let until = Instant::now()
            .checked_add(PAIR_TIMEOUT)
            .ok_or(ServiceError::Timeout)?;
        return observer
            .register(&shared.guards, peer, addr, send, message, until)
            .await
            .map_err(registration_error);
    }
    let body = message
        .strip_prefix(&[ATTACH])
        .ok_or(ServiceError::InvalidCommand)?;
    let ticket = SignedTicket::decode(body)?;
    drop(message);
    if ticket.payload.relay_target == RelayTarget::Direct || !permits(&ticket, addr) {
        return Err(ServiceError::Rejected);
    }
    // Close before dropping the stream: its implicit FIN could arrive ahead of the code.
    relay(connection, &mut send, peer, addr, admission, shared, ticket)
        .await
        .inspect_err(|error| refuse(connection, error))
}

/// Whether the ticket's holder may use it from `addr`. A tunnel needs the issuer's consent.
fn permits(ticket: &SignedTicket, addr: SocketAddr) -> bool {
    !MappedAddr::is_in_mapped_prefix(addr)
        || ticket
            .payload
            .flags
            .contains(TicketFlags::ALLOW_TCP_FALLBACK)
}

async fn relay(
    connection: &Connection,
    send: &mut SendStream,
    peer: PeerId,
    addr: SocketAddr,
    admission: Admission,
    shared: &Workers,
    ticket: SignedTicket,
) -> Result<(), ServiceError> {
    let mut key = [0; 32];
    let may_punch = ticket.payload.punch_budget != 0;
    let (registration, grant) =
        Registration::begin(&shared.registry, peer, addr, ticket, now, |ticket| {
            let keys = HopKeys::derive(connection, ticket)?;
            key = keys.from_relay;
            Ok(keys)
        })?;
    drop(admission);
    let mut grant = tokio::select! {
        biased;
        // STOP_SENDING cancels a pending attach even if its connection stays open.
        _ = send.stopped() => return Ok(()),
        result = timeout(PAIR_TIMEOUT, grant) => result
            .map_err(|_| ServiceError::Timeout)?
            // This peer's ticket or the relay's policy lease expired while it was waiting.
            .map_err(|_| ServiceError::Rejected)??,
    };
    let response = grant.id.0.to_be_bytes();
    tokio::select! {
        biased;
        code = ended(&mut grant.ended) => {
            close_ended(connection, code);
            return Ok(());
        }
        result = timeout(HANDSHAKE_TIMEOUT, async {
            send.write_all(&response).await.map_err(|_| ServiceError::Transport)?;
            send.finish().map_err(|_| ServiceError::Transport)?;
            // finish() alone can succeed after a concurrent STOP_SENDING.
            match send.stopped().await {
                Ok(None) => Ok(()),
                _ => Err(ServiceError::Transport),
            }
        }) => result.map_err(|_| ServiceError::Timeout)??,
    }
    let mut attached = Attached {
        connection,
        registration: &registration,
        outbound: &shared.outbound,
        id: grant.id,
        peer,
        key,
        may_punch,
        generation: 0,
    };
    loop {
        let request = async {
            // This fails only once the connection closes.
            let Ok((send, receive)) = connection.accept_bi().await else {
                return Ok(false);
            };
            attached.serve(send, receive).await?;
            Ok::<_, ServiceError>(true)
        };
        tokio::select! {
            biased;
            code = ended(&mut grant.ended) => {
                close_ended(connection, code);
                return Ok(());
            }
            open = request => if !open? {
                return Ok(());
            }
        }
    }
}

/// The remaining bytes of a request, or `None` if the peer has reset it.
async fn rest(receive: &mut RecvStream, limit: usize) -> Result<Option<Vec<u8>>, ServiceError> {
    match timeout(HANDSHAKE_TIMEOUT, receive.read_to_end(limit))
        .await
        .map_err(|_| ServiceError::Timeout)?
    {
        Ok(message) => Ok(Some(message)),
        Err(ReadToEndError::Read(ReadError::Reset(_))) => Ok(None),
        Err(_) => Err(ServiceError::InvalidCommand),
    }
}

/// One peer of a running session.
struct Attached<'a> {
    connection: &'a Connection,
    registration: &'a Registration,
    outbound: &'a Egress,
    id: RelaySessionId,
    peer: PeerId,
    key: [u8; 32],
    /// Whether the ticket of the attach has a punch budget. A renewal does not change this.
    may_punch: bool,
    /// Counts the addresses of this peer's hop.
    generation: u64,
}

impl Attached<'_> {
    /// Serve one request. Only a malformed one is an error that ends the session. One that
    /// the peer resets has been given up.
    async fn serve(
        &mut self,
        mut send: SendStream,
        mut receive: RecvStream,
    ) -> Result<(), ServiceError> {
        let mut kind = [0];
        match timeout(HANDSHAKE_TIMEOUT, receive.read_exact(&mut kind))
            .await
            .map_err(|_| ServiceError::Timeout)?
        {
            Ok(()) => {}
            Err(ReadExactError::ReadError(ReadError::Reset(_))) => return Ok(()),
            Err(_) => return Err(ServiceError::InvalidCommand),
        }
        let result = match kind {
            [RENEW] => {
                let Some(ticket) = rest(&mut receive, MAX_ATTACH).await? else {
                    return Ok(());
                };
                let ticket = SignedTicket::decode(&ticket)?;
                if permits(&ticket, self.address()?) {
                    self.registration
                        .renew(self.id, self.peer, &ticket, now)
                        .map(|()| None)
                } else {
                    Err(ServiceError::Rejected)
                }
            }
            [MOVED] => self.confirm_address(&mut receive).await.map(|()| None),
            [PEER] => {
                if rest(&mut receive, 0).await?.is_none() {
                    return Ok(());
                }
                self.peer_address()
                    .map(|address| Some(PeerAddress(address).encode()))
            }
            _ => return Err(ServiceError::Rejected),
        };
        let refusal = result
            .as_ref()
            .err()
            .map(|error| close_code(error).to_be_bytes());
        let response = match (&refusal, &result) {
            (Some(code), _) => code.as_slice(),
            (None, Ok(Some(address))) => address.as_slice(),
            (None, _) => &[0; 4],
        };
        let answered = timeout(HANDSHAKE_TIMEOUT, async {
            match send.write_all(response).await {
                Ok(()) => send.finish().map_err(|_| ServiceError::Transport),
                // The peer dropped this request, not its session.
                Err(WriteError::Stopped(_)) => Ok(()),
                Err(_) => Err(ServiceError::Transport),
            }
        })
        .await
        .map_err(|_| ServiceError::Timeout)?;
        if refusal.is_some() {
            sleep(REFUSAL_BACKOFF).await;
            // The peer may have given up on a request that failed.
            return Ok(());
        }
        answered
    }

    /// The connection's current address.
    fn address(&self) -> Result<SocketAddr, ServiceError> {
        self.connection
            .path(PathId::ZERO)
            .and_then(|path| path.remote_address().ok())
            .ok_or(ServiceError::Unavailable)
    }

    /// The validated address of the other peer, for a direct path.
    fn peer_address(&self) -> Result<SocketAddr, ServiceError> {
        if !self.may_punch {
            return Err(ServiceError::Rejected);
        }
        let addr = self.registration.peer_address(self.id, self.peer, now)?;
        // A tunnel's address means nothing outside this process.
        if MappedAddr::is_in_mapped_prefix(addr) {
            return Err(ServiceError::Rejected);
        }
        Ok(addr)
    }

    /// Sends relayed data to the connection's current address once the peer has shown that
    /// it receives there.
    async fn confirm_address(&mut self, receive: &mut RecvStream) -> Result<(), ServiceError> {
        let addr = self.address()?;
        // A session cannot move into a tunnel: the ticket was not checked for that.
        if MappedAddr::is_in_mapped_prefix(addr) {
            return Err(ServiceError::Rejected);
        }
        let challenge = AddressChallenge::new().map_err(|_| ServiceError::Unavailable)?;
        // One small packet per request, so this cannot amplify. A lost one times out.
        if !self
            .outbound
            .send(&challenge.frame(&self.key, self.id.0)?, addr)
        {
            return Err(ServiceError::Unavailable);
        }
        let mut answer = [0; AddressChallenge::LEN];
        timeout(CHALLENGE_TIMEOUT, receive.read_exact(&mut answer))
            .await
            .map_err(|_| ServiceError::Unavailable)?
            .map_err(|_| ServiceError::Unavailable)?;
        if !challenge.confirms(&answer) {
            return Err(ServiceError::Rejected);
        }
        let generation = self
            .generation
            .checked_add(1)
            .ok_or(ServiceError::Unavailable)?;
        self.registration
            .rebind(self.id, self.peer, addr, generation, now)?;
        self.generation = generation;
        Ok(())
    }
}

/// Wait for the session's end. `None` means that the other peer left.
async fn ended(end: &mut watch::Receiver<Option<AppErrorCode>>) -> Option<AppErrorCode> {
    end.changed().await.ok()?;
    *end.borrow_and_update()
}

/// Tell the peer why the relay ended its session. The first close decides what it sees.
/// Call this before the reply stream is dropped, or its implicit FIN could arrive first.
fn close_ended(connection: &Connection, code: Option<AppErrorCode>) {
    match code {
        Some(code) => connection.close(VarInt::from_u32(code.as_u32()), b"ended"),
        None => connection.close(VarInt::from_u32(0), b"detached"),
    }
}

async fn manage(connection: &Connection, registry: &Shared) -> Result<(), ServiceError> {
    // Credit used by earlier commands is returned late. One stream at a time still limits
    // the buffered data to a single command.
    connection.set_receive_window(VarInt::from_u32(2 * COMMAND_WINDOW));
    loop {
        let Ok((mut send, mut receive)) = connection.accept_bi().await else {
            return Ok(());
        };
        if receive.is_0rtt() {
            return Err(ServiceError::Rejected);
        }
        let message = timeout(COMMAND_TIMEOUT, receive.read_to_end(MAX_COMMAND))
            .await
            .map_err(|_| ServiceError::Timeout)?
            .map_err(|_| ServiceError::InvalidCommand)?;
        let result = Command::decode(&message).and_then(|command| {
            let fresh = if let Command::Activate(activation) = &command {
                Some(activation_instance(connection, &activation.target)?)
            } else {
                None
            };
            registry
                .lock()
                .map_err(|_| ServiceError::Unavailable)?
                .command(command, fresh, now()?)
        });
        let encoded = result.as_ref().ok().map(crate::RelayStatus::encode);
        let response = encoded
            .as_ref()
            .map_or([1].as_slice(), |status| status.as_slice());
        match timeout(COMMAND_TIMEOUT, send.write_all(response))
            .await
            .map_err(|_| ServiceError::Timeout)?
        {
            Ok(()) => send.finish().map_err(|_| ServiceError::Transport)?,
            // The controller dropped this request, not its connection.
            Err(WriteError::Stopped(_)) => {}
            Err(_) => return Err(ServiceError::Transport),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_is_bounded_per_canonical_source_and_released_on_cancellation()
    -> Result<(), Box<dyn std::error::Error>> {
        let slots = Arc::new(Semaphore::new(HANDSHAKES));
        let sources = Arc::new(Sources::new(HANDSHAKES_PER_SOURCE));
        let acquire = |addr: &str| {
            Ok::<_, std::net::AddrParseError>(Admission::acquire(&slots, &sources, addr.parse()?))
        };
        for (addr, alias, other) in [
            ("192.0.2.1:1", "[::ffff:192.0.2.1]:2", "192.0.2.2:1"),
            (
                "[2001:db8::1]:1",
                "[2001:db8::ffff:1]:2",
                "[2001:db8:0:1::1]:1",
            ),
        ] {
            let mut held = (0..HANDSHAKES_PER_SOURCE)
                .map(|_| acquire(addr)?.ok_or_else(|| "source refused early".into()))
                .collect::<Result<Vec<_>, Box<dyn std::error::Error>>>()?;
            assert!(acquire(alias)?.is_none());
            assert!(acquire(other)?.is_some());
            // A refusal must not leak a global slot either.
            assert_eq!(
                slots.available_permits(),
                HANDSHAKES.saturating_sub(HANDSHAKES_PER_SOURCE)
            );
            let last = held.pop().ok_or("no admission")?;
            // A worker owns its admission. Drop it while it is suspended.
            let mut worker = Box::pin(async move {
                let _admission = last;
                std::future::pending::<()>().await;
            });
            let mut context = std::task::Context::from_waker(std::task::Waker::noop());
            assert!(worker.as_mut().poll(&mut context).is_pending());
            assert!(acquire(alias)?.is_none());
            drop(worker);
            assert!(acquire(alias)?.is_some());
            drop(held);
            assert!(sources.counts.lock().map_err(|_| "sources")?.is_empty());
            assert_eq!(slots.available_permits(), HANDSHAKES);
        }
        Ok(())
    }
    #[test]
    fn temporary_refusals_are_reported_as_unavailable_not_as_policy_denials() {
        for temporary in [
            RelayError::PeerLedgerFull { capacity: 1 },
            RelayError::LedgerCapacityExceeded { capacity: 1 },
            RelayError::SessionTableFull { capacity: 1 },
            // The previous session of the same ticket may still be closing.
            RelayError::TicketInUse,
            RelayError::ClockRollback,
        ] {
            assert_eq!(
                close_code(&ServiceError::Relay(temporary)),
                AppErrorCode::Unavailable.as_u32()
            );
        }
        assert_eq!(
            close_code(&ServiceError::Relay(RelayError::Unauthorized)),
            AppErrorCode::PolicyDenied.as_u32()
        );
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn idle_handshakes_from_one_source_leave_room_for_the_controller()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::Controller;
        use std::net::{Ipv4Addr, Ipv6Addr};

        // A dual-stack listener gives loopback two independent sources, and reports
        // the IPv4 one in its IPv4-mapped form.
        let socket = UdpSocket::bind((Ipv6Addr::UNSPECIFIED, 0))?;
        let listen = socket.local_addr()?;
        let identity = Identity::from_seed([6; 32])?;
        let admin = Identity::from_seed([5; 32])?;
        let server = RelayServer::new(
            RvConfig {
                udp_listen: listen,
                ws_listen: None,
                controller: Some(admin.peer_id()),
                ..RvConfig::default()
            },
            socket,
            &identity,
            Box::new(fluxlink_relay::NoopAuditSink),
        )?;
        let stats = server.stats();
        let exercise = async {
            let idle = Identity::from_seed([3; 32])?;
            let v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, listen.port()));
            let connect = async || {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
                Controller::connect(socket, &idle, v4, identity.peer_id()).await
            };
            let mut held = Vec::new();
            for _ in 0..HANDSHAKES {
                held.extend(connect().await.ok());
            }
            let accepted = held.len();
            let controller = Controller::connect(
                UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?,
                &admin,
                SocketAddr::from((Ipv6Addr::LOCALHOST, listen.port())),
                identity.peer_id(),
            )
            .await?;
            controller.status().await?;
            assert_eq!(accepted, HANDSHAKES / 4);
            assert!(stats.refused_connections() >= 48);
            // Closing the idle connections returns their share of the slots.
            drop(held);
            while connect().await.is_err() {
                tokio::task::yield_now().await;
            }
            Ok(())
        };
        tokio::select! {
            result = server.run(std::future::pending()) => {
                result?;
                Err("relay stopped".into())
            }
            result = timeout(Duration::from_secs(20), exercise) => result?,
        }
    }

    #[test]
    fn registration_close_distinguishes_timeout_capacity_and_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            close_code(&registration_error(NativeError::AuthorizationTimeout)),
            OBSERVER_TIMEOUT
        );
        assert_eq!(
            AppErrorCode::from_u32(close_code(&registration_error(NativeError::ListenerBusy)))
                .ok_or("unknown busy code")?,
            AppErrorCode::Unavailable
        );
        assert_eq!(
            close_code(&registration_error(NativeError::Quarantine)),
            AppErrorCode::PolicyDenied.as_u32()
        );
        for code in [
            AppErrorCode::PolicyDenied,
            AppErrorCode::ContentRevoked,
            AppErrorCode::MappingRevoked,
        ] {
            let direct = NativeError::Path(PathError::AuthorizationDenied {
                code,
                reason: "direct".into(),
            });
            assert_eq!(close_code(&registration_error(direct)), code.as_u32());
            let relayed = ServiceError::Relay(RelayError::Revoked {
                code,
                reason: "relayed".into(),
            });
            assert_eq!(close_code(&relayed), code.as_u32());
        }
        Ok(())
    }
}
