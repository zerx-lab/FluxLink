use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use fluxlink_path::PathError;
use fluxlink_path::mux::multiplex;
use fluxlink_path::native::{NativeError, SessionGuards};
use fluxlink_path::relay_control::{ATTACH, HopKeys, MAX_ATTACH};
use fluxlink_path::rendezvous::{OBSERVER_TIMEOUT, REGISTER};
use fluxlink_path::rpk::{Identity, authenticated_peer};
use fluxlink_path::{ConnectionPath, build_endpoint_config, build_transport_config};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket};
use fluxlink_relay::{AuditSink, RelayError};
use noq::{Connection, Endpoint, Incoming, SendStream, VarInt, WriteError};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use crate::control::{Command, MAX_COMMAND, activation_instance};
use crate::registry::{MAX_PENDING, Registration, Registry, Shared, at_capacity};
use crate::{ConfigError, RvConfig, ServiceError};

const HANDSHAKES: usize = 64;
// Leave slots for other peers and the controller when one source never registers.
const HANDSHAKES_PER_SOURCE: usize = HANDSHAKES / 4;
const CONTROLLERS: usize = 4;
/// Room for the largest command and one excess byte, so that it needs no further credit.
const COMMAND_WINDOW: u32 = 1024 * 1024 + 1;
const _: () = assert!(COMMAND_WINDOW as usize > MAX_COMMAND);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
const COMMAND_TIMEOUT: Duration = Duration::from_secs(10);
const PAIR_TIMEOUT: Duration = Duration::from_secs(8);

/// Aggregate diagnostics only. No address, identity, ticket or key is retained here.
#[derive(Debug, Default)]
pub struct ServerStats {
    forwarded: AtomicU64,
    dropped: AtomicU64,
    refused: AtomicU64,
}

impl ServerStats {
    pub fn forwarded_packets(&self) -> u64 {
        self.forwarded.load(Ordering::Relaxed)
    }
    pub fn dropped_packets(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    pub fn refused_connections(&self) -> u64 {
        self.refused.load(Ordering::Relaxed)
    }
}

/// Unregistered connections by source. Every entry is held by at least one global
/// handshake permit, so the map never outgrows `HANDSHAKES`.
#[derive(Default)]
struct Sources(Mutex<HashMap<IpAddr, usize>>);

/// One source is an IPv4 address or an IPv6 /64, the usual allocation to one host.
fn source(addr: SocketAddr) -> IpAddr {
    match addr.ip().to_canonical() {
        IpAddr::V6(ip) => Ipv6Addr::from_bits(ip.to_bits() & !u128::from(u64::MAX)).into(),
        v4 @ IpAddr::V4(_) => v4,
    }
}

/// Global and per-source share of the handshake budget, released together on drop.
struct Admission {
    sources: Arc<Sources>,
    source: IpAddr,
    _slot: OwnedSemaphorePermit,
}

impl Admission {
    fn acquire(slots: &Arc<Semaphore>, sources: &Arc<Sources>, addr: SocketAddr) -> Option<Self> {
        let slot = Arc::clone(slots).try_acquire_owned().ok()?;
        let source = source(addr);
        let mut counts = sources.0.lock().ok()?;
        let count = counts.entry(source).or_default();
        if *count >= HANDSHAKES_PER_SOURCE {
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
        if let Ok(mut counts) = self.sources.0.lock()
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
    pub(crate) registry: Shared,
    controller: PeerId,
    stats: Arc<ServerStats>,
    worker_limit: usize,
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
            .saturating_add(HANDSHAKES + CONTROLLERS + 2 * MAX_PENDING);
        let registry = Arc::new(Mutex::new(Registry::new(config, identity.peer_id(), audit)));
        let stats = Arc::new(ServerStats::default());
        let runtime = noq::default_runtime().ok_or(ServiceError::Unavailable)?;
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        let window = VarInt::from_u32(16 * 1024 + 2);
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(1))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            // The connection window bounds every peer until `manage` admits a controller.
            .receive_window(window)
            .stream_receive_window(VarInt::from_u32(COMMAND_WINDOW));
        let mut server = identity.server_config(None, transport)?;
        server
            .migration(false)
            .max_incoming(HANDSHAKES)
            .incoming_buffer_size(16 * 1024)
            .incoming_buffer_size_total(1024 * 1024);
        socket.set_nonblocking(true)?;
        let outbound = socket.try_clone()?;
        let route = Arc::clone(&registry);
        let counts = Arc::clone(&stats);
        let (socket, _) = multiplex(runtime.wrap_udp_socket(socket)?, move |src, frame| {
            let counter = if forward(&route, &outbound, src, frame) {
                &counts.forwarded
            } else {
                &counts.dropped
            };
            counter.fetch_add(1, Ordering::Relaxed);
        });
        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            Some(server),
            socket,
            runtime,
        )?;
        Ok(Self {
            endpoint,
            registry,
            controller,
            stats,
            worker_limit,
        })
    }

    pub fn stats(&self) -> Arc<ServerStats> {
        Arc::clone(&self.stats)
    }

    /// Serve until shutdown or a fatal local error. A failed peer admission never
    /// terminates the listener. Cancelling this future also revokes every allocation.
    pub async fn run(self, shutdown: impl Future<Output = ()>) -> Result<(), ServiceError> {
        let handshakes = Arc::new(Semaphore::new(HANDSHAKES));
        let sources = Arc::new(Sources::default());
        let controllers = Arc::new(Semaphore::new(CONTROLLERS));
        let direct = Arc::new(Registry::direct_guards(&self.registry));
        let mut workers = JoinSet::new();
        let mut clock = interval(Duration::from_secs(1));
        clock.set_missed_tick_behavior(MissedTickBehavior::Skip);
        tokio::pin!(shutdown);
        loop {
            tokio::select! {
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
                }
                joined = workers.join_next(), if !workers.is_empty() => {
                    if matches!(joined, Some(Err(_))) { return Err(ServiceError::Unavailable); }
                }
                offered = self.endpoint.accept() => {
                    let incoming = offered.ok_or(ServiceError::Unavailable)?;
                    if !incoming.remote_address_validated() {
                        let _retry = incoming.retry();
                        continue;
                    }
                    let Some(admission) =
                        Admission::acquire(&handshakes, &sources, incoming.remote_address())
                    else {
                        self.stats.refused.fetch_add(1, Ordering::Relaxed);
                        incoming.refuse();
                        continue;
                    };
                    if workers.len() >= self.worker_limit {
                        self.stats.refused.fetch_add(1, Ordering::Relaxed);
                        incoming.refuse();
                        continue;
                    }
                    let registry = Arc::clone(&self.registry);
                    let admin = self.controller;
                    let slots = Arc::clone(&controllers);
                    let stats = Arc::clone(&self.stats);
                    let guards = Arc::clone(&direct);
                    workers.spawn(async move {
                        if handle(incoming, admin, admission, slots, registry, guards).await.is_err() {
                            stats.refused.fetch_add(1, Ordering::Relaxed);
                        }
                    });
                }
            }
        }
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
        workers.shutdown().await;
        Ok(())
    }
}

impl Drop for RelayServer {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"shutdown");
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

fn forward(registry: &Shared, socket: &UdpSocket, src: SocketAddr, frame: &mut [u8]) -> bool {
    // Never stall the QUIC receive loop on policy verification. Keep the lock through
    // the nonblocking send so a completed policy update is also a forwarding barrier.
    let (Ok(mut state), Ok(time)) = (registry.try_lock(), now()) else {
        return false;
    };
    let Ok(dst) = state.route(src, frame, time) else {
        return false;
    };
    socket.send_to(frame, dst).is_ok_and(|n| n == frame.len())
}

async fn handle(
    incoming: Incoming,
    admin: PeerId,
    admission: Admission,
    slots: Arc<Semaphore>,
    registry: Shared,
    guards: Arc<SessionGuards>,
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
    let result = if peer == admin {
        let _supervisor = slots
            .try_acquire_owned()
            .map_err(|_| ServiceError::Unavailable)?;
        drop(admission);
        manage(&connection, &registry).await
    } else {
        participate(&connection, peer, addr, admission, &registry, &guards).await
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
    registry: &Shared,
    guards: &SessionGuards,
) -> Result<(), ServiceError> {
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
            .register(guards, peer, addr, send, message, until)
            .await
            .map_err(registration_error);
    }
    let body = message
        .strip_prefix(&[ATTACH])
        .ok_or(ServiceError::InvalidCommand)?;
    let ticket = SignedTicket::decode(body)?;
    drop(message);
    if ticket.payload.relay_target == RelayTarget::Direct {
        return Err(ServiceError::Rejected);
    }
    // Close before dropping the stream: its implicit FIN could arrive ahead of the code.
    relay(
        connection, &mut send, peer, addr, admission, registry, ticket,
    )
    .await
    .inspect_err(|error| refuse(connection, error))
}

async fn relay(
    connection: &Connection,
    send: &mut SendStream,
    peer: PeerId,
    addr: SocketAddr,
    admission: Admission,
    registry: &Shared,
    ticket: SignedTicket,
) -> Result<(), ServiceError> {
    let (_registration, grant) =
        Registration::begin(registry, peer, addr, ticket, now, |ticket| {
            Ok(HopKeys::derive(connection, ticket)?)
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
    tokio::select! {
        _ = connection.closed() => Ok(()),
        code = ended(&mut grant.ended) => {
            close_ended(connection, code);
            Ok(())
        }
        // This also fails once the connection closes. Only another stream is a violation.
        extra = connection.accept_bi() => extra.map_or(Ok(()), |_| Err(ServiceError::Rejected)),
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
        let sources = Arc::new(Sources::default());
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
            assert!(sources.0.lock().map_err(|_| "sources")?.is_empty());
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
