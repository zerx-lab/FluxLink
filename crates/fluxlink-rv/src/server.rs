use std::fmt;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::VerifyingKey;
use fluxlink_path::mux::multiplex;
use fluxlink_path::native::{NativeError, SessionGuards};
use fluxlink_path::relay_control::{ATTACH, HopKeys, MAX_ATTACH};
use fluxlink_path::rendezvous::{OBSERVER_TIMEOUT, REGISTER};
use fluxlink_path::rpk::{Identity, authenticated_peer};
use fluxlink_path::{ConnectionPath, build_endpoint_config, build_transport_config};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket};
use fluxlink_relay::AuditSink;
use noq::{Connection, Endpoint, Incoming, VarInt};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use crate::control::{Command, MAX_COMMAND, activation_instance};
use crate::registry::{MAX_PENDING, Registration, Registry, Shared};
use crate::{ConfigError, RvConfig, ServiceError};

const HANDSHAKES: usize = 64;
const CONTROLLERS: usize = 4;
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

/// Passive until a pinned controller activates this specific TLS connection with a
/// current signed snapshot. Losing the in-memory ledger requires a new activation.
pub struct RelayServer {
    endpoint: Endpoint,
    registry: Shared,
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
        let registry = Arc::new(Mutex::new(Registry::new(config, audit)));
        let stats = Arc::new(ServerStats::default());
        let runtime = noq::default_runtime().ok_or(ServiceError::Unavailable)?;
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        let window = VarInt::from_u32(16 * 1024 + 2);
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(1))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .receive_window(window)
            .stream_receive_window(window);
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
                    self.registry.lock().map_err(|_| ServiceError::Unavailable)?.prune(now()?)?;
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
                    let Ok(admission) = Arc::clone(&handshakes).try_acquire_owned() else {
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
    admission: OwnedSemaphorePermit,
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
        connection.close(VarInt::from_u32(close_code(error)), b"refused");
    } else {
        connection.close(VarInt::from_u32(0), b"detached");
    }
    result
}

fn registration_error(error: &NativeError) -> ServiceError {
    match error {
        NativeError::AuthorizationTimeout => ServiceError::Timeout,
        NativeError::ListenerBusy => ServiceError::Unavailable,
        _ => ServiceError::Rejected,
    }
}

fn close_code(error: &ServiceError) -> u32 {
    match error {
        ServiceError::Timeout => OBSERVER_TIMEOUT,
        ServiceError::Unavailable => AppErrorCode::Unavailable.as_u32(),
        _ => AppErrorCode::PolicyDenied.as_u32(),
    }
}

async fn participate(
    connection: &Connection,
    peer: PeerId,
    addr: SocketAddr,
    admission: OwnedSemaphorePermit,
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
            .map_err(|error| registration_error(&error));
    }
    let body = message
        .strip_prefix(&[ATTACH])
        .ok_or(ServiceError::InvalidCommand)?;
    let ticket = SignedTicket::decode(body)?;
    drop(message);
    if ticket.payload.relay_target == RelayTarget::Direct {
        return Err(ServiceError::Rejected);
    }
    let (_registration, grant) =
        Registration::begin(registry, peer, addr, ticket, now, |ticket| {
            Ok(HopKeys::derive(connection, ticket)?)
        })?;
    drop(admission);
    let mut grant = tokio::select! {
        biased;
        // STOP_SENDING cancels a pending attach even if its connection stays open.
        _ = send.stopped() => return Ok(()),
        result = timeout(PAIR_TIMEOUT, grant) => result.map_err(|_| ServiceError::Timeout)?.map_err(|_| ServiceError::Rejected)?,
    };
    let response = grant.id.0.to_be_bytes();
    tokio::select! {
        biased;
        _ = grant.ended.changed() => return Err(ServiceError::Rejected),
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
        _ = grant.ended.changed() => Ok(()),
        _ = connection.accept_bi() => Err(ServiceError::Rejected),
    }
}

async fn manage(connection: &Connection, registry: &Shared) -> Result<(), ServiceError> {
    connection.set_receive_window(VarInt::from_u32(1024 * 1024 + 1));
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
                Some(activation_instance(connection, &activation.rv_id)?)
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
        timeout(COMMAND_TIMEOUT, send.write_all(response))
            .await
            .map_err(|_| ServiceError::Timeout)?
            .map_err(|_| ServiceError::Transport)?;
        send.finish().map_err(|_| ServiceError::Transport)?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registration_close_distinguishes_timeout_capacity_and_rejection()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(
            close_code(&registration_error(&NativeError::AuthorizationTimeout)),
            OBSERVER_TIMEOUT
        );
        assert_eq!(
            AppErrorCode::from_u32(close_code(&registration_error(&NativeError::ListenerBusy)))
                .ok_or("unknown busy code")?,
            AppErrorCode::Unavailable
        );
        assert_eq!(
            close_code(&registration_error(&NativeError::Quarantine)),
            AppErrorCode::PolicyDenied.as_u32()
        );
        Ok(())
    }
}
