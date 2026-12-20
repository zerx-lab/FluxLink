//! Native QUIC with mutual RPK authentication and a ticket-only quarantine.
//!
//! Stream 0 carries exactly one canonical signed ticket and FIN. Its reverse half carries
//! a TLS-exporter acknowledgement bound to that ticket, then FIN. The client initially
//! grants no server-initiated streams. Granting credit after validating the acknowledgement
//! signals readiness without putting a prefix on every application datagram.

use std::fmt;
use std::future::poll_fn;
use std::net::{SocketAddr, UdpSocket};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket, TicketFlags};
use fluxlink_proto::{AppErrorCode, ProtoError};
use fluxlink_sock::NetworkPolicy;
use noq::{AsyncUdpSocket, Connection, Endpoint, RecvStream, SendStream, TransportConfig, VarInt};
use tokio::time::{Instant, timeout_at};

use crate::rpk::{Identity, RpkError, authenticated_peer};
use crate::{
    ConnectionPath, PathError, PeerConn, PeerConnConfig, PeerPair, PolicyGuard, ProtocolVersion,
    SessionAuthorization, SessionAuthorizer, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};

mod punch;
mod session;
pub(crate) mod socket;

pub use session::{NativeSession, NativeStream, SessionCheck};

const TICKET_LIMIT: usize = 16 * 1024;
const BUSINESS_STREAMS: u32 = 32;
const BUSINESS_WINDOW: u32 = 16 * 1024 * 1024;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const POLICY_INTERVAL: Duration = Duration::from_millis(50);

type StreamPair = (SendStream, RecvStream);

/// Host-injected trust and live policy. The authorizer must verify issuer, signature and claims.
pub struct SessionGuards {
    pub network: Arc<dyn NetworkPolicy>,
    pub policy: Arc<dyn PolicyGuard>,
    pub authorizer: Arc<dyn SessionAuthorizer>,
    pub min_policy_epoch: u64,
}

impl fmt::Debug for SessionGuards {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionGuards")
            .field("min_policy_epoch", &self.min_policy_epoch)
            .finish_non_exhaustive()
    }
}

impl SessionGuards {
    pub(crate) fn require_udp(&self) -> Result<(), PathError> {
        if self.network.allow_native_udp() {
            Ok(())
        } else {
            Err(PathError::NativeUdpForbidden)
        }
    }

    pub(crate) fn authorize(
        &self,
        ticket: SignedTicket,
        peers: PeerPair,
        version: ProtocolVersion,
    ) -> Result<SessionAuthorization, NativeError> {
        self.require_udp()?;
        Ok(SessionAuthorization::authorize(
            ticket,
            peers,
            version,
            self.min_policy_epoch,
            unix_time()?,
            self.authorizer.as_ref(),
            self.policy.as_ref(),
        )?)
    }

    // Guard pending admission as well as established sessions. A stalled peer may never
    // wake the operation. A network wakeup must also recheck policy before resuming I/O.
    pub(crate) async fn while_authorized<T>(
        &self,
        auth: Option<&SessionAuthorization>,
        operation: impl Future<Output = Result<T, NativeError>>,
    ) -> Result<T, NativeError> {
        // A direct listener has no ticket until it has received stream zero.
        let deadline = auth
            .map(|lease| {
                u64::try_from(lease.expires_at())
                    .ok()
                    .and_then(|secs| UNIX_EPOCH.checked_add(Duration::from_secs(secs)))
                    .ok_or(NativeError::Clock)
            })
            .transpose()?;
        let mut operation = pin!(operation);
        let mut checked = poll_fn(|cx| {
            self.require_udp()?;
            if let Some(lease) = auth {
                lease.check(unix_time()?, self.policy.as_ref())?;
            }
            operation.as_mut().poll(cx)
        });
        loop {
            let interval = deadline.map_or(POLICY_INTERVAL, |end| {
                end.duration_since(SystemTime::now())
                    .unwrap_or_default()
                    .min(POLICY_INTERVAL)
            });
            tokio::select! {
                biased;
                result = &mut checked => return result,
                () = tokio::time::sleep(interval) => {}
            }
        }
    }
}

/// Admission, live authorization and QUIC failures. No variant exposes a connection handle.
#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    #[error(transparent)]
    Path(#[from] PathError),
    #[error(transparent)]
    Identity(#[from] RpkError),
    #[error(transparent)]
    Ticket(#[from] ProtoError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error("native endpoints require a Tokio runtime")]
    NoRuntime,
    #[error("system time outside the Unix timestamp range")]
    Clock,
    #[error("QUIC handshake timed out")]
    HandshakeTimeout,
    #[error("ticket exchange timed out")]
    AuthorizationTimeout,
    #[error("no usable direct candidate for this socket")]
    NoCandidates,
    #[error("too many direct candidates")]
    TooManyCandidates,
    #[error("signed punch budget exhausted")]
    PunchBudget,
    #[error("cannot account for more live punch tickets on this endpoint")]
    PunchLedgerFull,
    #[error("direct listener is already in use")]
    ListenerBusy,
    #[error("direct candidate race timed out")]
    PunchTimeout,
    #[error("unexpected QUIC quarantine message or identity")]
    Quarantine,
    #[error("stream exceeded the receive limit")]
    TooLong,
    #[error("cannot allocate receive buffer: {0}")]
    Allocation(#[from] std::collections::TryReserveError),
    #[error("remote stream reset: {0}")]
    RemoteReset(AppErrorCode),
    #[error(transparent)]
    Connect(#[from] noq::ConnectError),
    #[error(transparent)]
    Connection(#[from] noq::ConnectionError),
    #[error(transparent)]
    ClosedStream(#[from] noq::ClosedStream),
    #[error(transparent)]
    Read(noq::ReadError),
    #[error(transparent)]
    Write(noq::WriteError),
    #[error(transparent)]
    Datagram(#[from] noq::SendDatagramError),
}

fn application_code(code: VarInt) -> Option<AppErrorCode> {
    u32::try_from(code.into_inner())
        .ok()
        .and_then(AppErrorCode::from_u32)
}

impl From<noq::ReadError> for NativeError {
    fn from(error: noq::ReadError) -> Self {
        if let noq::ReadError::Reset(code) = error
            && let Some(code) = application_code(code)
        {
            return Self::RemoteReset(code);
        }
        Self::Read(error)
    }
}

impl From<noq::WriteError> for NativeError {
    fn from(error: noq::WriteError) -> Self {
        if let noq::WriteError::Stopped(code) = error
            && let Some(code) = application_code(code)
        {
            return Self::RemoteReset(code);
        }
        Self::Write(error)
    }
}

impl From<noq::ReadToEndError> for NativeError {
    fn from(error: noq::ReadToEndError) -> Self {
        match error {
            noq::ReadToEndError::Read(source) => source.into(),
            noq::ReadToEndError::TooLong => Self::TooLong,
        }
    }
}

pub(crate) fn unix_time() -> Result<i64, NativeError> {
    let elapsed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| NativeError::Clock)?;
    i64::try_from(elapsed.as_secs()).map_err(|_| NativeError::Clock)
}

fn quarantine_transport(route: ConnectionPath, server: bool) -> Result<TransportConfig, PathError> {
    let mut transport = build_transport_config(true, route)?;
    transport
        .max_concurrent_bidi_streams(VarInt::from(u8::from(server)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(16 * 1024 + 1))
        .stream_receive_window(VarInt::from_u32(4 * 1024 * 1024));
    Ok(transport)
}

/// A dual-role endpoint. Relay listeners require a pin from the authorized relay attach.
pub struct NativeEndpoint {
    endpoint: Endpoint,
    identity: Identity,
    guards: Arc<SessionGuards>,
    config: PeerConnConfig,
    route: ConnectionPath,
    listening: bool,
    punch: Option<punch::State>,
}

impl fmt::Debug for NativeEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeEndpoint")
            .field("route", &self.route)
            .field("listening", &self.listening)
            .finish_non_exhaustive()
    }
}

impl NativeEndpoint {
    /// Takes ownership of an abstract socket, including any routing or budget adapters.
    /// An unpinned UDP relay endpoint is dial-only, never an unpinned listener.
    pub fn new(
        socket: Box<dyn AsyncUdpSocket>,
        identity: Identity,
        guards: SessionGuards,
        config: PeerConnConfig,
        route: ConnectionPath,
        pinned_client: Option<PeerId>,
    ) -> Result<Self, NativeError> {
        Self::bind(
            |_| Ok(socket),
            identity,
            guards,
            config,
            route,
            pinned_client,
        )
    }

    /// Accepts direct connections from valid Ed25519 identities into ticket quarantine.
    pub fn from_udp(
        socket: UdpSocket,
        identity: Identity,
        guards: SessionGuards,
        config: PeerConnConfig,
    ) -> Result<Self, NativeError> {
        Self::bind(
            |runtime| {
                socket.set_nonblocking(true)?;
                runtime.wrap_udp_socket(socket)
            },
            identity,
            guards,
            config,
            ConnectionPath::Direct,
            None,
        )
    }

    fn bind(
        socket: impl FnOnce(&dyn noq::Runtime) -> std::io::Result<Box<dyn AsyncUdpSocket>>,
        identity: Identity,
        guards: SessionGuards,
        config: PeerConnConfig,
        route: ConnectionPath,
        pinned_client: Option<PeerId>,
    ) -> Result<Self, NativeError> {
        guards.require_udp()?;
        config.validate()?;
        let listening = match route {
            ConnectionPath::Direct => true,
            ConnectionPath::UdpRelay => pinned_client.is_some(),
            _ => return Err(PathError::InvalidPathState.into()),
        };
        let runtime = noq::default_runtime().ok_or(NativeError::NoRuntime)?;
        let server = if listening {
            Some(identity.server_config(pinned_client, quarantine_transport(route, true)?)?)
        } else {
            None
        };
        let socket = socket(runtime.as_ref())?;
        let punch_sender = (route == ConnectionPath::Direct).then(|| socket.create_sender());
        let guarded = socket::Guarded::new(socket, Arc::clone(&guards.network));
        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            server,
            Box::new(guarded),
            runtime,
        )?;
        let punch = punch_sender.map(|sender| {
            punch::State::new(
                sender,
                &endpoint,
                Duration::from_millis(config.quarantine.auth_timeout_ms.into()),
            )
        });
        Ok(Self {
            endpoint,
            identity,
            guards: Arc::new(guards),
            config,
            route,
            listening,
            punch,
        })
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NativeError> {
        Ok(self.endpoint.local_addr()?)
    }

    pub(crate) fn direct_control(
        &self,
    ) -> Result<(&Endpoint, &Identity, &SessionGuards), NativeError> {
        if self.route != ConnectionPath::Direct {
            return Err(PathError::InvalidPathState.into());
        }
        self.guards.require_udp()?;
        Ok((&self.endpoint, &self.identity, &self.guards))
    }

    /// Verify the intended identities and issuer before spending network or relay resources.
    pub async fn connect(
        &self,
        remote_addr: SocketAddr,
        remote: PeerId,
        ticket: SignedTicket,
    ) -> Result<NativeSession, NativeError> {
        let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
        let peers = PeerPair {
            initiator: self.identity.peer_id(),
            responder: remote,
            remote,
        };
        let auth = self.guards.authorize(ticket, peers, version)?;
        if self.route == ConnectionPath::UdpRelay {
            auth.require_flag(TicketFlags::ALLOW_RELAY_DATA)?;
        }
        let encoded = self.encode_ticket(&auth)?;
        let sni = rpk_sni_for_peer(remote)?;
        let tls = self
            .identity
            .client_config(remote, quarantine_transport(self.route, false)?)?;
        let connecting = self
            .endpoint
            .connect_with(tls, remote_addr, &sni.to_str())?;
        let dialed = self
            .guards
            .while_authorized(Some(&auth), self.dial(connecting, remote, &auth, encoded))
            .await?;
        self.finish_dial(dialed, auth)
    }

    fn encode_ticket(&self, auth: &SessionAuthorization) -> Result<bytes::Bytes, NativeError> {
        let encoded = auth
            .check(unix_time()?, self.guards.policy.as_ref())?
            .encode();
        if encoded.len() > TICKET_LIMIT {
            return Err(NativeError::TooLong);
        }
        Ok(encoded)
    }

    fn auth_deadline(&self) -> Result<Instant, NativeError> {
        Instant::now()
            .checked_add(Duration::from_millis(
                self.config.quarantine.auth_timeout_ms.into(),
            ))
            .ok_or(NativeError::Clock)
    }

    // Do not grant server stream credit here. Only the winning dial may release its
    // responder from quarantine, even if multiple authenticated ACKs arrive together.
    async fn dial(
        &self,
        connecting: noq::Connecting,
        remote: PeerId,
        auth: &SessionAuthorization,
        encoded: bytes::Bytes,
    ) -> Result<Dialed, NativeError> {
        let connection = handshake(connecting).await?;
        let deadline = self.auth_deadline()?;
        let exchange = async {
            if authenticated_peer(&connection)? != remote
                || ProtocolVersion::from_quic(&connection, PROTOCOL_VERSION)? != auth.version()
            {
                return Err(NativeError::Quarantine);
            }
            let ack = self.acknowledgement(&connection, auth)?;
            ticket_only(&connection, async {
                let (mut send, mut recv) = connection.open_bi().await?;
                require_stream_zero(&recv)?;
                send.write_chunk(encoded).await?;
                send.finish()?;
                if recv.read_to_end(ack.len()).await? != ack {
                    return Err(NativeError::Quarantine);
                }
                if let Some(error) = connection.close_reason() {
                    return Err(error.into());
                }
                Ok(())
            })
            .await
        };
        if let Err(error) = bounded(deadline, NativeError::AuthorizationTimeout, exchange).await {
            close_denied(&connection, &error);
            return Err(error);
        }
        Ok(Dialed {
            connection,
            deadline,
        })
    }

    fn finish_dial(
        &self,
        dialed: Dialed,
        auth: SessionAuthorization,
    ) -> Result<NativeSession, NativeError> {
        let Dialed {
            connection,
            deadline,
        } = dialed;
        let peer = self.peer(&connection, auth)?;
        self.upgrade(&connection, &peer, deadline)?;
        Ok(NativeSession::new(
            connection,
            peer,
            Arc::clone(&self.guards),
            None,
        ))
    }

    /// Wait for one inbound attempt. The handshake and ticket timers start after it arrives.
    pub async fn accept(&self) -> Result<NativeSession, NativeError> {
        self.guards.while_authorized(None, self.incoming()).await
    }

    async fn incoming(&self) -> Result<NativeSession, NativeError> {
        if !self.listening {
            return Err(PathError::InvalidPathState.into());
        }
        let incoming = match &self.punch {
            Some(punch) => punch
                .next_accept()
                .await
                .ok_or(PathError::StaleConnection)?,
            None => self
                .endpoint
                .accept()
                .await
                .ok_or(PathError::StaleConnection)?,
        };
        self.guards.require_udp()?;
        let admission = Admission::read(
            incoming,
            Duration::from_millis(self.config.quarantine.auth_timeout_ms.into()),
        )
        .await?;
        self.admit(admission).await
    }

    // A relay responder already has an allocation ticket before the inner client arrives.
    pub(crate) async fn accept_attached(
        &self,
        auth: &SessionAuthorization,
    ) -> Result<NativeSession, NativeError> {
        self.guards
            .while_authorized(Some(auth), self.incoming())
            .await
    }

    async fn admit(&self, admission: Admission) -> Result<NativeSession, NativeError> {
        let Admission {
            connection,
            deadline,
            remote,
            version,
            mut send,
            ticket,
        } = admission;
        let exchange = async {
            let peers = PeerPair {
                initiator: remote,
                responder: self.identity.peer_id(),
                remote,
            };
            let auth = self.guards.authorize(ticket, peers, version)?;
            let peer = self.peer(&connection, auth)?;
            let ack = self.acknowledgement(&connection, peer.authorization())?;
            self.upgrade(&connection, &peer, deadline)?;
            let first = self
                .guards
                .while_authorized(Some(peer.authorization()), async {
                    send.write_all(&ack).await?;
                    send.finish()?;
                    // A conforming client grants this credit only after checking ACK + FIN.
                    // Keep the unused stream for open_bi; no extra wire message or stream hole.
                    Ok(connection.open_bi().await?)
                })
                .await?;
            self.check(&peer)?;
            Ok((peer, first))
        };
        // Cancellation also drops the sole connection and every temporary stream handle;
        // noq closes when its last handle goes away. No detached admission tasks exist.
        match bounded(deadline, NativeError::AuthorizationTimeout, exchange).await {
            Ok((peer, first)) => Ok(NativeSession::new(
                connection,
                peer,
                Arc::clone(&self.guards),
                Some(first),
            )),
            Err(error) => {
                close_denied(&connection, &error);
                Err(error)
            }
        }
    }

    fn peer(
        &self,
        connection: &Connection,
        auth: SessionAuthorization,
    ) -> Result<PeerConn, NativeError> {
        Ok(PeerConn::new(
            self.config,
            auth,
            self.route,
            connection.max_datagram_size(),
            unix_time()?,
            self.guards.network.as_ref(),
            self.guards.policy.as_ref(),
        )?)
    }

    fn acknowledgement(
        &self,
        connection: &Connection,
        auth: &SessionAuthorization,
    ) -> Result<[u8; 32], NativeError> {
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        let mut ack = [0; 32];
        connection
            .export_keying_material(
                &mut ack,
                b"EXPORTER-FluxLink-v2-ticket-ack",
                &ticket.signature,
            )
            .map_err(|_| NativeError::Quarantine)?;
        Ok(ack)
    }

    fn check(&self, peer: &PeerConn) -> Result<(), NativeError> {
        Ok(peer.check_business(
            0,
            unix_time()?,
            self.guards.network.as_ref(),
            self.guards.policy.as_ref(),
        )?)
    }

    fn upgrade(
        &self,
        connection: &Connection,
        peer: &PeerConn,
        deadline: Instant,
    ) -> Result<(), NativeError> {
        self.check(peer)?;
        if Instant::now() >= deadline {
            return Err(NativeError::AuthorizationTimeout);
        }
        // DATAGRAM is negotiated in TLS and cannot be switched on later. Reject even if
        // the transport already evicted an early datagram from its bounded receive queue.
        if connection.stats().frame_rx.datagram != 0 {
            return Err(NativeError::Quarantine);
        }
        connection.set_receive_window(VarInt::from_u32(BUSINESS_WINDOW));
        connection.set_max_concurrent_bi_streams(VarInt::from_u32(BUSINESS_STREAMS));
        Ok(())
    }
}

// A quarantined stream-zero request. Only the selected listener may authorize
// the complete ticket, grant stream credit and acknowledge it.
struct Admission {
    connection: Connection,
    deadline: Instant,
    remote: PeerId,
    version: ProtocolVersion,
    send: SendStream,
    ticket: SignedTicket,
}

impl Admission {
    async fn read(incoming: noq::Incoming, timeout: Duration) -> Result<Self, NativeError> {
        let connection = handshake(incoming.accept()?).await?;
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(NativeError::Clock)?;
        let read = async {
            let version = ProtocolVersion::from_quic(&connection, PROTOCOL_VERSION)?;
            let remote = authenticated_peer(&connection)?;
            let (send, ticket) = ticket_only(&connection, async {
                let (send, mut recv) = connection.accept_bi().await?;
                require_stream_zero(&recv)?;
                let ticket = SignedTicket::decode(&recv.read_to_end(TICKET_LIMIT).await?)?;
                Ok((send, ticket))
            })
            .await?;
            Ok((version, remote, send, ticket))
        };
        match bounded(deadline, NativeError::AuthorizationTimeout, read).await {
            Ok((version, remote, send, ticket)) => Ok(Self {
                connection,
                deadline,
                remote,
                version,
                send,
                ticket,
            }),
            Err(error) => {
                close_denied(&connection, &error);
                Err(error)
            }
        }
    }
}

async fn ticket_only<T>(
    connection: &Connection,
    exchange: impl Future<Output = Result<T, NativeError>>,
) -> Result<T, NativeError> {
    tokio::select! {
        biased;
        frame = connection.read_datagram() => {
            frame?;
            Err(NativeError::Quarantine)
        },
        result = exchange => result,
    }
}

struct Dialed {
    connection: Connection,
    deadline: Instant,
}

// Tokio polls the inner future first, including after a long executor stall. Check
// both sides of the poll: even synchronous host authorization can consume the lease.
async fn bounded<T>(
    deadline: Instant,
    expired: NativeError,
    operation: impl Future<Output = Result<T, NativeError>>,
) -> Result<T, NativeError> {
    let mut operation = pin!(operation);
    let checked = poll_fn(|cx| {
        if Instant::now() >= deadline {
            return std::task::Poll::Ready(None);
        }
        operation.as_mut().poll(cx).map(Some)
    });
    match timeout_at(deadline, checked).await {
        Ok(Some(result)) if Instant::now() < deadline => result,
        _ => Err(expired),
    }
}

async fn handshake(connecting: noq::Connecting) -> Result<Connection, NativeError> {
    let deadline = Instant::now()
        .checked_add(HANDSHAKE_TIMEOUT)
        .ok_or(NativeError::Clock)?;
    bounded(deadline, NativeError::HandshakeTimeout, async {
        let connection = connecting.await?;
        connection.handshake_confirmed().await?;
        Ok(connection)
    })
    .await
}

fn require_stream_zero(recv: &RecvStream) -> Result<(), NativeError> {
    if recv.is_0rtt() || u64::from(recv.id()) != 0 {
        return Err(NativeError::Quarantine);
    }
    Ok(())
}

fn close_denied(connection: &Connection, error: &NativeError) {
    let code = match error {
        NativeError::Path(PathError::AuthorizationDenied { code, .. }) => *code,
        _ => AppErrorCode::PolicyDenied,
    };
    connection.close(VarInt::from_u32(code.as_u32()), b"authorization denied");
}

#[cfg(test)]
mod tests {
    use std::future::ready;

    use super::{Instant, NativeError, bounded};

    #[tokio::test]
    async fn already_ready_exchange_cannot_win_at_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        // Both the exchange and timer are ready when the executor resumes.
        let result = bounded(
            Instant::now(),
            NativeError::AuthorizationTimeout,
            ready(Ok(())),
        )
        .await;
        assert!(matches!(result, Err(NativeError::AuthorizationTimeout)));
        Ok(())
    }
}
