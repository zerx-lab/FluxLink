//! Native QUIC with mutual RPK authentication and a ticket-only quarantine.
//!
//! Stream 0 carries exactly one canonical signed ticket and FIN. Its reverse half carries
//! a TLS-exporter acknowledgement bound to that ticket, then FIN. The client initially
//! grants no server-initiated streams. Granting credit after validating the acknowledgement
//! signals readiness without putting a prefix on every application datagram.
//!
//! After admission each side also grants a few unidirectional streams. Only this library uses
//! them, to continue a live session on a fresh ticket and to find a direct path. A receiver
//! discards messages of a kind that it does not know.
//!
//! A P2SP session carries only [`Content`] and an ASSIST session only [`Assist`], where every
//! stream starts with a type byte. The general streams and datagrams belong to the other scopes.

use std::fmt;
use std::future::poll_fn;
use std::net::{SocketAddr, UdpSocket};
use std::ops::{ControlFlow, RangeInclusive};
use std::pin::pin;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use fluxlink_proto::control::ObservabilityEventKind;
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{MAX_TICKET_BYTES, PROTOCOL_VERSION, PeerId, SignedTicket};
use fluxlink_proto::{AppErrorCode, ProtoError};
use fluxlink_sock::NetworkPolicy;
use fluxlink_sock::socket::is_ipv6_only;
use noq::{
    AsyncUdpSocket, Connection, Endpoint, MtuDiscoveryConfig, RecvStream, SendStream,
    TransportConfig, VarInt,
};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

use crate::authorization::{Refusal, deny};
use crate::events::EventKeys;
use crate::relay_control::AddressChallenge;
use crate::relay_control::gate::DirectGate;
use crate::relay_control::side::Side;
use crate::rpk::{Identity, RpkError, authenticated_peer};
use crate::{
    CongestionControl, ConnectionPath, PathError, PeerConn, PeerConnConfig, PeerPair, PolicyGuard,
    ProtocolVersion, SessionAuthorization, SessionAuthorizer, SessionEvents, build_endpoint_config,
    build_transport_config, configure_congestion, rpk_sni_for_peer,
};

mod assist;
mod content;
mod coordinate;
mod punch;
mod renewal;
mod session;
pub(crate) mod socket;
mod traverse;
mod upgrade;
mod windows;

use punch::Inbound;
pub(crate) use punch::{canonical, reachable};

pub use assist::Assist;
pub use content::{Content, Fault, Totals};
pub use coordinate::TraversalState;
pub use renewal::RenewalMessage;
pub use session::{
    LinkStats, NativeSession, NativeStream, PacketCount, SessionCheck, SessionEnd, SessionTicket,
};
pub use traverse::{
    ExternalPorts, MAX_TRAVERSAL_SOCKETS, MAX_TRAVERSAL_TARGETS, Pairing, Traversal, TraversalPlan,
};
pub use windows::{MIN_SEND_WINDOW, WindowBudget};

// Datagrams noq holds per unaccepted attempt, and for all of them together. Such an
// attempt can wait indefinitely, and its sender is not authenticated. This leaves room
// for a multi-packet ClientHello and for every slot of the accept queue.
const INCOMING_BUFFER: u64 = 16 * 1024;
const INCOMING_BUFFER_TOTAL: u64 = 1024 * 1024;
/// Abuse protection: the state that a peer can make this side keep for streams it has opened.
/// It does not limit throughput, because one stream can use the whole window of the connection.
const BUSINESS_STREAMS: u32 = 256;
/// A request and an answer for a renewal, and one signal of the traversal. None of them has to
/// wait for another one to be read.
const CONTROL_STREAMS: u32 = 3;
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const POLICY_INTERVAL: Duration = Duration::from_millis(50);
/// The experimental numbers of [`AppScope`]. The host's authorizer decides about them.
const EXPERIMENTAL_SCOPES: RangeInclusive<u16> = 0xFF00..=0xFFFE;

/// Whether a session of this scope is one transfer: it settles exactly one receipt, and its
/// match cannot be used again.
fn is_transfer(scope: AppScope) -> bool {
    scope == AppScope::P2SP || scope == AppScope::ASSIST
}

type StreamPair = (SendStream, RecvStream);

/// One control message. noq finishes a stream that is dropped, so the remote side would take
/// the part written before a cancellation for the whole message. This resets it instead.
pub(crate) struct Message {
    send: SendStream,
    finished: bool,
}

impl Message {
    pub(crate) const fn new(send: SendStream) -> Self {
        Self {
            send,
            finished: false,
        }
    }

    pub(crate) async fn write_all(&mut self, data: &[u8]) -> Result<(), NativeError> {
        Ok(self.send.write_all(data).await?)
    }

    pub(crate) async fn write_chunk(&mut self, data: Bytes) -> Result<(), NativeError> {
        Ok(self.send.write_chunk(data).await?)
    }

    pub(crate) fn finish(&mut self) -> Result<(), NativeError> {
        self.send.finish()?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for Message {
    fn drop(&mut self) {
        if !self.finished {
            let _closed = self.send.reset(VarInt::from_u32(0));
        }
    }
}

/// Host-injected trust and live policy. The authorizer must verify issuer, signature and claims.
pub struct SessionGuards {
    pub network: Arc<dyn NetworkPolicy>,
    pub policy: Arc<dyn PolicyGuard>,
    pub authorizer: Arc<dyn SessionAuthorizer>,
    pub min_policy_epoch: u64,
    /// Lifecycle events, transfer receipts and claimed matches, shared by all endpoints of
    /// this node identity. `None` disables them at no cost, but refuses every P2SP and ASSIST
    /// ticket: its receipt needs a sink.
    pub events: Option<Arc<SessionEvents>>,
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
        self.require_egress(ConnectionPath::Direct)
    }

    pub(crate) fn require_egress(&self, route: ConnectionPath) -> Result<(), PathError> {
        route.require_egress(self.network.as_ref())
    }

    pub(crate) fn authorize(
        &self,
        route: ConnectionPath,
        ticket: SignedTicket,
        peers: PeerPair,
        version: ProtocolVersion,
    ) -> Result<SessionAuthorization, NativeError> {
        self.require_egress(route)?;
        let scope = ticket.payload.app_scope;
        // An authorizer that ignores the scope would open a general session under a number
        // whose meaning is not decided yet.
        if scope.name().is_none() && !EXPERIMENTAL_SCOPES.contains(&scope.get()) {
            return Err(deny("ticket scope is not assigned").into());
        }
        let keys = EventKeys::from(&ticket.payload);
        let auth = SessionAuthorization::identify(
            ticket,
            peers,
            version,
            self.min_policy_epoch,
            self.authorizer.as_ref(),
        )
        .map_err(|refusal| self.refused(keys, refusal))?;
        auth.admit(unix_time()?, self.policy.as_ref())
            .map_err(NativeError::from)
            .inspect_err(|error| self.rejected(keys, error))?;
        if self.events.is_none() && is_transfer(scope) {
            return Err(NativeError::EventSinkRequired);
        }
        Ok(auth)
    }

    /// As `authorize`, for a session between the two peers. It refuses a match that has had
    /// its transfer. Attaching to a relay needs no such check, because it only leads to a
    /// session that goes through this one.
    pub(crate) fn authorize_session(
        &self,
        route: ConnectionPath,
        ticket: SignedTicket,
        peers: PeerPair,
        version: ProtocolVersion,
    ) -> Result<SessionAuthorization, NativeError> {
        let auth = self.authorize(route, ticket, peers, version)?;
        let payload = auth.payload();
        if let Some(events) = &self.events
            && is_transfer(payload.app_scope)
        {
            events.require_unclaimed(payload.audit_trace_id)?;
        }
        Ok(auth)
    }

    /// `keys` must come from a ticket that the authorizer has accepted.
    pub(crate) fn emit(&self, keys: EventKeys, kind: impl FnOnce() -> ObservabilityEventKind) {
        if let Some(events) = &self.events {
            events.emit(keys, kind());
        }
    }

    /// Reports a local denial of an accepted ticket. Other failures are not decisions
    /// of the policy or the authorizer.
    pub(crate) fn rejected(&self, keys: EventKeys, error: &NativeError) {
        if let Some(events) = &self.events
            && let NativeError::Path(PathError::AuthorizationDenied { code, .. }) = error
        {
            events.reject(keys, *code);
        }
    }

    pub(crate) fn refused(&self, keys: EventKeys, refusal: Refusal) -> NativeError {
        let error = NativeError::from(refusal.error);
        if refusal.ticket_verified {
            self.rejected(keys, &error);
        }
        error
    }

    // Guard pending admission as well as established sessions. A stalled peer may never
    // wake the operation. A network wakeup must also recheck policy before resuming I/O.
    pub(crate) async fn while_authorized<T>(
        &self,
        route: ConnectionPath,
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
            self.require_egress(route)?;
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
    #[error("a P2SP or ASSIST session carries only its transfer, not general streams or datagrams")]
    ContentOnly,
    #[error("the match of this ticket has already had its transfer")]
    ContentClaimed,
    #[error("cannot record another claimed match until earlier ones expire")]
    ClaimLedgerFull,
    #[error("a P2SP or ASSIST ticket requires an event sink for the transfer receipt")]
    EventSinkRequired,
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

/// What a relayed session keeps of its allocation.
#[derive(Clone)]
pub(crate) struct RelayLink {
    /// Carries renewals, and the reason with which the relay ends the session.
    pub(crate) control: Connection,
    pub(crate) control_endpoint: Endpoint,
    /// Nonces with which the relay tests this side's address.
    pub(crate) challenges: watch::Receiver<[u8; AddressChallenge::LEN]>,
    /// The host's verifier. The endpoint's own one accepts only the first ticket.
    pub(crate) verifier: Arc<dyn SessionAuthorizer>,
    pub(crate) gate: Arc<DirectGate>,
    /// Holds a socket of its own for a path that a traversal has found.
    pub(crate) side: Arc<Side>,
    /// The socket that control and relayed data share.
    pub(crate) port: Arc<socket::ProbePort>,
    /// For NAT probes. This side's end of the session proves the same one.
    pub(crate) identity: Arc<Identity>,
}

impl RelayLink {
    /// Address that the relay observes for the shared socket.
    fn external_address(&self) -> Option<SocketAddr> {
        self.control.observed_external_addr().get().map(canonical)
    }
}

/// The error and code with which a relay ended a session on its `control` connection.
fn relay_end(control: &Connection) -> Option<(noq::ConnectionError, AppErrorCode)> {
    let error = control.close_reason()?;
    let noq::ConnectionError::ApplicationClosed(close) = &error else {
        return None;
    };
    let code = application_code(close.error_code)?;
    Some((error, code))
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

fn quarantine_transport(
    route: ConnectionPath,
    server: bool,
    congestion: &CongestionControl,
) -> Result<TransportConfig, PathError> {
    let mut transport = build_transport_config(true, route)?;
    configure_congestion(&mut transport, congestion)?;
    transport
        .max_concurrent_bidi_streams(VarInt::from(u8::from(server)))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(16 * 1024 + 1))
        .stream_receive_window(VarInt::from_u32(windows::STREAM_WINDOW));
    if route == ConnectionPath::UdpRelay {
        // For a direct path later. The socket blocks it until the session is authorized,
        // and keeps the relay path at its first MTU.
        transport
            .max_concurrent_multipath_paths(upgrade::MAX_PATHS)
            .max_remote_nat_traversal_addresses(upgrade::MAX_ADDRESSES)
            .mtu_discovery_config(Some(MtuDiscoveryConfig::default()));
    }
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
    relay: Option<RelayLink>,
    ipv6_only: bool,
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
    /// An unpinned relay endpoint is dial-only, never an unpinned listener.
    /// [`ConnectionPath::HostedRelay`] declares that the socket sends no native UDP, so the
    /// host's UDP permission does not apply to it.
    /// A socket bound to `[::]` counts as dual-stack unless [`Self::ipv6_only`] is called.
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
        let ipv6_only = is_ipv6_only(&socket)?;
        let endpoint = Self::bind(
            |runtime| {
                socket.set_nonblocking(true)?;
                runtime.wrap_udp_socket(socket)
            },
            identity,
            guards,
            config,
            ConnectionPath::Direct,
            None,
        )?;
        Ok(if ipv6_only {
            endpoint.ipv6_only()
        } else {
            endpoint
        })
    }

    /// Declare that the socket passed to [`Self::new`] has `IPV6_V6ONLY` set, as those from
    /// `fluxlink_sock::socket::bind_udp_socket` do. IPv4 candidates then never take part in
    /// a punch or spend its budget. [`Self::from_udp`] finds this out by itself.
    #[must_use]
    pub fn ipv6_only(mut self) -> Self {
        self.ipv6_only = true;
        self
    }

    fn bind(
        socket: impl FnOnce(&dyn noq::Runtime) -> std::io::Result<Box<dyn AsyncUdpSocket>>,
        identity: Identity,
        guards: SessionGuards,
        config: PeerConnConfig,
        route: ConnectionPath,
        pinned_client: Option<PeerId>,
    ) -> Result<Self, NativeError> {
        let guards = Arc::new(guards);
        Self::bind_shared(socket, identity, guards, config, route, pinned_client)
    }

    fn bind_shared(
        socket: impl FnOnce(&dyn noq::Runtime) -> std::io::Result<Box<dyn AsyncUdpSocket>>,
        identity: Identity,
        guards: Arc<SessionGuards>,
        config: PeerConnConfig,
        route: ConnectionPath,
        pinned_client: Option<PeerId>,
    ) -> Result<Self, NativeError> {
        guards.require_egress(route)?;
        config.validate()?;
        let listening = match route {
            ConnectionPath::Direct => true,
            ConnectionPath::UdpRelay | ConnectionPath::HostedRelay => pinned_client.is_some(),
            ConnectionPath::TcpFallback => return Err(PathError::InvalidPathState.into()),
        };
        let runtime = noq::default_runtime().ok_or(NativeError::NoRuntime)?;
        let server = if listening {
            let mut server = identity.server_config(
                pinned_client,
                quarantine_transport(route, true, &config.congestion)?,
            )?;
            server
                .incoming_buffer_size(INCOMING_BUFFER)
                .incoming_buffer_size_total(INCOMING_BUFFER_TOTAL);
            Some(server)
        } else {
            None
        };
        let socket = socket(runtime.as_ref())?;
        let guarded = socket::Guarded::new(socket, route, Arc::clone(&guards.network));
        let port = (route == ConnectionPath::Direct).then(|| guarded.probe_port());
        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            server,
            Box::new(guarded),
            runtime,
        )?;
        let punch = port.map(|port| {
            punch::State::new(
                port,
                &endpoint,
                Duration::from_millis(config.quarantine.auth_timeout_ms.into()),
            )
        });
        Ok(Self {
            endpoint,
            identity,
            guards,
            config,
            route,
            listening,
            punch,
            relay: None,
            ipv6_only: false,
        })
    }

    /// Let sessions renew their allocation and report the reason with which the relay ends it.
    pub(crate) fn with_relay(mut self, relay: RelayLink) -> Self {
        self.relay = Some(relay);
        self
    }

    /// Replaces the failure of a relay socket with the relay's own reason, if it gave one.
    /// Local decisions and the peer's own reason stay.
    pub(crate) fn explain(&self, error: NativeError) -> NativeError {
        let lost = match &error {
            NativeError::Connection(cause)
            | NativeError::Read(noq::ReadError::ConnectionLost(cause))
            | NativeError::Write(noq::WriteError::ConnectionLost(cause)) => {
                !matches!(cause, noq::ConnectionError::ApplicationClosed(_))
            }
            NativeError::Path(PathError::StaleConnection)
            | NativeError::Connect(noq::ConnectError::EndpointStopping)
            | NativeError::HandshakeTimeout
            | NativeError::AuthorizationTimeout => true,
            _ => false,
        };
        if !lost {
            return error;
        }
        self.relay
            .as_ref()
            .and_then(|relay| relay_end(&relay.control))
            .map_or(error, |(ended, _)| ended.into())
    }

    pub fn local_addr(&self) -> Result<SocketAddr, NativeError> {
        Ok(self.endpoint.local_addr()?)
    }

    /// Moves this direct endpoint and its live sessions to another socket without interrupting
    /// them, for example because the network throttles long-lived flows of one port. The new
    /// socket must have the address family of the old one.
    ///
    /// Only sessions that this side has dialed can move, and only if the peer accepts packets
    /// from the new port. A NAT or firewall that has been punched for the old port may not.
    /// Then the session times out, so do not use this as the first reaction to slowness.
    /// Addresses that were advertised for the old socket become invalid. The endpoint's first
    /// socket stays open until the endpoint is dropped, because noq keeps a sender for it.
    pub async fn rebind(&self, socket: UdpSocket) -> Result<(), NativeError> {
        let punch = self.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        self.guards.require_udp()?;
        if socket.local_addr()?.is_ipv6() != self.local_addr()?.is_ipv6()
            || is_ipv6_only(&socket)? != self.ipv6_only
        {
            return Err(PathError::InvalidPathState.into());
        }
        socket.set_nonblocking(true)?;
        let socket = noq::default_runtime()
            .ok_or(NativeError::NoRuntime)?
            .wrap_udp_socket(socket)?;
        let mut sender = punch.port.sender().await;
        let next = socket.create_sender();
        self.endpoint
            .rebind_abstract(Box::new(socket::Guarded::with_taps(
                socket,
                ConnectionPath::Direct,
                Arc::clone(&self.guards.network),
                punch.port.taps(),
            )))?;
        *sender = next;
        Ok(())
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
        let auth = self
            .guards
            .authorize_session(self.route, ticket, peers, version)?;
        let keys = EventKeys::from(auth.payload());
        // Boxed to keep the caller's future small.
        Box::pin(self.connect_authorized(remote_addr, remote, auth))
            .await
            .inspect_err(|error| self.guards.rejected(keys, error))
    }

    async fn connect_authorized(
        &self,
        remote_addr: SocketAddr,
        remote: PeerId,
        auth: SessionAuthorization,
    ) -> Result<NativeSession, NativeError> {
        auth.require_flag(self.route.required_flags())?;
        let encoded = self.encode_ticket(&auth)?;
        let sni = rpk_sni_for_peer(remote)?;
        let tls = self.identity.client_config(
            remote,
            quarantine_transport(self.route, false, &self.config.congestion)?,
        )?;
        let connecting = self
            .endpoint
            .connect_with(tls, remote_addr, &sni.to_str())?;
        let dialed = self.dial(connecting, remote, &auth, encoded).await?;
        self.finish_dial(dialed, auth)
    }

    fn encode_ticket(&self, auth: &SessionAuthorization) -> Result<bytes::Bytes, NativeError> {
        let encoded = auth
            .check(unix_time()?, self.guards.policy.as_ref())?
            .encode();
        if encoded.len() > MAX_TICKET_BYTES {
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
    //
    // Watches the authorization itself. A watch around this future would drop the
    // connection on a denial, and the peer would not learn the code.
    async fn dial(
        &self,
        connecting: noq::Connecting,
        remote: PeerId,
        auth: &SessionAuthorization,
        encoded: bytes::Bytes,
    ) -> Result<Dialed, NativeError> {
        // The responder may complete its handshake before this side has confirmed its own.
        let mut opened = None;
        let confirming = handshake(async {
            let connection = connecting.await?;
            opened = Some(Connection::clone(&connection));
            Ok(connection)
        });
        let confirmed = self
            .guards
            .while_authorized(self.route, Some(auth), confirming)
            .await;
        if let (
            Some(connection),
            Err(error @ NativeError::Path(PathError::AuthorizationDenied { .. })),
        ) = (&opened, &confirmed)
        {
            close_denied(connection, error);
        }
        let connection = confirmed?;
        let deadline = self.auth_deadline()?;
        let exchange = self.guards.while_authorized(self.route, Some(auth), async {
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
        });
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
        let peer = self
            .peer(&connection, auth)
            .and_then(|peer| {
                self.upgrade(&connection, &peer, deadline)?;
                Ok(peer)
            })
            .inspect_err(|error| close_denied(&connection, error))?;
        Ok(self.session(connection, peer, None))
    }

    /// `connection` has passed [`Self::upgrade`].
    fn session(
        &self,
        connection: Connection,
        peer: PeerConn,
        first: Option<StreamPair>,
    ) -> NativeSession {
        let session = NativeSession::new(
            &self.endpoint,
            connection,
            peer,
            Arc::clone(&self.guards),
            self.relay.clone(),
            first,
        );
        windows::follow(&session.live, &self.config.windows);
        session
    }

    /// Wait for one inbound attempt. The handshake and ticket timers start after it arrives.
    ///
    /// A direct listener takes only attempts whose source address QUIC Retry has validated,
    /// so a forged source cannot occupy a call. A peer at a real address still can: if it
    /// stops responding, this call lasts until the handshake limit (10 s) or the ticket
    /// timer ends it. At most four calls work for the same source network, which is an IPv4
    /// address or an IPv6 /64. Hosts must therefore keep more than four calls running
    /// concurrently, or one such peer delays all others.
    pub async fn accept(&self) -> Result<NativeSession, NativeError> {
        self.incoming(None).await
    }

    // Watches `auth` step by step. A watch around all steps would drop the connection on a
    // denial, and the peer would not learn the code.
    async fn incoming(
        &self,
        auth: Option<&SessionAuthorization>,
    ) -> Result<NativeSession, NativeError> {
        if !self.listening {
            return Err(PathError::InvalidPathState.into());
        }
        let connecting = async {
            let inbound = if let Some(punch) = &self.punch {
                punch.next_accept().await
            } else {
                let request = self.endpoint.accept().await;
                request.map(|request| Inbound::Request(request, None))
            }
            .ok_or(PathError::StaleConnection)?;
            Ok(match inbound {
                Inbound::Request(incoming, share) => {
                    ControlFlow::Continue((handshake(incoming.accept()?).await?, share))
                }
                Inbound::Admission(admission) => ControlFlow::Break(admission),
            })
        };
        let watched = self.guards.while_authorized(self.route, auth, connecting);
        let (connection, _share) = match watched.await? {
            ControlFlow::Continue(accepted) => accepted,
            ControlFlow::Break(admission) => return self.admit(admission).await,
        };
        let reading = Admission::read_ticket(
            Connection::clone(&connection),
            Duration::from_millis(self.config.quarantine.auth_timeout_ms.into()),
        );
        let admission = self
            .guards
            .while_authorized(self.route, auth, reading)
            .await
            .inspect_err(|error| close_denied(&connection, error))?;
        self.admit(admission).await
    }

    // A relay responder already has an allocation ticket before the inner client arrives.
    pub(crate) async fn accept_attached(
        &self,
        auth: &SessionAuthorization,
    ) -> Result<NativeSession, NativeError> {
        self.incoming(Some(auth)).await.inspect_err(|error| {
            self.guards.rejected(EventKeys::from(auth.payload()), error);
        })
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
        let mut accepted = None;
        let exchange = async {
            let peers = PeerPair {
                initiator: remote,
                responder: self.identity.peer_id(),
                remote,
            };
            let auth = self
                .guards
                .authorize_session(self.route, ticket, peers, version)?;
            accepted = Some(EventKeys::from(auth.payload()));
            let peer = self.peer(&connection, auth)?;
            let ack = self.acknowledgement(&connection, peer.authorization())?;
            self.upgrade(&connection, &peer, deadline)?;
            let first = self
                .guards
                .while_authorized(self.route, Some(peer.authorization()), async {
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
            Ok((peer, first)) => Ok(self.session(connection, peer, Some(first))),
            Err(error) => {
                close_denied(&connection, &error);
                if let Some(keys) = accepted {
                    self.guards.rejected(keys, &error);
                }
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
            self.config.clone(),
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
        connection.set_receive_window(VarInt::from_u32(windows::BASE_WINDOW));
        connection.set_send_window(MIN_SEND_WINDOW);
        connection.set_max_concurrent_bi_streams(VarInt::from_u32(BUSINESS_STREAMS));
        connection.set_max_concurrent_uni_streams(VarInt::from_u32(CONTROL_STREAMS));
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
        Self::read_ticket(handshake(incoming.accept()?).await?, timeout).await
    }

    async fn read_ticket(connection: Connection, timeout: Duration) -> Result<Self, NativeError> {
        let deadline = Instant::now()
            .checked_add(timeout)
            .ok_or(NativeError::Clock)?;
        let read = async {
            let version = ProtocolVersion::from_quic(&connection, PROTOCOL_VERSION)?;
            let remote = authenticated_peer(&connection)?;
            let (send, ticket) = ticket_only(&connection, async {
                let (send, mut recv) = connection.accept_bi().await?;
                require_stream_zero(&recv)?;
                let ticket = SignedTicket::decode(&recv.read_to_end(MAX_TICKET_BYTES).await?)?;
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

async fn handshake(
    connecting: impl Future<Output = Result<Connection, noq::ConnectionError>>,
) -> Result<Connection, NativeError> {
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

/// The code a peer receives when `error` ends its connection.
pub(crate) const fn denial_code(error: &NativeError) -> AppErrorCode {
    match error {
        NativeError::Path(PathError::AuthorizationDenied { code, .. }) => *code,
        _ => AppErrorCode::PolicyDenied,
    }
}

fn close_denied(connection: &Connection, error: &NativeError) {
    connection.close(
        VarInt::from_u32(denial_code(error).as_u32()),
        b"authorization denied",
    );
}

#[cfg(test)]
mod tests {
    use std::future::ready;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use ed25519_dalek::SigningKey;
    use fluxlink_proto::AppErrorCode;
    use fluxlink_proto::assist::{AssistClaims, AssistKind, ResourceHash};
    use fluxlink_proto::control::{ContentId, ObservabilityEvent, TransferReceipt};
    use fluxlink_proto::registry::AppScope;
    use fluxlink_proto::ticket::{
        AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket,
        TicketFlags, TicketId, TicketPayload,
    };
    use fluxlink_sock::DefaultNetworkPolicy;
    use noq::Runtime;
    use tokio::sync::Notify;

    use super::{
        INCOMING_BUFFER, Instant, NativeEndpoint, NativeError, SessionGuards, bounded, timeout_at,
        unix_time,
    };
    use crate::rpk::Identity;
    use crate::{
        AuthDecision, ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, PeerPair,
        PolicyDecision, PolicyGuard, ProtocolVersion, SessionAuthorizer, SessionEvents,
        build_endpoint_config, build_transport_config, rpk_sni_for_peer,
    };

    struct Silent;

    impl ObservabilitySink for Silent {
        fn emit(&self, _: &ObservabilityEvent) {}

        fn emit_receipt(&self, _: &TransferReceipt) {}
    }

    /// Allows everything until it is revoked.
    #[derive(Default)]
    struct Host {
        revoked: AtomicBool,
    }

    impl PolicyGuard for Host {
        fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
            if self.revoked.load(Ordering::Acquire) {
                PolicyDecision::Deny {
                    code: AppErrorCode::ContentRevoked,
                    reason: "revoked".into(),
                }
            } else {
                PolicyDecision::Allow
            }
        }

        fn check_content(&self, _: &ContentId) -> PolicyDecision {
            PolicyDecision::Allow
        }
    }

    impl SessionAuthorizer for Host {
        fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
            AuthDecision::Allow
        }
    }

    fn guards(host: &Arc<Host>) -> SessionGuards {
        let policy = Arc::clone(host);
        let authorizer = Arc::clone(host);
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy,
            authorizer,
            min_policy_epoch: 0,
            events: None,
        }
    }

    pub(super) fn allow_all() -> SessionGuards {
        guards(&Arc::default())
    }

    pub(super) fn ticket(
        initiator_pk: PeerId,
        responder_pk: PeerId,
    ) -> Result<SignedTicket, NativeError> {
        let issued_at = unix_time()?;
        Ok(SignedTicket::sign(
            "issuer".into(),
            TicketPayload {
                version: PROTOCOL_VERSION,
                ticket_id: TicketId([1; 16]),
                audit_trace_id: AuditTraceId([2; 16]),
                app_id: 1,
                policy_epoch: 0,
                flags: TicketFlags::ALLOW_RELAY_DATA,
                initiator_pk,
                responder_pk,
                relay_target: RelayTarget::Rv { rv_id: "rv".into() },
                relay_instance: [3; 16],
                relay_quota_bytes: 1_000_000,
                punch_budget: 0,
                issued_at,
                expires_at: issued_at.saturating_add(90),
                app_scope: AppScope::DEVICE_LINK,
                app_claims: Vec::new(),
                binding: Some(ContentBinding {
                    content_id: ContentId {
                        blake3_root_hash: [6; 32],
                        total_bytes: 1,
                    },
                    mapping_id: [7; 16],
                }),
            },
            &SigningKey::from_bytes(&[9; 32]),
        ))
    }

    #[test]
    fn an_assist_ticket_needs_an_event_sink_and_an_unclaimed_match()
    -> Result<(), Box<dyn std::error::Error>> {
        let initiator = Identity::from_seed([1; 32])?.peer_id();
        let responder = Identity::from_seed([2; 32])?.peer_id();
        let mut payload = ticket(initiator, responder)?.payload;
        payload.app_scope = AppScope::ASSIST;
        payload.binding = None;
        payload.app_claims = AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([5; 32])?,
        }
        .encode()
        .to_vec();
        let (trace, expires_at) = (payload.audit_trace_id, payload.expires_at);
        let signed =
            SignedTicket::sign("issuer".into(), payload, &SigningKey::from_bytes(&[9; 32]));
        let peers = PeerPair {
            initiator,
            responder,
            remote: responder,
        };
        let version = ProtocolVersion::negotiate(&[PROTOCOL_VERSION], PROTOCOL_VERSION)?;
        let admit = |guards: &SessionGuards| {
            guards.authorize_session(ConnectionPath::Direct, signed.clone(), peers, version)
        };

        let mut guards = allow_all();
        assert!(matches!(
            admit(&guards),
            Err(NativeError::EventSinkRequired)
        ));
        let events = Arc::new(SessionEvents::new(Arc::new(Silent)));
        guards.events = Some(Arc::clone(&events));
        admit(&guards)?;
        events.claim(trace, expires_at)?;
        assert!(matches!(admit(&guards), Err(NativeError::ContentClaimed)));
        Ok(())
    }

    // A relay responder already holds a ticket, so its authorization can end during admission.
    #[tokio::test]
    async fn attached_responder_tells_the_peer_why_admission_ended()
    -> Result<(), Box<dyn std::error::Error>> {
        for (revoke, expected) in [(true, AppErrorCode::ContentRevoked.as_u32()), (false, 0)] {
            let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
            let client = Identity::from_seed([1; 32])?;
            let server = Identity::from_seed([2; 32])?;
            let peers = PeerPair {
                initiator: client.peer_id(),
                responder: server.peer_id(),
                remote: client.peer_id(),
            };
            let host = Arc::new(Host::default());
            let endpoint = NativeEndpoint::new(
                noq::TokioRuntime.wrap_udp_socket(bind()?)?,
                server,
                guards(&host),
                PeerConnConfig::default(),
                ConnectionPath::UdpRelay,
                Some(peers.initiator),
            )?;
            let signed = ticket(peers.initiator, peers.responder)?;
            let encoded = signed.encode();
            let version = ProtocolVersion::negotiate(&[PROTOCOL_VERSION], PROTOCOL_VERSION)?;
            let lease = endpoint
                .guards
                .authorize(endpoint.route, signed, peers, version)?;
            let raw = noq::Endpoint::new(
                build_endpoint_config(),
                None,
                bind()?,
                Arc::new(noq::TokioRuntime),
            )?;
            let mut transport = build_transport_config(true, ConnectionPath::UdpRelay)?;
            transport.max_concurrent_bidi_streams(0_u32.into());
            let connecting = raw.connect_with(
                client.client_config(peers.responder, transport)?,
                endpoint.local_addr()?,
                &rpk_sni_for_peer(peers.responder)?.to_str(),
            )?;
            let abandon = Notify::new();
            let dial = async {
                let connection = connecting.await?;
                let (mut send, mut recv) = connection.open_bi().await?;
                send.write_all(&encoded).await?;
                send.finish()?;
                // The responder now waits for stream credit, which this client withholds.
                recv.read_to_end(32).await?;
                if revoke {
                    host.revoked.store(true, Ordering::Release);
                } else {
                    abandon.notify_one();
                }
                Ok::<_, Box<dyn std::error::Error>>(connection.closed().await)
            };
            let accept = async {
                tokio::select! {
                    result = endpoint.accept_attached(&lease) => Some(result),
                    () = abandon.notified() => None,
                }
            };
            let (accepted, closed) =
                tokio::time::timeout(Duration::from_secs(5), async { tokio::join!(accept, dial) })
                    .await?;
            assert_eq!(accepted.is_some(), revoke);
            assert!(accepted.is_none_or(|result| matches!(
                result,
                Err(NativeError::Path(PathError::AuthorizationDenied {
                    code: AppErrorCode::ContentRevoked,
                    ..
                }))
            )));
            let noq::ConnectionError::ApplicationClosed(close) = closed? else {
                return Err("the responder gave no reason".into());
            };
            assert_eq!(close.error_code, expected.into());
        }
        Ok(())
    }

    // An attempt nobody has accepted yet is unauthenticated, and so is anyone who
    // repeats its connection ID. Such datagrams must not pile up behind it.
    #[tokio::test]
    async fn unaccepted_attempt_buffers_a_bounded_number_of_datagrams()
    -> Result<(), Box<dyn std::error::Error>> {
        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
        let client = Identity::from_seed([1; 32])?;
        let server = Identity::from_seed([2; 32])?;
        let remote = server.peer_id();
        // This route has no dispatcher, so the test can hold the raw attempt.
        let endpoint = NativeEndpoint::new(
            noq::TokioRuntime.wrap_udp_socket(bind()?)?,
            server,
            allow_all(),
            PeerConnConfig::default(),
            ConnectionPath::UdpRelay,
            Some(client.peer_id()),
        )?;
        let raw = noq::Endpoint::new(
            build_endpoint_config(),
            None,
            bind()?,
            Arc::new(noq::TokioRuntime),
        )?;
        let proxy = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let _connecting = raw.connect_with(
            client.client_config(
                remote,
                build_transport_config(true, ConnectionPath::Direct)?,
            )?,
            proxy.local_addr()?,
            &rpk_sni_for_peer(remote)?.to_str(),
        )?;
        let mut initial = [0; 2048];
        let (len, _) = proxy.recv_from(&mut initial).await?;
        let initial = initial.get(..len).ok_or("truncated Initial")?;
        let limit = usize::try_from(INCOMING_BUFFER)?
            .checked_div(len)
            .ok_or("empty Initial")?;
        for _ in 0..limit.saturating_mul(4) {
            proxy.send_to(initial, endpoint.local_addr()?).await?;
            tokio::task::yield_now().await;
        }
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(4))
            .ok_or("clock")?;
        let incoming = timeout_at(deadline, endpoint.endpoint.accept())
            .await?
            .ok_or("endpoint closed")?;
        let connection = incoming.accept()?.into_0rtt().map_err(|_| "no 0.5-RTT")?;
        // The first datagram is not buffered, only those that follow it.
        let replayed = connection.0.stats().udp_rx.datagrams;
        assert!(
            replayed > 1 && replayed <= u64::try_from(limit)?.saturating_add(1),
            "replayed {replayed} datagrams with room for {limit}"
        );
        Ok(())
    }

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
