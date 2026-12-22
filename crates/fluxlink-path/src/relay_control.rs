//! Join one ticket-bound allocation on an RV or a member relay. The physical socket carries
//! QUIC control and authenticated `0x0C` frames. A second, pinned QUIC handshake protects
//! peer data from the relay.

use std::net::{SocketAddr, UdpSocket};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{
    PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketPayload,
};
use fluxlink_sock::MappedAddr;
use noq::{AsyncUdpSocket, Connection, Endpoint, VarInt};
use tokio::time::timeout;

use crate::events::EventKeys;
use crate::mux::multiplex;
use crate::native::socket::Guarded;
use crate::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards, unix_time};
use crate::rpk::{Identity, authenticated_peer};
use crate::{
    AuthDecision, ConnectionPath, PathError, PeerConnConfig, PeerPair, ProtocolVersion,
    SessionAuthorization, SessionAuthorizer, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};

mod socket;

/// Prefix on stream zero, followed by one canonical ticket and FIN.
pub const ATTACH: u8 = 1;
pub const MAX_ATTACH: usize = 16 * 1024 + 1;
const JOIN_TIMEOUT: Duration = Duration::from_secs(15);

/// The kind of relay that the caller expects the ticket to name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelayRole<'a> {
    /// An RV known by its logical name.
    Rv { rv_id: &'a str },
    /// A member relay. The ticket itself signs its public key and its addresses.
    Peer,
}

/// Trusted routing information distributed separately from the signed ticket.
#[derive(Debug, Clone, Copy)]
pub struct RelayEndpoint<'a> {
    pub role: RelayRole<'a>,
    pub instance: [u8; 16],
    pub public_key: PeerId,
    pub address: SocketAddr,
}

impl RelayEndpoint<'_> {
    /// Whether the ticket names exactly this relay, activation and, for a member, address.
    fn matches(&self, ticket: &TicketPayload) -> bool {
        self.instance != [0; 16]
            && ticket.relay_instance == self.instance
            && match (self.role, &ticket.relay_target) {
                (RelayRole::Rv { rv_id }, RelayTarget::Rv { rv_id: signed }) => {
                    !rv_id.is_empty() && signed == rv_id
                }
                (
                    RelayRole::Peer,
                    RelayTarget::Peer {
                        relay_pk,
                        static_endpoints,
                    },
                ) => {
                    let address = canonical(self.address);
                    *relay_pk == self.public_key
                        && *relay_pk != ticket.initiator_pk
                        && *relay_pk != ticket.responder_pk
                        && static_endpoints
                            .iter()
                            .any(|signed| canonical(*signed) == address)
                }
                _ => false,
            }
    }

    const fn required_flags(&self) -> TicketFlags {
        match self.role {
            RelayRole::Rv { .. } => TicketFlags::ALLOW_RELAY_DATA,
            RelayRole::Peer => TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY),
        }
    }
}

/// Independent, connection-specific keys. Never serialize them or log them.
pub struct HopKeys {
    pub to_relay: [u8; 32],
    pub from_relay: [u8; 32],
}

impl std::fmt::Debug for HopKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HopKeys").finish_non_exhaustive()
    }
}

impl HopKeys {
    /// Call only after authenticating both the TLS identity and the signed capability.
    pub fn derive(connection: &Connection, ticket: &SignedTicket) -> Result<Self, PathError> {
        let export = |label: &[u8]| {
            let mut key = [0; 32];
            connection
                .export_keying_material(&mut key, label, &ticket.signature)
                .map_err(|_| PathError::RelayControlUnavailable)?;
            Ok::<_, PathError>(key)
        };
        Ok(Self {
            to_relay: export(b"EXPORTER-FluxLink-v2-peer-to-relay")?,
            from_relay: export(b"EXPORTER-FluxLink-v2-relay-to-peer")?,
        })
    }
}

/// Both peers call this with the same ticket and with their own bound UDP socket.
/// The signed initiator dials the inner connection. The responder pins its RPK and
/// the precise allocation ticket, not just its content or its issuer.
///
/// The relay holds a ticket until both ends of its previous session have closed. Until
/// then it refuses the same ticket with [`AppErrorCode::Unavailable`]: retry after a delay.
pub async fn join(
    socket: UdpSocket,
    relay: RelayEndpoint<'_>,
    identity: Identity,
    guards: SessionGuards,
    config: PeerConnConfig,
    remote: PeerId,
    ticket: SignedTicket,
) -> Result<NativeSession, NativeError> {
    guards.require_udp()?;
    let runtime = noq::default_runtime().ok_or(NativeError::NoRuntime)?;
    socket.set_nonblocking(true)?;
    join_on(
        runtime.wrap_udp_socket(socket)?,
        relay,
        identity,
        guards,
        config,
        remote,
        ticket,
    )
    .await
}

/// As [`join`], with a host-provided physical socket, e.g. a shared uplink budget.
/// Both control and data use senders created by this socket; no side socket is opened.
pub async fn join_on(
    socket: Box<dyn AsyncUdpSocket>,
    relay: RelayEndpoint<'_>,
    identity: Identity,
    mut guards: SessionGuards,
    config: PeerConnConfig,
    remote: PeerId,
    ticket: SignedTicket,
) -> Result<NativeSession, NativeError> {
    guards.require_udp()?;
    config.validate()?;
    let address = relay.address.ip().to_canonical();
    let p = &ticket.payload;
    let initiator = p.initiator_pk == identity.peer_id();
    if !relay.matches(p)
        || p.initiator_pk == p.responder_pk
        || (p.responder_pk != identity.peer_id() && !initiator)
        || remote
            != if initiator {
                p.responder_pk
            } else {
                p.initiator_pk
            }
        || MappedAddr::is_in_mapped_prefix(relay.address)
        || relay.address.port() == 0
        || address.is_unspecified()
        || address.is_multicast()
        || matches!(address, std::net::IpAddr::V4(v4) if v4.is_broadcast())
    {
        return Err(PathError::InvalidPathState.into());
    }
    let peers = PeerPair {
        initiator: p.initiator_pk,
        responder: p.responder_pk,
        remote,
    };
    let version = ProtocolVersion::negotiate(&[p.version], PROTOCOL_VERSION)?;
    let auth = guards.authorize(ticket, peers, version)?;
    let keys = EventKeys::from(auth.payload());
    auth.require_flag(relay.required_flags())
        .map_err(NativeError::from)
        .inspect_err(|error| guards.rejected(keys, error))?;
    let physical = Guarded::new(socket, Arc::clone(&guards.network));
    timeout(JOIN_TIMEOUT, async {
        let attaching = attach(Box::new(physical), relay, &identity, &guards, &auth);
        let link = guards
            .while_authorized(Some(&auth), attaching)
            .await
            .inspect_err(|error| guards.rejected(keys, error))?;
        let addr = link.remote_addr();
        let control = link.control();
        guards.require_udp()?;
        let authorized = auth
            .check(unix_time()?, guards.policy.as_ref())
            .map_err(NativeError::from)
            .inspect_err(|error| guards.rejected(keys, error))?
            .signature;
        guards.authorizer = Arc::new(ExactTicket {
            authorized,
            verifier: guards.authorizer,
        });
        let endpoint = NativeEndpoint::new(
            Box::new(link),
            identity,
            guards,
            config,
            ConnectionPath::UdpRelay,
            (!initiator).then_some(remote),
        )?
        .with_relay(control);
        let joined = if initiator {
            endpoint.connect(addr, remote, auth.into_ticket()).await
        } else {
            endpoint.accept_attached(&auth).await
        };
        joined.map_err(|error| endpoint.explain(error))
    })
    .await
    .map_err(|_| NativeError::AuthorizationTimeout)?
}

struct ExactTicket {
    authorized: [u8; 64],
    verifier: Arc<dyn SessionAuthorizer>,
}

impl SessionAuthorizer for ExactTicket {
    fn authorize(&self, ticket: &SignedTicket, peer: PeerId) -> AuthDecision {
        if ticket.signature != self.authorized {
            return AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "inner ticket differs from relay allocation".into(),
            };
        }
        self.verifier.authorize(ticket, peer)
    }
}

// Collapse only IPv4-mapped addresses. Keep the scope ID of native IPv6 endpoints.
fn canonical(mut address: SocketAddr) -> SocketAddr {
    address.set_ip(address.ip().to_canonical());
    address
}

async fn attach(
    socket: Box<dyn AsyncUdpSocket>,
    relay: RelayEndpoint<'_>,
    identity: &Identity,
    guards: &SessionGuards,
    auth: &SessionAuthorization,
) -> Result<socket::RelaySocket, NativeError> {
    let ticket = auth.check(unix_time()?, guards.policy.as_ref())?;
    let encoded = ticket.encode();
    if encoded.len() >= MAX_ATTACH {
        return Err(NativeError::TooLong);
    }
    let hop = Arc::new(OnceLock::new());
    let address = canonical(relay.address);
    let (receive, queue) = socket::receiver(address, Arc::clone(&hop));
    let (mux, egress) = multiplex(socket, receive);
    let endpoint = Endpoint::new_with_abstract_socket(
        build_endpoint_config(),
        None,
        mux,
        noq::default_runtime().ok_or(NativeError::NoRuntime)?,
    )?;
    let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(64));
    let tls = identity.client_config(relay.public_key, transport)?;
    let sni = rpk_sni_for_peer(relay.public_key)?;
    let connecting = endpoint.connect_with(tls, address, &sni.to_str())?;
    // On a dual-stack socket noq maps IPv4 to IPv6. Use exactly the same destination
    // family for the authenticated outer packets as for the control connection.
    let destination = connecting.remote_address();
    let connection = connecting.await?;
    connection.handshake_confirmed().await?;
    if authenticated_peer(&connection)? != relay.public_key {
        return Err(NativeError::Quarantine);
    }
    let keys = HopKeys::derive(&connection, ticket)?;
    let (mut send, mut recv) = connection.open_bi().await?;
    send.write_all(&[ATTACH]).await?;
    send.write_chunk(encoded).await?;
    send.finish()?;
    let response = recv.read_to_end(4).await?;
    let id = u32::from_be_bytes(
        response
            .as_slice()
            .try_into()
            .map_err(|_| PathError::RelayControlUnavailable)?,
    );
    if id == 0 {
        return Err(PathError::RelayControlUnavailable.into());
    }
    hop.set(socket::Inbound {
        id,
        key: keys.from_relay,
    })
    .map_err(|_| NativeError::Quarantine)?;
    Ok(socket::RelaySocket::new(
        endpoint,
        connection,
        egress,
        queue,
        destination,
        id,
        keys.to_relay,
    ))
}
