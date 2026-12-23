//! Join one ticket-bound allocation on an RV or a member relay. The physical socket, or the
//! host's tunnel in its place, carries QUIC control and authenticated `0x0C` frames. A second,
//! pinned QUIC handshake protects peer data from the relay.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::Duration;

use bytes::{BufMut, Bytes};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{
    PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketPayload,
};
use fluxlink_proto::wire::RelayHeader;
use fluxlink_sock::MappedAddr;
use noq::{AsyncUdpSocket, Connection, Endpoint, VarInt};
use tokio::time::timeout;

use crate::events::EventKeys;
use crate::nat_probe::random;
use crate::native::socket::Guarded;
use crate::native::{
    Message, NativeEndpoint, NativeError, NativeSession, RelayLink, SessionGuards, unix_time,
};
use crate::rendezvous::{ADDRESS_LEN, decode_address, encode_address};
use crate::rpk::{Identity, authenticated_peer};
use crate::{
    AuthDecision, ConnectionPath, PathError, PeerConnConfig, PeerPair, ProtocolVersion,
    RelayTransport, SessionAuthorization, SessionAuthorizer, build_endpoint_config,
    build_transport_config, rpk_sni_for_peer,
};

pub(crate) mod gate;
mod hosted;
pub(crate) mod side;
mod socket;

pub(crate) use socket::to_ipv6;

/// Prefix on stream zero, followed by one canonical ticket and FIN.
pub const ATTACH: u8 = 1;
/// Prefix on each later stream, one at a time, followed by one canonical ticket and FIN.
/// The relay answers with a big-endian `u32`: zero, or the code of a refusal. A refusal
/// leaves the session on its current ticket.
pub const RENEW: u8 = 3;
/// Prefix on a later stream: this control connection has a new source address, and the
/// relay shall send data there too. The relay sends an [`AddressChallenge`] to that address
/// as a data frame. The peer returns its nonce on the stream, then FIN. The relay answers
/// as for [`RENEW`].
pub const MOVED: u8 = 4;
/// The whole of a later stream, then FIN: asks for the address to which the relay sends the
/// other peer's data. The relay has validated it. The relay answers with a [`PeerAddress`],
/// or with the code of a refusal as for [`RENEW`].
pub const PEER: u8 = 5;
pub const MAX_ATTACH: usize = 16 * 1024 + 1;
const JOIN_TIMEOUT: Duration = Duration::from_secs(15);
/// A lost challenge needs a new request.
const CONFIRM_ATTEMPTS: usize = 5;
const CONFIRM_TIMEOUT: Duration = Duration::from_secs(2);
/// First inner byte of a challenge. Not a QUIC packet, so it can never reach the session.
const CHALLENGE: u8 = 1;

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

    /// Whether the address can be a relay's. Virtual addresses exist only inside this process.
    fn is_routable(&self) -> bool {
        let address = self.address.ip().to_canonical();
        !(MappedAddr::is_in_mapped_prefix(self.address)
            || self.address.port() == 0
            || address.is_unspecified()
            || address.is_multicast()
            || matches!(address, std::net::IpAddr::V4(v4) if v4.is_broadcast()))
    }

    const fn required_flags(&self) -> TicketFlags {
        match self.role {
            RelayRole::Rv { .. } => TicketFlags::ALLOW_RELAY_DATA,
            RelayRole::Peer => TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY),
        }
    }
}

/// An RV behind a [`RelayTransport`]. As [`RelayEndpoint`], but the host's egress finds the
/// way, so there is no address. Member relays accept UDP only.
#[derive(Debug, Clone, Copy)]
pub struct HostedRelay<'a> {
    pub rv_id: &'a str,
    pub instance: [u8; 16],
    pub public_key: PeerId,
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
    // Before the socket is touched. `join_on` checks the rest.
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
    guards: SessionGuards,
    config: PeerConnConfig,
    remote: PeerId,
    ticket: SignedTicket,
) -> Result<NativeSession, NativeError> {
    if !relay.is_routable() {
        return Err(PathError::InvalidPathState.into());
    }
    let route = ConnectionPath::UdpRelay;
    let open = std::future::ready(Ok(socket));
    // Boxed to keep the caller's future small.
    Box::pin(establish(
        open, route, relay, identity, guards, config, remote, ticket,
    ))
    .await
}

/// As [`join`], through a tunnel of the host in place of UDP. The other peer may use either.
///
/// The ticket must also grant [`TicketFlags::ALLOW_TCP_FALLBACK`]. The session needs no
/// permission for native UDP and sends none: it stays on the relay, with
/// [`ConnectionPath::HostedRelay`] as its route, and ends when the tunnel breaks.
pub async fn join_hosted(
    transport: &dyn RelayTransport,
    relay: HostedRelay<'_>,
    identity: Identity,
    guards: SessionGuards,
    config: PeerConnConfig,
    remote: PeerId,
    ticket: SignedTicket,
) -> Result<NativeSession, NativeError> {
    let endpoint = RelayEndpoint {
        role: RelayRole::Rv { rv_id: relay.rv_id },
        instance: relay.instance,
        public_key: relay.public_key,
        address: hosted::RELAY,
    };
    let open = async {
        if !transport.is_available() {
            return Err(PathError::RelayControlUnavailable.into());
        }
        let tunnel = transport.open_tunnel(&relay).await?;
        Ok(Box::new(hosted::Tunnel(tunnel)) as Box<dyn AsyncUdpSocket>)
    };
    let route = ConnectionPath::HostedRelay;
    // Boxed to keep the caller's future small.
    Box::pin(establish(
        open, route, endpoint, identity, guards, config, remote, ticket,
    ))
    .await
}

/// Frees the allocation at once if the caller gives up. The inner connection may not know the
/// round-trip time yet, and would hold the relay's capacity for seconds while it drains.
struct Abandoned(Option<Connection>);

impl Drop for Abandoned {
    fn drop(&mut self) {
        if let Some(control) = self.0.take() {
            control.close(VarInt::from_u32(0), &[]);
        }
    }
}

/// Runs `open` only once the ticket has been authorized for `route`.
#[expect(
    clippy::too_many_arguments,
    reason = "the parameters of the public functions plus the two in which they differ"
)]
async fn establish(
    open: impl Future<Output = Result<Box<dyn AsyncUdpSocket>, NativeError>>,
    route: ConnectionPath,
    relay: RelayEndpoint<'_>,
    identity: Identity,
    mut guards: SessionGuards,
    config: PeerConnConfig,
    remote: PeerId,
    ticket: SignedTicket,
) -> Result<NativeSession, NativeError> {
    guards.require_egress(route)?;
    config.validate()?;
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
    {
        return Err(PathError::InvalidPathState.into());
    }
    let peers = PeerPair {
        initiator: p.initiator_pk,
        responder: p.responder_pk,
        remote,
    };
    let version = ProtocolVersion::negotiate(&[p.version], PROTOCOL_VERSION)?;
    let auth = guards.authorize(route, ticket, peers, version)?;
    let keys = EventKeys::from(auth.payload());
    auth.require_flag(relay.required_flags().union(route.required_flags()))
        .map_err(NativeError::from)
        .inspect_err(|error| guards.rejected(keys, error))?;
    timeout(JOIN_TIMEOUT, async {
        let attaching = async {
            let physical = Guarded::new(open.await?, route, Arc::clone(&guards.network));
            let port = Arc::new(physical.probe_port());
            let link = attach(Box::new(physical), route, relay, &identity, &guards, &auth).await?;
            Ok((link, port))
        };
        let (link, port) = guards
            .while_authorized(route, Some(&auth), attaching)
            .await
            .inspect_err(|error| guards.rejected(keys, error))?;
        let addr = link.remote_addr();
        let control = link.control();
        let mut abandoned = Abandoned(Some(control.clone()));
        let gate = link.gate();
        let side = link.side();
        let challenges = link.challenges();
        let control_endpoint = link.control_endpoint();
        guards.require_egress(route)?;
        let authorized = auth
            .check(unix_time()?, guards.policy.as_ref())
            .map_err(NativeError::from)
            .inspect_err(|error| guards.rejected(keys, error))?
            .signature;
        // Only the first ticket is pinned. The relay itself checks each renewal.
        let verifier = Arc::clone(&guards.authorizer);
        guards.authorizer = Arc::new(ExactTicket {
            authorized,
            verifier: guards.authorizer,
        });
        let shared = Arc::new(identity.share());
        let endpoint = NativeEndpoint::new(
            Box::new(link),
            identity,
            guards,
            config,
            route,
            (!initiator).then_some(remote),
        )?
        .with_relay(RelayLink {
            control,
            control_endpoint,
            challenges,
            verifier,
            gate,
            side,
            port,
            identity: shared,
        });
        let joined = if initiator {
            endpoint.connect(addr, remote, auth.into_ticket()).await
        } else {
            endpoint.accept_attached(&auth).await
        };
        // From here the inner connection's own close reaches the peer through the relay.
        abandoned.0 = None;
        joined.map_err(|error| endpoint.explain(error))
    })
    .await
    .map_err(|_| NativeError::AuthorizationTimeout)?
}

/// Proof that a peer receives data at an address. Each request needs a fresh one.
///
/// The address of a QUIC connection alone is no such proof: a peer could forge the source of
/// one packet and so direct the traffic of its session at a third party.
#[derive(Debug)]
pub struct AddressChallenge([u8; 16]);

impl AddressChallenge {
    pub const LEN: usize = 16;

    pub fn new() -> Result<Self, NativeError> {
        random().map(Self)
    }

    /// The frame for the address in question. `key` is [`HopKeys::from_relay`].
    pub fn frame(&self, key: &[u8; 32], id: u32) -> Result<Bytes, PathError> {
        let mut inner = [CHALLENGE; Self::LEN + 1];
        if let Some((_, nonce)) = inner.split_first_mut() {
            nonce.copy_from_slice(&self.0);
        }
        // The tag is a keyed hash, so the sequence need not be unique. A nonce is used once.
        RelayHeader::seal_frame(key, id, 0, &inner).map_err(|_| PathError::RelayControlUnavailable)
    }

    pub fn confirms(&self, answer: &[u8; Self::LEN]) -> bool {
        self.0 == *answer
    }

    /// The nonce in the authenticated inner payload of a frame from the relay.
    fn decode(inner: &[u8]) -> Option<[u8; Self::LEN]> {
        inner.strip_prefix(&[CHALLENGE])?.try_into().ok()
    }
}

/// Moves the allocation to the current source address of the control connection.
pub(crate) async fn confirm_address(relay: &RelayLink) -> Result<(), NativeError> {
    let mut last = NativeError::AuthorizationTimeout;
    for _ in 0..CONFIRM_ATTEMPTS {
        let mut challenges = relay.challenges.clone();
        challenges.mark_unchanged();
        let request = async {
            let (send, mut recv) = relay.control.open_bi().await?;
            let mut send = Message::new(send);
            send.write_all(&[MOVED]).await?;
            challenges
                .changed()
                .await
                .map_err(|_| PathError::RelayControlUnavailable)?;
            let nonce = *challenges.borrow_and_update();
            send.write_all(&nonce).await?;
            send.finish()?;
            answer(&recv.read_to_end(4).await?)
        };
        match timeout(CONFIRM_TIMEOUT, request).await {
            Ok(Ok(0)) => return Ok(()),
            Ok(Err(error)) => last = error,
            Ok(Ok(_)) | Err(_) => {}
        }
        if let Some(error) = relay.control.close_reason() {
            return Err(error.into());
        }
    }
    Err(last)
}

fn answer(response: &[u8]) -> Result<u32, NativeError> {
    let code = response
        .try_into()
        .map_err(|_| PathError::RelayControlUnavailable)?;
    Ok(u32::from_be_bytes(code))
}

/// The relay's answer to [`PEER`]: a zero `u32`, then the address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerAddress(pub SocketAddr);

impl PeerAddress {
    pub const LEN: usize = 4 + ADDRESS_LEN;

    pub fn encode(self) -> [u8; Self::LEN] {
        let mut wire = [0; Self::LEN];
        let mut dst = wire.as_mut_slice();
        dst.put_u32(0);
        dst.put_slice(&encode_address(self.0));
        wire
    }

    /// Accepts only the canonical encoding. A refusal is [`PathError::AuthorizationDenied`].
    pub fn decode(wire: &[u8]) -> Result<Self, NativeError> {
        let (code, address) = wire
            .split_at_checked(4)
            .ok_or(PathError::RelayControlUnavailable)?;
        match (answer(code)?, address) {
            (0, address) => decode_address(address).map(Self),
            (code, []) => Err(PathError::AuthorizationDenied {
                code: AppErrorCode::from_u32(code).unwrap_or(AppErrorCode::PolicyDenied),
                reason: "peer address refused by the relay".into(),
            }
            .into()),
            _ => Err(PathError::RelayControlUnavailable.into()),
        }
    }
}

/// Asks the relay for the validated address of the other peer. The caller sets the deadline.
pub(crate) async fn peer_address(relay: &RelayLink) -> Result<SocketAddr, NativeError> {
    let (send, mut recv) = relay.control.open_bi().await?;
    let mut send = Message::new(send);
    send.write_all(&[PEER]).await?;
    send.finish()?;
    let PeerAddress(address) = PeerAddress::decode(&recv.read_to_end(PeerAddress::LEN).await?)?;
    Ok(address)
}

/// Continues the allocation behind `control` on `ticket`. Returns zero or the refusal code.
pub(crate) async fn renew(control: &Connection, ticket: &SignedTicket) -> Result<u32, NativeError> {
    let encoded = ticket.encode();
    if encoded.len() >= MAX_ATTACH {
        return Err(NativeError::TooLong);
    }
    let (send, mut recv) = control.open_bi().await?;
    let mut send = Message::new(send);
    send.write_all(&[RENEW]).await?;
    send.write_chunk(encoded).await?;
    send.finish()?;
    answer(&recv.read_to_end(4).await?)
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
    route: ConnectionPath,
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
    let address = canonical(relay.address);
    let (shared, attachment) = socket::share(socket, address);
    let endpoint = Endpoint::new_with_abstract_socket(
        build_endpoint_config(),
        None,
        shared,
        noq::default_runtime().ok_or(NativeError::NoRuntime)?,
    )?;
    let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
    transport
        .max_concurrent_bidi_streams(VarInt::from_u32(0))
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .receive_window(VarInt::from_u32(64))
        // The relay sees this socket's external address, a candidate for a direct path.
        .receive_observed_address_reports(true);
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
    let id = answer(&response)?;
    if id == 0 {
        return Err(PathError::RelayControlUnavailable.into());
    }
    attachment.assign(socket::Inbound {
        id,
        key: keys.from_relay,
    });
    let hop = socket::Hop {
        id,
        key: keys.to_relay,
        relay: destination,
        control: connection,
    };
    // A tunnel reaches nothing but the relay, so there is no socket for a direct path.
    let budget = match route {
        ConnectionPath::HostedRelay => 0,
        _ => usize::from(ticket.payload.punch_budget),
    };
    Ok(socket::RelaySocket::new(endpoint, hop, attachment, budget)?)
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn a_peer_address_has_one_encoding() -> Test {
        for (address, decoded) in [
            ("192.0.2.1:443", "192.0.2.1:443"),
            ("[::ffff:192.0.2.1]:443", "192.0.2.1:443"),
            ("[2001:db8::1]:65535", "[2001:db8::1]:65535"),
        ] {
            let wire = PeerAddress(address.parse()?).encode();
            assert_eq!(PeerAddress::decode(&wire)?, PeerAddress(decoded.parse()?));
            assert_eq!(PeerAddress(decoded.parse()?).encode(), wire);
            for len in 0..wire.len() {
                let part = wire.get(..len).ok_or("length")?;
                assert!(PeerAddress::decode(part).is_err(), "{len} bytes");
            }
            let mut padded = wire.to_vec();
            padded.push(0);
            assert!(PeerAddress::decode(&padded).is_err());
        }
        // No peer can be reached there.
        for address in ["0.0.0.0:443", "192.0.2.1:0", "224.0.0.1:443"] {
            let wire = PeerAddress(address.parse()?).encode();
            assert!(PeerAddress::decode(&wire).is_err(), "{address}");
        }
        Ok(())
    }

    #[test]
    fn a_refused_peer_address_is_only_a_code() -> Test {
        for (code, expected) in [
            (
                AppErrorCode::Unavailable.as_u32(),
                AppErrorCode::Unavailable,
            ),
            (u32::MAX, AppErrorCode::PolicyDenied),
        ] {
            let refusal = PeerAddress::decode(&code.to_be_bytes());
            assert!(
                matches!(
                    &refusal,
                    Err(NativeError::Path(PathError::AuthorizationDenied { code, .. }))
                        if *code == expected
                ),
                "{refusal:?}"
            );
            let mut wire = PeerAddress("192.0.2.1:443".parse()?).encode();
            wire.as_mut_slice().put_u32(code);
            let padded = PeerAddress::decode(&wire);
            assert!(
                matches!(
                    padded,
                    Err(NativeError::Path(PathError::RelayControlUnavailable))
                ),
                "{padded:?}"
            );
        }
        Ok(())
    }
}
