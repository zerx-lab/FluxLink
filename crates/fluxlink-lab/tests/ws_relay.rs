//! Relay sessions through TLS and `WebSocket`, against a real relay service on loopback.

use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::num::NonZeroUsize;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeError, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{
    HostedRelay, RelayEndpoint, RelayRole, join, join_hosted, join_on,
};
use fluxlink_path::rpk::Identity;
use fluxlink_path::ws_relay::{self, WsRelayError};
use fluxlink_path::{
    AuthDecision, ConnectionPath, OpenTunnel, PathError, PeerConnConfig, PolicyDecision,
    PolicyGuard, RelayTransport, SessionAuthorizer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_relay::{AuditSink, RelayAuditRecord};
use fluxlink_rv::{
    Activation, Controller, KeyRegistration, RelayServer, RvConfig, ServerStats, ServiceError,
    WsCertificate,
};
use fluxlink_sock::{
    DefaultNetworkPolicy, InterfaceAddr, InterfaceInfo, NetworkPolicy, bind_udp_socket,
};
use noq::udp::RecvMeta;
use noq::{AsyncUdpSocket, UdpSender};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, version::TLS13};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
/// Shorter than the relay's handshake timeout.
const DEADLINE: Duration = Duration::from_secs(4);
const TRANSFER_DEADLINE: Duration = Duration::from_secs(60);
const RV: &str = "lab";
const NAME: &str = "relay.test";
const RELAY: u8 = 1;
const ADMIN: u8 = 2;
const ALICE: u8 = 3;
const BOB: u8 = 4;
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;
/// Of the relay, for tunnels over TLS.
#[cfg(unix)]
const TUNNELS_PER_SOURCE: usize = 64;

fn now() -> Test<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(signer(seed).verifying_key().to_bytes())
}

fn udp() -> Test<UdpSocket> {
    Ok(bind_udp_socket("127.0.0.1:0".parse()?, None)?)
}

fn file(name: &str) -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/tls")
        .join(name)
}

#[expect(deprecated, reason = "the only approved provider")]
fn trust() -> Test<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    roots.add(CertificateDer::from_pem_file(file("ca.pem"))?)?;
    Ok(Arc::new(
        ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
            .with_protocol_versions(&[&TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth(),
    ))
}

fn policy(
    sequence: u64,
    base_sequence: Option<u64>,
    entries: Vec<RevocationEntry>,
) -> Test<PolicyEnvelope> {
    let issued_at = now()?.saturating_sub(1);
    Ok(PolicyEnvelope::sign(
        PolicyRevision {
            sequence,
            base_sequence,
            min_policy_epoch: 1,
            issued_at,
            expires_at: issued_at.saturating_add(60),
        },
        entries,
        "governance".into(),
        &signer(GOVERNANCE),
    ))
}

fn flags() -> TicketFlags {
    TicketFlags::ALLOW_RELAY_DATA
        .union(TicketFlags::ALLOW_TCP_FALLBACK)
        .union(TicketFlags::ALLOW_REFRESH)
}

fn target() -> RelayTarget {
    RelayTarget::Rv { rv_id: RV.into() }
}

fn ticket(instance: [u8; 16], id: u8, flags: TicketFlags) -> Test<SignedTicket> {
    let issued_at = now()?.saturating_sub(1);
    let payload = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([9; 16]),
        app_id: 1,
        policy_epoch: 1,
        flags,
        initiator_pk: peer(ALICE),
        responder_pk: peer(BOB),
        relay_target: target(),
        relay_instance: instance,
        binding: None,
        relay_quota_bytes: 64 * 1024 * 1024,
        // Invites both peers to look for a direct path.
        punch_budget: 8,
        issued_at,
        expires_at: issued_at.saturating_add(120),
        app_scope: AppScope::DEVICE_LINK,
        app_claims: Vec::new(),
    };
    Ok(SignedTicket::sign(
        "issuer".into(),
        payload,
        &signer(SIGNER),
    ))
}

struct Host;

impl SessionAuthorizer for Host {
    fn authorize(&self, ticket: &SignedTicket, _: PeerId) -> AuthDecision {
        if ticket.verify(&signer(SIGNER).verifying_key()).is_ok() {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "issuer".into(),
            }
        }
    }
}

impl PolicyGuard for Host {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }
    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

/// Forbids native UDP.
struct TcpOnly;

impl NetworkPolicy for TcpOnly {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        true
    }
    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        true
    }
    fn proxy_environment_active(&self) -> bool {
        true
    }
}

fn guards(network: Arc<dyn NetworkPolicy>) -> SessionGuards {
    SessionGuards {
        network,
        policy: Arc::new(Host),
        authorizer: Arc::new(Host),
        min_policy_epoch: 1,
        events: None,
    }
}

struct Silent;

impl AuditSink for Silent {
    fn record(&self, _: &RelayAuditRecord) {}
}

/// An active relay with a UDP port and a tunnel port.
struct Service {
    udp: SocketAddr,
    tcp: SocketAddr,
    instance: [u8; 16],
    admin: Controller,
    stats: Arc<ServerStats>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<(), ServiceError>>,
}

impl Service {
    async fn start(listen: &str, tls: bool) -> Test<Self> {
        let socket = udp()?;
        let udp_listen = socket.local_addr()?;
        let listener = TcpListener::bind(listen)?;
        let tcp = listener.local_addr()?;
        let certificate = tls.then(|| WsCertificate {
            chain: file("relay.pem"),
            private_key: file("relay.key"),
        });
        let identity = Identity::from_seed([RELAY; 32])?;
        let config = RvConfig {
            controller: Some(peer(ADMIN)),
            udp_listen,
            ws_listen: Some(tcp),
            ws_tls: certificate.clone(),
            max_sessions: 4,
            max_replay_entries: 16,
            ..RvConfig::default()
        };
        let server = RelayServer::new(config, socket, &identity, Box::new(Silent))?
            .with_ws_relay(listener, certificate.as_ref())?;
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            udp_listen,
            peer(RELAY),
        )
        .await?;
        let active = admin
            .activate(&Activation {
                target: target(),
                min_sequence: 1,
                min_epoch: 1,
                ticket_key: KeyRegistration {
                    id: "issuer".into(),
                    key: signer(SIGNER).verifying_key(),
                },
                policy_key: KeyRegistration {
                    id: "governance".into(),
                    key: signer(GOVERNANCE).verifying_key(),
                },
                snapshot: policy(1, None, Vec::new())?,
            })
            .await?;
        Ok(Self {
            udp: udp_listen,
            tcp,
            instance: active.instance,
            admin,
            stats,
            stop,
            server,
        })
    }

    fn ticket(&self) -> Test<SignedTicket> {
        ticket(self.instance, 1, flags())
    }

    fn egress(&self) -> Egress {
        Egress {
            relay: self.tcp,
            proxy: None,
            name: NAME,
            tls: true,
            attempts: AtomicUsize::new(0),
        }
    }

    fn route(&self) -> RelayEndpoint<'static> {
        RelayEndpoint {
            role: RelayRole::Rv { rv_id: RV },
            instance: self.instance,
            public_key: peer(RELAY),
            address: self.udp,
        }
    }

    /// Joins through a tunnel, on a host that forbids native UDP.
    async fn tunnelled(
        &self,
        egress: &Egress,
        local: u8,
        ticket: &SignedTicket,
    ) -> Test<Result<NativeSession, NativeError>> {
        let relay = HostedRelay {
            rv_id: RV,
            instance: self.instance,
            public_key: peer(RELAY),
        };
        let joining = join_hosted(
            egress,
            relay,
            Identity::from_seed([local; 32])?,
            guards(Arc::new(TcpOnly)),
            PeerConnConfig::default(),
            peer(if local == ALICE { BOB } else { ALICE }),
            SignedTicket::decode(&ticket.encode())?,
        );
        Ok(timeout(DEADLINE, joining).await?)
    }

    /// Both peers through tunnels of their own.
    async fn pair(
        &self,
        egress: &Egress,
        ticket: &SignedTicket,
    ) -> Test<(NativeSession, NativeSession)> {
        let (alice, bob) = Box::pin(async {
            tokio::join!(
                self.tunnelled(egress, ALICE, ticket),
                self.tunnelled(egress, BOB, ticket)
            )
        })
        .await;
        Ok((alice??, bob??))
    }

    async fn stop(self) -> Test {
        self.stop.send(()).map_err(|()| "server already stopped")?;
        timeout(DEADLINE, self.server).await???;
        Ok(())
    }
}

/// The host's own way to the relay.
struct Egress {
    relay: SocketAddr,
    proxy: Option<SocketAddr>,
    name: &'static str,
    tls: bool,
    attempts: AtomicUsize,
}

impl RelayTransport for Egress {
    fn name(&self) -> &'static str {
        "lab"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn open_tunnel<'a>(&'a self, _: &'a HostedRelay<'a>) -> OpenTunnel<'a> {
        Box::pin(async move {
            self.attempts.fetch_add(1, Ordering::Relaxed);
            let mut stream = TcpStream::connect(self.proxy.unwrap_or(self.relay)).await?;
            if self.proxy.is_some() {
                let request = format!("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n\r\n", self.relay);
                stream.write_all(request.as_bytes()).await?;
                let response = head(&mut stream).await?;
                if !response.starts_with("HTTP/1.1 200 ") {
                    return Err(io::Error::other(response));
                }
            }
            if !self.tls {
                return Ok(ws_relay::upgrade(stream, self.name).await?);
            }
            let name = ServerName::try_from(self.name).map_err(io::Error::other)?;
            let trust = trust().map_err(|error| io::Error::other(error.to_string()))?;
            Ok(ws_relay::connect(stream, name, trust).await?)
        })
    }
}

/// Reads an HTTP message head, and nothing behind it.
async fn head(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(stream.read_u8().await?);
    }
    String::from_utf8(head).map_err(io::Error::other)
}

/// Records where packets come from, and can present them as coming from `alias`.
#[derive(Debug)]
struct Recording {
    inner: Box<dyn AsyncUdpSocket>,
    sources: Arc<Mutex<Vec<SocketAddr>>>,
    alias: Option<SocketAddr>,
}

impl AsyncUdpSocket for Recording {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.inner.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        let mut sources = self.sources.lock().map_err(|_| io::ErrorKind::Other)?;
        for info in meta.iter_mut().take(count) {
            if !sources.contains(&info.addr) {
                sources.push(info.addr);
            }
            info.addr = self.alias.unwrap_or(info.addr);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

/// Sends `len` bytes each way at once and compares them.
async fn exchange(alice: &NativeSession, bob: &NativeSession, len: usize) -> Test {
    let pattern = |seed: u8| -> Vec<u8> {
        (0..len)
            .map(|n| {
                let [low, high, ..] = n.wrapping_mul(31).to_le_bytes();
                low ^ high ^ seed
            })
            .collect()
    };
    let (question, reply) = (pattern(1), pattern(2));
    let asking = async {
        let mut stream = alice.open_bi().await?;
        stream.write_all(&question).await?;
        stream.finish()?;
        stream.read_to_end(len).await
    };
    let answering = async {
        let mut stream = bob.accept_bi().await?;
        let received = stream.read_to_end(len).await?;
        stream.write_all(&reply).await?;
        stream.finish()?;
        Ok::<_, NativeError>((stream, received))
    };
    let (answer, received) =
        timeout(TRANSFER_DEADLINE, async { tokio::join!(asking, answering) }).await?;
    let (_stream, received) = received?;
    assert!(received == question, "corrupt on the way to Bob");
    assert!(answer? == reply, "corrupt on the way to Alice");
    Ok(())
}

async fn datagram(from: &NativeSession, to: &NativeSession, len: usize) -> Test {
    let sent = vec![7; len];
    // Datagrams may be lost, even here.
    let received = timeout(DEADLINE, async {
        loop {
            from.send_datagram(sent.clone().into())?;
            if let Ok(received) = timeout(Duration::from_millis(200), to.read_datagram()).await {
                return received;
            }
        }
    })
    .await??;
    assert_eq!(received, sent);
    Ok(())
}

#[tokio::test]
async fn two_tunnelled_peers_exchange_megabytes_until_the_relay_stops() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let (alice, bob) = service.pair(&service.egress(), &service.ticket()?).await?;
    exchange(&alice, &bob, 4 * 1024 * 1024).await?;
    for (from, to) in [(&alice, &bob), (&bob, &alice)] {
        assert_eq!(from.route()?, ConnectionPath::HostedRelay);
        // The limit of every relayed path, whatever carries it.
        assert_eq!(from.max_datagram_size(), Some(1152));
        datagram(from, to, 1152).await?;
        assert!(from.send_datagram(vec![0; 1153].into()).is_err());
    }
    assert!(service.stats.forwarded_packets() > 0);

    service.stop().await?;
    for session in [&alice, &bob] {
        let ended = timeout(DEADLINE, session.read_datagram()).await?;
        assert!(ended.is_err(), "{ended:?}");
    }
    Ok(())
}

#[tokio::test]
async fn a_tunnelled_peer_meets_a_udp_peer_and_never_sends_udp_itself() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let ticket = service.ticket()?;
    let egress = service.egress();
    let socket = udp()?;
    socket.set_nonblocking(true)?;
    let sources = Arc::new(Mutex::new(Vec::new()));
    let recording = Recording {
        inner: noq::default_runtime()
            .ok_or("no runtime")?
            .wrap_udp_socket(socket)?,
        sources: Arc::clone(&sources),
        alias: None,
    };
    // Bob may use direct paths, and offers his address for one.
    let joining = join_on(
        Box::new(recording),
        service.route(),
        Identity::from_seed([BOB; 32])?,
        guards(Arc::new(DefaultNetworkPolicy)),
        PeerConnConfig::default(),
        peer(ALICE),
        SignedTicket::decode(&ticket.encode())?,
    );
    let (alice, bob) = Box::pin(async {
        tokio::join!(
            service.tunnelled(&egress, ALICE, &ticket),
            timeout(DEADLINE, joining)
        )
    })
    .await;
    let (alice, bob) = (alice??, bob??);
    exchange(&alice, &bob, 2 * 1024 * 1024).await?;
    exchange(&bob, &alice, 1024).await?;
    // Time for the first round of probes.
    tokio::time::sleep(Duration::from_secs(1)).await;
    datagram(&alice, &bob, 100).await?;
    datagram(&bob, &alice, 100).await?;
    assert_eq!(alice.route()?, ConnectionPath::HostedRelay);
    assert_eq!(bob.route()?, ConnectionPath::UdpRelay);
    // Whatever reached Bob over UDP came from the relay.
    assert_eq!(*sources.lock().map_err(|_| "sources")?, [service.udp]);
    service.stop().await
}

#[tokio::test]
async fn renewal_and_revocation_work_through_the_tunnel() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let first = service.ticket()?;
    let (alice, bob) = service.pair(&service.egress(), &first).await?;
    let mut payload = SignedTicket::decode(&first.encode())?.payload;
    payload.ticket_id = TicketId([2; 16]);
    payload.expires_at = payload.expires_at.saturating_add(60);
    let next = SignedTicket::sign("issuer".into(), payload, &signer(SIGNER));
    timeout(DEADLINE, alice.renew(next)).await??;
    for session in [&alice, &bob] {
        assert_eq!(session.ticket()?.payload.ticket_id, TicketId([2; 16]));
    }
    exchange(&alice, &bob, 1024).await?;

    let withdrawn = policy(
        2,
        Some(1),
        vec![RevocationEntry {
            target: PolicyTarget::Peer(peer(ALICE)),
            action: PolicyAction::Revoke,
            reason: "withdrawn".into(),
        }],
    )?;
    let status = service.admin.apply(service.instance, &withdrawn).await?;
    assert_eq!(status.active_sessions, 0);
    for session in [&alice, &bob] {
        let ended = timeout(DEADLINE, session.read_datagram()).await?;
        assert!(ended.is_err(), "{ended:?}");
    }
    service.stop().await
}

#[tokio::test]
async fn a_ticket_without_tcp_fallback_is_refused_by_the_host_and_by_the_relay() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let ticket = ticket(service.instance, 1, TicketFlags::ALLOW_RELAY_DATA)?;
    let egress = service.egress();
    let refused = service.tunnelled(&egress, ALICE, &ticket).await?;
    assert!(
        matches!(
            refused,
            Err(NativeError::Path(PathError::AuthorizationDenied {
                code: AppErrorCode::PolicyDenied,
                ..
            }))
        ),
        "{refused:?}"
    );
    assert_eq!(egress.attempts.load(Ordering::Relaxed), 0);

    // A host that hides the tunnel behind the UDP interface gets no further.
    let relay = HostedRelay {
        rv_id: RV,
        instance: service.instance,
        public_key: peer(RELAY),
    };
    let SocketAddr::V4(relay_v4) = service.udp else {
        return Err("expected an IPv4 listener".into());
    };
    let disguised = Recording {
        inner: egress.open_tunnel(&relay).await?,
        sources: Arc::default(),
        // The tunnel looks like an IPv6 socket, to which this is the relay's address.
        alias: Some(SocketAddr::from((
            relay_v4.ip().to_ipv6_mapped(),
            relay_v4.port(),
        ))),
    };
    let joining = join_on(
        Box::new(disguised),
        service.route(),
        Identity::from_seed([ALICE; 32])?,
        guards(Arc::new(DefaultNetworkPolicy)),
        PeerConnConfig::default(),
        peer(BOB),
        SignedTicket::decode(&ticket.encode())?,
    );
    let refused = timeout(DEADLINE, joining).await?;
    assert!(
        matches!(
            refused,
            Err(NativeError::Connection(_) | NativeError::Read(_) | NativeError::Write(_))
        ),
        "{refused:?}"
    );
    assert_eq!(service.admin.status().await?.pending_peers, 0);

    // Over UDP the same ticket is good.
    let attach = |local, remote| {
        Ok::<_, Box<dyn std::error::Error>>(join(
            udp()?,
            service.route(),
            Identity::from_seed([local; 32])?,
            guards(Arc::new(DefaultNetworkPolicy)),
            PeerConnConfig::default(),
            peer(remote),
            SignedTicket::decode(&ticket.encode())?,
        ))
    };
    let (alice, bob) = (attach(ALICE, BOB)?, attach(BOB, ALICE)?);
    let (alice, bob) = timeout(DEADLINE, Box::pin(async { tokio::join!(alice, bob) })).await?;
    exchange(&alice?, &bob?, 1024).await?;
    service.stop().await
}

#[tokio::test]
async fn the_host_can_supply_a_stream_through_an_http_proxy() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let address = proxy.local_addr()?;
    let requests = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&requests);
    let serving = tokio::spawn(async move {
        loop {
            let (mut client, _) = proxy.accept().await?;
            let log = Arc::clone(&log);
            tokio::spawn(async move {
                let request = head(&mut client).await?;
                let target = request
                    .strip_prefix("CONNECT ")
                    .and_then(|rest| rest.split(' ').next())
                    .ok_or(io::ErrorKind::InvalidInput)?;
                let mut relay = TcpStream::connect(target).await?;
                log.lock()
                    .map_err(|_| io::ErrorKind::Other)?
                    .push(target.to_owned());
                client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await?;
                copy_bidirectional(&mut client, &mut relay).await
            });
        }
        #[expect(unreachable_code, reason = "names the error type of the loop")]
        Ok::<(), io::Error>(())
    });
    let egress = Egress {
        proxy: Some(address),
        ..service.egress()
    };
    let (alice, bob) = service.pair(&egress, &service.ticket()?).await?;
    exchange(&alice, &bob, 1024 * 1024).await?;
    let relay = service.tcp.to_string();
    assert_eq!(
        *requests.lock().map_err(|_| "requests")?,
        [relay.as_str(), relay.as_str()]
    );
    serving.abort();
    service.stop().await
}

/// A client's upgrade request, and the head of the relay's answer.
async fn upgrade(relay: SocketAddr, path: &str, protocol: &str) -> Test<(TcpStream, String)> {
    let mut stream = TcpStream::connect(relay).await?;
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {NAME}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
         Sec-WebSocket-Protocol: {protocol}\r\n\r\n"
    );
    stream.write_all(request.as_bytes()).await?;
    let response = timeout(DEADLINE, head(&mut stream)).await??;
    Ok((stream, response))
}

/// A final client frame. The zero mask leaves the payload as it is.
fn frame(opcode: u8, payload: &[u8]) -> Test<Vec<u8>> {
    let mut frame = vec![0x80 | opcode, 0x80 | 0x7e];
    frame.extend_from_slice(&u16::try_from(payload.len())?.to_be_bytes());
    frame.extend_from_slice(&[0; 4]);
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// Waits until the relay closes the connection, and returns what it sent before.
async fn rest(stream: &mut TcpStream) -> Test<Vec<u8>> {
    rest_within(DEADLINE, stream).await
}

async fn rest_within(limit: Duration, stream: &mut TcpStream) -> Test<Vec<u8>> {
    let mut rest = Vec::new();
    // Closing with unread data resets the connection, which is as good.
    let _reset = timeout(limit, stream.read_to_end(&mut rest)).await?;
    Ok(rest)
}

#[tokio::test]
async fn abuse_of_the_tunnel_ends_only_that_tunnel() -> Test {
    // As behind a local proxy, so that the frames can be written by hand.
    let service = Service::start("127.0.0.1:0", false).await?;
    let egress = Egress {
        tls: false,
        ..service.egress()
    };
    let (alice, bob) = service.pair(&egress, &service.ticket()?).await?;

    let good = (ws_relay::PATH, ws_relay::SUBPROTOCOL);
    for (path, protocol, status) in [
        ("/", good.1, "HTTP/1.1 404 "),
        (good.0, "fluxlink.v1", "HTTP/1.1 400 "),
        (good.0, "chat, fluxlink.v2", "HTTP/1.1 101 "),
    ] {
        let (_, response) = upgrade(service.tcp, path, protocol).await?;
        assert!(response.starts_with(status), "{response}");
    }
    let mut http = TcpStream::connect(service.tcp).await?;
    http.write_all(b"\x16\x03\x01 not http\r\n\r\n").await?;
    rest(&mut http).await?;

    for (opcode, len) in [(1, 5), (2, ws_relay::MAX_MESSAGE + 1), (3, 5)] {
        let (mut stream, response) = upgrade(service.tcp, good.0, good.1).await?;
        assert!(response.starts_with("HTTP/1.1 101 "), "{response}");
        stream.write_all(&frame(opcode, &vec![0x40; len])?).await?;
        let answer = rest(&mut stream).await?;
        if opcode == 1 {
            // Close, "unsupported data".
            assert_eq!(answer, [0x88, 2, 0x03, 0xeb]);
        }
    }

    // Datagrams that mean nothing are dropped, as they are over UDP.
    let (mut stream, _) = upgrade(service.tcp, good.0, good.1).await?;
    let dropped = service.stats.dropped_packets();
    for first in [0x00, 0x0c, 0x0d, 0x40, 0xc0, 0xff] {
        for len in [1, 20, 60, ws_relay::MAX_MESSAGE] {
            stream.write_all(&frame(2, &vec![first; len])?).await?;
        }
    }
    stream.write_all(&frame(9, b"ping")?).await?;
    let mut pong = [0; 6];
    timeout(DEADLINE, async {
        // Skips the answers of QUIC to the garbage.
        loop {
            let [opcode, len] = [stream.read_u8().await?, stream.read_u8().await?];
            let len = match len {
                126 => stream.read_u16().await?.into(),
                len => usize::from(len),
            };
            let mut payload = vec![0; len];
            stream.read_exact(&mut payload).await?;
            if opcode == 0x8a {
                pong.get_mut(2..)
                    .ok_or(io::ErrorKind::InvalidData)?
                    .copy_from_slice(&payload);
                return Ok::<_, io::Error>(());
            }
        }
    })
    .await??;
    assert_eq!(pong, *b"\0\0ping");
    timeout(DEADLINE, async {
        // The bare frame types of a valid length, relay data and NAT probe.
        while service.stats.dropped_packets() < dropped.saturating_add(3) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await?;

    exchange(&alice, &bob, 64 * 1024).await?;
    service.stop().await
}

#[tokio::test]
async fn a_relay_refuses_unusable_certificates_and_plain_text_for_others() -> Test {
    let equip = |listen: &str, files: Option<(&str, &str)>| {
        let socket = udp()?;
        let config = RvConfig {
            controller: Some(peer(ADMIN)),
            udp_listen: socket.local_addr()?,
            ws_listen: None,
            ..RvConfig::default()
        };
        let identity = Identity::from_seed([RELAY; 32])?;
        let certificate = files.map(|(chain, key)| WsCertificate {
            chain: file(chain),
            private_key: file(key),
        });
        let server = RelayServer::new(config, socket, &identity, Box::new(Silent))?;
        Ok::<_, Box<dyn std::error::Error>>(
            server.with_ws_relay(TcpListener::bind(listen)?, certificate.as_ref()),
        )
    };
    let good = Some(("relay.pem", "relay.key"));
    assert!(equip("0.0.0.0:0", good)?.is_ok());
    let exposed = equip("0.0.0.0:0", None)?;
    assert!(
        matches!(exposed, Err(ServiceError::Config(_))),
        "{exposed:?}"
    );
    for files in [("absent.pem", "relay.key"), ("relay.pem", "ca.pem")] {
        let result = equip("127.0.0.1:0", Some(files))?;
        assert!(
            matches!(result, Err(ServiceError::Pem { .. })),
            "{result:?}"
        );
    }
    // A file without certificates, and a key that belongs to another one.
    for files in [("relay.key", "relay.key"), ("ca.pem", "relay.key")] {
        let result = equip("127.0.0.1:0", Some(files))?;
        assert!(
            matches!(result, Err(ServiceError::Certificate(_))),
            "{result:?}"
        );
    }
    let twice = equip("127.0.0.1:0", good)??.with_ws_relay(TcpListener::bind("[::1]:0")?, None);
    assert!(matches!(twice, Err(ServiceError::Config(_))), "{twice:?}");
    Ok(())
}

#[tokio::test]
async fn an_untrusted_server_name_ends_the_attempt_before_the_upgrade() -> Test {
    let service = Service::start("127.0.0.1:0", true).await?;
    let egress = Egress {
        name: "other.test",
        ..service.egress()
    };
    let refused = service
        .tunnelled(&egress, ALICE, &service.ticket()?)
        .await?;
    let Err(NativeError::Io(error)) = &refused else {
        return Err(format!("{refused:?}").into());
    };
    let source = error
        .get_ref()
        .and_then(|source| source.downcast_ref::<WsRelayError>());
    assert!(matches!(source, Some(WsRelayError::Tls(_))), "{error:?}");
    service.stop().await
}

// Only there does a dual-stack listener give loopback two independent sources.
#[cfg(unix)]
#[tokio::test]
async fn idle_connections_of_one_source_neither_last_nor_block_others() -> Test {
    let service = Service::start("[::]:0", true).await?;
    let v4 = SocketAddr::from(([127, 0, 0, 1], service.tcp.port()));
    let v6: SocketAddr = format!("[::1]:{}", service.tcp.port()).parse()?;
    let mut idle = Vec::new();
    for _ in 0..TUNNELS_PER_SOURCE {
        idle.push(TcpStream::connect(v4).await?);
    }
    // One too many, so closed at once, long before its handshake times out.
    let refused = service.stats.refused_connections();
    let mut excess = TcpStream::connect(v4).await?;
    assert_eq!(rest(&mut excess).await?, []);
    assert_eq!(
        service.stats.refused_connections(),
        refused.saturating_add(1)
    );

    let other = Egress {
        relay: v6,
        ..service.egress()
    };
    let (alice, bob) = service.pair(&other, &service.ticket()?).await?;
    for mut stream in idle {
        let answer = rest_within(DEADLINE * 2, &mut stream).await?;
        assert_eq!(answer, [] as [u8; 0]);
    }
    exchange(&alice, &bob, 64 * 1024).await?;
    let name = ServerName::try_from(NAME)?;
    let stream = TcpStream::connect(v4).await?;
    timeout(DEADLINE, ws_relay::connect(stream, name, trust()?)).await??;
    service.stop().await
}
