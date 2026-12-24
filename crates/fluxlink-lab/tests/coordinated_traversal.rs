//! Traversals that two peers arrange by themselves over a session on a real RV, over loopback.
//!
//! A translator in front of the RV's probe socket makes a side look like one behind a NAT with
//! moving ports. Between the peers there is no NAT: every socket has its own port, and nothing
//! filters. A shared socket that reaches only the relay keeps the automatic search from finding
//! a path.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeError, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join_on};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, LocalBinding, NatProbeObserver, NatTraversal, NatTraversalConfig,
    ObservabilitySink, Pairing, PeerConnConfig, PolicyDecision, PolicyGuard, SessionAuthorizer,
    SessionEvents, SessionPolicy, Traversal, TraversalState,
};
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, PolicyEnvelope, PolicyRevision,
    TransferReceipt, TraversalOutcome,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_relay::{AuditSink, RelayAuditRecord};
use fluxlink_rv::{
    Activation, Controller, KeyRegistration, RelayServer, RvConfig, ServerStats, ServiceError,
};
use fluxlink_sock::{DefaultNetworkPolicy, bind_udp_socket};
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DEADLINE: Duration = Duration::from_secs(4);
/// Five seconds for the automatic search, the measurement, and one search.
const RESULT: Duration = Duration::from_secs(40);
const RELAY: u8 = 1;
const ADMIN: u8 = 2;
const ALICE: u8 = 3;
const BOB: u8 = 4;
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;
const BUDGET: u16 = 4104;

fn udp() -> Test<UdpSocket> {
    Ok(bind_udp_socket("127.0.0.1:0".parse()?, None)?)
}

fn now() -> Test<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i64::try_from(now.as_secs())?)
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(signer(seed).verifying_key().to_bytes())
}

fn key(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: signer(seed).verifying_key(),
    }
}

fn target() -> RelayTarget {
    RelayTarget::Rv {
        rv_id: "lab".into(),
    }
}

/// Trusts the issuer's signature. Every other refusal must come from the code under test.
struct Host;

impl SessionAuthorizer for Host {
    fn authorize(&self, ticket: &SignedTicket, _: PeerId) -> AuthDecision {
        if ticket.verify(&signer(SIGNER).verifying_key()).is_ok() {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: fluxlink_proto::AppErrorCode::PolicyDenied,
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

struct Quiet;

impl AuditSink for Quiet {
    fn record(&self, _: &RelayAuditRecord) {}
}

/// Outcome, whether there was an estimate, and searches of each finished attempt.
#[derive(Default)]
struct Attempts(Mutex<Vec<(TraversalOutcome, bool, u8)>>);

impl ObservabilitySink for Attempts {
    fn emit(&self, event: &ObservabilityEvent) {
        if let ObservabilityEventKind::TraversalFinished {
            outcome,
            chance_permille,
            rounds,
            ..
        } = event.kind
            && let Ok(mut attempts) = self.0.lock()
        {
            attempts.push((outcome, chance_permille.is_some(), rounds));
        }
    }
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

/// An RV that runs until this is dropped.
struct Running {
    addr: SocketAddr,
    instance: [u8; 16],
    stats: Arc<ServerStats>,
    _stop: oneshot::Sender<()>,
    _server: JoinHandle<Result<(), ServiceError>>,
}

impl Running {
    /// `second` is a probe socket on another address.
    async fn start(second: Option<UdpSocket>) -> Test<Self> {
        let socket = udp()?;
        let addr = socket.local_addr()?;
        let config = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            ..RvConfig::default()
        };
        let identity = Identity::from_seed([RELAY; 32])?;
        let server = RelayServer::new(config, socket, &identity, Box::new(Quiet))?.with_nat_probe(
            &identity,
            udp()?,
            second,
        )?;
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        let admin = Identity::from_seed([ADMIN; 32])?;
        let admin = Controller::connect(udp()?, &admin, addr, peer(RELAY)).await?;
        let issued_at = now()?.saturating_sub(1);
        let revision = PolicyRevision {
            sequence: 1,
            base_sequence: None,
            min_policy_epoch: 1,
            issued_at,
            expires_at: issued_at.saturating_add(60),
        };
        let signing = signer(GOVERNANCE);
        let active = admin
            .activate(&Activation {
                target: target(),
                min_sequence: 1,
                min_epoch: 1,
                ticket_key: key("issuer", SIGNER),
                policy_key: key("policy", GOVERNANCE),
                snapshot: PolicyEnvelope::sign(revision, Vec::new(), "policy".into(), &signing),
            })
            .await?;
        Ok(Self {
            addr,
            instance: active.instance,
            stats,
            _stop: stop,
            _server: server,
        })
    }
}

struct Service {
    addr: SocketAddr,
    instance: [u8; 16],
    /// The probe sockets are on two addresses, so that a stable port can be recognized. Only
    /// Linux serves all of 127.0.0.0/8.
    complete: bool,
    relay: Running,
    /// For the translators. They change the port toward one socket of an RV only, so a second
    /// address, reached directly, would contradict them.
    probe: Running,
}

impl Service {
    async fn start() -> Test<Self> {
        let second = bind_udp_socket("127.0.0.2:0".parse()?, None).ok();
        let complete = second.is_some();
        let relay = Running::start(second).await?;
        Ok(Self {
            addr: relay.addr,
            instance: relay.instance,
            complete,
            relay,
            probe: Running::start(None).await?,
        })
    }

    /// A larger `id` expires later, so its ticket can replace the others.
    fn ticket(&self, id: u8) -> Test<SignedTicket> {
        let issued_at = now()?.saturating_sub(1);
        let payload = TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([id; 16]),
            audit_trace_id: AuditTraceId([9; 16]),
            app_id: 1,
            policy_epoch: 1,
            flags: TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_REFRESH),
            initiator_pk: peer(ALICE),
            responder_pk: peer(BOB),
            relay_target: target(),
            relay_instance: self.instance,
            binding: None,
            relay_quota_bytes: 20_000_000,
            punch_budget: BUDGET,
            issued_at,
            expires_at: issued_at.saturating_add(100 + i64::from(id)),
            app_scope: AppScope::DEVICE_LINK,
            app_claims: Vec::new(),
        };
        Ok(SignedTicket::sign(
            "issuer".into(),
            payload,
            &signer(SIGNER),
        ))
    }

    fn traversal_at(address: SocketAddr) -> Test<NatTraversal> {
        let observer = NatProbeObserver {
            address,
            public_key: peer(RELAY),
        };
        let binding = LocalBinding {
            local_ip: Ipv4Addr::LOCALHOST.into(),
            interface_index: None,
        };
        Ok(NatTraversal::new(NatTraversalConfig::new(
            vec![observer],
            binding,
        ))?)
    }

    /// The shared sockets of the sides that are `cut` reach only the relay.
    async fn pair(
        &self,
        cut: [bool; 2],
        alice: Option<NatTraversal>,
        bob: Option<NatTraversal>,
    ) -> Test<Pair> {
        let [alice_cut, bob_cut] = cut;
        let ticket = self.ticket(1)?.encode();
        let attempts = Arc::new(Attempts::default());
        let sink = Arc::clone(&attempts);
        let (alice, bob) = Box::pin(async {
            tokio::join!(
                self.join([ALICE, BOB], &ticket, alice_cut, alice, Some(sink)),
                self.join([BOB, ALICE], &ticket, bob_cut, bob, None)
            )
        })
        .await;
        Ok(Pair {
            alice: alice?,
            bob: bob?,
            attempts,
        })
    }

    async fn join(
        &self,
        [local, remote]: [u8; 2],
        ticket: &[u8],
        cut: bool,
        traversal: Option<NatTraversal>,
        sink: Option<Arc<Attempts>>,
    ) -> Test<NativeSession> {
        let runtime = noq::default_runtime().ok_or("no runtime")?;
        let socket = udp()?;
        socket.set_nonblocking(true)?;
        let socket = Confined {
            inner: runtime.wrap_udp_socket(socket)?,
            relay: self.addr,
            cut,
        };
        let guards = SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy: Arc::new(Host),
            authorizer: Arc::new(Host),
            min_policy_epoch: 1,
            events: sink.map(|sink| Arc::new(SessionEvents::new(sink))),
        };
        let config = PeerConnConfig {
            session_policy: SessionPolicy::Persistent,
            traversal,
            ..PeerConnConfig::default()
        };
        let route = RelayEndpoint {
            role: RelayRole::Rv { rv_id: "lab" },
            instance: self.instance,
            public_key: peer(RELAY),
            address: self.addr,
        };
        let joining = join_on(
            Box::new(socket),
            route,
            Identity::from_seed([local; 32])?,
            guards,
            config,
            peer(remote),
            SignedTicket::decode(ticket)?,
        );
        Ok(timeout(DEADLINE, joining).await??)
    }
}

/// A shared socket that, if `cut`, sends to nobody but the relay.
#[derive(Debug)]
struct Confined {
    inner: Box<dyn AsyncUdpSocket>,
    relay: SocketAddr,
    cut: bool,
}

#[derive(Debug)]
struct ConfinedSender {
    inner: Pin<Box<dyn UdpSender>>,
    relay: SocketAddr,
    cut: bool,
}

impl AsyncUdpSocket for Confined {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(ConfinedSender {
            inner: self.inner.create_sender(),
            relay: self.relay,
            cut: self.cut,
        })
    }
    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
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

impl UdpSender for ConfinedSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.cut && transmit.destination != this.relay {
            return Poll::Ready(Ok(()));
        }
        this.inner.as_mut().poll_send(transmit, cx)
    }
    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}

/// How a translator chooses the external port for a new client socket.
#[derive(Clone, Copy)]
enum Ports {
    Counting,
    Random,
}

/// Gives every client socket its own external port toward `relay`. The RV's other sockets are
/// reached directly, so the port depends on the destination.
async fn translate(front: UdpSocket, relay: SocketAddr, ports: Ports, seed: u16) -> io::Result<()> {
    let front = Arc::new(tokio::net::UdpSocket::from_std(front)?);
    // Windows gives consecutive ports to consecutive sockets. This factor puts their ranges far
    // apart, or two translators would take ports from each other and seem to count irregularly.
    let start = u32::from(seed).wrapping_mul(18_541);
    let mut taken = 0_u32;
    let mut mappings = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut buf = [0; 2048];
    loop {
        let (len, client) = match front.recv_from(&mut buf).await {
            Ok(received) => received,
            // Windows reports here that an earlier reply reached a closed client socket.
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => continue,
            Err(error) => return Err(error),
        };
        if let Entry::Vacant(slot) = mappings.entry(client) {
            let back = loop {
                taken = taken.wrapping_add(1);
                let offset = match ports {
                    Ports::Counting => taken,
                    // Far apart, and neither rising nor falling for long.
                    Ports::Random => taken.wrapping_mul(13_007),
                };
                // Below the ports that the system gives to the peers' own sockets.
                let port = start.wrapping_add(offset) % 30_000 + 2_000;
                let port = u16::try_from(port).unwrap_or(u16::MAX);
                if let Ok(back) = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, port)).await {
                    break Arc::new(back);
                }
            };
            back.connect(relay).await?;
            let (inbound, front) = (Arc::clone(&back), Arc::clone(&front));
            tasks.spawn(async move {
                let mut buf = [0; 2048];
                while let Ok(len) = inbound.recv(&mut buf).await {
                    let packet = buf.get(..len).unwrap_or_default();
                    if front.send_to(packet, client).await.is_err() {
                        return;
                    }
                }
            });
            slot.insert(back);
        }
        if let (Some(back), Some(packet)) = (mappings.get(&client), buf.get(..len)) {
            back.send(packet).await?;
        }
    }
}

/// Translators end with this.
#[derive(Default)]
struct Nats(JoinSet<io::Result<()>>);

impl Nats {
    fn traversal(&mut self, service: &Service, ports: Ports) -> Test<NatTraversal> {
        let front = udp()?;
        let address = front.local_addr()?;
        // Keeps parallel tests out of each other's way.
        let seed = address.port();
        self.0
            .spawn(translate(front, service.probe.addr, ports, seed));
        Service::traversal_at(address)
    }
}

struct Pair {
    alice: NativeSession,
    bob: NativeSession,
    attempts: Arc<Attempts>,
}

impl Pair {
    /// Waits for the end of the first attempt.
    async fn result(&self) -> Test<(TraversalOutcome, bool, u8)> {
        timeout(RESULT, async {
            loop {
                if let Some(first) = self.attempts.0.lock().map_err(|_| "lock")?.first() {
                    return Test::Ok(*first);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await?
    }

    fn routes(&self) -> Test<[ConnectionPath; 2]> {
        Ok([self.alice.route()?, self.bob.route()?])
    }

    /// Bytes sent from Alice to Bob on a fresh stream arrive unchanged.
    async fn transfer(&self, len: usize) -> Test {
        let data = vec![0x3c; len];
        let ask = async {
            let mut stream = self.alice.open_bi().await?;
            stream.write_all(&data).await?;
            stream.finish()?;
            stream.read_to_end(0).await
        };
        let answer = async {
            let mut stream = self.bob.accept_bi().await?;
            let received = stream.read_to_end(len).await?;
            stream.finish()?;
            Ok::<_, NativeError>(received)
        };
        let (_, received) = timeout(DEADLINE, async { tokio::try_join!(ask, answer) }).await??;
        assert!(received == data, "{} of {len} bytes", received.len());
        Ok(())
    }
}

/// `moving` is the side whose ports the other one would have to guess.
async fn leaves_the_relay(moving: u8) -> Test {
    let service = Service::start().await?;
    let mut nats = Nats::default();
    let random = Some(nats.traversal(&service, Ports::Random)?);
    let stable = Some(Service::traversal_at(service.addr)?);
    let pair = if moving == ALICE {
        service.pair([true, false], random, stable).await?
    } else {
        service.pair([false, true], stable, random).await?
    };
    let mut asking = pair.alice.open_bi().await?;
    asking.write_all(b"relay ").await?;
    let mut answering = timeout(DEADLINE, pair.bob.accept_bi()).await??;
    assert_eq!(pair.alice.traversal(), TraversalState::Working);

    let (outcome, estimated, rounds) = pair.result().await?;
    if !service.complete {
        // Without a second address nobody can tell that a port is stable.
        assert_eq!(outcome, TraversalOutcome::UnknownNat);
        assert_eq!((estimated, rounds), (false, 0));
        assert_eq!(
            pair.alice.traversal(),
            TraversalState::Waiting(TraversalOutcome::UnknownNat)
        );
        assert_eq!(pair.routes()?, [ConnectionPath::UdpRelay; 2]);
        return pair.transfer(64 * 1024).await;
    }
    assert_eq!(
        (outcome, estimated, rounds),
        (TraversalOutcome::Direct, true, 1)
    );
    timeout(DEADLINE, async {
        while pair.routes()? != [ConnectionPath::Direct; 2] {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Test::Ok(())
    })
    .await??;
    for session in [&pair.alice, &pair.bob] {
        assert_eq!(session.traversal(), TraversalState::Direct);
    }
    let before = service.relay.stats.forwarded_packets();
    pair.transfer(1024 * 1024).await?;
    let relayed = service.relay.stats.forwarded_packets();
    let relayed = relayed.saturating_sub(before);
    assert!(relayed < 50, "{relayed} packets still used the relay");
    asking.write_all(b"direct").await?;
    asking.finish()?;
    let received = timeout(DEADLINE, answering.read_to_end(64)).await??;
    assert_eq!(received, b"relay direct");
    Ok(())
}

#[tokio::test]
async fn an_initiator_with_random_ports_leaves_the_relay_under_an_open_stream() -> Test {
    leaves_the_relay(ALICE).await
}

#[tokio::test]
async fn a_responder_with_random_ports_leaves_the_relay_under_an_open_stream() -> Test {
    leaves_the_relay(BOB).await
}

#[tokio::test]
async fn two_sides_with_random_ports_stay_on_the_relay_without_a_search() -> Test {
    let service = Service::start().await?;
    let mut nats = Nats::default();
    let alice = Some(nats.traversal(&service, Ports::Random)?);
    let bob = Some(nats.traversal(&service, Ports::Random)?);
    let pair = service.pair([true; 2], alice, bob).await?;
    assert_eq!(pair.result().await?, (TraversalOutcome::LowChance, true, 0));
    let stopped = TraversalState::Stopped(TraversalOutcome::LowChance);
    assert_eq!(pair.alice.traversal(), stopped);
    // The responder decides nothing.
    assert_eq!(pair.bob.traversal(), TraversalState::Working);
    assert_eq!(pair.routes()?, [ConnectionPath::UdpRelay; 2]);
    pair.transfer(64 * 1024).await?;

    // A new network is a new chance.
    pair.alice.network_changed();
    timeout(DEADLINE, async {
        while pair.alice.traversal() == stopped {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn a_peer_without_a_configuration_declines() -> Test {
    let service = Service::start().await?;
    let mut nats = Nats::default();
    let alice = Some(nats.traversal(&service, Ports::Random)?);
    let pair = service.pair([true; 2], alice, None).await?;
    let (outcome, _, rounds) = pair.result().await?;
    assert_eq!((outcome, rounds), (TraversalOutcome::PeerDisabled, 0));
    assert_eq!(
        pair.alice.traversal(),
        TraversalState::Stopped(TraversalOutcome::PeerDisabled)
    );
    assert_eq!(pair.bob.traversal(), TraversalState::Off);
    // Only one of the two leaves searches to the library.
    let by_hand = || Traversal {
        sockets: Vec::new(),
        targets: vec![service.addr],
        pairing: Pairing::Grid,
        warmup_ttl: None,
    };
    assert!(matches!(
        pair.alice.traverse(by_hand()).await,
        Err(NativeError::Path(
            fluxlink_path::PathError::InvalidPathState
        ))
    ));
    Ok(())
}

/// The predicted ports are those of the translators, where no peer listens, so every search
/// fails.
#[tokio::test]
async fn failed_searches_survive_a_renewal_and_keep_the_session() -> Test {
    let service = Service::start().await?;
    let mut nats = Nats::default();
    let alice = Some(nats.traversal(&service, Ports::Counting)?);
    let bob = Some(nats.traversal(&service, Ports::Counting)?);
    let pair = service.pair([true; 2], alice, bob).await?;
    let renewing = async {
        for id in 2..=5 {
            tokio::time::sleep(Duration::from_secs(4)).await;
            pair.bob.renew(service.ticket(id)?).await?;
        }
        Test::Ok(())
    };
    let (result, renewed) = tokio::join!(pair.result(), renewing);
    renewed?;
    // Two NATs that count get three rounds.
    assert_eq!(result?, (TraversalOutcome::TimedOut, true, 3));
    assert_eq!(
        pair.alice.traversal(),
        TraversalState::Waiting(TraversalOutcome::TimedOut)
    );
    assert_eq!(pair.alice.ticket()?.payload.ticket_id, TicketId([5; 16]));
    assert_eq!(pair.routes()?, [ConnectionPath::UdpRelay; 2]);
    pair.transfer(64 * 1024).await
}
