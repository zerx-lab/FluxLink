//! A member node runs the same relay service as an RV, but under its own identity and the
//! endpoints that the ticket issuer has signed. Real QUIC over loopback throughout.

use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeError, NativeSession, Pairing, SessionGuards, Traversal};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join, join_on};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision,
    PolicyGuard, SessionAuthorizer, SessionEvents, SessionPolicy,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::assist::{AssistClaims, AssistKind, FetchRequest, ResourceHash};
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, PolicyAction, PolicyEnvelope,
    PolicyRevision, PolicyTarget, RevocationEntry, SessionCloseReason, SessionPath,
    TransferReceipt,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_relay::{AuditSink, RelayAuditOutcome, RelayAuditRecord};
use fluxlink_rv::{
    Activation, Controller, KeyRegistration, RelayServer, RelayStatus, RvConfig, ServerStats,
    ServiceError,
};
use fluxlink_sock::{DefaultNetworkPolicy, bind_udp_socket};
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, ConnectionError, UdpSender};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DEADLINE: Duration = Duration::from_secs(4);
const RV: &str = "lab";
const ISSUER: &str = "issuer";
const POLICY: &str = "governance";
const MEMBER: u8 = 1;
const ADMIN: u8 = 2;
const ALICE: u8 = 3;
const BOB: u8 = 4;
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;
const STRANGER: u8 = 7;
const QUOTA: u64 = 2_000_000;

fn udp() -> Test<UdpSocket> {
    Ok(bind_udp_socket("127.0.0.1:0".parse()?, None)?)
}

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

fn key(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: signer(seed).verifying_key(),
    }
}

fn rv() -> RelayTarget {
    RelayTarget::Rv { rv_id: RV.into() }
}

fn member(relay: u8, static_endpoints: Vec<SocketAddr>) -> RelayTarget {
    RelayTarget::Peer {
        relay_pk: peer(relay),
        static_endpoints,
    }
}

fn mapped(address: SocketAddr) -> Test<SocketAddr> {
    let SocketAddr::V4(v4) = address else {
        return Err("expected an IPv4 listener".into());
    };
    Ok(SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())))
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
        POLICY.into(),
        &signer(GOVERNANCE),
    ))
}

fn activation(target: RelayTarget) -> Test<Activation> {
    Ok(Activation {
        target,
        min_sequence: 1,
        min_epoch: 1,
        ticket_key: key(ISSUER, SIGNER),
        policy_key: key(POLICY, GOVERNANCE),
        snapshot: policy(1, None, Vec::new())?,
    })
}

fn both() -> TicketFlags {
    TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY)
}

fn ticket(instance: [u8; 16], relay_target: RelayTarget, flags: TicketFlags) -> Test<SignedTicket> {
    let issued_at = now()?.saturating_sub(1);
    Ok(SignedTicket::sign(
        ISSUER.into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([9; 16]),
            app_id: 1,
            policy_epoch: 1,
            flags,
            initiator_pk: peer(ALICE),
            responder_pk: peer(BOB),
            relay_target,
            relay_instance: instance,
            binding: None,
            relay_quota_bytes: QUOTA,
            punch_budget: 0,
            issued_at,
            expires_at: issued_at.saturating_add(120),
            app_scope: AppScope::DEVICE_LINK,
            app_claims: Vec::new(),
        },
        &signer(SIGNER),
    ))
}

/// A later ticket for the same parties, scope and allocation.
fn successor(old: &SignedTicket, id: u8) -> Test<SignedTicket> {
    let mut payload = SignedTicket::decode(&old.encode())?.payload;
    payload.ticket_id = TicketId([id; 16]);
    payload.expires_at = payload.expires_at.saturating_add(60);
    Ok(SignedTicket::sign(ISSUER.into(), payload, &signer(SIGNER)))
}

/// Trusts the issuer's signature. Every other refusal must come from the code under test.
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

/// The ticket of each event, and whether the event reports a policy denial.
#[derive(Default)]
struct Log(Mutex<Vec<(Option<TicketId>, bool)>>);

impl ObservabilitySink for Log {
    fn emit(&self, event: &ObservabilityEvent) {
        if let Ok(mut log) = self.0.lock() {
            let denied = ObservabilityEventKind::PolicyRejected {
                reason: AppErrorCode::PolicyDenied.to_string(),
            };
            log.push((event.ticket_id, event.kind == denied));
        }
    }
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

/// Why each session ended.
struct Ends(mpsc::UnboundedSender<SessionCloseReason>);

impl ObservabilitySink for Ends {
    fn emit(&self, event: &ObservabilityEvent) {
        if let ObservabilityEventKind::SessionClosed { reason, .. } = event.kind {
            let _closed = self.0.send(reason);
        }
    }
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

type Record = (RelayAuditOutcome, u64, Option<&'static str>);
type Records = Arc<Mutex<Vec<Record>>>;

struct Audit(Records);

impl AuditSink for Audit {
    fn record(&self, event: &RelayAuditRecord) {
        if let Ok(mut records) = self.0.lock() {
            records.push((event.outcome, event.bytes_forwarded, event.reason));
        }
    }
}

struct Service {
    addr: SocketAddr,
    admin: Controller,
    stats: Arc<ServerStats>,
    records: Records,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<(), ServiceError>>,
}

impl Service {
    async fn start() -> Test<Self> {
        Self::with_ledger(1).await
    }

    async fn with_ledger(max_replay_entries: usize) -> Test<Self> {
        let socket = udp()?;
        let addr = socket.local_addr()?;
        let config = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            max_sessions: 1,
            max_replay_entries,
            ..RvConfig::default()
        };
        let records = Records::default();
        let audit = Box::new(Audit(Arc::clone(&records)));
        let server = RelayServer::new(config, socket, &Identity::from_seed([MEMBER; 32])?, audit)?;
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            addr,
            peer(MEMBER),
        )
        .await?;
        Ok(Self {
            addr,
            admin,
            stats,
            records,
            stop,
            server,
        })
    }

    /// A service that is already active as a member relay on its real address.
    async fn member() -> Test<(Self, RelayStatus)> {
        let service = Self::start().await?;
        let active = service
            .admin
            .activate(&activation(service.target())?)
            .await?;
        Ok((service, active))
    }

    async fn stop(self) -> Test {
        self.stop.send(()).map_err(|()| "server already stopped")?;
        timeout(DEADLINE, self.server).await???;
        Ok(())
    }

    fn target(&self) -> RelayTarget {
        member(MEMBER, vec![self.addr])
    }

    fn route(&self, instance: [u8; 16]) -> RelayEndpoint<'static> {
        RelayEndpoint {
            role: RelayRole::Peer,
            instance,
            public_key: peer(MEMBER),
            address: self.addr,
        }
    }

    fn records(&self) -> Test<Vec<Record>> {
        Ok(self.records.lock().map_err(|_| "audit lock")?.to_vec())
    }

    async fn wait_idle(&self) -> Test {
        timeout(DEADLINE, async {
            loop {
                let status = self.admin.status().await?;
                if (status.active_sessions, status.pending_peers) == (0, 0) {
                    return Ok::<_, ServiceError>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    }
}

async fn attach(
    route: RelayEndpoint<'_>,
    ticket: &SignedTicket,
    local: u8,
    events: Option<SessionEvents>,
) -> Test<Result<NativeSession, NativeError>> {
    let remote = if local == ALICE { BOB } else { ALICE };
    let joining = join(
        udp()?,
        route,
        Identity::from_seed([local; 32])?,
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy: Arc::new(Host),
            authorizer: Arc::new(Host),
            min_policy_epoch: 1,
            events: events.map(Arc::new),
        },
        PeerConnConfig::default(),
        peer(remote),
        SignedTicket::decode(&ticket.encode())?,
    );
    Ok(timeout(DEADLINE, joining).await?)
}

async fn refused(route: RelayEndpoint<'_>, ticket: &SignedTicket) -> Test<NativeError> {
    let result = attach(route, ticket, ALICE, None).await?;
    Ok(result.err().ok_or("unexpected relay admission")?)
}

async fn pair(service: &Service, active: RelayStatus) -> Test<(NativeSession, NativeSession)> {
    let ticket = ticket(active.instance, service.target(), both())?;
    let route = service.route(active.instance);
    // The same signed endpoint, as a dual-stack host would spell it.
    let dual = RelayEndpoint {
        address: mapped(service.addr)?,
        ..route
    };
    let (alice, bob) = Box::pin(async {
        tokio::join!(
            attach(route, &ticket, ALICE, None),
            attach(dual, &ticket, BOB, None)
        )
    })
    .await;
    Ok((alice??, bob??))
}

async fn refreshable_pair(service: &Service) -> Test<(SignedTicket, NativeSession, NativeSession)> {
    let active = service
        .admin
        .activate(&activation(service.target())?)
        .await?;
    let route = service.route(active.instance);
    let flags = both().union(TicketFlags::ALLOW_REFRESH);
    let ticket = ticket(active.instance, service.target(), flags)?;
    let (alice, bob) = Box::pin(async {
        tokio::join!(
            attach(route, &ticket, ALICE, None),
            attach(route, &ticket, BOB, None)
        )
    })
    .await;
    Ok((ticket, alice??, bob??))
}

#[tokio::test]
async fn one_end_renews_the_relay_and_both_peers_under_an_open_stream() -> Test {
    let service = Service::with_ledger(2).await?;
    let (first, alice, bob) = refreshable_pair(&service).await?;
    let mut asking = alice.open_bi().await?;
    asking.write_all(b"before").await?;

    let next = successor(&first, 2)?;
    let again = SignedTicket::decode(&next.encode())?;
    timeout(DEADLINE, alice.renew(next)).await??;
    assert_eq!(alice.ticket()?.payload.ticket_id, TicketId([2; 16]));
    assert_eq!(alice.ticket()?, bob.ticket()?);
    // The other host got the same ticket from its own control plane.
    timeout(DEADLINE, bob.renew(again)).await??;

    asking.write_all(b" and after").await?;
    asking.finish()?;
    let mut answering = timeout(DEADLINE, bob.accept_bi()).await??;
    let received = timeout(DEADLINE, answering.read_to_end(64)).await??;
    assert_eq!(received, b"before and after");
    drop((asking, answering));
    drop((alice, bob));
    service.wait_idle().await?;

    // One closed record per ticket, so each is billed for its own traffic.
    let outcomes: Vec<_> = service.records()?.iter().map(|record| record.0).collect();
    assert_eq!(
        outcomes,
        [
            RelayAuditOutcome::Attached,
            RelayAuditOutcome::ForwardedClosed,
            RelayAuditOutcome::Attached,
            RelayAuditOutcome::ForwardedClosed,
        ]
    );
    service.stop().await
}

#[tokio::test]
async fn a_relay_without_ledger_room_refuses_a_renewal_but_keeps_the_session() -> Test {
    let service = Service::with_ledger(1).await?;
    let (first, alice, bob) = refreshable_pair(&service).await?;
    let refusal = timeout(DEADLINE, alice.renew(successor(&first, 2)?)).await?;
    assert!(
        matches!(
            refusal,
            Err(NativeError::Path(PathError::AuthorizationDenied {
                code: AppErrorCode::Unavailable,
                ..
            }))
        ),
        "{refusal:?}"
    );
    for session in [&alice, &bob] {
        assert_eq!(session.ticket()?.payload.ticket_id, TicketId([1; 16]));
    }
    let mut asking = alice.open_bi().await?;
    asking.write_all(b"still here").await?;
    asking.finish()?;
    let mut answering = timeout(DEADLINE, bob.accept_bi()).await??;
    let received = timeout(DEADLINE, answering.read_to_end(64)).await??;
    assert_eq!(received, b"still here");
    Ok(())
}

/// A socket whose packets reach only `relay` while the direct path is cut.
#[derive(Debug)]
struct Cuttable {
    inner: Box<dyn AsyncUdpSocket>,
    relay: SocketAddr,
    cut: Arc<AtomicBool>,
}

#[derive(Debug)]
struct CuttableSender {
    inner: Pin<Box<dyn UdpSender>>,
    relay: SocketAddr,
    cut: Arc<AtomicBool>,
}

impl AsyncUdpSocket for Cuttable {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(CuttableSender {
            inner: self.inner.create_sender(),
            relay: self.relay,
            cut: Arc::clone(&self.cut),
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

impl UdpSender for CuttableSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if transmit.destination != this.relay && this.cut.load(Ordering::Relaxed) {
            return Poll::Ready(Ok(()));
        }
        this.inner.as_mut().poll_send(transmit, cx)
    }
    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}

/// The paths that carried a session, in order.
#[derive(Default)]
struct Routes(Mutex<Vec<SessionPath>>);

impl ObservabilitySink for Routes {
    fn emit(&self, event: &ObservabilityEvent) {
        if let ObservabilityEventKind::SessionEstablished { path }
        | ObservabilityEventKind::SessionPathChanged { path } = event.kind
            && let Ok(mut routes) = self.0.lock()
        {
            routes.push(path);
        }
    }
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

/// A relayed pair whose ticket also allows a direct path.
struct Switching {
    alice: NativeSession,
    bob: NativeSession,
    /// Of the socket that Bob shares with the relay.
    bob_addr: SocketAddr,
    routes: Arc<Routes>,
    /// Alice's and Bob's.
    cut: [Arc<AtomicBool>; 2],
    ticket: SignedTicket,
}

impl Switching {
    async fn start(service: &Service, session_policy: SessionPolicy) -> Test<Self> {
        Self::start_with(service, session_policy, 4, [false; 2]).await
    }

    async fn start_with(
        service: &Service,
        session_policy: SessionPolicy,
        punch_budget: u16,
        cut: [bool; 2],
    ) -> Test<Self> {
        let change = |payload: &mut TicketPayload| payload.punch_budget = punch_budget;
        Self::start_changed(service, session_policy, cut, change).await
    }

    async fn start_changed(
        service: &Service,
        session_policy: SessionPolicy,
        cut: [bool; 2],
        change: impl FnOnce(&mut TicketPayload),
    ) -> Test<Self> {
        let active = service
            .admin
            .activate(&activation(service.target())?)
            .await?;
        let flags = both().union(TicketFlags::ALLOW_REFRESH);
        let mut payload = ticket(active.instance, service.target(), flags)?.payload;
        change(&mut payload);
        let ticket = SignedTicket::sign(ISSUER.into(), payload, &signer(SIGNER));
        let routes = Arc::new(Routes::default());
        let cut = cut.map(|cut| Arc::new(AtomicBool::new(cut)));
        let [alice_cut, bob_cut] = &cut;
        let join = |local: u8, remote: u8, cut: &Arc<AtomicBool>, sink: Arc<Routes>| {
            let (cut, relay) = (Arc::clone(cut), service.addr);
            let (route, ticket) = (service.route(active.instance), ticket.encode());
            async move {
                let runtime = noq::default_runtime().ok_or("no runtime")?;
                let socket = udp()?;
                let address = socket.local_addr()?;
                socket.set_nonblocking(true)?;
                let socket = Cuttable {
                    inner: runtime.wrap_udp_socket(socket)?,
                    relay,
                    cut,
                };
                let guards = SessionGuards {
                    network: Arc::new(DefaultNetworkPolicy),
                    policy: Arc::new(Host),
                    authorizer: Arc::new(Host),
                    min_policy_epoch: 1,
                    events: Some(Arc::new(SessionEvents::new(sink))),
                };
                let config = PeerConnConfig {
                    session_policy,
                    ..PeerConnConfig::default()
                };
                let joining = join_on(
                    Box::new(socket),
                    route,
                    Identity::from_seed([local; 32])?,
                    guards,
                    config,
                    peer(remote),
                    SignedTicket::decode(&ticket)?,
                );
                Test::Ok((timeout(DEADLINE, joining).await??, address))
            }
        };
        let sink = Arc::clone(&routes);
        let (alice, bob) = Box::pin(async {
            tokio::join!(
                join(ALICE, BOB, alice_cut, sink),
                join(BOB, ALICE, bob_cut, Arc::default())
            )
        })
        .await;
        let ((alice, _), (bob, bob_addr)) = (alice?, bob?);
        Ok(Self {
            alice,
            bob,
            bob_addr,
            routes,
            cut,
            ticket,
        })
    }

    async fn wait_for(&self, route: ConnectionPath, limit: Duration) -> Test {
        timeout(limit, async {
            while self.alice.route()? != route || self.bob.route()? != route {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Ok::<_, NativeError>(())
        })
        .await??;
        Ok(())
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

#[tokio::test]
async fn a_relayed_session_moves_to_a_direct_path_and_back_under_an_open_stream() -> Test {
    let service = Service::start().await?;
    let pair = Switching::start(&service, SessionPolicy::Persistent).await?;
    let mut asking = pair.alice.open_bi().await?;
    asking.write_all(b"relay ").await?;
    let mut answering = timeout(DEADLINE, pair.bob.accept_bi()).await??;
    pair.wait_for(ConnectionPath::Direct, DEADLINE).await?;

    asking.write_all(b"direct ").await?;
    let before = service.stats.forwarded_packets();
    pair.transfer(1024 * 1024).await?;
    let relayed = service.stats.forwarded_packets().saturating_sub(before);
    assert!(relayed < 50, "{relayed} packets still used the relay");
    // The standby keeps its allocation.
    assert_eq!(service.admin.status().await?.active_sessions, 1);

    for cut in &pair.cut {
        cut.store(true, Ordering::Relaxed);
    }
    asking.write_all(b"relay again").await?;
    asking.finish()?;
    pair.wait_for(ConnectionPath::UdpRelay, 3 * DEADLINE)
        .await?;
    let received = timeout(DEADLINE, answering.read_to_end(64)).await??;
    assert_eq!(received, b"relay direct relay again");
    drop((asking, answering));
    pair.transfer(64 * 1024).await?;
    assert_eq!(
        pair.routes.0.lock().map_err(|_| "event lock")?.as_slice(),
        [
            SessionPath::UdpRelay,
            SessionPath::Direct,
            SessionPath::UdpRelay
        ]
    );
    Ok(())
}

#[tokio::test]
async fn a_short_lived_session_releases_the_relay_and_outlives_it() -> Test {
    let service = Service::start().await?;
    let pair = Switching::start(&service, SessionPolicy::Ephemeral).await?;
    pair.wait_for(ConnectionPath::Direct, DEADLINE).await?;
    service.wait_idle().await?;
    pair.transfer(256 * 1024).await?;
    let next = successor(&pair.ticket, 2)?;
    timeout(DEADLINE, pair.alice.renew(next)).await??;
    assert_eq!(pair.alice.ticket()?, pair.bob.ticket()?);
    service.stop().await?;
    pair.transfer(256 * 1024).await?;
    pair.wait_for(ConnectionPath::Direct, DEADLINE).await
}

/// Even a host that keeps a standby for its other sessions gets none for this one.
#[tokio::test]
async fn an_assisted_fetch_never_sends_payload_through_the_relay() -> Test {
    let service = Service::start().await?;
    let resource = ResourceHash::new([5; 32])?;
    let assist = |payload: &mut TicketPayload| {
        payload.app_scope = AppScope::ASSIST;
        payload.punch_budget = 4;
        payload.relay_quota_bytes = 64 * 1024;
        let kind = AssistKind::OwnDevices;
        payload.app_claims = AssistClaims { kind, resource }.encode().to_vec();
    };
    let policy = SessionPolicy::Persistent;
    let pair = Switching::start_changed(&service, policy, [true; 2], assist).await?;
    let (requester, helper) = (pair.alice.assist()?, pair.bob.assist()?);
    let request = FetchRequest {
        total_bytes: 42,
        blocks: 0..1,
        version: b"version".to_vec().into(),
        resource: b"resource".to_vec().into(),
    };
    {
        // Only the relay works, so the request has to wait.
        let mut asking = pin!(requester.open(&request));
        assert!(timeout(DEADLINE / 4, &mut asking).await.is_err());
        for cut in &pair.cut {
            cut.store(false, Ordering::Relaxed);
        }
        let mut asking = timeout(3 * DEADLINE, asking).await??;
        // The relay has no part in the session from the first byte of the request.
        service.wait_idle().await?;
        let relayed = service.stats.forwarded_packets();
        let mut serving = timeout(DEADLINE, helper.accept()).await??;
        let message = timeout(DEADLINE, serving.read_to_end(1024)).await??;
        assert_eq!(message, request.encode()?);
        let data = vec![0x3c; 1024 * 1024];
        let reply = async {
            serving.write_all(&data).await?;
            serving.finish()
        };
        let read = asking.read_to_end(data.len());
        let ((), received) = timeout(DEADLINE, async { tokio::try_join!(reply, read) }).await??;
        assert!(received == data, "{} bytes", received.len());
        assert_eq!(service.stats.forwarded_packets(), relayed);
    }

    // The direct path is lost in the middle of a reply.
    let relayed = service.stats.forwarded_packets();
    let _asking = timeout(DEADLINE, requester.open(&request)).await??;
    let mut serving = timeout(DEADLINE, helper.accept()).await??;
    for cut in &pair.cut {
        cut.store(true, Ordering::Relaxed);
    }
    serving.write_all(&vec![0x3c; 64 * 1024]).await?;
    // No standby takes over, so both ends give up the session soon after.
    for session in [&pair.alice, &pair.bob] {
        let end = timeout(2 * DEADLINE, async {
            loop {
                if let Some(end) = session.end_reason() {
                    return end;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        })
        .await?;
        assert_eq!(end.reason, SessionCloseReason::TransportLost);
        assert_eq!(end.error, Some(ConnectionError::TimedOut));
    }
    assert_eq!(service.stats.forwarded_packets(), relayed);
    assert_eq!(service.admin.status().await?.active_sessions, 0);
    assert_eq!(
        pair.routes.0.lock().map_err(|_| "event lock")?.as_slice(),
        [SessionPath::UdpRelay, SessionPath::Direct]
    );
    Ok(())
}

/// Forwards between one client and `relay`, like a NAT. Each `remap` gives the client
/// another external address.
async fn translate(
    inside: tokio::net::UdpSocket,
    relay: SocketAddr,
    mut remap: mpsc::UnboundedReceiver<()>,
) -> io::Result<()> {
    let any = SocketAddr::from((Ipv4Addr::LOCALHOST, 0));
    let mut outside = tokio::net::UdpSocket::bind(any).await?;
    let mut client = None;
    let (mut up, mut down) = (vec![0; 65_536], vec![0; 65_536]);
    loop {
        tokio::select! {
            received = inside.recv_from(&mut up) => {
                let (len, source) = received?;
                client = Some(source);
                outside.send_to(up.get(..len).unwrap_or_default(), relay).await?;
            }
            received = outside.recv_from(&mut down) => {
                let (len, _) = received?;
                if let Some(client) = client {
                    inside.send_to(down.get(..len).unwrap_or_default(), client).await?;
                }
            }
            Some(()) = remap.recv() => outside = tokio::net::UdpSocket::bind(any).await?,
        }
    }
}

fn traversal(sockets: Vec<UdpSocket>, targets: Vec<SocketAddr>) -> Traversal {
    Traversal {
        sockets,
        targets,
        pairing: Pairing::Grid,
        warmup_ttl: None,
    }
}

#[tokio::test]
async fn a_relayed_session_continues_on_a_pool_socket_and_can_find_another() -> Test {
    let service = Service::start().await?;
    // The shared sockets reach only the relay, so nothing but the pool can work.
    let policy = SessionPolicy::Persistent;
    let pair = Switching::start_with(&service, policy, 100, [true; 2]).await?;
    let mut asking = pair.alice.open_bi().await?;
    asking.write_all(b"relay ").await?;
    let mut answering = timeout(DEADLINE, pair.bob.accept_bi()).await??;
    let nowhere = udp()?.local_addr()?;
    for round in 1..=2_u8 {
        assert_eq!(pair.alice.route()?, ConnectionPath::UdpRelay);
        let far = [udp()?, udp()?];
        let reached = far.first().ok_or("no socket")?.local_addr()?;
        // Alice reaches Bob through a NAT. Bob cannot predict the address it gives her.
        let inside = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let entrance = inside.local_addr()?;
        let (_remap, remapped) = mpsc::unbounded_channel();
        let nat = tokio::spawn(translate(inside, reached, remapped));
        let near = vec![udp()?, udp()?, udp()?];
        timeout(2 * DEADLINE, async {
            tokio::try_join!(
                pair.alice
                    .traverse(traversal(near, vec![nowhere, entrance])),
                pair.bob.traverse(traversal(far.into(), vec![nowhere])),
            )
        })
        .await??;
        pair.wait_for(ConnectionPath::Direct, DEADLINE).await?;
        asking.write_all(&[round]).await?;
        let before = service.stats.forwarded_packets();
        pair.transfer(1024 * 1024).await?;
        let relayed = service.stats.forwarded_packets().saturating_sub(before);
        assert!(relayed < 50, "{relayed} packets still used the relay");
        nat.abort();
        pair.wait_for(ConnectionPath::UdpRelay, 3 * DEADLINE)
            .await?;
        pair.transfer(64 * 1024).await?;
        // The path has taken its socket with it.
        assert!(UdpSocket::bind(reached).is_ok());
    }
    asking.finish()?;
    let received = timeout(DEADLINE, answering.read_to_end(64)).await??;
    assert_eq!(received, b"relay \x01\x02");
    Ok(())
}

#[tokio::test]
async fn a_pool_reaches_the_socket_that_the_peer_shares_with_its_relay() -> Test {
    let service = Service::start().await?;
    let policy = SessionPolicy::Ephemeral;
    let pair = Switching::start_with(&service, policy, 100, [true, false]).await?;
    let far = pair.bob_addr;
    let near = udp()?;
    let source = near.local_addr()?;
    timeout(2 * DEADLINE, async {
        tokio::try_join!(
            pair.alice.traverse(traversal(vec![near], vec![far])),
            pair.bob.traverse(traversal(Vec::new(), vec![source])),
        )
    })
    .await??;
    pair.wait_for(ConnectionPath::Direct, DEADLINE).await?;
    // Both ends prefer the direct path, so the allocation ends and the session does not.
    service.wait_idle().await?;
    pair.transfer(256 * 1024).await?;
    let next = successor(&pair.ticket, 2)?;
    timeout(DEADLINE, pair.alice.renew(next)).await??;
    pair.transfer(64 * 1024).await
}

#[tokio::test]
async fn a_failed_traversal_leaves_the_session_on_the_relay() -> Test {
    let service = Service::start().await?;
    let policy = SessionPolicy::Persistent;
    // Eight attempts belong to the automatic search, which leaves one.
    let pair = Switching::start_with(&service, policy, 9, [true; 2]).await?;
    let nowhere = udp()?.local_addr()?;
    let failed = pair
        .alice
        .traverse(traversal(vec![udp()?, udp()?], vec![nowhere]))
        .await;
    assert!(matches!(failed, Err(NativeError::PunchTimeout)));
    let spent = pair
        .alice
        .traverse(traversal(vec![udp()?], vec![nowhere]))
        .await;
    assert!(matches!(spent, Err(NativeError::PunchBudget)));
    pair.wait_for(ConnectionPath::UdpRelay, DEADLINE).await?;
    pair.transfer(64 * 1024).await
}

#[tokio::test]
async fn relayed_data_follows_a_peer_to_its_new_address() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation(rv())?).await?;
    let ticket = ticket(active.instance, rv(), both())?;
    let inside = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let route = RelayEndpoint {
        role: RelayRole::Rv { rv_id: RV },
        ..service.route(active.instance)
    };
    let behind = RelayEndpoint {
        address: inside.local_addr()?,
        ..route
    };
    let (remap, remapped) = mpsc::unbounded_channel();
    let nat = tokio::spawn(translate(inside, service.addr, remapped));
    let (alice, bob) = Box::pin(async {
        tokio::join!(
            attach(behind, &ticket, ALICE, None),
            attach(route, &ticket, BOB, None)
        )
    })
    .await;
    let (alice, bob) = (alice??, bob??);
    let mut asking = alice.open_bi().await?;
    asking.write_all(b"0").await?;
    let mut answering = timeout(DEADLINE, bob.accept_bi()).await??;
    // More than once: each move needs a newer proof than the last.
    for step in [b"1", b"2"] {
        remap.send(())?;
        alice.network_changed();
        asking.write_all(step).await?;
        answering.write_all(step).await?;
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    asking.finish()?;
    answering.finish()?;
    let (at_bob, at_alice) = timeout(DEADLINE, async {
        tokio::try_join!(answering.read_to_end(8), asking.read_to_end(8))
    })
    .await??;
    assert_eq!(
        (at_bob.as_slice(), at_alice.as_slice()),
        (&b"012"[..], &b"12"[..])
    );
    nat.abort();
    Ok(())
}

#[tokio::test]
async fn member_relay_carries_both_directions_and_bills_the_ciphertext() -> Test {
    let (service, active) = Service::member().await?;
    let (alice, bob) = pair(&service, active).await?;
    let request = vec![0x5a; 48 * 1024];
    let reply = vec![0xa5; 80 * 1024];
    let ask = async {
        let mut stream = alice.open_bi().await?;
        stream.write_all(&request).await?;
        stream.finish()?;
        stream.read_to_end(reply.len()).await
    };
    let answer = async {
        let mut stream = bob.accept_bi().await?;
        let received = stream.read_to_end(request.len()).await?;
        stream.write_all(&reply).await?;
        stream.finish()?;
        Ok::<_, NativeError>(received)
    };
    let (at_alice, at_bob) = timeout(DEADLINE, async { tokio::try_join!(ask, answer) }).await??;
    assert_eq!(at_bob, request);
    assert_eq!(at_alice, reply);
    assert_eq!(service.admin.status().await?.active_sessions, 1);
    drop((alice, bob));
    service.wait_idle().await?;

    let records = service.records()?;
    let [
        (RelayAuditOutcome::Attached, 0, None),
        (RelayAuditOutcome::ForwardedClosed, billed, None),
    ] = records.as_slice()
    else {
        return Err(format!("unexpected audit: {records:?}").into());
    };
    let payload = u64::try_from(request.len().saturating_add(reply.len()))?;
    let packets = service.stats.forwarded_packets();
    // One session, one bill for both directions. Every forwarded packet fits an Ethernet MTU.
    assert!(*billed > payload, "{billed} bytes for {payload}");
    assert!(*billed < packets.saturating_mul(1500));
    assert!(
        *billed < payload.saturating_mul(3) / 2,
        "{billed} bytes for {payload}"
    );
    service.stop().await
}

#[tokio::test]
async fn missing_member_relay_permission_is_denied_and_reported_before_dialing() -> Test {
    let (service, active) = Service::member().await?;
    for flags in [TicketFlags::ALLOW_RELAY_DATA, TicketFlags::ALLOW_PEER_RELAY] {
        let ticket = ticket(active.instance, service.target(), flags)?;
        let log = Arc::new(Log::default());
        let sink = Arc::clone(&log);
        let events = Some(SessionEvents::new(sink));
        let result = attach(service.route(active.instance), &ticket, ALICE, events).await?;
        assert!(
            matches!(
                &result,
                Err(NativeError::Path(PathError::AuthorizationDenied {
                    code: AppErrorCode::PolicyDenied,
                    ..
                }))
            ),
            "{result:?}"
        );
        assert_eq!(
            log.0.lock().map_err(|_| "event lock")?.as_slice(),
            [(Some(ticket.payload.ticket_id), true)]
        );
    }
    assert_eq!(service.records()?, []);
    service.stop().await
}

#[tokio::test]
async fn client_refuses_a_relay_that_the_ticket_does_not_sign() -> Test {
    let (service, active) = Service::member().await?;
    let instance = active.instance;
    let route = service.route(instance);
    let named = |public_key| RelayEndpoint {
        public_key: peer(public_key),
        ..route
    };
    let elsewhere = SocketAddr::from((Ipv4Addr::LOCALHOST, 9));
    let here = || vec![service.addr];
    for (case, target, route) in [
        ("address", member(MEMBER, vec![elsewhere]), route),
        ("no address", member(MEMBER, Vec::new()), route),
        ("identity", member(STRANGER, here()), route),
        ("initiator as relay", member(ALICE, here()), named(ALICE)),
        ("responder as relay", member(BOB, here()), named(BOB)),
        ("RV ticket", rv(), route),
        (
            "member ticket",
            service.target(),
            RelayEndpoint {
                role: RelayRole::Rv { rv_id: RV },
                ..route
            },
        ),
    ] {
        let error = refused(route, &ticket(instance, target, both())?).await?;
        assert!(
            matches!(error, NativeError::Path(PathError::InvalidPathState)),
            "{case}: {error:?}"
        );
    }
    assert_eq!(service.stats.refused_connections(), 0);
    assert_eq!(service.records()?, []);

    // Ticket and route agree on a relay that another identity answers for.
    let absent = ticket(instance, member(STRANGER, here()), both())?;
    let error = refused(named(STRANGER), &absent).await?;
    assert!(matches!(error, NativeError::Connection(_)), "{error:?}");
    assert_eq!(service.records()?, []);
    drop(pair(&service, active).await?);
    service.stop().await
}

#[tokio::test]
async fn relay_refuses_tickets_for_another_target_with_the_same_instance() -> Test {
    let (service, active) = Service::member().await?;
    let instance = active.instance;
    let official = RelayEndpoint {
        role: RelayRole::Rv { rv_id: RV },
        ..service.route(instance)
    };
    let respelled = member(MEMBER, vec![mapped(service.addr)?]);
    for (target, route) in [
        (rv(), official),
        // The client accepts either spelling. The relay compares the signed target verbatim.
        (respelled, service.route(instance)),
    ] {
        relay_refuses(&service, route, &ticket(instance, target, both())?).await?;
    }
    drop(pair(&service, active).await?);
    service.stop().await?;

    let service = Service::start().await?;
    let active = service.admin.activate(&activation(rv())?).await?;
    let ticket = ticket(active.instance, service.target(), both())?;
    relay_refuses(&service, service.route(active.instance), &ticket).await?;
    service.stop().await
}

/// The client's own checks pass, so only the relay's audited decision can refuse this.
async fn relay_refuses(service: &Service, route: RelayEndpoint<'_>, ticket: &SignedTicket) -> Test {
    let error = refused(route, ticket).await?;
    assert!(
        matches!(
            error,
            NativeError::Connection(_) | NativeError::Read(_) | NativeError::Write(_)
        ),
        "{error:?}"
    );
    assert_eq!(
        service.records()?.last(),
        Some(&(RelayAuditOutcome::RejectedAuth, 0, Some("unauthorized")))
    );
    assert_eq!(service.admin.status().await?.pending_peers, 0);
    Ok(())
}

#[tokio::test]
async fn activation_requires_the_service_identity_and_a_signed_endpoint() -> Test {
    let service = Service::start().await?;
    let foreign = activation(member(STRANGER, vec![service.addr]))?;
    let result = service.admin.activate(&foreign).await;
    assert!(matches!(result, Err(ServiceError::Rejected)), "{result:?}");
    for target in [member(MEMBER, Vec::new()), RelayTarget::Direct] {
        let result = service.admin.activate(&activation(target)?).await;
        assert!(
            matches!(result, Err(ServiceError::InvalidCommand)),
            "{result:?}"
        );
    }
    assert_eq!(service.admin.status().await?, RelayStatus::default());

    // The refusals consumed nothing: this connection can still activate the real target.
    let active = service
        .admin
        .activate(&activation(service.target())?)
        .await?;
    assert_ne!(active.instance, [0; 16]);
    assert_eq!(service.admin.status().await?, active);
    service.stop().await
}

#[tokio::test]
async fn idle_peers_learn_why_the_relay_ended_their_session() -> Test {
    let content_id = ContentId {
        blake3_root_hash: [7; 32],
        total_bytes: 1,
    };
    for revoked in [true, false] {
        let (service, active) = Service::member().await?;
        let mut payload = ticket(active.instance, service.target(), both())?.payload;
        payload.app_scope = AppScope::P2SP;
        payload.binding = Some(ContentBinding {
            content_id,
            mapping_id: [8; 16],
        });
        let ticket = SignedTicket::sign(ISSUER.into(), payload, &signer(SIGNER));
        let route = service.route(active.instance);
        let (to_alice, mut at_alice) = mpsc::unbounded_channel();
        let (to_bob, mut at_bob) = mpsc::unbounded_channel();
        let (alice, bob) = Box::pin(async {
            tokio::join!(
                attach(
                    route,
                    &ticket,
                    ALICE,
                    Some(SessionEvents::new(Arc::new(Ends(to_alice))))
                ),
                attach(
                    route,
                    &ticket,
                    BOB,
                    Some(SessionEvents::new(Arc::new(Ends(to_bob))))
                )
            )
        })
        .await;
        let (alice, _bob) = (alice??, bob??);
        if revoked {
            let takedown = policy(
                2,
                Some(1),
                vec![RevocationEntry {
                    target: PolicyTarget::Content(content_id),
                    action: PolicyAction::Revoke,
                    reason: "takedown".into(),
                }],
            )?;
            service.admin.apply(active.instance, &takedown).await?;
            let reason = SessionCloseReason::RelayClosed(AppErrorCode::ContentRevoked);
            assert_eq!(timeout(DEADLINE, at_alice.recv()).await?, Some(reason));
            assert_eq!(timeout(DEADLINE, at_bob.recv()).await?, Some(reason));
            // Every operation reports the reason, not only the first one to fail.
            for _ in 0..2 {
                let late = alice.ticket();
                assert!(matches!(late, Err(NativeError::Connection(_))), "{late:?}");
            }
        } else {
            drop(alice);
            assert_eq!(
                timeout(DEADLINE, at_alice.recv()).await?,
                Some(SessionCloseReason::Released)
            );
            // The peer's departure must not read as a decision of the relay.
            let reason = timeout(DEADLINE, at_bob.recv()).await?;
            assert!(
                matches!(
                    reason,
                    Some(SessionCloseReason::PeerClosed(None) | SessionCloseReason::TransportLost)
                ),
                "{reason:?}"
            );
        }
        service.stop().await?;
    }
    Ok(())
}

#[tokio::test]
async fn revoking_the_relay_key_stops_forwarding_and_new_sessions() -> Test {
    let (service, active) = Service::member().await?;
    let (alice, bob) = pair(&service, active).await?;
    alice.send_datagram(b"before".as_slice().into())?;
    let received = timeout(DEADLINE, bob.read_datagram()).await??;
    assert_eq!(received.as_ref(), b"before");

    let withdrawn = policy(
        2,
        Some(1),
        vec![RevocationEntry {
            target: PolicyTarget::Peer(peer(MEMBER)),
            action: PolicyAction::Revoke,
            reason: "withdrawn".into(),
        }],
    )?;
    let status = service.admin.apply(active.instance, &withdrawn).await?;
    assert_eq!(status.active_sessions, 0);
    let forwarded = service.stats.forwarded_packets();
    // Keep offering traffic until the sender learns that its relay is gone.
    timeout(DEADLINE, async {
        while alice.send_datagram(b"after".as_slice().into()).is_ok() {
            tokio::task::yield_now().await;
        }
    })
    .await?;
    assert!(timeout(DEADLINE, bob.read_datagram()).await?.is_err());
    assert_eq!(service.stats.forwarded_packets(), forwarded);
    let last = service.records()?.last().copied();
    assert!(
        matches!(last, Some((RelayAuditOutcome::RejectedRevoked, bytes, _)) if bytes > 0),
        "{last:?}"
    );

    let ticket = ticket(active.instance, service.target(), both())?;
    let error = refused(service.route(active.instance), &ticket).await?;
    assert!(
        matches!(
            error,
            NativeError::Connection(_) | NativeError::Read(_) | NativeError::Write(_)
        ),
        "{error:?}"
    );
    assert_eq!(
        service.records()?.last(),
        Some(&(RelayAuditOutcome::RejectedRevoked, 0, Some("policy_denied")))
    );
    service.stop().await
}
