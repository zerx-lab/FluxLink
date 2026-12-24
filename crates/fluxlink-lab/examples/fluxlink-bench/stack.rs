//! Real endpoints on loopback. The keys are public and deterministic; never use them elsewhere.
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeEndpoint, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join_on};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, CongestionControl, ConnectionPath, ObservabilitySink, PeerConnConfig,
    PolicyDecision, PolicyGuard, SessionAuthorizer, SessionEvents, SessionPolicy,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, PolicyEnvelope, PolicyRevision,
    SessionPath, TransferReceipt,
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
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

use super::Result;
use super::link::{Link, LinkSpec};

const RV: &str = "bench";
const ISSUER: &str = "bench-ticket";
const POLICY: &str = "bench-policy";
const SERVER: u8 = 1;
const ADMIN: u8 = 2;
const ALICE: u8 = 3;
const BOB: u8 = 4;
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;
/// Far above what one sample can send.
const QUOTA: u64 = 1 << 50;
const PUNCH_BUDGET: u16 = 4;
const STOP_LIMIT: Duration = Duration::from_secs(5);

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(key(seed).verifying_key().to_bytes())
}

fn registration(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: key(seed).verifying_key(),
    }
}

fn udp() -> Result<UdpSocket> {
    Ok(bind_udp_socket((Ipv4Addr::LOCALHOST, 0).into(), None)?)
}

/// One second ago, so that a clock step between two readings does not matter.
fn issue_time() -> Result<i64> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    Ok(i64::try_from(now)?.saturating_sub(1))
}

fn ticket(relay: Option<[u8; 16]>, punch_budget: u16) -> Result<SignedTicket> {
    let issued_at = issue_time()?;
    let mut payload = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([2; 16]),
        app_id: 1,
        policy_epoch: 1,
        flags: TicketFlags::empty(),
        initiator_pk: peer(ALICE),
        responder_pk: peer(BOB),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: None,
        relay_quota_bytes: 0,
        punch_budget,
        issued_at,
        expires_at: issued_at.saturating_add(120),
        app_scope: AppScope::DEVICE_LINK,
        app_claims: Vec::new(),
    };
    if let Some(instance) = relay {
        payload.flags = TicketFlags::ALLOW_RELAY_DATA;
        payload.relay_target = RelayTarget::Rv { rv_id: RV.into() };
        payload.relay_instance = instance;
        payload.relay_quota_bytes = QUOTA;
    }
    Ok(SignedTicket::sign(ISSUER.into(), payload, &key(SIGNER)))
}

/// Verifies the issuer like a real host, so that a handshake has its usual cost.
struct Host;

impl SessionAuthorizer for Host {
    fn authorize(&self, ticket: &SignedTicket, _: PeerId) -> AuthDecision {
        if ticket.verify(&key(SIGNER).verifying_key()).is_ok() {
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

struct NoAudit;

impl AuditSink for NoAudit {
    fn record(&self, _: &RelayAuditRecord) {}
}

/// When a session began to use each path. The library reports a change as it makes it.
#[derive(Default)]
struct Timeline(Mutex<Vec<(Instant, SessionPath)>>);

impl ObservabilitySink for Timeline {
    fn emit(&self, event: &ObservabilityEvent) {
        let now = Instant::now();
        if let ObservabilityEventKind::SessionEstablished { path }
        | ObservabilityEventKind::SessionPathChanged { path } = event.kind
            && let Ok(mut changes) = self.0.lock()
        {
            changes.push((now, path));
        }
    }
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

impl Timeline {
    fn first(&self, wanted: impl Fn(Instant, SessionPath) -> bool) -> Option<Instant> {
        let changes = self.0.lock().ok()?;
        changes
            .iter()
            .find(|(at, path)| wanted(*at, *path))
            .map(|(at, _)| *at)
    }
}

fn guards(timeline: &Arc<Timeline>) -> SessionGuards {
    let sink = Arc::clone(timeline);
    SessionGuards {
        network: Arc::new(DefaultNetworkPolicy),
        policy: Arc::new(Host),
        authorizer: Arc::new(Host),
        min_policy_epoch: 1,
        events: Some(Arc::new(SessionEvents::new(sink))),
    }
}

/// Both ends of one session. Alice is the initiator.
pub(crate) struct Pair {
    pub(crate) alice: Arc<NativeSession>,
    pub(crate) bob: Arc<NativeSession>,
    timelines: [Arc<Timeline>; 2],
    _endpoints: Option<[NativeEndpoint; 2]>,
}

impl Pair {
    /// Fails if the session did not use `path`, which would label a result wrongly.
    pub(crate) fn require(&self, path: ConnectionPath) -> Result<()> {
        for session in [&self.alice, &self.bob] {
            let route = session.route()?;
            if route != path {
                return Err(format!("expected {path:?}, but the session uses {route:?}").into());
            }
        }
        Ok(())
    }

    /// When the first end had its session.
    pub(crate) fn established(&self) -> Option<Instant> {
        self.timelines
            .iter()
            .filter_map(|timeline| timeline.first(|_, _| true))
            .min()
    }

    /// Waits until both ends have changed to `path` after `since`. Returns when the later
    /// one did.
    pub(crate) async fn switched(
        &self,
        path: SessionPath,
        since: Instant,
        limit: Duration,
    ) -> Result<Instant> {
        let [alice, bob] = &self.timelines;
        let changed = |timeline: &Timeline| timeline.first(|at, to| at >= since && to == path);
        timeout(limit, async {
            loop {
                if let (Some(alice), Some(bob)) = (changed(alice), changed(bob)) {
                    return alice.max(bob);
                }
                // The timeline has the exact time. This only notices it.
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .map_err(|_| format!("no change to {path:?} within {limit:?}").into())
    }
}

/// Both ends of a direct session before they connect.
struct Ends {
    client: NativeEndpoint,
    server: NativeEndpoint,
    timelines: [Arc<Timeline>; 2],
}

impl Ends {
    fn bind(congestion: &CongestionControl) -> Result<Self> {
        let timelines = [Arc::default(), Arc::default()];
        let endpoint = |seed: u8, timeline| -> Result<_> {
            Ok(NativeEndpoint::from_udp(
                udp()?,
                Identity::from_seed([seed; 32])?,
                guards(timeline),
                PeerConnConfig {
                    congestion: congestion.clone(),
                    ..PeerConnConfig::default()
                },
            )?)
        };
        let [near, far] = &timelines;
        Ok(Self {
            client: endpoint(ALICE, near)?,
            server: endpoint(BOB, far)?,
            timelines,
        })
    }

    /// `address` leads to the server.
    async fn connect(self, address: SocketAddr, ticket: SignedTicket) -> Result<Pair> {
        let (alice, bob) = Box::pin(async {
            tokio::try_join!(
                self.client.connect(address, peer(BOB), ticket),
                self.server.accept()
            )
        })
        .await?;
        Ok(Pair {
            alice: Arc::new(alice),
            bob: Arc::new(bob),
            timelines: self.timelines,
            _endpoints: Some([self.client, self.server]),
        })
    }
}

/// Binds both ends. The returned future connects them, so that a caller can time only that.
pub(crate) fn direct(
    congestion: &CongestionControl,
) -> Result<impl Future<Output = Result<Pair>> + use<>> {
    let ends = Ends::bind(congestion)?;
    let address = ends.server.local_addr()?;
    Ok(ends.connect(address, ticket(None, 0)?))
}

/// Connects both ends over an emulated path, which lasts as long as the returned link.
pub(crate) async fn direct_over(
    congestion: &CongestionControl,
    spec: LinkSpec,
) -> Result<(Pair, Link)> {
    let ends = Ends::bind(congestion)?;
    let link = Link::start(spec, ends.server.local_addr()?)?;
    let pair = ends.connect(link.address(), ticket(None, 0)?).await?;
    Ok((pair, link))
}

/// A relay for one session. Its policy lease ends after 60 s, so every sample starts a new one.
pub(crate) struct Relay {
    address: SocketAddr,
    instance: [u8; 16],
    stats: Arc<ServerStats>,
    stop: oneshot::Sender<()>,
    server: JoinHandle<Result<(), ServiceError>>,
    _admin: Controller,
}

impl Relay {
    pub(crate) async fn start() -> Result<Self> {
        let socket = udp()?;
        let address = socket.local_addr()?;
        let config = RvConfig {
            udp_listen: address,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            max_sessions: 1,
            max_replay_entries: 1,
            ..RvConfig::default()
        };
        let identity = Identity::from_seed([SERVER; 32])?;
        let server = RelayServer::new(config, socket, &identity, Box::new(NoAudit))?;
        let stats = server.stats();
        let (stop, stopped) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = stopped.await;
        }));
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            address,
            peer(SERVER),
        )
        .await?;
        let issued_at = issue_time()?;
        let active = admin
            .activate(&Activation {
                target: RelayTarget::Rv { rv_id: RV.into() },
                min_sequence: 1,
                min_epoch: 1,
                ticket_key: registration(ISSUER, SIGNER),
                policy_key: registration(POLICY, GOVERNANCE),
                snapshot: PolicyEnvelope::sign(
                    PolicyRevision {
                        sequence: 1,
                        base_sequence: None,
                        min_policy_epoch: 1,
                        issued_at,
                        expires_at: issued_at.saturating_add(60),
                    },
                    Vec::new(),
                    POLICY.into(),
                    &key(GOVERNANCE),
                ),
            })
            .await?;
        Ok(Self {
            address,
            instance: active.instance,
            stats,
            stop,
            server,
            _admin: admin,
        })
    }

    pub(crate) fn forwarded_packets(&self) -> u64 {
        self.stats.forwarded_packets()
    }

    /// Binds both ends. The returned future attaches and connects them. With `cut` the session
    /// may move to a direct path, which that flag then blocks in both directions.
    pub(crate) fn pair(
        &self,
        cut: Option<&Arc<AtomicBool>>,
    ) -> Result<impl Future<Output = Result<Pair>> + use<>> {
        let timelines = [Arc::default(), Arc::default()];
        let encoded = ticket(
            Some(self.instance),
            if cut.is_some() { PUNCH_BUDGET } else { 0 },
        )?
        .encode();
        let route = RelayEndpoint {
            role: RelayRole::Rv { rv_id: RV },
            instance: self.instance,
            public_key: peer(SERVER),
            address: self.address,
        };
        let end = |local: u8, remote: u8, timeline| -> Result<_> {
            Ok(join_on(
                self.socket(cut)?,
                route,
                Identity::from_seed([local; 32])?,
                guards(timeline),
                PeerConnConfig {
                    session_policy: SessionPolicy::Persistent,
                    ..PeerConnConfig::default()
                },
                peer(remote),
                SignedTicket::decode(&encoded)?,
            ))
        };
        let [near, far] = &timelines;
        let (alice, bob) = (end(ALICE, BOB, near)?, end(BOB, ALICE, far)?);
        Ok(async move {
            let (alice, bob) = Box::pin(async { tokio::try_join!(alice, bob) }).await?;
            Ok(Pair {
                alice: Arc::new(alice),
                bob: Arc::new(bob),
                timelines,
                _endpoints: None,
            })
        })
    }

    fn socket(&self, cut: Option<&Arc<AtomicBool>>) -> Result<Box<dyn AsyncUdpSocket>> {
        let runtime = noq::default_runtime().ok_or("no Tokio runtime")?;
        let socket = udp()?;
        socket.set_nonblocking(true)?;
        let inner = runtime.wrap_udp_socket(socket)?;
        Ok(match cut {
            Some(cut) => Box::new(Cuttable {
                inner,
                relay: self.address,
                cut: Arc::clone(cut),
            }),
            None => inner,
        })
    }

    pub(crate) async fn stop(self) -> Result<()> {
        // The server may have failed already. Its result says why.
        drop(self.stop);
        timeout(STOP_LIMIT, self.server).await???;
        Ok(())
    }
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
        if transmit.destination != this.relay && this.cut.load(Ordering::Acquire) {
            return Poll::Ready(Ok(()));
        }
        this.inner.as_mut().poll_send(transmit, cx)
    }
    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}
