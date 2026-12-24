//! Lifecycle events and denial codes as a host and its remote peer observe them.

use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use fluxlink_path::community::CommunityGuard;
use fluxlink_path::native::{
    NativeEndpoint, NativeError, NativeSession, SessionCheck, SessionGuards,
};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision,
    PolicyGuard, SessionAuthorizer, SessionEvents,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, PolicyAction, PolicyEnvelope,
    PolicyRevision, PolicyTarget, RevocationEntry, SessionCloseReason, SessionPath,
    TransferReceipt,
};
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::{DefaultNetworkPolicy, InterfaceAddr, InterfaceInfo, NetworkPolicy};
use noq::udp::RecvMeta;
use noq::{AsyncUdpSocket, Runtime, UdpSender};
use tokio::sync::mpsc;
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CLIENT: u8 = 1;
const SERVER: u8 = 2;
const ISSUER: u8 = 3;
const GOVERNANCE: u8 = 4;
const LIMIT: Duration = Duration::from_secs(4);
const TICKET: TicketId = TicketId([5; 16]);
const TRACE: AuditTraceId = AuditTraceId([6; 16]);
const BINDING: ContentBinding = ContentBinding {
    content_id: ContentId {
        blake3_root_hash: [7; 32],
        total_bytes: 42,
    },
    mapping_id: [8; 16],
};
const DENIALS: [(AppErrorCode, &str); 3] = [
    (AppErrorCode::PolicyDenied, "ERR_POLICY_DENIED"),
    (AppErrorCode::ContentRevoked, "ERR_CONTENT_REVOKED"),
    (AppErrorCode::MappingRevoked, "ERR_MAPPING_REVOKED"),
];

/// One endpoint's host: scripted decisions and a record of its events.
#[derive(Default)]
struct Host {
    verdict: Mutex<Option<(AppErrorCode, bool)>>,
    revoked: AtomicU32,
    log: Mutex<Vec<ObservabilityEvent>>,
    session: Mutex<Option<SessionCheck>>,
    reentered: AtomicBool,
}

impl SessionAuthorizer for Host {
    fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
        match self.verdict.lock().ok().and_then(|verdict| *verdict) {
            None => AuthDecision::Allow,
            Some((code, ticket_verified)) => AuthDecision::Deny {
                code,
                ticket_verified,
                reason: "scripted".into(),
            },
        }
    }
}

impl PolicyGuard for Host {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        AppErrorCode::from_u32(self.revoked.load(Ordering::Acquire)).map_or(
            PolicyDecision::Allow,
            |code| PolicyDecision::Deny {
                code,
                reason: "scripted".into(),
            },
        )
    }
}

impl ObservabilitySink for Host {
    fn emit(&self, event: &ObservabilityEvent) {
        if let Ok(mut log) = self.log.lock() {
            log.push(event.clone());
        }
        // A sink may use the session that it is told about.
        if let Ok(session) = self.session.lock()
            && let Some(check) = session.as_ref()
        {
            self.reentered
                .store(check.check().is_err(), Ordering::Release);
        }
    }

    fn emit_receipt(&self, _: &TransferReceipt) {}
}

impl Host {
    fn guards(self: &Arc<Self>) -> SessionGuards {
        let policy = Arc::clone(self);
        let authorizer = Arc::clone(self);
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy,
            authorizer,
            min_policy_epoch: 3,
            events: Some(self.events()),
        }
    }

    fn events(self: &Arc<Self>) -> Arc<SessionEvents> {
        let sink = Arc::clone(self);
        Arc::new(SessionEvents::new(sink))
    }

    fn revoke(&self, code: AppErrorCode) {
        self.revoked.store(code.as_u32(), Ordering::Release);
    }

    fn rule(&self, code: AppErrorCode, ticket_verified: bool) -> TestResult {
        *self.verdict.lock().map_err(|_| "verdict lock")? = Some((code, ticket_verified));
        Ok(())
    }

    fn len(&self) -> usize {
        self.log.lock().map_or(0, |log| log.len())
    }

    /// Every event so far, after checking its correlation keys.
    fn kinds(&self) -> TestResult<Vec<ObservabilityEventKind>> {
        let log = self.log.lock().map_err(|_| "log lock")?;
        for event in log.iter() {
            assert_eq!(event.ticket_id, Some(TICKET));
            assert_eq!(event.audit_trace_id, Some(TRACE));
            assert_eq!(event.app_id, 1);
            assert!(event.timestamp_ms > 0);
        }
        Ok(log.iter().map(|event| event.kind.clone()).collect())
    }

    async fn wait(&self, events: usize) -> TestResult {
        timeout(LIMIT, async {
            while self.len() < events {
                tokio::time::sleep(Duration::from_millis(2)).await;
            }
        })
        .await?;
        Ok(())
    }
}

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(signer(seed).verifying_key().to_bytes())
}

fn now() -> TestResult<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

fn ticket(lifetime: i64, punch_budget: u16) -> TestResult<SignedTicket> {
    scoped_ticket(AppScope::P2SP, lifetime, punch_budget)
}

fn scoped_ticket(
    app_scope: AppScope,
    lifetime: i64,
    punch_budget: u16,
) -> TestResult<SignedTicket> {
    let now = now()?;
    Ok(SignedTicket::sign(
        "issuer".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TICKET,
            audit_trace_id: TRACE,
            app_id: 1,
            app_scope,
            app_claims: Vec::new(),
            policy_epoch: 3,
            flags: TicketFlags::ALLOW_RELAY_DATA,
            initiator_pk: peer(CLIENT),
            responder_pk: peer(SERVER),
            relay_target: RelayTarget::Rv { rv_id: "rv".into() },
            relay_instance: [9; 16],
            relay_quota_bytes: 1_000_000,
            punch_budget,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(lifetime),
            binding: Some(BINDING),
        },
        &signer(ISSUER),
    ))
}

fn socket() -> io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn endpoint(seed: u8, guards: SessionGuards) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([seed; 32])?,
        guards,
        PeerConnConfig::default(),
    )?)
}

fn routed(
    seed: u8,
    host: &Arc<Host>,
    route: ConnectionPath,
    pin: Option<PeerId>,
) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::new(
        noq::TokioRuntime.wrap_udp_socket(socket()?)?,
        Identity::from_seed([seed; 32])?,
        host.guards(),
        PeerConnConfig::default(),
        route,
        pin,
    )?)
}

async fn pair(
    client: &NativeEndpoint,
    server: &NativeEndpoint,
    ticket: SignedTicket,
) -> TestResult<(NativeSession, NativeSession)> {
    let address = server.local_addr()?;
    let connecting = async {
        tokio::try_join!(
            client.connect(address, peer(SERVER), ticket),
            server.accept()
        )
    };
    Ok(Box::pin(timeout(LIMIT, connecting)).await??)
}

/// Direct endpoints of two hosts, with one session between them.
async fn connected(
    ticket: SignedTicket,
) -> TestResult<([Arc<Host>; 2], (NativeSession, NativeSession))> {
    let hosts: [Arc<Host>; 2] = Default::default();
    let [near, far] = &hosts;
    let client = endpoint(CLIENT, near.guards())?;
    let server = endpoint(SERVER, far.guards())?;
    let sessions = pair(&client, &server, ticket).await?;
    Ok((hosts, sessions))
}

fn lifecycle(path: SessionPath, reason: SessionCloseReason) -> [ObservabilityEventKind; 2] {
    [
        ObservabilityEventKind::SessionEstablished { path },
        ObservabilityEventKind::SessionClosed { path, reason },
    ]
}

fn rejected(reason: &str) -> ObservabilityEventKind {
    ObservabilityEventKind::PolicyRejected {
        reason: reason.into(),
    }
}

fn local_code(result: Result<NativeSession, NativeError>) -> TestResult<AppErrorCode> {
    match result.err().ok_or("session was admitted")? {
        NativeError::Path(PathError::AuthorizationDenied { code, .. }) => Ok(code),
        other => Err(other.into()),
    }
}

/// The code that the remote endpoint put on the wire.
fn wire_code(result: Result<NativeSession, NativeError>) -> TestResult<AppErrorCode> {
    let error = result.err().ok_or("session was admitted")?;
    let (NativeError::Connection(noq::ConnectionError::ApplicationClosed(close))
    | NativeError::Read(noq::ReadError::ConnectionLost(
        noq::ConnectionError::ApplicationClosed(close),
    ))
    | NativeError::Write(noq::WriteError::ConnectionLost(
        noq::ConnectionError::ApplicationClosed(close),
    ))) = &error
    else {
        return Err(error.into());
    };
    let code = u32::try_from(close.error_code.into_inner())?;
    Ok(AppErrorCode::from_u32(code).ok_or("unknown close code")?)
}

/// Both ends of one refused attempt: the server's error and the code its peer received.
async fn refused(
    client: &NativeEndpoint,
    server: &NativeEndpoint,
) -> TestResult<(AppErrorCode, AppErrorCode)> {
    let address = server.local_addr()?;
    let signed = ticket(90, 0)?;
    let attempt = async {
        tokio::join!(
            client.connect(address, peer(SERVER), signed),
            server.accept()
        )
    };
    let (outbound, inbound) = Box::pin(timeout(LIMIT, attempt)).await?;
    Ok((local_code(inbound)?, wire_code(outbound)?))
}

#[tokio::test]
async fn each_stream_reports_what_both_directions_delivered() -> TestResult {
    let signed = scoped_ticket(AppScope::DEVICE_LINK, 90, 0)?;
    let ([near, far], (a, b)) = connected(signed).await?;
    let request = vec![1; 150_000];
    let mut asking = a.open_bi().await?;
    asking.write_all(&request).await?;
    asking.finish()?;
    let mut answering = timeout(LIMIT, b.accept_bi()).await??;
    assert_eq!(answering.read_to_end(request.len()).await?, request);
    answering
        .write_bytes(bytes::Bytes::from(vec![2; 70_000]))
        .await?;
    answering.finish()?;
    // The limit violation delivers nothing to the application.
    let limited = asking.read_to_end(10).await;
    assert!(matches!(limited, Err(NativeError::TooLong)));
    drop(asking);
    drop(answering);
    let closed = |sent_bytes, received_bytes| ObservabilityEventKind::StreamClosed {
        stream_id: 4,
        sent_bytes,
        received_bytes,
    };
    assert_eq!(near.kinds()?.last(), Some(&closed(150_000, 0)));
    assert_eq!(far.kinds()?.last(), Some(&closed(70_000, 150_000)));
    Ok(())
}

#[tokio::test]
async fn release_is_reported_once_by_each_end_with_its_path() -> TestResult {
    for (route, path) in [
        (ConnectionPath::Direct, SessionPath::Direct),
        (ConnectionPath::UdpRelay, SessionPath::UdpRelay),
    ] {
        let [near, far]: [Arc<Host>; 2] = Default::default();
        let client = routed(CLIENT, &near, route, None)?;
        let server = routed(SERVER, &far, route, Some(peer(CLIENT)))?;
        let (a, b) = pair(&client, &server, ticket(90, 0)?).await?;
        let established = [ObservabilityEventKind::SessionEstablished { path }];
        assert_eq!(near.kinds()?, established);
        assert_eq!(far.kinds()?, established);
        drop(a);
        far.wait(2).await?;
        drop((b, client, server));
        assert_eq!(near.kinds()?, lifecycle(path, SessionCloseReason::Released));
        assert_eq!(
            far.kinds()?,
            lifecycle(path, SessionCloseReason::PeerClosed(None))
        );
    }
    Ok(())
}

/// Each host learns of the new ticket once, however many calls install it. The event belongs to
/// the replaced ticket, under which the host knows the session.
#[tokio::test]
async fn a_renewal_is_reported_once_by_each_end() -> TestResult {
    const NEXT: TicketId = TicketId([10; 16]);
    let mut payload = ticket(60, 0)?.payload;
    payload.flags = payload.flags.union(TicketFlags::ALLOW_REFRESH);
    let sign = |payload| SignedTicket::sign("issuer".into(), payload, &signer(ISSUER));
    let expires_at = payload.expires_at.saturating_add(30);
    let next = sign(TicketPayload {
        ticket_id: NEXT,
        expires_at,
        ..payload.clone()
    });
    let ([near, far], (a, b)) = connected(sign(payload)).await?;
    timeout(LIMIT, async {
        tokio::try_join!(a.renew(next.clone()), b.renew(next.clone()))
    })
    .await??;
    // The same ticket once more replaces nothing.
    timeout(LIMIT, a.renew(next)).await??;
    let expected = [
        ObservabilityEventKind::SessionEstablished {
            path: SessionPath::Direct,
        },
        ObservabilityEventKind::SessionRenewed {
            ticket_id: NEXT,
            expires_at,
        },
    ];
    assert_eq!(near.kinds()?, expected);
    assert_eq!(far.kinds()?, expected);
    Ok(())
}

#[tokio::test]
async fn withdrawn_authorization_reaches_both_ends_with_one_code() -> TestResult {
    for (code, _) in DENIALS {
        let ([near, far], sessions) = connected(ticket(90, 0)?).await?;
        far.revoke(code);
        near.wait(2).await?;
        far.wait(2).await?;
        // Neither later use nor release of a closed session repeats the event.
        assert!(sessions.0.ticket().is_err() && sessions.1.ticket().is_err());
        drop(sessions);
        assert_eq!(
            far.kinds()?,
            lifecycle(SessionPath::Direct, SessionCloseReason::Denied(code))
        );
        assert_eq!(
            near.kinds()?,
            lifecycle(
                SessionPath::Direct,
                SessionCloseReason::PeerClosed(Some(code))
            )
        );
    }
    Ok(())
}

/// Allows native UDP until it is set.
#[derive(Default)]
struct UdpWithdrawn(AtomicBool);

impl NetworkPolicy for UdpWithdrawn {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        self.allow_native_udp()
    }

    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        self.allow_native_udp()
    }

    fn allow_native_udp(&self) -> bool {
        !self.0.load(Ordering::Acquire)
    }
}

#[tokio::test]
async fn withdrawn_udp_permission_is_a_denial_with_and_without_traffic() -> TestResult {
    for traffic in [true, false] {
        let [near, far]: [Arc<Host>; 2] = Default::default();
        let withdrawn = Arc::new(UdpWithdrawn::default());
        let network = Arc::clone(&withdrawn);
        let client = endpoint(
            CLIENT,
            SessionGuards {
                network,
                ..near.guards()
            },
        )?;
        let server = endpoint(SERVER, far.guards())?;
        let signed = scoped_ticket(AppScope::DEVICE_LINK, 90, 0)?;
        let sessions = pair(&client, &server, signed).await?;
        withdrawn.0.store(true, Ordering::Release);
        if traffic {
            // This fails the socket before the session's next periodic check.
            sessions.1.send_datagram(Bytes::from_static(b"data"))?;
        }
        near.wait(2).await?;
        drop(sessions);
        assert_eq!(
            near.kinds()?,
            lifecycle(
                SessionPath::Direct,
                SessionCloseReason::Denied(AppErrorCode::PolicyDenied)
            ),
            "traffic: {traffic}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn expiry_closes_each_end_once() -> TestResult {
    let ([near, far], sessions) = connected(ticket(2, 0)?).await?;
    near.wait(2).await?;
    far.wait(2).await?;
    drop(sessions);
    // Both ends watch the same deadline. The slower one may see the other's close first.
    let denied = lifecycle(
        SessionPath::Direct,
        SessionCloseReason::Denied(AppErrorCode::PolicyDenied),
    );
    let informed = lifecycle(
        SessionPath::Direct,
        SessionCloseReason::PeerClosed(Some(AppErrorCode::PolicyDenied)),
    );
    let ends = [near.kinds()?, far.kinds()?];
    assert!(ends.iter().all(|end| *end == denied || *end == informed));
    assert!(ends.iter().any(|end| *end == denied));
    Ok(())
}

/// Receiving fails permanently once `cut` fires.
#[derive(Debug)]
struct Severed {
    inner: Box<dyn AsyncUdpSocket>,
    cut: mpsc::Receiver<()>,
}

impl AsyncUdpSocket for Severed {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.inner.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if let Poll::Ready(Some(())) = self.cut.poll_recv(cx) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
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

#[tokio::test]
async fn lost_transport_is_not_reported_as_a_release() -> TestResult {
    let [near, far]: [Arc<Host>; 2] = Default::default();
    let (cut, severed) = mpsc::channel(1);
    let client = NativeEndpoint::new(
        Box::new(Severed {
            inner: noq::TokioRuntime.wrap_udp_socket(socket()?)?,
            cut: severed,
        }),
        Identity::from_seed([CLIENT; 32])?,
        near.guards(),
        PeerConnConfig::default(),
        ConnectionPath::Direct,
        None,
    )?;
    let server = endpoint(SERVER, far.guards())?;
    let sessions = pair(&client, &server, ticket(90, 0)?).await?;
    cut.send(()).await?;
    near.wait(2).await?;
    drop(sessions);
    assert_eq!(
        near.kinds()?,
        lifecycle(SessionPath::Direct, SessionCloseReason::TransportLost)
    );
    Ok(())
}

#[tokio::test]
async fn cancelled_admission_never_leaves_a_session_half_reported() -> TestResult {
    let mut established = 0_usize;
    for polls in (1..=40).chain([10_000]) {
        let [near, far]: [Arc<Host>; 2] = Default::default();
        let client = endpoint(CLIENT, near.guards())?;
        let server = endpoint(SERVER, far.guards())?;
        {
            let mut left = polls;
            let mut connecting = pin!(pair(&client, &server, ticket(90, 0)?));
            let sessions = poll_fn(|cx| {
                if left == 0 {
                    return Poll::Ready(None);
                }
                left -= 1;
                connecting.as_mut().poll(cx).map(Some)
            })
            .await;
            drop(sessions.transpose()?);
        }
        for host in [near, far] {
            let kinds = host.kinds()?;
            if !kinds.is_empty() {
                established = established.saturating_add(1);
                assert!(
                    matches!(
                        kinds.as_slice(),
                        [
                            ObservabilityEventKind::SessionEstablished { .. },
                            ObservabilityEventKind::SessionClosed { .. }
                        ]
                    ),
                    "cancelled after {polls} polls: {kinds:?}"
                );
            }
        }
    }
    assert!(established >= 2);
    Ok(())
}

#[tokio::test]
async fn sink_may_use_the_session_while_it_closes() -> TestResult {
    let ([near, _far], (a, _b)) = connected(ticket(90, 0)?).await?;
    *near.session.lock().map_err(|_| "session lock")? = Some(a.authorization_check());
    drop(a);
    assert!(near.reentered.load(Ordering::Acquire));
    assert_eq!(near.len(), 2);
    Ok(())
}

#[tokio::test]
async fn verified_denial_has_the_same_code_locally_on_the_wire_and_in_one_event() -> TestResult {
    for (code, name) in DENIALS {
        // The authorizer and the policy guard are separate gates with the same contract.
        for by_authorizer in [true, false] {
            let [near, far]: [Arc<Host>; 2] = Default::default();
            let client = endpoint(CLIENT, near.guards())?;
            let server = endpoint(SERVER, far.guards())?;
            if by_authorizer {
                far.rule(code, true)?;
            } else {
                far.revoke(code);
            }
            // Repeating a refused ticket must not flood the host.
            for _ in 0..3 {
                assert_eq!(refused(&client, &server).await?, (code, code));
            }
            assert_eq!(far.kinds()?, [rejected(name)]);
            assert_eq!(near.len(), 0);

            // The dialing host's own denial spends no network round trip.
            near.revoke(code);
            let dialed = client
                .connect(server.local_addr()?, peer(SERVER), ticket(90, 0)?)
                .await;
            assert_eq!(local_code(dialed)?, code);
            assert_eq!(near.kinds()?, [rejected(name)]);
        }
    }
    Ok(())
}

#[tokio::test]
async fn unverified_ticket_learns_nothing_and_emits_nothing() -> TestResult {
    let [near, far]: [Arc<Host>; 2] = Default::default();
    let client = endpoint(CLIENT, near.guards())?;
    let server = endpoint(SERVER, far.guards())?;
    for (code, _) in DENIALS {
        far.rule(code, false)?;
        assert_eq!(
            refused(&client, &server).await?,
            (AppErrorCode::PolicyDenied, AppErrorCode::PolicyDenied)
        );
    }
    assert_eq!((near.len(), far.len()), (0, 0));
    Ok(())
}

#[tokio::test]
async fn community_guard_names_the_revoked_target_to_a_new_connection() -> TestResult {
    let now = now()?;
    for (target, code, name) in [
        (
            PolicyTarget::Content(BINDING.content_id),
            AppErrorCode::ContentRevoked,
            "ERR_CONTENT_REVOKED",
        ),
        (
            PolicyTarget::Mapping(BINDING.mapping_id),
            AppErrorCode::MappingRevoked,
            "ERR_MAPPING_REVOKED",
        ),
        (
            PolicyTarget::Peer(peer(CLIENT)),
            AppErrorCode::PolicyDenied,
            "ERR_POLICY_DENIED",
        ),
    ] {
        let community = Arc::new(CommunityGuard::new(
            1,
            "issuer".into(),
            signer(ISSUER).verifying_key(),
            "governance".into(),
            signer(GOVERNANCE).verifying_key(),
            3,
            3,
        ));
        community.apply(PolicyEnvelope::sign(
            PolicyRevision {
                sequence: 3,
                base_sequence: None,
                min_policy_epoch: 3,
                issued_at: now,
                expires_at: now.saturating_add(60),
            },
            vec![RevocationEntry {
                target,
                action: PolicyAction::Revoke,
                reason: "withdrawn".into(),
            }],
            "governance".into(),
            &signer(GOVERNANCE),
        ))?;
        let [near, far]: [Arc<Host>; 2] = Default::default();
        let client = endpoint(CLIENT, near.guards())?;
        let authorizer = Arc::clone(&community);
        let server = endpoint(
            SERVER,
            SessionGuards {
                network: Arc::new(DefaultNetworkPolicy),
                policy: community,
                authorizer,
                min_policy_epoch: 3,
                events: Some(far.events()),
            },
        )?;
        assert_eq!(refused(&client, &server).await?, (code, code));
        assert_eq!(far.kinds()?, [rejected(name)]);
    }
    Ok(())
}

fn candidate(kind: CandidateKind, addr: SocketAddr, priority: u32) -> Candidate {
    Candidate {
        kind,
        addr,
        local_source_v6: None,
        priority,
        verified_reachable: false,
    }
}

#[tokio::test]
async fn punch_reports_paid_attempts_and_the_winning_strategy() -> TestResult {
    let [near, far]: [Arc<Host>; 2] = Default::default();
    let a = endpoint(CLIENT, near.guards())?;
    let b = endpoint(SERVER, far.guards())?;
    let silent = socket()?;
    let to_b = [
        candidate(CandidateKind::PortMapped, silent.local_addr()?, 1),
        candidate(CandidateKind::ServerReflexive, b.local_addr()?, 9),
        candidate(CandidateKind::Host, silent.local_addr()?, 5),
    ];
    let to_a = [candidate(CandidateKind::Host, a.local_addr()?, 1)];
    // The budget pays for two of the initiator's candidates.
    let signed = ticket(90, 2)?;
    let same = SignedTicket::decode(&signed.encode())?;
    let sessions = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(
            a.punch(peer(SERVER), signed, &to_b),
            b.punch(peer(CLIENT), same, &to_a)
        )
    }))
    .await??;
    drop(sessions.0);
    far.wait(4).await?;
    drop(sessions.1);
    let path = SessionPath::Direct;
    for (host, attempts, winner, reason) in [
        (
            &near,
            [CandidateKind::ServerReflexive, CandidateKind::Host].as_slice(),
            "server-reflexive",
            SessionCloseReason::Released,
        ),
        (
            &far,
            [CandidateKind::Host].as_slice(),
            "host",
            SessionCloseReason::PeerClosed(None),
        ),
    ] {
        let mut kinds = host.kinds()?;
        for kind in &mut kinds {
            if let ObservabilityEventKind::PathSelected { elapsed_ms, .. } = kind {
                assert!(u128::from(*elapsed_ms) < LIMIT.as_millis());
                *elapsed_ms = 0;
            }
        }
        let mut expected: Vec<_> = attempts
            .iter()
            .map(|&candidate| ObservabilityEventKind::PunchAttempted { candidate })
            .collect();
        expected.push(ObservabilityEventKind::SessionEstablished { path });
        expected.push(ObservabilityEventKind::PathSelected {
            strategy: winner.into(),
            elapsed_ms: 0,
        });
        expected.push(ObservabilityEventKind::SessionClosed { path, reason });
        assert_eq!(kinds, expected);
    }
    Ok(())
}
