use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{NativeEndpoint, NativeError, SessionGuards};
use fluxlink_path::rendezvous::{RendezvousError, RendezvousServer, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, SessionEvents, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, TransferReceipt,
};
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::DefaultNetworkPolicy;
use socket2::{Domain, Socket, Type};
use tokio::sync::Notify;
use tokio::time::{Instant, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);
const ISSUER: u8 = 3;
const ALICE: u8 = 1;
const BOB: u8 = 2;

struct Trust {
    key: VerifyingKey,
    revoked: AtomicBool,
    admitted: Notify,
    refused: AtomicBool,
    log: Mutex<Vec<ObservabilityEvent>>,
}

impl ObservabilitySink for Trust {
    fn emit(&self, event: &ObservabilityEvent) {
        if let Ok(mut log) = self.log.lock() {
            log.push(event.clone());
        }
    }

    fn emit_receipt(&self, _: &TransferReceipt) {}
}

impl Trust {
    fn new(issuer: u8) -> Arc<Self> {
        Arc::new(Self {
            key: SigningKey::from_bytes(&[issuer; 32]).verifying_key(),
            revoked: AtomicBool::new(false),
            admitted: Notify::new(),
            refused: AtomicBool::new(false),
            log: Mutex::default(),
        })
    }

    fn guards(self: &Arc<Self>) -> SessionGuards {
        let authorizer = Arc::clone(self);
        let policy = Arc::clone(self);
        let sink = Arc::clone(self);
        SessionGuards {
            authorizer,
            policy,
            network: Arc::new(DefaultNetworkPolicy),
            min_policy_epoch: 2,
            events: Some(Arc::new(SessionEvents::new(sink))),
        }
    }
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, presented_peer: PeerId) -> AuthDecision {
        if ticket.key_id == "issuer"
            && ticket.verify(&self.key).is_ok()
            && [ticket.payload.initiator_pk, ticket.payload.responder_pk].contains(&presented_peer)
            && ticket.payload.app_claims == b"permitted"
        {
            AuthDecision::Allow
        } else {
            self.refused.store(true, Ordering::Release);
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "invalid ticket".into(),
            }
        }
    }
}

impl PolicyGuard for Trust {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        if ticket.payload.app_id == 1 {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "invalid app".into(),
            }
        }
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        if self.revoked.load(Ordering::Acquire) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: "revoked".into(),
            }
        } else {
            self.admitted.notify_one();
            PolicyDecision::Allow
        }
    }
}

fn ticket(issuer: u8) -> TestResult<SignedTicket> {
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(SignedTicket::sign(
        "issuer".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([11; 16]),
            audit_trace_id: AuditTraceId([12; 16]),
            app_id: 1,
            policy_epoch: 2,
            flags: TicketFlags::empty(),
            initiator_pk: Identity::from_seed([ALICE; 32])?.peer_id(),
            responder_pk: Identity::from_seed([BOB; 32])?.peer_id(),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: 1,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(120),
            app_scope: AppScope::P2SP,
            app_claims: b"permitted".to_vec(),
            binding: Some(ContentBinding {
                content_id: ContentId {
                    blake3_root_hash: [13; 32],
                    total_bytes: 1024,
                },
                mapping_id: [14; 16],
            }),
        },
        &SigningKey::from_bytes(&[issuer; 32]),
    ))
}

fn socket() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn client(seed: u8, issuer: u8) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([seed; 32])?,
        Trust::new(issuer).guards(),
        PeerConnConfig::default(),
    )?)
}

struct Lab {
    addr: SocketAddr,
    key: PeerId,
    observer: Arc<Trust>,
}

impl Lab {
    async fn run(wait: Duration, exercise: impl AsyncFnOnce(Self) -> TestResult) -> TestResult {
        let identity = Identity::from_seed([5; 32])?;
        let observer = Trust::new(ISSUER);
        let server = RendezvousServer::bind(socket()?, &identity, observer.guards(), 2, wait)?;
        let lab = Self {
            addr: server.local_addr()?,
            key: identity.peer_id(),
            observer,
        };
        tokio::select! {
            result = server.serve() => {
                result?;
                Err("observer terminated early".into())
            }
            result = timeout(LIMIT, exercise(lab)) => result?,
        }
    }

    async fn register(
        &self,
        endpoint: &NativeEndpoint,
        ticket: &SignedTicket,
    ) -> Result<Candidate, RendezvousError> {
        rendezvous(endpoint, self.addr, self.key, ticket, LIMIT).await
    }

    async fn pair(
        &self,
        a: &NativeEndpoint,
        b: &NativeEndpoint,
        ticket: &SignedTicket,
    ) -> TestResult {
        let (to_b, to_a) = tokio::try_join!(self.register(a, ticket), self.register(b, ticket))?;
        for (candidate, target) in [(to_b, b.local_addr()?), (to_a, a.local_addr()?)] {
            assert_eq!(candidate.kind, CandidateKind::ServerReflexive);
            assert_eq!(candidate.addr, target);
            assert_eq!(candidate.priority, 100);
            assert!(!candidate.verified_reachable);
        }
        Ok(())
    }
}

#[tokio::test]
async fn observer_returns_the_other_data_socket_without_a_relay() -> TestResult {
    Lab::run(LIMIT, async |lab| {
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        lab.pair(&a, &b, &grant).await?;
        let (dialed, accepted) = tokio::try_join!(
            a.connect(b.local_addr()?, grant.payload.responder_pk, grant),
            b.accept()
        )?;
        drop((dialed, accepted));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn rejects_a_wrong_observer_pin_and_a_client_trusted_foreign_issuer() -> TestResult {
    Lab::run(LIMIT, async |lab| {
        let a = client(ALICE, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let wrong_pin = grant.payload.responder_pk;
        assert!(matches!(
            rendezvous(&a, lab.addr, wrong_pin, &grant, LIMIT).await,
            Err(RendezvousError::Native(_))
        ));
        let foreign = client(ALICE, 9)?;
        let invalid = ticket(9)?;
        assert!(matches!(
            lab.register(&foreign, &invalid).await,
            Err(RendezvousError::Native(_))
        ));
        assert!(lab.observer.refused.load(Ordering::Acquire));
        Ok(())
    })
    .await
}

#[tokio::test]
async fn observer_names_a_revocation_only_to_the_holder_of_a_valid_ticket() -> TestResult {
    Lab::run(LIMIT, async |lab| {
        let a = client(ALICE, ISSUER)?;
        let grant = ticket(ISSUER)?;
        // Revoked while waiting for the other peer.
        let mut waiting = std::pin::pin!(lab.register(&a, &grant));
        tokio::select! {
            result = &mut waiting => return Err(format!("ended early: {result:?}").into()),
            () = lab.observer.admitted.notified() => {}
        }
        lab.observer.revoked.store(true, Ordering::Release);
        for result in [waiting.await, lab.register(&a, &grant).await] {
            let error = result.err().ok_or("revoked registration succeeded")?;
            assert_eq!(error.denied_code(), Some(AppErrorCode::ContentRevoked));
            assert!(error.is_policy_denied());
        }
        let foreign = client(ALICE, 9)?;
        let refused = lab.register(&foreign, &ticket(9)?).await;
        let error = refused.err().ok_or("forged registration succeeded")?;
        assert_eq!(error.denied_code(), Some(AppErrorCode::PolicyDenied));
        // Two refusals of one ticket are one event, and a forged ticket leaves none.
        let log = lab.observer.log.lock().map_err(|_| "poisoned")?;
        let [event] = log.as_slice() else {
            return Err(format!("unexpected events: {log:?}").into());
        };
        assert_eq!(event.ticket_id, Some(TicketId([11; 16])));
        assert_eq!(event.audit_trace_id, Some(AuditTraceId([12; 16])));
        assert_eq!(
            event.kind,
            ObservabilityEventKind::PolicyRejected {
                reason: AppErrorCode::ContentRevoked.to_string(),
            }
        );
        Ok(())
    })
    .await
}

#[tokio::test]
async fn same_peer_registration_replaces_stale_and_other_ticket_cannot_take_waiters_address()
-> TestResult {
    Lab::run(LIMIT, async |lab| {
        let stale = client(ALICE, ISSUER)?;
        let fresh = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let mut other = ticket(ISSUER)?.payload;
        other.audit_trace_id = AuditTraceId([19; 16]);
        let other = SignedTicket::sign(
            "issuer".into(),
            other,
            &SigningKey::from_bytes(&[ISSUER; 32]),
        );
        let pending = lab.register(&stale, &grant);
        tokio::pin!(pending);
        tokio::select! {
            result = &mut pending => return Err(format!("stale registration ended early: {result:?}").into()),
            () = lab.observer.admitted.notified() => {}
        }
        assert!(matches!(
            lab.register(&b, &other).await,
            Err(RendezvousError::Native(_))
        ));
        let replacement = lab.register(&fresh, &grant);
        tokio::pin!(replacement);
        let stale_result = timeout(LIMIT, async {
            tokio::select! {
                result = &mut pending => result,
                _ = &mut replacement => Err(RendezvousError::Timeout),
            }
        })
        .await?;
        // The replaced call may retry. Nothing denied its ticket.
        let error = stale_result.err().ok_or("stale registration succeeded")?;
        assert!(!error.is_policy_denied(), "{error:?}");
        assert!(matches!(
            error,
            RendezvousError::Native(NativeError::ListenerBusy)
        ));
        let to_b = lab.register(&b, &grant).await?;
        let to_a = timeout(LIMIT, replacement).await??;
        assert_eq!(to_b.addr, fresh.local_addr()?);
        assert_eq!(to_a.addr, b.local_addr()?);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn ticketless_handshake_is_closed_at_the_short_deadline() -> TestResult {
    let identity = Identity::from_seed([5; 32])?;
    let observer = Trust::new(ISSUER);
    let server = RendezvousServer::bind(socket()?, &identity, observer.guards(), 2, LIMIT)?;
    let addr = server.local_addr()?;
    let key = identity.peer_id();
    let exercise = async {
        let endpoint = noq::Endpoint::new(
            build_endpoint_config(),
            None,
            socket()?,
            Arc::new(noq::TokioRuntime),
        )?;
        let tls = Identity::from_seed([ALICE; 32])?
            .client_config(key, build_transport_config(false, ConnectionPath::Direct)?)?;
        let sni = rpk_sni_for_peer(key)?;
        let connection = endpoint.connect_with(tls, addr, &sni.to_str())?.await?;
        connection.handshake_confirmed().await?;
        let started = Instant::now();
        let closed = timeout(LIMIT, connection.closed()).await?;
        assert!(started.elapsed() < Duration::from_secs(4));
        assert!(matches!(
            closed,
            noq::ConnectionError::ApplicationClosed(close)
                if close.error_code
                    == noq::VarInt::from_u32(fluxlink_path::rendezvous::OBSERVER_TIMEOUT)
        ));
        drop(connection);
        drop(endpoint);
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let (to_b, to_a) = tokio::try_join!(
            rendezvous(&a, addr, key, &grant, LIMIT),
            rendezvous(&b, addr, key, &grant, LIMIT)
        )?;
        assert_eq!(to_b.addr, b.local_addr()?);
        assert_eq!(to_a.addr, a.local_addr()?);
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = server.serve() => {
            result?;
            Err("observer terminated early".into())
        }
        result = timeout(Duration::from_secs(7), exercise) => result?,
    }
}

#[tokio::test]
async fn stalled_handshakes_from_one_source_leave_room_for_others() -> TestResult {
    let identity = Identity::from_seed([5; 32])?;
    let observer = Trust::new(ISSUER);
    // One dual-stack listener gives the two sources distinct loopback addresses. Windows makes
    // IPv6 sockets IPv6-only by default.
    let wildcard = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    wildcard.set_only_v6(false)?;
    wildcard.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    let server = RendezvousServer::bind(wildcard.into(), &identity, observer.guards(), 2, LIMIT)?;
    let port = server.local_addr()?.port();
    let key = identity.peer_id();
    let exercise = async {
        let endpoint = noq::Endpoint::new(
            build_endpoint_config(),
            None,
            UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?,
            Arc::new(noq::TokioRuntime),
        )?;
        let sni = rpk_sni_for_peer(key)?;
        let mut stalled = Vec::new();
        // Capacity 2 allows 16 workers. Without a source limit these take them all.
        for _ in 0..16 {
            let tls = Identity::from_seed([ALICE; 32])?
                .client_config(key, build_transport_config(false, ConnectionPath::Direct)?)?;
            let target = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
            match endpoint.connect_with(tls, target, &sni.to_str())?.await {
                Ok(connection) => stalled.push(connection),
                Err(_) => break,
            }
        }
        assert_eq!(stalled.len(), 4);
        let addr = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let (to_b, to_a) = tokio::try_join!(
            rendezvous(&a, addr, key, &grant, LIMIT),
            rendezvous(&b, addr, key, &grant, LIMIT)
        )?;
        assert_eq!(to_b.addr, b.local_addr()?);
        assert_eq!(to_a.addr, a.local_addr()?);
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        result = server.serve() => {
            result?;
            Err("observer terminated early".into())
        }
        result = timeout(LIMIT, exercise) => result?,
    }
}

#[tokio::test]
async fn observer_timeout_releases_ticket_and_connection_capacity() -> TestResult {
    Lab::run(Duration::from_millis(500), async |lab| {
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let pending = lab.register(&a, &grant);
        let (result, ()) = tokio::join!(pending, lab.observer.admitted.notified());
        let err = result.err().ok_or("unpaired registration succeeded")?;
        assert!(!err.is_policy_denied());
        assert!(matches!(err, RendezvousError::Timeout));
        lab.pair(&a, &b, &grant).await
    })
    .await
}

#[tokio::test]
async fn content_revocation_removes_an_idle_waiter_before_pairing() -> TestResult {
    Lab::run(LIMIT, async |lab| {
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let revoke = async {
            lab.observer.admitted.notified().await;
            lab.observer.revoked.store(true, Ordering::Release);
            lab.register(&b, &grant).await
        };
        let (first, second) = tokio::join!(lab.register(&a, &grant), revoke);
        for result in [first, second] {
            assert!(matches!(result, Err(RendezvousError::Native(_))));
        }
        Ok(())
    })
    .await
}

#[tokio::test]
async fn client_timeout_cancels_server_wait_without_consuming_the_ticket() -> TestResult {
    Lab::run(LIMIT, async |lab| {
        let a = client(ALICE, ISSUER)?;
        let b = client(BOB, ISSUER)?;
        let grant = ticket(ISSUER)?;
        let pending = rendezvous(&a, lab.addr, lab.key, &grant, Duration::from_millis(400));
        let (result, ()) = tokio::join!(pending, lab.observer.admitted.notified());
        assert!(matches!(result, Err(RendezvousError::Timeout)));
        lab.pair(&a, &b, &grant).await
    })
    .await
}
