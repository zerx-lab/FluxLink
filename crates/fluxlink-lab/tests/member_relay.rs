//! A member node runs the same relay service as an RV, but under its own identity and the
//! endpoints that the ticket issuer has signed. Real QUIC over loopback throughout.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeError, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, SessionEvents,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, PolicyAction, PolicyEnvelope,
    PolicyRevision, PolicyTarget, RevocationEntry, SessionCloseReason, TransferReceipt,
};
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
            app_scope: 2,
            app_claims: Vec::new(),
        },
        &signer(SIGNER),
    ))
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
        let socket = udp()?;
        let addr = socket.local_addr()?;
        let config = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            max_sessions: 1,
            max_replay_entries: 1,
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
            events,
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
        payload.app_scope = 1;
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
