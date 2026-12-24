use std::fs::{self, File};
use std::future::poll_fn;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join};
use fluxlink_path::rendezvous::rendezvous;
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, SessionEvents,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget,
    RevocationEntry, TransferReceipt,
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
use fluxlink_xfer::stream::StreamError;
use fluxlink_xfer::swarm::Exchange;
use fluxlink_xfer::{
    DownloadPolicyGuard, DownloadSnapshot, DownloadTask, FileSeed, RootTrust, compute_outboard,
};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DEADLINE: Duration = Duration::from_secs(5);
const RV: &str = "lab";
const ISSUER: &str = "download";
const POLICY: &str = "governance";
const SERVER: u8 = 1;
const ADMIN: u8 = 2;
const ALICE: u8 = 3;
const BOB: u8 = 4;
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;

fn udp() -> Test<UdpSocket> {
    Ok(bind_udp_socket("127.0.0.1:0".parse()?, None)?)
}
fn now() -> Test<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}
fn signer(key: u8) -> SigningKey {
    SigningKey::from_bytes(&[key; 32])
}
fn peer(key: u8) -> PeerId {
    PeerId(signer(key).verifying_key().to_bytes())
}
fn key(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: signer(seed).verifying_key(),
    }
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

fn activation() -> Test<Activation> {
    Ok(Activation {
        target: RelayTarget::Rv { rv_id: RV.into() },
        min_sequence: 1,
        min_epoch: 1,
        ticket_key: key(ISSUER, SIGNER),
        policy_key: key(POLICY, GOVERNANCE),
        snapshot: policy(1, None, vec![])?,
    })
}

struct Grant {
    instance: [u8; 16],
    issued_at: i64,
    revoked: Arc<AtomicBool>,
    binding: ContentBinding,
    /// Most tests move raw bytes, which only a device link may carry.
    scope: AppScope,
    id: u8,
    quota: u64,
    issuer: &'static str,
    key: u8,
}

impl Grant {
    fn new(status: RelayStatus, data: &[u8]) -> Test<Self> {
        let (content_id, _) = compute_outboard(data)?;
        Ok(Self {
            instance: status.instance,
            issued_at: now()?.saturating_sub(1),
            revoked: Arc::new(AtomicBool::new(false)),
            binding: ContentBinding {
                content_id,
                mapping_id: [17; 16],
            },
            scope: AppScope::DEVICE_LINK,
            id: 1,
            quota: 2_000_000,
            issuer: ISSUER,
            key: SIGNER,
        })
    }

    fn payload(&self) -> TicketPayload {
        let issued_at = self.issued_at;
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([self.id; 16]),
            audit_trace_id: AuditTraceId([9; 16]),
            app_id: 1,
            policy_epoch: 1,
            flags: TicketFlags::ALLOW_RELAY_DATA,
            initiator_pk: peer(ALICE),
            responder_pk: peer(BOB),
            relay_target: RelayTarget::Rv { rv_id: RV.into() },
            relay_instance: self.instance,
            binding: Some(self.binding),
            relay_quota_bytes: self.quota,
            punch_budget: 0,
            issued_at,
            expires_at: issued_at.saturating_add(120),
            app_scope: self.scope,
            app_claims: Vec::new(),
        }
    }

    fn sign(&self) -> SignedTicket {
        SignedTicket::sign(self.issuer.into(), self.payload(), &signer(self.key))
    }

    fn direct(&self, policy_epoch: u64) -> SignedTicket {
        let payload = TicketPayload {
            policy_epoch,
            flags: TicketFlags::empty(),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: 1,
            ..self.payload()
        };
        SignedTicket::sign(self.issuer.into(), payload, &signer(self.key))
    }

    fn guards(&self) -> SessionGuards {
        let host = Arc::new(self.host());
        let authorizer = Arc::clone(&host);
        let sink = Arc::clone(&host);
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy: host,
            authorizer,
            min_policy_epoch: 1,
            events: Some(Arc::new(SessionEvents::new(sink))),
        }
    }

    fn endpoint(&self, local: u8) -> Test<NativeEndpoint> {
        Ok(NativeEndpoint::from_udp(
            udp()?,
            Identity::from_seed([local; 32])?,
            self.guards(),
            PeerConnConfig::default(),
        )?)
    }

    fn host(&self) -> Host {
        Host {
            binding: self.binding,
            scope: self.scope,
            revoked: Arc::clone(&self.revoked),
            key: signer(self.key).verifying_key(),
            issuer: self.issuer,
        }
    }
}

struct Host {
    binding: ContentBinding,
    scope: AppScope,
    revoked: Arc<AtomicBool>,
    key: VerifyingKey,
    issuer: &'static str,
}

fn permit(allowed: bool) -> PolicyDecision {
    if allowed {
        PolicyDecision::Allow
    } else {
        PolicyDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            reason: "unexpected binding".into(),
        }
    }
}

impl PolicyGuard for Host {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        permit(ticket.payload.binding == Some(self.binding) && ticket.payload.app_id == 1)
    }
    fn check_content(&self, id: &ContentId) -> PolicyDecision {
        if self.revoked.load(Ordering::Acquire) {
            return PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: "withdrawn".into(),
            };
        }
        permit(*id == self.binding.content_id)
    }
}

impl DownloadPolicyGuard for Host {
    fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision {
        permit(*binding == self.binding)
    }
}

impl SessionAuthorizer for Host {
    fn authorize(&self, ticket: &SignedTicket, presented: PeerId) -> AuthDecision {
        if ticket.key_id == self.issuer
            && ticket.verify(&self.key).is_ok()
            && ticket.payload.binding == Some(self.binding)
            && ticket.payload.app_scope == self.scope
            && [ticket.payload.initiator_pk, ticket.payload.responder_pk].contains(&presented)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "issuer or peer".into(),
            }
        }
    }
}

impl ObservabilitySink for Host {
    fn emit(&self, _: &ObservabilityEvent) {}
    fn emit_receipt(&self, _: &TransferReceipt) {}
}

type Records = Arc<Mutex<Vec<(RelayAuditOutcome, u64)>>>;
struct Events(Records);
impl AuditSink for Events {
    fn record(&self, event: &RelayAuditRecord) {
        if let Ok(mut events) = self.0.lock() {
            events.push((event.outcome, event.bytes_forwarded));
        }
    }
}

#[tokio::test]
async fn relay_rejects_diagnostic_config_and_self_control() -> Test {
    let identity = Identity::from_seed([SERVER; 32])?;
    for controller in [None, Some(identity.peer_id())] {
        let socket = udp()?;
        let config = RvConfig {
            controller,
            udp_listen: socket.local_addr()?,
            ws_listen: None,
            ..RvConfig::default()
        };
        let audit = Box::new(Events(Records::default()));
        assert!(matches!(
            RelayServer::new(config, socket, &identity, audit),
            Err(ServiceError::Config(
                fluxlink_rv::ConfigError::InvalidConfiguration(_)
            ))
        ));
    }
    Ok(())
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
        let cfg = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            max_sessions: 1,
            max_replay_entries: 1,
            ..RvConfig::default()
        };
        let records = Arc::new(Mutex::new(Vec::new()));
        let server = RelayServer::new(
            cfg,
            socket,
            &Identity::from_seed([SERVER; 32])?,
            Box::new(Events(Arc::clone(&records))),
        )?;
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            addr,
            peer(SERVER),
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

    async fn stop(self) -> Test {
        self.stop.send(()).map_err(|()| "server already stopped")?;
        timeout(DEADLINE, self.server).await???;
        Ok(())
    }

    async fn join_one(
        &self,
        grant: &Grant,
        ticket: SignedTicket,
        local: u8,
        remote: u8,
    ) -> Test<NativeSession> {
        let route = RelayEndpoint {
            address: self.addr,
            public_key: peer(SERVER),
            instance: grant.instance,
            role: RelayRole::Rv { rv_id: RV },
        };
        Ok(join(
            udp()?,
            route,
            Identity::from_seed([local; 32])?,
            grant.guards(),
            PeerConnConfig::default(),
            peer(remote),
            ticket,
        )
        .await?)
    }

    async fn wait_counts(&self, active: u64, pending: u64) -> Test {
        timeout(DEADLINE, async {
            loop {
                let status = self.admin.status().await?;
                if (status.active_sessions, status.pending_peers) == (active, pending) {
                    return Ok::<_, ServiceError>(());
                }
                tokio::task::yield_now().await;
            }
        })
        .await??;
        Ok(())
    }

    async fn pair(&self, grant: &Grant) -> Test<(NativeSession, NativeSession)> {
        let a = grant.sign();
        let b = SignedTicket::decode(&a.encode())?;
        let (alice, bob) = Box::pin(timeout(DEADLINE, async {
            tokio::join!(
                self.join_one(grant, a, ALICE, BOB),
                self.join_one(grant, b, BOB, ALICE)
            )
        }))
        .await?;
        Ok((alice?, bob?))
    }

    async fn direct_denied(&self, endpoint: &NativeEndpoint, ticket: &SignedTicket) -> Test {
        let result = rendezvous(endpoint, self.addr, peer(SERVER), ticket, DEADLINE).await;
        assert!(
            matches!(&result, Err(error) if error.is_policy_denied()),
            "{result:?}"
        );
        Ok(())
    }

    async fn denied(&self, grant: &Grant) -> Test {
        let result = timeout(DEADLINE, self.join_one(grant, grant.sign(), ALICE, BOB)).await?;
        let error = result.err().ok_or("unexpected relay admission")?;
        assert!(
            matches!(
                error.downcast_ref::<NativeError>(),
                Some(
                    NativeError::Connection(_)
                        | NativeError::Path(PathError::RelayControlUnavailable)
                        | NativeError::Read(_)
                        | NativeError::RemoteReset(_)
                        | NativeError::Write(_)
                )
            ),
            "{error:?}"
        );
        Ok(())
    }
}

#[tokio::test]
async fn activated_rv_pairs_direct_sockets_without_forwarding_or_spending_relay_capacity() -> Test {
    let service = Service::start().await?;
    let mut grant = Grant::new(RelayStatus::default(), b"direct pair")?;
    let ticket = grant.direct(1);
    let alice = grant.endpoint(ALICE)?;
    let bob = grant.endpoint(BOB)?;
    service.direct_denied(&alice, &ticket).await?;

    let active = service.admin.activate(&activation()?).await?;
    let server = peer(SERVER);
    let (to_bob, to_alice) = tokio::try_join!(
        rendezvous(&alice, service.addr, server, &ticket, DEADLINE),
        rendezvous(&bob, service.addr, server, &ticket, DEADLINE)
    )?;
    assert_eq!(to_bob.addr, bob.local_addr()?);
    assert_eq!(to_alice.addr, alice.local_addr()?);
    let sessions = timeout(DEADLINE, async {
        tokio::try_join!(alice.connect(to_bob.addr, peer(BOB), ticket), bob.accept())
    })
    .await??;
    assert_eq!(service.admin.status().await?, active);
    assert_eq!(service.stats.forwarded_packets(), 0);
    assert_eq!(
        service.records.lock().map_err(|_| "audit lock")?.as_slice(),
        []
    );

    // There is room for just one replay entry and one session. A distinct
    // relay ticket must still be admitted while the direct pair is connected.
    grant.instance = active.instance;
    grant.id = 2;
    let relay = service.pair(&grant).await?;
    assert_eq!(service.admin.status().await?.active_sessions, 1);
    drop((relay, sessions));
    service.stop().await
}

#[tokio::test]
async fn direct_registration_requires_current_policy_and_a_registered_ticket_signer() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let mut grant = Grant::new(active, b"direct policy")?;
    let alice = grant.endpoint(ALICE)?;
    service.direct_denied(&alice, &grant.direct(2)).await?;
    // Relay admission applies the same epoch-to-sequence rule as direct rendezvous.
    let mut ahead = grant.payload();
    ahead.policy_epoch = 2;
    let ahead = SignedTicket::sign(grant.issuer.into(), ahead, &signer(grant.key));
    let denied = timeout(DEADLINE, service.join_one(&grant, ahead, ALICE, BOB)).await?;
    assert!(denied.is_err(), "relay ticket ahead of sequence admitted");
    grant.key = 7;
    let foreign = grant.endpoint(ALICE)?;
    service.direct_denied(&foreign, &grant.direct(1)).await?;
    grant.issuer = "rotated";
    let rotated = grant.endpoint(ALICE)?;
    let ticket = grant.direct(1);
    service.direct_denied(&rotated, &ticket).await?;
    service
        .admin
        .register(active.instance, &key(grant.issuer, grant.key))
        .await?;

    {
        let mut waiting = std::pin::pin!(service.direct_denied(&rotated, &ticket));
        tokio::select! {
            ready = service.wait_counts(0, 1) => ready?,
            result = &mut waiting => {
                result?;
                return Err("registered issuer refused before policy update".into());
            }
        }
        let withdrawn = policy(
            2,
            Some(1),
            vec![RevocationEntry {
                target: PolicyTarget::Peer(peer(BOB)),
                action: PolicyAction::Revoke,
                reason: "withdrawn".into(),
            }],
        )?;
        let status = service.admin.apply(active.instance, &withdrawn).await?;
        assert_eq!(status.pending_peers, 0);
        waiting.await?;
    }
    service.direct_denied(&rotated, &ticket).await?;
    service
        .admin
        .apply(active.instance, &policy(3, None, vec![])?)
        .await?;
    assert!(matches!(
        service
            .admin
            .apply(active.instance, &policy(5, Some(4), vec![])?)
            .await,
        Err(ServiceError::Rejected)
    ));
    assert!(!service.admin.status().await?.policy_current);
    service.direct_denied(&rotated, &ticket).await?;
    assert_eq!(service.stats.forwarded_packets(), 0);
    assert_eq!(
        service.records.lock().map_err(|_| "audit lock")?.as_slice(),
        []
    );
    service.stop().await
}

#[tokio::test]
async fn local_revocation_interrupts_unpaired_join_and_frees_the_waiting_slot() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let grant = Grant::new(active, b"pending")?;
    {
        let mut joining = std::pin::pin!(service.join_one(&grant, grant.sign(), ALICE, BOB));
        tokio::select! {
            ready = service.wait_counts(0, 1) => ready?,
            result = &mut joining => return Err(format!("early join: {result:?}").into()),
        }
        grant.revoked.store(true, Ordering::Release);
        let error = timeout(DEADLINE, joining)
            .await?
            .err()
            .ok_or("revoked peer joined")?;
        assert!(matches!(
            error.downcast_ref::<NativeError>(),
            Some(NativeError::Path(PathError::AuthorizationDenied {
                code: AppErrorCode::ContentRevoked,
                ..
            }))
        ));
    }
    service.wait_counts(0, 0).await?;
    assert_eq!(
        service.records.lock().map_err(|_| "audit lock")?.as_slice(),
        []
    );
    grant.revoked.store(false, Ordering::Release);
    let pair = service.pair(&grant).await?;
    assert_eq!(service.admin.status().await?.active_sessions, 1);
    drop(pair);
    service.stop().await
}

#[tokio::test]
async fn reconnect_reuses_only_the_unspent_quota_of_the_original_ticket() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let mut grant = Grant::new(active, b"reconnect")?;
    grant.quota = 64 * 1024;
    let (alice, bob) = service.pair(&grant).await?;
    let payload = vec![7; 36 * 1024];
    let mut stream = alice.open_bi().await?;
    stream.write_all(&payload).await?;
    stream.finish()?;
    let received = timeout(DEADLINE, async {
        bob.accept_bi().await?.read_to_end(payload.len()).await
    })
    .await??;
    assert_eq!(received, payload);
    drop(stream);
    drop((alice, bob));
    service.wait_counts(0, 0).await?;

    let (alice, bob) = service.pair(&grant).await?;
    let mut stream = alice.open_bi().await?;
    let send = async {
        stream.write_all(&payload).await?;
        stream.finish()
    };
    let receive = async { bob.accept_bi().await?.read_to_end(payload.len()).await };
    let (_, received) = timeout(DEADLINE, async { tokio::join!(send, receive) }).await?;
    assert!(received.is_err());
    service.wait_counts(0, 0).await?;
    {
        let records = service.records.lock().map_err(|_| "audit lock")?;
        let mut closed = records
            .iter()
            .filter(|(outcome, _)| *outcome != RelayAuditOutcome::Attached);
        let &(first, used) = closed.next().ok_or("missing disconnect audit")?;
        let &(second, extra) = closed.next().ok_or("missing quota audit")?;
        assert_eq!(first, RelayAuditOutcome::ForwardedClosed);
        assert_eq!(second, RelayAuditOutcome::QuotaExhausted);
        assert!(used >= payload.len() as u64 && extra > 0);
        assert!(used.saturating_add(extra) <= grant.quota);
        assert!(closed.next().is_none());
    }
    service.stop().await
}

#[tokio::test]
async fn joins_abandoned_at_any_step_after_the_attach_release_their_session() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let mut grant = Grant::new(active, b"abandoned")?;
    grant.quota = 16 * 1024 * 1024;
    let attached = || {
        service.records.lock().map_or(0, |records| {
            records
                .iter()
                .filter(|(outcome, _)| *outcome == RelayAuditOutcome::Attached)
                .count()
        })
    };
    let mut abandoned = 0_u32;
    // Each round lets the two joins run for one more poll after the relay paired them.
    loop {
        let before = attached();
        let mut polls = 0;
        let established = {
            let mut joining = Box::pin(service.pair(&grant));
            poll_fn(|cx| {
                if attached() > before {
                    if polls == abandoned {
                        return Poll::Ready(None);
                    }
                    polls = polls.saturating_add(1);
                }
                joining.as_mut().poll(cx).map(Some)
            })
            .await
        };
        // One session fills this relay, so a leaked one would fail the next round.
        if let Some(sessions) = established {
            drop(sessions?);
            service.wait_counts(0, 0).await?;
            break;
        }
        service.wait_counts(0, 0).await?;
        abandoned = abandoned.saturating_add(1);
    }
    assert!(abandoned > 1, "{abandoned}");
    service.stop().await
}

#[tokio::test]
async fn maximum_policy_command_crosses_flow_control_windows_and_keeps_control_live() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let update = |reason| {
        policy(
            2,
            Some(1),
            vec![RevocationEntry {
                target: PolicyTarget::AppId(1),
                action: PolicyAction::Revoke,
                reason,
            }],
        )
    };
    // APPLY consists of one tag, the 16-byte ledger ID and the canonical envelope.
    let overhead = update(String::new())?.encode().len();
    let room = (1024_usize * 1024)
        .checked_sub(17)
        .and_then(|n| n.checked_sub(overhead))
        .ok_or("policy framing exceeds limit")?;
    let too_long = update("r".repeat(room.saturating_add(1)))?;
    assert!(matches!(
        service.admin.apply(active.instance, &too_long).await,
        Err(ServiceError::InvalidCommand)
    ));
    assert_eq!(service.admin.status().await?, active);
    let maximum = update("r".repeat(room))?;
    let applied = service.admin.apply(active.instance, &maximum).await?;
    assert_eq!(applied.sequence, 2);
    assert_eq!(service.admin.status().await?, applied);
    service.denied(&Grant::new(active, b"revoked app")?).await?;
    service.stop().await
}

#[tokio::test]
async fn controller_pin_activation_rotation_gap_and_restart_isolate_ledger() -> Test {
    let service = Service::start().await?;
    let admin = &service.admin;
    let intruder = Controller::connect(
        udp()?,
        &Identity::from_seed([ALICE; 32])?,
        service.addr,
        peer(SERVER),
    )
    .await?;
    assert!(matches!(
        intruder.status().await,
        Err(ServiceError::Transport | ServiceError::Rejected)
    ));
    assert_eq!(admin.status().await?, RelayStatus::default());
    let mut request = activation()?;
    request.snapshot = policy(2, Some(1), vec![])?;
    assert!(matches!(
        admin.activate(&request).await,
        Err(ServiceError::Rejected)
    ));
    assert_eq!(admin.status().await?, RelayStatus::default());
    let active = admin.activate(&activation()?).await?;
    assert_ne!(active.instance, [0; 16]);
    assert!(active.policy_current);
    assert!(matches!(
        admin.activate(&activation()?).await,
        Err(ServiceError::Rejected)
    ));
    let mut grant = Grant::new(active, b"ledger")?;
    grant.key = 7;
    grant.issuer = "new";
    service.denied(&grant).await?;
    let replacement = key(grant.issuer, grant.key);
    admin.register(active.instance, &replacement).await?;
    assert!(matches!(
        admin.register(active.instance, &replacement).await,
        Err(ServiceError::Rejected)
    ));
    assert!(matches!(
        admin.register(active.instance, &key("alias", 7)).await,
        Err(ServiceError::Rejected)
    ));
    let (alice, bob) = service.pair(&grant).await?;
    assert_eq!(admin.status().await?.active_sessions, 1);
    let mut forged = policy(2, Some(1), vec![])?;
    forged.signature = [0; 64];
    assert!(matches!(
        admin.apply(active.instance, &forged).await,
        Err(ServiceError::Rejected)
    ));
    assert_eq!(admin.status().await?.active_sessions, 1);
    assert!(matches!(
        admin
            .apply(active.instance, &policy(3, Some(2), vec![])?)
            .await,
        Err(ServiceError::Rejected)
    ));
    let blocked = admin.status().await?;
    assert!(!blocked.policy_current);
    assert_eq!(blocked.active_sessions, 0);
    assert!(timeout(DEADLINE, alice.read_datagram()).await?.is_err());
    drop((alice, bob));
    let restored = admin
        .apply(active.instance, &policy(3, None, vec![])?)
        .await?;
    assert!(restored.policy_current);
    assert_eq!(restored.active_sessions, 0);
    service.stop().await?;
    let restarted = Service::start().await?;
    let fresh = restarted.admin.activate(&activation()?).await?;
    assert_ne!(fresh.instance, active.instance);
    restarted
        .admin
        .register(fresh.instance, &replacement)
        .await?;
    restarted.denied(&grant).await?;
    assert!(matches!(
        restarted
            .admin
            .apply(active.instance, &policy(2, Some(1), vec![])?)
            .await,
        Err(ServiceError::Rejected)
    ));
    assert_eq!(restarted.admin.status().await?, fresh);
    restarted.stop().await
}

#[tokio::test]
async fn relayed_datagrams_leave_room_for_the_relay_header() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let grant = Grant::new(active, b"datagrams")?;
    let (alice, bob) = service.pair(&grant).await?;
    let limit = alice.max_datagram_size().ok_or("datagrams unavailable")?;
    assert!(limit <= 1152);
    assert!(matches!(
        alice.send_datagram(vec![1; limit.saturating_add(1)].into()),
        Err(NativeError::Path(PathError::DatagramTooLarge { .. }))
    ));
    alice.send_datagram(vec![3; limit].into())?;
    assert_eq!(
        timeout(DEADLINE, bob.read_datagram()).await??.as_ref(),
        vec![3; limit]
    );
    bob.send_datagram(b"reply".as_slice().into())?;
    assert_eq!(
        timeout(DEADLINE, alice.read_datagram()).await??.as_ref(),
        b"reply"
    );
    drop((alice, bob));
    service.stop().await
}

#[tokio::test]
async fn relay_stream_publishes_verified_tail_and_revocation_interrupts_data() -> Test {
    let service = Service::start().await?;
    let active = service.admin.activate(&activation()?).await?;
    let data = (0_u8..=250).cycle().take(65_609).collect::<Vec<_>>();
    let mut grant = Grant::new(active, &data)?;
    grant.scope = AppScope::P2SP;
    let (alice, bob) = service.pair(&grant).await?;
    service.denied(&grant).await?;
    let dir = std::env::temp_dir().join(format!(
        "fluxlink-rv-{}-{}",
        std::process::id(),
        service.addr.port()
    ));
    fs::create_dir(&dir)?;
    let source = dir.join("source");
    fs::write(&source, &data)?;
    let dest = dir.join("published");
    let seed = Arc::new(FileSeed::open(
        File::open(&source)?,
        grant.binding.content_id,
    )?);
    let host = grant.host();
    let snapshot = DownloadSnapshot {
        epoch: 1,
        binding: grant.binding,
        origin_revision: [8; 32],
    };
    let mut task = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &host,
        dir.join("stage"),
        &dest,
    )?;
    let (downloader, uploader) = (Exchange::new(&alice)?, Exchange::new(&bob)?);
    let lease = task.begin_range(0, 5)?;
    let start = Instant::now();
    let (response, request) = timeout(DEADLINE, async {
        tokio::join!(downloader.fetch(lease), uploader.serve(Arc::clone(&seed)))
    })
    .await?;
    let elapsed = start.elapsed();
    assert_eq!(request?.content_id, grant.binding.content_id);
    response?.commit(&mut task)?;
    assert!(!dest.try_exists()?);
    task.publish()?;
    drop(task);
    assert_eq!(fs::read(&dest)?, data);
    let forwarded = service.stats.forwarded_packets();
    assert!(forwarded >= 55);
    println!(
        "relay range: {} verified payload bytes, exchange {elapsed:?}, {forwarded} total forwarded packets",
        data.len()
    );
    let denied = policy(
        2,
        Some(1),
        vec![RevocationEntry {
            target: PolicyTarget::Mapping(grant.binding.mapping_id),
            action: PolicyAction::Revoke,
            reason: "withdrawn".into(),
        }],
    )?;
    let status = service.admin.apply(active.instance, &denied).await?;
    assert_eq!(status.active_sessions, 0);
    let ended = timeout(DEADLINE, uploader.serve(seed)).await?;
    assert!(matches!(ended, Err(StreamError::Native(_))), "{ended:?}");
    let total = grant.binding.content_id.total_bytes;
    assert_eq!(downloader.finish(None).verified_bytes, total);
    assert_eq!(uploader.finish(None).sent_bytes, total);
    assert!(
        service
            .records
            .lock()
            .map_err(|_| "audit lock")?
            .iter()
            .any(
                |&(outcome, bytes)| outcome == RelayAuditOutcome::RejectedRevoked
                    && bytes >= data.len() as u64
            )
    );
    service.denied(&grant).await?;
    fs::remove_file(dest)?;
    fs::remove_file(source)?;
    fs::remove_dir(dir)?;
    service.stop().await
}

#[tokio::test]
async fn charged_quota_survives_disconnect_and_blocks_another_ticket_at_capacity() -> Test {
    let service = Service::start().await?;
    let status = service.admin.activate(&activation()?).await?;
    let mut grant = Grant::new(status, b"quota")?;
    grant.quota = 32_768;
    let (alice, bob) = service.pair(&grant).await?;
    let mut stream = alice.open_bi().await?;
    let payload = vec![4; 64 * 1024];
    let send = async {
        stream.write_all(&payload).await?;
        stream.finish()
    };
    let receive = async { bob.accept_bi().await?.read_to_end(payload.len()).await };
    let (_, received) = timeout(DEADLINE, async { tokio::join!(send, receive) }).await?;
    assert!(received.is_err());
    let billed = service
        .records
        .lock()
        .map_err(|_| "audit lock")?
        .iter()
        .find_map(|&(outcome, bytes)| {
            (outcome == RelayAuditOutcome::QuotaExhausted).then_some(bytes)
        })
        .ok_or("missing quota audit")?;
    assert!(billed > 0 && billed <= grant.quota);
    assert_eq!(service.admin.status().await?.active_sessions, 0);
    grant.id = 2;
    service.denied(&grant).await?;
    service.stop().await
}
