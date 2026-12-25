//! Attacks on direct admission, punching and rendezvous: probing tickets through refusals,
//! replaying them elsewhere, and exhausting budgets and slots.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeEndpoint, NativeError, SessionGuards};
use fluxlink_path::rendezvous::{REGISTER, RendezvousError, RendezvousServer, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PeerConnConfig, PolicyDecision, PolicyGuard,
    QuarantineConfig, SessionAuthorizer, SessionEvents, build_endpoint_config,
    build_transport_config, rpk_sni_for_peer,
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
use tokio::sync::Notify;
use tokio::task::JoinSet;
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const LIMIT: Duration = Duration::from_secs(5);
const ALICE: u8 = 1;
const BOB: u8 = 2;
const CAROL: u8 = 3;
const MALLORY: u8 = 4;
const OBSERVER: u8 = 5;
const ISSUER: u8 = 6;
const FOREIGN: u8 = 7;
const EPOCH: u64 = 7;

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(signer(seed).verifying_key().to_bytes())
}

/// The events that an attacker could try to provoke.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Seen {
    Attempted,
    Denied,
    Other,
}

/// A host that trusts one issuer and can withdraw the content of every ticket.
#[derive(Default)]
struct Host {
    revoked: AtomicBool,
    /// Fires for every genuine ticket that the host is asked about.
    presented: Notify,
    log: Mutex<Vec<(Option<TicketId>, Seen)>>,
}

impl Host {
    fn guards(self: &Arc<Self>) -> SessionGuards {
        let policy = Arc::clone(self);
        let authorizer = Arc::clone(self);
        let sink = Arc::clone(self);
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy,
            authorizer,
            min_policy_epoch: EPOCH,
            events: Some(Arc::new(SessionEvents::new(sink))),
        }
    }

    fn count(&self, kind: Seen) -> Test<usize> {
        let log = self.log.lock().map_err(|_| "event log")?;
        Ok(log.iter().filter(|(_, seen)| *seen == kind).count())
    }

    /// The tickets of all events other than the host's own punch attempts and sessions.
    fn denied(&self) -> Test<Vec<Option<TicketId>>> {
        let log = self.log.lock().map_err(|_| "event log")?;
        Ok(log
            .iter()
            .filter(|(_, seen)| *seen == Seen::Denied)
            .map(|(id, _)| *id)
            .collect())
    }
}

impl SessionAuthorizer for Host {
    fn authorize(&self, ticket: &SignedTicket, _: PeerId) -> AuthDecision {
        if ticket.verify(&signer(ISSUER).verifying_key()).is_ok() {
            self.presented.notify_one();
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                // A careless host names the revocation. It must not reach the peer.
                code: AppErrorCode::ContentRevoked,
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
        if self.revoked.load(Ordering::Acquire) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: "revoked".into(),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

impl ObservabilitySink for Host {
    fn emit(&self, event: &ObservabilityEvent) {
        if let Ok(mut log) = self.log.lock() {
            let seen = match event.kind {
                ObservabilityEventKind::PunchAttempted { .. } => Seen::Attempted,
                ObservabilityEventKind::PolicyRejected { .. } => Seen::Denied,
                _ => Seen::Other,
            };
            log.push((event.ticket_id, seen));
        }
    }

    fn emit_receipt(&self, _: &TransferReceipt) {}
}

fn ticket_id(id: u16) -> TicketId {
    TicketId(u128::from(id).to_be_bytes())
}

fn payload(initiator: u8, responder: u8, id: u16, budget: u16) -> Test<TicketPayload> {
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: ticket_id(id),
        audit_trace_id: AuditTraceId([8; 16]),
        app_id: 1,
        policy_epoch: EPOCH,
        flags: TicketFlags::empty(),
        initiator_pk: peer(initiator),
        responder_pk: peer(responder),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        relay_quota_bytes: 0,
        punch_budget: budget,
        issued_at: now.saturating_sub(1),
        expires_at: now.saturating_add(120),
        app_scope: AppScope::P2SP,
        app_claims: Vec::new(),
        binding: Some(ContentBinding {
            content_id: ContentId {
                blake3_root_hash: [9; 32],
                total_bytes: 1024,
            },
            mapping_id: [10; 16],
        }),
    })
}

fn sign(payload: TicketPayload, issuer: u8) -> SignedTicket {
    SignedTicket::sign("issuer".into(), payload, &signer(issuer))
}

fn ticket(initiator: u8, responder: u8, id: u16, budget: u16) -> Test<SignedTicket> {
    Ok(sign(payload(initiator, responder, id, budget)?, ISSUER))
}

fn copy(ticket: &SignedTicket) -> Test<SignedTicket> {
    Ok(SignedTicket::decode(&ticket.encode())?)
}

fn socket() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn endpoint(seed: u8, host: &Arc<Host>) -> Test<NativeEndpoint> {
    Ok(NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([seed; 32])?,
        host.guards(),
        PeerConnConfig::default(),
    )?)
}

fn candidate(addr: SocketAddr) -> Candidate {
    Candidate {
        kind: CandidateKind::Host,
        addr,
        local_source_v6: None,
        priority: 1,
        verified_reachable: false,
    }
}

fn raw_endpoint() -> Test<noq::Endpoint> {
    Ok(noq::Endpoint::new(
        build_endpoint_config(),
        None,
        socket()?,
        Arc::new(noq::TokioRuntime),
    )?)
}

/// A handshake by `identity` outside the library's own client, which checks tickets first.
fn raw_dial(
    raw: &noq::Endpoint,
    identity: u8,
    target: SocketAddr,
    server: u8,
) -> Test<noq::Connecting> {
    let transport = build_transport_config(true, ConnectionPath::Direct)?;
    raw_dial_with(raw, identity, target, server, transport)
}

fn raw_dial_with(
    raw: &noq::Endpoint,
    identity: u8,
    target: SocketAddr,
    server: u8,
    transport: noq::TransportConfig,
) -> Test<noq::Connecting> {
    Ok(raw.connect_with(
        Identity::from_seed([identity; 32])?.client_config(peer(server), transport)?,
        target,
        &rpk_sni_for_peer(peer(server))?.to_str(),
    )?)
}

/// Everything a refused client can read: the close code and its reason.
type Refusal = (u64, Vec<u8>);

fn refusal(code: AppErrorCode, reason: &[u8]) -> Refusal {
    (code.as_u32().into(), reason.to_vec())
}

async fn present(identity: u8, target: SocketAddr, server: u8, wire: &[u8]) -> Test<Refusal> {
    let raw = raw_endpoint()?;
    let connection = raw_dial(&raw, identity, target, server)?.await?;
    let (mut send, _recv) = connection.open_bi().await?;
    // The server may refuse before it has read everything. Only the close matters.
    let _sent = send.write_all(wire).await;
    let _finished = send.finish();
    match timeout(LIMIT, connection.closed()).await? {
        noq::ConnectionError::ApplicationClosed(close) => {
            Ok((close.error_code.into_inner(), close.reason.to_vec()))
        }
        other => Err(other.into()),
    }
}

const EXPIRED: u16 = 50;
const OLD_EPOCH: u16 = 51;

/// Tickets that Mallory can obtain or make without a current grant. Several name `genuine`.
fn attacks(genuine: &SignedTicket) -> Test<Vec<(&'static str, Vec<u8>)>> {
    let mut rewritten = copy(genuine)?;
    rewritten.payload.initiator_pk = peer(MALLORY);
    let mut expired = payload(MALLORY, BOB, EXPIRED, 1)?;
    expired.issued_at = expired.issued_at.saturating_sub(200);
    expired.expires_at = expired.issued_at.saturating_add(100);
    let mut old = payload(MALLORY, BOB, OLD_EPOCH, 1)?;
    old.policy_epoch = EPOCH.saturating_sub(1);
    let forged = sign(payload(MALLORY, BOB, 1, 1)?, FOREIGN);
    Ok(vec![
        ("garbage", b"not a ticket".to_vec()),
        ("rewritten", rewritten.encode().to_vec()),
        ("forged", forged.encode().to_vec()),
        ("stolen", genuine.encode().to_vec()),
        ("expired", sign(expired, ISSUER).encode().to_vec()),
        ("old epoch", sign(old, ISSUER).encode().to_vec()),
    ])
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Idle,
    InUse,
    Racing,
    Revoked,
}

/// No refusal by a responder depends on whether the ticket is in use, awaited or revoked.
#[tokio::test]
async fn responder_refusals_hide_the_state_of_a_ticket() -> Test {
    for state in [State::Idle, State::InUse, State::Racing, State::Revoked] {
        let host = Arc::new(Host::default());
        let a = endpoint(ALICE, &Arc::default())?;
        let b = endpoint(BOB, &host)?;
        let target = b.local_addr()?;
        let silent = socket()?;
        let awaited = [candidate(silent.local_addr()?)];
        let genuine = ticket(ALICE, BOB, 1, 1)?;
        let sessions = if state == State::InUse {
            let dial = a.connect(target, peer(BOB), copy(&genuine)?);
            Some(timeout(LIMIT, async { tokio::try_join!(dial, b.accept()) }).await??)
        } else {
            None
        };
        host.revoked
            .store(state == State::Revoked, Ordering::Release);
        let racing = async {
            if state == State::Racing {
                b.punch(peer(ALICE), copy(&genuine)?, &awaited).await?;
            } else {
                std::future::pending::<()>().await;
            }
            Test::Ok(())
        };
        let serving = async { while b.accept().await.is_err() {} };
        let probing = async {
            let mut wires = attacks(&genuine)?;
            let elsewhere = ticket(MALLORY, CAROL, 52, 1)?;
            wires.push(("another responder", elsewhere.encode().to_vec()));
            // The authorizer would allow this one.
            let mut unassigned = payload(MALLORY, BOB, 53, 1)?;
            unassigned.app_scope = AppScope::new(6)?;
            wires.push((
                "unassigned scope",
                sign(unassigned, ISSUER).encode().to_vec(),
            ));
            for (name, wire) in wires {
                assert_eq!(
                    present(MALLORY, target, BOB, &wire).await?,
                    refusal(AppErrorCode::PolicyDenied, b"authorization denied"),
                    "{name}, {state:?}"
                );
            }
            // Only tickets that the authorizer has accepted for this very client leave a trace.
            assert_eq!(
                host.denied()?,
                [Some(ticket_id(EXPIRED)), Some(ticket_id(OLD_EPOCH))]
            );
            if state == State::Revoked {
                // The holder does learn the difference, so the states above do differ.
                assert_eq!(
                    present(ALICE, target, BOB, &genuine.encode()).await?,
                    refusal(AppErrorCode::ContentRevoked, b"authorization denied")
                );
            }
            Test::Ok(())
        };
        tokio::select! {
            result = racing => return Err(format!("race ended early: {result:?}").into()),
            () = serving => return Err(format!("{state:?}: admitted an attacker").into()),
            result = probing => result?,
        }
        if let Some((dialed, accepted)) = sessions {
            assert_eq!(dialed.ticket()?, accepted.ticket()?);
        }
    }
    Ok(())
}

async fn observed(
    host: &Arc<Host>,
    capacity: usize,
    exercise: impl AsyncFnOnce(SocketAddr) -> Test,
) -> Test {
    let identity = Identity::from_seed([OBSERVER; 32])?;
    let server = RendezvousServer::bind(socket()?, &identity, host.guards(), capacity, LIMIT)?;
    let target = server.local_addr()?;
    tokio::select! {
        result = server.serve() => {
            result?;
            Err("observer ended early".into())
        }
        result = exercise(target) => result,
    }
}

/// Nor does a refusal by the observer, and the probes leave the waiting peer in place.
#[tokio::test]
async fn observer_refusals_hide_the_state_of_a_ticket() -> Test {
    for state in [State::Idle, State::Racing, State::Revoked] {
        let host = Arc::new(Host::default());
        host.revoked
            .store(state == State::Revoked, Ordering::Release);
        Box::pin(observed(&host, 8, async |target| {
            let quiet = Arc::default();
            let a = endpoint(ALICE, &quiet)?;
            let b = endpoint(BOB, &quiet)?;
            let genuine = ticket(ALICE, BOB, 1, 1)?;
            let probing = async {
                let mut wires = attacks(&genuine)?;
                let mut relayed = payload(MALLORY, BOB, 52, 1)?;
                relayed.relay_target = RelayTarget::Rv { rv_id: "rv".into() };
                relayed.relay_instance = [1; 16];
                wires.push(("relay ticket", sign(relayed, ISSUER).encode().to_vec()));
                for (name, mut wire) in wires {
                    wire.insert(0, REGISTER);
                    assert_eq!(
                        present(MALLORY, target, OBSERVER, &wire).await?,
                        refusal(AppErrorCode::PolicyDenied, b"refused"),
                        "{name}, {state:?}"
                    );
                }
                assert_eq!(
                    host.denied()?,
                    [Some(ticket_id(EXPIRED)), Some(ticket_id(OLD_EPOCH))]
                );
                Test::Ok(())
            };
            let register = |local| rendezvous(local, target, peer(OBSERVER), &genuine, LIMIT);
            if state != State::Racing {
                probing.await?;
                if state == State::Revoked {
                    let error = register(&a).await.err().ok_or("revoked ticket accepted")?;
                    assert_eq!(error.denied_code(), Some(AppErrorCode::ContentRevoked));
                }
                return Ok(());
            }
            let mut waiting = Box::pin(register(&a));
            tokio::select! {
                result = &mut waiting => return Err(format!("wait ended: {result:?}").into()),
                result = probing => result?,
            }
            let (to_b, to_a) = tokio::try_join!(waiting, register(&b))?;
            assert_eq!(to_b.addr, b.local_addr()?);
            assert_eq!(to_a.addr, a.local_addr()?);
            Ok(())
        }))
        .await?;
    }
    Ok(())
}

/// Parallel and cancelled calls together reach no more addresses than one ticket pays for.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn parallel_and_cancelled_punches_share_one_signed_budget() -> Test {
    const BUDGET: u16 = 3;
    for (local, remote) in [(ALICE, BOB), (BOB, ALICE)] {
        let host = Arc::new(Host::default());
        let punching = Arc::new(endpoint(local, &host)?);
        let signed = ticket(ALICE, BOB, 1, BUDGET)?;
        let mut silent = Vec::new();
        let mut calls = JoinSet::new();
        // Every call names two addresses of its own.
        for _ in 0..8 {
            let pair = [socket()?, socket()?];
            let mut targets = Vec::new();
            for target in pair {
                target.set_nonblocking(true)?;
                targets.push(candidate(target.local_addr()?));
                silent.push(target);
            }
            let punching = Arc::clone(&punching);
            let signed = copy(&signed)?;
            calls.spawn(async move {
                let punch = punching.punch(peer(remote), signed, &targets);
                match timeout(Duration::from_millis(500), punch).await {
                    Err(_) => Some(true),
                    Ok(Err(NativeError::PunchBudget)) => Some(false),
                    Ok(_) => None,
                }
            });
        }
        let (mut paid, mut refused) = (0, 0);
        while let Some(call) = calls.join_next().await {
            if call?.ok_or("unexpected punch result")? {
                paid += 1;
            } else {
                refused += 1;
            }
        }
        assert_eq!((paid, refused), (2, 6), "peer {local}");
        let extra = socket()?;
        extra.set_nonblocking(true)?;
        let again = [candidate(extra.local_addr()?)];
        assert!(matches!(
            punching.punch(peer(remote), signed, &again).await,
            Err(NativeError::PunchBudget)
        ));
        silent.push(extra);
        let mut reached = 0;
        for target in &silent {
            match target.recv_from(&mut [0; 2048]) {
                Ok((_, from)) => {
                    assert_eq!(from, punching.local_addr()?);
                    reached += 1;
                }
                Err(error) => assert_eq!(error.kind(), ErrorKind::WouldBlock),
            }
        }
        assert_eq!(reached, BUDGET, "peer {local}");
        assert_eq!(host.count(Seen::Attempted)?, usize::from(BUDGET));
    }
    Ok(())
}

async fn punched(b: &NativeEndpoint, dialer: u8, id: u16) -> Test {
    let a = endpoint(dialer, &Arc::default())?;
    let signed = ticket(dialer, BOB, id, 1)?;
    let to_a = [candidate(a.local_addr()?)];
    let to_b = [candidate(b.local_addr()?)];
    let (outgoing, accepted) = tokio::try_join!(
        a.punch(peer(BOB), copy(&signed)?, &to_b),
        b.punch(peer(dialer), signed, &to_a)
    )?;
    assert_eq!(outgoing.ticket()?, accepted.ticket()?);
    Ok(())
}

/// Handshakes outlive the race they were charged to. Restarting races must not add them up.
#[tokio::test]
async fn stalled_handshakes_of_cancelled_races_leave_room_for_another_peer() -> Test {
    let b = endpoint(BOB, &Arc::default())?;
    let target = b.local_addr()?;
    let hoarders = (0..4).map(|_| raw_endpoint()).collect::<Test<Vec<_>>>()?;
    let addresses = hoarders
        .iter()
        .map(|raw| Ok(candidate(raw.local_addr()?)))
        .collect::<Test<Vec<_>>>()?;
    let mut stalled = JoinSet::new();
    // 96 authenticated attempts without a ticket, for 64 slots.
    for id in 0..4 {
        for raw in hoarders.iter().flat_map(|raw| std::iter::repeat_n(raw, 6)) {
            let connecting = raw_dial(raw, MALLORY, target, BOB)?;
            stalled.spawn(async move {
                Ok::<_, noq::ConnectionError>(connecting.await?.closed().await)
            });
        }
        let race = b.punch(peer(MALLORY), ticket(MALLORY, BOB, id, 4)?, &addresses);
        assert!(timeout(Duration::from_millis(100), race).await.is_err());
    }
    // An ignored Initial is repeated after about 1 s, so this one found a slot at once.
    timeout(Duration::from_millis(800), punched(&b, ALICE, 10)).await??;
    // The stalled attempts end with their ticket deadline. Then even their peer gets in.
    timeout(LIMIT, punched(&b, MALLORY, 11)).await??;
    drop(stalled);
    Ok(())
}

/// One peer's tickets fill only its own share of the observer, and leaving returns it.
#[tokio::test]
async fn abandoned_registrations_return_their_share_of_the_observer() -> Test {
    let host = Arc::new(Host::default());
    // Eight registrations in all, two of them for one peer.
    Box::pin(observed(&host, 8, async |target| {
        let quiet = Arc::default();
        let mallory = Arc::new(endpoint(MALLORY, &quiet)?);
        let carol = endpoint(CAROL, &quiet)?;
        let a = endpoint(ALICE, &quiet)?;
        let b = endpoint(BOB, &quiet)?;
        for round in 0..4_u16 {
            let first = round.saturating_mul(10);
            let mut parked = JoinSet::new();
            for id in first..first.saturating_add(3) {
                let grant = ticket(MALLORY, CAROL, id, 1)?;
                let mallory = Arc::clone(&mallory);
                parked.spawn(async move {
                    rendezvous(&mallory, target, peer(OBSERVER), &grant, LIMIT).await
                });
            }
            // The third is refused only while the other two wait.
            let refused = timeout(LIMIT, parked.join_next())
                .await?
                .ok_or("no call")??;
            assert!(
                matches!(
                    refused,
                    Err(RendezvousError::Native(NativeError::ListenerBusy))
                ),
                "{refused:?}"
            );
            let honest = ticket(ALICE, BOB, first.saturating_add(5), 1)?;
            tokio::try_join!(
                rendezvous(&a, target, peer(OBSERVER), &honest, LIMIT),
                rendezvous(&b, target, peer(OBSERVER), &honest, LIMIT)
            )?;
            parked.shutdown().await;
            let next = ticket(MALLORY, CAROL, first.saturating_add(6), 1)?;
            timeout(LIMIT, async {
                loop {
                    match tokio::try_join!(
                        rendezvous(&mallory, target, peer(OBSERVER), &next, LIMIT),
                        rendezvous(&carol, target, peer(OBSERVER), &next, LIMIT)
                    ) {
                        // The observer may not have seen the closed connections yet.
                        Err(RendezvousError::Native(NativeError::ListenerBusy)) => {}
                        result => return result.map(|_| ()),
                    }
                }
            })
            .await??;
        }
        Ok(())
    }))
    .await
}

/// A peer may list any address as its own candidate. The peer that really lives there can
/// still connect.
#[tokio::test]
async fn a_race_does_not_capture_another_peer_at_a_listed_address() -> Test {
    let a = endpoint(ALICE, &Arc::default())?;
    let b = endpoint(BOB, &Arc::default())?;
    let listed = [candidate(a.local_addr()?)];
    let target = b.local_addr()?;
    let claim = ticket(MALLORY, BOB, 1, 1)?;
    let grant = ticket(ALICE, BOB, 2, 0)?;
    let honest = async { tokio::try_join!(b.accept(), a.connect(target, peer(BOB), grant)) };
    let race = Box::pin(async {
        tokio::select! {
            biased;
            raced = b.punch(peer(MALLORY), claim, &listed) => {
                Err(format!("the race ended: {raced:?}").into())
            }
            sessions = honest => Test::Ok(sessions?),
        }
    });
    let (accepted, dialed) = timeout(LIMIT, race).await??;
    assert_eq!(accepted.ticket()?.payload.ticket_id, ticket_id(2));
    assert_eq!(accepted.ticket()?, dialed.ticket()?);
    Ok(())
}

/// Without an `accept` call, a connection handed back by a race still ends at its deadline.
#[tokio::test]
async fn an_unclaimed_connection_from_a_listed_address_is_closed_in_time() -> Test {
    let b = endpoint(BOB, &Arc::default())?;
    let raw = raw_endpoint()?;
    let listed = [candidate(raw.local_addr()?)];
    let target = b.local_addr()?;
    let race = b.punch(peer(MALLORY), ticket(MALLORY, BOB, 1, 1)?, &listed);
    let unclaimed = async {
        let connection = raw_dial(&raw, ALICE, target, BOB)?.await?;
        let (mut send, _recv) = connection.open_bi().await?;
        send.write_all(&ticket(ALICE, BOB, 2, 0)?.encode()).await?;
        send.finish()?;
        // Less than the idle timeout and the race, which would end it as well.
        let end = timeout(LIMIT, connection.closed()).await?;
        assert!(
            matches!(end, noq::ConnectionError::ApplicationClosed(_)),
            "{end:?}"
        );
        Test::Ok(())
    };
    tokio::select! {
        raced = Box::pin(race) => Err(format!("the race ended: {raced:?}").into()),
        result = Box::pin(unclaimed) => result,
    }
}

/// Cancelled punches stay charged, but only to the peer that asked for them.
#[tokio::test]
async fn tickets_of_one_peer_leave_room_in_the_punch_ledger() -> Test {
    let b = endpoint(BOB, &Arc::default())?;
    let silent = socket()?;
    let to = [candidate(silent.local_addr()?)];
    let mut refused = false;
    for id in 0..1024 {
        let grant = ticket(MALLORY, BOB, id, 1)?;
        match timeout(Duration::ZERO, b.punch(peer(MALLORY), grant, &to)).await {
            Err(_) => assert!(!refused, "{id}"),
            Ok(Err(NativeError::PunchLedgerFull)) => refused = true,
            Ok(other) => return Err(format!("{id}: {other:?}").into()),
        }
    }
    // Nobody answers the honest race, so it is still running when the time is up.
    let honest = b.punch(peer(ALICE), ticket(ALICE, BOB, 2000, 1)?, &to);
    let raced = timeout(Duration::from_millis(100), honest).await;
    assert!(raced.is_err(), "{raced:?}");
    assert!(refused);
    Ok(())
}

/// Paired clients that never take their reply leave room for others.
#[tokio::test]
async fn unread_replies_leave_room_at_the_observer() -> Test {
    let host = Arc::new(Host::default());
    let server = RendezvousServer::bind(
        socket()?,
        &Identity::from_seed([OBSERVER; 32])?,
        host.guards(),
        8,
        LIMIT,
    )?;
    let target = server.local_addr()?;
    let exercise = async {
        let mut wire = vec![REGISTER];
        wire.extend_from_slice(&ticket(MALLORY, CAROL, 1, 1)?.encode());
        let (one, two) = (raw_endpoint()?, raw_endpoint()?);
        let mut held = Vec::new();
        for _ in 0..8 {
            for (raw, identity) in [(&one, MALLORY), (&two, CAROL)] {
                let mut transport = build_transport_config(true, ConnectionPath::Direct)?;
                transport
                    .receive_window(0_u32.into())
                    .stream_receive_window(0_u32.into());
                let connection = raw_dial_with(raw, identity, target, OBSERVER, transport)?.await?;
                let (mut send, recv) = connection.open_bi().await?;
                send.write_all(&wire).await?;
                send.finish()?;
                timeout(LIMIT, host.presented.notified()).await?;
                held.push((connection, send, recv));
            }
        }
        let a = endpoint(ALICE, &Arc::default())?;
        let b = endpoint(BOB, &Arc::default())?;
        let honest = ticket(ALICE, BOB, 2, 1)?;
        tokio::try_join!(
            rendezvous(&a, target, peer(OBSERVER), &honest, LIMIT),
            rendezvous(&b, target, peer(OBSERVER), &honest, LIMIT)
        )?;
        Test::Ok(())
    };
    tokio::select! {
        ended = server.serve() => { ended?; Err("the observer ended".into()) }
        result = exercise => result,
    }
}

/// Clients that authenticate and then stall lose every accept call they hold.
#[tokio::test]
async fn ticketless_clients_return_every_accept_call() -> Test {
    let b = NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([BOB; 32])?,
        Arc::<Host>::default().guards(),
        PeerConnConfig {
            quarantine: QuarantineConfig {
                auth_timeout_ms: 500,
                ..QuarantineConfig::default()
            },
            ..PeerConnConfig::default()
        },
    )?;
    let target = b.local_addr()?;
    let serve = async || loop {
        if let Ok(session) = b.accept().await {
            return session;
        }
    };
    let serving = async {
        tokio::select! {
            session = serve() => session,
            session = serve() => session,
            session = serve() => session,
        }
    };
    let attacking = async {
        let raw = raw_endpoint()?;
        let mut stalled = Vec::new();
        for _ in 0..3 {
            stalled.push(raw_dial(&raw, MALLORY, target, BOB)?.await?);
        }
        // The first session ends all accept calls, so collect the refusals before it.
        for connection in stalled {
            let noq::ConnectionError::ApplicationClosed(close) = connection.closed().await else {
                return Err("the responder gave no code".into());
            };
            assert_eq!(close.error_code, AppErrorCode::PolicyDenied.as_u32().into());
        }
        let a = endpoint(ALICE, &Arc::default())?;
        let session = a
            .connect(target, peer(BOB), ticket(ALICE, BOB, 1, 0)?)
            .await?;
        Test::Ok(session)
    };
    let both = Box::pin(async { tokio::join!(serving, attacking) });
    let (accepted, dialed) = timeout(LIMIT, both).await?;
    assert_eq!(accepted.ticket()?, dialed?.ticket()?);
    Ok(())
}
