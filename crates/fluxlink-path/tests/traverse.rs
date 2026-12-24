//! NAT traversal over many sockets and predicted ports. On loopback every socket has its own
//! port, just as each has its own external port behind a NAT with moving ports.

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{
    MAX_TRAVERSAL_TARGETS, NativeEndpoint, NativeError, NativeSession, SessionGuards,
};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ExternalPorts, Pairing, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, Traversal, TraversalPlan,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::nat::{MappingBehavior, NatFinding, PortAllocation};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_proto::wire::{ProbeKind, ProbePacket};
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const A: u8 = 1;
const B: u8 = 2;
const LIMIT: Duration = Duration::from_secs(8);

#[derive(Default)]
struct Policy {
    revoked: AtomicBool,
}

impl NetworkPolicy for Policy {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        true
    }

    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        true
    }
}

impl PolicyGuard for Policy {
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

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[3; 32])
}

impl SessionAuthorizer for Policy {
    fn authorize(&self, ticket: &SignedTicket, remote: PeerId) -> AuthDecision {
        if ticket.verify(&issuer().verifying_key()).is_ok() && [peer(A), peer(B)].contains(&remote)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "untrusted".into(),
            }
        }
    }
}

fn peer(seed: u8) -> PeerId {
    PeerId(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

/// `A` is the initiator.
fn ticket(id: u8, budget: u16) -> TestResult<SignedTicket> {
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(SignedTicket::sign(
        "loopback".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([id; 16]),
            audit_trace_id: AuditTraceId([4; 16]),
            app_id: 1,
            policy_epoch: 7,
            flags: TicketFlags::empty(),
            initiator_pk: peer(A),
            responder_pk: peer(B),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: budget,
            issued_at: now,
            expires_at: now.saturating_add(120),
            app_scope: AppScope::DEVICE_LINK,
            app_claims: Vec::new(),
            binding: Some(ContentBinding {
                content_id: ContentId {
                    blake3_root_hash: [6; 32],
                    total_bytes: 42,
                },
                mapping_id: [7; 16],
            }),
        },
        &issuer(),
    ))
}

fn endpoint(seed: u8, policy: &Arc<Policy>) -> TestResult<NativeEndpoint> {
    let guards = SessionGuards {
        network: Arc::<Policy>::clone(policy),
        policy: Arc::<Policy>::clone(policy),
        authorizer: Arc::<Policy>::clone(policy),
        min_policy_epoch: 7,
        events: None,
    };
    Ok(NativeEndpoint::from_udp(
        bind()?,
        Identity::from_seed([seed; 32])?,
        guards,
        PeerConnConfig::default(),
    )?)
}

fn bind() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn pool(count: usize) -> TestResult<(Vec<UdpSocket>, Vec<SocketAddr>)> {
    let sockets = (0..count).map(|_| bind()).collect::<Result<Vec<_>, _>>()?;
    let addresses = sockets
        .iter()
        .map(UdpSocket::local_addr)
        .collect::<Result<_, _>>()?;
    Ok((sockets, addresses))
}

fn aim(sockets: Vec<UdpSocket>, targets: Vec<SocketAddr>) -> Traversal {
    Traversal {
        sockets,
        targets,
        pairing: Pairing::Grid,
        warmup_ttl: None,
    }
}

async fn both(
    id: u8,
    budget: u16,
    a: (&NativeEndpoint, Traversal),
    b: (&NativeEndpoint, Traversal),
) -> TestResult<(NativeSession, NativeSession)> {
    let (for_a, for_b) = (ticket(id, budget)?, ticket(id, budget)?);
    // Two tickets that are signed in different seconds would differ.
    let for_b = if for_a == for_b {
        for_b
    } else {
        SignedTicket::decode(&for_a.encode())?
    };
    Ok(Box::pin(timeout(LIMIT, async {
        tokio::try_join!(
            a.0.traverse(peer(B), for_a, a.1),
            b.0.traverse(peer(A), for_b, b.1)
        )
    }))
    .await??)
}

async fn exchange(a: &NativeSession, b: &NativeSession) -> TestResult {
    let sent = vec![5; 100_000];
    for (from, to) in [(a, b), (b, a)] {
        let mut stream = from.open_bi().await?;
        stream.write_all(&sent).await?;
        stream.finish()?;
        let mut received = timeout(LIMIT, to.accept_bi()).await??;
        assert_eq!(
            timeout(LIMIT, received.read_to_end(sent.len())).await??,
            sent
        );
    }
    Ok(())
}

#[tokio::test]
async fn one_predicted_port_is_enough_on_either_side() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (_silent, nowhere) = pool(4)?;
    for (id, moving) in [(1, B), (2, A)] {
        let (a, b) = (endpoint(A, &policy)?, endpoint(B, &policy)?);
        let (sockets, ports) = pool(8)?;
        let mut guesses = nowhere.clone();
        guesses.extend(ports.last());
        // The moving side sends only to addresses where nobody answers. So the path can come
        // only from the other side's one correct guess.
        let guessing = aim(Vec::new(), guesses);
        let hiding = aim(sockets, nowhere.clone());
        let (left, right) = if moving == B {
            both(id, 64, (&a, guessing), (&b, hiding)).await?
        } else {
            both(id, 64, (&a, hiding), (&b, guessing)).await?
        };
        assert_eq!(left.ticket()?, right.ticket()?);
        exchange(&left, &right).await?;
        // The sessions own their sockets.
        drop((a, b));
        exchange(&left, &right).await?;
    }
    Ok(())
}

#[tokio::test]
async fn two_moving_sides_meet_and_warm_up_does_no_harm() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (a, b) = (endpoint(A, &policy)?, endpoint(B, &policy)?);
    let (_silent, nowhere) = pool(6)?;
    let (from_a, ports_a) = pool(8)?;
    let (from_b, ports_b) = pool(8)?;
    let guesses = |ports: &[SocketAddr]| {
        let mut guesses = nowhere.clone();
        guesses.extend(ports.iter().skip(6));
        guesses
    };
    let warm = |mut traversal: Traversal| {
        traversal.warmup_ttl = Some(3);
        traversal
    };
    let left = warm(aim(from_a, guesses(&ports_b)));
    let right = warm(aim(from_b, guesses(&ports_a)));
    let (left, right) = both(3, 64, (&a, left), (&b, right)).await?;
    exchange(&left, &right).await
}

#[tokio::test]
async fn warmed_up_sockets_meet_a_single_one_that_knows_them() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (a, b) = (endpoint(A, &policy)?, endpoint(B, &policy)?);
    let (sockets, ports) = pool(8)?;
    let mut many = aim(sockets, vec![b.local_addr()?]);
    many.warmup_ttl = Some(3);
    let single = aim(Vec::new(), ports);
    let (left, right) = both(10, 64, (&a, many), (&b, single)).await?;
    exchange(&left, &right).await
}

/// Time between the first two packets of a search to an address where nobody answers.
async fn first_gap(id: u8, warmup_ttl: Option<u32>) -> TestResult<Duration> {
    let a = endpoint(A, &Arc::new(Policy::default()))?;
    let (sockets, _) = pool(1)?;
    let silent = bind()?;
    silent.set_nonblocking(true)?;
    let silent = tokio::net::UdpSocket::from_std(silent)?;
    let mut traversal = aim(sockets, vec![silent.local_addr()?]);
    traversal.warmup_ttl = warmup_ttl;
    let searching = a.traverse(peer(B), ticket(id, 8)?, traversal);
    let listening = async {
        let mut buf = [0; 64];
        silent.recv_from(&mut buf).await?;
        let first = Instant::now();
        silent.recv_from(&mut buf).await?;
        Ok::<_, Box<dyn std::error::Error>>(first.elapsed())
    };
    tokio::select! {
        ended = searching => Err(format!("ended without a peer: {ended:?}").into()),
        gap = timeout(LIMIT, listening) => gap?,
    }
}

#[tokio::test]
async fn normal_probes_leave_the_first_packets_to_the_peer_after_a_warm_up() -> TestResult {
    // Loopback ignores the hop limit, so the warm-up arrives here.
    let gap = first_gap(11, Some(3)).await?;
    assert!(gap >= Duration::from_millis(900), "{gap:?}");
    let gap = first_gap(12, None).await?;
    assert!(gap < Duration::from_millis(900), "{gap:?}");
    Ok(())
}

#[tokio::test]
async fn aligned_pairs_use_each_target_once() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (a, b) = (endpoint(A, &policy)?, endpoint(B, &policy)?);
    let (listening, nowhere) = pool(5)?;
    let (from_a, ports_a) = pool(2)?;
    let (from_b, ports_b) = pool(2)?;
    // Only the sixth target exists. The second socket has its turn there.
    let mut targets = nowhere.clone();
    targets.extend(ports_b.first());
    let mut left = aim(from_a, targets);
    left.pairing = Pairing::Aligned;
    let mut right = aim(from_b, nowhere.iter().take(1).copied().collect());
    right.pairing = Pairing::Aligned;
    let (left, right) = both(8, 6, (&a, left), (&b, right)).await?;
    exchange(&left, &right).await?;
    let mut buf = [0; 64];
    for (index, target) in listening.iter().enumerate().skip(1) {
        target.set_nonblocking(true)?;
        while let Ok((_, from)) = target.recv_from(&mut buf) {
            assert_eq!(Some(&from), ports_a.get(index % 2));
        }
    }
    Ok(())
}

#[tokio::test]
async fn only_the_peer_with_the_ticket_is_answered_and_only_as_the_other_role() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let (sockets, ports) = pool(1)?;
    let port = *ports.first().ok_or("no pool socket")?;
    let stranger = tokio::net::UdpSocket::from_std({
        let socket = bind()?;
        socket.set_nonblocking(true)?;
        socket
    })?;
    let (_silent, nowhere) = pool(1)?;
    let signed = ticket(4, 8)?;
    let key = ProbePacket::punch_key(&signed.signature);
    let tag = [4; 6];
    let traversing = b.traverse(peer(A), signed, aim(sockets, nowhere));
    let probing = async {
        let mut buf = [0; 64];
        let wrong_key = ProbePacket::new_authenticated(&[9; 32], ProbeKind::Request, 1, tag, 1);
        let wrong_tag = ProbePacket::new_authenticated(&key, ProbeKind::Request, 1, [5; 6], 2);
        // What the responder itself sends, reflected.
        let own_role = ProbePacket::new_authenticated(&key, ProbeKind::Request, 0, tag, 3);
        let unknown_flag = ProbePacket::new_authenticated(&key, ProbeKind::Request, 5, tag, 4);
        // Selecting is up to the initiator, and only a request selects.
        let response = ProbePacket::new_authenticated(&key, ProbeKind::Response, 3, tag, 5);
        for packet in [wrong_key, wrong_tag, own_role, unknown_flag, response] {
            stranger.send_to(&packet.encode(), port).await?;
        }
        stranger.send_to(&[0x0a; 21], port).await?;
        let genuine = ProbePacket::new_authenticated(&key, ProbeKind::Request, 1, tag, 6);
        stranger.send_to(&genuine.encode(), port).await?;
        let (len, from) = stranger.recv_from(&mut buf).await?;
        let answer = ProbePacket::decode(buf.get(..len).ok_or("length")?)?;
        assert_eq!(from, port);
        // The first answer is the one to the last packet.
        assert_eq!(answer.kind, ProbeKind::Response);
        assert_eq!((answer.flags, answer.seq_nonce), (0, 6));
        assert!(answer.verify_e2e_mac(&key));
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        ended = traversing => Err(format!("ended without a peer: {ended:?}").into()),
        probed = timeout(LIMIT, probing) => probed?,
    }
}

#[tokio::test]
async fn a_valid_probe_from_another_ip_address_is_not_answered() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let (sockets, ports) = pool(1)?;
    let port = *ports.first().ok_or("no pool socket")?;
    let stranger = bind()?;
    stranger.set_nonblocking(true)?;
    let stranger = tokio::net::UdpSocket::from_std(stranger)?;
    let signed = ticket(9, 8)?;
    let key = ProbePacket::punch_key(&signed.signature);
    // The peer is said to be at another address than the one that sends.
    let elsewhere = vec![SocketAddr::from(([127, 0, 0, 2], 9))];
    let traversing = b.traverse(peer(A), signed, aim(sockets, elsewhere));
    let probing = async {
        // A plain request, and one that would select this path.
        for (flags, nonce) in [(1, 1), (3, 2)] {
            let packet =
                ProbePacket::new_authenticated(&key, ProbeKind::Request, flags, [9; 6], nonce);
            stranger.send_to(&packet.encode(), port).await?;
        }
        let mut buf = [0; 64];
        let answer = timeout(Duration::from_millis(500), stranger.recv_from(&mut buf)).await;
        assert!(answer.is_err(), "{answer:?}");
        Ok::<_, Box<dyn std::error::Error>>(())
    };
    tokio::select! {
        ended = traversing => Err(format!("ended without a peer: {ended:?}").into()),
        probed = probing => probed,
    }
}

#[tokio::test]
async fn pairs_are_paid_from_the_signed_budget_and_revocation_ends_the_search() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let (targets, addresses) = pool(4)?;
    let (sockets, _) = pool(2)?;
    let searching = a.traverse(peer(B), ticket(5, 5)?, aim(sockets, addresses.clone()));
    let revoking = async {
        // Longer than two passes.
        tokio::time::sleep(Duration::from_millis(700)).await;
        policy.revoked.store(true, Ordering::Release);
    };
    let (ended, ()) = timeout(LIMIT, async { tokio::join!(searching, revoking) }).await?;
    assert!(matches!(
        ended,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    // Two sockets to each of the two likeliest targets, and one to the third.
    let mut sources = Vec::new();
    for target in &targets {
        target.set_nonblocking(true)?;
        let mut seen = Vec::new();
        let mut buf = [0; 64];
        while let Ok((len, from)) = target.recv_from(&mut buf) {
            assert_eq!(len, 20);
            if !seen.contains(&from) {
                seen.push(from);
            }
        }
        sources.push(seen.len());
    }
    assert_eq!(sources, [2, 2, 1, 0]);

    policy.revoked.store(false, Ordering::Release);
    assert!(matches!(
        a.traverse(peer(B), ticket(5, 5)?, aim(Vec::new(), addresses))
            .await,
        Err(NativeError::PunchBudget)
    ));
    assert!(matches!(
        a.traverse(peer(B), ticket(6, 5)?, aim(Vec::new(), Vec::new()))
            .await,
        Err(NativeError::NoCandidates)
    ));
    let too_many = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, 9)); MAX_TRAVERSAL_TARGETS + 1];
    assert!(matches!(
        a.traverse(peer(B), ticket(7, 5)?, aim(Vec::new(), too_many))
            .await,
        Err(NativeError::TooManyCandidates)
    ));
    Ok(())
}

fn ports(mapping: MappingBehavior, allocation: PortAllocation) -> ExternalPorts {
    ExternalPorts {
        observed: SocketAddr::from(([203, 0, 113, 7], 40_000)),
        other_addresses: Vec::new(),
        mapping: NatFinding::Observed(mapping),
        filtering: NatFinding::Unknown,
        allocation: NatFinding::Observed(allocation),
    }
}

fn numbers(plan: &TraversalPlan) -> Vec<u16> {
    plan.targets.iter().map(SocketAddr::port).collect()
}

#[test]
fn plans_follow_the_evidence_of_both_sides() -> TestResult {
    let stable = ports(MappingBehavior::Eim, PortAllocation::FullRandom);
    let kept = ports(MappingBehavior::Apdm, PortAllocation::Preserve);
    let mut unknown = ports(MappingBehavior::Apdm, PortAllocation::FullRandom);
    unknown.allocation = NatFinding::Conflicting;
    // Without evidence for moving ports there is nothing to predict.
    for known in [&stable, &kept, &unknown] {
        let plan = TraversalPlan::new(known, known, 4096)?;
        assert_eq!((plan.sockets, numbers(&plan)), (0, vec![40_000]));
    }

    let rising = ports(
        MappingBehavior::Apdm,
        PortAllocation::Sequential { delta: 2 },
    );
    let plan = TraversalPlan::new(&stable, &rising, 4)?;
    assert_eq!(plan.sockets, 0);
    assert_eq!(numbers(&plan), [40_000, 40_002, 40_004, 40_006]);
    // The prediction stops at the end of the port range.
    let mut falling = ports(
        MappingBehavior::Adm,
        PortAllocation::Sequential { delta: -3 },
    );
    falling.observed.set_port(7);
    let plan = TraversalPlan::new(&stable, &falling, 4096)?;
    assert_eq!(numbers(&plan), [7, 4, 1]);

    let block = ports(
        MappingBehavior::Apdm,
        PortAllocation::BlockRandom {
            blocks: vec![0..=9, 5..=19],
        },
    );
    let mut targets = numbers(&TraversalPlan::new(&stable, &block, 4096)?);
    assert_eq!(targets.first(), Some(&40_000));
    targets.sort_unstable();
    let expected: Vec<u16> = (1..=19).chain([40_000]).collect();
    assert_eq!(targets, expected);
    Ok(())
}

/// External ports that a counting NAT gives to consecutive pairs.
fn counted(count: usize, lead: u16, steps: &[u16]) -> Vec<u16> {
    let taken = steps.iter().cycle().scan(40_000 + lead, |port, step| {
        *port += step;
        Some(*port)
    });
    taken.take(count).collect()
}

#[test]
fn two_counting_nats_usually_meet() -> TestResult {
    let rising = ports(
        MappingBehavior::Apdm,
        PortAllocation::Sequential { delta: 1 },
    );
    // Ports that other traffic took before the start, and between the pairs.
    for (lead, steps) in [
        ((0, 0), [1, 1, 1]),
        ((3, 20), [1, 1, 1]),
        ((5, 5), [1, 2, 1]),
        ((0, 9), [2, 1, 1]),
    ] {
        let mut met = 0;
        for _ in 0..200 {
            let plan = TraversalPlan::new(&rising, &rising, 4096)?;
            assert_eq!((plan.sockets, plan.pairing), (8, Pairing::Aligned));
            let (to_b, to_a) = (
                numbers(&plan),
                numbers(&TraversalPlan::new(&rising, &rising, 4096)?),
            );
            let from_a = counted(to_b.len(), lead.0, &steps);
            let from_b = counted(to_a.len(), lead.1, &steps);
            let meets = |(target, source): (&u16, &u16)| {
                from_b
                    .iter()
                    .zip(&to_a)
                    .any(|(far, back)| far == target && back == source)
            };
            met += u32::from(to_b.iter().zip(&from_a).any(meets));
        }
        // Expected are about 140 to 180. Fewer than 110 is practically impossible by chance.
        assert!(met >= 110, "{met} of 200 with {lead:?} {steps:?}");
    }
    Ok(())
}

#[test]
fn plans_stay_within_the_budget() -> TestResult {
    let stable = ports(MappingBehavior::Eim, PortAllocation::Preserve);
    let random = ports(MappingBehavior::Apdm, PortAllocation::FullRandom);
    let rising = ports(
        MappingBehavior::Apdm,
        PortAllocation::Sequential { delta: 1 },
    );
    for (local, remote, budget, expected) in [
        (&stable, &random, 4096, (0, 1024)),
        (&random, &stable, 4096, (256, 1)),
        (&random, &stable, 100, (100, 1)),
        (&random, &random, 4096, (64, 64)),
        // More pairs could not all be probed in time.
        (&random, &random, u16::MAX, (141, 141)),
        (&random, &rising, 4096, (64, 64)),
        (&rising, &random, 4096, (8, 512)),
        (&random, &random, 1, (1, 1)),
        (&rising, &rising, 20, (8, 20)),
        (&rising, &rising, 3, (3, 3)),
    ] {
        let plan = TraversalPlan::new(local, remote, budget)?;
        assert_eq!((plan.sockets, plan.targets.len()), expected);
        let pairs = match plan.pairing {
            Pairing::Grid => plan.sockets.max(1) * plan.targets.len(),
            Pairing::Aligned => plan.targets.len(),
        };
        assert!(pairs <= usize::from(budget));
        let mut distinct = numbers(&plan);
        distinct.sort_unstable();
        distinct.dedup();
        assert_eq!(distinct.len(), plan.targets.len());
    }
    assert!(matches!(
        TraversalPlan::new(&stable, &random, 0),
        Err(NativeError::PunchBudget)
    ));
    Ok(())
}
