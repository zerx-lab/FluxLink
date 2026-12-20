use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeEndpoint, NativeError, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, PathError, PeerConnConfig, PolicyDecision, PolicyGuard, SessionAuthorizer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const A: u8 = 1;
const B: u8 = 2;
const LIMIT: Duration = Duration::from_secs(4);
/// Later than the 500 ms stale-Initial window and earlier than the first PTO (~1 s).
const RETRANSMIT_AFTER: Duration = Duration::from_millis(600);

#[derive(Default)]
struct Policy {
    revoked: AtomicBool,
    blocked: AtomicBool,
}

impl NetworkPolicy for Policy {
    fn allow_interface(&self, iface: &InterfaceInfo) -> bool {
        iface.is_up && self.allow_native_udp()
    }

    fn allow_candidate_addr(&self, iface: &InterfaceInfo, addr: &InterfaceAddr) -> bool {
        self.allow_interface(iface) && matches!(addr, InterfaceAddr::V4(ip) if ip.is_loopback())
    }

    fn allow_native_udp(&self) -> bool {
        !self.blocked.load(Ordering::Acquire)
    }
}

impl PolicyGuard for Policy {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        if ticket.payload.app_id == 1 && ticket.payload.app_scope == 1 {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "app scope".into(),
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
            PolicyDecision::Allow
        }
    }
}

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[3; 32])
}

impl SessionAuthorizer for Policy {
    fn authorize(&self, ticket: &SignedTicket, remote: PeerId) -> AuthDecision {
        if ticket.key_id == "loopback"
            && ticket.verify(&issuer().verifying_key()).is_ok()
            && ticket.payload.app_claims.as_slice() == b"direct"
            && [peer(A), peer(B)].contains(&remote)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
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

fn ticket(id: u8, budget: u16) -> TestResult<SignedTicket> {
    ticket_for(A, id, budget)
}

fn ticket_for(initiator: u8, id: u8, budget: u16) -> TestResult<SignedTicket> {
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
            initiator_pk: peer(initiator),
            responder_pk: peer(B),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: budget,
            issued_at: now,
            expires_at: now.saturating_add(120),
            app_scope: 1,
            app_claims: b"direct".to_vec(),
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
    let network = Arc::clone(policy);
    let authorizer = Arc::clone(policy);
    let policy = Arc::clone(policy);
    Ok(NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Identity::from_seed([seed; 32])?,
        SessionGuards {
            network,
            policy,
            authorizer,
            min_policy_epoch: 7,
        },
        PeerConnConfig::default(),
    )?)
}

fn candidate(addr: SocketAddr, priority: u32) -> Candidate {
    Candidate {
        addr,
        priority,
        kind: CandidateKind::Host,
        local_source_v6: None,
        verified_reachable: false,
    }
}

fn srflx(addr: SocketAddr, priority: u32) -> Candidate {
    Candidate {
        addr,
        priority,
        kind: CandidateKind::ServerReflexive,
        local_source_v6: None,
        verified_reachable: false,
    }
}

async fn capture() -> TestResult<tokio::net::UdpSocket> {
    Ok(tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?)
}

#[tokio::test]
async fn both_data_ports_send_and_race_past_unresponsive_candidates() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let silent_a = capture().await?;
    let silent_b = capture().await?;
    let excluded = capture().await?;
    let for_a = [
        candidate(excluded.local_addr()?, 1),
        candidate(silent_b.local_addr()?, 10),
        candidate(silent_b.local_addr()?, 9),
        candidate(b.local_addr()?, 8),
    ];
    let for_b = [
        candidate(excluded.local_addr()?, 1),
        candidate(silent_a.local_addr()?, 10),
        candidate(a.local_addr()?, 8),
    ];
    let signed = ticket(1, 2)?;
    let encoded = signed.encode();
    let other = SignedTicket::decode(&encoded)?;
    let (client, server) = timeout(LIMIT, async {
        tokio::try_join!(
            a.punch(peer(B), signed, &for_a),
            b.punch(peer(A), other, &for_b)
        )
    })
    .await??;
    assert_eq!(client.ticket()?, server.ticket()?);
    let mut buf = [0; 2048];
    let (len, from) = timeout(LIMIT, silent_b.recv_from(&mut buf)).await??;
    assert_eq!(from, a.local_addr()?);
    assert!(len >= 1200);
    let (len, from) = timeout(LIMIT, silent_a.recv_from(&mut buf)).await??;
    assert_eq!(from, b.local_addr()?);
    assert_eq!(buf.get(..len), Some([0x0e].as_slice()));
    assert_eq!(
        excluded.try_recv_from(&mut buf).err().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock)
    );
    client.send_datagram(bytes::Bytes::from_static(b"client"))?;
    server.send_datagram(bytes::Bytes::from_static(b"server"))?;
    assert_eq!(
        timeout(LIMIT, client.read_datagram()).await??.as_ref(),
        b"server"
    );
    assert_eq!(
        timeout(LIMIT, server.read_datagram()).await??.as_ref(),
        b"client"
    );
    assert!(matches!(
        a.punch(peer(B), SignedTicket::decode(&encoded)?, &for_a)
            .await,
        Err(NativeError::PunchBudget)
    ));
    policy.revoked.store(true, Ordering::Release);
    assert!(matches!(
        server.ticket(),
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    Ok(())
}

#[tokio::test]
async fn only_one_authenticated_path_gets_client_stream_credit() -> TestResult {
    let policy = Arc::new(Policy::default());
    let client = endpoint(A, &policy)?;
    // Two independently reachable sockets with the same authorized responder key.
    // Both can return a valid ACK. Only the elected connection can leave quarantine.
    let first = endpoint(B, &policy)?;
    let second = endpoint(B, &policy)?;
    let candidates = [
        candidate(first.local_addr()?, 2),
        candidate(second.local_addr()?, 1),
    ];
    let signed = ticket(8, 2)?;
    let (winner, one, two) = Box::pin(timeout(LIMIT, async {
        tokio::join!(
            client.punch(peer(B), signed, &candidates),
            first.accept(),
            second.accept()
        )
    }))
    .await?;
    let winner = winner?;
    let ((Ok(responder), Err(_)) | (Err(_), Ok(responder))) = (one, two) else {
        return Err("exactly one responder should exit quarantine".into());
    };
    let mut stream = responder.open_bi().await?;
    stream.write_all(b"selected").await?;
    stream.finish()?;
    let mut received = timeout(LIMIT, winner.accept_bi()).await??;
    assert_eq!(timeout(LIMIT, received.read_to_end(8)).await??, b"selected");
    Ok(())
}

#[tokio::test]
async fn shared_socket_routes_second_ticket_before_first() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let address = b.local_addr()?;
    let candidates = [candidate(a.local_addr()?, 1)];
    let first = ticket(30, 1)?;
    let second = ticket(31, 1)?;
    let one = SignedTicket::decode(&first.encode())?;
    let two = SignedTicket::decode(&second.encode())?;
    let (left, right, (later, earlier)) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(
            biased;
            b.punch(peer(A), first, &candidates),
            b.punch(peer(A), second, &candidates),
            async {
                let later = a.connect(address, peer(B), two).await?;
                let earlier = a.connect(address, peer(B), one).await?;
                Ok((later, earlier))
            }
        )
    }))
    .await??;
    assert_eq!(left.ticket()?, earlier.ticket()?);
    assert_eq!(right.ticket()?, later.ticket()?);
    Ok(())
}

async fn remapped_initial(late_registration: bool) -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let a_addr = a.local_addr()?;
    let b_addr = b.local_addr()?;
    let proxy = capture().await?;
    let remapped = capture().await?;
    let candidates = [candidate(proxy.local_addr()?, 1)];
    let signed = ticket(33, 1)?;
    let expected = SignedTicket::decode(&signed.encode())?;

    // Only the first client Initial leaves the proxy from an unadvertised port.
    // Recovery must use the original dial and the registered source, not a redial.
    let sent = tokio::sync::Notify::new();
    let forward = async {
        let mut first = true;
        let mut buf = [0; 2048];
        loop {
            let (len, from) = proxy.recv_from(&mut buf).await?;
            let packet = buf.get(..len).ok_or("truncated datagram")?;
            if from == a_addr && first {
                assert!(len >= 1200);
                remapped.send_to(packet, b_addr).await?;
                first = false;
                sent.notify_one();
            } else if from == a_addr {
                proxy.send_to(packet, b_addr).await?;
            } else {
                assert_eq!(from, b_addr);
                proxy.send_to(packet, a_addr).await?;
            }
        }
    };
    let responder = async {
        if late_registration {
            sent.notified().await;
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        b.punch(peer(A), expected, &candidates).await
    };
    let punch =
        async { tokio::try_join!(biased; responder, a.punch(peer(B), signed, &candidates)) };
    let mut unexpected = [0; 1];
    let (server, client) = tokio::select! {
        result = forward => return result,
        _ = remapped.recv_from(&mut unexpected) => return Err("reply to unregistered port".into()),
        result = Box::pin(timeout(LIMIT, punch)) => result??,
    };
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}

#[tokio::test]
async fn punch_recovers_after_first_initial_source_port_changes() -> TestResult {
    remapped_initial(false).await
}

#[tokio::test]
async fn late_race_releases_unmatched_initial_queued_before_registration() -> TestResult {
    remapped_initial(true).await
}

#[tokio::test]
async fn queued_initial_is_claimed_by_late_accept() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let a_addr = a.local_addr()?;
    let b_addr = b.local_addr()?;
    let proxy = capture().await?;
    let address = proxy.local_addr()?;
    let signed = ticket(34, 1)?;
    // Start accept only after the client retransmits (first PTO ~1 s). Until the
    // server responds, deliver only the original Initial: no retry can mask its loss.
    // A second datagram can still belong to the first flight (a large ClientHello
    // spans two packets), so only a client datagram past RETRANSMIT_AFTER counts.
    let retransmitted = tokio::sync::Notify::new();
    let forward = async {
        let mut buf = [0; 2048];
        let (len, from) = proxy.recv_from(&mut buf).await?;
        assert_eq!(from, a_addr);
        assert!(len >= 1200);
        proxy
            .send_to(buf.get(..len).ok_or("truncated Initial")?, b_addr)
            .await?;
        let first_flight = tokio::time::Instant::now();
        let mut replied = false;
        loop {
            let (len, from) = proxy.recv_from(&mut buf).await?;
            let packet = buf.get(..len).ok_or("truncated datagram")?;
            if from == b_addr {
                replied = true;
                proxy.send_to(packet, a_addr).await?;
            } else {
                assert_eq!(from, a_addr);
                if replied {
                    proxy.send_to(packet, b_addr).await?;
                } else if first_flight.elapsed() >= RETRANSMIT_AFTER {
                    retransmitted.notify_one();
                }
            }
        }
    };
    let connect = async {
        tokio::try_join!(a.connect(address, peer(B), signed), async {
            retransmitted.notified().await;
            b.accept().await
        })
    };
    let (client, server) = tokio::select! {
        result = forward => return result,
        result = Box::pin(timeout(LIMIT, connect)) => result??,
    };
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}

#[tokio::test]
async fn queued_initial_is_claimed_by_late_responder() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let address = b.local_addr()?;
    let candidates = [candidate(a.local_addr()?, 1)];
    let signed = ticket(32, 1)?;
    let expected = SignedTicket::decode(&signed.encode())?;
    let (client, server) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(a.connect(address, peer(B), signed), async {
            tokio::time::sleep(Duration::from_millis(100)).await;
            b.punch(peer(A), expected, &candidates).await
        })
    }))
    .await??;
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}

#[tokio::test]
async fn wrong_ticket_is_not_acknowledged_or_allowed_to_steal_listener() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let for_b = [candidate(a.local_addr()?, 1)];
    let for_a = [candidate(b.local_addr()?, 1)];
    let expected = ticket(2, 1)?;
    let matching = SignedTicket::decode(&expected.encode())?;
    let wrong = ticket(3, 1)?;
    let address = b.local_addr()?;
    let client = async {
        assert!(a.connect(address, peer(B), wrong).await.is_err());
        a.punch(peer(B), matching, &for_a).await
    };
    let (outgoing, incoming) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(client, b.punch(peer(A), expected, &for_b))
    }))
    .await??;
    assert_eq!(outgoing.ticket()?, incoming.ticket()?);
    assert_eq!(incoming.ticket()?.payload.ticket_id, TicketId([2; 16]));
    Ok(())
}

#[tokio::test]
async fn gates_reject_before_send_and_interrupt_a_pending_race() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let silent = capture().await?;
    let candidates = [candidate(silent.local_addr()?, 1)];
    assert!(matches!(
        b.punch(peer(A), ticket(1, 0)?, &candidates).await,
        Err(NativeError::PunchBudget)
    ));
    let mut invalid = ticket(2, 2)?;
    invalid.payload.punch_budget = 3;
    assert!(matches!(
        b.punch(peer(A), invalid, &candidates).await,
        Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
    ));
    policy.blocked.store(true, Ordering::Release);
    assert!(matches!(
        b.punch(peer(A), ticket(3, 1)?, &candidates).await,
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    let mut buf = [0; 64];
    assert_eq!(
        silent.try_recv_from(&mut buf).err().map(|e| e.kind()),
        Some(std::io::ErrorKind::WouldBlock)
    );
    policy.blocked.store(false, Ordering::Release);
    let signed = ticket(4, 1)?;
    let mut accept = Box::pin(b.accept());
    let revoke = async {
        let (_, source) = silent.recv_from(&mut buf).await?;
        assert_eq!(source, b.local_addr()?);
        assert!(
            timeout(Duration::from_millis(100), &mut accept)
                .await
                .is_err()
        );
        policy.revoked.store(true, Ordering::Release);
        TestResult::Ok(())
    };
    let (result, revoked) = Box::pin(timeout(LIMIT, async {
        tokio::join!(b.punch(peer(A), signed, &candidates), revoke)
    }))
    .await?;
    revoked?;
    assert!(matches!(
        result,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    Ok(())
}

#[tokio::test]
async fn accept_queue_and_responder_punch_coexist() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let other = endpoint(A, &policy)?;
    let signed = ticket(20, 1)?;
    let direct_ticket = SignedTicket::decode(&signed.encode())?;
    let accept_ticket = ticket(21, 1)?;
    let for_a = [candidate(b.local_addr()?, 1)];
    // The second address is eligible but outside this ticket's one-attempt budget.
    let for_b = [
        candidate(a.local_addr()?, 2),
        candidate(other.local_addr()?, 1),
    ];
    let b_addr = b.local_addr()?;
    let (punch, accepted, (direct, unrelated)) = Box::pin(timeout(LIMIT, async {
        // Keep the race pending until the unrelated connection clears admission.
        tokio::try_join!(b.punch(peer(A), signed, &for_b), b.accept(), async {
            let unrelated = other.connect(b_addr, peer(B), accept_ticket).await?;
            let direct = a.punch(peer(B), direct_ticket, &for_a).await?;
            Ok((direct, unrelated))
        })
    }))
    .await??;
    assert_eq!(punch.ticket()?.payload.ticket_id, TicketId([20; 16]));
    assert_eq!(direct.ticket()?.payload.ticket_id, TicketId([20; 16]));
    assert_eq!(accepted.ticket()?.payload.ticket_id, TicketId([21; 16]));
    assert_eq!(unrelated.ticket()?.payload.ticket_id, TicketId([21; 16]));
    Ok(())
}

#[tokio::test]
async fn stray_initials_do_not_end_race_early() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let stray = endpoint(3, &policy)?;
    let b_addr = b.local_addr()?;
    let for_b = [candidate(a.local_addr()?, 1)];
    let expected = ticket(30, 1)?;
    let matching = SignedTicket::decode(&expected.encode())?;
    let encoded = ticket_for(3, 31, 1)?.encode();
    let (punch, client) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(b.punch(peer(A), expected, &for_b), async {
            for _ in 0..70 {
                let stray_ticket = SignedTicket::decode(&encoded).map_err(NativeError::from)?;
                let _discarded = timeout(
                    Duration::from_millis(5),
                    stray.connect(b_addr, peer(B), stray_ticket),
                )
                .await;
            }
            a.connect(b_addr, peer(B), matching).await
        })
    }))
    .await??;
    assert_eq!(punch.ticket()?.payload.ticket_id, TicketId([30; 16]));
    assert_eq!(client.ticket()?.payload.ticket_id, TicketId([30; 16]));
    Ok(())
}

#[tokio::test]
async fn responder_resends_open_mapping_until_race_ends() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let silent = capture().await?;
    let candidates = [candidate(silent.local_addr()?, 1)];
    let b_addr = b.local_addr()?;
    let signed = ticket(40, 1)?;
    let receive = async {
        let mut buf = [0; 64];
        let (len, from) = timeout(LIMIT, silent.recv_from(&mut buf)).await??;
        assert_eq!(from, b_addr);
        assert_eq!(buf.get(..len), Some([0x0e].as_slice()));
        let (len, from) = timeout(Duration::from_millis(800), silent.recv_from(&mut buf)).await??;
        assert_eq!(from, b_addr);
        assert_eq!(buf.get(..len), Some([0x0e].as_slice()));
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let (punch, received) = tokio::join!(
        timeout(
            Duration::from_millis(700),
            b.punch(peer(A), signed, &candidates)
        ),
        receive
    );
    received?;
    assert!(punch.is_err());
    Ok(())
}

#[tokio::test]
async fn server_reflexive_candidate_survives_budget_truncation() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let [alpha, beta] = [capture().await?, capture().await?];
    let [gamma, delta] = [capture().await?, capture().await?];
    let for_a = [
        candidate(gamma.local_addr()?, 126),
        candidate(delta.local_addr()?, 126),
        srflx(b.local_addr()?, 0),
    ];
    let for_b = [
        candidate(alpha.local_addr()?, 126),
        candidate(beta.local_addr()?, 126),
        srflx(a.local_addr()?, 0),
    ];
    let signed = ticket(50, 2)?;
    let other = SignedTicket::decode(&signed.encode())?;
    let (client, server) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(
            a.punch(peer(B), signed, &for_a),
            b.punch(peer(A), other, &for_b)
        )
    }))
    .await??;
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}
