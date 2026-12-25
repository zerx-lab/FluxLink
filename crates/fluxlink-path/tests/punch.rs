use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeEndpoint, NativeError, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    QuarantineConfig, SessionAuthorizer, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::nat::{Candidate, CandidateKind};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::socket::bind_udp_socket;
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
use noq::udp::RecvMeta;
use noq::{AsyncUdpSocket, Runtime, UdpSender};
use socket2::{Domain, Socket, Type};
use tokio::sync::mpsc;
use tokio::task::JoinSet;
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
    checks: AtomicUsize,
    /// Revokes the content at this check. Zero never does.
    revoke_at: usize,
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
        if ticket.payload.app_id == 1 && ticket.payload.app_scope == AppScope::DEVICE_LINK {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "app scope".into(),
            }
        }
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        let check = self.checks.fetch_add(1, Ordering::AcqRel).saturating_add(1);
        if self.revoke_at != 0 && check >= self.revoke_at {
            self.revoked.store(true, Ordering::Release);
        }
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
            app_scope: AppScope::DEVICE_LINK,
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

fn guards(policy: &Arc<Policy>) -> SessionGuards {
    let network = Arc::clone(policy);
    let authorizer = Arc::clone(policy);
    let policy = Arc::clone(policy);
    SessionGuards {
        network,
        policy,
        authorizer,
        min_policy_epoch: 7,
        events: None,
    }
}

fn endpoint(seed: u8, policy: &Arc<Policy>) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Identity::from_seed([seed; 32])?,
        guards(policy),
        PeerConnConfig::default(),
    )?)
}

/// Receiving fails permanently once `cut` fires. Senders keep working.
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

#[derive(Clone, Copy, Debug)]
enum Ending {
    Revoked,
    Abandoned,
    Outrun,
}

#[tokio::test]
async fn racing_dials_tell_their_peers_only_about_a_withdrawn_authorization() -> TestResult {
    for (ending, expected) in [
        (Ending::Revoked, AppErrorCode::ContentRevoked.as_u32()),
        (Ending::Abandoned, 0),
        (Ending::Outrun, 0),
    ] {
        let codes = Box::pin(timeout(LIMIT, unacknowledged_race(ending))).await??;
        assert_eq!(codes, [u64::from(expected); 2], "{ending:?}");
    }
    Ok(())
}

/// Two responders take the ticket but never acknowledge it. Returns the close codes that
/// they receive when the race ends.
async fn unacknowledged_race(ending: Ending) -> TestResult<[u64; 2]> {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let silent = || -> TestResult<_> {
        let tls = Identity::from_seed([B; 32])?.server_config(
            Some(peer(A)),
            build_transport_config(true, ConnectionPath::Direct)?,
        )?;
        Ok(noq::Endpoint::new(
            build_endpoint_config(),
            Some(tls),
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            Arc::new(noq::TokioRuntime),
        )?)
    };
    let [first, second] = [silent()?, silent()?];
    let candidates = [
        candidate(first.local_addr()?, 3),
        candidate(second.local_addr()?, 2),
        candidate(b.local_addr()?, 1),
    ];
    let waiting = tokio::sync::Barrier::new(3);
    let respond = async |endpoint: &noq::Endpoint| {
        let connection = endpoint.accept().await.ok_or("closed")?.await?;
        let (_send, mut recv) = connection.accept_bi().await?;
        recv.read_to_end(16 * 1024).await?;
        waiting.wait().await;
        match connection.closed().await {
            noq::ConnectionError::ApplicationClosed(close) => {
                TestResult::Ok(close.error_code.into_inner())
            }
            other => Err(other.into()),
        }
    };
    let signed = ticket(80, 3)?;
    let race = async {
        let mut dialing = Box::pin(a.punch(peer(B), signed, &candidates));
        tokio::select! {
            result = &mut dialing => return Err(format!("race ended early: {result:?}").into()),
            _ = waiting.wait() => {}
        }
        match ending {
            Ending::Revoked => {
                policy.revoked.store(true, Ordering::Release);
                assert!(matches!(
                    dialing.await,
                    Err(NativeError::Path(PathError::AuthorizationDenied {
                        code: AppErrorCode::ContentRevoked,
                        ..
                    }))
                ));
            }
            Ending::Abandoned => drop(dialing),
            Ending::Outrun => {
                let (winner, accepted) = tokio::try_join!(dialing, b.accept())?;
                assert_eq!(winner.ticket()?, accepted.ticket()?);
            }
        }
        TestResult::Ok(())
    };
    let (raced, one, two) = tokio::join!(race, respond(&first), respond(&second));
    raced?;
    Ok([one?, two?])
}

#[tokio::test]
async fn racing_responder_tells_its_peers_only_about_a_withdrawn_authorization() -> TestResult {
    for (ending, expected) in [
        (Ending::Revoked, AppErrorCode::ContentRevoked.as_u32()),
        (Ending::Abandoned, 0),
        (Ending::Outrun, 0),
    ] {
        let code = Box::pin(timeout(LIMIT, unfinished_admission(ending))).await??;
        assert_eq!(code, u64::from(expected), "{ending:?}");
    }
    Ok(())
}

/// Starts a dial from peer A to peer B that never grants the responder stream credit.
fn withholding_dial(raw: &noq::Endpoint, target: SocketAddr) -> TestResult<noq::Connecting> {
    let mut transport = build_transport_config(true, ConnectionPath::Direct)?;
    transport.max_concurrent_bidi_streams(0_u32.into());
    Ok(raw.connect_with(
        Identity::from_seed([A; 32])?.client_config(peer(B), transport)?,
        target,
        &rpk_sni_for_peer(peer(B))?.to_str(),
    )?)
}

fn raw_endpoint() -> TestResult<noq::Endpoint> {
    Ok(noq::Endpoint::new(
        build_endpoint_config(),
        None,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )?)
}

/// Wherever the revocation strikes, a peer that has presented its ticket learns of a denial.
#[tokio::test]
async fn responder_race_never_closes_a_presented_ticket_without_a_code() -> TestResult {
    let mut revoked = 0_usize;
    for revoke_at in 1..=12 {
        let policy = Arc::new(Policy {
            revoke_at,
            ..Policy::default()
        });
        let b = endpoint(B, &policy)?;
        let raw = raw_endpoint()?;
        let candidates = [candidate(raw.local_addr()?, 1)];
        let signed = ticket(82, 1)?;
        let encoded = signed.encode();
        let connecting = withholding_dial(&raw, b.local_addr()?)?;
        let dial = async {
            let connection = connecting.await?;
            let (mut send, _recv) = connection.open_bi().await?;
            send.write_all(&encoded).await?;
            send.finish()?;
            TestResult::Ok(connection.closed().await)
        };
        let (raced, closed) = tokio::join!(
            timeout(LIMIT, b.punch(peer(A), signed, &candidates)),
            timeout(Duration::from_millis(500), dial)
        );
        assert!(raced?.is_err());
        // A race that ended first leaves the attempt to `accept()`, which nobody calls here.
        if let Ok(Ok(closed)) = closed {
            let noq::ConnectionError::ApplicationClosed(close) = closed else {
                return Err(closed.into());
            };
            let code = close.error_code.into_inner();
            assert_ne!(code, 0, "revoked at check {revoke_at}");
            revoked = revoked.saturating_add(usize::from(
                code == u64::from(AppErrorCode::ContentRevoked.as_u32()),
            ));
        }
    }
    assert!(revoked > 0);
    Ok(())
}

/// Wherever the revocation strikes, a responder that has read the ticket learns the reason.
#[tokio::test]
async fn a_dial_revoked_at_any_check_tells_the_responder_why() -> TestResult {
    let mut told = 0_usize;
    for revoke_at in 1..=64 {
        let revoking = Arc::new(Policy {
            revoke_at,
            ..Policy::default()
        });
        let responder = Arc::new(Policy::default());
        let a = endpoint(A, &revoking)?;
        let b = endpoint(B, &responder)?;
        let (dialed, accepted) = tokio::join!(
            timeout(LIMIT, a.connect(b.local_addr()?, peer(B), ticket(83, 1)?)),
            timeout(Duration::from_millis(500), b.accept())
        );
        if dialed?.is_ok() {
            assert!(told > 0);
            return Ok(());
        }
        if responder.checks.load(Ordering::Acquire) == 0 {
            continue; // The ticket never arrived.
        }
        let error = accepted?.err().ok_or("accepted a revoked dial")?;
        let (NativeError::Connection(closed)
        | NativeError::Write(noq::WriteError::ConnectionLost(closed))) = &error
        else {
            return Err(error.into());
        };
        let noq::ConnectionError::ApplicationClosed(close) = closed else {
            return Err(error.into());
        };
        assert_eq!(
            close.error_code.into_inner(),
            u64::from(AppErrorCode::ContentRevoked.as_u32()),
            "revoked at check {revoke_at}"
        );
        told = told.saturating_add(1);
    }
    Err("the dial never succeeded".into())
}

/// The peer's first dial never grants the stream credit that ends its admission. Returns
/// the close code that this dial receives when the race ends.
async fn unfinished_admission(ending: Ending) -> TestResult<u64> {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let raw = raw_endpoint()?;
    let candidates = [
        candidate(raw.local_addr()?, 2),
        candidate(a.local_addr()?, 1),
    ];
    let target = [candidate(b.local_addr()?, 1)];
    let signed = ticket(81, 3)?;
    let encoded = signed.encode();
    let copy = SignedTicket::decode(&encoded)?;
    let connecting = withholding_dial(&raw, b.local_addr()?)?;
    let acknowledged = tokio::sync::Notify::new();
    let dial = async {
        let connection = connecting.await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&encoded).await?;
        send.finish()?;
        recv.read_to_end(32).await?;
        acknowledged.notify_one();
        match connection.closed().await {
            noq::ConnectionError::ApplicationClosed(close) => {
                TestResult::Ok(close.error_code.into_inner())
            }
            other => Err(other.into()),
        }
    };
    let race = async {
        let mut listening = Box::pin(b.punch(peer(A), signed, &candidates));
        tokio::select! {
            result = &mut listening => return Err(format!("race ended early: {result:?}").into()),
            () = acknowledged.notified() => {}
        }
        match ending {
            Ending::Revoked => {
                policy.revoked.store(true, Ordering::Release);
                assert!(matches!(
                    listening.await,
                    Err(NativeError::Path(PathError::AuthorizationDenied {
                        code: AppErrorCode::ContentRevoked,
                        ..
                    }))
                ));
            }
            Ending::Abandoned => drop(listening),
            Ending::Outrun => {
                let (accepted, winner) =
                    tokio::try_join!(listening, a.punch(peer(B), copy, &target))?;
                assert_eq!(winner.ticket()?, accepted.ticket()?);
            }
        }
        TestResult::Ok(())
    };
    let (raced, code) = tokio::join!(race, dial);
    raced?;
    code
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

#[tokio::test]
async fn second_ticket_waits_for_its_race_while_the_first_one_races() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = endpoint(A, &policy)?;
    let b = endpoint(B, &policy)?;
    let address = b.local_addr()?;
    let candidates = [candidate(a.local_addr()?, 1)];
    let first = ticket(33, 1)?;
    let second = ticket(34, 1)?;
    let one = SignedTicket::decode(&first.encode())?;
    let two = SignedTicket::decode(&second.encode())?;
    let (left, right, (later, earlier)) = Box::pin(timeout(LIMIT, async {
        tokio::try_join!(
            biased;
            b.punch(peer(A), first, &candidates),
            async {
                tokio::time::sleep(Duration::from_millis(300)).await;
                b.punch(peer(A), second, &candidates).await
            },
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

/// Presents `ticket` on a dial from [`withholding_dial`]. An acknowledgement arrives on
/// the returned stream.
async fn present(connection: &noq::Connection, ticket: &[u8]) -> TestResult<noq::RecvStream> {
    let (mut send, recv) = connection.open_bi().await?;
    send.write_all(ticket).await?;
    send.finish()?;
    Ok(recv)
}

/// Presents `ticket` on nine dials, one more than a peer has places for, and returns the
/// closes of the other eight once one of them has closed.
async fn fill_early_places(
    dials: &[noq::Connection],
    ticket: &[u8],
) -> TestResult<JoinSet<noq::ConnectionError>> {
    let mut closed = JoinSet::new();
    for connection in dials {
        present(connection, ticket).await?;
        let connection = noq::Connection::clone(connection);
        closed.spawn(async move { connection.closed().await });
    }
    closed.join_next().await.ok_or("no dial")??;
    Ok(closed)
}

#[tokio::test]
async fn late_dials_of_an_ended_race_make_way_for_the_next_ticket() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let raw = raw_endpoint()?;
    let candidates = [candidate(raw.local_addr()?, 1)];
    let first = ticket(35, 1)?;
    let ended = first.encode();
    let second = ticket(36, 1)?;
    let next = second.encode();
    Box::pin(timeout(LIMIT, async {
        // The handshakes complete while the first race runs. Their tickets follow after it.
        let mut dials = Vec::with_capacity(10);
        let connecting = async {
            for _ in 0..10 {
                dials.push(withholding_dial(&raw, b.local_addr()?)?.await?);
            }
            TestResult::Ok(())
        };
        tokio::select! {
            result = b.punch(peer(A), first, &candidates) => {
                return Err(format!("race ended early: {result:?}").into());
            }
            connected = connecting => connected?,
        }
        let dial = dials.pop().ok_or("no dial")?;
        let mut late = fill_early_places(&dials, &ended).await?;
        let mut acknowledged = present(&dial, &next).await?;
        // The next ticket's dial takes the place of another late one.
        tokio::select! {
            reason = dial.closed() => return Err(reason.into()),
            evicted = late.join_next() => {
                evicted.ok_or("no late dial")??;
            }
        }
        tokio::select! {
            result = b.punch(peer(A), second, &candidates) => {
                Err(format!("race ended early: {result:?}").into())
            }
            ack = acknowledged.read_to_end(32) => {
                assert_eq!(ack?.len(), 32);
                TestResult::Ok(())
            }
        }
    }))
    .await??;
    Ok(())
}

#[tokio::test]
async fn a_running_race_holds_no_dial_from_an_address_it_does_not_list() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Identity::from_seed([B; 32])?,
        guards(&policy),
        PeerConnConfig {
            // Longer than this test, so that a dial held by mistake stays open.
            quarantine: QuarantineConfig {
                auth_timeout_ms: 5_000,
                ..QuarantineConfig::default()
            },
            ..PeerConnConfig::default()
        },
    )?;
    let raw = raw_endpoint()?;
    let silent = capture().await?;
    let listed = [candidate(raw.local_addr()?, 1)];
    let unlisted = [candidate(silent.local_addr()?, 1)];
    let first = ticket(37, 1)?;
    let second = ticket(38, 1)?;
    let encoded = second.encode();
    let full = tokio::sync::Notify::new();
    let later = async {
        full.notified().await;
        b.punch(peer(A), second, &unlisted).await
    };
    let dials = async {
        let mut dials = Vec::with_capacity(9);
        for _ in 0..9 {
            dials.push(withholding_dial(&raw, b.local_addr()?)?.await?);
        }
        // Held while only the first race runs, then refused when their own race starts.
        let mut held = fill_early_places(&dials, &encoded).await?;
        full.notify_one();
        while let Some(closed) = held.join_next().await {
            closed?;
        }
        // Refused at once while their race runs.
        let dial = withholding_dial(&raw, b.local_addr()?)?.await?;
        present(&dial, &encoded).await?;
        dial.closed().await;
        TestResult::Ok(())
    };
    Box::pin(timeout(LIMIT, async {
        tokio::select! {
            result = b.punch(peer(A), first, &listed) => {
                Err(format!("race ended early: {result:?}").into())
            }
            result = later => Err(format!("race ended early: {result:?}").into()),
            result = dials => result,
        }
    }))
    .await??;
    Ok(())
}

#[tokio::test]
async fn lost_endpoint_ends_current_and_later_responder_races() -> TestResult {
    let policy = Arc::new(Policy::default());
    let (cut, severed) = mpsc::channel(1);
    let b = NativeEndpoint::new(
        Box::new(Severed {
            inner: noq::TokioRuntime.wrap_udp_socket(UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?)?,
            cut: severed,
        }),
        Identity::from_seed([B; 32])?,
        guards(&policy),
        PeerConnConfig::default(),
        ConnectionPath::Direct,
        None,
    )?;
    let silent = capture().await?;
    let candidates = [candidate(silent.local_addr()?, 1)];
    let sever = async {
        // The opener proves that the race is registered before the endpoint dies.
        silent.recv_from(&mut [0; 64]).await?;
        cut.send(()).await?;
        TestResult::Ok(())
    };
    let signed = ticket(60, 1)?;
    // LIMIT is well below the 8 s race limit: a race must not outlive its endpoint.
    let (current, lost) = Box::pin(timeout(LIMIT, async {
        tokio::join!(b.punch(peer(A), signed, &candidates), sever)
    }))
    .await?;
    lost?;
    let later = Box::pin(timeout(
        LIMIT,
        b.punch(peer(A), ticket(61, 1)?, &candidates),
    ))
    .await?;
    for result in [current, later, timeout(LIMIT, b.accept()).await?] {
        assert!(matches!(
            result,
            Err(NativeError::Path(PathError::StaleConnection))
        ));
    }
    Ok(())
}

#[tokio::test]
async fn stalled_attempts_from_one_race_leave_room_for_another() -> TestResult {
    // One stalling peer may advertise several addresses that it controls.
    for addresses in [1, 4, 8] {
        Box::pin(stalled_race(addresses))
            .await
            .map_err(|error| format!("{addresses} stalling addresses: {error}"))?;
    }
    Ok(())
}

async fn stalled_race(addresses: usize) -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = endpoint(B, &policy)?;
    let honest = endpoint(A, &policy)?;
    let address = b.local_addr()?;
    let hoarders = (0..addresses)
        .map(|_| {
            noq::Endpoint::new(
                build_endpoint_config(),
                None,
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
                Arc::new(noq::TokioRuntime),
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let to_hoarders = hoarders
        .iter()
        .map(|hoarder| Ok(candidate(hoarder.local_addr()?, 1)))
        .collect::<std::io::Result<Vec<_>>>()?;
    let to_honest = [candidate(honest.local_addr()?, 1)];
    let to_b = [candidate(address, 1)];
    let signed = ticket(71, 1)?;
    let matching = SignedTicket::decode(&signed.encode())?;
    let dial = async {
        // Authenticate, then never present a ticket. Each attempt holds its slot for
        // the 2 s ticket deadline. There are more attempts than slots.
        let identity = Identity::from_seed([A; 32])?;
        let sni = rpk_sni_for_peer(peer(B))?;
        let mut stalled = Vec::new();
        let attempts = 80_usize.div_euclid(addresses).max(20);
        for hoarder in hoarders
            .iter()
            .flat_map(|h| std::iter::repeat_n(h, attempts))
        {
            let tls = identity.client_config(
                peer(B),
                build_transport_config(true, ConnectionPath::Direct)?,
            )?;
            let connecting = hoarder.connect_with(tls, address, &sni.to_str())?;
            stalled.push(tokio::spawn(async move {
                let connection = connecting.await?;
                Err::<(), _>(connection.closed().await)
            }));
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        // Shorter than the wait for a retransmission after those slots expire.
        let client = timeout(
            Duration::from_millis(1200),
            honest.punch(peer(B), signed, &to_b),
        )
        .await??;
        for attempt in stalled {
            attempt.abort();
        }
        TestResult::Ok(client)
    };
    let expected = async { Ok(b.punch(peer(A), matching, &to_honest).await?) };
    let (server, client) = tokio::select! {
        biased;
        result = Box::pin(b.punch(peer(A), ticket(70, 8)?, &to_hoarders)) => {
            return Err(format!("stalled race ended early: {result:?}").into());
        }
        result = Box::pin(async { tokio::try_join!(biased; expected, dial) }) => result?,
    };
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}

// On Windows, noq-udp refuses a socket that is bound to an IPv4-mapped address.
#[cfg(not(windows))]
#[tokio::test]
async fn ipv4_mapped_bind_still_sends_opening_markers() -> TestResult {
    let policy = Arc::new(Policy::default());
    let b = NativeEndpoint::from_udp(
        UdpSocket::bind((Ipv4Addr::LOCALHOST.to_ipv6_mapped(), 0))?,
        Identity::from_seed([B; 32])?,
        guards(&policy),
        PeerConnConfig::default(),
    )?;
    let port = b.local_addr()?.port();
    let silent = capture().await?;
    let candidates = [candidate(silent.local_addr()?, 1)];
    let mut buf = [0; 64];
    let (len, from) = tokio::select! {
        result = Box::pin(b.punch(peer(A), ticket(62, 1)?, &candidates)) => {
            return Err(format!("race ended early: {result:?}").into());
        }
        received = timeout(LIMIT, silent.recv_from(&mut buf)) => received??,
    };
    assert_eq!(from, SocketAddr::from((Ipv4Addr::LOCALHOST, port)));
    assert_eq!(buf.get(..len), Some([0x0e].as_slice()));
    Ok(())
}

async fn remapped_initial(late_registration: bool, accepting: bool) -> TestResult {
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
    // Replies to the rewritten port never reach the client, as after a NAT conflict.
    let accept = async {
        if !accepting {
            std::future::pending::<()>().await;
        }
        while b.accept().await.is_err() {}
    };
    let mut unexpected = [0; 1];
    let (server, client) = tokio::select! {
        result = forward => return result,
        () = accept => return Err("ordinary accept took the race".into()),
        _ = remapped.recv_from(&mut unexpected), if !accepting => {
            return Err("reply to unregistered port".into());
        }
        result = Box::pin(timeout(LIMIT, punch)) => result??,
    };
    assert_eq!(client.ticket()?, server.ticket()?);
    Ok(())
}

#[tokio::test]
async fn punch_recovers_after_first_initial_source_port_changes() -> TestResult {
    remapped_initial(false, false).await
}

#[tokio::test]
async fn concurrent_accept_does_not_capture_a_remapped_race_initial() -> TestResult {
    remapped_initial(false, true).await
}

#[tokio::test]
async fn late_race_releases_unmatched_initial_queued_before_registration() -> TestResult {
    remapped_initial(true, false).await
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
    // server responds, deliver only the first flight: no retry can mask its loss.
    // A hybrid ClientHello spans two datagrams, so the flight is every client
    // datagram before RETRANSMIT_AFTER. Later ones are retransmissions.
    let retransmitted = tokio::sync::Notify::new();
    let forward = async {
        let mut buf = [0; 2048];
        let (len, from) = proxy.recv_from(&mut buf).await?;
        assert_eq!(from, a_addr);
        assert!(len >= 1200);
        let first_flight = tokio::time::Instant::now();
        proxy
            .send_to(buf.get(..len).ok_or("truncated Initial")?, b_addr)
            .await?;
        let mut replied = false;
        loop {
            let (len, from) = proxy.recv_from(&mut buf).await?;
            let packet = buf.get(..len).ok_or("truncated datagram")?;
            if from == b_addr {
                replied = true;
                proxy.send_to(packet, a_addr).await?;
            } else {
                assert_eq!(from, a_addr);
                if replied || first_flight.elapsed() < RETRANSMIT_AFTER {
                    proxy.send_to(packet, b_addr).await?;
                } else {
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

/// Completing a handshake takes no ticket, so one address must not hold all calls of a host.
#[tokio::test]
async fn one_source_network_cannot_hold_every_accept_call() -> TestResult {
    /// Calls that one source network may hold.
    const SHARE: usize = 4;
    let policy = Arc::new(Policy::default());
    // One dual-stack listener gives the two sources distinct loopback addresses. Windows makes
    // IPv6 sockets IPv6-only by default.
    let wildcard = Socket::new(Domain::IPV6, Type::DGRAM, None)?;
    wildcard.set_only_v6(false)?;
    wildcard.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
    let b = NativeEndpoint::from_udp(
        wildcard.into(),
        Identity::from_seed([B; 32])?,
        guards(&policy),
        PeerConnConfig {
            // Longer than this test, so that no silent peer loses its call meanwhile.
            quarantine: QuarantineConfig {
                auth_timeout_ms: 5_000,
                ..QuarantineConfig::default()
            },
            ..PeerConnConfig::default()
        },
    )?;
    let port = b.local_addr()?.port();

    let silent = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        UdpSocket::bind((Ipv6Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )?;
    let identity = Identity::from_seed([A; 32])?;
    let sni = rpk_sni_for_peer(peer(B))?;
    let mut attempts = JoinSet::new();
    for _ in 0..=SHARE {
        let transport = build_transport_config(true, ConnectionPath::Direct)?;
        let tls = identity.client_config(peer(B), transport)?;
        let target = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
        attempts.spawn(silent.connect_with(tls, target, &sni.to_str())?);
    }
    let dial = async {
        let mut held = Vec::new();
        while held.len() < SHARE {
            held.push(attempts.join_next().await.ok_or("no attempt left")???);
        }
        // Not refused either: an honest peer behind the same address tries again by itself.
        let last = timeout(Duration::from_millis(300), attempts.join_next()).await;
        assert!(last.is_err(), "{last:?}");
        let honest = endpoint(A, &policy)?;
        let target = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
        let session = honest.connect(target, peer(B), ticket(80, 0)?).await?;
        TestResult::Ok((session, held))
    };
    let mut calls: Vec<_> = (0..=SHARE).map(|_| Box::pin(b.accept())).collect();
    let first = poll_fn(|cx| {
        calls
            .iter_mut()
            .map(|call| call.as_mut().poll(cx))
            .find(Poll::is_ready)
            .unwrap_or(Poll::Pending)
    });
    let (accepted, dialed) = timeout(LIMIT, async { tokio::join!(first, dial) }).await?;
    let (client, _held) = dialed?;
    assert_eq!(accepted?.ticket()?, client.ticket()?);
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
async fn ipv6_only_socket_does_not_spend_its_budget_on_ipv4() -> TestResult {
    let policy = Arc::new(Policy::default());
    let a = NativeEndpoint::from_udp(
        bind_udp_socket(SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)), None)?,
        Identity::from_seed([A; 32])?,
        guards(&policy),
        PeerConnConfig::default(),
    )?;
    let unreachable = [candidate(SocketAddr::from(([192, 0, 2, 1], 5030)), 126)];
    let result = Box::pin(timeout(
        LIMIT,
        a.punch(peer(B), ticket(70, 1)?, &unreachable),
    ))
    .await?;
    assert!(
        matches!(result, Err(NativeError::NoCandidates)),
        "{result:?}"
    );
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
