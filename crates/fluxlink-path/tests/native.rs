use std::net::{Ipv4Addr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::relay_control::{RelayEndpoint, RelayRole, join};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, CongestionControl, ConnectionPath, ObservabilitySink, PathError, PeerConnConfig,
    PolicyDecision, PolicyGuard, QuarantineConfig, RateCap, SessionAuthorizer, SessionEvents,
    YieldingConfig, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};
use fluxlink_proto::control::{
    ContentId, ObservabilityEvent, ObservabilityEventKind, TransferReceipt,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_proto::{AppErrorCode, ProtoError};
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
use noq::Runtime;
use tokio::time::timeout;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CLIENT: u8 = 1;
const SERVER: u8 = 2;
const ISSUER: u8 = 3;
const LIMIT: Duration = Duration::from_secs(5);

struct Trust {
    issuer: VerifyingKey,
    revoked: AtomicBool,
    forbid_udp: AtomicBool,
    /// Affects only tickets presented from now on.
    refuse_tickets: AtomicBool,
}

impl Trust {
    fn new(issuer: u8) -> Arc<Self> {
        Arc::new(Self {
            issuer: SigningKey::from_bytes(&[issuer; 32]).verifying_key(),
            revoked: AtomicBool::new(false),
            forbid_udp: AtomicBool::new(false),
            refuse_tickets: AtomicBool::new(false),
        })
    }

    fn guards(self: &Arc<Self>) -> SessionGuards {
        let network = Arc::clone(self);
        let policy = Arc::clone(self);
        let authorizer = Arc::clone(self);
        SessionGuards {
            network,
            policy,
            authorizer,
            min_policy_epoch: 7,
            events: None,
        }
    }
}

impl NetworkPolicy for Trust {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        self.allow_native_udp()
    }

    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        self.allow_native_udp()
    }

    fn allow_native_udp(&self) -> bool {
        !self.forbid_udp.load(Ordering::Acquire)
    }
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, peer: PeerId) -> AuthDecision {
        if !self.refuse_tickets.load(Ordering::Acquire)
            && ticket.key_id == "loopback"
            && ticket.verify(&self.issuer).is_ok()
            && ticket.payload.app_claims.as_slice() == b"allowed"
            && [ticket.payload.initiator_pk, ticket.payload.responder_pk].contains(&peer)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "untrusted ticket".into(),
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
                reason: "unknown app".into(),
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

fn peer(seed: u8) -> PeerId {
    PeerId(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

fn now() -> TestResult<i64> {
    Ok(i64::try_from(
        SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs(),
    )?)
}

fn ticket(expires_at: i64, flags: TicketFlags) -> SignedTicket {
    SignedTicket::sign(
        "loopback".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            app_scope: AppScope::DEVICE_LINK,
            app_claims: b"allowed".to_vec(),
            policy_epoch: 7,
            flags,
            initiator_pk: peer(CLIENT),
            responder_pk: peer(SERVER),
            relay_target: RelayTarget::Rv {
                rv_id: "loopback".into(),
            },
            relay_instance: [4; 16],
            relay_quota_bytes: 1_000_000,
            punch_budget: 0,
            issued_at: expires_at.saturating_sub(120),
            expires_at,
            binding: Some(ContentBinding {
                content_id: ContentId {
                    blake3_root_hash: [7; 32],
                    total_bytes: 42,
                },
                mapping_id: [6; 16],
            }),
        },
        &SigningKey::from_bytes(&[ISSUER; 32]),
    )
}

fn fresh() -> TestResult<SignedTicket> {
    Ok(ticket(now()?.saturating_add(90), TicketFlags::empty()))
}

fn refreshable(id: u8, expires_at: i64) -> SignedTicket {
    let mut payload = ticket(expires_at, TicketFlags::ALLOW_REFRESH).payload;
    payload.ticket_id = TicketId([id; 16]);
    SignedTicket::sign(
        "loopback".into(),
        payload,
        &SigningKey::from_bytes(&[ISSUER; 32]),
    )
}

fn socket() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn direct(seed: u8, trust: &Arc<Trust>) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([seed; 32])?,
        trust.guards(),
        PeerConnConfig::default(),
    )?)
}

fn relay(seed: u8, pin: Option<PeerId>) -> TestResult<NativeEndpoint> {
    Ok(NativeEndpoint::new(
        noq::TokioRuntime.wrap_udp_socket(socket()?)?,
        Identity::from_seed([seed; 32])?,
        Trust::new(ISSUER).guards(),
        PeerConnConfig::default(),
        ConnectionPath::UdpRelay,
        pin,
    )?)
}

async fn sessions(
    client: &NativeEndpoint,
    server: &NativeEndpoint,
    ticket: SignedTicket,
) -> TestResult<(NativeSession, NativeSession)> {
    let address = server.local_addr()?;
    Ok(timeout(LIMIT, async {
        tokio::try_join!(
            client.connect(address, peer(SERVER), ticket),
            server.accept()
        )
    })
    .await??)
}

async fn timed_transfer(
    from: &NativeSession,
    to: &NativeSession,
    size: usize,
) -> TestResult<Duration> {
    let started = Instant::now();
    let send = async {
        let mut stream = from.open_bi().await?;
        stream.write_all(&vec![7; size]).await?;
        stream.finish()?;
        Ok::<_, NativeError>(stream)
    };
    let receive = async { to.accept_bi().await?.read_to_end(size).await };
    let (_stream, received) = timeout(LIMIT, async { tokio::try_join!(send, receive) }).await??;
    assert_eq!(received.len(), size);
    Ok(started.elapsed())
}

#[tokio::test]
async fn a_dialing_endpoint_moves_its_sessions_to_another_port() -> TestResult {
    let trust = Trust::new(ISSUER);
    let (client, server) = (direct(CLIENT, &trust)?, direct(SERVER, &trust)?);
    let (near, far) = sessions(&client, &server, fresh()?).await?;
    // A stream that is open across the move.
    let mut asking = near.open_bi().await?;
    asking.write_all(b"before ").await?;
    let mut answering = timeout(LIMIT, far.accept_bi()).await??;

    let replacement = socket()?;
    let moved = replacement.local_addr()?;
    let old = client.local_addr()?;
    client.rebind(replacement).await?;
    assert_ne!(old, moved);
    assert_eq!(client.local_addr()?, moved);
    asking.write_all(b"after").await?;
    asking.finish()?;
    let received = timeout(LIMIT, answering.read_to_end(64)).await??;
    assert_eq!(received, b"before after");
    timed_transfer(&far, &near, 256 * 1024).await?;

    let v6 = UdpSocket::bind((std::net::Ipv6Addr::LOCALHOST, 0))?;
    assert!(matches!(
        client.rebind(v6).await,
        Err(NativeError::Path(PathError::InvalidPathState))
    ));
    trust.forbid_udp.store(true, Ordering::Release);
    assert!(matches!(
        client.rebind(socket()?).await,
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    Ok(())
}

#[tokio::test]
async fn yielding_sessions_transfer_and_obey_a_live_rate_cap() -> TestResult {
    const SIZE: usize = 512 * 1024;
    const RATE: u64 = 1024 * 1024;
    let endpoint = |seed, rate_cap: &RateCap| {
        NativeEndpoint::from_udp(
            socket()?,
            Identity::from_seed([seed; 32])?,
            Trust::new(ISSUER).guards(),
            PeerConnConfig {
                congestion: CongestionControl::Yielding(YieldingConfig {
                    rate_cap: rate_cap.clone(),
                    ..YieldingConfig::default()
                }),
                ..PeerConnConfig::default()
            },
        )
        .map_err(Box::<dyn std::error::Error>::from)
    };
    let (client_cap, server_cap) = (RateCap::default(), RateCap::default());
    let client = endpoint(CLIENT, &client_cap)?;
    let server = endpoint(SERVER, &server_cap)?;
    let (a, b) = sessions(&client, &server, fresh()?).await?;

    timed_transfer(&a, &b, SIZE).await?;
    // Half a second of data at the cap. A sender that ignores it needs a fraction of that.
    let floor = Duration::from_millis(400);
    client_cap.set(RATE);
    assert!(timed_transfer(&a, &b, SIZE).await? >= floor);
    server_cap.set(RATE);
    assert!(timed_transfer(&b, &a, SIZE).await? >= floor);
    Ok(())
}

#[tokio::test]
async fn direct_duplex_data_limits_and_remote_reset() -> TestResult {
    let client = direct(CLIENT, &Trust::new(ISSUER))?;
    let server = direct(SERVER, &Trust::new(ISSUER))?;
    let (a, b) = sessions(&client, &server, fresh()?).await?;
    assert_eq!(a.ticket()?, b.ticket()?);
    let message = vec![0x55; 128 * 1024 + 3];
    let mut outgoing = b.open_bi().await?;
    outgoing.write_all(&message).await?;
    outgoing.finish()?;
    let mut incoming = timeout(LIMIT, a.accept_bi()).await??;
    assert_eq!(
        timeout(LIMIT, incoming.read_to_end(message.len())).await??,
        message
    );
    incoming.reset(AppErrorCode::LocalDataChanged)?;
    assert!(matches!(
        timeout(LIMIT, outgoing.read_to_end(100)).await?,
        Err(NativeError::RemoteReset(AppErrorCode::LocalDataChanged))
    ));

    let mut request = a.open_bi().await?;
    request.write_all(b"request").await?;
    request.finish()?;
    let mut reply = timeout(LIMIT, b.accept_bi()).await??;
    assert_eq!(reply.read_to_end(7).await?, b"request");
    reply.write_all(b"too large").await?;
    reply.finish()?;
    assert!(matches!(
        request.read_to_end(8).await,
        Err(NativeError::TooLong)
    ));

    let max = a
        .max_datagram_size()
        .ok_or("missing datagram negotiation")?;
    assert!(matches!(
        a.send_datagram(vec![0; max.saturating_add(1)].into()),
        Err(NativeError::Path(PathError::DatagramTooLarge { .. }))
    ));
    a.send_datagram(Bytes::from_static(b"client"))?;
    b.send_datagram(Bytes::from_static(b"server"))?;
    assert_eq!(
        timeout(LIMIT, b.read_datagram()).await??.as_ref(),
        b"client"
    );
    assert_eq!(
        timeout(LIMIT, a.read_datagram()).await??.as_ref(),
        b"server"
    );
    Ok(())
}

#[tokio::test]
async fn renewal_from_both_ends_at_once_carries_streams_past_the_old_deadline() -> TestResult {
    let client = direct(CLIENT, &Trust::new(ISSUER))?;
    let server = direct(SERVER, &Trust::new(ISSUER))?;
    let old_deadline = now()?.saturating_add(3);
    let (a, b) = sessions(&client, &server, refreshable(1, old_deadline)).await?;
    let mut outgoing = a.open_bi().await?;
    outgoing.write_all(b"before").await?;

    let later = now()?.saturating_add(60);
    timeout(LIMIT, async {
        tokio::try_join!(
            a.renew(refreshable(2, later)),
            b.renew(refreshable(2, later))
        )
    })
    .await??;
    assert_eq!(a.ticket()?.payload.ticket_id, TicketId([2; 16]));
    assert_eq!(a.ticket()?, b.ticket()?);

    while now()? <= old_deadline {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    outgoing.write_all(b" and after").await?;
    outgoing.finish()?;
    let mut incoming = timeout(LIMIT, b.accept_bi()).await??;
    let received = timeout(LIMIT, incoming.read_to_end(64)).await??;
    assert_eq!(received, b"before and after");
    Ok(())
}

#[tokio::test]
async fn a_renewal_cancelled_by_flow_control_does_not_end_the_session() -> TestResult {
    let client = direct(CLIENT, &Trust::new(ISSUER))?;
    let server = direct(SERVER, &Trust::new(ISSUER))?;
    let deadline = now()?.saturating_add(60);
    let later = deadline.saturating_add(20);
    let (a, b) = sessions(&client, &server, refreshable(1, deadline)).await?;
    // Nobody reads, so this takes the whole window of the connection.
    let data = vec![0; 64 * 1024];
    let mut unread = a.open_bi().await?;
    while let Ok(written) = timeout(Duration::from_millis(500), unread.write_all(&data)).await {
        written?;
    }
    let blocked = timeout(Duration::from_millis(300), a.renew(refreshable(2, later)));
    assert!(blocked.await.is_err());
    // Resets the stream, which returns the window.
    drop(unread);
    timeout(LIMIT, a.renew(refreshable(2, later))).await??;
    assert_eq!(b.ticket()?.payload.ticket_id, TicketId([2; 16]));
    Ok(())
}

#[tokio::test]
async fn a_refused_renewal_keeps_the_ticket_and_can_be_retried() -> TestResult {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &Trust::new(ISSUER))?;
    let server = direct(SERVER, &trust)?;
    let deadline = now()?.saturating_add(60);
    let later = deadline.saturating_add(20);
    let (a, b) = sessions(&client, &server, refreshable(1, deadline)).await?;

    // Refused here, before the peer hears of it: no later deadline.
    assert!(matches!(
        timeout(LIMIT, a.renew(refreshable(2, deadline))).await?,
        Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
    ));
    trust.refuse_tickets.store(true, Ordering::Release);
    assert!(matches!(
        timeout(LIMIT, a.renew(refreshable(2, later))).await?,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::PolicyDenied,
            ..
        }))
    ));
    for session in [&a, &b] {
        assert_eq!(session.ticket()?.payload.ticket_id, TicketId([1; 16]));
    }
    trust.refuse_tickets.store(false, Ordering::Release);
    timeout(LIMIT, a.renew(refreshable(2, later))).await??;
    assert_eq!(a.ticket()?, b.ticket()?);
    assert_eq!(b.ticket()?.payload.ticket_id, TicketId([2; 16]));

    // The first ticket forbids a refresh.
    let (a, _b) = sessions(&client, &server, fresh()?).await?;
    assert!(matches!(
        timeout(LIMIT, a.renew(refreshable(2, later.saturating_add(20)))).await?,
        Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
    ));
    Ok(())
}

#[tokio::test]
async fn relay_requires_pin_on_accept_and_relay_permission() -> TestResult {
    let client = relay(CLIENT, None)?;
    let server = relay(SERVER, Some(peer(CLIENT)))?;
    assert!(matches!(
        client.accept().await,
        Err(NativeError::Path(PathError::InvalidPathState))
    ));
    assert!(matches!(
        client
            .connect(server.local_addr()?, peer(SERVER), fresh()?)
            .await,
        Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
    ));
    let permitted = || -> TestResult<_> {
        Ok(ticket(
            now()?.saturating_add(90),
            TicketFlags::ALLOW_RELAY_DATA,
        ))
    };
    let (a, b) = sessions(&client, &server, permitted()?).await?;
    let limit = a.max_datagram_size().ok_or("relay datagrams disabled")?;
    assert!(limit > 0 && limit <= 1152);
    a.send_datagram(vec![0x46; limit].into())?;
    let datagram = timeout(LIMIT, b.read_datagram()).await??;
    assert_eq!(datagram.len(), limit);
    assert!(datagram.iter().all(|byte| *byte == 0x46));
    let wrong = relay(SERVER, Some(peer(7)))?;
    let address = wrong.local_addr()?;
    let ticket = permitted()?;
    let (outbound, inbound) = timeout(LIMIT, async {
        tokio::join!(
            client.connect(address, peer(SERVER), ticket),
            wrong.accept()
        )
    })
    .await?;
    assert!(matches!(outbound, Err(NativeError::Connection(_))));
    assert!(matches!(inbound, Err(NativeError::Connection(_))));
    Ok(())
}

#[derive(Default)]
struct Log(Mutex<Vec<ObservabilityEvent>>);

impl ObservabilitySink for Log {
    fn emit(&self, event: &ObservabilityEvent) {
        if let Ok(mut log) = self.0.lock() {
            log.push(event.clone());
        }
    }

    fn emit_receipt(&self, _: &TransferReceipt) {}
}

#[tokio::test]
async fn relay_refusals_reach_the_host_before_contacting_rv() -> TestResult {
    let silent = socket()?;
    for (flags, revoked, code) in [
        (TicketFlags::empty(), false, AppErrorCode::PolicyDenied),
        (
            TicketFlags::ALLOW_RELAY_DATA,
            true,
            AppErrorCode::ContentRevoked,
        ),
    ] {
        let mut payload = ticket(now()?.saturating_add(90), flags).payload;
        payload.relay_target = RelayTarget::Rv { rv_id: "rv".into() };
        payload.relay_instance = [9; 16];
        let (id, trace) = (payload.ticket_id, payload.audit_trace_id);
        let signed = SignedTicket::sign(
            "loopback".into(),
            payload,
            &SigningKey::from_bytes(&[ISSUER; 32]),
        );
        let trust = Trust::new(ISSUER);
        trust.revoked.store(revoked, Ordering::Release);
        let log = Arc::new(Log::default());
        let sink = Arc::clone(&log);
        let mut guards = trust.guards();
        guards.events = Some(Arc::new(SessionEvents::new(sink)));
        let relay = RelayEndpoint {
            role: RelayRole::Rv { rv_id: "rv" },
            instance: [9; 16],
            public_key: peer(4),
            address: silent.local_addr()?,
        };
        let attempt = join(
            socket()?,
            relay,
            Identity::from_seed([CLIENT; 32])?,
            guards,
            PeerConnConfig::default(),
            peer(SERVER),
            signed,
        );
        assert!(matches!(
            timeout(LIMIT, attempt).await?,
            Err(NativeError::Path(PathError::AuthorizationDenied { code: denied, .. }))
                if denied == code
        ));
        let events = log.0.lock().map_err(|_| "poisoned")?;
        let [event] = events.as_slice() else {
            return Err(format!("unexpected events: {events:?}").into());
        };
        assert_eq!(event.ticket_id, Some(id));
        assert_eq!(event.audit_trace_id, Some(trace));
        assert_eq!(
            event.kind,
            ObservabilityEventKind::PolicyRejected {
                reason: code.to_string(),
            }
        );
    }
    Ok(())
}

/// Admits one peer, then ends its session before the other peer can answer.
async fn revoking_relay(endpoint: noq::Endpoint) -> TestResult<noq::Connection> {
    let connection = endpoint.accept().await.ok_or("no peer")?.await?;
    let (mut send, mut recv) = connection.accept_bi().await?;
    recv.read_to_end(16 * 1024).await?;
    send.write_all(&1_u32.to_be_bytes()).await?;
    send.finish()?;
    send.stopped().await?;
    // Let the peer start its inner handshake. Without this, attaching itself may fail.
    tokio::time::sleep(Duration::from_millis(50)).await;
    connection.close(AppErrorCode::ContentRevoked.as_u32().into(), b"ended");
    Ok(connection)
}

#[tokio::test]
async fn join_reports_why_the_relay_ended_the_session_during_the_handshake() -> TestResult {
    for (local, remote) in [(CLIENT, SERVER), (SERVER, CLIENT)] {
        let endpoint = noq::Endpoint::new(
            build_endpoint_config(),
            Some(
                Identity::from_seed([4; 32])?
                    .server_config(None, build_transport_config(false, ConnectionPath::Direct)?)?,
            ),
            socket()?,
            Arc::new(noq::TokioRuntime),
        )?;
        let signed = ticket(now()?.saturating_add(90), TicketFlags::ALLOW_RELAY_DATA);
        let route = RelayEndpoint {
            role: RelayRole::Rv { rv_id: "loopback" },
            instance: signed.payload.relay_instance,
            public_key: peer(4),
            address: endpoint.local_addr()?,
        };
        let attempt = join(
            socket()?,
            route,
            Identity::from_seed([local; 32])?,
            Trust::new(ISSUER).guards(),
            PeerConnConfig::default(),
            peer(remote),
            signed,
        );
        let (joined, relayed) = Box::pin(timeout(LIMIT, async {
            tokio::join!(attempt, revoking_relay(endpoint))
        }))
        .await?;
        relayed?;
        let error = joined.err().ok_or("joined without a peer")?;
        assert!(
            matches!(
                &error,
                NativeError::Connection(noq::ConnectionError::ApplicationClosed(close))
                    if close.error_code == AppErrorCode::ContentRevoked.as_u32().into()
            ),
            "{error:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn oversized_relay_ticket_fails_before_contacting_rv() -> TestResult {
    let mut payload = ticket(now()?.saturating_add(90), TicketFlags::ALLOW_RELAY_DATA).payload;
    payload.relay_target = RelayTarget::Rv {
        rv_id: "x".repeat(16 * 1024),
    };
    let silent = socket()?;
    let relay = RelayEndpoint {
        role: RelayRole::Rv {
            rv_id: &"x".repeat(16 * 1024),
        },
        instance: payload.relay_instance,
        public_key: peer(4),
        address: silent.local_addr()?,
    };
    let signed = SignedTicket::sign(
        "loopback".into(),
        payload,
        &SigningKey::from_bytes(&[ISSUER; 32]),
    );
    let attempt = join(
        socket()?,
        relay,
        Identity::from_seed([CLIENT; 32])?,
        Trust::new(ISSUER).guards(),
        PeerConnConfig::default(),
        peer(SERVER),
        signed,
    );
    assert!(matches!(
        timeout(LIMIT, attempt).await?,
        Err(NativeError::TooLong)
    ));
    Ok(())
}

#[tokio::test]
async fn both_sides_check_issuer_peer_time_and_policy() -> TestResult {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &trust)?;
    let server = direct(SERVER, &Trust::new(8))?;
    let addr = server.local_addr()?;
    let mut forged = fresh()?;
    forged.signature = [0; 64];
    for (remote, invalid) in [
        (peer(SERVER), forged),
        (peer(CLIENT), fresh()?),
        (peer(SERVER), ticket(now()?, TicketFlags::empty())),
    ] {
        assert!(matches!(
            client.connect(addr, remote, invalid).await,
            Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
        ));
    }
    let valid = fresh()?;
    let (outbound, inbound) = timeout(LIMIT, async {
        tokio::join!(client.connect(addr, peer(SERVER), valid), server.accept())
    })
    .await?;
    assert!(matches!(
        outbound,
        Err(NativeError::Connection(_) | NativeError::Read(_))
    ));
    assert!(matches!(
        inbound,
        Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
    ));

    let policy = Trust::new(ISSUER);
    policy.revoked.store(true, Ordering::Release);
    let denied = direct(SERVER, &policy)?;
    let address = denied.local_addr()?;
    let valid = fresh()?;
    let (outbound, inbound) = timeout(LIMIT, async {
        tokio::join!(
            client.connect(address, peer(SERVER), valid),
            denied.accept()
        )
    })
    .await?;
    assert!(outbound.is_err());
    assert!(matches!(
        inbound,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));

    trust.forbid_udp.store(true, Ordering::Release);
    assert!(matches!(
        client.connect(addr, peer(SERVER), fresh()?).await,
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    assert!(matches!(
        NativeEndpoint::from_udp(
            socket()?,
            Identity::from_seed([CLIENT; 32])?,
            trust.guards(),
            PeerConnConfig::default()
        ),
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    Ok(())
}

#[tokio::test]
async fn idle_listener_wakes_when_host_withdraws_udp_permission() -> TestResult {
    let trust = Trust::new(ISSUER);
    let server = direct(SERVER, &trust)?;
    let wait = async {
        tokio::join!(
            biased;
            server.accept(),
            async { trust.forbid_udp.store(true, Ordering::Release) },
        )
    };
    let (result, ()) = tokio::select! {
        biased;
        () = tokio::time::sleep(LIMIT) => return Err("idle listener did not wake".into()),
        result = wait => result,
    };
    assert!(matches!(
        result,
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    Ok(())
}

#[tokio::test]
async fn withdrawing_udp_while_waiting_for_a_ticket_stops_admission() -> TestResult {
    let trust = Trust::new(ISSUER);
    let server = direct(SERVER, &trust)?;
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        socket()?,
        Arc::new(noq::TokioRuntime),
    )?;
    let remote = peer(SERVER);
    let tls = Identity::from_seed([CLIENT; 32])?.client_config(
        remote,
        build_transport_config(true, ConnectionPath::Direct)?,
    )?;
    let connecting = raw.connect_with(
        tls,
        server.local_addr()?,
        &rpk_sni_for_peer(remote)?.to_str(),
    )?;
    let mut inbound = std::pin::pin!(server.accept());
    let _connection = tokio::select! {
        result = timeout(LIMIT, async {
            let connection = connecting.await?;
            connection.handshake_confirmed().await?;
            TestResult::Ok(connection)
        }) => result??,
        result = &mut inbound => return Err(format!("early admission: {result:?}").into()),
    };
    trust.forbid_udp.store(true, Ordering::Release);
    assert!(matches!(
        timeout(LIMIT, inbound).await?,
        Err(NativeError::Path(PathError::NativeUdpForbidden))
    ));
    Ok(())
}

#[tokio::test]
async fn revocation_wakes_blocked_operations_and_retires_lease() -> TestResult {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &trust)?;
    let server = direct(SERVER, &Trust::new(ISSUER))?;
    let (a, b) = sessions(&client, &server, fresh()?).await?;
    let mut stream = a.open_bi().await?;
    stream.write_all(b"wait").await?;
    let held = timeout(LIMIT, b.accept_bi()).await??;
    let queued = a.authorization_check();
    // Poll every I/O future once before revoking. No network input or synthetic wakeup.
    let (datagram, read, accept, ()) = timeout(LIMIT, async {
        tokio::join!(
            biased;
            a.read_datagram(),
            stream.read_to_end(16),
            a.accept_bi(),
            async { trust.revoked.store(true, Ordering::Release) },
        )
    })
    .await?;
    for error in [
        datagram.err(),
        read.err(),
        accept.err(),
        a.ticket().err(),
        queued.check().err(),
    ] {
        assert!(matches!(
            error,
            Some(NativeError::Path(PathError::AuthorizationDenied {
                code: AppErrorCode::ContentRevoked,
                ..
            }))
        ));
    }
    trust.revoked.store(false, Ordering::Release);
    assert!(matches!(
        a.ticket(),
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    assert!(a.max_datagram_size().is_none());
    let after_drop = b.authorization_check();
    // Until the peer's denial has arrived.
    assert!(timeout(LIMIT, b.accept_bi()).await?.is_err());
    drop(held);
    drop(b);
    // The peer's denial came first. Dropping this end does not replace the cause.
    let error = after_drop.check().err().ok_or("the session goes on")?;
    let NativeError::Connection(noq::ConnectionError::ApplicationClosed(close)) = &error else {
        return Err(error.into());
    };
    assert_eq!(
        close.error_code,
        AppErrorCode::ContentRevoked.as_u32().into()
    );
    Ok(())
}

#[tokio::test]
async fn expiry_interrupts_wait_without_new_network_data() -> TestResult {
    let client = direct(CLIENT, &Trust::new(ISSUER))?;
    let server = direct(SERVER, &Trust::new(ISSUER))?;
    let expiry = now()?.saturating_add(2);
    let (a, _b) = sessions(&client, &server, ticket(expiry, TicketFlags::empty())).await?;
    assert!(matches!(
        timeout(LIMIT, a.read_datagram()).await?,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::PolicyDenied,
            ..
        }))
    ));
    assert!(now()? >= expiry);
    assert!(a.open_bi().await.is_err());
    Ok(())
}

#[tokio::test]
async fn revoked_ticket_interrupts_unanswered_handshake() -> TestResult {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &trust)?;
    let silent = socket()?;
    let pending = client.connect(silent.local_addr()?, peer(SERVER), fresh()?);
    let (outbound, ()) = timeout(LIMIT, async {
        tokio::join!(
            biased;
            pending,
            async { trust.revoked.store(true, Ordering::Release) }
        )
    })
    .await?;
    assert!(matches!(
        outbound,
        Err(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    Ok(())
}

#[tokio::test]
async fn an_initial_that_never_answers_does_not_hold_up_the_next_peer() -> TestResult {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &trust)?;
    let server = direct(SERVER, &trust)?;
    let address = server.local_addr()?;
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        socket()?,
        Arc::new(noq::TokioRuntime),
    )?;
    // Like a forged source address: it sends one genuine Initial and ignores the reply.
    let silent = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let remote = peer(SERVER);
    let _connecting = raw.connect_with(
        Identity::from_seed([7; 32])?.client_config(
            remote,
            build_transport_config(true, ConnectionPath::Direct)?,
        )?,
        silent.local_addr()?,
        &rpk_sni_for_peer(remote)?.to_str(),
    )?;
    let mut initial = [0; 2048];
    let (len, _) = timeout(LIMIT, silent.recv_from(&mut initial)).await??;
    silent
        .send_to(initial.get(..len).ok_or("truncated Initial")?, address)
        .await?;
    // One call at a time, as in a sequential accept loop. The handshake limit is 10 s.
    let valid = fresh()?;
    let (a, b) = timeout(Duration::from_secs(2), async {
        tokio::try_join!(client.connect(address, remote, valid), server.accept())
    })
    .await??;
    assert_eq!(a.ticket()?, b.ticket()?);
    Ok(())
}

#[derive(Clone, Copy)]
enum Ending {
    WrongAck,
    Revoked,
    Abandoned,
}

/// Ends a dial that waits for its acknowledgement. Returns its error, unless the caller
/// abandoned it, and the close code that the responder received.
async fn unacknowledged_dial(ending: Ending) -> TestResult<(Option<NativeError>, u64)> {
    let trust = Trust::new(ISSUER);
    let client = direct(CLIENT, &trust)?;
    let tls = Identity::from_seed([SERVER; 32])?.server_config(
        Some(peer(CLIENT)),
        build_transport_config(true, ConnectionPath::Direct)?,
    )?;
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        Some(tls),
        socket()?,
        Arc::new(noq::TokioRuntime),
    )?;
    let address = raw.local_addr()?;
    let valid = fresh()?;
    let expected = valid.encode();
    let abandon = tokio::sync::Notify::new();
    let exchange = async {
        let connection = raw.accept().await.ok_or("raw listener closed")?.await?;
        let (mut send, mut recv) = connection.accept_bi().await?;
        assert_eq!(u64::from(recv.id()), 0);
        assert_eq!(
            recv.read_to_end(16 * 1024).await?.as_slice(),
            expected.as_ref()
        );
        match ending {
            Ending::WrongAck => {
                send.write_all(&[0; 32]).await?;
                send.finish()?;
            }
            Ending::Revoked => trust.revoked.store(true, Ordering::Release),
            Ending::Abandoned => abandon.notify_one(),
        }
        match connection.closed().await {
            noq::ConnectionError::ApplicationClosed(close) => {
                TestResult::Ok(close.error_code.into_inner())
            }
            other => Err(other.into()),
        }
    };
    let dial = async {
        tokio::select! {
            result = client.connect(address, peer(SERVER), valid) => {
                result.err().map(Some).ok_or("unexpected admission")
            }
            () = abandon.notified() => Ok(None),
        }
    };
    let (outbound, code) = timeout(LIMIT, async { tokio::join!(dial, exchange) }).await?;
    Ok((outbound?, code?))
}

#[tokio::test]
async fn client_requires_ticket_bound_acknowledgement() -> TestResult {
    let (error, code) = unacknowledged_dial(Ending::WrongAck).await?;
    assert!(matches!(error, Some(NativeError::Quarantine)));
    assert_eq!(code, u64::from(AppErrorCode::PolicyDenied.as_u32()));
    Ok(())
}

#[tokio::test]
async fn revocation_interrupts_pending_acknowledgement() -> TestResult {
    let (error, code) = unacknowledged_dial(Ending::Revoked).await?;
    assert!(matches!(
        error,
        Some(NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        }))
    ));
    assert_eq!(code, u64::from(AppErrorCode::ContentRevoked.as_u32()));
    Ok(())
}

#[tokio::test]
async fn abandoned_dial_closes_its_connection_without_a_denial() -> TestResult {
    let (error, code) = unacknowledged_dial(Ending::Abandoned).await?;
    assert!(error.is_none());
    assert_eq!(code, 0);
    Ok(())
}

enum BadOpening {
    Trailing,
    TooLong,
    EarlyDatagram,
    NoFin,
    WithholdCredit,
}

async fn bad_opening(mode: BadOpening) -> TestResult<NativeError> {
    let trust = Trust::new(ISSUER);
    let server = NativeEndpoint::from_udp(
        socket()?,
        Identity::from_seed([SERVER; 32])?,
        trust.guards(),
        PeerConnConfig {
            quarantine: QuarantineConfig {
                auth_timeout_ms: 500,
                ..QuarantineConfig::default()
            },
            ..PeerConnConfig::default()
        },
    )?;
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        socket()?,
        Arc::new(noq::TokioRuntime),
    )?;
    let client = Identity::from_seed([CLIENT; 32])?;
    let remote = peer(SERVER);
    let mut transport = build_transport_config(true, ConnectionPath::Direct)?;
    transport.max_concurrent_bidi_streams(noq::VarInt::from_u32(0));
    let tls = client.client_config(remote, transport)?;
    let connect = raw.connect_with(
        tls,
        server.local_addr()?,
        &rpk_sni_for_peer(remote)?.to_str(),
    )?;
    let bytes = fresh()?.encode();
    let exchange = async {
        let connection = connect.await?;
        connection.handshake_confirmed().await?;
        let (mut send, mut recv) = connection.open_bi().await?;
        match mode {
            BadOpening::EarlyDatagram => connection.send_datagram(Bytes::from_static(b"early"))?,
            BadOpening::TooLong => {
                send.write_all(&vec![0; 16 * 1024 + 1]).await?;
                send.finish()?;
            }
            BadOpening::Trailing => {
                send.write_all(&bytes).await?;
                send.write_all(b"extra").await?;
                send.finish()?;
            }
            BadOpening::NoFin => send.write_all(&bytes).await?,
            BadOpening::WithholdCredit => {
                send.write_all(&bytes).await?;
                send.finish()?;
                assert_eq!(recv.read_to_end(32).await?.len(), 32);
                trust.revoked.store(true, Ordering::Release);
            }
        }
        let reason = connection.closed().await;
        assert!(matches!(reason, noq::ConnectionError::ApplicationClosed(_)));
        TestResult::Ok(())
    };
    let (inbound, sent) = timeout(LIMIT, async { tokio::join!(server.accept(), exchange) }).await?;
    sent?;
    inbound
        .err()
        .ok_or_else(|| "unexpectedly admitted a malformed stream".into())
}

#[tokio::test]
async fn revocation_interrupts_server_waiting_for_stream_credit() -> TestResult {
    assert!(matches!(
        bad_opening(BadOpening::WithholdCredit).await?,
        NativeError::Path(PathError::AuthorizationDenied {
            code: AppErrorCode::ContentRevoked,
            ..
        })
    ));
    Ok(())
}

#[tokio::test]
async fn quarantine_rejects_extra_oversized_early_and_incomplete_messages() -> TestResult {
    assert!(matches!(
        bad_opening(BadOpening::Trailing).await?,
        NativeError::Ticket(ProtoError::TrailingBytes { .. })
    ));
    assert!(matches!(
        bad_opening(BadOpening::TooLong).await?,
        NativeError::TooLong
    ));
    assert!(matches!(
        bad_opening(BadOpening::EarlyDatagram).await?,
        NativeError::Quarantine
    ));
    assert!(matches!(
        bad_opening(BadOpening::NoFin).await?,
        NativeError::AuthorizationTimeout
    ));
    Ok(())
}
