use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::relay_control::{ATTACH, HopKeys};
use fluxlink_path::rpk::Identity;
use fluxlink_proto::control::{
    PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_proto::wire::RelayHeader;
use fluxlink_relay::NoopAuditSink;
use tokio::sync::oneshot;

use super::{
    Activation, Command, Controller, KeyRegistration, MAX_COMMAND, RelayStatus, ServiceError, codec,
};
use crate::registry::{Grant, Registration, Registry, Shared};
use crate::{RelayServer, RvConfig};

const INSTANCE: [u8; 16] = [0x42; 16];

fn key(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: SigningKey::from_bytes(&[seed; 32]).verifying_key(),
    }
}

fn policy(entries: Vec<RevocationEntry>, id: &str) -> PolicyEnvelope {
    PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 0x1020,
            base_sequence: None,
            min_policy_epoch: 7,
            issued_at: 124,
            expires_at: 150,
        },
        entries,
        id.into(),
        &SigningKey::from_bytes(&[2; 32]),
    )
}

fn activation() -> Activation {
    Activation {
        rv_id: "中继-1".into(),
        min_sequence: 0x1020,
        min_epoch: 7,
        ticket_key: key("ticket", 1),
        policy_key: key("policy", 2),
        snapshot: policy(Vec::new(), "policy"),
    }
}

fn check_frame(mut wire: Vec<u8>, expected: &Command) -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(&Command::decode(&wire)?, expected);
    for len in 0..wire.len() {
        assert!(
            Command::decode(wire.get(..len).ok_or("prefix")?).is_err(),
            "accepted prefix {len}"
        );
    }
    wire.push(0);
    assert!(Command::decode(&wire).is_err());
    Ok(())
}

#[test]
fn commands_require_exact_fields_and_fin() -> Result<(), Box<dyn std::error::Error>> {
    let start = activation();
    let mut wire = codec::activation_header(&start)?;
    assert!(
        wire.starts_with(b"\x10\x08\xe4\xb8\xad\xe7\xbb\xa7-1\x00\x00\x00\x00\x00\x00\x10\x20")
    );
    wire.extend_from_slice(&start.snapshot.encode());
    check_frame(wire, &Command::Activate(Box::new(start)))?;

    let envelope = policy(Vec::new(), "policy");
    let mut wire = codec::apply_header(INSTANCE)?;
    wire.extend_from_slice(&envelope.encode());
    check_frame(
        wire,
        &Command::Apply {
            instance: INSTANCE,
            envelope,
        },
    )?;
    let key = key(&"k".repeat(255), 3);
    check_frame(
        codec::registration_header(INSTANCE, &key)?,
        &Command::Register {
            instance: INSTANCE,
            key,
        },
    )?;
    check_frame(vec![0x13], &Command::Status)?;
    Ok(())
}

#[test]
fn peer_and_unknown_tags_never_dispatch_as_admin() -> Result<(), Box<dyn std::error::Error>> {
    let mut wire = codec::registration_header(INSTANCE, &key("issuer", 3))?;
    for tag in [0x00, 0x01, 0x0f, 0x13, 0x14, 0xff] {
        *wire.first_mut().ok_or("tag")? = tag;
        assert!(matches!(
            Command::decode(&wire),
            Err(ServiceError::InvalidCommand)
        ));
    }
    Ok(())
}

#[test]
fn rejects_bad_identifiers_keys_and_generations() -> Result<(), Box<dyn std::error::Error>> {
    let mut start = activation();
    start.rv_id = "r".repeat(255);
    let mut wire = codec::activation_header(&start)?;
    wire.extend_from_slice(&start.snapshot.encode());
    assert!(matches!(Command::decode(&wire)?, Command::Activate(_)));
    start.rv_id.push('r');
    assert!(codec::activation_header(&start).is_err());
    start.rv_id.clear();
    assert!(codec::activation_header(&start).is_err());
    assert!(codec::apply_header([0; 16]).is_err());
    assert!(codec::registration_header([0; 16], &start.ticket_key).is_err());
    for id in [String::new(), "é".repeat(128)] {
        assert!(codec::registration_header(INSTANCE, &key(&id, 3)).is_err());
        let mut apply = codec::apply_header(INSTANCE)?;
        apply.extend_from_slice(&policy(Vec::new(), &id).encode());
        assert!(matches!(
            Command::decode(&apply),
            Err(ServiceError::InvalidCommand)
        ));
    }
    for (instance, field, raw) in [
        (INSTANCE, [0].as_slice(), *start.ticket_key.key.as_bytes()),
        (INSTANCE, &[1, 0xff], *start.ticket_key.key.as_bytes()),
        (INSTANCE, &[1, b'a'], [0; 32]),
        ([0; 16], &[1, b'a'], *start.ticket_key.key.as_bytes()),
    ] {
        let mut register = vec![0x12];
        register.extend_from_slice(&instance);
        register.extend_from_slice(field);
        register.extend_from_slice(&raw);
        assert!(matches!(
            Command::decode(&register),
            Err(ServiceError::InvalidCommand)
        ));
    }
    Ok(())
}

#[test]
fn maximum_command_includes_instance_and_tag() -> Result<(), Box<dyn std::error::Error>> {
    let with_reason = |reason| {
        policy(
            vec![RevocationEntry {
                target: PolicyTarget::SigningKeyId("expired".into()),
                action: PolicyAction::Revoke,
                reason,
            }],
            "policy",
        )
    };
    let mut wire = codec::apply_header(INSTANCE)?;
    let overhead = with_reason(String::new()).encode().len();
    let room = MAX_COMMAND
        .checked_sub(wire.len())
        .and_then(|n| n.checked_sub(overhead))
        .ok_or("frame overhead")?;
    let envelope = with_reason("r".repeat(room));
    wire.extend_from_slice(&envelope.encode());
    assert_eq!(wire.len(), MAX_COMMAND);
    assert!(matches!(Command::decode(&wire)?, Command::Apply { .. }));
    // The same valid envelope exceeds the command budget with activation framing.
    let mut larger = codec::activation_header(&activation())?;
    larger.extend_from_slice(&envelope.encode());
    assert!(matches!(
        Command::decode(&larger),
        Err(ServiceError::InvalidCommand)
    ));
    Ok(())
}

#[test]
fn status_rejects_short_extended_or_ambiguous_replies() -> Result<(), Box<dyn std::error::Error>> {
    assert_eq!(RelayStatus::decode(&[0; 42])?, RelayStatus::default());
    assert!(matches!(
        RelayStatus::decode(&[1]),
        Err(ServiceError::Rejected)
    ));
    for bad in [[1, 0].as_slice(), &[2], &[0; 43]] {
        assert!(matches!(
            RelayStatus::decode(bad),
            Err(ServiceError::InvalidCommand)
        ));
    }
    let status = RelayStatus {
        instance: INSTANCE,
        sequence: u64::MAX,
        active_sessions: 0x102,
        pending_peers: 4,
        policy_current: true,
    };
    let mut wire = status.encode();
    assert_eq!(RelayStatus::decode(&wire)?, status);
    for len in 0..wire.len() {
        assert!(RelayStatus::decode(wire.get(..len).ok_or("status prefix")?).is_err());
    }
    *wire.last_mut().ok_or("current flag")? = 2;
    assert!(RelayStatus::decode(&wire).is_err());
    let incoherent = RelayStatus {
        instance: [0; 16],
        ..status
    };
    assert!(RelayStatus::decode(&incoherent.encode()).is_err());
    let unavailable = RelayStatus {
        policy_current: false,
        ..status
    };
    assert!(RelayStatus::decode(&unavailable.encode()).is_err());
    Ok(())
}

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
type Pending = (Registration, oneshot::Receiver<Grant>);

fn activated() -> Test<Shared> {
    let config = RvConfig {
        max_sessions: 1,
        max_replay_entries: 1,
        ..RvConfig::default()
    };
    let mut registry = Registry::new(config, Box::new(NoopAuditSink));
    registry.command(
        Command::Activate(Box::new(activation())),
        Some(INSTANCE),
        124,
    )?;
    Ok(Arc::new(Mutex::new(registry)))
}

fn command(registry: &Shared, request: Command, now: i64) -> Test<RelayStatus> {
    Ok(registry
        .lock()
        .map_err(|_| "registry lock")?
        .command(request, None, now)?)
}

fn peer(seed: u8) -> PeerId {
    PeerId(
        SigningKey::from_bytes(&[seed; 32])
            .verifying_key()
            .to_bytes(),
    )
}

fn ticket(id: u8, instance: [u8; 16], issued_at: i64, expires_at: i64) -> SignedTicket {
    SignedTicket::sign(
        "ticket".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([id; 16]),
            audit_trace_id: AuditTraceId([9; 16]),
            app_id: 1,
            policy_epoch: 7,
            flags: TicketFlags::ALLOW_RELAY_DATA,
            initiator_pk: peer(3),
            responder_pk: peer(4),
            relay_target: RelayTarget::Rv {
                rv_id: "中继-1".into(),
            },
            relay_instance: instance,
            binding: None,
            relay_quota_bytes: 4,
            punch_budget: 0,
            issued_at,
            expires_at,
            app_scope: 2,
            app_claims: Vec::new(),
        },
        &SigningKey::from_bytes(&[1; 32]),
    )
}

fn address(seed: u8) -> SocketAddr {
    SocketAddr::from((
        Ipv4Addr::LOCALHOST,
        8000_u16.saturating_add(u16::from(seed)),
    ))
}

fn park(
    registry: &Shared,
    seed: u8,
    id: u8,
    expiry: i64,
    now: i64,
) -> Result<Pending, ServiceError> {
    Registration::begin(
        registry,
        peer(seed),
        address(seed),
        ticket(id, INSTANCE, 124, expiry),
        || Ok(now),
        |_| {
            Ok(HopKeys {
                to_relay: [seed; 32],
                from_relay: [seed.saturating_add(10); 32],
            })
        },
    )
}

#[test]
fn peer_expiring_before_registration_acquires_the_lock_cannot_pair() -> Test {
    let registry = activated()?;
    let (_waiting, mut response) = park(&registry, 3, 1, 125, 124)?;
    let result = Registration::begin(
        &registry,
        peer(4),
        address(4),
        ticket(1, INSTANCE, 124, 125),
        || {
            assert!(matches!(
                registry.try_lock(),
                Err(std::sync::TryLockError::WouldBlock)
            ));
            Ok(125)
        },
        |_| {
            Ok(HopKeys {
                to_relay: [4; 32],
                from_relay: [14; 32],
            })
        },
    );
    assert!(matches!(
        result,
        Err(ServiceError::Relay(
            fluxlink_relay::RelayError::TicketExpired {
                expires_at: 125,
                now: 125
            }
        ))
    ));
    assert!(matches!(
        response.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    let status = command(&registry, Command::Status, 125)?;
    assert_eq!((status.active_sessions, status.pending_peers), (0, 0));
    Ok(())
}

#[test]
fn replacing_an_expired_pair_wakes_only_its_controls() -> Test {
    let registry = activated()?;
    let (a, mut at_a) = park(&registry, 3, 1, 125, 124)?;
    let (b, mut at_b) = park(&registry, 4, 1, 125, 124)?;
    let retired = [at_a.try_recv()?, at_b.try_recv()?];
    let (_new_b, mut second) = park(&registry, 4, 2, 149, 125)?;
    for grant in retired {
        assert!(grant.ended.has_changed().is_err());
    }
    let (_new_a, mut replacement) = park(&registry, 3, 2, 149, 125)?;
    let (to_a, to_b) = (replacement.try_recv()?, second.try_recv()?);
    drop((a, b));
    assert!(!to_a.ended.has_changed()?);
    assert!(!to_b.ended.has_changed()?);
    let mut state = registry.lock().map_err(|_| "registry lock")?;
    let mut frame = RelayHeader::seal_frame(&[4; 32], to_b.id.0, 1, b"test")?.to_vec();
    assert_eq!(state.route(address(4), &mut frame, 125)?, address(3));
    let (header, body) = RelayHeader::decode_frame(&frame)?;
    assert_eq!(header.session_id, to_a.id.0);
    assert!(header.verify_hop_tag(&[13; 32], body));
    let mut over = RelayHeader::seal_frame(&[3; 32], to_a.id.0, 2, b"x")?.to_vec();
    assert!(matches!(
        state.route(address(3), &mut over, 125),
        Err(ServiceError::Relay(
            fluxlink_relay::RelayError::QuotaExhausted { .. }
        ))
    ));
    assert!(to_a.ended.has_changed().is_err());
    assert!(to_b.ended.has_changed().is_err());
    Ok(())
}

#[test]
fn cancel_before_or_after_publication_never_owns_the_replacement() -> Test {
    let registry = activated()?;
    let (old, cancelled) = park(&registry, 3, 1, 148, 124)?;
    drop(cancelled);
    let (_live, mut response) = park(&registry, 3, 1, 148, 124)?;
    drop(old);
    assert!(matches!(
        park(&registry, 3, 1, 148, 124),
        Err(ServiceError::Rejected)
    ));
    assert!(matches!(
        park(&registry, 4, 1, 149, 124),
        Err(ServiceError::Rejected)
    ));
    assert_eq!(command(&registry, Command::Status, 124)?.pending_peers, 1);
    let (other, _queued) = park(&registry, 4, 1, 148, 124)?;
    drop(other);
    assert!(response.try_recv()?.ended.has_changed().is_err());
    let status = command(&registry, Command::Status, 124)?;
    assert_eq!((status.active_sessions, status.pending_peers), (0, 0));
    Ok(())
}

#[test]
fn lost_capacity_rejects_both_halves_of_the_same_ticket() -> Test {
    let registry = activated()?;
    let (_waiting, mut reply) = park(&registry, 3, 1, 149, 124)?;
    let _first = park(&registry, 3, 2, 149, 124)?;
    let _second = park(&registry, 4, 2, 149, 124)?;
    assert!(matches!(
        park(&registry, 4, 1, 149, 124),
        Err(ServiceError::Relay(
            fluxlink_relay::RelayError::LedgerCapacityExceeded { capacity: 1 }
        ))
    ));
    assert!(matches!(
        reply.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    let status = command(&registry, Command::Status, 124)?;
    assert_eq!((status.active_sessions, status.pending_peers), (1, 0));
    Ok(())
}

#[test]
fn pending_limit_releases_expired_slots_before_the_timer_tick() -> Test {
    let registry = activated()?;
    let pending = (1..=8)
        .map(|id| park(&registry, 3, id, 125, 124))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(
        park(&registry, 3, 9, 149, 124),
        Err(ServiceError::Unavailable)
    ));
    let _new = park(&registry, 3, 9, 149, 125)?;
    for (_lease, mut response) in pending {
        assert!(matches!(
            response.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));
    }
    assert_eq!(command(&registry, Command::Status, 125)?.pending_peers, 1);
    Ok(())
}

#[test]
fn snapshot_after_a_gap_does_not_restore_parked_peers_or_rewind_status() -> Test {
    let registry = activated()?;
    let (_lease, mut reply) = park(&registry, 3, 1, 190, 149)?;
    let renewed = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 0x1021,
            base_sequence: None,
            min_policy_epoch: 7,
            issued_at: 150,
            expires_at: 180,
        },
        Vec::new(),
        "policy".into(),
        &SigningKey::from_bytes(&[2; 32]),
    );
    let status = command(
        &registry,
        Command::Apply {
            instance: INSTANCE,
            envelope: renewed,
        },
        150,
    )?;
    assert!(status.policy_current);
    assert_eq!(status.pending_peers, 0);
    assert!(matches!(
        reply.try_recv(),
        Err(oneshot::error::TryRecvError::Closed)
    ));
    assert_eq!(command(&registry, Command::Status, 149)?, status);
    let _new = park(&registry, 3, 2, 190, 179)?;
    let expired = command(
        &registry,
        Command::Register {
            instance: INSTANCE,
            key: key("rotated", 5),
        },
        180,
    )?;
    assert_eq!(expired.pending_peers, 0);
    assert!(!expired.policy_current);
    assert_eq!(command(&registry, Command::Status, 179)?, expired);
    Ok(())
}

#[test]
fn epoch_sequence_rule_is_validated_at_activation_apply_and_relay_admission() -> Test {
    let config = || RvConfig {
        max_sessions: 1,
        max_replay_entries: 1,
        ..RvConfig::default()
    };
    let mut low_floor = activation();
    low_floor.min_epoch = 0x1021;
    let mut rejected = Registry::new(config(), Box::new(NoopAuditSink));
    assert!(matches!(
        rejected.command(Command::Activate(Box::new(low_floor)), Some(INSTANCE), 124),
        Err(ServiceError::Rejected)
    ));
    let mut inflated = activation();
    inflated.snapshot = PolicyEnvelope::sign(
        PolicyRevision {
            min_policy_epoch: 0x1021,
            ..inflated.snapshot.revision
        },
        Vec::new(),
        "policy".into(),
        &SigningKey::from_bytes(&[2; 32]),
    );
    let mut rejected = Registry::new(config(), Box::new(NoopAuditSink));
    assert!(matches!(
        rejected.command(Command::Activate(Box::new(inflated)), Some(INSTANCE), 124),
        Err(ServiceError::Rejected)
    ));

    let registry = activated()?;
    let inconsistent = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 0x1021,
            base_sequence: Some(0x1020),
            min_policy_epoch: 0x1022,
            issued_at: 124,
            expires_at: 150,
        },
        Vec::new(),
        "policy".into(),
        &SigningKey::from_bytes(&[2; 32]),
    );
    let result = registry.lock().map_err(|_| "registry lock")?.command(
        Command::Apply {
            instance: INSTANCE,
            envelope: inconsistent,
        },
        None,
        124,
    );
    assert!(matches!(result, Err(ServiceError::Rejected)));
    assert!(command(&registry, Command::Status, 124)?.policy_current);

    let mut payload = ticket(1, INSTANCE, 124, 149).payload;
    payload.policy_epoch = 0x1021;
    let ahead = SignedTicket::sign("ticket".into(), payload, &SigningKey::from_bytes(&[1; 32]));
    assert!(matches!(
        Registration::begin(
            &registry,
            peer(3),
            address(3),
            ahead,
            || Ok(124),
            |_| {
                Ok(HopKeys {
                    to_relay: [3; 32],
                    from_relay: [13; 32],
                })
            },
        ),
        Err(ServiceError::Rejected)
    ));
    Ok(())
}

#[tokio::test]
async fn stopping_attach_stream_releases_waiter_without_client_disconnect() -> Test {
    let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
    let socket = bind()?;
    let addr = socket.local_addr()?;
    let server = RelayServer::new(
        RvConfig {
            udp_listen: addr,
            ws_listen: None,
            controller: Some(peer(5)),
            ..RvConfig::default()
        },
        socket,
        &Identity::from_seed([6; 32])?,
        Box::new(NoopAuditSink),
    )?;
    let exercise = async {
        let admin =
            Controller::connect(bind()?, &Identity::from_seed([5; 32])?, addr, peer(6)).await?;
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let mut start = activation();
        start.snapshot = PolicyEnvelope::sign(
            PolicyRevision {
                issued_at: now,
                expires_at: now.saturating_add(60),
                ..start.snapshot.revision
            },
            Vec::new(),
            "policy".into(),
            &SigningKey::from_bytes(&[2; 32]),
        );
        let active = admin.activate(&start).await?;
        let client =
            Controller::connect(bind()?, &Identity::from_seed([3; 32])?, addr, peer(6)).await?;
        let (mut send, mut recv) = client.connection.open_bi().await?;
        send.write_all(&[ATTACH]).await?;
        send.write_chunk(ticket(1, active.instance, now, now.saturating_add(60)).encode())
            .await?;
        send.finish()?;
        loop {
            if admin.status().await?.pending_peers == 1 {
                break;
            }
            tokio::task::yield_now().await;
        }
        recv.stop(noq::VarInt::from_u32(1))?;
        client.connection.closed().await;
        assert_eq!(admin.status().await?.pending_peers, 0);
        Test::Ok(())
    };
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("relay stopped during pairing".into())
        }
        result = tokio::time::timeout(Duration::from_secs(5), exercise) => result?,
    }
}
