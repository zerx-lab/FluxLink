use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::mux::multiplex;
use fluxlink_path::native::{NativeEndpoint, NativeError, SessionGuards};
use fluxlink_path::relay_control::{
    ATTACH, AddressChallenge, HopKeys, MOVED, PEER, PeerAddress, RENEW,
};
use fluxlink_path::rendezvous::{RendezvousError, rendezvous};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ConnectionPath, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_proto::wire::RelayHeader;
use fluxlink_relay::NoopAuditSink;
use fluxlink_sock::{DefaultNetworkPolicy, MappedAddr};
use tokio::sync::{mpsc, oneshot};

use super::{
    Activation, Command, Controller, KeyRegistration, MAX_COMMAND, RelayStatus, ServiceError,
    activation_instance, codec,
};
use crate::registry::{Offer, Registration, Registry, Shared};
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

fn rv(id: &str) -> RelayTarget {
    RelayTarget::Rv { rv_id: id.into() }
}

fn member(relay: u8, static_endpoints: Vec<SocketAddr>) -> RelayTarget {
    RelayTarget::Peer {
        relay_pk: peer(relay),
        static_endpoints,
    }
}

fn activation() -> Activation {
    Activation {
        target: rv("中继-1"),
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
fn member_activation_has_one_exact_encoding() -> Test {
    let mut start = activation();
    start.target = member(
        6,
        vec!["192.0.2.1:443".parse()?, "[2001:db8::1]:8443".parse()?],
    );
    let mut wire = codec::activation_header(&start)?;
    let mut prefix = vec![0x14];
    prefix.extend_from_slice(peer(6).as_bytes());
    prefix.extend_from_slice(b"\x02\x04\xc0\x00\x02\x01\x01\xbb");
    prefix.extend_from_slice(
        b"\x06\x20\x01\x0d\xb8\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x20\xfb",
    );
    prefix.extend_from_slice(b"\x00\x00\x00\x00\x00\x00\x10\x20");
    assert!(wire.starts_with(&prefix));
    wire.extend_from_slice(&start.snapshot.encode());
    check_frame(wire, &Command::Activate(Box::new(start)))
}

#[test]
fn member_activation_rejects_missing_or_ambiguous_endpoints() -> Test {
    let mut start = activation();
    let mapped = b"\x06\0\0\0\0\0\0\0\0\0\0\xff\xff\xc0\x00\x02\x01\x01\xbb".as_slice();
    for (endpoint, encoded) in [
        ("192.0.2.1:0", b"\x04\xc0\x00\x02\x01\0\0".as_slice()),
        ("0.0.0.0:443", b"\x04\0\0\0\0\x01\xbb"),
        ("224.0.0.1:443", b"\x04\xe0\0\0\x01\x01\xbb"),
        ("255.255.255.255:443", b"\x04\xff\xff\xff\xff\x01\xbb"),
        ("[::ffff:192.0.2.1]:443", mapped),
    ] {
        start.target = member(6, vec![endpoint.parse()?]);
        assert!(
            matches!(
                codec::activation_header(&start),
                Err(ServiceError::InvalidCommand)
            ),
            "{endpoint}"
        );
        assert_member_refused(&[&[1], encoded].concat(), &start)?;
    }
    assert_member_refused(&[0], &start)?;
    assert_member_refused(b"\x01\x05\xc0\x00\x02\x01\x01\xbb", &start)?;
    // A scope or a list beyond the count byte cannot be represented, so never drop it.
    let scoped = std::net::SocketAddrV6::new("fe80::1".parse()?, 443, 0, 5).into();
    let labelled = std::net::SocketAddrV6::new("2001:db8::1".parse()?, 443, 5, 0).into();
    let excess = vec!["192.0.2.1:443".parse()?; 256];
    for target in [
        member(6, Vec::new()),
        member(6, vec![scoped]),
        member(6, vec![labelled]),
        member(6, excess),
        RelayTarget::Direct,
    ] {
        start.target = target;
        assert!(matches!(
            codec::activation_header(&start),
            Err(ServiceError::InvalidCommand)
        ));
    }
    Ok(())
}

/// Splice raw endpoint bytes into an otherwise valid member activation.
fn assert_member_refused(endpoints: &[u8], start: &Activation) -> Test {
    let frame = |endpoints: &[u8]| -> Test<Vec<u8>> {
        let mut wire = vec![0x14];
        wire.extend_from_slice(peer(6).as_bytes());
        wire.extend_from_slice(endpoints);
        let tail = codec::activation_header(&activation())?;
        // Skip the tag, the length byte and the eight-byte name of the RV form.
        wire.extend_from_slice(tail.get(10..).ok_or("activation tail")?);
        wire.extend_from_slice(&start.snapshot.encode());
        Ok(wire)
    };
    let valid = frame(b"\x01\x04\xc0\x00\x02\x01\x01\xbb")?;
    assert!(matches!(Command::decode(&valid)?, Command::Activate(_)));
    let refused = Command::decode(&frame(endpoints)?);
    assert!(
        matches!(refused, Err(ServiceError::InvalidCommand)),
        "{endpoints:?}: {refused:?}"
    );
    Ok(())
}

#[test]
fn member_relay_only_activates_under_the_service_identity() -> Test {
    let endpoints = || Ok::<_, std::net::AddrParseError>(vec!["192.0.2.1:443".parse()?]);
    let mut registry = registry(RvConfig::default());
    let mut request = activation();
    request.target = member(7, endpoints()?);
    assert!(matches!(
        registry.command(Command::Activate(Box::new(request)), Some(INSTANCE), 124),
        Err(ServiceError::Relay(
            fluxlink_relay::RelayError::Unauthorized
        ))
    ));
    assert_eq!(
        registry.command(Command::Status, None, 124)?,
        RelayStatus::default()
    );
    let mut request = activation();
    request.target = member(SERVICE, endpoints()?);
    let status = registry.command(Command::Activate(Box::new(request)), Some(INSTANCE), 124)?;
    assert_eq!(status.instance, INSTANCE);
    Ok(())
}

#[test]
fn peer_and_unknown_tags_never_dispatch_as_admin() -> Result<(), Box<dyn std::error::Error>> {
    let mut wire = codec::registration_header(INSTANCE, &key("issuer", 3))?;
    for tag in [0x00, 0x01, 0x0f, 0x13, 0x14, 0x15, 0xff] {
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
    start.target = rv(&"r".repeat(255));
    let mut wire = codec::activation_header(&start)?;
    wire.extend_from_slice(&start.snapshot.encode());
    assert!(matches!(Command::decode(&wire)?, Command::Activate(_)));
    for id in ["r".repeat(256), String::new()] {
        start.target = rv(&id);
        assert!(codec::activation_header(&start).is_err());
    }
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
    // The largest member target shares that budget with its snapshot.
    let mut start = activation();
    start.target = member(6, vec!["[2001:db8::1]:443".parse()?; 255]);
    let header = codec::activation_header(&start)?;
    let room = MAX_COMMAND
        .checked_sub(header.len())
        .and_then(|n| n.checked_sub(overhead))
        .ok_or("member overhead")?;
    for (extra, accepted) in [(0, true), (1, false)] {
        let mut wire = codec::activation_header(&start)?;
        let reason = "r".repeat(room.saturating_add(extra));
        wire.extend_from_slice(&with_reason(reason).encode());
        assert_eq!(wire.len(), MAX_COMMAND.saturating_add(extra));
        assert_eq!(Command::decode(&wire).is_ok(), accepted);
    }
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
type Pending = (Registration, oneshot::Receiver<Offer>);

/// Seed of the identity that the registry under test serves.
const SERVICE: u8 = 6;

fn registry(config: RvConfig) -> Registry {
    Registry::new(config, peer(SERVICE), Box::new(NoopAuditSink))
}

fn activated() -> Test<Shared> {
    let config = RvConfig {
        max_sessions: 1,
        max_replay_entries: 1,
        ..RvConfig::default()
    };
    let mut registry = registry(config);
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
            app_scope: AppScope::DEVICE_LINK,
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
    let retired = [at_a.try_recv()??, at_b.try_recv()??];
    let (_new_b, mut second) = park(&registry, 4, 2, 149, 125)?;
    for grant in retired {
        assert!(grant.ended.has_changed().is_err());
        assert_eq!(*grant.ended.borrow(), Some(AppErrorCode::PolicyDenied));
    }
    let (_new_a, mut replacement) = park(&registry, 3, 2, 149, 125)?;
    let (to_a, to_b) = (replacement.try_recv()??, second.try_recv()??);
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
    let left = response.try_recv()??.ended;
    assert!(left.has_changed().is_err());
    // The other peer left. The relay must not report that as a denial.
    assert_eq!(*left.borrow(), None);
    let status = command(&registry, Command::Status, 124)?;
    assert_eq!((status.active_sessions, status.pending_peers), (0, 0));
    Ok(())
}

#[test]
fn a_waiting_peer_learns_the_revocation_that_a_new_attach_would() -> Test {
    let registry = activated()?;
    let (_waiting, mut reply) = park(&registry, 3, 1, 149, 124)?;
    let (_other, mut unrelated) = park(&registry, 3, 2, 149, 124)?;
    let envelope = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 0x1021,
            base_sequence: Some(0x1020),
            min_policy_epoch: 7,
            issued_at: 124,
            expires_at: 150,
        },
        vec![RevocationEntry {
            target: PolicyTarget::Ticket(TicketId([1; 16])),
            action: PolicyAction::Revoke,
            reason: "withdrawn".into(),
        }],
        "policy".into(),
        &SigningKey::from_bytes(&[2; 32]),
    );
    let instance = INSTANCE;
    let status = command(&registry, Command::Apply { instance, envelope }, 124)?;
    assert_eq!(status.pending_peers, 1);
    let Err(ServiceError::Relay(fresh)) = park(&registry, 3, 1, 149, 124) else {
        return Err("a revoked ticket was admitted".into());
    };
    let Err(ServiceError::Relay(told)) = reply.try_recv()? else {
        return Err("the waiting peer was paired".into());
    };
    assert!(matches!(told, fluxlink_relay::RelayError::Revoked { .. }));
    assert_eq!(told, fresh);
    assert!(matches!(
        unrelated.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    Ok(())
}

#[test]
fn a_clock_rollback_keeps_the_waiting_peer() -> Test {
    let registry = activated()?;
    let (_waiting, mut reply) = park(&registry, 3, 1, 149, 124)?;
    assert_eq!(command(&registry, Command::Status, 134)?.pending_peers, 1);
    assert!(matches!(
        park(&registry, 4, 1, 149, 130),
        Err(ServiceError::Relay(
            fluxlink_relay::RelayError::ClockRollback
        ))
    ));
    assert!(matches!(
        reply.try_recv(),
        Err(oneshot::error::TryRecvError::Empty)
    ));
    // The clock has caught up.
    let (_other, mut paired) = park(&registry, 4, 1, 149, 134)?;
    let (_, _) = (reply.try_recv()??, paired.try_recv()??);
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
        Ok(Err(ServiceError::Unavailable))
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
    let mut rejected = registry(config());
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
    let mut rejected = registry(config());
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

#[test]
fn direct_checks_cannot_hide_a_clock_rollback_from_the_policy_lease() -> Test {
    let start = crate::server::now()?;
    let mut request = activation();
    request.snapshot = PolicyEnvelope::sign(
        PolicyRevision {
            issued_at: start,
            expires_at: start.saturating_add(60),
            ..request.snapshot.revision
        },
        Vec::new(),
        "policy".into(),
        &SigningKey::from_bytes(&[2; 32]),
    );
    let mut state = registry(RvConfig::default());
    state.command(Command::Activate(Box::new(request)), Some(INSTANCE), start)?;
    let registry = Arc::new(Mutex::new(state));
    let ahead = start.saturating_add(50);
    assert!(command(&registry, Command::Status, ahead)?.policy_current);
    // The real clock is now far behind the last observed time, as after a correction.
    // A direct check raises its own floor, which must not stand in for the raw clock.
    let guards = Registry::direct_guards(&registry);
    let mut payload = ticket(1, [0; 16], start, start.saturating_add(120)).payload;
    payload.flags = TicketFlags::empty();
    payload.relay_target = RelayTarget::Direct;
    payload.relay_quota_bytes = 0;
    payload.punch_budget = 1;
    let direct = SignedTicket::sign("ticket".into(), payload, &SigningKey::from_bytes(&[1; 32]));
    // Judging by the floor would keep an expired policy in force until the clock catches up.
    let decision = guards.policy.check_ticket(&direct);
    assert!(
        matches!(decision, fluxlink_path::PolicyDecision::Deny { .. }),
        "{decision:?}"
    );
    let result = registry
        .lock()
        .map_err(|_| "registry lock")?
        .prune(start.saturating_add(1));
    assert!(
        matches!(
            result,
            Err(ServiceError::Relay(
                fluxlink_relay::RelayError::ClockRollback
            ))
        ),
        "{result:?}"
    );
    Ok(())
}

/// A fresh policy that a real clock accepts.
fn current_activation(now: i64) -> Activation {
    let request = activation();
    Activation {
        snapshot: PolicyEnvelope::sign(
            PolicyRevision {
                issued_at: now,
                expires_at: now.saturating_add(60),
                ..request.snapshot.revision
            },
            Vec::new(),
            "policy".into(),
            &SigningKey::from_bytes(&[2; 32]),
        ),
        ..request
    }
}

#[tokio::test]
async fn a_clock_correction_suspends_the_relay_until_time_catches_up() -> Test {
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
    let start = crate::server::now()?;
    {
        let mut state = server.registry.lock().map_err(|_| "registry lock")?;
        let request = Command::Activate(Box::new(current_activation(start)));
        state.command(request, Some(INSTANCE), start)?;
        // The clock was four seconds ahead until now.
        state.prune(start.saturating_add(4))?;
    }
    let exercise = async {
        let admin =
            Controller::connect(bind()?, &Identity::from_seed([5; 32])?, addr, peer(6)).await?;
        assert!(matches!(admin.status().await, Err(ServiceError::Rejected)));
        loop {
            match admin.status().await {
                Ok(status) => {
                    assert!(status.policy_current);
                    assert_eq!(status.instance, INSTANCE);
                    return Test::Ok(());
                }
                Err(ServiceError::Rejected) => {
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                Err(error) => return Err(error.into()),
            }
        }
    };
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("relay stopped".into())
        }
        result = tokio::time::timeout(Duration::from_secs(8), exercise) => result?,
    }
}

/// Otherwise a full policy takes one round trip per 16 KiB and times out on a slow path.
#[tokio::test]
async fn the_largest_command_needs_no_further_stream_credit() -> Test {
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
        // The larger connection window follows the controller's admission.
        for _ in 0..2 {
            admin.status().await?;
        }
        let (mut send, _recv) = admin.connection.open_bi().await?;
        let command = vec![0; MAX_COMMAND];
        let accepted = {
            let mut write = std::pin::pin!(send.write(&command));
            std::future::poll_fn(|cx| std::task::Poll::Ready(write.as_mut().poll(cx))).await
        };
        assert!(
            matches!(accepted, std::task::Poll::Ready(Ok(MAX_COMMAND))),
            "{accepted:?}"
        );
        Test::Ok(())
    };
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("relay stopped".into())
        }
        result = tokio::time::timeout(Duration::from_secs(5), exercise) => result?,
    }
}

#[tokio::test]
async fn abandoned_reply_keeps_the_controller_connection_usable() -> Test {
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
        // Dropping `status()` or `apply()` mid-request stops the reply stream. Send the
        // stop ahead of FIN so that the server always observes it before replying.
        let (mut send, mut recv) = admin.connection.open_bi().await?;
        recv.stop(noq::VarInt::from_u32(0))?;
        send.write_all(&[codec::STATUS]).await?;
        send.finish()?;
        assert_eq!(admin.status().await?, RelayStatus::default());
        // The ledger generation binds the complete target, not just this connection.
        let endpoint = "192.0.2.1:443".parse()?;
        let targets = [
            rv("a"),
            rv("b"),
            member(6, vec![endpoint]),
            member(7, vec![endpoint]),
            member(6, vec!["192.0.2.1:444".parse()?]),
            member(6, vec![endpoint, endpoint]),
        ];
        let mut instances = std::collections::HashSet::new();
        for target in &targets {
            let instance = activation_instance(&admin.connection, target)?;
            assert_eq!(activation_instance(&admin.connection, target)?, instance);
            assert!(instances.insert(instance), "{target:?} shares a generation");
        }
        Test::Ok(())
    };
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("relay stopped serving its controller".into())
        }
        result = tokio::time::timeout(Duration::from_secs(5), exercise) => result?,
    }
}

/// Accepts at most `window` bytes of a reply until it is read.
async fn connect(
    addr: SocketAddr,
    local: u8,
    window: u32,
) -> Test<(noq::Endpoint, noq::Connection)> {
    let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
    transport.stream_receive_window(noq::VarInt::from_u32(window));
    let tls = Identity::from_seed([local; 32])?.client_config(peer(6), transport)?;
    let endpoint = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )?;
    let sni = rpk_sni_for_peer(peer(6))?;
    let connection = endpoint.connect_with(tls, addr, &sni.to_str())?.await?;
    Ok((endpoint, connection))
}

async fn send_ticket(
    connection: &noq::Connection,
    kind: u8,
    ticket: &SignedTicket,
) -> Test<noq::RecvStream> {
    let (mut send, recv) = connection.open_bi().await?;
    send.write_all(&[kind]).await?;
    send.write_chunk(ticket.encode()).await?;
    send.finish()?;
    Ok(recv)
}

#[tokio::test]
async fn a_departing_peer_is_not_a_refusal() -> Test {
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
    let stats = server.stats();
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
        for id in 1..=8 {
            let ticket = ticket(id, active.instance, now, now.saturating_add(60));
            // The relay cannot finish its four-byte reply to this peer.
            let (_, slow) = connect(addr, 3, 2).await?;
            let _unread = send_ticket(&slow, ATTACH, &ticket).await?;
            while admin.status().await?.pending_peers != 1 {
                tokio::task::yield_now().await;
            }
            let (_, gone) = connect(addr, 4, 1024).await?;
            let mut reply = send_ticket(&gone, ATTACH, &ticket).await?;
            assert_eq!(reply.read_to_end(4).await?.len(), 4);
            gone.close(noq::VarInt::from_u32(0), b"");
            let end = slow.closed().await;
            assert!(
                matches!(
                    &end,
                    noq::ConnectionError::ApplicationClosed(close)
                        if close.error_code == noq::VarInt::from_u32(0)
                ),
                "{end:?}"
            );
        }
        assert_eq!(stats.refused_connections(), 0);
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

/// Runs `exercise` against an activated relay.
async fn relaying(exercise: impl AsyncFnOnce(SocketAddr, &Shared, i64) -> Test) -> Test {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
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
    let now = crate::server::now()?;
    let request = Command::Activate(Box::new(current_activation(now)));
    let registry = Arc::clone(&server.registry);
    registry
        .lock()
        .map_err(|_| "registry lock")?
        .command(request, Some(INSTANCE), now)?;
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("the relay stopped".into())
        }
        result = tokio::time::timeout(
            Duration::from_secs(10),
            exercise(addr, &registry, now),
        ) => result?,
    }
}

fn punching(id: u8, budget: u16, issued_at: i64, expires_at: i64) -> SignedTicket {
    let mut payload = ticket(id, INSTANCE, issued_at, expires_at).payload;
    payload.flags = payload.flags.union(TicketFlags::ALLOW_REFRESH);
    payload.punch_budget = budget;
    SignedTicket::sign("ticket".into(), payload, &SigningKey::from_bytes(&[1; 32]))
}

/// Attaches both peers of `ticket`.
async fn pair(addr: SocketAddr, ticket: &SignedTicket) -> Test<[Attached; 2]> {
    let (mut a, mut b) = (
        Attached::start(addr, 3, ticket).await?,
        Attached::start(addr, 4, ticket).await?,
    );
    for peer in [&mut a, &mut b] {
        let id = peer.reply.read_to_end(4).await?;
        assert_eq!(id.len(), 4);
        assert_ne!(id, [0; 4]);
    }
    Ok([a, b])
}

/// One peer of a relay session, without a session of its own on top.
struct Attached {
    endpoint: noq::Endpoint,
    control: noq::Connection,
    reply: noq::RecvStream,
}

impl Attached {
    async fn start(addr: SocketAddr, local: u8, ticket: &SignedTicket) -> Test<Self> {
        let (endpoint, control) = connect(addr, local, 1024).await?;
        let reply = send_ticket(&control, ATTACH, ticket).await?;
        Ok(Self {
            endpoint,
            control,
            reply,
        })
    }

    /// Asks for the address of the other peer.
    async fn ask(&self) -> Test<Result<SocketAddr, NativeError>> {
        let (mut send, mut recv) = self.control.open_bi().await?;
        send.write_all(&[PEER]).await?;
        send.finish()?;
        let answer = recv.read_to_end(PeerAddress::LEN).await?;
        Ok(PeerAddress::decode(&answer).map(|PeerAddress(address)| address))
    }

    async fn is_refused(&self) -> Test {
        let answer = self.ask().await?;
        assert!(
            matches!(
                &answer,
                Err(NativeError::Path(PathError::AuthorizationDenied {
                    code: AppErrorCode::PolicyDenied,
                    ..
                }))
            ),
            "{answer:?}"
        );
        Ok(())
    }
}

#[tokio::test]
async fn each_peer_learns_the_confirmed_address_of_the_other() -> Test {
    relaying(async |addr, _, now| {
        let ticket = punching(1, 1, now, now.saturating_add(60));
        let [a, b] = pair(addr, &ticket).await?;
        let (old, other) = (a.endpoint.local_addr()?, b.endpoint.local_addr()?);
        assert_eq!(a.ask().await??, other);
        assert_eq!(b.ask().await??, old);

        let (challenge, mut challenges) = mpsc::unbounded_channel();
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_nonblocking(true)?;
        let runtime = noq::default_runtime().ok_or("no runtime")?;
        let (socket, _egress) = multiplex(runtime.wrap_udp_socket(socket)?, move |_, frame| {
            let nonce = RelayHeader::decode_frame(frame)
                .ok()
                .and_then(|(_, inner)| inner.last_chunk::<{ AddressChallenge::LEN }>().copied());
            let _closed = nonce.map(|nonce| challenge.send(nonce));
        });
        a.endpoint.rebind_abstract(socket)?;
        let new = a.endpoint.local_addr()?;
        assert_ne!(new, old);
        let (mut send, mut recv) = a.control.open_bi().await?;
        send.write_all(&[MOVED]).await?;
        let nonce = challenges.recv().await.ok_or("no challenge")?;
        // The control connection already uses the new address, which is not confirmed yet.
        assert_eq!(b.ask().await??, old);
        send.write_all(&nonce).await?;
        send.finish()?;
        assert_eq!(recv.read_to_end(4).await?, [0; 4]);
        assert_eq!(b.ask().await??, new);
        assert_eq!(a.ask().await??, other);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_renewal_cannot_buy_the_address_of_the_other_peer() -> Test {
    relaying(async |addr, _, now| {
        let first = punching(1, 0, now, now.saturating_add(50));
        let [a, b] = pair(addr, &first).await?;
        a.is_refused().await?;
        let next = punching(2, 8, now, now.saturating_add(60));
        let mut renewed = send_ticket(&b.control, RENEW, &next).await?;
        assert_eq!(renewed.read_to_end(4).await?, [0; 4]);
        a.is_refused().await?;
        b.is_refused().await
    })
    .await
}

#[tokio::test]
async fn the_address_of_a_tunnel_stays_inside_the_relay() -> Test {
    relaying(async |addr, registry, now| {
        let ticket = punching(1, 1, now, now.saturating_add(60));
        // Stands for a peer that has attached through a tunnel.
        let (_tunnelled, _grant) = Registration::begin(
            registry,
            peer(4),
            MappedAddr::from_slot(1).as_socket_addr(),
            ticket.clone(),
            || Ok(now),
            |_| {
                Ok(HopKeys {
                    to_relay: [4; 32],
                    from_relay: [14; 32],
                })
            },
        )?;
        let mut a = Attached::start(addr, 3, &ticket).await?;
        assert_eq!(a.reply.read_to_end(4).await?.len(), 4);
        a.is_refused().await
    })
    .await
}

#[tokio::test]
async fn an_abandoned_request_keeps_the_relay_session() -> Test {
    relaying(async |addr, _, now| {
        let ticket = punching(1, 1, now, now.saturating_add(60));
        let [a, b] = pair(addr, &ticket).await?;
        // The stop goes ahead of FIN, so the relay always sees it before it answers.
        let (mut send, mut recv) = a.control.open_bi().await?;
        recv.stop(noq::VarInt::from_u32(0))?;
        send.write_all(&[PEER]).await?;
        send.finish()?;
        assert_eq!(a.ask().await??, b.endpoint.local_addr()?);
        // Given up before the end of the request.
        let mut cut = vec![RENEW];
        cut.extend_from_slice(ticket.encode().get(..40).ok_or("ticket")?);
        for part in [&[][..], &[PEER], &[RENEW], &cut] {
            let (mut send, _recv) = a.control.open_bi().await?;
            send.write_all(part).await?;
            send.reset(noq::VarInt::from_u32(0))?;
            assert_eq!(a.ask().await??, b.endpoint.local_addr()?);
        }
        assert_eq!(b.ask().await??, a.endpoint.local_addr()?);
        Ok(())
    })
    .await
}

#[tokio::test]
async fn a_peer_request_has_no_content() -> Test {
    relaying(async |addr, _, now| {
        let ticket = punching(1, 1, now, now.saturating_add(60));
        let [a, _b] = pair(addr, &ticket).await?;
        let (mut send, _recv) = a.control.open_bi().await?;
        send.write_all(&[PEER, 0]).await?;
        send.finish()?;
        let end = a.control.closed().await;
        assert!(
            matches!(
                &end,
                noq::ConnectionError::ApplicationClosed(close)
                    if close.error_code
                        == noq::VarInt::from_u32(AppErrorCode::PolicyDenied.as_u32())
            ),
            "{end:?}"
        );
        Ok(())
    })
    .await
}

struct AllowAll;

impl PolicyGuard for AllowAll {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

impl SessionAuthorizer for AllowAll {
    fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
        AuthDecision::Allow
    }
}

/// Direct rendezvous works again once the clock has caught up, so it must not look denied.
#[tokio::test]
async fn direct_rendezvous_during_a_clock_rollback_can_be_retried() -> Test {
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
    let start = crate::server::now()?;
    {
        let mut state = server.registry.lock().map_err(|_| "registry lock")?;
        let request = Command::Activate(Box::new(current_activation(start)));
        state.command(request, Some(INSTANCE), start)?;
        state.prune(start.saturating_add(30))?;
    }
    let mut payload = ticket(1, [0; 16], start, start.saturating_add(60)).payload;
    payload.flags = TicketFlags::empty();
    payload.relay_target = RelayTarget::Direct;
    payload.relay_quota_bytes = 0;
    payload.punch_budget = 1;
    let direct = SignedTicket::sign("ticket".into(), payload, &SigningKey::from_bytes(&[1; 32]));
    let client = NativeEndpoint::from_udp(
        bind()?,
        Identity::from_seed([3; 32])?,
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy: Arc::new(AllowAll),
            authorizer: Arc::new(AllowAll),
            min_policy_epoch: 0,
            events: None,
        },
        PeerConnConfig::default(),
    )?;
    let limit = Duration::from_secs(5);
    tokio::select! {
        result = server.run(std::future::pending()) => {
            result?;
            Err("the relay stopped".into())
        }
        result = rendezvous(&client, addr, peer(6), &direct, limit) => {
            assert!(
                matches!(result, Err(RendezvousError::Native(NativeError::ListenerBusy))),
                "{result:?}"
            );
            Ok(())
        }
    }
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
