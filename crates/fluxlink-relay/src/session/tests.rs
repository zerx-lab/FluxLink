use std::sync::{Arc, Mutex};

use super::*;
use ed25519_dalek::SigningKey;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, TicketId, TicketPayload,
};

const OUTBOUND: [[u8; 32]; 2] = [[51; 32], [68; 32]];
const A: PeerId = PeerId([1; 32]);
const B: PeerId = PeerId([2; 32]);
const CONTENT: ContentId = ContentId {
    blake3_root_hash: [3; 32],
    total_bytes: 4096,
};
const ADDRESS_A: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 10001);
const ADDRESS_B: SocketAddr =
    SocketAddr::new(std::net::IpAddr::V4(std::net::Ipv4Addr::LOCALHOST), 30003);

fn target() -> RelayTarget {
    RelayTarget::Peer {
        relay_pk: PeerId([3; 32]),
        static_endpoints: Vec::new(),
    }
}
fn request() -> SessionAttachRequest {
    SessionAttachRequest {
        peer_a: A,
        addr_a: ADDRESS_A,
        hop_key_a: [17; 32],
        peer_b: B,
        addr_b: ADDRESS_B,
        hop_key_b: [34; 32],
    }
}
fn ticket(signer: &SigningKey, mapping: u8) -> SignedTicket {
    SignedTicket::sign("issuer".into(), ticket_payload(mapping), signer)
}
fn ticket_payload(mapping: u8) -> TicketPayload {
    TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([mapping; 16]),
        audit_trace_id: AuditTraceId([8; 16]),
        app_id: 1,
        policy_epoch: 5,
        flags: TicketFlags::ALLOW_PEER_RELAY.union(TicketFlags::ALLOW_RELAY_DATA),
        initiator_pk: A,
        responder_pk: B,
        relay_target: target(),
        relay_instance: [1; 16],
        binding: Some(ContentBinding {
            content_id: CONTENT,
            mapping_id: [mapping; 16],
        }),
        relay_quota_bytes: 2400,
        punch_budget: 0,
        issued_at: 1500,
        expires_at: 1540,
        app_scope: AppScope::P2SP,
        app_claims: Vec::new(),
    }
}
fn policy(
    signer: &SigningKey,
    sequence: u64,
    min_policy_epoch: u64,
    target: Option<PolicyTarget>,
) -> PolicyEnvelope {
    PolicyEnvelope::sign(
        PolicyRevision {
            sequence,
            base_sequence: sequence.checked_sub(1).filter(|n| *n > 0),
            min_policy_epoch,
            issued_at: 1500,
            expires_at: 1560,
        },
        target
            .into_iter()
            .map(|target| RevocationEntry {
                target,
                action: PolicyAction::Revoke,
                reason: "suspended".into(),
            })
            .collect(),
        "gov".into(),
        signer,
    )
}
fn table(signer: &SigningKey, instance: u8) -> Result<RelaySessionTable, RelayError> {
    let mut table = RelaySessionTable::new(target(), [instance; 16], 1, 1, 8, 8)?;
    table.apply_policy_envelope(policy(signer, 1, 1, None), &signer.verifying_key(), 1500)?;
    Ok(table)
}

#[test]
fn direct_grants_cannot_activate_or_attach_to_a_relay() -> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        RelaySessionTable::new(RelayTarget::Direct, [1; 16], 1, 1, 8, 8),
        Err(RelayError::Unauthorized)
    ));

    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let payload = TicketPayload {
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        relay_quota_bytes: 0,
        flags: TicketFlags::empty(),
        ..ticket_payload(1)
    };
    let grant = SignedTicket::sign("issuer".into(), payload, &signer);
    grant.verify(&key)?;
    assert_eq!(
        relay.validate_candidate(&grant, &key, 1500),
        Err(RelayError::Unauthorized)
    );
    assert_eq!(
        relay.attach_directional(grant, &key, &request(), OUTBOUND, 1500),
        Err(RelayError::Unauthorized)
    );
    assert!(relay.is_empty());
    Ok(())
}

#[test]
fn each_hop_learns_only_the_confirmed_address_of_the_other()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut table = table(&signer, 1)?;
    let (a, b) = table.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(table.other_hop_address(a, A)?, ADDRESS_B);
    assert_eq!(table.other_hop_address(b, B)?, ADDRESS_A);
    for (id, peer) in [(a, B), (b, A), (a, PeerId([9; 32]))] {
        assert_eq!(
            table.other_hop_address(id, peer),
            Err(RelayError::Unauthorized)
        );
    }

    // An authentic frame from a new address proves nothing about that address.
    let rebound = "127.0.0.1:20002".parse()?;
    let packet = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192; 1200])?;
    assert_eq!(
        table.route_datagram(&packet, rebound, 1500),
        Err(RelayError::UnconfirmedAddress)
    );
    assert_eq!(table.other_hop_address(b, B)?, ADDRESS_A);
    table.confirm_control_path(a, A, rebound, 1, 1500)?;
    assert_eq!(table.other_hop_address(b, B)?, rebound);
    assert_eq!(table.other_hop_address(a, A)?, ADDRESS_B);

    table.close(a);
    assert_eq!(
        table.other_hop_address(b, B),
        Err(RelayError::UnknownSession { session_id: b.0 })
    );
    Ok(())
}

#[test]
fn authenticated_rebind_requires_control_confirmation_and_preserves_quota()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut table = table(&signer, 1)?;
    let (a, b) = table.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_ne!(a, b);
    let rebound = "127.0.0.1:20002".parse()?;
    let forged = RelayHeader::seal_frame(&[255; 32], a.0, 1, &[192; 1200])?;
    assert_eq!(
        table.route_datagram(&forged, rebound, 1500),
        Err(RelayError::InvalidMacTag)
    );
    let packet = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192; 1200])?;
    assert_eq!(
        table.route_datagram(&packet, rebound, 1500),
        Err(RelayError::UnconfirmedAddress)
    );
    assert_eq!(table.charged_tickets(), 0);
    assert_eq!(
        table.confirm_control_path(a, B, rebound, 1, 1500),
        Err(RelayError::UnconfirmedAddress)
    );
    table.confirm_control_path(a, A, rebound, 1, 1500)?;
    let (dst, frame) = table.route_datagram(&packet, rebound, 1500)?;
    assert_eq!(dst, ADDRESS_B);
    let (header, inner) = RelayHeader::decode_frame(&frame)?;
    assert_eq!(header.session_id, b.0);
    assert!(header.verify_hop_tag(&[68; 32], inner));
    assert_eq!(inner, &[192; 1200]);
    assert_eq!(
        table.route_datagram(&packet, rebound, 1500),
        Err(RelayError::ReplayedSequence { seq: 1 })
    );
    assert_eq!(
        table.confirm_control_path(a, A, ADDRESS_A, 1, 1500),
        Err(RelayError::UnconfirmedAddress)
    );
    let late = RelayHeader::seal_frame(&[17; 32], a.0, 2, &[192; 1200])?;
    assert_eq!(
        table.route_datagram(&late, ADDRESS_A, 1500),
        Err(RelayError::UnconfirmedAddress)
    );
    let back = RelayHeader::seal_frame(&[34; 32], b.0, 1, &[192; 1200])?;
    assert_eq!(table.route_datagram(&back, ADDRESS_B, 1501)?.0, rebound);
    table.close(b);
    assert_eq!(
        table.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1501),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1
        })
    );
    assert!(table.is_empty());
    Ok(())
}

fn refreshable(id: u8, expires_at: i64) -> TicketPayload {
    let base = ticket_payload(1);
    TicketPayload {
        ticket_id: TicketId([id; 16]),
        flags: base.flags.union(TicketFlags::ALLOW_REFRESH),
        expires_at,
        ..base
    }
}

#[test]
fn renewal_outlives_the_old_ticket_and_keeps_the_replay_window()
-> Result<(), Box<dyn std::error::Error>> {
    let records = Arc::new(Mutex::new(Vec::new()));
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let sign = |payload| SignedTicket::sign("issuer".into(), payload, &signer);
    let mut relay = table(&signer, 1)?;
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let (a, b) =
        relay.attach_directional(sign(refreshable(1, 1540)), &key, &request(), OUTBOUND, 1500)?;
    let frame = |seq| RelayHeader::seal_frame(&[17; 32], a.0, seq, &[192; 1200]);
    relay.route_datagram(&frame(1)?, ADDRESS_A, 1500)?;

    relay.renew(a, A, &sign(refreshable(2, 1555)), &key, 1510)?;
    // The other peer presents the same ticket. This must not open a second record.
    relay.renew(b, B, &sign(refreshable(2, 1555)), &key, 1511)?;
    assert_eq!(relay.len(), 1);

    // The old ticket has expired. The new one has its whole quota of two packets.
    assert_eq!(
        relay.route_datagram(&frame(1)?, ADDRESS_A, 1541),
        Err(RelayError::ReplayedSequence { seq: 1 })
    );
    relay.route_datagram(&frame(2)?, ADDRESS_A, 1541)?;
    relay.route_datagram(&frame(3)?, ADDRESS_A, 1541)?;
    assert!(matches!(
        relay.route_datagram(&frame(4)?, ADDRESS_A, 1541),
        Err(RelayError::QuotaExhausted { remaining: 0, .. })
    ));

    let lock = records.lock().map_err(|_| "audit lock")?;
    let seen: Vec<_> = lock
        .iter()
        .take(3)
        .map(|r| (r.ticket_id, r.outcome, r.bytes_forwarded))
        .collect();
    assert_eq!(
        seen,
        [
            (TicketId([1; 16]), RelayAuditOutcome::Attached, 0),
            (TicketId([1; 16]), RelayAuditOutcome::ForwardedClosed, 1200),
            (TicketId([2; 16]), RelayAuditOutcome::Attached, 0),
        ]
    );
    Ok(())
}

#[test]
fn refused_renewal_leaves_the_session_on_its_ticket() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let sign = |payload| SignedTicket::sign("issuer".into(), payload, &signer);
    let mut relay = table(&signer, 1)?;
    let (a, _) =
        relay.attach_directional(sign(refreshable(1, 1540)), &key, &request(), OUTBOUND, 1500)?;

    let next = || refreshable(2, 1555);
    for (payload, expected) in [
        (
            TicketPayload {
                initiator_pk: B,
                responder_pk: A,
                ..next()
            },
            RelayError::Unauthorized,
        ),
        (
            TicketPayload {
                app_scope: AppScope::DEVICE_LINK,
                ..next()
            },
            RelayError::Unauthorized,
        ),
        (
            TicketPayload {
                binding: ticket_payload(9).binding,
                ..next()
            },
            RelayError::Unauthorized,
        ),
        (
            TicketPayload {
                policy_epoch: 4,
                ..next()
            },
            RelayError::Unauthorized,
        ),
        (
            TicketPayload {
                relay_instance: [2; 16],
                ..next()
            },
            RelayError::Unauthorized,
        ),
        (refreshable(1, 1555), RelayError::ConflictingLease),
        (refreshable(2, 1540), RelayError::ConflictingLease),
    ] {
        assert_eq!(relay.renew(a, A, &sign(payload), &key, 1500), Err(expected));
    }
    let forged = SignedTicket::sign("issuer".into(), next(), &SigningKey::from_bytes(&[9; 32]));
    assert!(matches!(
        relay.renew(a, A, &forged, &key, 1500),
        Err(RelayError::Proto(_))
    ));
    // The hop belongs to the other peer.
    assert_eq!(
        relay.renew(a, B, &sign(next()), &key, 1500),
        Err(RelayError::Unauthorized)
    );

    let frame = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192; 1200])?;
    relay.route_datagram(&frame, ADDRESS_A, 1539)?;
    // Renewal cannot revive a session after its deadline.
    assert_eq!(
        relay.renew(a, A, &sign(next()), &key, 1540),
        Err(RelayError::UnknownSession { session_id: a.0 })
    );

    let mut relay = table(&signer, 1)?;
    let (a, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(
        relay.renew(a, A, &sign(next()), &key, 1500),
        Err(RelayError::Unauthorized),
        "the original ticket does not allow a refresh"
    );
    Ok(())
}

struct Records(Arc<Mutex<Vec<RelayAuditRecord>>>);

impl AuditSink for Records {
    fn record(&self, e: &RelayAuditRecord) {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(RelayAuditRecord { ..*e });
    }
}

#[test]
fn peer_limit_and_audit_survive_reconnect() -> Result<(), Box<dyn std::error::Error>> {
    let records = Arc::new(Mutex::new(Vec::new()));
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    relay.set_per_peer_ledger_limit(std::num::NonZeroUsize::MIN);
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let (id, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    relay.close(id);
    let (id, _) = relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1501)?;
    let frame = RelayHeader::seal_frame(&[17; 32], id.0, u32::MAX, &[192; 12])?;
    relay.route_datagram(&frame, ADDRESS_A, 1500)?;
    relay.confirm_control_path(id, A, ADDRESS_A, 1, 1501)?;
    assert!(matches!(
        relay.route_datagram(&frame, ADDRESS_A, 1501),
        Err(RelayError::ReplayedSequence { .. })
    ));
    relay.close(id);
    assert_eq!(
        relay.attach_directional(ticket(&signer, 3), &key, &request(), OUTBOUND, 1501),
        Err(RelayError::PeerLedgerFull { capacity: 1 })
    );
    relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1501)?;
    let lock = records.lock().map_err(|_| "audit lock")?;
    assert!(
        lock.iter()
            .any(|r| r.outcome == RelayAuditOutcome::ForwardedClosed
                && r.ticket_id == TicketId([2; 16])
                && r.bytes_forwarded == 12)
    );
    Ok(())
}

#[test]
fn admission_reserves_capacity_and_reconnect_preserves_billed_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = RelaySessionTable::new(target(), [1; 16], 1, 1, 8, 1)?;
    relay.apply_policy_envelope(policy(&signer, 1, 1, None), &key, 1500)?;
    let mut empty = ticket(&signer, 3).payload;
    empty.relay_quota_bytes = 0;
    assert_eq!(
        relay.attach_directional(
            SignedTicket::sign("issuer".into(), empty, &signer),
            &key,
            &request(),
            OUTBOUND,
            1500
        ),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1
        })
    );
    let (a, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500),
        Err(RelayError::TicketInUse)
    );
    assert_eq!(
        relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1500),
        Err(RelayError::LedgerCapacityExceeded { capacity: 1 })
    );
    assert_eq!(relay.len(), 1);
    assert_eq!(relay.charged_tickets(), 0);
    relay.close(a);
    let (b, _) = relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1500)?;
    let packet = RelayHeader::seal_frame(&[17; 32], b.0, 1, &[192; 1200])?;
    relay.route_datagram(&packet, ADDRESS_A, 1501)?;
    relay.close(b);
    assert_eq!(
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1501),
        Err(RelayError::LedgerCapacityExceeded { capacity: 1 })
    );
    let (c, _) = relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1501)?;
    let packet = RelayHeader::seal_frame(&[17; 32], c.0, 1, &[192; 1200])?;
    relay.route_datagram(&packet, ADDRESS_A, 1501)?;
    let extra = RelayHeader::seal_frame(&[17; 32], c.0, 2, &[192])?;
    assert_eq!(
        relay.route_datagram(&extra, ADDRESS_A, 1501),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1
        })
    );
    assert!(relay.is_empty());
    let mut fresh = ticket(&signer, 1).payload;
    fresh.expires_at = 1550;
    relay.attach_directional(
        SignedTicket::sign("issuer".into(), fresh, &signer),
        &key,
        &request(),
        OUTBOUND,
        1540,
    )?;
    assert_eq!(relay.charged_tickets(), 0);
    Ok(())
}

#[test]
fn eviction_and_resync_return_unused_reservations() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = RelaySessionTable::new(target(), [1; 16], 1, 1, 8, 1)?;
    relay.apply_policy_envelope(policy(&signer, 1, 1, None), &key, 1500)?;
    relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(
        relay.apply_policy_envelope(
            policy(&signer, 2, 1, Some(PolicyTarget::Mapping([1; 16]))),
            &key,
            1501
        )?,
        1
    );
    relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1501)?;
    assert_eq!(
        relay.apply_policy_envelope(policy(&signer, 4, 1, None), &key, 1502),
        Err(RelayError::PolicyGap)
    );
    let snapshot = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 4,
            base_sequence: None,
            min_policy_epoch: 1,
            issued_at: 1502,
            expires_at: 1560,
        },
        vec![],
        "gov".into(),
        &signer,
    );
    relay.apply_policy_envelope(snapshot, &key, 1502)?;
    relay.attach_directional(ticket(&signer, 3), &key, &request(), OUTBOUND, 1502)?;
    assert_eq!(relay.len(), 1);
    Ok(())
}

#[test]
fn restart_signature_and_expiry_are_admission_boundaries() -> Result<(), Box<dyn std::error::Error>>
{
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut restarted = table(&signer, 2)?;
    assert_eq!(
        restarted.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500),
        Err(RelayError::Unauthorized)
    );
    let mut relay = table(&signer, 1)?;
    let mut bad = ticket(&signer, 1);
    bad.payload.app_id = 8;
    assert!(matches!(
        relay.attach_directional(bad, &key, &request(), OUTBOUND, 1500),
        Err(RelayError::Proto(_))
    ));
    let mut p = ticket(&signer, 1).payload;
    p.flags = TicketFlags::ALLOW_PEER_RELAY;
    assert_eq!(
        relay.attach_directional(
            SignedTicket::sign("issuer".into(), p, &signer),
            &key,
            &request(),
            OUTBOUND,
            1500
        ),
        Err(RelayError::Unauthorized)
    );
    let (a, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let data = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192])?;
    assert!(matches!(
        relay.route_datagram(&data, ADDRESS_A, 1540),
        Err(RelayError::TicketExpired { .. })
    ));
    assert_eq!(
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1501),
        Err(RelayError::ClockRollback)
    );
    assert_eq!(
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1560),
        Err(RelayError::PolicyUnavailable)
    );
    Ok(())
}

#[test]
fn mapping_freeze_spares_mirror_and_content_revoke_stops_both()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let (b, _) = relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(
        relay.apply_policy_envelope(
            policy(&signer, 2, 1, Some(PolicyTarget::Mapping([1; 16]))),
            &key,
            1501
        )?,
        1
    );
    assert!(
        relay
            .attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1501)
            .is_err()
    );
    let data = RelayHeader::seal_frame(&[17; 32], b.0, 1, &[192])?;
    assert_eq!(relay.route_datagram(&data, ADDRESS_A, 1502)?.0, ADDRESS_B);
    assert_eq!(
        relay.apply_policy_envelope(
            policy(&signer, 3, 1, Some(PolicyTarget::Content(CONTENT))),
            &key,
            1503
        )?,
        1
    );
    assert!(relay.is_empty());
    assert!(
        relay
            .attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1504)
            .is_err()
    );
    Ok(())
}

#[test]
fn expired_policy_cannot_resurrect_a_longer_lived_session() -> Result<(), Box<dyn std::error::Error>>
{
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let mut payload = ticket(&signer, 1).payload;
    payload.expires_at = 1700;
    let (a, _) = relay.attach_directional(
        SignedTicket::sign("issuer".into(), payload, &signer),
        &key,
        &request(),
        OUTBOUND,
        1500,
    )?;
    let data = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192])?;
    assert_eq!(
        relay.route_datagram(&data, ADDRESS_A, 1560),
        Err(RelayError::PolicyUnavailable)
    );
    let snapshot = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 4,
            base_sequence: None,
            min_policy_epoch: 1,
            issued_at: 1561,
            expires_at: 1621,
        },
        vec![],
        "gov".into(),
        &signer,
    );
    assert_eq!(relay.apply_policy_envelope(snapshot, &key, 1561)?, 1);
    assert_eq!(
        relay.route_datagram(&data, ADDRESS_A, 1561),
        Err(RelayError::UnknownSession { session_id: a.0 })
    );
    Ok(())
}

fn rejected_in_place(
    relay: &mut RelaySessionTable,
    frame: &[u8],
    src: SocketAddr,
    now: i64,
    expected: RelayError,
) {
    let mut buf = frame.to_vec();
    assert_eq!(
        relay.route_datagram_in_place(&mut buf, src, now),
        Err(expected)
    );
    assert_eq!(buf.as_slice(), frame);
}

#[test]
fn in_place_routes_both_hops_and_shares_replay_and_exact_quota()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let (a, b) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert!(relay.contains_session(a));
    assert!(relay.contains_session(b));
    assert!(!relay.contains_session(RelaySessionId(0)));
    let rebound = "127.0.0.1:30123".parse()?;
    let forward = RelayHeader::seal_frame(&[17; 32], a.0, 5, &[192; 1200])?;
    let forged = RelayHeader::seal_frame(&[99; 32], a.0, 5, &[192; 1200])?;
    rejected_in_place(
        &mut relay,
        &forged,
        ADDRESS_A,
        1500,
        RelayError::InvalidMacTag,
    );
    rejected_in_place(
        &mut relay,
        &forward,
        rebound,
        1500,
        RelayError::UnconfirmedAddress,
    );
    rejected_in_place(
        &mut relay,
        &[12, 0],
        ADDRESS_A,
        1500,
        RelayError::Proto(ProtoError::Truncated {
            expected: RELAY_HEADER_LEN,
            actual: 2,
        }),
    );
    assert_eq!(relay.charged_tickets(), 0);
    let mut buf = forward.to_vec();
    assert_eq!(
        relay.route_datagram_in_place(&mut buf, ADDRESS_A, 1500)?,
        ADDRESS_B
    );
    assert_eq!(
        buf.as_slice(),
        RelayHeader::seal_frame(&[68; 32], b.0, 5, &[192; 1200])?.as_ref()
    );
    relay.confirm_control_path(a, A, rebound, 1, 1501)?;
    assert_eq!(
        relay.route_datagram(&forward, rebound, 1501),
        Err(RelayError::ReplayedSequence { seq: 5 })
    );
    let reverse = RelayHeader::seal_frame(&[34; 32], b.0, 5, &[64; 1200])?;
    let mut buf = reverse.to_vec();
    assert_eq!(
        relay.route_datagram_in_place(&mut buf, ADDRESS_B, 1501)?,
        rebound
    );
    assert_eq!(
        buf.as_slice(),
        RelayHeader::seal_frame(&[51; 32], a.0, 5, &[64; 1200])?.as_ref()
    );
    rejected_in_place(
        &mut relay,
        &reverse,
        ADDRESS_B,
        1501,
        RelayError::ReplayedSequence { seq: 5 },
    );
    let extra = RelayHeader::seal_frame(&[17; 32], a.0, 6, &[192])?;
    rejected_in_place(
        &mut relay,
        &extra,
        ADDRESS_A,
        1501,
        RelayError::UnconfirmedAddress,
    );
    rejected_in_place(
        &mut relay,
        &extra,
        rebound,
        1501,
        RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1,
        },
    );
    assert!(!relay.contains_session(a));
    assert!(!relay.contains_session(b));
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 1), &key, 1501),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1,
        })
    );
    Ok(())
}

#[test]
fn directional_attach_rejects_key_reuse_and_reflected_frames()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let req = request();
    let out_a = [51; 32];
    let out_b = [68; 32];
    for outbound in [
        [[0; 32], out_b],
        [out_a, [0; 32]],
        [out_a, out_a],
        [req.hop_key_a, out_b],
        [req.hop_key_b, out_b],
        [out_a, req.hop_key_a],
        [out_a, req.hop_key_b],
    ] {
        assert_eq!(
            relay.attach_directional(ticket(&signer, 1), &key, &req, outbound, 1500),
            Err(RelayError::Unauthorized)
        );
    }
    let (a, b) = relay.attach_directional(ticket(&signer, 1), &key, &req, [out_a, out_b], 1500)?;
    let mut data = RelayHeader::seal_frame(&req.hop_key_a, a.0, 1, &[64; 1200])?.to_vec();
    assert_eq!(
        relay.route_datagram_in_place(&mut data, ADDRESS_A, 1500)?,
        ADDRESS_B
    );
    let (header, inner) = RelayHeader::decode_frame(&data)?;
    assert_eq!(header.session_id, b.0);
    assert!(header.verify_hop_tag(&out_b, inner));
    assert!(!header.verify_hop_tag(&req.hop_key_b, inner));
    rejected_in_place(
        &mut relay,
        &data,
        ADDRESS_B,
        1500,
        RelayError::InvalidMacTag,
    );

    let response = RelayHeader::seal_frame(&req.hop_key_b, b.0, 1, &[192; 1200])?;
    let (inbound, body) = RelayHeader::decode_frame(&response)?;
    assert!(!inbound.verify_hop_tag(&out_b, body));
    let (dst, frame) = relay.route_datagram(&response, ADDRESS_B, 1500)?;
    assert_eq!(dst, ADDRESS_A);
    let (header, inner) = RelayHeader::decode_frame(&frame)?;
    assert_eq!(header.session_id, a.0);
    assert!(header.verify_hop_tag(&out_a, inner));
    assert!(!header.verify_hop_tag(&req.hop_key_a, inner));
    rejected_in_place(
        &mut relay,
        &frame,
        ADDRESS_A,
        1500,
        RelayError::InvalidMacTag,
    );
    Ok(())
}

#[test]
fn candidate_does_not_reserve_or_bypass_pairing_and_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let candidate = ticket(&signer, 1);
    relay.validate_candidate(&candidate, &key, 1500)?;
    relay.validate_candidate(&candidate, &key, 1500)?;
    assert!(relay.is_empty());
    assert!(matches!(
        relay.validate_candidate(
            &candidate,
            &SigningKey::from_bytes(&[9; 32]).verifying_key(),
            1500
        ),
        Err(RelayError::Proto(ProtoError::InvalidSignature))
    ));
    assert_eq!(
        table(&signer, 2)?.validate_candidate(&candidate, &key, 1500),
        Err(RelayError::Unauthorized)
    );
    for flags in [TicketFlags::ALLOW_RELAY_DATA, TicketFlags::ALLOW_PEER_RELAY] {
        let mut payload = ticket(&signer, 1).payload;
        payload.flags = flags;
        let unauthorized = SignedTicket::sign("issuer".into(), payload, &signer);
        assert_eq!(
            relay.validate_candidate(&unauthorized, &key, 1500),
            Err(RelayError::Unauthorized)
        );
    }
    let mut other = ticket(&signer, 1).payload;
    other.relay_target = RelayTarget::Rv {
        rv_id: "other".into(),
    };
    assert_eq!(
        relay.validate_candidate(
            &SignedTicket::sign("issuer".into(), other, &signer),
            &key,
            1500
        ),
        Err(RelayError::Unauthorized)
    );
    for req in [
        SessionAttachRequest {
            hop_key_a: [0; 32],
            ..request()
        },
        SessionAttachRequest {
            hop_key_b: [0; 32],
            ..request()
        },
        SessionAttachRequest {
            hop_key_b: [17; 32],
            ..request()
        },
        SessionAttachRequest {
            peer_a: B,
            peer_b: A,
            ..request()
        },
    ] {
        assert_eq!(
            relay.attach_directional(ticket(&signer, 1), &key, &req, OUTBOUND, 1500),
            Err(RelayError::Unauthorized)
        );
    }
    relay.apply_policy_envelope(
        policy(&signer, 2, 1, Some(PolicyTarget::Peer(A))),
        &key,
        1501,
    )?;
    assert!(matches!(
        relay.validate_candidate(&candidate, &key, 1501),
        Err(RelayError::Revoked { .. })
    ));
    assert!(matches!(
        relay.attach_directional(candidate, &key, &request(), OUTBOUND, 1501),
        Err(RelayError::Revoked { .. })
    ));
    assert!(relay.is_empty());
    Ok(())
}

#[test]
fn rejected_candidate_sets_the_clock_floor_for_validation_and_attach()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let candidate = ticket(&signer, 1);
    for now in [1540, 1539] {
        assert_eq!(
            relay.validate_candidate(&candidate, &key, now),
            Err(RelayError::TicketExpired {
                expires_at: 1540,
                now: 1540,
            })
        );
    }
    assert_eq!(
        relay.attach_directional(candidate, &key, &request(), OUTBOUND, 1539),
        Err(RelayError::TicketExpired {
            expires_at: 1540,
            now: 1540,
        })
    );
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 2), &key, 1537),
        Err(RelayError::ClockRollback)
    );
    assert_eq!(relay.last_observed_time(), 1540);
    assert!(relay.is_empty());
    Ok(())
}

#[test]
fn admission_retires_and_audits_expired_policy_before_rejecting_a_ticket()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    for paired in [false, true] {
        let records = Arc::new(Mutex::new(Vec::new()));
        let mut relay = table(&signer, 1)?;
        relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
        let mut payload = ticket(&signer, 1).payload;
        payload.expires_at = 1560;
        let grant = SignedTicket::sign("issuer".into(), payload, &signer);
        let (id, _) = relay.attach_directional(grant, &key, &request(), OUTBOUND, 1500)?;
        let frame = RelayHeader::seal_frame(&[17; 32], id.0, 1, &[192; 8])?;
        relay.route_datagram(&frame, ADDRESS_A, 1501)?;
        let candidate = ticket(&signer, 2);
        let result = if paired {
            relay
                .attach_directional(candidate, &key, &request(), OUTBOUND, 1560)
                .map(|_| ())
        } else {
            relay.validate_candidate(&candidate, &key, 1560)
        };
        assert_eq!(result, Err(RelayError::PolicyUnavailable));
        assert!(relay.is_empty());
        assert_eq!(relay.charged_tickets(), 0);
        relay.shutdown();
        let events = records.lock().map_err(|_| "audit lock")?;
        let [attached, closed, rejected] = events.as_slice() else {
            return Err("expected attachment, policy eviction and rejection".into());
        };
        assert_eq!(attached.outcome, RelayAuditOutcome::Attached);
        assert_eq!(closed.outcome, RelayAuditOutcome::RejectedRevoked);
        assert_eq!(closed.bytes_forwarded, 8);
        assert_eq!(closed.reason, Some("policy_denied"));
        assert_eq!(rejected.outcome, RelayAuditOutcome::RejectedAuth);
        assert_eq!(rejected.reason, Some("policy_unavailable"));
        assert_eq!(rejected.ticket_id, TicketId([2; 16]));
        assert_eq!((rejected.bytes_forwarded, rejected.duration_ms), (0, 0));
    }
    Ok(())
}

#[test]
fn invalid_signature_logs_only_a_stable_rejection_code() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let wrong_key = SigningKey::from_bytes(&[9; 32]).verifying_key();
    let mut relay = table(&signer, 1)?;
    let records = Arc::new(Mutex::new(Vec::new()));
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    assert!(matches!(
        relay.attach_directional(ticket(&signer, 1), &wrong_key, &request(), OUTBOUND, 1500),
        Err(RelayError::Proto(_))
    ));
    let events = records.lock().map_err(|_| "audit lock")?;
    let [rejected] = events.as_slice() else {
        return Err("expected one rejected attach".into());
    };
    assert_eq!(rejected.outcome, RelayAuditOutcome::RejectedAuth);
    assert_eq!(rejected.reason, Some("invalid_ticket"));
    assert_eq!(rejected.ticket_id, TicketId([1; 16]));
    assert_eq!(rejected.audit_trace_id, AuditTraceId([8; 16]));
    Ok(())
}

#[test]
fn revoked_admission_is_audited_as_a_policy_match() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    relay.apply_policy_envelope(
        policy(&signer, 2, 1, Some(PolicyTarget::Mapping([1; 16]))),
        &key,
        1501,
    )?;
    let records = Arc::new(Mutex::new(Vec::new()));
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let candidate = ticket(&signer, 1);
    assert!(matches!(
        relay.validate_candidate(&candidate, &key, 1501),
        Err(RelayError::Revoked { .. })
    ));
    assert!(matches!(
        relay.attach_directional(candidate, &key, &request(), OUTBOUND, 1501),
        Err(RelayError::Revoked { .. })
    ));
    let events = records.lock().map_err(|_| "audit lock")?;
    assert_eq!(events.len(), 2);
    for event in events.iter() {
        assert_eq!(event.outcome, RelayAuditOutcome::RejectedRevoked);
        assert_eq!(event.reason, Some("policy_denied"));
        assert_eq!((event.bytes_forwarded, event.duration_ms), (0, 0));
    }
    Ok(())
}

#[test]
fn forwarding_at_expiry_audits_once() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let mut relay = table(&signer, 1)?;
    let records = Arc::new(Mutex::new(Vec::new()));
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let (a, _) = relay.attach_directional(
        ticket(&signer, 1),
        &signer.verifying_key(),
        &request(),
        OUTBOUND,
        1500,
    )?;
    let frame = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[64])?;
    assert_eq!(
        relay.route_datagram(&frame, ADDRESS_A, 1540),
        Err(RelayError::TicketExpired {
            expires_at: 1540,
            now: 1540
        })
    );
    relay.prune(1540)?;
    let events = records.lock().map_err(|_| "audit lock")?;
    let [_, end] = events.as_slice() else {
        return Err("expected exactly one expiry".into());
    };
    assert_eq!(end.outcome, RelayAuditOutcome::Expired);
    assert_eq!(end.reason, Some("ticket_expired"));
    assert_eq!(end.bytes_forwarded, 0);
    Ok(())
}

#[test]
fn candidate_expiry_reclaims_only_the_affected_peers_and_audits_once()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = RelaySessionTable::new(target(), [1; 16], 1, 1, 2, 2)?;
    relay.apply_policy_envelope(policy(&signer, 1, 1, None), &key, 1500)?;
    relay.set_per_peer_ledger_limit(std::num::NonZeroUsize::MIN);
    let records = Arc::new(Mutex::new(Vec::new()));
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));

    // A and B remain at their limit even while disconnected.
    let (first, _) =
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let frame = RelayHeader::seal_frame(&[17; 32], first.0, 1, &[64; 1200])?;
    relay.route_datagram(&frame, ADDRESS_A, 1500)?;
    relay.close(first);

    let other = SessionAttachRequest {
        peer_a: PeerId([4; 32]),
        peer_b: PeerId([5; 32]),
        ..request()
    };
    let other_ticket = |id, expires_at| {
        let mut payload = ticket(&signer, id).payload;
        payload.initiator_pk = other.peer_a;
        payload.responder_pk = other.peer_b;
        payload.expires_at = expires_at;
        SignedTicket::sign("issuer".into(), payload, &signer)
    };
    let (a, b) = relay.attach_directional(other_ticket(2, 1510), &key, &other, OUTBOUND, 1500)?;
    let frame = RelayHeader::seal_frame(&other.hop_key_a, a.0, 1, &[64; 12])?;
    relay.route_datagram(&frame, other.addr_a, 1501)?;
    let fresh = other_ticket(3, 1540);
    assert_eq!(
        relay.validate_candidate(&fresh, &key, 1509),
        Err(RelayError::LedgerCapacityExceeded { capacity: 2 })
    );
    assert!(relay.contains_session(b));
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 4), &key, 1510),
        Err(RelayError::PeerLedgerFull { capacity: 1 })
    );
    assert!(!relay.contains_session(a));
    assert!(!relay.contains_session(b));
    assert_eq!(relay.charged_tickets(), 1);
    relay.validate_candidate(&fresh, &key, 1510)?;
    relay.attach_directional(fresh, &key, &other, OUTBOUND, 1510)?;
    relay.close(b);
    assert_eq!(relay.prune(1510)?, 0);
    {
        let log = records.lock().map_err(|_| "audit lock")?;
        let mut events = log.iter().filter(|e| e.ticket_id == TicketId([2; 16]));
        let start = events.next().ok_or("missing attach")?;
        assert_eq!(start.outcome, RelayAuditOutcome::Attached);
        let end = events.next().ok_or("missing expiry")?;
        assert_eq!(end.outcome, RelayAuditOutcome::Expired);
        assert_eq!(end.reason, Some("ticket_expired"));
        assert_eq!(end.bytes_forwarded, 12);
        assert_eq!(end.duration_ms, 10_000);
        assert!(events.next().is_none());
    }

    // A reconnect needs no new ledger slot, but cannot recover spent quota.
    let reconnect = ticket(&signer, 1);
    relay.validate_candidate(&reconnect, &key, 1510)?;
    let (next, _) = relay.attach_directional(reconnect, &key, &request(), OUTBOUND, 1510)?;
    let frame = RelayHeader::seal_frame(&[17; 32], next.0, 1, &[64; 1200])?;
    relay.route_datagram(&frame, ADDRESS_A, 1510)?;
    assert_eq!(
        relay.route_datagram(
            &RelayHeader::seal_frame(&[17; 32], next.0, 2, &[64])?,
            ADDRESS_A,
            1510,
        ),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1,
        })
    );
    Ok(())
}

#[test]
fn shutdown_audits_once_and_reconnect_cannot_spend_the_same_bytes_twice()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let records = Arc::new(Mutex::new(Vec::new()));
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let (a, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let (_, b) = relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1500)?;
    let frame = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[64; 1200])?;
    relay.route_datagram_in_place(&mut frame.to_vec(), ADDRESS_A, 1502)?;
    relay.shutdown();
    relay.shutdown();
    assert!(!relay.contains_session(a));
    assert!(!relay.contains_session(b));
    assert!(relay.is_empty());
    {
        let log = records.lock().map_err(|_| "audit lock")?;
        assert_eq!(log.len(), 4);
        for (id, bytes) in [(1, 1200), (2, 0)] {
            assert!(log.iter().any(|e| {
                e.ticket_id == TicketId([id; 16])
                    && e.duration_ms == 2000
                    && e.bytes_forwarded == bytes
                    && e.outcome == RelayAuditOutcome::ForwardedClosed
            }));
        }
    }
    let (new_a, _) =
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1502)?;
    assert_ne!(new_a, a);
    relay.attach_directional(ticket(&signer, 3), &key, &request(), OUTBOUND, 1502)?;
    rejected_in_place(
        &mut relay,
        &frame,
        ADDRESS_A,
        1502,
        RelayError::UnknownSession { session_id: a.0 },
    );
    let data = RelayHeader::seal_frame(&[17; 32], new_a.0, 1, &[64; 1200])?;
    relay.route_datagram(&data, ADDRESS_A, 1502)?;
    let extra = RelayHeader::seal_frame(&[17; 32], new_a.0, 2, &[64])?;
    rejected_in_place(
        &mut relay,
        &extra,
        ADDRESS_A,
        1502,
        RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1,
        },
    );
    Ok(())
}

#[test]
fn full_table_retries_keep_live_tickets_until_the_exact_deadline()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = RelaySessionTable::new(target(), [1; 16], 1, 1, 1, 1)?;
    relay.apply_policy_envelope(policy(&signer, 1, 1, None), &key, 1500)?;
    let (a, b) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let mut payload = ticket(&signer, 2).payload;
    payload.expires_at = 1550;
    let candidate = SignedTicket::sign("issuer".into(), payload, &signer);
    for now in [1538, 1539, 1539] {
        assert_eq!(
            relay.attach_directional(ticket(&signer, 3), &key, &request(), OUTBOUND, now),
            Err(RelayError::SessionTableFull { capacity: 1 })
        );
        assert!(relay.contains_session(b));
    }
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 1), &key, 1539),
        Err(RelayError::TicketInUse)
    );
    let (next, _) = relay.attach_directional(candidate, &key, &request(), OUTBOUND, 1540)?;
    assert!(!relay.contains_session(a));
    assert!(!relay.contains_session(b));
    assert!(relay.contains_session(next));
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 1), &key, 1538),
        Err(RelayError::TicketExpired {
            expires_at: 1540,
            now: 1540
        })
    );
    assert_eq!(
        relay.validate_candidate(&ticket(&signer, 1), &key, 1537),
        Err(RelayError::ClockRollback)
    );
    let frame = RelayHeader::seal_frame(&[17; 32], next.0, 4, &[64])?;
    rejected_in_place(
        &mut relay,
        &frame,
        ADDRESS_A,
        1550,
        RelayError::TicketExpired {
            expires_at: 1550,
            now: 1550,
        },
    );
    assert!(relay.is_empty());
    Ok(())
}

#[test]
fn final_complete_pair_never_wraps_or_aliases_a_retired_session()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    relay.next_id = u32::MAX.saturating_sub(3);
    let (a, b) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    assert_eq!(a.0, u32::MAX.saturating_sub(2));
    assert_eq!(b.0, u32::MAX.saturating_sub(1));
    assert!(relay.contains_session(b));
    assert!(!relay.contains_session(RelaySessionId(u32::MAX)));
    relay.close(b);
    assert!(!relay.contains_session(a));
    assert_eq!(
        relay.attach_directional(ticket(&signer, 2), &key, &request(), OUTBOUND, 1500),
        Err(RelayError::SessionTableFull { capacity: 8 })
    );
    assert!(relay.is_empty());
    relay.validate_candidate(&ticket(&signer, 2), &key, 1500)?;
    Ok(())
}

#[test]
fn only_authenticated_expired_policy_advances_the_resync_floors()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    let (a, _) = relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
    let snapshot = |sequence, min_policy_epoch, issued_at, expires_at| {
        PolicyEnvelope::sign(
            PolicyRevision {
                sequence,
                base_sequence: None,
                min_policy_epoch,
                issued_at,
                expires_at,
            },
            vec![],
            "gov".into(),
            &signer,
        )
    };
    let mut forged = snapshot(9, 10, 1500, 1501);
    forged.revision.sequence = 10;
    assert_eq!(
        relay.apply_policy_envelope(forged, &key, 1501),
        Err(RelayError::Proto(ProtoError::InvalidSignature))
    );
    assert!(relay.contains_session(a));
    assert_eq!(
        relay.apply_policy_envelope(snapshot(4, 6, 1500, 1501), &key, 1501),
        Err(RelayError::PolicyUnavailable)
    );
    assert!(!relay.contains_session(a));
    assert!(matches!(
        relay.apply_policy_envelope(snapshot(3, 6, 1501, 1561), &key, 1501),
        Err(RelayError::StalePolicyEnvelope { .. })
    ));
    assert_eq!(
        relay.apply_policy_envelope(snapshot(4, 5, 1501, 1561), &key, 1501),
        Err(RelayError::PolicyUnavailable)
    );
    relay.apply_policy_envelope(snapshot(4, 6, 1501, 1561), &key, 1501)?;
    assert!(matches!(
        relay.validate_candidate(&ticket(&signer, 1), &key, 1501),
        Err(RelayError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn every_governance_scope_evicts_active_sessions() -> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    for scope in [
        Some(PolicyTarget::AppId(1)),
        Some(PolicyTarget::Peer(B)),
        Some(PolicyTarget::Ticket(TicketId([1; 16]))),
        Some(PolicyTarget::SigningKeyId("issuer".into())),
        Some(PolicyTarget::GlobalKillSwitch),
        Some(PolicyTarget::Relaying),
        None,
    ] {
        let mut relay = table(&signer, 1)?;
        relay.attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1500)?;
        let epoch = if scope.is_none() { 6 } else { 1 };
        assert_eq!(
            relay.apply_policy_envelope(policy(&signer, 2, epoch, scope), &key, 1501)?,
            1
        );
        assert!(
            relay
                .attach_directional(ticket(&signer, 1), &key, &request(), OUTBOUND, 1501)
                .is_err()
        );
    }
    Ok(())
}
