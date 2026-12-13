use super::*;
use ed25519_dalek::SigningKey;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, TicketId, TicketPayload,
};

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
    SignedTicket::sign(
        "issuer".into(),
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
            app_scope: 1,
            app_claims: Vec::new(),
        },
        signer,
    )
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
fn authenticated_rebind_requires_control_confirmation_and_preserves_quota()
-> Result<(), Box<dyn std::error::Error>> {
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut table = table(&signer, 1)?;
    let (a, b) = table.attach(ticket(&signer, 1), &key, &request(), 1500)?;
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
    assert!(header.verify_hop_tag(&[34; 32], inner));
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
        table.attach(ticket(&signer, 1), &key, &request(), 1501),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1
        })
    );
    assert!(table.is_empty());
    Ok(())
}

#[test]
fn peer_limit_and_audit_survive_reconnect() -> Result<(), Box<dyn std::error::Error>> {
    use std::sync::{Arc, Mutex};
    struct Records(Arc<Mutex<Vec<RelayAuditRecord>>>);
    impl AuditSink for Records {
        fn record(&self, e: &RelayAuditRecord) {
            self.0
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .push(RelayAuditRecord { reason: None, ..*e });
        }
    }
    let records = Arc::new(Mutex::new(Vec::new()));
    let signer = SigningKey::from_bytes(&[7; 32]);
    let key = signer.verifying_key();
    let mut relay = table(&signer, 1)?;
    relay.set_per_peer_ledger_limit(std::num::NonZeroUsize::MIN);
    relay.set_audit_sink(Box::new(Records(Arc::clone(&records))));
    let (id, _) = relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
    relay.close(id);
    let (id, _) = relay.attach(ticket(&signer, 2), &key, &request(), 1501)?;
    let frame = RelayHeader::seal_frame(&[17; 32], id.0, u32::MAX, &[192; 12])?;
    relay.route_datagram(&frame, ADDRESS_A, 1500)?;
    relay.confirm_control_path(id, A, ADDRESS_A, 1, 1501)?;
    assert!(matches!(
        relay.route_datagram(&frame, ADDRESS_A, 1501),
        Err(RelayError::ReplayedSequence { .. })
    ));
    relay.close(id);
    assert_eq!(
        relay.attach(ticket(&signer, 3), &key, &request(), 1501),
        Err(RelayError::PeerLedgerFull { capacity: 1 })
    );
    relay.attach(ticket(&signer, 2), &key, &request(), 1501)?;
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
        relay.attach(
            SignedTicket::sign("issuer".into(), empty, &signer),
            &key,
            &request(),
            1500
        ),
        Err(RelayError::QuotaExhausted {
            remaining: 0,
            requested: 1
        })
    );
    let (a, _) = relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
    assert_eq!(
        relay.attach(ticket(&signer, 1), &key, &request(), 1500),
        Err(RelayError::TicketInUse)
    );
    assert_eq!(
        relay.attach(ticket(&signer, 2), &key, &request(), 1500),
        Err(RelayError::LedgerCapacityExceeded { capacity: 1 })
    );
    assert_eq!(relay.len(), 1);
    assert_eq!(relay.charged_tickets(), 0);
    relay.close(a);
    let (b, _) = relay.attach(ticket(&signer, 2), &key, &request(), 1500)?;
    let packet = RelayHeader::seal_frame(&[17; 32], b.0, 1, &[192; 1200])?;
    relay.route_datagram(&packet, ADDRESS_A, 1501)?;
    relay.close(b);
    assert_eq!(
        relay.attach(ticket(&signer, 1), &key, &request(), 1501),
        Err(RelayError::LedgerCapacityExceeded { capacity: 1 })
    );
    let (c, _) = relay.attach(ticket(&signer, 2), &key, &request(), 1501)?;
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
    relay.attach(
        SignedTicket::sign("issuer".into(), fresh, &signer),
        &key,
        &request(),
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
    relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
    assert_eq!(
        relay.apply_policy_envelope(
            policy(&signer, 2, 1, Some(PolicyTarget::Mapping([1; 16]))),
            &key,
            1501
        )?,
        1
    );
    relay.attach(ticket(&signer, 2), &key, &request(), 1501)?;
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
    relay.attach(ticket(&signer, 3), &key, &request(), 1502)?;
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
        restarted.attach(ticket(&signer, 1), &key, &request(), 1500),
        Err(RelayError::Unauthorized)
    );
    let mut relay = table(&signer, 1)?;
    let mut bad = ticket(&signer, 1);
    bad.payload.app_id = 8;
    assert!(matches!(
        relay.attach(bad, &key, &request(), 1500),
        Err(RelayError::Proto(_))
    ));
    let mut p = ticket(&signer, 1).payload;
    p.flags = TicketFlags::ALLOW_PEER_RELAY;
    assert_eq!(
        relay.attach(
            SignedTicket::sign("issuer".into(), p, &signer),
            &key,
            &request(),
            1500
        ),
        Err(RelayError::Unauthorized)
    );
    let (a, _) = relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
    let data = RelayHeader::seal_frame(&[17; 32], a.0, 1, &[192])?;
    assert!(matches!(
        relay.route_datagram(&data, ADDRESS_A, 1540),
        Err(RelayError::TicketExpired { .. })
    ));
    assert_eq!(
        relay.attach(ticket(&signer, 1), &key, &request(), 1501),
        Err(RelayError::ClockRollback)
    );
    assert_eq!(
        relay.attach(ticket(&signer, 1), &key, &request(), 1560),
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
    relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
    let (b, _) = relay.attach(ticket(&signer, 2), &key, &request(), 1500)?;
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
            .attach(ticket(&signer, 1), &key, &request(), 1501)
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
            .attach(ticket(&signer, 2), &key, &request(), 1504)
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
    let (a, _) = relay.attach(
        SignedTicket::sign("issuer".into(), payload, &signer),
        &key,
        &request(),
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
        None,
    ] {
        let mut relay = table(&signer, 1)?;
        relay.attach(ticket(&signer, 1), &key, &request(), 1500)?;
        let epoch = if scope.is_none() { 6 } else { 1 };
        assert_eq!(
            relay.apply_policy_envelope(policy(&signer, 2, epoch, scope), &key, 1501)?,
            1
        );
        assert!(
            relay
                .attach(ticket(&signer, 1), &key, &request(), 1501)
                .is_err()
        );
    }
    Ok(())
}
