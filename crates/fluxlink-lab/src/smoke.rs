use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use ed25519_dalek::SigningKey;
use fluxlink_path::{PolicyDecision, PolicyGuard, build_endpoint_config, rpk_sni_for_peer};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::ticket::{
    AuditTraceId, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId, TicketPayload,
};
use fluxlink_proto::wire::{MAX_RELAY_INNER_PAYLOAD, RELAY_HEADER_LEN, RelayHeader};
use fluxlink_relay::{
    RelayError, RelaySessionTable, RevocationStore, SessionAttachRequest, TicketReplayLedger,
};
use fluxlink_sock::demux::{DemuxDecision, classify_datagram, plan_relay_segments};
use fluxlink_sock::{MappedAddrTable, RealRoute};
use fluxlink_xfer::{
    RangeRequest, compute_outboard, decode_and_verify_range, encode_validated_range,
    enforce_content_policy,
};

/// Adapter bridging `fluxlink-relay`'s [`RevocationStore`] to `fluxlink-path`'s [`PolicyGuard`]
/// for end-to-end lab verification.
#[derive(Debug)]
pub struct LabPolicyGuard<'a> {
    store: &'a RevocationStore,
}

impl<'a> LabPolicyGuard<'a> {
    /// Wraps a [`RevocationStore`] snapshot for policy checks.
    pub const fn new(store: &'a RevocationStore) -> Self {
        Self { store }
    }
}

impl PolicyGuard for LabPolicyGuard<'_> {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        match self.store.check_ticket(ticket) {
            Ok(()) => PolicyDecision::Allow,
            Err(err) => PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: err.to_string(),
            },
        }
    }

    fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
        if self.store.is_content_revoked(content_id) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: String::from("revoked in lab store"),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

/// Runs a deterministic cross-crate contract check exercising `proto`, `sock`, `relay`, `path`,
/// and `xfer` together: Ed25519 ticket verification, 1280B MTU 17B `0x0C` keyed BLAKE3 relay auth,
/// `MappedAddr` routing, signed `PolicyEnvelope` hot revocation, and `bao-tree` 16 KiB verification.
pub fn run_cross_crate_contract_smoke() -> Result<(), Box<dyn std::error::Error>> {
    // 1. QUIC endpoint greasing-off config + RFC 7250 RPK SNI + Path 0 1280B IPv6 MTU budget.
    let _ep_cfg = build_endpoint_config();
    let _sni = rpk_sni_for_peer(PeerId([0x22; 32]))?;
    let plan = plan_relay_segments(2400, Some(MAX_RELAY_INNER_PAYLOAD))?;
    if plan.packet_count != 2 || plan.segment_size + RELAY_HEADER_LEN > 1232 {
        return Err("relay segment plan violated 1280B IPv6 MTU budget".into());
    }

    // 2. Ed25519 signed ticket issuance and offline verification.
    let cp_signing_key = SigningKey::from_bytes(&[0x44u8; 32]);
    let cp_verifying_key = cp_signing_key.verifying_key();
    let ticket = SignedTicket::sign(
        String::from("lab-cp-k1"),
        TicketPayload {
            version: 1,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            policy_epoch: 1,
            flags: TicketFlags::ALLOW_RELAY_DATA,
            initiator_pk: PeerId([0x11; 32]),
            responder_pk: PeerId([0x22; 32]),
            relay_target: RelayTarget::Rv {
                rv_id: String::from("lab-rv-1"),
            },
            relay_quota_bytes: 65_536,
            punch_budget: 32,
            issued_at: 1_000,
            expires_at: 2_000,
            app_scope: 1,
            app_claims: Vec::new(),
        },
        &cp_signing_key,
    );
    ticket.verify(&cp_verifying_key)?;

    // 3. Relay attach + MappedAddr + forged 0x0C zero-quota rejection + authentic forwarding.
    let key_a = [0xAAu8; 32];
    let key_b = [0xBBu8; 32];
    let mut sessions = RelaySessionTable::new(8);
    let mut ledger = TicketReplayLedger::new(8);
    let a_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 40001));
    let b_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40002));
    let (sid_a, _sid_b) = sessions.attach(SessionAttachRequest {
        ticket_id: ticket.payload.ticket_id,
        audit_trace_id: ticket.payload.audit_trace_id,
        app_id: ticket.payload.app_id,
        expires_at: ticket.payload.expires_at,
        quota_bytes: ticket.payload.relay_quota_bytes,
        peer_a: ticket.payload.initiator_pk,
        addr_a: a_addr,
        hop_key_a: key_a,
        peer_b: ticket.payload.responder_pk,
        addr_b: b_addr,
        hop_key_b: key_b,
    })?;

    let mut mapped_table = MappedAddrTable::new(8);
    let mapped = mapped_table.get_or_insert(RealRoute::Relay {
        target: RelayTarget::Rv {
            rv_id: String::from("lab-rv-1"),
        },
        session_id: sid_a.0,
    })?;
    if mapped_table.lookup_route(mapped).is_none() {
        return Err("mapped relay route missing".into());
    }

    let forged = RelayHeader::seal_frame(&[0x00u8; 32], sid_a.0, 1, &[0xC0u8; 1200])?;
    if sessions.route_datagram(&forged, a_addr, 1_500, &mut ledger)
        != Err(RelayError::InvalidMacTag)
    {
        return Err("forged 0x0C packet was not rejected".into());
    }
    if !ledger.is_empty() {
        return Err("forged 0x0C packet unexpectedly consumed quota".into());
    }

    let authentic =
        RelayHeader::seal_frame(&key_a, sid_a.0, 1, &[0xC0u8; MAX_RELAY_INNER_PAYLOAD])?;
    if !matches!(
        classify_datagram(&authentic)?,
        DemuxDecision::FluxLinkRelay {
            inner_len: MAX_RELAY_INNER_PAYLOAD,
            ..
        }
    ) {
        return Err("expected FluxLinkRelay demux decision".into());
    }
    let (forwarded_to, _, _) = sessions.route_datagram(&authentic, a_addr, 1_500, &mut ledger)?;
    if forwarded_to != b_addr {
        return Err("relay forwarded to unexpected peer address".into());
    }

    // 4. bao-tree 16 KiB verified range transfer + Ed25519 signed PolicyEnvelope hot revocation.
    let blob = vec![0x5Au8; 32_768 + 123];
    let (content_id, outboard) = compute_outboard(&blob)?;
    let range_req = RangeRequest {
        content_id,
        start_group: 0,
        group_count: 3,
        omit_proof: false,
    };
    let encoded_stream = encode_validated_range(&blob, &outboard, &range_req)?;
    let verified_bytes = decode_and_verify_range(&encoded_stream, &range_req)?;
    if verified_bytes.as_ref() != blob.as_slice() {
        return Err("bao-tree verified output mismatch".into());
    }

    let mut revocations = RevocationStore::new();
    enforce_content_policy(&LabPolicyGuard::new(&revocations), &content_id)?;
    let signed_env = PolicyEnvelope::sign(
        1,
        1,
        1_501,
        vec![RevocationEntry {
            target: PolicyTarget::Content(content_id),
            action: PolicyAction::Revoke,
            reason: String::from("lab-revocation"),
        }],
        String::from("lab-gov"),
        &cp_signing_key,
    );
    revocations.apply_verified_envelope(signed_env, &cp_verifying_key)?;
    if enforce_content_policy(&LabPolicyGuard::new(&revocations), &content_id).is_ok() {
        return Err("revoked content was unexpectedly permitted".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cross_crate_contract_smoke_passes() -> Result<(), Box<dyn std::error::Error>> {
        run_cross_crate_contract_smoke()
    }
}
