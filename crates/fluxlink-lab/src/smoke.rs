use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use ed25519_dalek::SigningKey;
use fluxlink_path::{PolicyDecision, PolicyGuard, build_endpoint_config, rpk_sni_for_peer};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_proto::wire::{MAX_RELAY_INNER_PAYLOAD, RELAY_HEADER_LEN, RelayHeader};
use fluxlink_relay::{RelayError, RelaySessionTable, RevocationStore, SessionAttachRequest};
use fluxlink_sock::demux::{DemuxDecision, classify_datagram, plan_relay_segments};
use fluxlink_sock::{MappedAddrTable, RealRoute};
use fluxlink_xfer::{
    DownloadPolicyGuard, RangeRequest, compute_outboard, decode_and_verify_range,
    encode_validated_range, enforce_content_policy,
};

/// Adapter bridging `fluxlink-relay`'s [`RevocationStore`] to `fluxlink-path`'s [`PolicyGuard`]
/// for end-to-end lab verification.
#[derive(Debug)]
pub struct LabPolicyGuard<'a> {
    store: &'a RevocationStore,
    now: i64,
}

impl<'a> LabPolicyGuard<'a> {
    /// Wraps a [`RevocationStore`] snapshot for policy checks.
    pub const fn new(store: &'a RevocationStore, now: i64) -> Self {
        Self { store, now }
    }
}

impl PolicyGuard for LabPolicyGuard<'_> {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        decision(self.store.check_ticket(ticket, self.now))
    }

    fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
        decision(self.store.check_content(*content_id, self.now))
    }
}

impl DownloadPolicyGuard for LabPolicyGuard<'_> {
    fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision {
        decision(self.store.check_binding(*binding, self.now))
    }
}

fn decision(result: Result<(), RelayError>) -> PolicyDecision {
    match result {
        Ok(()) => PolicyDecision::Allow,
        Err(RelayError::Revoked { code, reason }) => PolicyDecision::Deny { code, reason },
        Err(err) => PolicyDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            reason: err.to_string(),
        },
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
    let blob = vec![0x5Au8; 32_768 + 123];
    let (content_id, outboard) = compute_outboard(&blob)?;
    let activation = [9; 16];
    let target = || RelayTarget::Rv {
        rv_id: String::from("lab-rv-1"),
    };
    let ticket = SignedTicket::sign(
        String::from("lab-cp-k1"),
        TicketPayload {
            version: PROTOCOL_VERSION,
            relay_instance: activation,
            binding: Some(ContentBinding {
                content_id,
                mapping_id: [6; 16],
            }),
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            policy_epoch: 1,
            flags: TicketFlags::ALLOW_RELAY_DATA,
            initiator_pk: PeerId([0x11; 32]),
            responder_pk: PeerId([0x22; 32]),
            relay_target: target(),
            relay_quota_bytes: 65_536,
            punch_budget: 32,
            issued_at: 1_500,
            expires_at: 1_700,
            app_scope: AppScope::P2SP,
            app_claims: Vec::new(),
        },
        &cp_signing_key,
    );
    ticket.verify(&cp_verifying_key)?;

    // 3. Relay attach + MappedAddr + forged 0x0C zero-quota rejection + authentic forwarding.
    let key_a = [0xAAu8; 32];
    let key_b = [0xBBu8; 32];
    let mut sessions = RelaySessionTable::new(target(), activation, 1, 1, 8, 8)?;
    let revision = PolicyRevision {
        sequence: 1,
        base_sequence: None,
        min_policy_epoch: 1,
        issued_at: 1500,
        expires_at: 1560,
    };
    sessions.apply_policy_envelope(
        PolicyEnvelope::sign(revision, vec![], "lab-gov".into(), &cp_signing_key),
        &cp_verifying_key,
        1500,
    )?;
    let a_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 10), 40001));
    let b_addr = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 20), 40002));
    let req = SessionAttachRequest {
        peer_a: ticket.payload.initiator_pk,
        addr_a: a_addr,
        hop_key_a: key_a,
        peer_b: ticket.payload.responder_pk,
        addr_b: b_addr,
        hop_key_b: key_b,
    };
    let outbound_b = [0xDD; 32];
    let (sid_a, sid_b) = sessions.attach_directional(
        ticket,
        &cp_verifying_key,
        &req,
        [[0xCC; 32], outbound_b],
        1500,
    )?;

    let mut mapped_table = MappedAddrTable::new(8);
    let mapped = mapped_table.get_or_insert(RealRoute::Relay {
        target: target(),
        session_id: sid_a.0,
    })?;
    if mapped_table.lookup_route(mapped).is_none() {
        return Err("mapped relay route missing".into());
    }

    let forged = RelayHeader::seal_frame(&[0x00u8; 32], sid_a.0, 1, &[0xC0u8; 1200])?;
    if sessions.route_datagram(&forged, a_addr, 1_500) != Err(RelayError::InvalidMacTag) {
        return Err("forged 0x0C packet was not rejected".into());
    }
    if sessions.charged_tickets() != 0 {
        return Err("forged 0x0C packet unexpectedly consumed quota".into());
    }

    let authentic =
        RelayHeader::seal_frame(&key_a, sid_a.0, 1, &[0xC0u8; MAX_RELAY_INNER_PAYLOAD])?;
    if !matches!(
        classify_datagram(&authentic),
        DemuxDecision::FluxLinkRelay {
            inner_len: MAX_RELAY_INNER_PAYLOAD,
            ..
        }
    ) {
        return Err("expected FluxLinkRelay demux decision".into());
    }
    let (forwarded_to, frame) = sessions.route_datagram(&authentic, a_addr, 1_500)?;
    let (header, inner) = RelayHeader::decode_frame(&frame)?;
    if forwarded_to != b_addr
        || header.session_id != sid_b.0
        || !header.verify_hop_tag(&outbound_b, inner)
    {
        return Err("relay forwarded to unexpected peer address".into());
    }

    // 4. Only verified peer bytes count as transferred.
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
    verify_revocation(&mut sessions, &cp_signing_key, content_id, revision)
}

fn verify_revocation(
    sessions: &mut RelaySessionTable,
    cp_signing_key: &SigningKey,
    content_id: ContentId,
    revision: PolicyRevision,
) -> Result<(), Box<dyn std::error::Error>> {
    let cp_verifying_key = cp_signing_key.verifying_key();
    enforce_content_policy(&LabPolicyGuard::new(sessions.policy(), 1500), &content_id)?;
    let signed_env = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 2,
            base_sequence: Some(1),
            issued_at: 1501,
            ..revision
        },
        vec![RevocationEntry {
            target: PolicyTarget::Content(content_id),
            action: PolicyAction::Revoke,
            reason: String::from("lab-revocation"),
        }],
        String::from("lab-gov"),
        cp_signing_key,
    );
    if sessions.apply_policy_envelope(signed_env, &cp_verifying_key, 1501)? != 1
        || !sessions.is_empty()
    {
        return Err("content revocation did not evict the bound session".into());
    }
    if enforce_content_policy(&LabPolicyGuard::new(sessions.policy(), 1501), &content_id).is_ok() {
        return Err("revoked content was unexpectedly permitted".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fluxlink_xfer::{DownloadSnapshot, DownloadTask, RootTrust, XferError};
    use std::sync::RwLock;

    struct LivePolicy(RwLock<RevocationStore>);

    impl LivePolicy {
        fn check(&self, f: impl FnOnce(&LabPolicyGuard<'_>) -> PolicyDecision) -> PolicyDecision {
            match self.0.read() {
                Ok(store) => f(&LabPolicyGuard::new(&store, 1500)),
                Err(_) => decision(Err(RelayError::PolicyUnavailable)),
            }
        }
    }

    impl PolicyGuard for LivePolicy {
        fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
            self.check(|guard| guard.check_ticket(ticket))
        }
        fn check_content(&self, content: &ContentId) -> PolicyDecision {
            self.check(|guard| guard.check_content(content))
        }
    }

    impl DownloadPolicyGuard for LivePolicy {
        fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision {
            self.check(|guard| guard.check_mapping(binding))
        }
    }

    #[test]
    fn signed_mapping_clear_cannot_revive_an_old_download() -> Result<(), Box<dyn std::error::Error>>
    {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let policy = LivePolicy(RwLock::new(RevocationStore::new(1, 1)));
        let apply = |sequence, base_sequence, entries| -> Result<(), Box<dyn std::error::Error>> {
            let envelope = PolicyEnvelope::sign(
                PolicyRevision {
                    sequence,
                    base_sequence,
                    min_policy_epoch: 1,
                    issued_at: 1500,
                    expires_at: 1560,
                },
                entries,
                "governance".into(),
                &signer,
            );
            policy
                .0
                .write()
                .map_err(|_| "policy lock poisoned")?
                .apply_verified_envelope(envelope, &signer.verifying_key(), 1500)?;
            Ok(())
        };
        apply(1, None, vec![])?;
        let data = b"versioned content";
        let (content_id, outboard) = compute_outboard(data)?;
        let binding = ContentBinding {
            content_id,
            mapping_id: [1; 16],
        };
        let snapshot = DownloadSnapshot {
            epoch: 1,
            binding,
            origin_revision: [2; 32],
        };
        let directory =
            std::env::temp_dir().join(format!("fluxlink-mapping-{}", std::process::id()));
        std::fs::create_dir(&directory)?;
        let destination = directory.join("published");
        let mut task = DownloadTask::create(
            snapshot,
            RootTrust::AuthenticatedRoot,
            &policy,
            directory.join("stage"),
            &destination,
        )?;
        let first = task.begin_range(0, 1)?;
        let delayed = task.begin_range(0, 1)?;
        let wire = encode_validated_range(data, &outboard, first.request())?;
        let rule = |action| {
            vec![RevocationEntry {
                target: PolicyTarget::Mapping(binding.mapping_id),
                action,
                reason: "mapping review".into(),
            }]
        };
        apply(2, Some(1), rule(PolicyAction::Revoke))?;
        assert_eq!(
            task.commit_peer(&first, &binding, &wire),
            Err(XferError::MappingRevoked)
        );
        assert_eq!(policy.check_content(&content_id), PolicyDecision::Allow);
        assert_eq!(
            policy.check_mapping(&ContentBinding {
                mapping_id: [3; 16],
                ..binding
            }),
            PolicyDecision::Allow
        );
        apply(3, Some(2), rule(PolicyAction::Clear))?;
        assert_eq!(policy.check_mapping(&binding), PolicyDecision::Allow);
        assert_eq!(
            task.commit_peer(&delayed, &binding, &wire),
            Err(XferError::MappingRevoked)
        );
        assert_eq!(task.publish(), Err(XferError::MappingRevoked));
        #[cfg(unix)]
        task.discard()?;
        #[cfg(not(unix))]
        {
            assert!(matches!(task.discard(), Err(XferError::Io { .. })));
            std::fs::remove_file(directory.join("stage"))?;
        }
        let mut fresh = DownloadTask::create(
            DownloadSnapshot {
                epoch: 2,
                ..snapshot
            },
            RootTrust::AuthenticatedRoot,
            &policy,
            directory.join("fresh"),
            &destination,
        )?;
        let lease = fresh.begin_range(0, 1)?;
        fresh.commit_peer(&lease, &binding, &wire)?;
        fresh.publish()?;
        drop(fresh);
        assert_eq!(std::fs::read(&destination)?, data);
        std::fs::remove_file(destination)?;
        std::fs::remove_dir(directory)?;
        Ok(())
    }

    #[test]
    fn cross_crate_contract_smoke_passes() -> Result<(), Box<dyn std::error::Error>> {
        run_cross_crate_contract_smoke()
    }
}
