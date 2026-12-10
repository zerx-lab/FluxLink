use std::collections::HashSet;

use ed25519_dalek::VerifyingKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, PolicyAction, PolicyEnvelope, PolicyTarget, ResourceKey};
use fluxlink_proto::ticket::{PeerId, SignedTicket};

use crate::RelayError;

/// In-memory governance & hot-revocation store fed by monotonically sequenced `PolicyEnvelope`s.
#[derive(Debug, Default)]
pub struct RevocationStore {
    last_sequence: u64,
    min_policy_epoch: u64,
    global_kill_switch: bool,
    revoked_contents: HashSet<ContentId>,
    revoked_peers: HashSet<PeerId>,
    revoked_apps: HashSet<u32>,
    revoked_key_ids: HashSet<String>,
    revoked_resources: HashSet<ResourceKey>,
}

impl RevocationStore {
    /// Creates an empty revocation store at sequence 0.
    pub fn new() -> Self {
        Self::default()
    }

    /// Returns the highest applied `PolicyEnvelope::sequence`.
    pub const fn last_sequence(&self) -> u64 {
        self.last_sequence
    }

    /// Returns the minimum accepted `TicketPayload::policy_epoch`.
    pub const fn min_policy_epoch(&self) -> u64 {
        self.min_policy_epoch
    }

    /// Returns `true` if the global emergency kill-switch is active.
    pub const fn is_global_kill_switch_active(&self) -> bool {
        self.global_kill_switch
    }

    /// Verifies `envelope`'s Ed25519 signature against `verifying_key` before applying it
    /// with strict monotonic anti-rollback ordering.
    pub fn apply_verified_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        verifying_key: &VerifyingKey,
    ) -> Result<(), RelayError> {
        envelope.verify(verifying_key)?;
        self.apply_envelope(envelope)
    }

    /// Applies an already-verified [`PolicyEnvelope`] by ownership (zero deep-copy), enforcing
    /// strict monotonic anti-rollback ordering.
    pub fn apply_envelope(&mut self, envelope: PolicyEnvelope) -> Result<(), RelayError> {
        if envelope.sequence <= self.last_sequence {
            return Err(RelayError::StalePolicyEnvelope {
                current_sequence: self.last_sequence,
                incoming_sequence: envelope.sequence,
            });
        }

        self.last_sequence = envelope.sequence;
        if envelope.min_policy_epoch > self.min_policy_epoch {
            self.min_policy_epoch = envelope.min_policy_epoch;
        }

        for entry in envelope.entries {
            match (entry.target, entry.action) {
                (PolicyTarget::GlobalKillSwitch, PolicyAction::Revoke) => {
                    self.global_kill_switch = true;
                }
                (PolicyTarget::GlobalKillSwitch, PolicyAction::Clear) => {
                    self.global_kill_switch = false;
                }
                (PolicyTarget::Content(id), PolicyAction::Revoke) => {
                    let _ = self.revoked_contents.insert(id);
                }
                (PolicyTarget::Content(id), PolicyAction::Clear) => {
                    let _ = self.revoked_contents.remove(&id);
                }
                (PolicyTarget::Peer(peer), PolicyAction::Revoke) => {
                    let _ = self.revoked_peers.insert(peer);
                }
                (PolicyTarget::Peer(peer), PolicyAction::Clear) => {
                    let _ = self.revoked_peers.remove(&peer);
                }
                (PolicyTarget::AppId(app_id), PolicyAction::Revoke) => {
                    let _ = self.revoked_apps.insert(app_id);
                }
                (PolicyTarget::AppId(app_id), PolicyAction::Clear) => {
                    let _ = self.revoked_apps.remove(&app_id);
                }
                (PolicyTarget::SigningKeyId(key_id), PolicyAction::Revoke) => {
                    let _ = self.revoked_key_ids.insert(key_id);
                }
                (PolicyTarget::SigningKeyId(key_id), PolicyAction::Clear) => {
                    let _ = self.revoked_key_ids.remove(&key_id);
                }
                (PolicyTarget::ResourceKey(key), PolicyAction::Revoke) => {
                    let _ = self.revoked_resources.insert(key);
                }
                (PolicyTarget::ResourceKey(key), PolicyAction::Clear) => {
                    let _ = self.revoked_resources.remove(&key);
                }
            }
        }

        Ok(())
    }

    /// Evaluates whether `ticket` is currently permitted under active revocation and epoch rules.
    pub fn check_ticket(&self, ticket: &SignedTicket) -> Result<(), RelayError> {
        if self.global_kill_switch {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: String::from("global kill-switch active"),
            });
        }
        if ticket.payload.policy_epoch < self.min_policy_epoch {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: format!(
                    "stale policy_epoch {} < min {}",
                    ticket.payload.policy_epoch, self.min_policy_epoch
                ),
            });
        }
        if self.revoked_key_ids.contains(&ticket.key_id) {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: format!("signing key_id {} revoked", ticket.key_id),
            });
        }
        if self.revoked_apps.contains(&ticket.payload.app_id) {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: format!("app_id {} revoked", ticket.payload.app_id),
            });
        }
        if self.revoked_peers.contains(&ticket.payload.initiator_pk)
            || self.revoked_peers.contains(&ticket.payload.responder_pk)
        {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: String::from("peer public key revoked"),
            });
        }
        Ok(())
    }

    /// Returns `true` if `content_id` has been revoked.
    pub fn is_content_revoked(&self, content_id: &ContentId) -> bool {
        self.global_kill_switch || self.revoked_contents.contains(content_id)
    }

    /// Returns `true` if `peer_id` has been revoked.
    pub fn is_peer_revoked(&self, peer_id: &PeerId) -> bool {
        self.global_kill_switch || self.revoked_peers.contains(peer_id)
    }

    /// Returns `true` if `app_id` has been revoked.
    pub fn is_app_revoked(&self, app_id: u32) -> bool {
        self.global_kill_switch || self.revoked_apps.contains(&app_id)
    }
}

#[cfg(test)]
mod tests {
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::ProtoError;
    use fluxlink_proto::control::RevocationEntry;
    use fluxlink_proto::ticket::{AuditTraceId, RelayTarget, TicketFlags, TicketId, TicketPayload};

    use super::*;

    fn sample_ticket(policy_epoch: u64, app_id: u32) -> SignedTicket {
        SignedTicket {
            key_id: String::from("k1"),
            payload: TicketPayload {
                version: 1,
                ticket_id: TicketId([1; 16]),
                audit_trace_id: AuditTraceId([2; 16]),
                app_id,
                policy_epoch,
                flags: TicketFlags::ALLOW_RELAY_DATA,
                initiator_pk: PeerId([0xAA; 32]),
                responder_pk: PeerId([0xBB; 32]),
                relay_target: RelayTarget::Rv {
                    rv_id: String::from("rv-1"),
                },
                relay_quota_bytes: 65_536,
                punch_budget: 32,
                issued_at: 100,
                expires_at: 200,
                app_scope: 1,
                app_claims: Vec::new(),
            },
            signature: [0; 64],
        }
    }

    #[test]
    fn revocation_store_verifies_ed25519_signature_and_monotonic_sequence()
    -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[0x19u8; 32]);
        let verifying_key = signing_key.verifying_key();
        let mut store = RevocationStore::new();
        let content = ContentId {
            blake3_root_hash: [0x99; 32],
            total_bytes: 4096,
        };

        let make_signed = |sequence| {
            PolicyEnvelope::sign(
                sequence,
                10,
                1000,
                vec![RevocationEntry {
                    target: PolicyTarget::Content(content),
                    action: PolicyAction::Revoke,
                    reason: String::from("takedown"),
                }],
                String::from("gov-1"),
                &signing_key,
            )
        };

        // Forged signature must be rejected without advancing last_sequence.
        let mut forged = make_signed(5);
        forged.signature[0] ^= 0xFF;
        assert_eq!(
            store.apply_verified_envelope(forged, &verifying_key),
            Err(RelayError::Proto(ProtoError::InvalidSignature))
        );
        assert_eq!(store.last_sequence(), 0);

        store.apply_verified_envelope(make_signed(5), &verifying_key)?;
        assert_eq!(
            store.apply_verified_envelope(make_signed(5), &verifying_key),
            Err(RelayError::StalePolicyEnvelope {
                current_sequence: 5,
                incoming_sequence: 5,
            })
        );

        assert!(store.is_content_revoked(&content));
        assert!(store.check_ticket(&sample_ticket(9, 1)).is_err());
        store.check_ticket(&sample_ticket(10, 1))?;
        Ok(())
    }
}
