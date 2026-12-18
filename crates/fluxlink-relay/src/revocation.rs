use std::collections::HashSet;

use ed25519_dalek::VerifyingKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget,
};
use fluxlink_proto::ticket::{ContentBinding, SignedTicket, TicketPayload};

use crate::RelayError;

const MAX_POLICY_LEASE_SECS: u32 = 60;

/// A fresh signed snapshot is mandatory at startup and after any missing delta.
#[derive(Debug)]
pub struct RevocationStore {
    sequence: u64,
    min_epoch: u64,
    max_lease_secs: u32,
    current: Option<PolicyRevision>,
    revoked: HashSet<PolicyTarget>,
    revoked_keys: HashSet<String>,
}

impl RevocationStore {
    /// Supply the minimum snapshot revision from the authenticated activation or a durable checkpoint.
    pub fn new(min_sequence: u64, min_epoch: u64) -> Self {
        Self {
            sequence: min_sequence.saturating_sub(1),
            min_epoch,
            max_lease_secs: MAX_POLICY_LEASE_SECS,
            current: None,
            revoked: HashSet::new(),
            revoked_keys: HashSet::new(),
        }
    }

    /// Further restrict the protocol's maximum lifetime for subsequent signed revisions.
    pub fn set_max_lease_secs(&mut self, seconds: std::num::NonZeroU32) {
        self.max_lease_secs = seconds.get().min(MAX_POLICY_LEASE_SECS);
    }

    pub const fn last_sequence(&self) -> u64 {
        self.sequence
    }

    pub fn ensure_current(&self, now: i64) -> Result<(), RelayError> {
        if self
            .current
            .is_some_and(|r| r.issued_at <= now && now < r.expires_at)
        {
            Ok(())
        } else {
            Err(RelayError::PolicyUnavailable)
        }
    }

    /// The host selects a trusted governance key by `key_id`. Unauthenticated input never changes state.
    pub fn apply_verified_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        verifying_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), RelayError> {
        envelope.verify(verifying_key)?;
        let r = envelope.revision;
        if r.sequence <= self.sequence {
            return Err(RelayError::StalePolicyEnvelope {
                current_sequence: self.sequence,
                incoming_sequence: r.sequence,
            });
        }
        if r.issued_at > now
            || r.expires_at <= r.issued_at
            || r.expires_at.saturating_sub(r.issued_at) > i64::from(self.max_lease_secs)
        {
            return Err(RelayError::PolicyUnavailable);
        }
        let unavailable = r.expires_at <= now || r.min_policy_epoch < self.min_epoch;
        let gap = r.base_sequence.is_some_and(|base| {
            base != self.sequence
                || base.checked_add(1) != Some(r.sequence)
                || self.ensure_current(now).is_err()
        });
        if unavailable || gap {
            // A signed but unusable revision can prove that a previous snapshot is stale.
            // Only a full snapshot covering both authenticated floors may restore service.
            self.current = None;
            self.sequence = r.sequence.saturating_sub(1);
            self.min_epoch = self.min_epoch.max(r.min_policy_epoch);
            return Err(if unavailable {
                RelayError::PolicyUnavailable
            } else {
                RelayError::PolicyGap
            });
        }
        if r.base_sequence.is_none() {
            self.revoked.clear();
            self.revoked_keys.clear();
        }
        for entry in envelope.entries {
            match entry.target {
                PolicyTarget::SigningKeyId(id) => update(&mut self.revoked_keys, id, entry.action),
                target => update(&mut self.revoked, target, entry.action),
            }
        }
        self.sequence = r.sequence;
        self.min_epoch = r.min_policy_epoch;
        self.current = Some(r);
        Ok(())
    }

    pub fn check_content(&self, id: ContentId, now: i64) -> Result<(), RelayError> {
        self.ensure_current(now)?;
        if self.revoked.contains(&PolicyTarget::GlobalKillSwitch)
            || self.revoked.contains(&PolicyTarget::Content(id))
        {
            return Err(RelayError::Revoked {
                code: AppErrorCode::ContentRevoked,
                reason: String::from("content unavailable"),
            });
        }
        Ok(())
    }

    pub fn check_binding(&self, binding: ContentBinding, now: i64) -> Result<(), RelayError> {
        self.check_content(binding.content_id, now)?;
        if self
            .revoked
            .contains(&PolicyTarget::Mapping(binding.mapping_id))
        {
            return Err(RelayError::Revoked {
                code: AppErrorCode::MappingRevoked,
                reason: String::from("mapping revoked"),
            });
        }
        Ok(())
    }

    /// Policy evaluation only. Admission also verifies the ticket signature and local target.
    pub fn check_ticket(&self, ticket: &SignedTicket, now: i64) -> Result<(), RelayError> {
        self.check_lease(&ticket.payload, &ticket.key_id, now)
    }

    pub(crate) fn check_lease(
        &self,
        lease: &TicketPayload,
        key_id: &str,
        now: i64,
    ) -> Result<(), RelayError> {
        self.ensure_current(now)?;
        if now < lease.issued_at {
            return Err(RelayError::Unauthorized);
        }
        if now >= lease.expires_at {
            return Err(RelayError::TicketExpired {
                expires_at: lease.expires_at,
                now,
            });
        }
        if let Some(binding) = lease.binding {
            self.check_binding(binding, now)?;
        }
        if lease.policy_epoch < self.min_epoch
            || self.revoked_keys.contains(key_id)
            || [
                PolicyTarget::GlobalKillSwitch,
                PolicyTarget::Ticket(lease.ticket_id),
                PolicyTarget::Peer(lease.initiator_pk),
                PolicyTarget::Peer(lease.responder_pk),
                PolicyTarget::AppId(lease.app_id),
            ]
            .iter()
            .any(|target| self.revoked.contains(target))
        {
            return Err(RelayError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: String::from("authorization revoked"),
            });
        }
        Ok(())
    }
}

fn update<T: Eq + std::hash::Hash>(set: &mut HashSet<T>, target: T, action: PolicyAction) {
    match action {
        PolicyAction::Revoke => {
            set.insert(target);
        }
        PolicyAction::Clear => {
            set.remove(&target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::ProtoError;
    use fluxlink_proto::control::RevocationEntry;

    #[test]
    fn signed_snapshot_gap_expiry_and_recovery() -> Result<(), Box<dyn std::error::Error>> {
        let signer = SigningKey::from_bytes(&[19; 32]);
        let key = signer.verifying_key();
        let mut store = RevocationStore::new(5, 10);
        let content = ContentId {
            blake3_root_hash: [0x99; 32],
            total_bytes: 4096,
        };
        let sign = |sequence, base_sequence, min_policy_epoch, entries| {
            PolicyEnvelope::sign(
                PolicyRevision {
                    sequence,
                    base_sequence,
                    min_policy_epoch,
                    issued_at: 1000,
                    expires_at: 1060,
                },
                entries,
                "gov".into(),
                &signer,
            )
        };
        assert_eq!(
            store.check_content(content, 1000),
            Err(RelayError::PolicyUnavailable)
        );
        let mut forged = sign(5, None, 10, vec![]);
        forged.revision.expires_at = 1050;
        assert_eq!(
            store.apply_verified_envelope(forged, &key, 1000),
            Err(RelayError::Proto(ProtoError::InvalidSignature))
        );
        assert!(matches!(
            store.apply_verified_envelope(sign(4, None, 10, vec![]), &key, 1000),
            Err(RelayError::StalePolicyEnvelope { .. })
        ));
        store.apply_verified_envelope(sign(5, None, 10, vec![]), &key, 1000)?;
        store.check_content(content, 1000)?;
        let missing = sign(7, Some(6), 11, vec![]);
        assert_eq!(
            store.apply_verified_envelope(missing, &key, 1001),
            Err(RelayError::PolicyGap)
        );
        assert_eq!(
            store.check_content(content, 1001),
            Err(RelayError::PolicyUnavailable)
        );
        assert_eq!(
            store.apply_verified_envelope(sign(7, None, 10, vec![]), &key, 1002),
            Err(RelayError::PolicyUnavailable)
        );
        store.apply_verified_envelope(
            sign(
                7,
                None,
                11,
                vec![RevocationEntry {
                    target: PolicyTarget::Content(content),
                    action: PolicyAction::Revoke,
                    reason: "takedown".into(),
                }],
            ),
            &key,
            1002,
        )?;
        assert!(matches!(
            store.check_content(content, 1002),
            Err(RelayError::Revoked {
                code: AppErrorCode::ContentRevoked,
                ..
            })
        ));
        let shorter = std::num::NonZeroU32::new(59).ok_or("lease")?;
        store.set_max_lease_secs(shorter);
        assert_eq!(
            store.apply_verified_envelope(sign(8, None, 11, vec![]), &key, 1003),
            Err(RelayError::PolicyUnavailable)
        );
        store.set_max_lease_secs(std::num::NonZeroU32::new(60).ok_or("lease")?);
        store.apply_verified_envelope(sign(8, None, 11, vec![]), &key, 1003)?;
        store.check_content(content, 1059)?;
        assert_eq!(
            store.check_content(content, 1060),
            Err(RelayError::PolicyUnavailable)
        );
        Ok(())
    }
}
