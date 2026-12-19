use ed25519_dalek::VerifyingKey;
use fluxlink_proto::control::{ContentId, PolicyEnvelope};
use fluxlink_proto::revocation::PolicyState;
use fluxlink_proto::ticket::{ContentBinding, SignedTicket};

use crate::RelayError;

/// Relay error boundary for the shared signed-policy state machine.
#[derive(Debug)]
pub struct RevocationStore(PolicyState);

impl RevocationStore {
    /// Supply the minimum snapshot revision from the authenticated activation or a durable checkpoint.
    pub fn new(min_sequence: u64, min_epoch: u64) -> Self {
        Self(PolicyState::new(min_sequence, min_epoch))
    }

    /// Further restrict the protocol's maximum lifetime for subsequent signed revisions.
    pub fn set_max_lease_secs(&mut self, seconds: std::num::NonZeroU32) {
        self.0.set_max_lease_secs(seconds);
    }

    pub const fn last_sequence(&self) -> u64 {
        self.0.last_sequence()
    }

    pub fn ensure_current(&self, now: i64) -> Result<(), RelayError> {
        self.0.ensure_current(now).map_err(Into::into)
    }

    /// The host selects a trusted governance key by `key_id`. Unauthenticated input never changes state.
    pub fn apply_verified_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        verifying_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), RelayError> {
        self.0
            .apply_verified_envelope(envelope, verifying_key, now)
            .map_err(Into::into)
    }

    pub fn check_content(&self, id: ContentId, now: i64) -> Result<(), RelayError> {
        self.0.check_content(id, now).map_err(Into::into)
    }

    pub fn check_binding(&self, binding: ContentBinding, now: i64) -> Result<(), RelayError> {
        self.0.check_binding(binding, now).map_err(Into::into)
    }

    /// Policy evaluation only. Admission also verifies the ticket signature and local target.
    pub fn check_ticket(&self, ticket: &SignedTicket, now: i64) -> Result<(), RelayError> {
        self.0.check_ticket(ticket, now).map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::control::{PolicyAction, PolicyRevision, PolicyTarget, RevocationEntry};
    use fluxlink_proto::{AppErrorCode, ProtoError};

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
