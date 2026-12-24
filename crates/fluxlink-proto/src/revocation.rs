//! Shared signed-policy state machine. The host supplies trusted keys, floors and time.

use std::collections::HashMap;
use std::sync::Arc;

use ed25519_dalek::VerifyingKey;

use crate::control::{ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget};
use crate::ticket::{ContentBinding, PeerId, RelayTarget, SignedTicket, TicketPayload};
use crate::{AppErrorCode, ProtoError};

pub(crate) const MAX_POLICY_LEASE_SECS: u32 = 60;
/// Combined target budget across snapshots and all subsequent deltas.
pub(crate) const MAX_REVOKED_TARGETS: usize = 16_384;

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("no current, complete signed policy snapshot")]
    PolicyUnavailable,
    #[error("policy sequence gap: a new snapshot is required")]
    PolicyGap,
    #[error("stale policy envelope sequence {incoming_sequence} <= current {current_sequence}")]
    StalePolicyEnvelope {
        current_sequence: u64,
        incoming_sequence: u64,
    },
    #[error("unauthorized ticket, identity or signing key")]
    Unauthorized,
    #[error("ticket expired at {expires_at} (now={now})")]
    TicketExpired { expires_at: i64, now: i64 },
    #[error("revoked ({code}): {reason}")]
    Revoked {
        code: AppErrorCode,
        reason: Arc<str>,
    },
}

/// A fresh signed snapshot is mandatory at startup and after any missing delta.
#[derive(Debug)]
pub struct PolicyState {
    sequence: u64,
    min_epoch: u64,
    max_lease_secs: u32,
    current: Option<PolicyRevision>,
    revoked: HashMap<PolicyTarget, Arc<str>>,
    // Separate index permits a borrowed key lookup on the data path.
    revoked_keys: HashMap<String, Arc<str>>,
}

impl PolicyState {
    /// Supply floors from authenticated activation or a durable checkpoint.
    pub fn new(min_sequence: u64, min_epoch: u64) -> Self {
        Self {
            sequence: min_sequence.saturating_sub(1),
            min_epoch,
            max_lease_secs: MAX_POLICY_LEASE_SECS,
            current: None,
            revoked: HashMap::new(),
            revoked_keys: HashMap::new(),
        }
    }

    /// Further restrict the protocol's maximum lifetime for subsequent signed revisions.
    pub fn set_max_lease_secs(&mut self, seconds: std::num::NonZeroU32) {
        self.max_lease_secs = seconds.get().min(MAX_POLICY_LEASE_SECS);
    }

    /// Sequence floor for rejecting replays. Check freshness separately before use.
    pub const fn last_sequence(&self) -> u64 {
        self.sequence
    }

    pub fn ensure_current(&self, now: i64) -> Result<(), PolicyError> {
        if self
            .current
            .is_some_and(|r| r.issued_at <= now && now < r.expires_at)
        {
            Ok(())
        } else {
            Err(PolicyError::PolicyUnavailable)
        }
    }

    /// Select the trusted governance key by `key_id` before calling this method.
    /// Unauthenticated input never changes state.
    pub fn apply_verified_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        verifying_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), PolicyError> {
        envelope.verify(verifying_key)?;
        let r = envelope.revision;
        if r.sequence <= self.sequence {
            return Err(PolicyError::StalePolicyEnvelope {
                current_sequence: self.sequence,
                incoming_sequence: r.sequence,
            });
        }
        if r.issued_at > now
            || r.expires_at <= r.issued_at
            || r.expires_at.saturating_sub(r.issued_at) > i64::from(self.max_lease_secs)
        {
            return Err(PolicyError::PolicyUnavailable);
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
                PolicyError::PolicyUnavailable
            } else {
                PolicyError::PolicyGap
            });
        }
        if r.base_sequence.is_none() {
            self.revoked.clear();
            self.revoked_keys.clear();
        }
        for entry in envelope.entries {
            match entry.target {
                PolicyTarget::SigningKeyId(id) => {
                    update(&mut self.revoked_keys, id, entry.action, entry.reason);
                }
                target => update(&mut self.revoked, target, entry.action, entry.reason),
            }
            if self.revoked.len().saturating_add(self.revoked_keys.len()) > MAX_REVOKED_TARGETS {
                // Never evict individual bans or authorize against a partial update.
                self.revoked.clear();
                self.revoked_keys.clear();
                self.current = None;
                self.sequence = r.sequence.saturating_sub(1);
                self.min_epoch = r.min_policy_epoch;
                return Err(PolicyError::PolicyGap);
            }
        }
        self.sequence = r.sequence;
        self.min_epoch = r.min_policy_epoch;
        self.current = Some(r);
        Ok(())
    }

    fn permit(&self, target: &PolicyTarget, code: AppErrorCode) -> Result<(), PolicyError> {
        if let Some(reason) = self.revoked.get(target) {
            return Err(PolicyError::Revoked {
                code,
                reason: Arc::clone(reason),
            });
        }
        Ok(())
    }

    pub fn check_content(&self, id: ContentId, now: i64) -> Result<(), PolicyError> {
        self.ensure_current(now)?;
        self.permit(
            &PolicyTarget::GlobalKillSwitch,
            AppErrorCode::ContentRevoked,
        )?;
        self.permit(&PolicyTarget::Content(id), AppErrorCode::ContentRevoked)
    }

    pub fn check_binding(&self, binding: ContentBinding, now: i64) -> Result<(), PolicyError> {
        self.check_content(binding.content_id, now)?;
        self.permit(
            &PolicyTarget::Mapping(binding.mapping_id),
            AppErrorCode::MappingRevoked,
        )
    }

    fn check_app(&self, app_id: u32, now: i64) -> Result<(), PolicyError> {
        self.ensure_current(now)?;
        self.permit(&PolicyTarget::GlobalKillSwitch, AppErrorCode::PolicyDenied)?;
        self.permit(&PolicyTarget::AppId(app_id), AppErrorCode::PolicyDenied)
    }

    /// Check eligibility for discovery or announcement before a ticket exists.
    pub fn check_member(&self, app_id: u32, peer: PeerId, now: i64) -> Result<(), PolicyError> {
        self.check_app(app_id, now)?;
        self.permit(&PolicyTarget::Peer(peer), AppErrorCode::PolicyDenied)
    }

    /// Check the application and issuer even for tasks between connections.
    pub fn check_issuer(&self, app_id: u32, key_id: &str, now: i64) -> Result<(), PolicyError> {
        self.check_app(app_id, now)?;
        if let Some(reason) = self.revoked_keys.get(key_id) {
            return Err(PolicyError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: Arc::clone(reason),
            });
        }
        Ok(())
    }

    /// Policy evaluation only. Admission must authenticate the ticket separately.
    ///
    /// Compares a revoked app only with the initiator's, as every relay does. An endpoint must
    /// also ask [`Self::check_member`] about [`TicketPayload::responder_app_id`]: a direct
    /// ticket gets no target of its own when the responder's app is revoked.
    pub fn check_ticket(&self, ticket: &SignedTicket, now: i64) -> Result<(), PolicyError> {
        self.check_lease(&ticket.payload, &ticket.key_id, now)
    }

    /// Policy only. Admission separately verifies the ticket signature and local target.
    /// Generic relay deployments may use independent epoch and revision counters.
    pub fn check_lease(
        &self,
        lease: &TicketPayload,
        key_id: &str,
        now: i64,
    ) -> Result<(), PolicyError> {
        self.ensure_current(now)?;
        if now < lease.issued_at {
            return Err(PolicyError::Unauthorized);
        }
        if now >= lease.expires_at {
            return Err(PolicyError::TicketExpired {
                expires_at: lease.expires_at,
                now,
            });
        }
        self.check_revocations(lease, key_id, now)
    }

    /// Publication must retire affected grants even before their issue time.
    pub(crate) fn check_revocations(
        &self,
        lease: &TicketPayload,
        key_id: &str,
        now: i64,
    ) -> Result<(), PolicyError> {
        if let Some(binding) = lease.binding {
            self.check_binding(binding, now)?;
        }
        if lease.policy_epoch < self.min_epoch {
            return Err(PolicyError::Revoked {
                code: AppErrorCode::PolicyDenied,
                reason: Arc::from("ticket policy epoch is below the local minimum"),
            });
        }
        self.check_issuer(lease.app_id, key_id, now)?;
        for target in [
            PolicyTarget::Ticket(lease.ticket_id),
            PolicyTarget::Peer(lease.initiator_pk),
            PolicyTarget::Peer(lease.responder_pk),
        ] {
            self.permit(&target, AppErrorCode::PolicyDenied)?;
        }
        if lease.relay_target != RelayTarget::Direct {
            self.permit(&PolicyTarget::Relaying, AppErrorCode::PolicyDenied)?;
        }
        if let RelayTarget::Peer { relay_pk, .. } = lease.relay_target {
            self.permit(&PolicyTarget::Peer(relay_pk), AppErrorCode::PolicyDenied)?;
        }
        Ok(())
    }
}

fn update<T: Eq + std::hash::Hash>(
    set: &mut HashMap<T, Arc<str>>,
    target: T,
    action: PolicyAction,
    reason: String,
) {
    match action {
        PolicyAction::Revoke => {
            set.insert(target, reason.into());
        }
        PolicyAction::Clear => {
            set.remove(&target);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::RevocationEntry;
    use ed25519_dalek::SigningKey;

    #[test]
    fn delta_overflow_across_indexes_requires_snapshot() -> Result<(), Box<dyn std::error::Error>> {
        let key = SigningKey::from_bytes(&[17; 32]);
        let signed = |sequence, base_sequence, entries| {
            PolicyEnvelope::sign(
                PolicyRevision {
                    sequence,
                    base_sequence,
                    min_policy_epoch: 1,
                    issued_at: 10,
                    expires_at: 40,
                },
                entries,
                "policy".into(),
                &key,
            )
        };
        let ban = |target| RevocationEntry {
            target,
            action: PolicyAction::Revoke,
            reason: String::new(),
        };
        let entries = (0..u32::try_from(MAX_REVOKED_TARGETS)?)
            .map(|id| ban(PolicyTarget::AppId(id)))
            .collect();
        let mut state = PolicyState::new(1, 1);
        let public = key.verifying_key();
        state.apply_verified_envelope(signed(1, None, entries), &public, 10)?;
        let delta = signed(
            2,
            Some(1),
            vec![ban(PolicyTarget::SigningKeyId("issuer".into()))],
        );
        assert_eq!(
            state.apply_verified_envelope(delta, &public, 10),
            Err(PolicyError::PolicyGap)
        );
        assert_eq!(
            state.ensure_current(10),
            Err(PolicyError::PolicyUnavailable)
        );
        assert_eq!(
            state.apply_verified_envelope(signed(3, Some(2), vec![]), &public, 10),
            Err(PolicyError::PolicyGap)
        );
        state.apply_verified_envelope(signed(3, None, vec![]), &public, 10)?;
        state.check_issuer(1, "issuer", 10)?;
        Ok(())
    }
}
