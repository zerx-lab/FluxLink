use fluxlink_path::community::CommunityWatch;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::ContentBinding;
use fluxlink_proto::{PolicyDecision, PolicyGuard};

use crate::XferError;

/// Host policy for a download snapshot. Map-level revocations must also be enforced.
pub trait DownloadPolicyGuard: PolicyGuard {
    /// Checks the current authorization of the opaque resource mapping bound to this download.
    fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision;
}

impl DownloadPolicyGuard for CommunityWatch {
    fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision {
        self.check_binding(binding)
    }
}

pub(crate) fn enforce_download_policy(
    guard: &dyn DownloadPolicyGuard,
    binding: &ContentBinding,
) -> Result<(), XferError> {
    enforce_content_policy(guard, &binding.content_id)?;
    enforce_decision(&guard.check_mapping(binding))
}

/// Evaluates `content_id` against a host-injected [`PolicyGuard`], mapping governance denials
/// to the corresponding wire stream termination error (`ERR_CONTENT_REVOKED` or `ERR_POLICY_DENIED`).
pub fn enforce_content_policy(
    guard: &dyn PolicyGuard,
    content_id: &ContentId,
) -> Result<(), XferError> {
    enforce_decision(&guard.check_content(content_id))
}

pub(crate) fn enforce_decision(decision: &PolicyDecision) -> Result<(), XferError> {
    match decision {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { code, .. } => match code {
            AppErrorCode::ContentRevoked => Err(XferError::ContentRevoked),
            AppErrorCode::MappingRevoked => Err(XferError::MappingRevoked),
            AppErrorCode::PolicyDenied
            | AppErrorCode::LocalDataChanged
            | AppErrorCode::Unavailable
            | AppErrorCode::Unsupported => Err(XferError::PolicyDenied),
        },
    }
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::ticket::SignedTicket;

    use super::{
        AppErrorCode, ContentId, PolicyDecision, PolicyGuard, XferError, enforce_content_policy,
    };

    struct StaticDenyGuard {
        blocked: ContentId,
    }

    impl PolicyGuard for StaticDenyGuard {
        fn check_ticket(&self, _ticket: &SignedTicket) -> PolicyDecision {
            PolicyDecision::Allow
        }

        fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
            if *content_id == self.blocked {
                PolicyDecision::Deny {
                    code: AppErrorCode::ContentRevoked,
                    reason: String::from("takedown"),
                }
            } else {
                PolicyDecision::Allow
            }
        }
    }

    #[test]
    fn policy_guard_revocation_maps_to_content_revoked_without_peer_penalty()
    -> Result<(), Box<dyn std::error::Error>> {
        let blocked = ContentId {
            blake3_root_hash: [0xEE; 32],
            total_bytes: 65_536,
        };
        let allowed = ContentId {
            blake3_root_hash: [0x11; 32],
            total_bytes: 65_536,
        };
        let guard = StaticDenyGuard { blocked };

        enforce_content_policy(&guard, &allowed)?;
        let err = enforce_content_policy(&guard, &blocked);
        assert_eq!(err, Err(XferError::ContentRevoked));
        if let Err(xfer_err) = err {
            assert!(!xfer_err.should_penalize_peer());
            assert_eq!(
                xfer_err.app_error_code(),
                Some(AppErrorCode::ContentRevoked)
            );
        }
        Ok(())
    }
}
