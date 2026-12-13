//! Host-injected real-time governance boundary shared by the path and transfer layers.

use crate::AppErrorCode;
use crate::control::ContentId;
use crate::ticket::SignedTicket;

/// Result of a real-time governance check via [`PolicyGuard`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyDecision {
    /// Operation permitted under current governance policy.
    Allow,
    /// Operation denied or active stream must be aborted with `code`.
    Deny {
        /// Wire application error code (`ERR_CONTENT_REVOKED` or `ERR_POLICY_DENIED`).
        code: AppErrorCode,
        /// Audit reason.
        reason: String,
    },
}

/// Host-injected real-time governance and hot-revocation guard.
///
/// The trait is pure: implementations resolve signed policy state locally and never perform I/O
/// on behalf of the transfer path.
pub trait PolicyGuard: Send + Sync {
    /// Checks whether a capability ticket satisfies `min_policy_epoch` and revocation rules.
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision;

    /// Checks whether transferring `content_id` is currently permitted.
    fn check_content(&self, content_id: &ContentId) -> PolicyDecision;
}
