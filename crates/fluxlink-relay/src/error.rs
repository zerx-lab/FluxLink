use fluxlink_proto::revocation::PolicyError;
use fluxlink_proto::{AppErrorCode, ProtoError};

/// Errors returned by `fluxlink-relay` state machines.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RelayError {
    /// Underlying wire or cryptographic verification error.
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("no current, complete signed policy snapshot")]
    PolicyUnavailable,
    #[error("policy sequence gap: a new snapshot is required")]
    PolicyGap,
    #[error("relay target, instance, identities, or capabilities do not match")]
    Unauthorized,
    #[error("relay address change requires a fresh, validated control path")]
    UnconfirmedAddress,
    #[error("ticket quota or expiry changed without issuing a new ticket ID")]
    ConflictingLease,
    #[error("ticket already has a live relay session")]
    TicketInUse,
    #[error("relay clock moved backwards")]
    ClockRollback,
    /// Per-hop 8-byte keyed BLAKE3 authentication tag failed verification (zero quota deducted).
    #[error("invalid 0x0C keyed BLAKE3 authentication tag")]
    InvalidMacTag,
    /// Incoming `0x0C` packet sequence number was replayed or fell behind the sliding window.
    #[error("replayed or out-of-window sequence {seq}")]
    ReplayedSequence {
        /// Sequence number rejected.
        seq: u32,
    },
    /// Capability ticket expired before or during relay usage.
    #[error("ticket expired at {expires_at} (now={now})")]
    TicketExpired {
        /// Ticket expiry timestamp (Unix seconds).
        expires_at: i64,
        /// Current timestamp (Unix seconds).
        now: i64,
    },
    /// Capability ticket exhausted its hard `relay_quota_bytes` limit across connections.
    #[error("relay quota exhausted: remaining={remaining}, requested={requested}")]
    QuotaExhausted {
        /// Remaining bytes before the rejected packet.
        remaining: u64,
        /// Requested bytes in the rejected packet.
        requested: u64,
    },
    #[error("per-peer ledger capacity exceeded ({capacity})")]
    PeerLedgerFull { capacity: usize },
    /// Bounded in-memory replay ledger reached its capacity limit after pruning expired tickets.
    #[error("replay ledger capacity exceeded (capacity={capacity})")]
    LedgerCapacityExceeded {
        /// Configured hard entry ceiling.
        capacity: usize,
    },
    /// `PolicyEnvelope` had a non-monotonic sequence number (`incoming <= current`).
    #[error("stale policy envelope sequence {incoming_sequence} <= current {current_sequence}")]
    StalePolicyEnvelope {
        /// Currently applied highest sequence number.
        current_sequence: u64,
        /// Rejected envelope sequence number.
        incoming_sequence: u64,
    },
    /// Operation blocked by `RevocationStore` (global kill-switch, revoked peer/app/key/content, or stale `policy_epoch`).
    #[error("revoked ({code}): {reason}")]
    Revoked {
        /// Corresponding wire application error code.
        code: AppErrorCode,
        /// Audit reason.
        reason: String,
    },
    /// Relay session table reached its configured active session ceiling.
    #[error("relay session table full (capacity={capacity})")]
    SessionTableFull {
        /// Configured ceiling.
        capacity: usize,
    },
    /// Referenced relay `session_id` does not exist or has been revoked/closed.
    #[error("unknown relay session_id 0x{session_id:08X}")]
    UnknownSession {
        /// Lookup session ID.
        session_id: u32,
    },
}

impl From<PolicyError> for RelayError {
    fn from(error: PolicyError) -> Self {
        match error {
            PolicyError::Proto(error) => Self::Proto(error),
            PolicyError::PolicyUnavailable => Self::PolicyUnavailable,
            PolicyError::PolicyGap => Self::PolicyGap,
            PolicyError::StalePolicyEnvelope {
                current_sequence,
                incoming_sequence,
            } => Self::StalePolicyEnvelope {
                current_sequence,
                incoming_sequence,
            },
            PolicyError::Unauthorized => Self::Unauthorized,
            PolicyError::TicketExpired { expires_at, now } => {
                Self::TicketExpired { expires_at, now }
            }
            // Keep relay audit messages stable; signed control-plane details stay local.
            PolicyError::Revoked { code, .. } => Self::Revoked {
                code,
                reason: String::from(match code {
                    AppErrorCode::ContentRevoked => "content unavailable",
                    AppErrorCode::MappingRevoked => "mapping revoked",
                    _ => "authorization revoked",
                }),
            },
        }
    }
}
