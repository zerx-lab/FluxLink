use fluxlink_proto::{AppErrorCode, ProtoError};

/// Errors produced during verified range transfer.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum XferError {
    /// Underlying protocol frame error.
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    /// Requested chunk group range is empty, out of bounds, or overflows `u64`.
    #[error("invalid chunk range: {reason}")]
    InvalidRange {
        /// Diagnostic detail.
        reason: &'static str,
    },
    /// Sender aborted because local backing file mutated before transmission (`ERR_LOCAL_DATA_CHANGED`).
    ///
    /// Receivers MUST NOT blacklist `peer_pk` on this error.
    #[error("seeder aborted cleanly: ERR_LOCAL_DATA_CHANGED")]
    LocalDataChanged,
    /// Transfer aborted by real-time governance revocation (`ERR_CONTENT_REVOKED`).
    #[error("transfer revoked: ERR_CONTENT_REVOKED")]
    ContentRevoked,
    /// Transfer rejected by policy guard (`ERR_POLICY_DENIED`).
    #[error("transfer denied: ERR_POLICY_DENIED")]
    PolicyDenied,
    /// Verified BLAKE3 chunk group hash did not match `content_id`; peer sent corrupted/malicious bytes.
    #[error("BLAKE3 chunk group integrity mismatch at group {chunk_group_index}")]
    IntegrityMismatch {
        /// Zero-based 16 KiB chunk group index where verification failed.
        chunk_group_index: u64,
    },
    /// Local storage or stream I/O error while reading/writing verified ranges.
    #[error("transfer I/O error: {detail}")]
    Io {
        /// Error description.
        detail: String,
    },
}

impl XferError {
    /// Maps transfer errors that carry a dedicated QUIC `RESET_STREAM` application error code.
    pub const fn app_error_code(&self) -> Option<AppErrorCode> {
        match self {
            Self::LocalDataChanged => Some(AppErrorCode::LocalDataChanged),
            Self::ContentRevoked => Some(AppErrorCode::ContentRevoked),
            Self::PolicyDenied => Some(AppErrorCode::PolicyDenied),
            Self::Proto(_)
            | Self::InvalidRange { .. }
            | Self::IntegrityMismatch { .. }
            | Self::Io { .. } => None,
        }
    }

    /// Returns `true` only when the remote peer provably sent corrupt/malicious data
    /// and should be penalized/blacklisted.
    ///
    /// Notably returns `false` for [`Self::LocalDataChanged`] (graceful seeder self-abort)
    /// and governance revocations.
    pub const fn should_penalize_peer(&self) -> bool {
        matches!(self, Self::IntegrityMismatch { .. })
    }
}
