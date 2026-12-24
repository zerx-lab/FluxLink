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
    /// Only this resource mapping was revoked. Its snapshot cannot be resumed in place.
    #[error("source mapping revoked: ERR_MAPPING_REVOKED")]
    MappingRevoked,
    /// Transfer rejected by policy guard (`ERR_POLICY_DENIED`).
    #[error("transfer denied: ERR_POLICY_DENIED")]
    PolicyDenied,
    /// The seed cannot serve the whole requested range yet. Try another source.
    #[error("requested range is unavailable")]
    Unavailable,
    /// A BLAKE3 data leaf failed verification against its authenticated tree path.
    #[error("BLAKE3 chunk group integrity mismatch at group {chunk_group_index}")]
    IntegrityMismatch {
        /// Zero-based 16 KiB chunk group index where verification failed.
        chunk_group_index: u64,
    },
    /// An internal proof node could not be authenticated. No individual bad group is known.
    #[error("invalid BLAKE3 proof at level {level}, midpoint chunk {midpoint_chunk}")]
    InvalidProof {
        /// BLAKE3 chunk index at the proof node's midpoint.
        midpoint_chunk: u64,
        /// Bao tree node level.
        level: u32,
    },
    /// The input ended before the expected proof and payload were received.
    #[error("incomplete verified range response")]
    TruncatedResponse,
    /// The input contained data beyond the expected proof and payload.
    #[error("trailing data in verified range response")]
    TrailingResponse,
    /// The proof omission flag was set without an implemented proofless protocol.
    #[error("proof omission is unsupported")]
    ProofRequired,
    /// The transfer is scoped to another authenticated mapping or content root.
    #[error("content binding does not match the download snapshot")]
    BindingMismatch,
    /// The origin no longer serves the snapshot's immutable byte representation.
    #[error("origin revision changed")]
    OriginChanged,
    /// Source data and proof do not establish a valid range for this snapshot.
    #[error("origin range or recovered bytes are not verified against the download snapshot")]
    UnverifiedRange,
    /// The origin's bytes contradict the community root at the expected revision. The task has
    /// dropped what peers sent, and only the origin can complete it. Delete its checkpoints, and
    /// do not use this root for the resource again.
    #[error("origin bytes contradict the community root")]
    RootContradicted,
    /// The range claim has been cancelled, consumed, or issued by another task generation.
    #[error("stale range claim")]
    StaleRange,
    /// An earlier commit already owns at least part of this range.
    #[error("range overlaps confirmed progress")]
    RangeOverlap,
    /// Local scheduling state exceeded its bounded capacity.
    #[error("download range bookkeeping limit reached")]
    RangeLimit,
    /// The checkpoint belongs to a different download snapshot.
    #[error("checkpoint does not match the download snapshot")]
    CheckpointMismatch,
    /// A task has already published and no longer accepts work.
    #[error("download is already published")]
    Published,
    /// Some byte ranges have yet to be confirmed.
    #[error("download is incomplete")]
    IncompleteDownload,
    /// Final verification of the staged file's exact size or whole BLAKE3 root failed.
    #[error("staged file does not match the download content root or length")]
    FinalRootMismatch,
    /// The independent host check rejected the staged file.
    #[error("independent origin verification rejected the staged file")]
    IndependentVerificationFailed,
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
            Self::MappingRevoked => Some(AppErrorCode::MappingRevoked),
            Self::PolicyDenied => Some(AppErrorCode::PolicyDenied),
            Self::Unavailable => Some(AppErrorCode::Unavailable),
            _ => None,
        }
    }

    /// Returns `true` for cryptographic evidence a host may use to isolate the authenticated
    /// source of this response locally. The host must associate the response with its request.
    pub const fn should_penalize_peer(&self) -> bool {
        matches!(
            self,
            Self::IntegrityMismatch { .. } | Self::InvalidProof { .. }
        )
    }
}

impl From<std::io::Error> for XferError {
    fn from(err: std::io::Error) -> Self {
        Self::Io {
            detail: err.to_string(),
        }
    }
}
