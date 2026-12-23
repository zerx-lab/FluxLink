//! Client-side verification of the directory's C2SP transparency log.
//!
//! The host fetches checkpoints, proofs and tiles, and stores the [`LogState`]. This module only
//! verifies them. A verified proof shows that the log recorded a statement. It says nothing about
//! whether the statement is true, so content is still verified independently.
//!
//! Formats: signed-note, tlog-checkpoint and tlog-cosignature v1.1.0, tlog-tiles v1.0.0,
//! tlog-proof v1, and the Merkle tree of RFC 6962 section 2.1.

mod base64;
mod checkpoint;
mod commitment;
mod merkle;
mod note;
mod proof;
mod state;
mod tile;

pub use checkpoint::{Checkpoint, MAX_ORIGIN_LEN, TreeHead};
pub use commitment::{MIN_COMMITMENT_SALT_LEN, MappingCommitment};
pub use merkle::{
    EMPTY_ROOT, TreeHash, leaf_hash, node_hash, verify_consistency, verify_inclusion,
};
pub use note::{
    MAX_NOTE_LEN, MAX_NOTE_SIGNATURES, NoteKey, NoteSignature, SignatureType, SignedNote,
};
pub use proof::{LogProof, MAX_PROOF_HASHES};
pub use state::{LogState, TrustPolicy};
pub use tile::{TILE_WIDTH, Tile, TileProof};

use crate::ProtoError;

/// Errors produced when parsing or verifying transparency log data.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TransparencyError {
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    #[error("{field} too large: max {max}, got {actual}")]
    TooLarge {
        field: &'static str,
        max: usize,
        actual: usize,
    },
    #[error("malformed signed note: {0}")]
    MalformedNote(&'static str),
    #[error("malformed checkpoint: {0}")]
    MalformedCheckpoint(&'static str),
    #[error("malformed log proof: {0}")]
    MalformedProof(&'static str),
    #[error("invalid or non-canonical base64 in {0}")]
    InvalidBase64(&'static str),
    /// A canonical decimal that does not fit `u64`.
    #[error("{0} exceeds 64 bits")]
    IntegerOverflow(&'static str),
    #[error("invalid verifier key: {0}")]
    InvalidVerifierKey(&'static str),
    #[error("verifier key ID does not match its name, type and public key")]
    KeyIdMismatch,
    #[error("invalid trust policy: {0}")]
    InvalidPolicy(&'static str),
    #[error("checkpoint or state belongs to another log")]
    OriginMismatch,
    #[error("checkpoint carries no signature from the pinned log key")]
    MissingLogSignature,
    /// A signature line names a pinned key, but does not verify.
    #[error("invalid signature for pinned key {name}")]
    InvalidSignature { name: String },
    /// Counts distinct pinned witnesses. Only `fresh` ones satisfy the threshold.
    #[error(
        "{required} fresh witnesses required: {fresh} fresh, {stale} stale, {future} in the future"
    )]
    InsufficientWitnesses {
        required: usize,
        fresh: usize,
        stale: usize,
        future: usize,
    },
    #[error("checkpoint rolls back from size {last} to {offered}")]
    Rollback { last: u64, offered: u64 },
    /// Two authenticated checkpoints of one size have different roots.
    #[error("log forked at size {size}")]
    Fork { size: u64 },
    #[error("leaf index {index} is outside a tree of size {size}")]
    LeafOutOfRange { index: u64, size: u64 },
    #[error("inclusion proof does not match the tree root")]
    InvalidInclusionProof,
    #[error("consistency proof does not connect the two trees")]
    InvalidConsistencyProof,
    #[error("tile {path} is missing")]
    MissingTile { path: String },
    #[error("tile {path} has {actual} bytes")]
    InvalidTileLength { path: String, actual: usize },
    #[error("commitment salt too short: min {min} bytes, got {actual}")]
    SaltTooShort { min: usize, actual: usize },
}

/// Parses an ASCII decimal without sign or extra leading zeros.
fn parse_decimal(text: &str, field: &'static str) -> Result<Option<u64>, TransparencyError> {
    let canonical = !text.is_empty()
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !canonical {
        return Ok(None);
    }
    text.parse()
        .map(Some)
        .map_err(|_| TransparencyError::IntegerOverflow(field))
}
