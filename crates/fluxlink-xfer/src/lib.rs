//! Protocol-agnostic streaming verified range transfer layer for `FluxLink`.
//!
//! Uses `bao-tree` 16 KiB BLAKE3 chunk groups. [`DownloadTask`] binds peer and
//! origin bytes to an immutable snapshot and controls staged writes and publication.
//!
//! In [`assist`], a device fetches blocks from the origin for another one. [`planner`] divides
//! the blocks among the sources, and [`lanes`] the work among connections to the origin.

pub mod assist;
pub mod availability;
pub mod error;
pub mod guard;
pub mod lanes;
pub mod merkle;
pub mod planner;
pub mod range;
pub mod stream;
pub mod swarm;
mod task;

pub use assist::{AssistError, AssistOrigin, AssistSession, BlockStream};
pub use error::XferError;
pub use guard::{DownloadPolicyGuard, enforce_content_policy};
pub use lanes::LaneControl;
pub use merkle::{
    BAO_BLOCK_SIZE, FileSeed, compute_outboard, decode_and_verify_range, encode_validated_range,
    import_outboard,
};
pub use planner::Planner;
pub use range::{
    CHUNK_GROUP_SIZE_BYTES, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, RANGE_REQUEST_WIRE_LEN,
    RangeRequest,
};
pub use task::{
    CommittedRange, DownloadSnapshot, DownloadTask, IndependentVerifier, PartialSeed, RangeLease,
    RootTrust,
};
