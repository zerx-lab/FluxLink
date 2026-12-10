//! Protocol-agnostic streaming verified range transfer layer for `FluxLink`.
//!
//! Uses `bao-tree` 16 KiB BLAKE3 chunk groups and enforces:
//! - Graceful sender-side `encode_ranges_validated` + `ERR_LOCAL_DATA_CHANGED` aborts without mis-blacklisting `peer_pk`.
//! - Immediate governance stream termination on `ERR_CONTENT_REVOKED` / `ERR_POLICY_DENIED`.

pub mod error;
pub mod guard;
pub mod merkle;
pub mod range;

pub use error::XferError;
pub use guard::enforce_content_policy;
pub use merkle::{
    BAO_BLOCK_SIZE, compute_outboard, decode_and_verify_range, encode_validated_range,
};
pub use range::{CHUNK_GROUP_SIZE_BYTES, RANGE_REQUEST_WIRE_LEN, RangeRequest};
