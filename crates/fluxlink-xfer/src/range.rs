use std::ops::Range;

use fluxlink_proto::ProtoError;
use fluxlink_proto::control::{CONTENT_ID_WIRE_LEN, ContentId};

use crate::XferError;

/// Fixed 16 KiB `bao-tree` chunk group size (`16 * 1024` bytes = 16 × 1 KiB BLAKE3 leaves).
pub const CHUNK_GROUP_SIZE_BYTES: u64 = 16 * 1024;

/// Fixed wire length of [`RangeRequest`]:
/// `40B content_id + 8B start_group + 4B group_count + 1B omit_proof = 53B`.
pub const RANGE_REQUEST_WIRE_LEN: usize = CONTENT_ID_WIRE_LEN + 8 + 4 + 1;

/// Wire request sent on a dedicated QUIC bidirectional stream to fetch verified chunk groups.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RangeRequest {
    /// Content primary key (`blake3_root_hash` + `total_bytes`).
    pub content_id: ContentId,
    /// Zero-based starting 16 KiB chunk group index.
    pub start_group: u64,
    /// Number of contiguous 16 KiB chunk groups requested (must be `>= 1`).
    pub group_count: u32,
    /// Whether the receiver requests omitting proof nodes (only valid when receiver already holds verified outboard).
    pub omit_proof: bool,
}

impl RangeRequest {
    /// Computes the exact byte range `[start, end)` clamped to `content_id.total_bytes`,
    /// rejecting empty, overflowing, or out-of-bounds chunk group requests.
    pub fn byte_range(&self) -> Result<Range<u64>, XferError> {
        if self.group_count == 0 {
            return Err(XferError::InvalidRange {
                reason: "group_count must be >= 1",
            });
        }
        if self.content_id.total_bytes == 0 {
            return Err(XferError::InvalidRange {
                reason: "cannot request chunk groups from zero-byte content",
            });
        }

        let total_groups = self.content_id.total_bytes.div_ceil(CHUNK_GROUP_SIZE_BYTES);
        let end_group = self
            .start_group
            .checked_add(u64::from(self.group_count))
            .ok_or(XferError::InvalidRange {
                reason: "chunk group end index overflow",
            })?;
        if self.start_group >= total_groups || end_group > total_groups {
            return Err(XferError::InvalidRange {
                reason: "requested chunk group range exceeds content length",
            });
        }

        let start_byte = self.start_group.checked_mul(CHUNK_GROUP_SIZE_BYTES).ok_or(
            XferError::InvalidRange {
                reason: "start byte offset overflow",
            },
        )?;
        let raw_end = end_group.saturating_mul(CHUNK_GROUP_SIZE_BYTES);
        let end_byte = raw_end.min(self.content_id.total_bytes);
        Ok(start_byte..end_byte)
    }

    /// Encodes the request into its fixed 53-byte wire layout.
    pub fn encode(&self) -> [u8; RANGE_REQUEST_WIRE_LEN] {
        let mut out = [0u8; RANGE_REQUEST_WIRE_LEN];
        let id_bytes = self.content_id.encode();
        out[..40].copy_from_slice(&id_bytes);
        out[40..48].copy_from_slice(&self.start_group.to_be_bytes());
        out[48..52].copy_from_slice(&self.group_count.to_be_bytes());
        out[52] = u8::from(self.omit_proof);
        out
    }

    /// Decodes a fixed 53-byte [`RangeRequest`] and validates its boolean flag and range bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, XferError> {
        let raw: &[u8; RANGE_REQUEST_WIRE_LEN] = bytes.try_into().map_err(|_| {
            if bytes.is_empty() {
                XferError::Proto(ProtoError::EmptyBuffer)
            } else {
                XferError::Proto(ProtoError::InvalidLength {
                    expected: RANGE_REQUEST_WIRE_LEN,
                    actual: bytes.len(),
                })
            }
        })?;

        let content_id = ContentId::decode(&raw[..40])?;
        let start_group = u64::from_be_bytes([
            raw[40], raw[41], raw[42], raw[43], raw[44], raw[45], raw[46], raw[47],
        ]);
        let group_count = u32::from_be_bytes([raw[48], raw[49], raw[50], raw[51]]);
        let omit_proof = match raw[52] {
            0 => false,
            1 => true,
            _ => {
                return Err(XferError::InvalidRange {
                    reason: "omit_proof flag must be 0 or 1",
                });
            }
        };

        let req = Self {
            content_id,
            start_group,
            group_count,
            omit_proof,
        };
        let _ = req.byte_range()?;
        Ok(req)
    }
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::AppErrorCode;

    use super::*;

    #[test]
    fn range_request_roundtrip_and_tail_group_clamping() -> Result<(), Box<dyn std::error::Error>> {
        let content_id = ContentId {
            blake3_root_hash: [0x33; 32],
            // 2 full 16 KiB groups + 500 trailing bytes = 33_268 bytes (3 groups total).
            total_bytes: 33_268,
        };
        let req = RangeRequest {
            content_id,
            start_group: 1,
            group_count: 2,
            omit_proof: false,
        };

        assert_eq!(req.byte_range()?, 16_384..33_268);
        let encoded = req.encode();
        assert_eq!(encoded.len(), RANGE_REQUEST_WIRE_LEN);
        assert_eq!(RangeRequest::decode(&encoded)?, req);

        // Requesting past the final group must fail.
        let oob = RangeRequest {
            content_id,
            start_group: 2,
            group_count: 2,
            omit_proof: false,
        };
        assert!(oob.byte_range().is_err());

        // Overflowing start_group + group_count must fail cleanly without wrapping.
        let overflow = RangeRequest {
            content_id,
            start_group: u64::MAX,
            group_count: 1,
            omit_proof: false,
        };
        assert!(overflow.byte_range().is_err());
        Ok(())
    }

    #[test]
    fn local_data_changed_does_not_penalize_peer() {
        assert_eq!(
            XferError::LocalDataChanged.app_error_code(),
            Some(AppErrorCode::LocalDataChanged)
        );
        assert!(!XferError::LocalDataChanged.should_penalize_peer());
        assert!(!XferError::ContentRevoked.should_penalize_peer());
        assert!(
            XferError::IntegrityMismatch {
                chunk_group_index: 0,
            }
            .should_penalize_peer()
        );
    }
}
