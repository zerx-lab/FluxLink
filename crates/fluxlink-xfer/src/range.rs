use std::ops::Range;

use bytes::Buf;
use fluxlink_proto::ProtoError;
use fluxlink_proto::control::{CONTENT_ID_WIRE_LEN, ContentId};

use crate::XferError;

/// Fixed 16 KiB `bao-tree` chunk group size (`16 * 1024` bytes = 16 × 1 KiB BLAKE3 leaves).
pub const CHUNK_GROUP_SIZE_BYTES: u64 = 16 * 1024;

/// Maximum size of a single buffered request, in groups (4 MiB of payload).
pub const MAX_RANGE_GROUPS: u32 = 256;

/// Largest supported object. Keep rounded Bao tree offsets within `u64`.
pub const MAX_CONTENT_BYTES: u64 = 1 << 62;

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
    /// Number of contiguous 16 KiB chunk groups requested (between 1 and [`MAX_RANGE_GROUPS`]).
    pub group_count: u32,
    /// Reserved proof omission flag. Current implementations require `false`.
    pub omit_proof: bool,
}

impl RangeRequest {
    /// Computes the exact byte range `[start, end)` clamped to `content_id.total_bytes`,
    /// rejecting empty, overflowing, or out-of-bounds chunk group requests.
    pub fn byte_range(&self) -> Result<Range<u64>, XferError> {
        if self.omit_proof {
            return Err(XferError::ProofRequired);
        }
        if !(1..=MAX_RANGE_GROUPS).contains(&self.group_count) {
            return Err(XferError::InvalidRange {
                reason: "group_count must be between 1 and MAX_RANGE_GROUPS",
            });
        }
        if self.content_id.total_bytes > MAX_CONTENT_BYTES {
            return Err(XferError::InvalidRange {
                reason: "content length exceeds supported Bao tree size",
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

    /// Bounds the response before the caller buffers it from an untrusted transport.
    pub fn max_response_bytes(&self) -> Result<usize, XferError> {
        let range = self.byte_range()?;
        // A contiguous range needs at most one branching proof per requested group
        // and at most two unary paths from the ends up to the root.
        let max_proof_bytes = (u64::from(self.group_count) + 128) * 64;
        usize::try_from(range.end - range.start + max_proof_bytes).map_err(|_| {
            XferError::InvalidRange {
                reason: "response exceeds addressable memory",
            }
        })
    }

    /// Encodes the request into its fixed 53-byte wire layout.
    pub fn encode(&self) -> [u8; RANGE_REQUEST_WIRE_LEN] {
        let bytes = self
            .content_id
            .encode()
            .into_iter()
            .chain(self.start_group.to_be_bytes())
            .chain(self.group_count.to_be_bytes())
            .chain([u8::from(self.omit_proof)]);
        let mut encoded = [0; RANGE_REQUEST_WIRE_LEN];
        for (target, source) in encoded.iter_mut().zip(bytes) {
            *target = source;
        }
        encoded
    }

    /// Decodes a fixed 53-byte [`RangeRequest`] and validates its boolean flag and range bounds.
    pub fn decode(bytes: &[u8]) -> Result<Self, XferError> {
        if bytes.len() != RANGE_REQUEST_WIRE_LEN {
            return Err(if bytes.is_empty() {
                ProtoError::EmptyBuffer
            } else {
                ProtoError::InvalidLength {
                    expected: RANGE_REQUEST_WIRE_LEN,
                    actual: bytes.len(),
                }
            }
            .into());
        }

        let (id, mut range) =
            bytes
                .split_at_checked(CONTENT_ID_WIRE_LEN)
                .ok_or(ProtoError::InvalidLength {
                    expected: RANGE_REQUEST_WIRE_LEN,
                    actual: bytes.len(),
                })?;
        let content_id = ContentId::decode(id)?;
        let invalid_wire = |_| ProtoError::InvalidLength {
            expected: RANGE_REQUEST_WIRE_LEN,
            actual: bytes.len(),
        };
        let start_group = range.try_get_u64().map_err(invalid_wire)?;
        let group_count = range.try_get_u32().map_err(invalid_wire)?;
        let omit_proof = match range.try_get_u8().map_err(invalid_wire)? {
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
        req.byte_range()?;
        Ok(req)
    }
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::AppErrorCode;

    use super::{
        ContentId, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, RANGE_REQUEST_WIRE_LEN, RangeRequest,
        XferError,
    };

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
    fn local_data_changed_does_not_penalize_peer() -> Result<(), Box<dyn std::error::Error>> {
        let code = XferError::LocalDataChanged
            .app_error_code()
            .ok_or("missing wire error")?;
        assert_eq!(
            AppErrorCode::from_u32(code.as_u32()),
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
        Ok(())
    }

    #[test]
    fn rejects_unsupported_proof_omission_and_unbounded_requests()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut req = RangeRequest {
            content_id: ContentId {
                blake3_root_hash: [0; 32],
                total_bytes: MAX_CONTENT_BYTES,
            },
            start_group: 0,
            group_count: MAX_RANGE_GROUPS,
            omit_proof: false,
        };
        assert_eq!(req.byte_range()?, 0..4_194_304);
        req.omit_proof = true;
        assert_eq!(
            RangeRequest::decode(&req.encode()),
            Err(XferError::ProofRequired)
        );
        req.omit_proof = false;
        req.group_count = MAX_RANGE_GROUPS + 1;
        assert!(RangeRequest::decode(&req.encode()).is_err());
        req.group_count = 1;
        req.content_id.total_bytes = u64::MAX;
        assert!(req.max_response_bytes().is_err());
        Ok(())
    }
}
