use std::io::Cursor;

use bao_tree::blake3::Hash;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{CreateOutboard, decode_ranges, encode_ranges_validated};
use bao_tree::io::{DecodeError, EncodeError, round_up_to_chunks};
use bao_tree::{BaoTree, BlockSize, ByteRanges};
use bytes::Bytes;
use fluxlink_proto::control::ContentId;

use crate::{RangeRequest, XferError};

/// `bao-tree` block size: `chunk_log = 4` => `16 * 1024 = 16 KiB` chunk groups (~0.39% outboard overhead).
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

/// Computes the canonical 16 KiB BLAKE3 Merkle [`ContentId`] and `PreOrderOutboard` for `data`.
pub fn compute_outboard(data: &[u8]) -> Result<(ContentId, PreOrderOutboard<Vec<u8>>), XferError> {
    let ob =
        PreOrderOutboard::<Vec<u8>>::create(Cursor::new(data), BAO_BLOCK_SIZE).map_err(|err| {
            XferError::Io {
                detail: err.to_string(),
            }
        })?;
    let root_bytes = *ob.root.as_bytes();
    let content_id = ContentId {
        blake3_root_hash: root_bytes,
        total_bytes: data.len() as u64,
    };
    Ok((content_id, ob))
}

/// Encodes a validated verified-streaming range using `bao_tree::io::sync::encode_ranges_validated`.
///
/// If the local backing data mutated or resized relative to `outboard`, returns
/// [`XferError::LocalDataChanged`] (`ERR_LOCAL_DATA_CHANGED`) BEFORE emitting corrupt bytes so
/// receivers abort cleanly without mis-blacklisting `peer_pk`.
pub fn encode_validated_range(
    data: &[u8],
    outboard: &PreOrderOutboard<Vec<u8>>,
    req: &RangeRequest,
) -> Result<Bytes, XferError> {
    let byte_range = req.byte_range()?;
    let byte_ranges = ByteRanges::from(byte_range);
    let chunk_ranges = round_up_to_chunks(&byte_ranges);

    let mut encoded = Vec::new();
    match encode_ranges_validated(data, outboard, &chunk_ranges, &mut encoded) {
        Ok(()) => Ok(Bytes::from(encoded)),
        Err(
            EncodeError::LeafHashMismatch(_)
            | EncodeError::ParentHashMismatch(_)
            | EncodeError::SizeMismatch,
        ) => Err(XferError::LocalDataChanged),
        Err(
            err @ (EncodeError::ParentWrite(_) | EncodeError::LeafWrite(_) | EncodeError::Io(_)),
        ) => Err(XferError::Io {
            detail: err.to_string(),
        }),
    }
}

/// Decodes and cryptographically verifies a `bao-tree` encoded range stream against `req.content_id`.
///
/// Returns only the verified payload slice covering `req.byte_range()`. Any single-byte tampering
/// immediately fails with [`XferError::IntegrityMismatch`].
pub fn decode_and_verify_range(encoded: &[u8], req: &RangeRequest) -> Result<Bytes, XferError> {
    let byte_range = req.byte_range()?;
    let start = usize::try_from(byte_range.start).map_err(|_| XferError::InvalidRange {
        reason: "range start exceeds addressable memory",
    })?;
    let end = usize::try_from(byte_range.end).map_err(|_| XferError::InvalidRange {
        reason: "range end exceeds addressable memory",
    })?;

    let byte_ranges = ByteRanges::from(byte_range);
    let chunk_ranges = round_up_to_chunks(&byte_ranges);

    let tree = BaoTree::new(req.content_id.total_bytes, BAO_BLOCK_SIZE);
    let mut ob = PreOrderOutboard {
        root: Hash::from(req.content_id.blake3_root_hash),
        tree,
        data: Vec::new(),
    };
    let mut decoded_buf = Vec::new();

    match decode_ranges(
        Cursor::new(encoded),
        &chunk_ranges,
        &mut decoded_buf,
        &mut ob,
    ) {
        Ok(()) => {
            let slice = decoded_buf.get(start..end).ok_or(XferError::InvalidRange {
                reason: "decoded buffer shorter than requested byte range",
            })?;
            Ok(Bytes::copy_from_slice(slice))
        }
        Err(DecodeError::LeafHashMismatch(chunk)) => Err(XferError::IntegrityMismatch {
            chunk_group_index: chunk.0 >> 4,
        }),
        Err(DecodeError::ParentHashMismatch(_)) => Err(XferError::IntegrityMismatch {
            chunk_group_index: req.start_group,
        }),
        Err(
            err @ (DecodeError::ParentNotFound(_)
            | DecodeError::LeafNotFound(_)
            | DecodeError::Io(_)),
        ) => Err(XferError::Io {
            detail: err.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bao_tree_16kib_roundtrip_local_mutation_and_tamper_detection()
    -> Result<(), Box<dyn std::error::Error>> {
        // 2 full 16 KiB chunk groups + 1000 trailing bytes = 33_768 bytes.
        let mut original = vec![0u8; 33_768];
        for (i, b) in original.iter_mut().enumerate() {
            *b = u8::try_from(i % 251)?;
        }

        let (content_id, outboard) = compute_outboard(&original)?;
        let req = RangeRequest {
            content_id,
            start_group: 1,
            group_count: 2,
            omit_proof: false,
        };

        // 1. Validated encode & decode succeeds and matches exact trailing byte range.
        let wire = encode_validated_range(&original, &outboard, &req)?;
        let verified = decode_and_verify_range(&wire, &req)?;
        assert_eq!(
            verified.as_ref(),
            original.get(16_384..33_768).ok_or("slice")?
        );

        // 2. Network tampering of a single byte must trigger IntegrityMismatch (penalize peer).
        let mut tampered_wire = wire.to_vec();
        if let Some(last) = tampered_wire.last_mut() {
            *last ^= 0x80;
        }
        let decode_err = decode_and_verify_range(&tampered_wire, &req);
        assert!(matches!(
            decode_err,
            Err(XferError::IntegrityMismatch { .. })
        ));
        if let Err(err) = decode_err {
            assert!(err.should_penalize_peer());
        }

        // 3. Seeder local backing file mutation must abort with ERR_LOCAL_DATA_CHANGED (do NOT penalize peer).
        if let Some(byte) = original.get_mut(20_000) {
            *byte ^= 0x01;
        }
        let encode_err = encode_validated_range(&original, &outboard, &req);
        assert_eq!(encode_err, Err(XferError::LocalDataChanged));
        if let Err(err) = encode_err {
            assert!(!err.should_penalize_peer());
        }
        Ok(())
    }
}
