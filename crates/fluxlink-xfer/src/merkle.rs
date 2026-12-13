use std::io::{self, Cursor, Read};

use bao_tree::blake3::Hash;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{
    CreateOutboard, DecodeResponseIter, Outboard, ReadAt, encode_ranges_validated,
};
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError, round_up_to_chunks};
use bao_tree::{BaoTree, BlockSize, ByteRanges};
use bytes::Bytes;
use fluxlink_proto::control::ContentId;

use crate::{MAX_CONTENT_BYTES, RangeRequest, XferError};

/// `bao-tree` block size: `chunk_log = 4` => 16 KiB chunk groups.
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

/// Computes the canonical BLAKE3 [`ContentId`] and 16 KiB `PreOrderOutboard` for `data`.
pub fn compute_outboard(data: &[u8]) -> Result<(ContentId, PreOrderOutboard<Vec<u8>>), XferError> {
    let len = data.len() as u64;
    content_tree(len)?;
    let outboard =
        PreOrderOutboard::<Vec<u8>>::create_sized(Cursor::new(data), len, BAO_BLOCK_SIZE)?;
    let content_id = ContentId {
        blake3_root_hash: *outboard.root.as_bytes(),
        total_bytes: len,
    };
    Ok((content_id, outboard))
}

pub(crate) fn content_tree(len: u64) -> Result<BaoTree, XferError> {
    if len > MAX_CONTENT_BYTES {
        return Err(XferError::InvalidRange {
            reason: "content length exceeds supported Bao tree size",
        });
    }
    Ok(BaoTree::new(len, BAO_BLOCK_SIZE))
}

fn matches_outboard(outboard: &impl Outboard, id: &ContentId) -> bool {
    outboard.root().as_bytes() == &id.blake3_root_hash
        && outboard.tree() == BaoTree::new(id.total_bytes, BAO_BLOCK_SIZE)
}

/// Encodes a bounded range after verifying local bytes against the requested root and outboard.
/// A stale or changed backing file returns [`XferError::LocalDataChanged`] without a payload.
pub fn encode_validated_range(
    data: &[u8],
    outboard: &PreOrderOutboard<Vec<u8>>,
    req: &RangeRequest,
) -> Result<Bytes, XferError> {
    let byte_range = req.byte_range()?;
    if data.len() as u64 != req.content_id.total_bytes
        || !matches_outboard(outboard, &req.content_id)
        || outboard.data.len() as u64 != outboard.tree.outboard_size()
    {
        return Err(XferError::LocalDataChanged);
    }

    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(byte_range));
    let mut encoded = Vec::with_capacity(req.max_response_bytes()?);
    match encode_ranges_validated(data, outboard, &chunk_ranges, &mut encoded) {
        Ok(()) => Ok(Bytes::from(encoded)),
        Err(
            EncodeError::LeafHashMismatch(_)
            | EncodeError::ParentHashMismatch(_)
            | EncodeError::SizeMismatch,
        ) => Err(XferError::LocalDataChanged),
        Err(err) => Err(XferError::Io {
            detail: err.to_string(),
        }),
    }
}

/// Decodes one complete Bao response against the request's root. The caller supplies a trusted
/// request and must enforce [`RangeRequest::max_response_bytes`] when reading from the transport.
pub fn decode_and_verify_range(encoded: &[u8], req: &RangeRequest) -> Result<Bytes, XferError> {
    if encoded.len() > req.max_response_bytes()? {
        return Err(XferError::TrailingResponse);
    }
    let mut decoded = Vec::new();
    verify_range_reader(encoded, req, |leaf| {
        decoded.extend_from_slice(leaf);
        Ok(())
    })?;
    Ok(Bytes::from(decoded))
}

/// Verify a single EOF-delimited Bao response leaf by leaf. A consumer may stage leaves,
/// but must wait for success before publishing or checkpointing the entire range.
pub fn verify_range_reader(
    mut input: impl Read,
    req: &RangeRequest,
    mut stage: impl FnMut(&[u8]) -> Result<(), XferError>,
) -> Result<(), XferError> {
    let range = req.byte_range()?;
    let len = range.end - range.start;
    let start = range.start;
    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(range));
    let tree = BaoTree::new(req.content_id.total_bytes, BAO_BLOCK_SIZE);
    let root = Hash::from(req.content_id.blake3_root_hash);
    let mut received = 0u64;
    for item in DecodeResponseIter::new(root, tree, &mut input, &chunk_ranges) {
        if let BaoContentItem::Leaf(leaf) = item.map_err(decode_error)? {
            if leaf.offset != start + received
                || leaf.data.len() as u64 > len.saturating_sub(received)
            {
                return Err(XferError::InvalidRange {
                    reason: "Bao leaf outside requested range",
                });
            }
            stage(&leaf.data)?;
            received += leaf.data.len() as u64;
        }
    }
    if received != len {
        return Err(XferError::TruncatedResponse);
    }
    if input.read(&mut [0u8; 1])? != 0 {
        return Err(XferError::TrailingResponse);
    }
    Ok(())
}

fn decode_error(error: DecodeError) -> XferError {
    match error {
        DecodeError::LeafHashMismatch(chunk) => XferError::IntegrityMismatch {
            chunk_group_index: chunk.0 >> 4,
        },
        DecodeError::ParentHashMismatch(node) => XferError::InvalidProof {
            midpoint_chunk: node.mid().0,
            level: node.level(),
        },
        DecodeError::ParentNotFound(_) | DecodeError::LeafNotFound(_) => {
            XferError::TruncatedResponse
        }
        DecodeError::Io(error) => error.into(),
    }
}

/// Checks raw bytes with an outboard without allocating or emitting a wire response.
pub(crate) fn verify_raw_range(
    data: impl ReadAt,
    outboard: &impl Outboard,
    req: &RangeRequest,
) -> Result<(), XferError> {
    let range = req.byte_range()?;
    if !matches_outboard(outboard, &req.content_id) {
        return Err(XferError::UnverifiedRange);
    }
    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(range));
    match encode_ranges_validated(data, outboard, &chunk_ranges, io::sink()) {
        Ok(()) => Ok(()),
        Err(EncodeError::Io(error)) if error.kind() != io::ErrorKind::UnexpectedEof => {
            Err(error.into())
        }
        Err(_) => Err(XferError::UnverifiedRange),
    }
}

pub(crate) struct RangeData<'a> {
    pub offset: u64,
    pub bytes: &'a [u8],
}

impl ReadAt for RangeData<'_> {
    fn read_at(&self, position: u64, output: &mut [u8]) -> io::Result<usize> {
        let mut input = position
            .checked_sub(self.offset)
            .and_then(|offset| usize::try_from(offset).ok())
            .and_then(|offset| self.bytes.get(offset..))
            .ok_or(io::ErrorKind::UnexpectedEof)?;
        input.read(output)
    }
}

#[cfg(test)]
mod tests {
    use super::{compute_outboard, decode_and_verify_range, encode_validated_range};
    use crate::{RangeRequest, XferError};

    #[test]
    fn trailing_range_rejects_mutation_bad_proof_and_inexact_framing()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut original = vec![0u8; 33_768];
        for (i, byte) in original.iter_mut().enumerate() {
            *byte = u8::try_from(i % 251)?;
        }

        let (content_id, outboard) = compute_outboard(&original)?;
        let req = RangeRequest {
            content_id,
            start_group: 1,
            group_count: 2,
            omit_proof: false,
        };
        let wire = encode_validated_range(&original, &outboard, &req)?;
        let verified = decode_and_verify_range(&wire, &req)?;
        assert_eq!(verified.as_ref(), original.get(16_384..).ok_or("slice")?);

        let mut altered = wire.to_vec();
        *altered.last_mut().ok_or("payload")? ^= 0x80;
        assert_eq!(
            decode_and_verify_range(&altered, &req),
            Err(XferError::IntegrityMismatch {
                chunk_group_index: 2
            })
        );
        let mut altered = wire.to_vec();
        *altered.first_mut().ok_or("proof")? ^= 0x80;
        assert!(matches!(
            decode_and_verify_range(&altered, &req),
            Err(XferError::InvalidProof { .. })
        ));
        assert_eq!(
            decode_and_verify_range(wire.get(..wire.len() - 1).ok_or("prefix")?, &req),
            Err(XferError::TruncatedResponse)
        );
        let mut trailing = wire.to_vec();
        trailing.push(0);
        assert_eq!(
            decode_and_verify_range(&trailing, &req),
            Err(XferError::TrailingResponse)
        );

        let mut other = req;
        other.content_id.blake3_root_hash = [0xff; 32];
        assert_eq!(
            encode_validated_range(&original, &outboard, &other),
            Err(XferError::LocalDataChanged)
        );
        original.push(0);
        assert_eq!(
            encode_validated_range(&original, &outboard, &req),
            Err(XferError::LocalDataChanged)
        );
        assert_eq!(original.pop(), Some(0));
        *original.get_mut(20_000).ok_or("data")? ^= 0x01;
        assert_eq!(
            encode_validated_range(&original, &outboard, &req),
            Err(XferError::LocalDataChanged)
        );
        Ok(())
    }
}
