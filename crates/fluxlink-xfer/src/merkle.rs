use std::io::{self, Read};
use std::ops::Range;

use bao_tree::blake3::Hash;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::{
    CreateOutboard, DecodeResponseIter, Outboard, ReadAt, encode_ranges_validated,
};
use bao_tree::io::{BaoContentItem, DecodeError, EncodeError, round_up_to_chunks};
use bao_tree::{BaoTree, BlockSize, ByteRanges, TreeNode};
use bytes::Bytes;
use fluxlink_proto::control::ContentId;

use crate::{MAX_CONTENT_BYTES, RangeRequest, XferError};

mod file;
pub use file::FileSeed;

/// `bao-tree` block size: `chunk_log = 4` => 16 KiB chunk groups.
pub const BAO_BLOCK_SIZE: BlockSize = BlockSize::from_chunk_log(4);

/// Computes the canonical BLAKE3 [`ContentId`] and 16 KiB `PreOrderOutboard` for `data`.
pub fn compute_outboard(data: &[u8]) -> Result<(ContentId, PreOrderOutboard<Vec<u8>>), XferError> {
    let len = data.len() as u64;
    let outboard = memory_outboard(data, content_tree(len)?)?;
    let content_id = ContentId {
        blake3_root_hash: *outboard.root.as_bytes(),
        total_bytes: len,
    };
    Ok((content_id, outboard))
}

/// Bind a host-delivered, pre-order Bao proof index (without a size prefix) to
/// an independently authenticated root. Loading checks the exact layout length,
/// not the truth of the supplied nodes. Every used proof is verified against
/// `expected` during origin commit, recovery and partial upload. No file payload
/// or second copy of the index is required on a downloader.
pub fn import_outboard(
    expected: ContentId,
    data: Vec<u8>,
) -> Result<PreOrderOutboard<Vec<u8>>, XferError> {
    let tree = content_tree(expected.total_bytes)?;
    if u64::try_from(data.len()).ok() != Some(tree.outboard_size()) {
        return Err(XferError::UnverifiedRange);
    }
    Ok(PreOrderOutboard {
        root: Hash::from(expected.blake3_root_hash),
        tree,
        data,
    })
}

// The caller either owns the bytes or has checked the file's in-memory index budget.
fn memory_outboard(data: impl Read, tree: BaoTree) -> io::Result<PreOrderOutboard<Vec<u8>>> {
    let len = usize::try_from(tree.outboard_size()).map_err(io::Error::other)?;
    let mut index = Vec::new();
    index.try_reserve_exact(len).map_err(io::Error::other)?;
    let mut outboard = PreOrderOutboard {
        tree,
        data: index,
        ..PreOrderOutboard::default()
    };
    outboard.init_from(data)?;
    Ok(outboard)
}

pub(crate) fn content_tree(len: u64) -> Result<BaoTree, XferError> {
    if len > MAX_CONTENT_BYTES {
        return Err(XferError::InvalidRange {
            reason: "content length exceeds supported Bao tree size",
        });
    }
    Ok(BaoTree::new(len, BAO_BLOCK_SIZE))
}

pub(crate) fn matches_outboard(outboard: &dyn Outboard, id: &ContentId) -> bool {
    outboard.root().as_bytes() == &id.blake3_root_hash
        && outboard.tree() == BaoTree::new(id.total_bytes, BAO_BLOCK_SIZE)
}

// The host supplies the proof nodes, not the trust anchor. Even an index whose
// backing store changes during a read cannot redirect verification to a new root.
struct BoundIndex<'a> {
    id: &'a ContentId,
    source: &'a dyn Outboard,
    // Reported when the index itself ends early. The encoder merges index and data
    // errors, and only a short data file proves that the staged bytes changed.
    short_index: io::ErrorKind,
}

impl Outboard for BoundIndex<'_> {
    fn root(&self) -> Hash {
        Hash::from(self.id.blake3_root_hash)
    }

    fn tree(&self) -> BaoTree {
        BaoTree::new(self.id.total_bytes, BAO_BLOCK_SIZE)
    }

    fn load(&self, node: TreeNode) -> io::Result<Option<(Hash, Hash)>> {
        self.source.load(node).map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                io::Error::new(self.short_index, error)
            } else {
                error
            }
        })
    }
}

pub(crate) enum StagedError {
    LocalDataChanged,
    Retired(XferError),
}

pub(crate) fn encode_staged(
    file: &std::fs::File,
    source: &dyn Outboard,
    request: &RangeRequest,
    range: Range<u64>,
) -> Result<Bytes, StagedError> {
    let capacity = request.max_response_bytes().map_err(StagedError::Retired)?;
    let index = BoundIndex {
        id: &request.content_id,
        source,
        short_index: io::ErrorKind::InvalidData,
    };
    encode_response_staged(file, &index, range, capacity)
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

    encode_response(data, outboard, byte_range, req.max_response_bytes()?)
}

// Stage the entire bounded response privately: a late bad leaf invalidates even a valid prefix.
fn encode_response(
    data: impl ReadAt,
    outboard: &impl Outboard,
    byte_range: Range<u64>,
    capacity: usize,
) -> Result<Bytes, XferError> {
    encode_response_staged(data, outboard, byte_range, capacity).map_err(|error| match error {
        StagedError::LocalDataChanged | StagedError::Retired(XferError::UnverifiedRange) => {
            XferError::LocalDataChanged
        }
        StagedError::Retired(error) => error,
    })
}

fn encode_response_staged(
    data: impl ReadAt,
    outboard: &impl Outboard,
    byte_range: Range<u64>,
    capacity: usize,
) -> Result<Bytes, StagedError> {
    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(byte_range));
    let mut encoded = Vec::with_capacity(capacity);
    match encode_ranges_validated(data, outboard, &chunk_ranges, &mut encoded) {
        Ok(()) => Ok(Bytes::from(encoded)),
        Err(error) => Err(staged_error(error)),
    }
}

fn staged_error(error: EncodeError) -> StagedError {
    match error {
        EncodeError::LeafHashMismatch(_) | EncodeError::SizeMismatch => {
            StagedError::LocalDataChanged
        }
        EncodeError::Io(error) if error.kind() == io::ErrorKind::UnexpectedEof => {
            StagedError::LocalDataChanged
        }
        EncodeError::ParentHashMismatch(_) => StagedError::Retired(XferError::UnverifiedRange),
        EncodeError::Io(error) => StagedError::Retired(error.into()),
        other => StagedError::Retired(io::Error::from(other).into()),
    }
}

fn source_error(error: io::Error) -> XferError {
    if error.kind() == io::ErrorKind::UnexpectedEof {
        XferError::LocalDataChanged
    } else {
        error.into()
    }
}

/// Decodes one complete Bao response against the request's root. The caller supplies a trusted
/// request and must enforce [`RangeRequest::max_response_bytes`] when reading from the transport.
pub fn decode_and_verify_range(encoded: &[u8], req: &RangeRequest) -> Result<Bytes, XferError> {
    if encoded.len() > req.max_response_bytes()? {
        return Err(XferError::TrailingResponse);
    }
    let range = req.byte_range()?;
    let payload_len = usize::try_from(range.end.saturating_sub(range.start)).map_err(|_| {
        XferError::InvalidRange {
            reason: "payload exceeds addressable memory",
        }
    })?;
    // A short, malformed response must not reserve the entire advertised payload.
    let mut decoded = Vec::with_capacity(payload_len.min(encoded.len()));
    verify_response(encoded, req, range, |leaf| {
        decoded.extend_from_slice(leaf);
        Ok(())
    })?;
    Ok(Bytes::from(decoded))
}

/// Verify a single EOF-delimited Bao response leaf by leaf. A consumer may stage leaves,
/// but must wait for success before publishing or checkpointing the entire range.
pub fn verify_range_reader(
    input: impl Read,
    req: &RangeRequest,
    stage: impl FnMut(&[u8]) -> Result<(), XferError>,
) -> Result<(), XferError> {
    verify_response(input, req, req.byte_range()?, stage)
}

fn verify_response(
    mut input: impl Read,
    req: &RangeRequest,
    range: Range<u64>,
    mut stage: impl FnMut(&[u8]) -> Result<(), XferError>,
) -> Result<(), XferError> {
    let len = range.end.saturating_sub(range.start);
    let start = range.start;
    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(range));
    let tree = BaoTree::new(req.content_id.total_bytes, BAO_BLOCK_SIZE);
    let root = Hash::from(req.content_id.blake3_root_hash);
    let mut received = 0u64;
    for item in DecodeResponseIter::new(root, tree, &mut input, &chunk_ranges) {
        if let BaoContentItem::Leaf(leaf) = item.map_err(decode_error)? {
            if leaf.offset != start.saturating_add(received)
                || leaf.data.len() as u64 > len.saturating_sub(received)
            {
                return Err(XferError::InvalidRange {
                    reason: "Bao leaf outside requested range",
                });
            }
            stage(&leaf.data)?;
            received = received.saturating_add(leaf.data.len() as u64);
        }
    }
    if received != len {
        return Err(XferError::TruncatedResponse);
    }
    loop {
        match input.read(&mut [0u8; 1]) {
            Ok(0) => return Ok(()),
            Ok(_) => return Err(XferError::TrailingResponse),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error.into()),
        }
    }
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

/// Whether raw bytes are those that the content root describes, without allocating or emitting
/// a wire response. An error means that the outboard cannot tell.
pub(crate) fn raw_range_matches(
    data: impl ReadAt,
    outboard: &impl Outboard,
    req: &RangeRequest,
) -> Result<bool, XferError> {
    let range = req.byte_range()?;
    if !matches_outboard(outboard, &req.content_id) {
        return Err(XferError::UnverifiedRange);
    }
    let chunk_ranges = round_up_to_chunks(&ByteRanges::from(range));
    let index = BoundIndex {
        id: &req.content_id,
        source: outboard,
        short_index: io::ErrorKind::UnexpectedEof,
    };
    match encode_ranges_validated(data, index, &chunk_ranges, io::sink()) {
        Ok(()) => Ok(true),
        // The proof above a leaf is checked before the leaf.
        Err(EncodeError::LeafHashMismatch(_)) => Ok(false),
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
    fn damage_anywhere_in_a_response_is_rejected() -> Result<(), Box<dyn std::error::Error>> {
        let data: Vec<u8> = (0..=250).cycle().take(100_000).collect();
        let (content_id, outboard) = compute_outboard(&data)?;
        let req = RangeRequest {
            content_id,
            start_group: 2,
            group_count: 3,
            omit_proof: false,
        };
        let wire = encode_validated_range(&data, &outboard, &req)?;
        decode_and_verify_range(&wire, &req)?;
        // Every proof byte before the first leaf, then a sample of the rest.
        for at in (0..192).chain((192..wire.len()).step_by(211)) {
            let mut flipped = wire.to_vec();
            *flipped.get_mut(at).ok_or("offset")? ^= 1;
            let mut shortened = wire.to_vec();
            shortened.remove(at);
            let mut lengthened = wire.to_vec();
            lengthened.insert(at, 0);
            let truncated = wire.get(..at).ok_or("prefix")?;
            for damaged in [&flipped, &shortened, &lengthened, truncated] {
                assert!(
                    decode_and_verify_range(damaged, &req).is_err(),
                    "damage at byte {at} was accepted"
                );
            }
        }

        // An accepted request must mean exactly the bytes that were sent.
        let request = req.encode();
        for at in 0..request.len() {
            for value in 0..=u8::MAX {
                let mut bytes = request;
                *bytes.get_mut(at).ok_or("offset")? = value;
                if let Ok(decoded) = RangeRequest::decode(&bytes) {
                    assert_eq!(decoded.encode(), bytes);
                }
            }
        }
        Ok(())
    }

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
