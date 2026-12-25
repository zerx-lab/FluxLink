//! Division of a file into blocks, and the BLAKE3 subtree hash of each block.
//!
//! Blocks are complete subtrees of the BLAKE3 tree over the whole file. Every device can
//! therefore hash its blocks alone and in any order, and [`merge_root`] turns the chain values
//! into the ordinary BLAKE3 hash of the file without reading the file again.

use core::ops::Range;

use blake3::hazmat::{
    ChainingValue, HasherExt, Mode, merge_subtrees_non_root, merge_subtrees_root,
};

use crate::ProtoError;

/// Longest file that can be fetched with assistance: 1 TiB.
pub const MAX_FILE_BYTES: u64 = 1 << 40;

/// Most blocks of one file. Bounds the memory for block states and chain values.
pub const MAX_BLOCKS: u32 = 65_536;

/// Block length of every file with at most [`MAX_BLOCKS`] MiB.
const MIN_BLOCK_LEN: u64 = 1 << 20;

/// Block boundaries of a file. They follow from the file length alone, so all devices agree.
///
/// A block has 1 MiB. The length doubles while the file would have more than [`MAX_BLOCKS`]
/// blocks, up to 16 MiB for [`MAX_FILE_BYTES`]. Only the last block can be shorter.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BlockLayout {
    total_bytes: u64,
    block_len: u64,
    count: u32,
}

impl BlockLayout {
    /// Rejects an empty file and more than [`MAX_FILE_BYTES`].
    pub fn new(total_bytes: u64) -> Result<Self, ProtoError> {
        if (1..=MAX_FILE_BYTES).contains(&total_bytes) {
            Ok(Self::divide(total_bytes))
        } else {
            Err(ProtoError::InvalidFileLength { total_bytes })
        }
    }

    /// Divides any length without checking the limits. An empty file has no blocks.
    pub(crate) fn divide(total_bytes: u64) -> Self {
        let mut block_len = MIN_BLOCK_LEN;
        loop {
            match u32::try_from(total_bytes.div_ceil(block_len)) {
                Ok(count) if count <= MAX_BLOCKS => {
                    return Self {
                        total_bytes,
                        block_len,
                        count,
                    };
                }
                // Ends at 2^48 at the latest, where even `u64::MAX` has only 2^16 blocks.
                _ => block_len *= 2,
            }
        }
    }

    /// Length of the file.
    pub fn total_bytes(&self) -> u64 {
        self.total_bytes
    }

    /// Length of every block except the last one, which can be shorter.
    pub fn block_len(&self) -> u64 {
        self.block_len
    }

    /// Number of blocks.
    pub fn count(&self) -> u32 {
        self.count
    }

    /// Byte range of `block` in the file. `None` beyond the last block.
    pub fn span(&self, block: u32) -> Option<Range<u64>> {
        if block >= self.count {
            return None;
        }
        let start = u64::from(block).checked_mul(self.block_len)?;
        let end = start.saturating_add(self.block_len).min(self.total_bytes);
        Some(start..end)
    }
}

/// BLAKE3 chaining value of one block. For a file of one block it is the hash of the file.
///
/// It depends on the position of the block, so equal blocks at different positions differ.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ChainValue([u8; 32]);

impl ChainValue {
    /// Wraps a value that [`BlockHasher::finish`] produced earlier.
    pub const fn new(raw: [u8; 32]) -> Self {
        Self(raw)
    }

    /// Returns the raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Computes the [`ChainValue`] of one block from its bytes in order.
#[derive(Debug)]
pub struct BlockHasher {
    hasher: blake3::Hasher,
    expected: u64,
    received: u64,
    /// The block is the whole file, so its node is the root of the tree.
    is_root: bool,
}

impl BlockHasher {
    /// Rejects a block beyond the end of the file.
    pub fn new(layout: &BlockLayout, block: u32) -> Result<Self, ProtoError> {
        let span = layout.span(block).ok_or(ProtoError::InvalidBlockRange {
            first: block,
            count: 1,
            blocks: layout.count,
        })?;
        let mut hasher = blake3::Hasher::new();
        // Always a multiple of the block length, hence of the BLAKE3 chunk length.
        hasher.set_input_offset(span.start);
        Ok(Self {
            hasher,
            expected: span.end.saturating_sub(span.start),
            received: 0,
            is_root: layout.count == 1,
        })
    }

    /// Adds the next bytes of the block. Bytes beyond its end make [`finish`](Self::finish) fail.
    pub fn update(&mut self, bytes: &[u8]) {
        let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        self.received = self.received.saturating_add(len);
        // `blake3` panics when a subtree grows beyond its position in the tree.
        if self.received <= self.expected {
            self.hasher.update(bytes);
        }
    }

    /// Fails unless exactly the bytes of the block were added.
    pub fn finish(self) -> Result<ChainValue, ProtoError> {
        if self.received != self.expected {
            return Err(ProtoError::InvalidBlockLength {
                expected: self.expected,
                actual: self.received,
            });
        }
        Ok(ChainValue(if self.is_root {
            *self.hasher.finalize().as_bytes()
        } else {
            self.hasher.finalize_non_root()
        }))
    }
}

/// Computes the BLAKE3 hash of the file from the chain values of all its blocks, in order.
pub fn merge_root(layout: &BlockLayout, values: &[ChainValue]) -> Result<[u8; 32], ProtoError> {
    let mismatch = ProtoError::ChainValueCount {
        expected: layout.count,
        actual: values.len(),
    };
    if u32::try_from(values.len()) != Ok(layout.count) {
        return Err(mismatch);
    }
    if let [root] = values {
        return Ok(root.0);
    }
    let (left, right) = children(values).ok_or(mismatch)?;
    Ok(*merge_subtrees_root(&left, &right, Mode::Hash).as_bytes())
}

/// Chaining values of the two subtrees below the node over `values`. The left one holds the
/// largest power of two of blocks that leaves at least one for the right one. `None` for fewer
/// than two values.
fn children(values: &[ChainValue]) -> Option<(ChainingValue, ChainingValue)> {
    let left_len = values.len().div_ceil(2).next_power_of_two();
    let (left, right) = values.split_at_checked(left_len)?;
    Some((subtree(left)?, subtree(right)?))
}

/// Every level halves the blocks, so the recursion is at most 16 deep.
fn subtree(values: &[ChainValue]) -> Option<ChainingValue> {
    match values {
        [] => None,
        [value] => Some(value.0),
        _ => {
            let (left, right) = children(values)?;
            Some(merge_subtrees_non_root(&left, &right, Mode::Hash))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const MIB: u64 = 1 << 20;

    /// Reproducible bytes in which no two blocks are equal.
    fn file(len: u64) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut data = vec![0; usize::try_from(len)?];
        blake3::Hasher::new().finalize_xof().fill(&mut data);
        Ok(data)
    }

    fn chain_values(
        layout: &BlockLayout,
        data: &[u8],
    ) -> Result<Vec<ChainValue>, Box<dyn std::error::Error>> {
        let mut values = Vec::new();
        for (block, bytes) in (0..).zip(data.chunks(usize::try_from(layout.block_len())?)) {
            let mut hasher = BlockHasher::new(layout, block)?;
            // Pieces that fit neither BLAKE3 chunks nor blocks, as a network delivers them.
            for piece in bytes.chunks(100_003) {
                hasher.update(piece);
            }
            values.push(hasher.finish()?);
        }
        Ok(values)
    }

    #[test]
    fn merged_chain_values_equal_the_hash_of_the_file() -> TestResult {
        for len in [1, MIB - 1, MIB, MIB + 1, 3 * MIB, 5 * MIB + 7, 17 * MIB] {
            let data = file(len)?;
            let layout = BlockLayout::new(len)?;
            let values = chain_values(&layout, &data)?;
            assert_eq!(
                merge_root(&layout, &values)?,
                *blake3::hash(&data).as_bytes(),
                "{len} bytes"
            );
        }
        Ok(())
    }

    #[test]
    fn a_flipped_byte_changes_only_the_chain_value_of_its_block() -> TestResult {
        let len = 5 * MIB + 7;
        let layout = BlockLayout::new(len)?;
        let mut data = file(len)?;
        let good = chain_values(&layout, &data)?;
        for (offset, block) in [(0, 0), (3 * MIB - 1, 2), (3 * MIB, 3), (len - 1, 5)] {
            let index = usize::try_from(offset)?;
            *data.get_mut(index).ok_or("offset beyond the file")? ^= 1;
            let bad = chain_values(&layout, &data)?;
            *data.get_mut(index).ok_or("offset beyond the file")? ^= 1;

            let changed: Vec<usize> = good
                .iter()
                .zip(&bad)
                .enumerate()
                .filter_map(|(index, (good, bad))| (good != bad).then_some(index))
                .collect();
            assert_eq!(changed, [block], "byte {offset}");
            assert_ne!(merge_root(&layout, &good)?, merge_root(&layout, &bad)?);
        }
        Ok(())
    }

    #[test]
    fn block_length_doubles_only_beyond_65536_blocks() -> TestResult {
        for (total, block_len, count) in [
            (1, MIB, 1),
            (MIB, MIB, 1),
            (MIB + 1, MIB, 2),
            (65_536 * MIB, MIB, 65_536),
            (65_536 * MIB + 1, 2 * MIB, 32_769),
            (65_537 * MIB, 2 * MIB, 32_769),
            (131_072 * MIB + 1, 4 * MIB, 32_769),
            (MAX_FILE_BYTES, 16 * MIB, 65_536),
        ] {
            let layout = BlockLayout::new(total)?;
            assert_eq!(
                (layout.total_bytes(), layout.block_len(), layout.count()),
                (total, block_len, count)
            );
            let last = layout.span(count - 1).ok_or("no last block")?;
            assert_eq!(last, u64::from(count - 1) * block_len..total);
            assert_eq!(layout.span(count), None);
        }
        Ok(())
    }

    #[test]
    fn empty_and_oversized_files_have_no_layout() {
        for total_bytes in [0, MAX_FILE_BYTES + 1, u64::MAX] {
            assert_eq!(
                BlockLayout::new(total_bytes),
                Err(ProtoError::InvalidFileLength { total_bytes })
            );
        }
    }

    #[test]
    fn unchecked_division_ends_for_every_length() {
        let empty = BlockLayout::divide(0);
        assert_eq!((empty.count(), empty.span(0)), (0, None));
        assert!(merge_root(&empty, &[]).is_err());

        let longest = BlockLayout::divide(u64::MAX);
        assert_eq!(longest.count(), MAX_BLOCKS);
        assert_eq!(
            longest.span(MAX_BLOCKS - 1).map(|span| span.end),
            Some(u64::MAX)
        );
    }

    #[test]
    fn a_block_needs_exactly_its_own_bytes() -> TestResult {
        let layout = BlockLayout::new(2 * MIB + 5)?;
        let data = file(2 * MIB)?;
        // Block 1 is a subtree of at most 1 MiB, so twice as much must not reach `blake3`.
        for (block, expected, actual) in [
            (0, MIB, 0),
            (1, MIB, MIB - 1),
            (1, MIB, 2 * MIB),
            (2, 5, 4),
            (2, 5, 6),
        ] {
            let mut hasher = BlockHasher::new(&layout, block)?;
            let bytes = data.get(..usize::try_from(actual)?).ok_or("short file")?;
            hasher.update(bytes);
            assert_eq!(
                hasher.finish(),
                Err(ProtoError::InvalidBlockLength { expected, actual })
            );
        }
        assert_eq!(
            BlockHasher::new(&layout, 3).err(),
            Some(ProtoError::InvalidBlockRange {
                first: 3,
                count: 1,
                blocks: 3
            })
        );
        Ok(())
    }

    #[test]
    fn merging_needs_one_value_for_each_block() -> TestResult {
        let layout = BlockLayout::new(3 * MIB)?;
        let values = [ChainValue::new([7; 32]); 4];
        for actual in [0, 1, 2, 4] {
            let values = values.get(..actual).ok_or("too few values")?;
            assert_eq!(
                merge_root(&layout, values),
                Err(ProtoError::ChainValueCount {
                    expected: 3,
                    actual
                })
            );
        }
        Ok(())
    }
}
