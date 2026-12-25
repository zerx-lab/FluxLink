//! Which blocks are done, and which of the others no source is fetching.

use std::collections::BTreeMap;
use std::ops::Range;

use fluxlink_proto::blocks::BlockLayout;

#[derive(Debug)]
pub(super) struct Pool {
    layout: BlockLayout,
    /// One bit per block, at most 8 KiB.
    done: Vec<u64>,
    /// Start and end of each run of missing blocks that no source holds.
    free: BTreeMap<u32, u32>,
    left: u32,
    left_bytes: u64,
}

fn only(block: u32) -> Range<u32> {
    block..block.saturating_add(1)
}

fn slot(block: u32) -> (usize, u64) {
    let word = usize::try_from(block / u64::BITS).unwrap_or(usize::MAX);
    (word, 1 << (block % u64::BITS))
}

impl Pool {
    pub(super) fn new(layout: BlockLayout, have: impl IntoIterator<Item = u32>) -> Self {
        let words = usize::try_from(layout.count().div_ceil(u64::BITS)).unwrap_or(0);
        let mut pool = Self {
            layout,
            done: vec![0; words],
            free: BTreeMap::from([(0, layout.count())]),
            left: layout.count(),
            left_bytes: layout.total_bytes(),
        };
        for block in have {
            pool.finish(block);
        }
        pool
    }

    pub(super) fn left(&self) -> u32 {
        self.left
    }

    pub(super) fn left_bytes(&self) -> u64 {
        self.left_bytes
    }

    pub(super) fn block_len(&self) -> u64 {
        self.layout.block_len()
    }

    pub(super) fn has_free(&self) -> bool {
        !self.free.is_empty()
    }

    pub(super) fn bytes(&self, blocks: Range<u32>) -> u64 {
        let first = self.layout.span(blocks.start);
        let last = blocks
            .end
            .checked_sub(1)
            .and_then(|last| self.layout.span(last));
        match (first, last) {
            (Some(first), Some(last)) => last.end.saturating_sub(first.start),
            _ => 0,
        }
    }

    fn is_missing(&self, block: u32) -> bool {
        let (word, bit) = slot(block);
        block < self.layout.count() && self.done.get(word).is_some_and(|bits| bits & bit == 0)
    }

    /// Whether `block` was missing until now.
    pub(super) fn finish(&mut self, block: u32) -> bool {
        if !self.is_missing(block) {
            return false;
        }
        let (word, bit) = slot(block);
        if let Some(bits) = self.done.get_mut(word) {
            *bits |= bit;
        }
        self.left = self.left.saturating_sub(1);
        self.left_bytes = self.left_bytes.saturating_sub(self.bytes(only(block)));
        let run = self.free.range(..=block).next_back();
        if let Some((start, end)) = run.map(|(&start, &end)| (start, end))
            && end > block
        {
            self.free.remove(&start);
            self.insert(start..block);
            self.insert(block + 1..end);
        }
        true
    }

    /// Whether `block` was done until now. It is not free until it is [`put`](Self::put).
    pub(super) fn reopen(&mut self, block: u32) -> bool {
        if block >= self.layout.count() || self.is_missing(block) {
            return false;
        }
        let (word, bit) = slot(block);
        if let Some(bits) = self.done.get_mut(word) {
            *bits &= !bit;
        }
        self.left += 1;
        self.left_bytes += self.bytes(only(block));
        true
    }

    /// Returns the missing blocks of `blocks` that no source fetches any more.
    pub(super) fn put(&mut self, blocks: Range<u32>) {
        let mut run = blocks.start;
        for block in blocks.clone() {
            if !self.is_missing(block) {
                self.insert(run..block);
                run = block + 1;
            }
        }
        self.insert(run..blocks.end);
    }

    /// At most `limit` blocks from the start of the first free run.
    pub(super) fn take_front(&mut self, limit: u32) -> Option<Range<u32>> {
        let (start, end) = self.free.pop_first()?;
        let cut = end.min(start.saturating_add(limit));
        self.insert(cut..end);
        Some(start..cut)
    }

    /// At most `limit` blocks from the end of the last free run.
    pub(super) fn take_back(&mut self, limit: u32) -> Option<Range<u32>> {
        let (start, end) = self.free.pop_last()?;
        let cut = start.max(end.saturating_sub(limit));
        self.insert(start..cut);
        Some(cut..end)
    }

    fn insert(&mut self, blocks: Range<u32>) {
        let Range { mut start, mut end } = blocks;
        if start >= end {
            return;
        }
        if let Some((&left, &stop)) = self.free.range(..start).next_back()
            && stop >= start
        {
            start = left;
            end = end.max(stop);
        }
        while let Some((&next, &stop)) = self.free.range(start..=end).next() {
            self.free.remove(&next);
            end = end.max(stop);
        }
        self.free.insert(start, end);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1 << 20;

    #[test]
    fn runs_merge_and_skip_finished_blocks() -> Result<(), Box<dyn std::error::Error>> {
        // Ten blocks, the last one short.
        let mut pool = Pool::new(BlockLayout::new(9 * MIB + 5)?, [3, 3, 99]);
        assert_eq!((pool.left(), pool.left_bytes()), (9, 8 * MIB + 5));
        assert_eq!(pool.take_front(5), Some(0..3));
        assert_eq!(pool.take_back(2), Some(8..10));
        assert_eq!(pool.bytes(8..10), MIB + 5);
        assert_eq!(
            [9, 9, 1].map(|block| pool.finish(block)),
            [true, false, true]
        );
        pool.put(8..10);
        pool.put(0..3);
        assert_eq!(pool.take_back(9), Some(4..9));
        assert_eq!(pool.take_front(9), Some(0..1));
        assert_eq!(pool.take_front(9), Some(2..3));
        assert!(!pool.has_free());
        // A block found to be bad is fetched again.
        assert_eq!(
            [9, 9, 10].map(|block| pool.reopen(block)),
            [true, false, false]
        );
        pool.put(9..10);
        assert_eq!(pool.take_front(1), Some(9..10));
        Ok(())
    }
}
