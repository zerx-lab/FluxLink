use std::ops::Range;

use bytes::Bytes;
use fluxlink_proto::ProtoError;
use fluxlink_proto::blocks::{BlockHasher, BlockLayout, ChainValue};

use super::AssistError;

/// The next bytes of a reply. They never cross a block boundary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    pub block: u32,
    /// Position of `data` in the block.
    pub offset: u64,
    pub data: Bytes,
    /// Hash of the whole block, once `data` completes it.
    pub completed: Option<ChainValue>,
}

/// Divides the bytes of a reply into its blocks and hashes them.
#[derive(Debug)]
pub(super) struct Splitter {
    layout: BlockLayout,
    /// Blocks that are not complete yet.
    blocks: Range<u32>,
    /// The first of them, from its first byte on.
    begun: Option<Begun>,
    /// Received, but not returned yet.
    pending: Bytes,
}

#[derive(Debug)]
struct Begun {
    hasher: BlockHasher,
    offset: u64,
    len: u64,
}

impl Begun {
    fn new(layout: &BlockLayout, block: u32) -> Result<Self, ProtoError> {
        let hasher = BlockHasher::new(layout, block)?;
        let span = layout.span(block).unwrap_or_default();
        Ok(Self {
            hasher,
            offset: 0,
            len: span.end.saturating_sub(span.start),
        })
    }
}

impl Splitter {
    pub(super) fn new(layout: BlockLayout, blocks: Range<u32>) -> Self {
        Self {
            layout,
            blocks,
            begun: None,
            pending: Bytes::new(),
        }
    }

    /// Only once [`Self::next`] has returned `None`.
    pub(super) fn push(&mut self, chunk: Bytes) {
        self.pending = chunk;
    }

    /// `None` when it needs another chunk. Fails on bytes beyond the last block.
    pub(super) fn next(&mut self) -> Result<Option<Received>, AssistError> {
        if self.pending.is_empty() {
            return Ok(None);
        }
        let block = self.blocks.start;
        if self.blocks.is_empty() {
            return Err(AssistError::Malformed("more bytes than requested"));
        }
        // In place, because the state of a hasher is larger than most chunks.
        let begun = match &mut self.begun {
            Some(begun) => begun,
            none => none.insert(Begun::new(&self.layout, block)?),
        };
        let offset = begun.offset;
        let rest = usize::try_from(begun.len.saturating_sub(offset)).unwrap_or(usize::MAX);
        let data = self.pending.split_to(rest.min(self.pending.len()));
        begun.hasher.update(&data);
        begun.offset = offset.saturating_add(data.len() as u64);
        let completed = if begun.offset == begun.len {
            self.blocks.start = block.saturating_add(1);
            let begun = self.begun.take();
            begun.map(|begun| begun.hasher.finish()).transpose()?
        } else {
            None
        };
        Ok(Some(Received {
            block,
            offset,
            data,
            completed,
        }))
    }

    /// The reply has ended. It may leave out blocks at its end, but no part of a block.
    pub(super) fn finish(&self) -> Result<(), AssistError> {
        if self.begun.is_some() {
            return Err(AssistError::Malformed("ended inside a block"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use bao_tree::blake3;
    use fluxlink_proto::blocks::merge_root;

    use super::*;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const MIB: usize = 1 << 20;
    /// Two whole blocks and a short one.
    const TOTAL: usize = 2 * MIB + 12_345;

    /// No two blocks are equal.
    fn file() -> Bytes {
        let mut data = vec![0; TOTAL];
        blake3::Hasher::new().finalize_xof().fill(&mut data);
        data.into()
    }

    fn splitter(blocks: Range<u32>) -> Result<Splitter, ProtoError> {
        Ok(Splitter::new(BlockLayout::new(TOTAL as u64)?, blocks))
    }

    #[test]
    fn chunks_of_any_size_give_the_same_blocks() -> TestResult {
        let file = file();
        for size in [1_399, 65_536, MIB - 1, MIB, MIB + 1, TOTAL] {
            let mut splitter = splitter(0..3)?;
            let mut received = Vec::new();
            let mut values = Vec::new();
            for start in (0..TOTAL).step_by(size) {
                splitter.push(file.slice(start..TOTAL.min(start.saturating_add(size))));
                while let Some(part) = splitter.next()? {
                    let start = u64::from(part.block) * MIB as u64 + part.offset;
                    assert_eq!(start, received.len() as u64, "chunks of {size}");
                    received.extend_from_slice(&part.data);
                    let complete = received.len().is_multiple_of(MIB) || received.len() == TOTAL;
                    assert_eq!(part.completed.is_some(), complete, "chunks of {size}");
                    values.extend(part.completed);
                }
            }
            splitter.finish()?;
            assert_eq!(received, file);
            let root = merge_root(&BlockLayout::new(TOTAL as u64)?, &values)?;
            assert_eq!(&root, blake3::hash(&file).as_bytes(), "chunks of {size}");
        }
        Ok(())
    }

    #[test]
    fn a_reply_may_end_early_only_between_blocks() -> TestResult {
        let file = file();
        let mut splitter = splitter(1..3)?;
        splitter.finish()?;
        splitter.push(file.slice(MIB..2 * MIB - 1));
        let part = splitter.next()?.ok_or("no data")?;
        assert_eq!((part.block, part.completed), (1, None));
        assert!(matches!(splitter.finish(), Err(AssistError::Malformed(_))));

        splitter.push(file.slice(2 * MIB - 1..2 * MIB));
        let part = splitter.next()?.ok_or("no data")?;
        assert_eq!((part.block, part.offset), (1, MIB as u64 - 1));
        assert!(part.completed.is_some());
        splitter.finish()?;
        Ok(())
    }

    #[test]
    fn bytes_beyond_the_last_block_are_malformed() -> TestResult {
        let file = file();
        let mut splitter = splitter(0..1)?;
        splitter.push(file.slice(..=MIB));
        let part = splitter.next()?.ok_or("no data")?;
        assert_eq!(part.data.len(), MIB);
        assert!(part.completed.is_some());
        assert!(matches!(splitter.next(), Err(AssistError::Malformed(_))));
        Ok(())
    }
}
