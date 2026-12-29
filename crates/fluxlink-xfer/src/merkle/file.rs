use std::fmt;
use std::fs::File;
use std::io::{self, BufWriter, Read, Seek};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::SystemTime;

use bao_tree::BaoTree;
use bao_tree::io::outboard::{PostOrderOutboard, PreOrderOutboard};
use bao_tree::io::sync::{ReadAt, outboard_post_order};
use bytes::Bytes;
use fluxlink_proto::control::ContentId;

use super::{content_tree, encode_response, memory_outboard, source_error};
use crate::{RangeRequest, XferError};

const MAX_RESIDENT_INDEX_BYTES: u64 = 16 * 1024 * 1024;

enum Index {
    Memory(PreOrderOutboard<Vec<u8>>),
    Disk(PostOrderOutboard<File>),
}

/// A verified, host-authorized file and its private Bao index. All operations are blocking.
/// Share the seed across workers with `Arc`; range reads do not share a seek position.
pub struct FileSeed {
    file: File,
    id: ContentId,
    modified: SystemTime,
    index: Index,
    retired: AtomicBool,
}

impl fmt::Debug for FileSeed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FileSeed")
            .field("total_bytes", &self.id.total_bytes)
            .finish_non_exhaustive()
    }
}

impl FileSeed {
    /// Indexes an already open, read-only regular file in one pass, checking its trusted root
    /// and exact length. For indexes over 16 MiB, use [`Self::open_with_outboard`] instead.
    pub fn open(file: File, expected: ContentId) -> Result<Self, XferError> {
        Self::open_with_memory_limit(file, expected, MAX_RESIDENT_INDEX_BYTES)
    }

    /// Like [`Self::open`], but allows the host to lower the resident index limit in bytes.
    /// Returns [`XferError::InvalidRange`] before hashing if the index would exceed the limit.
    pub fn open_with_memory_limit(
        file: File,
        expected: ContentId,
        limit: u64,
    ) -> Result<Self, XferError> {
        let (tree, modified) = check_source(&file, expected.total_bytes)?;
        if tree.outboard_size() > limit.min(MAX_RESIDENT_INDEX_BYTES) {
            return Err(XferError::InvalidRange {
                reason: "Bao index exceeds memory limit; supply a host-owned outboard file",
            });
        }
        let source = Source {
            file: &file,
            at: 0,
            cancelled: &|| false,
        };
        let index = memory_outboard(source, tree).map_err(source_error)?;
        Self::finish(file, expected, modified, Index::Memory(index))
    }

    /// Indexes a nonempty source into an empty, private, read/write regular file supplied by
    /// the host. The host must grant exclusive use and handle cleanup, including partial indexes
    /// after an error. This method never opens a path or truncates an existing file.
    pub fn open_with_outboard(
        file: File,
        expected: ContentId,
        outboard: File,
    ) -> Result<Self, XferError> {
        let (tree, modified) = check_source(&file, expected.total_bytes)?;
        let index = index_to_disk(&file, tree, outboard, &|| false)?;
        Self::finish(file, expected, modified, Index::Disk(index))
    }

    /// Like [`Self::open_with_outboard`] for a complete file whose root is not known yet, for
    /// example to report it. [`Self::content_id`] then names whatever the file contained.
    /// `cancelled` is asked before each read, since a large file takes minutes.
    pub fn create(
        file: File,
        outboard: File,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<Self, XferError> {
        let total_bytes = file.metadata()?.len();
        let (tree, modified) = check_source(&file, total_bytes)?;
        let index = index_to_disk(&file, tree, outboard, cancelled)?;
        let id = ContentId {
            blake3_root_hash: *index.root.as_bytes(),
            total_bytes,
        };
        Self::finish(file, id, modified, Index::Disk(index))
    }

    /// Reopens a file with the complete index that [`Self::create`] or
    /// [`Self::open_with_outboard`] once wrote for it, reading neither. This checks only their
    /// lengths. [`Self::encode`] verifies what it returns against `expected`, so a file or an
    /// index that changed in between retires the seed on first use, and no wrong byte is sent.
    pub fn reopen(file: File, expected: ContentId, outboard: File) -> Result<Self, XferError> {
        let (tree, modified) = check_source(&file, expected.total_bytes)?;
        if expected.total_bytes == 0 || outboard.metadata()?.len() != tree.outboard_size() {
            return Err(XferError::LocalDataChanged);
        }
        let index = PostOrderOutboard {
            root: expected.blake3_root_hash.into(),
            tree,
            data: outboard,
        };
        Self::finish(file, expected, modified, Index::Disk(index))
    }

    fn finish(
        file: File,
        expected: ContentId,
        modified: SystemTime,
        index: Index,
    ) -> Result<Self, XferError> {
        let root = match &index {
            Index::Memory(outboard) => outboard.root,
            Index::Disk(outboard) => outboard.root,
        };
        if root.as_bytes() != &expected.blake3_root_hash {
            return Err(XferError::LocalDataChanged);
        }
        let seed = Self {
            file,
            id: expected,
            modified,
            index,
            retired: AtomicBool::new(false),
        };
        seed.check_metadata()?;
        Ok(seed)
    }

    /// The identity verified when this seed was opened. No disk access.
    pub const fn content_id(&self) -> ContentId {
        self.id
    }

    /// Validates the requested groups against the original root before returning any bytes.
    /// A metadata change or a bad local hash rejects the entire response and retires
    /// the shared seed. Reopen and revalidate the source before serving it again.
    pub fn encode(&self, request: &RangeRequest) -> Result<Bytes, XferError> {
        if request.content_id != self.id {
            return Err(XferError::BindingMismatch);
        }
        let range = request.byte_range()?;
        let capacity = request.max_response_bytes()?;
        self.check_metadata()?;
        let response = match &self.index {
            Index::Memory(index) => encode_response(&self.file, index, range, capacity),
            Index::Disk(index) => encode_response(&self.file, index, range, capacity),
        };
        if matches!(response, Err(XferError::LocalDataChanged)) {
            self.retired.store(true, Ordering::Release);
        }
        let response = response?;
        self.check_metadata()?;
        Ok(response)
    }

    // Detect changes outside the range when visible. Timestamps never replace Bao validation.
    fn check_metadata(&self) -> Result<(), XferError> {
        if self.retired.load(Ordering::Acquire) {
            return Err(XferError::LocalDataChanged);
        }
        let metadata = self.file.metadata()?;
        if metadata.len() != self.id.total_bytes || metadata.modified()? != self.modified {
            self.retired.store(true, Ordering::Release);
            return Err(XferError::LocalDataChanged);
        }
        Ok(())
    }
}

fn index_to_disk(
    file: &File,
    tree: BaoTree,
    mut outboard: File,
    cancelled: &dyn Fn() -> bool,
) -> Result<PostOrderOutboard<File>, XferError> {
    let metadata = outboard.metadata()?;
    // Distinct lengths also rule out two handles (including hard links) to the same file.
    if tree.size() == 0 || !metadata.is_file() || metadata.len() != 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "expected a nonempty source and a distinct empty regular outboard file",
        )
        .into());
    }
    outboard.rewind()?;
    // Check read access before populating a write-only handle that could never serve proofs.
    if outboard.read(&mut [0; 1])? != 0 {
        return Err(XferError::LocalDataChanged);
    }
    // Post-order makes construction sequential on disk. The wire proof is identical.
    let source = Source {
        file,
        at: 0,
        cancelled,
    };
    let mut writer = BufWriter::new(outboard);
    let root = outboard_post_order(source, tree, &mut writer).map_err(source_error)?;
    let data = writer
        .into_inner()
        .map_err(io::IntoInnerError::into_error)?;
    if data.metadata()?.len() != tree.outboard_size() {
        return Err(XferError::LocalDataChanged);
    }
    Ok(PostOrderOutboard { root, tree, data })
}

fn check_source(file: &File, len: u64) -> Result<(BaoTree, SystemTime), XferError> {
    let tree = content_tree(len)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "not a regular file").into());
    }
    if metadata.len() != len {
        return Err(XferError::LocalDataChanged);
    }
    Ok((tree, metadata.modified()?))
}

// Even the initial pass starts at zero without disturbing another handle's cursor.
struct Source<'a> {
    file: &'a File,
    at: u64,
    cancelled: &'a dyn Fn() -> bool,
}

impl Read for Source<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if (self.cancelled)() {
            return Err(io::Error::other("the indexing was cancelled"));
        }
        let n = self.file.read_at(self.at, buf)?;
        self.at = self.at.saturating_add(n as u64);
        Ok(n)
    }
}
