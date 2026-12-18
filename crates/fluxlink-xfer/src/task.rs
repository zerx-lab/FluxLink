use std::collections::BTreeMap;
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bao_tree::blake3::Hasher;
use bao_tree::io::sync::Outboard;
use fluxlink_path::native::SessionCheck;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::ContentBinding;
use tokio::sync::watch;

use crate::guard::enforce_download_policy;
use crate::merkle::{RangeData, content_tree, verify_raw_range};
use crate::stream::StreamError;
use crate::{DownloadPolicyGuard, RangeRequest, XferError, merkle::verify_range_reader};

const MAX_ACTIVE_RANGES: usize = 256;
const MAX_CONFIRMED_SPANS: usize = 4096;

/// An immutable task version selected by the host before any source is scheduled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DownloadSnapshot {
    /// Host-persisted task generation. Advance it on replacement or invalidation.
    pub epoch: u64,
    /// Authenticated resource mapping, canonical BLAKE3 root and exact byte size.
    pub binding: ContentBinding,
    /// Host-derived identity of the version and byte representation requested from the origin.
    /// Include any origin validators and representation parameters needed for conditional reads.
    pub origin_revision: [u8; 32],
}

/// An independent verifier bound to trusted origin metadata before starting the download.
/// The reader provides exactly the staged bytes in order, from offset zero. Returning `true`
/// requires consuming the entire representation and passing the origin's independent check.
pub trait IndependentVerifier: Send + Sync {
    /// Checks the trusted digest or original protocol's authoritative piece hashes.
    fn verify(&self, staged: &mut dyn Read) -> io::Result<bool>;
}

/// How the host establishes content authenticity. Root consistency alone is insufficient.
#[derive(Clone, Copy)]
pub enum RootTrust<'a> {
    /// The host authenticated the exact root, byte length and representation for this download.
    /// Community assertions, weak source validators and samples alone cannot establish this.
    AuthenticatedRoot,
    /// A candidate root subject to an independent, authoritative final check by the host.
    Independent(&'a dyn IndependentVerifier),
}

impl fmt::Debug for RootTrust<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticatedRoot => "AuthenticatedRoot",
            Self::Independent(_) => "Independent",
        })
    }
}

/// A particular in-flight range on a particular task instance. Workers must return the claim
/// to the task for commit. A worker cannot write directly to the staged file.
#[derive(Debug)]
pub struct RangeLease {
    active: Arc<AtomicUsize>,
    invalidation: watch::Receiver<()>,
    released: AtomicBool,
    mapping_id: [u8; 16],
    request: RangeRequest,
}

impl RangeLease {
    /// A content root alone is not sufficient authority to request a range.
    pub const fn binding(&self) -> ContentBinding {
        ContentBinding {
            content_id: self.request.content_id,
            mapping_id: self.mapping_id,
        }
    }

    pub(crate) fn is_cancelled(&self) -> bool {
        self.released.load(Ordering::Relaxed) || self.invalidation.has_changed().unwrap_or(true)
    }

    pub(crate) async fn invalidated(&mut self) {
        // A notification stops the epoch; closing the sender abandons the task.
        let _closed = self.invalidation.changed().await;
    }

    // The permit count carries no payload. Only the task can issue permits, but a
    // cancelled worker may drop its permit on any thread.
    fn release(&self) -> bool {
        if self.released.swap(true, Ordering::Relaxed) {
            return false;
        }
        self.active.fetch_sub(1, Ordering::Relaxed);
        true
    }

    /// Request to send to an authorized source. The request must travel with this lease.
    pub const fn request(&self) -> &RangeRequest {
        &self.request
    }
}

impl Drop for RangeLease {
    fn drop(&mut self) {
        self.release();
    }
}

/// Checkpoint returned only after the range was verified and its staged writes were synced.
/// Persist these values in the host's durable ledger, keyed by the staging file and task.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CommittedRange {
    /// Exact snapshot to which the checkpoint belongs.
    pub snapshot: DownloadSnapshot,
    /// First confirmed group.
    pub start_group: u64,
    /// Number of confirmed groups, including a final partial group when present.
    pub group_count: u32,
}

/// Exclusive owner of a staged file, range leases and confirmed progress.
/// The host provides exclusive, private paths in the same directory and a matched
/// snapshot and trust decision. Serialize commits, replacement and revocation through this
/// owner. Dropping an unfinished task leaves its staging file available for checked recovery.
/// A successful publication atomically replaces the destination directory entry. Persistence
/// of that entry across a system crash follows the host filesystem's directory-sync policy.
pub struct DownloadTask<'a> {
    snapshot: DownloadSnapshot,
    trust: RootTrust<'a>,
    guard: &'a dyn DownloadPolicyGuard,
    staged: File,
    staging_path: PathBuf,
    destination_path: PathBuf,
    // Each task instance has its own allocation, also used to reject foreign leases.
    active: Arc<AtomicUsize>,
    invalidation: watch::Sender<()>,
    confirmed: BTreeMap<u64, u64>,
    stop: Option<Stop>,
}

#[derive(Debug, Clone, Copy)]
enum Stop {
    OriginChanged,
    Revoked,
    MappingRevoked,
    RootMismatch,
    IndependentMismatch,
    VerificationIo,
    Published,
}

impl Stop {
    fn error(self) -> XferError {
        match self {
            Self::OriginChanged => XferError::OriginChanged,
            Self::Revoked => XferError::ContentRevoked,
            Self::MappingRevoked => XferError::MappingRevoked,
            Self::RootMismatch => XferError::FinalRootMismatch,
            Self::IndependentMismatch => XferError::IndependentVerificationFailed,
            Self::VerificationIo => XferError::Io {
                detail: String::from("staged file verification failed; snapshot invalidated"),
            },
            Self::Published => XferError::Published,
        }
    }
}

impl fmt::Debug for DownloadTask<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DownloadTask")
            .field("snapshot", &self.snapshot)
            .field("stop", &self.stop)
            .finish_non_exhaustive()
    }
}

impl<'a> DownloadTask<'a> {
    /// Creates a new, exclusive staging file with empty confirmed progress.
    pub fn create(
        snapshot: DownloadSnapshot,
        trust: RootTrust<'a>,
        guard: &'a dyn DownloadPolicyGuard,
        staging_path: impl Into<PathBuf>,
        destination_path: impl Into<PathBuf>,
    ) -> Result<Self, XferError> {
        Self::open(
            snapshot,
            trust,
            guard,
            staging_path.into(),
            destination_path.into(),
            false,
        )
    }

    /// Opens an existing private staging file. Progress starts empty and is restored only
    /// from a host ledger checkpoint after verifying those exact bytes again with [`Self::restore`].
    pub fn resume(
        snapshot: DownloadSnapshot,
        trust: RootTrust<'a>,
        guard: &'a dyn DownloadPolicyGuard,
        staging_path: impl Into<PathBuf>,
        destination_path: impl Into<PathBuf>,
    ) -> Result<Self, XferError> {
        Self::open(
            snapshot,
            trust,
            guard,
            staging_path.into(),
            destination_path.into(),
            true,
        )
    }

    fn open(
        snapshot: DownloadSnapshot,
        trust: RootTrust<'a>,
        guard: &'a dyn DownloadPolicyGuard,
        staging_path: PathBuf,
        destination_path: PathBuf,
        resume: bool,
    ) -> Result<Self, XferError> {
        if staging_path == destination_path
            || staging_path.parent() != destination_path.parent()
            || staging_path.file_name().is_none()
            || destination_path.file_name().is_none()
        {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected distinct sibling files",
            )
            .into());
        }
        // Later publication and cleanup must not follow a change of working directory.
        let (staging_path, destination_path) = if staging_path.is_relative() {
            let cwd = std::env::current_dir()?;
            (cwd.join(staging_path), cwd.join(destination_path))
        } else {
            (staging_path, destination_path)
        };
        let len = snapshot.binding.content_id.total_bytes;
        content_tree(len)?;
        enforce_download_policy(guard, &snapshot.binding)?;

        if resume && !staging_path.symlink_metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "expected a regular staging file",
            )
            .into());
        }
        let staged = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(!resume)
            .open(&staging_path)?;
        if resume {
            if stage_metadata(&staged, &staging_path)?.len() != len {
                return Err(XferError::FinalRootMismatch);
            }
        } else {
            staged.set_len(len)?;
        }

        Ok(Self {
            snapshot,
            trust,
            guard,
            staged,
            staging_path,
            destination_path,
            active: Arc::new(AtomicUsize::new(0)),
            invalidation: watch::Sender::new(()),
            confirmed: BTreeMap::new(),
            stop: None,
        })
    }

    /// Claims an uncommitted range. Hedged requests may overlap. The first successful commit
    /// wins, and each subsequent overlapping claim is rejected without writing any of its bytes.
    pub fn begin_range(
        &mut self,
        start_group: u64,
        group_count: u32,
    ) -> Result<RangeLease, XferError> {
        self.check_policy()?;
        let request = self.request(start_group, group_count);
        self.check_space(&request.byte_range()?)?;
        if self.active.load(Ordering::Relaxed) >= MAX_ACTIVE_RANGES {
            return Err(XferError::RangeLimit);
        }
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(RangeLease {
            active: Arc::clone(&self.active),
            invalidation: self.invalidation.subscribe(),
            released: AtomicBool::new(false),
            mapping_id: self.snapshot.binding.mapping_id,
            request,
        })
    }

    /// Cancels a claim. A late completion for the cancelled claim cannot commit.
    pub fn cancel(&mut self, lease: &RangeLease) -> Result<(), XferError> {
        if self.stop.is_some() || !Arc::ptr_eq(&self.active, &lease.active) || !lease.release() {
            return Err(XferError::StaleRange);
        }
        Ok(())
    }

    /// Invalidates the whole epoch after an authoritative origin version change.
    /// The replacement must use a fresh stage, task instance and epoch.
    pub fn invalidate_origin(&mut self) {
        self.stop(Stop::OriginChanged);
    }

    /// Closes the task at its write/publication barrier on a host revocation event.
    pub fn revoke(&mut self) {
        self.stop(Stop::Revoked);
    }

    /// Deliver a signed mapping revocation even if this task has no pending I/O.
    /// Clearing the rule permits new snapshots only.
    pub fn revoke_mapping(&mut self, mapping_id: [u8; 16]) {
        if self.snapshot.binding.mapping_id == mapping_id {
            self.stop(Stop::MappingRevoked);
        }
    }

    /// Verifies a complete peer response then writes the claimed bytes to staging. `binding`
    /// must come from the authenticated authorization used for this response.
    pub fn commit_peer(
        &mut self,
        lease: &RangeLease,
        binding: &ContentBinding,
        encoded: &[u8],
    ) -> Result<CommittedRange, XferError> {
        self.commit_peer_reader(lease, binding, encoded)
    }

    /// Accept a framed response as a reader. Only a completely verified range advances progress.
    pub fn commit_peer_reader(
        &mut self,
        lease: &RangeLease,
        binding: &ContentBinding,
        encoded: impl Read,
    ) -> Result<CommittedRange, XferError> {
        let range = self.stage_peer(lease, binding, encoded)?;
        Ok(self.checkpoint(&lease.request, range))
    }

    pub(crate) fn commit_session_peer(
        &mut self,
        lease: &RangeLease,
        authorization: &SessionCheck,
        encoded: &[u8],
    ) -> Result<CommittedRange, StreamError> {
        if !Arc::ptr_eq(&self.active, &lease.active) {
            return Err(XferError::StaleRange.into());
        }
        let check = |task: &mut Self| {
            authorization.check().inspect_err(|_| {
                // Only the task's own guard can invalidate its snapshot. Preserve the
                // original connection error even if the guard confirms a revocation.
                let _policy = task.check_policy();
            })
        };
        check(self)?;
        let range = self.stage_peer(lease, &lease.binding(), encoded)?;
        // Disk writes and sync can block past the connection's lifetime.
        check(self)?;
        Ok(self.checkpoint(&lease.request, range))
    }

    fn stage_peer(
        &mut self,
        lease: &RangeLease,
        binding: &ContentBinding,
        encoded: impl Read,
    ) -> Result<Range<u64>, XferError> {
        let range = self.consume(lease)?;
        self.check_space(&range)?;
        if *binding != self.snapshot.binding {
            return Err(XferError::BindingMismatch);
        }
        self.staged.seek(SeekFrom::Start(range.start))?;
        verify_range_reader(encoded, &lease.request, |leaf| {
            self.check_policy()?;
            self.staged.write_all(leaf)?;
            Ok(())
        })?;
        self.staged.sync_data()?;
        self.check_policy()?;
        Ok(range)
    }

    /// Accepts a raw origin range only for the observed version and after a Bao check against
    /// this task's root. The host obtains `observed_revision` from the conditional response's
    /// actual validators and byte representation, rather than copying the requested value.
    /// Bao proof data may be backed by disk or fetched only for the requested range.
    pub fn commit_origin(
        &mut self,
        lease: &RangeLease,
        observed_revision: [u8; 32],
        data: &[u8],
        outboard: &impl Outboard,
    ) -> Result<CommittedRange, XferError> {
        let range = self.consume(lease)?;
        if self.snapshot.origin_revision != observed_revision {
            self.invalidate_origin();
            return Err(XferError::OriginChanged);
        }
        self.check_space(&range)?;
        if data.len() as u64 != range.end - range.start {
            return Err(XferError::UnverifiedRange);
        }
        verify_raw_range(
            RangeData {
                offset: range.start,
                bytes: data,
            },
            outboard,
            &lease.request,
        )?;
        self.write_confirmed(&lease.request, range, data)
    }

    /// Revalidates a previously synced range named in the host's durable checkpoint ledger.
    /// The staging file's size or sparse extents alone never imply confirmed progress.
    pub fn restore(
        &mut self,
        checkpoint: &CommittedRange,
        outboard: &impl Outboard,
    ) -> Result<(), XferError> {
        self.check_policy()?;
        if checkpoint.snapshot != self.snapshot {
            return Err(XferError::CheckpointMismatch);
        }
        let request = self.request(checkpoint.start_group, checkpoint.group_count);
        let range = request.byte_range()?;
        self.check_space(&range)?;
        verify_raw_range(&self.staged, outboard, &request)?;
        self.check_policy()?;
        self.confirm(range);
        Ok(())
    }

    /// Revalidates the entire staged file and publishes it with an atomic same-directory rename.
    /// A required independent origin digest or piece verification always runs before publication.
    pub fn publish(&mut self) -> Result<(), XferError> {
        self.check_policy()?;
        let id = self.snapshot.binding.content_id;
        if id.total_bytes != 0 && self.confirmed.get(&0) != Some(&id.total_bytes) {
            return Err(XferError::IncompleteDownload);
        }
        if let Err(error) = self.verify_for_publish(&id) {
            match error {
                XferError::FinalRootMismatch => self.stop(Stop::RootMismatch),
                XferError::IndependentVerificationFailed => self.stop(Stop::IndependentMismatch),
                XferError::Io { .. } => self.stop(Stop::VerificationIo),
                _ => {}
            }
            return Err(error);
        }
        fs::rename(&self.staging_path, &self.destination_path)?;
        self.stop(Stop::Published);
        Ok(())
    }

    fn verify_for_publish(&mut self, id: &ContentId) -> Result<(), XferError> {
        self.staged.sync_all()?;
        let before = stage_metadata(&self.staged, &self.staging_path)?;
        if before.len() != id.total_bytes {
            return Err(XferError::FinalRootMismatch);
        }
        // Hash the actual publication path, not a possibly detached file handle.
        verify_staged(&mut File::open(&self.staging_path)?, id, self.trust)?;
        let after = stage_metadata(&self.staged, &self.staging_path)?;
        if after.len() != id.total_bytes || before.modified()? != after.modified()? {
            return Err(XferError::FinalRootMismatch);
        }
        self.check_policy()
    }

    /// Discards the private staged bytes for an abandoned, invalidated or revoked task.
    pub fn discard(self) -> Result<(), XferError> {
        if matches!(self.stop, Some(Stop::Published)) {
            return Err(XferError::Published);
        }
        drop(self.invalidation);
        stage_metadata(&self.staged, &self.staging_path)?;
        drop(self.staged);
        fs::remove_file(self.staging_path)?;
        Ok(())
    }

    fn stop(&mut self, reason: Stop) {
        if self.stop.is_none() {
            self.stop = Some(reason);
            self.invalidation.send_replace(());
            self.confirmed.clear();
        }
    }

    fn check_policy(&mut self) -> Result<(), XferError> {
        if let Some(reason) = self.stop {
            return Err(reason.error());
        }
        let result = enforce_download_policy(self.guard, &self.snapshot.binding);
        match result {
            Err(XferError::ContentRevoked) => self.revoke(),
            Err(XferError::MappingRevoked) => self.stop(Stop::MappingRevoked),
            _ => {}
        }
        result
    }

    fn request(&self, start_group: u64, group_count: u32) -> RangeRequest {
        RangeRequest {
            content_id: self.snapshot.binding.content_id,
            start_group,
            group_count,
            omit_proof: false,
        }
    }

    fn consume(&mut self, lease: &RangeLease) -> Result<Range<u64>, XferError> {
        self.check_policy()?;
        self.cancel(lease)?;
        lease.request.byte_range()
    }

    fn check_space(&self, range: &Range<u64>) -> Result<(), XferError> {
        let left = self
            .confirmed
            .range(..=range.start)
            .next_back()
            .map(|(_, end)| *end);
        let right = self
            .confirmed
            .range(range.start..)
            .next()
            .map(|(start, _)| *start);
        if left.is_some_and(|end| end > range.start) || right.is_some_and(|start| start < range.end)
        {
            return Err(XferError::RangeOverlap);
        }
        if self.confirmed.len() >= MAX_CONFIRMED_SPANS
            && left != Some(range.start)
            && right != Some(range.end)
        {
            return Err(XferError::RangeLimit);
        }
        Ok(())
    }

    fn confirm(&mut self, mut range: Range<u64>) {
        if let Some((&left_start, &left_end)) = self.confirmed.range(..range.start).next_back()
            && left_end == range.start
        {
            self.confirmed.remove(&left_start);
            range.start = left_start;
        }
        if let Some(right_end) = self.confirmed.remove(&range.end) {
            range.end = right_end;
        }
        self.confirmed.insert(range.start, range.end);
    }

    fn write_confirmed(
        &mut self,
        request: &RangeRequest,
        range: Range<u64>,
        data: &[u8],
    ) -> Result<CommittedRange, XferError> {
        self.check_policy()?;
        self.staged.seek(SeekFrom::Start(range.start))?;
        self.staged.write_all(data)?;
        self.staged.sync_data()?;
        self.check_policy()?;
        Ok(self.checkpoint(request, range))
    }

    fn checkpoint(&mut self, request: &RangeRequest, range: Range<u64>) -> CommittedRange {
        self.confirm(range);
        CommittedRange {
            snapshot: self.snapshot,
            start_group: request.start_group,
            group_count: request.group_count,
        }
    }
}

// The host owns the private directory. Reject observable changes of the staging
// entry, including a symlink substituted for the path we are about to rename.
fn stage_metadata(staged: &File, path: &Path) -> Result<Metadata, XferError> {
    let entry = path.symlink_metadata()?;
    if !entry.is_file() {
        return Err(XferError::FinalRootMismatch);
    }
    let handle = staged.metadata()?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;

        if entry.dev() != handle.dev() || entry.ino() != handle.ino() || entry.nlink() != 1 {
            return Err(XferError::FinalRootMismatch);
        }
    }
    #[cfg(not(unix))]
    if entry.len() != handle.len() || entry.modified()? != handle.modified()? {
        return Err(XferError::FinalRootMismatch);
    }
    Ok(handle)
}

fn verify_staged(staged: &mut File, id: &ContentId, trust: RootTrust<'_>) -> Result<(), XferError> {
    let mut root = Hasher::new();
    let mut data = staged.take(id.total_bytes);
    match trust {
        RootTrust::AuthenticatedRoot => {
            root.update_reader(&mut data)?;
        }
        RootTrust::Independent(verifier) => {
            let mut reader = RootReader {
                source: &mut data,
                root: &mut root,
            };
            if !verifier.verify(&mut reader)? || data.limit() != 0 {
                return Err(XferError::IndependentVerificationFailed);
            }
        }
    }
    if data.limit() != 0 || root.finalize().as_bytes() != &id.blake3_root_hash {
        return Err(XferError::FinalRootMismatch);
    }
    Ok(())
}

/// Lets the independent verifier and the root check see the same staged bytes in one pass.
struct RootReader<'a, R> {
    source: R,
    root: &'a mut Hasher,
}

impl<R: Read> Read for RootReader<'_, R> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        let count = self.source.read(buffer)?;
        let bytes = buffer.get(..count).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidData, "invalid staged read size")
        })?;
        self.root.update(bytes);
        Ok(count)
    }
}
