use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs::{self, File, Metadata, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use bao_tree::blake3::Hasher;
use bao_tree::io::sync::Outboard;
use bytes::Bytes;
use fluxlink_path::native::SessionCheck;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::{ContentBinding, PeerId, SignedTicket};
use tokio::sync::watch;

use crate::guard::{enforce_decision, enforce_download_policy};
use crate::merkle::{
    RangeData, StagedError, content_tree, encode_staged, matches_outboard, raw_range_matches,
    verify_range_reader,
};
use crate::stream::StreamError;
use crate::{CHUNK_GROUP_SIZE_BYTES, DownloadPolicyGuard, RangeRequest, XferError};

const MAX_ACTIVE_RANGES: usize = 256;
const MAX_CONFIRMED_SPANS: usize = 4096;
const MAX_ISOLATED_PEERS: usize = 256;
const SPAN_HEADROOM: usize = 64;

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
    /// A root that rests on community evidence. The host has compared the exact byte length with
    /// the origin's, which no range can prove.
    ///
    /// Peers are used and served as with an authenticated root. Origin bytes that contradict the
    /// root end this with [`XferError::RootContradicted`]: the task drops what peers sent, retires
    /// its seeds and goes on with the origin only.
    Community,
    /// A candidate root subject to an independent, authoritative final check by the host.
    Independent(&'a dyn IndependentVerifier),
}

impl fmt::Debug for RootTrust<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::AuthenticatedRoot => "AuthenticatedRoot",
            Self::Community => "Community",
            Self::Independent(_) => "Independent",
        })
    }
}

/// A particular in-flight range on a particular task instance. Workers must return the claim
/// to the task for commit. A worker cannot write directly to the staged file.
#[derive(Debug)]
pub struct RangeLease {
    active: Arc<AtomicUsize>,
    invalidation: watch::Receiver<Status>,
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
    staging_path: Arc<Path>,
    destination_path: PathBuf,
    // Each task instance has its own allocation, also used to reject foreign leases.
    active: Arc<AtomicUsize>,
    lifetime: TaskLifetime,
    // What the origin delivered under a community root. It stays if the origin contradicts
    // the root. A full map forgets new spans, which are then fetched once more.
    from_origin: BTreeMap<u64, u64>,
    // The origin contradicted the community root, so nothing can be checked against it.
    origin_only: bool,
    isolated: BTreeSet<PeerId>,
    // No file I/O or callback runs under the progress lock. Only the task mutates it.
    confirmed: watch::Sender<BTreeMap<u64, u64>>,
}

#[derive(Debug, Default, Clone, Copy)]
struct Status {
    stop: Option<Stop>,
    finalizing: bool,
}

impl Status {
    fn check(self) -> Result<(), XferError> {
        self.stop.map_or(Ok(()), |reason| Err(reason.error()))
    }

    fn check_upload(self) -> Result<(), XferError> {
        self.check()?;
        if self.finalizing {
            return Err(XferError::Unavailable);
        }
        Ok(())
    }
}

// A seed can signal a revocation, but it must never extend the lifetime of its task.
struct TaskLifetime(Arc<watch::Sender<Status>>);

impl TaskLifetime {
    fn new() -> Self {
        Self(Arc::new(watch::Sender::new(Status::default())))
    }
}

impl Drop for TaskLifetime {
    fn drop(&mut self) {
        stop_epoch(&self.0, Stop::Abandoned);
    }
}

fn stop_epoch(status: &watch::Sender<Status>, reason: Stop) {
    status.send_if_modified(|state| {
        // Once final verification owns the stage, an old reader may observe
        // the successful rename as a missing path. Only the publisher judges it.
        if state.stop.is_some() || (state.finalizing && matches!(reason, Stop::LocalDataChanged)) {
            return false;
        }
        state.stop = Some(reason);
        true
    });
}

fn check_epoch(
    status: &watch::Sender<Status>,
    guard: &dyn DownloadPolicyGuard,
    binding: &ContentBinding,
) -> Result<(), XferError> {
    status.borrow().check()?;
    finish_policy_check(status, enforce_download_policy(guard, binding))
}

fn finish_policy_check(
    status: &watch::Sender<Status>,
    result: Result<(), XferError>,
) -> Result<(), XferError> {
    match result {
        Err(XferError::ContentRevoked) => stop_epoch(status, Stop::Revoked),
        Err(XferError::MappingRevoked) => stop_epoch(status, Stop::MappingRevoked),
        _ => {}
    }
    status.borrow().check()?;
    result
}

#[derive(Debug, Clone, Copy)]
enum Stop {
    Abandoned,
    LocalDataChanged,
    OriginChanged,
    Revoked,
    MappingRevoked,
    RootContradicted,
    RootMismatch,
    IndependentMismatch,
    VerificationIo,
    Published,
}

impl Stop {
    fn error(self) -> XferError {
        match self {
            Self::Abandoned => XferError::StaleRange,
            Self::LocalDataChanged => XferError::LocalDataChanged,
            Self::OriginChanged => XferError::OriginChanged,
            Self::Revoked => XferError::ContentRevoked,
            Self::MappingRevoked => XferError::MappingRevoked,
            Self::RootContradicted => XferError::RootContradicted,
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
            .field("stop", &self.lifetime.0.borrow().stop)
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
        // Joining the current directory would leave a Windows path like `C:file` relative.
        let staging_path = std::path::absolute(staging_path)?;
        let destination_path = std::path::absolute(destination_path)?;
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
        } else if let Err(error) = staged.set_len(len) {
            // Only clean up the exclusive entry we created, never a replacement.
            #[cfg(unix)]
            remove_stage(staged, &staging_path)?;
            return Err(error.into());
        }

        Ok(Self {
            snapshot,
            trust,
            guard,
            staged,
            staging_path: staging_path.into(),
            destination_path,
            active: Arc::new(AtomicUsize::new(0)),
            lifetime: TaskLifetime::new(),
            from_origin: BTreeMap::new(),
            origin_only: false,
            isolated: BTreeSet::new(),
            confirmed: watch::Sender::new(BTreeMap::new()),
        })
    }

    // Fail closed for new admissions at capacity rather than evicting bad identities.
    pub(crate) fn admits_peer(&self, peer: PeerId) -> bool {
        self.isolated.len() < MAX_ISOLATED_PEERS && !self.isolated.contains(&peer)
    }

    pub(crate) fn isolate_peer(&mut self, peer: PeerId) {
        if self.isolated.len() < MAX_ISOLATED_PEERS {
            self.isolated.insert(peer);
        }
    }

    /// Exact host-selected identity of this download generation.
    pub const fn snapshot(&self) -> DownloadSnapshot {
        self.snapshot
    }

    /// Ordered, coalesced half-open chunk-group spans, including a short final group.
    /// This scheduling view does not grant permission to advertise or serve bytes.
    pub fn confirmed_groups(&self) -> impl Iterator<Item = Range<u64>> + '_ {
        let mut next = 0;
        std::iter::from_fn(move || {
            if self.lifetime.0.borrow().stop.is_some() {
                return None;
            }
            // Never lend a lock to a caller that may hold the iterator across I/O.
            let map = self.confirmed.borrow();
            let (&start, &end) = map.range(next..).next()?;
            next = end;
            Some(groups(start, end))
        })
    }

    /// Shares synced progress without borrowing the writer or rebuilding its index.
    /// The guard must outlive the seed. The host supplies a memory or disk Bao index
    /// for this authenticated representation. Opening the read handle is blocking.
    pub fn partial_seed<O>(&self, outboard: Arc<O>) -> Result<PartialSeed<'a>, XferError>
    where
        O: Outboard + Send + Sync + 'static,
    {
        let status = &self.lifetime.0;
        check_epoch(status, self.guard, &self.snapshot.binding)?;
        status.borrow().check_upload()?;
        self.check_root()?;
        if matches!(self.trust, RootTrust::Independent(_)) {
            return Err(XferError::PolicyDenied);
        }
        let id = &self.snapshot.binding.content_id;
        if !matches_outboard(outboard.as_ref(), id) {
            return Err(XferError::UnverifiedRange);
        }
        check_stage(&self.staged, &self.staging_path, id, status)?;
        // A separate open avoids sharing a seek position with the writer on Windows.
        let file = File::open(&self.staging_path)?;
        check_stage(&file, &self.staging_path, id, status)?;
        check_stage(&self.staged, &self.staging_path, id, status)?;
        let seed = PartialSeed {
            guard: self.guard,
            reader: Arc::new(PartialReader {
                snapshot: self.snapshot,
                status: Arc::clone(status),
                confirmed: self.confirmed.subscribe(),
                file,
                path: Arc::clone(&self.staging_path),
                outboard,
                retired: AtomicBool::new(false),
            }),
        };
        seed.check_policy()?;
        Ok(seed)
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
        let invalidation = self.lifetime.0.subscribe();
        invalidation.borrow().check()?;
        self.active.fetch_add(1, Ordering::Relaxed);
        Ok(RangeLease {
            active: Arc::clone(&self.active),
            invalidation,
            released: AtomicBool::new(false),
            mapping_id: self.snapshot.binding.mapping_id,
            request,
        })
    }

    /// Cancels a claim. A late completion for the cancelled claim cannot commit.
    pub fn cancel(&mut self, lease: &RangeLease) -> Result<(), XferError> {
        if self.lifetime.0.borrow().stop.is_some()
            || !Arc::ptr_eq(&self.active, &lease.active)
            || !lease.release()
        {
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
        self.checkpoint(&lease.request, range)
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
        Ok(self.checkpoint(&lease.request, range)?)
    }

    fn stage_peer(
        &mut self,
        lease: &RangeLease,
        binding: &ContentBinding,
        encoded: impl Read,
    ) -> Result<Range<u64>, XferError> {
        let range = self.consume(lease)?;
        self.check_root()?;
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
    ///
    /// Under [`RootTrust::Community`], bytes that contradict the root are not written. Claim the
    /// range again to commit them. From then on `outboard` is not used.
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
        let raw = RangeData {
            offset: range.start,
            bytes: data,
        };
        if !self.origin_only && !raw_range_matches(raw, outboard, &lease.request)? {
            return Err(self.contradicted());
        }
        let span = range.clone();
        let committed = self.write_confirmed(&lease.request, range, data)?;
        if matches!(self.trust, RootTrust::Community)
            && !self.origin_only
            && self.from_origin.len() < MAX_CONFIRMED_SPANS
        {
            insert_span(&mut self.from_origin, span);
        }
        Ok(committed)
    }

    /// The origin's bytes are not those of the root. If only community evidence speaks for the
    /// root, the origin decides.
    fn contradicted(&mut self) -> XferError {
        if !matches!(self.trust, RootTrust::Community) {
            return XferError::UnverifiedRange;
        }
        // This ends the seeds and open peer requests. Claims for the origin stay valid.
        self.stop(Stop::RootContradicted);
        if let Some(stop) = self.lifetime.0.borrow().stop
            && !matches!(stop, Stop::RootContradicted)
        {
            // A seed has just found a revocation. That ends the whole task.
            return stop.error();
        }
        self.lifetime = TaskLifetime::new();
        self.origin_only = true;
        self.confirmed
            .send_replace(std::mem::take(&mut self.from_origin));
        XferError::RootContradicted
    }

    /// Revalidates a previously synced range named in the host's durable checkpoint ledger.
    /// The staging file's size or sparse extents alone never imply confirmed progress.
    pub fn restore(
        &mut self,
        checkpoint: &CommittedRange,
        outboard: &impl Outboard,
    ) -> Result<(), XferError> {
        self.check_policy()?;
        self.check_root()?;
        if checkpoint.snapshot != self.snapshot {
            return Err(XferError::CheckpointMismatch);
        }
        let request = self.request(checkpoint.start_group, checkpoint.group_count);
        let range = request.byte_range()?;
        self.check_space(&range)?;
        if !raw_range_matches(&self.staged, outboard, &request)? {
            return Err(XferError::UnverifiedRange);
        }
        self.check_policy()?;
        self.confirm(range)
    }

    /// Revalidates the entire staged file and publishes it with an atomic same-directory rename.
    /// A required independent origin digest or piece verification always runs before publication.
    /// After a contradicted community root there is nothing to check the content against. The file
    /// then holds only what the origin sent at the expected revision.
    pub fn publish(&mut self) -> Result<(), XferError> {
        self.check_policy()?;
        let id = self.snapshot.binding.content_id;
        if id.total_bytes != 0 && self.confirmed.borrow().get(&0) != Some(&id.total_bytes) {
            return Err(XferError::IncompleteDownload);
        }
        // Retire partial uploads before the blocking final pass, including on rename failure.
        self.lifetime.0.send_modify(|state| state.finalizing = true);
        if let Err(error) = self.verify_for_publish(&id) {
            match error {
                XferError::FinalRootMismatch => self.stop(Stop::RootMismatch),
                XferError::IndependentVerificationFailed => self.stop(Stop::IndependentMismatch),
                XferError::Io { .. } => self.stop(Stop::VerificationIo),
                _ => {}
            }
            return Err(error);
        }
        publish_verified(&self.lifetime.0, &self.staging_path, &self.destination_path)?;
        self.confirmed.send_modify(BTreeMap::clear);
        Ok(())
    }

    fn verify_for_publish(&mut self, id: &ContentId) -> Result<(), XferError> {
        self.staged.sync_all()?;
        let before = stage_metadata(&self.staged, &self.staging_path)?;
        if before.len() != id.total_bytes {
            return Err(XferError::FinalRootMismatch);
        }
        // Hash the actual publication path, not a possibly detached file handle.
        if !self.origin_only {
            verify_staged(&mut File::open(&self.staging_path)?, id, self.trust)?;
        }
        let after = stage_metadata(&self.staged, &self.staging_path)?;
        if after.len() != id.total_bytes || before.modified()? != after.modified()? {
            return Err(XferError::FinalRootMismatch);
        }
        self.check_policy()
    }

    /// Discards the private staged bytes for an abandoned, invalidated or revoked task.
    /// On non-Unix platforms the host must clean up the private directory: file
    /// length and modification time cannot establish the identity of an entry.
    pub fn discard(self) -> Result<(), XferError> {
        if matches!(self.lifetime.0.borrow().stop, Some(Stop::Published)) {
            return Err(XferError::Published);
        }
        drop(self.lifetime);
        #[cfg(unix)]
        return remove_stage(self.staged, &self.staging_path);
        #[cfg(not(unix))]
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "cannot verify staging file identity for removal",
        )
        .into())
    }

    fn stop(&mut self, reason: Stop) {
        stop_epoch(&self.lifetime.0, reason);
        self.confirmed.send_modify(BTreeMap::clear);
    }

    /// Recheck this task's own content and mapping policy, not a remote reset or a
    /// different session's denial. A confirmed revocation permanently ends this epoch.
    pub fn check_policy(&mut self) -> Result<(), XferError> {
        check_epoch(&self.lifetime.0, self.guard, &self.snapshot.binding)
    }

    /// Whether the origin contradicted the community root. Peers are of no use from then on.
    pub(crate) const fn origin_only(&self) -> bool {
        self.origin_only
    }

    fn check_root(&self) -> Result<(), XferError> {
        if self.origin_only {
            return Err(XferError::RootContradicted);
        }
        Ok(())
    }

    pub(crate) fn near_confirmed_limit(&self) -> bool {
        self.confirmed.borrow().len() >= MAX_CONFIRMED_SPANS.saturating_sub(SPAN_HEADROOM)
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
        let confirmed = self.confirmed.borrow();
        let left = confirmed
            .range(..=range.start)
            .next_back()
            .map(|(_, end)| *end);
        let right = confirmed
            .range(range.start..)
            .next()
            .map(|(start, _)| *start);
        if left.is_some_and(|end| end > range.start) || right.is_some_and(|start| start < range.end)
        {
            return Err(XferError::RangeOverlap);
        }
        if confirmed.len() >= MAX_CONFIRMED_SPANS
            && left != Some(range.start)
            && right != Some(range.end)
        {
            return Err(XferError::RangeLimit);
        }
        Ok(())
    }

    fn confirm(&mut self, range: Range<u64>) -> Result<(), XferError> {
        // A concurrent guard check by a seed can stop the epoch. Serialize just the
        // checkpoint, never the preceding disk sync, with that transition.
        let status = self.lifetime.0.borrow();
        status.check()?;
        self.confirmed
            .send_modify(|confirmed| insert_span(confirmed, range));
        Ok(())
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
        self.checkpoint(request, range)
    }

    fn checkpoint(
        &mut self,
        request: &RangeRequest,
        range: Range<u64>,
    ) -> Result<CommittedRange, XferError> {
        self.confirm(range)?;
        Ok(CommittedRange {
            snapshot: self.snapshot,
            start_group: request.start_group,
            group_count: request.group_count,
        })
    }
}

/// Joins a span with its neighbors. The caller has checked that it overlaps none.
fn insert_span(spans: &mut BTreeMap<u64, u64>, mut range: Range<u64>) {
    if let Some((&start, &end)) = spans.range(..range.start).next_back()
        && end == range.start
    {
        spans.remove(&start);
        range.start = start;
    }
    if let Some(end) = spans.remove(&range.end) {
        range.end = end;
    }
    spans.insert(range.start, range.end);
}

fn groups(start: u64, end: u64) -> Range<u64> {
    start / CHUNK_GROUP_SIZE_BYTES..end.div_ceil(CHUNK_GROUP_SIZE_BYTES)
}

/// Read-only view of a live authenticated download. Commits made after creation
/// become visible on the same handle. Dropping or replacing the task retires it.
pub struct PartialSeed<'a> {
    guard: &'a dyn DownloadPolicyGuard,
    reader: Arc<PartialReader>,
}

impl fmt::Debug for PartialSeed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PartialSeed")
            .field("snapshot", &self.reader.snapshot)
            .finish_non_exhaustive()
    }
}

impl PartialSeed<'_> {
    /// Exact mapping to require on the authenticated upload session.
    pub fn binding(&self) -> ContentBinding {
        self.reader.snapshot.binding
    }

    /// Snapshot of confirmed half-open chunk-group spans, not byte offsets.
    /// This blocking check does not replace revalidation at the time of upload.
    pub fn available(&self) -> Result<Vec<Range<u64>>, XferError> {
        self.check_policy()?;
        self.reader.check_source()?;
        let spans = self
            .reader
            .confirmed
            .borrow()
            .iter()
            .map(|(&start, &end)| groups(start, end))
            .collect();
        self.check_policy()?;
        Ok(spans)
    }

    /// Blocking read for a host-authorized request. Only a fully confirmed,
    /// freshly verified response can escape the staging area.
    pub fn encode(&self, request: &RangeRequest) -> Result<Bytes, XferError> {
        self.check_policy()?;
        let response = self.reader.encode(request)?;
        self.check_policy()?;
        Ok(response)
    }

    fn check_policy(&self) -> Result<(), XferError> {
        self.check_upload(None)
    }

    // The session's guard and the task's original guard need not be the same.
    // Only a ticket already checked against this exact scope and mapping is passed here.
    pub(crate) fn check_upload(&self, ticket: Option<&SignedTicket>) -> Result<(), XferError> {
        let status = &self.reader.status;
        status.borrow().check_upload()?;
        if let Some(ticket) = ticket {
            finish_policy_check(status, enforce_decision(&self.guard.check_ticket(ticket)))?;
        }
        check_epoch(status, self.guard, &self.binding())?;
        status.borrow().check_upload()
    }

    pub(crate) async fn invalidated(&self) -> XferError {
        let mut status = self.reader.status.subscribe();
        if let Err(error) = status.borrow().check_upload() {
            return error;
        }
        let _closed = status.changed().await;
        status
            .borrow()
            .stop
            .map_or(XferError::Unavailable, Stop::error)
    }

    pub(crate) fn reader(&self) -> Arc<PartialReader> {
        Arc::clone(&self.reader)
    }
}

// Only this owned part crosses the blocking pool boundary. The serving future
// retains the task's original borrowed policy for the lifetime of the exchange.
pub(crate) struct PartialReader {
    snapshot: DownloadSnapshot,
    status: Arc<watch::Sender<Status>>,
    confirmed: watch::Receiver<BTreeMap<u64, u64>>,
    file: File,
    path: Arc<Path>,
    outboard: Arc<dyn Outboard + Send + Sync>,
    retired: AtomicBool,
}

impl PartialReader {
    fn check_source(&self) -> Result<(), XferError> {
        self.status.borrow().check_upload()?;
        if self.retired.load(Ordering::Acquire) {
            return Err(XferError::UnverifiedRange);
        }
        let id = &self.snapshot.binding.content_id;
        check_stage(&self.file, &self.path, id, &self.status)?;
        if !matches_outboard(self.outboard.as_ref(), id) {
            return Err(stop_changed(&self.status));
        }
        self.status.borrow().check_upload()
    }

    pub(crate) fn encode(&self, request: &RangeRequest) -> Result<Bytes, XferError> {
        if request.content_id != self.snapshot.binding.content_id {
            return Err(XferError::BindingMismatch);
        }
        let range = request.byte_range()?;
        self.status.borrow().check_upload()?;
        // A single coalesced span must cover the entire request. Never read a
        // sparse hole or a prefix written by a failed or in-flight commit.
        if self
            .confirmed
            .borrow()
            .range(..=range.start)
            .next_back()
            .is_none_or(|(_, &end)| end < range.end)
        {
            return Err(XferError::Unavailable);
        }
        self.check_source()?;
        let response = match encode_staged(&self.file, self.outboard.as_ref(), request, range) {
            Ok(response) => response,
            Err(StagedError::LocalDataChanged) => return Err(stop_changed(&self.status)),
            Err(StagedError::Retired(error)) => {
                self.retired.store(true, Ordering::Release);
                return Err(error);
            }
        };
        self.check_source()?;
        Ok(response)
    }
}

// Publication and removal also take the stage away from a reader. Whatever ended
// the epoch first is the cause to report, not the change it left behind.
fn stop_changed(status: &watch::Sender<Status>) -> XferError {
    stop_epoch(status, Stop::LocalDataChanged);
    let checked = status.borrow().check_upload();
    checked.err().unwrap_or(XferError::LocalDataChanged)
}

fn check_stage(
    staged: &File,
    path: &Path,
    id: &ContentId,
    status: &watch::Sender<Status>,
) -> Result<(), XferError> {
    if !stage_metadata(staged, path).is_ok_and(|meta| meta.len() == id.total_bytes) {
        return Err(stop_changed(status));
    }
    Ok(())
}

#[cfg(unix)]
fn remove_stage(staged: File, path: &Path) -> Result<(), XferError> {
    stage_metadata(&staged, path)?;
    drop(staged);
    fs::remove_file(path)?;
    Ok(())
}

// Serialize the namespace change and terminal transition with stop_epoch.
// Verification and policy callbacks must run outside the status write lock.
fn publish_verified(
    status: &watch::Sender<Status>,
    stage: &Path,
    destination: &Path,
) -> Result<(), XferError> {
    let mut result = Ok(());
    status.send_if_modified(|state| {
        result = state
            .check()
            .and_then(|()| fs::rename(stage, destination).map_err(Into::into));
        if result.is_err() {
            return false;
        }
        state.stop = Some(Stop::Published);
        true
    });
    result
}

#[test]
fn partial_policy_revocation_wins_at_the_rename_boundary() -> Result<(), Box<dyn std::error::Error>>
{
    // Interleave a previously started seed policy check after the publisher's
    // final check. An attempted rename of the empty path would return Io.
    let status = watch::Sender::new(Status {
        finalizing: true,
        stop: None,
    });
    finish_policy_check(&status, Ok(()))?;
    assert_eq!(
        finish_policy_check(&status, Err(XferError::MappingRevoked)),
        Err(XferError::MappingRevoked)
    );
    assert_eq!(
        publish_verified(&status, Path::new(""), Path::new("")),
        Err(XferError::MappingRevoked)
    );
    Ok(())
}

#[test]
fn a_reader_that_loses_the_stage_reports_why_the_epoch_ended()
-> Result<(), Box<dyn std::error::Error>> {
    // A seed passed its status check, then the task published or was discarded
    // before the seed looked at the path. The bytes never changed.
    let file = File::open(std::env::current_exe()?)?;
    let id = ContentId {
        blake3_root_hash: [0; 32],
        total_bytes: file.metadata()?.len(),
    };
    for (stop, expected) in [
        (None, XferError::Unavailable),
        (Some(Stop::Published), XferError::Published),
        (Some(Stop::Abandoned), XferError::StaleRange),
    ] {
        let status = watch::Sender::new(Status {
            finalizing: true,
            stop,
        });
        assert_eq!(
            check_stage(&file, Path::new(""), &id, &status),
            Err(expected)
        );
    }
    let live = watch::Sender::new(Status::default());
    assert_eq!(
        check_stage(&file, Path::new(""), &id, &live),
        Err(XferError::LocalDataChanged)
    );
    Ok(())
}

#[cfg(any(test, not(unix)))]
type Stamp = (u64, std::time::SystemTime);

// Without a stable file identity, compare length and modification time. A seed checks
// the stage while the task commits to it, so the time can advance between two samples.
// Sampling the open handle on both sides of the entry bounds what the same file can show.
#[cfg(any(test, not(unix)))]
fn same_stage(before: Stamp, entry: Stamp, after: Stamp) -> bool {
    // A wall clock stepping back during the commit reverses the order of the samples.
    let times = before.1.min(after.1)..=before.1.max(after.1);
    entry.0 == before.0 && entry.0 == after.0 && times.contains(&entry.1)
}

#[test]
fn a_commit_during_the_identity_check_is_not_a_replaced_stage()
-> Result<(), Box<dyn std::error::Error>> {
    let at = |seconds| {
        std::time::UNIX_EPOCH
            .checked_add(std::time::Duration::from_secs(seconds))
            .ok_or("time out of range")
    };
    let (before, during, after) = ((9, at(10)?), (9, at(20)?), (9, at(30)?));
    assert!(same_stage(before, before, before));
    // The commit lands before the entry, after it, or on both sides of it.
    assert!(same_stage(before, after, after));
    assert!(same_stage(before, before, after));
    assert!(same_stage(before, during, after));
    assert!(!same_stage(before, (9, at(31)?), after));
    assert!(!same_stage(before, (9, at(9)?), after));
    assert!(!same_stage(before, (8, during.1), after));
    assert!(!same_stage(before, during, (10, after.1)));
    Ok(())
}

// The host owns the private directory. Reject observable changes of the staging
// entry, including a symlink substituted for the path we are about to rename.
fn stage_metadata(staged: &File, path: &Path) -> Result<Metadata, XferError> {
    #[cfg(not(unix))]
    let stamp = |meta: &Metadata| Ok::<Stamp, io::Error>((meta.len(), meta.modified()?));
    #[cfg(not(unix))]
    let before = stamp(&staged.metadata()?)?;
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
    if !same_stage(before, stamp(&entry)?, stamp(&handle)?) {
        return Err(XferError::FinalRootMismatch);
    }
    Ok(handle)
}

fn verify_staged(staged: &mut File, id: &ContentId, trust: RootTrust<'_>) -> Result<(), XferError> {
    let mut root = Hasher::new();
    let mut data = staged.take(id.total_bytes);
    match trust {
        RootTrust::AuthenticatedRoot | RootTrust::Community => {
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
