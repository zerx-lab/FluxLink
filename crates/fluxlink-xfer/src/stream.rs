//! Range streams of a P2SP session. The opener sends the type byte [`StreamKind::Range`] and
//! exactly one request. The answer is one Bao response without a type byte. FIN ends each
//! direction. Hosts use them through [`Exchange`](crate::swarm::Exchange).

use std::fmt;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::PathError;
use fluxlink_path::native::{
    Content, Fault, NativeError, NativeStream, SessionCheck, SessionTicket,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, ObservabilityEventKind, SessionCloseReason};
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::{ContentBinding, PeerId, SignedTicket};
use tokio::sync::oneshot;
use tokio::task::{JoinError, JoinHandle, spawn_blocking};
use tokio::time::timeout;

use crate::task::PartialSeed;
use crate::{
    CommittedRange, DownloadTask, FileSeed, RANGE_REQUEST_WIRE_LEN, RangeLease, RangeRequest,
    XferError, decode_and_verify_range,
};

const RANGE_TIMEOUT: Duration = Duration::from_secs(30);
// A peer holds a share of the upload budget while it withholds its request or does not take
// the reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// As much of a reply as the peer has to take within [`WRITE_TIMEOUT`].
const WRITE_BATCH: usize = 64 * 1024;

/// Protects memory, and does not set the throughput: one peer or one download may hold half of
/// it, five times the 25 MB that a path of 1 Gbit/s and 200 ms keeps in flight.
const DEFAULT_BUDGET: u64 = 256 * 1024 * 1024;
/// The largest reply: [`MAX_RANGE_GROUPS`](crate::MAX_RANGE_GROUPS) and their proof. A smaller
/// budget could never admit a full request.
const MAX_REPLY_BYTES: u64 = 4 * 1024 * 1024 + (256 + 128) * 64;
/// What an accepted stream counts for until its request is known.
const STREAM_BYTES: u64 = 64 * 1024;

// Bound buffers across sessions, including slow sends, detached blocking reads and
// downloaded responses waiting for the host's write barrier. Never queue for a share.
static UPLOADS: Budget<PeerId, ContentId> = Budget::new(DEFAULT_BUDGET);
static DOWNLOADS: Budget<Downloader, PeerId> = Budget::new(DEFAULT_BUDGET);

/// Bytes that all replies being uploaded by this process may hold in memory, 256 MiB unless set.
/// At least one reply of the largest size always fits.
///
/// This holds for the whole process, not for one session or task. Set it once at the start. A
/// lower value refuses new work until enough of the old has ended. A test that sets it needs a
/// process of its own, which `cargo nextest` gives to every test.
pub fn set_upload_budget(bytes: u64) {
    UPLOADS.set_limit(bytes);
}

/// Bytes that all requested replies of this process may hold in memory, from the request to the
/// commit, 256 MiB unless set. Otherwise like [`set_upload_budget`]. Blocks that an origin
/// adapter returns do not count.
pub fn set_download_budget(bytes: u64) {
    DOWNLOADS.set_limit(bytes);
}

/// Whoever requests ranges on its own account: a scheduler, or an exchange without one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Downloader(u64);

impl Downloader {
    pub(crate) fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        Self(NEXT.fetch_add(1, Ordering::Relaxed))
    }
}

/// Bytes shared by owners that each have work under several keys. An upload belongs to a peer,
/// under its content. A download belongs to a [`Downloader`], under its peer.
///
/// What an owner may hold depends on what it leaves free, so no number of requests is fixed:
///
/// - A request queued behind another of the same owner and key leaves at least as much free as
///   its owner then holds. One owner gets half of the budget, two get a third each, and so on.
/// - The first request under a key leaves a third of that, so it starts despite the queues of
///   its owner.
/// - The first request of an owner only has to fit.
///
/// Whatever an owner queues, others can start, and it gives way to them as its work ends.
#[derive(Debug)]
pub(crate) struct Budget<O, K>(Mutex<Shares<O, K>>);

#[derive(Debug)]
struct Shares<O, K> {
    limit: u64,
    used: u64,
    // One entry per owner and key with work in progress. Few enough to scan.
    held: Vec<Share<O, K>>,
}

#[derive(Debug)]
struct Share<O, K> {
    owner: O,
    key: K,
    requests: usize,
    bytes: u64,
}

impl<O: Copy + PartialEq, K: Copy + PartialEq> Budget<O, K> {
    pub(crate) const fn new(limit: u64) -> Self {
        Self(Mutex::new(Shares {
            limit,
            used: 0,
            held: Vec::new(),
        }))
    }

    fn shares(&self) -> MutexGuard<'_, Shares<O, K>> {
        self.0.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub(crate) fn set_limit(&self, bytes: u64) {
        self.shares().limit = bytes.max(MAX_REPLY_BYTES);
    }

    pub(crate) fn reserve(&self, owner: O, key: K, bytes: u64) -> Option<Reservation<'_, O, K>> {
        let mut shares = self.shares();
        if !shares.admits(owner, key, bytes) {
            return None;
        }
        shares.add(owner, key, bytes);
        Some(Reservation {
            budget: self,
            owner,
            key,
            bytes,
        })
    }
}

impl<O: Copy + PartialEq, K: Copy + PartialEq> Shares<O, K> {
    fn admits(&self, owner: O, key: K, bytes: u64) -> bool {
        let Some(free) = self.limit.checked_sub(self.used.saturating_add(bytes)) else {
            return false;
        };
        let mut held = 0_u64;
        let mut queued = false;
        for share in self.held.iter().filter(|share| share.owner == owner) {
            held = held.saturating_add(share.bytes);
            queued |= share.key == key;
        }
        let held_then = held.saturating_add(bytes);
        if queued {
            held_then <= free
        } else {
            held == 0 || held_then <= free.saturating_mul(3)
        }
    }

    fn add(&mut self, owner: O, key: K, bytes: u64) {
        self.used = self.used.saturating_add(bytes);
        let known = self
            .held
            .iter_mut()
            .find(|share| share.owner == owner && share.key == key);
        if let Some(share) = known {
            share.requests = share.requests.saturating_add(1);
            share.bytes = share.bytes.saturating_add(bytes);
        } else {
            self.held.push(Share {
                owner,
                key,
                requests: 1,
                bytes,
            });
        }
    }

    fn remove(&mut self, owner: O, key: K, bytes: u64) {
        self.used = self.used.saturating_sub(bytes);
        let found = self
            .held
            .iter_mut()
            .enumerate()
            .find(|(_, share)| share.owner == owner && share.key == key);
        if let Some((index, share)) = found {
            share.requests = share.requests.saturating_sub(1);
            share.bytes = share.bytes.saturating_sub(bytes);
            if share.requests == 0 {
                self.held.swap_remove(index);
            }
        }
    }
}

/// Part of a [`Budget`], given back on drop.
#[derive(Debug)]
pub(crate) struct Reservation<'b, O: Copy + PartialEq, K: Copy + PartialEq> {
    budget: &'b Budget<O, K>,
    owner: O,
    key: K,
    bytes: u64,
}

impl<O: Copy + PartialEq, K: Copy + PartialEq> Reservation<'_, O, K> {
    /// Change the size under the same rules as a new request. Without room, nothing changes.
    fn resize(&mut self, bytes: u64) -> bool {
        let mut shares = self.budget.shares();
        shares.remove(self.owner, self.key, self.bytes);
        let fits = bytes <= self.bytes || shares.admits(self.owner, self.key, bytes);
        if fits {
            self.bytes = bytes;
        }
        shares.add(self.owner, self.key, self.bytes);
        fits
    }
}

impl<O: Copy + PartialEq, K: Copy + PartialEq> Drop for Reservation<'_, O, K> {
    fn drop(&mut self) {
        self.budget
            .shares()
            .remove(self.owner, self.key, self.bytes);
    }
}

type UploadShare = Reservation<'static, PeerId, ContentId>;

/// Room for one reply, from its request to its commit.
pub(crate) struct DownloadShare {
    _held: Reservation<'static, Downloader, PeerId>,
}

impl DownloadShare {
    /// `None` while the budget has no room for this reply.
    pub(crate) fn reserve(
        owner: Downloader,
        peer: PeerId,
        request: &RangeRequest,
    ) -> Result<Option<Self>, XferError> {
        let bytes = request.max_response_bytes()? as u64;
        Ok(DOWNLOADS
            .reserve(owner, peer, bytes)
            .map(|held| Self { _held: held }))
    }
}

/// A peer's reset is an untrusted report, never a local policy or integrity decision.
#[derive(Debug, thiserror::Error)]
pub enum StreamError {
    #[error("peer reset the range stream: {0}")]
    RemoteReset(AppErrorCode),
    /// The peer opened a stream of a kind that this library does not implement. That stream
    /// has been reset with [`AppErrorCode::Unsupported`], and the session goes on.
    #[error("peer opened a stream of an unsupported kind")]
    UnsupportedKind,
    #[error(transparent)]
    Native(NativeError),
    #[error(transparent)]
    Xfer(#[from] XferError),
    #[error("range exchange timed out")]
    Timeout,
    #[error("range transfer capacity exhausted")]
    Busy,
    #[error("range encoder failed: {0}")]
    Worker(#[from] JoinError),
}

impl From<NativeError> for StreamError {
    fn from(error: NativeError) -> Self {
        match error {
            NativeError::RemoteReset(code) => Self::RemoteReset(code),
            other => Self::Native(other),
        }
    }
}

impl StreamError {
    /// Only a locally detected bad leaf or proof justifies isolating this source.
    pub const fn should_penalize_peer(&self) -> bool {
        matches!(self, Self::Xfer(error) if error.should_penalize_peer())
    }

    /// How the peer failed a request that ended with this error, or `None` if it was this end
    /// that could not or did not want to go on. After a deadline, [`fetch`] looks closer.
    const fn fault(&self) -> Option<Fault> {
        match self {
            Self::RemoteReset(_)
            | Self::Timeout
            | Self::Native(
                // With `Quarantine`, this end closed the session for a violation of the peer.
                NativeError::Connection(_)
                | NativeError::Read(_)
                | NativeError::Write(_)
                | NativeError::Quarantine,
            ) => Some(Fault::Refused),
            // An uploader that gives up resets the stream, so it never cuts a reply short.
            Self::Native(NativeError::TooLong)
            | Self::Xfer(XferError::TruncatedResponse | XferError::TrailingResponse) => {
                Some(Fault::BadBlock)
            }
            _ if self.should_penalize_peer() => Some(Fault::BadBlock),
            _ => None,
        }
    }

    fn reset_code(&self) -> AppErrorCode {
        match self {
            Self::Native(NativeError::Path(PathError::AuthorizationDenied { code, .. })) => *code,
            Self::UnsupportedKind => AppErrorCode::Unsupported,
            Self::Busy
            | Self::Worker(_)
            | Self::Timeout
            | Self::Xfer(
                XferError::StaleRange
                | XferError::OriginChanged
                | XferError::Published
                | XferError::FinalRootMismatch
                | XferError::RootContradicted
                | XferError::UnverifiedRange
                | XferError::Io { .. },
            ) => AppErrorCode::Unavailable,
            Self::Xfer(error) => error.app_error_code().unwrap_or(AppErrorCode::PolicyDenied),
            _ => AppErrorCode::PolicyDenied,
        }
    }
}

/// Put the peer's part in a failed request on the receipt. It has none in a connection that
/// this end closed.
fn blame(content: &Content<'_>, error: &StreamError) {
    if matches!(
        error,
        StreamError::Native(
            NativeError::Connection(_) | NativeError::Read(_) | NativeError::Write(_)
        )
    ) && content.session().end_reason().is_some_and(|end| {
        matches!(
            end.reason,
            SessionCloseReason::Released | SessionCloseReason::Denied(_)
        )
    }) {
        return;
    }
    if let Some(fault) = error.fault() {
        content.blame(fault);
    }
}

/// `binding` is what the host transfers. The ticket's own never changes in a session.
fn authorize(content: &Content<'_>, binding: ContentBinding) -> Result<SessionTicket, StreamError> {
    let ticket = content.session().ticket()?;
    if binding != content.binding() {
        return Err(XferError::BindingMismatch.into());
    }
    Ok(ticket)
}

/// What an [`Exchange`](crate::swarm::Exchange) serves: a complete file, or the verified part
/// of a download that is still running.
#[derive(Debug)]
pub enum Upload<'a> {
    Complete(Arc<FileSeed>),
    Partial(Arc<PartialSeed<'a>>),
}

impl From<Arc<FileSeed>> for Upload<'_> {
    fn from(seed: Arc<FileSeed>) -> Self {
        Self::Complete(seed)
    }
}

impl<'a> From<Arc<PartialSeed<'a>>> for Upload<'a> {
    fn from(seed: Arc<PartialSeed<'a>>) -> Self {
        Self::Partial(seed)
    }
}

impl Upload<'_> {
    /// A complete file has no mapping of its own, so it takes the ticket's `mapping_id`.
    fn binding(&self, mapping_id: [u8; 16]) -> ContentBinding {
        match self {
            Self::Complete(seed) => ContentBinding {
                content_id: seed.content_id(),
                mapping_id,
            },
            Self::Partial(seed) => seed.binding(),
        }
    }

    /// Only the task behind a partial file can end before the session does.
    fn check(&self, ticket: &SignedTicket) -> Result<(), XferError> {
        match self {
            Self::Complete(_) => Ok(()),
            Self::Partial(seed) => seed.check_upload(Some(ticket)),
        }
    }

    // Stop even when blocked in accept, read, the blocking pool, or QUIC flow
    // control. Check the borrowed guard again on wake before polling any I/O.
    async fn guarded<T>(
        &self,
        ticket: Option<&SignedTicket>,
        operation: impl Future<Output = Result<T, StreamError>>,
    ) -> Result<T, StreamError> {
        let Self::Partial(seed) = self else {
            return operation.await;
        };
        let mut operation = pin!(operation);
        tokio::select! {
            biased;
            error = seed.invalidated() => Err(error.into()),
            result = poll_fn(|cx| {
                seed.check_upload(ticket)?;
                operation.as_mut().poll(cx)
            }) => result,
        }
    }

    async fn encode(
        &self,
        authorization: SessionCheck,
        ticket: &SignedTicket,
        request: RangeRequest,
        share: UploadShare,
    ) -> Result<(Bytes, UploadShare), StreamError> {
        match self {
            Self::Complete(seed) => {
                let seed = Arc::clone(seed);
                let mut read = PendingRead(spawn_blocking(move || {
                    authorization.check()?;
                    Ok((seed.encode(&request)?, share))
                }));
                (&mut read.0).await?
            }
            Self::Partial(seed) => {
                let reader = seed.reader();
                // The borrowed guard cannot move to a 'static blocking job. Once
                // dequeued, ask the serving future for fresh permission. Dropping
                // that future also cancels a job waiting at this barrier.
                let (started, ready) = oneshot::channel();
                let mut read = PendingRead(spawn_blocking(move || {
                    let (grant, permission) = oneshot::channel();
                    started.send(grant).map_err(|_| XferError::Unavailable)?;
                    permission
                        .blocking_recv()
                        .map_err(|_| XferError::Unavailable)?;
                    authorization.check()?;
                    Ok((reader.encode(&request)?, share))
                }));
                if let Ok(grant) = ready.await {
                    seed.check_upload(Some(ticket))?;
                    grant.send(()).map_err(|()| XferError::Unavailable)?;
                }
                (&mut read.0).await?
            }
        }
    }
}

/// Serve the next stream. Waiting for it and the exchange on it each have a deadline, so a
/// request that arrives late in the wait still gets its full time.
pub(crate) async fn serve(
    content: &Content<'_>,
    seed: &Upload<'_>,
) -> Result<RangeRequest, StreamError> {
    if let Upload::Partial(partial) = seed
        && let Err(error) = partial.check_upload(None)
    {
        // Hosts call this in a loop, and an ended seed fails every call. Without a wait that
        // loop would never yield, and the peer's streams would get no answer.
        if let Ok(refused) = timeout(RANGE_TIMEOUT, decline(content)).await {
            refused?;
        }
        return Err(error.into());
    }
    let accept = seed.guarded(None, async { Ok(content.accept_bi().await?) });
    accept_then(RANGE_TIMEOUT, accept, |mut stream| async move {
        let binding = seed.binding(content.binding().mapping_id);
        let result = match authorize(content, binding) {
            Ok(ticket) => {
                seed.guarded(Some(&ticket), respond(content, &mut stream, seed, &ticket))
                    .await
            }
            Err(error) => Err(error),
        };
        if let Err(error) = &result {
            // The session may already be closed. Preserve the original local diagnosis
            // (especially a changed seed) even when the reset cannot be delivered.
            let _reset = stream.reset(error.reset_code());
        }
        result
    })
    .await
}

/// Refuse the next stream, whatever it asks for. Only the end of the session is an error.
pub(crate) async fn decline(content: &Content<'_>) -> Result<(), StreamError> {
    let mut stream = content.accept_bi().await?;
    let kind = timeout(REQUEST_TIMEOUT, stream.read_kind()).await;
    // Reading the type byte has already refused an unknown kind.
    if !matches!(kind, Ok(Ok(None))) {
        // The next call reports a session that has ended meanwhile.
        let _reset = stream.reset(AppErrorCode::Unavailable);
    }
    Ok(())
}

/// Bounds the wait and the exchange separately. One shared deadline would leave a
/// request that arrives late in the wait too little time to finish.
async fn accept_then<T, R, F>(
    limit: Duration,
    accept: impl Future<Output = Result<T, StreamError>>,
    exchange: impl FnOnce(T) -> F,
) -> Result<R, StreamError>
where
    F: Future<Output = Result<R, StreamError>>,
{
    let accepted = timeout(limit, accept)
        .await
        .map_err(|_| StreamError::Timeout)??;
    timeout(limit, exchange(accepted))
        .await
        .map_err(|_| StreamError::Timeout)?
}

// Dropping a Tokio JoinHandle alone detaches queued work. Abort before it starts;
// an already running read retains its share until it exits, even after cancellation.
struct PendingRead<T>(JoinHandle<T>);

impl<T> Drop for PendingRead<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn respond(
    content: &Content<'_>,
    stream: &mut NativeStream<'_>,
    seed: &Upload<'_>,
    ticket: &SignedTicket,
) -> Result<RangeRequest, StreamError> {
    let session = content.session();
    let content_id = content.binding().content_id;
    // Count accepted streams even while a peer withholds the type byte or the request's FIN.
    // Each content is a download task of its own, and refusing its first request would count
    // as a failure there.
    let mut share = UPLOADS
        .reserve(session.peers().remote, content_id, STREAM_BYTES)
        .ok_or(StreamError::Busy)?;
    let request = timeout(REQUEST_TIMEOUT, read_request(stream))
        .await
        .map_err(|_| StreamError::Timeout)??;
    if request.content_id != content_id {
        return Err(XferError::BindingMismatch.into());
    }
    let range = request.byte_range()?;
    if !share.resize(request.max_response_bytes()? as u64) {
        return Err(StreamError::Busy);
    }

    let (mut encoded, _share) = seed
        .encode(session.authorization_check(), ticket, request, share)
        .await?;
    let mut uncounted = range.end.saturating_sub(range.start);
    while !encoded.is_empty() {
        // Writes can complete without yielding. Check task policy before each one as well
        // as on every wake and before committing FIN.
        seed.check(ticket)?;
        let batch = encoded.split_to(encoded.len().min(WRITE_BATCH));
        // The proof is part of the reply, but only the requested payload counts.
        let payload = uncounted.min(batch.len() as u64);
        uncounted = uncounted.saturating_sub(payload);
        content.count_sent(payload);
        timeout(WRITE_TIMEOUT, stream.write_bytes(batch))
            .await
            .map_err(|_| StreamError::Timeout)??;
    }
    seed.check(ticket)?;
    stream.finish()?;
    Ok(request)
}

/// The type byte and the request up to its FIN.
async fn read_request(stream: &mut NativeStream<'_>) -> Result<RangeRequest, StreamError> {
    if stream.read_kind().await? != Some(StreamKind::Range) {
        return Err(StreamError::UnsupportedKind);
    }
    let request = stream.read_to_end(RANGE_REQUEST_WIRE_LEN).await?;
    Ok(RangeRequest::decode(&request)?)
}

/// A bounded, still unverified reply. Only [`Self::commit`] exposes progress.
/// Dropping the reply abandons the lease without writing any data.
#[must_use = "commit the response at the task's write barrier or drop it to cancel"]
pub struct PeerResponse<'x> {
    lease: RangeLease,
    authorization: SessionCheck,
    encoded: Vec<u8>,
    /// Counts the reply once it is committed.
    content: &'x Content<'x>,
    _share: DownloadShare,
}

impl fmt::Debug for PeerResponse<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerResponse")
            .field("encoded_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl PeerResponse<'_> {
    /// Run on the host's serialized, blocking write path. Recheck the receiving
    /// connection, then verify and sync through the task's original mapping lease.
    /// Only a committed range counts on the receipt.
    pub fn commit(self, task: &mut DownloadTask<'_>) -> Result<CommittedRange, StreamError> {
        let range = self.lease.request().byte_range()?;
        let committed = task
            .commit_session_peer(&self.lease, &self.authorization, &self.encoded)
            .inspect_err(|error| blame(self.content, error))?;
        self.content
            .count_verified(range.end.saturating_sub(range.start));
        Ok(committed)
    }
}

/// What a verified range still needs before it counts.
struct Unwritten<'x> {
    authorization: SessionCheck,
    content: &'x Content<'x>,
    _share: DownloadShare,
}

impl Unwritten<'_> {
    /// Like [`PeerResponse::commit`], names a peer that left before its reply was used.
    fn check(&self) -> Result<(), StreamError> {
        self.authorization
            .check()
            .map_err(StreamError::from)
            .inspect_err(|error| blame(self.content, error))
    }
}

/// A bounded, still unverified reply for a host that writes the file itself, from
/// [`Exchange::read`](crate::swarm::Exchange::read). Its bytes are out of reach until
/// [`Self::verify`] has checked them. Dropping it leaves nothing behind.
#[must_use = "verify the reply or drop it to cancel"]
pub struct PeerRange<'x> {
    request: RangeRequest,
    encoded: Vec<u8>,
    verified: Unwritten<'x>,
}

impl fmt::Debug for PeerRange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerRange")
            .field("request", &self.request)
            .field("encoded_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl<'x> PeerRange<'x> {
    /// Check the reply against the root of the session's content. This hashes the whole range
    /// on the calling thread. A forged reply is named on the receipt and reported to the sink.
    pub fn verify(self) -> Result<VerifiedRange<'x>, StreamError> {
        let content = self.verified.content;
        self.verified.check()?;
        let data = decode_and_verify_range(&self.encoded, &self.request)
            .map_err(StreamError::from)
            .inspect_err(|error| {
                blame(content, error);
                if error.should_penalize_peer() {
                    content.emit(ObservabilityEventKind::VerificationFailed {
                        peer_id: content.session().peers().remote,
                    });
                }
            })?;
        Ok(VerifiedRange {
            offset: self.request.byte_range()?.start,
            data,
            verified: self.verified,
        })
    }
}

/// Bytes that match the root, not yet in the host's file. Only [`Self::written`] counts them
/// on the receipt.
#[must_use = "write the bytes and call `written`, or drop them to cancel"]
pub struct VerifiedRange<'x> {
    offset: u64,
    data: Bytes,
    verified: Unwritten<'x>,
}

impl fmt::Debug for VerifiedRange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("VerifiedRange")
            .field("offset", &self.offset)
            .field("len", &self.data.len())
            .finish_non_exhaustive()
    }
}

impl VerifiedRange<'_> {
    /// Where the bytes belong in the file.
    pub const fn offset(&self) -> u64 {
        self.offset
    }

    pub const fn data(&self) -> &Bytes {
        &self.data
    }

    /// Call this once the bytes are in the file, and record the range as done only if it
    /// succeeds. It fails when the session was revoked or ended during the write. The range
    /// then has to come from another source.
    pub fn written(self) -> Result<(), StreamError> {
        self.verified.check()?;
        self.verified.content.count_verified(self.data.len() as u64);
        Ok(())
    }
}

/// Runs `exchange` until its deadline. After that, `present` tells whether the peer was still
/// there: `heard` counts its packets, and the keep-alive of an idle connection, after 25 of the
/// 30 seconds of [`RANGE_TIMEOUT`], falls into the last third. A stray packet can put it off past
/// the deadline. The peer then passes for one that is gone, the milder fault.
async fn with_deadline<T>(
    limit: Duration,
    heard: impl Fn() -> u64,
    present: &mut bool,
    mut exchange: Pin<&mut impl Future<Output = Result<T, StreamError>>>,
) -> Result<T, StreamError> {
    let last = limit / 3;
    if let Ok(result) = timeout(limit.saturating_sub(last), exchange.as_mut()).await {
        return result;
    }
    let before = heard();
    let result = timeout(last, exchange).await;
    *present = heard() != before;
    result.unwrap_or(Err(StreamError::Timeout))
}

/// Reads up to FIN. The buffer never outgrows `limit`, which is what the reply has reserved.
/// One that grows as needed may take twice as much.
async fn read_reply(stream: &mut NativeStream<'_>, limit: usize) -> Result<Vec<u8>, NativeError> {
    let mut reply = Vec::new();
    while let Some(chunk) = stream.read_chunk(limit).await? {
        if chunk.len() > limit.saturating_sub(reply.len()) {
            // The violation is the error, whether or not the stream can still be stopped.
            let _closed = stream.stop(AppErrorCode::PolicyDenied);
            return Err(NativeError::TooLong);
        }
        if reply.is_empty() {
            reply.try_reserve_exact(limit)?;
        }
        reply.extend_from_slice(&chunk);
    }
    Ok(reply)
}

/// Fetch one range under the lease's exact mapping. Opening the stream, writing and reading
/// share one deadline.
pub(crate) async fn fetch<'x>(
    content: &'x Content<'x>,
    mut lease: RangeLease,
    share: DownloadShare,
) -> Result<PeerResponse<'x>, StreamError> {
    if lease.is_cancelled() {
        return Err(XferError::StaleRange.into());
    }
    // The peer may have left before the first request.
    authorize(content, lease.binding()).inspect_err(|error| blame(content, error))?;
    let request = *lease.request();
    let encoded = tokio::select! {
        biased;
        () = lease.invalidated() => return Err(XferError::StaleRange.into()),
        encoded = exchange(content, request) => encoded?,
    };
    Ok(PeerResponse {
        lease,
        authorization: content.session().authorization_check(),
        encoded,
        content,
        _share: share,
    })
}

/// Fetch one range for a host that writes the file itself.
pub(crate) async fn read<'x>(
    content: &'x Content<'x>,
    request: RangeRequest,
    share: DownloadShare,
) -> Result<PeerRange<'x>, StreamError> {
    let binding = content.binding();
    let asked = ContentBinding {
        content_id: request.content_id,
        ..binding
    };
    authorize(content, asked).inspect_err(|error| blame(content, error))?;
    let encoded = exchange(content, request).await?;
    Ok(PeerRange {
        request,
        encoded,
        verified: Unwritten {
            authorization: content.session().authorization_check(),
            content,
            _share: share,
        },
    })
}

/// Ask for one range and read the whole reply. A failure of the peer goes on the receipt.
async fn exchange(content: &Content<'_>, request: RangeRequest) -> Result<Vec<u8>, StreamError> {
    let limit = request.max_response_bytes()?;
    let request = request.encode();
    let mut stream = None;
    let heard = || content.session().packets().received;
    let mut present = false;
    let result = {
        let exchange = pin!(async {
            let stream = stream.insert(content.open_bi(StreamKind::Range, &request).await?);
            stream.finish()?;
            Ok(read_reply(stream, limit).await?)
        });
        with_deadline(RANGE_TIMEOUT, heard, &mut present, exchange).await
    };
    result.inspect_err(|error| {
        blame(content, error);
        // One that has begun its reply is only slow, and one that is gone left like any other.
        let begun = stream.as_ref().is_some_and(|stream| stream.received() > 0);
        if matches!(error, StreamError::Timeout) && present && !begun {
            content.blame(Fault::Stalled);
        }
    })
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::pending;

    use tokio::time::{Instant, sleep};

    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn queue(
        budget: &Budget<u8, u8>,
        owner: u8,
        key: u8,
        bytes: u64,
    ) -> Vec<Reservation<'_, u8, u8>> {
        std::iter::from_fn(|| budget.reserve(owner, key, bytes)).collect()
    }

    fn held(shares: &[Reservation<'_, u8, u8>]) -> u64 {
        shares.iter().map(|share| share.bytes).sum()
    }

    #[test]
    fn queues_leave_room_for_other_keys_and_other_owners() {
        let budget = Budget::new(64 * MIB);
        let full = queue(&budget, 1, 1, MIB);
        assert_eq!(held(&full), 32 * MIB, "a queue may hold half");
        // However many tasks one owner has, it leaves a quarter to the others.
        let more: Vec<_> = (2..100)
            .filter_map(|key| budget.reserve(1, key, MIB))
            .collect();
        assert_eq!(held(&more), 16 * MIB);
        assert!(budget.reserve(1, 1, MIB).is_none());
        // Every other owner starts until nothing is left, and the limit holds.
        let others: Vec<_> = (2..100)
            .filter_map(|owner| budget.reserve(owner, 1, MIB))
            .collect();
        assert_eq!(held(&others), 16 * MIB);
        assert_eq!(budget.shares().used, 64 * MIB);
        drop((full, more, others));
        assert_eq!(budget.shares().used, 0);
        assert!(budget.shares().held.is_empty());
        assert_eq!(held(&queue(&budget, 1, 1, MIB)), 32 * MIB);
    }

    #[test]
    fn a_full_queue_gives_way_until_both_owners_hold_the_same() {
        let budget = Budget::new(60 * MIB);
        let mut first = queue(&budget, 1, 1, MIB);
        let mut second = Vec::new();
        assert_eq!(held(&first), 30 * MIB);
        // The first owner asks before the second each time one of its requests ends.
        for _ in 0..100 {
            drop(first.pop());
            first.extend(budget.reserve(1, 1, MIB));
            second.extend(budget.reserve(2, 1, MIB));
        }
        assert_eq!((held(&first), held(&second)), (20 * MIB, 20 * MIB));
        // A third one starts at once.
        assert!(budget.reserve(3, 1, MIB).is_some());
    }

    #[test]
    fn one_download_can_fill_a_long_fat_path() {
        // 1 Gbit/s at a round trip of 200 ms, in the largest requests and in small ones.
        for bytes in [MAX_REPLY_BYTES, MIB] {
            let budget = Budget::new(DEFAULT_BUDGET);
            let queued = held(&queue(&budget, 1, 1, bytes));
            assert!(queued >= 25_000_000, "{queued}");
        }
    }

    /// Mixed sizes, resizes and releases in a fixed but irregular order.
    #[test]
    fn reservations_never_exceed_the_budget() {
        let budget = Budget::new(40 * MIB);
        let mut open: VecDeque<Reservation<'_, u8, u8>> = VecDeque::new();
        let mut state = 7_u64;
        let mut most = 0;
        for _ in 0..10_000 {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1);
            let [owner, key, action, size, ..] = state.rotate_left(17).to_be_bytes();
            let bytes = (u64::from(size) + 1) * 16 * 1024;
            match action % 4 {
                0 => drop(open.pop_front()),
                1 => {
                    if let Some(share) = open.front_mut() {
                        share.resize(bytes);
                    }
                }
                _ => open.extend(budget.reserve(owner % 8, key % 4, bytes)),
            }
            let reserved: u64 = open.iter().map(|share| share.bytes).sum();
            assert_eq!(budget.shares().used, reserved);
            assert!(reserved <= 40 * MIB);
            most = most.max(reserved);
        }
        assert!(most > 30 * MIB, "the budget was never tight: {most}");
    }

    #[test]
    fn a_known_request_counts_with_its_real_size() {
        let budget = Budget::new(8 * MIB);
        let rest = budget.reserve(1, 1, 6 * MIB);
        let mut share = budget.reserve(2, 1, STREAM_BYTES);
        let resize = |share: &mut Option<Reservation<'_, u8, u8>>, bytes| {
            share.as_mut().is_some_and(|share| share.resize(bytes))
        };
        assert!(!resize(&mut share, 3 * MIB));
        assert_eq!(budget.shares().used, 6 * MIB + STREAM_BYTES);
        assert!(resize(&mut share, 2 * MIB));
        assert_eq!(budget.shares().used, 8 * MIB);
        // Below what is in use, nothing new starts, but a request may still shrink.
        budget.set_limit(0);
        assert!(budget.reserve(3, 1, 1).is_none());
        assert!(resize(&mut share, MIB));
        drop((rest, share));
        assert!(budget.reserve(3, 1, MAX_REPLY_BYTES).is_some());
    }

    #[test]
    fn the_smallest_budget_fits_the_largest_reply() -> Result<(), XferError> {
        let request = RangeRequest {
            content_id: ContentId {
                blake3_root_hash: [1; 32],
                total_bytes: 1 << 40,
            },
            start_group: 0,
            group_count: crate::MAX_RANGE_GROUPS,
            omit_proof: false,
        };
        assert_eq!(request.max_response_bytes()? as u64, MAX_REPLY_BYTES);
        Ok(())
    }

    #[test]
    fn local_failures_blame_nobody() {
        let io = XferError::Io {
            detail: "disk full".into(),
        };
        for (error, fault) in [
            (StreamError::Timeout, Some(Fault::Refused)),
            (
                StreamError::Native(NativeError::Quarantine),
                Some(Fault::Refused),
            ),
            (StreamError::Busy, None),
            (StreamError::Native(PathError::StaleConnection.into()), None),
            (XferError::StaleRange.into(), None),
            (XferError::ContentRevoked.into(), None),
            (io.into(), None),
        ] {
            assert_eq!(error.fault(), fault, "{error}");
        }
    }

    /// A laptop that goes to sleep during a request must not pass for one that ignores it.
    #[tokio::test]
    async fn a_deadline_tells_a_silent_peer_from_one_that_is_gone() {
        const LIMIT: Duration = Duration::from_millis(600);
        for (there_until, expected) in [(LIMIT, true), (LIMIT / 3, false)] {
            let started = Instant::now();
            // One packet every millisecond for as long as the peer is there.
            let heard = || {
                let there = started.elapsed().min(there_until);
                u64::try_from(there.as_millis()).unwrap_or(u64::MAX)
            };
            let mut present = false;
            let silence = pin!(pending::<Result<(), _>>());
            let result = with_deadline(LIMIT, heard, &mut present, silence).await;
            assert!(matches!(result, Err(StreamError::Timeout)), "{result:?}");
            assert!(started.elapsed() >= LIMIT);
            assert_eq!(present, expected, "there until {there_until:?}");
        }
    }

    #[tokio::test]
    async fn a_late_stream_still_gets_the_full_exchange_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        const LIMIT: Duration = Duration::from_secs(1);
        const STEP: Duration = Duration::from_millis(600);
        let late = || async {
            sleep(STEP).await;
            Ok(7_u8)
        };
        // Together the two steps exceed one deadline, but neither exceeds its own.
        let served = accept_then(LIMIT, late(), |value| async move {
            sleep(STEP).await;
            Ok(value)
        })
        .await?;
        assert_eq!(served, 7);

        let started = Instant::now();
        let stalled = accept_then(LIMIT, late(), |_| pending::<Result<(), _>>()).await;
        assert!(matches!(stalled, Err(StreamError::Timeout)), "{stalled:?}");
        assert!(started.elapsed() >= STEP.saturating_add(LIMIT));

        let idle = pending::<Result<u8, _>>();
        let unused = accept_then(LIMIT, idle, |value| async move { Ok(value) }).await;
        assert!(matches!(unused, Err(StreamError::Timeout)), "{unused:?}");
        Ok(())
    }
}
