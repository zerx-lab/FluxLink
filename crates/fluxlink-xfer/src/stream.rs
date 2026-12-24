//! Range streams of a P2SP session. The opener sends the type byte [`StreamKind::Range`] and
//! exactly one request. The answer is one Bao response without a type byte. FIN ends each
//! direction. Hosts use them through [`Exchange`](crate::swarm::Exchange).

use std::fmt;
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::PathError;
use fluxlink_path::native::{
    Content, Fault, NativeError, NativeStream, SessionCheck, SessionTicket,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::{ContentBinding, PeerId, SignedTicket};
use tokio::sync::{Semaphore, SemaphorePermit, oneshot};
use tokio::task::{JoinError, JoinHandle, spawn_blocking};
use tokio::time::timeout;

use crate::task::PartialSeed;
use crate::{
    CommittedRange, DownloadTask, FileSeed, RANGE_REQUEST_WIRE_LEN, RangeLease, RangeRequest,
    XferError,
};

const RANGE_TIMEOUT: Duration = Duration::from_secs(30);
// A peer occupies an upload slot while it withholds its request or does not take the reply.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// As much of a reply as the peer has to take within [`WRITE_TIMEOUT`].
const WRITE_BATCH: usize = 64 * 1024;

// Bound buffers across sessions, including slow sends, detached blocking reads and
// downloaded responses waiting for the host's write barrier. Never queue for a slot.
const UPLOAD_SLOTS: usize = 16;
// One entry per upload in progress. Few enough that a scan beats any index.
static UPLOADS: Mutex<Vec<(PeerId, ContentId)>> = Mutex::new(Vec::new());
static DOWNLOADS: Semaphore = Semaphore::const_new(32);
// A request queued behind another of its peer never takes one of the last free slots.
// They stay for first requests, so queues shrink while any source waits to start. Six
// peers still get a full queue of four each, and sixteen share eight queued requests.
// The same share of the upload slots stays for peers that are not being served yet.
const FIRST_REQUEST_SLOTS: usize = 8;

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

/// Put the peer's part in a failed request on the receipt.
fn blame(content: &Content<'_>, error: &StreamError) {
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
        slot: UploadSlot,
    ) -> Result<(Bytes, UploadSlot), StreamError> {
        match self {
            Self::Complete(seed) => {
                let seed = Arc::clone(seed);
                let mut read = PendingRead(spawn_blocking(move || {
                    authorization.check()?;
                    Ok((seed.encode(&request)?, slot))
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
                    Ok((reader.encode(&request)?, slot))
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
// an already running read retains its slot until it exits, even after cancellation.
struct PendingRead<T>(JoinHandle<T>);

impl<T> Drop for PendingRead<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// An upload in progress of this content to this peer, across all its sessions.
struct UploadSlot((PeerId, ContentId));

/// A peer can hold a slot for the whole deadline by withholding its request, so it may not
/// take the last free ones. Each content is a download task of its own, and refusing its
/// first request would count as a failure there. It may use half of those slots.
fn upload_slot(peer: PeerId, content: ContentId) -> Option<UploadSlot> {
    let mut active = UPLOADS.lock().unwrap_or_else(PoisonError::into_inner);
    let free = UPLOAD_SLOTS.saturating_sub(active.len());
    let key = (peer, content);
    if free == 0
        || (free <= FIRST_REQUEST_SLOTS && active.contains(&key))
        || (free <= FIRST_REQUEST_SLOTS / 2 && active.iter().any(|&(holder, _)| holder == peer))
    {
        return None;
    }
    active.push(key);
    Some(UploadSlot(key))
}

impl Drop for UploadSlot {
    fn drop(&mut self) {
        let mut active = UPLOADS.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(index) = active.iter().position(|key| *key == self.0) {
            active.swap_remove(index);
        }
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
    let slot = upload_slot(session.peers().remote, content_id).ok_or(StreamError::Busy)?;
    let request = timeout(REQUEST_TIMEOUT, read_request(stream))
        .await
        .map_err(|_| StreamError::Timeout)??;
    if request.content_id != content_id {
        return Err(XferError::BindingMismatch.into());
    }
    let range = request.byte_range()?;

    let (mut encoded, _slot) = seed
        .encode(session.authorization_check(), ticket, request, slot)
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
    match stream.read_kind().await? {
        Some(StreamKind::Range) => {}
        None => return Err(StreamError::UnsupportedKind),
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
    _slot: SemaphorePermit<'static>,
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

/// `queued` tells whether the peer already holds another request of the same task.
pub(crate) fn download_slot(queued: bool) -> Option<SemaphorePermit<'static>> {
    if queued && DOWNLOADS.available_permits() <= FIRST_REQUEST_SLOTS {
        return None;
    }
    DOWNLOADS.try_acquire().ok()
}

/// Fetch one range under the lease's exact mapping. Opening the stream, writing and reading
/// share one deadline.
pub(crate) async fn fetch<'x>(
    content: &'x Content<'x>,
    mut lease: RangeLease,
    reserved: Option<SemaphorePermit<'static>>,
) -> Result<PeerResponse<'x>, StreamError> {
    if lease.is_cancelled() {
        return Err(XferError::StaleRange.into());
    }
    // The peer may have left before the first request.
    authorize(content, lease.binding()).inspect_err(|error| blame(content, error))?;
    let limit = lease.request().max_response_bytes()?;
    let slot = reserved
        .or_else(|| download_slot(false))
        .ok_or(StreamError::Busy)?;
    let request = lease.request().encode();
    let mut stream = None;
    let heard = || content.session().packets().received;
    let mut present = false;
    let result = {
        let exchange = pin!(async {
            let stream = stream.insert(content.open_bi(StreamKind::Range, &request).await?);
            stream.finish()?;
            Ok(stream.read_to_end(limit).await?)
        });
        tokio::select! {
            biased;
            () = lease.invalidated() => return Err(XferError::StaleRange.into()),
            result = with_deadline(RANGE_TIMEOUT, heard, &mut present, exchange) => result,
        }
    };
    let encoded = result.inspect_err(|error| {
        blame(content, error);
        // One that has begun its reply is only slow, and one that is gone left like any other.
        let begun = stream.as_ref().is_some_and(|stream| stream.received() > 0);
        if matches!(error, StreamError::Timeout) && present && !begun {
            content.blame(Fault::Stalled);
        }
    })?;
    Ok(PeerResponse {
        lease,
        authorization: content.session().authorization_check(),
        encoded,
        content,
        _slot: slot,
    })
}

#[cfg(test)]
mod tests {
    use std::future::pending;

    use tokio::time::{Instant, sleep};

    use super::*;

    /// The only test in this binary that takes upload slots, which are process-wide.
    #[test]
    fn upload_slots_serve_each_task_first_and_keep_room_for_other_peers() {
        let content = |id| ContentId {
            blake3_root_hash: [id; 32],
            total_bytes: 1,
        };
        let take = |peer, id| upload_slot(PeerId([peer; 32]), content(id));
        let take_all = |peer, id| std::iter::from_fn(|| take(peer, id)).collect::<Vec<_>>();

        // Two tasks of one peer with full queues. A third one still starts.
        let queues: Vec<_> = [1, 2]
            .into_iter()
            .flat_map(|id| (0..4).map(move |_| (1, id)))
            .filter_map(|(peer, id)| take(peer, id))
            .collect();
        assert_eq!(queues.len(), 8);
        assert!(take(1, 1).is_none(), "a queue may not grow any further");
        let more: Vec<_> = (3..20).filter_map(|id| take(1, id)).collect();
        assert_eq!(
            more.len(),
            4,
            "one peer leaves four slots, however many tasks"
        );

        let others: Vec<_> = (2..20).filter_map(|peer| take(peer, 1)).collect();
        assert_eq!(others.len(), 4);
        drop((queues, more, others));
        assert_eq!(take_all(1, 1).len(), 8, "every slot came back");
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
