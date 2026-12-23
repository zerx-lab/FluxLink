//! P2SP (ticket scope 1) on authenticated native QUIC. Each stream carries exactly
//! one request and one Bao response, delimited by FIN in their respective directions.

use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::PathError;
use fluxlink_path::native::{
    NativeError, NativeSession, NativeStream, SessionCheck, SessionTicket,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::{ContentBinding, PeerId, SignedTicket};
use tokio::sync::{Semaphore, SemaphorePermit, oneshot};
use tokio::task::{JoinError, JoinHandle, spawn_blocking};
use tokio::time::timeout;

use crate::task::PartialSeed;
use crate::{
    CommittedRange, DownloadTask, FileSeed, RANGE_REQUEST_WIRE_LEN, RangeLease, RangeRequest,
    XferError,
};

const P2SP_SCOPE: u16 = 1;
const RANGE_TIMEOUT: Duration = Duration::from_secs(30);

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

    fn reset_code(&self) -> AppErrorCode {
        match self {
            Self::Native(NativeError::Path(PathError::AuthorizationDenied { code, .. })) => *code,
            Self::Busy
            | Self::Worker(_)
            | Self::Timeout
            | Self::Xfer(
                XferError::StaleRange
                | XferError::OriginChanged
                | XferError::Published
                | XferError::FinalRootMismatch
                | XferError::UnverifiedRange
                | XferError::Io { .. },
            ) => AppErrorCode::Unavailable,
            Self::Xfer(error) => error.app_error_code().unwrap_or(AppErrorCode::PolicyDenied),
            _ => AppErrorCode::PolicyDenied,
        }
    }
}

fn authorize(
    session: &NativeSession,
    binding: ContentBinding,
) -> Result<SessionTicket, StreamError> {
    let ticket = session.ticket()?;
    let payload = &ticket.payload;
    if payload.app_scope != P2SP_SCOPE {
        return Err(XferError::PolicyDenied.into());
    }
    if payload.binding != Some(binding) {
        return Err(XferError::BindingMismatch.into());
    }
    Ok(ticket)
}

/// Serve one P2SP (scope 1) request for the host-selected mapping. Waiting for a stream
/// and the exchange on it each have a 30-second deadline, so a request that arrives late
/// in the wait still gets its full time. Drop the future to cancel the exchange.
/// A successful return means the response was submitted to QUIC, not acknowledged.
pub async fn serve_range(
    session: &NativeSession,
    seed: Arc<FileSeed>,
    binding: ContentBinding,
) -> Result<RangeRequest, StreamError> {
    serve(session, Upload::Complete(seed), binding).await
}

/// Serve one request from this exact live task. The same deadlines, stream budget,
/// session authorization and proof format apply as for [`serve_range`].
pub async fn serve_partial_range(
    session: &NativeSession,
    seed: Arc<PartialSeed<'_>>,
) -> Result<RangeRequest, StreamError> {
    let binding = seed.binding();
    serve(session, Upload::Partial(seed), binding).await
}

enum Upload<'a> {
    Complete(Arc<FileSeed>),
    Partial(Arc<PartialSeed<'a>>),
}

impl Upload<'_> {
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

async fn serve(
    session: &NativeSession,
    seed: Upload<'_>,
    binding: ContentBinding,
) -> Result<RangeRequest, StreamError> {
    let seed = &seed;
    let accept = seed.guarded(None, async { Ok(session.accept_bi().await?) });
    accept_then(RANGE_TIMEOUT, accept, |mut stream| async move {
        let result = match authorize(session, binding) {
            Ok(ticket) => {
                seed.guarded(
                    Some(&ticket),
                    respond(session, &mut stream, seed, binding, &ticket),
                )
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
    session: &NativeSession,
    stream: &mut NativeStream<'_>,
    seed: &Upload<'_>,
    binding: ContentBinding,
    ticket: &SignedTicket,
) -> Result<RangeRequest, StreamError> {
    if let Upload::Complete(file) = seed
        && file.content_id() != binding.content_id
    {
        return Err(XferError::BindingMismatch.into());
    }
    // Count accepted streams even while a peer withholds the request's FIN.
    let slot = upload_slot(session.peers().remote, binding.content_id).ok_or(StreamError::Busy)?;
    let request = RangeRequest::decode(&stream.read_to_end(RANGE_REQUEST_WIRE_LEN).await?)?;
    if request.content_id != binding.content_id {
        return Err(XferError::BindingMismatch.into());
    }

    let (mut encoded, _slot) = seed
        .encode(session.authorization_check(), ticket, request, slot)
        .await?;
    if let Upload::Partial(partial) = seed {
        // A write can complete multiple batches without yielding. Check task policy
        // between them as well as on every wake and before committing FIN.
        const BATCH: usize = 64 * 1024;
        while encoded.len() > BATCH {
            partial.check_upload(Some(ticket))?;
            stream.write_bytes(encoded.split_to(BATCH)).await?;
        }
        partial.check_upload(Some(ticket))?;
    }
    stream.write_bytes(encoded).await?;
    if let Upload::Partial(partial) = seed {
        partial.check_upload(Some(ticket))?;
    }
    stream.finish()?;
    Ok(request)
}

/// A bounded, still unverified reply. Only [`Self::commit`] exposes progress.
/// Dropping the reply abandons the lease without writing any data.
#[must_use = "commit the response at the task's write barrier or drop it to cancel"]
pub struct PeerResponse {
    lease: RangeLease,
    authorization: SessionCheck,
    encoded: Vec<u8>,
    _slot: SemaphorePermit<'static>,
}

impl fmt::Debug for PeerResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerResponse")
            .field("encoded_len", &self.encoded.len())
            .finish_non_exhaustive()
    }
}

impl PeerResponse {
    /// Run on the host's serialized, blocking write path. Recheck the receiving
    /// connection, then verify and sync through the task's original mapping lease.
    pub fn commit(self, task: &mut DownloadTask<'_>) -> Result<CommittedRange, StreamError> {
        task.commit_session_peer(&self.lease, &self.authorization, &self.encoded)
    }
}

/// Fetch one P2SP (scope 1) range under the lease's exact mapping. Opening the
/// stream, writing and reading share a 30-second deadline. Dropping this future
/// cancels the request and releases the lease. Do not count bytes before commit.
pub async fn fetch_range(
    session: &NativeSession,
    lease: RangeLease,
) -> Result<PeerResponse, StreamError> {
    fetch_reserved(session, lease, None).await
}

/// `queued` tells whether the peer already holds another request of the same task.
pub(crate) fn download_slot(queued: bool) -> Option<SemaphorePermit<'static>> {
    if queued && DOWNLOADS.available_permits() <= FIRST_REQUEST_SLOTS {
        return None;
    }
    DOWNLOADS.try_acquire().ok()
}

pub(crate) async fn fetch_reserved(
    session: &NativeSession,
    mut lease: RangeLease,
    reserved: Option<SemaphorePermit<'static>>,
) -> Result<PeerResponse, StreamError> {
    if lease.is_cancelled() {
        return Err(XferError::StaleRange.into());
    }
    authorize(session, lease.binding())?;
    let limit = lease.request().max_response_bytes()?;
    let slot = reserved
        .or_else(|| download_slot(false))
        .ok_or(StreamError::Busy)?;
    let request = lease.request().encode();
    let exchange = async {
        let mut stream = session.open_bi().await?;
        stream.write_all(&request).await?;
        stream.finish()?;
        stream.read_to_end(limit).await
    };
    let encoded = tokio::select! {
        biased;
        () = lease.invalidated() => return Err(XferError::StaleRange.into()),
        result = timeout(RANGE_TIMEOUT, exchange) => result.map_err(|_| StreamError::Timeout)??,
    };
    Ok(PeerResponse {
        lease,
        authorization: session.authorization_check(),
        encoded,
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
