//! P2SP (ticket scope 1) on authenticated native QUIC. Each stream carries exactly
//! one request and one Bao response, delimited by FIN in their respective directions.

use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::PathError;
use fluxlink_path::native::{NativeError, NativeSession, NativeStream, SessionCheck};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{ContentBinding, SignedTicket};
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
static UPLOADS: Semaphore = Semaphore::const_new(16);
static DOWNLOADS: Semaphore = Semaphore::const_new(32);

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
) -> Result<&SignedTicket, StreamError> {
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

/// Serve one P2SP (scope 1) request for the host-selected mapping. The 30-second
/// deadline includes stream acceptance. Drop the future to cancel the exchange.
/// A successful return means the response was submitted to QUIC, not acknowledged.
pub async fn serve_range(
    session: &NativeSession,
    seed: Arc<FileSeed>,
    binding: ContentBinding,
) -> Result<RangeRequest, StreamError> {
    serve(session, Upload::Complete(seed), binding).await
}

/// Serve one request from this exact live task. The same deadline, stream budget,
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
        slot: SemaphorePermit<'static>,
    ) -> Result<(Bytes, SemaphorePermit<'static>), StreamError> {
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
    timeout(RANGE_TIMEOUT, async {
        let mut stream = seed
            .guarded(None, async { Ok(session.accept_bi().await?) })
            .await?;
        let result = match authorize(session, binding) {
            Ok(ticket) => {
                seed.guarded(
                    Some(ticket),
                    respond(session, &mut stream, &seed, binding, ticket),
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
    let slot = UPLOADS.try_acquire().map_err(|_| StreamError::Busy)?;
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

pub(crate) fn download_slot() -> Option<SemaphorePermit<'static>> {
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
    let slot = reserved.or_else(download_slot).ok_or(StreamError::Busy)?;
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
