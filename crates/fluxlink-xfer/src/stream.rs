//! P2SP (ticket scope 1) on authenticated native QUIC. Each stream carries exactly
//! one request and one Bao response, delimited by FIN in their respective directions.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use fluxlink_path::PathError;
use fluxlink_path::native::{NativeError, NativeSession, NativeStream, SessionCheck};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::ContentBinding;
use tokio::sync::{Semaphore, SemaphorePermit};
use tokio::task::{JoinError, JoinHandle, spawn_blocking};
use tokio::time::timeout;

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
            Self::Xfer(error) => error.app_error_code().unwrap_or(AppErrorCode::PolicyDenied),
            _ => AppErrorCode::PolicyDenied,
        }
    }
}

fn authorize(session: &NativeSession, binding: ContentBinding) -> Result<(), StreamError> {
    let payload = &session.ticket()?.payload;
    if payload.app_scope != P2SP_SCOPE {
        return Err(XferError::PolicyDenied.into());
    }
    if payload.binding != Some(binding) {
        return Err(XferError::BindingMismatch.into());
    }
    Ok(())
}

/// Serve one P2SP (scope 1) request for the host-selected mapping. The 30-second
/// deadline includes stream acceptance. Drop the future to cancel the exchange.
/// A successful return means the response was submitted to QUIC, not acknowledged.
pub async fn serve_range(
    session: &NativeSession,
    seed: Arc<FileSeed>,
    binding: ContentBinding,
) -> Result<RangeRequest, StreamError> {
    timeout(RANGE_TIMEOUT, async {
        let mut stream = session.accept_bi().await?;
        let result = respond(session, &mut stream, seed, binding).await;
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
    seed: Arc<FileSeed>,
    binding: ContentBinding,
) -> Result<RangeRequest, StreamError> {
    authorize(session, binding)?;
    if seed.content_id() != binding.content_id {
        return Err(XferError::BindingMismatch.into());
    }
    // Count accepted streams even while a peer withholds the request's FIN.
    let slot = UPLOADS.try_acquire().map_err(|_| StreamError::Busy)?;
    let request = RangeRequest::decode(&stream.read_to_end(RANGE_REQUEST_WIRE_LEN).await?)?;
    if request.content_id != binding.content_id {
        return Err(XferError::BindingMismatch.into());
    }

    let authorization = session.authorization_check();
    let mut read = PendingRead(spawn_blocking(move || {
        // The blocking pool may not have started this job immediately. Recheck the
        // immutable session's live policy and expiry before touching the file.
        authorization.check()?;
        Ok::<_, StreamError>((seed.encode(&request)?, slot))
    }));
    let (encoded, _slot) = (&mut read.0).await??;
    stream.write_bytes(encoded).await?;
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
    mut lease: RangeLease,
) -> Result<PeerResponse, StreamError> {
    if lease.is_cancelled() {
        return Err(XferError::StaleRange.into());
    }
    authorize(session, lease.binding())?;
    let limit = lease.request().max_response_bytes()?;
    let slot = DOWNLOADS.try_acquire().map_err(|_| StreamError::Busy)?;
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
