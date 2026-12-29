use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use fluxlink_path::ConnectionPath;
use fluxlink_path::native::{Content, NativeSession, Totals};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEventKind, TransferReceipt};
use fluxlink_proto::ticket::{ContentBinding, PeerId};

use crate::availability::{self, AvailabilityError};
use crate::stream::{
    self, DownloadShare, Downloader, PeerRange, PeerResponse, StreamError, Upload,
};
use crate::{PartialSeed, RangeLease, RangeRequest, XferError};

/// The only way to transfer content on an authenticated P2SP session. There is one per match,
/// which is a ticket with all of its renewals. Share this between the local uploader and
/// scheduler.
///
/// A host always keeps either [`Self::serve`] or [`Self::decline`] running, in a loop that
/// ends once [`NativeSession::ticket`] fails. Otherwise the peer's streams get no answer.
/// After the session has ended, every call here fails at once.
///
/// The receipt goes to the session's event sink, exactly once: on [`Self::finish`], or when
/// this is dropped before, see [`Content`].
#[derive(Debug)]
pub struct Exchange<'s> {
    pub(super) content: Content<'s>,
    pub(super) direct: bool,
    remote: PeerId,
    /// Whose memory a [`Self::fetch`] without a scheduler uses.
    downloader: Downloader,
    changed: AtomicBool,
    /// The peer does not implement range streams.
    unsupported: AtomicBool,
}

impl<'s> Exchange<'s> {
    /// Claims the content of the session's match, which works once per match.
    pub fn new(session: &'s NativeSession) -> Result<Self, StreamError> {
        // The claim comes last. A failure after it would use up the match.
        let direct = session.route()? == ConnectionPath::Direct;
        Ok(Self {
            content: session.content()?,
            direct,
            remote: session.peers().remote,
            downloader: Downloader::new(),
            changed: AtomicBool::new(false),
            unsupported: AtomicBool::new(false),
        })
    }

    pub const fn remote(&self) -> PeerId {
        self.remote
    }

    /// The only content that this session may transfer, under the mapping of its ticket.
    pub const fn binding(&self) -> ContentBinding {
        self.content.binding()
    }

    /// Serve one range request from a complete file or from a download that is still running.
    /// Select a complete file by the whole [`Self::binding`], not only by its content ID.
    ///
    /// Waiting for a stream and the exchange on it each have a 30-second deadline. The peer has
    /// to complete its request within 5 seconds and to take every 64 KiB of the reply within 10.
    /// Drop the future to cancel the exchange. Run as many of these calls at once as streams
    /// should be answered at once: memory is bounded by [`stream::set_upload_budget`], which
    /// keeps room for other peers, and a request beyond it fails with [`StreamError::Busy`].
    /// A successful return means the response was
    /// submitted to QUIC, not acknowledged. Its payload counts as sent from the first write on,
    /// never proof or framing bytes. An error ends this request, but the session only if its
    /// ticket no longer holds.
    ///
    /// Once the download behind a partial file has ended, each call refuses one stream like
    /// [`Self::decline`], or waits for one until the deadline, and then returns the error of
    /// the download.
    ///
    /// A file that no longer matches its proof is reported to the sink once.
    pub async fn serve<'a>(
        &self,
        seed: impl Into<Upload<'a>>,
    ) -> Result<RangeRequest, StreamError> {
        stream::serve(&self.content, &seed.into())
            .await
            .inspect_err(|error| {
                if matches!(error, StreamError::Xfer(XferError::LocalDataChanged))
                    && !self.changed.swap(true, Ordering::Relaxed)
                {
                    self.content.emit(ObservabilityEventKind::LocalDataChanged {
                        content_id: self.binding().content_id,
                    });
                }
            })
    }

    /// Refuse the next stream while this host has nothing to serve: a range request with
    /// [`AppErrorCode::Unavailable`], an unknown kind with [`AppErrorCode::Unsupported`]. This
    /// fails only once the session has ended, so call it in a loop until then.
    pub async fn decline(&self) -> Result<(), StreamError> {
        stream::decline(&self.content).await
    }

    /// Fetch one range without a scheduler. Opening the stream, writing and reading share a
    /// 30-second deadline. Dropping this future cancels the request and releases the lease.
    /// The payload counts as received once [`PeerResponse::commit`] has verified it.
    ///
    /// Do not repeat it after [`AppErrorCode::Unsupported`]: the peer's answer holds for the
    /// whole session, and every further call fails at once.
    ///
    /// Await one request before the next. The deadline of a second one also runs while the peer
    /// still answers the first, and the receipt then says that the peer ignored it. Only
    /// [`Swarm`](crate::swarm::Swarm) keeps several requests open at one peer.
    ///
    /// Fails with [`StreamError::Busy`] while [`stream::set_download_budget`] has no room.
    pub async fn fetch(&self, lease: RangeLease) -> Result<PeerResponse<'_>, StreamError> {
        let share = DownloadShare::reserve(self.downloader, self.remote, lease.request())?
            .ok_or(StreamError::Busy)?;
        self.fetch_reserved(lease, share).await
    }

    pub(super) async fn fetch_reserved(
        &self,
        lease: RangeLease,
        share: DownloadShare,
    ) -> Result<PeerResponse<'_>, StreamError> {
        self.check_supported()?;
        stream::fetch(&self.content, lease, share)
            .await
            .inspect_err(|error| self.note_unsupported(error))
    }

    /// Fetch one range for a host that schedules and writes its file itself, without a
    /// [`DownloadTask`](crate::DownloadTask). `request` names the content of
    /// [`Self::binding`]. The limits of [`Self::fetch`] apply.
    ///
    /// The host then has the duties of the task and the swarm: it accepts only one result per
    /// range, stops asking a peer once [`StreamError::should_penalize_peer`] holds, stops using
    /// the bytes of a mapping that is revoked, and verifies the whole file before it publishes it.
    pub async fn read(&self, request: RangeRequest) -> Result<PeerRange<'_>, StreamError> {
        let share = DownloadShare::reserve(self.downloader, self.remote, &request)?
            .ok_or(StreamError::Busy)?;
        self.check_supported()?;
        stream::read(&self.content, request, share)
            .await
            .inspect_err(|error| self.note_unsupported(error))
    }

    /// The peer's answer holds for the whole session. Do not open another stream for it.
    fn check_supported(&self) -> Result<(), StreamError> {
        if self.unsupported.load(Ordering::Relaxed) {
            return Err(StreamError::RemoteReset(AppErrorCode::Unsupported));
        }
        Ok(())
    }

    fn note_unsupported(&self, error: &StreamError) {
        if matches!(error, StreamError::RemoteReset(AppErrorCode::Unsupported)) {
            self.unsupported.store(true, Ordering::Relaxed);
        }
    }

    /// The round trip of the active path, or zero without one.
    pub(super) fn round_trip(&self) -> Duration {
        let stats = self.content.session().link_stats();
        stats.map_or(Duration::ZERO, |stats| stats.rtt)
    }

    /// Whether the peer may be asked for ranges of `binding`.
    pub(super) fn can_fetch(&self, binding: ContentBinding) -> bool {
        self.binding() == binding
            && !self.unsupported.load(Ordering::Relaxed)
            && self.content.session().ticket().is_ok()
    }

    /// Queue one best-effort window of what `seed` can serve, not an acknowledgment. See
    /// [`availability`] for the sequence numbers and when to send.
    pub fn announce(&self, seed: &PartialSeed<'_>, sequence: u64) -> Result<(), AvailabilityError> {
        availability::announce(&self.content, seed, sequence)
    }

    pub(super) fn bad_proof(&self) {
        self.content
            .emit(ObservabilityEventKind::VerificationFailed {
                peer_id: self.remote,
            });
    }

    /// What this has transferred so far. Store it from time to time. After a crash, the host
    /// states these counts with [`TransferReceipt::recovered`].
    pub fn totals(&self) -> Totals {
        self.content.totals()
    }

    /// Finish after upload and download work ends, even if the connection is now
    /// closed. Only pass locally confirmed errors, not a remote stream reset. Never pass
    /// [`AppErrorCode::Unavailable`] for a failure of this end: on a receipt it accuses the
    /// peer of having refused every request.
    pub fn finish(self, code: Option<AppErrorCode>) -> TransferReceipt {
        self.content.finish(code)
    }
}
