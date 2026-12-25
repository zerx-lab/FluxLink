//! Assisted fetching. A helper reads blocks of a file from their origin and passes them on, so
//! that the requester gets more than its own connection to the origin gives.
//!
//! One FETCH stream carries many consecutive blocks as raw bytes. The requester hashes them as
//! they arrive. Whether a [`ChainValue`](fluxlink_proto::blocks::ChainValue) is the right one,
//! only the host can tell: this layer proves nothing about the content.
//!
//! No number limits the streams of a helper. Its replies share one [memory
//! budget](set_memory_budget) in the whole process.

mod budget;
mod crowd;
mod reply;
mod sent;
mod splitter;

use std::future::pending;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::ConnectionPath;
use fluxlink_path::native::{
    Assist, Fault, MIN_SEND_WINDOW, NativeError, NativeSession, NativeStream, Totals,
};
use fluxlink_proto::assist::{
    AssistClaims, FetchRequest, REFUSAL_LEN, Refusal, RefusalCode, ResourceHash, STATUS_BLOCKS,
};
use fluxlink_proto::control::{SessionCloseReason, TransferReceipt};
use fluxlink_proto::ticket::PeerId;
use fluxlink_proto::{AppErrorCode, ProtoError};
use tokio::time::{Instant, sleep, timeout};

use budget::{Memory, SessionMemory};
use crowd::Crowd;
use sent::Sent;
use splitter::Splitter;

pub use budget::Reservation;
pub use reply::{AssistOrigin, OriginBody, OriginFailed, OriginRefusal};
pub use splitter::Received;

/// How long a helper that is present may send nothing.
const STALL_TIMEOUT: Duration = Duration::from_secs(10);
/// Time for a sign of life from a helper that has stalled.
const PRESENCE_TIMEOUT: Duration = Duration::from_secs(2);
const PRESENCE_POLL: Duration = Duration::from_millis(20);
/// Most bytes in one [`Received`]. The transport usually delivers less at once.
const READ_MAX: usize = 256 * 1024;

/// Memory for the replies of all sessions until [`set_memory_budget`] changes it: 256 MiB. This
/// protects memory. It is ten times what a path of 1 Gbit/s and 200 ms has in flight.
pub const DEFAULT_MEMORY_BUDGET: u64 = 256 * 1024 * 1024;

static MEMORY: Memory = Memory::new(DEFAULT_MEMORY_BUDGET);

/// Set the memory for the replies of all sessions of this process. Requests beyond it are
/// refused with [`RefusalCode::Busy`]. Replies in progress go on after a reduction.
///
/// One half is for replies, and [`reserve`] gives out the other one. Each session with replies
/// takes 1.5 MiB until the requester has everything: 1 MiB for its send buffer, and 256 KiB for
/// each of two replies at the same time. Each further one takes 256 KiB until its end is written.
/// What a send buffer has above that on a fast or long path is charged to the
/// [`WindowBudget`](fluxlink_path::native::WindowBudget) of the endpoint. Less than about 8 MiB
/// counts as that much.
pub fn set_memory_budget(bytes: u64) {
    MEMORY.set_limit(bytes);
}

/// Take memory for data that an [`AssistOrigin`] reads ahead for `peer`, from the half of the
/// budget that is there for it. `resource` is that of the claims. `None` when this half is used
/// up, or `peer` already has its share. The host then passes on each piece as it arrives and
/// reads no further ahead, but it does not refuse the request.
pub fn reserve(peer: PeerId, resource: ResourceHash, bytes: u64) -> Option<Reservation<'static>> {
    MEMORY.read_ahead(peer, resource, bytes)
}

/// A failed request, or the end of the session.
#[derive(Debug, thiserror::Error)]
pub enum AssistError {
    /// The helper answered, but with no blocks.
    #[error("helper refused the request with code {}", .0.raw)]
    Refused(Refusal),
    /// The helper gave up, possibly inside a block. Complete blocks stay valid.
    #[error("peer reset the stream: {0}")]
    RemoteReset(AppErrorCode),
    #[error("malformed reply: {0}")]
    Malformed(&'static str),
    /// The helper is there, but has sent nothing for ten seconds.
    #[error("helper is present but sends nothing")]
    Stalled,
    /// Neither data nor any other packet comes from the helper.
    #[error("helper no longer answers")]
    Silent,
    /// Too many requests are open in this session. Nothing was sent.
    #[error("no free stream for the request")]
    NoStream,
    #[error("only the responder of an ASSIST ticket serves")]
    NotHelper,
    #[error(transparent)]
    Proto(#[from] ProtoError),
    #[error(transparent)]
    Native(NativeError),
}

impl From<NativeError> for AssistError {
    fn from(error: NativeError) -> Self {
        match error {
            NativeError::RemoteReset(code) => Self::RemoteReset(code),
            other => Self::Native(other),
        }
    }
}

impl AssistError {
    /// How long the helper asked to wait, if it did.
    pub fn retry_after(&self) -> Option<Duration> {
        match self {
            Self::Refused(refusal) if refusal.retry_after_secs > 0 => {
                Some(Duration::from_secs(refusal.retry_after_secs.into()))
            }
            _ => None,
        }
    }

    /// How the helper failed a request that ended with this error. `None` if it was this end
    /// or the origin. `end` is the reason if the session has ended.
    fn fault(&self, end: Option<SessionCloseReason>) -> Option<Fault> {
        match self {
            Self::Malformed(_) => Some(Fault::BadBlock),
            Self::Stalled => Some(Fault::Stalled),
            // The helper did its part and reports what the origin did.
            Self::Refused(Refusal {
                code:
                    Some(
                        RefusalCode::NotDivisible
                        | RefusalCode::Changed
                        | RefusalCode::OriginDenied
                        | RefusalCode::OriginBusy
                        | RefusalCode::OriginUnreachable,
                    ),
                ..
            })
            // Nobody is penalized for a kind of stream that it does not implement.
            | Self::RemoteReset(AppErrorCode::Unsupported) => None,
            Self::Refused(_)
            | Self::RemoteReset(_)
            | Self::Silent
            // With this, the session was closed for a violation of the peer.
            | Self::Native(NativeError::Quarantine) => Some(Fault::Refused),
            Self::Native(
                NativeError::Connection(_) | NativeError::Read(_) | NativeError::Write(_),
            ) if !matches!(
                end,
                Some(SessionCloseReason::Released | SessionCloseReason::Denied(_))
            ) =>
            {
                Some(Fault::Refused)
            }
            _ => None,
        }
    }
}

/// One end of an ASSIST session. The initiator of the ticket fetches, the responder serves.
///
/// The transfer receipt goes to the session's event sink on [`Self::finish`], or when this is
/// dropped before.
#[derive(Debug)]
pub struct AssistSession<'s> {
    assist: Assist<'s>,
    /// One of the waiting fetches refuses the streams that the helper opens.
    refusing: AtomicBool,
    memory: SessionMemory<'static>,
    sent: Sent,
}

impl<'s> AssistSession<'s> {
    /// Works once per match, like [`NativeSession::assist`].
    pub fn new(session: &'s NativeSession) -> Result<Self, AssistError> {
        let assist = session.assist()?;
        let resource = assist.claims().resource;
        let peer = session.peers().remote;
        Ok(Self {
            assist,
            refusing: AtomicBool::new(false),
            memory: SessionMemory::new(&MEMORY, peer, resource, MIN_SEND_WINDOW),
            sent: Sent::new(reply::on_wire(session)),
        })
    }

    /// The only resource that this session may fetch.
    pub const fn claims(&self) -> AssistClaims {
        self.assist.claims()
    }

    /// Ask for blocks, as soon as the route is direct. Returns once the helper has blocks to
    /// send. Any number of requests can run at the same time.
    ///
    /// Dropping the future cancels the request, which is no fault of the helper.
    pub async fn fetch(&self, request: FetchRequest) -> Result<BlockStream<'_, 's>, AssistError> {
        let result = self.request(request).await;
        result.inspect_err(|error| self.blame(error))
    }

    async fn request(&self, request: FetchRequest) -> Result<BlockStream<'_, 's>, AssistError> {
        let stream = tokio::select! {
            biased;
            stream = self.open(&request) => stream?,
            error = self.refuse_streams() => return Err(error.into()),
        };
        let mut reply = BlockStream {
            session: self,
            stream,
            splitter: Splitter::new(request.layout(), request.blocks),
            idle: Duration::ZERO,
            ended: false,
        };
        reply.read_status().await?;
        Ok(reply)
    }

    /// Waits for a direct route without a deadline, and then for a free stream.
    async fn open(&self, request: &FetchRequest) -> Result<NativeStream<'s>, AssistError> {
        let mut open = pin!(self.assist.open(request));
        loop {
            let direct = matches!(self.assist.session().route(), Ok(ConnectionPath::Direct));
            match timeout(STALL_TIMEOUT, open.as_mut()).await {
                Ok(stream) => return Ok(stream?),
                Err(_) if direct => return Err(AssistError::NoStream),
                Err(_) => {}
            }
        }
    }

    /// Runs next to every wait of a requester, because the helper must not open streams.
    /// Returns when the session ends. Only one caller at a time does the work.
    async fn refuse_streams(&self) -> NativeError {
        if self.refusing.swap(true, Ordering::Acquire) {
            return pending().await;
        }
        let _turn = Turn(&self.refusing);
        loop {
            // On a requester this never returns a stream.
            if let Err(error) = self.assist.accept().await {
                return error;
            }
        }
    }

    /// Serve requests from `origin`, any number at the same time, until the session ends.
    ///
    /// A session without requests stays open: a requester pauses helpers that bring nothing at
    /// the moment, and needs them back at once. An idle session costs almost nothing. It ends
    /// when the requester closes it after the download or stops renewing its ticket.
    ///
    /// Failed requests are not errors of the session. Dropping the future resets all replies.
    pub async fn serve<O: AssistOrigin>(&self, origin: &O) -> Result<(), AssistError> {
        if self.assist.is_requester() {
            return Err(AssistError::NotHelper);
        }
        let session = self.assist.session();
        let mut replies = Crowd::new();
        loop {
            let accepted = {
                let mut accept = pin!(self.assist.accept());
                loop {
                    // Without any reply, `finished` waits for ever.
                    tokio::select! {
                        biased;
                        accepted = accept.as_mut() => break accepted,
                        () = replies.finished() => {}
                    }
                }
            };
            match accepted {
                Ok(stream) => {
                    let (memory, sent) = (&self.memory, &self.sent);
                    replies.push(reply::respond(&self.assist, memory, sent, origin, stream));
                }
                Err(error) => {
                    return served(error, session.end_reason().map(|end| end.reason));
                }
            }
        }
    }

    /// Count `bytes` of a complete block that the requester has taken into its result.
    pub fn accepted(&self, bytes: u64) {
        self.assist.count_verified(bytes);
    }

    /// Put a block on the receipt that the host found to be wrong.
    pub fn rejected(&self) {
        self.assist.blame(Fault::BadBlock);
    }

    /// `sent_bytes` leaves out what a stopped reply still had in the send buffer. It is never
    /// less than what the requester has received, and above that only by what headers and
    /// retransmissions can hide.
    pub fn totals(&self) -> Totals {
        let on_wire = reply::on_wire(self.assist.session());
        self.assist.count_sent(self.sent.settle(on_wire));
        self.assist.totals()
    }

    /// Finish after all fetches and [`Self::serve`] have ended, even if the connection is now
    /// closed. The rules for `code` are those of [`Assist::finish`].
    pub fn finish(self, code: Option<AppErrorCode>) -> TransferReceipt {
        self.assist.finish(code)
    }

    fn blame(&self, error: &AssistError) {
        let end = self.assist.session().end_reason().map(|end| end.reason);
        if let Some(fault) = error.fault(end) {
            self.assist.blame(fault);
        }
    }
}

/// Lets the next caller of [`AssistSession::refuse_streams`] do the work.
struct Turn<'a>(&'a AtomicBool);

impl Drop for Turn<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// The result of serving a session that ended for `reason`. An ordinary close by either end is
/// what every session comes to.
fn served(error: NativeError, reason: Option<SessionCloseReason>) -> Result<(), AssistError> {
    match (error, reason) {
        (
            NativeError::Connection(_),
            Some(SessionCloseReason::Released | SessionCloseReason::PeerClosed(None)),
        ) => Ok(()),
        (error, _) => Err(error.into()),
    }
}

/// The blocks of one request, as they arrive. Dropping it stops the helper, see
/// [`Self::truncate`].
#[derive(Debug)]
#[must_use = "dropping the stream stops the helper"]
pub struct BlockStream<'x, 's> {
    session: &'x AssistSession<'s>,
    stream: NativeStream<'s>,
    splitter: Splitter,
    /// Time spent waiting since the last byte. Survives a cancelled call, so that a host that
    /// polls this in a `select!` notices a stalled helper all the same.
    idle: Duration,
    ended: bool,
}

impl BlockStream<'_, '_> {
    /// The next bytes. `None` when the reply has ended, which may be at any block boundary: the
    /// remaining blocks have to come from elsewhere.
    ///
    /// Only data with [`Received::completed`] ends a block. After an error the host discards
    /// what it has of the block before. Cancelling this loses no data. The time that the host
    /// spends between two calls does not count against the helper.
    pub async fn next(&mut self) -> Result<Option<Received>, AssistError> {
        let result = self.advance().await;
        result.inspect_err(|error| {
            // The helper has begun to send, so it was willing. Then its origin broke off inside
            // a block, which leaves it no other way to end the reply.
            let broke_off = matches!(error, AssistError::RemoteReset(AppErrorCode::Unavailable));
            if !broke_off {
                self.session.blame(error);
            }
        })
    }

    async fn advance(&mut self) -> Result<Option<Received>, AssistError> {
        loop {
            if let Some(received) = self.splitter.next()? {
                return Ok(Some(received));
            }
            if self.ended {
                return Ok(None);
            }
            if let Some(chunk) = self.read(READ_MAX).await? {
                self.splitter.push(chunk);
            } else {
                self.splitter.finish()?;
                self.ended = true;
            }
        }
    }

    /// Stop the helper and drop the rest of the reply, e.g. because another source is faster.
    /// This is no fault of the helper. Blocks that are complete stay valid.
    pub fn truncate(self) {
        drop(self);
    }

    async fn read_status(&mut self) -> Result<(), AssistError> {
        let status = self.read(1).await?;
        let status = status.and_then(|status| status.first().copied());
        let status = status.ok_or(AssistError::Malformed("no status"))?;
        if status == STATUS_BLOCKS {
            return Ok(());
        }
        let mut message = Vec::with_capacity(REFUSAL_LEN);
        message.push(status);
        while let Some(chunk) = self.read(REFUSAL_LEN).await? {
            message.extend_from_slice(&chunk);
            if message.len() > REFUSAL_LEN {
                break;
            }
        }
        self.ended = true;
        Err(refused(&message))
    }

    /// The next chunk, or `None` at the end of the stream. Fails when the helper has kept this
    /// end waiting for too long.
    async fn read(&mut self, max: usize) -> Result<Option<Bytes>, AssistError> {
        let left = STALL_TIMEOUT.saturating_sub(self.idle);
        let read = {
            let _waiting = Waiting::new(&mut self.idle);
            tokio::select! {
                biased;
                read = timeout(left, self.stream.read_chunk(max)) => read,
                error = self.session.refuse_streams() => return Err(error.into()),
            }
        };
        if let Ok(chunk) = read {
            let chunk = chunk?;
            self.idle = Duration::ZERO;
            return Ok(chunk);
        }
        let session = self.session.assist.session();
        let heard = || session.packets().received;
        let before = heard();
        // An idle connection sends nothing for longer than this deadline. A present helper has
        // to acknowledge the stop, and one that has gone to sleep cannot.
        let _stopped = self.stream.stop(AppErrorCode::Unavailable);
        Err(if changes(heard, before, PRESENCE_TIMEOUT).await {
            AssistError::Stalled
        } else {
            AssistError::Silent
        })
    }
}

impl Drop for BlockStream<'_, '_> {
    fn drop(&mut self) {
        if !self.ended {
            // The session may have ended, or the helper has reset the stream.
            let _stopped = self.stream.stop(AppErrorCode::Unavailable);
        }
    }
}

/// Adds the time until its drop to a total, also when the waiting future is cancelled.
struct Waiting<'a> {
    total: &'a mut Duration,
    since: Instant,
}

impl<'a> Waiting<'a> {
    fn new(total: &'a mut Duration) -> Self {
        Self {
            total,
            since: Instant::now(),
        }
    }
}

impl Drop for Waiting<'_> {
    fn drop(&mut self) {
        *self.total = self.total.saturating_add(self.since.elapsed());
    }
}

/// Whether `value` differs from `before` within `limit`.
async fn changes(value: impl Fn() -> u64, before: u64, limit: Duration) -> bool {
    let changed = async {
        while value() == before {
            sleep(PRESENCE_POLL).await;
        }
    };
    timeout(limit, changed).await.is_ok()
}

/// The error for a whole reply whose status is not [`STATUS_BLOCKS`].
fn refused(message: &[u8]) -> AssistError {
    Refusal::decode(message).map_or(
        AssistError::Malformed("invalid refusal"),
        AssistError::Refused,
    )
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    use super::*;

    #[test]
    fn refusals_keep_unknown_numbers_and_the_delay() -> Result<(), Box<dyn std::error::Error>> {
        for (message, code, delay) in [
            ([4, 0, 0, 0, 30], Some(RefusalCode::OriginBusy), Some(30)),
            ([6, 0, 0, 0, 0], Some(RefusalCode::Busy), None),
            ([200, 0, 0, 1, 0], None, Some(256)),
        ] {
            let error = refused(&message);
            assert_eq!(error.retry_after(), delay.map(Duration::from_secs));
            let AssistError::Refused(refusal) = error else {
                return Err(format!("{message:?} gave {error}").into());
            };
            assert_eq!(refusal.code, code);
            assert_eq!(Some(&refusal.raw), message.first());
        }
        for message in [[4].as_slice(), &[4, 0, 0, 0], &[4, 0, 0, 0, 0, 0]] {
            let error = refused(message);
            assert!(matches!(error, AssistError::Malformed(_)), "{message:?}");
        }
        Ok(())
    }

    #[test]
    fn only_the_helper_itself_is_to_blame() {
        let refusal = |code| AssistError::Refused(Refusal::new(code, 0));
        let unknown = AssistError::Refused(Refusal {
            code: None,
            raw: 200,
            retry_after_secs: 0,
        });
        for (error, fault) in [
            (AssistError::Malformed("test"), Some(Fault::BadBlock)),
            (AssistError::Stalled, Some(Fault::Stalled)),
            (AssistError::Silent, Some(Fault::Refused)),
            (AssistError::NoStream, None),
            (refusal(RefusalCode::Busy), Some(Fault::Refused)),
            (refusal(RefusalCode::Policy), Some(Fault::Refused)),
            (unknown, Some(Fault::Refused)),
            (refusal(RefusalCode::OriginBusy), None),
            (refusal(RefusalCode::OriginDenied), None),
            (refusal(RefusalCode::Changed), None),
            (
                AssistError::RemoteReset(AppErrorCode::Unavailable),
                Some(Fault::Refused),
            ),
            (AssistError::RemoteReset(AppErrorCode::Unsupported), None),
            (NativeError::Quarantine.into(), Some(Fault::Refused)),
            (NativeError::TooLong.into(), None),
        ] {
            assert_eq!(error.fault(None), fault, "{error}");
        }
    }

    #[tokio::test]
    async fn a_sign_of_life_tells_a_stalled_helper_from_a_silent_one() {
        let packets = Cell::new(0_u64);
        let heard = || packets.replace(packets.get().saturating_add(1));
        assert!(changes(heard, 0, Duration::from_secs(3600)).await);
        assert!(!changes(|| 7, 7, Duration::from_millis(1)).await);
    }

    #[test]
    fn a_cancelled_wait_still_counts() {
        let mut idle = Duration::from_secs(3);
        let since = Instant::now();
        let waiting = Waiting::new(&mut idle);
        while since.elapsed() < Duration::from_millis(2) {
            std::hint::spin_loop();
        }
        drop(waiting);
        assert!(idle > Duration::from_secs(3));
    }
}
