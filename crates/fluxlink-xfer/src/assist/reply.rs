use std::pin::pin;
use std::time::Duration;

use bytes::Bytes;
use fluxlink_path::native::{Assist, NativeError, NativeSession, NativeStream};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::assist::{
    AssistClaims, FetchRequest, MAX_FETCH_REQUEST_BYTES, Refusal, RefusalCode, STATUS_BLOCKS,
};
use tokio::task::yield_now;
use tokio::time::timeout;

use super::budget::{Held, SessionMemory};
use super::sent::Sent;

/// Time for the request, which a peer sends together with the opening of the stream.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
/// Longest wait for the origin, before the first byte and between any two pieces. Shorter than
/// the requester's patience, so that a slow origin never passes for a stalled helper.
const ORIGIN_TIMEOUT: Duration = Duration::from_secs(8);
/// How long a write, or the delivery after the last one, may wait while the session sends less
/// than [`MIN_PROGRESS`]. There is no limit for the whole: a slow uplink with many replies takes
/// minutes for one send buffer.
const STUCK_TIMEOUT: Duration = Duration::from_secs(30);
/// More than keep-alives and the probes for a peer that acknowledges nothing add up to.
const MIN_PROGRESS: u64 = 16 * 1024;
/// As much as leaves after the requester has stopped the stream.
const WRITE_BATCH: usize = 64 * 1024;
/// What one reply takes from the memory budget, besides the send buffer of its session. Covers
/// the request and the piece in transit. The host reserves whatever its origin reads ahead
/// beyond that.
const REPLY_RESERVE: u64 = 256 * 1024;

/// Where a helper gets the blocks from, usually the origin of the download.
pub trait AssistOrigin: Send + Sync {
    type Body: OriginBody;

    /// Start reading `request.blocks` and nothing else.
    ///
    /// The host MUST check that `request.resource` hashes to `claims.resource`, and refuse with
    /// [`RefusalCode::Policy`] otherwise. The peer could have named another resource to the
    /// control plane than it asks for here.
    ///
    /// The opening and the first piece together have eight seconds. The future is dropped when
    /// the requester no longer wants the blocks.
    fn open(
        &self,
        claims: &AssistClaims,
        request: &FetchRequest,
    ) -> impl Future<Output = Result<Self::Body, OriginRefusal>> + Send;
}

/// The bytes of the requested blocks. Dropping the body ends the work on them.
pub trait OriginBody: Send {
    /// The next piece, in order and of any size, or `None` at the end. Each has eight seconds.
    /// Pass on what has arrived instead of collecting it: a piece is sent at once.
    ///
    /// Bytes beyond the request are never sent. A body that ends before counts as failed.
    fn next(&mut self) -> impl Future<Output = Result<Option<Bytes>, OriginFailed>> + Send;
}

/// Why the origin side of a helper does not deliver any block.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("origin side refused the request: {code:?}")]
pub struct OriginRefusal {
    pub code: RefusalCode,
    /// How long the requester should wait before it asks again, e.g. from `Retry-After`.
    pub retry_after: Option<Duration>,
}

impl From<RefusalCode> for OriginRefusal {
    fn from(code: RefusalCode) -> Self {
        Self {
            code,
            retry_after: None,
        }
    }
}

impl OriginRefusal {
    /// Rounds the delay up, so that nobody comes back too early.
    fn on_wire(self) -> Refusal {
        let delay = self.retry_after.unwrap_or_default();
        let secs = delay
            .as_secs()
            .saturating_add(u64::from(delay.subsec_nanos() > 0));
        Refusal::new(self.code, u32::try_from(secs).unwrap_or(u32::MAX))
    }
}

/// The body broke off. The requester gets the blocks that are complete so far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("origin body broke off")]
pub struct OriginFailed;

/// The reply cannot end with FIN: the peer has stopped it or is gone, or it broke off inside a
/// block. The stream has to be reset.
#[derive(Debug, PartialEq, Eq)]
struct Abandoned;

/// The sending direction of a FETCH stream, apart from its end.
trait Outlet: Send {
    /// Send the status of the reply.
    fn status(&mut self, message: Bytes) -> impl Future<Output = Result<(), Abandoned>> + Send;

    /// Send and count bytes of blocks.
    fn payload(&mut self, batch: Bytes) -> impl Future<Output = Result<(), Abandoned>> + Send;

    /// Waits until the peer no longer wants the reply or is gone. Cancel safe.
    fn stopped(&mut self) -> impl Future<Output = ()> + Send;
}

/// A stream with its reply. However this ends, nothing of the reply is sent afterwards, so what
/// it has counted by then is final.
struct Reply<'a, 's> {
    assist: &'a Assist<'s>,
    sent: &'a Sent,
    stream: NativeStream<'s>,
    /// The peer has acknowledged everything up to FIN.
    delivered: bool,
}

impl Drop for Reply<'_, '_> {
    fn drop(&mut self) {
        if !self.delivered {
            // Dropping a finished stream would leave its data in the send buffer. The peer may
            // have given up the stream already.
            let _reset = self.stream.reset(AppErrorCode::Unavailable);
        }
        let on_wire = on_wire(self.assist.session());
        self.assist.count_sent(self.sent.settle(on_wire));
    }
}

/// Bytes of all packets that the session has sent.
pub(super) fn on_wire(session: &NativeSession) -> u64 {
    session.packets().sent_bytes
}

/// Waits for `operation` as long as `on_wire` grows. `None` once it has grown by less than
/// [`MIN_PROGRESS`] within `limit`.
///
/// QUIC does not tell the progress of one stream, so this is about the session. A peer that
/// reads other replies can keep one waiting, but only within the send buffer that they share.
async fn while_moving<T>(
    operation: impl Future<Output = T> + Send,
    on_wire: impl Fn() -> u64 + Send,
    limit: Duration,
) -> Option<T> {
    let mut operation = pin!(operation);
    let mut before = on_wire();
    loop {
        if let Ok(done) = timeout(limit, operation.as_mut()).await {
            return Some(done);
        }
        let now = on_wire();
        if now.saturating_sub(before) < MIN_PROGRESS {
            return None;
        }
        before = now;
    }
}

impl Reply<'_, '_> {
    /// A stop by the peer fails the write that it interrupts.
    async fn write(&mut self, data: Bytes) -> Result<(), Abandoned> {
        let session = self.assist.session();
        let write = self.stream.write_bytes(data);
        match while_moving(write, || on_wire(session), STUCK_TIMEOUT).await {
            Some(Ok(())) => Ok(()),
            Some(Err(_)) | None => Err(Abandoned),
        }
    }

    /// Ends the reply with FIN and waits until the peer has all of it.
    async fn deliver(&mut self) -> Result<(), NativeError> {
        self.stream.finish()?;
        let session = self.assist.session();
        let stopped = self.stream.stopped();
        let stopped = while_moving(stopped, || on_wire(session), STUCK_TIMEOUT).await;
        self.delivered = matches!(stopped, Some(Ok(None)));
        Ok(())
    }
}

impl Outlet for Reply<'_, '_> {
    async fn status(&mut self, message: Bytes) -> Result<(), Abandoned> {
        self.write(message).await
    }

    async fn payload(&mut self, batch: Bytes) -> Result<(), Abandoned> {
        self.sent.write(batch.len() as u64);
        self.write(batch).await
    }

    async fn stopped(&mut self) {
        // Before FIN this returns only for a stop or the end of the session.
        let _stopped = self.stream.stopped().await;
    }
}

/// Answer the request on a stream from [`Assist::accept`]. Whatever goes wrong concerns this
/// stream only, and none of it is a fault of the peer. Dropping this before the peer has the
/// whole reply resets the stream with [`AppErrorCode::Unavailable`].
pub(super) async fn respond<'s, O: AssistOrigin>(
    assist: &Assist<'s>,
    memory: &SessionMemory<'_>,
    sent: &Sent,
    origin: &O,
    stream: NativeStream<'s>,
) {
    let mut reply = Reply {
        assist,
        sent,
        stream,
        delivered: false,
    };
    // The stream limit of the session bounds these small buffers.
    let message = reply.stream.read_to_end(MAX_FETCH_REQUEST_BYTES);
    let Ok(Ok(message)) = timeout(REQUEST_TIMEOUT, message).await else {
        return;
    };
    let Ok(request) = FetchRequest::decode(&message) else {
        // The peer may have given up the stream already.
        let _reset = reply.stream.reset(AppErrorCode::PolicyDenied);
        return;
    };
    drop(message);

    let claims = assist.claims();
    let answered = answer(
        &mut reply,
        memory,
        origin,
        &claims,
        &request,
        ORIGIN_TIMEOUT,
    )
    .await;
    if let Ok(held) = answered {
        // The end of the reply can still wait in the send buffer. If the session has ended,
        // there is nobody left to deliver it to.
        let _buffer = held.map(Held::into_buffer);
        let _ended = reply.deliver().await;
    }
}

/// Everything of a reply up to its FIN. `patience` limits each wait for the origin, whose body
/// is released on return. The memory is not, because the send buffer may still be full: see
/// [`Held::into_buffer`]. A refusal needs none.
async fn answer<'b, W: Outlet, O: AssistOrigin>(
    outlet: &mut W,
    memory: &SessionMemory<'b>,
    origin: &O,
    claims: &AssistClaims,
    request: &FetchRequest,
    patience: Duration,
) -> Result<Option<Held<'b>>, Abandoned> {
    let Some(held) = memory.admit(REPLY_RESERVE) else {
        return refuse(outlet, RefusalCode::Busy.into()).await;
    };
    let mut progress = Progress::new(request).ok_or(Abandoned)?;
    let begun = tokio::select! {
        biased;
        () = outlet.stopped() => return Err(Abandoned),
        begun = timeout(patience, begin(origin, claims, request)) => begun,
    };
    let (mut body, mut piece) = match begun {
        Ok(Ok(begun)) => begun,
        Ok(Err(refusal)) => return refuse(outlet, refusal).await,
        Err(_) => return refuse(outlet, RefusalCode::OriginUnreachable.into()).await,
    };
    outlet.status(Bytes::from_static(&[STATUS_BLOCKS])).await?;
    loop {
        progress.admit(&mut piece);
        while !piece.is_empty() {
            let batch = piece.split_to(piece.len().min(WRITE_BATCH));
            outlet.payload(batch).await?;
        }
        if progress.is_complete() {
            return Ok(Some(held));
        }
        // An origin that always has data must not hold up the other replies of the session.
        yield_now().await;
        let next = tokio::select! {
            biased;
            () = outlet.stopped() => return Err(Abandoned),
            next = timeout(patience, next_piece(&mut body)) => next,
        };
        match next {
            Ok(Some(next)) => piece = next,
            // Ended too early, failed or too slow. Complete blocks are of use all the same.
            Ok(None) | Err(_) if progress.at_boundary() => return Ok(Some(held)),
            Ok(None) | Err(_) => return Err(Abandoned),
        }
    }
}

async fn refuse<'b, W: Outlet>(
    outlet: &mut W,
    refusal: OriginRefusal,
) -> Result<Option<Held<'b>>, Abandoned> {
    let message = refusal.on_wire().encode();
    outlet.status(Bytes::copy_from_slice(&message)).await?;
    Ok(None)
}

/// Opens the body and waits for its first piece. Until then the reply can still be a refusal,
/// which tells the requester more than an empty reply.
async fn begin<O: AssistOrigin>(
    origin: &O,
    claims: &AssistClaims,
    request: &FetchRequest,
) -> Result<(O::Body, Bytes), OriginRefusal> {
    let mut body = origin.open(claims, request).await?;
    match next_piece(&mut body).await {
        Some(piece) => Ok((body, piece)),
        None => Err(RefusalCode::OriginUnreachable.into()),
    }
}

/// Skips empty pieces. `None` when the body ends or fails.
async fn next_piece<B: OriginBody>(body: &mut B) -> Option<Bytes> {
    loop {
        match body.next().await {
            Ok(Some(piece)) if piece.is_empty() => {}
            Ok(piece) => return piece,
            Err(OriginFailed) => return None,
        }
    }
}

/// How far a reply has come, in bytes of the file.
struct Progress {
    position: u64,
    end: u64,
    block_len: u64,
}

impl Progress {
    /// `None` for blocks outside the file.
    fn new(request: &FetchRequest) -> Option<Self> {
        let layout = request.layout();
        let last = request.blocks.end.checked_sub(1)?;
        Some(Self {
            position: layout.span(request.blocks.start)?.start,
            end: layout.span(last)?.end,
            block_len: layout.block_len(),
        })
    }

    /// Cuts `piece` to what was requested and counts it.
    fn admit(&mut self, piece: &mut Bytes) {
        let rest = self.end.saturating_sub(self.position);
        piece.truncate(usize::try_from(rest).unwrap_or(usize::MAX));
        self.position = self.position.saturating_add(piece.len() as u64);
    }

    const fn is_complete(&self) -> bool {
        self.position >= self.end
    }

    /// The last block of a file can be shorter, but it ends with the reply.
    fn at_boundary(&self) -> bool {
        self.is_complete() || self.position.is_multiple_of(self.block_len)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::{pending, poll_fn};
    use std::pin::pin;
    use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
    use std::task::Poll;

    use fluxlink_proto::assist::{AssistKind, ResourceHash};
    use fluxlink_proto::ticket::PeerId;

    use super::*;
    use crate::assist::budget::Memory;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const MIB: usize = 1 << 20;
    /// Two whole blocks and a short one.
    const TOTAL: usize = 2 * MIB + 100;
    const PEER: PeerId = PeerId([1; 32]);
    const BUFFER: u64 = 1_000;
    /// Replies get half of it, which is enough for one session with the two replies that its
    /// first share covers.
    const ONE_SESSION: u64 = 2 * (BUFFER + 2 * REPLY_RESERVE);
    /// Never passes in a test.
    const PATIENT: Duration = Duration::from_secs(3600);

    /// Keeps what a reply sends. The peer stops it after `wanted` bytes of payload.
    struct Tape {
        status: Vec<u8>,
        payload: usize,
        wanted: usize,
    }

    impl Tape {
        const fn new(wanted: usize) -> Self {
            Self {
                status: Vec::new(),
                payload: 0,
                wanted,
            }
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait is async, the tape never waits"
    )]
    impl Outlet for Tape {
        async fn status(&mut self, message: Bytes) -> Result<(), Abandoned> {
            self.status.extend_from_slice(&message);
            Ok(())
        }

        async fn payload(&mut self, batch: Bytes) -> Result<(), Abandoned> {
            if self.payload >= self.wanted {
                return Err(Abandoned);
            }
            self.payload = self.payload.saturating_add(batch.len());
            Ok(())
        }

        async fn stopped(&mut self) {
            if self.payload < self.wanted {
                pending::<()>().await;
            }
        }
    }

    #[derive(Clone)]
    enum Step {
        Piece(usize),
        Fail,
        Hang,
    }

    /// Plays the same steps for every request and counts the bodies that exist.
    struct Script {
        steps: Result<Vec<Step>, OriginRefusal>,
        bodies: AtomicUsize,
    }

    struct Body<'a> {
        steps: VecDeque<Step>,
        bodies: &'a AtomicUsize,
    }

    impl Drop for Body<'_> {
        fn drop(&mut self) {
            self.bodies.fetch_sub(1, Ordering::Relaxed);
        }
    }

    #[expect(
        clippy::unused_async_trait_impl,
        reason = "the trait is async, the script answers at once"
    )]
    impl<'a> AssistOrigin for &'a Script {
        type Body = Body<'a>;

        async fn open(
            &self,
            _claims: &AssistClaims,
            _request: &FetchRequest,
        ) -> Result<Self::Body, OriginRefusal> {
            let script = *self;
            let steps = script.steps.as_ref().map_err(|refusal| *refusal)?;
            script.bodies.fetch_add(1, Ordering::Relaxed);
            Ok(Body {
                steps: steps.iter().cloned().collect(),
                bodies: &script.bodies,
            })
        }
    }

    impl OriginBody for Body<'_> {
        async fn next(&mut self) -> Result<Option<Bytes>, OriginFailed> {
            match self.steps.pop_front() {
                Some(Step::Piece(len)) => Ok(Some(vec![7_u8; len].into())),
                Some(Step::Fail) => Err(OriginFailed),
                Some(Step::Hang) => pending().await,
                None => Ok(None),
            }
        }
    }

    fn script(steps: &[Step]) -> Script {
        Script {
            steps: Ok(steps.to_vec()),
            bodies: AtomicUsize::new(0),
        }
    }

    fn claims() -> Result<AssistClaims, Box<dyn std::error::Error>> {
        Ok(AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([9; 32])?,
        })
    }

    fn request(blocks: std::ops::Range<u32>) -> FetchRequest {
        FetchRequest {
            total_bytes: TOTAL as u64,
            blocks,
            version: Bytes::new(),
            resource: Bytes::from_static(b"file"),
        }
    }

    async fn play(
        tape: &mut Tape,
        script: &Script,
        blocks: std::ops::Range<u32>,
        patience: Duration,
    ) -> Result<Result<(), Abandoned>, Box<dyn std::error::Error>> {
        let all = Memory::new(ONE_SESSION);
        let claims = claims()?;
        let memory = SessionMemory::new(&all, PEER, claims.resource, BUFFER);
        let result = answer(tape, &memory, &script, &claims, &request(blocks), patience).await;
        assert_eq!(script.bodies.load(Ordering::Relaxed), 0, "body is released");
        let result = result.map(drop);
        assert!(memory.admit(REPLY_RESERVE).is_some(), "memory is released");
        Ok(result)
    }

    #[tokio::test]
    async fn a_slow_delivery_may_take_any_number_of_timeouts() {
        // Just enough progress in each period, for a hundred of them.
        let on_wire = AtomicU64::new(0);
        let wire = || on_wire.fetch_add(MIN_PROGRESS, Ordering::Relaxed);
        let delivery = poll_fn(|_| {
            if on_wire.load(Ordering::Relaxed) < 100 * MIN_PROGRESS {
                Poll::Pending
            } else {
                Poll::Ready(7)
            }
        });
        let limit = Duration::from_millis(1);
        assert_eq!(while_moving(delivery, wire, limit).await, Some(7));
    }

    #[tokio::test]
    async fn a_reader_that_stops_is_given_up_despite_keep_alives() {
        let calls = AtomicU64::new(0);
        // The reader takes data for three periods. Then only keep-alives go out.
        let wire = || {
            let calls = calls.fetch_add(1, Ordering::Relaxed);
            calls.min(3) * MIN_PROGRESS + calls * 1_000
        };
        let limit = Duration::from_millis(1);
        assert_eq!(while_moving(pending::<()>(), wire, limit).await, None);
        assert_eq!(
            calls.load(Ordering::Relaxed),
            5,
            "after the first idle period"
        );
    }

    #[tokio::test]
    async fn a_body_of_the_wrong_length_never_changes_the_requested_one() -> TestResult {
        use Step::{Fail, Piece};
        let last = 1..3;
        let len = MIB + 100;
        for (steps, blocks, sent, result) in [
            (vec![Piece(len)], last.clone(), len, Ok(())),
            (
                vec![Piece(0), Piece(7), Piece(len - 7)],
                last.clone(),
                len,
                Ok(()),
            ),
            // Too long, within a piece and after it.
            (vec![Piece(7), Piece(TOTAL)], last.clone(), len, Ok(())),
            (vec![Piece(len), Piece(1)], last.clone(), len, Ok(())),
            (vec![Piece(3 * MIB)], 0..1, MIB, Ok(())),
            // Too short, at and inside a boundary.
            (vec![Piece(MIB)], last.clone(), MIB, Ok(())),
            (vec![Piece(MIB), Fail], last.clone(), MIB, Ok(())),
            (vec![Piece(MIB + 1)], last.clone(), MIB + 1, Err(Abandoned)),
            (vec![Piece(MIB - 1), Fail], last, MIB - 1, Err(Abandoned)),
        ] {
            let mut tape = Tape::new(usize::MAX);
            let played = play(&mut tape, &script(&steps), blocks, PATIENT).await?;
            assert_eq!(played, result, "{sent} bytes");
            assert_eq!(tape.payload, sent);
            assert_eq!(tape.status, [STATUS_BLOCKS]);
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_origin_without_any_data_becomes_a_refusal() -> TestResult {
        let throttled = OriginRefusal {
            code: RefusalCode::OriginBusy,
            retry_after: Some(Duration::from_millis(1_500)),
        };
        let refusing = Script {
            steps: Err(throttled),
            bodies: AtomicUsize::new(0),
        };
        for (script, code, delay) in [
            (refusing, RefusalCode::OriginBusy, 2),
            (script(&[]), RefusalCode::OriginUnreachable, 0),
            (script(&[Step::Fail]), RefusalCode::OriginUnreachable, 0),
            (script(&[Step::Hang]), RefusalCode::OriginUnreachable, 0),
        ] {
            let mut tape = Tape::new(usize::MAX);
            let played = play(&mut tape, &script, 0..3, Duration::from_millis(5)).await?;
            assert_eq!(played, Ok(()));
            assert_eq!(Refusal::decode(&tape.status)?, Refusal::new(code, delay));
            assert_eq!(tape.payload, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_origin_ends_the_reply_where_it_is() -> TestResult {
        for (len, result) in [(MIB, Ok(())), (MIB + 1, Err(Abandoned))] {
            let script = script(&[Step::Piece(len), Step::Hang]);
            let mut tape = Tape::new(usize::MAX);
            let played = play(&mut tape, &script, 0..3, Duration::from_millis(5)).await?;
            assert_eq!(played, result);
            assert_eq!(tape.payload, len);
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_requester_that_stops_ends_the_body_within_one_write() -> TestResult {
        // During a write, and while the origin is silent.
        for steps in [vec![Step::Piece(MIB)], vec![Step::Piece(1), Step::Hang]] {
            let mut tape = Tape::new(1);
            let played = play(&mut tape, &script(&steps), 0..3, PATIENT).await?;
            assert_eq!(played, Err(Abandoned));
            assert!(tape.payload <= WRITE_BATCH);
        }
        Ok(())
    }

    #[tokio::test]
    async fn an_exhausted_budget_refuses_until_a_cancelled_reply_returns_it() -> TestResult {
        let all = Memory::new(ONE_SESSION);
        let script = script(&[Step::Piece(1), Step::Hang]);
        let origin = &script;
        let (claims, request) = (claims()?, request(0..1));
        let memory = SessionMemory::new(&all, PEER, claims.resource, BUFFER);
        let other = SessionMemory::new(&all, PeerId([2; 32]), claims.resource, BUFFER);
        let mut running = Tape::new(usize::MAX);
        {
            let mut reply = pin!(answer(
                &mut running,
                &memory,
                &origin,
                &claims,
                &request,
                PATIENT,
            ));
            let waiting = poll_fn(|cx| Poll::Ready(reply.as_mut().poll(cx).is_pending())).await;
            assert!(waiting);
            assert_eq!(script.bodies.load(Ordering::Relaxed), 1);

            let mut refused = Tape::new(usize::MAX);
            let result = answer(&mut refused, &other, &origin, &claims, &request, PATIENT).await;
            assert!(matches!(result, Ok(None)));
            let refusal = Refusal::decode(&refused.status)?;
            assert_eq!(refusal.code, Some(RefusalCode::Busy));
        }
        assert_eq!(script.bodies.load(Ordering::Relaxed), 0);
        assert!(other.admit(REPLY_RESERVE).is_some());
        Ok(())
    }
}
