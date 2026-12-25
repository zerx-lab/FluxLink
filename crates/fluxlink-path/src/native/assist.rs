use std::collections::VecDeque;
use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::task::Poll;

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::assist::{AssistClaims, FetchRequest};
use fluxlink_proto::control::{ObservabilityEventKind, TransferReceipt};
use fluxlink_proto::registry::StreamKind;

use super::content::Ledger;
use super::{Fault, NativeError, NativeSession, NativeStream, Totals};
use crate::SessionEvents;
use crate::authorization::deny;

/// Everything that an ASSIST session may carry, claimed once per match with
/// [`NativeSession::assist`].
///
/// The ticket assigns the roles. Its initiator is the requester, which alone opens streams.
/// Its responder is the helper, which alone accepts them. Every stream carries one
/// [`FetchRequest`] and its reply.
///
/// No payload crosses a relay: [`Self::open`] and [`Self::accept`] wait for a direct route.
///
/// As with [`Content`](super::Content), the caller has to use [`Self::count_sent`],
/// [`Self::count_verified`] and [`Self::blame`], and the session's event sink gets exactly one
/// receipt, by the same rules but one: a peer can have refused only what it was asked. This
/// receipt names no content.
pub struct Assist<'s> {
    ledger: Ledger<'s>,
    claims: AssistClaims,
    requester: bool,
    incoming: tokio::sync::Mutex<Incoming<'s>>,
}

/// Streams from the peer that no [`Assist::accept`] has returned yet. They are kept here, so
/// that a cancelled call loses none. The stream limit of the session bounds their number.
#[derive(Default)]
struct Incoming<'s> {
    /// The peer has not sent the type byte yet.
    untyped: VecDeque<NativeStream<'s>>,
    fetch: Option<NativeStream<'s>>,
}

impl fmt::Debug for Assist<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Assist")
            .field("claims", &self.claims)
            .field("requester", &self.requester)
            .finish_non_exhaustive()
    }
}

impl<'s> Assist<'s> {
    pub(super) fn new(
        session: &'s NativeSession,
        events: &'s SessionEvents,
        claims: AssistClaims,
    ) -> Self {
        let initiator = session.admission_ticket().payload.initiator_pk;
        Self {
            ledger: Ledger::new(session, events, None),
            claims,
            requester: initiator == session.peers().local(),
            incoming: tokio::sync::Mutex::default(),
        }
    }

    pub const fn session(&self) -> &'s NativeSession {
        self.ledger.session()
    }

    /// The only resource that this session may fetch. Every renewal keeps it.
    pub const fn claims(&self) -> AssistClaims {
        self.claims
    }

    /// Whether this end asks for blocks. Otherwise it is the helper.
    pub const fn is_requester(&self) -> bool {
        self.requester
    }

    /// Send a request, as soon as the route is direct. The stream is ready for reading the
    /// reply: its sending direction is already finished. Only the requester may call this.
    pub async fn open(&self, request: &FetchRequest) -> Result<NativeStream<'s>, NativeError> {
        if !self.requester {
            return Err(deny("only the initiator of an ASSIST ticket may fetch").into());
        }
        let message = request.encode()?;
        self.session().direct().await?;
        let mut stream = self.ledger.open(StreamKind::Fetch, &message).await?;
        stream.finish()?;
        Ok(stream)
    }

    /// Accept a request, as soon as the route is direct. The type byte has been read, so the
    /// stream continues with the [`FetchRequest`].
    ///
    /// Streams of any other kind are reset with [`AppErrorCode::Unsupported`], and the session
    /// goes on. A peer that withholds the type byte of a stream does not hold up others.
    ///
    /// On the requester this resets every stream and returns only when the session ends. Poll
    /// it there as well, because nothing else refuses the streams of a helper.
    ///
    /// Cancelling this loses no stream.
    pub async fn accept(&self) -> Result<NativeStream<'s>, NativeError> {
        let mut incoming = self.incoming.lock().await;
        loop {
            // Again for each stream: the route may have changed while waiting for it.
            self.session().direct().await?;
            if let Some(stream) = incoming.fetch.take() {
                return Ok(stream);
            }
            self.receive(&mut incoming).await?;
        }
    }

    /// Waits until `incoming` has a request.
    async fn receive(&self, incoming: &mut Incoming<'s>) -> Result<(), NativeError> {
        let session = self.session();
        // This has to live across polls, or it would miss the wakeup for a new stream.
        let mut accepting = pin!(session.accept());
        poll_fn(|cx| {
            while let Poll::Ready(accepted) = accepting.as_mut().poll(cx) {
                let stream = accepted?;
                accepting.set(session.accept());
                if self.requester {
                    refuse(stream);
                } else {
                    incoming.untyped.push_back(stream);
                }
            }
            let mut index = 0_usize;
            while let Some(stream) = incoming.untyped.get_mut(index) {
                let Poll::Ready(kind) = pin!(stream.read_kind()).poll(cx) else {
                    index = index.saturating_add(1);
                    continue;
                };
                // `read_kind` has reset a stream of a kind that has no place here. After an
                // error the peer has given up the stream, or `accepting` reports the end.
                let stream = incoming.untyped.remove(index);
                if matches!(kind, Ok(Some(StreamKind::Fetch))) {
                    incoming.fetch = stream;
                    return Poll::Ready(Ok(()));
                }
            }
            Poll::Pending
        })
        .await
    }

    /// Count payload before writing it, never the status of a reply. An interrupted write then
    /// counts too much rather than too little, which nobody could tell from fraud.
    pub fn count_sent(&self, bytes: u64) {
        self.ledger.count_sent(bytes);
    }

    /// Count payload from the peer once a complete block of it is part of the result. It makes
    /// up for earlier requests that the peer refused or left unanswered.
    pub fn count_verified(&self, bytes: u64) {
        self.ledger.count_verified(bytes);
    }

    /// Record a request that the peer failed, never one that this end gave up. The worst fault
    /// since the last verified payload goes on the receipt.
    pub fn blame(&self, fault: Fault) {
        self.ledger.blame(fault);
    }

    pub fn totals(&self) -> Totals {
        self.ledger.totals()
    }

    /// Report an event of this transfer to the session's sink.
    pub fn emit(&self, kind: ObservabilityEventKind) {
        self.ledger.emit(kind);
    }

    /// Finish after all work ends, even if the connection is now closed. The rules for `code`
    /// are those of [`Content::finish`](super::Content::finish).
    pub fn finish(self, code: Option<AppErrorCode>) -> TransferReceipt {
        self.ledger.finish(code)
    }
}

/// Refuses a stream that the peer must not open.
fn refuse(mut stream: NativeStream<'_>) {
    // The peer may have given up either direction already.
    let _closed = (
        stream.stop(AppErrorCode::Unsupported),
        stream.reset(AppErrorCode::Unsupported),
    );
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use bytes::Bytes;
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::AppErrorCode;
    use fluxlink_proto::assist::{AssistClaims, AssistKind, FetchRequest, ResourceHash};
    use fluxlink_proto::control::{ObservabilityEvent, SessionCloseReason, TransferReceipt};
    use fluxlink_proto::registry::{AppScope, StreamKind};
    use fluxlink_proto::ticket::{AuditTraceId, RelayTarget, SignedTicket, TicketFlags, TicketId};
    use noq::{ConnectionError, Runtime};
    use tokio::time::{sleep, timeout};

    use super::Assist;
    use crate::native::tests::{allow_all, ticket};
    use crate::native::{Fault, NativeEndpoint, NativeError, NativeSession, SessionGuards};
    use crate::rpk::Identity;
    use crate::{ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, SessionEvents};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const LIMIT: Duration = Duration::from_secs(5);

    /// Keeps the receipts and ignores all other events.
    #[derive(Default)]
    struct Receipts(Mutex<Vec<TransferReceipt>>);

    impl ObservabilitySink for Receipts {
        fn emit(&self, _: &ObservabilityEvent) {}

        fn emit_receipt(&self, receipt: &TransferReceipt) {
            if let Ok(mut receipts) = self.0.lock() {
                receipts.push(receipt.clone());
            }
        }
    }

    impl Receipts {
        fn take_one(&self) -> TestResult<TransferReceipt> {
            let mut receipts = self.0.lock().map_err(|_| "receipt lock")?;
            let receipt = receipts.pop().ok_or("no receipt")?;
            if receipts.is_empty() {
                Ok(receipt)
            } else {
                Err("more than one receipt".into())
            }
        }
    }

    /// The requester and the helper, whose records of claims outlive the sessions.
    struct Pair {
        requester: NativeEndpoint,
        helper: NativeEndpoint,
        receipts: Arc<Receipts>,
        relayed: bool,
    }

    impl Pair {
        fn new() -> TestResult<Self> {
            let receipts = Arc::new(Receipts::default());
            let requested = Arc::clone(&receipts);
            Ok(Self {
                requester: endpoint(1, requested)?,
                helper: endpoint(2, Arc::new(Receipts::default()))?,
                receipts,
                relayed: false,
            })
        }

        /// Its sessions take their route for a relayed one, and never find a direct one.
        fn relayed() -> TestResult<Self> {
            let receipts = Arc::new(Receipts::default());
            let requested = Arc::clone(&receipts);
            let initiator = Identity::from_seed([1; 32])?.peer_id();
            let endpoint = |seed: u8, sink, pin| -> TestResult<NativeEndpoint> {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
                Ok(NativeEndpoint::new(
                    noq::TokioRuntime.wrap_udp_socket(socket)?,
                    Identity::from_seed([seed; 32])?,
                    guards(sink),
                    PeerConnConfig::default(),
                    ConnectionPath::UdpRelay,
                    pin,
                )?)
            };
            Ok(Self {
                requester: endpoint(1, requested, None)?,
                helper: endpoint(2, Arc::new(Receipts::default()), Some(initiator))?,
                receipts,
                relayed: true,
            })
        }

        /// A match of its own for each `id`.
        async fn sessions(&self, id: u8, scope: AppScope) -> TestResult<[NativeSession; 2]> {
            self.sessions_at(self.helper.local_addr()?, id, scope).await
        }

        /// The requester reaches the helper at `address`.
        async fn sessions_at(
            &self,
            address: SocketAddr,
            id: u8,
            scope: AppScope,
        ) -> TestResult<[NativeSession; 2]> {
            let helper = Identity::from_seed([2; 32])?.peer_id();
            let mut payload = ticket(Identity::from_seed([1; 32])?.peer_id(), helper)?.payload;
            payload.ticket_id = TicketId([id; 16]);
            payload.audit_trace_id = AuditTraceId([id; 16]);
            payload.app_scope = scope;
            if !self.relayed {
                payload.flags = TicketFlags::empty();
                payload.relay_target = RelayTarget::Direct;
                payload.relay_instance = [0; 16];
                payload.relay_quota_bytes = 0;
            }
            if scope == AppScope::ASSIST {
                payload.binding = None;
                payload.app_claims = claims()?.encode().to_vec();
            }
            let key = SigningKey::from_bytes(&[9; 32]);
            let signed = SignedTicket::sign("issuer".into(), payload, &key);
            let connecting = async {
                tokio::try_join!(
                    self.requester.connect(address, helper, signed),
                    self.helper.accept()
                )
            };
            Ok(Box::pin(timeout(LIMIT, connecting)).await??.into())
        }
    }

    fn guards(sink: Arc<Receipts>) -> SessionGuards {
        SessionGuards {
            events: Some(Arc::new(SessionEvents::new(sink))),
            ..allow_all()
        }
    }

    fn endpoint(seed: u8, sink: Arc<Receipts>) -> TestResult<NativeEndpoint> {
        Ok(NativeEndpoint::from_udp(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            Identity::from_seed([seed; 32])?,
            guards(sink),
            PeerConnConfig::default(),
        )?)
    }

    fn claims() -> TestResult<AssistClaims> {
        Ok(AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([5; 32])?,
        })
    }

    fn request() -> FetchRequest {
        FetchRequest {
            total_bytes: 42,
            blocks: 0..1,
            version: Bytes::from_static(b"version"),
            resource: Bytes::from_static(b"resource"),
        }
    }

    /// Whether the peer has reset the stream because it does not support it.
    fn is_unsupported<T>(read: &Result<T, NativeError>) -> bool {
        matches!(
            read,
            Err(NativeError::RemoteReset(AppErrorCode::Unsupported))
        )
    }

    /// The next request that `helper` accepts, which has to be [`request`].
    async fn assert_request_arrives(helper: &Assist<'_>) -> TestResult {
        let mut stream = timeout(LIMIT, helper.accept()).await??;
        let message = timeout(LIMIT, stream.read_to_end(1024)).await??;
        assert_eq!(message, request().encode()?);
        stream.write_all(b"reply").await?;
        stream.finish()?;
        Ok(())
    }

    /// Forwards between the first sender and `helper`, until dropped.
    async fn forward(inside: tokio::net::UdpSocket, helper: SocketAddr) -> std::io::Result<()> {
        let outside = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let (mut up, mut down) = (vec![0; 65_536], vec![0; 65_536]);
        let mut requester = None;
        loop {
            tokio::select! {
                received = inside.recv_from(&mut up) => {
                    let (len, source) = received?;
                    requester = Some(source);
                    outside.send_to(up.get(..len).unwrap_or_default(), helper).await?;
                }
                received = outside.recv_from(&mut down) => {
                    let (len, _) = received?;
                    if let Some(requester) = requester {
                        inside.send_to(down.get(..len).unwrap_or_default(), requester).await?;
                    }
                }
            }
        }
    }

    #[tokio::test]
    async fn an_idle_session_lives_until_its_path_is_gone() -> TestResult {
        let pair = Pair::new()?;
        let inside = tokio::net::UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).await?;
        let address = inside.local_addr()?;
        let line = tokio::spawn(forward(inside, pair.helper.local_addr()?));
        let ends = pair.sessions_at(address, 1, AppScope::ASSIST).await?;
        // Longer than a silent one would live.
        sleep(Duration::from_secs(7)).await;
        assert!(ends.iter().all(|session| session.end_reason().is_none()));
        line.abort();
        for session in &ends {
            let waiting = async {
                while session.end_reason().is_none() {
                    sleep(Duration::from_millis(50)).await;
                }
            };
            timeout(Duration::from_secs(8), waiting).await?;
            let end = session.end_reason().ok_or("no end")?;
            assert_eq!(end.reason, SessionCloseReason::TransportLost);
            assert_eq!(end.error, Some(ConnectionError::TimedOut));
        }
        Ok(())
    }

    #[tokio::test]
    async fn the_ticket_assigns_the_roles() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let (requester, helper) = (near.assist()?, far.assist()?);
        assert_eq!(
            (requester.is_requester(), helper.is_requester()),
            (true, false)
        );
        for end in [&requester, &helper] {
            assert_eq!(end.claims().encode(), claims()?.encode());
        }
        let mut asking = timeout(LIMIT, requester.open(&request())).await??;
        assert_request_arrives(&helper).await?;
        assert_eq!(
            timeout(LIMIT, asking.read_to_end(64)).await??,
            b"reply".as_slice()
        );
        // The refusal is local, and the helper has asked for nothing.
        let refusal = timeout(LIMIT, helper.open(&request())).await?.err();
        assert!(
            matches!(
                refusal,
                Some(NativeError::Path(PathError::AuthorizationDenied { .. }))
            ),
            "{refusal:?}"
        );
        let receipt = helper.finish(None);
        assert_eq!(receipt.terminal_code.as_deref(), Some("OK_UNUSED"));
        Ok(())
    }

    #[tokio::test]
    async fn a_requester_resets_the_streams_of_a_helper() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let (requester, helper) = (near.assist()?, far.assist()?);
        for _ in 0..2 {
            let mut wrong = far.open().await?;
            wrong.write_all(&[StreamKind::Fetch.as_u8()]).await?;
            let refused = tokio::select! {
                accepted = requester.accept() => {
                    return Err(format!("the requester accepted {accepted:?}").into());
                }
                read = timeout(LIMIT, wrong.read_to_end(64)) => read?,
            };
            assert!(is_unsupported(&refused), "{refused:?}");
        }
        // The session goes on.
        let _asking = timeout(LIMIT, requester.open(&request())).await??;
        assert_request_arrives(&helper).await
    }

    #[tokio::test]
    async fn a_helper_skips_other_kinds_and_streams_without_one() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let (requester, helper) = (near.assist()?, far.assist()?);
        // The kind of P2SP, a probe and an invalid byte.
        let mut others = Vec::new();
        for kind in [StreamKind::Range.as_u8(), 0xE0, 0x00] {
            let mut other = near.open().await?;
            other.write_all(&[kind]).await?;
            others.push(other);
        }
        // The peer sees this one because of the later request, but never gets its kind.
        let _withheld = near.open().await?;
        let mut abandoned = near.open().await?;
        abandoned.reset(AppErrorCode::Unavailable)?;
        let _asking = timeout(LIMIT, requester.open(&request())).await??;
        assert_request_arrives(&helper).await?;
        for mut other in others {
            let refused = timeout(LIMIT, other.read_to_end(64)).await?;
            assert!(is_unsupported(&refused), "{refused:?}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_accept_loses_no_request() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let (requester, helper) = (near.assist()?, far.assist()?);
        // The later request makes the helper accept this one, whose kind is still missing when
        // the next call is cancelled.
        let mut asking = near.open().await?;
        let mut later = timeout(LIMIT, requester.open(&request())).await??;
        assert_request_arrives(&helper).await?;
        timeout(LIMIT, later.read_to_end(64)).await??;
        assert!(timeout(Duration::ZERO, helper.accept()).await.is_err());
        let mut message = vec![StreamKind::Fetch.as_u8()];
        message.extend(request().encode()?);
        asking.write_all(&message).await?;
        asking.finish()?;
        assert_request_arrives(&helper).await
    }

    #[tokio::test]
    async fn the_end_of_the_session_ends_both_calls() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let (requester, helper) = (near.assist()?, far.assist()?);
        let closing = async {
            sleep(Duration::from_millis(1)).await;
            far.close();
        };
        let (at_requester, at_helper, ()) = timeout(LIMIT, async {
            tokio::join!(requester.accept(), helper.accept(), closing)
        })
        .await?;
        assert!(at_requester.is_err() && at_helper.is_err());
        assert!(
            timeout(LIMIT, requester.open(&request())).await?.is_err(),
            "a request on an ended session"
        );
        Ok(())
    }

    #[tokio::test]
    async fn content_refuses_the_kind_of_an_assisted_fetch() -> TestResult {
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::P2SP).await?;
        let (asking, answering) = (near.content()?, far.content()?);
        assert!(near.assist().is_err());
        let mut wrong = asking.open_bi(StreamKind::Fetch, b"request").await?;
        let mut incoming = timeout(LIMIT, answering.accept_bi()).await??;
        assert_eq!(timeout(LIMIT, incoming.read_kind()).await??, None);
        let refused = timeout(LIMIT, wrong.read_to_end(64)).await?;
        assert!(is_unsupported(&refused), "{refused:?}");
        // The session goes on.
        let _request = asking.open_bi(StreamKind::Range, b"request").await?;
        let mut incoming = timeout(LIMIT, answering.accept_bi()).await??;
        let kind = timeout(LIMIT, incoming.read_kind()).await??;
        assert_eq!(kind, Some(StreamKind::Range));
        Ok(())
    }

    #[tokio::test]
    async fn only_a_helper_that_was_asked_can_have_refused() -> TestResult {
        let request = request();
        // The helper leaves while the requester still waits for a direct route.
        let pair = Pair::relayed()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let assist = near.assist()?;
        let calls = async { tokio::join!(biased; assist.open(&request), async { far.close() }) };
        let (opened, ()) = timeout(LIMIT, calls).await?;
        assert!(opened.is_err(), "{opened:?}");
        assist.blame(Fault::Refused);
        assist.finish(None);
        let receipt = pair.receipts.take_one()?;
        assert_eq!(receipt.terminal_code.as_deref(), Some("OK_UNUSED"));
        assert_eq!(receipt.duration_ms, 0);

        // It leaves in the same way, but after the request.
        let pair = Pair::new()?;
        let [near, far] = pair.sessions(1, AppScope::ASSIST).await?;
        let assist = near.assist()?;
        let mut asking = timeout(LIMIT, assist.open(&request)).await??;
        let calls = async { tokio::join!(biased; asking.read_to_end(64), async { far.close() }) };
        let (reply, ()) = timeout(LIMIT, calls).await?;
        assert!(reply.is_err(), "{reply:?}");
        assist.blame(Fault::Refused);
        assist.finish(None);
        let receipt = pair.receipts.take_one()?;
        assert_eq!(receipt.terminal_code.as_deref(), Some("ERR_UNAVAILABLE"));
        Ok(())
    }

    /// What happens on a claimed fetch before it ends.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Ask,
        /// This end uploads to the peer.
        Send,
        Deliver,
        Blame(Fault),
    }

    /// The same codes as for content, unless the peer was never asked.
    #[tokio::test]
    async fn the_receipt_follows_the_rules_of_content() -> TestResult {
        use Fault::{BadBlock, Refused, Stalled};
        use Step::{Ask, Blame, Deliver, Send};
        type Code = Option<&'static str>;
        const UNUSED: Code = Some("OK_UNUSED");
        const SENT_ONLY: Code = Some("OK_SENT_ONLY");
        const REFUSED: Code = Some("ERR_UNAVAILABLE");
        const STALLED: Code = Some("ERR_STALLED");
        const BAD_BLOCK: Code = Some("ERR_BAD_BLOCK");
        const ABORTED: Code = Some("ERR_ABORTED");
        // The codes after finishing and after a drop.
        let cases: [(&[Step], Code, Code); 11] = [
            (&[], UNUSED, UNUSED),
            (&[Send], SENT_ONLY, SENT_ONLY),
            (&[Ask], None, ABORTED),
            (&[Ask, Deliver], None, ABORTED),
            (&[Ask, Blame(Refused)], REFUSED, REFUSED),
            (&[Blame(Refused)], UNUSED, UNUSED),
            (&[Send, Blame(Refused)], SENT_ONLY, SENT_ONLY),
            (&[Deliver, Blame(Refused)], None, ABORTED),
            (&[Deliver, Blame(Stalled)], STALLED, STALLED),
            (&[Blame(Stalled), Deliver], None, ABORTED),
            (&[Blame(BadBlock), Deliver], BAD_BLOCK, BAD_BLOCK),
        ];
        let pair = Pair::new()?;
        let mut id = 0_u8;
        for (steps, finished, dropped) in cases {
            for (finishing, expected) in [(true, finished), (false, dropped)] {
                id = id.saturating_add(1);
                let [near, _far] = pair.sessions(id, AppScope::ASSIST).await?;
                let assist = near.assist()?;
                for step in steps {
                    match *step {
                        Ask => drop(timeout(LIMIT, assist.open(&request())).await??),
                        Send => assist.count_sent(1),
                        Deliver => assist.count_verified(1),
                        Blame(fault) => assist.blame(fault),
                    }
                }
                if finishing {
                    assist.finish(None);
                } else {
                    drop(assist);
                }
                let receipt = pair.receipts.take_one()?;
                let code = receipt.terminal_code.as_deref();
                assert_eq!(code, expected, "{steps:?}, finishing: {finishing}");
                assert_eq!(receipt.content_id, None);
                assert_eq!(receipt.ticket_id, TicketId([id; 16]));
                assert!(matches!(near.assist(), Err(NativeError::ContentClaimed)));
            }
        }
        let [near, far] = pair.sessions(100, AppScope::ASSIST).await?;
        // A helper is there to send.
        let assist = far.assist()?;
        assist.count_sent(1);
        assert_eq!(assist.finish(None).terminal_code, None);
        // What this end has confirmed itself comes first.
        let assist = near.assist()?;
        assist.blame(BadBlock);
        let receipt = assist.finish(Some(AppErrorCode::PolicyDenied));
        assert_eq!(receipt.terminal_code.as_deref(), Some("ERR_POLICY_DENIED"));
        Ok(())
    }
}
