//! Assisted fetching over real loopback sessions with scope 5 tickets.

#[expect(dead_code, reason = "only the benchmark counts what the link delivers")]
#[path = "../examples/fluxlink-bench/link.rs"]
mod link;
#[path = "assist/rates.rs"]
mod rates;

use std::future::{pending, poll_fn};
use std::net::{Ipv4Addr, UdpSocket};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::task::Poll;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::ws_relay::Bytes;
use fluxlink_path::{
    AuthDecision, ConnectionPath, ObservabilitySink, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, SessionEvents, build_endpoint_config, build_transport_config,
    rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::assist::{
    AssistClaims, AssistKind, FetchRequest, MAX_FETCH_REQUEST_BYTES, RefusalCode, ResourceHash,
    STATUS_BLOCKS,
};
use fluxlink_proto::blocks::{BlockLayout, merge_root};
use fluxlink_proto::control::{ContentId, ObservabilityEvent, SessionCloseReason, TransferReceipt};
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_sock::DefaultNetworkPolicy;
use fluxlink_xfer::assist::{
    AssistError, AssistOrigin, AssistSession, OriginBody, OriginFailed, OriginRefusal,
};
use fluxlink_xfer::compute_outboard;
use tokio::sync::{Barrier, Notify};
use tokio::time::{sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const LIMIT: Duration = Duration::from_secs(20);
/// Less than any deadline of the library, so nothing but the event itself can end the wait.
const PROMPT: Duration = Duration::from_secs(4);
const MIB: usize = 1 << 20;
/// Six whole blocks and a short one.
const TOTAL: usize = 6 * MIB + TAIL;
const TAIL: usize = 77;
/// The short block.
const LAST: Range<u32> = 6..7;
const PIECE: usize = 100_003;

/// Versions, which are opaque to the library. An [`Origin`] serves the first one completely
/// and does what its test wants for the other one.
const PLAIN: &[u8] = b"plain";
const ODD: &[u8] = b"odd";

const REQUESTER: u8 = 1;
const HELPER: u8 = 2;
const ISSUER: [u8; 32] = [9; 32];

/// The policy and the receipts of one end.
struct Trust {
    issuer: VerifyingKey,
    revoked: AtomicBool,
    receipts: Mutex<Vec<TransferReceipt>>,
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, _: PeerId) -> AuthDecision {
        if ticket.verify(&self.issuer).is_ok() && ticket.payload.assist_claims().is_ok() {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "invalid assist grant".into(),
            }
        }
    }
}

impl PolicyGuard for Trust {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        if self.revoked.load(Ordering::Acquire) {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "ticket revoked".into(),
            }
        } else {
            PolicyDecision::Allow
        }
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

impl ObservabilitySink for Trust {
    fn emit(&self, _: &ObservabilityEvent) {}

    fn emit_receipt(&self, receipt: &TransferReceipt) {
        if let Ok(mut receipts) = self.receipts.lock() {
            receipts.push(receipt.clone());
        }
    }
}

struct Host {
    endpoint: NativeEndpoint,
    trust: Arc<Trust>,
    peer: PeerId,
}

impl Host {
    fn new(seed: u8) -> TestResult<Self> {
        Self::with(seed, PeerConnConfig::default())
    }

    fn with(seed: u8, config: PeerConnConfig) -> TestResult<Self> {
        let identity = Identity::from_seed([seed; 32])?;
        let peer = identity.peer_id();
        let trust = Arc::new(Trust {
            issuer: SigningKey::from_bytes(&ISSUER).verifying_key(),
            revoked: AtomicBool::new(false),
            receipts: Mutex::default(),
        });
        let policy = Arc::clone(&trust);
        let authorizer = Arc::clone(&trust);
        let sink = Arc::clone(&trust);
        let endpoint = NativeEndpoint::from_udp(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            identity,
            SessionGuards {
                network: Arc::new(DefaultNetworkPolicy),
                policy,
                authorizer,
                min_policy_epoch: 1,
                events: Some(Arc::new(SessionEvents::new(sink))),
            },
            config,
        )?;
        Ok(Self {
            endpoint,
            trust,
            peer,
        })
    }

    fn receipts(&self) -> TestResult<Vec<TransferReceipt>> {
        Ok(self.trust.receipts.lock().map_err(|_| "receipts")?.clone())
    }
}

/// A ticket of the match `trace`. Its lifetime in seconds distinguishes a renewal.
fn grant(
    trace: u8,
    initiator_pk: PeerId,
    responder_pk: PeerId,
    lifetime: u8,
) -> TestResult<SignedTicket> {
    grant_file(5, trace, initiator_pk, responder_pk, lifetime)
}

/// As [`grant`], for another file.
fn grant_file(
    file: u8,
    trace: u8,
    initiator_pk: PeerId,
    responder_pk: PeerId,
    lifetime: u8,
) -> TestResult<SignedTicket> {
    let claims = AssistClaims {
        kind: AssistKind::OwnDevices,
        resource: ResourceHash::new([file; 32])?,
    };
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(SignedTicket::sign(
        "lab".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([lifetime; 16]),
            audit_trace_id: AuditTraceId([trace; 16]),
            app_id: 1,
            app_scope: AppScope::ASSIST,
            app_claims: claims.encode().to_vec(),
            policy_epoch: 1,
            flags: TicketFlags::ALLOW_REFRESH.union(TicketFlags::ALLOW_ROLE_REVERSAL),
            initiator_pk,
            responder_pk,
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: 0,
            issued_at: now.saturating_sub(1),
            expires_at: now.saturating_add(lifetime.into()),
            binding: None,
        },
        &SigningKey::from_bytes(&ISSUER),
    ))
}

/// The session of the requester first.
async fn connect(requester: &Host, helper: &Host) -> TestResult<[NativeSession; 2]> {
    let ticket = grant(1, requester.peer, helper.peer, 90)?;
    let address = helper.endpoint.local_addr()?;
    let connecting = async {
        tokio::try_join!(
            requester.endpoint.connect(address, helper.peer, ticket),
            helper.endpoint.accept()
        )
    };
    Ok(Box::pin(timeout(LIMIT, connecting)).await??.into())
}

/// Dials `host` with the identity of `seed` and passes admission. It then writes what the
/// library's own peer never would. Keep the endpoint with its connection.
async fn raw_peer(
    host: &Host,
    seed: u8,
    ticket: &SignedTicket,
) -> TestResult<(noq::Endpoint, noq::Connection, NativeSession)> {
    let raw = noq::Endpoint::new(
        build_endpoint_config(),
        None,
        UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
        Arc::new(noq::TokioRuntime),
    )?;
    let transport = build_transport_config(true, ConnectionPath::Direct)?;
    let connecting = raw.connect_with(
        Identity::from_seed([seed; 32])?.client_config(host.peer, transport)?,
        host.endpoint.local_addr()?,
        &rpk_sni_for_peer(host.peer)?.to_str(),
    )?;
    let presenting = async {
        let connection = connecting.await?;
        let (mut admission, mut answer) = connection.open_bi().await?;
        admission.write_all(&ticket.encode()).await?;
        admission.finish()?;
        let acknowledgement = answer.read_to_end(64).await?;
        assert_eq!(acknowledgement.len(), 32);
        TestResult::Ok(connection)
    };
    let accepting = async { Ok(host.endpoint.accept().await?) };
    let both = async { tokio::try_join!(presenting, accepting) };
    let (connection, session) = Box::pin(timeout(LIMIT, both)).await??;
    Ok((raw, connection, session))
}

/// No two blocks are equal.
fn file() -> Bytes {
    let mut data = (1..=251_u8).collect::<Vec<_>>().repeat(TOTAL.div_ceil(251));
    data.truncate(TOTAL);
    data.into()
}

fn request(blocks: Range<u32>, version: &'static [u8]) -> FetchRequest {
    FetchRequest {
        total_bytes: TOTAL as u64,
        blocks,
        version: Bytes::from_static(version),
        resource: Bytes::from_static(b"file"),
    }
}

/// What the body of an [`ODD`] request does after [`Origin::limit`] bytes.
#[derive(Debug, Clone, Copy)]
enum Then {
    End,
    Fail,
    Hang,
    /// Waits for [`Origin::resume`] and delivers the rest.
    Pause,
}

struct Origin {
    data: Bytes,
    limit: usize,
    then: Then,
    /// The answer to [`ODD`] requests, instead of a body.
    refusal: Option<OriginRefusal>,
    /// Opens the bodies only once so many requests are being served.
    gate: Barrier,
    resume: Notify,
    /// A body was dropped.
    closed: Notify,
}

impl Origin {
    fn new(limit: usize, then: Then) -> Self {
        Self {
            data: file(),
            limit,
            then,
            refusal: None,
            gate: Barrier::new(1),
            resume: Notify::new(),
            closed: Notify::new(),
        }
    }

    fn plain() -> Self {
        Self::new(0, Then::End)
    }
}

struct Body<'a> {
    origin: &'a Origin,
    rest: Bytes,
    /// Bytes until the special behavior.
    left: Option<usize>,
}

impl Drop for Body<'_> {
    fn drop(&mut self) {
        self.origin.closed.notify_one();
    }
}

impl<'a> AssistOrigin for &'a Origin {
    type Body = Body<'a>;

    async fn open(
        &self,
        granted: &AssistClaims,
        request: &FetchRequest,
    ) -> Result<Self::Body, OriginRefusal> {
        let origin = *self;
        // Stands for the hash of the resource.
        if granted.resource.as_bytes() != &[5; 32] || request.resource.as_ref() != b"file" {
            return Err(RefusalCode::Policy.into());
        }
        let odd = request.version.as_ref() == ODD;
        if let Some(refusal) = origin.refusal.filter(|_| odd) {
            return Err(refusal);
        }
        let _leader = origin.gate.wait().await;
        Ok(Body {
            origin,
            rest: part(&origin.data, &request.blocks).ok_or(RefusalCode::NotDivisible)?,
            left: odd.then_some(origin.limit),
        })
    }
}

impl OriginBody for Body<'_> {
    async fn next(&mut self) -> Result<Option<Bytes>, OriginFailed> {
        if self.left == Some(0) {
            match self.origin.then {
                Then::End => return Ok(None),
                Then::Fail => return Err(OriginFailed),
                Then::Hang => pending().await,
                Then::Pause => self.origin.resume.notified().await,
            }
            self.left = None;
        }
        let len = PIECE
            .min(self.rest.len())
            .min(self.left.unwrap_or(usize::MAX));
        self.left = self.left.map(|left| left.saturating_sub(len));
        Ok((len > 0).then(|| self.rest.split_to(len)))
    }
}

/// The bytes of `blocks`.
fn part(data: &Bytes, blocks: &Range<u32>) -> Option<Bytes> {
    let layout = BlockLayout::new(data.len() as u64).ok()?;
    let start = layout.span(blocks.start)?.start;
    let end = layout.span(blocks.end.checked_sub(1)?)?.end;
    Some(data.slice(usize::try_from(start).ok()?..usize::try_from(end).ok()?))
}

/// Fetches `blocks` completely and takes them into the result.
async fn collect(
    session: &AssistSession<'_>,
    blocks: Range<u32>,
    version: &'static [u8],
) -> TestResult<Vec<u8>> {
    let layout = BlockLayout::new(TOTAL as u64)?;
    let first = layout.span(blocks.start).ok_or("no such block")?.start;
    let mut expected = blocks.clone();
    let mut stream = session.fetch(request(blocks, version)).await?;
    let mut bytes = Vec::new();
    while let Some(received) = stream.next().await? {
        let span = layout.span(received.block).ok_or("no such block")?;
        let position = first.saturating_add(bytes.len() as u64);
        assert_eq!(span.start.saturating_add(received.offset), position);
        bytes.extend_from_slice(&received.data);
        if received.completed.is_some() {
            assert_eq!(expected.next(), Some(received.block));
            session.accepted(span.end.saturating_sub(span.start));
        }
    }
    assert!(expected.is_empty(), "{expected:?} are missing");
    Ok(bytes)
}

/// Runs `work` while `helper` serves from `origin`, whose session must not end before.
async fn with_helper<T>(
    helper: &AssistSession<'_>,
    origin: &Origin,
    work: impl Future<Output = TestResult<T>>,
) -> TestResult<T> {
    Box::pin(timeout(LIMIT, async {
        tokio::select! {
            served = helper.serve(&origin) => Err(format!("serving ended: {served:?}").into()),
            result = work => result,
        }
    }))
    .await?
}

/// Runs all of them at once within this task.
async fn join_all<T, F: Future<Output = TestResult<T>>>(
    work: impl IntoIterator<Item = F>,
) -> TestResult<Vec<T>> {
    let mut running: Vec<_> = work.into_iter().map(|one| (Box::pin(one), None)).collect();
    poll_fn(|cx| {
        let mut waiting = false;
        for (one, done) in &mut running {
            if done.is_some() {
                continue;
            }
            match one.as_mut().poll(cx) {
                Poll::Ready(result) => *done = Some(result?),
                Poll::Pending => waiting = true,
            }
        }
        if waiting {
            Poll::Pending
        } else {
            Poll::Ready(TestResult::Ok(()))
        }
    })
    .await?;
    Ok(running.into_iter().filter_map(|(_, done)| done).collect())
}

#[tokio::test]
async fn many_ranges_of_one_session_arrive_at_the_same_time() -> TestResult {
    const SMALL: usize = 100;
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let mut ranges = vec![0..2, 2..3, 3..7];
    ranges.resize(ranges.len().saturating_add(SMALL), LAST);
    let mut origin = Origin::plain();
    // No body starts before the helper has accepted all requests.
    origin.gate = Barrier::new(ranges.len());

    let fetches = ranges
        .iter()
        .map(|blocks| collect(&requester, blocks.clone(), PLAIN));
    let results = with_helper(&helper, &origin, join_all(fetches)).await?;
    assert_eq!(results.len(), ranges.len());
    for (blocks, result) in ranges.iter().zip(results) {
        let expected = part(&origin.data, blocks).ok_or("no such blocks")?;
        assert!(result == expected, "blocks {blocks:?} differ");
    }
    let bytes = u64::try_from(TOTAL.saturating_add(SMALL.saturating_mul(TAIL)))?;
    assert_eq!(requester.totals().verified_bytes, bytes);
    assert_eq!(helper.totals().sent_bytes, bytes);
    Ok(())
}

#[tokio::test]
async fn chain_values_of_all_blocks_give_the_root_of_the_file() -> TestResult {
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let origin = Origin::plain();
    let values = with_helper(&helper, &origin, async {
        let mut stream = requester.fetch(request(0..7, PLAIN)).await?;
        let mut values = Vec::new();
        while let Some(received) = stream.next().await? {
            values.extend(received.completed);
        }
        Ok(values)
    })
    .await?;
    let root = merge_root(&BlockLayout::new(TOTAL as u64)?, &values)?;
    assert_eq!(root, compute_outboard(&origin.data)?.0.blake3_root_hash);
    Ok(())
}

#[tokio::test]
async fn truncating_ends_the_origin_body_at_once_and_keeps_the_session() -> TestResult {
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let origin = Origin::new(1_000, Then::Hang);
    let tail = with_helper(&helper, &origin, async {
        for explicit in [true, false] {
            let mut stream = requester.fetch(request(0..7, ODD)).await?;
            assert!(stream.next().await?.is_some());
            if explicit {
                stream.truncate();
            } else {
                drop(stream);
            }
            timeout(PROMPT, origin.closed.notified()).await?;
        }
        collect(&requester, LAST, PLAIN).await
    })
    .await?;
    assert_eq!(tail, part(&origin.data, &LAST).ok_or("no tail")?);
    // Only what the origin had delivered, and nobody is to blame for the rest.
    assert_eq!(helper.finish(None).sent_bytes, 2_000 + TAIL as u64);
    assert_eq!(requester.finish(None).terminal_code, None);
    Ok(())
}

#[tokio::test]
async fn a_reply_that_breaks_off_ends_with_fin_only_between_blocks() -> TestResult {
    for then in [Then::End, Then::Fail] {
        let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
        let [asking, serving] = connect(&near, &far).await?;
        let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
        let origin = Origin::new(2 * MIB, then);
        with_helper(&helper, &origin, async {
            let mut stream = requester.fetch(request(1..7, ODD)).await?;
            let mut completed = Vec::new();
            while let Some(received) = stream.next().await? {
                completed.extend(received.completed.map(|_| received.block));
            }
            assert_eq!(completed, [1, 2], "{then:?}");
            assert!(stream.next().await?.is_none());
            Ok(())
        })
        .await?;

        let origin = Origin::new(MIB + 5, then);
        with_helper(&helper, &origin, async {
            let mut stream = requester.fetch(request(0..7, ODD)).await?;
            let error = loop {
                match stream.next().await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err("a block was cut short unnoticed".into()),
                    Err(error) => break error,
                }
            };
            assert!(
                matches!(error, AssistError::RemoteReset(AppErrorCode::Unavailable)),
                "{error}"
            );
            Ok(())
        })
        .await?;
        // It is the origin that broke off, not the helper.
        assert_eq!(requester.finish(None).terminal_code, None, "{then:?}");
    }
    Ok(())
}

#[tokio::test]
async fn refusals_arrive_with_their_code_and_delay() -> TestResult {
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    for (code, delay) in [
        (RefusalCode::NotDivisible, None),
        (RefusalCode::Changed, None),
        (RefusalCode::OriginDenied, None),
        (RefusalCode::OriginBusy, Some(Duration::from_secs(30))),
        (RefusalCode::OriginUnreachable, None),
        (RefusalCode::Busy, Some(Duration::from_secs(1))),
        (RefusalCode::Policy, None),
        (RefusalCode::Quota, Some(Duration::from_secs(3600))),
    ] {
        let mut origin = Origin::plain();
        origin.refusal = Some(OriginRefusal {
            code,
            retry_after: delay,
        });
        let error = with_helper(&helper, &origin, async {
            Ok(requester.fetch(request(0..7, ODD)).await.err())
        })
        .await?
        .ok_or("not refused")?;
        assert_eq!(error.retry_after(), delay);
        assert!(
            matches!(error, AssistError::Refused(refusal) if refusal.code == Some(code)),
            "{code:?} arrived as {error}"
        );
    }

    // Another resource than the ticket grants. The session is still of use afterwards.
    let origin = Origin::plain();
    with_helper(&helper, &origin, async {
        let mut other = request(LAST, PLAIN);
        other.resource = Bytes::from_static(b"other");
        let error = requester.fetch(other).await.err().ok_or("not refused")?;
        assert!(
            matches!(error, AssistError::Refused(refusal) if refusal.code == Some(RefusalCode::Policy)),
            "{error}"
        );
        collect(&requester, LAST, PLAIN).await
    })
    .await?;
    assert_eq!(helper.finish(None).sent_bytes, TAIL as u64);
    Ok(())
}

#[tokio::test]
async fn a_session_that_ends_inside_a_block_blames_only_the_end_that_left() -> TestResult {
    for helper_leaves in [true, false] {
        let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
        let [asking, serving] = connect(&near, &far).await?;
        let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
        let origin = Origin::new(5, Then::Hang);
        let shared = &origin;
        let fetching = async {
            let mut stream = requester.fetch(request(0..7, ODD)).await?;
            let received = stream.next().await?.ok_or("no data")?;
            assert_eq!(received.completed, None);
            let leaving = if helper_leaves { &serving } else { &asking };
            leaving.close();
            loop {
                match stream.next().await {
                    Ok(Some(_)) => {}
                    Ok(None) => return Err("the end passed for a normal one".into()),
                    Err(error) => return TestResult::Ok(error),
                }
            }
        };
        let both = async { tokio::join!(helper.serve(&shared), fetching) };
        let (served, error) = Box::pin(timeout(PROMPT, both)).await?;
        served?;
        let error = error?;
        assert!(
            matches!(error, AssistError::Native(NativeError::Connection(_))),
            "{error}"
        );
        timeout(PROMPT, origin.closed.notified()).await?;
        assert_eq!(
            requester.finish(None).terminal_code.as_deref(),
            helper_leaves.then_some("ERR_UNAVAILABLE")
        );
        assert_eq!(helper.finish(None).terminal_code, None);
    }
    Ok(())
}

/// The error of reading a stream that the library has reset.
fn reset(code: AppErrorCode) -> Result<Vec<u8>, noq::ReadToEndError> {
    Err(noq::ReadToEndError::Read(noq::ReadError::Reset(
        noq::VarInt::from_u32(code.as_u32()),
    )))
}

#[tokio::test]
async fn a_helper_that_opens_a_stream_is_refused_while_its_reply_goes_on() -> TestResult {
    let near = Host::new(REQUESTER)?;
    // The ticket assigns the roles, no matter who dials.
    let helper = Identity::from_seed([HELPER; 32])?.peer_id();
    let ticket = grant(1, near.peer, helper, 90)?;
    let (_raw, connection, session) = raw_peer(&near, HELPER, &ticket).await?;
    let requester = AssistSession::new(&session)?;
    let tail = part(&file(), &LAST).ok_or("no tail")?;
    let answering = async {
        let (mut reply, mut asked) = connection.accept_bi().await?;
        let message = asked
            .read_to_end(MAX_FETCH_REQUEST_BYTES.saturating_add(1))
            .await?;
        assert_eq!(message.first(), Some(&StreamKind::Fetch.as_u8()));
        for kind in [StreamKind::Fetch, StreamKind::Range] {
            let (mut send, mut recv) = connection.open_bi().await?;
            send.write_all(&[kind.as_u8()]).await?;
            assert_eq!(
                recv.read_to_end(1).await,
                reset(AppErrorCode::Unsupported),
                "{kind:?}"
            );
        }
        reply.write_all(&[STATUS_BLOCKS]).await?;
        reply.write_all(&tail).await?;
        reply.finish()?;
        reply.stopped().await?;
        TestResult::Ok(())
    };
    let both = async { tokio::try_join!(collect(&requester, LAST, PLAIN), answering) };
    let (fetched, ()) = Box::pin(timeout(LIMIT, both)).await??;
    assert_eq!(fetched, tail);
    assert!(matches!(
        requester.serve(&&Origin::plain()).await,
        Err(AssistError::NotHelper)
    ));
    Ok(())
}

#[tokio::test]
async fn a_helper_refuses_ranges_and_bad_requests_and_goes_on() -> TestResult {
    let far = Host::new(HELPER)?;
    let requester = Identity::from_seed([REQUESTER; 32])?.peer_id();
    let ticket = grant(1, requester, far.peer, 90)?;
    let (_raw, connection, session) = raw_peer(&far, REQUESTER, &ticket).await?;
    let helper = AssistSession::new(&session)?;
    let origin = Origin::plain();
    let ask = async |message: &[u8]| {
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(message).await?;
        send.finish()?;
        TestResult::Ok(recv.read_to_end(TAIL.saturating_add(1)).await)
    };
    with_helper(&helper, &origin, async {
        let (range, fetch) = (StreamKind::Range.as_u8(), StreamKind::Fetch.as_u8());
        assert_eq!(ask(&[range]).await?, reset(AppErrorCode::Unsupported));
        assert_eq!(
            ask(&[fetch, 1, 2]).await?,
            reset(AppErrorCode::PolicyDenied)
        );
        let mut message = vec![fetch];
        message.extend(request(LAST, PLAIN).encode()?);
        let mut expected = vec![STATUS_BLOCKS];
        expected.extend_from_slice(&part(&origin.data, &LAST).ok_or("no tail")?);
        assert_eq!(ask(&message).await?, Ok(expected));
        Ok(())
    })
    .await?;
    // Status bytes and refused streams are not payload.
    assert_eq!(helper.finish(None).sent_bytes, TAIL as u64);
    Ok(())
}

#[tokio::test]
async fn revoking_the_ticket_ends_a_running_fetch_on_both_ends() -> TestResult {
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let origin = Origin::new(5, Then::Hang);
    let shared = &origin;
    let fetching = async {
        let mut stream = requester.fetch(request(0..7, ODD)).await?;
        assert!(stream.next().await?.is_some());
        near.trust.revoked.store(true, Ordering::Release);
        assert!(stream.next().await.is_err());
        assert!(requester.fetch(request(LAST, PLAIN)).await.is_err());
        TestResult::Ok(())
    };
    let both = async { tokio::join!(helper.serve(&shared), fetching) };
    let (served, fetched) = Box::pin(timeout(PROMPT, both)).await?;
    fetched?;
    assert!(served.is_err(), "a denial is no ordinary end");
    let code = AppErrorCode::PolicyDenied;
    assert_eq!(
        asking.end_reason().map(|end| end.reason),
        Some(SessionCloseReason::Denied(code))
    );
    assert_eq!(
        serving.end_reason().map(|end| end.reason),
        Some(SessionCloseReason::PeerClosed(Some(code)))
    );
    timeout(PROMPT, origin.closed.notified()).await?;
    // This end has ended it, so the helper is not to blame.
    assert_eq!(requester.finish(None).terminal_code, None);
    Ok(())
}

#[tokio::test]
async fn a_renewal_carries_a_transfer_and_both_receipts_agree() -> TestResult {
    let (near, far) = (Host::new(REQUESTER)?, Host::new(HELPER)?);
    let [asking, serving] = connect(&near, &far).await?;
    let (requester, helper) = (AssistSession::new(&asking)?, AssistSession::new(&serving)?);
    let origin = Origin::new(3 * MIB + 9, Then::Pause);
    let next = grant(1, near.peer, far.peer, 120)?;
    let renewed = next.payload.ticket_id;
    let renewing = async {
        // The body waits in the middle of a block until both ends have the new ticket.
        while helper.totals().sent_bytes < 3 * MIB as u64 + 9 {
            sleep(Duration::from_millis(1)).await;
        }
        asking.renew(next).await?;
        assert_eq!(serving.ticket()?.payload.ticket_id, renewed);
        origin.resume.notify_one();
        TestResult::Ok(())
    };
    let fetched = with_helper(&helper, &origin, async {
        let (fetched, ()) = tokio::try_join!(collect(&requester, 0..7, ODD), renewing)?;
        Ok(fetched)
    })
    .await?;
    assert!(fetched == origin.data, "the file differs");

    let (asked, sent) = (requester.finish(None), helper.finish(None));
    for (receipt, host, other) in [(&asked, &near, &far), (&sent, &far, &near)] {
        let written = host.receipts()?;
        assert_eq!(written, std::slice::from_ref(receipt), "exactly one");
        assert_eq!(receipt.local_peer, host.peer);
        assert_eq!(receipt.remote_peer, other.peer);
        assert_eq!(receipt.audit_trace_id, AuditTraceId([1; 16]));
        assert_eq!(receipt.ticket_id, TicketId([90; 16]), "the first ticket");
        assert_eq!(receipt.content_id, None);
        assert_eq!(receipt.terminal_code, None);
    }
    let total = TOTAL as u64;
    assert_eq!((asked.verified_bytes, asked.sent_bytes), (total, 0));
    assert_eq!((sent.verified_bytes, sent.sent_bytes), (0, total));
    Ok(())
}

#[tokio::test]
async fn one_requester_uses_forty_helpers_at_once() -> TestResult {
    const HELPERS: u8 = 40;
    let near = Host::new(REQUESTER)?;
    let mut origin = Origin::plain();
    // No helper sends anything before all of them have a request.
    origin.gate = Barrier::new(HELPERS.into());
    let mut links = Vec::new();
    for index in 0..HELPERS {
        let far = Host::new(index.saturating_add(100))?;
        let trace = index.saturating_add(1);
        let ticket = grant(trace, near.peer, far.peer, 90)?;
        let address = far.endpoint.local_addr()?;
        let connecting = async {
            tokio::try_join!(
                near.endpoint.connect(address, far.peer, ticket),
                far.endpoint.accept()
            )
        };
        let sessions = Box::pin(timeout(LIMIT, connecting)).await??;
        links.push((far, sessions));
    }
    let origin = &origin;
    let fetches = links
        .iter()
        .zip(0_u32..)
        .map(|((_, (asking, serving)), index)| async move {
            let (requester, helper) = (AssistSession::new(asking)?, AssistSession::new(serving)?);
            let fetched = with_helper(&helper, origin, collect(&requester, LAST, PLAIN)).await?;
            let expected = part(&origin.data, &LAST).ok_or("no tail")?;
            assert!(fetched == expected, "helper {index} differs");
            TestResult::Ok(helper.finish(None).sent_bytes)
        });
    let sent = join_all(fetches).await?;
    assert_eq!(sent, vec![TAIL as u64; HELPERS.into()]);
    Ok(())
}
