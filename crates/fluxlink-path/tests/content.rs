//! What a session may carry depends on the scope of its ticket. A P2SP ticket and its renewals
//! are one match, which is good for one transfer.

use std::future::pending;
use std::io::ErrorKind;
use std::net::{Ipv4Addr, UdpSocket};
use std::panic::{AssertUnwindSafe, catch_unwind, resume_unwind};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use fluxlink_path::native::{Fault, NativeEndpoint, NativeError, NativeSession, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
    SessionAuthorizer, SessionEvents,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, ObservabilityEvent, TERMINAL_ABORTED, TransferReceipt};
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_sock::DefaultNetworkPolicy;
use tokio::time::{sleep, timeout};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const CLIENT: u8 = 1;
const SERVER: u8 = 2;
const ISSUER: u8 = 3;
const LIMIT: Duration = Duration::from_secs(5);
const BINDING: ContentBinding = ContentBinding {
    content_id: ContentId {
        blake3_root_hash: [6; 32],
        total_bytes: 42,
    },
    mapping_id: [7; 16],
};
/// The match of every ticket that does not name another one.
const MATCH: AuditTraceId = AuditTraceId([4; 16]);

/// Allows everything.
struct Host;

impl SessionAuthorizer for Host {
    fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
        AuthDecision::Allow
    }
}

impl PolicyGuard for Host {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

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

fn signer(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(signer(seed).verifying_key().to_bytes())
}

fn ticket(id: u8, app_scope: AppScope) -> TestResult<SignedTicket> {
    ticket_of(MATCH, id, app_scope)
}

/// A ticket with a higher `id` can renew one with a lower of the same match.
fn ticket_of(trace: AuditTraceId, id: u8, app_scope: AppScope) -> TestResult<SignedTicket> {
    let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
    Ok(SignedTicket::sign(
        "issuer".into(),
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([id; 16]),
            audit_trace_id: trace,
            app_id: 1,
            policy_epoch: 0,
            flags: TicketFlags::ALLOW_REFRESH,
            initiator_pk: peer(CLIENT),
            responder_pk: peer(SERVER),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            punch_budget: 0,
            issued_at: now,
            expires_at: now.saturating_add(90).saturating_add(id.into()),
            app_scope,
            app_claims: Vec::new(),
            binding: Some(BINDING),
        },
        &signer(ISSUER),
    ))
}

/// One end. Its endpoint and its record of claims outlive the sessions.
struct Node {
    endpoint: NativeEndpoint,
    events: Option<Arc<SessionEvents>>,
    receipts: Arc<Receipts>,
}

impl Node {
    fn new(seed: u8, sink: bool) -> TestResult<Self> {
        let receipts = Arc::new(Receipts::default());
        let events = sink.then(|| {
            let sink = Arc::clone(&receipts);
            Arc::new(SessionEvents::new(sink))
        });
        let guards = SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            policy: Arc::new(Host),
            authorizer: Arc::new(Host),
            min_policy_epoch: 0,
            events: events.clone(),
        };
        Ok(Self {
            endpoint: NativeEndpoint::from_udp(
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
                Identity::from_seed([seed; 32])?,
                guards,
                PeerConnConfig::default(),
            )?,
            events,
            receipts,
        })
    }

    fn take_receipts(&self) -> TestResult<Vec<TransferReceipt>> {
        let mut receipts = self.receipts.0.lock().map_err(|_| "receipt lock")?;
        Ok(std::mem::take(&mut *receipts))
    }
}

/// The client and the server. `sinks` tells which of them have an event sink.
fn nodes(sinks: [bool; 2]) -> TestResult<[Node; 2]> {
    let [near, far] = sinks;
    Ok([Node::new(CLIENT, near)?, Node::new(SERVER, far)?])
}

/// What the client and the server get from one attempt.
async fn attempt(
    [client, server]: [&Node; 2],
    ticket: &SignedTicket,
) -> TestResult<[Result<NativeSession, NativeError>; 2]> {
    let address = server.endpoint.local_addr()?;
    let connecting = async {
        tokio::join!(
            client
                .endpoint
                .connect(address, peer(SERVER), ticket.clone()),
            server.endpoint.accept()
        )
    };
    Ok(Box::pin(timeout(LIMIT, connecting)).await?.into())
}

async fn sessions(nodes: &[Node; 2], ticket: &SignedTicket) -> TestResult<[NativeSession; 2]> {
    let [near, far] = attempt(nodes.each_ref(), ticket).await?;
    Ok([near?, far?])
}

fn is_denied(error: Option<&NativeError>) -> bool {
    matches!(
        error,
        Some(NativeError::Path(PathError::AuthorizationDenied { .. }))
    )
}

/// Every general method fails and names the reason.
async fn assert_refuses_host_data(session: &NativeSession) -> TestResult {
    let refusals = [
        timeout(LIMIT, session.open_bi()).await?.err(),
        timeout(LIMIT, session.accept_bi()).await?.err(),
        session.send_datagram(Bytes::from_static(b"data")).err(),
        timeout(LIMIT, session.read_datagram()).await?.err(),
    ];
    for refusal in refusals {
        assert!(
            matches!(refusal, Some(NativeError::ContentOnly)),
            "{refusal:?}"
        );
    }
    Ok(())
}

/// Neither end admits another session on this ticket, because its match has had its transfer.
async fn assert_refused(nodes: &[Node; 2], ticket: &SignedTicket) -> TestResult {
    let [client, server] = nodes;
    // The dialing side knows it without asking. Nobody accepts here.
    let address = server.endpoint.local_addr()?;
    let dialing = client
        .endpoint
        .connect(address, peer(SERVER), ticket.clone());
    let refusal = timeout(LIMIT, dialing).await?.err();
    assert!(
        matches!(refusal, Some(NativeError::ContentClaimed)),
        "{refusal:?}"
    );
    // The accepting side does not rely on that. This client has no record of the transfer.
    let unaware = Node::new(CLIENT, true)?;
    let [dialed, accepted] = attempt([&unaware, server], ticket).await?;
    let refusal = accepted.err();
    assert!(
        matches!(refusal, Some(NativeError::ContentClaimed)),
        "{refusal:?}"
    );
    assert!(dialed.is_err());
    Ok(())
}

#[tokio::test]
async fn p2sp_refuses_general_streams_and_datagrams() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [near, far] = sessions(&nodes, &ticket(1, AppScope::P2SP)?).await?;
    for session in [&near, &far] {
        assert_refuses_host_data(session).await?;
    }
    // A renewal does not open a way around it, neither to the end that asked nor to its peer.
    let renewed = ticket(2, AppScope::P2SP)?;
    timeout(LIMIT, near.renew(renewed)).await??;
    for session in [&near, &far] {
        assert_eq!(session.ticket()?.payload.ticket_id, TicketId([2; 16]));
        assert_refuses_host_data(session).await?;
    }
    Ok(())
}

#[tokio::test]
async fn device_link_keeps_general_streams_and_datagrams() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [near, far] = sessions(&nodes, &ticket(1, AppScope::DEVICE_LINK)?).await?;
    for (from, to) in [(&near, &far), (&far, &near)] {
        let mut asking = from.open_bi().await?;
        asking.write_all(b"request").await?;
        asking.finish()?;
        let mut answering = timeout(LIMIT, to.accept_bi()).await??;
        // The library adds nothing to host data.
        let received = timeout(LIMIT, answering.read_to_end(64)).await??;
        assert_eq!(received, b"request");
        from.send_datagram(Bytes::from_static(b"datagram"))?;
        let received = timeout(LIMIT, to.read_datagram()).await??;
        assert_eq!(received.as_ref(), b"datagram");
        assert!(is_denied(from.content().err().as_ref()));
    }
    Ok(())
}

#[tokio::test]
async fn an_unassigned_scope_is_refused_whatever_the_authorizer_says() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [client, server] = &nodes;
    let address = server.endpoint.local_addr()?;
    for raw in [5, 6, 0xFEFF] {
        let signed = ticket(1, AppScope::new(raw)?)?;
        let dialing = client.endpoint.connect(address, peer(SERVER), signed);
        let refusal = timeout(LIMIT, dialing).await?.err();
        assert!(is_denied(refusal.as_ref()), "{raw:#06X}: {refusal:?}");
    }
    // The experimental ones are up to the authorizer, which allows them here.
    for raw in [0xFF00, 0xFFFE] {
        let signed = ticket(1, AppScope::new(raw)?)?;
        for session in sessions(&nodes, &signed).await? {
            assert_eq!(session.ticket()?.payload.app_scope.get(), raw);
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_ticket_carries_one_transfer() -> TestResult {
    let nodes = nodes([true; 2])?;
    let signed = ticket(1, AppScope::P2SP)?;
    // A session that ends without a transfer uses up nothing, not even by claiming too late.
    let [near, far] = sessions(&nodes, &signed).await?;
    drop(far);
    timeout(LIMIT, async {
        while near.ticket().is_ok() {
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    })
    .await?;
    assert!(near.content().is_err());
    drop(near);

    // Nothing is claimed yet, so a second session of the match is admitted too.
    let pairs = [
        sessions(&nodes, &signed).await?,
        sessions(&nodes, &signed).await?,
    ];
    let [first, _] = &pairs;
    for session in first {
        assert_eq!(session.content()?.binding(), BINDING);
    }
    for session in pairs.iter().flatten() {
        let refusal = session.content();
        assert!(
            matches!(refusal, Err(NativeError::ContentClaimed)),
            "{refusal:?}"
        );
    }
    drop(pairs);
    assert_refused(&nodes, &signed).await?;
    for node in &nodes {
        assert_eq!(node.take_receipts()?.len(), 1);
    }
    Ok(())
}

#[tokio::test]
async fn a_restored_claim_refuses_the_ticket_after_a_restart() -> TestResult {
    let nodes = nodes([true; 2])?;
    let signed = ticket(1, AppScope::P2SP)?;
    for events in nodes.iter().filter_map(|node| node.events.as_ref()) {
        events.restore_claims([(MATCH, signed.payload.expires_at)]);
    }
    assert_refused(&nodes, &signed).await
}

#[tokio::test]
async fn a_renewal_belongs_to_the_transfer_that_it_continues() -> TestResult {
    for claimed_first in [true, false] {
        let nodes = nodes([true; 2])?;
        let [first, second] = [ticket(1, AppScope::P2SP)?, ticket(2, AppScope::P2SP)?];
        let [near, far] = sessions(&nodes, &first).await?;
        if !claimed_first {
            timeout(LIMIT, near.renew(second.clone())).await??;
        }
        let contents = [near.content()?, far.content()?];
        if claimed_first {
            timeout(LIMIT, near.renew(second.clone())).await??;
        }
        for session in [&near, &far] {
            let current = session.ticket()?.payload.ticket_id;
            assert_eq!(current, second.payload.ticket_id);
        }
        drop(contents);
        drop([near, far]);
        // The issuer may have signed a third one, which neither end has shown to the other.
        for signed in [first, second, ticket(3, AppScope::P2SP)?] {
            assert_refused(&nodes, &signed).await?;
        }
        // Both ends name the ticket of the admission, or their receipts would not match.
        for node in &nodes {
            let receipts = node.take_receipts()?;
            let named: Vec<_> = receipts
                .iter()
                .map(|receipt| (receipt.audit_trace_id, receipt.ticket_id))
                .collect();
            assert_eq!(named, [(MATCH, TicketId([1; 16]))]);
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_renewal_onto_the_ticket_of_another_transfer_is_refused() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [near, far] = sessions(&nodes, &ticket(1, AppScope::P2SP)?).await?;
    let _contents = [near.content()?, far.content()?];
    // Nothing but its match keeps this ticket from replacing the first one.
    let other = ticket_of(AuditTraceId([5; 16]), 2, AppScope::P2SP)?;
    let refusal = timeout(LIMIT, near.renew(other.clone())).await?.err();
    assert!(is_denied(refusal.as_ref()), "{refusal:?}");
    // The transfer goes on under its own ticket, and the other match can still have one.
    for session in [&near, &far] {
        assert_eq!(session.ticket()?.payload.ticket_id, TicketId([1; 16]));
    }
    let unused = sessions(&nodes, &other).await?;
    for session in &unused {
        assert_eq!(session.content()?.binding(), BINDING);
    }
    Ok(())
}

/// Ways in which the work on claimed content can end.
#[derive(Debug, Clone, Copy)]
enum End {
    Finished,
    Failed,
    Cancelled,
    Unwound,
}

#[tokio::test]
async fn claimed_content_states_one_receipt_however_it_ends() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [client, _] = &nodes;
    for (id, end) in [
        (1, End::Finished),
        (2, End::Failed),
        (3, End::Cancelled),
        (4, End::Unwound),
    ] {
        let trace = AuditTraceId([id; 16]);
        let signed = ticket_of(trace, id, AppScope::P2SP)?;
        let [near, _far] = sessions(&nodes, &signed).await?;
        let content = near.content()?;
        content.count_verified(5);
        content.count_sent(3);
        let terminal_code = match end {
            End::Finished => {
                content.finish(None);
                None
            }
            End::Failed => {
                content.finish(Some(AppErrorCode::Unavailable));
                Some(AppErrorCode::Unavailable.to_string())
            }
            End::Cancelled => {
                let working = async move {
                    let _content = content;
                    pending::<()>().await;
                };
                assert!(timeout(Duration::ZERO, working).await.is_err());
                Some(TERMINAL_ABORTED.to_owned())
            }
            End::Unwound => {
                let working = AssertUnwindSafe(move || {
                    let _content = content;
                    resume_unwind(Box::new(()));
                });
                assert!(catch_unwind(working).is_err());
                Some(TERMINAL_ABORTED.to_owned())
            }
        };
        drop(near);
        let receipts = client.take_receipts()?;
        let [receipt] = receipts.as_slice() else {
            return Err(format!("{end:?}: {receipts:?}").into());
        };
        assert_eq!(receipt.terminal_code, terminal_code, "{end:?}");
        assert_eq!((receipt.verified_bytes, receipt.sent_bytes), (5, 3));
        assert_eq!(receipt.audit_trace_id, trace);
        assert_eq!(receipt.ticket_id, TicketId([id; 16]));
        assert_eq!(receipt.content_id, Some(BINDING.content_id));
        assert_eq!(receipt.local_peer, peer(CLIENT));
        assert_eq!(receipt.remote_peer, peer(SERVER));
    }
    Ok(())
}

/// What happens on claimed content before it ends.
#[derive(Debug, Clone, Copy)]
enum Step {
    Ask,
    /// This end uploads to the peer.
    Send,
    Deliver,
    Blame(Fault),
}

/// The control plane compares the peers of one download by these codes.
#[tokio::test]
async fn the_receipt_names_the_fault_of_the_peer() -> TestResult {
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
    let cases: [(&[Step], Code, Code); 12] = [
        (&[], UNUSED, UNUSED),
        (&[Send], SENT_ONLY, SENT_ONLY),
        (&[Ask], None, ABORTED),
        (&[Ask, Send], None, ABORTED),
        (&[Send, Blame(Refused)], REFUSED, REFUSED),
        (&[Ask, Blame(Refused)], REFUSED, REFUSED),
        (&[Blame(Refused), Deliver], None, ABORTED),
        (&[Deliver, Blame(Refused)], None, ABORTED),
        (&[Blame(Stalled), Blame(Refused)], STALLED, STALLED),
        (&[Deliver, Blame(Stalled)], STALLED, STALLED),
        (&[Blame(Stalled), Deliver], None, ABORTED),
        (&[Blame(BadBlock), Deliver], BAD_BLOCK, BAD_BLOCK),
    ];
    let nodes = nodes([true; 2])?;
    let [client, _] = &nodes;
    // Each case is a match of its own, because a match has one transfer.
    let of_match = |id| ticket_of(AuditTraceId([id; 16]), id, AppScope::P2SP);
    let mut id = 0;
    for (steps, finished, dropped) in cases {
        for (finishing, expected) in [(true, finished), (false, dropped)] {
            id += 1;
            let [near, _far] = sessions(&nodes, &of_match(id)?).await?;
            let content = near.content()?;
            for step in steps {
                match *step {
                    Ask => drop(content.open_bi(StreamKind::Range, b"request").await?),
                    Send => content.count_sent(1),
                    Deliver => content.count_verified(1),
                    Blame(fault) => content.blame(fault),
                }
            }
            sleep(Duration::from_millis(2)).await;
            if finishing {
                content.finish(None);
            } else {
                drop(content);
            }
            let receipts = client.take_receipts()?;
            let [receipt] = receipts.as_slice() else {
                return Err(format!("{steps:?}: {receipts:?}").into());
            };
            let code = receipt.terminal_code.as_deref();
            assert_eq!(code, expected, "{steps:?}, finishing: {finishing}");
            assert_eq!(receipt.duration_ms == 0, code == UNUSED, "{steps:?}");
        }
    }
    let [near, far] = sessions(&nodes, &of_match(id + 1)?).await?;
    // A responder is there to send.
    let content = far.content()?;
    content.count_sent(1);
    assert_eq!(content.finish(None).terminal_code, None);
    // What this end has confirmed itself comes first.
    let content = near.content()?;
    content.blame(BadBlock);
    let receipt = content.finish(Some(AppErrorCode::PolicyDenied));
    assert_eq!(receipt.terminal_code.as_deref(), Some("ERR_POLICY_DENIED"));
    Ok(())
}

#[tokio::test]
async fn a_content_stream_starts_with_its_kind() -> TestResult {
    let nodes = nodes([true; 2])?;
    let [near, far] = sessions(&nodes, &ticket(1, AppScope::P2SP)?).await?;
    let (asking, answering) = (near.content()?, far.content()?);
    for typed in [false, true] {
        let mut request = asking.open_bi(StreamKind::Range, b"request").await?;
        request.finish()?;
        let mut incoming = timeout(LIMIT, answering.accept_bi()).await??;
        let expected: &[u8] = if typed {
            let kind = timeout(LIMIT, incoming.read_kind()).await??;
            assert_eq!(kind, Some(StreamKind::Range));
            b"request"
        } else {
            b"\x01request"
        };
        let received = timeout(LIMIT, incoming.read_to_end(64)).await??;
        assert_eq!(received, expected);
    }
    Ok(())
}

#[tokio::test]
async fn p2sp_without_an_event_sink_is_refused_on_both_sides() -> TestResult {
    // The dialing side refuses before it sends anything.
    let silent = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
    silent.set_nonblocking(true)?;
    let client = Node::new(CLIENT, false)?;
    let signed = ticket(1, AppScope::P2SP)?;
    let dialing = client
        .endpoint
        .connect(silent.local_addr()?, peer(SERVER), signed);
    assert!(matches!(
        timeout(LIMIT, dialing).await?,
        Err(NativeError::EventSinkRequired)
    ));
    let received = silent.recv_from(&mut [0; 2048]);
    assert_eq!(
        received.err().map(|error| error.kind()),
        Some(ErrorKind::WouldBlock)
    );

    // The accepting side refuses instead of acknowledging the ticket.
    let deaf = nodes([true, false])?;
    let [dialed, accepted] = attempt(deaf.each_ref(), &ticket(1, AppScope::P2SP)?).await?;
    assert!(matches!(accepted, Err(NativeError::EventSinkRequired)));
    assert!(dialed.is_err());

    // Other scopes have no receipt.
    let silent = nodes([false; 2])?;
    for end in attempt(silent.each_ref(), &ticket(1, AppScope::DEVICE_LINK)?).await? {
        end?.ticket()?;
    }
    Ok(())
}
