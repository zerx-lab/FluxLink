use std::fmt;
use std::future::{pending, poll_fn};
use std::ops::Deref;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;
use std::time::Duration;

use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEventKind, SessionCloseReason, SessionPath};
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::{MAX_TICKET_BYTES, SignedTicket, TicketId};
use noq::{Connection, ConnectionError, Endpoint, RecvStream, SendStream, VarInt};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};

use super::coordinate::{self, Signal, TraversalState};
use super::renewal::{RENEW, RENEWED, RenewalMessage};
use super::{
    Content, Message, NativeError, RelayLink, SessionGuards, StreamPair, application_code,
    close_denied, denial_code, relay_end, renewal, unix_time, upgrade,
};
use crate::authorization::deny;
use crate::events::EventKeys;
use crate::{ConnectionPath, PathError, PeerConn, PeerPair, SessionAuthorization, relay_control};

const WRITE_BATCH: usize = 64 * 1024;
const RENEW_TIMEOUT: Duration = Duration::from_secs(10);
/// From a refusal to the next renewal. It bounds the signature checks that a peer can cause.
const RENEW_BACKOFF: Duration = Duration::from_secs(1);

pub(super) struct Live {
    endpoint: Endpoint,
    pub(super) connection: Connection,
    pub(super) relay: Option<RelayLink>,
    // Never call the host while borrowing this: its callback may use the session again.
    pub(super) peer: watch::Sender<PeerConn>,
    pub(super) guards: Arc<SessionGuards>,
    retired: AtomicBool,
    /// This end closed the session because the peer broke the protocol. Set before `retired`.
    violated: AtomicBool,
    ended: OnceLock<SessionCloseReason>,
    /// The latest `expires_at` of all tickets that the session has had or was offered. A claim
    /// on its content lasts until then. Locked before the record of the claims, so that a
    /// claim and a renewal at the same time cannot miss each other.
    last_expiry: Mutex<i64>,
    /// Admits one local renewal at a time.
    renewing: tokio::sync::Mutex<()>,
    /// The renewal that waits for the peer's answer.
    unanswered: Mutex<Option<(TicketId, oneshot::Sender<u32>)>>,
    pub(super) network_changed: Notify,
    pub(super) path_changed: Notify,
    /// Admits one traversal of the host at a time.
    pub(super) traversing: tokio::sync::Mutex<()>,
    /// The automatic search leaves the NAT alone during a coordinated one.
    pub(super) paused: AtomicBool,
    pub(super) moves: watch::Sender<Moves>,
    signals: mpsc::Sender<Signal>,
    pub(super) traversal: watch::Sender<TraversalState>,
}

/// Counts the network changes of both sides since the session began.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct Moves {
    pub(super) own: u32,
    pub(super) peer: u32,
}

impl Live {
    /// Closes the connection, unless it already is, and reports the session's end. Only
    /// the first caller decides, so the reported reason is the one the peer receives.
    /// A withdrawn UDP permission is the exception: it also stops the close frame.
    fn end(&self, denied: Option<&NativeError>) {
        // The host's callback must not run inside the initializer, which it could re-enter.
        let forbidden = self.require_egress().map_err(NativeError::from).err();
        let mut first = false;
        let reason = *self.ended.get_or_init(|| {
            first = true;
            match (self.closed(), denied.or(forbidden.as_ref())) {
                // The guarded socket fails as soon as it carries traffic, so the endpoint
                // may be lost before a denial arrives, or before the host drops the session.
                // The withdrawal is still the cause.
                (
                    Some((_, SessionCloseReason::TransportLost)),
                    Some(error @ NativeError::Path(PathError::NativeUdpForbidden)),
                ) => SessionCloseReason::Denied(denial_code(error)),
                (Some((_, reason)), _) => reason,
                (None, Some(error)) => {
                    close_denied(&self.connection, error);
                    SessionCloseReason::Denied(denial_code(error))
                }
                (None, None) => {
                    self.connection.close(VarInt::from_u32(0), b"");
                    SessionCloseReason::Released
                }
            }
        });
        if first {
            self.report(|path| ObservabilityEventKind::SessionClosed { path, reason });
        }
    }

    /// The error and reason of a closed connection.
    fn closed(&self) -> Option<(ConnectionError, SessionCloseReason)> {
        let error = self.connection.close_reason()?;
        if let ConnectionError::ApplicationClosed(close) = &error {
            let code = application_code(close.error_code);
            return Some((error, SessionCloseReason::PeerClosed(code)));
        }
        // Losing the relay fails the local socket. Report the relay's own reason instead.
        if let Some((relayed, code)) = self
            .relay
            .as_ref()
            .filter(|relay| !relay.gate.carries_session())
            .and_then(|relay| relay_end(&relay.control))
        {
            return Some((relayed, SessionCloseReason::RelayClosed(code)));
        }
        // Only `end` closes a session locally, and it reports that itself. Any other
        // local close is a failure of the endpoint.
        Some((error, SessionCloseReason::TransportLost))
    }

    pub(super) fn report(&self, kind: impl FnOnce(SessionPath) -> ObservabilityEventKind) {
        let (keys, path) = {
            let peer = self.peer.borrow();
            let keys = EventKeys::from(peer.authorization().payload());
            (keys, SessionPath::from(peer.route()))
        };
        self.guards.emit(keys, || kind(path));
    }

    fn lease(&self) -> Arc<SessionAuthorization> {
        self.peer.borrow().lease()
    }

    fn require_egress(&self) -> Result<(), PathError> {
        let route = self.peer.borrow().route();
        self.guards.require_egress(route)
    }

    fn ticket(&self) -> Result<Arc<SessionAuthorization>, NativeError> {
        let checked = self.current_ticket();
        if let Err(error) = &checked {
            self.retire(error);
        }
        checked
    }

    fn retire(&self, error: &NativeError) {
        if !self.retired.swap(true, Ordering::AcqRel) {
            self.end(Some(error));
        }
    }

    fn current_ticket(&self) -> Result<Arc<SessionAuthorization>, NativeError> {
        self.require_egress()?;
        // Admission and each renewal check the route capabilities of their ticket. Here only
        // network policy, time and governance vary.
        let lease = self.lease();
        lease.check(unix_time()?, self.guards.policy.as_ref())?;
        if self.retired.load(Ordering::Acquire) {
            // Operations that notice later that the connection ended get its reason as well.
            if let Some(
                SessionCloseReason::PeerClosed(_)
                | SessionCloseReason::RelayClosed(_)
                | SessionCloseReason::TransportLost,
            ) = self.ended.get()
                && let Some((error, _)) = self.closed()
            {
                return Err(error.into());
            }
            // The peer must not pass for one that this end left.
            if self.violated.load(Ordering::Acquire) {
                return Err(NativeError::Quarantine);
            }
            return Err(PathError::StaleConnection.into());
        }
        if let Some((error, _)) = self.closed() {
            return Err(error.into());
        }
        Ok(lease)
    }

    /// Checks `ticket` as the successor of `current`, without installing it. A claim on the
    /// content covers it from now on, before the relay or the peer can hear of it.
    fn successor(
        &self,
        current: &SessionAuthorization,
        ticket: SignedTicket,
    ) -> Result<Arc<SessionAuthorization>, NativeError> {
        let verifier = self
            .relay
            .as_ref()
            .map_or(&self.guards.authorizer, |relay| &relay.verifier);
        let next = current.renewed(
            ticket,
            unix_time()?,
            verifier.as_ref(),
            self.guards.policy.as_ref(),
        )?;
        let (old, new) = (current.payload(), next.payload());
        if self.relay.is_some()
            && (old.relay_target != new.relay_target || old.relay_instance != new.relay_instance)
        {
            return Err(deny("replacement names another relay allocation").into());
        }
        let active = self.peer.borrow().active();
        active
            .ok_or(PathError::StaleConnection)?
            .route
            .check(self.guards.network.as_ref(), &next)?;
        {
            let mut end = self
                .last_expiry
                .lock()
                .map_err(|_| PathError::StaleConnection)?;
            *end = next.expires_at().max(*end);
            if let Some(events) = &self.guards.events {
                events.extend(next.payload().audit_trace_id, *end);
            }
        }
        Ok(Arc::new(next))
    }

    /// Both ends may renew at once. Losing to the same ticket is a success, which the winner
    /// has reported.
    fn install(
        &self,
        current: &Arc<SessionAuthorization>,
        next: &Arc<SessionAuthorization>,
    ) -> Result<(), NativeError> {
        if self
            .peer
            .send_if_modified(|peer| peer.install_lease(current, Arc::clone(next)))
        {
            // In the name of the replaced ticket, under which the host knows the session.
            self.guards.emit(EventKeys::from(current.payload()), || {
                let ticket = next.payload();
                ObservabilityEventKind::SessionRenewed {
                    ticket_id: ticket.ticket_id,
                    expires_at: ticket.expires_at,
                }
            });
            return Ok(());
        }
        if self.lease().ticket() == next.ticket() {
            return Ok(());
        }
        Err(PathError::StaleConnection.into())
    }

    /// The order is relay, peer, this side. Each step accepts a repeated ticket, so a caller
    /// can retry the same one after a cancellation or a timeout.
    async fn renew(&self, ticket: SignedTicket) -> Result<(), NativeError> {
        let _turn = self.renewing.lock().await;
        let current = self.current_ticket()?;
        if *current.ticket() == ticket {
            return Ok(());
        }
        let next = self.successor(&current, ticket)?;
        let ticket = next.ticket();
        let request = renewal::request(ticket)?;
        // On a direct path the session may have outlived its relay allocation.
        if let Some(relay) = &self.relay
            && relay.control.close_reason().is_none()
        {
            accepted(relay_control::renew(&relay.control, ticket).await?)?;
        }
        let (reply, answer) = oneshot::channel();
        *self
            .unanswered
            .lock()
            .map_err(|_| PathError::StaleConnection)? = Some((ticket.payload.ticket_id, reply));
        self.send_control(RENEW, request).await?;
        accepted(answer.await.map_err(|_| PathError::StaleConnection)?)?;
        self.install(&current, &next)
    }

    fn accept_renewal(&self, ticket: SignedTicket) -> Result<(), NativeError> {
        let current = self.current_ticket()?;
        if *current.ticket() == ticket {
            return Ok(());
        }
        let next = self.successor(&current, ticket)?;
        self.install(&current, &next)
    }

    pub(super) async fn send_control(&self, kind: u8, body: Bytes) -> Result<(), NativeError> {
        let mut send = Message::new(self.connection.open_uni().await?);
        send.write_all(&[kind]).await?;
        send.write_chunk(body).await?;
        send.finish()
    }

    /// Serves the peer's control streams until the connection closes. An error is a protocol
    /// violation. A refused renewal is not: the session stays on its ticket. Neither is a
    /// message of an unknown kind, which a later version may send.
    async fn serve_control(&self) -> Result<(), NativeError> {
        let mut refused_until: Option<Instant> = None;
        loop {
            let Ok(mut recv) = self.connection.accept_uni().await else {
                self.connection.closed().await;
                return Ok(());
            };
            let mut kind = [0];
            match recv.read(&mut kind).await {
                Ok(Some(_)) => {}
                Ok(None) => return Err(NativeError::Quarantine),
                // The peer gave up on this message, or the connection was lost.
                Err(_) => continue,
            }
            let [kind] = kind;
            if !matches!(kind, RENEW | RENEWED) && !Signal::KINDS.contains(&kind) {
                // The messages behind this one must not wait for its end.
                let code = VarInt::from_u32(AppErrorCode::Unsupported.as_u32());
                let _closed = recv.stop(code);
                continue;
            }
            let body = match recv.read_to_end(MAX_TICKET_BYTES).await {
                Ok(body) => body,
                Err(noq::ReadToEndError::TooLong) => return Err(NativeError::TooLong),
                Err(noq::ReadToEndError::Read(_)) => continue,
            };
            match RenewalMessage::decode_body(kind, &body)? {
                Some(RenewalMessage::Renew(ticket)) => {
                    if let Some(until) = refused_until.take() {
                        sleep_until(until).await;
                    }
                    let id = ticket.payload.ticket_id;
                    let refusal = self
                        .accept_renewal(*ticket)
                        .err()
                        .map(|error| denial_code(&error).as_u32());
                    let answer = renewal::answer(id, refusal.unwrap_or(0));
                    let _closed = self.send_control(RENEWED, answer).await;
                    if refusal.is_some() {
                        refused_until = Instant::now().checked_add(RENEW_BACKOFF);
                    }
                }
                Some(RenewalMessage::Renewed { ticket_id, code }) => {
                    self.answered(ticket_id, code)?;
                }
                None => {
                    let signal = Signal::decode(kind, &body).ok_or(NativeError::Quarantine)?;
                    // The coordinator always listens. Only a flood fills its queue.
                    self.signals
                        .try_send(signal)
                        .map_err(|_| NativeError::Quarantine)?;
                }
            }
        }
    }

    /// Ignores a late answer to a renewal that the caller has given up.
    fn answered(&self, ticket: TicketId, code: u32) -> Result<(), NativeError> {
        let mut unanswered = self
            .unanswered
            .lock()
            .map_err(|_| PathError::StaleConnection)?;
        if let Some((_, reply)) = unanswered.take_if(|(pending, _)| *pending == ticket) {
            // The caller may have been cancelled just now.
            let _cancelled = reply.send(code);
        }
        Ok(())
    }

    // No per-read timers. Closing the QUIC connection wakes every blocked stream and
    // DATAGRAM operation, and also stops outstanding retransmissions for idle callers.
    async fn monitor(self: Arc<Self>, signals: mpsc::Receiver<Signal>) {
        let mut changes = self.peer.subscribe();
        let mut serving = pin!(async {
            let switching = async {
                if let Some(relay) = &self.relay {
                    upgrade::run(&self, relay).await;
                }
                pending::<()>().await;
            };
            let served = tokio::select! {
                result = self.serve_control() => result,
                result = coordinate::run(&self, signals) => result,
                () = switching => Ok(()),
            };
            // Only the peer makes these fail.
            self.violated.store(served.is_err(), Ordering::Release);
            served
        });
        let result = loop {
            // A renewal moves the deadline, so the watch has to start again.
            // Only routes over native UDP can replace each other in a live session.
            let (lease, route) = {
                let peer = changes.borrow_and_update();
                (peer.lease(), peer.route())
            };
            tokio::select! {
                biased;
                Ok(()) = changes.changed() => {}
                result = self.guards.while_authorized(route, Some(&lease), serving.as_mut()) => {
                    break result;
                }
            }
        };
        match result {
            Ok(()) => self.end(None),
            Err(error) => self.retire(&error),
        }
    }
}

/// `code` is the answer of a relay or a peer to a renewal.
fn accepted(code: u32) -> Result<(), PathError> {
    if code == 0 {
        return Ok(());
    }
    Err(PathError::AuthorizationDenied {
        code: AppErrorCode::from_u32(code).unwrap_or(AppErrorCode::PolicyDenied),
        reason: "renewal refused by the remote side".into(),
    })
}

/// The ticket on which a session ran when it was checked. Holding it extends nothing, and
/// a later renewal does not change it.
#[derive(Debug)]
pub struct SessionTicket(Arc<SessionAuthorization>);

impl PartialEq for SessionTicket {
    fn eq(&self, other: &Self) -> bool {
        **self == **other
    }
}

impl Deref for SessionTicket {
    type Target = SignedTicket;

    fn deref(&self) -> &SignedTicket {
        self.0.ticket()
    }
}

/// A queued operation's link to the exact connection that authorized it.
/// Neither keeping this value nor reconnecting with the same ticket extends that connection.
#[derive(Debug)]
pub struct SessionCheck(Weak<Live>);

impl SessionCheck {
    /// Recheck the original connection's lifetime, policy, and ticket expiry.
    pub fn check(&self) -> Result<(), NativeError> {
        let live = self.0.upgrade().ok_or(PathError::StaleConnection)?;
        live.ticket().map(|_| ())
    }
}

/// Packets of a session, over all of its paths. The loss of its own packets tells this end a
/// slow path from a slow peer. The peer sees only what arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketCount {
    pub sent: u64,
    /// Declared lost so far, including a few probes for a larger MTU.
    pub lost: u64,
    /// UDP datagrams from the peer. One that is still there answers at least the keep-alive.
    pub received: u64,
}

/// Authenticated native connection. [`Self::renew`] continues it on a fresh ticket.
pub struct NativeSession {
    pub(super) live: Arc<Live>,
    first: Mutex<Option<StreamPair>>,
    admitted: Arc<SessionAuthorization>,
    monitor: JoinHandle<()>,
}

impl fmt::Debug for NativeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeSession")
            .field("active", &self.live.peer.borrow().active())
            .finish_non_exhaustive()
    }
}

impl Drop for NativeSession {
    fn drop(&mut self) {
        self.live.retired.store(true, Ordering::Release);
        self.monitor.abort();
        // Close before dropping a reserved stream: its implicit FIN is not a message.
        self.live.end(None);
    }
}

impl NativeSession {
    pub(super) fn new(
        endpoint: &Endpoint,
        connection: Connection,
        peer: PeerConn,
        guards: Arc<SessionGuards>,
        relay: Option<RelayLink>,
        first: Option<StreamPair>,
    ) -> Self {
        let (signals, inbox) = mpsc::channel(coordinate::INBOX);
        let admitted = peer.lease();
        let live = Arc::new(Live {
            endpoint: endpoint.clone(),
            connection,
            relay,
            peer: watch::Sender::new(peer),
            guards,
            retired: AtomicBool::new(false),
            violated: AtomicBool::new(false),
            ended: OnceLock::new(),
            last_expiry: Mutex::new(admitted.expires_at()),
            renewing: tokio::sync::Mutex::new(()),
            unanswered: Mutex::new(None),
            network_changed: Notify::new(),
            path_changed: Notify::new(),
            traversing: tokio::sync::Mutex::new(()),
            paused: AtomicBool::new(false),
            moves: watch::Sender::new(Moves::default()),
            signals,
            traversal: watch::Sender::new(TraversalState::Working),
        });
        // Before the monitor starts, which may report the end at once.
        live.report(|path| ObservabilityEventKind::SessionEstablished { path });
        let monitor = tokio::spawn(Arc::clone(&live).monitor(inbox));
        Self {
            live,
            first: Mutex::new(first),
            admitted,
            monitor,
        }
    }

    /// Recheck time, current network permission and revocations before returning the ticket.
    pub fn ticket(&self) -> Result<SessionTicket, NativeError> {
        self.live.ticket().map(SessionTicket)
    }

    /// The ticket with which this session was admitted. The transfer receipt names this one,
    /// even after a renewal, and so must a receipt for a transfer that a crash interrupted.
    pub fn admission_ticket(&self) -> &SignedTicket {
        self.admitted.ticket()
    }

    /// Continues this session on a fresh ticket with the same parties and business scope and
    /// a later expiry. Streams and datagrams in progress are not disturbed. The current
    /// ticket must allow a refresh.
    ///
    /// One end is enough: it passes the ticket to the relay, if any, and to the peer, whose
    /// authorizer must accept it as well. After an error the session keeps its ticket here.
    /// The other parties may already have the new one, so retry with the same ticket.
    pub async fn renew(&self, ticket: SignedTicket) -> Result<(), NativeError> {
        timeout(RENEW_TIMEOUT, self.guarded(self.live.renew(ticket)))
            .await
            .map_err(|_| NativeError::AuthorizationTimeout)?
    }

    /// Tell the session that this host changed its network, e.g. to another Wi-Fi, so that it
    /// recovers at once instead of after a timeout. Affects all sessions of its endpoint.
    /// The socket must still work, as one bound to a wildcard address does.
    ///
    /// A relayed session continues at the new address and looks for a new direct path. A
    /// session without a relay recovers only on the side that dialed it.
    pub fn network_changed(&self) {
        let hint = self.live.relay.as_ref().map(|relay| {
            relay.control_endpoint.handle_network_change(None);
            Arc::new(upgrade::KeepRelay(relay.gate.relay())) as Arc<_>
        });
        self.live.endpoint.handle_network_change(hint);
        self.live.network_changed.notify_one();
    }

    /// Authenticated identities for attributing work, including after disconnection.
    /// These do not confer authorization; check the ticket before scheduling a transfer.
    pub fn peers(&self) -> PeerPair {
        self.live.lease().peers()
    }

    /// Actual data path, independent of any unused relay capability on the ticket.
    pub fn route(&self) -> Result<ConnectionPath, NativeError> {
        self.ticket()?;
        let active = self.live.peer.borrow().active();
        active
            .map(|active| active.route)
            .ok_or_else(|| PathError::StaleConnection.into())
    }

    /// Also available after the session has ended.
    pub fn packets(&self) -> PacketCount {
        let stats = self.live.connection.stats();
        PacketCount {
            sent: stats.sent_packets,
            lost: stats.lost_packets,
            received: stats.udp_rx.datagrams,
        }
    }

    /// What the search for a direct path by [port prediction](crate::PeerConnConfig::traversal) is
    /// doing. With `Stopped`, a host that has other peers for the same purpose should prefer
    /// them.
    ///
    /// [`PeerConnConfig::traversal`]: crate::PeerConnConfig::traversal
    pub fn traversal(&self) -> TraversalState {
        coordinate::state(&self.live)
    }

    /// Bind queued work to this session without keeping the connection alive.
    pub fn authorization_check(&self) -> SessionCheck {
        SessionCheck(Arc::downgrade(&self.live))
    }

    /// Check before *each poll*, not just when constructing the I/O future. In particular,
    /// a blocked write must not send another batch when it wakes after revocation.
    pub(super) async fn guarded<T, E>(
        &self,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, NativeError>
    where
        NativeError: From<E>,
    {
        let mut operation = pin!(operation);
        poll_fn(|cx| {
            self.ticket()?;
            let result = std::task::ready!(operation.as_mut().poll(cx));
            self.ticket()?;
            Poll::Ready(result.map_err(NativeError::from))
        })
        .await
    }

    /// The only way to move data on a P2SP session. It works once per match, which is a ticket
    /// with all of its renewals: this claims the match in the host's
    /// [`SessionEvents`](crate::SessionEvents). From then on no other session of the match is
    /// admitted. One that exists already stays open, but is of no use.
    pub fn content(&self) -> Result<Content<'_>, NativeError> {
        let ticket = self.ticket()?;
        let payload = &ticket.payload;
        let binding = payload
            .binding
            .filter(|_| payload.app_scope == AppScope::P2SP)
            .ok_or_else(|| deny("ticket does not authorize content"))?;
        let events = self.live.guards.events.as_deref();
        let events = events.ok_or(NativeError::EventSinkRequired)?;
        {
            let end = self.live.last_expiry.lock();
            let end = end.map_err(|_| PathError::StaleConnection)?;
            events.claim(payload.audit_trace_id, *end)?;
        }
        Ok(Content::new(self, events, binding))
    }

    /// A P2SP ticket never authorizes host data. No renewal can change the scope.
    fn require_general(&self) -> Result<(), NativeError> {
        if self.ticket()?.payload.app_scope == AppScope::P2SP {
            return Err(NativeError::ContentOnly);
        }
        Ok(())
    }

    /// Open a stream. As in QUIC, the peer sees it only after a write, FIN or reset.
    /// A P2SP session refuses it, see [`Self::content`].
    pub async fn open_bi(&self) -> Result<NativeStream<'_>, NativeError> {
        self.require_general()?;
        self.open().await
    }

    /// A P2SP session refuses this, see [`Self::content`].
    pub async fn accept_bi(&self) -> Result<NativeStream<'_>, NativeError> {
        self.require_general()?;
        self.accept().await
    }

    /// The caller has checked the ticket.
    pub(super) async fn open(&self) -> Result<NativeStream<'_>, NativeError> {
        let reserved = self
            .first
            .lock()
            .map_err(|_| PathError::StaleConnection)?
            .take();
        let pair = match reserved {
            Some(pair) => pair,
            None => self.guarded(self.live.connection.open_bi()).await?,
        };
        Ok(NativeStream::new(self, pair))
    }

    pub(super) async fn accept(&self) -> Result<NativeStream<'_>, NativeError> {
        let pair = self.guarded(self.live.connection.accept_bi()).await?;
        Ok(NativeStream::new(self, pair))
    }

    fn datagram_limit(&self) -> Option<usize> {
        let live = self.live.connection.max_datagram_size()?;
        let peer = self.live.peer.borrow();
        match peer.active()?.route {
            ConnectionPath::Direct => Some(live),
            // Relay MTU discovery is disabled. Keep the relay header reserve enforced by
            // PeerConn, even when the peer advertises a larger receive buffer.
            ConnectionPath::UdpRelay | ConnectionPath::HostedRelay => {
                Some(live.min(peer.max_datagram_size()?))
            }
            ConnectionPath::TcpFallback => None,
        }
    }

    /// Effective send limit at this instant, or `None` when unavailable or no longer allowed.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.ticket().ok()?;
        self.datagram_limit()
    }

    /// A P2SP session refuses this, see [`Self::content`].
    pub fn send_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        self.require_general()?;
        self.queue_datagram(data)
    }

    /// A P2SP session refuses this, see [`Self::content`].
    pub async fn read_datagram(&self) -> Result<Bytes, NativeError> {
        self.require_general()?;
        self.next_datagram().await
    }

    /// The caller has checked the ticket.
    pub(super) fn queue_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        let max = self
            .datagram_limit()
            .ok_or(PathError::DatagramsUnavailable)?;
        if data.len() > max {
            return Err(PathError::DatagramTooLarge {
                size: data.len(),
                max,
            }
            .into());
        }
        Ok(self.live.connection.send_datagram(data)?)
    }

    pub(super) async fn next_datagram(&self) -> Result<Bytes, NativeError> {
        self.guarded(self.live.connection.read_datagram()).await
    }
}

/// A bidirectional stream tied to the session's immutable authorization generation.
pub struct NativeStream<'a> {
    session: &'a NativeSession,
    send: SendStream,
    recv: RecvStream,
    finished: bool,
    sent: u64,
    received: u64,
}

impl fmt::Debug for NativeStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeStream")
            .field("id", &self.recv.id())
            .field("finished", &self.finished)
            .finish_non_exhaustive()
    }
}

impl<'a> NativeStream<'a> {
    fn new(session: &'a NativeSession, (send, recv): StreamPair) -> Self {
        Self {
            session,
            send,
            recv,
            finished: false,
            sent: 0,
            received: 0,
        }
    }

    /// Cancellation may leave a prefix written. Reset or discard that stream rather than
    /// retrying a non-idempotent message on it.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), NativeError> {
        self.session.ticket()?;
        for batch in data.chunks(WRITE_BATCH) {
            self.session.guarded(self.send.write_all(batch)).await?;
            self.sent = add(self.sent, batch.len());
        }
        Ok(())
    }

    /// Pass an owned buffer to QUIC in bounded slices without copying its payload.
    /// As with `write_all`, discard the stream if cancelled during a partial write.
    pub async fn write_bytes(&mut self, mut data: Bytes) -> Result<(), NativeError> {
        while data.len() > WRITE_BATCH {
            let batch = data.split_to(WRITE_BATCH);
            self.session.guarded(self.send.write_chunk(batch)).await?;
            self.sent = add(self.sent, WRITE_BATCH);
        }
        let rest = data.len();
        self.session.guarded(self.send.write_chunk(data)).await?;
        self.sent = add(self.sent, rest);
        Ok(())
    }

    /// Half-close only the sending direction.
    pub fn finish(&mut self) -> Result<(), NativeError> {
        self.session.ticket()?;
        self.send.finish()?;
        self.finished = true;
        Ok(())
    }

    /// Read the type byte of a stream from [`Content::accept_bi`]. `None` is a kind that this
    /// library does not implement, or none at all: both directions have been reset with
    /// [`AppErrorCode::Unsupported`], and the session goes on.
    ///
    /// The peer can withhold the byte. Bound this like any other read.
    pub async fn read_kind(&mut self) -> Result<Option<StreamKind>, NativeError> {
        let mut byte = [0];
        let read = self.session.guarded(self.recv.read(&mut byte)).await?;
        let [byte] = byte;
        if read.is_some() {
            self.received = add(self.received, 1);
            if let Some(kind) = StreamKind::from_u8(byte) {
                return Ok(Some(kind));
            }
        }
        // The peer may have given up either direction already.
        let code = VarInt::from_u32(AppErrorCode::Unsupported.as_u32());
        let _closed = (self.recv.stop(code), self.send.reset(code));
        self.finished = true;
        Ok(None)
    }

    /// Bytes read from the peer so far.
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// Read one FIN-delimited response, checking the bound before growing the result.
    /// Cancelling the read consumes any prefix already received; discard that stream.
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>, NativeError> {
        let mut result = Vec::new();
        let mut chunks = [const { Bytes::new() }; 32];
        while let Some(count) = self
            .session
            .guarded(self.recv.read_many_chunks(&mut chunks))
            .await?
        {
            for chunk in chunks.iter().take(count) {
                if chunk.len() > limit.saturating_sub(result.len()) {
                    // The final batch may already have consumed FIN. A closed receive
                    // half must not mask the application limit violation.
                    let _closed = self
                        .recv
                        .stop(VarInt::from_u32(AppErrorCode::PolicyDenied.as_u32()));
                    return Err(NativeError::TooLong);
                }
                result.try_reserve(chunk.len())?;
                result.extend_from_slice(chunk);
                self.received = add(self.received, chunk.len());
            }
        }
        Ok(result)
    }

    /// Abort transmission with a typed application error instead of sending FIN.
    pub fn reset(&mut self, code: AppErrorCode) -> Result<(), NativeError> {
        self.session.ticket()?;
        self.send.reset(VarInt::from_u32(code.as_u32()))?;
        self.finished = true;
        Ok(())
    }
}

impl Drop for NativeStream<'_> {
    fn drop(&mut self) {
        // noq would otherwise implicitly FIN a cancelled or partially written reply.
        if !self.finished {
            // Cancellation is not a policy decision unless the session lost its grant.
            let code = if self.session.ticket().is_ok() {
                AppErrorCode::Unavailable
            } else {
                AppErrorCode::PolicyDenied
            };
            let _closed = self.send.reset(VarInt::from_u32(code.as_u32()));
        }
        self.session
            .live
            .report(|_| ObservabilityEventKind::StreamClosed {
                stream_id: VarInt::from(self.recv.id()).into_inner(),
                sent_bytes: self.sent,
                received_bytes: self.received,
            });
    }
}

fn add(total: u64, bytes: usize) -> u64 {
    total.saturating_add(u64::try_from(bytes).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};

    use bytes::Bytes;
    use fluxlink_proto::AppErrorCode;
    use fluxlink_proto::control::SessionCloseReason;
    use fluxlink_proto::ticket::PeerId;
    use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};

    use crate::native::tests::{allow_all, ticket};
    use crate::native::{NativeEndpoint, NativeError, SessionGuards};
    use crate::rpk::Identity;
    use crate::{PathError, PeerConnConfig};

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn endpoint(seed: u8, guards: SessionGuards) -> TestResult<(NativeEndpoint, PeerId)> {
        let identity = Identity::from_seed([seed; 32])?;
        let peer = identity.peer_id();
        let endpoint = NativeEndpoint::from_udp(
            UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
            identity,
            guards,
            PeerConnConfig::default(),
        )?;
        Ok((endpoint, peer))
    }

    #[derive(Default)]
    struct UdpWithdrawn(AtomicBool);

    impl NetworkPolicy for UdpWithdrawn {
        fn allow_interface(&self, _: &InterfaceInfo) -> bool {
            self.allow_native_udp()
        }

        fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
            self.allow_native_udp()
        }

        fn allow_native_udp(&self) -> bool {
            !self.0.load(Ordering::Acquire)
        }
    }

    #[tokio::test]
    async fn dropping_a_session_reports_the_udp_withdrawal_that_ended_it() -> TestResult {
        let withdrawn = Arc::new(UdpWithdrawn::default());
        let network = Arc::clone(&withdrawn);
        let (client, near) = endpoint(
            1,
            SessionGuards {
                network,
                ..allow_all()
            },
        )?;
        let (server, far) = endpoint(2, allow_all())?;
        let signed = ticket(near, far)?;
        let address = server.local_addr()?;
        let (session, _peer) =
            tokio::try_join!(client.connect(address, far, signed), server.accept())?;
        // The host drops the session before the monitor sees the withdrawal.
        session.monitor.abort();
        withdrawn.0.store(true, Ordering::Release);
        let live = Arc::clone(&session.live);
        live.connection.send_datagram(Bytes::from_static(b"data"))?;
        live.connection.closed().await;
        drop(session);
        assert_eq!(
            live.ended.get(),
            Some(&SessionCloseReason::Denied(AppErrorCode::PolicyDenied))
        );
        Ok(())
    }

    #[tokio::test]
    async fn withdrawn_udp_permission_does_not_hide_that_the_peer_left() -> TestResult {
        let (client, near) = endpoint(1, allow_all())?;
        let (server, far) = endpoint(2, allow_all())?;
        let signed = ticket(near, far)?;
        let address = server.local_addr()?;
        let (session, peer) =
            tokio::try_join!(client.connect(address, far, signed), server.accept())?;
        // Only this test may report the end.
        session.monitor.abort();
        drop(peer);
        session.live.connection.closed().await;
        let denied = NativeError::from(PathError::NativeUdpForbidden);
        session.live.end(Some(&denied));
        assert!(matches!(
            session.live.ended.get(),
            Some(SessionCloseReason::PeerClosed(_))
        ));
        Ok(())
    }
}
