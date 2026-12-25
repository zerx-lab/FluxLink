use std::fmt;
use std::future::{pending, poll_fn};
use std::ops::Deref;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::{Poll, ready};
use std::time::Duration;

use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEventKind, SessionCloseReason, SessionPath};
use fluxlink_proto::registry::{AppScope, StreamKind};
use fluxlink_proto::ticket::{AuditTraceId, MAX_TICKET_BYTES, SignedTicket, TicketId};
use noq::{
    Connection, ConnectionError, Endpoint, PathId, PathStats, ReadError, RecvStream, SendStream,
    Stopped, VarInt, WriteError,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep_until, timeout};

use super::assist::Assist;
use super::coordinate::{self, Signal, TraversalState};
use super::renewal::{RENEW, RENEWED, RenewalMessage};
use super::{
    Content, Message, NativeError, RelayLink, SessionGuards, StreamPair, application_code,
    close_denied, denial_code, relay_end, renewal, unix_time, upgrade,
};
use crate::authorization::deny;
use crate::events::EventKeys;
use crate::{
    ConnectionPath, PathError, PeerConn, PeerPair, SessionAuthorization, SessionEvents,
    relay_control,
};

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
    /// Written once. A [`SessionCheck`] can outlive the session and still name the cause.
    ended: Arc<OnceLock<End>>,
    /// Notified after `ended` is set, for operations that noq does not wake.
    over: Notify,
    /// The path that carries the data of this session. A relayed session can change it.
    pub(super) carrier: watch::Sender<PathId>,
    /// Stream bytes that this end has read, for the receive window.
    pub(super) consumed: AtomicU64,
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

/// How a session ended. The first cause wins, so every caller gets the same answer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionEnd {
    pub reason: SessionCloseReason,
    /// The error of a connection that the peer or the relay closed, or that was lost. `None`
    /// if this end released or denied it.
    pub error: Option<ConnectionError>,
}

#[derive(Debug)]
struct End {
    seen: SessionEnd,
    /// What every operation returns from now on.
    error: NativeError,
}

impl End {
    fn denied(error: NativeError, lost: Option<ConnectionError>) -> Self {
        Self {
            seen: SessionEnd {
                reason: SessionCloseReason::Denied(denial_code(&error)),
                error: lost,
            },
            error,
        }
    }

    fn error(&self) -> NativeError {
        match &self.error {
            NativeError::Connection(error) => NativeError::Connection(error.clone()),
            NativeError::Path(error) => NativeError::Path(error.clone()),
            NativeError::Clock => NativeError::Clock,
            // Nothing else ends a session but a peer that breaks the protocol.
            _ => NativeError::Quarantine,
        }
    }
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
    fn end(&self, mut denied: Option<NativeError>) -> &End {
        if let Some(end) = self.ended.get() {
            return end;
        }
        // The host's callback must not run inside the initializer, which it could re-enter.
        let withdrawn = denied
            .take_if(|error| matches!(error, NativeError::Path(PathError::NativeUdpForbidden)))
            .or_else(|| self.require_egress().map_err(NativeError::from).err());
        let mut first = false;
        let end = self.ended.get_or_init(|| {
            first = true;
            match (self.closed(), withdrawn) {
                // The guarded socket fails as soon as it carries traffic, so the endpoint
                // may be lost before a denial arrives, or before the host drops the session.
                // The withdrawal is still the cause.
                (Some((lost, SessionCloseReason::TransportLost)), Some(withdrawn)) => {
                    End::denied(withdrawn, Some(lost))
                }
                (Some((error, reason)), _) => End {
                    seen: SessionEnd {
                        reason,
                        error: Some(error.clone()),
                    },
                    error: error.into(),
                },
                (None, withdrawn) => match (denied, withdrawn) {
                    // The monitor found the path dead before noq did.
                    (Some(NativeError::Connection(lost)), None) => {
                        let code = AppErrorCode::Unavailable.as_u32();
                        self.connection.close(VarInt::from_u32(code), b"path lost");
                        End {
                            seen: SessionEnd {
                                reason: SessionCloseReason::TransportLost,
                                error: Some(lost.clone()),
                            },
                            error: lost.into(),
                        }
                    }
                    (Some(NativeError::Connection(_)) | None, Some(error)) | (Some(error), _) => {
                        close_denied(&self.connection, &error);
                        End::denied(error, None)
                    }
                    (None, None) => {
                        self.connection.close(VarInt::from_u32(0), b"");
                        End {
                            seen: SessionEnd {
                                reason: SessionCloseReason::Released,
                                error: None,
                            },
                            error: ConnectionError::LocallyClosed.into(),
                        }
                    }
                },
            }
        });
        if first {
            self.over.notify_waiters();
            let reason = end.seen.reason;
            self.report(|path| ObservabilityEventKind::SessionClosed { path, reason });
        }
        end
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

    /// Statistics of the path that carries the data now: the direct one after a switch, and
    /// the relayed one again after a switch back. Usually gone once the session has ended.
    pub(super) fn path_stats(&self) -> Option<PathStats> {
        let carrier = *self.carrier.borrow();
        self.connection.path_stats(carrier)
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

    /// The ticket, or the one cause of the session's end. A failed check ends the session.
    fn ticket(&self) -> Result<Arc<SessionAuthorization>, NativeError> {
        if let Some(end) = self.ended.get() {
            return Err(end.error());
        }
        // The check may lose to another cause. Only the stored one counts.
        self.check().map_err(|error| self.end(Some(error)).error())
    }

    fn check(&self) -> Result<Arc<SessionAuthorization>, NativeError> {
        self.require_egress()?;
        // Admission and each renewal check the route capabilities of their ticket. Here only
        // network policy, time and governance vary.
        let lease = self.lease();
        lease.check(unix_time()?, self.guards.policy.as_ref())?;
        match self.connection.close_reason() {
            Some(error) => Err(error.into()),
            None => Ok(lease),
        }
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
        let current = self.ticket()?;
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
        let current = self.ticket()?;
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
                lost = upgrade::silence(&self) => return Err(lost),
            };
            // Only the peer makes these fail. It must not pass for one that this end left.
            served.map_err(|_| NativeError::Quarantine)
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
        self.end(result.err());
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
pub struct SessionCheck {
    live: Weak<Live>,
    ended: Arc<OnceLock<End>>,
}

impl SessionCheck {
    /// Recheck the original connection's lifetime, policy, and ticket expiry. After the end
    /// this returns the session's own error, even if the session has been dropped.
    pub fn check(&self) -> Result<(), NativeError> {
        if let Some(live) = self.live.upgrade() {
            return live.ticket().map(|_| ());
        }
        // Dropping a session ends it first.
        let end = self.ended.get().map(End::error);
        Err(end.unwrap_or_else(|| PathError::StaleConnection.into()))
    }
}

/// Packets of a session, over all of its paths. The loss of its own packets tells this end a
/// slow path from a slow peer. The peer sees only what arrives.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketCount {
    pub sent: u64,
    /// Bytes of these packets, for all streams together and with headers and retransmissions.
    /// So this is an upper bound of the payload that has left, also for a single stream. It is
    /// never less than what the peer has received, and not an exact count of either.
    pub sent_bytes: u64,
    /// Declared lost so far, including a few probes for a larger MTU.
    pub lost: u64,
    /// UDP datagrams from the peer. One that is still there answers at least the keep-alive.
    pub received: u64,
}

/// The path that carries a session at this moment. The counters belong to that path, so they
/// start again when a relayed session moves to a direct path or back.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LinkStats {
    pub rtt: Duration,
    /// Congestion window in bytes.
    pub cwnd: u64,
    /// Bytes of all QUIC packets sent, including retransmissions.
    pub sent_bytes: u64,
    /// Declared lost so far, including a few probes for a larger MTU.
    pub lost_packets: u64,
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
            ended: Arc::default(),
            over: Notify::new(),
            carrier: watch::Sender::new(PathId::ZERO),
            consumed: AtomicU64::new(0),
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

    /// Ends the session, as dropping it does, while other tasks still use it. The peer sees an
    /// ordinary release. Every blocked call returns at once, with the same error as all later
    /// ones. Data that the peer has not read yet may be lost. Without effect after the end.
    pub fn close(&self) {
        self.live.end(None);
    }

    /// Why the session ended, or `None` while it goes on. Every caller gets the same answer,
    /// and it never changes. It is there as soon as any operation has failed for this reason.
    pub fn end_reason(&self) -> Option<SessionEnd> {
        self.live.ended.get().map(|end| end.seen.clone())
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
            sent_bytes: stats.sent_bytes,
            lost: stats.lost_packets,
            received: stats.udp_rx.datagrams,
        }
    }

    /// Measurements of the path that carries the session now, or `None` if it is gone.
    pub fn link_stats(&self) -> Option<LinkStats> {
        self.live.path_stats().map(|stats| LinkStats {
            rtt: stats.rtt,
            cwnd: stats.cwnd,
            sent_bytes: stats.sent_bytes,
            lost_packets: stats.lost_packets,
        })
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
        SessionCheck {
            live: Arc::downgrade(&self.live),
            ended: Arc::clone(&self.live.ended),
        }
    }

    /// Check before *each poll*, not just when constructing the I/O future. In particular,
    /// a blocked write must not send another batch when it wakes after revocation. The end of
    /// the session also wakes an operation that waits for something else than noq.
    pub(super) async fn guarded<T, E>(
        &self,
        operation: impl Future<Output = Result<T, E>>,
    ) -> Result<T, NativeError>
    where
        NativeError: From<E>,
    {
        // Before the first check, so that no end is missed.
        let mut over = pin!(self.live.over.notified());
        let mut operation = pin!(operation);
        poll_fn(|cx| {
            self.ticket()?;
            let Poll::Ready(result) = operation.as_mut().poll(cx) else {
                ready!(over.as_mut().poll(cx));
                self.ticket()?;
                return Poll::Pending;
            };
            self.ticket()?;
            Poll::Ready(result.map_err(NativeError::from))
        })
        .await
    }

    /// As [`Self::guarded`], for one write on the stream of `stopped`. The peer's
    /// `STOP_SENDING` ends it at once. noq would not report that before the write can go on,
    /// so not while other streams use up the window of the connection.
    async fn write(
        &self,
        stopped: Stopped,
        write: impl Future<Output = Result<(), WriteError>>,
    ) -> Result<(), NativeError> {
        let mut stopped = pin!(stopped);
        let mut write = pin!(write);
        self.guarded(poll_fn(|cx| {
            if let Poll::Ready(result) = write.as_mut().poll(cx) {
                return Poll::Ready(result);
            }
            Poll::Ready(Err(match ready!(stopped.as_mut().poll(cx)) {
                Ok(Some(code)) => WriteError::Stopped(code),
                Ok(None) => WriteError::ClosedStream,
                Err(lost) => lost.into(),
            }))
        }))
        .await
    }

    /// The error of an operation that does not wait. If the session ended meanwhile, that is
    /// the cause.
    fn cause(&self, error: impl Into<NativeError>) -> NativeError {
        self.ticket().err().unwrap_or_else(|| error.into())
    }

    /// Waits until the session is on a direct path. Fails if it ends before that. Ready at
    /// once on a direct path, and safe to cancel.
    pub(super) async fn direct(&self) -> Result<(), NativeError> {
        self.guarded(async {
            self.live.on_direct_path().await;
            Ok::<_, NativeError>(())
        })
        .await
    }

    /// Claims the match in the host's events, for its only transfer.
    fn claim(&self, trace: AuditTraceId) -> Result<&SessionEvents, NativeError> {
        let events = self.live.guards.events.as_deref();
        let events = events.ok_or(NativeError::EventSinkRequired)?;
        let end = self.live.last_expiry.lock();
        let end = end.map_err(|_| PathError::StaleConnection)?;
        events.claim(trace, *end)?;
        Ok(events)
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
        let events = self.claim(payload.audit_trace_id)?;
        Ok(Content::new(self, events, binding))
    }

    /// The only way to move data on an ASSIST session. As [`Self::content`], it works once per
    /// match.
    pub fn assist(&self) -> Result<Assist<'_>, NativeError> {
        let ticket = self.ticket()?;
        let payload = &ticket.payload;
        let claims = payload
            .assist_claims()
            .map_err(|_| deny("ticket does not authorize assisted fetching"))?;
        let events = self.claim(payload.audit_trace_id)?;
        Ok(Assist::new(self, events, claims))
    }

    /// A P2SP or ASSIST ticket never authorizes host data. No renewal can change the scope.
    fn require_general(&self) -> Result<(), NativeError> {
        let scope = self.ticket()?.payload.app_scope;
        if matches!(scope, AppScope::P2SP | AppScope::ASSIST) {
            return Err(NativeError::ContentOnly);
        }
        Ok(())
    }

    /// Open a stream. As in QUIC, the peer sees it only after a write, FIN or reset.
    /// A P2SP or ASSIST session refuses it, see [`Self::content`] and [`Self::assist`].
    pub async fn open_bi(&self) -> Result<NativeStream<'_>, NativeError> {
        self.require_general()?;
        self.open().await
    }

    /// A P2SP or ASSIST session refuses this, see [`Self::content`] and [`Self::assist`].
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

    /// A P2SP or ASSIST session refuses this, see [`Self::content`] and [`Self::assist`].
    pub fn send_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        self.require_general()?;
        self.queue_datagram(data)
    }

    /// A P2SP or ASSIST session refuses this, see [`Self::content`] and [`Self::assist`].
    pub async fn read_datagram(&self) -> Result<Bytes, NativeError> {
        self.require_general()?;
        self.next_datagram().await
    }

    /// The caller has checked the ticket.
    pub(super) fn queue_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        let max = self
            .datagram_limit()
            .ok_or_else(|| self.cause(PathError::DatagramsUnavailable))?;
        if data.len() > max {
            return Err(PathError::DatagramTooLarge {
                size: data.len(),
                max,
            }
            .into());
        }
        let queued = self.live.connection.send_datagram(data);
        queued.map_err(|error| self.cause(error))
    }

    pub(super) async fn next_datagram(&self) -> Result<Bytes, NativeError> {
        self.guarded(self.live.connection.read_datagram()).await
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sending {
    Open,
    Finished,
    Reset,
}

/// The only scope in whose sessions a stream may have this kind.
const fn scope_of(kind: StreamKind) -> AppScope {
    match kind {
        StreamKind::Range => AppScope::P2SP,
        StreamKind::Fetch => AppScope::ASSIST,
    }
}

/// A bidirectional stream tied to the session's immutable authorization generation.
pub struct NativeStream<'a> {
    session: &'a NativeSession,
    send: SendStream,
    recv: RecvStream,
    sending: Sending,
    /// Receiving ended before FIN. noq reports a FIN to all later reads.
    cut: bool,
    sent: u64,
    received: u64,
}

impl fmt::Debug for NativeStream<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeStream")
            .field("id", &self.recv.id())
            .field("sending", &self.sending)
            .finish_non_exhaustive()
    }
}

impl<'a> NativeStream<'a> {
    fn new(session: &'a NativeSession, (send, recv): StreamPair) -> Self {
        Self {
            session,
            send,
            recv,
            sending: Sending::Open,
            cut: false,
            sent: 0,
            received: 0,
        }
    }

    fn count_received(&mut self, bytes: usize) {
        self.received = add(self.received, bytes);
        let consumed = &self.session.live.consumed;
        consumed.fetch_add(add(0, bytes), Ordering::Relaxed);
    }

    /// Cancellation may leave a prefix written. Reset or discard that stream rather than
    /// retrying a non-idempotent message on it. If the peer stops the stream, this fails at
    /// once with [`NativeError::RemoteReset`], even while flow control blocks it.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), NativeError> {
        self.session.ticket()?;
        for batch in data.chunks(WRITE_BATCH) {
            let stopped = self.send.stopped();
            let write = self.send.write_all(batch);
            self.session.write(stopped, write).await?;
            self.sent = add(self.sent, batch.len());
        }
        Ok(())
    }

    /// Pass an owned buffer to QUIC in bounded slices without copying its payload.
    /// As with `write_all`, discard the stream if cancelled during a partial write.
    pub async fn write_bytes(&mut self, mut data: Bytes) -> Result<(), NativeError> {
        loop {
            let batch = data.split_to(data.len().min(WRITE_BATCH));
            let bytes = batch.len();
            let stopped = self.send.stopped();
            let write = self.send.write_chunk(batch);
            self.session.write(stopped, write).await?;
            self.sent = add(self.sent, bytes);
            if data.is_empty() {
                return Ok(());
            }
        }
    }

    /// Half-close only the sending direction. [`Self::stopped`] tells when the peer has
    /// received everything.
    pub fn finish(&mut self) -> Result<(), NativeError> {
        self.session.ticket()?;
        let finished = self.send.finish();
        finished.map_err(|error| self.session.cause(error))?;
        self.sending = Sending::Finished;
        Ok(())
    }

    /// Waits until the peer stops this stream, and returns its code. After [`Self::finish`],
    /// `None` means that the peer's transport has received all data, which does not tell
    /// whether the application has read it. Before, this waits for a stop only.
    ///
    /// A code that this library does not know is [`NativeError::Write`]. So is a stream that
    /// this end has reset, because nobody knows then what the peer has.
    ///
    /// Safe to cancel.
    pub async fn stopped(&mut self) -> Result<Option<AppErrorCode>, NativeError> {
        self.session.ticket()?;
        if self.sending == Sending::Reset {
            return Err(NativeError::Write(WriteError::ClosedStream));
        }
        let stopped = self.send.stopped();
        let stopped = async { stopped.await.map_err(WriteError::from) };
        let Some(code) = self.session.guarded(stopped).await? else {
            return Ok(None);
        };
        match application_code(code) {
            Some(code) => Ok(Some(code)),
            None => Err(NativeError::Write(WriteError::Stopped(code))),
        }
    }

    /// Read the type byte of a stream from [`Content::accept_bi`] or [`Assist::accept`]. `None`
    /// is a kind that this library does not implement or that does not belong to the scope of
    /// the session, or none at all: both directions have been reset with
    /// [`AppErrorCode::Unsupported`], and the session goes on.
    ///
    /// The peer can withhold the byte. Bound this like any other read.
    pub async fn read_kind(&mut self) -> Result<Option<StreamKind>, NativeError> {
        self.require_uncut()?;
        let mut byte = [0];
        let read = self.session.guarded(self.recv.read(&mut byte)).await;
        self.cut = read.is_err();
        let read = read?;
        let [byte] = byte;
        if read.is_some() {
            self.count_received(1);
            let scope = self.session.admission_ticket().payload.app_scope;
            if let Some(kind) = StreamKind::from_u8(byte)
                && scope_of(kind) == scope
            {
                return Ok(Some(kind));
            }
        }
        // The peer may have given up either direction already.
        let code = VarInt::from_u32(AppErrorCode::Unsupported.as_u32());
        let _closed = (self.recv.stop(code), self.send.reset(code));
        self.sending = Sending::Reset;
        self.cut = true;
        Ok(None)
    }

    /// Bytes read from the peer so far.
    pub const fn received(&self) -> u64 {
        self.received
    }

    /// After a reset or a stop, noq would report the end of the data.
    fn require_uncut(&self) -> Result<(), NativeError> {
        if self.cut {
            return Err(self
                .session
                .cause(NativeError::Read(ReadError::ClosedStream)));
        }
        Ok(())
    }

    /// Read the next bytes in order without copying them, at most `max`, which must not be 0.
    /// `None` is the peer's FIN. The boundaries of the chunks mean nothing.
    ///
    /// Safe to cancel: no byte is lost. After a reset by the peer or [`Self::stop`], every
    /// read fails, so a stream that was cut short never looks finished.
    pub async fn read_chunk(&mut self, max: usize) -> Result<Option<Bytes>, NativeError> {
        self.require_uncut()?;
        let read = self.session.guarded(self.recv.read_chunk(max)).await;
        self.cut = read.is_err();
        let chunk = read?;
        if let Some(chunk) = &chunk {
            self.count_received(chunk.len());
        }
        Ok(chunk)
    }

    /// Stop receiving. Unread data is discarded, and the peer's writes fail with `code`. An
    /// error means that there was nothing left to stop. Sending is not affected.
    pub fn stop(&mut self, code: AppErrorCode) -> Result<(), NativeError> {
        self.session.ticket()?;
        let stopped = self.recv.stop(VarInt::from_u32(code.as_u32()));
        stopped.map_err(|error| self.session.cause(error))?;
        self.cut = true;
        Ok(())
    }

    /// Read one FIN-delimited response, checking the bound before growing the result.
    /// Cancelling the read consumes any prefix already received; discard that stream.
    pub async fn read_to_end(&mut self, limit: usize) -> Result<Vec<u8>, NativeError> {
        self.require_uncut()?;
        let mut result = Vec::new();
        let mut chunks = [const { Bytes::new() }; 32];
        loop {
            let read = self.recv.read_many_chunks(&mut chunks);
            let read = self.session.guarded(read).await;
            self.cut = read.is_err();
            let Some(count) = read? else {
                return Ok(result);
            };
            for chunk in chunks.iter().take(count) {
                if chunk.len() > limit.saturating_sub(result.len()) {
                    // The final batch may already have consumed FIN. A closed receive
                    // half must not mask the application limit violation.
                    let _closed = self
                        .recv
                        .stop(VarInt::from_u32(AppErrorCode::PolicyDenied.as_u32()));
                    self.cut = true;
                    return Err(NativeError::TooLong);
                }
                result.try_reserve(chunk.len())?;
                result.extend_from_slice(chunk);
                self.count_received(chunk.len());
            }
        }
    }

    /// Abort transmission with a typed application error instead of sending FIN.
    pub fn reset(&mut self, code: AppErrorCode) -> Result<(), NativeError> {
        self.session.ticket()?;
        let reset = self.send.reset(VarInt::from_u32(code.as_u32()));
        reset.map_err(|error| self.session.cause(error))?;
        self.sending = Sending::Reset;
        Ok(())
    }
}

impl Drop for NativeStream<'_> {
    fn drop(&mut self) {
        // noq would otherwise implicitly FIN a cancelled or partially written reply.
        if self.sending == Sending::Open {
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
    use std::future::poll_fn;
    use std::net::{Ipv4Addr, UdpSocket};
    use std::pin::{Pin, pin};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::task::Poll;
    use std::time::Duration;

    use bytes::Bytes;
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::AppErrorCode;
    use fluxlink_proto::assist::{AssistClaims, AssistKind, ResourceHash};
    use fluxlink_proto::control::{
        ContentId, ObservabilityEvent, ObservabilityEventKind, SessionCloseReason, TransferReceipt,
    };
    use fluxlink_proto::registry::AppScope;
    use fluxlink_proto::ticket::{PeerId, SignedTicket};
    use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
    use noq::{ConnectionError, Runtime, VarInt, WriteError};
    use tokio::time::timeout;

    use super::{NativeSession, NativeStream, RENEW, SessionEnd};
    use crate::native::tests::{allow_all, ticket};
    use crate::native::{NativeEndpoint, NativeError, SessionGuards};
    use crate::rpk::Identity;
    use crate::{
        ConnectionPath, ObservabilitySink, PathError, PeerConnConfig, PolicyDecision, PolicyGuard,
        SessionEvents,
    };

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    const LIMIT: Duration = Duration::from_secs(10);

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

    /// Both ends of a session, with the endpoints that carry it.
    async fn connected(
        near: SessionGuards,
        far: SessionGuards,
    ) -> TestResult<([NativeEndpoint; 2], NativeSession, NativeSession)> {
        let (client, near) = endpoint(1, near)?;
        let (server, far) = endpoint(2, far)?;
        let signed = ticket(near, far)?;
        let address = server.local_addr()?;
        let (near, far) = tokio::try_join!(client.connect(address, far, signed), server.accept())?;
        Ok(([client, server], near, far))
    }

    /// Allows every ticket until it is set.
    #[derive(Default)]
    struct Revoked(AtomicBool);

    impl PolicyGuard for Revoked {
        fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
            if self.0.load(Ordering::Acquire) {
                PolicyDecision::Deny {
                    code: AppErrorCode::ContentRevoked,
                    reason: "revoked".into(),
                }
            } else {
                PolicyDecision::Allow
            }
        }

        fn check_content(&self, _: &ContentId) -> PolicyDecision {
            PolicyDecision::Allow
        }
    }

    fn revocable(policy: &Arc<Revoked>) -> SessionGuards {
        let policy = Arc::clone(policy);
        SessionGuards {
            policy,
            ..allow_all()
        }
    }

    /// Counts how often the host hears of the end of a session.
    #[derive(Default)]
    struct Ends(AtomicUsize);

    impl ObservabilitySink for Ends {
        fn emit(&self, event: &ObservabilityEvent) {
            if matches!(event.kind, ObservabilityEventKind::SessionClosed { .. }) {
                self.0.fetch_add(1, Ordering::AcqRel);
            }
        }

        fn emit_receipt(&self, _: &TransferReceipt) {}
    }

    async fn poll_once<F: Future>(mut future: Pin<&mut F>) -> Poll<F::Output> {
        poll_fn(|cx| Poll::Ready(future.as_mut().poll(cx))).await
    }

    /// Lets `end` end the session while calls of every kind are blocked, and returns the one
    /// error that these and all later calls have to give.
    async fn answer(
        session: &NativeSession,
        end: impl Future<Output = TestResult>,
    ) -> TestResult<NativeError> {
        let queued = session.authorization_check();
        let mut reading = session.open_bi().await?;
        reading.write_all(b"request").await?;
        let mut waiting = session.open_bi().await?;
        waiting.write_all(b"request").await?;
        let calls = async {
            tokio::join!(
                biased;
                reading.read_chunk(1),
                waiting.stopped(),
                session.accept_bi(),
                session.read_datagram(),
                end,
            )
        };
        let (read, stopped, accepted, datagram, ended) = timeout(LIMIT, calls).await?;
        ended?;
        let answers = [
            read.err(),
            stopped.err(),
            accepted.err(),
            datagram.err(),
            session.route().err(),
            session.open_bi().await.err(),
            session.send_datagram(Bytes::from_static(b"late")).err(),
            reading.read_chunk(1).await.err(),
            reading.write_all(b"late").await.err(),
            reading.finish().err(),
            waiting.stop(AppErrorCode::Unavailable).err(),
            waiting.reset(AppErrorCode::Unavailable).err(),
            waiting.stopped().await.err(),
            queued.check().err(),
        ];
        let told = session.ticket().err().ok_or("the session goes on")?;
        let expected = format!("{told:?}");
        for answer in answers {
            let answer = answer.ok_or("a call succeeded after the end")?;
            assert_eq!(format!("{answer:?}"), expected);
        }
        Ok(told)
    }

    const fn end(reason: SessionCloseReason, error: Option<ConnectionError>) -> SessionEnd {
        SessionEnd { reason, error }
    }

    #[tokio::test]
    async fn a_local_close_gives_every_caller_the_same_answer() -> TestResult {
        let (_ends, near, far) = connected(allow_all(), allow_all()).await?;
        assert_eq!(near.end_reason(), None);
        let told = Box::pin(answer(&near, async {
            near.close();
            Ok(())
        }))
        .await?;
        assert!(
            matches!(
                told,
                NativeError::Connection(ConnectionError::LocallyClosed)
            ),
            "{told:?}"
        );
        near.close();
        assert_eq!(
            near.end_reason(),
            Some(end(SessionCloseReason::Released, None))
        );

        timeout(LIMIT, far.live.connection.closed()).await?;
        assert!(far.ticket().is_err());
        // Too late to be the cause.
        far.close();
        let seen = far.end_reason().ok_or("the peer did not notice")?;
        assert_eq!(seen.reason, SessionCloseReason::PeerClosed(None));
        assert!(matches!(
            seen.error,
            Some(ConnectionError::ApplicationClosed(_))
        ));

        let late = near.authorization_check();
        drop(near);
        assert!(matches!(
            late.check(),
            Err(NativeError::Connection(ConnectionError::LocallyClosed))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn a_revoked_ticket_gives_every_caller_the_same_answer_at_both_ends() -> TestResult {
        const CODE: AppErrorCode = AppErrorCode::ContentRevoked;
        for at_near in [true, false] {
            let policy = Arc::new(Revoked::default());
            let (_ends, near, far) = connected(allow_all(), revocable(&policy)).await?;
            let revoke = async {
                policy.0.store(true, Ordering::Release);
                Ok(())
            };
            let session = if at_near { &near } else { &far };
            let told = Box::pin(answer(session, revoke)).await?;
            // Permission that comes back does not bring back the session.
            policy.0.store(false, Ordering::Release);
            let again = session.ticket().err().ok_or("the session came back")?;
            assert_eq!(format!("{again:?}"), format!("{told:?}"));
            let seen = session.end_reason().ok_or("no reason")?;
            if at_near {
                assert_eq!(seen.reason, SessionCloseReason::PeerClosed(Some(CODE)));
                let NativeError::Connection(error) = told else {
                    return Err(told.into());
                };
                assert_eq!(seen.error, Some(error));
            } else {
                assert_eq!(seen, end(SessionCloseReason::Denied(CODE), None));
                assert!(
                    matches!(
                        &told,
                        NativeError::Path(PathError::AuthorizationDenied { code: CODE, .. })
                    ),
                    "{told:?}"
                );
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_withdrawn_udp_permission_gives_every_caller_the_same_answer() -> TestResult {
        let withdrawn = Arc::new(UdpWithdrawn::default());
        let network = Arc::clone(&withdrawn);
        let guards = SessionGuards {
            network,
            ..allow_all()
        };
        let (_ends, near, _far) = connected(guards, allow_all()).await?;
        let withdraw = async {
            withdrawn.0.store(true, Ordering::Release);
            Ok(())
        };
        let told = Box::pin(answer(&near, withdraw)).await?;
        assert!(
            matches!(told, NativeError::Path(PathError::NativeUdpForbidden)),
            "{told:?}"
        );
        withdrawn.0.store(false, Ordering::Release);
        assert!(matches!(
            near.ticket(),
            Err(NativeError::Path(PathError::NativeUdpForbidden))
        ));
        assert_eq!(
            near.end_reason().map(|end| end.reason),
            Some(SessionCloseReason::Denied(AppErrorCode::PolicyDenied))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_lost_transport_gives_every_caller_the_same_answer() -> TestResult {
        let (_ends, near, _far) = connected(allow_all(), allow_all()).await?;
        let lose = async {
            near.live.endpoint.close(VarInt::from_u32(0), b"");
            Ok(())
        };
        let told = Box::pin(answer(&near, lose)).await?;
        let NativeError::Connection(error) = told else {
            return Err(told.into());
        };
        assert_eq!(
            near.end_reason(),
            Some(end(SessionCloseReason::TransportLost, Some(error)))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_silent_path_gives_every_caller_the_same_answer() -> TestResult {
        let (_ends, near, _far) = connected(allow_all(), allow_all()).await?;
        let silence = async {
            near.live.end(Some(ConnectionError::TimedOut.into()));
            Ok(())
        };
        let told = Box::pin(answer(&near, silence)).await?;
        assert!(
            matches!(told, NativeError::Connection(ConnectionError::TimedOut)),
            "{told:?}"
        );
        assert_eq!(
            near.end_reason(),
            Some(end(
                SessionCloseReason::TransportLost,
                Some(ConnectionError::TimedOut)
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_protocol_violation_gives_every_caller_the_same_answer() -> TestResult {
        let (_ends, near, far) = connected(allow_all(), allow_all()).await?;
        let violate = async {
            let unreadable = Bytes::from_static(&[0]);
            far.live.send_control(RENEW, unreadable).await?;
            Ok(())
        };
        let told = Box::pin(answer(&near, violate)).await?;
        assert!(matches!(told, NativeError::Quarantine), "{told:?}");
        assert_eq!(
            near.end_reason(),
            Some(end(
                SessionCloseReason::Denied(AppErrorCode::PolicyDenied),
                None
            ))
        );
        Ok(())
    }

    #[tokio::test]
    async fn causes_at_the_same_time_leave_one_answer_and_one_event() -> TestResult {
        let policy = Arc::new(Revoked::default());
        let ends = Arc::new(Ends::default());
        let sink = Arc::clone(&ends);
        let guards = SessionGuards {
            events: Some(Arc::new(SessionEvents::new(sink))),
            ..revocable(&policy)
        };
        let (_ends, near, _far) = connected(guards, allow_all()).await?;
        let told: Vec<String> = std::thread::scope(|scope| {
            let callers: Vec<_> = (0..8)
                .map(|caller| {
                    let (near, policy) = (&near, &policy);
                    scope.spawn(move || {
                        if caller % 2 == 0 {
                            near.close();
                        } else {
                            policy.0.store(true, Ordering::Release);
                        }
                        format!("{:?}", near.ticket().err())
                    })
                })
                .collect();
            callers
                .into_iter()
                .map(|caller| caller.join().unwrap_or_default())
                .collect()
        });
        assert!(near.end_reason().is_some());
        let expected = format!("{:?}", near.ticket().err());
        for answer in told {
            assert_eq!(answer, expected);
        }
        drop(near);
        assert_eq!(ends.0.load(Ordering::Acquire), 1);
        Ok(())
    }

    /// Writes until flow control blocks the stream. The peer must not read.
    async fn fill(stream: &mut NativeStream<'_>) -> TestResult {
        let batch = vec![0; 256 * 1024];
        let quiet = Duration::from_millis(200);
        while let Ok(written) = timeout(quiet, stream.write_all(&batch)).await {
            written?;
        }
        Ok(())
    }

    /// Writes until this fails, which is the only way for it to end.
    async fn write_on(stream: &mut NativeStream<'_>) -> NativeError {
        let batch = vec![0; 256 * 1024];
        loop {
            if let Err(error) = stream.write_all(&batch).await {
                return error;
            }
        }
    }

    #[tokio::test]
    async fn close_wakes_a_blocked_read_write_and_accept() -> TestResult {
        let (_ends, near, _far) = connected(allow_all(), allow_all()).await?;
        let mut reading = near.open_bi().await?;
        let mut writing = near.open_bi().await?;
        fill(&mut writing).await?;
        let calls = async {
            tokio::join!(
                biased;
                reading.read_chunk(1),
                write_on(&mut writing),
                near.accept_bi(),
                async { near.close() },
            )
        };
        let (read, written, accepted, ()) = timeout(LIMIT, calls).await?;
        for error in [read.err(), Some(written), accepted.err()] {
            assert!(
                matches!(
                    error,
                    Some(NativeError::Connection(ConnectionError::LocallyClosed))
                ),
                "{error:?}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_stop_reaches_a_writer_that_another_stream_blocks() -> TestResult {
        let (_ends, near, far) = connected(allow_all(), allow_all()).await?;
        // Nobody reads this one, so it keeps the window of the whole connection.
        let mut hog = near.open_bi().await?;
        let mut writing = near.open_bi().await?;
        writing.write_all(b"request").await?;
        fill(&mut hog).await?;
        let _unread = timeout(LIMIT, far.accept_bi()).await??;
        let mut incoming = timeout(LIMIT, far.accept_bi()).await??;
        let stop = async {
            let request = incoming.read_chunk(64).await?;
            incoming.stop(AppErrorCode::Unavailable)?;
            // This end gave up, which must not look like the end of the data.
            let late = incoming.read_chunk(64).await;
            Ok::<_, NativeError>((request, late))
        };
        let calls = async { tokio::join!(biased; write_on(&mut writing), stop) };
        let (written, stopped) = timeout(LIMIT, calls).await?;
        assert!(
            matches!(written, NativeError::RemoteReset(AppErrorCode::Unavailable)),
            "{written:?}"
        );
        let (request, late) = stopped?;
        assert_eq!(request.as_deref(), Some(b"request".as_slice()));
        assert!(late.is_err());
        let code = timeout(LIMIT, writing.stopped()).await??;
        assert_eq!(code, Some(AppErrorCode::Unavailable));
        Ok(())
    }

    #[tokio::test]
    async fn stopped_is_none_only_after_the_peer_has_all_data() -> TestResult {
        let (_ends, near, far) = connected(allow_all(), allow_all()).await?;
        let mut outgoing = near.open_bi().await?;
        outgoing.write_all(b"everything").await?;
        assert!(poll_once(pin!(outgoing.stopped())).await.is_pending());
        outgoing.finish()?;
        // No packet has left since the write, because nothing else could run.
        assert!(poll_once(pin!(outgoing.stopped())).await.is_pending());
        assert_eq!(timeout(LIMIT, outgoing.stopped()).await??, None);
        let mut incoming = timeout(LIMIT, far.accept_bi()).await??;
        assert_eq!(incoming.read_to_end(64).await?, b"everything");
        let stats = near.link_stats().ok_or("no path")?;
        assert!(stats.cwnd > 0 && stats.sent_bytes >= 10, "{stats:?}");

        // After a reset, an acknowledgement says nothing about the data.
        let mut abandoned = near.open_bi().await?;
        abandoned.write_all(b"partial").await?;
        abandoned.reset(AppErrorCode::LocalDataChanged)?;
        assert!(matches!(
            timeout(LIMIT, abandoned.stopped()).await?,
            Err(NativeError::Write(WriteError::ClosedStream))
        ));
        let mut incoming = timeout(LIMIT, far.accept_bi()).await??;
        let error = loop {
            match timeout(LIMIT, incoming.read_chunk(64)).await? {
                Ok(chunk) => assert!(chunk.is_some(), "a reset looks like FIN"),
                Err(error) => break error,
            }
        };
        assert!(
            matches!(
                error,
                NativeError::RemoteReset(AppErrorCode::LocalDataChanged)
            ),
            "{error:?}"
        );
        assert!(incoming.read_chunk(64).await.is_err());

        // A code that nobody knows is a stop as well.
        let mut refused = near.open_bi().await?;
        refused.write_all(b"request").await?;
        let mut incoming = timeout(LIMIT, far.accept_bi()).await??;
        let unknown = VarInt::from_u32(u32::MAX);
        incoming.recv.stop(unknown)?;
        let stopped = timeout(LIMIT, refused.stopped()).await?;
        assert!(
            matches!(
                stopped,
                Err(NativeError::Write(WriteError::Stopped(code))) if code == unknown
            ),
            "{stopped:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn a_cancelled_read_chunk_loses_no_byte() -> TestResult {
        let (_ends, near, far) = connected(allow_all(), allow_all()).await?;
        let data = (0..100_000_u32)
            .map(|at| u8::try_from(at % 251))
            .collect::<Result<Vec<u8>, _>>()?;
        let mut outgoing = near.open_bi().await?;
        let sending = async {
            for piece in data.chunks(700) {
                outgoing.write_all(piece).await?;
                tokio::task::yield_now().await;
            }
            outgoing.finish()
        };
        let receiving = async {
            let mut incoming = far.accept_bi().await?;
            let mut received = Vec::new();
            let mut cancelled = 0_usize;
            loop {
                // Every read that has to wait is dropped.
                match poll_once(pin!(incoming.read_chunk(500))).await {
                    Poll::Pending => {
                        cancelled = cancelled.saturating_add(1);
                        tokio::task::yield_now().await;
                    }
                    Poll::Ready(chunk) => {
                        let Some(chunk) = chunk? else { break };
                        assert!(!chunk.is_empty() && chunk.len() <= 500);
                        received.extend_from_slice(&chunk);
                    }
                }
            }
            assert_eq!(incoming.received(), u64::try_from(received.len())?);
            // The end stays the end.
            assert_eq!(incoming.read_chunk(500).await?, None);
            TestResult::Ok((received, cancelled))
        };
        let (sent, received) = timeout(LIMIT, async { tokio::join!(sending, receiving) }).await?;
        sent?;
        let (received, cancelled) = received?;
        assert!(cancelled > 0);
        assert!(received == data, "the data differs");
        Ok(())
    }

    #[tokio::test]
    async fn direct_waits_for_the_route_or_the_end() -> TestResult {
        let relayed = |seed: u8, pin: Option<PeerId>| -> TestResult<NativeEndpoint> {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
            Ok(NativeEndpoint::new(
                noq::TokioRuntime.wrap_udp_socket(socket)?,
                Identity::from_seed([seed; 32])?,
                allow_all(),
                PeerConnConfig::default(),
                ConnectionPath::UdpRelay,
                pin,
            )?)
        };
        let near = Identity::from_seed([1; 32])?.peer_id();
        let far = Identity::from_seed([2; 32])?.peer_id();
        let (client, server) = (relayed(1, None)?, relayed(2, Some(near))?);
        let signed = ticket(near, far)?;
        let address = server.local_addr()?;
        let (near, far) = tokio::try_join!(client.connect(address, far, signed), server.accept())?;

        let switch = async {
            let live = &near.live;
            live.peer
                .send_modify(|peer| peer.follow(ConnectionPath::Direct, None));
            live.path_changed.notify_waiters();
        };
        let calls = async { tokio::join!(biased; near.direct(), switch) };
        let (switched, ()) = timeout(LIMIT, calls).await?;
        switched?;
        assert!(matches!(
            poll_once(pin!(near.direct())).await,
            Poll::Ready(Ok(()))
        ));

        let calls = async { tokio::join!(biased; far.direct(), async { far.close() }) };
        let (ended, ()) = timeout(LIMIT, calls).await?;
        assert!(
            matches!(
                ended,
                Err(NativeError::Connection(ConnectionError::LocallyClosed))
            ),
            "{ended:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn only_an_assist_ticket_gives_assist_and_nothing_else() -> TestResult {
        let guards = || SessionGuards {
            events: Some(Arc::new(SessionEvents::new(Arc::new(Ends::default())))),
            ..allow_all()
        };
        let (_ends, general, _far) = connected(guards(), guards()).await?;
        assert!(matches!(
            general.assist(),
            Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
        ));

        let (client, near) = endpoint(1, guards())?;
        let (server, far) = endpoint(2, guards())?;
        let claims = AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([5; 32])?,
        };
        let mut payload = ticket(near, far)?.payload;
        payload.app_scope = AppScope::ASSIST;
        payload.app_claims = claims.encode().to_vec();
        payload.binding = None;
        let key = SigningKey::from_bytes(&[9; 32]);
        let signed = SignedTicket::sign("issuer".into(), payload, &key);
        let address = server.local_addr()?;
        let (near, _far) = tokio::try_join!(client.connect(address, far, signed), server.accept())?;
        for refusal in [
            near.open_bi().await.err(),
            near.accept_bi().await.err(),
            near.send_datagram(Bytes::from_static(b"data")).err(),
            near.read_datagram().await.err(),
        ] {
            assert!(
                matches!(refusal, Some(NativeError::ContentOnly)),
                "{refusal:?}"
            );
        }
        assert!(near.content().is_err());
        assert_eq!(near.assist()?.claims(), claims);
        assert!(matches!(near.assist(), Err(NativeError::ContentClaimed)));
        Ok(())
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
            live.ended.get().map(|end| end.seen.reason),
            Some(SessionCloseReason::Denied(AppErrorCode::PolicyDenied))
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
        session.live.end(Some(denied));
        assert!(matches!(
            session.end_reason().map(|end| end.reason),
            Some(SessionCloseReason::PeerClosed(_))
        ));
        Ok(())
    }
}
