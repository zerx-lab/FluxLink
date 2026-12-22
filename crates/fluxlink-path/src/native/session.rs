use std::fmt;
use std::future::poll_fn;
use std::pin::pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::task::Poll;

use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEventKind, SessionCloseReason, SessionPath};
use fluxlink_proto::ticket::SignedTicket;
use noq::{Connection, ConnectionError, RecvStream, SendStream, VarInt};
use tokio::task::JoinHandle;

use super::{
    NativeError, SessionGuards, StreamPair, application_code, close_denied, denial_code, relay_end,
    unix_time,
};
use crate::events::EventKeys;
use crate::{ConnectionPath, PathError, PeerConn, PeerPair};

const WRITE_BATCH: usize = 64 * 1024;

struct Live {
    connection: Connection,
    relay: Option<Connection>,
    peer: PeerConn,
    guards: Arc<SessionGuards>,
    path: SessionPath,
    retired: AtomicBool,
    ended: OnceLock<SessionCloseReason>,
}

impl Live {
    /// Closes the connection, unless it already is, and reports the session's end. Only
    /// the first caller decides, so the reported reason is the one the peer receives.
    /// A withdrawn UDP permission is the exception: it also stops the close frame.
    fn end(&self, denied: Option<&NativeError>) {
        // The host's callback must not run inside the initializer, which it could re-enter.
        let forbidden = self.guards.require_udp().map_err(NativeError::from).err();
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
        if let Some((relayed, code)) = self.relay.as_ref().and_then(relay_end) {
            return Some((relayed, SessionCloseReason::RelayClosed(code)));
        }
        // Only `end` closes a session locally, and it reports that itself. Any other
        // local close is a failure of the endpoint.
        Some((error, SessionCloseReason::TransportLost))
    }

    fn report(&self, kind: impl FnOnce(SessionPath) -> ObservabilityEventKind) {
        self.guards
            .emit(EventKeys::from(self.peer.authorization().payload()), || {
                kind(self.path)
            });
    }

    fn ticket(&self) -> Result<&SignedTicket, NativeError> {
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

    fn current_ticket(&self) -> Result<&SignedTicket, NativeError> {
        self.guards.require_udp()?;
        // The route, ticket and generation are immutable for this connection. Admission
        // already checked route capabilities; only network policy, time and governance vary.
        let ticket = self
            .peer
            .authorization()
            .check(unix_time()?, self.guards.policy.as_ref())?;
        if self.retired.load(Ordering::Acquire) {
            // Operations that notice a remote close later get its reason as well.
            if let Some(SessionCloseReason::PeerClosed(_) | SessionCloseReason::RelayClosed(_)) =
                self.ended.get()
                && let Some((error, _)) = self.closed()
            {
                return Err(error.into());
            }
            return Err(PathError::StaleConnection.into());
        }
        if let Some((error, _)) = self.closed() {
            return Err(error.into());
        }
        Ok(ticket)
    }

    // No per-read timers. Closing the QUIC connection wakes every blocked stream and
    // DATAGRAM operation, and also stops outstanding retransmissions for idle callers.
    async fn monitor(self: Arc<Self>) {
        let closed = async {
            self.connection.closed().await;
            Ok(())
        };
        match self
            .guards
            .while_authorized(Some(self.peer.authorization()), closed)
            .await
        {
            Ok(()) => self.end(None),
            Err(error) => self.retire(&error),
        }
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

/// Authenticated native connection. Establish a fresh session to change the ticket;
/// replacing just one end's lease would not renew the other end or any relay allocation.
pub struct NativeSession {
    live: Arc<Live>,
    first: Mutex<Option<StreamPair>>,
    monitor: JoinHandle<()>,
}

impl fmt::Debug for NativeSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NativeSession")
            .field("active", &self.live.peer.active())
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
        connection: Connection,
        peer: PeerConn,
        guards: Arc<SessionGuards>,
        path: ConnectionPath,
        relay: Option<Connection>,
        first: Option<StreamPair>,
    ) -> Self {
        let live = Arc::new(Live {
            connection,
            relay,
            peer,
            guards,
            path: path.into(),
            retired: AtomicBool::new(false),
            ended: OnceLock::new(),
        });
        // Before the monitor starts, which may report the end at once.
        live.report(|path| ObservabilityEventKind::SessionEstablished { path });
        let monitor = tokio::spawn(Arc::clone(&live).monitor());
        Self {
            live,
            first: Mutex::new(first),
            monitor,
        }
    }

    /// Recheck time, current network permission and revocations before returning the ticket.
    pub fn ticket(&self) -> Result<&SignedTicket, NativeError> {
        self.live.ticket()
    }

    /// Authenticated identities for attributing work, including after disconnection.
    /// These do not confer authorization; check the ticket before scheduling a transfer.
    pub fn peers(&self) -> PeerPair {
        self.live.peer.authorization().peers()
    }

    /// Actual data path, independent of any unused relay capability on the ticket.
    pub fn route(&self) -> Result<ConnectionPath, NativeError> {
        self.ticket()?;
        self.live
            .peer
            .active()
            .map(|active| active.route)
            .ok_or_else(|| PathError::StaleConnection.into())
    }

    /// Bind queued work to this session without keeping the connection alive.
    pub fn authorization_check(&self) -> SessionCheck {
        SessionCheck(Arc::downgrade(&self.live))
    }

    /// Check before *each poll*, not just when constructing the I/O future. In particular,
    /// a blocked write must not send another batch when it wakes after revocation.
    async fn guarded<T, E>(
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

    /// Open a stream. As in QUIC, the peer sees it only after a write, FIN or reset.
    pub async fn open_bi(&self) -> Result<NativeStream<'_>, NativeError> {
        self.ticket()?;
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

    pub async fn accept_bi(&self) -> Result<NativeStream<'_>, NativeError> {
        let pair = self.guarded(self.live.connection.accept_bi()).await?;
        Ok(NativeStream::new(self, pair))
    }

    fn datagram_limit(&self) -> Option<usize> {
        let live = self.live.connection.max_datagram_size()?;
        match self.live.peer.active()?.route {
            ConnectionPath::Direct => Some(live),
            // Relay MTU discovery is disabled. Keep the relay header reserve enforced by
            // PeerConn, even when the peer advertises a larger receive buffer.
            ConnectionPath::UdpRelay => Some(live.min(self.live.peer.max_datagram_size()?)),
            _ => None,
        }
    }

    /// Effective send limit at this instant, or `None` when unavailable or no longer allowed.
    pub fn max_datagram_size(&self) -> Option<usize> {
        self.ticket().ok()?;
        self.datagram_limit()
    }

    pub fn send_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        self.ticket()?;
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

    pub async fn read_datagram(&self) -> Result<Bytes, NativeError> {
        self.guarded(self.live.connection.read_datagram()).await
    }
}

/// A bidirectional stream tied to the session's immutable authorization generation.
pub struct NativeStream<'a> {
    session: &'a NativeSession,
    send: SendStream,
    recv: RecvStream,
    finished: bool,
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
        }
    }

    /// Cancellation may leave a prefix written. Reset or discard that stream rather than
    /// retrying a non-idempotent message on it.
    pub async fn write_all(&mut self, data: &[u8]) -> Result<(), NativeError> {
        self.session.ticket()?;
        for batch in data.chunks(WRITE_BATCH) {
            self.session.guarded(self.send.write_all(batch)).await?;
        }
        Ok(())
    }

    /// Pass an owned buffer to QUIC in bounded slices without copying its payload.
    /// As with `write_all`, discard the stream if cancelled during a partial write.
    pub async fn write_bytes(&mut self, mut data: Bytes) -> Result<(), NativeError> {
        while data.len() > WRITE_BATCH {
            let batch = data.split_to(WRITE_BATCH);
            self.session.guarded(self.send.write_chunk(batch)).await?;
        }
        self.session.guarded(self.send.write_chunk(data)).await
    }

    /// Half-close only the sending direction.
    pub fn finish(&mut self) -> Result<(), NativeError> {
        self.session.ticket()?;
        self.send.finish()?;
        self.finished = true;
        Ok(())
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
    }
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
