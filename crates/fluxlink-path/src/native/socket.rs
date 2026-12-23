//! Also gate transport-generated packets (handshake, retransmissions and keepalives), and
//! let a NAT traversal listen for its probes on the endpoint's own port.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, ready};

use fluxlink_proto::wire::ProbePacket;
use fluxlink_sock::NetworkPolicy;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};
use tokio::sync::{Mutex as AsyncMutex, MutexGuard, mpsc};

use crate::ConnectionPath;

type Listener = ([u8; 6], mpsc::Sender<(SocketAddr, ProbePacket)>);

/// Running traversals by their session tag. QUIC discards the probes as invalid packets.
#[derive(Default)]
pub(super) struct Taps {
    /// Length of the list, so that the receive path costs nothing while it is empty.
    active: AtomicUsize,
    listeners: Mutex<Vec<Listener>>,
}

impl Taps {
    /// Probes are not authenticated yet. When `depth` are waiting, further ones are lost.
    pub(super) fn listen(
        self: &Arc<Self>,
        tag: [u8; 6],
        depth: usize,
    ) -> (mpsc::Receiver<(SocketAddr, ProbePacket)>, Tap) {
        let (sender, inbox) = mpsc::channel(depth);
        let handle = mpsc::Sender::clone(&sender);
        self.update(|listeners| listeners.push((tag, sender)));
        let tap = Tap {
            taps: Arc::clone(self),
            handle,
        };
        (inbox, tap)
    }

    fn update(&self, change: impl FnOnce(&mut Vec<Listener>)) {
        let mut listeners = self
            .listeners
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        change(&mut listeners);
        self.active.store(listeners.len(), Ordering::Release);
    }

    fn inspect(&self, bytes: &[u8], info: &RecvMeta) {
        if info.stride == 0 {
            return;
        }
        let batch = bytes.get(..info.len).unwrap_or_default();
        for datagram in batch.chunks(info.stride) {
            let Ok(packet) = ProbePacket::decode(datagram) else {
                continue;
            };
            let listeners = self
                .listeners
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            for (_, sender) in listeners
                .iter()
                .filter(|(tag, _)| *tag == packet.session_tag)
            {
                let _full = sender.try_send((super::canonical(info.addr), packet));
            }
        }
    }
}

/// Raw access to a socket that belongs to a QUIC endpoint, for packets that are not QUIC.
pub(crate) struct ProbePort {
    sender: AsyncMutex<Pin<Box<dyn UdpSender>>>,
    taps: Arc<Taps>,
}

impl fmt::Debug for ProbePort {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProbePort").finish_non_exhaustive()
    }
}

impl ProbePort {
    pub(super) async fn sender(&self) -> MutexGuard<'_, Pin<Box<dyn UdpSender>>> {
        self.sender.lock().await
    }

    pub(super) fn taps(&self) -> Arc<Taps> {
        Arc::clone(&self.taps)
    }
}

/// Stops listening when dropped.
pub(super) struct Tap {
    taps: Arc<Taps>,
    handle: mpsc::Sender<(SocketAddr, ProbePacket)>,
}

impl Drop for Tap {
    fn drop(&mut self) {
        self.taps
            .update(|listeners| listeners.retain(|(_, sender)| !sender.same_channel(&self.handle)));
    }
}

struct Gate {
    route: ConnectionPath,
    policy: Arc<dyn NetworkPolicy>,
    failure: mpsc::Sender<io::Error>,
}

impl Gate {
    fn is_open(&self) -> bool {
        self.route.require_egress(self.policy.as_ref()).is_ok()
    }
}

pub(crate) struct Guarded {
    inner: Box<dyn AsyncUdpSocket>,
    gate: Arc<Gate>,
    failure: mpsc::Receiver<io::Error>,
    taps: Arc<Taps>,
}

struct GuardedSender {
    inner: Pin<Box<dyn UdpSender>>,
    gate: Arc<Gate>,
}

impl Guarded {
    /// `route` tells whether `inner` sends native UDP.
    pub(crate) fn new(
        inner: Box<dyn AsyncUdpSocket>,
        route: ConnectionPath,
        policy: Arc<dyn NetworkPolicy>,
    ) -> Self {
        Self::with_taps(inner, route, policy, Arc::default())
    }

    /// Keeps the listeners of the socket that this one replaces.
    pub(super) fn with_taps(
        inner: Box<dyn AsyncUdpSocket>,
        route: ConnectionPath,
        policy: Arc<dyn NetworkPolicy>,
        taps: Arc<Taps>,
    ) -> Self {
        let (tx, failure) = mpsc::channel(1);
        Self {
            inner,
            gate: Arc::new(Gate {
                route,
                policy,
                failure: tx,
            }),
            failure,
            taps,
        }
    }

    /// The caller must check the network policy itself.
    pub(crate) fn probe_port(&self) -> ProbePort {
        ProbePort {
            sender: AsyncMutex::new(self.inner.create_sender()),
            taps: Arc::clone(&self.taps),
        }
    }
}

impl fmt::Debug for Guarded {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Guarded").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Guarded {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(GuardedSender {
            inner: self.inner.create_sender(),
            gate: Arc::clone(&self.gate),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if !self.gate.is_open() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if let Poll::Ready(Some(error)) = self.failure.poll_recv(cx) {
            self.failure.close();
            // A fatal send failure must not be ignored as a transient incoming ICMP error.
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, error)));
        }
        let count = ready!(self.inner.poll_recv(cx, bufs, meta))?;
        if self.taps.active.load(Ordering::Acquire) != 0 {
            for (bytes, info) in bufs.iter().zip(meta.iter()).take(count) {
                self.taps.inspect(bytes, info);
            }
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

impl fmt::Debug for GuardedSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedSender").finish_non_exhaustive()
    }
}

impl UdpSender for GuardedSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // In noq 1.7 a send error exits the connection driver without waking blocked
        // streams. Report fatal errors via the endpoint's receive loop instead. Its
        // teardown wakes every connection driver, including this pending sender.
        let failure = &this.gate.failure;
        if failure.is_closed() || failure.capacity() == 0 {
            return Poll::Pending;
        }
        let error = if this.gate.is_open() {
            match this.inner.as_mut().poll_send(transmit, cx) {
                Poll::Ready(Err(error)) => error,
                result => return result,
            }
        } else {
            io::ErrorKind::PermissionDenied.into()
        };
        // One failure suffices even when several connection drivers fail concurrently.
        let _already_stopped = failure.try_send(error);
        Poll::Pending
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}
