//! Also gate transport-generated packets (handshake, retransmissions and keepalives).

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use fluxlink_sock::NetworkPolicy;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};
use tokio::sync::mpsc;

struct Gate {
    policy: Arc<dyn NetworkPolicy>,
    failure: mpsc::Sender<io::Error>,
}

pub(crate) struct Guarded {
    inner: Box<dyn AsyncUdpSocket>,
    gate: Arc<Gate>,
    failure: mpsc::Receiver<io::Error>,
}

struct GuardedSender {
    inner: Pin<Box<dyn UdpSender>>,
    gate: Arc<Gate>,
}

impl Guarded {
    pub(crate) fn new(inner: Box<dyn AsyncUdpSocket>, policy: Arc<dyn NetworkPolicy>) -> Self {
        let (tx, failure) = mpsc::channel(1);
        Self {
            inner,
            gate: Arc::new(Gate {
                policy,
                failure: tx,
            }),
            failure,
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
        if !self.gate.policy.allow_native_udp() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        if let Poll::Ready(Some(error)) = self.failure.poll_recv(cx) {
            self.failure.close();
            // A fatal send failure must not be ignored as a transient incoming ICMP error.
            return Poll::Ready(Err(io::Error::new(io::ErrorKind::ConnectionAborted, error)));
        }
        self.inner.poll_recv(cx, bufs, meta)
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
        let error = if this.gate.policy.allow_native_udp() {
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
