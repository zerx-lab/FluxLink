//! A host's tunnel in the place of the physical UDP socket.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::task::{Context, Poll, ready};

use fluxlink_sock::MappedAddr;
use noq::udp::RecvMeta;
use noq::{AsyncUdpSocket, UdpSender};

/// The relay's address within the control endpoint. No real socket ever sees it.
pub(super) const RELAY: SocketAddr = MappedAddr::from_slot(u64::MAX).as_socket_addr();

/// Everything that leaves goes to the relay, so everything that arrives is from the relay.
pub(super) struct Tunnel(pub(super) Box<dyn AsyncUdpSocket>);

impl fmt::Debug for Tunnel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Tunnel").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for Tunnel {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.0.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.0.poll_recv(cx, bufs, meta))?;
        for info in meta.iter_mut().take(count) {
            info.addr = RELAY;
            info.dst_ip = None;
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(MappedAddr::from_slot(0).as_socket_addr())
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.0.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.0.may_fragment()
    }
}
