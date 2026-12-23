//! The client's end of a tunnel as a socket for QUIC.

use std::io::{self, IoSliceMut};
use std::net::{Ipv6Addr, SocketAddr};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;

use super::{MAX_MESSAGE, QUEUE_DEPTH, Tunnel};

/// Datagrams that QUIC may hand over at once. They share one allocation.
const SEGMENTS: NonZeroUsize = NonZeroUsize::MIN.saturating_add(15);
const UNSPECIFIED: SocketAddr = SocketAddr::new(std::net::IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0);

/// Dropping the socket and its senders lets the task write the rest and close the tunnel.
#[derive(Debug)]
pub(super) struct TunnelSocket {
    inbound: mpsc::Receiver<Bytes>,
    outbound: mpsc::Sender<Bytes>,
}

impl TunnelSocket {
    pub(super) fn spawn<S>(tunnel: Tunnel<S>) -> Self
    where
        S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (outbound, queue) = mpsc::channel(QUEUE_DEPTH);
        let (deliver, inbound) = mpsc::channel(QUEUE_DEPTH);
        tokio::spawn(async move {
            // The end of `deliver` reports the failure to the socket. A full queue drops.
            let _ended = tunnel
                .run(queue, |packet| {
                    let _dropped = deliver.try_send(packet);
                })
                .await;
        });
        Self { inbound, outbound }
    }
}

impl AsyncUdpSocket for TunnelSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(TunnelSender(mpsc::Sender::clone(&self.outbound)))
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut count = 0_usize;
        for (buf, info) in bufs.iter_mut().zip(meta) {
            let packet = match self.inbound.poll_recv(cx) {
                Poll::Ready(Some(packet)) => packet,
                Poll::Ready(None) if count == 0 => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
                }
                Poll::Pending if count == 0 => return Poll::Pending,
                Poll::Ready(None) | Poll::Pending => break,
            };
            *info = RecvMeta::default();
            // A packet that does not fit leaves an empty slot, which noq skips.
            if let Some(output) = buf.get_mut(..packet.len()) {
                output.copy_from_slice(&packet);
                info.addr = UNSPECIFIED;
                info.len = packet.len();
                info.stride = packet.len();
            }
            count = count.saturating_add(1);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(UNSPECIFIED)
    }
}

#[derive(Debug)]
struct TunnelSender(mpsc::Sender<Bytes>);

impl UdpSender for TunnelSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        _: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let size = transmit.segment_size.unwrap_or(transmit.contents.len());
        // A broken tunnel fails `poll_recv`. To the sender it only looks lossy.
        if size == 0 || size > MAX_MESSAGE || self.0.capacity() == 0 || self.0.is_closed() {
            return Poll::Ready(Ok(()));
        }
        let mut rest = Bytes::copy_from_slice(transmit.contents);
        while !rest.is_empty() {
            let packet = rest.split_to(size.min(rest.len()));
            if self.0.try_send(packet).is_err() {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        SEGMENTS
    }
}
