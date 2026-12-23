//! Share one physical UDP port between QUIC, authenticated relay datagrams and NAT probes.
//!
//! The callback runs synchronously on the receive task. It must not block or re-enter
//! the endpoint. The buffer is borrowed for the call and may be re-tagged in place.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};

use fluxlink_proto::wire::{
    MAX_RELAY_INNER_PAYLOAD, PROBE_PACKET_LEN, RELAY_HEADER_LEN, WireFirstByte,
};
use noq::udp::RecvMeta;
use noq::{AsyncUdpSocket, UdpSender};

/// The same physical egress as the control socket, with a distinct waker per sender.
#[derive(Debug)]
pub struct SharedEgress(Arc<Mutex<Box<dyn AsyncUdpSocket>>>);

impl SharedEgress {
    pub fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .create_sender()
    }
}

/// Splits each GRO batch by its reported stride before demultiplexing. Private,
/// malformed and unrecognized datagrams never reach the QUIC decoder. `receive` gets the
/// `0x0C` and `0x0D` frames of a valid length, none of them authenticated yet.
pub fn multiplex(
    socket: Box<dyn AsyncUdpSocket>,
    receive: impl FnMut(SocketAddr, &mut [u8]) + Send + Sync + 'static,
) -> (Box<dyn AsyncUdpSocket>, SharedEgress) {
    let inner = Arc::new(Mutex::new(socket));
    let mux = Multiplexer {
        egress: SharedEgress(Arc::clone(&inner)),
        receive,
    };
    (Box::new(mux), SharedEgress(inner))
}

struct Multiplexer<F> {
    egress: SharedEgress,
    receive: F,
}

impl<F> fmt::Debug for Multiplexer<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Multiplexer").finish_non_exhaustive()
    }
}

impl<F: FnMut(SocketAddr, &mut [u8]) + Send + Sync + 'static> AsyncUdpSocket for Multiplexer<F> {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.egress.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = {
            let mut socket = self.egress.0.lock().map_err(|_| io::ErrorKind::Other)?;
            ready!(socket.poll_recv(cx, bufs, meta))?
        };
        if count > bufs.len().min(meta.len()) {
            return Poll::Ready(Err(io::ErrorKind::InvalidData.into()));
        }
        // Keep the original iovec positions. noq accounts for consumed slots and skips
        // zero-length entries, which also bounds work when all packets are private.
        for (bytes, info) in bufs.iter_mut().zip(meta).take(count) {
            filter_batch(bytes, info, &mut self.receive);
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.egress
            .0
            .lock()
            .map_err(|_| io::ErrorKind::Other)?
            .local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.egress
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.egress
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .may_fragment()
    }
}

fn filter_batch(
    buf: &mut [u8],
    info: &mut RecvMeta,
    receiver: &mut impl FnMut(SocketAddr, &mut [u8]),
) {
    let len = std::mem::take(&mut info.len);
    if info.stride == 0 || len > buf.len() {
        return;
    }
    let mut offset = 0;
    while offset < len {
        let end = offset.saturating_add(info.stride).min(len);
        let Some(packet) = buf.get_mut(offset..end) else {
            return;
        };
        match packet.first().copied().map(WireFirstByte::classify) {
            Some(WireFirstByte::QuicShortHeader | WireFirstByte::QuicLongHeader) => {
                // Only mixed GRO batches with earlier holes require a move.
                if info.len != offset {
                    buf.copy_within(offset..end, info.len);
                }
                info.len = info.len.saturating_add(end.saturating_sub(offset));
            }
            Some(WireFirstByte::RelayData)
                if packet.len() > RELAY_HEADER_LEN
                    && packet.len() <= RELAY_HEADER_LEN + MAX_RELAY_INNER_PAYLOAD =>
            {
                receiver(info.addr, packet);
            }
            Some(WireFirstByte::NatProbe) if packet.len() == PROBE_PACKET_LEN => {
                receiver(info.addr, packet);
            }
            _ => {}
        }
        offset = end;
    }
}

#[cfg(test)]
mod tests {
    use super::filter_batch;
    use fluxlink_proto::wire::RelayHeader;
    use noq::udp::RecvMeta;

    #[test]
    fn mixed_gro_preserves_quic_tail_and_never_delivers_bad_stride()
    -> Result<(), Box<dyn std::error::Error>> {
        let frame = RelayHeader::seal_frame(&[7; 32], 3, 9, &[0xc0; 3])?;
        let mut batch = Vec::from([0x40; 20]);
        batch.extend_from_slice(&frame);
        batch.extend_from_slice(&[0x0d; 20]);
        batch.extend_from_slice(&[0xc0; 20]);
        batch.extend_from_slice(&[0x41; 7]);
        let mut meta = RecvMeta::default();
        meta.len = batch.len();
        meta.stride = 20;
        let mut frames = Vec::new();
        filter_batch(&mut batch, &mut meta, &mut |_, bytes| {
            frames.extend_from_slice(bytes);
            bytes.fill(0);
        });
        assert_eq!(
            frames.split_at_checked(20),
            Some((&*frame, &[0x0d; 20][..]))
        );
        assert_eq!(meta.len, 47);
        assert_eq!(batch.get(..20), Some([0x40; 20].as_slice()));
        assert_eq!(batch.get(20..40), Some([0xc0; 20].as_slice()));
        assert_eq!(batch.get(40..meta.len), Some([0x41; 7].as_slice()));
        for (len, stride) in [(20, 0), (21, 20), (17, 17)] {
            meta.len = len;
            meta.stride = stride;
            let mut count = 0;
            filter_batch(&mut frame.to_vec(), &mut meta, &mut |_, _| count += 1);
            assert_eq!((meta.len, count), (0, 0));
        }
        // A NAT probe has exactly one valid length.
        for len in [19, 21] {
            meta.len = len;
            meta.stride = len;
            let mut count = 0;
            filter_batch(&mut [0x0d; 21], &mut meta, &mut |_, _| count += 1);
            assert_eq!((meta.len, count), (0, 0));
        }
        Ok(())
    }
}
