use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};

use fluxlink_proto::wire::{
    MAX_RELAY_INNER_PAYLOAD, ProbeReplayWindow, RELAY_HEADER_LEN, RelayHeader, WireFirstByte,
};
use fluxlink_sock::MappedAddr;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, Connection, Endpoint, OnClosed, UdpSender, VarInt};
use tokio::sync::mpsc;

use crate::mux::SharedEgress;

const QUEUE_DEPTH: usize = 256;
const FRAME_LIMIT: usize = RELAY_HEADER_LEN + MAX_RELAY_INNER_PAYLOAD;

pub(super) struct Inbound {
    pub(super) id: u32,
    pub(super) key: [u8; 32],
}

pub(super) struct Packet {
    len: usize,
    bytes: [u8; MAX_RELAY_INNER_PAYLOAD],
}

pub(super) fn receiver(
    relay: SocketAddr,
    hop: Arc<OnceLock<Inbound>>,
) -> (
    impl FnMut(SocketAddr, &mut [u8]) + Send + Sync + 'static,
    mpsc::Receiver<Packet>,
) {
    let (tx, rx) = mpsc::channel(QUEUE_DEPTH);
    let mut window = ProbeReplayWindow::new();
    let receive = move |src: SocketAddr, frame: &mut [u8]| {
        let Some(hop) = hop.get() else { return };
        if super::canonical(src) != relay {
            return;
        }
        let Ok((header, data)) = RelayHeader::decode_frame(frame) else {
            return;
        };
        if header.session_id != hop.id
            || !data
                .first()
                .is_some_and(|byte| WireFirstByte::classify(*byte).is_quic())
            || !header.verify_hop_tag(&hop.key, data)
            || !window.check_and_accept(header.seq)
        {
            return;
        }
        // Bounded, best-effort delivery. Never queue ciphertext until MAC verification.
        let Ok(slot) = tx.try_reserve() else { return };
        let mut packet = Packet {
            len: data.len(),
            bytes: [0; MAX_RELAY_INNER_PAYLOAD],
        };
        if let Some(dst) = packet.bytes.get_mut(..data.len()) {
            dst.copy_from_slice(data);
            slot.send(packet);
        }
    };
    (receive, rx)
}

struct Outbound {
    id: u32,
    counter: AtomicU32,
    key: [u8; 32],
    relay: SocketAddr,
    remote: SocketAddr,
    control: Connection,
}

pub(super) struct RelaySocket {
    _endpoint: Endpoint,
    hop: Arc<Outbound>,
    egress: SharedEgress,
    queue: mpsc::Receiver<Packet>,
    closed: Pin<Box<OnClosed>>,
}

impl RelaySocket {
    pub(super) fn new(
        endpoint: Endpoint,
        control: Connection,
        egress: SharedEgress,
        queue: mpsc::Receiver<Packet>,
        relay: SocketAddr,
        id: u32,
        key: [u8; 32],
    ) -> Self {
        let closed = Box::pin(control.on_closed());
        Self {
            _endpoint: endpoint,
            hop: Arc::new(Outbound {
                id,
                counter: AtomicU32::new(0),
                key,
                relay,
                remote: MappedAddr::from_slot(id.into()).as_socket_addr(),
                control,
            }),
            egress,
            queue,
            closed,
        }
    }

    pub(super) fn remote_addr(&self) -> SocketAddr {
        self.hop.remote
    }

    /// The connection on which the relay reports why it ended the session.
    pub(super) fn control(&self) -> Connection {
        Connection::clone(&self.hop.control)
    }
}

impl Drop for RelaySocket {
    fn drop(&mut self) {
        // A local close would replace the reason that the relay gave for its own close.
        if self.hop.control.close_reason().is_none() {
            self.hop.control.close(VarInt::from_u32(0), b"detach");
        }
    }
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(MappedAddr::from_slot(0).as_socket_addr())
    }

    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sender {
            physical: self.egress.create_sender(),
            hop: Arc::clone(&self.hop),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        if self.hop.control.close_reason().is_some() || self.closed.as_mut().poll(cx).is_ready() {
            return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
        }
        let mut count = 0_usize;
        for (dst, info) in bufs.iter_mut().zip(meta) {
            let packet = match self.queue.poll_recv(cx) {
                Poll::Ready(Some(packet)) => packet,
                Poll::Ready(None) => {
                    return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
                }
                Poll::Pending if count == 0 => return Poll::Pending,
                Poll::Pending => break,
            };
            let output = dst
                .get_mut(..packet.len)
                .ok_or(io::ErrorKind::InvalidData)?;
            output.copy_from_slice(
                packet
                    .bytes
                    .get(..packet.len)
                    .ok_or(io::ErrorKind::InvalidData)?,
            );
            *info = RecvMeta::default();
            info.addr = self.hop.remote;
            info.len = packet.len;
            info.stride = packet.len;
            count = count.saturating_add(1);
        }
        Poll::Ready(Ok(count))
    }
}

struct Sender {
    physical: Pin<Box<dyn UdpSender>>,
    hop: Arc<Outbound>,
}

impl fmt::Debug for Sender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySender").finish_non_exhaustive()
    }
}

impl UdpSender for Sender {
    fn poll_send(
        self: Pin<&mut Self>,
        tx: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let hop = &this.hop;
        if tx.destination != hop.remote || hop.control.close_reason().is_some() {
            return Poll::Ready(Err(io::ErrorKind::NotConnected.into()));
        }
        let inner = tx.contents;
        // No GSO is advertised on this virtual hop. Silently drop over-MTU probes.
        if inner.len() > MAX_RELAY_INNER_PAYLOAD
            || tx.segment_size.is_some_and(|n| n < inner.len())
            || !inner
                .first()
                .is_some_and(|b| WireFirstByte::classify(*b).is_quic())
        {
            return Poll::Ready(Ok(()));
        }
        // A pending send may spend an unused sequence, but must never reuse a tag nonce.
        let seq = hop
            .counter
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| io::ErrorKind::ConnectionAborted)?;
        let header = RelayHeader {
            session_id: hop.id,
            seq,
            tag: RelayHeader::compute_hop_tag(&hop.key, hop.id, seq, inner),
        };
        let mut storage = [0; FRAME_LIMIT];
        let len = RELAY_HEADER_LEN.saturating_add(inner.len());
        let packet = storage.get_mut(..len).ok_or(io::ErrorKind::InvalidInput)?;
        let (prefix, payload) = packet
            .split_at_mut_checked(RELAY_HEADER_LEN)
            .ok_or(io::ErrorKind::InvalidInput)?;
        prefix.copy_from_slice(&header.encode());
        payload.copy_from_slice(inner);
        this.physical.as_mut().poll_send(
            &Transmit {
                destination: hop.relay,
                contents: packet,
                ecn: None,
                src_ip: None,
                segment_size: None,
            },
            cx,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::{Inbound, receiver};
    use fluxlink_proto::wire::RelayHeader;
    use std::sync::{Arc, OnceLock};

    #[test]
    fn only_pinned_authenticated_fresh_frames_can_use_receive_credit()
    -> Result<(), Box<dyn std::error::Error>> {
        let relay = "127.0.0.1:443".parse()?;
        let state = Arc::new(OnceLock::new());
        let (mut on_frame, mut queue) = receiver(relay, Arc::clone(&state));
        let frame = |key, id, seq| RelayHeader::seal_frame(&[key; 32], id, seq, &[0x40, 7]);
        let mut good = frame(1, 7, 3)?.to_vec();
        on_frame(relay, &mut good);
        state
            .set(Inbound {
                id: 7,
                key: [1; 32],
            })
            .map_err(|_| "unexpected assignment")?;
        on_frame("127.0.0.1:444".parse()?, &mut good);
        on_frame("[::ffff:127.0.0.2]:443".parse()?, &mut good);
        on_frame(relay, &mut frame(1, 9, 3)?.to_vec());
        on_frame(relay, &mut frame(2, 7, u32::MAX)?.to_vec());
        assert!(queue.try_recv().is_err());
        on_frame("[::ffff:127.0.0.1]:443".parse()?, &mut good);
        let received = queue.try_recv()?;
        on_frame(relay, &mut good);
        assert_eq!(
            received.bytes.get(..received.len),
            Some([0x40, 7].as_slice())
        );
        assert!(queue.try_recv().is_err());
        on_frame(relay, &mut frame(1, 7, 4)?.to_vec());
        let next = queue.try_recv()?;
        assert_eq!(next.bytes.get(..next.len), Some([0x40, 7].as_slice()));
        Ok(())
    }
}
