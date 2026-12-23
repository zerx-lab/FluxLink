//! One physical UDP socket under two QUIC endpoints: the control connection to the relay and
//! the peer session. The session's packets arrive in relay frames, and after an upgrade also
//! directly from the peer.
//!
//! While attaching, the control endpoint reads the socket. Then the session's endpoint takes
//! over, so that bulk data reaches it without a queue, and passes on the few control packets.
//! When it ends, or the attaching is given up, the control endpoint reads the socket again.
//! It must not fail then: it still has to tell the relay that the allocation is free.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, ready};

use bytes::Bytes;
use fluxlink_proto::wire::{
    MAX_RELAY_INNER_PAYLOAD, ProbeReplayWindow, RELAY_HEADER_LEN, RelayHeader, WireFirstByte,
};
use fluxlink_sock::MappedAddr;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, Connection, Endpoint, OnClosed, UdpSender, VarInt};
use tokio::sync::{mpsc, watch};

use super::gate::DirectGate;
use super::side::{Side, SideSender};
use super::{AddressChallenge, canonical};

const QUEUE_DEPTH: usize = 256;

pub(super) struct Inbound {
    pub(super) id: u32,
    pub(super) key: [u8; 32],
}

/// Authenticates the relay's data frames.
struct Frames {
    relay: SocketAddr,
    hop: Option<Inbound>,
    window: ProbeReplayWindow,
}

impl Frames {
    fn is_relay(&self, source: SocketAddr) -> bool {
        canonical(source) == self.relay
    }

    /// Whether `frame` carries a fresh QUIC packet of this session. Accepts each only once.
    fn accept(&mut self, frame: &[u8]) -> bool {
        let Some(hop) = &self.hop else { return false };
        frame.len() <= RELAY_HEADER_LEN + MAX_RELAY_INNER_PAYLOAD
            && RelayHeader::decode_frame(frame).is_ok_and(|(header, data)| {
                header.session_id == hop.id
                    && is_quic(data)
                    && header.verify_hop_tag(&hop.key, data)
                    && self.window.check_and_accept(header.seq)
            })
    }

    /// The nonce if `frame` is the relay's test of this address. A replay is harmless: only
    /// the nonce of the current request has any effect.
    fn challenge(&self, frame: &[u8]) -> Option<[u8; AddressChallenge::LEN]> {
        let hop = self.hop.as_ref()?;
        let (header, data) = RelayHeader::decode_frame(frame).ok()?;
        let nonce = AddressChallenge::decode(data)?;
        (header.session_id == hop.id && header.verify_hop_tag(&hop.key, data)).then_some(nonce)
    }
}

struct Physical {
    socket: Box<dyn AsyncUdpSocket>,
    frames: Frames,
    /// The session's endpoint reads the socket. Two readers would steal each other's wakeups.
    handed_over: bool,
}

type Shared = Arc<Mutex<Physical>>;

fn lock(shared: &Shared) -> MutexGuard<'_, Physical> {
    shared.lock().unwrap_or_else(PoisonError::into_inner)
}

fn first_byte(packet: &[u8]) -> Option<WireFirstByte> {
    packet.first().copied().map(WireFirstByte::classify)
}

fn is_quic(packet: &[u8]) -> bool {
    first_byte(packet).is_some_and(WireFirstByte::is_quic)
}

/// Best effort, as on the wire. Allocates only when there is room.
fn enqueue(queue: &mpsc::Sender<Bytes>, packet: &[u8]) {
    if let Ok(slot) = queue.try_reserve() {
        slot.send(Bytes::copy_from_slice(packet));
    }
}

/// Keeps the packets of a GRO batch for which `select` returns the length of a prefix to strip.
/// noq cuts the result at every `stride` bytes, so only its last packet may be shorter.
fn compact(buf: &mut [u8], info: &mut RecvMeta, mut select: impl FnMut(&[u8]) -> Option<usize>) {
    let len = std::mem::take(&mut info.len);
    let stride = std::mem::take(&mut info.stride);
    if stride == 0 || len > buf.len() {
        return;
    }
    let mut offset = 0;
    while offset < len {
        let end = offset.saturating_add(stride).min(len);
        let Some(prefix) = buf.get(offset..end).and_then(&mut select) else {
            offset = end;
            continue;
        };
        let start = offset.saturating_add(prefix).min(end);
        let size = end.saturating_sub(start);
        if info.len == 0 {
            info.stride = size;
        } else if size > info.stride || !info.len.is_multiple_of(info.stride) {
            return;
        }
        if start != info.len {
            buf.copy_within(start..end, info.len);
        }
        info.len = info.len.saturating_add(size);
        offset = end;
    }
}

/// Moves queued packets from `source` into the buffers. `None` once the queue has closed.
fn drain(
    queue: &mut mpsc::Receiver<Bytes>,
    source: SocketAddr,
    cx: &mut Context<'_>,
    bufs: &mut [IoSliceMut<'_>],
    meta: &mut [RecvMeta],
) -> Poll<Option<usize>> {
    let mut count = 0_usize;
    for (buf, info) in bufs.iter_mut().zip(meta) {
        let packet = match queue.poll_recv(cx) {
            Poll::Ready(Some(packet)) => packet,
            Poll::Ready(None) if count == 0 => return Poll::Ready(None),
            Poll::Pending if count == 0 => return Poll::Pending,
            Poll::Ready(None) | Poll::Pending => break,
        };
        *info = RecvMeta::default();
        // An oversized packet leaves an empty slot, which noq skips.
        if let Some(output) = buf.get_mut(..packet.len()) {
            output.copy_from_slice(&packet);
            info.addr = source;
            info.len = packet.len();
            info.stride = packet.len();
        }
        count = count.saturating_add(1);
    }
    Poll::Ready(Some(count))
}

/// The control endpoint's view.
pub(super) struct ControlSocket {
    shared: Shared,
    /// Session packets that arrive before its endpoint exists.
    early: mpsc::Sender<Bytes>,
    queue: mpsc::Receiver<Bytes>,
    relay: SocketAddr,
}

/// What the session's endpoint needs to take the socket over.
pub(super) struct Attachment {
    shared: Shared,
    early: mpsc::Receiver<Bytes>,
    control: mpsc::Sender<Bytes>,
}

impl Attachment {
    /// Accept data frames of the allocation from now on.
    pub(super) fn assign(&self, hop: Inbound) {
        lock(&self.shared).frames.hop = Some(hop);
    }
}

impl Drop for Attachment {
    /// Before `control` closes, which wakes the control endpoint.
    fn drop(&mut self) {
        lock(&self.shared).handed_over = false;
    }
}

/// `relay` must be canonical.
pub(super) fn share(
    socket: Box<dyn AsyncUdpSocket>,
    relay: SocketAddr,
) -> (Box<ControlSocket>, Attachment) {
    let shared = Arc::new(Mutex::new(Physical {
        socket,
        frames: Frames {
            relay,
            hop: None,
            window: ProbeReplayWindow::new(),
        },
        handed_over: false,
    }));
    let (early, early_packets) = mpsc::channel(QUEUE_DEPTH);
    let (control, queue) = mpsc::channel(QUEUE_DEPTH);
    let socket = ControlSocket {
        shared: Arc::clone(&shared),
        early,
        queue,
        relay,
    };
    let attachment = Attachment {
        shared,
        early: early_packets,
        control,
    };
    (Box::new(socket), attachment)
}

impl fmt::Debug for ControlSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ControlSocket").finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for ControlSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        lock(&self.shared).socket.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // Always first: this also registers for the packets that arrive after the handover.
        if let Poll::Ready(Some(count)) = drain(&mut self.queue, self.relay, cx, bufs, meta) {
            return Poll::Ready(Ok(count));
        }
        let mut physical = lock(&self.shared);
        if physical.handed_over {
            return Poll::Pending;
        }
        let Physical { socket, frames, .. } = &mut *physical;
        let count = ready!(socket.poll_recv(cx, bufs, meta))?;
        for (buf, info) in bufs.iter_mut().zip(meta).take(count) {
            if !frames.is_relay(info.addr) {
                info.len = 0;
                continue;
            }
            compact(buf, info, |packet| {
                if is_quic(packet) {
                    return Some(0);
                }
                if frames.accept(packet)
                    && let Some(inner) = packet.get(RELAY_HEADER_LEN..)
                {
                    enqueue(&self.early, inner);
                }
                None
            });
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        lock(&self.shared).socket.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        lock(&self.shared).socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        lock(&self.shared).socket.may_fragment()
    }
}

/// Where the session's packets go through the relay.
pub(super) struct Hop {
    pub(super) id: u32,
    pub(super) key: [u8; 32],
    /// In the address family of the physical socket.
    pub(super) relay: SocketAddr,
    pub(super) control: Connection,
}

struct Outbound {
    hop: Hop,
    counter: AtomicU32,
    /// The relayed peer's address within the session's endpoint.
    remote: SocketAddr,
    gate: Arc<DirectGate>,
    side: Arc<Side>,
}

impl Outbound {
    /// `Err` if the session has no path left, else whether the relay can still carry data.
    fn relay_usable(&self) -> io::Result<bool> {
        if self.hop.control.close_reason().is_none() {
            Ok(true)
        } else if self.gate.carries_session() {
            Ok(false)
        } else {
            Err(io::ErrorKind::ConnectionAborted.into())
        }
    }
}

pub(super) struct RelaySocket {
    endpoint: Endpoint,
    outbound: Arc<Outbound>,
    attachment: Attachment,
    closed: Pin<Box<OnClosed>>,
    challenges: watch::Sender<[u8; AddressChallenge::LEN]>,
    /// Whose turn it is to be read first, so that neither socket starves the other.
    side_first: bool,
}

impl RelaySocket {
    pub(super) fn new(
        endpoint: Endpoint,
        hop: Hop,
        attachment: Attachment,
        punch_budget: usize,
    ) -> io::Result<Self> {
        let closed = Box::pin(hop.control.on_closed());
        let remote = MappedAddr::from_slot(hop.id.into()).as_socket_addr();
        let local = {
            let mut physical = lock(&attachment.shared);
            physical.handed_over = true;
            physical.socket.local_addr()?
        };
        Ok(Self {
            endpoint,
            challenges: watch::Sender::default(),
            outbound: Arc::new(Outbound {
                counter: AtomicU32::new(0),
                remote,
                gate: Arc::new(DirectGate::new(local, remote, punch_budget)),
                side: Arc::default(),
                hop,
            }),
            attachment,
            closed,
            side_first: false,
        })
    }

    pub(super) fn remote_addr(&self) -> SocketAddr {
        self.outbound.remote
    }

    /// The connection on which the relay reports why it ended the session.
    pub(super) fn control(&self) -> Connection {
        Connection::clone(&self.outbound.hop.control)
    }

    pub(super) fn control_endpoint(&self) -> Endpoint {
        self.endpoint.clone()
    }

    pub(super) fn challenges(&self) -> watch::Receiver<[u8; AddressChallenge::LEN]> {
        self.challenges.subscribe()
    }

    pub(super) fn gate(&self) -> Arc<DirectGate> {
        Arc::clone(&self.outbound.gate)
    }

    pub(super) fn side(&self) -> Arc<Side> {
        Arc::clone(&self.outbound.side)
    }

    fn poll_shared(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut physical = lock(&self.attachment.shared);
        let Physical { socket, frames, .. } = &mut *physical;
        let count = ready!(socket.poll_recv(cx, bufs, meta))?;
        for (buf, info) in bufs.iter_mut().zip(meta).take(count) {
            if frames.is_relay(info.addr) {
                compact(buf, info, |packet| {
                    if is_quic(packet) {
                        enqueue(&self.attachment.control, packet);
                        return None;
                    }
                    if let Some(nonce) = frames.challenge(packet) {
                        self.challenges.send_replace(nonce);
                        return None;
                    }
                    frames.accept(packet).then_some(RELAY_HEADER_LEN)
                });
                info.addr = self.outbound.remote;
                info.ecn = None;
            } else if self.outbound.gate.is_open() {
                keep_established(buf, info);
                info.addr = to_ipv6(info.addr);
            } else {
                info.len = 0;
            }
            info.dst_ip = None;
        }
        Poll::Ready(Ok(count))
    }
}

/// New paths of an existing connection use short headers only. A long header is a stranger
/// who tries to take the place of the pinned peer.
fn keep_established(buf: &mut [u8], info: &mut RecvMeta) {
    compact(buf, info, |packet| {
        matches!(first_byte(packet), Some(WireFirstByte::QuicShortHeader)).then_some(0)
    });
}

impl Drop for RelaySocket {
    fn drop(&mut self) {
        // A local close would replace the reason that the relay gave for its own close.
        let control = &self.outbound.hop.control;
        if control.close_reason().is_none() {
            control.close(VarInt::from_u32(0), b"detach");
        }
    }
}

impl fmt::Debug for RelaySocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RelaySocket").finish_non_exhaustive()
    }
}

/// The session's endpoint is IPv6, like the mapped address of its relay path.
pub(crate) fn to_ipv6(address: SocketAddr) -> SocketAddr {
    match address {
        SocketAddr::V4(v4) => SocketAddr::from((v4.ip().to_ipv6_mapped(), v4.port())),
        v6 @ SocketAddr::V6(_) => v6,
    }
}

impl AsyncUdpSocket for RelaySocket {
    fn local_addr(&self) -> io::Result<SocketAddr> {
        Ok(MappedAddr::from_slot(0).as_socket_addr())
    }

    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(Sender {
            physical: lock(&self.attachment.shared).socket.create_sender(),
            side: SideSender::default(),
            outbound: Arc::clone(&self.outbound),
            frames: Vec::new(),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        // The future must not be polled again once it has completed.
        if self.outbound.relay_usable()? && self.closed.as_mut().poll(cx).is_ready() {
            self.outbound.relay_usable()?;
        }
        let remote = self.outbound.remote;
        match drain(&mut self.attachment.early, remote, cx, bufs, meta) {
            Poll::Ready(Some(count)) => return Poll::Ready(Ok(count)),
            // The control endpoint has stopped.
            Poll::Ready(None) => {
                return Poll::Ready(Err(io::ErrorKind::ConnectionAborted.into()));
            }
            Poll::Pending => {}
        }
        self.side_first = !self.side_first;
        for side in [self.side_first, !self.side_first] {
            let received = if side {
                self.outbound
                    .side
                    .poll_recv(cx, bufs, meta, keep_established)
                    .map(Ok)
            } else {
                self.poll_shared(cx, bufs, meta)
            };
            if received.is_ready() {
                return received;
            }
        }
        Poll::Pending
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        lock(&self.attachment.shared).socket.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        lock(&self.attachment.shared).socket.may_fragment()
    }
}

struct Sender {
    physical: Pin<Box<dyn UdpSender>>,
    side: SideSender,
    outbound: Arc<Outbound>,
    /// Reused for each batch.
    frames: Vec<u8>,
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
        let Outbound {
            hop,
            counter,
            remote,
            gate,
            side,
        } = &*this.outbound;
        let size = tx.segment_size.unwrap_or(tx.contents.len());
        if !is_quic(tx.contents) || size == 0 {
            return Poll::Ready(Ok(()));
        }
        if tx.destination != *remote && MappedAddr::is_in_mapped_prefix(tx.destination) {
            return this.side.poll_send(side, tx, cx);
        }
        this.side.release(side);
        if tx.destination != *remote {
            // Dropping is safe: to QUIC it is a lossy path, which it never validates.
            if !gate.admit(tx.destination, tx.contents.len().div_ceil(size)) {
                return Poll::Ready(Ok(()));
            }
            let destination = if gate.local().is_ipv4() {
                canonical(tx.destination)
            } else {
                tx.destination
            };
            return this.physical.as_mut().poll_send(
                &Transmit {
                    destination,
                    contents: tx.contents,
                    ecn: tx.ecn,
                    src_ip: None,
                    segment_size: tx.segment_size,
                },
                cx,
            );
        }
        // MTU probes do not fit into a frame. Losing them keeps this path at its first MTU.
        if !this.outbound.relay_usable()? || size > MAX_RELAY_INNER_PAYLOAD {
            return Poll::Ready(Ok(()));
        }
        this.frames.clear();
        for inner in tx.contents.chunks(size) {
            // A pending send may spend an unused sequence, but must never reuse a tag nonce.
            let seq = counter
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
                .map_err(|_| io::ErrorKind::ConnectionAborted)?;
            let header = RelayHeader {
                session_id: hop.id,
                seq,
                tag: RelayHeader::compute_hop_tag(&hop.key, hop.id, seq, inner),
            };
            this.frames.extend_from_slice(&header.encode());
            this.frames.extend_from_slice(inner);
        }
        this.physical.as_mut().poll_send(
            &Transmit {
                destination: hop.relay,
                contents: &this.frames,
                ecn: None,
                src_ip: None,
                segment_size: (tx.contents.len() > size)
                    .then(|| size.saturating_add(RELAY_HEADER_LEN)),
            },
            cx,
        )
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.physical.max_transmit_segments()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn frames() -> Result<Frames, std::net::AddrParseError> {
        Ok(Frames {
            relay: "127.0.0.1:443".parse()?,
            hop: Some(Inbound {
                id: 7,
                key: [1; 32],
            }),
            window: ProbeReplayWindow::new(),
        })
    }

    #[test]
    fn only_pinned_authenticated_fresh_frames_are_accepted() -> Test {
        let mut frames = frames()?;
        let frame = |key, id, seq| RelayHeader::seal_frame(&[key; 32], id, seq, &[0x40, 7]);
        for (source, expected) in [
            ("127.0.0.1:443", true),
            ("[::ffff:127.0.0.1]:443", true),
            ("127.0.0.1:444", false),
            ("[::ffff:127.0.0.2]:443", false),
        ] {
            assert_eq!(frames.is_relay(source.parse()?), expected, "{source}");
        }
        let hop = frames.hop.take();
        assert!(!frames.accept(&frame(1, 7, 3)?), "not attached yet");
        frames.hop = hop;
        assert!(!frames.accept(&frame(1, 9, 3)?));
        // A forged sequence must not move the replay window.
        assert!(!frames.accept(&frame(2, 7, u32::MAX)?));
        assert!(frames.accept(&frame(1, 7, 3)?));
        assert!(!frames.accept(&frame(1, 7, 3)?));
        assert!(frames.accept(&frame(1, 7, 4)?));
        Ok(())
    }

    #[test]
    fn a_batch_of_frames_becomes_a_batch_of_packets() -> Test {
        let mut frames = frames()?;
        let mut batch = Vec::new();
        for (key, seq, inner) in [
            (1, 1, [0x40; 20].as_slice()),
            (2, 2, &[0x41; 20]),
            (1, 3, &[0x42; 20]),
            (1, 4, &[0x43; 5]),
        ] {
            batch.extend_from_slice(&RelayHeader::seal_frame(&[key; 32], 7, seq, inner)?);
        }
        let mut info = RecvMeta::default();
        info.len = batch.len();
        info.stride = RELAY_HEADER_LEN + 20;
        compact(&mut batch, &mut info, |packet| {
            frames.accept(packet).then_some(RELAY_HEADER_LEN)
        });
        assert_eq!((info.len, info.stride), (45, 20));
        let mut expected = vec![0x40; 20];
        expected.extend_from_slice(&[0x42; 20]);
        expected.extend_from_slice(&[0x43; 5]);
        assert_eq!(batch.get(..info.len), Some(expected.as_slice()));

        // Nothing kept, and metadata that contradicts the buffer.
        for (len, stride) in [(batch.len(), 20), (20, 0), (batch.len() + 1, 20)] {
            (info.len, info.stride) = (len, stride);
            compact(&mut batch, &mut info, |_| None);
            assert_eq!(info.len, 0);
        }
        Ok(())
    }
}
