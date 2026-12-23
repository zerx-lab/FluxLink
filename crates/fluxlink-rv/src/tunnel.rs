//! Relay tunnels over `WebSocket`, as virtual peers of the primary endpoint.
//!
//! Each tunnel gets an address inside the `MappedAddr` prefix, and the endpoint treats it as
//! any other peer. The bridge keeps the two worlds apart: a UDP packet that claims such an
//! address is dropped, and nothing sent to one reaches the socket. Addresses are never reused,
//! so that a new tunnel cannot inherit the session of an old one.

use std::collections::HashMap;
use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, ready};
use std::time::Duration;

use fluxlink_path::ws_relay::{self, Bytes, QUEUE_DEPTH, TLS_ALPN, Tunnel};
use fluxlink_sock::MappedAddr;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};
use tokio_rustls::TlsAcceptor;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, PrivateKeyDer};
use tokio_rustls::rustls::{ServerConfig, version::TLS13};

use crate::server::{Admission, HANDSHAKE_TIMEOUT, ServerStats, Sources};
use crate::{ServiceError, WsCertificate};

/// Open tunnels, including those in their handshake.
const MAX_TUNNELS: usize = 1024;
/// Many clients can share the address of one company's proxy.
const MAX_TUNNELS_PER_SOURCE: usize = 64;
/// Datagrams from all tunnels that wait for the endpoint. One tunnel fills only its share.
const INBOUND_DEPTH: usize = 16 * QUEUE_DEPTH;
/// A tunnel is closed if no authenticated connection uses it at the end of such a period.
/// Longer than a connection's handshake may take.
const UNUSED_PERIOD: Duration = Duration::from_secs(10);
/// Time for all tunnels to write their queues and close.
pub(crate) const DRAIN_TIMEOUT: Duration = Duration::from_secs(3);
/// Accepting fails mostly for lack of descriptors, which takes time to change.
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

struct Peer {
    outbound: mpsc::Sender<Bytes>,
    /// The other end of the TCP connection.
    origin: SocketAddr,
    users: Arc<()>,
}

struct Packet {
    src: SocketAddr,
    bytes: Bytes,
    _share: OwnedSemaphorePermit,
}

struct Table {
    peers: HashMap<SocketAddr, Peer>,
    last_slot: u64,
    closed: bool,
}

pub(crate) struct Tunnels {
    table: Mutex<Table>,
    inbound: mpsc::Sender<Packet>,
}

/// Counts as a user of a tunnel until dropped.
pub(crate) struct User(#[expect(dead_code, reason = "only counted")] Arc<()>);

impl Tunnels {
    /// The address that limits apply to: for a tunnel, that of its TCP connection.
    /// `None` if the tunnel has gone.
    pub(crate) fn origin(&self, addr: SocketAddr) -> Option<SocketAddr> {
        if !MappedAddr::is_in_mapped_prefix(addr) {
            return Some(addr);
        }
        Some(self.table.lock().ok()?.peers.get(&addr)?.origin)
    }

    /// `None` if `addr` is not that of a tunnel.
    pub(crate) fn enter(&self, addr: SocketAddr) -> Option<User> {
        let table = self.table.lock().ok()?;
        Some(User(Arc::clone(&table.peers.get(&addr)?.users)))
    }

    /// Never waits. `false` if the packet was dropped.
    fn send(&self, dst: SocketAddr, packet: &[u8]) -> bool {
        self.table.lock().is_ok_and(|table| {
            table.peers.get(&dst).is_some_and(|peer| {
                // Do not copy what a full queue would drop.
                peer.outbound
                    .try_reserve()
                    .map(|slot| slot.send(Bytes::copy_from_slice(packet)))
                    .is_ok()
            })
        })
    }

    /// `None` once the service is closing.
    fn open(self: &Arc<Self>, origin: SocketAddr) -> Option<(Entry, mpsc::Receiver<Bytes>)> {
        let (outbound, queue) = mpsc::channel(QUEUE_DEPTH);
        let users = Arc::new(());
        let mut table = self.table.lock().ok()?;
        if table.closed {
            return None;
        }
        table.last_slot = table.last_slot.checked_add(1)?;
        let addr = MappedAddr::from_slot(table.last_slot).as_socket_addr();
        let peer = Peer {
            outbound,
            origin,
            users: Arc::clone(&users),
        };
        table.peers.insert(addr, peer);
        drop(table);
        let entry = Entry {
            tunnels: Arc::clone(self),
            addr,
            users,
            share: Arc::new(Semaphore::new(QUEUE_DEPTH)),
        };
        Some((entry, queue))
    }

    /// Lets every tunnel write its queue and close.
    fn close(&self) {
        if let Ok(mut table) = self.table.lock() {
            table.closed = true;
            table.peers.clear();
        }
    }
}

/// An open tunnel's place in the table.
struct Entry {
    tunnels: Arc<Tunnels>,
    addr: SocketAddr,
    users: Arc<()>,
    share: Arc<Semaphore>,
}

impl Entry {
    fn deliver(&self, bytes: Bytes) {
        if let Ok(share) = Arc::clone(&self.share).try_acquire_owned() {
            let _dropped = self.tunnels.inbound.try_send(Packet {
                src: self.addr,
                bytes,
                _share: share,
            });
        }
    }

    async fn unused(&self, period: Duration) {
        loop {
            sleep(period).await;
            // The table and this entry hold one each.
            if Arc::strong_count(&self.users) <= 2 {
                return;
            }
        }
    }

    /// Ends the tunnel's queue.
    fn leave(&self) {
        if let Ok(mut table) = self.tunnels.table.lock() {
            table.peers.remove(&self.addr);
        }
    }
}

impl Drop for Entry {
    fn drop(&mut self) {
        self.leave();
    }
}

/// Sends frames that are not QUIC, to peers of either kind.
pub(crate) struct Egress {
    udp: UdpSocket,
    tunnels: Arc<Tunnels>,
}

impl Egress {
    pub(crate) fn try_clone(&self) -> io::Result<Self> {
        Ok(Self {
            udp: self.udp.try_clone()?,
            tunnels: Arc::clone(&self.tunnels),
        })
    }

    pub(crate) const fn tunnels(&self) -> &Arc<Tunnels> {
        &self.tunnels
    }

    /// Never waits. `false` if the frame was dropped.
    pub(crate) fn send(&self, frame: &[u8], dst: SocketAddr) -> bool {
        if MappedAddr::is_in_mapped_prefix(dst) {
            self.tunnels.send(dst, frame)
        } else {
            self.udp
                .send_to(frame, dst)
                .is_ok_and(|sent| sent == frame.len())
        }
    }
}

/// Puts tunnels beside `socket`. `udp` is another handle of the same socket.
pub(crate) fn bridge(
    udp: UdpSocket,
    socket: Box<dyn AsyncUdpSocket>,
) -> (Box<dyn AsyncUdpSocket>, Egress) {
    let (inbound, queue) = mpsc::channel(INBOUND_DEPTH);
    let tunnels = Arc::new(Tunnels {
        table: Mutex::new(Table {
            peers: HashMap::new(),
            last_slot: 0,
            closed: false,
        }),
        inbound,
    });
    let bridge = Bridge {
        udp: socket,
        tunnels: Arc::clone(&tunnels),
        inbound: queue,
        tunnels_first: false,
    };
    (Box::new(bridge), Egress { udp, tunnels })
}

struct Bridge {
    udp: Box<dyn AsyncUdpSocket>,
    tunnels: Arc<Tunnels>,
    inbound: mpsc::Receiver<Packet>,
    /// Alternates, so that neither kind of peer can starve the other.
    tunnels_first: bool,
}

impl fmt::Debug for Bridge {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Bridge").finish_non_exhaustive()
    }
}

impl Bridge {
    fn poll_udp(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = ready!(self.udp.poll_recv(cx, bufs, meta))?;
        for info in meta.iter_mut().take(count) {
            if MappedAddr::is_in_mapped_prefix(info.addr) {
                info.len = 0;
            }
        }
        Poll::Ready(Ok(count))
    }

    fn poll_tunnels(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let mut count = 0_usize;
        for (buf, info) in bufs.iter_mut().zip(meta) {
            // The table holds a sender, so the queue never ends.
            let Poll::Ready(Some(packet)) = self.inbound.poll_recv(cx) else {
                break;
            };
            *info = RecvMeta::default();
            info.addr = packet.src;
            // A packet that does not fit leaves an empty slot, which noq skips.
            if let Some(output) = buf.get_mut(..packet.bytes.len()) {
                output.copy_from_slice(&packet.bytes);
                info.len = packet.bytes.len();
                info.stride = packet.bytes.len();
            }
            count = count.saturating_add(1);
        }
        if count == 0 {
            Poll::Pending
        } else {
            Poll::Ready(Ok(count))
        }
    }
}

impl AsyncUdpSocket for Bridge {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(BridgeSender {
            udp: self.udp.create_sender(),
            tunnels: Arc::clone(&self.tunnels),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.tunnels_first = !self.tunnels_first;
        if self.tunnels_first {
            match self.poll_tunnels(cx, bufs, meta) {
                Poll::Pending => self.poll_udp(cx, bufs, meta),
                ready @ Poll::Ready(_) => ready,
            }
        } else {
            match self.poll_udp(cx, bufs, meta) {
                Poll::Pending => self.poll_tunnels(cx, bufs, meta),
                ready @ Poll::Ready(_) => ready,
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.udp.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.udp.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.udp.may_fragment()
    }
}

struct BridgeSender {
    udp: Pin<Box<dyn UdpSender>>,
    tunnels: Arc<Tunnels>,
}

impl fmt::Debug for BridgeSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BridgeSender").finish_non_exhaustive()
    }
}

impl UdpSender for BridgeSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !MappedAddr::is_in_mapped_prefix(transmit.destination) {
            return this.udp.as_mut().poll_send(transmit, cx);
        }
        let size = transmit.segment_size.unwrap_or(transmit.contents.len());
        for packet in transmit.contents.chunks(size.max(1)) {
            // To QUIC, a full or closed tunnel only looks lossy.
            if !this.tunnels.send(transmit.destination, packet) {
                break;
            }
        }
        Poll::Ready(Ok(()))
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.udp.max_transmit_segments()
    }
}

/// Accepts tunnels.
pub(crate) struct Listener {
    listener: TcpListener,
    tls: Option<TlsAcceptor>,
}

impl Listener {
    pub(crate) fn new(
        listener: std::net::TcpListener,
        tls: Option<&WsCertificate>,
    ) -> Result<Self, ServiceError> {
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener: TcpListener::from_std(listener)?,
            tls: tls.map(acceptor).transpose()?,
        })
    }

    /// Ends after the sender of `stopping` is gone, once every tunnel has closed. Dropping
    /// the future cuts them all.
    pub(crate) async fn serve(
        &self,
        tunnels: &Arc<Tunnels>,
        stats: &ServerStats,
        mut stopping: watch::Receiver<()>,
    ) {
        let slots = Arc::new(Semaphore::new(MAX_TUNNELS));
        let sources = Arc::new(Sources::new(if self.tls.is_some() {
            MAX_TUNNELS_PER_SOURCE
        } else {
            // Every client has the address of the local proxy.
            MAX_TUNNELS
        }));
        let mut open = JoinSet::new();
        loop {
            let accepted = tokio::select! {
                _ = stopping.changed() => break,
                Some(ended) = open.join_next() => {
                    if !matches!(ended, Ok(true)) {
                        stats.count_refused();
                    }
                    continue;
                }
                accepted = self.listener.accept() => accepted,
            };
            let Ok((stream, origin)) = accepted else {
                sleep(ACCEPT_BACKOFF).await;
                continue;
            };
            let Some(admission) = Admission::acquire(&slots, &sources, origin) else {
                stats.count_refused();
                continue;
            };
            let tls = self.tls.clone();
            let tunnels = Arc::clone(tunnels);
            let mut stopping = watch::Receiver::clone(&stopping);
            open.spawn(async move {
                let _admission = admission;
                let accepting = timeout(HANDSHAKE_TIMEOUT, accept(stream, tls));
                let accepted = tokio::select! {
                    _ = stopping.changed() => return true,
                    accepted = accepting => accepted,
                };
                match accepted {
                    Ok(Some(Accepted::Tls(tunnel))) => carry(*tunnel, &tunnels, origin).await,
                    Ok(Some(Accepted::Plain(tunnel))) => carry(*tunnel, &tunnels, origin).await,
                    Ok(None) | Err(_) => false,
                }
            });
        }
        tunnels.close();
        while open.join_next().await.is_some() {}
    }
}

enum Accepted {
    Tls(Box<Tunnel<tokio_rustls::server::TlsStream<TcpStream>>>),
    Plain(Box<Tunnel<TcpStream>>),
}

/// `None` if the client is refused.
async fn accept(stream: TcpStream, tls: Option<TlsAcceptor>) -> Option<Accepted> {
    // Datagrams are already batched, and QUIC inside measures the delay.
    stream.set_nodelay(true).ok()?;
    if let Some(tls) = tls {
        let stream = tls.accept(stream).await.ok()?;
        let tunnel = ws_relay::accept(stream).await.ok()?;
        Some(Accepted::Tls(Box::new(tunnel)))
    } else {
        let tunnel = ws_relay::accept(stream).await.ok()?;
        Some(Accepted::Plain(Box::new(tunnel)))
    }
}

/// `false` if the client broke the rules or the connection.
async fn carry<S>(tunnel: Tunnel<S>, tunnels: &Arc<Tunnels>, origin: SocketAddr) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some((entry, queue)) = tunnels.open(origin) else {
        return true;
    };
    let mut running = pin!(tunnel.run(queue, |packet| entry.deliver(packet)));
    tokio::select! {
        result = &mut running => return result.is_ok(),
        () = entry.unused(UNUSED_PERIOD) => entry.leave(),
    }
    running.await.is_ok()
}

#[expect(
    deprecated,
    reason = "the only approved provider; post-quantum key exchange is left to the inner QUIC"
)]
fn acceptor(files: &WsCertificate) -> Result<TlsAcceptor, ServiceError> {
    let chain = CertificateDer::pem_file_iter(&files.chain)
        .and_then(Iterator::collect::<Result<Vec<_>, _>>)
        .map_err(|source| ServiceError::Pem {
            file: files.chain.clone(),
            source,
        })?;
    let key =
        PrivateKeyDer::from_pem_file(&files.private_key).map_err(|source| ServiceError::Pem {
            file: files.private_key.clone(),
            source,
        })?;
    let mut config = ServerConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .and_then(|config| config.with_no_client_auth().with_single_cert(chain, key))
        .map_err(ServiceError::Certificate)?;
    config.alpn_protocols = vec![TLS_ALPN.to_vec()];
    Ok(TlsAcceptor::from(Arc::new(config)))
}

#[cfg(test)]
mod tests {
    use std::task::Waker;

    use super::*;

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

    /// Yields one packet from each given source, and records destinations.
    #[derive(Debug)]
    struct Fake {
        sources: Vec<SocketAddr>,
        sent: Arc<Mutex<Vec<SocketAddr>>>,
    }

    impl AsyncUdpSocket for Fake {
        fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
            Box::pin(FakeSender(Arc::clone(&self.sent)))
        }

        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            bufs: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let (Some(src), Some(buf), Some(info)) =
                (self.sources.pop(), bufs.first_mut(), meta.first_mut())
            else {
                return Poll::Pending;
            };
            if let Some(byte) = buf.first_mut() {
                *byte = 0x40;
            }
            *info = RecvMeta::default();
            info.addr = src;
            info.len = 1;
            info.stride = 1;
            Poll::Ready(Ok(1))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok(SocketAddr::from(([127, 0, 0, 1], 1)))
        }
    }

    #[derive(Debug)]
    struct FakeSender(Arc<Mutex<Vec<SocketAddr>>>);

    impl UdpSender for FakeSender {
        fn poll_send(
            self: Pin<&mut Self>,
            transmit: &Transmit<'_>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            if let Ok(mut sent) = self.0.lock() {
                sent.push(transmit.destination);
            }
            Poll::Ready(Ok(()))
        }
    }

    /// Source and length of everything that is ready.
    fn received(socket: &mut dyn AsyncUdpSocket) -> Test<Vec<(SocketAddr, usize)>> {
        let mut cx = Context::from_waker(Waker::noop());
        let mut all = Vec::new();
        let mut storage = [[0_u8; 2000]; 4];
        loop {
            let mut meta = [RecvMeta::default(); 4];
            let mut bufs = storage.each_mut().map(|buf| IoSliceMut::new(buf));
            match socket.poll_recv(&mut cx, &mut bufs, &mut meta) {
                Poll::Ready(count) => {
                    all.extend(meta.iter().take(count?).map(|info| (info.addr, info.len)));
                }
                Poll::Pending => return Ok(all),
            }
        }
    }

    #[test]
    fn tunnels_and_udp_cannot_reach_or_imitate_each_other() -> Test {
        let sent = Arc::new(Mutex::new(Vec::new()));
        let real: SocketAddr = "192.0.2.1:5".parse()?;
        let virtual_addr = MappedAddr::from_slot(1).as_socket_addr();
        // The same host with another port is no better.
        let mut other_port = virtual_addr;
        other_port.set_port(9);
        let fake = Fake {
            sources: vec![virtual_addr, real, other_port],
            sent: Arc::clone(&sent),
        };
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let (mut socket, egress) = bridge(udp, Box::new(fake));
        let (entry, mut queue) = egress.tunnels().open(real).ok_or("closed")?;
        assert_eq!(entry.addr, virtual_addr);
        entry.deliver(Bytes::from_static(b"abc"));

        let mut seen = received(socket.as_mut())?;
        seen.retain(|(_, len)| *len > 0);
        seen.sort_unstable();
        assert_eq!(seen, [(real, 1), (virtual_addr, 3)]);

        let mut sender = socket.create_sender();
        let mut cx = Context::from_waker(Waker::noop());
        let mut transmit = |destination, contents: &[u8], segment_size| {
            let transmit = Transmit {
                destination,
                ecn: None,
                contents,
                segment_size,
                src_ip: None,
            };
            assert!(matches!(
                sender.as_mut().poll_send(&transmit, &mut cx),
                Poll::Ready(Ok(()))
            ));
        };
        transmit(virtual_addr, b"12345", Some(2));
        transmit(real, b"x", None);
        // No tunnel has this address, and still it is not one for the socket.
        transmit(MappedAddr::from_slot(2).as_socket_addr(), b"x", None);
        assert_eq!(*sent.lock().map_err(|_| "sent")?, [real]);
        for expected in [&b"12"[..], b"34", b"5"] {
            assert_eq!(queue.try_recv()?, expected);
        }
        assert!(queue.try_recv().is_err());

        // Gone, and the next tunnel does not get the old address.
        drop(entry);
        assert!(!egress.send(b"x", virtual_addr));
        assert_eq!(egress.tunnels().origin(virtual_addr), None);
        assert_eq!(egress.tunnels().origin(real), Some(real));
        let (next, _queue) = egress.tunnels().open(real).ok_or("closed")?;
        assert_eq!(next.addr, MappedAddr::from_slot(2).as_socket_addr());
        assert_eq!(egress.tunnels().origin(next.addr), Some(real));
        egress.tunnels().close();
        assert!(egress.tunnels().open(real).is_none());
        Ok(())
    }

    #[test]
    fn a_full_tunnel_drops_only_its_own_packets() -> Test {
        let fake = Fake {
            sources: Vec::new(),
            sent: Arc::default(),
        };
        let udp = UdpSocket::bind("127.0.0.1:0")?;
        let (mut socket, egress) = bridge(udp, Box::new(fake));
        let origin = "192.0.2.1:5".parse()?;
        let (flooding, _unread) = egress.tunnels().open(origin).ok_or("closed")?;
        let (quiet, mut queue) = egress.tunnels().open(origin).ok_or("closed")?;
        for _ in 0..QUEUE_DEPTH {
            flooding.deliver(Bytes::from_static(b"flood"));
            assert!(egress.send(b"flood", flooding.addr));
        }
        flooding.deliver(Bytes::from_static(b"excess"));
        assert!(!egress.send(b"excess", flooding.addr));

        quiet.deliver(Bytes::from_static(b"ok"));
        assert!(egress.send(b"ok", quiet.addr));
        assert_eq!(queue.try_recv()?, "ok");
        let seen = received(socket.as_mut())?;
        assert_eq!(seen.len(), QUEUE_DEPTH + 1);
        assert_eq!(seen.last(), Some(&(quiet.addr, 2)));
        // Reading makes room again.
        flooding.deliver(Bytes::from_static(b"again"));
        assert_eq!(received(socket.as_mut())?, [(flooding.addr, 5)]);
        Ok(())
    }

    #[tokio::test]
    async fn a_tunnel_without_an_authenticated_connection_is_given_up() -> Test {
        let fake = Fake {
            sources: Vec::new(),
            sent: Arc::default(),
        };
        let (_socket, egress) = bridge(UdpSocket::bind("127.0.0.1:0")?, Box::new(fake));
        let tunnels = egress.tunnels();
        let (entry, _queue) = tunnels.open("192.0.2.1:5".parse()?).ok_or("closed")?;
        let user = tunnels.enter(entry.addr).ok_or("unknown tunnel")?;
        let period = Duration::from_millis(5);
        assert!(timeout(period * 10, entry.unused(period)).await.is_err());
        drop(user);
        timeout(HANDSHAKE_TIMEOUT, entry.unused(period)).await?;
        Ok(())
    }
}
