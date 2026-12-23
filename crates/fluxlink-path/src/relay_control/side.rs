//! A second physical socket under a relayed session, for a NAT mapping that only this socket
//! has. QUIC sees it as one more remote address, a virtual one, so that it can tell a path on
//! this socket from one to the same peer on the shared socket.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::task::{Context, Poll, Waker};

use fluxlink_sock::MappedAddr;
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, UdpSender};

use crate::native::canonical;

/// Above every allocation ID of a relay, which is the slot of the relayed path.
const FIRST_SLOT: u64 = 1 << 32;

struct Lane {
    slot: u64,
    socket: Box<dyn AsyncUdpSocket>,
    /// The peer, in the address family of `socket`.
    remote: SocketAddr,
}

#[derive(Default)]
struct State {
    lane: Option<Lane>,
    /// The endpoint, which has to start reading a new socket.
    waker: Option<Waker>,
}

/// At most one socket at a time. Its owner searches for a path only while there is none.
#[derive(Default)]
pub(crate) struct Side {
    state: Mutex<State>,
    /// Slot of the attached socket, or zero. Lets senders check their cache without the lock.
    current: AtomicU64,
    attached: AtomicU64,
}

impl fmt::Debug for Side {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Side").finish_non_exhaustive()
    }
}

fn address(slot: u64) -> SocketAddr {
    MappedAddr::from_slot(slot).as_socket_addr()
}

impl Side {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Replaces the current socket. Returns the peer's new address within the session's
    /// endpoint. It is never used again, so packets of an old path cannot reach a new socket.
    pub(crate) fn attach(&self, socket: Box<dyn AsyncUdpSocket>, remote: SocketAddr) -> SocketAddr {
        let slot = self
            .attached
            .fetch_add(1, Ordering::Relaxed)
            .saturating_add(FIRST_SLOT);
        let mut state = self.lock();
        state.lane = Some(Lane {
            slot,
            socket,
            remote,
        });
        self.current.store(slot, Ordering::Release);
        if let Some(waker) = state.waker.take() {
            waker.wake();
        }
        address(slot)
    }

    /// Closes the socket of `peer`, unless another one has replaced it.
    pub(crate) fn detach(&self, peer: SocketAddr) {
        let mut state = self.lock();
        if state
            .lane
            .take_if(|lane| address(lane.slot) == peer)
            .is_some()
        {
            self.current.store(0, Ordering::Release);
        }
    }

    pub(crate) fn is_current(&self, peer: SocketAddr) -> bool {
        let slot = self.current.load(Ordering::Acquire);
        slot != 0 && address(slot) == peer
    }

    /// Like [`AsyncUdpSocket::poll_recv`], with the virtual source address. `keep` filters one
    /// received batch. Pending without a socket. A failed one is closed: its path times out.
    pub(super) fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
        keep: impl Fn(&mut [u8], &mut RecvMeta),
    ) -> Poll<usize> {
        let mut state = self.lock();
        let Some(lane) = &mut state.lane else {
            if !state
                .waker
                .as_ref()
                .is_some_and(|waker| waker.will_wake(cx.waker()))
            {
                state.waker = Some(cx.waker().clone());
            }
            return Poll::Pending;
        };
        let count = match lane.socket.poll_recv(cx, bufs, meta) {
            Poll::Ready(Ok(count)) => count,
            Poll::Pending => return Poll::Pending,
            // An ICMP error for an earlier send, which Windows reports here.
            Poll::Ready(Err(error)) if error.kind() == io::ErrorKind::ConnectionReset => {
                cx.waker().wake_by_ref();
                return Poll::Pending;
            }
            Poll::Ready(Err(_)) => {
                state.lane = None;
                state.waker = Some(cx.waker().clone());
                self.current.store(0, Ordering::Release);
                return Poll::Pending;
            }
        };
        let (peer, remote) = (address(lane.slot), canonical(lane.remote));
        for (buf, info) in bufs.iter_mut().zip(meta).take(count) {
            if canonical(info.addr) == remote {
                keep(buf, info);
            } else {
                info.len = 0;
            }
            info.addr = peer;
            info.dst_ip = None;
        }
        Poll::Ready(count)
    }
}

struct Cached {
    slot: u64,
    remote: SocketAddr,
    sender: Pin<Box<dyn UdpSender>>,
}

/// A sender's own access to the current socket.
#[derive(Default)]
pub(super) struct SideSender(Option<Cached>);

impl SideSender {
    /// Closes this sender's share of a socket that is no longer in use.
    pub(super) fn release(&mut self, side: &Side) {
        if let Some(cached) = &self.0
            && cached.slot != side.current.load(Ordering::Acquire)
        {
            self.0 = None;
        }
    }

    /// Drops the packet if its virtual destination has no socket any more.
    pub(super) fn poll_send(
        &mut self,
        side: &Side,
        tx: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        self.release(side);
        if self.0.is_none() {
            self.0 = side.lock().lane.as_ref().map(|lane| Cached {
                slot: lane.slot,
                remote: lane.remote,
                sender: lane.socket.create_sender(),
            });
        }
        match &mut self.0 {
            Some(cached) if address(cached.slot) == tx.destination => {
                cached.sender.as_mut().poll_send(
                    &Transmit {
                        destination: cached.remote,
                        contents: tx.contents,
                        ecn: tx.ecn,
                        src_ip: None,
                        segment_size: tx.segment_size,
                    },
                    cx,
                )
            }
            _ => Poll::Ready(Ok(())),
        }
    }
}
