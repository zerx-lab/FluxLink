use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};

use fluxlink_sock::{UplinkBudget, UplinkError, udp_egress_bytes};
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncTimer, AsyncUdpSocket, Runtime, UdpSender};

/// A native UDP adapter for `noq::Endpoint::new_with_abstract_socket` and `rebind_abstract`.
/// Wrap the final UDP boundary once so all QUIC traffic, including ACKs and retransmissions,
/// spends the same budget. Configure the burst to fit the largest transmit or use single packets.
#[derive(Debug)]
pub struct BudgetedUdpSocket {
    inner: Box<dyn AsyncUdpSocket>,
    runtime: Arc<dyn Runtime>,
    budget: Arc<UplinkBudget>,
    encapsulation_bytes_per_packet: usize,
}

impl BudgetedUdpSocket {
    /// Wraps the host's actual socket and shares `budget` with other `FluxLink` egress.
    /// Include per-packet framing not yet present in `Transmit::contents`, if any.
    pub fn new(
        inner: Box<dyn AsyncUdpSocket>,
        runtime: Arc<dyn Runtime>,
        budget: Arc<UplinkBudget>,
        encapsulation_bytes_per_packet: usize,
    ) -> Self {
        Self {
            inner,
            runtime,
            budget,
            encapsulation_bytes_per_packet,
        }
    }
}

impl AsyncUdpSocket for BudgetedUdpSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(BudgetedSender {
            inner: self.inner.create_sender(),
            runtime: Arc::clone(&self.runtime),
            budget: Arc::clone(&self.budget),
            encapsulation_bytes_per_packet: self.encapsulation_bytes_per_packet,
            timer: Mutex::new(None),
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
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

#[derive(Debug)]
struct BudgetedSender {
    inner: Pin<Box<dyn UdpSender>>,
    runtime: Arc<dyn Runtime>,
    budget: Arc<UplinkBudget>,
    encapsulation_bytes_per_packet: usize,
    // AsyncTimer is Send. Mutex makes the timer slot Sync, and poll_send owns it exclusively.
    timer: Mutex<Option<Pin<Box<dyn AsyncTimer>>>>,
}

impl UdpSender for BudgetedSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let bytes = udp_egress_bytes(
            transmit.contents.len(),
            transmit.segment_size,
            transmit.destination.is_ipv6(),
            this.encapsulation_bytes_per_packet,
        )
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid UDP segment accounting",
            )
        })?;
        match this
            .budget
            .try_send(bytes, || this.inner.as_mut().poll_send(transmit, cx))
        {
            Ok(result) => result,
            Err(UplinkError::Wait(wait)) => {
                let deadline = this
                    .runtime
                    .now()
                    .checked_add(wait)
                    .ok_or_else(|| io::Error::other("uplink retry deadline overflow"))?;
                let timer = this
                    .timer
                    .get_mut()
                    .map_err(|_| io::Error::other("uplink retry timer poisoned"))?;
                let timer = timer.get_or_insert_with(|| this.runtime.new_timer(deadline));
                timer.as_mut().reset(deadline);
                if timer.as_mut().poll(cx).is_ready() {
                    cx.waker().wake_by_ref();
                }
                Poll::Pending
            }
            Err(err @ UplinkError::AboveBurst { .. }) => {
                Poll::Ready(Err(io::Error::new(io::ErrorKind::InvalidInput, err)))
            }
            Err(err @ UplinkError::Poisoned) => Poll::Ready(Err(io::Error::other(err))),
        }
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}
