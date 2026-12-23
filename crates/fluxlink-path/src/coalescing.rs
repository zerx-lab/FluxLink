//! Opt-in Windows receive coalescing (URO) with automatic fallback.

use std::fmt;
use std::io::{self, IoSliceMut};
use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroUsize;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use fluxlink_sock::{BatchDetector, set_receive_coalescing};
use noq::udp::{RecvMeta, is_msg_size_err};
use noq::{AsyncUdpSocket, EndpointConfig, Runtime, UdpSender};

/// Receive coalescing state of a [`CoalescingUdpSocket`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoalescingStatus {
    /// This platform needs no opt-in. The socket keeps the default of `noq-udp`.
    PlatformDefault,
    /// URO is on.
    Enabled,
    /// The OS rejected URO. The socket works without it.
    Unavailable,
    /// URO was on, delivered malformed batches and is now off for the life of the socket.
    FellBack,
}

#[derive(Debug)]
struct Shared {
    detector: BatchDetector,
    initial: CoalescingStatus,
    fell_back: AtomicBool,
}

/// Reads the state of a [`CoalescingUdpSocket`] after an endpoint took ownership of it.
#[derive(Debug, Clone)]
pub struct CoalescingMonitor(Arc<Shared>);

impl CoalescingMonitor {
    pub fn status(&self) -> CoalescingStatus {
        if self.0.fell_back.load(Ordering::Relaxed) {
            CoalescingStatus::FellBack
        } else {
            self.0.initial
        }
    }

    /// Malformed batches dropped so far, including any after the fallback. If the status
    /// stays `Enabled` at [`fluxlink_sock::MAX_BATCH_ANOMALIES`] or more, the OS refused to
    /// turn URO off; every further anomaly tries again.
    pub fn anomalies(&self) -> u32 {
        self.0.detector.anomalies()
    }
}

type Disable = Box<dyn Fn() -> io::Result<()> + Send + Sync>;

/// A native UDP socket for [`crate::native::NativeEndpoint::new`] that turns URO on under
/// Windows and off again when the OS delivers malformed batches (quinn#2041).
///
/// Malformed batches are never delivered; QUIC recovers them as packet loss. See
/// [`fluxlink_sock::coalescing`] for the faults that cannot be seen at this layer.
pub struct CoalescingUdpSocket {
    inner: Box<dyn AsyncUdpSocket>,
    shared: Arc<Shared>,
    // Present only while URO is on.
    disable: Option<Disable>,
}

impl CoalescingUdpSocket {
    /// Wraps `socket` with `runtime` and turns URO on if the platform has it.
    ///
    /// `endpoint` must be the configuration of the endpoint that will own the socket, such as
    /// [`crate::build_endpoint_config`]. Peers may not exceed its `max_udp_payload_size`, so a
    /// larger datagram on a URO socket counts as merged and is dropped. Other protocols that
    /// share the port must keep to the same limit.
    pub fn new(
        socket: UdpSocket,
        runtime: &dyn Runtime,
        endpoint: &EndpointConfig,
    ) -> io::Result<Self> {
        socket.set_nonblocking(true)?;
        let (initial, disable) = match set_receive_coalescing(&socket, true) {
            Ok(true) => {
                // Duplicated handles share socket options, and `runtime` hides its own.
                let control = socket.try_clone()?;
                let disable: Disable =
                    Box::new(move || set_receive_coalescing(&control, false).map(|_| ()));
                (CoalescingStatus::Enabled, Some(disable))
            }
            Ok(false) => (CoalescingStatus::PlatformDefault, None),
            Err(_) => (CoalescingStatus::Unavailable, None),
        };
        let max_datagram =
            usize::try_from(endpoint.get_max_udp_payload_size()).unwrap_or(usize::MAX);
        // Wrapping sets other options only, so URO stays on.
        Ok(Self::assemble(
            runtime.wrap_udp_socket(socket)?,
            initial,
            disable,
            max_datagram,
        ))
    }

    fn assemble(
        inner: Box<dyn AsyncUdpSocket>,
        initial: CoalescingStatus,
        disable: Option<Disable>,
        max_datagram: usize,
    ) -> Self {
        // Without the opt-in the OS reports every stride, so a large datagram is genuine.
        let detector = BatchDetector::new(disable.is_some().then_some(max_datagram));
        Self {
            inner,
            shared: Arc::new(Shared {
                detector,
                initial,
                fell_back: AtomicBool::new(false),
            }),
            disable,
        }
    }

    /// Take this before the socket moves into an endpoint.
    pub fn monitor(&self) -> CoalescingMonitor {
        CoalescingMonitor(Arc::clone(&self.shared))
    }

    /// Turns URO off once the detector tripped. A failure keeps the switch for a later retry.
    fn fall_back_if_tripped(&mut self) {
        if self.shared.detector.tripped()
            && self
                .disable
                .as_ref()
                .is_some_and(|disable| disable().is_ok())
        {
            self.disable = None;
            self.shared.fell_back.store(true, Ordering::Relaxed);
        }
    }
}

impl fmt::Debug for CoalescingUdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CoalescingUdpSocket")
            .field("inner", &self.inner)
            .field("shared", &self.shared)
            .finish_non_exhaustive()
    }
}

impl AsyncUdpSocket for CoalescingUdpSocket {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        self.inner.create_sender()
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        let count = match ready!(self.inner.poll_recv(cx, bufs, meta)) {
            Ok(count) => count,
            Err(error) => {
                // The merged batch did not fit the buffer and the OS cut it. noq skips this
                // error, as it does without the adapter.
                if self.disable.is_some() && is_msg_size_err(&error) {
                    self.shared.detector.record_truncated();
                    self.fall_back_if_tripped();
                }
                return Poll::Ready(Err(error));
            }
        };
        let mut malformed = false;
        for (bytes, info) in bufs.iter().zip(meta).take(count) {
            if self.shared.detector.inspect(info, bytes.len()).is_err() {
                // noq skips zero-length entries but still accounts for the slot.
                info.len = 0;
                malformed = true;
            }
        }
        if malformed {
            self.fall_back_if_tripped();
        }
        Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    // noq sizes its buffers once, so this must stay valid for batches queued before a fallback.
    fn max_receive_segments(&self) -> NonZeroUsize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::future::poll_fn;
    use std::io::{self, IoSliceMut};
    use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
    use std::pin::Pin;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::task::{Context, Poll};
    use std::time::Duration;

    use noq::udp::{RecvMeta, Transmit};
    use noq::{AsyncUdpSocket, TokioRuntime, UdpSender};

    use super::{CoalescingStatus, CoalescingUdpSocket};
    use crate::build_endpoint_config;

    const LIMIT: usize = 1472;
    const CAPACITY: usize = 8192;

    /// Replays receive results. Each success fills one slot per `(len, stride)`.
    #[derive(Debug)]
    struct Scripted(VecDeque<io::Result<Vec<(usize, usize)>>>);

    impl AsyncUdpSocket for Scripted {
        fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
            Box::pin(NoSender)
        }

        fn poll_recv(
            &mut self,
            _: &mut Context<'_>,
            _: &mut [IoSliceMut<'_>],
            meta: &mut [RecvMeta],
        ) -> Poll<io::Result<usize>> {
            let Some(next) = self.0.pop_front() else {
                return Poll::Pending;
            };
            let batches = next?;
            for (info, (len, stride)) in meta.iter_mut().zip(&batches) {
                info.len = *len;
                info.stride = *stride;
            }
            Poll::Ready(Ok(batches.len()))
        }

        fn local_addr(&self) -> io::Result<SocketAddr> {
            Ok((Ipv4Addr::LOCALHOST, 9).into())
        }
    }

    #[derive(Debug)]
    struct NoSender;

    impl UdpSender for NoSender {
        fn poll_send(
            self: Pin<&mut Self>,
            _: &Transmit<'_>,
            _: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    /// Receives once into two slots and returns the delivered lengths.
    async fn receive(socket: &mut CoalescingUdpSocket) -> io::Result<Vec<usize>> {
        let (mut first, mut second) = (vec![0; CAPACITY], vec![0; CAPACITY]);
        let mut bufs = [IoSliceMut::new(&mut first), IoSliceMut::new(&mut second)];
        let mut meta = [RecvMeta::default(); 2];
        let count = poll_fn(|cx| socket.poll_recv(cx, &mut bufs, &mut meta)).await?;
        Ok(meta.iter().take(count).map(|info| info.len).collect())
    }

    #[tokio::test]
    async fn malformed_batches_are_dropped_and_turn_uro_off_once()
    -> Result<(), Box<dyn std::error::Error>> {
        let truncated = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?
            .send_to(&vec![0; 70_000], (Ipv4Addr::LOCALHOST, 9))
            .err()
            .ok_or("a datagram above 64 KiB was sent")?;
        assert!(noq::udp::is_msg_size_err(&truncated));

        let script = VecDeque::from([
            Ok(vec![(2700, 1200), (2540, 2540)]),
            Err(truncated),
            Ok(vec![(100, 0)]),
            Ok(vec![(CAPACITY + 1, 1200)]),
            // Batches merged before the fallback can still be queued in the OS.
            Ok(vec![(3810, 3810), (LIMIT, LIMIT)]),
        ]);
        let calls = Arc::new(AtomicU32::new(0));
        let counter = Arc::clone(&calls);
        let mut socket = CoalescingUdpSocket::assemble(
            Box::new(Scripted(script)),
            CoalescingStatus::Enabled,
            // The first attempt to turn URO off fails.
            Some(Box::new(move || {
                if counter.fetch_add(1, Ordering::Relaxed) == 0 {
                    return Err(io::ErrorKind::Other.into());
                }
                Ok(())
            })),
            LIMIT,
        );
        let monitor = socket.monitor();
        let state = || {
            (
                monitor.status(),
                monitor.anomalies(),
                calls.load(Ordering::Relaxed),
            )
        };

        assert_eq!(receive(&mut socket).await?, [2700, 0]);
        assert_eq!(state(), (CoalescingStatus::Enabled, 1, 0));
        let error = receive(&mut socket).await.err().ok_or("error was hidden")?;
        assert!(noq::udp::is_msg_size_err(&error));
        assert_eq!(state(), (CoalescingStatus::Enabled, 2, 0));
        assert_eq!(receive(&mut socket).await?, [0]);
        assert_eq!(state(), (CoalescingStatus::Enabled, 3, 1));
        assert_eq!(receive(&mut socket).await?, [0]);
        assert_eq!(state(), (CoalescingStatus::FellBack, 4, 2));
        assert_eq!(receive(&mut socket).await?, [0, LIMIT]);
        assert_eq!(state(), (CoalescingStatus::FellBack, 5, 2));
        Ok(())
    }

    #[tokio::test]
    async fn without_opt_in_large_datagrams_pass_and_status_stays()
    -> Result<(), Box<dyn std::error::Error>> {
        let script = (0..4).map(|_| Ok(vec![(4000, 4000), (10, 0)])).collect();
        let mut socket = CoalescingUdpSocket::assemble(
            Box::new(Scripted(script)),
            CoalescingStatus::PlatformDefault,
            None,
            LIMIT,
        );
        let monitor = socket.monitor();
        for _ in 0..4 {
            assert_eq!(receive(&mut socket).await?, [4000, 0]);
        }
        assert_eq!(monitor.status(), CoalescingStatus::PlatformDefault);
        assert_eq!(monitor.anomalies(), 4);
        Ok(())
    }

    #[tokio::test]
    async fn loopback_exchange_keeps_every_datagram_boundary()
    -> Result<(), Box<dyn std::error::Error>> {
        let bind = || {
            CoalescingUdpSocket::new(
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?,
                &TokioRuntime,
                &build_endpoint_config(),
            )
        };
        let (mut left, mut right) = (bind()?, bind()?);
        exchange(&left, &mut right).await?;
        exchange(&right, &mut left).await?;
        for socket in [&left, &right] {
            let monitor = socket.monitor();
            assert_eq!(monitor.anomalies(), 0);
            if cfg!(windows) {
                assert_ne!(monitor.status(), CoalescingStatus::PlatformDefault);
            } else {
                assert_eq!(monitor.status(), CoalescingStatus::PlatformDefault);
            }
        }
        Ok(())
    }

    /// Sends three datagrams with a short tail, as one GSO batch where the OS supports it.
    async fn exchange(
        from: &CoalescingUdpSocket,
        to: &mut CoalescingUdpSocket,
    ) -> Result<(), Box<dyn std::error::Error>> {
        const SEGMENT: usize = 1200;
        let mut data = vec![1; SEGMENT];
        data.extend_from_slice(&[2; SEGMENT]);
        data.extend_from_slice(&[3; 300]);

        let mut sender = from.create_sender();
        let batch = sender.max_transmit_segments().get().min(3) * SEGMENT;
        for contents in data.chunks(batch) {
            let transmit = Transmit {
                destination: to.local_addr()?,
                ecn: None,
                contents,
                segment_size: (contents.len() > SEGMENT).then_some(SEGMENT),
                src_ip: None,
            };
            poll_fn(|cx| sender.as_mut().poll_send(&transmit, cx)).await?;
        }

        let slots = noq::udp::BATCH_SIZE;
        let capacity = LIMIT * to.max_receive_segments().get();
        let mut storage = vec![0; capacity * slots];
        let mut received: Vec<Vec<u8>> = Vec::new();
        while received.len() < 3 {
            let mut bufs: Vec<_> = storage.chunks_mut(capacity).map(IoSliceMut::new).collect();
            let mut meta = vec![RecvMeta::default(); slots];
            let count = tokio::time::timeout(
                Duration::from_secs(5),
                poll_fn(|cx| to.poll_recv(cx, &mut bufs, &mut meta)),
            )
            .await??;
            for (bytes, info) in bufs.iter().zip(&meta).take(count) {
                assert_eq!(info.addr, from.local_addr()?);
                let bytes = bytes.get(..info.len).ok_or("length beyond buffer")?;
                received.extend(bytes.chunks(info.stride).map(<[u8]>::to_vec));
            }
        }
        let expected: Vec<_> = data.chunks(SEGMENT).map(<[u8]>::to_vec).collect();
        assert_eq!(received, expected);
        Ok(())
    }
}
