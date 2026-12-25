//! An emulated path between two UDP sockets on loopback, in real time. Each direction has a
//! fixed rate, a drop-tail queue, a fixed delay and independent random loss.
use std::io;
use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread;
use std::time::{Duration, Instant};

/// How often the forwarding thread looks for the end of the measurement.
const STOP_POLL: Duration = Duration::from_millis(50);
/// Some systems wake a sleeping thread tens of milliseconds late. That would look like a
/// path with much jitter, so a thread that was late by more than this no longer sleeps.
const MAX_OVERSLEEP: Duration = Duration::from_millis(5);
/// Larger than any packet that path MTU discovery tries.
const PACKET: usize = 2048;
const SEED: u64 = 0x9E37_79B9_7F4A_7C15;

/// The same in both directions.
#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) struct LinkSpec {
    /// Bytes of UDP payload per second that pass the bottleneck.
    pub(crate) rate: u64,
    pub(crate) round_trip: Duration,
    /// Longest wait at the bottleneck. A packet that would wait longer is dropped.
    pub(crate) queue: Duration,
    /// Packets in a million that are lost for another reason than a full queue.
    pub(crate) loss: u64,
}

impl Default for LinkSpec {
    /// The uplink of a home connection, seen from another carrier.
    fn default() -> Self {
        Self {
            rate: 10_000_000,
            round_trip: Duration::from_millis(40),
            queue: Duration::from_millis(100),
            loss: 1000,
        }
    }
}

struct Due {
    at: Instant,
    to: SocketAddr,
    data: Box<[u8]>,
}

/// Forwards between `server` and the first other address that sends to [`Self::address`].
pub(crate) struct Link {
    address: SocketAddr,
    stop: Arc<AtomicBool>,
    delivered: Arc<AtomicU64>,
}

impl Link {
    pub(crate) fn start(spec: LinkSpec, server: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))?;
        socket.set_read_timeout(Some(STOP_POLL))?;
        let address = socket.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let delivered = Arc::new(AtomicU64::new(0));
        let mut queues = Vec::new();
        for counter in [Arc::clone(&delivered), Arc::default()] {
            let (queue, due) = channel();
            let socket = socket.try_clone()?;
            thread::spawn(move || deliver(&socket, &due, &counter));
            queues.push(queue);
        }
        let stopped = Arc::clone(&stop);
        thread::spawn(move || forward(&socket, spec, server, &stopped, &queues));
        Ok(Self {
            address,
            stop,
            delivered,
        })
    }

    pub(crate) const fn address(&self) -> SocketAddr {
        self.address
    }

    /// Bytes of UDP payload that have reached the server.
    pub(crate) fn delivered(&self) -> u64 {
        self.delivered.load(Ordering::Relaxed)
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
    }
}

fn forward(
    socket: &UdpSocket,
    spec: LinkSpec,
    server: SocketAddr,
    stop: &AtomicBool,
    queues: &[Sender<Due>],
) {
    let mut client = None;
    // When each direction has sent everything that it accepted.
    let mut free = [Instant::now(); 2];
    let mut random = Random(SEED);
    let mut buffer = [0; PACKET];
    while !stop.load(Ordering::Acquire) {
        let Ok((size, from)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let now = Instant::now();
        let (direction, to) = if from == server {
            (1, client)
        } else {
            client = Some(from);
            (0, Some(server))
        };
        let (Some(to), Some(free), Some(queue), Some(data)) = (
            to,
            free.get_mut(direction),
            queues.get(direction),
            buffer.get(..size),
        ) else {
            continue;
        };
        let start = now.max(*free);
        if random.next() % 1_000_000 < spec.loss || start.duration_since(now) > spec.queue {
            continue;
        }
        *free = start + Duration::from_nanos(size as u64 * 1_000_000_000 / spec.rate);
        let due = Due {
            at: *free + spec.round_trip / 2,
            to,
            data: data.into(),
        };
        if queue.send(due).is_err() {
            return;
        }
    }
}

/// The delay is constant, so packets become due in the order in which they were queued.
fn deliver(socket: &UdpSocket, queue: &Receiver<Due>, delivered: &AtomicU64) {
    let mut oversleeps = false;
    while let Ok(due) = queue.recv() {
        if oversleeps {
            while Instant::now() < due.at {
                thread::yield_now();
            }
        } else {
            thread::sleep(due.at.saturating_duration_since(Instant::now()));
            oversleeps = due.at.elapsed() > MAX_OVERSLEEP;
        }
        // An endpoint that is gone needs no packet.
        if let Ok(size) = socket.send_to(&due.data, due.to) {
            delivered.fetch_add(size as u64, Ordering::Relaxed);
        }
    }
}

/// `SplitMix64`, so that every run loses the same packets of the sequence.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(SEED);
        let mut mixed = self.0;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }
}
