//! Direct paths through NATs whose external port has to be guessed.
//!
//! Both sides send small authenticated probes until one pair of socket and address works in
//! both directions. Only then does QUIC start, on exactly that pair. A probe locates a path.
//! It is no proof of identity: QUIC still authenticates the peer and its ticket.

use std::collections::HashSet;
use std::future::poll_fn;
use std::net::SocketAddr;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use fluxlink_proto::control::ObservabilityEventKind;
use fluxlink_proto::nat::{
    Candidate, CandidateKind, MappingBehavior, NatFinding, NatProfile, PortAllocation,
};
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket};
use fluxlink_proto::wire::{ProbeKind, ProbePacket};
use fluxlink_sock::LowTtlGuard;
use fluxlink_sock::socket::is_ipv6_only;
use noq::PathStatus;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::time::{Instant, MissedTickBehavior, interval, timeout};

use super::punch::{State, canonical, reachable, send_raw};
use super::socket::{Guarded, ProbePort, Tap};
use super::{NativeEndpoint, NativeError, NativeSession, RelayLink, bounded, unix_time};
use crate::events::EventKeys;
use crate::nat_probe::random;
use crate::relay_control::to_ipv6;
use crate::{ConnectionPath, PathError, ProtocolVersion, SessionAuthorization};

/// Most sockets that one traversal may use.
pub const MAX_TRAVERSAL_SOCKETS: usize = 256;
/// Most addresses that one traversal may try.
pub const MAX_TRAVERSAL_TARGETS: usize = 1024;

const LIMIT: Duration = Duration::from_secs(15);
/// At most 1600 packets of 20 bytes per second.
const TICK: Duration = Duration::from_millis(5);
const BATCH: usize = 8;
/// Between two passes over all pairs, the first of which often finds the other side closed.
const PASS_GAP: Duration = Duration::from_millis(300);
const PASSES: u32 = 6;
/// Wait for a later peer after the last pass of [`Pairing::Aligned`].
const ALIGNED_WAIT: Duration = Duration::from_secs(2);
const SELECT_INTERVAL: Duration = Duration::from_millis(100);
const SELECT_TRIES: u32 = 10;
/// For QUIC to validate the path that the probes have found.
const OPEN_LIMIT: Duration = Duration::from_secs(5);
/// Covers two lost confirmations before the socket is given to QUIC.
const LINGER: Duration = Duration::from_millis(300);
/// Datagrams examined per wakeup, so that a flood cannot stall the task.
const RECEIVE_BURST: usize = 64;
const INBOX: usize = 64;

/// Set by the initiator of the ticket, so that no frame can be reflected to its sender.
const FROM_INITIATOR: u8 = 1;
/// The initiator has chosen this path.
const SELECT: u8 = 2;

const SEQUENTIAL_SOCKETS: usize = 8;
const SEQUENTIAL_WINDOW: usize = 64;
const BLOCK_SOCKETS: usize = 64;
const BLOCK_TARGETS: usize = 128;
const FIRST_DYNAMIC_PORT: u16 = 1024;
const ALIGNED_TARGETS: usize = 512;
/// Uncertainty about the peer's first port in [`Pairing::Aligned`], in steps.
const ALIGNED_SPREAD: usize = 8;

/// What one side knows about its external ports. The peers exchange this through the host.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExternalPorts {
    /// Address that a rendezvous has observed for the endpoint's own socket. If the ports
    /// [move](Self::moves), the newest one of any socket, because prediction starts there:
    /// see [`crate::observe_external_address`].
    pub observed: SocketAddr,
    pub mapping: NatFinding<MappingBehavior>,
    pub allocation: NatFinding<PortAllocation>,
}

impl ExternalPorts {
    /// Takes the current findings of `profile` for the scope in which it was collected.
    pub fn from_profile(
        observed: SocketAddr,
        profile: &NatProfile,
        scope: fluxlink_proto::nat::NatObservationScope,
        now: Duration,
    ) -> Self {
        let mapping = match profile.mapping.finding_at(scope, now) {
            NatFinding::Observed(mapping) => NatFinding::Observed(*mapping),
            NatFinding::Conflicting => NatFinding::Conflicting,
            NatFinding::Unknown => NatFinding::Unknown,
        };
        let allocation = match profile.port_alloc.finding_at(scope, now) {
            NatFinding::Observed(allocation) => NatFinding::Observed(allocation.clone()),
            NatFinding::Conflicting => NatFinding::Conflicting,
            NatFinding::Unknown => NatFinding::Unknown,
        };
        Self {
            observed,
            mapping,
            allocation,
        }
    }

    /// Whether a new destination gets a new external port that can be guessed.
    pub fn moves(&self) -> bool {
        self.moving().is_some()
    }

    /// Whether every new pair of socket and destination port takes the next port.
    fn counts_pairs(&self) -> bool {
        self.mapping == NatFinding::Observed(MappingBehavior::Apdm)
            && matches!(self.moving(), Some(PortAllocation::Sequential { .. }))
    }

    /// How new external ports are chosen, or `None` if the observed one is worth trying alone:
    /// it stays the same for every destination, or nothing better is known.
    fn moving(&self) -> Option<&PortAllocation> {
        match (&self.mapping, &self.allocation) {
            (
                NatFinding::Observed(MappingBehavior::Adm | MappingBehavior::Apdm),
                NatFinding::Observed(allocation),
            ) if *allocation != PortAllocation::Preserve => Some(allocation),
            _ => None,
        }
    }

    fn sockets(&self) -> usize {
        match self.moving() {
            None | Some(PortAllocation::Preserve) => 0,
            Some(PortAllocation::Sequential { .. }) => SEQUENTIAL_SOCKETS,
            Some(PortAllocation::BlockRandom { .. }) => BLOCK_SOCKETS,
            Some(PortAllocation::FullRandom) => MAX_TRAVERSAL_SOCKETS,
        }
    }
}

/// How a [`Traversal`] combines its sockets with its targets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Pairing {
    /// Every socket tries every target.
    #[default]
    Grid,
    /// Each target is tried once, by the next socket in turn. For two NATs that both take the
    /// next port for each pair: a grid would use up ports far faster than its targets advance,
    /// so the two sides could never meet.
    ///
    /// Such a search ends after about six seconds, and both sides must start within two. If it
    /// fails, a new [`TraversalPlan`] from newly [observed](ExternalPorts::observed) ports has
    /// the same chance again.
    Aligned,
}

/// What this side should do. The peer derives its own part from the same two inputs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TraversalPlan {
    /// Extra sockets to bind. Zero means the endpoint's own socket.
    pub sockets: usize,
    /// Addresses of the peer, most likely first.
    pub targets: Vec<SocketAddr>,
    pub pairing: Pairing,
}

impl TraversalPlan {
    /// Keeps the number of pairs within `budget`, the ticket's punch budget.
    pub fn new(
        local: &ExternalPorts,
        remote: &ExternalPorts,
        budget: u16,
    ) -> Result<Self, NativeError> {
        let budget = usize::from(budget);
        if budget == 0 {
            return Err(NativeError::PunchBudget);
        }
        if local.counts_pairs() && remote.counts_pairs() {
            let count = budget.min(ALIGNED_TARGETS);
            return Ok(Self {
                sockets: SEQUENTIAL_SOCKETS.min(count),
                targets: remote.predict_aligned(count)?,
                pairing: Pairing::Aligned,
            });
        }
        let mut sockets = local.sockets();
        let wanted = match remote.moving() {
            None | Some(PortAllocation::Preserve) => 1,
            Some(PortAllocation::Sequential { .. }) => SEQUENTIAL_WINDOW,
            Some(PortAllocation::BlockRandom { .. }) => BLOCK_TARGETS,
            Some(PortAllocation::FullRandom) => MAX_TRAVERSAL_TARGETS,
        };
        if sockets.max(1).saturating_mul(wanted) > budget {
            // Collisions grow with the product, so split the budget evenly between both.
            let side = budget.isqrt().max(1);
            if wanted <= side {
                sockets = sockets.min(budget.checked_div(wanted).unwrap_or(1));
            } else if sockets > side {
                sockets = side;
            }
        }
        let count = budget
            .checked_div(sockets.max(1))
            .unwrap_or(1)
            .clamp(1, wanted);
        Ok(Self {
            sockets,
            targets: remote.predict(count)?,
            pairing: Pairing::Grid,
        })
    }
}

impl ExternalPorts {
    /// The port that the NAT will probably have reached at each step. The guess for step `n`
    /// spreads with `n`: other traffic of the peer takes ports as well, so its NAT runs ahead.
    fn predict_aligned(&self, count: usize) -> Result<Vec<SocketAddr>, NativeError> {
        let Some(PortAllocation::Sequential { delta }) = self.moving() else {
            return self.predict(count);
        };
        let mut seen = HashSet::new();
        let mut targets = Vec::with_capacity(count);
        for step in 1..=count {
            let spread = ALIGNED_SPREAD.saturating_add(step);
            // A repeated target would not take a port, which shifts all later steps.
            for _ in 0..ALIGNED_SPREAD {
                let back = spread.checked_div(4).unwrap_or(0);
                let ahead = step.saturating_add(below(spread)?).saturating_sub(back);
                let port = i32::try_from(ahead.max(1))
                    .ok()
                    .and_then(|ahead| ahead.checked_mul(i32::from(*delta)))
                    .and_then(|offset| offset.checked_add(i32::from(self.observed.port())))
                    .and_then(|port| u16::try_from(port).ok())
                    .filter(|port| *port != 0);
                if let Some(port) = port
                    && seen.insert(port)
                {
                    targets.push(SocketAddr::new(self.observed.ip(), port));
                    break;
                }
            }
        }
        if targets.is_empty() {
            targets.push(self.observed);
        }
        Ok(targets)
    }

    /// Up to `count` distinct addresses. The observed one comes first.
    fn predict(&self, count: usize) -> Result<Vec<SocketAddr>, NativeError> {
        let mut ports = vec![self.observed.port()];
        match self.moving() {
            None | Some(PortAllocation::Preserve) => {}
            Some(PortAllocation::Sequential { delta }) => {
                let mut port = i32::from(self.observed.port());
                while ports.len() < count && *delta != 0 {
                    port = port.saturating_add(i32::from(*delta));
                    let Ok(port) = u16::try_from(port) else {
                        break;
                    };
                    if port == 0 {
                        break;
                    }
                    ports.push(port);
                }
            }
            Some(PortAllocation::BlockRandom { blocks }) => {
                // The peer supplies the blocks. They may overlap, in any number.
                let candidates: Vec<u16> = (1..=u16::MAX)
                    .filter(|port| blocks.iter().any(|block| block.contains(port)))
                    .collect();
                sample(&candidates, count, &mut ports)?;
            }
            Some(PortAllocation::FullRandom) => {
                let candidates: Vec<u16> = (FIRST_DYNAMIC_PORT..=u16::MAX).collect();
                sample(&candidates, count, &mut ports)?;
            }
        }
        Ok(ports
            .into_iter()
            .map(|port| SocketAddr::new(self.observed.ip(), port))
            .collect())
    }
}

/// A random number below `end`, or zero. The bias of the remainder does not matter here.
fn below(end: usize) -> Result<usize, NativeError> {
    let random = usize::try_from(u32::from_be_bytes(random()?)).unwrap_or(0);
    Ok(random.checked_rem(end).unwrap_or(0))
}

/// Adds random entries of the distinct `candidates` until `chosen` has `count` or none is left.
fn sample(candidates: &[u16], count: usize, chosen: &mut Vec<u16>) -> Result<(), NativeError> {
    let mut seen: HashSet<u16> = chosen.iter().copied().collect();
    let known = candidates.iter().filter(|port| seen.contains(port)).count();
    let available = candidates
        .len()
        .saturating_sub(known)
        .saturating_add(chosen.len());
    while chosen.len() < count.min(available) {
        let Some(port) = candidates.get(below(candidates.len())?) else {
            break;
        };
        if seen.insert(*port) {
            chosen.push(*port);
        }
    }
    Ok(())
}

/// Input of one [`NativeEndpoint::traverse`] or [`NativeSession::traverse`] call.
#[derive(Debug)]
pub struct Traversal {
    /// Unused sockets, bound by the host like the endpoint's own one. The one that finds a
    /// path keeps the session, the others are closed. If empty, the endpoint's own socket
    /// probes: the peer knows only the external address of that one.
    pub sockets: Vec<std::net::UdpSocket>,
    /// See [`TraversalPlan::targets`]. Only addresses that the trusted rendezvous has
    /// authorized for this peer, with other ports at most.
    pub targets: Vec<SocketAddr>,
    /// See [`TraversalPlan::pairing`].
    pub pairing: Pairing,
    /// Hop limit of one extra first packet per pair, which opens the local NAT but expires
    /// before it reaches the peer's. Some NATs block a source after an unexpected packet.
    /// Needs `sockets`, because the limit would also apply to QUIC on a shared socket.
    pub warmup_ttl: Option<u32>,
}

/// Seals and opens the probes of one ticket.
struct Codec {
    key: [u8; 32],
    tag: [u8; 6],
    role: u8,
}

impl Codec {
    fn new(ticket: &SignedTicket, initiator: bool) -> Self {
        let [t0, t1, t2, t3, t4, t5, ..] = ticket.payload.ticket_id.0;
        Self {
            key: ProbePacket::punch_key(&ticket.signature),
            tag: [t0, t1, t2, t3, t4, t5],
            role: if initiator { FROM_INITIATOR } else { 0 },
        }
    }

    fn frame(&self, kind: ProbeKind, select: bool, nonce: u32) -> [u8; 20] {
        let flags = self.role | if select { SELECT } else { 0 };
        ProbePacket::new_authenticated(&self.key, kind, flags, self.tag, nonce).encode()
    }

    /// Whether the frame selects a path, or `None` if it is not from this peer.
    fn open(&self, packet: &ProbePacket) -> Option<bool> {
        let select = packet.flags & SELECT != 0;
        let expected = (self.role ^ FROM_INITIATOR) | if select { SELECT } else { 0 };
        (packet.session_tag == self.tag
            && packet.flags == expected
            && packet.verify_e2e_mac(&self.key))
        .then_some(select)
    }
}

type Probe = (usize, SocketAddr, ProbePacket);

/// The sockets that probe.
enum Lanes<'a> {
    Main {
        port: &'a ProbePort,
        ipv6: bool,
        inbox: mpsc::Receiver<(SocketAddr, ProbePacket)>,
        _tap: Tap,
    },
    Pool(Vec<UdpSocket>),
}

impl Lanes<'_> {
    /// A failed send, e.g. for want of a route, only loses this packet.
    async fn send(&self, lane: usize, to: SocketAddr, frame: &[u8]) {
        match self {
            Self::Main { port, ipv6, .. } => {
                let mut sender = port.sender().await;
                let _lost = send_raw(&mut sender, *ipv6, to, frame).await;
            }
            Self::Pool(sockets) => {
                if let Some(socket) = sockets.get(lane) {
                    let _lost = socket.send_to(frame, to).await;
                }
            }
        }
    }

    async fn receive(&mut self) -> Result<Probe, NativeError> {
        match self {
            Self::Main { inbox, .. } => inbox
                .recv()
                .await
                .map(|(from, packet)| (0, from, packet))
                .ok_or_else(|| PathError::StaleConnection.into()),
            Self::Pool(sockets) => Ok(receive_any(sockets).await),
        }
    }
}

async fn receive_any(sockets: &[UdpSocket]) -> Probe {
    poll_fn(|cx| {
        let mut left = RECEIVE_BURST;
        for (lane, socket) in sockets.iter().enumerate() {
            // One byte more than a probe, to tell longer datagrams apart.
            let mut buf = [0; 21];
            loop {
                let mut read = ReadBuf::new(&mut buf);
                let received = socket.poll_recv_from(cx, &mut read);
                if let Poll::Ready(Ok(from)) = received
                    && let Ok(packet) = ProbePacket::decode(read.filled())
                {
                    return Poll::Ready((lane, canonical(from), packet));
                }
                if received.is_pending() {
                    break;
                }
                // Foreign datagram, or an ICMP error for an earlier send.
                let Some(rest) = left.checked_sub(1) else {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                };
                left = rest;
            }
        }
        Poll::Pending
    })
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Hit {
    lane: usize,
    remote: SocketAddr,
}

struct Selecting {
    hit: Hit,
    nonce: u32,
    tries: u32,
    due: Instant,
}

struct Search<'a> {
    lanes: Lanes<'a>,
    codec: Codec,
    pairs: Vec<(usize, SocketAddr)>,
    pairing: Pairing,
    first_nonce: u32,
    issued: u32,
}

impl<'a> Search<'a> {
    /// `port` and `local` are those of the shared socket, which probes if `sockets` is empty.
    /// Sends the warm-up, so the pairs must be paid for.
    fn new(
        ticket: &SignedTicket,
        initiator: bool,
        (port, local): (&'a ProbePort, SocketAddr),
        sockets: Vec<std::net::UdpSocket>,
        (pairs, pairing): (Vec<(usize, SocketAddr)>, Pairing),
        warmup_ttl: Option<u32>,
    ) -> Result<Self, NativeError> {
        let codec = Codec::new(ticket, initiator);
        let lanes = if sockets.is_empty() {
            // Listens before the first packet leaves, to hear every answer.
            let (inbox, tap) = port.taps().listen(codec.tag, INBOX);
            Lanes::Main {
                port,
                ipv6: local.is_ipv6(),
                inbox,
                _tap: tap,
            }
        } else {
            for socket in &sockets {
                socket.set_nonblocking(true)?;
            }
            if let Some(ttl) = warmup_ttl {
                let frame = codec.frame(ProbeKind::Request, false, u32::from_be_bytes(random()?));
                warm_up(&sockets, &pairs, ttl, &frame);
            }
            let pool: Result<_, _> = sockets.into_iter().map(UdpSocket::from_std).collect();
            Lanes::Pool(pool?)
        };
        Ok(Self {
            lanes,
            codec,
            pairs,
            pairing,
            first_nonce: u32::from_be_bytes(random()?),
            issued: 0,
        })
    }

    /// The socket that has found the path, or `None` if that was the shared one. Closes the
    /// others, which releases their descriptors and NAT entries.
    async fn winner(&mut self, hit: Hit) -> Result<Option<UdpSocket>, NativeError> {
        let Lanes::Pool(pool) = &mut self.lanes else {
            return Ok(None);
        };
        if hit.lane >= pool.len() {
            return Err(PathError::InvalidPathState.into());
        }
        let socket = pool.swap_remove(hit.lane);
        pool.clear();
        if self.codec.role != FROM_INITIATOR {
            linger(&socket, &self.codec).await;
        }
        Ok(Some(socket))
    }

    fn nonce(&mut self) -> u32 {
        let nonce = self.first_nonce.wrapping_add(self.issued);
        self.issued = self.issued.saturating_add(1);
        nonce
    }

    fn issued(&self, nonce: u32) -> bool {
        nonce.wrapping_sub(self.first_nonce) < self.issued
    }

    async fn request(&mut self, hit: Hit) {
        let nonce = self.nonce();
        let frame = self.codec.frame(ProbeKind::Request, false, nonce);
        self.lanes.send(hit.lane, hit.remote, &frame).await;
    }

    async fn respond(&self, hit: Hit, select: bool, nonce: u32) {
        let frame = self.codec.frame(ProbeKind::Response, select, nonce);
        self.lanes.send(hit.lane, hit.remote, &frame).await;
    }

    /// Runs until both sides agree on a path. The caller sets the deadline, before which only
    /// an aligned search gives up.
    async fn run(&mut self) -> Result<Hit, NativeError> {
        let initiator = self.codec.role == FROM_INITIATOR;
        let mut ticks = interval(TICK);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut cursor = 0_usize;
        let mut passes = 0;
        let mut resume = Instant::now();
        let mut selecting: Option<Selecting> = None;
        loop {
            tokio::select! {
                received = self.lanes.receive() => {
                    let (lane, from, packet) = received?;
                    let Some(select) = self.codec.open(&packet) else {continue};
                    let hit = Hit { lane, remote: from };
                    match packet.kind {
                        ProbeKind::Request => {
                            self.respond(hit, select, packet.seq_nonce).await;
                            if select && !initiator {
                                return Ok(hit);
                            }
                            if initiator && selecting.is_none() {
                                // The peer reaches this socket from an address that need not
                                // be among the predicted ones.
                                self.request(hit).await;
                            }
                        }
                        ProbeKind::Response if initiator && self.issued(packet.seq_nonce) => {
                            match &selecting {
                                Some(chosen) if select => {
                                    if chosen.hit == hit && chosen.nonce == packet.seq_nonce {
                                        return Ok(hit);
                                    }
                                }
                                Some(_) => {}
                                None => {
                                    selecting = Some(Selecting {
                                        hit,
                                        nonce: self.nonce(),
                                        tries: 0,
                                        due: Instant::now(),
                                    });
                                }
                            }
                        }
                        ProbeKind::Response => {}
                    }
                }
                _ = ticks.tick() => {
                    let now = Instant::now();
                    if let Some(chosen) = &mut selecting {
                        if now < chosen.due {
                            continue;
                        }
                        if chosen.tries < SELECT_TRIES {
                            chosen.tries = chosen.tries.saturating_add(1);
                            chosen.due = now.checked_add(SELECT_INTERVAL).unwrap_or(now);
                            let (hit, nonce) = (chosen.hit, chosen.nonce);
                            let frame = self.codec.frame(ProbeKind::Request, true, nonce);
                            self.lanes.send(hit.lane, hit.remote, &frame).await;
                            continue;
                        }
                        selecting = None;
                    }
                    if passes >= PASSES {
                        if self.pairing == Pairing::Aligned
                            && now.saturating_duration_since(resume) >= ALIGNED_WAIT
                        {
                            return Err(NativeError::PunchTimeout);
                        }
                        continue;
                    }
                    if now < resume {
                        continue;
                    }
                    for _ in 0..BATCH {
                        let Some(&(lane, remote)) = self.pairs.get(cursor) else {
                            cursor = 0;
                            passes = passes.saturating_add(1);
                            resume = now.checked_add(PASS_GAP).unwrap_or(now);
                            break;
                        };
                        cursor = cursor.saturating_add(1);
                        self.request(Hit { lane, remote }).await;
                    }
                }
            }
        }
    }

    /// Confirms the selection again if the peer repeats it. Ends only by an error.
    async fn answer(&mut self) -> Result<(), NativeError> {
        loop {
            let (lane, remote, packet) = self.lanes.receive().await?;
            if packet.kind == ProbeKind::Request
                && let Some(select) = self.codec.open(&packet)
            {
                self.respond(Hit { lane, remote }, select, packet.seq_nonce)
                    .await;
            }
        }
    }
}

/// Repeats the confirmation until QUIC arrives, which stays in the socket's queue.
async fn linger(socket: &UdpSocket, codec: &Codec) {
    let answering = async {
        loop {
            let mut buf = [0; 21];
            // Windows reports an error for a datagram that is longer than the buffer.
            let Ok((len, from)) = socket.peek_from(&mut buf).await else {
                return;
            };
            let probe = buf
                .get(..len)
                .and_then(|bytes| ProbePacket::decode(bytes).ok());
            let Some(packet) = probe else {
                return;
            };
            let _read = socket.try_recv_from(&mut buf);
            if packet.kind == ProbeKind::Request
                && let Some(select) = codec.open(&packet)
            {
                let frame = codec.frame(ProbeKind::Response, select, packet.seq_nonce);
                let _lost = socket.send_to(&frame, from).await;
            }
        }
    };
    let _quiet = timeout(LINGER, answering).await;
}

/// Sends one packet per pair that opens this side's NAT only. Failure costs only the benefit.
fn warm_up(sockets: &[std::net::UdpSocket], pairs: &[(usize, SocketAddr)], ttl: u32, frame: &[u8]) {
    for (lane, socket) in sockets.iter().enumerate() {
        let Ok(_guard) = LowTtlGuard::enter(socket, ttl) else {
            return;
        };
        for (_, target) in pairs.iter().filter(|(index, _)| *index == lane) {
            let _lost = socket.send_to(frame, target);
        }
    }
}

impl NativeEndpoint {
    /// Finds a direct path to a peer when either side's NAT gives each destination another
    /// external port. Both peers call this at about the same time with the same ticket, each
    /// with its own part of the plan. See [`TraversalPlan`].
    ///
    /// Debits one signed punch attempt per pair of socket and target, from the same ledger as
    /// [`Self::punch`]. Pairs beyond the budget are left out. A pair is probed up to six
    /// times. The call ends after 15 seconds at the latest.
    ///
    /// This is expensive for NATs on the way, and its success is a matter of chance. Try
    /// [`Self::punch`] first.
    pub async fn traverse(
        &self,
        remote: PeerId,
        ticket: SignedTicket,
        traversal: Traversal,
    ) -> Result<NativeSession, NativeError> {
        let started = Instant::now();
        let deadline = started.checked_add(LIMIT).ok_or(NativeError::Clock)?;
        let state = self.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let peers = self.punch_peers(remote, &ticket);
        let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
        let route = ConnectionPath::Direct;
        let auth = self.guards.authorize(route, ticket, peers, version)?;
        let keys = EventKeys::from(auth.payload());
        // Boxed to keep the caller's future small.
        let session = Box::pin(self.traverse_authorized(state, auth, traversal, deadline))
            .await
            .inspect_err(|error| self.guards.rejected(keys, error))?;
        self.guards
            .emit(keys, || ObservabilityEventKind::PathSelected {
                strategy: "port-prediction".to_owned(),
                elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            });
        Ok(session)
    }

    async fn traverse_authorized(
        &self,
        state: &State,
        auth: SessionAuthorization,
        traversal: Traversal,
        deadline: Instant,
    ) -> Result<NativeSession, NativeError> {
        let Traversal {
            sockets,
            targets,
            pairing,
            warmup_ttl,
        } = traversal;
        let peers = auth.peers();
        let ticket = auth.check(unix_time()?, self.guards.policy.as_ref())?;
        let local = self.local_addr()?;
        let mut pairs = pairs((local, self.ipv6_only), &sockets, &targets, pairing)?;
        pairs.truncate(state.reserve(ticket, peers.remote, pairs.len())?);
        self.guards.require_udp()?;
        let initiator = peers.initiator != peers.remote;
        let shared = (&state.port, local);
        let pairs = (pairs, pairing);
        let mut search = Search::new(ticket, initiator, shared, sockets, pairs, warmup_ttl)?;
        let route = ConnectionPath::Direct;
        let searching = self
            .guards
            .while_authorized(route, Some(&auth), search.run());
        let hit = bounded(deadline, NativeError::PunchTimeout, searching).await?;
        // QUIC continues on a pair that has been paid for.
        state.refund(ticket);

        let candidate = [Candidate {
            kind: CandidateKind::ServerReflexive,
            addr: hit.remote,
            local_source_v6: None,
            priority: 0,
            verified_reachable: true,
        }];
        let Some(socket) = search.winner(hit).await? else {
            let racing = self.race(state, auth, &candidate, deadline);
            return tokio::select! {
                raced = racing => raced.map(|(_, session)| session),
                stopped = search.answer(), if !initiator => {
                    stopped.and(Err(PathError::StaleConnection.into()))
                }
            };
        };
        let endpoint = self.promote(socket)?;
        let state = endpoint.punch.as_ref().ok_or(PathError::InvalidPathState)?;
        let (_, session) = endpoint.race(state, auth, &candidate, deadline).await?;
        Ok(session)
    }

    /// A direct endpoint like this one, on the socket that has found the path.
    fn promote(&self, socket: UdpSocket) -> Result<Self, NativeError> {
        let socket = socket.into_std()?;
        let ipv6_only = is_ipv6_only(&socket)?;
        let mut endpoint = Self::bind_shared(
            |runtime| runtime.wrap_udp_socket(socket),
            self.identity.share(),
            Arc::clone(&self.guards),
            self.config.clone(),
            ConnectionPath::Direct,
            None,
        )?;
        endpoint.ipv6_only = ipv6_only;
        Ok(endpoint)
    }
}

/// The usable pairs of socket and target, likeliest target first. `shared` is the address of
/// the only lane if there are no `sockets`, and whether it is IPv6 only.
fn pairs(
    shared: (SocketAddr, bool),
    sockets: &[std::net::UdpSocket],
    targets: &[SocketAddr],
    pairing: Pairing,
) -> Result<Vec<(usize, SocketAddr)>, NativeError> {
    if sockets.len() > MAX_TRAVERSAL_SOCKETS || targets.len() > MAX_TRAVERSAL_TARGETS {
        return Err(NativeError::TooManyCandidates);
    }
    let lanes = if sockets.is_empty() {
        vec![(canonical(shared.0), shared.1)]
    } else {
        sockets
            .iter()
            .map(|socket| Ok((canonical(socket.local_addr()?), is_ipv6_only(socket)?)))
            .collect::<Result<Vec<_>, NativeError>>()?
    };
    let mut seen = HashSet::new();
    let pairs: Vec<_> = targets
        .iter()
        .map(|target| canonical(*target))
        .filter(|target| seen.insert(*target))
        .enumerate()
        .flat_map(|(index, target)| {
            let turn = index.checked_rem(lanes.len());
            lanes
                .iter()
                .enumerate()
                .filter(move |(lane, _)| pairing == Pairing::Grid || turn == Some(*lane))
                .filter(move |(_, (local, ipv6_only))| reachable(*local, *ipv6_only, target))
                .map(move |(lane, _)| (lane, target))
        })
        .collect();
    if pairs.is_empty() {
        return Err(NativeError::NoCandidates);
    }
    Ok(pairs)
}

impl NativeSession {
    /// Address that the relay observes for the socket which this session shares with its
    /// relay connection. This is the socket that a [`Traversal`] without `sockets` uses.
    pub fn external_address(&self) -> Option<SocketAddr> {
        let relay = self.live.relay.as_ref()?;
        relay.control.observed_external_addr().get().map(canonical)
    }

    /// As [`NativeEndpoint::traverse`], for a session that runs over a relay. The session
    /// continues on the path that is found, with its streams, and keeps the relay according
    /// to its [`crate::SessionPolicy`].
    ///
    /// A relayed session already tries the addresses that both sides observe. Use this when
    /// it stays on the relay. Both sides can agree on the time and exchange their
    /// [`ExternalPorts`] over the session itself. Do not renew the ticket meanwhile.
    ///
    /// Uses the punch budget of the session's first ticket beyond the eight attempts that
    /// belong to the automatic search. If this fails, the session stays on the relay.
    pub async fn traverse(&self, traversal: Traversal) -> Result<(), NativeError> {
        let started = Instant::now();
        let relay = self.live.relay.as_ref();
        let relay = relay.ok_or(PathError::InvalidPathState)?;
        let _turn = self.live.traversing.lock().await;
        if self.route()? == ConnectionPath::Direct {
            return Ok(());
        }
        // Boxed to keep the caller's future small.
        Box::pin(self.guarded(self.traverse_beside(relay, traversal))).await?;
        let keys = EventKeys::from(&self.ticket()?.payload);
        self.live
            .guards
            .emit(keys, || ObservabilityEventKind::PathSelected {
                strategy: "port-prediction".to_owned(),
                elapsed_ms: u32::try_from(started.elapsed().as_millis()).unwrap_or(u32::MAX),
            });
        Ok(())
    }

    async fn traverse_beside(
        &self,
        relay: &RelayLink,
        traversal: Traversal,
    ) -> Result<(), NativeError> {
        let Traversal {
            sockets,
            targets,
            pairing,
            warmup_ttl,
        } = traversal;
        let deadline = Instant::now().checked_add(LIMIT);
        let deadline = deadline.ok_or(NativeError::Clock)?;
        let local = relay.gate.local();
        let mut pairs = pairs((local, false), &sockets, &targets, pairing)?;
        pairs.truncate(relay.gate.take_spare(pairs.len()));
        if pairs.is_empty() {
            return Err(NativeError::PunchBudget);
        }
        let ticket = self.ticket()?;
        let peers = self.peers();
        let initiator = peers.initiator != peers.remote;
        let shared = (&*relay.port, local);
        let pairs = (pairs, pairing);
        let mut search = Search::new(&ticket, initiator, shared, sockets, pairs, warmup_ttl)?;
        let hit = bounded(deadline, NativeError::PunchTimeout, search.run()).await?;

        let Some(socket) = search.winner(hit).await? else {
            relay.gate.grant(hit.remote);
            let opening = self.open_beside(to_ipv6(hit.remote));
            return tokio::select! {
                opened = opening => opened,
                stopped = search.answer(), if !initiator => {
                    stopped.and(Err(PathError::StaleConnection.into()))
                }
            };
        };
        let socket = socket.into_std()?;
        let remote = if socket.local_addr()?.is_ipv6() {
            to_ipv6(hit.remote)
        } else {
            hit.remote
        };
        let socket = noq::default_runtime()
            .ok_or(NativeError::NoRuntime)?
            .wrap_udp_socket(socket)?;
        let network = Arc::clone(&self.live.guards.network);
        let peer = relay.side.attach(
            Box::new(Guarded::new(socket, ConnectionPath::Direct, network)),
            remote,
        );
        self.open_beside(peer)
            .await
            .inspect_err(|_| relay.side.detach(peer))
    }

    /// Waits until the session prefers a direct path. The dialing side opens the one to `peer`.
    async fn open_beside(&self, peer: SocketAddr) -> Result<(), NativeError> {
        let connection = &self.live.connection;
        if connection.side().is_client() {
            // Dropping the future does not cancel the attempt. The upgrade task takes over.
            drop(connection.open_path(peer, PathStatus::Backup));
        }
        let promoted = async {
            loop {
                let changed = self.live.path_changed.notified();
                if self.route()? == ConnectionPath::Direct {
                    return Ok(());
                }
                changed.await;
            }
        };
        timeout(OPEN_LIMIT, promoted)
            .await
            .map_err(|_| NativeError::PunchTimeout)?
    }
}
