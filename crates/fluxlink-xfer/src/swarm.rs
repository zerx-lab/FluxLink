//! A bounded download coordinator for one immutable task. The host owns the
//! origin protocol, writer thread, announcements and upload consent. `next`
//! performs only network I/O; commit each returned item on the serialized writer.
//! Dropping a pending result, an in-flight request or the coordinator releases its
//! lease. Progress is reconstructed from the task, never from peer claims.

use std::collections::BTreeMap;
use std::fmt;
use std::future::poll_fn;
use std::io;
use std::num::NonZeroU64;
use std::ops::Range;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::task::{Context, Poll, Wake, Waker};
use std::time::{Duration, Instant};

use bao_tree::io::sync::Outboard;
use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::PeerId;
use tokio::time::sleep;

use crate::availability::Availability;
use crate::stream::{DownloadShare, Downloader, PeerResponse, StreamError};
use crate::{
    CHUNK_GROUP_SIZE_BYTES, CommittedRange, DownloadTask, MAX_RANGE_GROUPS, RangeLease,
    RangeRequest, XferError,
};

mod link;
mod plan;

pub use link::Exchange;
use plan::{Crowd, Gaps, MAX_PEERS, Remaining, Source, Straggler, Supply, stragglers};

const POLICY_POLL: Duration = Duration::from_millis(50);
/// Protects the origin from a flood of connections, and memory: each open request holds up to
/// one full range, so all of them hold 256 MiB at most.
const MAX_ORIGIN_REQUESTS: usize = 64;

/// Distinct slots prefer disjoint origin partitions. They are a preference, never
/// an exclusive reservation: a missing or slow peer does not strand its partition.
#[derive(Debug, Clone, Copy)]
pub struct Options {
    pub slot: u16,
    pub participants: u16,
    pub groups_per_request: u32,
    /// Origin requests open at once, from 1 to 64. Every request waits for its first byte, so
    /// a single one leaves the downlink idle between ranges. Those after the first stay within
    /// this participant's partition. Use 1 for an origin that serves one request at a time.
    /// [`Swarm::set_origin_requests`] changes it later.
    pub origin_requests: usize,
    /// When all remaining work is in flight, allow the origin or an idle faster peer to
    /// race a peer request that has been open this long.
    pub hedge_after: Duration,
    /// Bytes per second that the host wants from peers, and no more than its downlink can
    /// carry. The task accepts as many peers as this rate needs. With `None`, it accepts more
    /// for as long as more peers deliver more. See [`Swarm::peer_limit`].
    pub downlink_target: Option<NonZeroU64>,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            slot: 0,
            participants: 1,
            groups_per_request: MAX_RANGE_GROUPS,
            origin_requests: 4,
            hedge_after: Duration::from_secs(1),
            downlink_target: None,
        }
    }
}

/// From the actual conditional response. Never fill `revision` from the request.
#[derive(Debug)]
pub struct OriginBlock {
    pub revision: [u8; 32],
    pub data: Bytes,
}

impl OriginBlock {
    pub fn new(revision: [u8; 32], data: impl Into<Bytes>) -> Self {
        Self {
            revision,
            data: data.into(),
        }
    }
}

/// Unique verified payload committed by this coordinator. No duplicate, failed,
/// restored, announced, framing or proof bytes are credited. What peers sent no
/// longer counts once the origin contradicts a community root.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Contribution {
    pub origin_bytes: u64,
    pub direct_bytes: u64,
    pub relay_bytes: u64,
    pub cancelled_hedges: u64,
    pub peer_failures: u64,
}

#[derive(Debug)]
pub enum Progress {
    Committed(CommittedRange),
    /// The origin contradicted the community root. What peers sent is void, and so is every
    /// checkpoint of this task, later ones included. The next calls use the origin only.
    RootContradicted,
    /// The failed range is eligible for another source on the next call. A
    /// remote error is not evidence of a local policy change or a bad proof.
    Retry {
        peer: PeerId,
        error: StreamError,
    },
}

#[derive(Debug, thiserror::Error)]
pub enum SwarmError {
    #[error(transparent)]
    Task(#[from] XferError),
    #[error("origin request failed: {0}")]
    Origin(#[from] io::Error),
    #[error("invalid origin partition, range size or timeout")]
    Options,
    #[error("invalid, inconsistent or excessive peer availability")]
    Offer,
    #[error("no peer has offered the missing ranges")]
    NoSource,
}

enum Response<'s> {
    Origin(RangeLease, io::Result<OriginBlock>),
    Peer(&'s Exchange<'s>, Result<PeerResponse<'s>, StreamError>),
}

struct Flight<'s> {
    peer: Option<PeerId>,
    request: RangeRequest,
    start: Instant,
    // The peer's delivered byte count when this request was opened.
    delivered: u64,
    // Opened while the peer still held another request.
    behind: bool,
    // `Swarm::paused` when this request became due.
    paused: Duration,
    response: Woken<'s, (Duration, Response<'s>)>,
}

/// A future that is polled only after it was woken. A task may have hundreds of requests open,
/// and a packet for one of them must not cost a poll of all.
struct Woken<'s, T> {
    future: Pin<Box<dyn Future<Output = T> + Send + 's>>,
    signal: Arc<Signal>,
    waker: Waker,
}

struct Signal {
    woken: AtomicBool,
    /// Who polled last, until woken.
    task: Mutex<Option<Waker>>,
}

impl Wake for Signal {
    fn wake(self: Arc<Self>) {
        self.wake_by_ref();
    }

    fn wake_by_ref(self: &Arc<Self>) {
        self.woken.store(true, Ordering::Release);
        let task = self
            .task
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(task) = task {
            task.wake();
        }
    }
}

impl<'s, T> Woken<'s, T> {
    fn new(future: impl Future<Output = T> + Send + 's) -> Self {
        let signal = Arc::new(Signal {
            woken: AtomicBool::new(true),
            task: Mutex::new(None),
        });
        Self {
            future: Box::pin(future),
            waker: Waker::from(Arc::clone(&signal)),
            signal,
        }
    }

    fn poll(&mut self, cx: &mut Context<'_>) -> Poll<T> {
        // Register before the check. A wake in between then reaches the current task.
        {
            let mut task = self
                .signal
                .task
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            if !task.as_ref().is_some_and(|task| task.will_wake(cx.waker())) {
                *task = Some(cx.waker().clone());
            }
        }
        if !self.signal.woken.swap(false, Ordering::Acquire) {
            return Poll::Pending;
        }
        self.future
            .as_mut()
            .poll(&mut Context::from_waker(&self.waker))
    }
}

impl Flight<'_> {
    fn span(&self) -> Range<u64> {
        let first = self.request.start_group;
        first..first.saturating_add(u64::from(self.request.group_count))
    }

    fn bytes(&self) -> u64 {
        u64::from(self.request.group_count).saturating_mul(CHUNK_GROUP_SIZE_BYTES)
    }
}

/// Up to [`Options::origin_requests`] at the origin, and at each peer of a known rate as many
/// as fill the path to it. All replies of peers share the memory of
/// [`set_download_budget`](crate::stream::set_download_budget) with the other tasks of the
/// process. Peer offers are hints, not permission to upload; only responses under the
/// exact ticket can commit.
pub struct Swarm<'s, 'guard> {
    task: &'s mut DownloadTask<'guard>,
    options: Options,
    gaps: Gaps,
    peers: BTreeMap<PeerId, Source<'s>>,
    /// Only its measured rate is used.
    origin: Supply,
    crowd: Crowd,
    downloader: Downloader,
    flights: Vec<Flight<'s>>,
    contribution: Contribution,
    // Total time from handing out an item to the next call. No reply can be seen then.
    paused: Duration,
    handed_out: Option<Instant>,
}

impl fmt::Debug for Swarm<'_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Swarm")
            .field("active", &self.flights.len())
            .field("peers", &self.peers.len())
            .field("contribution", &self.contribution)
            .finish_non_exhaustive()
    }
}

impl<'s, 'guard> Swarm<'s, 'guard> {
    pub fn new(task: &'s mut DownloadTask<'guard>, options: Options) -> Result<Self, SwarmError> {
        if options.slot >= options.participants
            || usize::from(options.participants) > 1 + MAX_PEERS
            || !(1..=MAX_RANGE_GROUPS).contains(&options.groups_per_request)
            || !valid_origin_requests(options.origin_requests)
            || options.hedge_after.is_zero()
        {
            return Err(SwarmError::Options);
        }
        task.check_policy()?;
        Ok(Self {
            gaps: Gaps::new(task, options),
            task,
            options,
            peers: BTreeMap::new(),
            origin: Supply::new(),
            crowd: Crowd::new(),
            downloader: Downloader::new(),
            flights: Vec::new(),
            contribution: Contribution::default(),
            paused: Duration::ZERO,
            handed_out: None,
        })
    }

    pub const fn contribution(&self) -> Contribution {
        self.contribution
    }

    /// Change [`Options::origin_requests`] between two calls of [`Self::next`], for example
    /// when the origin throttles. Requests that are already open go on, so a lower number
    /// takes effect as they end.
    pub fn set_origin_requests(&mut self, count: usize) -> Result<(), SwarmError> {
        if !valid_origin_requests(count) {
            return Err(SwarmError::Options);
        }
        self.options.origin_requests = count;
        Ok(())
    }

    /// How many peers this task accepts now. A host need not connect to more, and asks again
    /// after each commit.
    ///
    /// The limit starts at 8 and follows measured rates. With [`Options::downlink_target`], it
    /// is the number of peers that reach the target, with some to spare. Without one, it
    /// doubles each time that more peers have brought a tenth more, so it ends one step after
    /// the last that did. Peers that have offered
    /// nothing for 10 s, or nothing that is still missing, do not count towards it. When it
    /// falls, peers already accepted stay. It is 0 once the origin has contradicted a
    /// community root, and never more than 256, which protects memory.
    pub fn peer_limit(&self) -> usize {
        if self.task.origin_only() {
            return 0;
        }
        let supplies = || self.peers.values().map(|peer| &peer.supply);
        let idle = supplies()
            .filter(|supply| supply.silent() || (supply.usable() && !self.gaps.wants(supply)))
            .count();
        let rates = supplies().filter_map(Supply::rate);
        self.crowd.limit(self.options.downlink_target, rates, idle)
    }

    /// Replace the latest availability hint, in half-open 16 KiB group coordinates.
    /// Call after receiving a new authenticated announcement or tracker refresh.
    /// Stale hints are ignored; a peer isolated for a bad proof cannot rejoin this task.
    pub fn offer(
        &mut self,
        link: &'s Exchange<'s>,
        window: Availability,
    ) -> Result<(), SwarmError> {
        self.task.check_policy()?;
        if !link.can_fetch(self.task.snapshot().binding) {
            return Err(SwarmError::Offer);
        }
        let peer = link.remote();
        if let Some(source) = self.peers.get_mut(&peer) {
            if !std::ptr::eq(link, source.link) {
                return Err(SwarmError::Offer);
            }
            source.refresh(window)?;
        } else {
            if self.peers.len() >= self.peer_limit() || !self.task.admits_peer(peer) {
                return Err(SwarmError::Offer);
            }
            let mut source = Source::new(link);
            source.refresh(window)?;
            self.peers.insert(peer, source);
        }
        Ok(())
    }

    /// Consume this session's availability DATAGRAMs while polling `next`. The
    /// receiver may run in parallel with `Exchange::serve`. Use one reader per
    /// connection. No origin work waits for a peer or an advertisement to arrive.
    pub fn follow(&mut self, link: &'s Exchange<'s>) -> Result<(), SwarmError> {
        self.task.check_policy()?;
        let peer = link.remote();
        if !link.can_fetch(self.task.snapshot().binding)
            || self.peers.contains_key(&peer)
            || !self.task.admits_peer(peer)
            || self.peers.len() >= self.peer_limit()
        {
            return Err(SwarmError::Offer);
        }
        let mut source = Source::new(link);
        source.listen();
        self.peers.insert(peer, source);
        Ok(())
    }

    /// Cancel an abandoned session immediately. Uncommitted ranges return to the
    /// scheduler; prior integrity isolation survives disconnect and reconnection.
    pub fn disconnect(&mut self, peer: PeerId) {
        self.flights.retain(|flight| flight.peer != Some(peer));
        self.peers.remove(&peer);
    }

    /// The task has dropped what peers sent. Start over from what the origin delivered.
    fn drop_peers(&mut self) {
        self.flights.retain(|flight| flight.peer.is_none());
        self.peers.clear();
        self.gaps = Gaps::new(self.task, self.options);
        self.contribution.direct_bytes = 0;
        self.contribution.relay_bytes = 0;
    }

    /// Poll every active source concurrently. A shorter peer timeout does not
    /// require cancelling unrelated work. The origin adapter owns its I/O deadlines.
    /// `None` means all bytes are confirmed, not that final publication has occurred.
    /// `origin` may be called again before its earlier reads have completed.
    pub async fn next<F, Fut>(
        &mut self,
        origin: &mut F,
    ) -> Result<Option<Pending<'_, 's, 'guard>>, SwarmError>
    where
        F: FnMut(RangeRequest) -> Fut,
        Fut: Future<Output = io::Result<OriginBlock>> + Send + 's,
    {
        self.drive(|swarm, held, _| swarm.fill_origin(origin, held))
            .await
    }

    /// Transfer only from authorized peers. Cancel any outstanding origin read,
    /// including a hedge. A live `follow` may wait for a future announcement;
    /// impose a host deadline if desired. Without one, missing coverage returns
    /// `NoSource`, not completion. Call `next` to resume origin assistance.
    pub async fn next_peer(&mut self) -> Result<Option<Pending<'_, 's, 'guard>>, SwarmError> {
        self.flights.retain(|flight| flight.peer.is_some());
        self.origin = Supply::new();
        self.drive(|swarm, held, waiting_for_memory| {
            if held == 0
                && !waiting_for_memory
                && swarm.flights.is_empty()
                && !swarm.peers.values().any(Source::listening)
            {
                return Err(SwarmError::NoSource);
            }
            Ok(())
        })
        .await
    }

    async fn drive(
        &mut self,
        mut supplement: impl FnMut(&mut Self, usize, bool) -> Result<(), SwarmError>,
    ) -> Result<Option<Pending<'_, 's, 'guard>>, SwarmError> {
        self.paused = self.paused_until_now();
        self.handed_out = None;
        // Consume a queued advertisement before claiming any origin interval.
        // One window per peer bounds the work even under continuous updates.
        self.recheck()?;
        if self.gaps.is_empty() {
            return Ok(None);
        }
        poll_fn(|cx| {
            for source in self.peers.values_mut() {
                let _updated = source.poll_hint(cx);
            }
            Poll::Ready(())
        })
        .await;
        loop {
            self.recheck()?;
            // Queue ahead only after every idle source, the origin included, had its turn.
            let mut held = 0;
            let mut waiting_for_memory = false;
            while held == 0
                || loads(&self.flights)
                    .values()
                    .any(|load| load.requests >= held)
            {
                waiting_for_memory = waiting_for_memory || self.fill_peers(held)?;
                supplement(self, held, waiting_for_memory)?;
                held += 1;
            }
            let ready = poll_fn(|cx| {
                for (index, flight) in self.flights.iter_mut().enumerate() {
                    if let Poll::Ready((elapsed, response)) = flight.response.poll(cx) {
                        return Poll::Ready((index, elapsed, response));
                    }
                }
                Poll::Pending
            });
            let hints = poll_fn(|cx| {
                let mut updated = Poll::Pending;
                for source in self.peers.values_mut() {
                    if source.poll_hint(cx).is_ready() {
                        updated = Poll::Ready(());
                    }
                }
                updated
            });
            let (index, elapsed, response) = tokio::select! {
                biased;
                item = ready => item,
                () = hints => continue,
                () = sleep(POLICY_POLL) => continue,
            };
            let flight = self.flights.remove(index);
            self.handed_out = Some(Instant::now());
            return Ok(Some(Pending {
                owner: self,
                flight,
                elapsed,
                response,
            }));
        }
    }

    fn paused_until_now(&self) -> Duration {
        let current = self.handed_out.map_or(Duration::ZERO, |at| at.elapsed());
        self.paused.saturating_add(current)
    }

    /// `peer` is done with its request opened at `start`, so those after it are due now.
    fn next_turn(&mut self, peer: PeerId, start: Instant, paused: Duration) {
        for flight in &mut self.flights {
            if flight.peer == Some(peer) && flight.start >= start {
                flight.paused = flight.paused.max(paused);
            }
        }
    }

    fn recheck(&mut self) -> Result<(), XferError> {
        self.task
            .check_policy()
            .inspect_err(|_| self.flights.clear())
    }

    // Give one more request to each peer that holds `held`. Called with rising numbers, so
    // no source gets a further request before the others got as many. Return true when a
    // usable hint is waiting for process-wide capacity.
    fn fill_peers(&mut self, held: usize) -> Result<bool, SwarmError> {
        let edges_only = self.task.near_confirmed_limit();
        let max = self.options.groups_per_request;
        let remaining = self.remaining();
        let loads = loads(&self.flights);
        let mut sources: Vec<_> = self
            .peers
            .iter()
            .filter(|(_, source)| source.supply.usable())
            .map(|(peer, source)| (source, loads.get(&Some(*peer)).copied().unwrap_or_default()))
            .filter(|(_, load)| load.requests == held)
            .collect();
        sources.sort_by_key(|(source, _)| source.supply.rank(source.link.direct));
        for (source, load) in sources {
            let link = source.link;
            let supply = &source.supply;
            let path = link.round_trip();
            let Some(groups) = supply.next_groups(held, load.bytes, max, remaining, path) else {
                continue;
            };
            let span = if held == 0 {
                self.gaps
                    .for_peer(supply, &self.flights, groups, edges_only)
                    .or_else(|| {
                        self.gaps
                            .all_claimed(&self.flights, edges_only)
                            .then(|| supply.overtakes(self.stragglers()))?
                    })
            } else {
                self.gaps
                    .unclaimed(supply, &self.flights, groups, edges_only)
            };
            let Some(span) = span else {
                continue;
            };
            let lease = match claim(self.task, &span) {
                Ok(lease) => lease,
                Err(XferError::RangeLimit) if !self.flights.is_empty() => return Ok(false),
                Err(XferError::RangeOverlap) => continue,
                Err(error) => return Err(error.into()),
            };
            // Never keep the last gap (or start a hedge timer) for a
            // transfer that cannot run. The origin can claim it immediately.
            let share = DownloadShare::reserve(self.downloader, link.remote(), lease.request())?;
            let Some(share) = share else {
                return Ok(true);
            };
            let start = Instant::now();
            self.flights.push(Flight {
                peer: Some(link.remote()),
                request: *lease.request(),
                start,
                delivered: supply.delivered(),
                behind: held > 0,
                paused: self.paused,
                response: Woken::new(async move {
                    let reply = link.fetch_reserved(lease, share).await;
                    (start.elapsed(), Response::Peer(link, reply))
                }),
            });
        }
        Ok(false)
    }

    fn remaining(&self) -> Remaining {
        let peers = self.peers.values().map(|source| &source.supply);
        let rate = peers
            .filter(|supply| supply.usable())
            .chain(std::iter::once(&self.origin))
            .filter_map(Supply::rate)
            .fold(0, u64::saturating_add);
        Remaining {
            bytes: self.gaps.bytes(),
            rate,
        }
    }

    fn stragglers(&self) -> impl Iterator<Item = Straggler> {
        stragglers(&self.flights, self.options.hedge_after, |peer| {
            self.peers.get(&peer).map(|source| &source.supply)
        })
    }

    // One fault ends the peer's whole pipeline and counts once, however many of its
    // requests were open.
    fn reject(
        &mut self,
        link: &Exchange<'_>,
        flight: &Flight<'_>,
        error: &StreamError,
        elapsed: Duration,
    ) {
        if matches!(
            error,
            StreamError::Busy | StreamError::Xfer(XferError::StaleRange)
        ) {
            return;
        }
        let peer = link.remote();
        if matches!(error, StreamError::RemoteReset(AppErrorCode::Unsupported)) {
            // Nobody is at fault. `Exchange::can_fetch` keeps the peer out for this session.
            self.disconnect(peer);
            return;
        }
        if error.should_penalize_peer() {
            self.task.isolate_peer(peer);
            self.disconnect(peer);
            link.bad_proof();
        } else if let Some(source) = self.peers.get_mut(&peer) {
            // The refusal may have arrived long before the host asked for it.
            let paused = self.paused.saturating_sub(flight.paused);
            let answered = elapsed.saturating_sub(paused);
            if matches!(error, StreamError::RemoteReset(AppErrorCode::Unavailable))
                && source.supply.lacks_room(flight, &self.flights, answered)
            {
                let others = held_by(&self.flights, peer).count();
                source.supply.refused(others);
                return;
            }
            let sent = source.supply.sent_at_most(flight, &self.flights);
            source.supply.failed(error, sent, elapsed);
            self.flights.retain(|flight| flight.peer != Some(peer));
        }
        self.contribution.peer_failures = self.contribution.peer_failures.saturating_add(1);
    }

    // Give the origin one more request if it holds `held`.
    fn fill_origin<F, Fut>(&mut self, origin: &mut F, held: usize) -> Result<(), SwarmError>
    where
        F: FnMut(RangeRequest) -> Fut,
        Fut: Future<Output = io::Result<OriginBlock>> + Send + 's,
    {
        let open = self.flights.iter().filter(|flight| flight.peer.is_none());
        if held >= self.options.origin_requests || open.count() != held {
            return Ok(());
        }
        let edges_only = self.task.near_confirmed_limit();
        let gap = if held == 0 {
            self.gaps
                .for_origin(&self.flights, self.options, edges_only)
        } else {
            self.gaps
                .queued_for_origin(&self.flights, self.options, edges_only)
        };
        if let Some(span) = gap.or_else(|| {
            self.gaps
                .all_claimed(&self.flights, edges_only)
                .then(|| self.stragglers().max_by_key(|straggler| straggler.left))?
                .map(|straggler| straggler.span)
        }) {
            let lease = match claim(self.task, &span) {
                Ok(lease) => lease,
                Err(XferError::RangeLimit) if !self.flights.is_empty() => return Ok(()),
                Err(XferError::RangeOverlap) => return Ok(()),
                Err(error) => return Err(error.into()),
            };
            let request = *lease.request();
            let read = origin(request);
            let start = Instant::now();
            self.flights.push(Flight {
                peer: None,
                request,
                start,
                delivered: self.origin.delivered(),
                behind: held > 0,
                paused: self.paused,
                response: Woken::new(async move {
                    let response = Response::Origin(lease, read.await);
                    (start.elapsed(), response)
                }),
            });
        }
        Ok(())
    }
}

fn valid_origin_requests(count: usize) -> bool {
    (1..=MAX_ORIGIN_REQUESTS).contains(&count)
}

/// What one source has been asked for and not yet delivered.
#[derive(Debug, Default, Clone, Copy)]
struct Load {
    requests: usize,
    bytes: u64,
}

/// The load of each source with open requests. `None` is the origin.
fn loads(flights: &[Flight<'_>]) -> BTreeMap<Option<PeerId>, Load> {
    let mut loads = BTreeMap::<_, Load>::new();
    for flight in flights {
        let load = loads.entry(flight.peer).or_default();
        load.requests = load.requests.saturating_add(1);
        load.bytes = load.bytes.saturating_add(flight.bytes());
    }
    loads
}

fn held_by<'f, 's>(
    flights: &'f [Flight<'s>],
    peer: PeerId,
) -> impl Iterator<Item = &'f Flight<'s>> {
    flights
        .iter()
        .filter(move |flight| flight.peer == Some(peer))
}

fn claim(task: &mut DownloadTask<'_>, span: &Range<u64>) -> Result<RangeLease, XferError> {
    let count =
        u32::try_from(span.end.saturating_sub(span.start)).map_err(|_| XferError::RangeLimit)?;
    task.begin_range(span.start, count)
}

/// The exclusive writer barrier. Dropping this item discards the response without
/// updating progress or source credit. No other scheduling can race this commit.
#[must_use = "commit on the task's writer or drop the unverified result to cancel it"]
pub struct Pending<'a, 's, 'guard> {
    owner: &'a mut Swarm<'s, 'guard>,
    flight: Flight<'s>,
    elapsed: Duration,
    response: Response<'s>,
}

impl fmt::Debug for Pending<'_, '_, '_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pending")
            .field("request", &self.flight.request)
            .finish_non_exhaustive()
    }
}

impl Pending<'_, '_, '_> {
    pub fn commit(self, outboard: &impl Outboard) -> Result<Progress, SwarmError> {
        let owner = self.owner;
        owner.recheck()?;
        let request = self.flight.request;
        let range = request.byte_range()?;
        let bytes = range.end.saturating_sub(range.start);
        let (committed, credit) = match self.response {
            Response::Origin(lease, block) => {
                let OriginBlock { revision, data } = block?;
                let synced = match owner.task.commit_origin(&lease, revision, &data, outboard) {
                    Err(XferError::RootContradicted) => {
                        owner.drop_peers();
                        return Ok(Progress::RootContradicted);
                    }
                    synced => synced?,
                };
                owner.origin.measured(
                    bytes,
                    self.flight.delivered,
                    self.flight.start,
                    self.elapsed,
                );
                (synced, &mut owner.contribution.origin_bytes)
            }
            Response::Peer(link, reply) => {
                let synced = match reply.and_then(|response| response.commit(owner.task)) {
                    Ok(synced) => synced,
                    Err(StreamError::Xfer(error @ XferError::Io { .. })) => {
                        return Err(error.into());
                    }
                    Err(error) => {
                        owner.reject(link, &self.flight, &error, self.elapsed);
                        owner.recheck()?;
                        return Ok(Progress::Retry {
                            peer: link.remote(),
                            error,
                        });
                    }
                };
                owner
                    .peers
                    .get_mut(&link.remote())
                    .ok_or(SwarmError::Offer)?
                    .supply
                    .measured(
                        bytes,
                        self.flight.delivered,
                        self.flight.start,
                        self.elapsed,
                    );
                let supplies = owner.peers.values().map(|source| &source.supply);
                let usable = supplies.filter(|supply| supply.usable());
                owner.crowd.review(usable.filter_map(Supply::rate));
                owner.next_turn(link.remote(), self.flight.start, owner.paused);
                let counter = if link.direct {
                    &mut owner.contribution.direct_bytes
                } else {
                    &mut owner.contribution.relay_bytes
                };
                (synced, counter)
            }
        };
        *credit = credit.saturating_add(bytes);
        owner.gaps.confirm(&request);
        // A range is raced by two sources at most.
        let raced = |flight: &Flight<'_>| flight.request == request;
        if let Some(index) = owner.flights.iter().position(raced) {
            let lost = owner.flights.remove(index);
            if let Some(peer) = lost.peer {
                if let Some(source) = owner.peers.get_mut(&peer) {
                    source.supply.outrun(lost.start);
                }
                owner.next_turn(peer, lost.start, owner.paused_until_now());
            }
            owner.contribution.cancelled_hedges =
                owner.contribution.cancelled_hedges.saturating_add(1);
        }
        Ok(Progress::Committed(committed))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicUsize;

    use super::*;

    #[test]
    fn a_future_is_polled_only_after_it_was_woken() {
        let polls = Arc::new(AtomicUsize::new(0));
        let inner = Arc::new(Mutex::new(None::<Waker>));
        let (counted, stored) = (Arc::clone(&polls), Arc::clone(&inner));
        let mut future = Woken::new(poll_fn(move |cx| {
            let polled = counted.fetch_add(1, Ordering::Relaxed);
            if let Ok(mut waker) = stored.lock() {
                *waker = Some(cx.waker().clone());
            }
            if polled == 2 {
                Poll::Ready(polled)
            } else {
                Poll::<usize>::Pending
            }
        }));
        let wake = || {
            if let Some(waker) = inner.lock().ok().and_then(|mut waker| waker.take()) {
                waker.wake();
            }
        };
        // The task that polled last is the one to wake.
        let (first, second) = (signal(), signal());
        for task in [&first, &first, &second] {
            assert!(future.poll(&mut context(&task.1)).is_pending());
        }
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        wake();
        assert!(!first.0.woken.load(Ordering::Relaxed));
        assert!(second.0.woken.load(Ordering::Relaxed));
        assert!(future.poll(&mut context(&second.1)).is_pending());
        assert!(future.poll(&mut context(&second.1)).is_pending());
        assert_eq!(polls.load(Ordering::Relaxed), 2);
        wake();
        assert_eq!(future.poll(&mut context(&second.1)), Poll::Ready(2));
    }

    fn context(waker: &Waker) -> Context<'_> {
        Context::from_waker(waker)
    }

    /// A task that notes whether it was woken.
    fn signal() -> (Arc<Signal>, Waker) {
        let signal = Arc::new(Signal {
            woken: AtomicBool::new(false),
            task: Mutex::new(None),
        });
        let waker = Waker::from(Arc::clone(&signal));
        (signal, waker)
    }
}
