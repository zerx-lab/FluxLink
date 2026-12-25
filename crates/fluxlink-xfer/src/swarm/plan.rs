use std::cmp::Reverse;
use std::collections::VecDeque;
use std::num::NonZeroU64;
use std::task::{Context, Poll};

use fluxlink_path::native::NativeError;

use crate::availability::receive;
use crate::stream::StreamError;

use super::{
    Availability, BTreeMap, CHUNK_GROUP_SIZE_BYTES, DownloadTask, Duration, Exchange, Flight,
    Instant, Options, PeerId, Range, RangeRequest, SwarmError, Woken,
};

const HINT_LIFETIME: Duration = Duration::from_secs(10);
const ADAPTIVE_MIN_GROUPS: u64 = 16;
// 1 MiB. A slow peer proves its rate soon, and a fast one loses at most a round trip.
const FIRST_GROUPS: u64 = 64;

/// Requests that a measured peer holds even on the shortest path, so that it still has work
/// while the host commits a reply. A long path gets as many as it takes, see
/// [`Supply::next_groups`].
const MIN_PIPELINE: usize = 4;
/// Protects memory, and does not set the throughput: every peer is a session with buffers of
/// its own. Also as many as the ranges that a task can have open.
pub(super) const MAX_PEERS: usize = 256;
/// Where the search for the number of peers starts, before any of them has delivered.
const FIRST_PEERS: usize = 8;
// A peer that uploads one range at a time must finish its whole queue well inside
// the 30 s deadline of the last request. This also fits four 1.5 s requests.
const PIPELINE_SECONDS: u64 = 8;
// Commits before a peer that refused a queued request is asked for one more again.
const REGROW_AFTER: u32 = 16;
// A peer without memory for one more upload refuses as soon as it gets the request. Allow a
// 300 ms round trip, one retransmission (about three more), and local writes between.
const REFUSAL_GRACE: Duration = Duration::from_secs(2);
// Commits kept per peer to prove a higher rate: four full pipelines, however deep they are,
// and at least this many. The upper bound protects memory. A task cannot have more than 256
// requests open.
const MIN_RECENT: usize = 4 * MIN_PIPELINE;
const MAX_RECENT: usize = 4 * 256;

type NextHint<'s> = Woken<'s, Result<Option<Availability>, NativeError>>;

pub(super) struct Source<'s> {
    pub(super) link: &'s Exchange<'s>,
    pub(super) supply: Supply,
    listener: Option<NextHint<'s>>,
}

/// What one source last offered and how it has performed, apart from its session.
pub(super) struct Supply {
    groups: Vec<Range<u64>>,
    sequence: Option<u64>,
    updated: Instant,
    rate: Option<u64>,
    // Consecutive failed requests, cleared by a committed range.
    failures: u32,
    delivered: u64,
    // In the order in which the requests were opened.
    recent: VecDeque<Served>,
    // Requests this peer accepts at once as far as known, and commits since it last refused one.
    depth: usize,
    streak: u32,
}

/// One committed request, or one of zero bytes that was cancelled for a faster copy.
struct Served {
    start: Instant,
    done: Instant,
    bytes: u64,
}

/// What the task still needs, and the measured rate of all its sources together.
#[derive(Debug, Clone, Copy)]
pub(super) struct Remaining {
    pub(super) bytes: u64,
    pub(super) rate: u64,
}

impl Remaining {
    /// What a source of `rate` delivers of it until all sources together are done. Any more
    /// in its queue would hold up the end of the task.
    fn share(self, rate: u64) -> u64 {
        let bytes = u128::from(self.bytes) * u128::from(rate);
        u64::try_from(bytes.div_ceil(u128::from(self.rate.max(1)))).unwrap_or(u64::MAX)
    }
}

/// How many of the peers of a task to have at work.
#[derive(Debug)]
pub(super) struct Crowd {
    // Without a target: the limit now, and the most that the peers delivered without those that
    // came since it was last raised.
    limit: usize,
    rate: u64,
}

impl Crowd {
    pub(super) const fn new() -> Self {
        Self {
            limit: FIRST_PEERS,
            rate: 0,
        }
    }

    /// Double the limit if the peers that came since the last time brought at least a tenth
    /// more. That is known once they fill half of the places that were added. `rates` are those
    /// of all peers with something to offer.
    ///
    /// The first samples of a peer are low. As long as no others have come, a rising total only
    /// shows that, so it raises the mark instead of the limit.
    pub(super) fn review(&mut self, rates: impl Iterator<Item = u64>) {
        let (count, total) = sum(rates);
        // The path has changed, so what it once carried says nothing any more.
        if total < self.rate / 2 {
            self.rate = total;
        }
        let before = self.limit / 2;
        if count <= before {
            self.rate = self.rate.max(total);
        }
        let gained = total > self.rate.saturating_add(self.rate / 10);
        if gained && count >= before.saturating_add(before.div_ceil(2)) {
            self.limit = self.limit.saturating_mul(2).min(MAX_PEERS);
            self.rate = total;
        }
    }

    /// With a `target`, the peers needed to reach it if new ones deliver the average of the
    /// measured `rates`, and a quarter more, so that the loss of a few does not matter. At most
    /// twice the measured ones: the first samples are low, and too many peers would follow.
    /// The `idle` peers have nothing to offer, so they come on top.
    pub(super) fn limit(
        &self,
        target: Option<NonZeroU64>,
        rates: impl Iterator<Item = u64>,
        idle: usize,
    ) -> usize {
        let limit = target.map_or(self.limit, |target| {
            let (count, total) = sum(rates);
            if count == 0 {
                return FIRST_PEERS;
            }
            let wanted = u128::from(target.get()).saturating_mul(count as u128);
            let needed = wanted.div_ceil(u128::from(total.max(1)));
            usize::try_from(needed.saturating_add(needed.div_ceil(4)))
                .unwrap_or(usize::MAX)
                .min(count.saturating_mul(2).max(FIRST_PEERS))
        });
        limit.saturating_add(idle).min(MAX_PEERS)
    }
}

fn sum(rates: impl Iterator<Item = u64>) -> (usize, u64) {
    rates.fold((0, 0), |(count, total), rate| {
        (count.saturating_add(1), total.saturating_add(rate))
    })
}

/// A peer request that holds up the end of the task, with no second copy yet.
pub(super) struct Straggler {
    pub(super) span: Range<u64>,
    /// Expected time to completion. Once late, as long again as it already took.
    pub(super) left: Duration,
    late: bool,
}

/// Peer requests open for at least `after`. Requests of one peer may be served in
/// turn, so each waits for all those before it.
pub(super) fn stragglers<'f>(
    flights: &'f [Flight<'_>],
    after: Duration,
    supply: impl Fn(PeerId) -> Option<&'f Supply>,
) -> impl Iterator<Item = Straggler> {
    flights.iter().filter_map(move |flight| {
        let peer = flight.peer?;
        let copies = flights
            .iter()
            .filter(|other| other.request == flight.request);
        if flight.start.elapsed() < after || copies.count() > 1 {
            return None;
        }
        let supply = supply(peer)?;
        let mut queue = flights.iter().filter(|other| other.peer == flight.peer);
        let head = queue.next()?;
        let mut bytes = head.bytes();
        if head.request != flight.request {
            for other in queue {
                bytes = bytes.saturating_add(other.bytes());
                if other.request == flight.request {
                    break;
                }
            }
        }
        let bytes = bytes.saturating_add(supply.delivered.saturating_sub(head.delivered));
        let elapsed = head.start.elapsed();
        let left = supply
            .rate
            .and_then(|rate| duration(bytes, rate).checked_sub(elapsed));
        Some(Straggler {
            span: flight.span(),
            left: left.unwrap_or(elapsed),
            late: left.is_none(),
        })
    })
}

impl<'s> Source<'s> {
    pub(super) fn new(link: &'s Exchange<'s>) -> Self {
        Self {
            link,
            supply: Supply::new(),
            listener: None,
        }
    }

    pub(super) fn listen(&mut self) {
        let link = self.link;
        self.listener = Some(Woken::new(receive(&link.content, self.supply.sequence)));
    }

    pub(super) fn listening(&self) -> bool {
        self.listener.is_some()
    }

    pub(super) fn poll_hint(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(listener) = self.listener.as_mut() else {
            return Poll::Pending;
        };
        let window = std::task::ready!(listener.poll(cx));
        self.listener = None;
        let open = match window {
            Ok(Some(window)) => self.refresh(window).is_ok(),
            // Unreadable datagrams say nothing about the next one.
            Ok(None) => true,
            Err(_) => false,
        };
        if open {
            self.listen();
        } else {
            // The end of a session only disables this source.
            self.supply.groups.clear();
        }
        Poll::Ready(())
    }

    pub(super) fn refresh(&mut self, window: Availability) -> Result<(), SwarmError> {
        let bytes = self.link.binding().content_id.total_bytes;
        self.supply
            .refresh(window, bytes.div_ceil(CHUNK_GROUP_SIZE_BYTES))
    }
}

impl Supply {
    /// Bytes per second over recent commits, once there is a sample.
    pub(super) const fn rate(&self) -> Option<u64> {
        self.rate
    }

    pub(super) fn new() -> Self {
        Self {
            groups: Vec::new(),
            sequence: None,
            updated: Instant::now(),
            rate: None,
            failures: 0,
            delivered: 0,
            recent: VecDeque::new(),
            depth: usize::MAX,
            streak: 0,
        }
    }

    fn refresh(&mut self, window: Availability, size: u64) -> Result<(), SwarmError> {
        if self.sequence.is_some_and(|last| window.sequence <= last) {
            return Ok(());
        }
        let mut groups = window.ranges;
        let mut end = 0;
        if groups.len() > 4096 {
            return Err(SwarmError::Offer);
        }
        for span in &groups {
            if span.start < end || span.is_empty() || span.end > size {
                return Err(SwarmError::Offer);
            }
            end = span.end;
        }
        // The wire caps an entry at one request, so a long span arrives in touching
        // pieces. Join them, or no request could cross or cover a piece boundary.
        groups.dedup_by(|next, last| {
            let touching = next.start == last.end;
            if touching {
                last.end = next.end;
            }
            touching
        });
        self.groups = groups;
        self.sequence = Some(window.sequence);
        self.updated = Instant::now();
        Ok(())
    }

    pub(super) fn usable(&self) -> bool {
        !self.groups.is_empty() && self.updated.elapsed() < HINT_LIFETIME
    }

    /// Whether the last offer is so old that another peer should take this one's place. A new
    /// peer, or one that has just failed, gets as long to make an offer.
    pub(super) fn silent(&self) -> bool {
        self.updated.elapsed() >= HINT_LIFETIME
    }

    /// Lowest first. A source that keeps failing may advertise again at once, but
    /// must not reclaim the range it dropped ahead of a peer that can deliver it.
    /// Rates compare by power of two: a direct path wins unless clearly slower, and
    /// noise does not reorder equals. Unmeasured sources follow measured ones.
    pub(super) fn rank(&self, direct: bool) -> (u32, Reverse<Option<u32>>, bool) {
        let rate = self.rate.and_then(u64::checked_ilog2);
        (self.failures, Reverse(rate), !direct)
    }

    pub(super) const fn delivered(&self) -> u64 {
        self.delivered
    }

    /// The size of one more request for a peer that holds `held` of them with `queued`
    /// bytes, or `None` if it has enough to do. An idle peer always gets one. Without a
    /// rate, or after a failure, one request at a time must prove it first.
    ///
    /// It has enough with twice of what it sends in one `round_trip`. Exactly that much would
    /// keep it busy, but could never show that it is faster than its measured rate.
    pub(super) fn next_groups(
        &self,
        held: usize,
        queued: u64,
        max: u32,
        remaining: Remaining,
        round_trip: Duration,
    ) -> Option<u64> {
        let share = self.rate.map_or(u64::MAX, |rate| remaining.share(rate));
        let room = share.saturating_sub(queued);
        let groups = adaptive_groups(self.rate, max)
            .min(room.div_ceil(CHUNK_GROUP_SIZE_BYTES))
            .max(ADAPTIVE_MIN_GROUPS.min(u64::from(max)));
        let ahead = held < self.depth
            && self.failures == 0
            && room > 0
            && self.rate.is_some_and(|rate| {
                let next = groups * CHUNK_GROUP_SIZE_BYTES;
                (held < MIN_PIPELINE || queued < transferred(rate, round_trip.saturating_mul(2)))
                    && queued.saturating_add(next) <= rate.saturating_mul(PIPELINE_SECONDS)
            });
        (held == 0 || ahead).then_some(groups)
    }

    /// The range this idle source should race: the one expected to finish last among
    /// those it covers in full and can deliver first. An unmeasured source only races
    /// a request that is already late.
    pub(super) fn overtakes(
        &self,
        stragglers: impl Iterator<Item = Straggler>,
    ) -> Option<Range<u64>> {
        stragglers
            .filter(|straggler| {
                let span = &straggler.span;
                let bytes = span
                    .end
                    .saturating_sub(span.start)
                    .saturating_mul(CHUNK_GROUP_SIZE_BYTES);
                self.covers(span)
                    && self.rate.map_or(straggler.late, |rate| {
                        duration(bytes, rate) < straggler.left
                    })
            })
            .max_by_key(|straggler| straggler.left)
            .map(|straggler| straggler.span)
    }

    fn covers(&self, span: &Range<u64>) -> bool {
        self.groups
            .iter()
            .any(|have| have.start <= span.start && have.end >= span.end)
    }

    /// Whether a peer that declined `flight` may only be out of upload memory, with
    /// `flights` still open. It has to answer promptly once the request is due: when
    /// opened or, for a peer that uploads in turn, after the requests before it. The
    /// refusal may overtake the reply still being sent. A request on its own can tell
    /// nothing apart and is a failure, as is a request held for longer.
    pub(super) fn lacks_room(
        &self,
        flight: &Flight<'_>,
        flights: &[Flight<'_>],
        elapsed: Duration,
    ) -> bool {
        let first = flights.iter().find(|other| other.peer == flight.peer);
        if first.is_none() && !flight.behind {
            return false;
        }
        let sending = first
            .filter(|first| first.start <= flight.start)
            .zip(self.rate)
            .map_or(Duration::ZERO, |(first, rate)| {
                duration(first.bytes(), rate)
            });
        let waited = self
            .recent
            .iter()
            .filter(|served| served.start <= flight.start)
            .map(|served| served.done.saturating_duration_since(flight.start))
            .max()
            .unwrap_or_default();
        elapsed.saturating_sub(waited) <= REFUSAL_GRACE.saturating_add(sending)
    }

    /// The most a peer can have sent while the failed `flight` was open, with
    /// `flights` still open: any of them may have arrived in part.
    pub(super) fn sent_at_most(&self, flight: &Flight<'_>, flights: &[Flight<'_>]) -> u64 {
        flights
            .iter()
            .filter(|other| other.peer == flight.peer)
            .map(Flight::bytes)
            .fold(flight.bytes(), u64::saturating_add)
            .saturating_add(self.delivered.saturating_sub(flight.delivered))
    }

    /// The peer turned down a queued request and still holds `held` others.
    pub(super) fn refused(&mut self, held: usize) {
        self.depth = self.depth.min(held).max(1);
        self.streak = 0;
    }

    /// `bytes` is [`Self::sent_at_most`] for the failed request.
    pub(super) fn failed(&mut self, error: &StreamError, bytes: u64, elapsed: Duration) {
        // Do not retry a stale hint on every tick. A new advertisement is required.
        self.groups.clear();
        self.failures = self.failures.saturating_add(1);
        if matches!(error, StreamError::Timeout) {
            // The peer was slower than this bound. Without it, a peer that cannot
            // finish the first full-size request would be asked for it forever.
            let bound = throughput(bytes, elapsed);
            self.rate = Some(self.rate.map_or(bound, |rate| rate.min(bound)));
        }
    }

    /// A request may wait behind others of the same peer, so rate the peer by all it
    /// delivered while the request was open. `since` is [`Self::delivered`] at `start`.
    /// That may include bytes of other requests that arrived before `start`, so it can
    /// lower the rate, but raise it only as far as [`Self::proven`].
    pub(super) fn measured(&mut self, bytes: u64, since: u64, start: Instant, elapsed: Duration) {
        self.failures = 0;
        self.delivered = self.delivered.saturating_add(bytes);
        self.streak = self.streak.saturating_add(1);
        if self.streak >= REGROW_AFTER {
            self.depth = self.depth.saturating_add(self.depth.div_ceil(4));
            self.streak = 0;
        }
        let done = start.checked_add(elapsed).unwrap_or(start);
        self.remember(Served { start, done, bytes });
        let sample = throughput(self.delivered.saturating_sub(since), elapsed);
        // EWMA in verified payload bytes/s; request sizing targets about 1.5 s.
        self.rate = Some(self.rate.map_or(sample, |rate| {
            let sample = sample.min(rate.max(self.proven(done)));
            rate.saturating_mul(3).saturating_add(sample) / 4
        }));
    }

    /// Another source delivered the request opened at `start` first. The peer was busy
    /// with it until now, so its next request only becomes due now.
    pub(super) fn outrun(&mut self, start: Instant) {
        self.remember(Served {
            start,
            done: Instant::now(),
            bytes: 0,
        });
    }

    fn remember(&mut self, served: Served) {
        let done = served.done;
        let place = self
            .recent
            .partition_point(|earlier| earlier.start <= served.start);
        self.recent.insert(place, served);
        // A request is open for as long as a full pipeline takes.
        let open = |served: &Served| served.done.saturating_duration_since(served.start);
        let longest = self.recent.iter().map(open).max().unwrap_or_default();
        while let Some(first) = self.recent.front() {
            let age = done.saturating_duration_since(first.done);
            let old = self.recent.len() > MIN_RECENT && age > longest.saturating_mul(4);
            if !old && self.recent.len() <= MAX_RECENT {
                break;
            }
            self.recent.pop_front();
        }
    }

    /// The highest rate up to `now` that recent commits prove. Each window starts with
    /// a request and counts only requests opened since, whose bytes all arrived in it.
    fn proven(&self, now: Instant) -> u64 {
        let mut bytes = 0_u64;
        let rates = self.recent.iter().rev().map(|first| {
            bytes = bytes.saturating_add(first.bytes);
            throughput(bytes, now.saturating_duration_since(first.start))
        });
        rates.max().unwrap_or(0)
    }
}

/// Sparse unconfirmed spans in 16 KiB group coordinates. Never allocate a bitmap
/// proportional to the size in an untrusted grant, or enumerate individual groups.
#[derive(Debug)]
pub(super) struct Gaps {
    missing: BTreeMap<u64, u64>,
    home: Range<u64>,
    total: u64,
}

impl Gaps {
    pub(super) fn new(task: &DownloadTask<'_>, options: Options) -> Self {
        let total = task
            .snapshot()
            .binding
            .content_id
            .total_bytes
            .div_ceil(CHUNK_GROUP_SIZE_BYTES);
        let mut missing = BTreeMap::new();
        let mut cursor = 0;
        for span in task.confirmed_groups() {
            if span.start > cursor {
                missing.insert(cursor, span.start);
            }
            cursor = span.end;
        }
        if cursor < total {
            missing.insert(cursor, total);
        }
        let count = u64::from(options.participants);
        let boundary = |index: u64| {
            (total / count)
                .saturating_mul(index)
                .saturating_add(index.min(total % count))
        };
        let slot = u64::from(options.slot);
        Self {
            missing,
            home: boundary(slot)..boundary(slot.saturating_add(1)),
            total,
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        self.missing.is_empty()
    }

    /// Bytes without a confirmed copy, whether requested or not.
    pub(super) fn bytes(&self) -> u64 {
        let spans = self.missing.iter();
        spans
            .map(|(start, end)| end.saturating_sub(*start))
            .fold(0, u64::saturating_add)
            .saturating_mul(CHUNK_GROUP_SIZE_BYTES)
    }

    pub(super) fn confirm(&mut self, request: &RangeRequest) {
        let first = request.start_group;
        let last = first.saturating_add(u64::from(request.group_count));
        if let Some((&start, &end)) = self.missing.range(..=first).next_back() {
            self.missing.remove(&start);
            if first > start {
                self.missing.insert(start, first);
            }
            if last < end {
                self.missing.insert(last, end);
            }
        }
    }

    /// Whether `supply` offers anything that is still missing.
    pub(super) fn wants(&self, supply: &Supply) -> bool {
        supply.groups.iter().any(|span| {
            let last = self.missing.range(..span.end).next_back();
            last.is_some_and(|(_, &end)| end > span.start)
        })
    }

    /// Whether no source could start new work, whatever it offers.
    pub(super) fn all_claimed(&self, flights: &[Flight<'_>], edges_only: bool) -> bool {
        self.first(0..self.total, 1, flights, edges_only).is_none()
    }

    /// The next range of this offer that nobody else has claimed, up to `groups` long.
    pub(super) fn unclaimed(
        &self,
        supply: &Supply,
        flights: &[Flight<'_>],
        groups: u64,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        // Prefer bytes outside this participant's origin partition, then steal any
        // other useful work. A peer never reserves unadvertised or stale bytes.
        for window in [
            0..self.home.start,
            self.home.end..self.total,
            self.home.start..self.home.end,
        ] {
            if window.is_empty() {
                continue;
            }
            for span in &supply.groups {
                let wanted = span.start.max(window.start)..span.end.min(window.end);
                if let Some(gap) = self.first(wanted, groups, flights, edges_only) {
                    return Some(gap);
                }
            }
        }
        None
    }

    pub(super) fn for_peer(
        &self,
        supply: &Supply,
        flights: &[Flight<'_>],
        groups: u64,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        if let Some(gap) = self.unclaimed(supply, flights, groups, edges_only) {
            return Some(gap);
        }
        // A last advertisement can arrive just after the origin has claimed the
        // remaining bytes. Race its latest lease, but never a partial overlap or
        // a third copy. The first verified and synced reply cancels the loser.
        let origin = || flights.iter().filter(|flight| flight.peer.is_none());
        let claimed = origin().map(Flight::bytes).fold(0, u64::saturating_add);
        if claimed != self.bytes() {
            return None;
        }
        let raced = |request| {
            flights
                .iter()
                .any(|flight| flight.peer.is_some() && flight.request == request)
        };
        origin()
            .rfind(|flight| !raced(flight.request) && supply.covers(&flight.span()))
            .map(Flight::span)
    }

    pub(super) fn for_origin(
        &self,
        flights: &[Flight<'_>],
        options: Options,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        let max = u64::from(options.groups_per_request);
        self.first(self.home.start..self.home.end, max, flights, edges_only)
            .or_else(|| {
                if edges_only {
                    self.first(0..self.total, max, flights, true)
                } else {
                    // Take from another partition at its far end so both sides
                    // converge instead of stepping through it in lockstep.
                    self.last(0..self.total, max, flights)
                }
            })
    }

    /// A further range while the origin still holds others. It stays in the home partition:
    /// another participant may be about to deliver the rest.
    pub(super) fn queued_for_origin(
        &self,
        flights: &[Flight<'_>],
        options: Options,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        let max = u64::from(options.groups_per_request);
        self.first(self.home.clone(), max, flights, edges_only)
    }

    fn first(
        &self,
        wanted: Range<u64>,
        limit: u64,
        flights: &[Flight<'_>],
        edges_only: bool,
    ) -> Option<Range<u64>> {
        if wanted.is_empty() {
            return None;
        }
        if edges_only {
            return self.adjacent(wanted, limit, flights);
        }
        let lower = self
            .missing
            .range(..=wanted.start)
            .next_back()
            .map_or(wanted.start, |(&start, _)| start);
        for (&left, &right) in self.missing.range(lower..wanted.end) {
            let mut cursor = left.max(wanted.start);
            let end = right.min(wanted.end);
            while cursor < end {
                // Most requests were opened in ascending order, so one pass skips many.
                let before = cursor;
                for span in flights.iter().map(Flight::span) {
                    if span.contains(&cursor) {
                        cursor = span.end;
                    }
                }
                if cursor == before {
                    let stop = end.min(cursor.saturating_add(limit));
                    let next = flights.iter().map(|flight| flight.span().start);
                    let next = next.filter(|&start| start > cursor).min();
                    return Some(cursor..next.map_or(stop, |next| stop.min(next)));
                }
            }
        }
        None
    }

    // Near the confirmed-span limit, a request must extend confirmed progress
    // instead of starting a new disconnected island.
    fn adjacent(
        &self,
        wanted: Range<u64>,
        limit: u64,
        flights: &[Flight<'_>],
    ) -> Option<Range<u64>> {
        let lower = self
            .missing
            .range(..=wanted.start)
            .next_back()
            .map_or(wanted.start, |(&start, _)| start);
        for (&left, &right) in self.missing.range(lower..wanted.end) {
            if left > 0 && left >= wanted.start && left < wanted.end {
                let stop = right.min(wanted.end).min(left.saturating_add(limit));
                if let Some(range) = free_from_left(left, stop, flights) {
                    return Some(range);
                }
            }
            if right < self.total && right <= wanted.end && right > wanted.start {
                let start = left.max(wanted.start).max(right.saturating_sub(limit));
                if let Some(range) = free_to_right(start, right, flights) {
                    return Some(range);
                }
            }
        }
        None
    }

    // Highest unclaimed range inside `wanted`, bounded by `limit`.
    fn last(&self, wanted: Range<u64>, limit: u64, flights: &[Flight<'_>]) -> Option<Range<u64>> {
        if wanted.is_empty() {
            return None;
        }
        let mut cursor = wanted.end;
        while cursor > wanted.start {
            let (&left, &right) = self.missing.range(..cursor).next_back()?;
            if right <= wanted.start {
                return None;
            }
            let lo = left.max(wanted.start);
            let mut end = right.min(cursor);
            while end > lo {
                let mut start = lo.max(end.saturating_sub(limit));
                let mut next = end;
                for flight in flights {
                    let span = flight.span();
                    if span.end < end {
                        start = start.max(span.end);
                    } else if span.start < end {
                        next = next.min(span.start);
                    }
                }
                if next == end {
                    return Some(start..end);
                }
                end = next;
            }
            if left <= wanted.start {
                return None;
            }
            cursor = left;
        }
        None
    }
}

fn throughput(bytes: u64, elapsed: Duration) -> u64 {
    let millis = u64::try_from(elapsed.as_millis())
        .unwrap_or(u64::MAX)
        .max(1);
    bytes.saturating_mul(1000) / millis
}

/// Bytes that arrive at `rate` within `time`.
fn transferred(rate: u64, time: Duration) -> u64 {
    let bytes = u128::from(rate).saturating_mul(time.as_micros()) / 1_000_000;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

fn duration(bytes: u64, rate: u64) -> Duration {
    Duration::from_millis(bytes.saturating_mul(1000) / rate.max(1))
}

fn adaptive_groups(rate: Option<u64>, max: u32) -> u64 {
    let max = u64::from(max);
    let min = ADAPTIVE_MIN_GROUPS.min(max);
    match rate {
        None => FIRST_GROUPS.min(max),
        Some(rate) => {
            let target = rate.saturating_mul(3).div_ceil(2);
            target.div_ceil(CHUNK_GROUP_SIZE_BYTES).clamp(min, max)
        }
    }
}

fn free_from_left(start: u64, mut stop: u64, flights: &[Flight<'_>]) -> Option<Range<u64>> {
    for flight in flights {
        let span = flight.span();
        if span.start <= start && span.end > start {
            return None;
        }
        if span.start > start && span.start < stop {
            stop = span.start;
        }
    }
    (start < stop).then_some(start..stop)
}

fn free_to_right(mut start: u64, end: u64, flights: &[Flight<'_>]) -> Option<Range<u64>> {
    for flight in flights {
        let span = flight.span();
        if span.start < end && span.end >= end {
            return None;
        }
        if span.end > start && span.end < end {
            start = span.end;
        }
    }
    (start < end).then_some(start..end)
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::control::ContentId;
    use fluxlink_proto::ticket::PeerId;

    use super::*;

    fn make_gaps(missing: &[(u64, u64)], home: Range<u64>, total: u64) -> Gaps {
        Gaps {
            missing: missing.iter().copied().collect(),
            home,
            total,
        }
    }

    fn same<T: PartialEq + std::fmt::Debug>(
        got: &T,
        want: &T,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if got == want {
            Ok(())
        } else {
            Err(format!("{got:?} != {want:?}").into())
        }
    }

    fn flight(peer: Option<u8>, start_group: u64, group_count: u32) -> Flight<'static> {
        Flight {
            peer: peer.map(|id| PeerId([id; 32])),
            request: RangeRequest {
                content_id: ContentId {
                    blake3_root_hash: [0; 32],
                    total_bytes: 1024 * CHUNK_GROUP_SIZE_BYTES,
                },
                start_group,
                group_count,
                omit_proof: false,
            },
            start: Instant::now(),
            delivered: 0,
            behind: false,
            paused: Duration::ZERO,
            response: Woken::new(std::future::pending()),
        }
    }

    fn supply(ranges: Vec<Range<u64>>, size: u64) -> Result<Supply, SwarmError> {
        let mut supply = Supply::new();
        supply.refresh(
            Availability {
                sequence: 0,
                ranges,
            },
            size,
        )?;
        Ok(supply)
    }

    /// So much that no source has enough to do.
    const PLENTY: Remaining = Remaining {
        bytes: u64::MAX,
        rate: 1,
    };

    fn admits(peer: &Supply, held: usize, queued: u64) -> bool {
        let next = peer.next_groups(held, queued, 256, PLENTY, Duration::ZERO);
        next.is_some()
    }

    #[test]
    fn a_target_gets_all_the_peers_it_needs_and_few_more() -> Result<(), Box<dyn std::error::Error>>
    {
        const RATE: u64 = 1_000_000;
        let crowd = Crowd::new();
        for needed in [1, 3, 40, 150] {
            let target = NonZeroU64::new(RATE * needed);
            let limit = |peers| crowd.limit(target, std::iter::repeat_n(RATE, peers), 0);
            // The host connects as many peers as it may, and all of them deliver.
            let mut peers = limit(0);
            while limit(peers) > peers {
                peers = limit(peers);
            }
            let needed = usize::try_from(needed)?;
            same(&(limit(peers) >= needed), &true)?;
            same(&(limit(peers) <= needed + needed.div_ceil(4)), &true)?;
        }
        Ok(())
    }

    #[test]
    fn a_target_does_not_count_idle_peers() -> Result<(), Box<dyn std::error::Error>> {
        let crowd = Crowd::new();
        let limit = |target, rates: &[u64], idle| {
            crowd.limit(NonZeroU64::new(target), rates.iter().copied(), idle)
        };
        same(&limit(200, &[], 0), &FIRST_PEERS)?;
        same(&limit(200, &[], 8), &(FIRST_PEERS + 8))?;
        same(&(limit(200, &[100], 7) >= 2 + 7), &true)?;
        // One low sample does not ask for a hundred peers at once.
        same(&limit(1000, &[10], 0), &FIRST_PEERS)?;
        // Extreme rates neither divide by zero nor overflow. Two peers, and one to spare.
        same(&limit(1, &[0, 0], 0), &3)?;
        same(&limit(u64::MAX, &[0], usize::MAX), &MAX_PEERS)?;
        same(&limit(u64::MAX, &[u64::MAX, u64::MAX], 0), &3)
    }

    #[test]
    fn without_a_target_peers_are_added_while_they_bring_more()
    -> Result<(), Box<dyn std::error::Error>> {
        const RATE: u64 = 1_000_000;
        // The downlink carries as much as `downlink` of these peers can send.
        let settle = |crowd: &mut Crowd, downlink: u64| {
            for _ in 0..20 {
                let peers = crowd.limit(None, std::iter::empty(), 0);
                let each = RATE.min(RATE * downlink / peers as u64);
                crowd.review(std::iter::repeat_n(each, peers));
            }
            crowd.limit(None, std::iter::empty(), 0)
        };
        let mut crowd = Crowd::new();
        // 64 peers still bring a quarter more than 32. Only the step after that brings nothing,
        // and it is the last one.
        same(&settle(&mut crowd, 40), &128)?;
        same(&settle(&mut crowd, 40), &128)?;
        // A better path is found out, and there is a limit to memory.
        same(&settle(&mut crowd, 1000), &MAX_PEERS)?;

        // Peers that have not delivered yet prove nothing.
        let mut crowd = Crowd::new();
        crowd.review(std::iter::repeat_n(RATE, 3));
        same(&crowd.limit(None, std::iter::empty(), 0), &FIRST_PEERS)?;
        // After a change to a much slower path, the search goes on from there.
        crowd.review(std::iter::repeat_n(RATE, 8));
        crowd.review(std::iter::repeat_n(RATE / 10, 8));
        same(&crowd.limit(None, std::iter::empty(), 0), &16)?;
        crowd.review(std::iter::repeat_n(RATE / 10, 16));
        same(&crowd.limit(None, std::iter::empty(), 0), &32)
    }

    #[test]
    fn a_step_is_measured_before_the_next_one() -> Result<(), Box<dyn std::error::Error>> {
        const RATE: u64 = 1_000_000;
        let mut crowd = Crowd::new();
        let mut review = |rate, peers| {
            crowd.review(std::iter::repeat_n(rate, peers));
            crowd.limit(None, std::iter::empty(), 0)
        };
        same(&review(RATE / 2, 8), &16)?;
        // The same peers reach their full rate, and one more says little about the others.
        same(&review(RATE, 8), &16)?;
        same(&review(RATE, 9), &16)?;
        // All places are taken, but the path was full before.
        same(&review(RATE / 2, 16), &16)?;
        // Half of the new places bring half as much again.
        same(&review(RATE, 12), &32)
    }

    #[test]
    fn a_long_fat_path_stays_full() -> Result<(), Box<dyn std::error::Error>> {
        let fill = |rate, max| {
            let peer = rated(rate);
            let (mut held, mut queued) = (0, 0);
            let path = Duration::from_millis(200);
            while let Some(groups) = peer.next_groups(held, queued, max, PLENTY, path) {
                held += 1;
                queued += groups * CHUNK_GROUP_SIZE_BYTES;
            }
            queued
        };
        // 1 Gbit/s at a round trip of 200 ms, in large requests and in small ones.
        for max in [256, 64, 16] {
            let queued = fill(125_000_000, max);
            same(&(25_000_000..60_000_000).contains(&queued), &true)?;
        }
        // The deadline of the last request comes before a full path.
        same(&(fill(100_000, 256) <= 100_000 * PIPELINE_SECONDS), &true)
    }

    #[test]
    fn only_missing_groups_make_an_offer_useful() -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(4, 8), (12, 16)], 0..16, 16);
        for (offer, useful) in [(0..4, false), (0..5, true), (8..12, false), (7..13, true)] {
            let peer = supply(std::iter::once(offer).collect(), 16)?;
            same(&gaps.wants(&peer), &useful)?;
        }
        same(&gaps.wants(&Supply::new()), &false)?;
        // A new peer has some time to make its first offer.
        let mut peer = Supply::new();
        same(&peer.silent(), &false)?;
        let earlier = Instant::now().checked_sub(HINT_LIFETIME);
        peer.updated = earlier.ok_or("no earlier instant")?;
        same(&peer.silent(), &true)
    }

    // One datagram splits a long confirmed span into request-sized entries, so an
    // origin lease that straddles two entries is still fully covered.
    #[test]
    fn split_window_entries_still_race_the_last_origin_lease()
    -> Result<(), Box<dyn std::error::Error>> {
        let peer = supply(vec![0..256, 256..300], 300)?;
        let gaps = make_gaps(&[(150, 300)], 150..300, 300);
        let origin = [flight(None, 150, 150)];
        same(&gaps.for_peer(&peer, &origin, 256, false), &Some(150..300))?;
        let hole = supply(vec![0..256, 257..300], 300)?;
        same(&gaps.for_peer(&hole, &origin, 256, false), &None)
    }

    #[test]
    fn idle_peers_race_the_latest_of_several_origin_requests()
    -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(0, 8)], 0..8, 8);
        let peer = supply(std::iter::once(0..8).collect(), 8)?;
        let race = |flights: &[Flight<'_>]| gaps.for_peer(&peer, flights, 8, false);
        let mut flights = vec![flight(None, 0, 4), flight(None, 4, 4)];
        same(&race(&flights), &Some(4..8))?;
        // The next idle peer takes the one before, and a third finds two copies of each.
        flights.push(flight(Some(1), 4, 4));
        same(&race(&flights), &Some(0..4))?;
        flights.push(flight(Some(2), 0, 4));
        same(&race(&flights), &None)?;
        // As long as a peer alone owes a range, the task does not wait for the origin.
        same(&race(&[flight(None, 0, 4), flight(Some(1), 4, 4)]), &None)
    }

    #[test]
    fn queued_origin_requests_leave_other_partitions_alone()
    -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(0, 16)], 0..8, 16);
        let options = Options {
            participants: 2,
            groups_per_request: 4,
            ..Options::default()
        };
        let queued = |flights: &[Flight<'_>]| gaps.queued_for_origin(flights, options, false);
        let mut flights = vec![flight(None, 0, 4)];
        same(&queued(&flights), &Some(4..8))?;
        flights.push(flight(None, 4, 4));
        same(&queued(&flights), &None)?;
        // Once idle, it helps out from the far end.
        same(&gaps.for_origin(&flights, options, false), &Some(12..16))
    }

    #[test]
    fn near_the_end_each_source_takes_only_its_share() -> Result<(), Box<dyn std::error::Error>> {
        let full = 256 * CHUNK_GROUP_SIZE_BYTES;
        let peer = rated(full);
        let next = |held, queued, bytes, rate| {
            let remaining = Remaining { bytes, rate };
            peer.next_groups(held, queued, 256, remaining, Duration::ZERO)
        };
        // It delivers one of the four full requests that are missing.
        same(&next(0, 0, 4 * full, 4 * full), &Some(256))?;
        same(&next(1, full, 4 * full, 4 * full), &None)?;
        // Then half a request, a part of which it already holds.
        same(&next(0, 0, 2 * full, 4 * full), &Some(128))?;
        same(&next(1, full / 4, 2 * full, 4 * full), &Some(64))?;
        // The only source queues everything that is left, whatever its rate divides to.
        same(&next(2, 2 * full, 3 * full, full), &Some(256))?;
        let odd = rated(999_983);
        let small = ADAPTIVE_MIN_GROUPS * CHUNK_GROUP_SIZE_BYTES;
        let alone = Remaining {
            bytes: 3 * small,
            rate: 999_983,
        };
        same(
            &odd.next_groups(2, 2 * small, 256, alone, Duration::ZERO),
            &Some(16),
        )?;
        // An idle source is worth a try even if its share is less than a request.
        same(&next(0, 0, 1, u64::MAX), &Some(ADAPTIVE_MIN_GROUPS))
    }

    #[test]
    fn timed_out_request_is_retried_at_a_size_the_peer_can_finish()
    -> Result<(), Box<dyn std::error::Error>> {
        let full = FIRST_GROUPS * CHUNK_GROUP_SIZE_BYTES;
        let gaps = make_gaps(&[(0, 256)], 0..0, 256);
        let mut peer = supply(std::iter::once(0..256).collect(), 256)?;
        let next = |peer: &Supply| {
            let groups = peer.next_groups(0, 0, 256, PLENTY, Duration::ZERO)?;
            gaps.for_peer(peer, &[], groups, false)
        };
        same(&next(&peer), &Some(0..64))?;
        peer.failed(&StreamError::Timeout, full, Duration::from_secs(30));
        peer.refresh(
            Availability {
                sequence: 1,
                ranges: std::iter::once(0..256).collect(),
            },
            256,
        )?;
        same(&next(&peer), &Some(0..16))?;
        // Failures that say nothing about throughput keep the measured size.
        let mut busy = supply(Vec::new(), 256)?;
        busy.failed(&StreamError::Busy, full, Duration::from_secs(30));
        same(&busy.rate, &None)
    }

    #[test]
    fn failing_source_yields_its_range_until_it_delivers() -> Result<(), Box<dyn std::error::Error>>
    {
        let healthy = Supply::new();
        let mut flaky = Supply::new();
        let mut worse = Supply::new();
        same(&(flaky.rank(true) < healthy.rank(false)), &true)?;
        flaky.failed(&StreamError::Timeout, 1, Duration::ZERO);
        worse.failed(&StreamError::Timeout, 1, Duration::ZERO);
        worse.failed(&StreamError::Timeout, 1, Duration::ZERO);
        same(&(healthy.rank(false) < flaky.rank(true)), &true)?;
        same(&(flaky.rank(false) < worse.rank(true)), &true)?;
        worse.measured(1, 0, Instant::now(), Duration::from_millis(1));
        same(&(worse.rank(true) < flaky.rank(true)), &true)
    }

    fn rated(bytes_per_second: u64) -> Supply {
        let mut supply = Supply::new();
        supply.measured(bytes_per_second, 0, Instant::now(), Duration::from_secs(1));
        supply
    }

    #[test]
    fn rank_prefers_the_clearly_faster_source_then_a_direct_path()
    -> Result<(), Box<dyn std::error::Error>> {
        let (slow, fast) = (rated(100_000), rated(10_000_000));
        same(&(fast.rank(false) < slow.rank(true)), &true)?;
        // Less than a power of two apart, the relay does not displace a direct path.
        same(
            &(rated(5_000_000).rank(true) < rated(8_000_000).rank(false)),
            &true,
        )?;
        same(&(slow.rank(true) < Supply::new().rank(true)), &true)?;
        let mut flaky = rated(10_000_000);
        flaky.failed(&StreamError::Timeout, u64::MAX, Duration::ZERO);
        same(&(slow.rank(false) < flaky.rank(true)), &true)
    }

    #[test]
    fn waiting_in_a_serial_queue_does_not_lower_the_rate() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut supply = Supply::new();
        let start = Instant::now();
        // Four requests opened together and answered one after another, one per second.
        for turn in 1..=4 {
            supply.measured(1_000_000, 0, start, Duration::from_secs(turn));
        }
        same(&supply.rate, &Some(1_000_000))
    }

    /// Payload rate of the simulated uploader, 25 groups per second.
    const UPLINK: u64 = 25 * CHUNK_GROUP_SIZE_BYTES;

    /// Keep `depth` requests open at a peer that always sends at [`UPLINK`], either in
    /// turn or all at once. Return the estimated rate after each commit.
    fn upload(
        supply: &mut Supply,
        in_turn: bool,
        depth: usize,
        commits: usize,
        mut groups: impl FnMut(usize, u64) -> u64,
    ) -> Result<Vec<u64>, Box<dyn std::error::Error>> {
        const TICK: Duration = Duration::from_millis(10);
        struct Open {
            start: Instant,
            since: u64,
            bytes: u64,
            left: u64,
        }
        let mut now = Instant::now();
        let mut opened = 0;
        let mut rates = Vec::new();
        let mut queue: Vec<Open> = Vec::new();
        while rates.len() < commits {
            while queue.len() < depth {
                let size = groups(opened, adaptive_groups(supply.rate, 256));
                let bytes = size * CHUNK_GROUP_SIZE_BYTES;
                queue.push(Open {
                    start: now,
                    since: supply.delivered(),
                    bytes,
                    left: bytes,
                });
                opened += 1;
            }
            now = now.checked_add(TICK).ok_or("no later instant")?;
            let mut budget = UPLINK / 100;
            let mut sharing = if in_turn { 1 } else { queue.len() as u64 };
            for open in &mut queue {
                let sent = open.left.min(budget / sharing.max(1));
                open.left -= sent;
                budget -= sent;
                sharing = sharing.saturating_sub(1).max(1);
            }
            // As the coordinator does, refill after every single commit.
            if let Some(index) = queue.iter().position(|open| open.left == 0) {
                let open = queue.remove(index);
                let elapsed = now.saturating_duration_since(open.start);
                supply.measured(open.bytes, open.since, open.start, elapsed);
                rates.extend(supply.rate);
            }
        }
        Ok(rates)
    }

    #[test]
    fn a_small_request_does_not_claim_bytes_that_arrived_before_it()
    -> Result<(), Box<dyn std::error::Error>> {
        // Four requests of 34 groups arrive side by side. The first is replaced by one
        // of a single group, which is answered 182 ms later, after the other three.
        let batch = 34 * CHUNK_GROUP_SIZE_BYTES;
        let start = Instant::now();
        let refill = Duration::from_millis(6_006);
        let small = start.checked_add(refill).ok_or("no later instant")?;
        let mut supply = Supply::new();
        supply.rate = Some(371_000);
        supply.delivered = 4 * batch;
        same(&adaptive_groups(supply.rate, 256), &34)?;
        for turn in 1..=4 {
            supply.measured(batch, turn * batch, start, refill);
        }
        same(&adaptive_groups(supply.rate, 256), &34)?;
        let elapsed = Duration::from_millis(182);
        supply.measured(CHUNK_GROUP_SIZE_BYTES, 5 * batch, small, elapsed);
        same(&adaptive_groups(supply.rate, 256), &34)?;

        let mut supply = Supply::new();
        supply.rate = Some(371_000);
        // Every ninth request is one group, opened while the other replies complete.
        let mut largest = 0;
        let rates = upload(&mut supply, false, 4, 64, |index, size| {
            largest = largest.max(size);
            if index % 9 == 4 { 1 } else { size }
        })?;
        let peak = rates.iter().copied().max();
        same(&(peak <= Some(UPLINK)), &true)
            .map_err(|_| format!("{peak:?} B/s, {largest} groups"))?;
        same(&(largest <= 38), &true)
    }

    #[test]
    fn a_low_first_sample_recovers_within_a_few_commits() -> Result<(), Box<dyn std::error::Error>>
    {
        for (in_turn, depth) in [(true, 4), (false, 4), (true, 32)] {
            let mut supply = Supply::new();
            supply.rate = Some(UPLINK / 10);
            let rates = upload(&mut supply, in_turn, depth, 64, |_, size| size)?;
            let early = rates.get(..12).and_then(|early| early.iter().max());
            let settled = rates.get(12..).and_then(|settled| settled.iter().min());
            let peak = rates.iter().max();
            let enough = Some(&(UPLINK / 4 * 3));
            if early < enough || settled < enough || peak > Some(&UPLINK) {
                return Err(
                    format!("in turn {in_turn}, {depth}: {early:?} {settled:?} {peak:?}").into(),
                );
            }
        }
        Ok(())
    }

    #[test]
    fn only_a_prompt_refusal_means_no_upload_memory() -> Result<(), Box<dyn std::error::Error>> {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let at = |seconds: u32| {
            start
                .checked_add(second * seconds)
                .ok_or("no later instant")
        };
        // One MiB per second, and each request takes one second to send.
        let queued = |opened: Instant, first| Flight {
            start: opened,
            behind: true,
            ..flight(Some(1), first, 64)
        };
        let mebibyte = 1_048_576;
        let mut peer = Supply::new();
        peer.rate = Some(mebibyte);
        let one = queued(start, 64);
        let prompt = Duration::from_millis(100);
        same(&peer.lacks_room(&one, &[], prompt), &true)?;
        // Kept waiting although nothing was sent before it.
        same(&peer.lacks_room(&one, &[], 8 * second), &false)?;
        same(
            &peer.lacks_room(&one, &[queued(start, 0)], 8 * second),
            &false,
        )?;
        // A request on its own says nothing about memory, however fast the answer is.
        let alone = flight(Some(1), 64, 64);
        same(&peer.lacks_room(&alone, &[], prompt), &false)?;
        same(
            &peer.lacks_room(&alone, &[flight(Some(2), 0, 64)], prompt),
            &false,
        )?;

        // The peer answers in turn. It sent four requests in 8 s and then refuses.
        for turn in 1..=4 {
            peer.measured(mebibyte, 0, start, 2 * turn * second);
        }
        let last = queued(start, 256);
        same(&peer.lacks_room(&last, &[], 8 * second + prompt), &true)?;
        // The refusal may overtake a reply that the peer has just begun to send.
        let sending = [queued(start, 192)];
        same(&peer.lacks_room(&last, &sending, 11 * second), &true)?;
        same(&peer.lacks_room(&last, &sending, 16 * second), &false)?;

        // Answering later requests does not excuse holding an earlier one.
        let mut held = Supply::new();
        held.rate = Some(mebibyte);
        held.measured(mebibyte, 0, at(1)?, 7 * second);
        same(&held.lacks_room(&one, &[], 8 * second), &false)
    }

    #[test]
    fn a_timeout_bound_counts_every_request_that_may_have_arrived()
    -> Result<(), Box<dyn std::error::Error>> {
        let group = CHUNK_GROUP_SIZE_BYTES;
        let mut peer = Supply::new();
        peer.delivered = 10 * group;
        let failed = Flight {
            delivered: 7 * group,
            ..flight(Some(1), 0, 4)
        };
        let open = [
            flight(Some(1), 4, 16),
            flight(Some(2), 20, 64),
            flight(Some(1), 84, 32),
        ];
        // Three groups were committed meanwhile, and 48 more may be partly here.
        same(&peer.sent_at_most(&failed, &open), &((3 + 4 + 48) * group))
    }

    #[test]
    fn a_refusal_restarts_the_count_towards_a_deeper_pipeline()
    -> Result<(), Box<dyn std::error::Error>> {
        let commit = |peer: &mut Supply| {
            let since = peer.delivered();
            peer.measured(1_000_000, since, Instant::now(), Duration::from_millis(100));
            admits(peer, 1, 0)
        };
        let mut peer = rated(10_000_000);
        for _ in 2..REGROW_AFTER {
            commit(&mut peer);
        }
        peer.refused(1);
        for turn in 1..=REGROW_AFTER {
            same(&commit(&mut peer), &(turn == REGROW_AFTER))?;
        }
        Ok(())
    }

    #[test]
    fn pipeline_depth_follows_evidence_and_the_request_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        let full = 256 * CHUNK_GROUP_SIZE_BYTES;
        same(&admits(&Supply::new(), 0, 0), &true)?;
        same(&admits(&Supply::new(), 1, full), &false)?;
        let mut fast = rated(10_000_000);
        same(&admits(&fast, 3, 3 * full), &true)?;
        same(&admits(&fast, 4, 4 * full), &false)?;
        // The smallest request already takes this peer 26 s. A second would time out.
        let smallest = ADAPTIVE_MIN_GROUPS * CHUNK_GROUP_SIZE_BYTES;
        same(&admits(&rated(10_000), 1, smallest), &false)?;
        same(&admits(&rated(80_000), 1, smallest), &true)?;
        same(&admits(&rated(80_000), 2, 2 * smallest), &false)?;

        fast.refused(2);
        same(&admits(&fast, 1, full), &true)?;
        same(&admits(&fast, 2, 2 * full), &false)?;
        for _ in 0..REGROW_AFTER {
            fast.measured(
                full,
                fast.delivered,
                Instant::now(),
                Duration::from_millis(100),
            );
        }
        same(&admits(&fast, 2, 2 * full), &true)?;
        fast.failed(&StreamError::Timeout, u64::MAX, Duration::ZERO);
        same(&admits(&fast, 1, 0), &false)
    }

    #[test]
    fn hedge_picks_the_last_range_a_faster_source_can_win() -> Result<(), Box<dyn std::error::Error>>
    {
        let mebibyte = 1_048_576;
        let opened = |peer, first, seconds| {
            let start = Instant::now().checked_sub(Duration::from_secs(seconds));
            start.ok_or("no earlier instant").map(|start| Flight {
                start,
                ..flight(Some(peer), first, 64)
            })
        };
        let slow = rated(mebibyte / 4);
        let after = Duration::from_secs(1);
        let whole = |rate| -> Result<Supply, SwarmError> {
            let mut supply = supply(std::iter::once(0..128).collect(), 128)?;
            supply.rate = rate;
            Ok(supply)
        };
        // One peer sends 1 MiB in 4 s and holds two requests, so 2 s and 6 s remain.
        let queue = [opened(1, 0, 2)?, opened(1, 64, 2)?];
        let race = |rate| -> Result<_, SwarmError> {
            Ok(whole(rate)?.overtakes(stragglers(&queue, after, |_| Some(&slow))))
        };
        same(&race(Some(mebibyte))?, &Some(64..128))?;
        // Taking 8 s, or an unknown time, does not beat a request that is on schedule.
        same(&race(Some(mebibyte / 8))?, &None)?;
        same(&race(None)?, &None)?;
        // Past its schedule, even an unmeasured source may try.
        let overdue = [opened(1, 0, 5)?];
        let late = stragglers(&overdue, after, |_| Some(&slow));
        same(&whole(None)?.overtakes(late), &Some(0..64))?;
        // Neither a third copy nor a race against a request that just started.
        let doubled = [opened(1, 0, 5)?, opened(2, 0, 5)?];
        same(&stragglers(&doubled, after, |_| Some(&slow)).count(), &0)?;
        let recent = [flight(Some(1), 0, 64)];
        same(&stragglers(&recent, after, |_| Some(&slow)).count(), &0)
    }

    #[test]
    fn far_end_selection_does_not_skip_free_work_above_a_flight()
    -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(0, 1000)], 0..0, 1000);
        let options = Options {
            participants: 2,
            ..Options::default()
        };
        let mut flights = vec![flight(Some(1), 700, 50)];
        same(&gaps.for_origin(&flights, options, false), &Some(750..1000))?;
        flights.push(flight(Some(2), 750, 250));
        same(&gaps.for_origin(&flights, options, false), &Some(444..700))?;
        flights.push(flight(Some(3), 0, 256));
        flights.push(flight(Some(4), 256, 200));
        same(&gaps.for_origin(&flights, options, false), &Some(456..700))
    }

    #[test]
    fn origin_takes_another_partition_from_its_far_end() -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(8, 16)], 0..8, 16);
        let flights: [Flight<'_>; 0] = [];
        let options = Options {
            slot: 0,
            participants: 2,
            groups_per_request: 4,
            ..Options::default()
        };
        same(&gaps.for_origin(&flights, options, false), &Some(12..16))
    }

    #[test]
    fn adaptive_request_size_keeps_documented_bounds() -> Result<(), Box<dyn std::error::Error>> {
        same(&adaptive_groups(None, 256), &64)?;
        same(&adaptive_groups(None, 4), &4)?;
        same(&adaptive_groups(Some(0), 256), &16)?;
        same(&adaptive_groups(Some(200_000), 256), &19)?;
        same(&adaptive_groups(Some(2_097_152), 256), &192)?;
        same(&adaptive_groups(Some(1_000_000_000), 256), &256)?;
        same(&adaptive_groups(Some(0), 4), &4)
    }

    #[test]
    fn near_cap_selection_only_extends_confirmed_edges() -> Result<(), Box<dyn std::error::Error>> {
        let gaps = make_gaps(&[(2, 10)], 0..12, 12);
        let flights: [Flight<'_>; 0] = [];
        same(&gaps.first(4..8, 4, &flights, true), &None)?;
        same(&gaps.first(4..8, 4, &flights, false), &Some(4..8))?;
        same(&gaps.first(4..10, 4, &flights, true), &Some(6..10))?;
        same(&gaps.first(2..6, 4, &flights, true), &Some(2..6))?;
        let lead = make_gaps(&[(0, 8)], 0..16, 16);
        same(&lead.first(0..16, 4, &flights, true), &Some(4..8))?;
        same(&lead.first(0..16, 4, &flights, false), &Some(0..4))
    }
}
