use std::pin::Pin;
use std::task::{Context, Poll};

use crate::availability::{AvailabilityError, receive};

use super::{
    Availability, BTreeMap, CHUNK_GROUP_SIZE_BYTES, DownloadTask, Duration, Exchange, Flight,
    Instant, Options, Range, RangeRequest, StreamError, SwarmError,
};

const HINT_LIFETIME: Duration = Duration::from_secs(10);
const ADAPTIVE_MIN_GROUPS: u64 = 16;

type NextHint<'s> =
    Pin<Box<dyn Future<Output = Result<Availability, AvailabilityError>> + Send + 's>>;

pub(super) struct Source<'s> {
    pub(super) link: &'s Exchange<'s>,
    pub(super) isolated: bool,
    groups: Vec<Range<u64>>,
    sequence: Option<u64>,
    listener: Option<NextHint<'s>>,
    updated: Instant,
    rate: Option<u64>,
}

impl<'s> Source<'s> {
    pub(super) fn new(link: &'s Exchange<'s>) -> Self {
        Self {
            link,
            isolated: false,
            groups: Vec::new(),
            sequence: None,
            listener: None,
            updated: Instant::now(),
            rate: None,
        }
    }

    pub(super) fn listen(&mut self) {
        let link = self.link;
        self.listener = Some(Box::pin(receive(link.session, link.binding, self.sequence)));
    }

    pub(super) fn listening(&self) -> bool {
        self.listener.is_some()
    }

    pub(super) fn poll_hint(&mut self, cx: &mut Context<'_>) -> Poll<()> {
        let Some(listener) = self.listener.as_mut() else {
            return Poll::Pending;
        };
        let window = std::task::ready!(listener.as_mut().poll(cx));
        self.listener = None;
        if let Ok(window) = window
            && self.refresh(window).is_ok()
        {
            self.listen();
        } else {
            // A failed or malformed control channel only disables this source.
            self.groups.clear();
        }
        Poll::Ready(())
    }

    pub(super) fn refresh(&mut self, window: Availability) -> Result<(), SwarmError> {
        if self.sequence.is_some_and(|last| window.sequence <= last) {
            return Ok(());
        }
        let groups = window.ranges;
        let size = self
            .link
            .binding
            .content_id
            .total_bytes
            .div_ceil(CHUNK_GROUP_SIZE_BYTES);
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
        self.groups = groups;
        self.sequence = Some(window.sequence);
        self.updated = Instant::now();
        Ok(())
    }

    pub(super) fn ready(&self, flights: &[Flight<'_>]) -> bool {
        !self.isolated
            && !self.groups.is_empty()
            && self.updated.elapsed() < HINT_LIFETIME
            && !flights
                .iter()
                .any(|flight| flight.peer == Some(self.link.remote()))
    }

    pub(super) fn failed(&mut self, error: &StreamError) {
        // Do not retry a stale hint on every tick. A new advertisement is required.
        self.groups.clear();
        if error.should_penalize_peer() {
            self.isolated = true;
            self.listener = None;
            self.link.bad_proof();
        }
    }

    pub(super) fn measured(&mut self, bytes: u64, elapsed: Duration) {
        let millis = u64::try_from(elapsed.as_millis())
            .unwrap_or(u64::MAX)
            .max(1);
        let sample = bytes.saturating_mul(1000) / millis;
        // EWMA in verified payload bytes/s; request sizing targets about 1.5 s.
        self.rate = Some(self.rate.map_or(sample, |rate| {
            rate.saturating_mul(3).saturating_add(sample) / 4
        }));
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

    pub(super) fn for_peer(
        &self,
        source: &Source<'_>,
        flights: &[Flight<'_>],
        max: u32,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        let groups = adaptive_groups(source.rate, max);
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
            for span in &source.groups {
                let wanted = span.start.max(window.start)..span.end.min(window.end);
                if let Some(gap) = self.first(wanted, groups, flights, edges_only) {
                    return Some(gap);
                }
            }
        }
        // A last advertisement can arrive just after the origin has claimed the
        // remaining bytes. Race that exact lease, but never a partial overlap or
        // a third copy. The first verified and synced reply cancels the loser.
        let origin = flights.iter().find(|flight| flight.peer.is_none())?;
        let span = origin.span();
        if self.missing.len() == 1
            && self.missing.get(&span.start) == Some(&span.end)
            && !flights
                .iter()
                .any(|flight| flight.peer.is_some() && flight.request == origin.request)
            && source
                .groups
                .iter()
                .any(|have| have.start <= span.start && have.end >= span.end)
        {
            return Some(span);
        }
        None
    }

    pub(super) fn for_origin(
        &self,
        flights: &[Flight<'_>],
        options: Options,
        edges_only: bool,
    ) -> Option<Range<u64>> {
        if flights.iter().any(|flight| flight.peer.is_none()) {
            return None;
        }
        let max = u64::from(options.groups_per_request);
        self.first(self.home.start..self.home.end, max, flights, edges_only)
            .or_else(|| {
                if edges_only {
                    self.first(0..self.total, max, flights, true)
                } else {
                    // Take from another partition at its far end so both sides
                    // converge instead of stepping through it in lockstep.
                    self.last(0..self.total, max, flights)
                        .or_else(|| self.first(0..self.total, max, flights, false))
                }
            })
            .or_else(|| {
                flights
                    .iter()
                    .min_by_key(|flight| flight.start)
                    .filter(|flight| flight.start.elapsed() >= options.hedge_after)
                    .map(Flight::span)
            })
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
                let mut stop = end.min(cursor.saturating_add(limit));
                let mut next = cursor;
                for flight in flights {
                    let span = flight.span();
                    if span.contains(&cursor) {
                        next = next.max(span.end);
                    } else if span.start > cursor {
                        stop = stop.min(span.start);
                    }
                }
                if next == cursor {
                    return Some(cursor..stop);
                }
                cursor = next;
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
                let start = lo.max(end.saturating_sub(limit));
                let mut blocked: Option<u64> = None;
                for flight in flights {
                    let span = flight.span();
                    if span.start < end && span.end > start {
                        blocked = Some(blocked.map_or(span.start, |low| low.min(span.start)));
                    }
                }
                match blocked {
                    Some(previous) => end = previous.min(end),
                    None => return Some(start..end),
                }
            }
            if left <= wanted.start {
                return None;
            }
            cursor = left;
        }
        None
    }
}

fn adaptive_groups(rate: Option<u64>, max: u32) -> u64 {
    let max = u64::from(max);
    let min = ADAPTIVE_MIN_GROUPS.min(max);
    match rate {
        None => max,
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
        same(&adaptive_groups(None, 256), &256)?;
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
