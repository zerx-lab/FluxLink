//! Decides which source fetches which blocks of one file.
//!
//! A source is one origin connection of this device, or one helper. [`Planner`] does no I/O and
//! reads no clock: the host reports what happens, runs the [`Command`]s of [`Planner::poll`], and
//! calls it again after each event or at [`Planner::next_deadline`]. The rules are those of
//! `docs/09-verified-multi-source-download.md`, section 7:
//!
//! - Every source fetches one long run of blocks at a time, local ones from the start of the file
//!   and helpers from its end. A helper gets the next run just before the current one ends.
//! - Without free blocks, a source takes over the tail of the run that would finish last. When
//!   only one block of it is left, at most two sources race for that block.
//! - Helpers start in groups, as many as the downlink has room for. More follow only if the total
//!   rate rises by what they deliver. [`Planner::helpers_wanted`] tells how many the host should
//!   find.
//! - Helpers that bring nothing are paused, as measured when they start and later by stopping some
//!   of them for a moment. They return as soon as the origin is throttled, breaks or slows down.
//!
//! No rule limits the number of sources.

mod gauge;
mod growth;
mod pool;
mod trial;

#[cfg(test)]
mod tests;

use std::cmp::Reverse;
use std::collections::{BTreeMap, BinaryHeap};
use std::ops::Range;
use std::time::{Duration, Instant};

use fluxlink_proto::blocks::BlockLayout;

use gauge::{Gauge, Meter, bytes_in, later, rate_of, time_for};
pub use growth::Downlink;
use growth::Growth;
use pool::Pool;
use trial::Trial;

/// A source that delivered nothing for this long does not count towards the total rate.
const FLOW_GAP: Duration = Duration::from_secs(2);
/// A source that delivered nothing for this long has failed.
const PATIENCE: Duration = Duration::from_secs(10);
/// Each stall in a row doubles [`PATIENCE`] up to this, for an origin with a very late first byte.
const MAX_PATIENCE: Duration = Duration::from_secs(80);
/// A helper fetches at least this much at once, and ten times its first-byte delay.
const HELPER_RUN: Duration = Duration::from_secs(8);
const HELPER_DELAYS: u32 = 10;
/// The next local run cannot be requested ahead, since an origin may refuse the extra connection.
/// Longer runs keep the share of time spent waiting for the first byte as small as for helpers.
const LOCAL_RUN: Duration = Duration::from_secs(30);
const LOCAL_DELAYS: u32 = 30;
/// Added to the first-byte delay when requesting the next run ahead.
const LEAD: Duration = Duration::from_millis(100);
/// First wait after a failure, and after the origin was too busy. Each doubles up to its limit.
const RETRY: (Duration, Duration) = (Duration::from_secs(1), Duration::from_secs(30));
const BUSY_RETRY: (Duration, Duration) = (Duration::from_secs(5), Duration::from_mins(1));
/// How often to look again while sources are idle or helpers are observed.
const TICK: Duration = Duration::from_millis(500);
/// Deadlines are at least this far apart.
const MIN_TICK: Duration = Duration::from_millis(10);

/// One source of a [`Planner`]. Never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SourceId(pub u32);

/// One run of blocks requested from one source. Never reused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlightId(pub u64);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    /// One origin connection of this device. [`LaneControl`](crate::lanes::LaneControl) tells how
    /// many to add.
    Local,
    /// Another device that fetches from the origin for this one.
    Helper,
}

/// What the host must do now, in the order given.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// Request `blocks` from `source`. A helper may still be sending its previous flight.
    Start {
        flight: FlightId,
        source: SourceId,
        blocks: Range<u32>,
    },
    /// Stop the flight before block `end`, which another source fetches. The blocks before it
    /// still arrive.
    Truncate { flight: FlightId, end: u32 },
    /// Drop the flight at once. No further report about it is needed.
    Cancel { flight: FlightId },
}

/// Why a flight ended early.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// No data for too long.
    Stalled,
    /// The source does not serve this now.
    Refused { retry_after: Option<Duration> },
    /// The origin limits the source: 429 or 503.
    OriginBusy { retry_after: Option<Duration> },
    /// The origin denies the source access: 401 or 403. It is not used again.
    OriginDenied,
    /// The source sees another version of the file. It is not used again.
    Changed,
    /// The source delivered wrong data. It is not used again.
    BadData,
    /// The connection broke. Remove the source if its session has ended.
    Lost,
}

/// Whether a completed block belongs into the result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use]
pub enum Outcome {
    First,
    /// Another source was faster. Drop the data.
    Duplicate,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceState {
    /// A flight is under way.
    Active,
    /// Nothing to do that it could finish in time, or it is stopped for some seconds to measure
    /// what it brings.
    Idle,
    /// The helper was not needed so far. It starts when the downlink has room for it.
    Spare,
    /// The helper brought nothing. It returns when the origin slows down, or for another try.
    Paused,
    /// Waiting to be tried again after a failure.
    Waiting,
    /// Not used again.
    Disabled,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceReport {
    pub id: SourceId,
    pub kind: SourceKind,
    pub state: SourceState,
    /// Bytes per second while it delivers, once known.
    pub rate: Option<u64>,
    /// Bytes of blocks that were taken into the result.
    pub delivered: u64,
    /// Received bytes that were not.
    pub wasted: u64,
}

/// What the planner does with a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Duty {
    Works,
    /// Not started yet, since nothing showed that it is needed.
    Spares,
    /// Paused, since the helpers together brought nothing.
    Pauses,
    /// Goes after its current block.
    Leaves,
    Disabled,
}

#[derive(Debug)]
struct Source {
    kind: SourceKind,
    duty: Duty,
    current: Option<FlightId>,
    /// Requested ahead, while `current` still delivers.
    queued: Option<FlightId>,
    meter: Meter,
    /// Smoothed time from a request to its first byte.
    delay: Option<Duration>,
    last_data: Option<Instant>,
    /// Start of the present time without gaps in its data.
    flowing_since: Option<Instant>,
    /// Failures and stalls since the last completed block.
    failures: u32,
    stalls: u32,
    until: Option<Instant>,
    /// Stopped by the running comparison, at least once.
    tested: bool,
    /// Last time it was paused.
    paused: Option<Instant>,
    /// Its rate before it stalled or was lost.
    lost: u64,
    delivered: u64,
    wasted: u64,
}

impl Source {
    fn new(kind: SourceKind) -> Self {
        Self {
            kind,
            duty: match kind {
                SourceKind::Local => Duty::Works,
                SourceKind::Helper => Duty::Spares,
            },
            current: None,
            queued: None,
            meter: Meter::default(),
            delay: None,
            last_data: None,
            flowing_since: None,
            failures: 0,
            stalls: 0,
            until: None,
            tested: false,
            paused: None,
            lost: 0,
            delivered: 0,
            wasted: 0,
        }
    }

    fn is_helper(&self) -> bool {
        self.kind == SourceKind::Helper
    }

    /// Lets it work if it was paused or not started. Returns whether it was.
    fn resume(&mut self) -> bool {
        let rests = matches!(self.duty, Duty::Pauses | Duty::Spares);
        if rests {
            self.duty = Duty::Works;
        }
        rests
    }

    fn waits(&self, now: Instant) -> bool {
        self.until.is_some_and(|until| until > now)
    }

    fn is_flowing(&self, now: Instant) -> bool {
        self.current.is_some()
            && self
                .last_data
                .is_some_and(|last| now.saturating_duration_since(last) <= FLOW_GAP)
    }

    /// When a helper has delivered without a gap for `span`.
    fn ripe_at(&self, span: Duration) -> Option<Instant> {
        let since = self.flowing_since.filter(|_| self.is_helper())?;
        Some(later(since, span))
    }

    /// Its part of the total rate.
    fn flow(&self, now: Instant) -> u64 {
        let rate = self.meter.rate().filter(|_| self.is_flowing(now));
        rate.unwrap_or(0)
    }

    fn patience(&self) -> Duration {
        PATIENCE
            .saturating_mul(1 << self.stalls.min(8))
            .min(MAX_PATIENCE)
    }

    /// How much to fetch at once.
    fn run(&self) -> Duration {
        let (least, delays) = match self.kind {
            SourceKind::Local => (LOCAL_RUN, LOCAL_DELAYS),
            SourceKind::Helper => (HELPER_RUN, HELPER_DELAYS),
        };
        let delay = self.delay.unwrap_or_default();
        least.max(delay.saturating_mul(delays))
    }

    /// How long before the end of a run to request the next one.
    fn lead(&self) -> Duration {
        let delay = self.delay.unwrap_or_default();
        delay.saturating_add(delay / 4).saturating_add(LEAD)
    }

    fn data(&mut self, bytes: u64, first: bool, now: Instant) {
        let gap = self
            .last_data
            .is_none_or(|last| now.saturating_duration_since(last) > FLOW_GAP);
        if gap {
            self.flowing_since = Some(now);
        }
        if gap || first {
            self.meter.resume(now);
        } else {
            self.meter.add(bytes, now);
        }
        self.last_data = Some(now);
    }

    fn back_off(&mut self, (first, limit): (Duration, Duration), now: Instant) {
        let wait = first.saturating_mul(1 << self.failures.min(16)).min(limit);
        self.failures = self.failures.saturating_add(1);
        self.until = Some(later(now, wait));
    }

    fn state(&self, now: Instant) -> SourceState {
        if self.duty == Duty::Disabled {
            SourceState::Disabled
        } else if self.current.is_some() {
            SourceState::Active
        } else if self.waits(now) {
            SourceState::Waiting
        } else if self.duty == Duty::Pauses {
            SourceState::Paused
        } else if self.duty == Duty::Spares {
            SourceState::Spare
        } else {
            SourceState::Idle
        }
    }
}

#[derive(Debug)]
struct Flight {
    source: SourceId,
    start: u32,
    /// The block that arrives next.
    pos: u32,
    end: u32,
    /// Bytes received of blocks that are not complete. Several connections may be ahead of `pos`.
    partial: BTreeMap<u32, u64>,
    sent: Instant,
    /// Whether the previous flight of the source was still under way at `sent`.
    ahead: bool,
    /// When data last arrived, or could first be expected.
    last: Instant,
    has_data: bool,
    /// Another flight for the same single block.
    rival: Option<FlightId>,
}

impl Flight {
    fn partial(&self) -> u64 {
        self.partial.values().sum()
    }
}

/// The sources as they are at the start of one round of decisions.
#[derive(Debug, Clone, Copy)]
struct Load {
    /// Total rate of the sources that deliver.
    rate: u64,
    /// Only one source can work.
    alone: bool,
}

/// A source that asks for blocks.
#[derive(Debug, Clone, Copy)]
struct Claim {
    source: SourceId,
    kind: SourceKind,
    rate: Option<u64>,
    /// When its first byte can arrive.
    ready: Duration,
    run: Duration,
}

/// Sources by the time their work ends, latest first.
type Finishes = BinaryHeap<(Duration, SourceId)>;

/// Plans one download. See the [module](self) for the rules.
///
/// When [`Self::next_deadline`] is `None` and the download is not [finished](Self::finished),
/// every source is gone or disabled, and only a new one can go on.
#[derive(Debug)]
pub struct Planner {
    pool: Pool,
    sources: BTreeMap<SourceId, Source>,
    flights: BTreeMap<FlightId, Flight>,
    next_source: u32,
    next_flight: u64,
    commands: Vec<Command>,
    gauge: Gauge,
    trial: Trial,
    growth: Growth,
    /// No new local request before this.
    origin_until: Option<Instant>,
    /// Last local data, at first the first local request.
    local_data: Option<Instant>,
    clock: Instant,
    /// Something happened that may need a decision before `due`.
    changed: bool,
    due: Option<Instant>,
}

impl Planner {
    /// Plans all blocks of `layout` except those in `have`.
    #[must_use]
    pub fn new(layout: BlockLayout, have: impl IntoIterator<Item = u32>, now: Instant) -> Self {
        Self {
            pool: Pool::new(layout, have),
            sources: BTreeMap::new(),
            flights: BTreeMap::new(),
            next_source: 0,
            next_flight: 0,
            commands: Vec::new(),
            gauge: Gauge::new(now),
            trial: Trial::new(now),
            growth: Growth::new(),
            origin_until: None,
            local_data: None,
            clock: now,
            changed: false,
            due: None,
        }
    }

    /// Adds a source. Add the local ones first, or helpers start without waiting for them. A
    /// helper starts when it is needed.
    pub fn add(&mut self, kind: SourceKind, now: Instant) -> SourceId {
        self.touch(now);
        let id = SourceId(self.next_source);
        self.next_source = self.next_source.saturating_add(1);
        self.sources.insert(id, Source::new(kind));
        if kind == SourceKind::Local {
            self.unsettle(now);
        } else {
            self.growth.supply();
        }
        id
    }

    /// Removes a source that is gone. Its flights are cancelled.
    pub fn remove(&mut self, id: SourceId, now: Instant) {
        self.touch(now);
        self.drop_flights(id, now);
        if let Some(source) = self.sources.remove(&id) {
            self.on_leave(id, &source, now);
        }
    }

    /// Removes a source once the block it is receiving is complete, for one connection too many.
    pub fn retire(&mut self, id: SourceId, now: Instant) {
        self.touch(now);
        self.halt(id, now);
        let Some(source) = self.sources.get_mut(&id) else {
            return;
        };
        if source.current.is_none() {
            self.remove(id, now);
            return;
        }
        source.duty = Duty::Leaves;
        if !source.is_helper() {
            self.unsettle(now);
        }
    }

    /// The host fetches a local flight with another number of connections than before. Only for a
    /// host whose local source stands for several of them: adding and removing sources says the
    /// same. Rates before and after now are not compared.
    pub fn lanes_changed(&mut self, now: Instant) {
        self.touch(now);
        self.unsettle(now);
    }

    /// Reports payload of one block as it arrives, before [`Self::completed`] for the same bytes.
    /// Parts of a flight that several connections fetch count when they arrive, not when it is
    /// their turn.
    pub fn received(&mut self, flight: FlightId, block: u32, bytes: u64, now: Instant) {
        let Some(state) = self.flights.get_mut(&flight) else {
            return;
        };
        let Some(source) = self.sources.get_mut(&state.source) else {
            return;
        };
        if bytes == 0 {
            return;
        }
        self.clock = self.clock.max(now);
        self.gauge.add(source.kind, bytes, now);
        if !source.is_helper() {
            self.local_data = Some(now);
            // The origin is back, so the host must not go on looking for everyone.
            self.changed |= self.growth.wants_all();
        } else if source.last_data.is_none() {
            self.trial.arrived = true;
        }
        let first = !state.has_data;
        if first {
            let old = source.delay;
            let delay = if state.ahead && source.current == Some(flight) {
                // The previous flight ended first, so this one was requested too late.
                let late = now.saturating_duration_since(state.last);
                old.unwrap_or_default().saturating_add(late / 2)
            } else {
                let sample = now.saturating_duration_since(state.sent);
                old.map_or(sample, |old| (old * 3 + sample) / 4)
            };
            source.delay = Some(delay.min(PATIENCE));
        }
        state.has_data = true;
        if (state.pos..state.end).contains(&block) {
            let partial = state.partial.entry(block).or_default();
            *partial = partial.saturating_add(bytes);
        } else {
            // Asked for before the flight was cut.
            source.wasted = source.wasted.saturating_add(bytes);
        }
        state.last = now;
        source.data(bytes, first && !state.ahead, now);
    }

    /// Reports a complete block. The blocks of a flight complete in order.
    pub fn completed(&mut self, flight: FlightId, block: u32, now: Instant) -> Outcome {
        self.clock = self.clock.max(now);
        let bytes = self.pool.bytes(block..block.saturating_add(1));
        let first = self.pool.finish(block);
        let outcome = if first {
            Outcome::First
        } else {
            Outcome::Duplicate
        };
        self.changed |= self.pool.left() == 0;
        let Some(state) = self.flights.get_mut(&flight) else {
            return outcome;
        };
        if block >= state.pos {
            // The host should not skip any, but no block may be lost if it does.
            self.pool.put(state.pos..block);
            state.pos = block.saturating_add(1);
            state.partial = state.partial.split_off(&state.pos);
        }
        let (rival, over) = (state.rival, state.pos >= state.end);
        if let Some(source) = self.sources.get_mut(&state.source) {
            if first {
                source.delivered = source.delivered.saturating_add(bytes);
            } else {
                source.wasted = source.wasted.saturating_add(bytes);
            }
            source.failures = 0;
            source.stalls = 0;
            let span = now.saturating_duration_since(state.sent);
            source.meter.guess(rate_of(bytes, span));
        }
        if let Some(rival) = rival {
            self.cancel(rival, now);
        }
        if over {
            self.close(flight, now);
        }
        outcome
    }

    /// Reports the end of a flight. After its last block this is optional.
    pub fn ended(&mut self, flight: FlightId, result: Result<(), Failure>, now: Instant) {
        self.clock = self.clock.max(now);
        // What was decided about it meanwhile no longer matters.
        self.commands.retain(|command| match command {
            Command::Start { .. } => true,
            Command::Truncate { flight: id, .. } | Command::Cancel { flight: id } => *id != flight,
        });
        let Some(state) = self.close(flight, now) else {
            return;
        };
        self.release(&state);
        if let Some(source) = self.sources.get_mut(&state.source) {
            source.wasted = source.wasted.saturating_add(state.partial());
            if result.is_ok() && state.pos == state.start {
                source.back_off(RETRY, now);
            }
        }
        if let Err(failure) = result {
            self.fail(state.source, failure, now);
        }
    }

    /// A completed block turned out to be bad and must be fetched again.
    pub fn missing(&mut self, block: u32) {
        let fetched = |flight: &Flight| (flight.pos..flight.end).contains(&block);
        if self.pool.reopen(block) && !self.flights.values().any(fetched) {
            self.pool.put(block..block.saturating_add(1));
        }
        self.changed = true;
    }

    /// The decisions due now.
    pub fn poll(&mut self, now: Instant) -> Vec<Command> {
        self.clock = self.clock.max(now);
        self.gauge.advance(now);
        if self.changed || self.due.is_some_and(|due| due <= now) {
            if self.finished() {
                let rest: Vec<FlightId> = self.flights.keys().copied().collect();
                for flight in rest {
                    self.cancel(flight, now);
                }
                self.due = None;
            } else {
                self.expire(now);
                self.review(now);
                self.dispatch(now);
                self.due = self.next_due(now);
            }
            self.changed = false;
        }
        std::mem::take(&mut self.commands)
    }

    /// When to call [`Self::poll`] if nothing happens before.
    #[must_use]
    pub fn next_deadline(&self) -> Option<Instant> {
        if self.changed || !self.commands.is_empty() {
            return Some(self.clock);
        }
        self.due
    }

    #[must_use]
    pub fn finished(&self) -> bool {
        self.pool.left() == 0
    }

    pub fn sources(&self) -> impl Iterator<Item = SourceReport> {
        self.sources.iter().map(|(&id, source)| SourceReport {
            id,
            kind: source.kind,
            state: source.state(self.clock),
            rate: source.meter.rate(),
            delivered: source.delivered,
            wasted: source.wasted,
        })
    }

    fn touch(&mut self, now: Instant) {
        self.clock = self.clock.max(now);
        self.changed = true;
    }

    /// Forgets a flight and moves the one requested ahead into its place.
    fn close(&mut self, id: FlightId, now: Instant) -> Option<Flight> {
        let flight = self.flights.remove(&id)?;
        self.changed = true;
        if let Some(rival) = flight.rival.and_then(|rival| self.flights.get_mut(&rival)) {
            rival.rival = None;
        }
        let mut gone = false;
        if let Some(source) = self.sources.get_mut(&flight.source) {
            if source.queued == Some(id) {
                source.queued = None;
            } else if source.current == Some(id) {
                source.current = source.queued.take();
                let next = source.current.and_then(|next| self.flights.get_mut(&next));
                if let Some(next) = next.filter(|next| !next.has_data) {
                    next.last = now;
                }
            }
            gone = source.duty == Duty::Leaves && source.current.is_none();
        }
        if gone && let Some(source) = self.sources.remove(&flight.source) {
            self.on_leave(flight.source, &source, now);
        }
        Some(flight)
    }

    /// Frees what a closed flight did not deliver, unless its rival still fetches it.
    fn release(&mut self, flight: &Flight) {
        if flight
            .rival
            .is_none_or(|rival| !self.flights.contains_key(&rival))
        {
            self.pool.put(flight.pos..flight.end);
        }
    }

    fn cancel(&mut self, id: FlightId, now: Instant) {
        let Some(flight) = self.close(id, now) else {
            return;
        };
        self.release(&flight);
        if let Some(source) = self.sources.get_mut(&flight.source) {
            source.wasted = source.wasted.saturating_add(flight.partial());
        }
        self.commands.push(Command::Cancel { flight: id });
    }

    /// Ends the flight before `end`. The caller takes over the blocks behind it.
    fn cut(&mut self, id: FlightId, end: u32) {
        if let Some(flight) = self.flights.get_mut(&id) {
            flight.end = end;
            // What came early of the blocks behind it no longer counts as progress.
            let early: u64 = flight.partial.split_off(&end).values().sum();
            if let Some(source) = self.sources.get_mut(&flight.source) {
                source.wasted = source.wasted.saturating_add(early);
            }
            self.commands.push(Command::Truncate { flight: id, end });
        }
    }

    fn drop_flights(&mut self, id: SourceId, now: Instant) {
        let Some(source) = self.sources.get(&id) else {
            return;
        };
        for flight in [source.queued, source.current].into_iter().flatten() {
            self.cancel(flight, now);
        }
    }

    /// Lets the source complete the block it is receiving, but nothing more.
    fn halt(&mut self, id: SourceId, now: Instant) {
        let Some(source) = self.sources.get(&id) else {
            return;
        };
        for id in [source.queued, source.current].into_iter().flatten() {
            let Some(flight) = self.flights.get(&id) else {
                continue;
            };
            let (stop, end) = (flight.pos.saturating_add(1), flight.end);
            if flight.partial.is_empty() {
                self.cancel(id, now);
            } else if stop < end {
                self.cut(id, stop);
                self.pool.put(stop..end);
            }
        }
    }

    fn fail(&mut self, id: SourceId, failure: Failure, now: Instant) {
        self.changed = true;
        let Some(source) = self.sources.get_mut(&id) else {
            return;
        };
        let (local, tested) = (!source.is_helper(), source.tested);
        let worked = source.duty == Duty::Works;
        let rate = source.meter.rate().unwrap_or(0);
        // Never at once, or a source that always fails would keep the host busy.
        let wait = |after: Duration| Some(later(now, after.max(RETRY.0)));
        match failure {
            Failure::Stalled | Failure::Lost => {
                if rate > 0 {
                    source.lost = rate;
                }
                source.meter.forget();
                source.back_off(RETRY, now);
                if failure == Failure::Stalled {
                    source.stalls = source.stalls.saturating_add(1);
                }
                self.drop_flights(id, now);
            }
            Failure::Refused { retry_after } => {
                source.back_off(RETRY, now);
                if let Some(after) = retry_after {
                    source.until = wait(after);
                }
            }
            Failure::OriginBusy { retry_after } => {
                source.back_off(BUSY_RETRY, now);
                if let Some(after) = retry_after {
                    source.until = wait(after);
                }
                if local {
                    let until = wait(retry_after.unwrap_or(BUSY_RETRY.0));
                    self.origin_until = self.origin_until.max(until);
                }
            }
            Failure::OriginDenied | Failure::Changed | Failure::BadData => {
                if source.duty != Duty::Leaves {
                    source.duty = Duty::Disabled;
                }
                self.drop_flights(id, now);
                if !local && worked {
                    self.replace_helper(rate, now);
                }
            }
        }
        if local {
            self.unsettle(now);
            self.recall(now);
        } else {
            self.lose_helper(id, tested, rate, now);
        }
    }

    fn on_leave(&mut self, id: SourceId, source: &Source, now: Instant) {
        if source.is_helper() {
            let rate = source.meter.rate().unwrap_or(0);
            self.lose_helper(id, source.tested, rate, now);
            if matches!(source.duty, Duty::Works | Duty::Leaves) {
                self.replace_helper(source.meter.rate().unwrap_or(source.lost), now);
            }
        } else {
            self.unsettle(now);
        }
    }

    /// Gives up flights without data.
    fn expire(&mut self, now: Instant) {
        let stalled: Vec<(SourceId, FlightId)> = self
            .sources
            .iter()
            .filter_map(|(&id, source)| {
                let flight = source.current?;
                let last = self.flights.get(&flight)?.last;
                let silent = now.saturating_duration_since(last);
                (silent >= source.patience()).then_some((id, flight))
            })
            .collect();
        for (source, flight) in stalled {
            self.cancel(flight, now);
            self.fail(source, Failure::Stalled, now);
        }
    }

    /// Whether the source may get blocks now.
    fn is_usable(&self, source: &Source, now: Instant) -> bool {
        let allowed = match source.kind {
            // One whose last request was served does not add to those that are too many.
            SourceKind::Local => {
                (source.failures == 0 && source.delivered > 0)
                    || self.origin_until.is_none_or(|until| until <= now)
            }
            SourceKind::Helper => !self.holds(source),
        };
        allowed && source.duty == Duty::Works && !source.waits(now)
    }

    /// When the source will have delivered all it was asked for. [`Duration::MAX`] when it stopped
    /// delivering.
    fn finish(&self, source: &Source, now: Instant) -> Duration {
        let get = |id: Option<FlightId>| id.and_then(|id| self.flights.get(&id));
        let Some(current) = get(source.current) else {
            return Duration::ZERO;
        };
        let silent = now.saturating_duration_since(current.last);
        let delay = source.delay.unwrap_or_default();
        let (wait, gap) = if current.has_data {
            (Duration::ZERO, FLOW_GAP)
        } else {
            (delay.saturating_sub(silent), FLOW_GAP.max(delay * 2))
        };
        if silent > gap {
            return Duration::MAX;
        }
        let Some(rate) = source.meter.rate() else {
            // As long again as it already took.
            return now.saturating_duration_since(current.sent);
        };
        let left = |flight: &Flight| {
            let bytes = self.pool.bytes(flight.pos..flight.end);
            bytes.saturating_sub(flight.partial())
        };
        let bytes = left(current).saturating_add(get(source.queued).map_or(0, left));
        wait.saturating_add(time_for(bytes, rate))
    }

    /// Whether to ask a helper for the next run although the current one is still arriving.
    fn is_ending(&self, source: &Source, now: Instant) -> bool {
        source.is_helper()
            && source.queued.is_none()
            && source.meter.rate().is_some()
            && self.finish(source, now) <= source.lead()
    }

    fn dispatch(&mut self, now: Instant) {
        let mut load = Load {
            rate: 0,
            alone: false,
        };
        let mut working = 0_usize;
        let mut claims = Vec::new();
        for (&id, source) in &self.sources {
            load.rate = load.rate.saturating_add(source.flow(now));
            let usable = self.is_usable(source, now);
            working += usize::from(usable || source.current.is_some());
            if usable && (source.current.is_none() || self.is_ending(source, now)) {
                let rate = source.meter.rate();
                claims.push((source.failures > 0, rate.is_some(), Reverse(rate), id));
            }
        }
        load.alone = working == 1;
        claims.sort_unstable();
        let mut finishes = None;
        for (.., id) in claims {
            self.assign(id, load, &mut finishes, now);
        }
    }

    fn assign(&mut self, id: SourceId, load: Load, last: &mut Option<Finishes>, now: Instant) {
        let Some(source) = self.sources.get(&id) else {
            return;
        };
        let claim = Claim {
            source: id,
            kind: source.kind,
            rate: source.meter.rate(),
            ready: self
                .finish(source, now)
                .max(source.delay.unwrap_or_default()),
            run: source.run(),
        };
        let others = load.rate.saturating_sub(source.flow(now));
        if !self.pool.has_free() {
            let last = last.get_or_insert_with(|| self.finishes(now));
            if !self.take_over(&claim, last, now) {
                return;
            }
        }
        // Either there were free blocks, or a long local run was just cut to free some.
        if self.pool.has_free()
            && let Some(limit) = self.share(&claim, others, load.alone)
            && let Some(blocks) = match claim.kind {
                SourceKind::Local => self.pool.take_front(limit),
                SourceKind::Helper => self.pool.take_back(limit),
            }
        {
            self.start(id, blocks, None, now);
        }
    }

    /// How many free blocks the source gets: one run, but no more than it can deliver before the
    /// `others` have done the rest of the file.
    fn share(&self, claim: &Claim, others: u64, alone: bool) -> Option<u32> {
        if alone && (claim.kind == SourceKind::Local || claim.rate.is_some()) {
            return Some(u32::MAX);
        }
        let rest = time_for(self.pool.left_bytes(), others);
        let Some(rate) = claim.rate else {
            return (rest >= FLOW_GAP).then_some(1);
        };
        let time = rest.saturating_sub(claim.ready);
        if bytes_in(rate, time) < self.pool.block_len() {
            return None;
        }
        Some(self.blocks_in(rate, time.min(claim.run)).max(1))
    }

    fn blocks_in(&self, rate: u64, time: Duration) -> u32 {
        u32::try_from(bytes_in(rate, time) / self.pool.block_len()).unwrap_or(u32::MAX)
    }

    fn finishes(&self, now: Instant) -> Finishes {
        let busy = self
            .sources
            .iter()
            .filter(|(_, source)| source.current.is_some());
        busy.map(|(&id, source)| (self.finish(source, now), id))
            .collect()
    }

    /// Takes the tail of the work that ends last, or a second copy of its last block. Returns
    /// whether blocks became free instead.
    fn take_over(&mut self, claim: &Claim, last: &mut Finishes, now: Instant) -> bool {
        while let Some((_, id)) = last.pop() {
            if id == claim.source {
                continue;
            }
            let Some(victim) = self.sources.get(&id) else {
                continue;
            };
            let Some(flight_id) = victim.queued.or(victim.current) else {
                continue;
            };
            let Some(flight) = self.flights.get(&flight_id) else {
                continue;
            };
            if flight.rival.is_some() || flight.pos >= flight.end {
                continue;
            }
            let finish = self.finish(victim, now);
            let untouched = victim.queued.is_some() && flight.partial.is_empty();
            let (pos, end) = (flight.pos, flight.end);
            // The first block it can still give away.
            let from = pos.saturating_add(u32::from(!untouched));
            let run = (victim.kind == SourceKind::Local && claim.kind == SourceKind::Local)
                .then(|| victim.run())
                .filter(|run| finish > run.saturating_mul(2));
            if let (Some(run), Some(rate)) = (run, victim.meter.rate()) {
                let stop = from.saturating_add(self.blocks_in(rate, run));
                if stop < end {
                    self.cut(flight_id, stop);
                    self.pool.put(stop..end);
                    last.push((run, id));
                    return true;
                }
            }
            if from >= end {
                if self.can_win(claim, finish) {
                    self.start(claim.source, pos..end, Some(flight_id), now);
                } else {
                    last.push((finish, id));
                }
                break;
            }
            let count = self
                .split(claim, victim.meter.rate(), finish)
                .min(end - from);
            if count == 0 {
                last.push((finish, id));
                break;
            }
            let start = end - count;
            if start == pos {
                // Nothing of the flight requested ahead is left, and none of it has arrived.
                if let Some(flight) = self.flights.get_mut(&flight_id) {
                    flight.end = pos;
                }
                self.cancel(flight_id, now);
            } else {
                self.cut(flight_id, start);
            }
            self.start(claim.source, start..end, None, now);
            if let Some(victim) = self.sources.get(&id) {
                last.push((self.finish(victim, now), id));
            }
            break;
        }
        // Others may take over what this source has now.
        if let Some(source) = self.sources.get(&claim.source)
            && source.current.is_some()
        {
            last.push((self.finish(source, now), claim.source));
        }
        false
    }

    /// How many blocks to take over so that both end at the same time.
    fn split(&self, claim: &Claim, victim: Option<u64>, finish: Duration) -> u32 {
        let Some(rate) = claim.rate else {
            return u32::from(finish >= FLOW_GAP);
        };
        if finish == Duration::MAX {
            return self.blocks_in(rate, claim.run).max(1);
        }
        let time = finish.saturating_sub(claim.ready);
        let other = u128::from(victim.unwrap_or(rate));
        let part = time.as_nanos().saturating_mul(other) / (other + u128::from(rate)).max(1);
        let part = u64::try_from(part).map_or(Duration::MAX, Duration::from_nanos);
        let one = claim
            .ready
            .saturating_add(time_for(self.pool.block_len(), rate));
        match self.blocks_in(rate, part.min(claim.run)) {
            0 => u32::from(one < finish / 10 * 9),
            count => count,
        }
    }

    /// Whether a second copy of the last block would clearly arrive before the first one.
    fn can_win(&self, claim: &Claim, finish: Duration) -> bool {
        finish == Duration::MAX
            || claim.rate.is_some_and(|rate| {
                let copy = time_for(self.pool.block_len(), rate);
                claim.ready.saturating_add(copy) < finish / 4 * 3
            })
    }

    fn start(&mut self, id: SourceId, blocks: Range<u32>, rival: Option<FlightId>, now: Instant) {
        let Some(source) = self.sources.get_mut(&id) else {
            return;
        };
        let flight = FlightId(self.next_flight);
        self.next_flight = self.next_flight.saturating_add(1);
        let ahead = source.current.is_some();
        if ahead {
            source.queued = Some(flight);
        } else {
            source.current = Some(flight);
        }
        if !source.is_helper() {
            self.growth.begin(now);
            self.local_data.get_or_insert(now);
        }
        if let Some(other) = rival.and_then(|rival| self.flights.get_mut(&rival)) {
            other.rival = Some(flight);
        }
        self.flights.insert(
            flight,
            Flight {
                source: id,
                start: blocks.start,
                pos: blocks.start,
                end: blocks.end,
                partial: BTreeMap::new(),
                sent: now,
                ahead,
                last: now,
                has_data: false,
                rival,
            },
        );
        self.commands.push(Command::Start {
            flight,
            source: id,
            blocks,
        });
    }

    fn next_due(&self, now: Instant) -> Option<Instant> {
        let mut due = None::<Instant>;
        let mut at = |time: Instant| {
            if time > now {
                due = Some(due.map_or(time, |due| due.min(time)));
            }
        };
        let enabled = |source: &&Source| source.duty != Duty::Disabled;
        if self.growth.is_open() && self.sources.values().any(|source| enabled(&source)) {
            at(later(now, TICK));
        }
        for source in self.sources.values().filter(enabled) {
            if let Some(flight) = source.current.and_then(|id| self.flights.get(&id)) {
                at(later(flight.last, source.patience()));
                at(later(flight.last, FLOW_GAP));
                let ending = self.finish(source, now).checked_sub(source.lead());
                if source.is_helper() && source.queued.is_none() {
                    at(later(now, ending.unwrap_or(TICK)));
                }
            } else if source.waits(now) {
                source.until.into_iter().for_each(&mut at);
                continue;
            }
            if source.is_helper() || source.current.is_none() {
                at(later(now, TICK));
            }
        }
        self.trial.deadline().into_iter().for_each(&mut at);
        self.origin_until.into_iter().for_each(&mut at);
        due.map(|due| due.max(later(now, MIN_TICK)))
    }
}
