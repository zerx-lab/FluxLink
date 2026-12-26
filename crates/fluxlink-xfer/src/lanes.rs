//! Finds out how many connections to the origin are worth opening.
//!
//! One connection may be limited by the origin or by its round trip, several may be refused.
//! [`LaneControl`] doubles their number while that makes the whole faster. It serves a device that
//! downloads for itself as well as a helper that fetches for another one. Like
//! [`Planner`](crate::planner::Planner) it does no I/O and reads no clock.

use std::time::{Duration, Instant};

/// Protects the origin from one device, whatever the measurements say, unless
/// [`LaneControl::set_limit`] sets another limit. A connection needs only 400 kB in flight for 64
/// of them to fill 1 Gbit/s at a round trip of 200 ms.
pub const DEFAULT_MAX_LANES: usize = 64;
/// Few enough for any origin. The second one hides the wait for the next response.
const FIRST_LANES: usize = 2;
/// Skipped after each change, while new connections speed up.
const SETTLE: Duration = Duration::from_secs(1);
/// Length of one measurement of more lanes.
const WINDOW: Duration = Duration::from_secs(2);
/// Length of one measurement before that. Two of them that agree are as good as a long one.
const GLANCE: Duration = Duration::from_secs(1);
/// More lanes get this many measurements to prove themselves, for a long slow start.
const PROOFS: u32 = 2;
/// Measurements before the first change, unless the rate stops rising earlier.
const WARM_UP: u32 = 6;
/// Wait before more lanes are tried again. Doubles with each try in vain up to the limit.
const RETRY: Duration = Duration::from_mins(1);
const MAX_RETRY: Duration = Duration::from_mins(10);
/// After the origin was too busy, one lane comes back each time this passes.
const RECOVERY: Duration = Duration::from_mins(1);
/// Refusals this close together are one event, since all lanes meet the same limit.
const SAME_EVENT: Duration = Duration::from_secs(5);
/// Longest `Retry-After` that is honoured, and safe to add to any clock.
const MAX_WAIT: Duration = Duration::from_hours(24);

/// Bytes, or bytes per second.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
struct Flow {
    lanes: u64,
    /// From other sources of the same download.
    others: u64,
}

impl Flow {
    fn mean(self, other: Self) -> Self {
        Self {
            lanes: self.lanes.midpoint(other.lanes),
            others: self.others.midpoint(other.others),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Measures the present number of lanes. Holds the last rate and how many there were.
    Measure { last: Flow, count: u32 },
    /// Measures whether more lanes than `from` beat `rate`.
    Try { from: usize, rate: Flow, count: u32 },
    /// Keeps the number of lanes.
    Rest { until: Instant },
    /// Returns to `goal` lanes one by one.
    Recover { goal: usize, next: Instant },
}

/// How many connections one device should keep to an origin.
#[derive(Debug)]
pub struct LaneControl {
    lanes: usize,
    /// Never more than this many.
    limit: usize,
    /// No increase was tried yet, and the origin never refused.
    untried: bool,
    /// An increase in vain leaves at least this many.
    least: usize,
    phase: Phase,
    /// Start of the running measurement, later than now while lanes settle.
    since: Instant,
    bytes: Flow,
    retry: Duration,
    /// The number of lanes before the last increase, until that one is undone.
    proven: Option<usize>,
    /// Start of the last event of refusals.
    throttled_at: Option<Instant>,
    /// That event leaves at least this many.
    floor: usize,
    blocked: Option<Instant>,
}

fn later(now: Instant, span: Duration) -> Instant {
    now.checked_add(span.min(MAX_WAIT)).unwrap_or(now)
}

impl LaneControl {
    #[must_use]
    pub fn new(now: Instant) -> Self {
        Self {
            lanes: FIRST_LANES,
            limit: DEFAULT_MAX_LANES,
            untried: true,
            least: 1,
            phase: Phase::Measure {
                last: Flow::default(),
                count: 0,
            },
            since: later(now, SETTLE),
            bytes: Flow::default(),
            retry: RETRY,
            proven: None,
            throttled_at: None,
            floor: 1,
            blocked: None,
        }
    }

    /// Once `least` lanes were tried, keeps them until the origin refuses. For the device that
    /// downloads: with fewer, helpers take its share of an origin that limits the total rate, and
    /// a comparison without them finds this device slower than it is.
    #[must_use]
    pub fn keeping(mut self, least: usize) -> Self {
        self.least = least;
        self
    }

    /// Allows at most `limit` lanes, at least one, from the next [`poll`](Self::poll) on. The
    /// host may change it at any time. After a higher limit the lanes grow again as measured, and
    /// at once if only the old limit stopped them.
    pub fn set_limit(&mut self, limit: usize, now: Instant) {
        let limit = limit.max(1);
        let stopped = self.lanes >= self.limit && self.throttled_at.is_none();
        let raised = limit > self.limit;
        self.limit = limit;
        if self.lanes > limit {
            self.restart(now);
            self.lanes = self.lanes.min(limit);
            self.proven = self.proven.filter(|proven| *proven < self.lanes);
        } else if raised && stopped && matches!(self.phase, Phase::Rest { .. }) {
            self.retry = RETRY;
            self.measure(now);
        }
        if let Phase::Recover { goal, .. } = &mut self.phase {
            *goal = (*goal).min(limit);
        }
    }

    /// The most lanes allowed now.
    #[must_use]
    pub fn limit(&self) -> usize {
        self.limit
    }

    /// Reports payload from all lanes together.
    pub fn received(&mut self, bytes: u64, now: Instant) {
        if now >= self.since {
            self.bytes.lanes = self.bytes.lanes.saturating_add(bytes);
        }
    }

    /// Reports payload that other sources of the same download delivered, so that lanes do not
    /// multiply only to take the downlink away from them.
    pub fn received_elsewhere(&mut self, bytes: u64, now: Instant) {
        if now >= self.since {
            self.bytes.others = self.bytes.others.saturating_add(bytes);
        }
    }

    /// Something other than the lanes changes the rate: other sources of the download stop or
    /// start, or a helper was without a request. The running measurement starts again.
    pub fn restart(&mut self, now: Instant) {
        if let Phase::Try { from, .. } = self.phase {
            self.lanes = self.lanes.min(from.max(self.least));
            self.proven = None;
        }
        if matches!(self.phase, Phase::Measure { .. } | Phase::Try { .. }) {
            self.measure(now);
        }
    }

    /// The origin answered 429 or 503. That undoes the last increase, or else halves the lanes and
    /// lets one return every minute. Refusals that go on for longer halve them again.
    ///
    /// `served` is the number of other lanes that the origin has not refused. It accepts that
    /// many, so they all stay.
    pub fn throttled(&mut self, retry_after: Option<Duration>, served: usize, now: Instant) {
        if let Some(after) = retry_after {
            self.blocked = self.blocked.max(Some(later(now, after)));
        }
        let resumes = self.blocked.map_or(now, |until| until.max(now));
        let recovers = later(resumes, RECOVERY);
        if self
            .throttled_at
            .is_some_and(|at| now < later(at, SAME_EVENT))
        {
            // One that had no answer yet at the first refusal may be refused as well.
            self.lanes = self.lanes.min(self.floor.max(served));
            match &mut self.phase {
                Phase::Recover { next, .. } => *next = recovers.max(*next),
                Phase::Rest { until } => *until = resumes.max(*until),
                Phase::Measure { .. } | Phase::Try { .. } => {}
            }
            return;
        }
        self.throttled_at = Some(now);
        self.untried = false;
        self.least = 1;
        if let Some(proven) = self.proven.take() {
            // The limit is known now, so the next try waits longer each time.
            self.floor = proven;
            self.lanes = proven.max(served.min(self.lanes));
            self.phase = self.rest(resumes);
        } else {
            let goal = self.lanes;
            self.floor = (goal / 2).max(1);
            self.lanes = self.floor.max(served.min(goal));
            self.phase = Phase::Recover {
                goal,
                next: recovers,
            };
        }
    }

    /// How many connections to keep now. The number does not grow while
    /// [`blocked_until`](Self::blocked_until) lies ahead. Until then, refused and new connections
    /// send no request. Those whose last request was served go on, also with their next ones.
    pub fn poll(&mut self, now: Instant) -> usize {
        match self.phase {
            Phase::Rest { until } => {
                if now >= until {
                    self.measure(now);
                }
            }
            Phase::Recover { goal, next } => {
                if now >= next {
                    if self.lanes < goal {
                        self.proven = Some(self.lanes);
                        self.lanes = self.lanes.saturating_add(1);
                    }
                    self.phase = if self.lanes == goal {
                        self.rest(now)
                    } else {
                        let next = later(now, RECOVERY);
                        Phase::Recover { goal, next }
                    };
                }
            }
            Phase::Measure { last, count } => {
                if let Some(rate) = self.sample(GLANCE, now) {
                    let count = count.saturating_add(1);
                    if self.untried {
                        // A short download has no time for more. Four are few for any origin.
                        self.grow(rate, now);
                    } else if count > 1 && !is_faster(rate, last) {
                        self.grow(rate.mean(last), now);
                    } else if count >= WARM_UP {
                        self.grow(rate, now);
                    } else {
                        self.phase = Phase::Measure { last: rate, count };
                    }
                }
            }
            Phase::Try { from, rate, count } => {
                if let Some(new) = self.sample(WINDOW, now) {
                    let count = count.saturating_add(1);
                    if is_faster(new, rate) {
                        self.retry = RETRY;
                        if from == FIRST_LANES {
                            // Part of the gain may be a slow start, so measure before going on.
                            self.measure(now);
                        } else if new.lanes < rate.lanes.saturating_add(rate.lanes / 2) {
                            // Twice the lanes brought far less than twice the rate, so a limit is
                            // reached. If it is the origin's total rate, more lanes would only
                            // take the share of other devices, which a helper cannot see.
                            self.proven = None;
                            self.phase = self.rest(now);
                        } else {
                            self.grow(new, now);
                        }
                    } else if count < PROOFS {
                        self.phase = Phase::Try { from, rate, count };
                    } else {
                        self.lanes = self.lanes.min(from.max(self.least));
                        self.proven = None;
                        self.phase = self.rest(now);
                    }
                }
            }
        }
        self.lanes
    }

    /// Whether more lanes may still make this device faster by itself. False as soon as the last
    /// increase did not show in its first measurement, and while the origin refuses more.
    #[must_use]
    pub fn is_climbing(&self) -> bool {
        match self.phase {
            Phase::Measure { .. } => self.lanes < self.limit,
            Phase::Try { count, .. } => count == 0,
            Phase::Rest { .. } | Phase::Recover { .. } => false,
        }
    }

    /// When to call [`Self::poll`] again.
    #[must_use]
    pub fn next_deadline(&self) -> Instant {
        match self.phase {
            Phase::Measure { .. } => later(self.since, GLANCE),
            Phase::Try { .. } => later(self.since, WINDOW),
            Phase::Rest { until } => until,
            Phase::Recover { next, .. } => next,
        }
    }

    /// When refused and new connections may send requests again, as the origin asked with
    /// `Retry-After`.
    #[must_use]
    pub fn blocked_until(&self) -> Option<Instant> {
        self.blocked
    }

    /// The rate over one full window. Without any data, the window starts again.
    fn sample(&mut self, window: Duration, now: Instant) -> Option<Flow> {
        let span = now.saturating_duration_since(self.since);
        if span < window {
            return None;
        }
        let bytes = std::mem::take(&mut self.bytes);
        self.since = now;
        let rate = |bytes| {
            let rate = u128::from(bytes) * 1000 / span.as_millis().max(1);
            u64::try_from(rate).unwrap_or(u64::MAX)
        };
        let rate = Flow {
            lanes: rate(bytes.lanes),
            others: rate(bytes.others),
        };
        (rate.lanes > 0).then_some(rate)
    }

    fn measure(&mut self, now: Instant) {
        self.phase = Phase::Measure {
            last: Flow::default(),
            count: 0,
        };
        self.settle(now);
    }

    fn settle(&mut self, now: Instant) {
        self.since = later(now, SETTLE);
        self.bytes = Flow::default();
    }

    fn grow(&mut self, rate: Flow, now: Instant) {
        let from = self.lanes;
        if from >= self.limit {
            self.phase = self.rest(now);
            return;
        }
        self.untried = false;
        self.lanes = from.saturating_mul(2).min(self.limit);
        self.proven = Some(from);
        self.phase = Phase::Try {
            from,
            rate,
            count: 0,
        };
        self.settle(now);
    }

    fn rest(&mut self, now: Instant) -> Phase {
        let until = later(now, self.retry);
        self.retry = self.retry.saturating_mul(2).min(MAX_RETRY);
        Phase::Rest { until }
    }
}

/// At least 10 % faster, and not mostly at the cost of the other sources.
fn is_faster(new: Flow, old: Flow) -> bool {
    let gain = i128::from(new.lanes) - i128::from(old.lanes);
    let total = gain + i128::from(new.others) - i128::from(old.others);
    gain * 10 >= i128::from(old.lanes) && total * 2 >= gain
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Runs `lanes` for some seconds against an origin whose total rate depends on their number.
    fn run(
        control: &mut LaneControl,
        now: &mut Instant,
        seconds: u32,
        rate: impl Fn(usize) -> u64,
    ) -> Vec<usize> {
        let mut seen = Vec::new();
        for _ in 0..seconds * 10 {
            let lanes = control.poll(*now);
            if seen.last() != Some(&lanes) {
                seen.push(lanes);
            }
            *now += Duration::from_millis(100);
            control.received(rate(lanes) / 10, *now);
        }
        seen
    }

    fn each(limit: u64) -> impl Fn(usize) -> u64 {
        move |lanes| limit * u64::try_from(lanes).unwrap_or(0)
    }

    #[test]
    fn lanes_grow_while_the_whole_gets_faster() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        // 1 MB/s for each connection, 10 MB/s for all of them.
        let origin = |lanes| each(1_000_000)(lanes).min(10_000_000);
        assert_eq!(run(&mut control, &mut now, 40, origin), [2, 4, 8, 16]);
        // Tried again after one minute, then after two.
        assert_eq!(run(&mut control, &mut now, 60, origin), [16, 32, 16]);
        assert_eq!(run(&mut control, &mut now, 90, origin), [16]);

        let mut control = LaneControl::new(now);
        assert_eq!(
            run(&mut control, &mut now, 60, each(1_000_000)),
            [2, 4, 8, 16, 32, 64]
        );
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 30, |_| 5_000_000), [2, 4, 2]);
    }

    #[test]
    fn four_lanes_are_open_within_three_seconds() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 3, each(500_000)), [2, 4]);
    }

    #[test]
    fn a_helper_does_not_take_over_an_origin_with_a_fixed_total() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        // Every connection gets the same share, and another device has four.
        let share = |lanes: usize| 2_000_000 * lanes as u64 / (lanes as u64 + 4);
        assert_eq!(run(&mut control, &mut now, 40, share), [2, 4, 8]);
    }

    #[test]
    fn a_line_that_is_full_between_two_steps_is_used_fully() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        let line = |lanes| each(500_000)(lanes).min(2_900_000);
        assert_eq!(run(&mut control, &mut now, 40, line), [2, 4, 8]);
    }

    #[test]
    fn kept_lanes_are_a_new_start_until_the_origin_refuses() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now).keeping(4);
        // Nothing is gained at first, so four stay. Later eight are worth it, and are found.
        assert_eq!(run(&mut control, &mut now, 30, |_| 5_000_000), [2, 4]);
        let origin = |lanes| each(1_000_000)(lanes).min(8_000_000);
        assert_eq!(run(&mut control, &mut now, 90, origin), [4, 8, 16, 8]);

        let mut control = LaneControl::new(now).keeping(4);
        assert_eq!(run(&mut control, &mut now, 3, |_| 5_000_000), [2, 4]);
        control.throttled(None, 0, now);
        assert_eq!(control.poll(now), 2);
    }

    #[test]
    fn one_lane_can_be_the_limit_and_a_higher_one_applies_at_once() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        control.set_limit(0, now);
        assert_eq!(control.limit(), 1);
        assert_eq!(run(&mut control, &mut now, 600, each(1_000_000)), [1]);
        control.set_limit(200, now);
        assert_eq!(
            run(&mut control, &mut now, 60, each(1_000_000)),
            [1, 2, 4, 8, 16, 32, 64, 128, 200]
        );
    }

    #[test]
    fn a_lower_limit_ends_a_try() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 3, each(1_000_000)), [2, 4]);
        control.set_limit(3, now);
        assert_eq!(run(&mut control, &mut now, 60, each(1_000_000)), [2, 3]);
        control.set_limit(1, now);
        assert_eq!(control.poll(now), 1);
    }

    #[test]
    fn a_lower_limit_is_the_goal_of_a_recovery() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        run(&mut control, &mut now, 40, each(1_000_000));
        control.set_limit(16, now);
        assert_eq!(control.poll(now), 16);
        control.throttled(None, 0, now);
        assert_eq!(control.poll(now), 8);
        control.set_limit(10, now);
        assert_eq!(
            run(&mut control, &mut now, 600, each(1_000_000)),
            [8, 9, 10]
        );
        now += SAME_EVENT;
        control.throttled(None, 0, now);
        control.set_limit(2, now);
        assert_eq!(control.poll(now), 2);
        // The origin refused before, so nothing is added at once. Later the lanes grow again.
        control.set_limit(64, now);
        assert_eq!(run(&mut control, &mut now, 59, each(1_000_000)), [2]);
        run(&mut control, &mut now, 1800, each(1_000_000));
        assert_eq!(control.poll(now), 64);
    }

    #[test]
    fn a_higher_limit_does_not_shorten_the_wait_of_the_origin() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        control.set_limit(4, now);
        assert_eq!(run(&mut control, &mut now, 30, each(1_000_000)), [2, 4]);
        control.throttled(Some(Duration::from_mins(1)), 4, now);
        control.set_limit(64, now);
        assert_eq!(run(&mut control, &mut now, 59, each(1_000_000)), [4]);
    }

    #[test]
    fn kept_lanes_stay_within_the_limit() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now).keeping(4);
        control.set_limit(3, now);
        assert_eq!(run(&mut control, &mut now, 60, |_| 5_000_000), [2, 3]);
        control.set_limit(1, now);
        assert_eq!(run(&mut control, &mut now, 60, |_| 5_000_000), [1]);
    }

    #[test]
    fn a_busy_origin_halves_the_lanes_once() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        run(&mut control, &mut now, 40, |lanes| {
            each(1_000_000)(lanes).min(10_000_000)
        });
        assert_eq!(control.poll(now), 16);
        let wait = Duration::from_secs(20);
        for _ in 0..16 {
            control.throttled(Some(wait), 0, now);
        }
        assert_eq!(control.poll(now), 8);
        assert_eq!(control.blocked_until(), Some(now + wait));
        // One lane a minute from the moment the origin accepts requests again.
        assert_eq!(run(&mut control, &mut now, 79, each(1_000_000)), [8]);
        assert_eq!(
            run(&mut control, &mut now, 119, each(1_000_000)),
            [8, 9, 10]
        );
        now += Duration::from_mins(1);
        // Only the last lane was too many. If not, half of them go.
        control.throttled(None, 0, now);
        assert_eq!(control.poll(now), 9);
        now += SAME_EVENT;
        control.throttled(None, 0, now);
        assert_eq!(control.poll(now), 4);
        // One lane is the least, and it stays alone for a while too.
        let mut control = LaneControl::new(now);
        control.throttled(None, 0, now);
        now += SAME_EVENT;
        control.throttled(None, 0, now);
        assert_eq!(run(&mut control, &mut now, 59, each(1_000_000)), [1]);
    }

    #[test]
    fn a_refusal_costs_no_lane_that_is_served() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 3, each(1_000_000)), [2, 4]);
        let wait = Some(Duration::from_mins(1));
        control.throttled(wait, 3, now);
        assert_eq!(control.poll(now), 3);
        // One of the three had no answer yet, and is refused too.
        control.throttled(wait, 2, now);
        assert_eq!(control.poll(now), 2);

        // A request beyond the lanes is refused, while all of them are served.
        let mut control = LaneControl::new(now);
        run(&mut control, &mut now, 40, |lanes| {
            each(1_000_000)(lanes).min(10_000_000)
        });
        assert_eq!(control.poll(now), 16);
        control.throttled(wait, 16, now);
        assert_eq!(control.poll(now), 16);
    }

    /// Runs against an origin that accepts `limit` connections, and refuses each other one again
    /// and again, as often as its `Retry-After` of one second allows. Returns the lanes at the
    /// start of each event of refusals with its time in seconds, and the number of refusals.
    fn refused(
        control: &mut LaneControl,
        now: &mut Instant,
        seconds: u64,
        limit: usize,
    ) -> (Vec<(u64, usize)>, usize) {
        let (mut events, mut count, mut last) = (Vec::new(), 0, None);
        for second in 0..seconds {
            for part in 0..10 {
                let lanes = control.poll(*now);
                let excess = lanes.saturating_sub(limit);
                if excess > part {
                    if last.is_none_or(|last| last + 2 < second) {
                        events.push((second, lanes));
                    }
                    last = Some(second);
                    count += excess.div_ceil(10);
                    control.throttled(Some(Duration::from_secs(1)), 0, *now);
                }
                *now += Duration::from_millis(100);
                control.received(each(100_000)(lanes.min(limit)), *now);
            }
        }
        (events, count)
    }

    #[test]
    fn steady_refusals_halve_the_lanes_until_they_stop() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        run(&mut control, &mut now, 30, each(1_000_000));
        assert_eq!(control.poll(now), DEFAULT_MAX_LANES);
        let (_, count) = refused(&mut control, &mut now, 20, 5);
        assert_eq!(control.poll(now), 4);
        assert!(count < 700, "{count} refusals");
        // Later only the lane that is one too many meets the limit.
        let (events, count) = refused(&mut control, &mut now, 600, 5);
        assert!(events.iter().all(|&(_, lanes)| lanes <= 10), "{events:?}");
        assert!(events.len() <= 4 && count <= 8, "{events:?}, {count}");
        assert_eq!(control.poll(now), 5);
    }

    #[test]
    fn no_lane_is_added_before_the_origin_accepts_requests_again() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 5, each(1_000_000)), [2, 4]);
        control.throttled(Some(Duration::from_secs(1)), 0, now);
        // A second lane was refused at the same time, and is told to wait for longer.
        let wait = Duration::from_mins(5);
        control.throttled(Some(wait), 0, now);
        assert_eq!(control.blocked_until(), Some(now + wait));
        assert_eq!(run(&mut control, &mut now, 300, each(1_000_000)), [2]);
        assert_eq!(run(&mut control, &mut now, 5, each(1_000_000)), [2, 4]);
    }

    #[test]
    fn a_known_limit_is_tried_less_and_less_often() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        let (events, _) = refused(&mut control, &mut now, 3600, 5);
        assert!(events.iter().all(|&(_, lanes)| lanes == 8), "{events:?}");
        let times = events.iter().map(|&(time, _)| time);
        let gaps: Vec<u64> = times
            .clone()
            .zip(times.skip(1))
            .map(|(a, b)| b - a)
            .collect();
        // Each try takes some seconds of measurements after the wait.
        let waits = [60, 120, 240, 480, 600, 600, 600, 600];
        assert!(gaps.len() >= 6, "{gaps:?}");
        for (gap, wait) in gaps.iter().zip(waits) {
            assert!((wait..wait + 20).contains(gap), "{gaps:?}");
        }
    }

    #[test]
    fn lanes_do_not_take_the_downlink_from_helpers() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        // 30 MB/s, shared evenly with eight helpers.
        for _ in 0..300 {
            let lanes = u64::try_from(control.poll(now)).unwrap_or(0);
            assert!(lanes <= 4);
            now += Duration::from_millis(100);
            let own = 3_000_000 * lanes / (lanes + 8);
            control.received(own, now);
            control.received_elsewhere(3_000_000 - own, now);
        }
        assert_eq!(control.poll(now), 2);
    }

    #[test]
    fn a_restart_drops_the_try_under_way() {
        let mut now = Instant::now();
        let mut control = LaneControl::new(now);
        assert_eq!(run(&mut control, &mut now, 5, each(1_000_000)), [2, 4]);
        control.restart(now);
        assert_eq!(control.poll(now), 2);
        // Without any data there is nothing to compare.
        assert_eq!(run(&mut control, &mut now, 30, |_| 0), [2]);
        assert_eq!(run(&mut control, &mut now, 5, each(1_000_000)), [2, 4]);
    }
}
