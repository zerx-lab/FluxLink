//! Lets helpers work only while they make the download faster.
//!
//! A helper that joins a full downlink sends in vain, however fast it looks: it takes the rate
//! from the others. So every new helper is a spare first. Some of them start, and the total rate
//! must rise by what they deliver before more follow. How many start depends on what is missing:
//!
//! - The host knows how fast this network was before. That says how much room there is at least.
//!   Only a rate that helpers did not raise says that there is none.
//! - Otherwise one starts, then as many as may double the present rate, as long as all of them
//!   add up.
//! - Once some do not, only those that fill the rest stay. If none does, another one tries, since
//!   the first may only share a line with this device. After that nobody else starts. Later a
//!   single one tries again, see [`Trial`](super::trial::Trial).

use std::cmp::Reverse;
use std::time::{Duration, Instant};

use super::gauge::{Window, later, time_for};
use super::trial::{is_noise, is_useful, is_useless, square};
use super::{Duty, Planner, SourceId};

/// Helpers start only if this much time is left at the present rate.
const WORTH_HELP: Duration = Duration::from_secs(10);
/// Skipped after the download or some helpers start, while rates settle.
const SETTLE: Duration = Duration::from_secs(1);
/// Length of the time before and after helpers start that is compared.
const LOOK: Duration = Duration::from_secs(3);
/// The same if there is no doubt that all of them are useful.
const GLANCE: Duration = Duration::from_secs(1);
/// Helpers do not start this soon after local sources changed, for at most [`UNSTEADY`].
const STEADY: Duration = Duration::from_secs(2);
const UNSTEADY: Duration = Duration::from_secs(7);
/// Longest wait for this device to find out how fast it is by itself.
const CLIMB: Duration = Duration::from_secs(30);
/// Longest wait for the first bytes of helpers, and for a clear result.
const LATE: Duration = Duration::from_secs(6);
const LONG_LOOK: Duration = Duration::from_secs(8);
/// Percentage of the total rate that helpers must deliver to be told from noise.
const CLEAR_SHARE: i128 = 20;
/// Longest wait for the comparison to decide about helpers.
const VERDICT: Duration = Duration::from_secs(60);
/// So many groups in a row must bring nothing before the downlink counts as full.
const MISSES: u32 = 2;
/// The network may be faster than it was before. So even at that rate, one helper tries then.
const DOUBT: Duration = Duration::from_secs(30);

/// How fast a network was, for [`Planner::expect_downlink`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Downlink {
    /// In bytes per second.
    pub rate: u64,
    /// Helpers brought nothing at this rate. Otherwise it is only the highest one so far, and
    /// maybe the origin gave no more.
    pub full: bool,
}

#[derive(Debug)]
enum Stage {
    /// Watches the rates until more helpers may start.
    Look,
    /// These have started. Before that, the rates were `base`.
    Wave {
        ids: Vec<SourceId>,
        base: Window,
        since: Instant,
        /// When all of them delivered.
        ripe: Option<Instant>,
    },
    /// Whether the last ones are useful could not be seen. The comparison decides, since then.
    Doubt(Instant),
    /// More helpers bring nothing.
    Full,
}

#[derive(Debug)]
pub(super) struct Growth {
    stage: Stage,
    /// Start of the present [`Stage::Look`], at first of the first local request.
    since: Option<Instant>,
    /// Groups in a row that brought nothing.
    misses: u32,
    /// What the downlink carries, as far as is known. The rate is 0 if nothing is.
    downlink: Downlink,
    /// The same before a single helper started to find out whether that still holds.
    doubted: Option<Downlink>,
    /// The same as the host said, and whether helpers showed that it is wrong.
    expected: Downlink,
    refuted: bool,
    /// The highest total rate that lasted, and the last one that helpers did not raise.
    best: u64,
    filled: u64,
    /// When the first local request was sent.
    began: Option<Instant>,
    /// At about [`Self::downlink`], so nobody starts.
    holds: bool,
    /// More local lanes may still fill the downlink.
    climbs: bool,
    /// How many more helpers the host should find.
    wanted: usize,
}

impl Growth {
    pub(super) fn new() -> Self {
        Self {
            stage: Stage::Look,
            since: None,
            misses: 0,
            downlink: Downlink::default(),
            doubted: None,
            expected: Downlink::default(),
            refuted: false,
            best: 0,
            filled: 0,
            began: None,
            holds: false,
            climbs: false,
            wanted: 0,
        }
    }

    /// The first local request is sent.
    pub(super) fn begin(&mut self, now: Instant) {
        self.since.get_or_insert(now);
        self.began.get_or_insert(now);
    }

    /// The host has found a helper.
    pub(super) fn supply(&mut self) {
        if self.wanted != usize::MAX {
            self.wanted = self.wanted.saturating_sub(1);
        }
    }

    /// Whether the host should find all helpers there are.
    pub(super) fn wants_all(&self) -> bool {
        self.wanted == usize::MAX
    }

    /// Whether the rates must be looked at from time to time, though nothing else happens.
    pub(super) fn is_open(&self) -> bool {
        !matches!(self.stage, Stage::Full)
    }

    /// Whether the comparison has to decide about helpers that started, for less than `span`.
    pub(super) fn doubts_since(&self, now: Instant, span: Duration) -> bool {
        matches!(self.stage, Stage::Doubt(since) if now < later(since, span))
    }

    fn look(&mut self, now: Instant) {
        self.stage = Stage::Look;
        self.since = Some(now);
    }

    /// One helper may find out whether there is room by now.
    pub(super) fn retry(&mut self, now: Instant) {
        self.try_one();
        self.look(now);
    }

    /// The next group is a single helper, and if that brings nothing, there is no second try.
    fn try_one(&mut self) {
        self.misses = MISSES - 1;
        let known = std::mem::take(&mut self.downlink);
        if known.full {
            self.doubted = Some(known);
        }
    }

    /// The helpers that work are useful.
    pub(super) fn trust(&mut self, now: Instant) {
        self.doubted = None;
        match self.stage {
            Stage::Doubt(_) => {
                self.misses = 0;
                self.look(now);
            }
            // The rates of the last seconds lack those that were stopped.
            Stage::Look if self.since.is_some() => self.look(now),
            _ => {}
        }
    }

    /// More helpers bring nothing at this total rate.
    pub(super) fn fill(&mut self, total: i128) {
        self.stage = Stage::Full;
        self.doubted = None;
        self.filled = u64::try_from(total).unwrap_or(0);
        // A little more was a boost or noise. Much more shows that something else is the limit now.
        if !is_below(self.filled, self.best, 75) {
            self.best = self.filled;
        }
        self.downlink = Downlink {
            rate: self.filled,
            full: true,
        };
        self.refuted |= is_below(self.filled, self.expected.rate, 90);
        self.wanted = 0;
    }

    /// The rates fell or the origin failed, so there may be room. While the origin is `down`, there
    /// is nothing to look at. Otherwise the look goes on, or an origin that drops a connection
    /// every few seconds would keep all others waiting.
    pub(super) fn reopen(&mut self, down: bool, now: Instant) {
        self.misses = 0;
        if let Some(known) = self.doubted.take() {
            // The helper that was to find out has no result.
            self.downlink = known;
        }
        if down || !matches!(self.stage, Stage::Look) {
            self.look(now);
        }
    }
}

/// `part` of `whole` in percent.
fn is_below(part: u64, whole: u64, percent: u128) -> bool {
    u128::from(part) * 100 < u128::from(whole) * percent
}

impl Planner {
    /// Tells how fast this network was before, from [`Self::downlink`] of earlier downloads.
    /// Helpers then start sooner if much of that is missing. They do not start if this device
    /// reaches it alone and the downlink was [full](Downlink::full). A wrong value costs some
    /// seconds, but no more.
    pub fn expect_downlink(&mut self, downlink: Downlink) {
        self.growth.expected = downlink;
        self.growth.downlink = downlink;
    }

    /// Tells whether this device may still get faster by itself, from
    /// [`LaneControl::is_climbing`](crate::lanes::LaneControl::is_climbing). No helper starts
    /// meanwhile: it would take the room that more lanes are about to fill.
    pub fn set_climbing(&mut self, climbs: bool) {
        self.growth.climbs = climbs;
    }

    /// What to expect of this network next time. The host should keep it for each network. `None`
    /// until something is known.
    #[must_use]
    pub fn downlink(&self) -> Option<Downlink> {
        let growth = &self.growth;
        let mut expected = growth.expected;
        if growth.refuted {
            // It may have been the origin that was slow, so do not forget it at once.
            expected = Downlink {
                rate: expected.rate / 4 * 3,
                full: false,
            };
        }
        let rate = growth.best.max(expected.rate);
        let full = !is_below(growth.filled, rate, 90)
            || (expected.full && !is_below(expected.rate, rate, 90));
        (rate > 0).then_some(Downlink { rate, full })
    }

    /// How many more helpers the host should find and [add](Self::add) now. [`usize::MAX`] stands
    /// for all there are, while the origin does not deliver.
    #[must_use]
    pub fn helpers_wanted(&self) -> usize {
        if self.finished() {
            0
        } else {
            self.growth.wanted
        }
    }

    /// Whether more helpers would bring nothing, as far as is known: the downlink is full, or
    /// something else that all sources share.
    #[must_use]
    pub fn is_full(&self) -> bool {
        self.growth.holds || matches!(self.growth.stage, Stage::Full)
    }

    /// Whether helpers that have just started are being measured.
    pub(super) fn is_growing(&self) -> bool {
        matches!(self.growth.stage, Stage::Wave { .. })
    }

    /// The origin does not deliver, so all helpers work.
    pub(super) fn want_all(&mut self) {
        self.growth.wanted = usize::MAX;
        self.growth.holds = false;
    }

    /// A helper is gone that delivered at `rate`. The rates before that say nothing now.
    pub(super) fn disturb_growth(&mut self, id: SourceId, rate: u64, now: Instant) {
        let Stage::Wave { ids, .. } = &mut self.growth.stage else {
            return;
        };
        let member = ids.contains(&id);
        ids.retain(|&other| other != id);
        let ids = std::mem::take(ids);
        let group = self.rate_of_all(&ids);
        if ids.is_empty() || (!member && 2 * i128::from(rate) > group) {
            self.growth.look(now);
        } else if let Stage::Wave { ids: kept, .. } = &mut self.growth.stage {
            *kept = ids;
        }
    }

    fn rate_of_all(&self, ids: &[SourceId]) -> i128 {
        let rate = |id| self.sources.get(id).and_then(|source| source.meter.rate());
        ids.iter().filter_map(rate).map(i128::from).sum()
    }

    /// Helpers that could start, the fastest first and those never tried last.
    pub(super) fn reserve(&self) -> Vec<(Option<u64>, SourceId)> {
        let idle = |duty| matches!(duty, Duty::Pauses | Duty::Spares);
        let idle = self.sources.iter().filter(|(_, source)| idle(source.duty));
        let mut idle: Vec<_> = idle
            .map(|(&id, source)| (source.meter.rate(), id))
            .collect();
        idle.sort_unstable_by_key(|&(rate, id)| (Reverse(rate), id));
        idle
    }

    /// Lets some helpers start, those never tried first and then those paused for longest.
    fn admit(&mut self, count: usize) -> Vec<SourceId> {
        let paused = |id: &SourceId| self.sources.get(id).and_then(|source| source.paused);
        let mut ids: Vec<_> = self.reserve().into_iter().map(|(_, id)| id).collect();
        ids.sort_by_key(paused);
        ids.truncate(count);
        for id in &ids {
            if let Some(source) = self.sources.get_mut(id) {
                source.resume();
            }
        }
        self.changed |= !ids.is_empty();
        ids
    }

    /// Takes the next step. Returns whether helpers are being measured, so that no comparison may
    /// start.
    pub(super) fn grow(&mut self, now: Instant) -> bool {
        // A burst at the start does not last.
        let lasts = |began| now >= later(began, SETTLE + LOOK);
        if self.growth.began.is_some_and(lasts)
            && let Some(recent) = self.gauge.window(now.checked_sub(LOOK).unwrap_or(now))
        {
            let total = u64::try_from(recent.total()).unwrap_or(0);
            self.growth.best = self.growth.best.max(total);
        }
        match &self.growth.stage {
            Stage::Look => self.look_for_room(now),
            Stage::Wave { .. } => self.judge_wave(now),
            Stage::Doubt(since) => {
                if now >= later(*since, VERDICT) {
                    // Too little is left for a comparison, so be careful.
                    self.growth.misses = 1;
                    self.growth.look(now);
                }
            }
            Stage::Full => {}
        }
        self.is_growing()
    }

    fn look_for_room(&mut self, now: Instant) {
        self.growth.wanted = 0;
        self.growth.holds = false;
        let Some(since) = self.growth.since else {
            return;
        };
        let recent = now.checked_sub(LOOK).unwrap_or(now);
        let Some(base) = self.gauge.window(later(since, SETTLE).max(recent)) else {
            return;
        };
        let rate = u64::try_from(base.total()).unwrap_or(0);
        if rate == 0 || time_for(self.pool.left_bytes(), rate) < WORTH_HELP {
            return;
        }
        let Downlink { rate: known, full } = self.growth.downlink;
        if is_below(known, rate, 90) || (!full && !is_below(rate, known, 90)) {
            // As fast as ever before, so nothing is known about the limit.
            self.growth.downlink = Downlink::default();
        } else if !is_below(rate, known, 90) {
            if now < later(since, DOUBT) {
                self.growth.holds = true;
                return;
            }
            self.growth.try_one();
        }
        if self.growth.climbs && now < later(since, CLIMB) {
            return;
        }
        let count = self.wave_size(rate);
        // Connecting takes a while, so ask for them before it is their turn.
        let found = self.reserve().len();
        self.growth.wanted = count.saturating_sub(found);
        if found == 0 {
            return;
        }
        let sure = is_below(rate, self.growth.downlink.rate, 70);
        // What lanes did before they changed says nothing about the rate they reach.
        let settled = now >= later(self.trial.unsettled, STEADY);
        let steady = settled && 10 * base.drift.abs() <= base.total();
        if sure || (steady && now >= later(since, LOOK)) || now >= later(since, UNSTEADY) {
            self.start_wave(base, count, now);
        }
    }

    /// How many helpers fill what is missing at the present total rate.
    fn wave_size(&self, total: u64) -> usize {
        let working = self.sources.values().filter(|source| source.is_helper());
        let rates = working.filter(|source| source.duty == Duty::Works);
        let rates = rates.filter_map(|source| source.meter.rate());
        let (sum, count) = rates.fold((0_u64, 0_u64), |(sum, count), rate| {
            (sum.saturating_add(rate), count + 1)
        });
        let each = sum.checked_div(count);
        let room = self.growth.downlink.rate.saturating_sub(total);
        if self.growth.misses > 0 || (room == 0 && each.is_none()) {
            return 1;
        }
        let room = if room == 0 { total } else { room };
        // Without a better guess, a helper is as fast as this device.
        let each = each.unwrap_or(total).max(1);
        usize::try_from(room.div_ceil(each))
            .unwrap_or(usize::MAX)
            .max(1)
    }

    fn start_wave(&mut self, base: Window, count: usize, now: Instant) {
        let works = |duty| matches!(duty, Duty::Works);
        let mut sources = self.sources.values();
        if !sources.any(|source| source.is_helper() && works(source.duty)) {
            let alone = u64::try_from(base.total()).unwrap_or(0);
            self.trial.alone = self.trial.alone.max(alone);
        }
        let ids = self.admit(count);
        self.growth.stage = Stage::Wave {
            ids,
            base,
            since: now,
            ripe: None,
        };
    }

    fn judge_wave(&mut self, now: Instant) {
        let Stage::Wave {
            ids,
            base,
            since,
            ripe,
        } = &mut self.growth.stage
        else {
            return;
        };
        let (base, since) = (*base, *since);
        if self.growth.climbs && self.trial.unsettled > since {
            // This device got more lanes after all. They come first, and what they add must not
            // count for these helpers.
            let ids = std::mem::take(ids);
            self.withdraw(ids, now);
            self.growth.look(now);
            return;
        }
        let delivers = |id: &SourceId| {
            let source = self.sources.get(id);
            source.is_some_and(|source| source.last_data.is_some_and(|last| last > since))
        };
        if ripe.is_none() && (ids.iter().all(delivers) || now >= later(since, LATE)) {
            *ripe = Some(now);
        }
        let Some(ripe) = *ripe else {
            return;
        };
        let ids: Vec<_> = ids.iter().copied().filter(delivers).collect();
        let start = later(ripe, SETTLE);
        if now < later(start, GLANCE) {
            return;
        }
        if ids.is_empty() {
            // They may still come, but others must not wait for them.
            self.growth.look(now);
            return;
        }
        let Some(after) = self.gauge.window(start) else {
            return;
        };
        let group = self.rate_of_all(&ids);
        let gain = after.total() - base.total();
        let error = base.error.saturating_add(after.error);
        let clear = !is_noise(gain, error);
        // Nobody brings more than it delivers. The rest comes from earlier helpers that still speed up.
        let others = base.helpers > 0 && 2 * gain > 3 * group;
        if clear && !others && 20 * gain >= 17 * group {
            self.pass(after, now);
            return;
        }
        if now < later(start, LOOK) {
            return;
        }
        // An origin that swings shows as a drift.
        let doubt = error + square(2 * base.drift) + square(2 * after.drift);
        let missing = 17 * group - 20 * gain;
        let short =
            |doubt: i128| missing > 0 && square(missing) >= doubt.saturating_mul(square(40));
        if is_useless(gain.abs(), group, doubt, 3) {
            let kept = self.keep_for(ids, if clear { gain } else { 0 }, now);
            self.stop_growth(kept, if kept { after } else { base }, now);
        } else if clear && is_useful(gain, group) {
            if short(doubt) {
                let kept = self.keep_for(ids, gain, now);
                self.stop_growth(kept, after, now);
            } else if (others || (base.helpers > 0 && base.drift > 0 && short(error)))
                && self.pays_to_stop(u64::try_from(group).unwrap_or(0), after)
            {
                // Earlier helpers were still speeding up, so the gain may be theirs.
                self.doubt(now);
            } else {
                self.pass(after, now);
            }
        } else if now >= later(start, LONG_LOOK) {
            let small = 100 * group < CLEAR_SHARE * after.total();
            if small && self.enlarge_wave(now) {
                return;
            }
            if self.pays_to_stop(u64::try_from(group).unwrap_or(0), after) {
                self.doubt(now);
            } else if is_useful(gain, group) {
                // The comparison would come too late, so what was seen has to do.
                self.pass(after, now);
            } else {
                let kept = self.keep_for(ids, 0, now);
                self.stop_growth(kept, base, now);
            }
        }
    }

    /// Lets the comparison decide about the helpers that started last.
    fn doubt(&mut self, now: Instant) {
        self.growth.stage = Stage::Doubt(now);
        self.growth.wanted = 0;
        self.review_now(now);
    }

    fn stop_growth(&mut self, kept: bool, rates: Window, now: Instant) {
        self.miss(kept, rates, now);
        // Earlier ones may have seemed useful only because this device was still speeding up, so
        // they are compared next.
        self.review_now(now);
    }

    /// Helpers were paused, except some that are `kept` because they fill the rest of the
    /// downlink. If there are none, one that was never tried may still bring something.
    pub(super) fn miss(&mut self, kept: bool, rates: Window, now: Instant) {
        self.growth.misses = self.growth.misses.saturating_add(1);
        let mut sources = self.sources.values();
        let untried = sources.any(|source| source.duty == Duty::Spares);
        if kept || !untried || self.growth.misses >= MISSES {
            self.filled(rates, now);
        } else {
            self.settle(now);
            self.growth.look(now);
        }
    }

    /// All of them add up, so more may follow.
    fn pass(&mut self, rates: Window, now: Instant) {
        self.proven(rates, now);
        self.growth.misses = 0;
        self.growth.look(now);
        let total = u64::try_from(rates.total()).unwrap_or(0);
        let known = self.growth.downlink.rate;
        if (known == 0 || is_below(total, known, 90))
            && time_for(self.pool.left_bytes(), total) >= WORTH_HELP
            && !self.growth.climbs
        {
            let count = self.wave_size(total);
            let found = self.reserve().len();
            self.growth.wanted = count.saturating_sub(found);
            if found > 0 {
                self.start_wave(rates, count, now);
            }
        }
    }

    /// Takes helpers back before anything is known about them.
    fn withdraw(&mut self, ids: Vec<SourceId>, now: Instant) {
        for id in ids {
            if let Some(source) = self.sources.get_mut(&id)
                && source.duty == Duty::Works
            {
                source.duty = Duty::Spares;
                self.halt(id, now);
            }
        }
        self.changed = true;
    }

    /// The result is lost in the noise. More helpers make a larger difference. Returns whether
    /// there are any.
    fn enlarge_wave(&mut self, now: Instant) -> bool {
        let Stage::Wave { ids, .. } = &self.growth.stage else {
            return false;
        };
        let more = self.admit(ids.len());
        let any = !more.is_empty();
        if any
            && let Stage::Wave {
                ids, since, ripe, ..
            } = &mut self.growth.stage
        {
            ids.extend(more);
            (*since, *ripe) = (now, None);
        }
        any
    }
}
