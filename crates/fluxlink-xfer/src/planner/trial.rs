//! Finds out whether the helpers that work still make the download faster.
//!
//! That depends mostly on what is left of the downlink. If there is room, every helper adds its
//! rate. So it is enough to stop a few of them, the slowest first, and to see whether the total
//! rate falls:
//!
//! - It falls by what they delivered: all helpers are useful. They are back after some seconds.
//! - Others make up for them: they stay paused, and twice as many are stopped next. This costs
//!   no time, since the total rate has not changed.
//!
//! A helper kept in error costs only traffic, one paused in error costs time. So only a pause
//! needs proof. If the rate was not steady, the helpers return first, and the mean of the rates
//! before and after the stop is compared, for up to [`ROUNDS`] stops.

use std::time::{Duration, Instant};

use super::gauge::{Window, bytes_in, later};
use super::{Duty, FLOW_GAP, Planner, Source, SourceId};

/// Length of a stop, and of the time before and after that it is compared with.
const PART: Duration = Duration::from_secs(5);
/// Skipped after helpers stop and after they are back, while rates settle.
const SETTLE: Duration = Duration::from_secs(1);
/// A stop ends this soon if nothing makes up for the stopped helpers.
const SHORT_STOP: Duration = Duration::from_secs(3);
/// A stop lasts up to this long while the other sources still speed up.
const LONG_STOP: Duration = Duration::from_secs(12);
/// No comparison this soon after local sources changed. Longer than one measurement of
/// [`LaneControl`](crate::lanes::LaneControl), so that it finds the best number of lanes first.
const STEADY: Duration = Duration::from_secs(6);
/// Longest wait for helpers to complete the block they are sending.
const DRAIN: Duration = Duration::from_secs(10);
/// Longest wait for late helpers, before a comparison and after a stop.
const LATE: Duration = Duration::from_secs(6);
/// Percentage of the total rate that is stopped first. Less would be lost in the noise.
const FIRST_SHARE: i128 = 10;
/// A stop costs about five seconds of what the helpers deliver. That may be 2 % of the time that
/// is left, so there must be this much left at their rate.
const PAYBACK: Duration = Duration::from_secs(250);
/// The same if the helpers seem to bring nothing, so that a stop will hardly cost anything.
const SAFE_PAYBACK: Duration = Duration::from_secs(50);
/// Nothing is gained from a comparison this close to the end.
const ENDING: Duration = Duration::from_secs(20);
/// Most stops for one decision.
const ROUNDS: i128 = 3;
/// Between two of the first stops, so that a regular swing does not look the same at both.
const GAP: Duration = Duration::from_secs(7);
/// At least this long between two comparisons, and before paused helpers are tried again.
const PAUSE: Duration = Duration::from_mins(1);
/// Each fruitless try doubles [`PAUSE`] up to this.
const MAX_PAUSE: Duration = Duration::from_mins(10);
/// Useful helpers are judged again after this long.
const REVIEW: Duration = Duration::from_mins(5);
/// Present rates are taken over this long.
const RECENT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Watch,
    /// The stopped helpers complete their current blocks, since the given time.
    Drain(Instant),
    /// They deliver nothing.
    Silent(Instant),
    /// They start again.
    Return(Instant),
    /// Everything runs as before the stop.
    Full(Instant),
    /// Everything runs until the same helpers stop again.
    Rest(Instant),
}

/// The sum of what several stops showed, in bytes per second.
#[derive(Debug, Clone, Copy, Default)]
struct Evidence {
    rounds: i128,
    /// How much slower the download was without the stopped helpers.
    gain: i128,
    gain_squares: i128,
    /// Squared standard errors of the gains.
    error: i128,
}

impl Evidence {
    fn add(&mut self, gain: i128, error: i128) {
        self.rounds += 1;
        self.gain = self.gain.saturating_add(gain);
        self.gain_squares = self.gain_squares.saturating_add(square(gain));
        self.error = self.error.saturating_add(error);
    }

    /// The mean gain, and its squared standard error. That is at least what the rounds differ by.
    fn mean(&self) -> (i128, i128) {
        let rounds = self.rounds.max(1);
        let mean = self.gain / rounds;
        let spread = self.gain_squares - rounds.saturating_mul(square(mean));
        let spread = spread.max(0) / (rounds * (rounds - 1).max(1));
        (mean, spread.max(self.error / (rounds * rounds)))
    }
}

pub(super) fn square(value: i128) -> i128 {
    value.saturating_mul(value)
}

/// Helpers are useful if the total rate falls by at least 30 % of theirs.
pub(super) fn is_useful(gain: i128, group: i128) -> bool {
    10 * gain >= 3 * group
}

/// Less than two standard errors.
pub(super) fn is_noise(gain: i128, error: i128) -> bool {
    square(gain) <= error.saturating_mul(4)
}

/// Whether the gain is below that limit by more than some standard errors.
pub(super) fn is_useless(gain: i128, group: i128, error: i128, errors: i128) -> bool {
    let margin = 3 * group - 10 * gain;
    margin > 0 && square(margin) >= error.saturating_mul(square(10 * errors))
}

#[derive(Debug)]
pub(super) struct Trial {
    phase: Phase,
    /// Rate of the stopped helpers, and their least percentage of the total rate.
    group: i128,
    share: i128,
    before: Option<Window>,
    silent: Option<Window>,
    evidence: Evidence,
    judged_at: Option<Instant>,
    /// No comparison before this.
    review_at: Instant,
    /// How soon after the last comparison a change may bring the next one.
    spacing: Duration,
    /// When paused helpers are tried again, and how long the next pause is.
    retry_at: Option<Instant>,
    pause: Duration,
    /// The highest rates at which there was still room for all helpers.
    room: Option<Window>,
    /// The rates without the helpers that are paused.
    enough: Option<Window>,
    /// The rate of this device when helpers joined, maybe before the gauge had a whole sample.
    pub(super) alone: u64,
    /// A new helper delivers since the last comparison.
    pub(super) arrived: bool,
    /// When stopped helpers were last put back to work.
    returned: Option<Instant>,
    /// Last time the local sources changed or failed, or paused helpers came back.
    pub(super) unsettled: Instant,
}

impl Trial {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            phase: Phase::Watch,
            group: 0,
            share: FIRST_SHARE,
            before: None,
            silent: None,
            evidence: Evidence::default(),
            judged_at: None,
            review_at: now,
            spacing: PAUSE,
            retry_at: None,
            pause: PAUSE,
            room: None,
            enough: None,
            alone: 0,
            arrived: false,
            returned: None,
            unsettled: now,
        }
    }

    /// When to look at the comparison again, if the usual interval is too long.
    pub(super) fn deadline(&self) -> Option<Instant> {
        match self.phase {
            Phase::Watch => self.retry_at,
            Phase::Drain(since) => Some(later(since, DRAIN)),
            Phase::Silent(since) => Some(later(since, SHORT_STOP)),
            Phase::Return(since) => Some(later(since, LATE)),
            Phase::Full(since) => Some(later(since, PART)),
            Phase::Rest(since) => Some(later(since, GAP)),
        }
    }

    /// Something changed that may reverse the last decision.
    fn review_soon(&mut self) {
        if let Some(last) = self.judged_at {
            self.review_at = self.review_at.min(later(last, self.spacing));
        }
    }
}

impl Planner {
    /// Whether some helpers are stopped, or just back, to measure what they bring. Local
    /// connections should not be added or removed meanwhile, which would end the comparison.
    #[must_use]
    pub fn is_comparing(&self) -> bool {
        self.trial.phase != Phase::Watch
    }

    /// How much time must be left for a stop at these rates.
    fn payback(&self, rates: Window) -> Duration {
        // The last stop cost nothing, or this device lost at least half of what helpers brought.
        let added = rates.total() - i128::from(self.gauge.alone.max(self.trial.alone));
        if self.trial.share > FIRST_SHARE || 2 * added <= rates.helpers {
            SAFE_PAYBACK
        } else {
            PAYBACK
        }
    }

    /// Whether a comparison keeps this helper from starting.
    pub(super) fn holds(&self, source: &Source) -> bool {
        match self.trial.phase {
            Phase::Watch => false,
            // A new helper would add to the rate of the others.
            Phase::Drain(_) | Phase::Silent(_) => source.tested || source.delivered == 0,
            Phase::Return(_) | Phase::Full(_) | Phase::Rest(_) => {
                !source.tested && source.delivered == 0
            }
        }
    }

    /// Ends a running comparison without a result. It has cost some time, so the next one waits.
    pub(super) fn interrupt(&mut self, now: Instant) {
        if self.is_comparing() {
            self.end_comparison(now);
            self.trial.review_at = later(now, self.trial.spacing);
        }
    }

    fn end_comparison(&mut self, now: Instant) {
        self.changed = true;
        self.trial.returned = Some(now);
        self.trial.phase = Phase::Watch;
        self.trial.share = FIRST_SHARE;
        self.trial.evidence = Evidence::default();
        for source in self.sources.values_mut() {
            source.tested = false;
        }
    }

    /// The local sources changed, so rates before and after now cannot be compared.
    pub(super) fn unsettle(&mut self, now: Instant) {
        self.trial.unsettled = now;
        self.interrupt(now);
    }

    /// A helper failed or left that delivered at `rate`.
    pub(super) fn lose_helper(&mut self, id: SourceId, tested: bool, rate: u64, now: Instant) {
        self.disturb_growth(id, rate, now);
        let returns = matches!(
            self.trial.phase,
            Phase::Return(_) | Phase::Full(_) | Phase::Rest(_)
        );
        // Those that are stopped need not deliver, and one among many others changes little.
        if (tested && returns) || (!tested && 2 * i128::from(rate) > self.trial.group) {
            self.interrupt(now);
        }
    }

    /// Lets all paused helpers work, and with `spares` also those that never did. Returns whether
    /// there were any.
    fn resume_paused(&mut self, spares: bool, now: Instant) -> bool {
        let mut any = false;
        for source in self.sources.values_mut() {
            any |= (spares || source.duty == Duty::Pauses) && source.resume();
        }
        self.trial.retry_at = None;
        self.trial.enough = None;
        if any {
            self.changed = true;
            self.trial.unsettled = now;
            self.trial.review_at = now;
        }
        any
    }

    /// Puts all helpers back to work, since the origin does worse than before.
    pub(super) fn recall(&mut self, now: Instant) {
        self.interrupt(now);
        let down = self.is_origin_down(now);
        self.growth.reopen(down, now);
        if down {
            self.want_all();
        }
        if self.resume_paused(down, now) {
            self.trial.pause = PAUSE;
            let last = self.trial.judged_at.unwrap_or(now);
            self.trial.review_at = later(last, PAUSE);
        }
    }

    /// A working helper that delivered at `rate` is gone for good. The fastest others that make up
    /// for most of it take its place, and if that leaves room, more follow. They had to share a
    /// full downlink when they were measured, so they are faster than they seem. One that was not
    /// counts as just as fast.
    pub(super) fn replace_helper(&mut self, rate: u64, now: Instant) {
        self.changed = true;
        self.growth.reopen(false, now);
        let reserve = self.reserve();
        if reserve.is_empty() {
            // The host has to find another one.
            return;
        }
        self.interrupt(now);
        let mut covered = 0_u64;
        for (other, id) in reserve {
            if let Some(source) = self.sources.get_mut(&id) {
                source.resume();
            }
            covered = covered.saturating_add(other.unwrap_or(rate));
            if covered >= rate / 4 * 3 {
                break;
            }
        }
    }

    /// Whether this device gets nothing from the origin at present.
    pub(super) fn is_origin_down(&self, now: Instant) -> bool {
        let local = || self.sources.values().filter(|source| !source.is_helper());
        // While it refuses more lanes, it may still serve the others.
        let refuses = self.origin_until.is_some_and(|until| until > now);
        // Near the end, nothing may be left for this device to ask for.
        let waits = |source: &Source| {
            source.current.is_some() || source.until.is_some_and(|until| until > now)
        };
        let silent = |last| now.saturating_duration_since(last) > FLOW_GAP;
        local().all(|source| source.duty == Duty::Disabled)
            || (refuses && !local().any(|source| source.is_flowing(now)))
            || (self.local_data.is_some_and(silent) && local().any(waits))
    }

    /// Takes the next step of the comparison.
    pub(super) fn review(&mut self, now: Instant) {
        if self.is_origin_down(now) {
            self.trial.unsettled = now;
            self.recall(now);
            return;
        }
        let passed = |since: Instant, span| now >= later(since, span);
        match self.trial.phase {
            Phase::Watch => {
                if !self.grow(now) {
                    self.watch(now);
                }
            }
            Phase::Drain(since) => {
                let stops = |source: &&Source| source.tested || source.duty == Duty::Pauses;
                let mut stopped = self.sources.values().filter(stops);
                if stopped.all(|source| source.current.is_none()) || passed(since, DRAIN) {
                    self.trial.phase = Phase::Silent(now);
                }
            }
            Phase::Silent(since) => self.listen(since, now),
            Phase::Return(since) => {
                let mut tested = self.sources.values().filter(|source| source.tested);
                if tested.all(|source| source.last_data.is_some_and(|last| last > since))
                    || passed(since, LATE)
                {
                    self.trial.phase = Phase::Full(later(now, SETTLE));
                }
            }
            Phase::Full(since) => {
                if passed(since, PART) {
                    self.weigh(since, now);
                }
            }
            Phase::Rest(since) => {
                if passed(since, GAP) {
                    let since = now.checked_sub(PART).unwrap_or(now);
                    match self.gauge.window(since) {
                        Some(before) => self.stop_tested(before, now),
                        None => self.interrupt(now),
                    }
                }
            }
        }
    }

    fn watch(&mut self, now: Instant) {
        self.watch_rates(now);
        if self.trial.retry_at.is_some_and(|retry| retry <= now) {
            let total = self.trial.enough.map_or(0, |enough| enough.total());
            let least = STEADY + PART + ENDING;
            if self.pool.left_bytes() < bytes_in(u64::try_from(total).unwrap_or(0), least) {
                // The download ends before they could be judged.
                self.trial.retry_at = None;
            } else {
                self.trial.retry_at = None;
                self.trial.enough = None;
                self.growth.retry(now);
            }
        }
        let steady = later(self.trial.unsettled, STEADY);
        if now < self.trial.review_at || now < steady {
            return;
        }
        let ripe = |source: &Source| source.ripe_at(PART).filter(|&ripe| ripe <= now);
        let Some(first) = self.sources.values().filter_map(ripe).min() else {
            return;
        };
        let unripe = |source: &Source| {
            source.is_helper() && source.current.is_some() && ripe(source).is_none()
        };
        if self.sources.values().any(unripe) && now < later(first.max(steady), LATE) {
            return;
        }
        if let Some(before) = self.gauge.window(now.checked_sub(PART).unwrap_or(now)) {
            // Helpers that have just started still speed up. Compared with that, a stop shows too
            // little and would have to be repeated.
            let rises = 100 * before.drift > FIRST_SHARE * before.total() / 2;
            if rises && self.growth.doubts_since(now, LONG_STOP) {
                return;
            }
            self.stop_some(before, now);
        }
    }

    /// Reacts to rates that are far from those of the last comparison.
    fn watch_rates(&mut self, now: Instant) {
        let since = now.checked_sub(RECENT).unwrap_or(now);
        // The rates fell because helpers were stopped, and they need a moment to come back.
        let since = self
            .trial
            .returned
            .map_or(since, |returned| since.max(later(returned, STEADY)));
        let Some(recent) = self.gauge.window(since) else {
            return;
        };
        if let Some(enough) = self.trial.enough {
            let lost = enough.total() - recent.total();
            let slower = 10 * recent.local <= 7 * enough.local && 20 * lost >= 3 * enough.local;
            if slower || 10 * recent.total() <= 7 * enough.total() {
                self.recall(now);
            } else if self.trial.arrived {
                self.trial.review_soon();
            }
        } else if let Some(room) = self.trial.room {
            // At rates below these there is room. The local rate may fall because helpers take
            // the downlink from it.
            let more = 10 * recent.total() > 13 * room.total();
            if more || 10 * (room.local - recent.local) > 3 * recent.total() {
                self.trial.review_soon();
            }
        }
    }

    /// Stops the slowest helpers that make up the present share of the rate. Returns `false` if
    /// there are none, or if the answer would come too late to pay for the stop.
    fn stop_some(&mut self, before: Window, now: Instant) -> bool {
        let mut helpers: Vec<_> = self
            .sources
            .iter()
            .filter(|(_, source)| source.duty == Duty::Works && source.ripe_at(PART).is_some())
            .filter(|(_, source)| source.is_flowing(now))
            .map(|(&id, source)| (source.meter.rate().unwrap_or(0), id))
            .collect();
        helpers.sort_unstable();
        let enough = before.total() * self.trial.share / 100;
        let (mut group, mut count) = (0_u64, 0);
        for &(rate, _) in &helpers {
            if count > 0 && i128::from(group) >= enough {
                break;
            }
            group = group.saturating_add(rate);
            count += 1;
        }
        if count == 0 || !self.pays_to_stop(group, before) {
            return false;
        }
        for source in self.sources.values_mut() {
            source.tested = false;
        }
        self.trial.group = i128::from(group);
        for (_, id) in helpers.into_iter().take(count) {
            if let Some(source) = self.sources.get_mut(&id) {
                source.tested = true;
            }
        }
        self.stop_tested(before, now);
        true
    }

    /// Whether enough is left at these rates to stop helpers that deliver at `group`.
    pub(super) fn pays_to_stop(&self, group: u64, rates: Window) -> bool {
        let left = self.pool.left_bytes();
        let total = u64::try_from(rates.total()).unwrap_or(0);
        left >= bytes_in(group, self.payback(rates)) && left >= bytes_in(total, ENDING)
    }

    fn stop_tested(&mut self, before: Window, now: Instant) {
        self.trial.before = Some(before);
        self.trial.phase = Phase::Drain(now);
        for id in self.tested() {
            self.halt(id, now);
        }
    }

    fn tested(&self) -> Vec<SourceId> {
        let tested = self.sources.iter().filter(|(_, source)| source.tested);
        tested.map(|(&id, _)| id).collect()
    }

    /// Decides during a stop, if that is possible without a look at the time after it.
    fn listen(&mut self, since: Instant, now: Instant) {
        let heard = now.saturating_duration_since(since);
        if heard < SHORT_STOP {
            return;
        }
        let recent = now.checked_sub(PART.saturating_sub(SETTLE)).unwrap_or(now);
        let silent = self.gauge.window(recent.max(later(since, SETTLE)));
        let (Some(before), Some(silent)) = (self.trial.before, silent) else {
            if heard >= LONG_STOP {
                self.interrupt(now);
            }
            return;
        };
        let group = self.trial.group;
        let gain = before.total() - silent.total();
        let rises = 10 * silent.drift > group;
        // Two lanes that wait for their next ranges at the same time look like a loss too.
        let clear = !is_noise(gain, before.error.saturating_add(silent.error));
        if clear && !rises && 20 * gain >= 17 * group {
            self.approve(before, now);
        } else if heard < PART || (rises && heard < LONG_STOP) {
            // Too early to tell.
        } else if clear && is_useful(gain, group) {
            self.approve(before, now);
        } else {
            self.trial.silent = Some(silent);
            let error = before.error + silent.error;
            let useless = if self.trial.share == FIRST_SHARE {
                // One stop is only enough if nothing else changed. A swing shows as a drift, or as
                // a difference between the rates in either direction.
                let drift = square(2 * before.drift) + square(2 * silent.drift);
                is_useless(gain.abs(), group, error + drift, 4)
            } else {
                is_useless(gain, group, error, 2)
            };
            if self.trial.evidence.rounds == 0 && useless {
                self.reject(gain, error, silent, now);
            } else {
                self.trial.phase = Phase::Return(now);
            }
        }
    }

    /// Decides with the rates on both sides of a stop, which cancels a steady rise or fall.
    fn weigh(&mut self, since: Instant, now: Instant) {
        let after = self.gauge.window(since);
        let (Some(before), Some(silent), Some(after)) =
            (self.trial.before, self.trial.silent, after)
        else {
            self.interrupt(now);
            return;
        };
        let gain = i128::midpoint(before.total(), after.total()) - silent.total();
        let bend = square(before.drift - after.drift);
        let error = (before.error + after.error) / 4 + silent.error + bend + square(silent.drift);
        self.trial.evidence.add(gain, error);
        let (gain, error) = self.trial.evidence.mean();
        let group = self.trial.group;
        let payback = i128::from(self.payback(after).as_secs());
        let pays = i128::from(self.pool.left_bytes()) >= group * payback;
        let (rounds, first) = (self.trial.evidence.rounds, self.trial.share == FIRST_SHARE);
        // The mean decides in the end, if stops before this one cost nothing.
        let settled = !first && rounds >= ROUNDS && !is_useful(gain, group);
        // One round may meet the same part of a swing before and after the stop.
        let proven = (!first || rounds > 1) && is_useless(gain.abs(), group, error, 2);
        if settled || proven {
            self.reject(gain, error, silent, now);
        } else if (is_useful(gain, group) && !is_noise(gain, error)) || rounds >= ROUNDS || !pays {
            self.approve(after, now);
        } else if first {
            self.trial.phase = Phase::Rest(now);
        } else {
            self.stop_tested(after, now);
        }
    }

    /// There is room for the stopped helpers at these rates, and so for all others that work.
    fn approve(&mut self, rates: Window, now: Instant) {
        self.end_comparison(now);
        self.trial.spacing = self.trial.spacing.saturating_mul(2).min(REVIEW);
        self.proven(rates, now);
    }

    /// All helpers that work are useful at these rates.
    pub(super) fn proven(&mut self, rates: Window, now: Instant) {
        self.growth.trust(now);
        if self
            .trial
            .room
            .is_none_or(|room| room.total() < rates.total())
        {
            self.trial.room = Some(rates);
        }
        if self.trial.retry_at.is_none() {
            self.trial.pause = PAUSE;
        }
        self.settle(now);
    }

    /// Only a comparison can tell whether the helpers are useful.
    pub(super) fn review_now(&mut self, now: Instant) {
        self.trial.review_at = now;
    }

    /// The helpers that work were judged just now.
    pub(super) fn settle(&mut self, now: Instant) {
        self.trial.judged_at = Some(now);
        self.trial.arrived = false;
        self.trial.review_at = later(now, REVIEW);
    }

    /// Pauses the stopped helpers except the fastest that fill what is left of the downlink. If
    /// that is too little for any of them, more helpers may be useless.
    fn reject(&mut self, gain: i128, error: i128, silent: Window, now: Instant) {
        // Less than 2 % of the total is as good as nothing.
        let filled = 50 * gain <= silent.total() || is_noise(gain, error);
        let kept = self.keep_for(self.tested(), if filled { 0 } else { gain }, now);
        self.miss(kept, silent, now);
        let share = self.trial.share.saturating_mul(2).min(100);
        self.end_comparison(now);
        self.trial.share = share;
        if kept || !self.stop_some(silent, now) {
            self.trial.share = FIRST_SHARE;
        }
    }

    /// Keeps the fastest of these helpers that fill `room`, and pauses the others. Returns whether
    /// any stays.
    pub(super) fn keep_for(&mut self, ids: Vec<SourceId>, mut room: i128, now: Instant) -> bool {
        let rate = |id: &SourceId| self.sources.get(id).and_then(|source| source.meter.rate());
        let mut ids: Vec<_> = ids.into_iter().map(|id| (rate(&id), id)).collect();
        ids.sort_unstable();
        let mut kept = false;
        for (_, id) in ids.into_iter().rev() {
            // One that leaves must not be kept by a pause.
            let source = self.sources.get_mut(&id);
            let Some(source) = source.filter(|source| source.duty == Duty::Works) else {
                continue;
            };
            // Not worth it for less than 10 % of what the helper sends.
            let rate = i128::from(source.meter.rate().unwrap_or(0));
            if 10 * room > rate {
                room -= rate;
                kept = true;
                continue;
            }
            source.duty = Duty::Pauses;
            source.paused = Some(now);
            self.halt(id, now);
        }
        kept
    }

    /// More helpers than those that work bring nothing at these rates.
    pub(super) fn filled(&mut self, rates: Window, now: Instant) {
        self.growth.fill(rates.total());
        self.trial.enough = Some(rates);
        self.trial.room = None;
        if self.trial.retry_at.is_none() {
            self.trial.retry_at = Some(later(now, self.trial.pause));
            self.trial.pause = self.trial.pause.saturating_mul(2).min(MAX_PAUSE);
        }
        self.settle(now);
    }
}
