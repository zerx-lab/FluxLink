//! Rates in whole bytes per second, and what is measured from the received bytes.

use std::collections::VecDeque;
use std::time::{Duration, Instant};

use super::SourceKind;

const NANOS: u128 = 1_000_000_000;
/// Far beyond any download, and safe to add to any clock.
const FOREVER: Duration = Duration::from_hours(30 * 24);
/// Bytes are collected this long before they count as one rate sample.
const SAMPLE: Duration = Duration::from_millis(500);
/// Time constant of the smoothed rate of a source.
const SMOOTHING: Duration = Duration::from_secs(2);
/// Samples kept of the totals, twice what the longest window needs.
const SAMPLES: usize = 32;

pub(super) fn rate_of(bytes: u64, span: Duration) -> u64 {
    let rate = u128::from(bytes) * NANOS / span.as_nanos().max(1);
    u64::try_from(rate).unwrap_or(u64::MAX)
}

pub(super) fn bytes_in(rate: u64, span: Duration) -> u64 {
    let bytes = u128::from(rate).saturating_mul(span.as_nanos()) / NANOS;
    u64::try_from(bytes).unwrap_or(u64::MAX)
}

/// [`Duration::MAX`] when it would never finish.
pub(super) fn time_for(bytes: u64, rate: u64) -> Duration {
    (u128::from(bytes) * NANOS)
        .checked_div(u128::from(rate))
        .and_then(|nanos| u64::try_from(nanos).ok())
        .map_or(Duration::MAX, Duration::from_nanos)
}

pub(super) fn later(now: Instant, span: Duration) -> Instant {
    now.checked_add(span.min(FOREVER)).unwrap_or(now)
}

/// The smoothed rate of one source while it delivers.
#[derive(Debug, Default)]
pub(super) struct Meter {
    last: Option<Instant>,
    /// Time and bytes since the last sample, without waits.
    span: Duration,
    bytes: u64,
    rate: Option<u64>,
    /// `rate` comes from one short block, so the first real sample replaces it.
    guessed: bool,
}

impl Meter {
    pub(super) fn rate(&self) -> Option<u64> {
        self.rate
    }

    /// Data flows again from `now`. The wait before it says nothing about the rate.
    pub(super) fn resume(&mut self, now: Instant) {
        self.last = Some(now);
    }

    pub(super) fn add(&mut self, bytes: u64, now: Instant) {
        let last = self.last.replace(now).unwrap_or(now);
        self.bytes = self.bytes.saturating_add(bytes);
        self.span = self
            .span
            .saturating_add(now.saturating_duration_since(last));
        if self.span < SAMPLE {
            return;
        }
        let span = std::mem::take(&mut self.span);
        let sample = rate_of(std::mem::take(&mut self.bytes), span);
        let rate = match self.rate {
            Some(old) if !self.guessed => {
                let (kept, new) = (SMOOTHING.as_nanos(), span.as_nanos());
                let mixed = u128::from(old) * kept + u128::from(sample).saturating_mul(new);
                u64::try_from(mixed / (kept + new)).unwrap_or(u64::MAX)
            }
            _ => sample,
        };
        self.rate = Some(rate.max(1));
        self.guessed = false;
    }

    /// The first block arrived before there was a sample.
    pub(super) fn guess(&mut self, rate: u64) {
        if self.rate.is_none() {
            self.rate = Some(rate.max(1));
            self.guessed = true;
        }
    }

    pub(super) fn forget(&mut self) {
        *self = Self::default();
    }
}

#[derive(Debug)]
struct Sample {
    start: Instant,
    span: Duration,
    local: u64,
    helpers: u64,
}

impl Sample {
    fn total(&self) -> u64 {
        rate_of(self.local.saturating_add(self.helpers), self.span)
    }
    /// The total rate, if helpers brought next to nothing.
    fn alone(&self) -> Option<u64> {
        let alone = self.local > 0 && self.helpers.saturating_mul(10) <= self.local;
        alone.then(|| self.total())
    }
}

/// What all sources together delivered lately.
#[derive(Debug)]
pub(super) struct Gauge {
    start: Instant,
    local: u64,
    helpers: u64,
    samples: VecDeque<Sample>,
    /// The rate of this device alone when helpers last brought next to nothing. Too low if it was
    /// still speeding up.
    pub(super) alone: u64,
}

/// Mean rates over some seconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Window {
    pub(super) local: i128,
    pub(super) helpers: i128,
    /// Squared standard error of the mean total rate, if the samples do not depend on each other.
    pub(super) error: i128,
    /// How much higher the total rate was in the second half than in the first one.
    pub(super) drift: i128,
}

impl Window {
    pub(super) fn total(&self) -> i128 {
        self.local + self.helpers
    }
}

impl Gauge {
    pub(super) fn new(now: Instant) -> Self {
        Self {
            start: now,
            local: 0,
            helpers: 0,
            samples: VecDeque::with_capacity(SAMPLES),
            alone: 0,
        }
    }

    pub(super) fn advance(&mut self, now: Instant) {
        let span = now.saturating_duration_since(self.start);
        if span < SAMPLE {
            return;
        }
        if self.samples.len() >= SAMPLES {
            self.samples.pop_front();
        }
        let sample = Sample {
            start: self.start,
            span,
            local: std::mem::take(&mut self.local),
            helpers: std::mem::take(&mut self.helpers),
        };
        if let Some(rate) = sample.alone() {
            // The best of two seconds, since lanes that wait for their next ranges bring less.
            let last = self.samples.iter().rev().take(3);
            self.alone = last.filter_map(Sample::alone).fold(rate, u64::max);
        }
        self.samples.push_back(sample);
        self.start = now;
    }

    pub(super) fn add(&mut self, kind: SourceKind, bytes: u64, now: Instant) {
        self.advance(now);
        let total = match kind {
            SourceKind::Local => &mut self.local,
            SourceKind::Helper => &mut self.helpers,
        };
        *total = total.saturating_add(bytes);
    }

    /// The samples taken entirely after `since`, if there are at least two. Of five or more, the
    /// lowest and the highest do not count: now and then all lanes wait for their next ranges.
    pub(super) fn window(&self, since: Instant) -> Option<Window> {
        let all = || {
            let samples = self.samples.iter().filter(|sample| sample.start >= since);
            samples.enumerate()
        };
        let (mut low, mut high) = (None, None);
        if all().count() >= 5 {
            low = all().min_by_key(|(_, sample)| sample.total());
            high = all().max_by_key(|(_, sample)| sample.total());
        }
        let (low, high) = (low.map(|(at, _)| at), high.map(|(at, _)| at));
        let samples = || {
            let kept = all().filter(|&(at, _)| Some(at) != low && Some(at) != high);
            kept.map(|(_, sample)| sample)
        };
        let (mut span, mut local, mut helpers) = (Duration::ZERO, 0_u64, 0_u64);
        let mut count = 0_i128;
        for sample in samples() {
            span = span.saturating_add(sample.span);
            local = local.saturating_add(sample.local);
            helpers = helpers.saturating_add(sample.helpers);
            count += 1;
        }
        if count < 2 {
            return None;
        }
        let mut window = Window {
            local: i128::from(rate_of(local, span)),
            helpers: i128::from(rate_of(helpers, span)),
            error: 0,
            drift: 0,
        };
        let (mut squares, mut halves) = (0_i128, [0_i128; 2]);
        for (index, sample) in (0_i128..).zip(samples()) {
            let gap = i128::from(sample.total()) - window.total();
            squares = squares.saturating_add(gap.saturating_mul(gap));
            // With an odd number, the middle one belongs to neither half.
            let [first, second] = &mut halves;
            if 2 * index + 1 < count {
                *first += gap;
            } else if 2 * index + 1 > count {
                *second += gap;
            }
        }
        let [first, second] = halves;
        window.error = squares / (count * (count - 1));
        window.drift = (second - first) / (count / 2);
        Some(window)
    }
}
