//! Yielding congestion control for background uploads, after LEDBAT++
//! (`draft-irtf-iccrg-ledbat-plus-plus`).
//!
//! The controller treats round-trip time above the path's base delay as queuing delay and holds
//! it at a target. Loss-based foreground flows fill the queue further, so this one backs off.
//!
//! LEDBAT++ also halves its window for every loss. Wi-Fi and links between carriers lose packets
//! without any congestion, one by one or a whole flight at once, and a sender that halves for each
//! gets a few percent of the path. A full queue shows in the delay, but a policer or a tiny buffer
//! does not. So the window is halved for a loss without queuing delay too, and the next loss
//! decides. Loss that this sender causes returns when the window is back where it was. Loss at a
//! clearly smaller window has another cause: the old window returns and such loss is accepted for
//! a while. The first slow start goes on through scattered losses, because one that overshoots
//! loses a large part of its window at once.
//!
//! `noq` does not export the `RttEstimator` in the signature of `Controller::on_ack`, so no
//! crate outside `noq-proto` can implement or forward that callback. This controller takes its
//! samples from `on_packet_sent` and `on_end_acks` instead. For the same reason a [`RateCap`]
//! cannot wrap the default controller of `noq`.

use std::any::Any;
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use noq::congestion::{Controller, ControllerFactory, ControllerMetrics};

use crate::PathError;

/// Default queuing delay that a yielding connection may add to its path.
pub const DEFAULT_TARGET_DELAY: Duration = Duration::from_millis(60);
/// Lowest rate that a [`RateCap`] enforces, in bytes per second. The pacer looks at the cap
/// again only when it may send the next packet, so a slower rate would delay a live change by
/// more than about 0.4 seconds.
pub const MIN_RATE_CAP: u64 = 4 * 1024;

/// Below this, acknowledgement delay and timer granularity look like a queue.
const MIN_TARGET_MS: u128 = 10;
/// Upper limit of RFC 6817, section 2.5.
const MAX_TARGET_MS: u128 = 100;
/// The window grows at least 1/16 as fast as that of a standard connection.
const MAX_GAIN_DIVISOR: u128 = 16;
/// A single delayed acknowledgement must not look like a queue.
const LATEST_SAMPLES: usize = 4;
/// Halves of a round trip whose lowest sample shows the queue. A path that stalls delivers all
/// delayed acknowledgements together, and those alone must not look like one.
const RECENT_HALVES: usize = 2;
const BASE_HISTORY_MINUTES: usize = 10;
/// Slowdowns cost at most a tenth of the throughput.
const SLOWDOWN_SPACING: u32 = 9;
/// Half of the base history, so that it always holds a sample of the drained queue.
const MAX_SLOWDOWN_INTERVAL: Duration = Duration::from_mins(5);
/// Queuing delay from which a loss counts as congestion.
const LOSS_QUEUE: Duration = Duration::from_millis(10);
/// Share of lost bytes, in thousandths, that can be accepted. More is always congestion.
const MAX_ACCEPTED_LOSS: u64 = 100;
/// The share is taken of at least this many packets, so that a few losses prove nothing. This
/// is also all that the first slow start has to go by.
const LOSS_SAMPLE_PACKETS: u64 = 256;
/// The share covers this many windows, so that one lost flight does not dominate it.
const LOSS_SAMPLE_WINDOWS: u64 = 64;
/// The path is put to the test again after this time: other traffic may have appeared.
const LOSS_VERDICT_TIME: Duration = Duration::from_secs(30);

/// Congestion controller of a peer connection.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum CongestionControl {
    /// The default controller of `noq`. It competes for bandwidth like any other connection.
    #[default]
    Standard,
    /// `BBRv3` of `noq`, for a transfer that somebody waits for. It sends at the delivery rate
    /// that it measures, while [`Self::Standard`] shrinks its window for every loss and falls to
    /// a fraction of the rate on a path that loses one packet in a thousand, as Wi-Fi, mobile
    /// networks and links between carriers do. Behind a deep queue it gets less than a
    /// loss-based flow. `noq` still calls it experimental.
    Bbr,
    /// Gives way to other traffic on the same bottleneck, for background uploads.
    Yielding(YieldingConfig),
}

impl CongestionControl {
    /// Checks the parameters of the selected controller.
    pub const fn validate(&self) -> Result<(), PathError> {
        match self {
            Self::Standard | Self::Bbr => Ok(()),
            Self::Yielding(config) => config.validate(),
        }
    }
}

/// Parameters of [`CongestionControl::Yielding`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct YieldingConfig {
    /// Queuing delay above which the connection backs off, within 10..=100 ms.
    pub target_delay: Duration,
    /// Upper limit for the send rate. Keep a clone to change it on live connections.
    pub rate_cap: RateCap,
}

impl Default for YieldingConfig {
    fn default() -> Self {
        Self {
            target_delay: DEFAULT_TARGET_DELAY,
            rate_cap: RateCap::default(),
        }
    }
}

impl YieldingConfig {
    /// Checks the range of [`Self::target_delay`].
    pub const fn validate(&self) -> Result<(), PathError> {
        // Whole milliseconds would accept a target just above the maximum.
        let nanos = self.target_delay.as_nanos();
        if nanos < MIN_TARGET_MS * 1_000_000 || nanos > MAX_TARGET_MS * 1_000_000 {
            return Err(PathError::InvalidCongestionConfig {
                reason: "target delay must be within 10..=100 ms",
            });
        }
        Ok(())
    }
}

impl ControllerFactory for YieldingConfig {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Yielding::new(self, current_mtu))
    }
}

/// Shared handle to a send rate limit in bytes per second. Clones refer to the same limit.
///
/// Every connection that uses the handle is held to the limit on its own; the limit is not a
/// budget that they divide. See [`BudgetedUdpSocket`](crate::BudgetedUdpSocket) for that.
///
/// The limit covers UDP payload of all packets except those that carry only acknowledgements.
#[derive(Debug, Clone, Default)]
pub struct RateCap(Arc<AtomicU64>);

impl RateCap {
    /// Creates a limit. `0` means no limit.
    pub fn new(bytes_per_second: u64) -> Self {
        Self(Arc::new(AtomicU64::new(bytes_per_second)))
    }

    /// Changes the limit, also for live connections. `0` removes it. A limit below
    /// [`MIN_RATE_CAP`] acts as [`MIN_RATE_CAP`].
    pub fn set(&self, bytes_per_second: u64) {
        self.0.store(bytes_per_second, Ordering::Relaxed);
    }

    /// The limit as it was set. `0` means no limit.
    pub fn get(&self) -> u64 {
        self.0.load(Ordering::Relaxed)
    }

    fn enforced(&self) -> Option<u64> {
        match self.get() {
            0 => None,
            rate => Some(rate.max(MIN_RATE_CAP)),
        }
    }
}

/// Two handles are equal if they refer to the same limit.
impl PartialEq for RateCap {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for RateCap {}

#[derive(Debug, Clone, Copy)]
enum Phase {
    /// Initial slow start.
    Startup,
    /// Normal operation until the next slowdown.
    Cruise { slowdown_at: Instant },
    /// Minimum window, so that the queue drains and shows the base delay.
    Drain { since: Instant, until: Instant },
    /// Slow start back to the window from before the slowdown.
    Refill { since: Instant },
}

/// The part of the state that a spurious loss restores.
#[derive(Debug, Clone, Copy)]
struct Window {
    bytes: u64,
    /// Slow start applies below this size.
    threshold: u64,
    /// Acknowledged bytes that have not yet turned into growth.
    credit: u64,
    /// Packets sent up to this time belong to a loss that was already handled.
    recovery_start: Option<Instant>,
    phase: Phase,
}

/// Recent bytes that were acknowledged or lost, and what is known about the cause.
#[derive(Debug, Clone, Copy, Default)]
struct Losses {
    settled: u64,
    lost: u64,
    /// Packets below this number are not counted: they were sent before the last reduction.
    since: u64,
    /// The window that the last loss halved, unless something else explains that loss.
    halved: Option<u64>,
    /// Until then loss is taken to be independent of this sender.
    accepted_until: Option<Instant>,
}

impl Losses {
    /// Counts bytes and gradually forgets those older than `sample`.
    fn settle(&mut self, bytes: u64, sample: u64) {
        self.settled = self.settled.saturating_add(bytes);
        if self.settled >= sample.saturating_mul(2) {
            self.settled /= 2;
            self.lost /= 2;
        }
    }

    /// Starts to count again, with packets from `since`.
    fn restart(&mut self, since: u64) {
        self.settled = 0;
        self.lost = 0;
        self.since = since;
    }
}

#[derive(Debug, Clone, Copy)]
struct Sent {
    number: u64,
    at: Instant,
    bytes: u64,
}

#[derive(Debug)]
struct Yielding {
    config: Arc<YieldingConfig>,
    mtu: u64,
    window: Window,
    /// State before the last loss, until something other than that loss changes the window.
    undo: Option<Window>,
    /// Time of the last reduction. The next one for delay needs a sample sent since.
    reduced_at: Option<Instant>,
    delays: Delays,
    losses: Losses,
    /// Ack-eliciting packets above the largest acknowledged one, in ascending order.
    sent: VecDeque<Sent>,
    highest_sent: Option<u64>,
    in_flight: u64,
}

impl Yielding {
    fn new(config: Arc<YieldingConfig>, current_mtu: u16) -> Self {
        let mtu = u64::from(current_mtu);
        Self {
            config,
            mtu,
            window: Window {
                bytes: mtu.saturating_mul(2),
                threshold: u64::MAX,
                credit: 0,
                recovery_start: None,
                phase: Phase::Startup,
            },
            undo: None,
            reduced_at: None,
            delays: Delays::default(),
            losses: Losses::default(),
            sent: VecDeque::new(),
            highest_sent: None,
            in_flight: 0,
        }
    }

    fn minimum_window(&self) -> u64 {
        self.mtu.saturating_mul(2)
    }

    fn least_sample(&self) -> u64 {
        self.mtu.saturating_mul(LOSS_SAMPLE_PACKETS)
    }

    fn loss_sample(&self) -> u64 {
        let windows = self.window.bytes.saturating_mul(LOSS_SAMPLE_WINDOWS);
        windows.max(self.least_sample())
    }

    /// Whether so few bytes are lost that congestion need not be the cause.
    fn loss_is_bearable(&self) -> bool {
        let sample = if matches!(self.window.phase, Phase::Startup) {
            self.least_sample()
        } else {
            self.loss_sample()
        };
        let settled = self.losses.settled.max(sample);
        self.losses.lost.saturating_mul(1000) <= settled.saturating_mul(MAX_ACCEPTED_LOSS)
    }

    fn next_packet(&self) -> u64 {
        self.highest_sent
            .map_or(0, |highest| highest.saturating_add(1))
    }

    /// The window outside of a slowdown.
    fn regular_window(&self) -> u64 {
        match self.window.phase {
            Phase::Drain { .. } | Phase::Refill { .. } => self.window.threshold,
            Phase::Startup | Phase::Cruise { .. } => self.window.bytes,
        }
    }

    /// Whether a loss leaves the window as it is, because this sender is not the cause.
    fn accepts_loss(&mut self, now: Instant) -> bool {
        if self
            .delays
            .queuing()
            .is_none_or(|queuing| queuing >= LOSS_QUEUE)
        {
            return false;
        }
        let accepting = self.losses.accepted_until.is_some_and(|until| now < until);
        if accepting || matches!(self.window.phase, Phase::Startup) {
            return self.loss_is_bearable();
        }
        let regular = self.regular_window();
        let Some(halved) = self
            .losses
            .halved
            .take_if(|halved| regular.saturating_mul(4) <= halved.saturating_mul(3))
        else {
            return false;
        };
        // Slow start returns to the old window without a burst.
        self.window.threshold = self.window.threshold.max(halved);
        self.losses.accepted_until = Some(after(now, LOSS_VERDICT_TIME));
        self.losses.restart(self.next_packet());
        true
    }

    fn on_delay(&mut self, queuing: Duration, sampled: Option<Instant>, now: Instant) {
        let target = self.config.target_delay;
        let window = &mut self.window;
        if matches!(window.phase, Phase::Startup)
            && queuing.saturating_mul(4) > target.saturating_mul(3)
        {
            window.threshold = window.bytes;
        }
        let excess = queuing.saturating_sub(target);
        // One reduction per round trip: wait until a packet has seen the last one. A packet
        // sent at the same instant has, because `noq` handles acknowledgements first.
        let fresh = sampled.is_some_and(|sent| self.reduced_at.is_none_or(|at| sent >= at));
        if excess.is_zero() || !fresh {
            return;
        }
        let cut = scale(window.bytes, excess, target).min(window.bytes / 2);
        window.bytes = window
            .bytes
            .saturating_sub(cut)
            .max(self.mtu.saturating_mul(2));
        window.threshold = window.bytes;
        window.credit = 0;
        self.reduced_at = Some(now);
        self.undo = None;
        // The queue has answered the question.
        self.losses.halved = None;
    }

    fn grow(&mut self, acked: u64) {
        let divisor = self.delays.gain_divisor(self.config.target_delay);
        let window = &mut self.window;
        window.credit = window.credit.saturating_add(acked);
        if window.bytes < window.threshold {
            let step = window.credit.checked_div(divisor).unwrap_or(0);
            window.credit = window.credit.saturating_sub(step.saturating_mul(divisor));
            window.bytes = window.bytes.saturating_add(step).min(window.threshold);
        } else {
            // One packet for every `divisor` windows.
            let cost = window.bytes.saturating_mul(divisor);
            if let Some(rest) = window.credit.checked_sub(cost) {
                window.credit = rest;
                window.bytes = window.bytes.saturating_add(self.mtu);
            }
        }
    }

    fn advance_phase(&mut self, now: Instant) {
        let minimum = self.minimum_window();
        let two_round_trips = self.delays.round_trip().saturating_mul(2);
        let window = &mut self.window;
        let refilled = window.bytes >= window.threshold;
        window.phase = match window.phase {
            Phase::Startup if refilled => Phase::Cruise {
                slowdown_at: after(now, two_round_trips),
            },
            Phase::Cruise { slowdown_at } if now >= slowdown_at => {
                window.threshold = window.threshold.max(window.bytes);
                window.bytes = minimum;
                window.credit = 0;
                self.undo = None;
                Phase::Drain {
                    since: now,
                    until: after(now, two_round_trips),
                }
            }
            Phase::Drain { since, until } if now >= until => Phase::Refill { since },
            Phase::Refill { since } if refilled => {
                let interval = now
                    .saturating_duration_since(since)
                    .saturating_mul(SLOWDOWN_SPACING)
                    .min(MAX_SLOWDOWN_INTERVAL);
                Phase::Cruise {
                    slowdown_at: after(now, interval),
                }
            }
            phase => phase,
        };
    }

    /// `None` leaves pacing to `noq`, which spreads 5/4 of the window over a round trip.
    /// An explicit rate replaces that, so it must not exceed it either.
    fn pacing_rate(&self) -> Option<u64> {
        let cap = self.config.rate_cap.enforced()?;
        let bytes = self.window.bytes;
        let unlimited = self.delays.smoothed.map_or(u64::MAX, |rtt| {
            scale(bytes.saturating_add(bytes / 4), Duration::from_secs(1), rtt)
        });
        Some(unlimited.min(cap))
    }
}

impl Controller for Yielding {
    fn on_packet_sent(&mut self, now: Instant, bytes: u16, pn: u64) {
        let bytes = u64::from(bytes);
        self.in_flight = self.in_flight.saturating_add(bytes);
        if self.highest_sent.is_none_or(|highest| pn > highest) {
            self.highest_sent = Some(pn);
            self.sent.push_back(Sent {
                number: pn,
                at: now,
                bytes,
            });
        } else if let Ok(index) = self.sent.binary_search_by_key(&pn, |sent| sent.number) {
            // The handshake packet number spaces reuse numbers. An acknowledgement of this one
            // could mean either packet, and a sample that is too short would spoil the base.
            self.sent.remove(index);
        }
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let before = std::mem::replace(&mut self.in_flight, in_flight);
        let sample = self.loss_sample();
        self.losses.settle(before.saturating_sub(in_flight), sample);
        let Some(largest) = largest_packet_num_acked else {
            return;
        };
        let mut eligible = 0_u64;
        let mut sampled = None;
        while let Some(packet) = self
            .sent
            .front()
            .copied()
            .filter(|sent| sent.number <= largest)
        {
            self.sent.pop_front();
            if self
                .window
                .recovery_start
                .is_none_or(|start| packet.at > start)
            {
                eligible = eligible.saturating_add(packet.bytes);
            }
            if packet.number == largest {
                sampled = Some(packet.at);
            }
        }
        if let Some(sent) = sampled {
            self.delays.record(now, now.saturating_duration_since(sent));
        }
        let Some(queuing) = self.delays.queuing() else {
            return;
        };
        if !matches!(self.window.phase, Phase::Drain { .. }) {
            self.on_delay(queuing, sampled, now);
            // `noq` does not count a sender held back by pacing as application-limited. The
            // window of a capped connection must still not outgrow what the connection uses.
            let used = before.saturating_mul(2) >= self.window.bytes;
            let target = self.config.target_delay;
            let limit = if matches!(self.window.phase, Phase::Startup) {
                target * 3 / 4
            } else {
                target
            };
            let room = self
                .delays
                .queuing_now()
                .is_some_and(|now| now.max(queuing) <= limit);
            if room && used && !app_limited {
                // The bytes that left the flight include lost MTU probes and discarded
                // handshake packets. `eligible` includes packets still missing.
                self.grow(before.saturating_sub(in_flight).min(eligible));
            }
        }
        self.advance_phase(now);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        is_ecn: bool,
        _lost_bytes: u64,
        _largest_lost_pn: u64,
    ) {
        let minimum = self.minimum_window();
        if is_ecn {
            // A mark is never spurious, even in a round trip that also had a spurious loss.
            self.undo = None;
        }
        // What is lost within a round trip after a reduction belongs to the same event.
        let round_trip = self.delays.round_trip();
        let fresh = self
            .window
            .recovery_start
            .is_none_or(|start| sent > after(start, round_trip));
        let certain = is_ecn || is_persistent_congestion;
        if fresh && (certain || !self.accepts_loss(now)) {
            let open = !certain && self.loss_is_bearable();
            self.losses.halved = open.then(|| self.regular_window());
            self.losses.accepted_until = None;
            self.losses.restart(self.next_packet());
            if !is_ecn {
                self.undo = Some(self.window);
            }
            let window = &mut self.window;
            if matches!(window.phase, Phase::Drain { .. }) {
                // The lost packet dates from the window that `threshold` holds.
                window.threshold = (window.threshold / 2).max(minimum);
            } else {
                window.bytes = (window.bytes / 2).max(minimum);
                window.threshold = window.bytes;
            }
            window.credit = 0;
            window.recovery_start = Some(now);
            self.reduced_at = Some(now);
        }
        if is_persistent_congestion {
            self.window.bytes = minimum;
            self.window.credit = 0;
            // The path may have changed (RFC 9002, section 5.2).
            self.delays.forget_base();
        }
    }

    fn on_packet_lost(&mut self, lost_bytes: u16, pn: u64, _now: Instant) {
        let bytes = u64::from(lost_bytes);
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if pn >= self.losses.since {
            self.losses.lost = self.losses.lost.saturating_add(bytes);
            let sample = self.loss_sample();
            self.losses.settle(bytes, sample);
        }
    }

    fn on_spurious_congestion_event(&mut self) {
        if let Some(prior) = self.undo.take()
            && prior.bytes >= self.window.bytes
        {
            self.window = prior;
            self.losses.halved = None;
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = u64::from(new_mtu);
        let minimum = self.minimum_window();
        self.window.bytes = self.window.bytes.max(minimum);
        self.window.threshold = self.window.threshold.max(minimum);
    }

    fn window(&self) -> u64 {
        self.window.bytes
    }

    fn metrics(&self) -> ControllerMetrics {
        let mut metrics = ControllerMetrics::default();
        metrics.congestion_window = self.window.bytes;
        metrics.ssthresh = Some(self.window.threshold);
        metrics.pacing_rate = self.pacing_rate();
        metrics
    }

    /// `noq` clones a controller to continue on a rebound path, which has nothing in flight.
    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            config: Arc::clone(&self.config),
            mtu: self.mtu,
            window: self.window,
            undo: self.undo,
            reduced_at: self.reduced_at,
            delays: self.delays,
            losses: self.losses,
            sent: VecDeque::new(),
            highest_sent: self.highest_sent,
            in_flight: 0,
        })
    }

    fn initial_window(&self) -> u64 {
        self.minimum_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Lowest round-trip samples. `Duration::MAX` marks an empty slot.
#[derive(Debug, Clone, Copy)]
struct Delays {
    latest: [Duration; LATEST_SAMPLES],
    /// Minimum of each of the last halves of a round trip, the current one first.
    recent: [Duration; RECENT_HALVES],
    half_start: Option<Instant>,
    /// Minimum of each of the last minutes, the current one first.
    minutes: [Duration; BASE_HISTORY_MINUTES],
    minute_start: Option<Instant>,
    smoothed: Option<Duration>,
}

impl Default for Delays {
    fn default() -> Self {
        Self {
            latest: [Duration::MAX; LATEST_SAMPLES],
            recent: [Duration::MAX; RECENT_HALVES],
            half_start: None,
            minutes: [Duration::MAX; BASE_HISTORY_MINUTES],
            minute_start: None,
            smoothed: None,
        }
    }
}

impl Delays {
    fn record(&mut self, now: Instant, rtt: Duration) {
        push(&mut self.latest, rtt);
        let start = *self.half_start.get_or_insert(now);
        if now.saturating_duration_since(start) >= self.round_trip() / 2 {
            self.half_start = Some(now);
            push(&mut self.recent, Duration::MAX);
        }
        if let Some(current) = self.recent.first_mut() {
            *current = rtt.min(*current);
        }
        self.smoothed = Some(self.smoothed.map_or(rtt, |smoothed| {
            smoothed.saturating_mul(7).saturating_add(rtt) / 8
        }));
        let start = *self.minute_start.get_or_insert(now);
        let passed = now.saturating_duration_since(start).as_secs() / 60;
        for _ in 0..passed.min(BASE_HISTORY_MINUTES as u64) {
            push(&mut self.minutes, Duration::MAX);
        }
        self.minute_start = start.checked_add(Duration::from_secs(passed.saturating_mul(60)));
        if let Some(current) = self.minutes.first_mut() {
            *current = rtt.min(*current);
        }
    }

    fn base(&self) -> Option<Duration> {
        lowest(&self.minutes)
    }

    /// The queue that the latest acknowledgements saw. A path that stalled shows one too, so this
    /// may only hold back growth.
    fn queuing_now(&self) -> Option<Duration> {
        Some(lowest(&self.latest)?.saturating_sub(self.base()?))
    }

    /// The queue that lasted for most of a round trip.
    fn queuing(&self) -> Option<Duration> {
        Some(lowest(&self.recent)?.saturating_sub(self.base()?))
    }

    /// Current round trip, including the queue.
    fn round_trip(&self) -> Duration {
        self.smoothed.max(lowest(&self.recent)).unwrap_or_default()
    }

    /// `1 / GAIN`. A short base delay means a steep competitor, so growth is slower there.
    fn gain_divisor(&self, target: Duration) -> u64 {
        let base = self.base().unwrap_or_default().as_nanos().max(1);
        let divisor = target.as_nanos().saturating_mul(2).div_ceil(base);
        u64::try_from(divisor.clamp(1, MAX_GAIN_DIVISOR)).unwrap_or(1)
    }

    fn forget_base(&mut self) {
        *self = Self {
            smoothed: self.smoothed,
            ..Self::default()
        };
    }
}

fn push<const N: usize>(slots: &mut [Duration; N], value: Duration) {
    slots.rotate_right(1);
    if let Some(first) = slots.first_mut() {
        *first = value;
    }
}

fn lowest(slots: &[Duration]) -> Option<Duration> {
    slots
        .iter()
        .copied()
        .min()
        .filter(|lowest| *lowest != Duration::MAX)
}

/// `bytes * numerator / denominator`, saturating.
fn scale(bytes: u64, numerator: Duration, denominator: Duration) -> u64 {
    u128::from(bytes)
        .saturating_mul(numerator.as_nanos())
        .checked_div(denominator.as_nanos())
        .and_then(|scaled| u64::try_from(scaled).ok())
        .unwrap_or(u64::MAX)
}

fn after(now: Instant, delay: Duration) -> Instant {
    now.checked_add(delay).unwrap_or(now)
}

#[cfg(test)]
mod tests {
    use std::collections::VecDeque;
    use std::sync::Arc;
    use std::time::{Duration, Instant};

    use noq::congestion::{Controller, ControllerFactory, NewRenoConfig};

    use super::{
        CongestionControl, DEFAULT_TARGET_DELAY, MAX_SLOWDOWN_INTERVAL, MIN_RATE_CAP, Phase,
        RECENT_HALVES, RateCap, Yielding, YieldingConfig, after,
    };
    use crate::{PathError, PeerConnConfig};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const MTU: u16 = 1200;
    const PACKET: u64 = 1200;
    /// At least twice the target, so that growth is as fast as that of a standard connection.
    const LONG: Duration = Duration::from_millis(200);

    fn ms(millis: u64) -> Duration {
        Duration::from_millis(millis)
    }

    /// Drives the callbacks in the order of `noq`, with one acknowledgement per round trip.
    struct Path {
        controller: Yielding,
        now: Instant,
        next: u64,
    }

    impl Path {
        fn new(rate_cap: RateCap) -> Self {
            let config = YieldingConfig {
                rate_cap,
                ..YieldingConfig::default()
            };
            Self {
                controller: Yielding::new(Arc::new(config), MTU),
                now: Instant::now(),
                next: 0,
            }
        }

        /// Past startup, without a slowdown in the near future.
        fn cruising(packets: u64, base: Duration) -> Self {
            let mut path = Self::new(RateCap::default());
            path.controller.delays.record(path.now, base);
            path.controller.window.bytes = packets * PACKET;
            path.controller.window.threshold = packets * PACKET;
            path.controller.window.phase = Phase::Cruise {
                slowdown_at: after(path.now, Duration::from_hours(1)),
            };
            path
        }

        fn send(&mut self, packets: u64) {
            for _ in 0..packets {
                self.controller.on_packet_sent(self.now, MTU, self.next);
                self.next += 1;
            }
        }

        fn acknowledge_all(&mut self, rtt: Duration, app_limited: bool) {
            self.now = after(self.now, rtt);
            self.controller
                .on_end_acks(self.now, 0, app_limited, self.next.checked_sub(1));
        }

        /// Sends one full window and acknowledges it after `rtt`.
        fn round(&mut self, rtt: Duration) -> u64 {
            self.send(self.controller.window() / PACKET);
            self.acknowledge_all(rtt, false);
            self.controller.window()
        }

        fn lose(&mut self, sent: Instant, persistent: bool, ecn: bool) {
            self.controller
                .on_congestion_event(self.now, sent, persistent, ecn, PACKET, 0);
        }
    }

    #[test]
    fn startup_grows_with_the_gain_of_the_base_delay() {
        let mut long = Path::new(RateCap::default());
        assert_eq!(long.controller.window(), 2 * PACKET);
        assert_eq!(long.round(LONG), 4 * PACKET);
        assert_eq!(long.round(LONG), 8 * PACKET);

        // ceil(2 * 60 / 40) = 3
        let mut medium = Path::new(RateCap::default());
        assert_eq!(medium.round(ms(40)), 2 * PACKET + 2 * PACKET / 3);

        // 2 * 60 / 1 exceeds the maximum divisor of 16.
        let mut short = Path::new(RateCap::default());
        assert_eq!(short.round(ms(1)), 2 * PACKET + 2 * PACKET / 16);
    }

    #[test]
    fn avoidance_adds_one_packet_per_divisor_windows() {
        let mut long = Path::cruising(10, LONG);
        assert_eq!(long.round(LONG), 11 * PACKET);
        assert_eq!(long.round(LONG), 12 * PACKET);

        let mut medium = Path::cruising(10, ms(40));
        assert_eq!(medium.round(ms(40)), 10 * PACKET);
        assert_eq!(medium.round(ms(40)), 10 * PACKET);
        assert_eq!(medium.round(ms(40)), 11 * PACKET);
    }

    #[test]
    fn delay_at_the_target_still_grows_and_delay_above_it_shrinks() {
        let mut path = Path::cruising(100, LONG);
        // A short spike does not shrink the window.
        assert_eq!(path.round(LONG + ms(75)), 101 * PACKET);
        // A quarter above the target removes a quarter of the window.
        assert_eq!(path.round(LONG + ms(75)), 101 * PACKET * 3 / 4);

        let mut at_target = Path::cruising(100, LONG);
        for _ in 0..4 {
            at_target.round(LONG + DEFAULT_TARGET_DELAY);
        }
        assert_eq!(at_target.controller.window(), 104 * PACKET);
    }

    #[test]
    fn a_large_delay_halves_once_per_round_trip_down_to_two_packets() {
        let mut path = Path::cruising(64, LONG);
        let congested = LONG + ms(5_000);
        path.controller.delays.recent = [congested; RECENT_HALVES];
        path.send(64);
        path.now = after(path.now, congested);
        path.controller
            .on_end_acks(path.now, 32 * PACKET, false, Some(31));
        assert_eq!(path.controller.window(), 32 * PACKET);
        // The second half of the same flight says nothing about the smaller window.
        path.controller.on_end_acks(path.now, 0, false, Some(63));
        assert_eq!(path.controller.window(), 32 * PACKET);

        assert_eq!(path.round(congested), 16 * PACKET);
        for _ in 0..8 {
            path.round(congested);
        }
        assert_eq!(path.controller.window(), 2 * PACKET);
    }

    #[test]
    fn startup_ends_at_three_quarters_of_the_target() {
        let mut path = Path::new(RateCap::default());
        path.round(LONG);
        path.controller.delays.recent = [LONG + ms(46); RECENT_HALVES];
        path.round(LONG + ms(46));
        assert!(matches!(path.controller.window.phase, Phase::Cruise { .. }));
        assert!(path.controller.window.threshold <= path.controller.window());
    }

    #[test]
    fn slowdown_replaces_the_delay_of_a_standing_queue() -> TestResult {
        // The connection starts while an older queue adds 50 ms to a base of 200 ms.
        let queued = LONG + ms(50);
        let mut path = Path::new(RateCap::default());
        for _ in 0..4 {
            path.round(queued);
        }
        assert_eq!(path.controller.delays.base(), Some(queued));
        assert_eq!(path.controller.delays.queuing(), Some(Duration::ZERO));

        path.lose(path.now, false, true);
        let window = path.controller.window();
        let mut entered = None;
        for _ in 0..4 {
            path.round(queued);
            if let Phase::Drain { since, .. } = path.controller.window.phase {
                entered = Some(since);
                break;
            }
        }
        let entered = entered.ok_or("no slowdown after startup")?;
        assert_eq!(path.controller.window(), 2 * PACKET);
        let restored = path.controller.window.threshold;
        assert!(restored >= window);

        // The queue is empty now. The window stays at the minimum for two round trips.
        assert_eq!(path.round(LONG), 2 * PACKET);
        assert_eq!(path.controller.delays.base(), Some(LONG));
        for _ in 0..12 {
            path.round(LONG);
            if let Phase::Cruise { slowdown_at } = path.controller.window.phase {
                assert_eq!(path.controller.window(), restored);
                let slowdown = path.now.duration_since(entered);
                assert_eq!(slowdown_at.duration_since(path.now), slowdown * 9);
                // The old queue now counts as one.
                path.controller.delays.recent = [queued; RECENT_HALVES];
                assert_eq!(path.controller.delays.queuing(), Some(ms(50)));
                return Ok(());
            }
        }
        Err("window never recovered".into())
    }

    /// A link that takes 1 ms per packet, with a base delay of 50 ms.
    struct Link {
        path: Path,
        free_at: Instant,
        flight: VecDeque<(Instant, u64)>,
        longest_queue: Duration,
    }

    impl Link {
        /// Keeps the window full for `period` while other traffic adds `foreign` to the queue.
        /// Returns the number of delivered packets.
        fn run(&mut self, period: Duration, foreign: Duration) -> Result<u32, &'static str> {
            let end = after(self.path.now, period);
            let mut delivered = 0;
            while self.path.now < end {
                let now = self.path.now;
                while (self.flight.len() as u64 + 1) * PACKET <= self.path.controller.window() {
                    self.free_at = after(self.free_at.max(now), ms(1));
                    self.longest_queue = self.longest_queue.max(self.free_at.duration_since(now));
                    let acknowledged = after(self.free_at, ms(50) + foreign);
                    self.flight.push_back((acknowledged, self.path.next));
                    self.path.send(1);
                }
                let (at, number) = self.flight.pop_front().ok_or("nothing in flight")?;
                self.path.now = now.max(at);
                self.path.controller.on_end_acks(
                    self.path.now,
                    self.flight.len() as u64 * PACKET,
                    false,
                    Some(number),
                );
                delivered += 1;
            }
            Ok(delivered)
        }
    }

    #[test]
    fn a_bottleneck_stays_busy_with_a_short_queue_and_goes_to_other_traffic() -> TestResult {
        let path = Path::new(RateCap::default());
        let mut link = Link {
            free_at: path.now,
            path,
            flight: VecDeque::new(),
            longest_queue: Duration::ZERO,
        };
        link.run(Duration::from_secs(5), Duration::ZERO)?;
        let delivered = link.run(Duration::from_secs(60), Duration::ZERO)?;
        assert!(delivered >= 48_000, "{delivered} of 60000 packets");
        assert!(
            link.longest_queue <= DEFAULT_TARGET_DELAY * 3 / 2,
            "{:?}",
            link.longest_queue
        );

        link.run(Duration::from_secs(5), ms(150))?;
        assert_eq!(link.path.controller.window(), 2 * PACKET);
        assert_eq!(link.path.controller.delays.base(), Some(ms(51)));

        // The base delay did not absorb the other traffic, so the connection recovers.
        link.run(Duration::from_secs(10), Duration::ZERO)?;
        let delivered = link.run(Duration::from_secs(10), Duration::ZERO)?;
        assert!(delivered >= 7_500, "{delivered} of 10000 packets");
        Ok(())
    }

    /// One sender of [`Bottleneck`]: the controller under test, or a plain AIMD foreground flow.
    enum Sender {
        Yielding(Box<Yielding>),
        Foreground {
            window: u64,
            threshold: u64,
            credit: u64,
        },
    }

    struct Flow {
        sender: Sender,
        next: u64,
        /// Number, time of sending and time of the acknowledgement, or `None` if it is lost.
        flight: VecDeque<(u64, Instant, Option<Instant>)>,
        pace: Instant,
        recovery: Instant,
        delivered: u64,
    }

    impl Flow {
        fn new(sender: Sender, now: Instant) -> Self {
            Self {
                sender,
                next: 0,
                flight: VecDeque::new(),
                pace: now,
                recovery: now,
                delivered: 0,
            }
        }

        fn window(&self) -> u64 {
            match &self.sender {
                Sender::Yielding(controller) => controller.window() / PACKET,
                Sender::Foreground { window, .. } => *window,
            }
        }

        /// Handles the acknowledgements that are due, in the order of `noq`: growth, then losses.
        fn receive(&mut self, now: Instant) {
            while let Some(index) = self.flight.iter().position(|sent| sent.2.is_some()) {
                let Some((number, _, _)) = self
                    .flight
                    .get(index)
                    .copied()
                    .filter(|sent| sent.2.is_some_and(|at| at <= now))
                else {
                    return;
                };
                let lost: Vec<_> = self.flight.drain(..=index).take(index).collect();
                self.delivered += 1;
                let remaining = (self.flight.len() + lost.len()) as u64 * PACKET;
                let newest = lost.last().copied();
                match &mut self.sender {
                    Sender::Yielding(controller) => {
                        controller.on_end_acks(now, remaining, false, Some(number));
                        for (number, _, _) in &lost {
                            controller.on_packet_lost(MTU, *number, now);
                        }
                        if let Some((number, sent, _)) = newest {
                            let bytes = lost.len() as u64 * PACKET;
                            controller.on_congestion_event(now, sent, false, false, bytes, number);
                        }
                    }
                    Sender::Foreground {
                        window,
                        threshold,
                        credit,
                    } => {
                        *credit += 1;
                        if *window < *threshold || *credit >= *window {
                            *window += 1;
                            *credit = 0;
                        }
                        if newest.is_some_and(|(_, sent, _)| sent >= self.recovery) {
                            *window = (*window / 2).max(2);
                            *threshold = *window;
                            self.recovery = now;
                        }
                    }
                }
            }
        }
    }

    /// Forwards one packet per millisecond, 50 ms away, and drops what would wait too long.
    struct Bottleneck {
        now: Instant,
        free_at: Instant,
        buffer: Duration,
        /// Random loss in packets of a thousand.
        loss: u64,
        random: u64,
        /// Every packet is lost for 60 ms after each of these periods.
        outages: Option<Duration>,
        flows: Vec<Flow>,
    }

    impl Bottleneck {
        fn new(buffer: Duration, loss: u64, foreground: bool) -> Self {
            let now = Instant::now();
            let controller = Yielding::new(Arc::new(YieldingConfig::default()), MTU);
            let mut flows = vec![Flow::new(Sender::Yielding(Box::new(controller)), now)];
            if foreground {
                let sender = Sender::Foreground {
                    window: 10,
                    threshold: u64::MAX,
                    credit: 0,
                };
                flows.push(Flow::new(sender, now));
            }
            Self {
                now,
                free_at: now,
                buffer,
                loss,
                random: 1,
                outages: None,
                flows,
            }
        }

        /// Returns the packets that each flow delivered during `period`.
        fn run(&mut self, period: Duration) -> Vec<u64> {
            let start_of_run = self.now;
            let end = after(self.now, period);
            let before: Vec<_> = self.flows.iter().map(|flow| flow.delivered).collect();
            while self.now < end {
                self.now = after(self.now, Duration::from_micros(100));
                let out = self.outages.is_some_and(|every| {
                    self.now.duration_since(start_of_run).as_millis() % every.as_millis()
                        >= every.as_millis() - 60
                });
                for flow in &mut self.flows {
                    flow.receive(self.now);
                    let window = flow.window();
                    // A window whose packets were all lost has nothing left to wait for.
                    if flow.flight.iter().all(|sent| sent.2.is_none())
                        && flow.flight.len() as u64 >= window
                    {
                        flow.flight.pop_front();
                    }
                    while (flow.flight.len() as u64) < window && flow.pace <= self.now {
                        let start = self.free_at.max(self.now);
                        self.random = self
                            .random
                            .wrapping_mul(6_364_136_223_846_793_005)
                            .wrapping_add(1_442_695_040_888_963_407);
                        let dropped = start.duration_since(self.now) > self.buffer;
                        if !dropped {
                            self.free_at = after(start, ms(1));
                        }
                        let arrives = !out && !dropped && (self.random >> 33) % 1000 >= self.loss;
                        let acknowledged = arrives.then(|| after(self.free_at, ms(50)));
                        flow.flight.push_back((flow.next, self.now, acknowledged));
                        if let Sender::Yielding(controller) = &mut flow.sender {
                            controller.on_packet_sent(self.now, MTU, flow.next);
                        }
                        flow.next += 1;
                        let gap = ms(40) / u32::try_from(window.max(1)).unwrap_or(u32::MAX);
                        flow.pace = after(
                            flow.pace.max(self.now.checked_sub(gap).unwrap_or(self.now)),
                            gap,
                        );
                    }
                }
            }
            self.flows
                .iter()
                .zip(before)
                .map(|(flow, before)| flow.delivered - before)
                .collect()
        }
    }

    /// Packets of the yielding and the foreground flow in 100 s, after 20 s to settle. The link
    /// carries 100000.
    fn delivered(
        buffer: Duration,
        loss: u64,
        outages: Option<Duration>,
        foreground: bool,
    ) -> (u64, u64) {
        let mut link = Bottleneck::new(buffer, loss, foreground);
        link.outages = outages;
        link.run(Duration::from_secs(20));
        let mut flows = link.run(Duration::from_secs(100)).into_iter();
        (
            flows.next().unwrap_or_default(),
            flows.next().unwrap_or_default(),
        )
    }

    #[test]
    fn random_loss_does_not_hold_back_a_lone_sender() {
        for loss in [5, 20, 40] {
            for outages in [None, Some(ms(4500))] {
                let (own, _) = delivered(ms(200), loss, outages, false);
                assert!(own >= 55_000, "loss {loss}, {outages:?}: {own}");
            }
        }
    }

    #[test]
    fn a_foreground_flow_gets_more_even_if_the_queue_is_short() {
        for buffer in [15, 30, 100] {
            let (own, foreground) = delivered(ms(buffer), 0, None, true);
            assert!(
                foreground * 2 >= own * 3,
                "buffer {buffer}: {own}, {foreground}"
            );
        }
    }

    #[test]
    fn a_foreground_flow_keeps_most_of_its_rate_on_a_lossy_path() {
        // It delivers 37000 to 39000 packets next to a sender that halves for every loss.
        let (own, foreground) = delivered(ms(30), 5, None, true);
        assert!(foreground >= 24_000, "{own}, {foreground}");
    }

    #[test]
    fn an_idle_refill_does_not_postpone_the_next_slowdown_beyond_the_history() -> TestResult {
        let mut path = Path::cruising(4, LONG);
        path.controller.window.bytes = 2 * PACKET;
        path.controller.window.phase = Phase::Refill { since: path.now };
        path.now = after(path.now, Duration::from_hours(1));
        path.round(LONG);
        let Phase::Cruise { slowdown_at } = path.controller.window.phase else {
            return Err("refill did not finish".into());
        };
        assert_eq!(slowdown_at.duration_since(path.now), MAX_SLOWDOWN_INTERVAL);
        Ok(())
    }

    #[test]
    fn base_delay_follows_a_longer_route_after_ten_minutes() {
        let mut path = Path::cruising(10, ms(50));
        let start = path.now;
        path.controller
            .delays
            .record(after(start, Duration::from_secs(599)), LONG);
        assert_eq!(path.controller.delays.base(), Some(ms(50)));
        path.controller
            .delays
            .record(after(start, Duration::from_mins(10)), LONG);
        assert_eq!(path.controller.delays.base(), Some(LONG));
    }

    #[test]
    fn loss_is_never_gentler_than_new_reno() {
        for packets in [2, 3, 5, 100] {
            for persistent in [false, true] {
                let mut path = Path::cruising(packets, LONG);
                let mut config = NewRenoConfig::default();
                config.initial_window(packets * PACKET);
                let mut reno = Arc::new(config).build(path.now, MTU);
                // NewReno ignores packets sent at the time of its creation.
                let sent = after(path.now, ms(1));
                path.now = after(sent, LONG);
                path.lose(sent, persistent, false);
                reno.on_congestion_event(path.now, sent, persistent, false, PACKET, 0);
                assert!(path.controller.window() <= reno.window());
                assert!(path.controller.window() >= 2 * PACKET);

                // A second loss from the same flight does not count again.
                let window = path.controller.window();
                path.lose(sent, false, false);
                assert_eq!(path.controller.window(), window);
            }
        }
    }

    #[test]
    fn packets_sent_before_a_loss_do_not_grow_the_window() {
        let mut path = Path::cruising(20, LONG);
        path.send(20);
        path.now = after(path.now, ms(1));
        path.lose(path.now, false, false);
        assert_eq!(path.controller.window(), 10 * PACKET);
        path.acknowledge_all(LONG, false);
        assert_eq!(path.controller.window(), 10 * PACKET);
        assert_eq!(path.round(LONG), 11 * PACKET);
    }

    #[test]
    fn loss_during_a_slowdown_halves_the_window_to_return_to() {
        let mut path = Path::cruising(20, LONG);
        path.controller.window.phase = Phase::Cruise {
            slowdown_at: path.now,
        };
        path.controller.advance_phase(path.now);
        path.lose(path.now, false, false);
        assert_eq!(path.controller.window(), 2 * PACKET);
        assert_eq!(path.controller.window.threshold, 10 * PACKET);
    }

    #[test]
    fn persistent_congestion_measures_the_path_again() {
        let mut path = Path::cruising(20, ms(50));
        path.lose(path.now, true, false);
        assert_eq!(path.controller.window(), 2 * PACKET);
        assert_eq!(path.controller.window.threshold, 10 * PACKET);
        path.round(LONG);
        assert_eq!(path.controller.delays.base(), Some(LONG));
    }

    #[test]
    fn spurious_loss_restores_the_window_unless_congestion_was_real() {
        let mut path = Path::cruising(20, LONG);
        path.lose(path.now, false, false);
        path.controller.on_spurious_congestion_event();
        assert_eq!(path.controller.window(), 20 * PACKET);
        path.controller.on_spurious_congestion_event();
        assert_eq!(path.controller.window(), 20 * PACKET);

        // An ECN mark in the same round trip confirms the congestion.
        path.lose(path.now, false, false);
        path.lose(path.now, false, true);
        path.controller.on_spurious_congestion_event();
        assert_eq!(path.controller.window(), 10 * PACKET);
    }

    #[test]
    fn unused_window_does_not_grow() {
        let mut path = Path::cruising(20, LONG);
        path.send(20);
        path.acknowledge_all(LONG, true);
        assert_eq!(path.controller.window(), 20 * PACKET);
        // Held back by pacing: `noq` does not report this as application-limited.
        for _ in 0..10 {
            path.send(9);
            path.acknowledge_all(LONG, false);
        }
        assert_eq!(path.controller.window(), 20 * PACKET);
        path.send(10);
        path.acknowledge_all(LONG, false);
        path.send(10);
        path.acknowledge_all(LONG, false);
        assert_eq!(path.controller.window(), 21 * PACKET);
    }

    #[test]
    fn cap_changes_apply_to_a_live_controller() {
        let cap = RateCap::default();
        let mut path = Path::new(cap.clone());
        assert_eq!(path.controller.metrics().pacing_rate, None);
        cap.set(50_000);
        assert_eq!(path.controller.metrics().pacing_rate, Some(50_000));

        // 4 packets in 200 ms, with the 5/4 of the `noq` pacer.
        path.round(LONG);
        assert_eq!(path.controller.metrics().pacing_rate, Some(30_000));
        cap.set(20_000);
        assert_eq!(path.controller.metrics().pacing_rate, Some(20_000));
        assert_eq!(
            path.controller.clone_box().metrics().pacing_rate,
            Some(20_000)
        );
        cap.set(1);
        assert_eq!(path.controller.metrics().pacing_rate, Some(MIN_RATE_CAP));
        cap.set(0);
        assert_eq!(path.controller.metrics().pacing_rate, None);
    }

    #[test]
    fn reused_packet_numbers_give_no_sample() {
        let mut path = Path::new(RateCap::default());
        path.controller.on_packet_sent(path.now, MTU, 0);
        path.controller.on_packet_sent(path.now, MTU, 1);
        // Another packet number space, much later.
        path.now = after(path.now, LONG);
        path.controller.on_packet_sent(path.now, MTU, 1);
        path.now = after(path.now, ms(1));
        path.controller
            .on_end_acks(path.now, PACKET, false, Some(1));
        assert_eq!(path.controller.delays.base(), None);
        assert_eq!(path.controller.window(), 2 * PACKET);
    }

    #[test]
    fn a_rebound_path_starts_with_an_empty_flight() {
        let mut path = Path::cruising(20, LONG);
        path.send(20);
        let mut rebound = path.controller.clone_box();
        rebound.on_end_acks(after(path.now, LONG), 0, false, Some(19));
        assert_eq!(rebound.window(), 20 * PACKET);
    }

    #[test]
    fn minimum_window_follows_the_mtu() {
        let mut path = Path::new(RateCap::default());
        path.controller.on_mtu_update(1452);
        assert_eq!(path.controller.window(), 2 * 1452);
        path.lose(path.now, true, false);
        assert_eq!(path.controller.window(), 2 * 1452);
        path.controller.on_mtu_update(1200);
        path.lose(after(path.now, ms(1)), true, false);
        assert_eq!(path.controller.window(), 2 * PACKET);
    }

    #[test]
    fn target_delay_outside_the_range_is_rejected() -> TestResult {
        let with_target = |target_delay| PeerConnConfig {
            congestion: CongestionControl::Yielding(YieldingConfig {
                target_delay,
                ..YieldingConfig::default()
            }),
            ..PeerConnConfig::default()
        };
        assert_eq!(
            PeerConnConfig::default().congestion,
            CongestionControl::Standard
        );
        for valid in [ms(10), DEFAULT_TARGET_DELAY, ms(100)] {
            with_target(valid).validate()?;
        }
        for invalid in [
            Duration::ZERO,
            Duration::from_micros(9_999),
            Duration::from_micros(100_001),
            Duration::MAX,
        ] {
            let config = with_target(invalid);
            assert!(matches!(
                config.validate(),
                Err(PathError::InvalidCongestionConfig { .. })
            ));
            let mut transport = noq::TransportConfig::default();
            assert!(crate::configure_congestion(&mut transport, &config.congestion).is_err());
        }
        Ok(())
    }
}
