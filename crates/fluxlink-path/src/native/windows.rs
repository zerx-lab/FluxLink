//! Flow control windows that follow the measured bandwidth-delay product of a session.
//!
//! Every admitted session has [`BASE_WINDOW`] for receiving and [`MIN_SEND_WINDOW`] for sending.
//! A longer or faster path needs more, or the sender waits. What a session has above that comes
//! from a [`WindowBudget`] that all sessions share, so their number cannot exhaust the memory.
//!
//! The receive window grows only with what this end reads. A peer that floods a session which
//! nobody reads stays at the window that it has. The send window is small on a slow path, because
//! what it holds is lost when the peer gives up a stream.

use std::fmt;
use std::sync::atomic::Ordering;
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use noq::VarInt;
use tokio::time::{Instant, sleep};

use super::session::Live;

const MIB: u64 = 1024 * 1024;
/// Memory protection: what the peer of any admitted session may send without this end reading
/// it, and without asking the budget. It fills 1 Gbit/s up to an RTT of 134 ms.
pub(super) const BASE_WINDOW: u32 = 16 * 1024 * 1024;
const BASE: u64 = BASE_WINDOW as u64;
/// Memory protection: what any admitted session may hold for sending without asking the
/// [`WindowBudget`], in bytes. It covers slow start until the first measurement.
pub const MIN_SEND_WINDOW: u64 = MIB;
/// Memory protection: the most that one session may hold in each direction. It is five times
/// what 1 Gbit/s at an RTT of 200 ms has in flight.
const MAX_WINDOW: u64 = 128 * MIB;
/// noq cannot change this one in a live session, so it is above [`MAX_WINDOW`]: the connection
/// window then limits the memory, and one stream can use all of it. QUIC announces new credit
/// after an eighth of a window, hence the margin.
pub(super) const STREAM_WINDOW: u32 = 160 * 1024 * 1024;
/// Memory protection: the default of [`WindowBudget`].
const DEFAULT_BUDGET: u64 = 512 * MIB;

/// Bounds of the time between two measurements, which is otherwise one round trip.
const MIN_ROUND: Duration = Duration::from_millis(50);
const MAX_ROUND: Duration = Duration::from_millis(500);
/// A window keeps up with the highest demand of this time and of the same time before it. So a
/// short pause costs nothing, and an idle session has returned its budget after twice this time.
const HOLD: Duration = Duration::from_secs(2);

static SHARED: LazyLock<WindowBudget> = LazyLock::new(|| WindowBudget::new(DEFAULT_BUDGET));

/// Memory for the flow control windows of all sessions that share it, as far as they exceed what
/// each session has anyway: 16 MiB for receiving and [`MIN_SEND_WINDOW`] for sending. A session
/// takes from it what its path needs, returns it when idle, and returns all of it when it ends.
///
/// If the sessions need more than there is, those with a small need get all of it, and the
/// others get equal parts of the rest. A session that has more than its part gives it up within
/// a round trip, or once this end has read what the peer may already send.
///
/// Clones share the same budget. [`Default`] is the one of the process, with 512 MiB, so
/// endpoints with a default configuration share it as well.
///
/// QUIC cannot take back credit. A peer that was allowed to send more before it went idle can
/// still use that once, although the budget has the memory back. It stays in memory only until
/// this end reads it. Likewise, data that waits for its acknowledgement when a send window
/// shrinks stays in memory until then.
#[derive(Clone)]
pub struct WindowBudget(Arc<Pool>);

struct Pool {
    limit: u64,
    state: Mutex<Shares>,
}

/// How many windows can ask for the same number of MiB.
const SIZES: usize = (MAX_WINDOW / MIB) as usize;

struct Shares {
    used: u64,
    /// The number of windows that want 1 MiB, 2 MiB and so on.
    wanting: [u64; SIZES],
}

impl Shares {
    /// The most that one window may hold, so that all get the same unless they want less.
    fn ceiling(&self, limit: u64) -> u64 {
        let mut unmet: u64 = self.wanting.iter().sum();
        let (mut left, mut level) = (limit, 0_u64);
        for satisfied in &self.wanting {
            let step = unmet.saturating_mul(MIB);
            if step > left {
                return level.saturating_add(left.checked_div(unmet).unwrap_or(0));
            }
            left = left.saturating_sub(step);
            level = level.saturating_add(MIB);
            unmet = unmet.saturating_sub(*satisfied);
        }
        level
    }

    fn count(&mut self, wanted: u64) -> Option<&mut u64> {
        let index = wanted.div_ceil(MIB).checked_sub(1)?;
        self.wanting.get_mut(usize::try_from(index).ok()?)
    }
}

impl WindowBudget {
    /// A budget of its own. With zero `bytes`, no window grows.
    pub fn new(bytes: u64) -> Self {
        Self(Arc::new(Pool {
            limit: bytes,
            state: Mutex::new(Shares {
                used: 0,
                wanting: [0; SIZES],
            }),
        }))
    }

    pub fn limit(&self) -> u64 {
        self.0.limit
    }

    /// What sessions hold at this moment, never more than the limit.
    pub fn used(&self) -> u64 {
        self.shares().used
    }

    fn shares(&self) -> MutexGuard<'_, Shares> {
        self.0.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn grant(&self) -> Grant {
        Grant {
            budget: self.clone(),
            wanted: 0,
            held: 0,
        }
    }
}

impl Default for WindowBudget {
    fn default() -> Self {
        WindowBudget::clone(&SHARED)
    }
}

impl fmt::Debug for WindowBudget {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowBudget")
            .field("limit", &self.limit())
            .field("used", &self.used())
            .finish()
    }
}

/// Two handles are equal if they share one budget.
impl PartialEq for WindowBudget {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for WindowBudget {}

/// The part of a budget that one window holds. Dropping it returns that part.
struct Grant {
    budget: WindowBudget,
    wanted: u64,
    held: u64,
}

impl Grant {
    /// Registers what the window wants, and returns the part of it that is fair to all others.
    fn share(&mut self, wanted: u64) -> u64 {
        let mut shares = self.budget.shares();
        if let Some(count) = shares.count(self.wanted) {
            *count = count.saturating_sub(1);
        }
        if let Some(count) = shares.count(wanted) {
            *count = count.saturating_add(1);
        }
        self.wanted = wanted;
        wanted.min(shares.ceiling(self.budget.limit()))
    }

    /// Returns what it holds afterwards, which is less than `amount` while others still hold
    /// more than their share.
    fn hold(&mut self, amount: u64) -> u64 {
        let mut shares = self.budget.shares();
        let others = shares.used.saturating_sub(self.held);
        let free = self.budget.limit().saturating_sub(others);
        self.held = amount.min(free);
        shares.used = others.saturating_add(self.held);
        self.held
    }
}

impl Drop for Grant {
    fn drop(&mut self) {
        self.share(0);
        self.hold(0);
    }
}

/// What a session did since the last measurement, and the state of the path that carries it.
#[derive(Clone, Copy)]
struct Sample {
    elapsed: Duration,
    rtt: Duration,
    cwnd: u64,
    /// Bytes that this end has sent.
    sent: u64,
    /// Stream bytes that this end has read.
    consumed: u64,
}

impl Sample {
    /// Bytes per round trip, if `bytes` is the amount of this sample.
    fn per_round(&self, bytes: u64) -> u64 {
        u128::from(bytes)
            .saturating_mul(self.rtt.as_micros())
            .checked_div(self.elapsed.as_micros())
            .map_or(0, |bytes| u64::try_from(bytes).unwrap_or(u64::MAX))
    }
}

/// The highest demand of the last one to two [`HOLD`] times.
#[derive(Default)]
struct Peak {
    before: u64,
    now: u64,
    age: Duration,
}

impl Peak {
    fn update(&mut self, demand: u64, elapsed: Duration) -> u64 {
        self.age = self.age.saturating_add(elapsed);
        if self.age >= HOLD {
            self.before = std::mem::take(&mut self.now);
            self.age = Duration::ZERO;
        }
        self.now = self.now.max(demand);
        self.now.max(self.before)
    }
}

/// The window for a `demand`, before the budget has its say. It is in whole MiB, so that small
/// variations do not change it.
fn window_for(demand: u64, least: u64) -> u64 {
    demand.clamp(least, MAX_WINDOW).next_multiple_of(MIB)
}

/// Twice what this end reads per round trip, so a sender that the window holds back can double
/// its rate in each one.
struct ReceiveWindow {
    window: u64,
    /// Credit beyond `window` that the peer still has from a larger one. noq grants no new
    /// credit until this end has read that much.
    debt: u64,
    peak: Peak,
    grant: Grant,
}

impl ReceiveWindow {
    fn new(budget: &WindowBudget) -> Self {
        Self {
            window: BASE,
            debt: 0,
            peak: Peak::default(),
            grant: budget.grant(),
        }
    }

    /// Returns the new window if it has to change.
    fn update(&mut self, sample: &Sample) -> Option<u64> {
        self.debt = self.debt.saturating_sub(sample.consumed);
        let demand = sample.per_round(sample.consumed).saturating_mul(2);
        let target = window_for(self.peak.update(demand, sample.elapsed), BASE);
        let share = self.grant.share(target.saturating_sub(BASE));
        let next = if target == BASE {
            self.grant.hold(0);
            BASE
        } else {
            let target = BASE.saturating_add(share);
            // The peer can use all of its credit, so the budget has to cover the debt too.
            let credit = self.window.saturating_add(self.debt);
            let covered = target.max(credit).saturating_sub(BASE);
            let allowed = target.min(BASE.saturating_add(self.grant.hold(covered)));
            match allowed.checked_sub(credit) {
                Some(more) => self.window.saturating_add(more),
                None => self.window.min(allowed),
            }
        };
        self.debt = self.debt.saturating_add(self.window.saturating_sub(next));
        replace(&mut self.window, next)
    }
}

/// Twice the congestion window that the path will have at the next measurement. So the data for
/// the next round trip is ready while that of the last one waits for its acknowledgement, and
/// slow start never waits for a measurement.
struct SendWindow {
    window: u64,
    /// The congestion window at the last measurement.
    cwnd: u64,
    peak: Peak,
    grant: Grant,
}

impl SendWindow {
    fn new(budget: &WindowBudget, cwnd: u64) -> Self {
        Self {
            window: MIN_SEND_WINDOW,
            cwnd,
            peak: Peak::default(),
            grant: budget.grant(),
        }
    }

    /// Returns the new window if it has to change.
    fn update(&mut self, sample: &Sample) -> Option<u64> {
        // Several round trips can pass between two measurements. Growth goes on at the same rate.
        let last = std::mem::replace(&mut self.cwnd, sample.cwnd);
        let ahead = |bytes: u64| {
            u128::from(bytes)
                .saturating_mul(sample.cwnd.max(last).into())
                .checked_div(last.into())
                .map_or(bytes, |bytes| u64::try_from(bytes).unwrap_or(u64::MAX))
        };
        // The congestion window stays large when there is nothing to send. In slow start it is
        // twice what was sent in the last round trip.
        let flight = sample
            .cwnd
            .min(sample.per_round(sample.sent).saturating_mul(2));
        let recent = self
            .peak
            .update(ahead(flight).saturating_mul(2), sample.elapsed);
        // A path that has become slower cannot use what it needed before.
        let demand = recent.min(ahead(sample.cwnd).saturating_mul(2));
        let wanted = window_for(demand, MIN_SEND_WINDOW).saturating_sub(MIN_SEND_WINDOW);
        let share = self.grant.share(wanted);
        let next = MIN_SEND_WINDOW.saturating_add(self.grant.hold(share));
        replace(&mut self.window, next)
    }
}

fn replace(window: &mut u64, next: u64) -> Option<u64> {
    (std::mem::replace(window, next) != next).then_some(next)
}

/// Adapts the windows of an admitted session until its connection closes. The task holds the
/// grants, so the budget gets them back however it ends. It does not keep the session alive.
pub(super) fn follow(live: &Arc<Live>, budget: &WindowBudget) {
    let mut closed = live.connection.on_closed();
    let mut receive = ReceiveWindow::new(budget);
    let mut send = SendWindow::new(budget, live.path_stats().map_or(0, |path| path.cwnd));
    let mut last_consumed = live.consumed.load(Ordering::Relaxed);
    let mut last_sent = live.connection.stats().sent_bytes;
    let mut sampled_at = Instant::now();
    let live = Arc::downgrade(live);
    drop(tokio::spawn(async move {
        let mut round = MIN_ROUND;
        loop {
            tokio::select! {
                biased;
                _ = &mut closed => return,
                () = sleep(round) => {}
            }
            let Some(live) = live.upgrade() else {
                return;
            };
            // Without a path the session needs nothing, and others may need its budget.
            let (rtt, cwnd) = live
                .path_stats()
                .map_or((Duration::ZERO, 0), |path| (path.rtt, path.cwnd));
            let now = Instant::now();
            let total_consumed = live.consumed.load(Ordering::Relaxed);
            let total_sent = live.connection.stats().sent_bytes;
            let sample = Sample {
                elapsed: now.saturating_duration_since(sampled_at),
                rtt,
                cwnd,
                sent: total_sent.saturating_sub(last_sent),
                consumed: total_consumed.saturating_sub(last_consumed),
            };
            (sampled_at, last_sent, last_consumed) = (now, total_sent, total_consumed);
            if let Some(window) = receive.update(&sample)
                && let Ok(window) = VarInt::try_from(window)
            {
                live.connection.set_receive_window(window);
            }
            if let Some(window) = send.update(&sample) {
                live.connection.set_send_window(window);
            }
            round = rtt.clamp(MIN_ROUND, MAX_ROUND);
        }
    }));
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, UdpSocket};
    use std::time::Duration;

    use noq::Runtime;
    use tokio::time::timeout;

    use super::{
        BASE, BASE_WINDOW, DEFAULT_BUDGET, HOLD, MAX_ROUND, MAX_WINDOW, MIB, MIN_ROUND,
        MIN_SEND_WINDOW, ReceiveWindow, STREAM_WINDOW, Sample, SendWindow, WindowBudget,
    };
    use crate::native::NativeEndpoint;
    use crate::native::tests::{allow_all, ticket};
    use crate::rpk::Identity;
    use crate::{ConnectionPath, PeerConnConfig};

    const RTT: Duration = Duration::from_millis(200);
    /// In flight at 125 MB/s and an RTT of 200 ms.
    const IN_FLIGHT: u64 = 25_000_000;
    /// The initial congestion window of noq.
    const INITIAL: u64 = 14_720;

    /// One round trip of [`RTT`].
    fn round(consumed: u64, sent: u64, cwnd: u64) -> Sample {
        Sample {
            elapsed: RTT,
            rtt: RTT,
            cwnd,
            sent,
            consumed,
        }
    }

    fn idle() -> Sample {
        round(0, 0, MAX_WINDOW)
    }

    /// Rounds after which nothing of an earlier demand is left.
    fn forget() -> impl Iterator<Item = Sample> {
        let rounds = HOLD.as_millis() * 2 / RTT.as_millis() + 1;
        (0..rounds).map(|_| idle())
    }

    #[test]
    fn a_long_fast_path_gets_its_receive_window_within_a_few_round_trips() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        for _ in 0..3 {
            let consumed = receive.window.min(IN_FLIGHT);
            receive.update(&round(consumed, 0, 0));
        }
        assert!(receive.window >= 2 * IN_FLIGHT, "{}", receive.window);
        assert!(receive.window <= MAX_WINDOW);
    }

    /// The window is never what limits the sender, so no other rule can reach 125 MB/s earlier.
    #[test]
    fn slow_start_never_waits_for_the_send_window() {
        for rtt in [200, 100, 50, 20].map(Duration::from_millis) {
            let budget = WindowBudget::new(1024 * MIB);
            let mut send = SendWindow::new(&budget, INITIAL);
            let in_flight = u64::try_from(rtt.as_millis()).unwrap_or(u64::MAX) * 125_000;
            // Acknowledgements arrive all the time, 20 times per round trip. Each lets the
            // window grow at once, which is faster than doubling it per round trip.
            let step = rtt / 20;
            let (mut cwnd, mut total, mut elapsed) = (INITIAL, 0, Duration::ZERO);
            let mut next = MIN_ROUND;
            while cwnd < in_flight {
                assert!(send.window >= cwnd, "{} for {cwnd}, {rtt:?}", send.window);
                total += cwnd / 20;
                cwnd = (cwnd + cwnd / 20).min(in_flight);
                elapsed += step;
                if elapsed >= next {
                    send.update(&Sample {
                        elapsed,
                        rtt,
                        cwnd,
                        sent: total,
                        consumed: 0,
                    });
                    (total, elapsed) = (0, Duration::ZERO);
                    next = rtt.clamp(MIN_ROUND, MAX_ROUND);
                }
            }
            assert!(send.window >= in_flight, "{}, {rtt:?}", send.window);
            for _ in 0..2 {
                send.update(&Sample {
                    elapsed: rtt,
                    rtt,
                    ..round(0, in_flight, in_flight)
                });
            }
            assert!(send.window >= 2 * in_flight, "{}, {rtt:?}", send.window);
        }
    }

    #[test]
    fn a_slow_uplink_buffers_no_more_than_the_floor() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut send = SendWindow::new(&budget, INITIAL);
        // 500 KB/s, in an application that always has more to send. The congestion window grows by
        // what is acknowledged, until the queue before the uplink is full.
        let mut cwnd = INITIAL;
        for _ in 0..50 {
            let delivered = cwnd.min(100_000);
            cwnd = (cwnd + delivered).min(200_000);
            send.update(&round(0, delivered, cwnd));
            assert_eq!(send.window, MIN_SEND_WINDOW);
        }
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn without_a_budget_the_send_window_stays_at_the_floor() {
        let budget = WindowBudget::new(0);
        let mut send = SendWindow::new(&budget, IN_FLIGHT);
        for _ in 0..10 {
            assert_eq!(send.update(&round(0, IN_FLIGHT, IN_FLIGHT)), None);
        }
        assert_eq!(send.window, MIN_SEND_WINDOW);
    }

    #[test]
    fn two_hundred_sending_sessions_share_a_short_budget_fairly() {
        let budget = WindowBudget::new(DEFAULT_BUDGET);
        let mut sessions: Vec<_> = (0..200)
            .map(|_| SendWindow::new(&budget, IN_FLIGHT))
            .collect();
        let run = |sessions: &mut [SendWindow], count, sample: &dyn Fn(usize) -> Sample| {
            for _ in 0..30 {
                for (index, send) in sessions.iter_mut().enumerate().take(count) {
                    send.update(&sample(index));
                    assert!(budget.used() <= budget.limit());
                }
            }
        };
        let busy = |_| round(0, IN_FLIGHT, IN_FLIGHT);
        let extremes = |sessions: &[SendWindow], skip, count| {
            let windows = || {
                let chosen = sessions.iter().skip(skip).take(count);
                chosen.map(|send| send.window)
            };
            (windows().min(), windows().max())
        };
        // The first ones come while there is enough for them.
        run(&mut sessions, 10, &busy);
        assert!(extremes(&sessions, 0, 10).0 >= Some(2 * IN_FLIGHT));
        // Then all want the same, and get the same.
        run(&mut sessions, 200, &busy);
        let equal = Some(MIN_SEND_WINDOW + DEFAULT_BUDGET / 200);
        assert_eq!(extremes(&sessions, 0, 200), (equal, equal));
        // Half of them now have a slow path. The others get what those leave.
        run(&mut sessions, 200, &|index| {
            if index < 100 {
                round(0, 100_000, 200_000)
            } else {
                busy(index)
            }
        });
        let floor = Some(MIN_SEND_WINDOW);
        let larger = Some(MIN_SEND_WINDOW + DEFAULT_BUDGET / 100);
        assert_eq!(extremes(&sessions, 0, 100), (floor, floor));
        assert_eq!(extremes(&sessions, 100, 100), (larger, larger));
        // All but one are idle, and then all have ended.
        run(&mut sessions, 200, &|index| {
            if index == 0 { busy(index) } else { idle() }
        });
        let (alone, _) = extremes(&sessions, 0, 1);
        assert!(alone >= Some(2 * IN_FLIGHT));
        assert_eq!(Some(MIN_SEND_WINDOW + budget.used()), alone);
        sessions.clear();
        assert_eq!(budget.used(), 0);
    }

    /// A receiver can give up only the credit that its peer has used.
    #[test]
    fn a_receiver_makes_room_for_senders() {
        let budget = WindowBudget::new(100 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        for _ in 0..5 {
            receive.update(&round(receive.window, 0, 0));
        }
        assert_eq!(budget.used(), budget.limit());
        let mut send = SendWindow::new(&budget, MAX_WINDOW);
        for _ in 0..10 {
            receive.update(&round(receive.window, 0, 0));
            send.update(&round(0, MAX_WINDOW, MAX_WINDOW));
            assert!(budget.used() <= budget.limit());
        }
        assert_eq!(receive.window - BASE, budget.limit() / 2);
        assert_eq!(send.window - MIN_SEND_WINDOW, budget.limit() / 2);
    }

    #[test]
    fn a_window_follows_the_round_trip_time_of_the_active_path() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        for _ in 0..3 {
            receive.update(&round(IN_FLIGHT, 0, 0));
        }
        // From the relay to a direct path, at the same rate.
        let direct = Sample {
            rtt: Duration::from_millis(20),
            ..round(IN_FLIGHT, 0, 0)
        };
        for _ in forget() {
            receive.update(&direct);
        }
        assert_eq!(receive.window, BASE);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn data_that_nobody_reads_earns_no_credit() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        for _ in 0..100 {
            assert_eq!(receive.update(&round(0, IN_FLIGHT, IN_FLIGHT)), None);
        }
        assert_eq!(receive.window, BASE);
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn sessions_share_the_budget_and_return_it_when_they_end() {
        let budget = WindowBudget::new(100 * MIB);
        let mut sessions: Vec<_> = (0..4)
            .map(|_| {
                (
                    ReceiveWindow::new(&budget),
                    SendWindow::new(&budget, IN_FLIGHT),
                )
            })
            .collect();
        for _ in 0..10 {
            for (receive, send) in &mut sessions {
                receive.update(&round(receive.window, 0, 0));
                send.update(&round(0, send.window, IN_FLIGHT));
                assert!(budget.used() <= budget.limit());
            }
        }
        let above_base = |sessions: &[(ReceiveWindow, SendWindow)]| -> u64 {
            let extra = |(receive, send): &(ReceiveWindow, SendWindow)| {
                receive.window + send.window - BASE - MIN_SEND_WINDOW
            };
            sessions.iter().map(extra).sum()
        };
        assert_eq!(above_base(&sessions), budget.limit());
        sessions.truncate(1);
        assert_eq!(above_base(&sessions), budget.used());
        sessions.clear();
        assert_eq!(budget.used(), 0);
    }

    #[test]
    fn idle_sessions_return_their_budget() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        let mut send = SendWindow::new(&budget, IN_FLIGHT);
        for _ in 0..3 {
            receive.update(&round(IN_FLIGHT, 0, 0));
            send.update(&round(0, IN_FLIGHT, IN_FLIGHT));
        }
        let (before, used) = ((receive.window, send.window), budget.used());
        // A pause of one round trip changes nothing.
        receive.update(&idle());
        send.update(&round(0, 0, IN_FLIGHT));
        assert_eq!(
            ((receive.window, send.window), budget.used()),
            (before, used)
        );
        for sample in forget() {
            receive.update(&sample);
            send.update(&sample);
        }
        assert_eq!((receive.window, send.window), (BASE, MIN_SEND_WINDOW));
        assert_eq!(budget.used(), 0);
    }

    /// The peer keeps the credit of a larger window. Repeated pauses must not add to it.
    #[test]
    fn credit_never_exceeds_the_ceiling_or_the_grant() {
        let budget = WindowBudget::new(1024 * MIB);
        let mut receive = ReceiveWindow::new(&budget);
        // As noq accounts for it: reading grants credit only once the debt is paid.
        let (mut window, mut credit, mut debt) = (BASE, BASE, 0_u64);
        for _ in 0..5 {
            for read in [credit, credit, credit / 2, MIB, IN_FLIGHT, MIB] {
                let read = read.min(credit);
                credit = credit - read + read.saturating_sub(debt);
                debt = debt.saturating_sub(read);
                if let Some(next) = receive.update(&round(read, 0, 0)) {
                    credit += next.saturating_sub(window);
                    debt += window.saturating_sub(next);
                    window = next;
                }
                assert!(credit <= MAX_WINDOW, "{credit}");
                assert!(credit <= BASE + budget.used(), "{credit}");
            }
            for sample in forget() {
                if let Some(next) = receive.update(&sample) {
                    debt += window.saturating_sub(next);
                    window = next;
                }
            }
            assert_eq!((window, budget.used()), (BASE, 0));
            assert_eq!(credit, window + debt);
        }
    }

    #[tokio::test]
    async fn one_unread_stream_can_fill_the_base_window_but_not_more()
    -> Result<(), Box<dyn std::error::Error>> {
        // An eighth of each window may be free without the peer knowing.
        assert!(u64::from(STREAM_WINDOW) / 8 * 7 > MAX_WINDOW);
        let bind = || UdpSocket::bind((Ipv4Addr::LOCALHOST, 0));
        let client = Identity::from_seed([1; 32])?;
        let server = Identity::from_seed([2; 32])?;
        let (initiator, responder) = (client.peer_id(), server.peer_id());
        // Only that of the end that receives counts here. The other one may send faster.
        let budget = WindowBudget::new(1024 * MIB);
        let endpoint = |identity, pin, windows| {
            NativeEndpoint::new(
                noq::TokioRuntime.wrap_udp_socket(bind()?)?,
                identity,
                allow_all(),
                PeerConnConfig {
                    windows,
                    ..PeerConnConfig::default()
                },
                ConnectionPath::UdpRelay,
                pin,
            )
        };
        let client = endpoint(client, None, WindowBudget::new(1024 * MIB))?;
        let server = endpoint(server, Some(initiator), budget.clone())?;
        let signed = ticket(initiator, responder)?;
        let (dialed, _accepted) = tokio::try_join!(
            client.connect(server.local_addr()?, responder, signed),
            server.accept()
        )?;
        let mut stream = dialed.open_bi().await?;
        let data = vec![0; usize::try_from(BASE_WINDOW)?];
        let (most, rest) = data.split_at(data.len() - 1024 * 1024);
        timeout(Duration::from_secs(20), stream.write_all(most)).await??;
        // Several measurements pass. None of them may give the peer more credit.
        let excess = async {
            stream.write_all(rest).await?;
            stream.write_all(rest).await
        };
        assert!(timeout(Duration::from_millis(500), excess).await.is_err());
        assert_eq!(budget.used(), 0);
        Ok(())
    }
}
