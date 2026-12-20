use std::io;
use std::num::NonZeroU64;
use std::sync::{Mutex, PoisonError};
use std::task::Poll;
use std::time::{Duration, Instant};

const NANOS_PER_SECOND: u128 = 1_000_000_000;

/// A host-wide token bucket. Share one instance across connections, paths and transports.
/// Admitted bytes over any interval are bounded by `burst + rate * interval`.
#[derive(Debug)]
pub struct UplinkBudget {
    rate: NonZeroU64,
    burst: u64,
    bucket: Mutex<Bucket>,
}

#[derive(Debug)]
struct Bucket {
    last: Instant,
    credit: u128,
}

/// Explicit send admission result before entering the underlying socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UplinkError {
    /// Retry after the next potential replenishment, then compete for the shared credit.
    #[error("uplink budget exhausted, retry after {0:?}")]
    Wait(Duration),
    /// The batch can never fit the configured burst. Split it or increase the burst.
    #[error("send of {bytes} bytes exceeds uplink burst {burst}")]
    AboveBurst {
        /// Full accounted egress size.
        bytes: u64,
        /// Configured maximum burst.
        burst: u64,
    },
}

impl UplinkBudget {
    /// Starts with one full burst of credit shared by all senders.
    pub fn new(rate_bytes_per_second: NonZeroU64, burst_bytes: NonZeroU64) -> Self {
        Self {
            rate: rate_bytes_per_second,
            burst: burst_bytes.get(),
            bucket: Mutex::new(Bucket {
                last: Instant::now(),
                credit: u128::from(burst_bytes.get()) * NANOS_PER_SECOND,
            }),
        }
    }

    /// Configured burst ceiling in bytes.
    pub const fn burst_bytes(&self) -> u64 {
        self.burst
    }

    /// Admits a nonblocking send with already accounted egress bytes. The callback executes
    /// under the shared lock and must not re-enter the budget or block. `Pending` spends nothing.
    /// An I/O error conservatively consumes the attempted bytes (a partial send may have occurred).
    ///
    /// A panic inside `send` leaves the bucket numbers untouched, so the lock is recovered
    /// instead of failing every later sender closed.
    pub fn try_send<T>(
        &self,
        bytes: u64,
        send: impl FnOnce() -> Poll<io::Result<T>>,
    ) -> Result<Poll<io::Result<T>>, UplinkError> {
        self.try_send_with_clock(bytes, Instant::now, send)
    }

    fn try_send_with_clock<T>(
        &self,
        bytes: u64,
        now: impl FnOnce() -> Instant,
        send: impl FnOnce() -> Poll<io::Result<T>>,
    ) -> Result<Poll<io::Result<T>>, UplinkError> {
        if bytes > self.burst {
            return Err(UplinkError::AboveBurst {
                bytes,
                burst: self.burst,
            });
        }
        let rate = u128::from(self.rate.get());
        let ceiling = u128::from(self.burst) * NANOS_PER_SECOND;
        let cost = u128::from(bytes) * NANOS_PER_SECOND;
        let mut bucket = self.bucket.lock().unwrap_or_else(PoisonError::into_inner);
        let now = now();
        if let Some(elapsed) = now.checked_duration_since(bucket.last) {
            bucket.credit = bucket
                .credit
                .saturating_add(elapsed.as_nanos().saturating_mul(rate))
                .min(ceiling);
            bucket.last = now;
        }
        if bucket.credit < cost {
            let ns = cost.saturating_sub(bucket.credit).div_ceil(rate);
            let seconds = u64::try_from(ns / NANOS_PER_SECOND).unwrap_or(u64::MAX);
            let nanos = u32::try_from(ns % NANOS_PER_SECOND).unwrap_or(0);
            return Err(UplinkError::Wait(Duration::new(seconds, nanos)));
        }
        let result = send();
        if result.is_ready() {
            bucket.credit = bucket.credit.saturating_sub(cost);
        }
        Ok(result)
    }
}

/// Computes UDP payload plus IP/UDP and optional encapsulation overhead for every GSO segment.
/// Additional tunnel or link overhead is accounted by the host at the matching egress boundary.
pub fn udp_egress_bytes(
    payload_len: usize,
    segment_size: Option<usize>,
    ipv6: bool,
    extra_bytes_per_packet: usize,
) -> Option<u64> {
    let packets = match segment_size {
        None => 1,
        Some(0) => return None,
        Some(size) => payload_len.div_ceil(size).max(1),
    };
    let overhead: usize = if ipv6 { 48 } else { 28 };
    let bytes = overhead
        .checked_add(extra_bytes_per_packet)?
        .checked_mul(packets)?
        .checked_add(payload_len)?;
    u64::try_from(bytes).ok()
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::task::Poll;
    use std::time::{Duration, Instant};

    use super::{UplinkBudget, UplinkError, udp_egress_bytes};

    #[test]
    fn failed_send_spends_exactly_the_attempted_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let quota = NonZeroU64::new(100).ok_or("nonzero quota")?;
        let budget = UplinkBudget::new(quota, quota);
        let now = Instant::now();
        let failed = budget.try_send_with_clock::<()>(
            75,
            || now,
            || Poll::Ready(Err(std::io::ErrorKind::BrokenPipe.into())),
        )?;
        assert!(
            matches!(failed, Poll::Ready(Err(e)) if e.kind() == std::io::ErrorKind::BrokenPipe)
        );
        let retry = budget.try_send_with_clock(100, || now, || Poll::Ready(Ok(())));
        assert!(
            matches!(retry, Err(UplinkError::Wait(delay)) if delay == Duration::from_millis(750))
        );
        Ok(())
    }

    #[test]
    fn udp_cost_rejects_zero_segments_and_overflow() -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(udp_egress_bytes(1, Some(0), false, 0), None);
        assert_eq!(udp_egress_bytes(1, None, true, usize::MAX), None);
        assert_eq!(udp_egress_bytes(2, Some(1), false, usize::MAX / 2), None);
        assert_eq!(udp_egress_bytes(usize::MAX, None, false, 0), None);
        let largest = usize::MAX.checked_sub(28).ok_or("IPv4 overhead")?;
        assert_eq!(
            udp_egress_bytes(largest, None, false, 0),
            Some(u64::try_from(usize::MAX)?)
        );
        Ok(())
    }

    #[test]
    fn concurrent_senders_share_credit_and_batch_overhead() -> Result<(), Box<dyn std::error::Error>>
    {
        let rate = NonZeroU64::new(100).ok_or("nonzero rate")?;
        let bytes = udp_egress_bytes(2_500, Some(1_200), true, 17).ok_or("UDP accounting")?;
        assert_eq!(bytes, 2_695);
        let burst = NonZeroU64::new(4_000).ok_or("nonzero burst")?;
        let budget = UplinkBudget::new(rate, burst);
        let sent = AtomicU64::new(0);
        let now = Instant::now();
        std::thread::scope(|scope| {
            for _ in 0..6 {
                let _handle = scope.spawn(|| {
                    let _result = budget.try_send_with_clock(
                        bytes,
                        || now,
                        || {
                            sent.fetch_add(bytes, Ordering::Relaxed);
                            Poll::Ready(Ok(()))
                        },
                    );
                });
            }
        });
        assert_eq!(sent.load(Ordering::Relaxed), bytes);
        let retry = budget.try_send_with_clock(bytes, || now, || Poll::Ready(Ok(())));
        assert!(
            matches!(retry, Err(UplinkError::Wait(delay)) if delay == Duration::from_millis(13_900))
        );
        Ok(())
    }

    #[test]
    fn blocked_socket_does_not_spend_credit_and_refill_is_continuous()
    -> Result<(), Box<dyn std::error::Error>> {
        let quota = NonZeroU64::new(100).ok_or("nonzero quota")?;
        let budget = UplinkBudget::new(quota, quota);
        let now = Instant::now();
        assert!(
            budget
                .try_send_with_clock::<()>(100, || now, || Poll::Pending)?
                .is_pending()
        );
        assert!(matches!(
            budget.try_send_with_clock(100, || now, || Poll::Ready(Ok(())))?,
            Poll::Ready(Ok(()))
        ));
        assert!(
            matches!(budget.try_send_with_clock(1, || now, || Poll::Ready(Ok(()))), Err(UplinkError::Wait(delay)) if delay == Duration::from_millis(10))
        );
        let later = now.checked_add(Duration::from_millis(10)).ok_or("clock")?;
        assert!(matches!(
            budget.try_send_with_clock(1, || later, || Poll::Ready(Ok(())))?,
            Poll::Ready(Ok(()))
        ));
        Ok(())
    }

    #[test]
    fn a_panicking_sender_does_not_fail_later_sends_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let rate = NonZeroU64::new(1_000).ok_or("nonzero rate")?;
        let burst = NonZeroU64::new(1_000).ok_or("nonzero burst")?;
        let budget = UplinkBudget::new(rate, burst);
        assert_eq!(budget.burst_bytes(), 1_000);

        let unwound = std::panic::catch_unwind(std::panic::AssertUnwindSafe(
            || -> Result<(), &'static str> {
                let _guard = budget.bucket.lock().map_err(|_| "already poisoned")?;
                std::panic::resume_unwind(Box::new("sender panicked mid-send"));
            },
        ));
        assert!(unwound.is_err());

        // The bucket numbers were not mutated by the unwinding sender, so admission continues.
        assert!(matches!(
            budget.try_send(500, || Poll::Ready(Ok(())))?,
            Poll::Ready(Ok(()))
        ));
        Ok(())
    }

    #[test]
    fn a_batch_above_the_burst_is_rejected_explicitly() -> Result<(), Box<dyn std::error::Error>> {
        let rate = NonZeroU64::new(1_000).ok_or("nonzero rate")?;
        let burst = NonZeroU64::new(1_000).ok_or("nonzero burst")?;
        let budget = UplinkBudget::new(rate, burst);
        assert!(matches!(
            budget.try_send(1_001, || Poll::Ready(Ok(()))),
            Err(UplinkError::AboveBurst {
                bytes: 1_001,
                burst: 1_000,
            })
        ));
        Ok(())
    }
}
