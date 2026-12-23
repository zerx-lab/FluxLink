//! Order statistics over the raw samples. Nothing here interpolates or extrapolates.
use std::time::{Duration, Instant};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Stat {
    Min,
    Mean,
    P50,
    P95,
    P99,
    Max,
}

impl Stat {
    pub(crate) const ALL: [Self; 6] = [
        Self::Min,
        Self::Mean,
        Self::P50,
        Self::P95,
        Self::P99,
        Self::Max,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Min => "min",
            Self::Mean => "mean",
            Self::P50 => "p50",
            Self::P95 => "p95",
            Self::P99 => "p99",
            Self::Max => "max",
        }
    }

    pub(crate) fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|stat| stat.name() == name)
    }

    /// Below this count a percentile would only repeat the largest sample.
    pub(crate) const fn min_samples(self) -> u32 {
        match self {
            Self::Min | Self::Mean | Self::Max => 1,
            Self::P50 => 2,
            Self::P95 => 20,
            Self::P99 => 100,
        }
    }
}

pub(crate) struct Summary {
    sorted: Vec<f64>,
    count: u32,
}

impl Summary {
    pub(crate) fn new(samples: &[f64]) -> Self {
        let mut sorted = samples.to_vec();
        sorted.sort_by(f64::total_cmp);
        Self {
            count: u32::try_from(sorted.len()).unwrap_or(u32::MAX),
            sorted,
        }
    }

    pub(crate) const fn count(&self) -> u32 {
        self.count
    }

    /// `None` if there are too few samples for `stat`.
    pub(crate) fn get(&self, stat: Stat) -> Option<f64> {
        if self.count < stat.min_samples() {
            return None;
        }
        match stat {
            Stat::Min => self.sorted.first().copied(),
            Stat::Max => self.sorted.last().copied(),
            Stat::Mean => Some(self.sorted.iter().sum::<f64>() / f64::from(self.count)),
            Stat::P50 => self.nearest_rank(50),
            Stat::P95 => self.nearest_rank(95),
            Stat::P99 => self.nearest_rank(99),
        }
    }

    /// The smallest sample that at least `percent` of all samples do not exceed.
    fn nearest_rank(&self, percent: usize) -> Option<f64> {
        let rank = self.sorted.len().saturating_mul(percent).div_ceil(100);
        self.sorted.get(rank.checked_sub(1)?).copied()
    }
}

/// Decimal megabytes per second, or `None` if the time is too short to measure.
pub(crate) fn megabytes_per_second(bytes: u64, elapsed: Duration) -> Option<f64> {
    let kilobytes = u128::from(bytes)
        .saturating_mul(1_000_000)
        .checked_div(elapsed.as_nanos())?;
    Some(f64::from(u32::try_from(kilobytes).ok()?) / 1000.0)
}

pub(crate) fn milliseconds(elapsed: Duration) -> f64 {
    elapsed.as_secs_f64() * 1000.0
}

/// The longest pause between two consecutive arrivals within `from..=to`. A pause that
/// spans a limit counts for the range in which it ends.
pub(crate) fn longest_gap(arrivals: &[Instant], from: Instant, to: Instant) -> Option<Duration> {
    arrivals
        .iter()
        .zip(arrivals.iter().skip(1))
        .filter(|(_, end)| (from..=to).contains(*end))
        .map(|(start, end)| end.saturating_duration_since(*start))
        .max()
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, Instant};

    use super::{Stat, Summary, longest_gap, megabytes_per_second};

    type Test = Result<(), Box<dyn std::error::Error>>;

    /// `1..=count` in descending order.
    fn summary(count: u32) -> Summary {
        let samples: Vec<f64> = (1..=count).rev().map(f64::from).collect();
        Summary::new(&samples)
    }

    #[test]
    fn percentiles_are_samples_and_need_one_beyond_them() {
        for (count, stat, expected) in [
            (0, Stat::Min, None),
            (0, Stat::Mean, None),
            (0, Stat::Max, None),
            (1, Stat::Min, Some(1.0)),
            (1, Stat::Max, Some(1.0)),
            (1, Stat::P50, None),
            (2, Stat::P50, Some(1.0)),
            (3, Stat::P50, Some(2.0)),
            (4, Stat::Mean, Some(2.5)),
            (19, Stat::P95, None),
            (20, Stat::P95, Some(19.0)),
            (21, Stat::P95, Some(20.0)),
            (99, Stat::P99, None),
            (100, Stat::P99, Some(99.0)),
            (101, Stat::P99, Some(100.0)),
        ] {
            let actual = summary(count).get(stat);
            assert_eq!(actual, expected, "{} of {count}", stat.name());
        }
    }

    #[test]
    fn stat_names_are_unambiguous() {
        for stat in Stat::ALL {
            assert_eq!(Stat::from_name(stat.name()), Some(stat));
        }
        for name in ["", "P95", "p9", "p999"] {
            assert_eq!(Stat::from_name(name), None);
        }
    }

    #[test]
    fn throughput_is_decimal_and_refuses_a_zero_interval() {
        let second = Duration::from_secs(1);
        assert_eq!(megabytes_per_second(125_000_000, second), Some(125.0));
        assert_eq!(
            megabytes_per_second(1_500, Duration::from_millis(1)),
            Some(1.5)
        );
        assert_eq!(megabytes_per_second(0, second), Some(0.0));
        assert_eq!(megabytes_per_second(1, Duration::ZERO), None);
        assert_eq!(
            megabytes_per_second(u64::MAX, Duration::from_nanos(1)),
            None
        );
    }

    #[test]
    fn a_gap_counts_where_it_ends() -> Test {
        let start = Instant::now();
        let at = |ms| {
            start
                .checked_add(Duration::from_millis(ms))
                .ok_or("clock range")
        };
        // The cut at 25 falls into the pause from 20 to 90.
        let arrivals = [at(0)?, at(12)?, at(20)?, at(90)?, at(95)?];
        let ms = |ms| Some(Duration::from_millis(ms));
        assert_eq!(longest_gap(&arrivals, at(0)?, at(25)?), ms(12));
        assert_eq!(longest_gap(&arrivals, at(25)?, at(100)?), ms(70));
        assert_eq!(longest_gap(&arrivals, at(91)?, at(95)?), ms(5));
        assert_eq!(longest_gap(&arrivals, at(96)?, at(100)?), None);
        assert_eq!(longest_gap(&[at(1)?], at(0)?, at(100)?), None);
        assert_eq!(longest_gap(&[], at(0)?, at(100)?), None);
        Ok(())
    }
}
