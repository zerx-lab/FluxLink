//! Command line. Everything that can be refused is refused before the first measurement.
use std::time::Duration;

use super::link::LinkSpec;
use super::stats::Stat;

/// The stream limit of a native session.
const MAX_STREAMS: u32 = 32;
/// Together with the setup and a takeover this stays below the 60 s policy lease of a relay.
const MAX_DURATION: Duration = Duration::from_secs(30);

pub(crate) const USAGE: &str = "\
fluxlink-bench - measures the FluxLink stack on loopback, all ends in one process

USAGE:
  cargo run --release -p fluxlink-lab --example fluxlink-bench -- <SCENARIO>... [OPTIONS]

SCENARIOS:
  direct       Throughput of a direct session: one stream, then --streams
  relay        The same through a real rendezvous relay
  congestion   Direct throughput, one stream: default and yielding controller in turn
  wan          What arrives over an emulated path with limited rate, delay and random loss:
               default, BBR and yielding controller in turn
  takeover     Promotion to a direct path, then loss of that path under a running stream
  connect      Time until both ends have an authorized session, direct and relayed
  all          Every scenario

OPTIONS:
  --repeat <N>       Measured repetitions, each on new connections
                     (default 10, takeover 20, connect 100, wan 3)
  --warmup <N>       Discarded transfers on each connection before a throughput sample, or
                     discarded repetitions of takeover and connect (default 1, connect 10)
  --size <BYTES>     Bytes per stream, held in memory; suffix K, M or G is binary (default 64M)
  --duration <SECS>  Throughput: repeat the transfer on each stream for at least this time
                     Takeover: run the stream this long before the cut (default 0.5)
                     Wan: measure this long after the first second (default 5)
                     At most 30
  --streams <N>      Parallel streams of the second throughput sample, 1..=32 (default 8)
  --rate <MB/S>      Wan: rate of the bottleneck, 0.1..=100 (default 10)
  --rtt <MS>         Wan: round trip without queue, 0..=1000 (default 40)
  --queue <MS>       Wan: longest wait in the queue, 1..=5000 (default 100)
  --loss <PERCENT>   Wan: random loss in each direction, 0..=50 (default 0.1)
  --json             Machine-readable output with all samples
  --at-least <T>     Fail unless a result reaches a limit. T is METRIC:STAT=VALUE,
  --at-most <T>      e.g. connect/relay:p95=50. Repeatable. There are no default limits.
                     STAT is min, mean, p50, p95 (20 samples) or p99 (100 samples), or max
  --allow-debug      Run in a debug build. The result is marked and says nothing about speed
  -h, --help         Show this help

EXIT CODE:
  0 success, 1 a measurement failed, 2 wrong usage or debug build, 3 a limit was missed
";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Scenario {
    Direct,
    Relay,
    Congestion,
    Wan,
    Takeover,
    Connect,
}

pub(crate) struct Metric {
    pub(crate) id: String,
    pub(crate) unit: &'static str,
}

impl Scenario {
    const ALL: [Self; 6] = [
        Self::Direct,
        Self::Relay,
        Self::Congestion,
        Self::Wan,
        Self::Takeover,
        Self::Connect,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Relay => "relay",
            Self::Congestion => "congestion",
            Self::Wan => "wan",
            Self::Takeover => "takeover",
            Self::Connect => "connect",
        }
    }

    pub(crate) const fn is_throughput(self) -> bool {
        matches!(self, Self::Direct | Self::Relay | Self::Congestion)
    }

    /// Whether `flag` changes this scenario.
    fn uses(self, flag: &str) -> bool {
        match flag {
            "--size" => self.is_throughput(),
            "--streams" => matches!(self, Self::Direct | Self::Relay),
            "--duration" => self != Self::Connect,
            "--warmup" => self != Self::Wan,
            "--rate" | "--rtt" | "--queue" | "--loss" => self == Self::Wan,
            _ => true,
        }
    }

    /// What one repetition measures, in the order of its values.
    pub(crate) fn metrics(self, options: &Options) -> Vec<Metric> {
        let (unit, names) = match self {
            Self::Direct | Self::Relay => (
                "MB/s",
                options
                    .stream_counts()
                    .map(|streams| format!("streams-{streams}"))
                    .collect(),
            ),
            Self::Congestion => ("MB/s", vec!["standard".into(), "yielding".into()]),
            Self::Wan => (
                "MB/s",
                ["standard", "bbr", "yielding"].map(String::from).to_vec(),
            ),
            Self::Takeover => (
                "ms",
                [
                    "promotion",
                    "route-switch",
                    "first-byte",
                    "stream-stall",
                    "stream-gap-before",
                ]
                .map(String::from)
                .to_vec(),
            ),
            Self::Connect => ("ms", vec!["direct".into(), "relay".into()]),
        };
        names
            .into_iter()
            .map(|name| Metric {
                id: format!("{}/{name}", self.name()),
                unit,
            })
            .collect()
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub(crate) enum Bound {
    AtLeast(f64),
    AtMost(f64),
}

#[derive(Debug, PartialEq)]
pub(crate) struct Threshold {
    pub(crate) metric: String,
    pub(crate) stat: Stat,
    pub(crate) bound: Bound,
}

impl Threshold {
    /// A missing value never meets a limit.
    pub(crate) fn met(&self, actual: Option<f64>) -> bool {
        actual.is_some_and(|actual| match self.bound {
            Bound::AtLeast(limit) => actual >= limit,
            Bound::AtMost(limit) => actual <= limit,
        })
    }
}

#[derive(Debug, PartialEq)]
pub(crate) struct Options {
    pub(crate) scenarios: Vec<Scenario>,
    repeat: Option<u32>,
    warmup: Option<u32>,
    pub(crate) size: usize,
    pub(crate) duration: Option<Duration>,
    pub(crate) streams: u32,
    pub(crate) link: LinkSpec,
    pub(crate) json: bool,
    pub(crate) allow_debug: bool,
    pub(crate) thresholds: Vec<Threshold>,
}

impl Options {
    pub(crate) fn repeat(&self, scenario: Scenario) -> u32 {
        self.repeat.unwrap_or(match scenario {
            Scenario::Direct | Scenario::Relay | Scenario::Congestion => 10,
            Scenario::Wan => 3,
            Scenario::Takeover => 20,
            Scenario::Connect => 100,
        })
    }

    pub(crate) fn warmup(&self, scenario: Scenario) -> u32 {
        self.warmup.unwrap_or(match scenario {
            Scenario::Connect => 10,
            Scenario::Wan => 0,
            _ => 1,
        })
    }

    /// One stream, then the requested number if that is another one.
    pub(crate) fn stream_counts(&self) -> impl Iterator<Item = u32> + use<> {
        [1, self.streams]
            .into_iter()
            .take(if self.streams == 1 { 1 } else { 2 })
    }

    fn check(&self, threshold: &Threshold) -> Result<(), String> {
        let scenario = self
            .scenarios
            .iter()
            .find(|scenario| {
                scenario
                    .metrics(self)
                    .iter()
                    .any(|metric| metric.id == threshold.metric)
            })
            .ok_or_else(|| format!("{} is not measured by this run", threshold.metric))?;
        let needed = threshold.stat.min_samples();
        if self.repeat(*scenario) < needed {
            return Err(format!(
                "{}:{} needs --repeat {needed} or more",
                threshold.metric,
                threshold.stat.name()
            ));
        }
        Ok(())
    }
}

fn number(flag: &str, value: &str, min: u32, max: u32) -> Result<u32, String> {
    value
        .parse()
        .ok()
        .filter(|number| (min..=max).contains(number))
        .ok_or_else(|| format!("{flag} must be within {min}..={max}: {value}"))
}

/// A decimal number as a count of millionths.
fn millionths(flag: &str, value: &str, min: f64, max: f64) -> Result<u64, String> {
    let number = value.parse().ok().filter(|it| (min..=max).contains(it));
    number
        .and_then(|number| Duration::try_from_secs_f64(number).ok())
        .and_then(|number| u64::try_from(number.as_micros()).ok())
        .ok_or_else(|| format!("{flag} must be within {min}..={max}: {value}"))
}

fn milliseconds(flag: &str, value: &str, min: f64, max: f64) -> Result<Duration, String> {
    millionths(flag, value, min, max).map(Duration::from_nanos)
}

fn size(value: &str) -> Result<usize, String> {
    let (digits, unit) = [("K", 1 << 10), ("M", 1 << 20), ("G", 1 << 30)]
        .into_iter()
        .find_map(|(suffix, unit)| Some((value.strip_suffix(suffix)?, unit)))
        .unwrap_or((value, 1));
    digits
        .parse::<usize>()
        .ok()
        .and_then(|count| count.checked_mul(unit))
        .filter(|bytes| *bytes > 0)
        .ok_or_else(|| format!("--size must be a positive number of bytes: {value}"))
}

fn duration(value: &str) -> Result<Duration, String> {
    value
        .parse()
        .ok()
        .and_then(|seconds| Duration::try_from_secs_f64(seconds).ok())
        .filter(|duration| !duration.is_zero() && *duration <= MAX_DURATION)
        .ok_or_else(|| format!("--duration must be above 0 and at most 30 seconds: {value}"))
}

fn threshold(value: &str, bound: fn(f64) -> Bound) -> Result<Threshold, String> {
    let parse = || {
        let (name, limit) = value.split_once('=')?;
        let (metric, stat) = name.split_once(':')?;
        let limit = limit
            .parse::<f64>()
            .ok()
            .filter(|limit| limit.is_finite() && *limit >= 0.0)?;
        Some(Threshold {
            metric: metric.into(),
            stat: Stat::from_name(stat)?,
            bound: bound(limit),
        })
    };
    parse().ok_or_else(|| format!("expected METRIC:STAT=VALUE: {value}"))
}

/// Parses the arguments after the program name. `None` asks for the help text.
pub(crate) fn parse(args: &[String]) -> Result<Option<Options>, String> {
    let mut options = Options {
        scenarios: Vec::new(),
        repeat: None,
        warmup: None,
        size: 64 << 20,
        duration: None,
        streams: 8,
        link: LinkSpec::default(),
        json: false,
        allow_debug: false,
        thresholds: Vec::new(),
    };
    let mut given: Vec<&str> = Vec::new();
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        if !arg.starts_with('-') {
            let selected = match Scenario::ALL.into_iter().find(|s| s.name() == arg) {
                Some(scenario) => vec![scenario],
                None if arg == "all" => Scenario::ALL.to_vec(),
                None => return Err(format!("unknown scenario: {arg}")),
            };
            for scenario in selected {
                if options.scenarios.contains(&scenario) {
                    return Err(format!("{} is selected twice", scenario.name()));
                }
                options.scenarios.push(scenario);
            }
            continue;
        }
        let repeatable = matches!(arg, "--at-least" | "--at-most");
        if given.contains(&arg) && !repeatable {
            return Err(format!("{arg} is given twice"));
        }
        given.push(arg);
        let mut value = || {
            args.next()
                .ok_or_else(|| format!("missing value for {arg}"))
        };
        match arg {
            "-h" | "--help" => return Ok(None),
            "--json" => options.json = true,
            "--allow-debug" => options.allow_debug = true,
            "--repeat" => options.repeat = Some(number(arg, value()?, 1, 100_000)?),
            "--warmup" => options.warmup = Some(number(arg, value()?, 0, 1_000)?),
            "--streams" => options.streams = number(arg, value()?, 1, MAX_STREAMS)?,
            "--size" => options.size = size(value()?)?,
            "--duration" => options.duration = Some(duration(value()?)?),
            "--rate" => options.link.rate = millionths(arg, value()?, 0.1, 100.0)?,
            "--rtt" => options.link.round_trip = milliseconds(arg, value()?, 0.0, 1e3)?,
            "--queue" => options.link.queue = milliseconds(arg, value()?, 1.0, 5e3)?,
            "--loss" => options.link.loss = millionths(arg, value()?, 0.0, 50.0)? / 100,
            "--at-least" => options
                .thresholds
                .push(threshold(value()?, Bound::AtLeast)?),
            "--at-most" => options.thresholds.push(threshold(value()?, Bound::AtMost)?),
            _ => return Err(format!("unknown argument: {arg}")),
        }
    }
    if options.scenarios.is_empty() {
        return Err("no scenario selected".into());
    }
    for flag in given {
        if !options.scenarios.iter().any(|s| s.uses(flag)) {
            return Err(format!("{flag} has no effect on the selected scenarios"));
        }
    }
    for threshold in &options.thresholds {
        options.check(threshold)?;
    }
    Ok(Some(options))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{Bound, Options, Scenario, Threshold, parse};
    use crate::link::LinkSpec;
    use crate::stats::Stat;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn line(line: &str) -> Result<Option<Options>, String> {
        let args: Vec<String> = line.split_whitespace().map(String::from).collect();
        parse(&args)
    }

    fn options(args: &str) -> Result<Options, String> {
        line(args)?.ok_or_else(|| "unexpected help".into())
    }

    fn ids(scenario: Scenario, options: &Options) -> Vec<String> {
        scenario
            .metrics(options)
            .into_iter()
            .map(|metric| metric.id)
            .collect()
    }

    #[test]
    fn defaults_depend_on_the_scenario() -> Test {
        let parsed = options("all")?;
        assert_eq!(parsed.scenarios, Scenario::ALL);
        let counts = |scenario| (parsed.repeat(scenario), parsed.warmup(scenario));
        assert_eq!(counts(Scenario::Direct), (10, 1));
        assert_eq!(counts(Scenario::Takeover), (20, 1));
        assert_eq!(counts(Scenario::Connect), (100, 10));
        assert_eq!((parsed.size, parsed.streams), (64 * 1024 * 1024, 8));
        assert_eq!(parsed.duration, None);
        assert!(!parsed.json && !parsed.allow_debug && parsed.thresholds.is_empty());
        Ok(())
    }

    #[test]
    fn explicit_values_replace_every_default() -> Test {
        let parsed = options(
            "relay takeover --repeat 100 --warmup 0 --size 3K --duration 0.25 --streams 32 \
             --json --allow-debug --at-least relay/streams-32:min=1.5 \
             --at-most takeover/first-byte:p99=9000",
        )?;
        let expected = Options {
            scenarios: vec![Scenario::Relay, Scenario::Takeover],
            repeat: Some(100),
            warmup: Some(0),
            size: 3072,
            duration: Some(Duration::from_millis(250)),
            streams: 32,
            link: LinkSpec::default(),
            json: true,
            allow_debug: true,
            thresholds: vec![
                Threshold {
                    metric: "relay/streams-32".into(),
                    stat: Stat::Min,
                    bound: Bound::AtLeast(1.5),
                },
                Threshold {
                    metric: "takeover/first-byte".into(),
                    stat: Stat::P99,
                    bound: Bound::AtMost(9000.0),
                },
            ],
        };
        assert_eq!(parsed, expected);
        Ok(())
    }

    #[test]
    fn a_path_is_given_in_everyday_units() -> Test {
        let parsed = options("wan --rate 2.5 --rtt 80 --queue 300 --loss 1")?;
        let expected = LinkSpec {
            rate: 2_500_000,
            round_trip: Duration::from_millis(80),
            queue: Duration::from_millis(300),
            loss: 10_000,
        };
        assert_eq!(parsed.link, expected);
        for (flag, value) in [
            ("--rate", "0"),
            ("--rtt", "-1"),
            ("--queue", "0"),
            ("--loss", "51"),
            ("--loss", "NaN"),
        ] {
            let result = line(&format!("wan {flag} {value}"));
            assert!(result.is_err(), "{flag} {value}: {result:?}");
        }
        assert_eq!(
            line("direct --loss 1"),
            Err("--loss has no effect on the selected scenarios".into())
        );
        Ok(())
    }

    #[test]
    fn help_wins_over_a_missing_scenario() {
        assert_eq!(line("--help"), Ok(None));
        assert_eq!(line("direct -h"), Ok(None));
    }

    #[test]
    fn sizes_are_binary_and_bounded() -> Test {
        for (text, bytes) in [("1", 1), ("2K", 2048), ("1M", 1 << 20), ("1G", 1 << 30)] {
            assert_eq!(options(&format!("direct --size {text}"))?.size, bytes);
        }
        for text in [
            "0",
            "0M",
            "K",
            "-1",
            "1.5M",
            "1k",
            "1MB",
            "18446744073709551615G",
        ] {
            let result = line(&format!("direct --size {text}"));
            assert!(result.is_err(), "{text}: {result:?}");
        }
        Ok(())
    }

    #[test]
    fn one_stream_is_measured_once() -> Test {
        assert_eq!(
            ids(Scenario::Direct, &options("direct --streams 1")?),
            ["direct/streams-1"]
        );
        assert_eq!(
            ids(Scenario::Relay, &options("relay --streams 2")?),
            ["relay/streams-1", "relay/streams-2"]
        );
        Ok(())
    }

    #[test]
    fn unusable_arguments_are_named() {
        for (args, expected) in [
            ("", "no scenario selected"),
            ("--json", "no scenario selected"),
            ("fast", "unknown scenario: fast"),
            ("direct direct", "direct is selected twice"),
            ("all connect", "connect is selected twice"),
            ("direct --fast", "unknown argument: --fast"),
            ("direct --json --json", "--json is given twice"),
            ("direct --repeat", "missing value for --repeat"),
            ("direct --repeat 0", "--repeat must be within 1..=100000: 0"),
            ("direct --streams 0", "--streams must be within 1..=32: 0"),
            ("direct --streams 33", "--streams must be within 1..=32: 33"),
            (
                "connect --size 1M",
                "--size has no effect on the selected scenarios",
            ),
            (
                "congestion --streams 4",
                "--streams has no effect on the selected scenarios",
            ),
            (
                "connect --duration 1",
                "--duration has no effect on the selected scenarios",
            ),
        ] {
            assert_eq!(line(args), Err(expected.into()), "{args}");
        }
        for value in ["0", "-1", "NaN", "inf", "30.001", "x"] {
            let result = line(&format!("direct --duration {value}"));
            assert!(result.is_err(), "{value}: {result:?}");
        }
        assert!(line("direct --duration 30").is_ok());
    }

    #[test]
    fn limits_must_be_measurable_before_the_run() {
        for (args, expected) in [
            (
                "direct --at-least relay/streams-1:min=1",
                "relay/streams-1 is not measured by this run",
            ),
            (
                "direct --at-least direct/streams-9:min=1",
                "direct/streams-9 is not measured by this run",
            ),
            (
                "connect --repeat 19 --at-most connect/direct:p95=1",
                "connect/direct:p95 needs --repeat 20 or more",
            ),
            (
                "takeover --at-most takeover/first-byte:p99=1",
                "takeover/first-byte:p99 needs --repeat 100 or more",
            ),
        ] {
            assert_eq!(line(args), Err(expected.into()), "{args}");
        }
        assert!(line("connect --repeat 20 --at-most connect/direct:p95=1").is_ok());
        for value in [
            "connect/direct",
            "connect/direct=1",
            "connect/direct:p95",
            "connect/direct:p90=1",
            "connect/direct:p95=",
            "connect/direct:p95=NaN",
            "connect/direct:p95=inf",
            "connect/direct:p95=-1",
        ] {
            assert_eq!(
                line(&format!("connect --at-most {value}")),
                Err(format!("expected METRIC:STAT=VALUE: {value}"))
            );
        }
    }

    #[test]
    fn a_limit_includes_its_value_and_needs_a_result() {
        let limit = |bound| Threshold {
            metric: "m".into(),
            stat: Stat::P50,
            bound,
        };
        let least = limit(Bound::AtLeast(2.0));
        let most = limit(Bound::AtMost(2.0));
        for (actual, at_least, at_most) in [
            (Some(1.9), false, true),
            (Some(2.0), true, true),
            (Some(2.1), true, false),
            (None, false, false),
        ] {
            assert_eq!((least.met(actual), most.met(actual)), (at_least, at_most));
        }
    }
}
