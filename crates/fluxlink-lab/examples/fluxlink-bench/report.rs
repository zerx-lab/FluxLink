//! Output. The JSON is written by hand because the workspace has no JSON library.
use std::fmt::{self, Display, Formatter, Write as _};
use std::time::Duration;

use super::args::{Bound, Options, Threshold};
use super::scenarios::Outcome;
use super::stats::{Stat, Summary};

/// Resolved versions of the dependencies that this binary was built with.
const LOCKFILE: &str = include_str!("../../../../Cargo.lock");
pub(crate) const DEBUG_BUILD: bool = cfg!(debug_assertions);

fn locked_version<'a>(lockfile: &'a str, package: &str) -> Option<&'a str> {
    let field = |entry: &'a str, name: &str| {
        entry.lines().find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix(" = \"")?
                .strip_suffix('"')
        })
    };
    lockfile
        .split("[[package]]")
        .find(|entry| field(entry, "name") == Some(package))
        .and_then(|entry| field(entry, "version"))
}

pub(crate) struct Environment {
    os: &'static str,
    arch: &'static str,
    cpus: usize,
    debug: bool,
    noq: &'static str,
}

impl Environment {
    pub(crate) fn current() -> Self {
        Self {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            cpus: std::thread::available_parallelism().map_or(0, usize::from),
            debug: DEBUG_BUILD,
            noq: locked_version(LOCKFILE, "noq").unwrap_or("unknown"),
        }
    }

    const fn profile(&self) -> &'static str {
        if self.debug { "debug" } else { "release" }
    }
}

pub(crate) struct Verdict<'a> {
    threshold: &'a Threshold,
    actual: Option<f64>,
    pub(crate) met: bool,
}

pub(crate) struct Report<'a> {
    environment: Environment,
    options: &'a Options,
    outcomes: &'a [Outcome],
    pub(crate) verdicts: Vec<Verdict<'a>>,
}

impl<'a> Report<'a> {
    pub(crate) fn new(
        environment: Environment,
        options: &'a Options,
        outcomes: &'a [Outcome],
    ) -> Self {
        let verdicts = options
            .thresholds
            .iter()
            .map(|threshold| {
                let actual = outcomes
                    .iter()
                    .flat_map(|outcome| &outcome.results)
                    .find(|(metric, _)| metric.id == threshold.metric)
                    .and_then(|(_, samples)| Summary::new(samples).get(threshold.stat));
                Verdict {
                    threshold,
                    actual,
                    met: threshold.met(actual),
                }
            })
            .collect();
        Self {
            environment,
            options,
            outcomes,
            verdicts,
        }
    }

    pub(crate) fn table(&self) -> Result<String, fmt::Error> {
        let mut out = String::new();
        let environment = &self.environment;
        writeln!(
            out,
            "fluxlink-bench {}: loopback, one process, {} {}, {} CPUs, {} build, noq {}",
            env!("CARGO_PKG_VERSION"),
            environment.os,
            environment.arch,
            environment.cpus,
            environment.profile(),
            environment.noq
        )?;
        if environment.debug {
            writeln!(out, "DEBUG BUILD: these numbers say nothing about speed")?;
        }
        write!(out, "\n{:<28}{:>6}{:>6}", "metric", "unit", "n")?;
        for stat in Stat::ALL {
            write!(out, "{:>11}", stat.name())?;
        }
        writeln!(out)?;
        for (metric, samples) in self.outcomes.iter().flat_map(|outcome| &outcome.results) {
            let summary = Summary::new(samples);
            write!(
                out,
                "{:<28}{:>6}{:>6}",
                metric.id,
                metric.unit,
                summary.count()
            )?;
            for stat in Stat::ALL {
                match summary.get(stat) {
                    Some(value) => write!(out, "{value:>11.2}")?,
                    None => write!(out, "{:>11}", "n/a")?,
                }
            }
            writeln!(out)?;
        }
        for outcome in self.outcomes {
            for failure in &outcome.failures {
                writeln!(out, "FAILED {}: {failure}", outcome.scenario.name())?;
            }
        }
        for verdict in &self.verdicts {
            let threshold = verdict.threshold;
            let (relation, limit) = match threshold.bound {
                Bound::AtLeast(limit) => (">=", limit),
                Bound::AtMost(limit) => ("<=", limit),
            };
            write!(
                out,
                "{} {}:{} {relation} {limit}, measured ",
                if verdict.met { "met" } else { "MISSED" },
                threshold.metric,
                threshold.stat.name()
            )?;
            match verdict.actual {
                Some(actual) => writeln!(out, "{actual:.3}")?,
                None => writeln!(out, "n/a")?,
            }
        }
        Ok(out)
    }

    pub(crate) fn json(&self, unix_time: u64) -> Result<String, fmt::Error> {
        let mut out = String::new();
        let (environment, options) = (&self.environment, self.options);
        write!(
            out,
            "{{\"schema\":1,\"unix_time\":{unix_time},\"environment\":{{\"network\":\"loopback\",\
             \"os\":{},\"arch\":{},\"cpus\":{},\"build_profile\":{},\"fluxlink_version\":{},\
             \"noq_version\":{}}}",
            Text(environment.os),
            Text(environment.arch),
            environment.cpus,
            Text(environment.profile()),
            Text(env!("CARGO_PKG_VERSION")),
            Text(environment.noq)
        )?;
        write!(
            out,
            ",\"options\":{{\"size_bytes\":{},\"duration_ms\":{},\"streams\":{}}}",
            options.size,
            Maybe(options.duration.as_ref().map(Duration::as_millis)),
            options.streams
        )?;
        out.push_str(",\"scenarios\":[");
        list(&mut out, self.outcomes, |out, outcome| {
            write!(
                out,
                "{{\"name\":{},\"repeat\":{},\"warmup\":{},\"metrics\":[",
                Text(outcome.scenario.name()),
                outcome.repeat,
                outcome.warmup
            )?;
            list(out, &outcome.results, |out, (metric, samples)| {
                let summary = Summary::new(samples);
                write!(
                    out,
                    "{{\"id\":{},\"unit\":{},\"count\":{}",
                    Text(&metric.id),
                    Text(metric.unit),
                    summary.count()
                )?;
                for stat in Stat::ALL {
                    write!(out, ",\"{}\":{}", stat.name(), rounded(summary.get(stat)))?;
                }
                out.push_str(",\"samples\":[");
                list(out, samples, |out, sample| write!(out, "{sample:.3}"))?;
                out.push_str("]}");
                Ok(())
            })?;
            out.push_str("],\"failures\":[");
            list(out, &outcome.failures, |out, failure| {
                write!(out, "{}", Text(failure))
            })?;
            out.push_str("]}");
            Ok(())
        })?;
        out.push_str("],\"thresholds\":[");
        list(&mut out, &self.verdicts, |out, verdict| {
            let threshold = verdict.threshold;
            let (bound, limit) = match threshold.bound {
                Bound::AtLeast(limit) => ("at_least", limit),
                Bound::AtMost(limit) => ("at_most", limit),
            };
            write!(
                out,
                "{{\"metric\":{},\"stat\":{},\"{bound}\":{limit},\"actual\":{},\"met\":{}}}",
                Text(&threshold.metric),
                Text(threshold.stat.name()),
                rounded(verdict.actual),
                verdict.met
            )
        })?;
        out.push_str("]}\n");
        Ok(out)
    }
}

fn list<T>(
    out: &mut String,
    items: &[T],
    mut item: impl FnMut(&mut String, &T) -> fmt::Result,
) -> fmt::Result {
    for (index, value) in items.iter().enumerate() {
        if index > 0 {
            out.push(',');
        }
        item(out, value)?;
    }
    Ok(())
}

/// All values are finite: rates and times of nonzero intervals.
fn rounded(value: Option<f64>) -> Maybe<String> {
    Maybe(value.map(|value| format!("{value:.3}")))
}

struct Maybe<T>(Option<T>);

impl<T: Display> Display for Maybe<T> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(value) => value.fmt(f),
            None => f.write_str("null"),
        }
    }
}

/// A quoted and escaped JSON string.
struct Text<'a>(&'a str);

impl Display for Text<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.write_char('"')?;
        for c in self.0.chars() {
            match c {
                '"' | '\\' => write!(f, "\\{c}")?,
                '\0'..='\x1f' => write!(f, "\\u{:04x}", u32::from(c))?,
                _ => f.write_char(c)?,
            }
        }
        f.write_char('"')
    }
}

#[cfg(test)]
mod tests {
    use super::{Environment, LOCKFILE, Report, Text, locked_version};
    use crate::args::{Scenario, parse};
    use crate::scenarios::Outcome;

    type Test = Result<(), Box<dyn std::error::Error>>;

    #[test]
    fn the_version_belongs_to_the_exact_package() {
        let lockfile = "version = 4\n\n[[package]]\nname = \"noq-udp\"\nversion = \"9.0.0\"\n\n\
                        [[package]]\nname = \"noq\"\nversion = \"1.7.0\"\ndependencies = [\n \"x\",\n]\n";
        assert_eq!(locked_version(lockfile, "noq"), Some("1.7.0"));
        assert_eq!(locked_version(lockfile, "noq-udp"), Some("9.0.0"));
        assert_eq!(locked_version(lockfile, "no"), None);
        assert!(locked_version(LOCKFILE, "noq").is_some());
    }

    #[test]
    fn text_is_escaped() {
        assert_eq!(
            Text("a\"b\\c\n\u{1}é").to_string(),
            r#""a\"b\\c\u000a\u0001é""#
        );
    }

    #[test]
    fn both_formats_show_missing_percentiles_failures_and_limits() -> Test {
        let args = [
            "connect",
            "--repeat",
            "2",
            "--at-most",
            "connect/direct:max=2.5",
            "--at-least",
            "connect/relay:p50=1",
        ]
        .map(String::from);
        let options = parse(&args)?.ok_or("unexpected help")?;
        let mut metrics = Scenario::Connect.metrics(&options).into_iter();
        let outcomes = [Outcome {
            scenario: Scenario::Connect,
            repeat: 2,
            warmup: 10,
            results: vec![
                (metrics.next().ok_or("no metric")?, vec![2.0, 1.0]),
                (metrics.next().ok_or("no metric")?, vec![4.0]),
            ],
            failures: vec!["repetition 1: \"x\"".into()],
        }];
        let environment = || Environment {
            os: "os",
            arch: "arch",
            cpus: 4,
            debug: true,
            noq: "1.7.0",
        };
        let report = Report::new(environment(), &options, &outcomes);
        let met: Vec<bool> = report.verdicts.iter().map(|verdict| verdict.met).collect();
        // One of two relayed samples failed, so the median that the limit needs is missing.
        assert_eq!(met, [true, false]);
        let expected = format!(
            concat!(
                r#"{{"schema":1,"unix_time":7,"environment":{{"network":"loopback","os":"os","#,
                r#""arch":"arch","cpus":4,"build_profile":"debug","fluxlink_version":"{}","#,
                r#""noq_version":"1.7.0"}},"#,
                r#""options":{{"size_bytes":67108864,"duration_ms":null,"streams":8}},"#,
                r#""scenarios":[{{"name":"connect","repeat":2,"warmup":10,"metrics":["#,
                r#"{{"id":"connect/direct","unit":"ms","count":2,"min":1.000,"mean":1.500,"#,
                r#""p50":1.000,"p95":null,"p99":null,"max":2.000,"samples":[2.000,1.000]}},"#,
                r#"{{"id":"connect/relay","unit":"ms","count":1,"min":4.000,"mean":4.000,"#,
                r#""p50":null,"p95":null,"p99":null,"max":4.000,"samples":[4.000]}}],"#,
                r#""failures":["repetition 1: \"x\""]}}],"#,
                r#""thresholds":[{{"metric":"connect/direct","stat":"max","at_most":2.5,"#,
                r#""actual":2.000,"met":true}},"#,
                r#"{{"metric":"connect/relay","stat":"p50","at_least":1,"actual":null,"#,
                r#""met":false}}]}}"#,
                "\n"
            ),
            env!("CARGO_PKG_VERSION")
        );
        assert_eq!(report.json(7)?, expected);

        let table = report.table()?;
        for line in [
            "DEBUG BUILD: these numbers say nothing about speed",
            "connect/direct                  ms     2       1.00       1.50       1.00        n/a        n/a       2.00",
            "FAILED connect: repetition 1: \"x\"",
            "met connect/direct:max <= 2.5, measured 2.000",
            "MISSED connect/relay:p50 >= 1, measured n/a",
        ] {
            assert!(
                table.lines().any(|actual| actual == line),
                "{line}\n{table}"
            );
        }
        Ok(())
    }
}
