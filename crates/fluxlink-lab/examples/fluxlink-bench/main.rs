//! Measures the real `FluxLink` stack on loopback. Both peers, the relay and the load share one
//! process and its cores, so the results compare builds on one machine. They say nothing about
//! real networks.
//!
//! Run with `cargo run --release -p fluxlink-lab --example fluxlink-bench -- --help`.
mod args;
mod link;
mod report;
mod scenarios;
mod stack;
mod stats;

use std::io::{self, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use args::{Options, USAGE};
use report::{DEBUG_BUILD, Environment, Report};

type Result<T, E = Box<dyn std::error::Error + Send + Sync>> = std::result::Result<T, E>;

const FAILED: u8 = 1;
const REFUSED: u8 = 2;
const MISSED: u8 = 3;

async fn measure(options: &Options) -> Result<ExitCode> {
    let mut outcomes = Vec::with_capacity(options.scenarios.len());
    for scenario in &options.scenarios {
        eprintln!(
            "{}: {} repetitions, warm-up {}",
            scenario.name(),
            options.repeat(*scenario),
            options.warmup(*scenario)
        );
        outcomes.push(scenarios::run(*scenario, options).await);
    }
    let report = Report::new(Environment::current(), options, &outcomes);
    let text = if options.json {
        report.json(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?
    } else {
        report.table()?
    };
    io::stdout().lock().write_all(text.as_bytes())?;
    Ok(ExitCode::from(
        if outcomes.iter().any(|outcome| !outcome.failures.is_empty()) {
            FAILED
        } else if report.verdicts.iter().any(|verdict| !verdict.met) {
            MISSED
        } else {
            0
        },
    ))
}

#[tokio::main]
async fn main() -> Result<ExitCode> {
    let args = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string().map_err(|_| "expected Unicode arguments"))
        .collect::<Result<Vec<_>, _>>()?;
    let options = match args::parse(&args) {
        Ok(Some(options)) => options,
        Ok(None) => {
            io::stdout().lock().write_all(USAGE.as_bytes())?;
            return Ok(ExitCode::SUCCESS);
        }
        Err(error) => {
            eprintln!("{error}\nTry --help.");
            return Ok(ExitCode::from(REFUSED));
        }
    };
    if DEBUG_BUILD && !options.allow_debug {
        eprintln!("refusing to measure a debug build: use --release, or --allow-debug");
        return Ok(ExitCode::from(REFUSED));
    }
    measure(&options).await
}
