//! What each scenario measures. A repetition always uses new connections.
use std::future::poll_fn;
use std::pin::{Pin, pin};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fluxlink_path::native::NativeSession;
use fluxlink_path::{CongestionControl, ConnectionPath, YieldingConfig};
use fluxlink_proto::control::SessionPath;
use tokio::sync::oneshot;
use tokio::task::JoinSet;
use tokio::time::{MissedTickBehavior, interval, sleep, timeout};

use super::Result;
use super::args::{Metric, Options, Scenario};
use super::stack::{Pair, Relay, direct, direct_over};
use super::stats::{longest_gap, megabytes_per_second, milliseconds};

/// Ends a stuck sample before the 60 s policy lease of its relay would end it.
const SAMPLE_LIMIT: Duration = Duration::from_secs(55);
/// A scenario that fails this often is not worth its remaining repetitions.
const MAX_FAILURES: usize = 3;
const PROMOTION_LIMIT: Duration = Duration::from_secs(8);
const TAKEOVER_LIMIT: Duration = Duration::from_secs(15);
const DEFAULT_RUN: Duration = Duration::from_millis(500);
/// Lets the running stream catch up, so that a second stall would show.
const RECOVERY: Duration = Duration::from_millis(500);
/// The running stream sends one block per tick, about 1 MB/s. What it queues during a
/// takeover stays below the flow control windows, so the sender itself never pauses.
const TICK: Duration = Duration::from_millis(1);
/// Streams and their size over an emulated path. Together they hold 4 MiB open, like the
/// queued range requests of a download, so that only the path limits the rate.
const WAN_STREAMS: u32 = 32;
const WAN_BLOCK: usize = 128 * 1024;
const WAN_STARTUP: Duration = Duration::from_secs(1);
const DEFAULT_WAN: Duration = Duration::from_secs(5);
static ZEROS: [u8; 1 << 20] = [0; 1 << 20];
const BLOCK: usize = 1024;

pub(crate) struct Outcome {
    pub(crate) scenario: Scenario,
    pub(crate) repeat: u32,
    pub(crate) warmup: u32,
    pub(crate) results: Vec<(Metric, Vec<f64>)>,
    pub(crate) failures: Vec<String>,
}

pub(crate) async fn run(scenario: Scenario, options: &Options) -> Outcome {
    let (repeat, warmup) = (options.repeat(scenario), options.warmup(scenario));
    let mut outcome = Outcome {
        scenario,
        repeat,
        warmup,
        results: scenario
            .metrics(options)
            .into_iter()
            .map(|metric| (metric, Vec::new()))
            .collect(),
        failures: Vec::new(),
    };
    // A throughput sample warms up the very connection that it measures.
    let discarded = if scenario.is_throughput() { 0 } else { warmup };
    for index in 0..discarded.saturating_add(repeat) {
        match sample(scenario, options).await {
            Ok(values) if index >= discarded => {
                for ((_, samples), value) in outcome.results.iter_mut().zip(values) {
                    samples.push(value);
                }
            }
            Ok(_) => {}
            Err(error) => {
                outcome
                    .failures
                    .push(format!("repetition {index}: {error}"));
                if outcome.failures.len() >= MAX_FAILURES {
                    break;
                }
            }
        }
    }
    outcome
}

/// One value per metric of `scenario`, in the same order.
async fn sample(scenario: Scenario, options: &Options) -> Result<Vec<f64>> {
    let mut values = Vec::new();
    match scenario {
        Scenario::Direct => {
            for streams in options.stream_counts() {
                let run = direct_throughput(&CongestionControl::Standard, streams, options);
                values.push(limited(Box::pin(run)).await?);
            }
        }
        Scenario::Relay => {
            for streams in options.stream_counts() {
                let run = relayed_throughput(streams, options);
                values.push(limited(Box::pin(run)).await?);
            }
        }
        Scenario::Congestion => {
            for congestion in [
                CongestionControl::Standard,
                CongestionControl::Yielding(YieldingConfig::default()),
            ] {
                let run = direct_throughput(&congestion, 1, options);
                values.push(limited(Box::pin(run)).await?);
            }
        }
        Scenario::Wan => {
            for congestion in [
                CongestionControl::Standard,
                CongestionControl::Bbr,
                CongestionControl::Yielding(YieldingConfig::default()),
            ] {
                let run = wan_throughput(&congestion, options);
                values.push(limited(Box::pin(run)).await?);
            }
        }
        Scenario::Takeover => {
            let run = takeover(options.duration.unwrap_or(DEFAULT_RUN));
            values.extend(limited(Box::pin(run)).await?);
        }
        Scenario::Connect => values.extend(limited(Box::pin(connect())).await?),
    }
    Ok(values)
}

/// Takes a boxed future to keep those of the callers small.
async fn limited<T>(measurement: Pin<Box<impl Future<Output = Result<T>>>>) -> Result<T> {
    timeout(SAMPLE_LIMIT, measurement)
        .await
        .map_err(|_| format!("no result within {SAMPLE_LIMIT:?}"))?
}

async fn direct_throughput(
    congestion: &CongestionControl,
    streams: u32,
    options: &Options,
) -> Result<f64> {
    let pair = direct(congestion)?.await?;
    let rate = throughput(&pair, streams, options).await?;
    pair.require(ConnectionPath::Direct)?;
    Ok(rate)
}

/// What arrives over an emulated path, counted after the start of the connection. Whole
/// streams would be too coarse a measure for a controller that crawls.
async fn wan_throughput(congestion: &CongestionControl, options: &Options) -> Result<f64> {
    let (pair, link) = direct_over(congestion, options.link).await?;
    let mut lanes = JoinSet::new();
    for _ in 0..WAN_STREAMS {
        let (alice, bob) = (Arc::clone(&pair.alice), Arc::clone(&pair.bob));
        let start = Instant::now();
        lanes.spawn(lane(alice, bob, WAN_BLOCK, start, SAMPLE_LIMIT));
    }
    let measure = async {
        sleep(WAN_STARTUP).await;
        let (start, before) = (Instant::now(), link.delivered());
        sleep(options.duration.unwrap_or(DEFAULT_WAN)).await;
        let bytes = link.delivered().saturating_sub(before);
        megabytes_per_second(bytes, start.elapsed())
    };
    tokio::select! {
        rate = measure => rate.ok_or_else(|| "the transfer was too short to measure".into()),
        ended = lanes.join_next() => match ended {
            Some(Ok(Err(error))) => Err(error),
            other => Err(format!("the transfer ended early: {other:?}").into()),
        },
    }
}

async fn relayed_throughput(streams: u32, options: &Options) -> Result<f64> {
    let relay = Relay::start().await?;
    let pair = relay.pair(None)?.await?;
    let before = relay.forwarded_packets();
    let rate = throughput(&pair, streams, options).await?;
    pair.require(ConnectionPath::UdpRelay)?;
    if relay.forwarded_packets() == before {
        return Err("the relay forwarded nothing".into());
    }
    drop(pair);
    relay.stop().await?;
    Ok(rate)
}

async fn throughput(pair: &Pair, streams: u32, options: &Options) -> Result<f64> {
    // All throughput scenarios have the same warm-up.
    for _ in 0..options.warmup(Scenario::Direct) {
        transfer(pair, streams, options.size, Duration::ZERO).await?;
    }
    let duration = options.duration.unwrap_or_default();
    transfer(pair, streams, options.size, duration).await
}

/// Payload rate from Alice to Bob over `streams` concurrent streams of `size` bytes each. Every
/// lane replaces a completed stream by a new one until `duration` has passed.
async fn transfer(pair: &Pair, streams: u32, size: usize, duration: Duration) -> Result<f64> {
    let start = Instant::now();
    let mut lanes = JoinSet::new();
    for _ in 0..streams {
        let (alice, bob) = (Arc::clone(&pair.alice), Arc::clone(&pair.bob));
        lanes.spawn(lane(alice, bob, size, start, duration));
    }
    let mut bytes = 0_u64;
    while let Some(lane) = lanes.join_next().await {
        bytes = bytes.saturating_add(lane??);
    }
    megabytes_per_second(bytes, start.elapsed())
        .ok_or_else(|| "the transfer was too short to measure".into())
}

async fn lane(
    alice: Arc<NativeSession>,
    bob: Arc<NativeSession>,
    size: usize,
    start: Instant,
    duration: Duration,
) -> Result<u64> {
    let mut bytes = 0_u64;
    loop {
        // Another task, so that both ends can use a core of their own.
        let receiving = tokio::spawn(receive(Arc::clone(&bob), size));
        tokio::try_join!(send(&alice, size), async { receiving.await? })?;
        bytes = bytes.saturating_add(u64::try_from(size)?);
        if start.elapsed() >= duration {
            return Ok(bytes);
        }
    }
}

/// Returns once the peer has read everything.
async fn send(session: &NativeSession, size: usize) -> Result<()> {
    let mut stream = session.open_bi().await?;
    let mut left = size;
    while left > 0 {
        let block = ZEROS.get(..left.min(ZEROS.len())).unwrap_or(&ZEROS);
        stream.write_bytes(block.into()).await?;
        left = left.saturating_sub(block.len());
    }
    stream.finish()?;
    stream.read_to_end(0).await?;
    Ok(())
}

async fn receive(session: Arc<NativeSession>, size: usize) -> Result<()> {
    let mut stream = session.accept_bi().await?;
    let received = stream.read_to_end(size).await?.len();
    if received != size {
        return Err(format!("received {received} of {size} bytes").into());
    }
    stream.finish()?;
    Ok(())
}

async fn connect() -> Result<[f64; 2]> {
    let connecting = direct(&CongestionControl::Standard)?;
    let start = Instant::now();
    let pair = connecting.await?;
    let direct = start.elapsed();
    pair.require(ConnectionPath::Direct)?;
    drop(pair);

    let relay = Relay::start().await?;
    let connecting = relay.pair(None)?;
    let start = Instant::now();
    let pair = connecting.await?;
    let relayed = start.elapsed();
    pair.require(ConnectionPath::UdpRelay)?;
    drop(pair);
    relay.stop().await?;
    Ok([milliseconds(direct), milliseconds(relayed)])
}

async fn takeover(run: Duration) -> Result<[f64; 5]> {
    let relay = Relay::start().await?;
    let cut = Arc::new(AtomicBool::new(false));
    let pair = relay.pair(Some(&cut))?.await?;
    let established = pair.established().ok_or("no session event")?;
    let promoted = pair
        .switched(SessionPath::Direct, established, PROMOTION_LIMIT)
        .await?;

    let (accepted, running) = oneshot::channel();
    let reading = tokio::spawn(arrivals(Arc::clone(&pair.bob), accepted));
    let stop = Arc::new(AtomicBool::new(false));
    let writing = tokio::spawn(trickle(Arc::clone(&pair.alice), Arc::clone(&stop)));
    running.await?;
    let started = Instant::now();
    sleep(run).await;

    // Written after the cut, so only the relay can deliver it.
    let cut_at = Instant::now();
    cut.store(true, Ordering::Release);
    let mut asking = pair.alice.open_bi().await?;
    asking.write_all(b"x").await?;
    asking.finish()?;
    let mut answering = timeout(TAKEOVER_LIMIT, pair.bob.accept_bi())
        .await
        .map_err(|_| "nothing arrived after the cut")??;
    if answering.read_to_end(1).await? != b"x" {
        return Err("wrong first byte".into());
    }
    let first_byte = Instant::now();
    let switched = pair
        .switched(SessionPath::UdpRelay, cut_at, TAKEOVER_LIMIT)
        .await?;

    sleep(RECOVERY).await;
    let end = Instant::now();
    stop.store(true, Ordering::Release);
    let (sent, (received, arrivals)) =
        tokio::try_join!(async { writing.await? }, async { reading.await? })?;
    if received != sent {
        return Err(format!("received {received} of {sent} bytes").into());
    }
    let stall = longest_gap(&arrivals, cut_at, end).ok_or("the stream did not continue")?;
    let before = longest_gap(&arrivals, started, cut_at).ok_or("the stream did not start")?;
    drop((asking, answering));
    drop(pair);
    relay.stop().await?;
    Ok([
        promoted.saturating_duration_since(established),
        switched.saturating_duration_since(cut_at),
        first_byte.saturating_duration_since(cut_at),
        stall,
        before,
    ]
    .map(milliseconds))
}

/// Sends a steady stream until `stop`. Returns its length after the peer has read all of it.
async fn trickle(session: Arc<NativeSession>, stop: Arc<AtomicBool>) -> Result<usize> {
    let mut stream = session.open_bi().await?;
    let mut ticks = interval(TICK);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let mut sent = 0_usize;
    while !stop.load(Ordering::Acquire) {
        ticks.tick().await;
        stream.write_all(&[0; BLOCK]).await?;
        sent = sent.saturating_add(BLOCK);
    }
    stream.finish()?;
    stream.read_to_end(0).await?;
    Ok(sent)
}

/// Reads one stream to its end. Returns its length and when its data arrived.
async fn arrivals(
    session: Arc<NativeSession>,
    accepted: oneshot::Sender<()>,
) -> Result<(usize, Vec<Instant>)> {
    let mut stream = session.accept_bi().await?;
    accepted.send(()).map_err(|()| "the sample has ended")?;
    let mut times = Vec::new();
    let received = {
        let mut reading = pin!(stream.read_to_end(usize::MAX));
        // `read_to_end` takes all available data and then sleeps until more arrives. In a task
        // of its own nothing else wakes it, so every poll is an arrival.
        poll_fn(|cx| {
            times.push(Instant::now());
            reading.as_mut().poll(cx)
        })
        .await?
        .len()
    };
    stream.finish()?;
    Ok((received, times))
}
