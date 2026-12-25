//! Whole downloads in simulated time, and single rules where a download would not show them.

mod links;
mod sim;

use std::time::{Duration, Instant};

use fluxlink_proto::blocks::BlockLayout;

use super::{Command, Failure, FlightId, Outcome, Planner, SourceId, SourceKind, SourceState};
use sim::{Curve, Device, Error, MB, MIB, Rng, Sim, flat};

/// The file of the table in section 2.1.
const FILE: u64 = 3230 * MB;
const NO_LIMIT: u64 = 1 << 40;

fn local(rate: u64) -> Device {
    Device::new(flat(rate), 100)
}

fn helpers(count: usize, rate: u64) -> impl Iterator<Item = Device> {
    std::iter::repeat_with(move || Device::new(flat(rate), 300)).take(count)
}

fn group(first: Device, others: impl IntoIterator<Item = Device>) -> Vec<Device> {
    std::iter::once(first).chain(others).collect()
}

/// `time` is in milliseconds, and may be 5 % over the `planned` seconds of the design.
fn within(name: &str, time: u64, planned: u64) -> Result<(), Error> {
    if time > planned * 1050 {
        return Err(format!("{name}: took {time} ms instead of {planned} s").into());
    }
    Ok(())
}

/// Section 2.1 without the rows that need platform reads.
#[test]
fn the_scenarios_of_the_design_take_no_longer_than_planned() -> Result<(), Error> {
    let devices = group(local(37_500_000), helpers(1, 8_500_000));
    let mut full = Sim::new(FILE, devices, flat(37_500_000))?;
    full.helper_weight = 26;
    within("full downlink", full.finish()?, 86)?;
    assert!(full.helped < 10 * MB && full.wasted[1] <= 2 * MIB);

    let devices = group(local(12_800_000), helpers(1, 8_500_000));
    let mut limited = Sim::new(FILE, devices, flat(NO_LIMIT))?;
    within("limited origin", limited.finish()?, 161)?;

    let devices = group(local(MB), helpers(1, MB / 4));
    let mut slow = Sim::new(200 * MB, devices, flat(NO_LIMIT))?;
    within("slow helper", slow.finish()?, 167)?;
    assert!(slow.wasted[1] <= 2 * MIB);

    let devices = group(local(30 * MB), helpers(8, 1_500_000));
    let mut eight = Sim::new(FILE, devices, flat(NO_LIMIT))?;
    within("eight helpers", eight.finish()?, 83)?;
    assert!(eight.wasted[1] < FILE / 500);
    Ok(())
}

#[test]
fn any_number_of_helpers_adds_up() -> Result<(), Error> {
    for count in [1, 4, 16, 64] {
        // Each helper finds its own number of lanes to an origin that limits every connection.
        let others = helpers(count, 8 * MB).map(|helper| helper.per_lane(2_500_000));
        let total = (12 + 8 * u64::try_from(count)?) * MB;
        let seconds = 240;
        let devices = group(local(12 * MB), others);
        let mut sim = Sim::new(total * seconds, devices, flat(total * 2))?;
        let time = sim.finish()?;
        let share = seconds * 100_000 / time;
        assert!(share >= 92, "{count} helpers reach {share} % of the sum");
        assert!(sim.wasted[1] < total * seconds / 500);
    }
    Ok(())
}

#[test]
fn what_is_left_of_the_downlink_is_used() -> Result<(), Error> {
    // Too little for all eight helpers, and even for a single one.
    for (rate, count, spared) in [(30 * MB, 8, 5..=7), (35 * MB, 1, 0..=0)] {
        let devices = group(local(rate), helpers(count, 8_500_000));
        let mut sim = Sim::new(2 * FILE, devices, flat(37_500_000))?;
        sim.run_to(60_000)?;
        let paused = (1..=count).filter(|&helper| sim.is_paused(helper)).count();
        assert!(spared.contains(&paused), "{paused} of {count} are paused");
        within("full downlink", sim.finish()?, 2 * FILE / 37_500_000)?;
    }
    Ok(())
}

#[test]
fn local_lanes_add_up_too() -> Result<(), Error> {
    let first = local(NO_LIMIT).per_lane(3 * MB);
    let mut sim = Sim::new(FILE, group(first, helpers(2, 8 * MB)), flat(60 * MB))?;
    let time = sim.finish()?;
    assert!(time <= FILE / (60 * MB) * 1200);
    Ok(())
}

#[test]
fn a_comparison_does_not_span_a_change_of_the_local_lanes() -> Result<(), Error> {
    let devices = group(local(30 * MB), helpers(1, 8 * MB));
    let mut sim = Sim::new(FILE, devices, flat(30 * MB))?;
    while !sim.planner.is_comparing() {
        let next = sim.time + sim.step;
        sim.run_to(next)?;
        if next > 60_000 {
            return Err("no comparison started".into());
        }
    }
    let now = sim.now();
    sim.planner.lanes_changed(now);
    assert!(!sim.planner.is_comparing());
    Ok(())
}

#[test]
fn helpers_cost_nothing_when_the_downlink_is_full() -> Result<(), Error> {
    for count in [1, 4, 16, 64] {
        for weight in [26, 1000] {
            let rate = 37_500_000;
            let mut alone = Sim::new(FILE, group(local(rate), []), flat(rate))?;
            let devices = group(local(rate), helpers(count, 8_500_000));
            let mut helped = Sim::new(FILE, devices, flat(rate))?;
            helped.helper_weight = weight;
            // The last few of 16 slow ones are lost in the noise for three rounds.
            helped.run_to(65_000)?;
            let paused = (1..=count)
                .filter(|&helper| helped.is_paused(helper))
                .count();
            assert_eq!(paused, count, "paused with weight {weight}");
            let (alone, time) = (alone.finish()?, helped.finish()?);
            assert!(time * 100 <= alone * 102, "{count}: {time} ms, not {alone}");
        }
    }
    Ok(())
}

/// A download on a full downlink, up to the moment when its helper was paused.
fn paused(first: Device) -> Result<Sim, Error> {
    let devices = group(first, helpers(1, 8 * MB));
    let mut sim = Sim::new(100 * FILE, devices, flat(30 * MB))?;
    while !sim.is_paused(1) {
        let next = sim.time + sim.step;
        sim.run_to(next)?;
        if next > 60_000 {
            return Err("the helper was never paused".into());
        }
    }
    Ok(sim)
}

#[test]
fn trouble_at_the_origin_brings_paused_helpers_back_at_once() -> Result<(), Error> {
    let retry_after = Some(Duration::from_secs(20));
    let failures = [
        Failure::OriginBusy { retry_after },
        Failure::OriginBusy { retry_after: None },
        Failure::OriginDenied,
        Failure::Lost,
        Failure::Stalled,
    ];
    for failure in failures {
        let mut sim = paused(local(NO_LIMIT))?;
        let since = sim.time + 1000;
        let first = sim.devices.first_mut().ok_or("no device")?;
        first.outage = Some((since..since + 40_000, failure));
        sim.run_to(since - sim.step)?;
        assert!(sim.is_paused(1));
        // Silence takes two seconds to notice, a refusal none.
        let notice = if failure == Failure::Stalled {
            2500
        } else {
            100
        };
        sim.run_to(since + notice)?;
        assert!(sim.in_use(1), "{failure:?} did not bring the helper back");
        let before = sim.helped;
        sim.run_to(since + 30_000)?;
        assert!(sim.helped - before > 180 * MB);
    }
    Ok(())
}

/// Runs one local curve against useful or useless helpers of 8 MB/s.
fn shaped(curve: Curve, downlink: u64, seed: u64) -> Result<Sim, Error> {
    let first = Device::new(curve, 100);
    let mut sim = Sim::new(100 * FILE, group(first, helpers(2, 8 * MB)), flat(downlink))?;
    sim.seed(seed);
    sim.noise = if seed == 0 { 0 } else { 20 };
    Ok(sim)
}

/// Runs to `until` and returns how long, in milliseconds, a helper was paused.
fn paused_time(sim: &mut Sim, until: u64) -> Result<u64, Error> {
    let mut paused = 0;
    while sim.time < until {
        sim.run_to(sim.time + sim.step)?;
        paused += if sim.is_paused(1) { sim.step } else { 0 };
    }
    Ok(paused)
}

/// A rate that swings by `percent` around `rate`, once in `period` milliseconds.
fn swing(rate: u64, percent: u64, period: u64, start: u64) -> Curve {
    Box::new(move |time| {
        let phase = (time + start) % period;
        let up = phase.min(period - phase);
        rate * (100 - percent) / 100 + rate * 2 * percent / 100 * up * 2 / period
    })
}

fn swinging(rate: u64) -> Curve {
    swing(rate, 30, 20_000, 0)
}

/// A rate that rises to `rate` within 15 s.
fn rising(rate: u64) -> Curve {
    Box::new(move |time| rate / 5 + rate * 4 / 5 * time.min(15_000) / 15_000)
}

/// The seven situations of section 7.2, first with steady links and then with noise of 20 %.
#[test]
fn useful_helpers_stay_and_useless_ones_stop() -> Result<(), Error> {
    for seed in 0..10 {
        // The origin limits this device after 20 s, then the rate drops for good.
        let mut limited = shaped(flat(60 * MB), 30 * MB, seed)?;
        let busy = Failure::OriginBusy { retry_after: None };
        let first = limited.devices.first_mut().ok_or("no device")?;
        first.outage = Some((20_000..60_000, busy));
        paused_time(&mut limited, 20_100)?;
        assert_eq!(
            paused_time(&mut limited, 60_000)?,
            0,
            "limited, seed {seed}"
        );

        let mut slower = shaped(
            Box::new(|time| if time < 40_000 { 60 * MB } else { 6 * MB }),
            30 * MB,
            seed,
        )?;
        paused_time(&mut slower, 45_000)?;
        let late = paused_time(&mut slower, 200_000)?;
        assert_eq!(late, 0, "first fast, then slow, seed {seed}");

        let mut spare = shaped(rising(20 * MB), 60 * MB, seed)?;
        let wrong = paused_time(&mut spare, 120_000)?;
        assert_eq!(wrong, 0, "rising with room, seed {seed}");

        let mut full = shaped(rising(80 * MB), 30 * MB, seed)?;
        paused_time(&mut full, 120_000)?;
        let right = paused_time(&mut full, 600_000)?;
        assert!(right > 400_000, "rising without room, seed {seed}");

        let mut useful = shaped(swinging(20 * MB), 60 * MB, seed)?;
        let wrong = paused_time(&mut useful, 400_000)?;
        assert_eq!(wrong, 0, "swinging, seed {seed}");

        let mut late = shaped(flat(20 * MB), 60 * MB, seed)?;
        late.devices.get_mut(2).ok_or("no device")?.delay = 6300;
        let wrong = paused_time(&mut late, 120_000)?;
        assert_eq!(wrong, 0, "late first byte, seed {seed}");
        assert!(late.in_use(2));

        let mut broken = shaped(flat(60 * MB), 30 * MB, seed)?;
        paused_time(&mut broken, 60_000)?;
        assert!(broken.is_paused(1), "full downlink, seed {seed}");
        let first = broken.devices.first_mut().ok_or("no device")?;
        first.outage = Some((60_000..u64::MAX, Failure::Lost));
        paused_time(&mut broken, 60_100)?;
        assert_eq!(paused_time(&mut broken, 110_000)?, 0, "broken, seed {seed}");
        assert!(broken.helped > 16 * 40 * MB);
    }
    Ok(())
}

/// Random links and faults. Every download must end, with every block counted once.
fn survive(seeds: std::ops::Range<u64>) -> Result<(), Error> {
    for seed in seeds {
        let mut rng = Rng(seed);
        let mut random = |least: u64, most: u64| least + rng.below(most - least + 1);
        let count = random(0, 6);
        let mut devices = Vec::new();
        for index in 0..=count {
            let rate = random(200, 20_000) * 1000;
            let mut device = Device::new(flat(rate), random(20, 2500));
            if index > 0 {
                device.joins = random(0, 40_000);
            }
            if random(0, 3) == 0 {
                let start = random(0, 60_000);
                let failure = match random(0, 3) {
                    0 => Failure::Stalled,
                    1 => Failure::Lost,
                    2 => Failure::OriginBusy { retry_after: None },
                    _ => Failure::Refused { retry_after: None },
                };
                device.outage = Some((start..start + random(1000, 90_000), failure));
            }
            devices.push(device);
        }
        let size = random(1, 300 * MIB);
        let mut sim = Sim::new(size, devices, flat(random(1000, 60_000) * 1000))?;
        sim.seed(seed);
        sim.noise = 20;
        sim.faults = random(0, 40);
        sim.step = 200;
        let lanes = usize::try_from(random(1, 4))?;
        sim.fixed_lanes = seed.is_multiple_of(2).then_some(lanes);
        sim.slow_start = false;
        sim.finish()
            .map_err(|error| format!("seed {seed}: {error}"))?;
    }
    Ok(())
}

#[test]
fn random_faults_never_stop_a_download_1() -> Result<(), Error> {
    survive(0..600)
}

#[test]
fn random_faults_never_stop_a_download_2() -> Result<(), Error> {
    survive(600..1200)
}

#[test]
fn random_faults_never_stop_a_download_3() -> Result<(), Error> {
    survive(1200..1800)
}

#[test]
fn random_faults_never_stop_a_download_4() -> Result<(), Error> {
    survive(1800..2400)
}

#[test]
fn a_thousand_helpers_share_the_largest_number_of_blocks() -> Result<(), Error> {
    let size = 65_536 * MIB;
    let mut sim = Sim::new(
        size,
        group(local(20 * MB), helpers(1000, MB)),
        flat(NO_LIMIT),
    )?;
    sim.step = 400;
    let time = sim.finish()?;
    assert!(time <= size / (1020 * MB) * 1250);
    Ok(())
}

/// A planner for a file of `blocks` blocks of 1 MiB, and its clock.
fn planner(blocks: u64, now: Instant) -> Result<Planner, Error> {
    Ok(Planner::new(BlockLayout::new(blocks * MIB)?, [], now))
}

fn started(commands: &[Command]) -> Vec<(FlightId, SourceId, std::ops::Range<u32>)> {
    let start = |command: &Command| match command {
        Command::Start {
            flight,
            source,
            blocks,
        } => Some((*flight, *source, blocks.clone())),
        _ => None,
    };
    commands.iter().filter_map(start).collect()
}

fn only<T: Clone + std::fmt::Debug>(items: &[T]) -> Result<T, Error> {
    match items {
        [item] => Ok(item.clone()),
        _ => Err(format!("not exactly one: {items:?}").into()),
    }
}

/// Delivers whole blocks of a flight, each taking `each`.
fn deliver(
    planner: &mut Planner,
    flight: FlightId,
    blocks: std::ops::Range<u32>,
    each: Duration,
    now: &mut Instant,
) {
    for block in blocks {
        for _ in 0..4 {
            *now += each / 4;
            planner.received(flight, block, MIB / 4, *now);
        }
        assert_eq!(planner.completed(flight, block, *now), Outcome::First);
    }
}

#[test]
fn the_last_block_is_fetched_twice_at_most() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(9, now)?;
    let slow = planner.add(SourceKind::Local, now);
    let (first, source, blocks) = only(&started(&planner.poll(now)))?;
    assert_eq!((source, blocks), (slow, 0..9));
    deliver(&mut planner, first, 0..8, Duration::from_secs(1), &mut now);
    // It stops within the last block, while two others have nothing to do.
    planner.received(first, 8, 5, now);
    let others = [
        planner.add(SourceKind::Local, now),
        planner.add(SourceKind::Local, now),
    ];
    now += Duration::from_secs(3);
    let (second, source, blocks) = only(&started(&planner.poll(now)))?;
    assert!(others.contains(&source));
    assert_eq!(blocks, 8..9);
    now += Duration::from_secs(1);
    assert_eq!(planner.poll(now), []);
    // The slower copy is dropped, whichever it is.
    planner.received(second, 8, MIB, now);
    assert_eq!(planner.completed(second, 8, now), Outcome::First);
    assert_eq!(planner.completed(first, 8, now), Outcome::Duplicate);
    assert!(planner.finished());
    assert_eq!(planner.poll(now), [Command::Cancel { flight: first }]);
    assert_eq!(planner.next_deadline(), None);
    let wasted = planner.sources().map(|report| report.wasted).sum::<u64>();
    assert_eq!(wasted, 5);

    // A block found to be bad starts it all again.
    planner.missing(4);
    assert!(!planner.finished());
    let (_, _, blocks) = only(&started(&planner.poll(now)))?;
    assert_eq!(blocks, 4..5);
    Ok(())
}

#[test]
fn a_faster_source_takes_the_tail_of_the_slowest() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(100, now)?;
    planner.add(SourceKind::Local, now);
    let (first, ..) = only(&started(&planner.poll(now)))?;
    deliver(&mut planner, first, 0..6, Duration::from_secs(1), &mut now);
    let helper = planner.add(SourceKind::Helper, now);
    // Without a known rate, one block. It is the last of the file.
    let commands = planner.poll(now);
    assert_eq!(
        commands.first(),
        Some(&Command::Truncate {
            flight: first,
            end: 99
        })
    );
    let (flight, source, blocks) = only(&started(&commands))?;
    assert_eq!((source, blocks), (helper, 99..100));
    // It proves to be four times as fast, so the next run is as long as eight seconds take.
    deliver(
        &mut planner,
        flight,
        99..100,
        Duration::from_millis(250),
        &mut now,
    );
    let (_, source, blocks) = only(&started(&planner.poll(now)))?;
    assert_eq!((source, blocks.end), (helper, 99));
    assert!((24..=33).contains(&blocks.len()), "{blocks:?}");
    Ok(())
}

#[test]
fn early_bytes_behind_a_cut_are_no_progress() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(100, now)?;
    let local = planner.add(SourceKind::Local, now);
    let (first, ..) = only(&started(&planner.poll(now)))?;
    deliver(&mut planner, first, 0..6, Duration::from_secs(1), &mut now);
    // Another connection of this device is ahead and has the last block already.
    for _ in 0..4 {
        now += Duration::from_millis(250);
        planner.received(first, 99, MIB / 4, now);
    }
    let left = |planner: &Planner| {
        let source = planner.sources.get(&local).ok_or("no source")?;
        let rate = source.meter.rate().ok_or("no rate")?;
        let bytes = planner.finish(source, now).as_nanos() * u128::from(rate) / 1_000_000_000;
        Ok::<_, Error>(bytes / u128::from(MIB / 4))
    };
    // 93 blocks, but for rounding.
    assert!((370..=372).contains(&left(&planner)?));
    planner.add(SourceKind::Helper, now);
    let end = 99;
    let cut = Command::Truncate { flight: first, end };
    assert_eq!(planner.poll(now).first(), Some(&cut));
    // The helper took the block that was there, so the same 93 are left.
    assert!((370..=372).contains(&left(&planner)?));
    let wasted = |planner: &Planner| planner.sources().map(|report| report.wasted).sum::<u64>();
    assert_eq!(wasted(&planner), MIB);
    planner.received(first, 99, 5, now);
    assert_eq!(wasted(&planner), MIB + 5);
    Ok(())
}

#[test]
fn only_refused_and_new_lanes_wait_for_the_origin() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(100, now)?;
    let served = planner.add(SourceKind::Local, now);
    let refused = planner.add(SourceKind::Local, now);
    let commands = planner.poll(now);
    let starts = started(&commands);
    let find = |lane| starts.iter().find(|(_, source, _)| *source == lane);
    let (flight, _, blocks) = find(served).ok_or("not started")?.clone();
    let (other, ..) = find(refused).ok_or("not started")?.clone();
    let cut = commands.iter().find_map(|command| match command {
        Command::Truncate { flight: cut, end } if *cut == flight => Some(*end),
        _ => None,
    });
    let retry_after = Some(Duration::from_secs(90));
    planner.ended(other, Err(Failure::OriginBusy { retry_after }), now);
    let resumes = now + Duration::from_secs(90);
    let new = planner.add(SourceKind::Local, now);
    assert_eq!(planner.poll(now), []);

    let blocks = blocks.start..cut.unwrap_or(blocks.end);
    deliver(
        &mut planner,
        flight,
        blocks,
        Duration::from_secs(1),
        &mut now,
    );
    planner.ended(flight, Ok(()), now);
    assert!(now < resumes);
    let (_, source, _) = only(&started(&planner.poll(now)))?;
    assert_eq!(source, served);

    let starts = started(&planner.poll(resumes));
    let sources: Vec<_> = starts.iter().map(|(_, source, _)| *source).collect();
    assert!(sources.contains(&refused) && sources.contains(&new));
    Ok(())
}

#[test]
fn a_source_is_not_used_again_only_when_that_cannot_help() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(50, now)?;
    planner.add(SourceKind::Local, now);
    let state = |planner: &Planner| planner.sources().map(|report| report.state).next();
    let failures = [
        Failure::Lost,
        Failure::Refused { retry_after: None },
        Failure::OriginBusy {
            retry_after: Some(Duration::from_secs(90)),
        },
    ];
    for failure in failures {
        let (flight, source, _) = only(&started(&planner.poll(now)))?;
        planner.ended(flight, Err(failure), now);
        assert_eq!(planner.poll(now), []);
        assert_eq!(state(&planner), Some(SourceState::Waiting));
        let failed = now;
        while started(&planner.poll(now)).is_empty() {
            now = planner.next_deadline().ok_or("no way on")?;
        }
        if matches!(failure, Failure::OriginBusy { .. }) {
            assert_eq!(now - failed, Duration::from_secs(90));
        }
        // The next failure meets a source that never failed before.
        planner.remove(source, now);
        planner.add(SourceKind::Local, now);
    }
    let (flight, source, _) = only(&started(&planner.poll(now)))?;
    planner.ended(flight, Err(Failure::OriginDenied), now);
    assert_eq!(planner.poll(now), []);
    assert_eq!(planner.next_deadline(), None);
    assert!(!planner.finished());
    let report = planner.sources().find(|report| report.id == source);
    assert_eq!(
        report.map(|report| report.state),
        Some(SourceState::Disabled)
    );
    // Without any local source, a helper does not wait to join.
    let helper = planner.add(SourceKind::Helper, now);
    let (_, source, _) = only(&started(&planner.poll(now)))?;
    assert_eq!(source, helper);
    Ok(())
}
