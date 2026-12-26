//! Whole downloads in simulated time, and single rules where a download would not show them.

mod links;
mod sim;

use std::time::{Duration, Instant};

use fluxlink_proto::blocks::BlockLayout;

use super::{
    Command, Downlink, Failure, FlightId, Outcome, Planner, SourceId, SourceKind, SourceState,
};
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

/// A downlink that helpers have proved to be full at `rate`.
fn full(rate: u64) -> Downlink {
    Downlink { rate, full: true }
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
    // With enough of them, this device fills the downlink by itself.
    let first = || local(NO_LIMIT).per_lane(3 * MB);
    let alone = Sim::new(FILE, group(first(), []), flat(60 * MB))?.finish()?;
    assert!(alone <= FILE / (60 * MB) * 1200, "{alone} ms");
    let mut sim = Sim::new(FILE, group(first(), helpers(2, 8 * MB)), flat(60 * MB))?;
    let time = sim.finish()?;
    assert!(time * 100 <= alone * 102, "{time} ms, not {alone}");
    assert!(sim.helped <= 80 * MB, "{} bytes", sim.helped);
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
            let paused = (1..=count).filter(|&helper| helped.rests(helper)).count();
            assert_eq!(paused, count, "paused with weight {weight}");
            let (alone, time) = (alone.finish()?, helped.finish()?);
            assert!(time * 100 <= alone * 102, "{count}: {time} ms, not {alone}");
        }
    }
    Ok(())
}

/// What helpers send on a full downlink is in vain, even if they get as much of it as a local lane.
#[test]
fn a_full_downlink_is_not_worth_much_traffic() -> Result<(), Error> {
    let rate = 37_500_000;
    for (size, unknown, known) in [(500 * MB, 0, 0), (1000 * MB, 100, 0), (FILE, 110, 40)] {
        for count in [1, 4, 16] {
            for weight in [26, 1000, 3000] {
                let alone = Sim::new(size, group(local(rate), []), flat(rate))?.finish()?;
                for (expected, most) in [(0, unknown), (rate, known)] {
                    let devices = group(local(rate), helpers(count, 8_500_000));
                    let mut sim = Sim::new(size, devices, flat(rate))?;
                    sim.helper_weight = weight;
                    sim.planner.expect_downlink(full(expected));
                    let time = sim.finish()?;
                    let name = format!(
                        "{size} bytes, {count} helpers, weight {weight}, expected {expected}"
                    );
                    assert!(sim.helped <= most * MB, "{name}: {} bytes", sim.helped);
                    assert!(time * 100 <= alone * 102, "{name}: {time} ms, not {alone}");
                }
            }
        }
    }
    Ok(())
}

/// This device fills the downlink too, but only with several lanes. Helpers that start before all of
/// them are open would take their place for good.
#[test]
fn helpers_wait_until_this_device_does_its_best() -> Result<(), Error> {
    let rate = 37_500_000;
    let own = || local(NO_LIMIT).per_lane(5 * MB);
    let alone = Sim::new(FILE, group(own(), []), flat(rate))?.finish()?;
    for count in [1, 4, 16] {
        for noise in [0, 10] {
            for expected in [0, rate] {
                let devices = group(own(), helpers(count, 8_500_000));
                let mut sim = Sim::new(FILE, devices, flat(rate))?;
                sim.noise = noise;
                sim.planner.expect_downlink(full(expected));
                let time = sim.finish()?;
                let name = format!("{count} helpers, noise {noise}, expected {expected}");
                assert!(sim.helped <= 80 * MB, "{name}: {} bytes", sim.helped);
                assert!(time * 100 <= alone * 102, "{name}: {time} ms, not {alone}");
            }
        }
    }
    Ok(())
}

/// Five helpers fill the downlink. Two more that try do not stay, and one of them is there at once
/// when another one leaves.
#[test]
fn helpers_beyond_a_full_downlink_do_not_stay() -> Result<(), Error> {
    let devices = group(local(10 * MB), helpers(5, 8 * MB));
    let mut sim = Sim::new(20 * FILE, devices, flat(50 * MB))?;
    sim.run_to(60_000)?;
    let working = |sim: &Sim| (1..=7).filter(|&helper| sim.in_use(helper)).count();
    assert_eq!(working(&sim), 5);
    sim.devices.extend(helpers(2, 8 * MB));
    let before = sim.helped;
    sim.run_to(180_000)?;
    assert_eq!(working(&sim), 5);
    // 40 MB/s come from the five, whoever else has tried.
    let rate = (sim.helped - before) / 120;
    assert!((38 * MB..42 * MB).contains(&rate), "{rate}");

    sim.leave_for_good(1);
    sim.run_to(180_100)?;
    assert_eq!(working(&sim), 5);
    Ok(())
}

/// The host keeps the rate of a network for the next download there.
#[test]
fn a_wrong_rate_to_expect_costs_little_and_is_corrected() -> Result<(), Error> {
    let rate = 37_500_000;
    let mut expected = full(3 * rate);
    for _ in 0..4 {
        let devices = group(local(rate), helpers(16, 8_500_000));
        let mut sim = Sim::new(FILE, devices, flat(rate))?;
        sim.planner.expect_downlink(expected);
        sim.finish()?;
        let helped = sim.helped;
        assert!(helped <= 150 * MB, "{expected:?}: {helped}");
        expected = sim.planner.downlink().ok_or("nothing learned")?;
    }
    let right = rate * 9 / 10..rate * 4 / 3;
    assert!(right.contains(&expected.rate), "{expected:?}");

    // Too low a rate is noticed as soon as this device is faster.
    let room = group(local(12 * MB), helpers(4, 8 * MB));
    let mut sim = Sim::new(44 * MB * 60, room, flat(60 * MB))?;
    sim.planner.expect_downlink(full(5 * MB));
    let time = sim.finish()?;
    assert!(time <= 68_000, "{time} ms");
    let learned = sim.planner.downlink().ok_or("nothing learned")?;
    assert!(learned.rate > 40 * MB, "{learned:?}");
    Ok(())
}

/// The origin of the first download may be slow. What this device got from it alone does not show
/// that the downlink is full, so it must not keep helpers away from the next one.
#[test]
fn a_rate_without_helpers_does_not_mean_a_full_downlink() -> Result<(), Error> {
    let line = 100 * MB;
    let mut alone = Sim::new(300 * MB, group(local(5 * MB), []), flat(line))?;
    alone.finish()?;
    let learned = alone.planner.downlink().ok_or("nothing learned")?;
    assert!(!learned.full && learned.rate <= 6 * MB, "{learned:?}");

    // It takes 40 s alone.
    let devices = group(local(5 * MB), helpers(1, 8 * MB));
    let mut next = Sim::new(200 * MB, devices, flat(line))?;
    next.planner.expect_downlink(learned);
    let time = next.finish()?;
    assert!(time <= 26_000, "{time} ms");

    // Helpers that bring nothing do show it.
    let devices = group(local(30 * MB), helpers(2, 8 * MB));
    let mut busy = Sim::new(FILE, devices, flat(30 * MB))?;
    busy.finish()?;
    let learned = busy.planner.downlink().ok_or("nothing learned")?;
    assert!(learned.full, "{learned:?}");
    Ok(())
}

#[test]
fn a_burst_at_the_start_is_not_the_rate_of_the_network() -> Result<(), Error> {
    let burst: Curve = Box::new(|time| if time < 1500 { 100 * MB } else { 12 * MB });
    let mut sim = Sim::new(600 * MB, group(local(NO_LIMIT), []), burst)?;
    sim.finish()?;
    let learned = sim.planner.downlink().ok_or("nothing learned")?;
    assert!(learned.rate <= 14 * MB, "{learned:?}");
    Ok(())
}

/// A boost that ends does not count once helpers have shown what the line carries.
#[test]
fn a_boost_does_not_hide_that_the_downlink_is_full() -> Result<(), Error> {
    let boost: Curve = Box::new(|time| if time < 12_000 { 46 * MB } else { 40 * MB });
    let devices = group(local(NO_LIMIT), helpers(2, 8 * MB));
    let mut sim = Sim::new(FILE, devices, boost)?;
    sim.finish()?;
    let learned = sim.planner.downlink().ok_or("nothing learned")?;
    assert!(learned.full && learned.rate <= 44 * MB, "{learned:?}");
    Ok(())
}

/// Each drop ends the test of a helper without a result. What was known before still holds.
#[test]
fn dropped_connections_do_not_make_a_full_downlink_unknown() -> Result<(), Error> {
    let line = 30 * MB;
    let devices = group(local(NO_LIMIT).per_lane(4 * MB), helpers(8, 8 * MB));
    let mut sim = Sim::new(FILE, devices, flat(line))?;
    sim.fixed_lanes = Some(16);
    sim.planner.expect_downlink(full(line));
    while sim.time < 80_000 {
        sim.run_to(sim.time + 2900)?;
        sim.fail(0, Failure::Lost);
    }
    let working = (1..=8).filter(|&helper| sim.in_use(helper)).count();
    assert!(working <= 3, "{working} helpers work");
    Ok(())
}

#[test]
fn an_origin_that_keeps_dropping_connections_does_not_keep_helpers_away() -> Result<(), Error> {
    let first = local(NO_LIMIT).per_lane(MB);
    let mut sim = Sim::new(FILE, group(first, helpers(4, 8 * MB)), flat(200 * MB))?;
    sim.fixed_lanes = Some(16);
    while sim.time < 40_000 {
        sim.run_to(sim.time + 1900)?;
        sim.fail(0, Failure::Lost);
    }
    let working = (1..=4).filter(|&helper| sim.in_use(helper)).count();
    assert!(working >= 3, "{working} helpers work");
    Ok(())
}

/// The host adds as many as are wanted, and looks for another one if none is left to take over.
#[test]
fn a_host_that_follows_what_is_wanted_finds_neither_too_many_nor_too_few() -> Result<(), Error> {
    let line = 40 * MB;
    let mut sim = Sim::new(4 * FILE, group(local(10 * MB), []), flat(line))?;
    sim.planner.expect_downlink(full(line));
    let follow = |sim: &mut Sim, until| -> Result<usize, Error> {
        let mut found = 0;
        while sim.time < until {
            sim.run_to(sim.time + 100)?;
            let wanted = sim.planner.helpers_wanted();
            sim.devices.extend(helpers(wanted.min(100), 8 * MB));
            found += wanted;
        }
        Ok(found)
    };
    let found = follow(&mut sim, 25_000)?;
    assert!((4..=6).contains(&found), "{found} were found");
    let before = sim.helped;
    follow(&mut sim, 30_000)?;
    assert!(
        sim.helped - before >= 28 * MB * 5,
        "{}",
        sim.helped - before
    );

    for helper in 1..sim.devices.len() {
        if sim.rests(helper) {
            sim.leave_for_good(helper);
        }
    }
    let working = (1..sim.devices.len()).find(|&helper| sim.in_use(helper));
    sim.leave_for_good(working.ok_or("no helper works")?);
    let found = follow(&mut sim, 45_000)?;
    assert!((1..=2).contains(&found), "{found} took over");
    Ok(())
}

/// Its session ends with an error first, and then the host removes it.
#[test]
fn a_fast_helper_that_is_lost_is_replaced_by_enough_others() -> Result<(), Error> {
    let others = helpers(1, 24 * MB).chain(helpers(4, 6 * MB));
    let mut sim = Sim::new(4 * FILE, group(local(10 * MB), others), flat(34 * MB))?;
    sim.run_to(30_000)?;
    let all = sim.planner.sources();
    let helpers = all.filter(|report| report.kind == SourceKind::Helper);
    let slow: Vec<_> = helpers.map(|report| report.id).skip(1).collect();
    let now = sim.now();
    let recent = now.checked_sub(Duration::from_secs(3)).ok_or("too early")?;
    let rates = sim.planner.gauge.window(recent).ok_or("no rates")?;
    sim.planner.keep_for(slow, 0, now);
    sim.planner.filled(rates, now);
    sim.run_to(sim.time + 1000)?;
    assert!(sim.in_use(1) && (2..=5).all(|slow| sim.rests(slow)));
    assert!(sim.fail(1, Failure::Lost));
    sim.leave_for_good(1);
    sim.run_to(sim.time + 200)?;
    let working = (2..=5).filter(|&slow| sim.in_use(slow)).count();
    assert!(working >= 2, "{working} took over");
    Ok(())
}

/// The first one still speeds up when the others start. They must not get the credit for that, and
/// must not all come back because the rate fell while the fast one was stopped for a comparison.
#[test]
fn helpers_beside_one_that_fills_the_downlink_are_paused() -> Result<(), Error> {
    for (slow, count) in [(6, 4), (3, 8), (20, 3)] {
        for delay in [100, 300] {
            let mut others: Vec<_> = helpers(1, 40 * MB)
                .chain(helpers(count, slow * MB))
                .collect();
            for other in &mut others {
                other.delay = delay;
            }
            let mut sim = Sim::new(4 * FILE, group(local(10 * MB), others), flat(34 * MB))?;
            sim.run_to(120_000)?;
            let working = (1..=count + 1).filter(|&helper| sim.in_use(helper)).count();
            assert!(
                (1..=2).contains(&working),
                "{count} of {slow} MB/s after {delay} ms: {working} work"
            );
        }
    }
    Ok(())
}

/// They would get the credit for what the lanes bring.
#[test]
fn helpers_step_back_if_this_device_gets_more_lanes_after_all() -> Result<(), Error> {
    let devices = group(local(10 * MB), helpers(1, 8 * MB));
    let mut sim = Sim::new(FILE, devices, flat(100 * MB))?;
    while !sim.in_use(1) {
        sim.run_to(sim.time + sim.step)?;
    }
    sim.run_to(sim.time + 500)?;
    let now = sim.now();
    sim.planner.lanes_changed(now);
    sim.planner.set_climbing(true);
    sim.planner.poll(now);
    // It completes its block first.
    sim.run_to(sim.time + 1000)?;
    assert!(sim.rests(1) && !sim.is_paused(1));
    Ok(())
}

/// Near the end, this device may have nothing left to ask for. That is no failure of the origin.
#[test]
fn nobody_is_wanted_for_the_last_blocks() -> Result<(), Error> {
    let devices = group(local(100_000), helpers(2, 8 * MB));
    let mut sim = Sim::new(400 * MB, devices, flat(NO_LIMIT))?;
    while !sim.planner.finished() {
        sim.run_to(sim.time + sim.step)?;
        // At first it is really silent, until the first block starts.
        let all = sim.planner.helpers_wanted() == usize::MAX;
        assert!(
            !all || sim.time < 5000,
            "all are wanted after {} ms",
            sim.time
        );
    }
    Ok(())
}

/// The host asks other devices only for as many as are needed.
#[test]
fn helpers_are_wanted_only_while_there_is_room() -> Result<(), Error> {
    let run = |rate, downlink, expected, until| -> Result<Sim, Error> {
        let mut sim = Sim::new(FILE, group(local(rate), []), flat(downlink))?;
        sim.planner.expect_downlink(full(expected));
        sim.run_to(until)?;
        Ok(sim)
    };
    // This device alone is as fast as the network was before.
    let sim = run(30 * MB, 30 * MB, 30 * MB, 20_000)?;
    assert_eq!(
        (sim.planner.helpers_wanted(), sim.planner.is_full()),
        (0, true)
    );
    // It may be faster by now, so one is worth a try after a while.
    let sim = run(30 * MB, 30 * MB, 30 * MB, 40_000)?;
    assert_eq!(sim.planner.helpers_wanted(), 1);
    // More lanes may still make this device faster by itself.
    let sim = run(30 * MB, 30 * MB, 0, 4000)?;
    assert_eq!(sim.planner.helpers_wanted(), 0);
    let sim = run(30 * MB, 30 * MB, 0, 6000)?;
    assert_eq!(
        (sim.planner.helpers_wanted(), sim.planner.is_full()),
        (1, false)
    );
    // 30 of 40 MB/s are missing, and one like this device brings 10.
    let sim = run(10 * MB, 40 * MB, 40 * MB, 6000)?;
    assert_eq!(sim.planner.helpers_wanted(), 3);
    // The rest takes only some seconds.
    let sim = run(100 * MB, 200 * MB, 200 * MB, 24_000)?;
    assert_eq!(sim.planner.helpers_wanted(), 0);

    let mut down = run(10 * MB, 40 * MB, 0, 5000)?;
    let first = down.devices.first_mut().ok_or("no device")?;
    first.outage = Some((5000..60_000, Failure::Lost));
    down.run_to(7500)?;
    assert_eq!(down.planner.helpers_wanted(), usize::MAX);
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
    sim.planner.expect_downlink(full(1020 * MB));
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

/// Until then it looks as if the origin is down, and all helpers are wanted.
#[test]
fn a_late_first_byte_ends_the_search_at_once() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(100, now)?;
    planner.add(SourceKind::Local, now);
    let (first, ..) = only(&started(&planner.poll(now)))?;
    while planner.helpers_wanted() == 0 {
        now += Duration::from_millis(100);
        planner.poll(now);
    }
    assert_eq!(planner.helpers_wanted(), usize::MAX);
    now += Duration::from_millis(100);
    planner.received(first, 0, 5, now);
    planner.poll(now);
    assert_eq!(planner.helpers_wanted(), 0);
    Ok(())
}

/// Whatever is decided about it while it completes its last block.
#[test]
fn a_retired_helper_does_not_come_back() -> Result<(), Error> {
    let mut now = Instant::now();
    let mut planner = planner(100, now)?;
    let local = planner.add(SourceKind::Local, now);
    let (first, ..) = only(&started(&planner.poll(now)))?;
    deliver(&mut planner, first, 0..6, Duration::from_secs(1), &mut now);
    let helper = planner.add(SourceKind::Helper, now);
    let (flight, source, blocks) = only(&started(&planner.poll(now)))?;
    assert_eq!(source, helper);
    planner.received(flight, blocks.start, 5, now);
    planner.retire(helper, now);
    planner.keep_for(vec![helper], 0, now);
    planner.received(flight, blocks.start, MIB - 5, now);
    let outcome = planner.completed(flight, blocks.start, now);
    assert_eq!(outcome, Outcome::First);
    let left: Vec<_> = planner.sources().map(|report| report.id).collect();
    assert_eq!(left, [local]);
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
