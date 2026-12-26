//! Links that behave less well than those of the design: loss, long paths, full queues, shared
//! bottlenecks, helpers that fail, and downloads that end soon.

use super::Failure;
use super::sim::{Device, Error, MB, MIB, Sim, flat};
use super::{FILE, NO_LIMIT, full, group, helpers, local, swinging};

/// Runs to the end, which `ideal` milliseconds would be enough for if every source delivered all
/// the time. So the time that comparisons cost counts as lost. Returns the time.
fn reaches(name: &str, sim: &mut Sim, ideal: u64, percent: u64) -> Result<u64, Error> {
    let time = sim.finish()?;
    let share = ideal * 100 / time;
    if share < percent {
        let compared = sim.compared;
        return Err(format!("{name}: {share} % in {time} ms, {compared} ms compared").into());
    }
    Ok(time)
}

/// The rate of this device at 12 MB/s and of `count` helpers at 8 MB/s.
fn sum(count: usize) -> Result<u64, Error> {
    Ok((12 + 8 * u64::try_from(count)?) * MB)
}

#[test]
fn short_downloads_are_helped_too() -> Result<(), Error> {
    // Helpers wait some seconds until more lanes of this device bring nothing. Without a rate to
    // expect, groups of them then find out one after another how much room there is.
    for (known, seconds, percent) in [
        (true, 30, 80),
        (true, 60, 88),
        (false, 30, 64),
        (false, 60, 77),
    ] {
        for count in [1, 4, 16, 64] {
            let others = helpers(count, 8 * MB).map(|helper| helper.per_lane(2_500_000));
            let total = sum(count)?;
            let devices = group(local(12 * MB), others);
            let mut sim = Sim::new(total * seconds, devices, flat(total * 2))?;
            if known {
                sim.planner.expect_downlink(full(total * 2));
            }
            let name = format!("{count} helpers for {seconds} s, known: {known}");
            reaches(&name, &mut sim, seconds * 1000, percent)?;
        }
    }
    Ok(())
}

#[test]
fn a_comparison_that_cannot_pay_for_itself_does_not_start() -> Result<(), Error> {
    let devices = group(local(12 * MB), helpers(64, 8 * MB));
    let mut sim = Sim::new(15_700 * MB, devices, flat(NO_LIMIT))?;
    sim.planner.expect_downlink(full(1000 * MB));
    reaches("64 helpers for 30 s", &mut sim, 15_700_000 / 524, 80)?;
    assert_eq!(sim.compared, 0);
    Ok(())
}

#[test]
fn a_swing_that_cannot_change_the_verdict_brings_no_comparison() -> Result<(), Error> {
    let first = Device::new(swinging(3 * MB), 100);
    let devices = group(first, helpers(64, 8 * MB));
    let mut sim = Sim::new(515 * MB * 240, devices, flat(NO_LIMIT))?;
    sim.planner.expect_downlink(full(1000 * MB));
    reaches("slow swinging origin", &mut sim, 240_000, 95)?;
    // One comparison, not four.
    assert!(sim.compared < 7000, "{} ms", sim.compared);
    Ok(())
}

#[test]
fn slow_helpers_on_long_paths_add_up() -> Result<(), Error> {
    for count in [1, 4, 16, 64] {
        // 0.01 % loss at 200 ms leaves 0.89 MB/s of the uplink.
        let long = || Device::new(flat(8 * MB), 500).trip(200).lossy(100);
        let others = std::iter::repeat_with(long).take(count);
        let total = 12 * MB + 890_600 * u64::try_from(count)?;
        let devices = group(local(12 * MB).climb(MB), others);
        let mut sim = Sim::new(total * 240, devices, flat(total * 2))?;
        reaches(&format!("{count} long paths"), &mut sim, 240_000, 95)?;
    }
    Ok(())
}

/// Then the rate jumps from one sample to the next, which must not pass for noise for long.
#[test]
fn helpers_that_pass_on_whole_blocks_add_up() -> Result<(), Error> {
    for (count, percent) in [(1, 90), (6, 84)] {
        let total = 2 * MB * (1 + u64::try_from(count)?);
        let devices = group(local(2 * MB).per_lane(MB / 2), helpers(count, 2 * MB));
        let mut sim = Sim::new(total * 120, devices, flat(NO_LIMIT))?;
        sim.whole_blocks = true;
        reaches(&format!("{count} in blocks"), &mut sim, 120_000, percent)?;
    }
    Ok(())
}

/// After a stop, lanes of this device need seconds to fill the downlink again.
#[test]
fn full_queues_and_slow_lanes_make_helpers_cost_no_time() -> Result<(), Error> {
    for (queue, climb) in [(0, 2 * MB), (500, 2 * MB), (2000, 2 * MB), (2000, MB / 2)] {
        // How many lanes are found to be best is partly luck, so only the mean of some runs counts.
        let run = |count| -> Result<u64, Error> {
            let mut sum = 0;
            for seed in 0..10 {
                let mut first = local(NO_LIMIT).climb(climb);
                first.delay += seed * 10;
                let devices = group(first, helpers(count, 8 * MB));
                let mut sim = Sim::new(2 * FILE, devices, flat(37_500_000))?;
                sim.queue = queue;
                sim.seed(seed + 1);
                sim.noise = 5;
                sum += sim.finish()?;
            }
            Ok(sum / 10)
        };
        let alone = run(0)?;
        for count in [1, 4, 8] {
            let time = run(count)?;
            assert!(
                time * 100 <= alone * 102,
                "{count} helpers, queue {queue}, climb {climb}: {time} ms, not {alone}"
            );
        }
    }
    Ok(())
}

#[test]
fn shared_bottlenecks_are_used_fully() -> Result<(), Error> {
    let run = |name: &str, first, count, shared, total: u64| {
        let devices = group(local(first), helpers(count, 8 * MB));
        let mut sim = Sim::new(total * 240, devices, flat(NO_LIMIT))?;
        sim.shared.push(shared);
        reaches(name, &mut sim, 240_000, 95)
    };
    run("one uplink for two", 20 * MB, 2, (1..=2, 8 * MB), 28 * MB)?;
    run(
        "a helper on the own line",
        30 * MB,
        2,
        (0..=1, 30 * MB),
        38 * MB,
    )?;
    run(
        "an origin with a total limit",
        NO_LIMIT,
        4,
        (0..=4, 30 * MB),
        30 * MB,
    )?;
    Ok(())
}

#[test]
fn helpers_that_fail_again_and_again_do_not_stop_the_others() -> Result<(), Error> {
    for (count, period) in [(64, 60_000), (64, 180_000), (1, 60_000), (1, 20_000)] {
        let others = helpers(count, 8 * MB).map(|mut helper| {
            helper.breaks = Some(period);
            helper
        });
        let devices = group(local(12 * MB), others);
        let mut sim = Sim::new(sum(count)? * 600, devices, flat(NO_LIMIT))?;
        let name = format!("{count} helpers that fail every {period} ms");
        let time = reaches(&name, &mut sim, 600_000, 92)?;
        assert!(sim.compared * 50 <= time, "{name}: {} ms", sim.compared);
    }
    Ok(())
}

/// One of them is less than the noise, so none may wait until that one has proved to be useful.
#[test]
fn slow_helpers_start_although_noise_hides_the_first() -> Result<(), Error> {
    for expected in [0, 22 * MB] {
        for seed in 1..10 {
            let devices = group(local(12 * MB), helpers(4, 1_500_000));
            let mut sim = Sim::new(18 * MB * 60, devices, flat(22 * MB))?;
            sim.seed(seed);
            sim.noise = 20;
            sim.planner.expect_downlink(full(expected));
            reaches(
                &format!("seed {seed}, expected {expected}"),
                &mut sim,
                60_000,
                87,
            )?;
        }
    }
    Ok(())
}

/// Not even noise and a swing together look like a full downlink for long.
#[test]
fn a_small_useful_helper_stays_while_the_origin_swings() -> Result<(), Error> {
    for rate in [3, 6, 8] {
        let (mut paused, mut time) = (0, 0);
        for seed in 0..8 {
            let mut other = Device::new(flat(rate * MB), 300);
            other.joins = seed * 2500;
            let devices = group(Device::new(swinging(30 * MB), 100), [other]);
            let mut sim = Sim::new(30 * MB * 600, devices, flat(NO_LIMIT))?;
            sim.seed(seed + 1);
            sim.noise = if seed.is_multiple_of(2) { 0 } else { 20 };
            while !sim.planner.finished() {
                sim.run_to(sim.time + 200)?;
                paused += if sim.is_paused(1) { 200 } else { 0 };
            }
            time += sim.time;
        }
        assert!(paused * 100 <= time, "{rate} MB/s: {paused} of {time} ms");
    }
    Ok(())
}

/// Two helpers are paused, and the only one of use is stopped to be measured.
fn last_one_stopped() -> Result<(Sim, usize), Error> {
    let devices = group(local(30 * MB), helpers(3, 8 * MB));
    let mut sim = Sim::new(100 * FILE, devices, flat(38 * MB))?;
    while sim.time < 120_000 {
        sim.run_to(sim.time + sim.step)?;
        let mut working = (1..=3).filter(|&helper| !sim.is_paused(helper));
        if let (Some(helper), None) = (working.next(), working.next())
            && sim.planner.is_comparing()
        {
            return Ok((sim, helper));
        }
    }
    Err("the last helper is never measured".into())
}

#[test]
fn a_paused_helper_replaces_one_that_is_gone_at_once() -> Result<(), Error> {
    for failure in [
        None,
        Some(Failure::OriginDenied),
        Some(Failure::Changed),
        Some(Failure::BadData),
    ] {
        let (mut sim, gone) = last_one_stopped()?;
        match failure {
            None => sim.leave_for_good(gone),
            Some(failure) => assert!(sim.fail(gone, failure)),
        }
        sim.run_to(sim.time + 100)?;
        assert!(!sim.planner.is_comparing());
        // One is enough for what is missing.
        let paused = (1..=3).filter(|&helper| sim.is_paused(helper)).count();
        assert_eq!(paused, 1, "{failure:?}");
        let before = sim.helped;
        sim.run_to(sim.time + 20_000)?;
        assert!(sim.helped - before > 7 * 20 * MB, "{failure:?}");
    }
    Ok(())
}

/// The helper delivers about 20 MB/s of the full downlink, so the limit is at 2 MB/s of room.
#[test]
fn a_fast_helper_is_not_kept_for_a_little_room() -> Result<(), Error> {
    for (room, pauses) in [(MB, true), (3 * MB, false)] {
        for offset in 0..40 {
            let first = Device::new(flat(30 * MB - room), 20 + 25 * offset);
            let devices = group(first, helpers(1, 20 * MB));
            let mut sim = Sim::new(100 * FILE, devices, flat(30 * MB))?;
            sim.helper_weight = 3000;
            sim.run_to(60_000)?;
            assert_eq!(sim.is_paused(1), pauses, "room {room}, offset {offset}");
        }
    }
    Ok(())
}

/// The file is too short for a stop that may cost something. But this device alone was already as
/// fast as both, unless it was still speeding up when the helper came, as with a delay of 100 ms.
#[test]
fn a_useless_helper_is_paused_in_a_short_download_too() -> Result<(), Error> {
    let mut missed = Vec::new();
    for delay in [5, 20, 100, 300] {
        for lanes in [None, Some(2), Some(1)] {
            let device = || Device::new(flat(NO_LIMIT), delay);
            let run = |devices| -> Result<Sim, Error> {
                let mut sim = Sim::new(256 * MIB, devices, flat(4 * MIB))?;
                sim.fixed_lanes = lanes;
                Ok(sim)
            };
            let alone = run(group(device(), []))?.finish()?;
            let mut helped = run(group(device(), [device()]))?;
            helped.run_to(30_000)?;
            if !helped.is_paused(1) {
                missed.push((delay, lanes));
            }
            let time = helped.finish()?;
            assert!(time * 100 <= alone * 102, "{time} ms, not {alone}");
        }
    }
    assert!(missed.iter().all(|&(delay, _)| delay == 100), "{missed:?}");
    Ok(())
}
