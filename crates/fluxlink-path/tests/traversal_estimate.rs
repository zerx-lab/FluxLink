//! `TraversalPlan::estimated_success` against a packet-level simulation of two NATs, which knows
//! nothing of the model: it only forwards, translates and filters the probes of real plans.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::ops::RangeInclusive;
use std::time::Duration;

use fluxlink_path::{ExternalPorts, Pairing, TraversalPlan};
use fluxlink_proto::nat::{
    FilteringBehavior, MappingBehavior, NatFinding, NatObservation, NatObservationScope,
    NatProfile, PortAllocation,
};

use FilteringBehavior::{Adf, Apdf, Eif};
use MappingBehavior::{Adm, Apdm, Eim};
use PortAllocation::{FullRandom, Preserve};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const OBSERVED: u16 = 40_000;
const BLOCK: RangeInclusive<u16> = 20_000..=20_999;
const COUNTING: PortAllocation = PortAllocation::Sequential { delta: 1 };
const TRIALS: u16 = 300;

fn block() -> PortAllocation {
    PortAllocation::BlockRandom {
        blocks: vec![BLOCK],
    }
}

fn small_block(ports: u16) -> PortAllocation {
    let block = 20_000..=19_999 + ports;
    PortAllocation::BlockRandom {
        blocks: vec![block],
    }
}

fn side(
    mapping: MappingBehavior,
    filtering: FilteringBehavior,
    allocation: PortAllocation,
) -> ExternalPorts {
    ExternalPorts {
        observed: SocketAddr::from(([203, 0, 113, 7], OBSERVED)),
        mapping: NatFinding::Observed(mapping),
        filtering: NatFinding::Observed(filtering),
        allocation: NatFinding::Observed(allocation),
    }
}

fn chance(a: &ExternalPorts, b: &ExternalPorts, budget: u16) -> TestResult<f64> {
    let there = TraversalPlan::new(a, b, budget)?.estimated_success;
    let back = TraversalPlan::new(b, a, budget)?.estimated_success;
    // On one platform there is not even a difference by rounding.
    assert_eq!(there, back, "{a:?} {b:?} {budget}");
    let chance = there.ok_or("no estimate")?;
    assert!((0.0..=1.0).contains(&chance), "{chance} {a:?} {b:?}");
    Ok(chance)
}

struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mixed = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        mixed ^ (mixed >> 31)
    }

    fn port(&mut self, range: &RangeInclusive<u16>) -> TestResult<u16> {
        let size = u64::from(range.end() - range.start()) + 1;
        Ok(range.start() + u16::try_from(self.next() % size)?)
    }
}

/// One NAT, as its only peer sees it.
struct Nat {
    kind: MappingBehavior,
    open: bool,
    /// `None` for a NAT that counts.
    range: Option<RangeInclusive<u16>>,
    known: bool,
    ports: HashMap<(usize, u16), u16>,
    owners: HashMap<u16, usize>,
    sent: HashSet<(u16, u16)>,
    random: Random,
}

impl Nat {
    fn new(side: &ExternalPorts, seed: u64) -> TestResult<Self> {
        let (
            NatFinding::Observed(kind),
            NatFinding::Observed(filtering),
            NatFinding::Observed(allocation),
        ) = (side.mapping, side.filtering, &side.allocation)
        else {
            return Err("a simulated NAT is known completely".into());
        };
        Ok(Self {
            kind,
            open: filtering != Apdf,
            range: match allocation {
                PortAllocation::BlockRandom { blocks } => blocks.first().cloned(),
                FullRandom => Some(1024..=u16::MAX),
                PortAllocation::Sequential { .. } | Preserve => None,
            },
            known: kind == Eim || *allocation == Preserve,
            ports: HashMap::new(),
            owners: HashMap::new(),
            sent: HashSet::new(),
            random: Random(seed),
        })
    }

    fn per_pair(&self) -> bool {
        self.kind == Apdm && !self.known
    }

    /// The external port, or `None` once all are in use.
    fn send(&mut self, lane: usize, to: u16) -> TestResult<Option<u16>> {
        let key = (lane, if self.per_pair() { to } else { 0 });
        let port = if let Some(port) = self.ports.get(&key) {
            *port
        } else {
            let port = if self.known {
                OBSERVED
            } else if let Some(range) = &self.range {
                if self.owners.len() == range.len() {
                    return Ok(None);
                }
                let mut port = self.random.port(range)?;
                while self.owners.contains_key(&port) {
                    port = self.random.port(range)?;
                }
                port
            } else {
                OBSERVED + 1 + u16::try_from(self.owners.len())?
            };
            self.ports.insert(key, port);
            self.owners.insert(port, lane);
            port
        };
        self.sent.insert((port, to));
        Ok(Some(port))
    }

    fn admit(&self, port: u16, from: u16) -> Option<usize> {
        let lane = self.owners.get(&port)?;
        (self.open || self.sent.contains(&(port, from))).then_some(*lane)
    }
}

/// Whether a request finds a path, or `None` if the search goes on.
fn request(from: &mut Nat, to: &mut Nat, lane: usize, target: u16) -> TestResult<Option<bool>> {
    let mut target = target;
    // The second time, to the address from which the first answer came.
    for _ in 0..2 {
        let Some(source) = from.send(lane, target)? else {
            return Ok(None);
        };
        let Some(hit) = to.admit(target, source) else {
            return Ok(None);
        };
        let Some(answer) = to.send(hit, source)? else {
            return Ok(None);
        };
        if from.admit(source, answer).is_none() {
            return Ok(None);
        }
        if answer == target {
            return Ok(Some(true));
        }
        if from.per_pair() && to.per_pair() {
            // Selected, although the ports change with each packet.
            return Ok(Some(false));
        }
        target = answer;
    }
    Ok(None)
}

fn pairs(plan: &TraversalPlan) -> Vec<(usize, u16)> {
    let lanes = plan.sockets.max(1);
    let targets = plan.targets.iter().map(SocketAddr::port);
    match plan.pairing {
        Pairing::Grid => targets
            .flat_map(|target| (0..lanes).map(move |lane| (lane, target)))
            .collect(),
        Pairing::Aligned => targets
            .enumerate()
            .map(|(index, target)| (index % lanes, target))
            .collect(),
    }
}

fn search(a: &ExternalPorts, b: &ExternalPorts, budget: u16, seed: u64) -> TestResult<bool> {
    let from_a = pairs(&TraversalPlan::new(a, b, budget)?);
    let from_b = pairs(&TraversalPlan::new(b, a, budget)?);
    let mut nat_a = Nat::new(a, seed)?;
    let mut nat_b = Nat::new(b, !seed)?;
    for _ in 0..3 {
        for index in 0..from_a.len().max(from_b.len()) {
            if let Some((lane, target)) = from_a.get(index)
                && let Some(found) = request(&mut nat_a, &mut nat_b, *lane, *target)?
            {
                return Ok(found);
            }
            if let Some((lane, target)) = from_b.get(index)
                && let Some(found) = request(&mut nat_b, &mut nat_a, *lane, *target)?
            {
                return Ok(found);
            }
        }
    }
    Ok(false)
}

fn agrees(a: &ExternalPorts, b: &ExternalPorts, budget: u16) -> TestResult {
    let expected = chance(a, b, budget)?;
    let mut found = 0_u16;
    for trial in 0..TRIALS {
        found += u16::from(search(a, b, budget, u64::from(trial) << 20)?);
    }
    let rate = f64::from(found) / f64::from(TRIALS);
    // The guesses of the plans are different in each run. This leaves five standard deviations
    // of at most 0.03 besides an error of the model of 0.05.
    assert!(
        (rate - expected).abs() < 0.2,
        "{rate} instead of {expected} for {a:?} {b:?} {budget}"
    );
    Ok(())
}

#[test]
fn estimate_agrees_when_sockets_keep_their_port() -> TestResult {
    let stable = side(Eim, Apdf, FullRandom);
    for (a, b, budget) in [
        (stable, side(Apdm, Apdf, FullRandom), 256),
        (side(Eim, Eif, Preserve), side(Apdm, Apdf, FullRandom), 64),
        (side(Adm, Apdf, block()), side(Adm, Apdf, block()), 256),
        (side(Adm, Adf, block()), side(Adm, Apdf, block()), 256),
        (side(Adm, Apdf, COUNTING), side(Adm, Apdf, block()), 256),
    ] {
        agrees(&a, &b, budget)?;
    }
    Ok(())
}

#[test]
fn estimate_agrees_when_one_side_has_a_port_per_pair() -> TestResult {
    for (a, b, budget) in [
        (side(Adm, Apdf, block()), side(Apdm, Apdf, block()), 1024),
        (side(Adm, Apdf, block()), side(Apdm, Adf, block()), 256),
        (side(Adm, Adf, block()), side(Apdm, Apdf, block()), 256),
        (side(Adm, Apdf, COUNTING), side(Apdm, Apdf, block()), 256),
        (side(Adm, Apdf, block()), side(Apdm, Apdf, COUNTING), 1024),
        (side(Adm, Eif, FullRandom), side(Apdm, Eif, block()), 256),
    ] {
        agrees(&a, &b, budget)?;
    }
    Ok(())
}

#[test]
fn estimate_agrees_when_answers_use_up_the_ports() -> TestResult {
    for (a, b, budget) in [
        // As many ports as sockets, and enough for all answers of the first guess.
        (
            side(Adm, Eif, FullRandom),
            side(Apdm, Eif, small_block(64)),
            4096,
        ),
        (
            side(Adm, Apdf, FullRandom),
            side(Apdm, Eif, small_block(64)),
            4096,
        ),
        (
            side(Adm, Eif, FullRandom),
            side(Apdm, Eif, small_block(200)),
            4096,
        ),
        (side(Apdm, Apdf, COUNTING), side(Apdm, Eif, block()), 4096),
        // The smaller block is used up first, which ends the answers of the other NAT.
        (
            side(Apdm, Apdf, small_block(200)),
            side(Apdm, Eif, block()),
            4096,
        ),
    ] {
        agrees(&a, &b, budget)?;
    }
    Ok(())
}

#[test]
fn estimate_agrees_when_both_sides_have_a_port_per_pair() -> TestResult {
    for (a, b, budget) in [
        (side(Apdm, Apdf, block()), side(Apdm, Apdf, block()), 1024),
        (side(Apdm, Eif, block()), side(Apdm, Adf, block()), 1024),
        (side(Apdm, Apdf, COUNTING), side(Apdm, Apdf, block()), 1024),
    ] {
        agrees(&a, &b, budget)?;
    }
    Ok(())
}

#[test]
fn estimate_agrees_when_both_sides_count() -> TestResult {
    for (a, b, budget) in [
        (side(Apdm, Eif, COUNTING), side(Apdm, Apdf, COUNTING), 512),
        (side(Apdm, Eif, COUNTING), side(Apdm, Adf, COUNTING), 512),
        (side(Apdm, Apdf, COUNTING), side(Apdm, Apdf, COUNTING), 64),
        (side(Apdm, Apdf, COUNTING), side(Apdm, Apdf, COUNTING), 512),
    ] {
        agrees(&a, &b, budget)?;
    }
    Ok(())
}

#[test]
fn estimate_tells_hopeless_searches_from_promising_ones() -> TestResult {
    for (mapping, filtering) in [(Adm, Apdf), (Apdm, Apdf)] {
        let random = side(mapping, filtering, FullRandom);
        for other in [Adm, Apdm] {
            let hopeless = chance(&random, &side(other, Apdf, FullRandom), 4096)?;
            assert!((0.002..0.006).contains(&hopeless), "{hopeless}");
        }
        assert!(chance(&random, &side(Eim, Apdf, FullRandom), 4096)? > 0.98);
        assert!(chance(&random, &side(Eim, Apdf, FullRandom), 1)? < 0.001);
    }
    // Even with open NATs, two random ports per pair do not meet.
    let open = side(Apdm, Eif, FullRandom);
    assert!(chance(&open, &open, 4096)? < 0.006);
    let known = side(Apdm, Apdf, Preserve);
    assert!(chance(&known, &side(Eim, Apdf, FullRandom), 1)? > 0.99);
    Ok(())
}

#[test]
fn estimate_grows_with_the_room_for_answers() -> TestResult {
    let open = side(Adm, Eif, FullRandom);
    let mut last = 0.0;
    // `open` uses 156 sockets. Whether the ports beyond that suffice depends on the delay.
    for ports in [156, 174, 192, 210, 228] {
        let chance = chance(&open, &side(Apdm, Eif, small_block(ports)), u16::MAX)?;
        assert!(chance >= last, "{chance} after {last} with {ports} ports");
        last = chance;
    }
    assert!(last > 0.9, "{last}");
    Ok(())
}

#[test]
fn missing_evidence_is_no_low_chance() -> TestResult {
    let strict = side(Adm, Apdf, FullRandom);
    let mut unfiltered = side(Adm, Apdf, FullRandom);
    let expected = chance(&strict, &strict, 4096)?;
    for finding in [NatFinding::Unknown, NatFinding::Conflicting] {
        unfiltered.filtering = finding;
        assert_eq!(
            chance(&unfiltered, &strict, 4096)?.to_bits(),
            expected.to_bits()
        );
    }

    let mut unmapped = side(Adm, Apdf, FullRandom);
    unmapped.mapping = NatFinding::Unknown;
    let mut unallocated = side(Apdm, Apdf, FullRandom);
    unallocated.allocation = NatFinding::Conflicting;
    for unknown in [&unmapped, &unallocated] {
        for (a, b) in [(unknown, &strict), (&strict, unknown)] {
            assert_eq!(TraversalPlan::new(a, b, 4096)?.estimated_success, None);
        }
    }
    // Evidence that names no port that a new socket could get.
    for allocation in [
        PortAllocation::Sequential { delta: 0 },
        PortAllocation::BlockRandom { blocks: Vec::new() },
        PortAllocation::BlockRandom {
            blocks: vec![0..=0, RangeInclusive::new(9, 5), OBSERVED..=OBSERVED],
        },
    ] {
        for mapping in [Adm, Apdm] {
            let empty = side(mapping, Eif, allocation.clone());
            for (a, b) in [(&empty, &strict), (&strict, &empty)] {
                assert_eq!(TraversalPlan::new(a, b, 4096)?.estimated_success, None);
            }
        }
    }
    // One port for all destinations is known, however it was chosen.
    let mut stable = side(Eim, Apdf, FullRandom);
    stable.allocation = NatFinding::Unknown;
    assert!(chance(&stable, &strict, 4096)? > 0.98);
    Ok(())
}

#[test]
fn hostile_findings_give_a_chance_too() -> TestResult {
    let blocks = |blocks| PortAllocation::BlockRandom { blocks };
    let mut sides = Vec::new();
    for mapping in [Eim, Adm, Apdm] {
        for filtering in [Eif, Apdf] {
            for allocation in [
                Preserve,
                FullRandom,
                PortAllocation::Sequential { delta: i16::MIN },
                PortAllocation::Sequential { delta: i16::MAX },
                blocks(vec![5..=5, 5..=6]),
                blocks(vec![0..=u16::MAX, 7..=9]),
            ] {
                for port in [0, 1, u16::MAX] {
                    let mut side = side(mapping, filtering, allocation.clone());
                    side.observed.set_port(port);
                    sides.push(side);
                }
            }
        }
    }
    let peers = [
        side(Eim, Apdf, Preserve),
        side(Adm, Eif, block()),
        side(Apdm, Apdf, COUNTING),
        side(Apdm, Eif, FullRandom),
    ];
    for hostile in &sides {
        for peer in &peers {
            for budget in [1, 64, u16::MAX] {
                chance(hostile, peer, budget)?;
            }
        }
    }
    Ok(())
}

#[test]
fn filtering_comes_from_the_profile_in_its_scope() {
    let scope = NatObservationScope {
        network_generation: 1,
        socket_generation: 1,
    };
    let profile = NatProfile {
        filtering: NatObservation::Recorded {
            scope,
            observed_at: Duration::ZERO,
            expires_at: Duration::from_secs(10),
            finding: NatFinding::Observed(Adf),
        },
        ..NatProfile::default()
    };
    let observed = SocketAddr::from(([203, 0, 113, 7], OBSERVED));
    let filtering = |scope, now| {
        ExternalPorts::from_profile(observed, &profile, scope, Duration::from_secs(now)).filtering
    };
    assert_eq!(filtering(scope, 9), NatFinding::Observed(Adf));
    assert_eq!(filtering(scope, 10), NatFinding::Unknown);
    let moved = NatObservationScope {
        network_generation: 2,
        ..scope
    };
    assert_eq!(filtering(moved, 9), NatFinding::Unknown);
}
