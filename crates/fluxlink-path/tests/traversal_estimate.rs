//! `TraversalPlan::estimated_success` against a packet-level simulation of two NATs, which knows
//! nothing of the model: it only forwards, translates and filters the probes of real plans.

use std::collections::{HashMap, HashSet};
use std::hash::Hash;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::time::Duration;

use fluxlink_path::native::MAX_TRAVERSAL_TARGETS;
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
/// Simulated NATs for each plan of a trial.
const DRAWS: u16 = 10;
/// What a side with random ports binds.
const SOCKETS: u16 = 256;
const DYNAMIC: RangeInclusive<u16> = 1024..=u16::MAX;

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
        other_addresses: Vec::new(),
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
                FullRandom => Some(DYNAMIC),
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

/// What the NAT of a peer really does that could only be described as [`FullRandom`].
#[derive(Debug, Clone, Copy)]
enum Real {
    /// Counts in steps of this size, from at most 200 ports above the observed one.
    CountsNearby(u16),
    /// Counts from a port that has nothing to do with the observed one.
    CountsAnywhere,
    /// Chooses from a block of 1024 ports around the observed one, for 64 sockets only.
    Quota,
    Random,
}

impl Real {
    /// The external ports of the peer's sockets.
    fn ports(self, random: &mut Random) -> TestResult<Vec<u16>> {
        match self {
            Self::CountsNearby(step) => {
                counted(random.port(&(OBSERVED + 1..=OBSERVED + 200))?, step)
            }
            Self::CountsAnywhere => counted(random.port(&DYNAMIC)?, 1),
            Self::Quota => {
                let start = random.port(&(OBSERVED - 1023..=OBSERVED))?;
                picked(random, &(start..=start + 1023), 64)
            }
            Self::Random => picked(random, &DYNAMIC, usize::from(SOCKETS)),
        }
    }
}

/// One port for each socket. After the last port, the NAT goes on with the first one.
fn counted(start: u16, step: u16) -> TestResult<Vec<u16>> {
    let (first, last) = DYNAMIC.into_inner();
    let size = u32::from(last - first) + 1;
    (0..u32::from(SOCKETS))
        .map(|index| -> TestResult<u16> {
            let offset = (u32::from(start - first) + index * u32::from(step)) % size;
            Ok(first + u16::try_from(offset)?)
        })
        .collect()
}

/// `count` different ports. The observed one is in use already.
fn picked(random: &mut Random, range: &RangeInclusive<u16>, count: usize) -> TestResult<Vec<u16>> {
    let mut seen = HashSet::from([OBSERVED]);
    let mut ports = Vec::with_capacity(count);
    while ports.len() < count {
        let port = random.port(range)?;
        if seen.insert(port) {
            ports.push(port);
        }
    }
    Ok(ports)
}

/// 1 if a side with one known address finds a peer whose sockets have these addresses. All of
/// them send to it, so their NAT admits it. Its own NAT admits the addresses to which it has
/// sent. So exactly a target that is one of them opens a path, in the second pass at the latest.
fn found<T: Eq + Hash>(targets: &HashSet<T>, sockets: &[T]) -> u32 {
    u32::from(sockets.iter().any(|socket| targets.contains(socket)))
}

fn rate(found: u32) -> f64 {
    f64::from(found) / (f64::from(TRIALS) * f64::from(DRAWS))
}

#[test]
fn one_plan_also_finds_nats_that_only_look_random() -> TestResult {
    const BUDGET: u16 = 1024;
    let stable = side(Eim, Apdf, Preserve);
    let described = side(Apdm, Apdf, FullRandom);
    let back = TraversalPlan::new(&described, &stable, BUDGET)?;
    assert_eq!(back.sockets, usize::from(SOCKETS));
    assert_eq!(back.targets, [stable.observed]);

    let mut cases = [
        (Real::CountsNearby(1), 0.99),
        (Real::CountsNearby(2), 0.99),
        (Real::CountsAnywhere, 0.99),
        (Real::Quota, 0.95),
        (Real::Random, 0.95),
    ]
    .map(|(real, least)| (real, least, 0, 0));
    let mut nat = Random(1);
    let mut guess = Random(!1);
    for _ in 0..TRIALS {
        let plan = TraversalPlan::new(&stable, &described, BUDGET)?;
        let planned: HashSet<u16> = plan.targets.iter().map(SocketAddr::port).collect();
        assert_eq!(planned.len(), usize::from(BUDGET));
        let independent = (0..BUDGET)
            .map(|_| guess.port(&DYNAMIC))
            .collect::<TestResult<HashSet<u16>>>()?;
        for (real, _, by_plan, by_chance) in &mut cases {
            for _ in 0..DRAWS {
                let ports = real.ports(&mut nat)?;
                *by_plan += found(&planned, &ports);
                *by_chance += found(&independent, &ports);
            }
        }
    }
    for (real, least, by_plan, by_chance) in cases {
        let (by_plan, by_chance) = (rate(by_plan), rate(by_chance));
        println!("{real:?}: {by_plan:.4} by plan, {by_chance:.4} by independent random ports");
        assert!(by_plan >= least, "{by_plan} for {real:?}");
        // Against really random ports, both have the same chance. Five standard deviations of
        // the difference are less than 0.02.
        assert!(
            by_plan > by_chance - 0.03,
            "{by_plan} after {by_chance} for {real:?}"
        );
    }
    Ok(())
}

#[test]
fn a_second_public_address_is_searched_as_well() -> TestResult {
    let stable = side(Eim, Apdf, Preserve);
    let one = side(Apdm, Apdf, FullRandom);
    let addresses = [one.observed.ip(), IpAddr::from([198, 51, 100, 9])];
    let two = ExternalPorts {
        other_addresses: addresses.iter().skip(1).copied().collect(),
        ..one.clone()
    };
    let mut nat = Random(2);
    for budget in [512, 2048] {
        let (mut by_both, mut by_one) = (0, 0);
        for _ in 0..TRIALS {
            let plan = TraversalPlan::new(&stable, &two, budget)?;
            // Any part of the list from its start covers both addresses equally.
            for targets in plan.targets.chunks(addresses.len()) {
                assert!(targets.iter().map(SocketAddr::ip).eq(addresses));
            }
            let both: HashSet<SocketAddr> = plan.targets.into_iter().collect();
            assert_eq!(both.len(), usize::from(budget));
            let plan = TraversalPlan::new(&stable, &one, budget)?;
            let only: HashSet<SocketAddr> = plan.targets.into_iter().collect();
            for _ in 0..DRAWS {
                let sockets: Vec<SocketAddr> = Real::Random
                    .ports(&mut nat)?
                    .into_iter()
                    .zip(addresses.into_iter().cycle())
                    .map(|(port, ip)| SocketAddr::new(ip, port))
                    .collect();
                by_both += found(&both, &sockets);
                by_one += found(&only, &sockets);
            }
        }
        let (by_both, by_one) = (rate(by_both), rate(by_one));
        let expected = chance(&stable, &two, budget)?;
        println!(
            "two addresses, budget {budget}: {by_both:.4} for both, {by_one:.4} for one, \
             {expected:.4} estimated"
        );
        assert!(
            (by_both - expected).abs() < 0.05,
            "{by_both} instead of {expected} with {budget}"
        );
        // A single address has no use for more than 1024 ports.
        if budget == 2048 {
            assert!(by_both >= 0.95, "{by_both}");
            assert!(by_one < by_both - 0.05, "{by_one} and {by_both}");
        }
    }
    Ok(())
}

#[test]
fn hostile_address_lists_are_cut_and_stay_within_the_budget() -> TestResult {
    let observed = side(Eim, Apdf, Preserve).observed.ip();
    let other = IpAddr::from([198, 51, 100, 9]);
    let first = u32::from(Ipv4Addr::new(11, 0, 0, 1));
    let mut addresses = vec![
        observed,
        IpAddr::from(Ipv4Addr::UNSPECIFIED),
        IpAddr::from(Ipv6Addr::UNSPECIFIED),
        IpAddr::from(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1)),
        other,
        other,
        observed,
    ];
    addresses.extend((first..first + 10_000).map(|ip| IpAddr::from(Ipv4Addr::from(ip))));
    let used = [
        observed,
        other,
        IpAddr::from([11, 0, 0, 1]),
        IpAddr::from([11, 0, 0, 2]),
    ];
    let seen = |plan: &TraversalPlan| {
        let mut seen = Vec::new();
        for target in &plan.targets {
            if !seen.contains(&target.ip()) {
                seen.push(target.ip());
            }
        }
        seen
    };
    let listed = |mut side: ExternalPorts| {
        side.other_addresses.clone_from(&addresses);
        side
    };

    let stable = side(Eim, Apdf, Preserve);
    let locals = [
        stable.clone(),
        side(Adm, Apdf, FullRandom),
        side(Apdm, Apdf, block()),
    ];
    for allocation in [Preserve, COUNTING, block(), FullRandom] {
        let remote = listed(side(Apdm, Apdf, allocation));
        for local in &locals {
            for budget in [1, 2, 3, 5, 100, 1024, 4096, u16::MAX] {
                let plan = TraversalPlan::new(local, &remote, budget)?;
                assert!(pairs(&plan).len() <= usize::from(budget), "{budget}");
                assert!(plan.targets.len() <= MAX_TRAVERSAL_TARGETS);
                assert!(used.starts_with(&seen(&plan)), "{:?}", seen(&plan));
                let distinct: HashSet<&SocketAddr> = plan.targets.iter().collect();
                assert_eq!(distinct.len(), plan.targets.len());
            }
        }
    }

    let random = listed(side(Apdm, Apdf, FullRandom));
    let plan = TraversalPlan::new(&stable, &random, u16::MAX)?;
    assert_eq!(plan.targets.len(), MAX_TRAVERSAL_TARGETS);
    assert_eq!(seen(&plan), used);

    // In step with a NAT that counts, there is no time for a second address.
    let counting = listed(side(Apdm, Apdf, COUNTING));
    let plan = TraversalPlan::new(&counting, &counting, 4096)?;
    assert_eq!(plan.pairing, Pairing::Aligned);
    assert_eq!(seen(&plan), [observed]);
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
