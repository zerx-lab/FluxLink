//! A download in simulated time: one downlink, one origin connection per lane, and helpers with
//! their own uplink and origin. Everything is an integer, so a seed always gives the same run.

use std::collections::BTreeMap;
use std::ops::RangeInclusive;
use std::time::{Duration, Instant};

use fluxlink_proto::blocks::BlockLayout;

use crate::lanes::LaneControl;
use crate::planner::{
    Command, Failure, FlightId, Outcome, Planner, SourceId, SourceKind, SourceReport, SourceState,
};

pub(super) type Error = Box<dyn std::error::Error>;
/// Bytes per second at a time in milliseconds.
pub(super) type Curve = Box<dyn Fn(u64) -> u64>;

/// The rates of the design are in decimal megabytes.
pub(super) const MB: u64 = 1_000_000;
pub(super) const MIB: u64 = 1 << 20;
const NO_LIMIT: u64 = u64::MAX;
/// First window of a connection, which doubles every round trip.
const FIRST_WINDOW: u64 = 14_600;
const PACKET: u64 = 1460;
/// Weight of a local lane when the downlink is shared.
const LOCAL_WEIGHT: u64 = 1000;

pub(super) fn flat(rate: u64) -> Curve {
    Box::new(move |_| rate)
}

/// The splitmix64 generator.
#[derive(Debug)]
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn below(&mut self, limit: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        (value ^ (value >> 31)) % limit.max(1)
    }
}

/// This device, or a helper.
pub(super) struct Device {
    /// The origin's limit for this device, or the uplink of the helper.
    pub(super) limit: Curve,
    /// The origin's limit for each connection.
    per_lane: u64,
    /// From a request to its first byte, in milliseconds.
    pub(super) delay: u64,
    /// Round trip in milliseconds, for slow start.
    trip: u64,
    /// The most one connection carries because of packet loss.
    path: u64,
    /// How much a connection speeds up per second after a full link slowed it down.
    climb: u64,
    /// It loses its connection once in this many milliseconds.
    pub(super) breaks: Option<u64>,
    /// When it becomes available.
    pub(super) joins: u64,
    /// While it lasts, requests end with this failure. A stall only stops the data.
    pub(super) outage: Option<(std::ops::Range<u64>, Failure)>,
    lanes: LaneControl,
    sources: Vec<SourceId>,
}

impl Device {
    pub(super) fn new(limit: Curve, delay: u64) -> Self {
        Self {
            limit,
            per_lane: NO_LIMIT,
            delay,
            trip: delay.clamp(1, 100),
            path: NO_LIMIT,
            climb: NO_LIMIT,
            breaks: None,
            joins: 0,
            outage: None,
            lanes: LaneControl::new(Instant::now()),
            sources: Vec::new(),
        }
    }

    pub(super) fn per_lane(mut self, rate: u64) -> Self {
        self.per_lane = rate;
        self
    }

    pub(super) fn trip(mut self, trip: u64) -> Self {
        self.trip = trip;
        self
    }

    /// Loses this many packets in a million, with a congestion control that takes loss for a full
    /// link: 1.22 packets per round trip, divided by the square root of the loss.
    pub(super) fn lossy(mut self, loss: u64) -> Self {
        self.path = PACKET * 1_220_000 / (self.trip * loss.isqrt()).max(1);
        self
    }

    pub(super) fn climb(mut self, rate: u64) -> Self {
        self.climb = rate;
        self
    }
}

struct Flow {
    /// `None` when only data that was under way too late still arrives.
    flight: Option<FlightId>,
    source: SourceId,
    device: usize,
    pos: u32,
    end: u32,
    /// Bytes received of the block at `pos`, or that still arrive in vain.
    offset: u64,
    /// When the first byte arrives.
    starts: u64,
    fails: Option<(u64, Failure)>,
    frozen: u64,
    cut: bool,
    rate: u64,
    /// Received, but not reported yet, see [`Sim::whole_blocks`].
    held: u64,
}

/// One connection, which carries the flows of a source one after another.
#[derive(Default)]
struct Link {
    /// Start of its slow start, and when it last carried data.
    since: u64,
    used: u64,
    /// The most it carries at present, once a full link has ended its slow start.
    cap: Option<u64>,
}

pub(super) struct Sim {
    pub(super) planner: Planner,
    pub(super) devices: Vec<Device>,
    pub(super) downlink: Curve,
    /// Links that several devices share before the downlink.
    pub(super) shared: Vec<(RangeInclusive<usize>, u64)>,
    /// Delay of the queue at the downlink while that is full, in milliseconds.
    pub(super) queue: u64,
    crowded: bool,
    /// How long helpers were stopped or just back for a comparison, in milliseconds.
    pub(super) compared: u64,
    /// What a helper gets of a full downlink, compared with 1000 for a local lane.
    pub(super) helper_weight: u64,
    /// Change of all limits by chance every second, in percent.
    pub(super) noise: u64,
    /// Chance of a fault in every step, in 1/1000.
    pub(super) faults: u64,
    /// Whether connections speed up only step by step.
    pub(super) slow_start: bool,
    /// Whether helpers pass on a block only when they have all of it.
    pub(super) whole_blocks: bool,
    /// Lanes of this device, if not found out by measurement.
    pub(super) fixed_lanes: Option<usize>,
    pub(super) step: u64,
    pub(super) time: u64,
    /// Bytes sent in vain by helpers and by the origin of this device.
    pub(super) wasted: [u64; 2],
    /// Bytes from helpers that were taken.
    pub(super) helped: u64,
    layout: BlockLayout,
    start: Instant,
    rng: Rng,
    /// Chooses the noise, whatever other random events happen.
    noise_seed: u64,
    flows: Vec<Flow>,
    owners: BTreeMap<SourceId, usize>,
    links: BTreeMap<SourceId, Link>,
    taken: Vec<i32>,
}

impl Sim {
    /// The first device is the one that downloads.
    pub(super) fn new(size: u64, devices: Vec<Device>, downlink: Curve) -> Result<Self, Error> {
        let start = Instant::now();
        let layout = BlockLayout::new(size)?;
        Ok(Self {
            planner: Planner::new(layout, [], start),
            devices: devices
                .into_iter()
                .map(|device| Device {
                    lanes: LaneControl::new(start),
                    ..device
                })
                .collect(),
            downlink,
            shared: Vec::new(),
            queue: 0,
            crowded: false,
            compared: 0,
            helper_weight: LOCAL_WEIGHT,
            noise: 0,
            faults: 0,
            slow_start: true,
            whole_blocks: false,
            fixed_lanes: None,
            step: 50,
            time: 0,
            wasted: [0; 2],
            helped: 0,
            layout,
            start,
            rng: Rng(1),
            noise_seed: 1,
            flows: Vec::new(),
            owners: BTreeMap::new(),
            links: BTreeMap::new(),
            taken: vec![0; usize::try_from(layout.count())?],
        })
    }

    pub(super) fn seed(&mut self, seed: u64) {
        self.rng = Rng(seed);
        self.noise_seed = seed;
    }

    pub(super) fn now(&self) -> Instant {
        self.start + Duration::from_millis(self.time)
    }

    fn report(&self, device: usize) -> Option<SourceReport> {
        let id = self.devices.get(device)?.sources.first()?;
        self.planner.sources().find(|report| report.id == *id)
    }

    /// Whether the helper may work, now or as soon as there is something for it to do.
    pub(super) fn in_use(&self, device: usize) -> bool {
        self.report(device)
            .is_some_and(|report| matches!(report.state, SourceState::Active | SourceState::Idle))
    }

    /// Whether the helper sends nothing because it would not help.
    pub(super) fn rests(&self, device: usize) -> bool {
        self.report(device)
            .is_some_and(|report| matches!(report.state, SourceState::Paused | SourceState::Spare))
    }

    pub(super) fn is_paused(&self, device: usize) -> bool {
        self.report(device)
            .is_some_and(|report| report.state == SourceState::Paused)
    }

    /// Runs until `time`, or until the download is complete.
    pub(super) fn run_to(&mut self, time: u64) -> Result<(), Error> {
        while self.time < time && !self.planner.finished() {
            self.advance()?;
        }
        Ok(())
    }

    /// Runs to the end and returns how long it took, in milliseconds.
    pub(super) fn finish(&mut self) -> Result<u64, Error> {
        self.run_to(20_000_000)?;
        self.command()?;
        if !self.planner.finished() {
            return Err("the download never ends".into());
        }
        if self.taken.iter().any(|&count| count != 1) {
            return Err("a block was not counted exactly once".into());
        }
        if self.flows.iter().any(|flow| flow.flight.is_some()) {
            return Err("a flight outlives the download".into());
        }
        Ok(self.time)
    }

    fn advance(&mut self) -> Result<(), Error> {
        self.connect();
        if self.faults > 0 && self.rng.below(1000) < self.faults {
            self.disturb()?;
        }
        if self
            .planner
            .next_deadline()
            .is_some_and(|due| due <= self.now())
        {
            self.command()?;
        }
        let waiting = self.devices.iter().any(|device| device.joins > self.time);
        if !waiting && self.flows.is_empty() && self.planner.next_deadline().is_none() {
            return Err(format!("nothing ever happens again after {} ms", self.time).into());
        }
        self.time += self.step;
        if self.planner.is_comparing() {
            self.compared += self.step;
        }
        self.share_links();
        self.deliver()
    }

    /// Adds devices that become available, and keeps the wanted number of local lanes.
    fn connect(&mut self) {
        let now = self.now();
        for (index, device) in self.devices.iter_mut().enumerate() {
            if device.joins > self.time {
                continue;
            }
            let comparing = self.planner.is_comparing();
            if index == 0 && comparing {
                device.lanes.restart(now);
                continue;
            }
            let (kind, wanted) = if index == 0 {
                let wanted = self.fixed_lanes.unwrap_or_else(|| device.lanes.poll(now));
                let climbs = self.fixed_lanes.is_none() && device.lanes.is_climbing();
                self.planner.set_climbing(climbs);
                (SourceKind::Local, wanted)
            } else {
                (SourceKind::Helper, 1)
            };
            while device.sources.len() < wanted {
                let id = self.planner.add(kind, now);
                self.owners.insert(id, index);
                device.sources.push(id);
            }
            while device.sources.len() > wanted {
                if let Some(id) = device.sources.pop() {
                    self.planner.retire(id, now);
                }
            }
        }
    }

    fn command(&mut self) -> Result<(), Error> {
        for command in self.planner.poll(self.now()) {
            match command {
                Command::Start {
                    flight,
                    source,
                    blocks,
                } => {
                    let index = *self.owners.get(&source).ok_or("unknown source")?;
                    let device = self.devices.get(index).ok_or("unknown device")?;
                    if blocks.is_empty() || blocks.end > self.layout.count() {
                        return Err(format!("bad blocks {blocks:?}").into());
                    }
                    let copies = self.flows.iter().filter(|flow| {
                        flow.flight.is_some() && flow.pos < blocks.end && blocks.start < flow.end
                    });
                    if copies.count() > 1 {
                        return Err("more than two sources for one block".into());
                    }
                    let queue = if self.crowded { self.queue } else { 0 };
                    let starts = self.time + device.delay + queue;
                    let outage = device.outage.as_ref();
                    let outage = outage.filter(|(time, _)| time.contains(&self.time));
                    self.flows.push(Flow {
                        flight: Some(flight),
                        source,
                        device: index,
                        pos: blocks.start,
                        end: blocks.end,
                        offset: 0,
                        starts,
                        fails: outage.map(|&(_, failure)| (starts, failure)),
                        frozen: 0,
                        cut: false,
                        rate: 0,
                        held: 0,
                    });
                }
                Command::Truncate { flight, end } => {
                    let flow = self.flow(flight).ok_or("cut of an unknown flight")?;
                    if end <= flow.pos || end >= flow.end {
                        return Err(format!("cut {}..{} at {end}", flow.pos, flow.end).into());
                    }
                    flow.end = end;
                    flow.cut = true;
                }
                Command::Cancel { flight } => {
                    let flow = self.flow(flight).ok_or("cancel of an unknown flight")?;
                    let partial = flow.offset;
                    let helper = usize::from(flow.device != 0);
                    self.leave(flight);
                    if let Some(wasted) = self.wasted.get_mut(helper) {
                        *wasted += partial;
                    }
                }
            }
        }
        Ok(())
    }

    fn flow(&mut self, flight: FlightId) -> Option<&mut Flow> {
        let mut flows = self.flows.iter_mut();
        flows.find(|flow| flow.flight == Some(flight))
    }

    /// The sender learns only half a round trip later that nobody wants its data, and what it
    /// sent until then takes another half to arrive, and waits in the queue.
    fn lag(&self, device: usize) -> u64 {
        let queue = if self.crowded { self.queue } else { 0 };
        queue + self.devices.get(device).map_or(0, |device| device.delay)
    }

    fn leave(&mut self, flight: FlightId) {
        let Some(device) = self.flow(flight).map(|flow| flow.device) else {
            return;
        };
        let lag = self.lag(device);
        if let Some(flow) = self.flow(flight) {
            flow.flight = None;
            flow.offset = flow.rate * lag / 1000;
        }
    }

    /// Sets the rate of every flow for the next step.
    fn share_links(&mut self) {
        let (time, slow_start) = (self.time, self.slow_start);
        let mut wanted = vec![0; self.flows.len()];
        for (index, device) in self.devices.iter_mut().enumerate() {
            let mut limit = (device.limit)(time);
            if self.noise > 0 {
                let seed = (time / 1000) * 1000 + u64::try_from(index).unwrap_or(0);
                let swing = Rng(seed ^ (self.noise_seed << 32)).below(2 * self.noise + 1);
                limit = limit / 100 * (100 - self.noise + swing);
            }
            if index != 0 && device.per_lane != NO_LIMIT {
                let lanes = device.lanes.poll(self.start + Duration::from_millis(time));
                limit = limit.min(device.per_lane * u64::try_from(lanes).unwrap_or(1));
            }
            let stalled = device.outage.as_ref().is_some_and(|(span, failure)| {
                *failure == Failure::Stalled && span.contains(&time)
            });
            let mut members = Vec::new();
            for (slot, flow) in self.flows.iter().enumerate() {
                if flow.device != index || flow.starts > time || flow.frozen > time || stalled {
                    continue;
                }
                let mut cap = device.path;
                if index == 0 {
                    cap = cap.min(device.per_lane);
                }
                if slow_start {
                    let trip = device.trip;
                    let link = self.links.entry(flow.source).or_default();
                    if link.used + device.delay + 1000 < time {
                        link.since = time;
                        link.cap = None;
                    }
                    link.used = time;
                    let window = FIRST_WINDOW << ((time - link.since) / trip).min(32);
                    cap = cap.min(link.cap.unwrap_or(window * 1000 / trip));
                }
                if index != 0 {
                    // All flights of a helper share its connection.
                    limit = limit.min(cap);
                }
                members.push((slot, cap, 1));
            }
            for (slot, rate) in fill(limit, members) {
                if let Some(wanted) = wanted.get_mut(slot) {
                    *wanted = rate;
                }
            }
        }
        let offered = wanted.clone();
        for (devices, limit) in &self.shared {
            for (slot, rate) in fill(*limit, self.members(&wanted, devices)) {
                if let Some(wanted) = wanted.get_mut(slot) {
                    *wanted = rate;
                }
            }
        }
        let downlink = (self.downlink)(time);
        let all = 0..=self.devices.len();
        self.crowded = wanted.iter().sum::<u64>() >= downlink;
        let shares = fill(downlink, self.members(&wanted, &all));
        for (slot, rate) in shares {
            let Some(flow) = self.flows.get_mut(slot) else {
                continue;
            };
            flow.rate = rate;
            let climb = self.devices.get(flow.device).map_or(NO_LIMIT, |d| d.climb);
            if climb != NO_LIMIT
                && let Some(link) = self.links.get_mut(&flow.source)
            {
                if offered.get(slot).is_some_and(|&offered| rate < offered) {
                    link.cap = Some(rate);
                }
                link.cap = link.cap.map(|cap| cap + climb * self.step / 1000);
            }
        }
    }

    /// The flows of some devices with their wanted rates and weights.
    fn members(&self, wanted: &[u64], devices: &RangeInclusive<usize>) -> Vec<(usize, u64, u64)> {
        let flows = self.flows.iter().zip(wanted).enumerate();
        let flows = flows.filter(|(_, (flow, _))| devices.contains(&flow.device));
        let weigh = |(slot, (flow, &rate)): (usize, (&Flow, &u64))| {
            let weight = if flow.device == 0 {
                LOCAL_WEIGHT
            } else {
                self.helper_weight
            };
            (slot, rate, weight)
        };
        flows.map(weigh).collect()
    }

    fn deliver(&mut self) -> Result<(), Error> {
        let now = self.now();
        let mut flows = std::mem::take(&mut self.flows);
        let mut kept = Vec::with_capacity(flows.len());
        for mut flow in flows.drain(..) {
            let bytes = flow.rate * self.step / 1000;
            let helper = usize::from(flow.device != 0);
            let Some(flight) = flow.flight else {
                let bytes = bytes.min(flow.offset);
                flow.offset -= bytes;
                if let Some(wasted) = self.wasted.get_mut(helper) {
                    *wasted += bytes;
                }
                if flow.offset > 0 && flow.rate > 0 {
                    kept.push(flow);
                }
                continue;
            };
            let outage = self
                .devices
                .get(flow.device)
                .and_then(|d| d.outage.as_ref());
            if let Some((span, failure)) = outage
                && span.contains(&self.time)
                && flow.fails.is_none()
            {
                flow.fails = Some((self.time, *failure));
            }
            let breaks = self.devices.get(flow.device).and_then(|d| d.breaks);
            if let Some(period) = breaks {
                // Not all of them at the same time.
                let shift = u64::try_from(flow.device)? * 7919;
                if (self.time + shift) % period < self.step {
                    flow.fails = Some((self.time, Failure::Lost));
                }
            }
            if let Some((time, failure)) = flow.fails
                && failure != Failure::Stalled
                && time <= self.time
            {
                self.planner.ended(flight, Err(failure), now);
                if let (0, Failure::OriginBusy { retry_after }) = (flow.device, failure)
                    && let Some(device) = self.devices.first_mut()
                {
                    device.lanes.throttled(retry_after, 0, now);
                }
                continue;
            }
            self.receive(&mut flow, flight, bytes, now)?;
            if flow.pos >= flow.end {
                self.planner.ended(flight, Ok(()), now);
                if !flow.cut {
                    continue;
                }
                if flow.device == 0 {
                    // An origin connection cannot be used again after half a response.
                    self.links.remove(&flow.source);
                }
                flow.flight = None;
                flow.offset = flow.rate * self.lag(flow.device) / 1000;
            }
            kept.push(flow);
        }
        self.flows = kept;
        Ok(())
    }

    fn receive(
        &mut self,
        flow: &mut Flow,
        flight: FlightId,
        mut bytes: u64,
        now: Instant,
    ) -> Result<(), Error> {
        if self.whole_blocks && flow.device != 0 {
            let span = self.layout.span(flow.pos).ok_or("block outside the file")?;
            flow.held += bytes;
            if flow.held < span.end - span.start {
                return Ok(());
            }
            bytes = std::mem::take(&mut flow.held);
        }
        if let Some(device) = self.devices.get_mut(flow.device) {
            device.lanes.received(bytes, now);
        }
        if flow.device != 0
            && let Some(first) = self.devices.first_mut()
        {
            first.lanes.received_elsewhere(bytes, now);
        }
        while bytes > 0 && flow.pos < flow.end {
            let span = self.layout.span(flow.pos).ok_or("block outside the file")?;
            let length = span.end - span.start;
            let part = bytes.min(length - flow.offset);
            self.planner.received(flight, flow.pos, part, now);
            flow.offset += part;
            bytes -= part;
            if flow.offset < length {
                break;
            }
            let first = self.planner.completed(flight, flow.pos, now) == Outcome::First;
            let taken = self.taken.get_mut(usize::try_from(flow.pos)?);
            let taken = taken.ok_or("block outside the file")?;
            let helper = usize::from(flow.device != 0);
            if first {
                *taken += 1;
                self.helped += length * u64::try_from(helper)?;
            } else if let Some(wasted) = self.wasted.get_mut(helper) {
                *wasted += length;
            }
            flow.offset = 0;
            flow.pos += 1;
        }
        Ok(())
    }

    /// One random fault.
    fn disturb(&mut self) -> Result<(), Error> {
        let now = self.now();
        let count = u64::try_from(self.flows.len())?;
        let pick = usize::try_from(self.rng.below(count))?;
        let kind = self.rng.below(12);
        let wait = Duration::from_millis(self.rng.below(20_000));
        let retry_after = Some(wait).filter(|wait| wait.as_millis().is_multiple_of(2));
        if kind == 0 {
            // The host reads the file again and finds a bad block.
            let block = self.rng.below(u64::from(self.layout.count()));
            if let Some(taken) = self.taken.get_mut(usize::try_from(block)?)
                && *taken == 1
            {
                *taken = 0;
                self.planner.missing(u32::try_from(block)?);
            }
            return Ok(());
        }
        let Some(flow) = self.flows.get_mut(pick) else {
            return Ok(());
        };
        let Some(flight) = flow.flight else {
            return Ok(());
        };
        let (source, index) = (flow.source, flow.device);
        let result = match kind {
            1..=3 => {
                flow.frozen = self.time + self.rng.below(25_000);
                return Ok(());
            }
            4 => {
                // Served in part.
                if flow.offset > 0 {
                    return Ok(());
                }
                Ok(())
            }
            5 | 6 => Err(Failure::Lost),
            7 => Err(Failure::Refused { retry_after }),
            8 => Err(Failure::OriginBusy { retry_after }),
            9 => Err(Failure::OriginDenied),
            10 => Err(Failure::BadData),
            _ => {
                // The device leaves with all it was sending, and another one takes its place.
                self.planner.remove(source, now);
                self.replace(index, source);
                return Ok(());
            }
        };
        self.flows.remove(pick);
        self.planner.ended(flight, result, now);
        if matches!(result, Err(Failure::OriginDenied | Failure::BadData)) {
            // The host finds another link or helper.
            self.planner.remove(source, now);
            self.replace(index, source);
        }
        Ok(())
    }

    /// A device goes for good, with all it was sending.
    pub(super) fn leave_for_good(&mut self, index: usize) {
        let now = self.now();
        if let Some(device) = self.devices.get_mut(index) {
            device.joins = u64::MAX;
            for source in device.sources.drain(..) {
                self.planner.remove(source, now);
            }
        }
    }

    /// What a device is sending ends with a failure. Returns whether there was anything.
    pub(super) fn fail(&mut self, index: usize, failure: Failure) -> bool {
        let now = self.now();
        let found = self
            .flows
            .iter()
            .position(|flow| flow.device == index && flow.flight.is_some());
        let flight = found.and_then(|at| self.flows.remove(at).flight);
        if let Some(flight) = flight {
            self.planner.ended(flight, Err(failure), now);
        }
        flight.is_some()
    }

    fn replace(&mut self, index: usize, source: SourceId) {
        if let Some(device) = self.devices.get_mut(index) {
            device.sources.retain(|&id| id != source);
            device.joins = self.time + self.rng.below(30_000);
        }
    }
}

/// Shares `limit` by weight among members of a slot, a wanted rate and a weight. Nobody gets more
/// than it wants, and what it leaves goes to the others.
fn fill(limit: u64, mut members: Vec<(usize, u64, u64)>) -> Vec<(usize, u64)> {
    members.sort_unstable_by_key(|&(slot, wanted, weight)| (wanted / weight.max(1), slot));
    let mut weights: u64 = members.iter().map(|member| member.2).sum();
    let mut left = limit;
    let mut shares = Vec::with_capacity(members.len());
    for (slot, wanted, weight) in members {
        let part = u128::from(left) * u128::from(weight) / u128::from(weights.max(1));
        let rate = wanted.min(u64::try_from(part).unwrap_or(u64::MAX));
        left -= rate;
        weights -= weight;
        shares.push((slot, rate));
    }
    shares
}
