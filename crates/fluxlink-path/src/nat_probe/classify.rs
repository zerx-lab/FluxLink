//! Pure conclusions from collected samples. Insufficient evidence is `Unknown`.

use std::net::SocketAddr;

use fluxlink_proto::nat::{
    FilteringBehavior, FilteringEvidence, FilteringIsolation, FilteringResponse, FilteringTrial,
    MappingBehavior, NatFinding, PortAllocation,
};
use fluxlink_proto::wire::{NatProbeKind, NatProbePacket};

/// Replies that the RV must have sent into silence before that silence counts as filtering.
const MIN_SILENT_SENDS: u8 = 3;
const _: () = assert!(MIN_SILENT_SENDS <= NatProbeKind::MAX_REPORTED_SENDS);
const MIN_ALLOCATIONS: usize = 4;
/// Largest port step that still counts as sequential allocation.
const MAX_STEP: i32 = 16;
/// A step up to this size may be a sequential NAT that also serves other traffic.
const MAX_DRIFT: i32 = 64;
/// Uniformly random ports have a negligible chance of falling into one block this small.
const BLOCK_SPAN: u16 = 2048;
/// Assumed margin around a block that only one sample has shown.
const LONE_MARGIN: u16 = 512;
const WIDE_SPAN: u16 = 16 * 1024;

/// External address of the mapping sample, as one destination saw it.
#[derive(Debug, Clone, Copy)]
pub(super) struct Seen {
    pub(super) destination: SocketAddr,
    pub(super) external: SocketAddr,
}

/// Whether mappings differ along one dimension of the destination.
#[derive(Default)]
struct Axis {
    same: bool,
    differs: bool,
}

impl Axis {
    fn add(&mut self, same: bool) {
        self.same |= same;
        self.differs |= !same;
    }
}

/// Needs one destination that was seen twice: without it, a mapping that changed over time
/// looks like one that depends on the destination.
pub(super) fn mapping(seen: &[Seen]) -> NatFinding<MappingBehavior> {
    let mut repeated = false;
    let (mut port, mut address) = (Axis::default(), Axis::default());
    for (index, a) in seen.iter().enumerate() {
        for b in seen.iter().skip(index.saturating_add(1)) {
            let same = a.external == b.external;
            if a.destination == b.destination {
                if !same {
                    return NatFinding::Conflicting;
                }
                repeated = true;
            } else if a.destination.ip() == b.destination.ip() {
                port.add(same);
            } else {
                address.add(same);
            }
        }
    }
    if !repeated {
        return NatFinding::Unknown;
    }
    match (port, address) {
        (
            Axis {
                same: true,
                differs: true,
            },
            _,
        )
        | (
            _,
            Axis {
                same: true,
                differs: true,
            },
        )
        | (Axis { differs: true, .. }, Axis { same: true, .. }) => NatFinding::Conflicting,
        (Axis { differs: true, .. }, _) => NatFinding::Observed(MappingBehavior::Apdm),
        (_, Axis { same: true, .. }) => NatFinding::Observed(MappingBehavior::Eim),
        (Axis { same: true, .. }, Axis { differs: true, .. }) => {
            NatFinding::Observed(MappingBehavior::Adm)
        }
        // One address cannot tell EIM from ADM, nor two addresses alone ADM from APDM.
        _ => NatFinding::Unknown,
    }
}

/// `samples` holds the local port and the external address of fresh sockets that contacted
/// one destination, in the order of their first packet and all open at the same time.
pub(super) fn allocation(samples: &[(u16, SocketAddr)]) -> NatFinding<PortAllocation> {
    let Some((_, first)) = samples.first() else {
        return NatFinding::Unknown;
    };
    if samples.len() < MIN_ALLOCATIONS {
        return NatFinding::Unknown;
    }
    let preserved = samples
        .iter()
        .filter(|(local, external)| *local == external.port())
        .count();
    if preserved == samples.len() {
        return NatFinding::Observed(PortAllocation::Preserve);
    }
    if preserved > 0 {
        return NatFinding::Conflicting;
    }
    // Ports of different external addresses do not share one sequence.
    if samples.iter().any(|(_, ext)| ext.ip() != first.ip()) {
        return NatFinding::Unknown;
    }
    let step = |a: u16, b: u16| i32::from(b).saturating_sub(i32::from(a));
    let steps = || {
        samples
            .iter()
            .zip(samples.iter().skip(1))
            .map(|((from, a), (to, b))| (step(a.port(), b.port()), step(*from, *to)))
    };
    let small = steps().filter(|(ext, _)| ext.abs() <= MAX_DRIFT).count();
    // Other traffic takes ports in between, so the smallest step is the NAT's own.
    if let Some((stride, _)) = steps().min_by_key(|(ext, _)| ext.abs())
        && steps()
            .all(|(ext, _)| ext.signum() == stride.signum() && (1..=MAX_STEP).contains(&ext.abs()))
    {
        // Local ports with the same steps also fit a NAT that translates by a fixed offset.
        return match i16::try_from(stride) {
            Ok(delta) if steps().any(|(ext, local)| local != ext) => {
                NatFinding::Observed(PortAllocation::Sequential { delta })
            }
            _ => NatFinding::Unknown,
        };
    }
    let ports = || samples.iter().map(|(_, ext)| ext.port());
    let (Some(low), Some(high)) = (ports().min(), ports().max()) else {
        return NatFinding::Unknown;
    };
    let span = high.saturating_sub(low);
    let turns = steps().any(|(ext, _)| ext > 0) && steps().any(|(ext, _)| ext < 0);
    let blocks = blocks(ports().collect());
    let narrow = blocks
        .iter()
        .all(|(low, high, _)| high.saturating_sub(*low) <= BLOCK_SPAN);
    // A sequence that has wrapped around also shows two blocks, but takes mostly small steps.
    let jumps = small.saturating_mul(2) < samples.len();
    let several = blocks.len() == 2 && samples.len() > MIN_ALLOCATIONS && jumps;
    if narrow && turns && (blocks.len() == 1 || several) {
        NatFinding::Observed(PortAllocation::BlockRandom {
            blocks: blocks.into_iter().map(widen).collect(),
        })
    // Ports from two distant blocks can rise by chance, which is not full randomness.
    } else if blocks.len() > 2 && span >= WIDE_SPAN && jumps {
        NatFinding::Observed(PortAllocation::FullRandom)
    } else {
        NatFinding::Unknown
    }
}

/// Lowest and highest port and the number of samples of each group without large gaps.
fn blocks(mut ports: Vec<u16>) -> Vec<(u16, u16, u16)> {
    ports.sort_unstable();
    let mut blocks: Vec<(u16, u16, u16)> = Vec::new();
    for port in ports {
        match blocks.last_mut() {
            Some((_, high, count)) if port.saturating_sub(*high) <= BLOCK_SPAN => {
                *high = port;
                *count = count.saturating_add(1);
            }
            _ => blocks.push((port, port, 1)),
        }
    }
    blocks
}

/// The samples do not reach the ends of their block. The expected rest on either side is the
/// average distance between them.
fn widen((low, high, count): (u16, u16, u16)) -> std::ops::RangeInclusive<u16> {
    let margin = high
        .saturating_sub(low)
        .checked_div(count.saturating_sub(1))
        .unwrap_or(LONE_MARGIN);
    low.saturating_sub(margin).max(1)..=high.saturating_add(margin)
}

/// What the filtering sample received for the requests to one alternate socket.
#[derive(Debug, Default)]
struct Trial {
    /// Expected source. `None` if the RV does not offer this socket.
    source: Option<SocketAddr>,
    replied: bool,
    /// An authentic reply arrived from elsewhere, so silence would prove nothing.
    misplaced: bool,
}

impl Trial {
    fn hear(&mut self, src: SocketAddr) {
        if self.source == Some(src) {
            self.replied = true;
        } else {
            self.misplaced = true;
        }
    }

    fn settled(&self) -> bool {
        self.source.is_none() || self.replied
    }

    /// `seen` proves that the alternate socket itself works: another sample reached it.
    fn conclude(&self, sends: u8, seen: &[Seen], lossless: bool) -> FilteringTrial {
        let works = seen.iter().any(|s| Some(s.destination) == self.source);
        let response = if self.misplaced {
            FilteringResponse::Inconclusive
        } else if self.replied {
            FilteringResponse::AuthenticatedReply
        } else if works && lossless && sends >= MIN_SILENT_SENDS {
            FilteringResponse::ControlledSilence
        } else {
            FilteringResponse::Inconclusive
        };
        FilteringTrial {
            // The sample's socket can send to the primary address only.
            isolation: FilteringIsolation::BaselineOnly,
            response,
        }
    }
}

/// Requests and replies of the isolated filtering sample.
pub(super) struct Trials {
    key: [u8; 32],
    primary: SocketAddr,
    port: Trial,
    ip: Trial,
    asked: Vec<(u64, NatProbeKind)>,
    /// Send counts from the latest report since [`Self::expect_report`].
    report: Option<(u8, u8)>,
    /// Cleared when the local receive queue has dropped a frame.
    pub(super) lossless: bool,
}

impl Trials {
    pub(super) fn new(
        key: [u8; 32],
        primary: SocketAddr,
        port: Option<SocketAddr>,
        ip: Option<SocketAddr>,
    ) -> Self {
        let trial = |source| Trial {
            source,
            ..Trial::default()
        };
        Self {
            key,
            primary,
            port: trial(port),
            ip: trial(ip),
            asked: Vec::new(),
            report: None,
            lossless: true,
        }
    }

    /// The only address that takes requests.
    pub(super) const fn primary(&self) -> SocketAddr {
        self.primary
    }

    /// Whether the RV offers any alternate socket.
    pub(super) const fn possible(&self) -> bool {
        self.port.source.is_some() || self.ip.source.is_some()
    }

    /// Alternate sockets without a usable reply so far.
    pub(super) fn open(&self) -> impl Iterator<Item = NatProbeKind> + use<> {
        let port = (!self.port.settled()).then_some(NatProbeKind::RequestAlternatePort);
        let ip = (!self.ip.settled()).then_some(NatProbeKind::RequestAlternateIp);
        port.into_iter().chain(ip)
    }

    pub(super) fn settled(&self) -> bool {
        self.port.settled() && self.ip.settled()
    }

    pub(super) const fn reported(&self) -> bool {
        self.report.is_some()
    }

    /// Discards earlier reports. The next one also covers all requests made until now.
    pub(super) fn expect_report(&mut self) {
        self.report = None;
        self.asked
            .retain(|(_, kind)| *kind != NatProbeKind::RequestReport);
    }

    /// `challenge` must be freshly random.
    pub(super) fn request(&mut self, kind: NatProbeKind, challenge: u64) -> NatProbePacket {
        self.asked.push((challenge, kind));
        NatProbePacket::new_authenticated(&self.key, kind.flags(), challenge)
    }

    pub(super) fn receive(&mut self, src: SocketAddr, packet: &NatProbePacket) {
        if !packet.verify_auth_tag(&self.key) {
            return;
        }
        let asked = self
            .asked
            .iter()
            .find(|(challenge, _)| *challenge == packet.challenge)
            .map(|(_, kind)| *kind);
        match (asked, NatProbeKind::from_flags(packet.flags)) {
            (
                Some(NatProbeKind::RequestReport),
                Some(NatProbeKind::Report {
                    port_sends,
                    ip_sends,
                }),
            ) if src == self.primary => self.report = Some((port_sends, ip_sends)),
            (Some(NatProbeKind::RequestAlternatePort), Some(NatProbeKind::AlternatePort)) => {
                self.port.hear(src);
            }
            (Some(NatProbeKind::RequestAlternateIp), Some(NatProbeKind::AlternateIp)) => {
                self.ip.hear(src);
            }
            _ => {}
        }
    }

    pub(super) fn finding(&self, seen: &[Seen]) -> NatFinding<FilteringBehavior> {
        let (port_sends, ip_sends) = self.report.unwrap_or_default();
        FilteringEvidence {
            baseline_confirmed: self.report.is_some(),
            alternate_port: self.port.conclude(port_sends, seen, self.lossless),
            alternate_ip: self.ip.conclude(ip_sends, seen, self.lossless),
        }
        .finding()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = Result<(), Box<dyn std::error::Error>>;

    const PRIMARY: &str = "192.0.2.1:443";
    const PORT: &str = "192.0.2.1:3479";
    const IP: &str = "192.0.2.2:443";
    const OTHER: &str = "192.0.2.9:443";

    fn seen(pairs: &[(&str, u16)]) -> Result<Vec<Seen>, std::net::AddrParseError> {
        pairs
            .iter()
            .map(|(destination, port)| {
                Ok(Seen {
                    destination: destination.parse()?,
                    external: SocketAddr::new("203.0.113.5".parse()?, *port),
                })
            })
            .collect()
    }

    #[test]
    fn mapping_needs_both_dimensions_and_a_stable_repeat() -> Test {
        use MappingBehavior::{Adm, Apdm, Eim};
        use NatFinding::{Conflicting, Observed, Unknown};
        for (pairs, expected) in [
            (&[][..], Unknown),
            (
                &[(PRIMARY, 1), (PORT, 1), (IP, 1), (PRIMARY, 1)],
                Observed(Eim),
            ),
            // A second RV supplies the other address just as well.
            (&[(PRIMARY, 1), (OTHER, 1), (PRIMARY, 1)], Observed(Eim)),
            (
                &[(PRIMARY, 1), (PORT, 1), (IP, 2), (PRIMARY, 1)],
                Observed(Adm),
            ),
            (
                &[(PRIMARY, 1), (PORT, 2), (IP, 3), (OTHER, 4), (PRIMARY, 1)],
                Observed(Apdm),
            ),
            (&[(PRIMARY, 1), (PORT, 2), (PRIMARY, 1)], Observed(Apdm)),
            // One address, one port, or no repeat at all.
            (&[(PRIMARY, 1), (PRIMARY, 1)], Unknown),
            (&[(PRIMARY, 1), (PORT, 1), (PRIMARY, 1)], Unknown),
            (&[(PRIMARY, 1), (OTHER, 2), (PRIMARY, 1)], Unknown),
            (&[(PRIMARY, 1), (PORT, 1), (IP, 1)], Unknown),
            // The mapping changed, the axes disagree, or one axis contradicts itself.
            (
                &[(PRIMARY, 1), (PORT, 1), (IP, 1), (PRIMARY, 2)],
                Conflicting,
            ),
            (
                &[(PRIMARY, 1), (PORT, 2), (IP, 1), (PRIMARY, 1)],
                Conflicting,
            ),
            (
                &[(PRIMARY, 1), (IP, 1), (OTHER, 2), (PRIMARY, 1)],
                Conflicting,
            ),
        ] {
            assert_eq!(mapping(&seen(pairs)?), expected, "{pairs:?}");
        }
        // The full address counts, not only its port.
        let mut moved = seen(&[(PRIMARY, 1), (PORT, 1), (PRIMARY, 1)])?;
        if let Some(sample) = moved.get_mut(1) {
            sample.external.set_ip("203.0.113.6".parse()?);
        }
        assert_eq!(mapping(&moved), Observed(Apdm));
        Ok(())
    }

    #[test]
    fn allocation_reports_only_patterns_that_the_samples_support() -> Test {
        use NatFinding::{Conflicting, Observed, Unknown};
        use PortAllocation::{BlockRandom, FullRandom, Preserve, Sequential};
        const LOCAL: [u16; 5] = [50_000, 61_234, 52_111, 49_999, 58_000];
        const MORE: [u16; 3] = [51_515, 60_606, 50_505];
        let classify = |ports: &[u16]| {
            let ip = "203.0.113.5".parse()?;
            let samples = LOCAL
                .iter()
                .chain(&MORE)
                .zip(ports)
                .map(|(local, port)| (*local, SocketAddr::new(ip, *port)))
                .collect::<Vec<_>>();
            Ok::<_, std::net::AddrParseError>(allocation(&samples))
        };
        for (ports, expected) in [
            (LOCAL, Observed(Preserve)),
            (
                [4000, 4002, 4004, 4006, 4008],
                Observed(Sequential { delta: 2 }),
            ),
            (
                [4008, 4007, 4006, 4005, 4004],
                Observed(Sequential { delta: -1 }),
            ),
            (
                [4000, 4016, 4032, 4048, 4064],
                Observed(Sequential { delta: 16 }),
            ),
            ([4000, 4017, 4034, 4051, 4068], Unknown),
            // Other traffic took ports in between.
            (
                [4000, 4001, 4005, 4006, 4009],
                Observed(Sequential { delta: 1 }),
            ),
            (
                [4009, 4006, 4004, 3990, 3988],
                Observed(Sequential { delta: -2 }),
            ),
            ([4000, 4001, 4005, 4005, 4009], Unknown),
            // The sequence wrapped around.
            ([65_534, 65_535, 1024, 1025, 1026], Unknown),
            ([1024, 60_000, 9_000, 33_000, 20_000], Observed(FullRandom)),
            ([9_000, 9_040, 60_000, 33_000, 20_000], Observed(FullRandom)),
            ([20_100, 20_300, 20_900, 40_100, 40_700], Unknown),
            (
                [20_300, 20_340, 40_100, 40_150, 20_900],
                Observed(BlockRandom {
                    blocks: vec![20_000..=21_200, 40_050..=40_200],
                }),
            ),
            (
                [5000, 6100, 5300, 7048, 5900],
                Observed(BlockRandom {
                    blocks: std::iter::once(4488..=7560).collect(),
                }),
            ),
            (
                [40_100, 20_300, 20_900, 40_700, 20_500],
                Observed(BlockRandom {
                    blocks: vec![20_000..=21_200, 39_500..=41_300],
                }),
            ),
            (
                [40_100, 20_300, 40_900, 41_000, 40_000],
                Observed(BlockRandom {
                    blocks: vec![19_788..=20_812, 39_667..=41_333],
                }),
            ),
            ([5000, 6100, 5300, 7049, 5900], Unknown),
            ([50_000, 61_234, 52_111, 49_999, 4000], Conflicting),
            ([4000, 4000, 4000, 4000, 4000], Unknown),
        ] {
            assert_eq!(classify(&ports)?, expected, "{ports:?}");
        }
        // One more sample shows that the ports do not only rise.
        assert_eq!(
            classify(&[20_100, 20_300, 20_900, 40_100, 40_700, 20_500])?,
            Observed(BlockRandom {
                blocks: vec![19_834..=21_166, 39_500..=41_300],
            })
        );
        let wrapped = [65_533, 65_534, 65_535, 1024, 1025, 1026, 1027, 1028];
        assert_eq!(classify(&wrapped)?, Unknown);
        assert_eq!(classify(&[50_000, 61_234, 52_111])?, Unknown);
        assert_eq!(classify(&[])?, Unknown);

        let at =
            |ip: &str, port| Ok::<_, std::net::AddrParseError>(SocketAddr::new(ip.parse()?, port));
        // Local ports with the same stride explain the sequence without the NAT.
        let parallel = (0..5)
            .map(|i| Ok((50_000 + i, at("203.0.113.5", 4000 + i)?)))
            .collect::<Result<Vec<(u16, SocketAddr)>, std::net::AddrParseError>>()?;
        assert_eq!(allocation(&parallel), Unknown);
        let pooled = LOCAL
            .iter()
            .zip(["203.0.113.5", "203.0.113.6"].iter().cycle())
            .zip(4000..)
            .map(|((local, ip), port)| Ok((*local, at(ip, port)?)))
            .collect::<Result<Vec<(u16, SocketAddr)>, std::net::AddrParseError>>()?;
        assert_eq!(allocation(&pooled), Unknown);
        Ok(())
    }

    struct Bench {
        trials: Trials,
        challenge: u64,
    }

    impl Bench {
        fn new() -> Result<Self, std::net::AddrParseError> {
            Ok(Self {
                trials: Trials::new(
                    [7; 32],
                    PRIMARY.parse()?,
                    Some(PORT.parse()?),
                    Some(IP.parse()?),
                ),
                challenge: 0,
            })
        }

        /// Asks, then answers from `src` with `reply`.
        fn round(&mut self, kind: NatProbeKind, reply: NatProbeKind, src: &str) -> Test {
            self.challenge += 1;
            let request = self.trials.request(kind, self.challenge);
            let reply =
                NatProbePacket::new_authenticated(&[7; 32], reply.flags(), request.challenge);
            self.trials.receive(src.parse()?, &reply);
            Ok(())
        }

        fn report(&mut self, port_sends: u8, ip_sends: u8) -> Test {
            let report = NatProbeKind::Report {
                port_sends,
                ip_sends,
            };
            self.round(NatProbeKind::RequestReport, report, PRIMARY)
        }
    }

    const ASK_PORT: NatProbeKind = NatProbeKind::RequestAlternatePort;
    const ASK_IP: NatProbeKind = NatProbeKind::RequestAlternateIp;
    const FROM_PORT: NatProbeKind = NatProbeKind::AlternatePort;
    const FROM_IP: NatProbeKind = NatProbeKind::AlternateIp;

    #[test]
    fn silence_is_filtering_only_with_every_control_in_place() -> Test {
        use FilteringBehavior::{Adf, Apdf, Eif};
        use NatFinding::{Conflicting, Observed, Unknown};
        let working = seen(&[(PRIMARY, 1), (PORT, 1), (IP, 1)])?;

        let mut bench = Bench::new()?;
        bench.report(3, 3)?;
        assert_eq!(bench.trials.finding(&working), Observed(Apdf));
        // The alternate IP was never reached from here, so the RV or the route may be broken.
        let partial = seen(&[(PRIMARY, 1), (PORT, 1)])?;
        assert_eq!(bench.trials.finding(&partial), Unknown);
        bench.trials.lossless = false;
        assert_eq!(bench.trials.finding(&working), Unknown);
        bench.trials.lossless = true;
        // The RV did not send often enough, then stopped answering altogether.
        bench.report(3, 2)?;
        assert_eq!(bench.trials.finding(&working), Unknown);
        bench.trials.expect_report();
        assert_eq!(bench.trials.finding(&working), Unknown);

        bench.report(3, 3)?;
        bench.round(ASK_PORT, FROM_PORT, PORT)?;
        assert_eq!(bench.trials.finding(&working), Observed(Adf));
        bench.round(ASK_IP, FROM_IP, IP)?;
        assert_eq!(bench.trials.finding(&working), Observed(Eif));

        let mut reversed = Bench::new()?;
        reversed.round(ASK_IP, FROM_IP, IP)?;
        reversed.report(3, 3)?;
        assert_eq!(reversed.trials.finding(&working), Conflicting);
        Ok(())
    }

    #[test]
    fn forged_uncorrelated_and_misplaced_replies_prove_nothing() -> Test {
        let working = seen(&[(PRIMARY, 1), (PORT, 1), (IP, 1)])?;
        let mut bench = Bench::new()?;
        // A wrong key, an unknown challenge, and a reply that answers another question.
        let request = bench.trials.request(ASK_PORT, 99);
        let source = PORT.parse()?;
        for (key, challenge, kind) in [
            ([8; 32], request.challenge, FROM_PORT),
            ([7; 32], 98, FROM_PORT),
            ([7; 32], request.challenge, FROM_IP),
            ([7; 32], request.challenge, ASK_PORT),
        ] {
            let forged = NatProbePacket::new_authenticated(&key, kind.flags(), challenge);
            bench.trials.receive(source, &forged);
        }
        assert_eq!(bench.trials.open().collect::<Vec<_>>(), [ASK_PORT, ASK_IP]);
        // A report counts only from the primary address.
        let report = NatProbeKind::Report {
            port_sends: 3,
            ip_sends: 3,
        };
        bench.round(NatProbeKind::RequestReport, report, PORT)?;
        assert!(!bench.trials.reported());

        // An authentic reply from an unexpected source voids both silence and success.
        bench.report(3, 3)?;
        bench.round(ASK_PORT, FROM_PORT, OTHER)?;
        assert_eq!(bench.trials.finding(&working), NatFinding::Unknown);
        Ok(())
    }

    #[test]
    fn a_missing_alternate_socket_leaves_filtering_unknown() -> Test {
        let working = seen(&[(PRIMARY, 1), (PORT, 1)])?;
        let primary = PRIMARY.parse()?;
        assert!(!Trials::new([7; 32], primary, None, None).possible());
        let mut bench = Bench {
            trials: Trials::new([7; 32], primary, Some(PORT.parse()?), None),
            challenge: 0,
        };
        assert!(bench.trials.possible());
        bench.round(ASK_PORT, FROM_PORT, PORT)?;
        bench.report(3, 3)?;
        assert!(bench.trials.settled());
        assert_eq!(bench.trials.finding(&working), NatFinding::Unknown);
        Ok(())
    }
}
