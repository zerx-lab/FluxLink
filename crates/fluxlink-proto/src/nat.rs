use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::time::Duration;

use crate::ProtoError;

/// RFC 4787 NAT address/port mapping axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingBehavior {
    /// Endpoint-Independent Mapping (stable external address and port across destinations).
    Eim,
    /// Address-Dependent Mapping.
    Adm,
    /// Address and Port-Dependent Mapping.
    Apdm,
}

/// RFC 4787 NAT inbound filtering axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FilteringBehavior {
    /// Endpoint-Independent Filtering.
    Eif,
    /// Address-Dependent Filtering.
    Adf,
    /// Address and Port-Dependent Filtering.
    Apdf,
}

/// External port allocation pattern observed during active NAT profiling.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PortAllocation {
    /// Preserves the local UDP source port when uncontested (`PreserveSym`).
    Preserve,
    /// Sequential allocation with signed port stride (e.g. `+1`, `+2`, `-1`).
    Sequential {
        /// Observed port increment per new mapping.
        delta: i16,
    },
    /// Random allocation constrained within one or more discrete CGNAT port blocks.
    BlockRandom {
        /// Clustered inclusive port ranges (supports multi-block carrier NATs).
        blocks: Vec<RangeInclusive<u16>>,
    },
    /// Unconstrained random allocation across the ephemeral port space.
    FullRandom,
}

/// Local IPv6 reachability and firewall posture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Ipv6State {
    /// No global IPv6 connectivity.
    None,
    /// Global IPv6 with inbound UDP allowed.
    InboundOpen,
    /// Global IPv6 behind a stateful firewall.
    StatefulFirewall,
    /// IPv6 behind NAT66.
    Nat66,
}

/// Result of the 128-bit nonce Hairpin loopback self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum HairpinState {
    /// NAT loopback verified with a matching 128-bit self-test nonce.
    Supported,
    /// NAT loopback failure supported by controlled evidence.
    Unsupported,
}

/// Host-local scope of an observation, with generations invalidated by topology or socket changes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatObservationScope {
    /// Generation of the selected interface, source address and network path.
    pub network_generation: u64,
    /// Generation of the socket used to collect the evidence.
    pub socket_generation: u64,
}

/// What the available evidence says about one NAT characteristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NatFinding<T> {
    /// Absent, inconclusive, contaminated, expired or otherwise out-of-scope evidence.
    #[default]
    Unknown,
    /// One conclusion supported by the usable evidence for this scope and time.
    Observed(T),
    /// Usable evidence supports incompatible conclusions.
    Conflicting,
}

/// One host-local observation. Timestamps use the same caller-supplied monotonic time origin.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum NatObservation<T> {
    /// No observation is available.
    #[default]
    Unobserved,
    /// Evidence about a specific network path and socket.
    Recorded {
        /// Scope in which the evidence was collected.
        scope: NatObservationScope,
        /// Time at which the evidence was collected.
        observed_at: Duration,
        /// Exclusive validity deadline. Choose it independently of the estimated NAT mapping TTL.
        expires_at: Duration,
        /// Conclusion within this record's scope and time window.
        finding: NatFinding<T>,
    },
}

impl<T> NatObservation<T> {
    /// Evaluates evidence within its original scope and `[observed_at, expires_at)` window.
    pub fn finding_at(&self, scope: NatObservationScope, now: Duration) -> NatFinding<&T> {
        match self {
            Self::Recorded {
                scope: recorded_scope,
                observed_at,
                expires_at,
                finding,
            } if *recorded_scope == scope && *observed_at <= now && now < *expires_at => {
                match finding {
                    NatFinding::Unknown => NatFinding::Unknown,
                    NatFinding::Observed(value) => NatFinding::Observed(value),
                    NatFinding::Conflicting => NatFinding::Conflicting,
                }
            }
            Self::Unobserved | Self::Recorded { .. } => NatFinding::Unknown,
        }
    }
}

impl<T: Eq> NatObservation<T> {
    /// Reconciles repeated observations without letting newer or more numerous records hide a conflict.
    pub fn resolve_at(
        records: &[Self],
        scope: NatObservationScope,
        now: Duration,
    ) -> NatFinding<&T> {
        let mut observed = None;
        for record in records {
            match record.finding_at(scope, now) {
                NatFinding::Unknown => {}
                NatFinding::Observed(value) => {
                    if observed.is_some_and(|previous| previous != value) {
                        return NatFinding::Conflicting;
                    }
                    observed = Some(value);
                }
                NatFinding::Conflicting => return NatFinding::Conflicting,
            }
        }
        match observed {
            Some(value) => NatFinding::Observed(value),
            None => NatFinding::Unknown,
        }
    }
}

/// Known outbound history of the local socket before the alternate-endpoint reply window ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteringIsolation {
    /// Complete history confirms that only the baseline endpoint was contacted.
    BaselineOnly,
    /// Another endpoint was contacted, possibly changing the NAT filtering state.
    Contaminated,
    /// Complete outbound history is unavailable.
    Unknown,
}

/// Result of checking for a reply from the expected alternate endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FilteringResponse {
    /// Authenticated, correlated reply from the expected source.
    AuthenticatedReply,
    /// Repeated silence with the baseline control succeeding and the alternate sends confirmed.
    ControlledSilence,
    /// A timeout alone, failed control, or any other insufficient evidence.
    Inconclusive,
}

/// Evidence for one alternate-source filtering check against a live baseline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilteringTrial {
    /// Outbound isolation from socket creation through the check.
    pub isolation: FilteringIsolation,
    /// Reply outcome established by the observer.
    pub response: FilteringResponse,
}

/// Contemporaneous alternate-source checks against the same baseline endpoint.
///
/// The observer supplies authenticated, source-checked outcomes from one scope and observation
/// window. The alternate port uses the baseline IP. The alternate IP differs from the baseline IP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FilteringEvidence {
    /// Whether an authenticated baseline response established a working outbound mapping.
    pub baseline_confirmed: bool,
    /// Check from a different source port on the baseline IP.
    pub alternate_port: FilteringTrial,
    /// Check from a different source IP.
    pub alternate_ip: FilteringTrial,
}

impl FilteringEvidence {
    /// Classifies only isolated, controlled checks. A raw timeout cannot support ADF or APDF.
    pub const fn finding(self) -> NatFinding<FilteringBehavior> {
        use FilteringBehavior::{Adf, Apdf, Eif};
        use FilteringResponse::{AuthenticatedReply, ControlledSilence, Inconclusive};

        if !self.baseline_confirmed
            || !matches!(
                self.alternate_port.isolation,
                FilteringIsolation::BaselineOnly
            )
            || !matches!(
                self.alternate_ip.isolation,
                FilteringIsolation::BaselineOnly
            )
        {
            return NatFinding::Unknown;
        }

        match (self.alternate_port.response, self.alternate_ip.response) {
            (AuthenticatedReply, AuthenticatedReply) => NatFinding::Observed(Eif),
            (AuthenticatedReply, ControlledSilence) => NatFinding::Observed(Adf),
            (ControlledSilence, ControlledSilence) => NatFinding::Observed(Apdf),
            (ControlledSilence, AuthenticatedReply) => NatFinding::Conflicting,
            (Inconclusive, _) | (_, Inconclusive) => NatFinding::Unknown,
        }
    }
}

/// Host-local NAT and network hints. Each characteristic retains its own evidence scope and expiry.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NatProfile {
    /// Observed mapping behavior (`EIM` / `ADM` / `APDM`).
    pub mapping: NatObservation<MappingBehavior>,
    /// Observed filtering behavior (`EIF` / `ADF` / `APDF`).
    pub filtering: NatObservation<FilteringBehavior>,
    /// External port allocation strategy.
    pub port_alloc: NatObservation<PortAllocation>,
    /// Estimated magnitude of concurrent external port drift in ports per second (`ΔP / Δt`).
    pub port_drift_per_sec: NatObservation<u32>,
    /// Result of the 128-bit nonce Hairpin loopback self-test.
    pub hairpin: NatObservation<HairpinState>,
    /// Estimated UDP NAT mapping lifetime in seconds.
    pub mapping_ttl_secs: NatObservation<u16>,
    /// IPv6 reachability posture.
    pub ipv6_state: NatObservation<Ipv6State>,
    /// NAT64 prefixes of the access network in the order RFC 7050 discovery returned them.
    /// Local synthesis has to use all of them.
    pub nat64_prefixes: NatObservation<Vec<Nat64Prefix>>,
    /// Outbound UDP reachability to the observed rendezvous deployment.
    pub udp_ok: NatObservation<bool>,
    /// Whether CGNAT (`100.64.0.0/10`) or double NAT was detected.
    pub cgnat_or_double_nat: NatObservation<bool>,
    /// Whether an enterprise proxy environment was indicated by the host.
    pub proxy_env: NatObservation<bool>,
    /// Observed local gateway RTT in milliseconds.
    pub gateway_rtt_ms: NatObservation<u32>,
}

/// RFC 6052 section 2.2 prefix lengths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
enum Nat64Length {
    L32 = 32,
    L40 = 40,
    L48 = 48,
    L56 = 56,
    L64 = 64,
    L96 = 96,
}

impl Nat64Length {
    const fn from_bits(bits: u8) -> Option<Self> {
        Some(match bits {
            32 => Self::L32,
            40 => Self::L40,
            48 => Self::L48,
            56 => Self::L56,
            64 => Self::L64,
            96 => Self::L96,
            _ => return None,
        })
    }

    /// The four octets that carry the IPv4 address. They step over octet 8 (bits 64 to 71).
    fn embedded<T>(self, octets: [T; 16]) -> [T; 4] {
        let [
            _,
            _,
            _,
            _,
            o4,
            o5,
            o6,
            o7,
            _,
            o9,
            o10,
            o11,
            o12,
            o13,
            o14,
            o15,
        ] = octets;
        match self {
            Self::L32 => [o4, o5, o6, o7],
            Self::L40 => [o5, o6, o7, o9],
            Self::L48 => [o6, o7, o9, o10],
            Self::L56 => [o7, o9, o10, o11],
            Self::L64 => [o9, o10, o11, o12],
            Self::L96 => [o12, o13, o14, o15],
        }
    }
}

/// RFC 6052 IPv6 prefix under which a NAT64 represents IPv4 addresses.
///
/// Bits after the prefix are zero, and so are bits 64 to 71, which every embedded address keeps
/// at zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Nat64Prefix {
    network: Ipv6Addr,
    length: Nat64Length,
}

impl Nat64Prefix {
    /// Prefix lengths permitted by RFC 6052.
    pub const LENGTHS: [u8; 6] = [32, 40, 48, 56, 64, 96];

    /// The Well-Known Prefix `64:ff9b::/96`.
    pub const WELL_KNOWN: Self = Self {
        network: Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0),
        length: Nat64Length::L96,
    };

    /// The first `length` bits of `address`; later bits are ignored.
    ///
    /// Rejects multicast, link-local and `::/16`. The latter holds loopback and the
    /// IPv4-mapped and IPv4-compatible forms, none of which reaches a translator.
    pub fn new(address: Ipv6Addr, length: u8) -> Result<Self, ProtoError> {
        let invalid = ProtoError::InvalidNat64Prefix { address, length };
        let Some(format) = Nat64Length::from_bits(length) else {
            return Err(invalid);
        };
        let host_bits = u128::MAX.unbounded_shr(u32::from(length));
        let network = Ipv6Addr::from_bits(address.to_bits() & !host_bits);
        let [first, ..] = network.segments();
        if first == 0
            || network.is_multicast()
            || network.is_unicast_link_local()
            || !reserved_octet_is_zero(network)
        {
            return Err(invalid);
        }
        Ok(Self {
            network,
            length: format,
        })
    }

    /// Prefix address with all later bits zero.
    pub const fn network(self) -> Ipv6Addr {
        self.network
    }

    /// Prefix length in bits, one of [`Self::LENGTHS`].
    pub const fn prefix_len(self) -> u8 {
        self.length as u8
    }

    /// RFC 6052 address format alone, for any IPv4 address. Use [`Self::synthesize`] to obtain
    /// an address to send to.
    pub fn embed(self, ip: Ipv4Addr) -> Ipv6Addr {
        let mut octets = self.network.octets();
        for (slot, octet) in self
            .length
            .embedded(octets.each_mut())
            .into_iter()
            .zip(ip.octets())
        {
            *slot = octet;
        }
        octets.into()
    }

    /// Inverse of [`Self::embed`]. `None` if `ip` is outside this prefix or bits 64 to 71 are
    /// not zero. Suffix bits are reserved and ignored, as RFC 6052 section 2.2 asks.
    pub fn extract(self, ip: Ipv6Addr) -> Option<Ipv4Addr> {
        let host_bits = u128::MAX.unbounded_shr(u32::from(self.prefix_len()));
        (ip.to_bits() & !host_bits == self.network.to_bits() && reserved_octet_is_zero(ip))
            .then(|| self.length.embedded(ip.octets()).into())
    }

    /// Address that reaches `ip` through the translator, or `None` if there is none.
    ///
    /// Unspecified, loopback, link-local, multicast and broadcast addresses mean nothing beyond
    /// the local link. The Well-Known Prefix must not represent any non-global address either
    /// (RFC 6052 section 3.1), while an operator's own prefix may lead to private networks.
    pub fn synthesize(self, ip: Ipv4Addr) -> Option<Ipv6Addr> {
        let local = ip.is_unspecified()
            || ip.is_loopback()
            || ip.is_link_local()
            || ip.is_multicast()
            || ip.is_broadcast();
        (!local && (self != Self::WELL_KNOWN || is_global_v4(ip))).then(|| self.embed(ip))
    }
}

impl fmt::Display for Nat64Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network, self.prefix_len())
    }
}

/// Bits 64 to 71, the `u` octet of RFC 6052.
const fn reserved_octet_is_zero(ip: Ipv6Addr) -> bool {
    let [_, _, _, _, fifth, ..] = ip.segments();
    fifth & 0xff00 == 0
}

/// Outside RFC 1918 and the special-use IPv4 blocks of RFC 5735 and its successor RFC 6890.
const fn is_global_v4(ip: Ipv4Addr) -> bool {
    let [first, second, third, _] = ip.octets();
    first != 0
        && first < 224
        && !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!((first, second), (100, 64..=127) | (198, 18 | 19))
        && !matches!((first, second, third), (192, 0, 0))
}

/// Origin category of a connectivity candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CandidateKind {
    /// Local physical interface address (private IPv4 or non-deprecated global IPv6).
    Host,
    /// External address observed by rendezvous servers via QUIC QAD (`OBSERVED_ADDRESS`).
    ServerReflexive,
    /// Router-mapped address via `UPnP` IGD / IGD:2 / NAT-PMP / PCP (verified reachable by RV).
    PortMapped,
    /// Synthesized IPv6 address created from an IPv4 peer candidate via RFC 7050 NAT64 prefix.
    Nat64Synthesized,
    /// Explicitly declared static public endpoint (cloud VPC / K8s / NLB / Peer Relay).
    StaticEndpoint,
}

/// Network address candidate exchanged during Trickle ICE candidate racing.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Candidate {
    /// Candidate classification.
    pub kind: CandidateKind,
    /// Target socket address.
    pub addr: SocketAddr,
    /// Optional local source IPv6 address locked for RFC 8981 consistency.
    pub local_source_v6: Option<Ipv6Addr>,
    /// Priority score used for candidate pair ordering.
    pub priority: u32,
    /// Whether reachability has been externally confirmed by a rendezvous probe.
    pub verified_reachable: bool,
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::Nat64Prefix;
    use crate::ProtoError;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    // RFC 6052 section 2.4, tables 2 and 3.
    const VECTORS: [(&str, u8, &str); 7] = [
        ("2001:db8::", 32, "2001:db8:c000:221::"),
        ("2001:db8:100::", 40, "2001:db8:1c0:2:21::"),
        ("2001:db8:122::", 48, "2001:db8:122:c000:2:2100::"),
        ("2001:db8:122:300::", 56, "2001:db8:122:3c0:0:221::"),
        ("2001:db8:122:344::", 64, "2001:db8:122:344:c0:2:2100::"),
        ("2001:db8:122:344::", 96, "2001:db8:122:344::192.0.2.33"),
        ("64:ff9b::", 96, "64:ff9b::192.0.2.33"),
    ];

    #[test]
    fn nat64_format_matches_the_rfc_6052_vectors() -> TestResult {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 33);
        for (network, length, embedded) in VECTORS {
            let network: Ipv6Addr = network.parse()?;
            let embedded: Ipv6Addr = embedded.parse()?;
            let prefix = Nat64Prefix::new(network, length)?;
            assert_eq!(prefix.embed(ipv4), embedded, "{prefix}");
            assert_eq!(prefix.extract(embedded), Some(ipv4), "{prefix}");
            // Taking the prefix back out of the address drops the IPv4 part again.
            assert_eq!(Nat64Prefix::new(embedded, length)?, prefix);
            assert_eq!(prefix.network(), network);
            assert_eq!(prefix.prefix_len(), length);
        }
        assert_eq!(
            Nat64Prefix::new("64:ff9b::".parse()?, 96)?,
            Nat64Prefix::WELL_KNOWN
        );
        assert_eq!(Nat64Prefix::WELL_KNOWN.to_string(), "64:ff9b::/96");
        Ok(())
    }

    #[test]
    fn nat64_extraction_requires_the_prefix_and_a_zero_u_octet() -> TestResult {
        let ipv4 = Ipv4Addr::new(192, 0, 2, 33);
        for (network, length, embedded) in VECTORS {
            let prefix = Nat64Prefix::new(network.parse()?, length)?;
            let embedded = embedded.parse::<Ipv6Addr>()?.to_bits();
            for bit in 64..72_u32 {
                let u_bit = 1_u128.unbounded_shl(127_u32.saturating_sub(bit));
                assert_eq!(prefix.extract((embedded | u_bit).into()), None, "{prefix}");
            }
            let last_prefix_bit = 1_u128.unbounded_shl(128_u32.saturating_sub(length.into()));
            assert_eq!(prefix.extract((embedded ^ last_prefix_bit).into()), None);
            if length < 96 {
                assert_eq!(prefix.extract((embedded | 1).into()), Some(ipv4));
            }
        }
        Ok(())
    }

    #[test]
    fn nat64_prefix_rejects_other_lengths_and_unusable_networks() -> TestResult {
        let network: Ipv6Addr = "2001:db8::".parse()?;
        for length in (0..=u8::MAX).filter(|length| !Nat64Prefix::LENGTHS.contains(length)) {
            assert_eq!(
                Nat64Prefix::new(network, length),
                Err(ProtoError::InvalidNat64Prefix {
                    address: network,
                    length
                })
            );
        }
        for network in [
            "::",
            "::ffff:0:0",
            "fe80::",
            "ff0e::",
            // The u octet is inside a /96.
            "2001:db8:0:0:100::",
        ] {
            assert!(
                Nat64Prefix::new(network.parse()?, 96).is_err(),
                "{network}/96"
            );
        }
        // Up to /64 the u octet lies behind the prefix.
        assert_eq!(
            Nat64Prefix::new("2001:db8:0:0:100::".parse()?, 64)?.network(),
            network
        );
        Ok(())
    }

    #[test]
    fn well_known_prefix_represents_only_global_ipv4() -> TestResult {
        let operator = Nat64Prefix::new("2001:db8:122:344::".parse()?, 96)?;
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.1.1",
            "224.0.0.1",
            "239.255.255.255",
            "255.255.255.255",
        ] {
            let ip = ip.parse()?;
            assert_eq!(Nat64Prefix::WELL_KNOWN.synthesize(ip), None, "{ip}");
            assert_eq!(operator.synthesize(ip), None, "{ip}");
        }
        for ip in [
            "10.0.0.1",
            "100.64.0.1",
            "100.127.255.255",
            "172.16.0.1",
            "192.0.0.170",
            "192.0.2.33",
            "192.168.1.1",
            "198.18.0.1",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "240.0.0.1",
        ] {
            let ip = ip.parse()?;
            assert_eq!(Nat64Prefix::WELL_KNOWN.synthesize(ip), None, "{ip}");
            assert_eq!(operator.synthesize(ip), Some(operator.embed(ip)), "{ip}");
        }
        for ip in ["1.1.1.1", "100.63.255.255", "100.128.0.0", "198.20.0.1"] {
            let ip = ip.parse()?;
            assert_eq!(
                Nat64Prefix::WELL_KNOWN.synthesize(ip),
                Some(Nat64Prefix::WELL_KNOWN.embed(ip)),
                "{ip}"
            );
        }
        Ok(())
    }
}
