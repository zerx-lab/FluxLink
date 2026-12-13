use std::net::{Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;
use std::time::Duration;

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
    /// Detected RFC 7050 NAT64 `/96` prefix (if IPv6-only with NAT64/464XLAT).
    pub nat64_prefix: NatObservation<Ipv6Addr>,
    /// Outbound UDP reachability to the observed rendezvous deployment.
    pub udp_ok: NatObservation<bool>,
    /// Whether CGNAT (`100.64.0.0/10`) or double NAT was detected.
    pub cgnat_or_double_nat: NatObservation<bool>,
    /// Whether an enterprise proxy environment was indicated by the host.
    pub proxy_env: NatObservation<bool>,
    /// Observed local gateway RTT in milliseconds.
    pub gateway_rtt_ms: NatObservation<u32>,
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
