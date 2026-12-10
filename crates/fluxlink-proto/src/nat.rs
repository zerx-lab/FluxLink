use std::net::{Ipv6Addr, SocketAddr};
use std::ops::RangeInclusive;

/// RFC 4787 NAT address/port mapping axis.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MappingBehavior {
    /// Endpoint-Independent Mapping (stable external port across destinations).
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
    /// Global IPv6 behind a stateful firewall (requires simultaneous open or IGD:2 pinhole).
    StatefulFirewall,
    /// IPv6 behind NAT66.
    Nat66,
}

/// Result of the 128-bit nonce Hairpin loopback self-test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum HairpinState {
    /// Hairpin loopback has not been probed yet.
    #[default]
    Unknown,
    /// NAT loopback verified with a matching 128-bit self-test nonce.
    Supported,
    /// NAT loopback failed or timed out.
    Unsupported,
}

/// Active NAT & network capability profile cached per network fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NatProfile {
    /// Observed mapping behavior (`EIM` / `ADM` / `APDM`).
    pub mapping: MappingBehavior,
    /// Observed filtering behavior (`EIF` / `ADF` / `APDF`).
    pub filtering: FilteringBehavior,
    /// External port allocation strategy.
    pub port_alloc: PortAllocation,
    /// Estimated concurrent external port drift in ports per second (`ΔP / Δt`).
    pub port_drift_per_sec: u32,
    /// Result of the 128-bit nonce Hairpin loopback self-test.
    pub hairpin: HairpinState,
    /// Estimated UDP NAT mapping lifetime in seconds (conservative default: `60`).
    pub mapping_ttl_secs: u16,
    /// IPv6 reachability posture.
    pub ipv6_state: Ipv6State,
    /// Detected RFC 7050 NAT64 `/96` prefix (if IPv6-only with NAT64/464XLAT).
    pub nat64_prefix: Option<Ipv6Addr>,
    /// Whether outbound UDP to rendezvous servers succeeded.
    pub udp_ok: bool,
    /// Whether CGNAT (`100.64.0.0/10`) or double NAT was detected.
    pub cgnat_or_double_nat: bool,
    /// Whether an enterprise proxy environment was indicated by the host.
    pub proxy_env: bool,
    /// Optional observed local gateway RTT in milliseconds.
    pub gateway_rtt_ms: Option<u32>,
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
