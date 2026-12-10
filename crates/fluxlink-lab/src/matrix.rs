use fluxlink_sock::TransportMode;

/// Phase 0–4 NAT, firewall, weak-network, and enterprise-proxy simulation scenarios.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatScenario {
    /// Direct public IPv4/IPv6 reachability.
    Open,
    /// Global IPv6 behind stateful firewall with RFC 8981 multiple temporary/deprecated addresses.
    Ipv6StatefulFirewallRfc8981,
    /// IPv6-only client with RFC 7050 NAT64/464XLAT prefix.
    Ipv6OnlyNat64,
    /// Endpoint-Independent Mapping + Endpoint-Independent Filtering (Full Cone).
    FullCone,
    /// Endpoint-Independent Mapping + Address-Dependent Filtering (Restricted Cone).
    RestrictedCone,
    /// Endpoint-Independent Mapping + Address/Port-Dependent Filtering (Port-Restricted Cone).
    PortRestrictedCone,
    /// Shared public IP with Hairpin loopback enabled.
    SharedPublicIpHairpinOn,
    /// Shared public IP with Hairpin loopback disabled.
    SharedPublicIpHairpinOff,
    /// Symmetric mapping that preserves local source port when uncontested (`PreserveSym`).
    PreserveSym,
    /// Sequential symmetric NAT (`+1` / `+2` with concurrent port drift).
    EasySymSequentialDrift,
    /// ADM/APDM block-random CGNAT with dual discrete port blocks.
    BlockRandomSymDualBlock,
    /// Full-space random symmetric NAT (`HardSym`).
    HardSymFullRandom,
    /// Carrier-grade or router-behind-router Double NAT.
    DoubleNat,
    /// All outbound UDP blocked by firewall.
    UdpBlocked,
    /// UDP `QoS` throttling (1 Mbps cap + 20% packet loss) requiring escape migration.
    UdpQosThrottled,
    /// Forced HTTP `CONNECT` enterprise proxy.
    EnterpriseHttpConnectProxy,
    /// IPv6 minimum 1280B MTU link testing 17B `0x0C` relay + 1200B inner QUIC Initial.
    MinIpv6Mtu1280,
    /// Deep bufferbloat (4s uplink queue) + 2% cross-ISP packet loss.
    DeepBufferbloat4s,
}

/// Declarative simulation parameters for one [`NatScenario`] entry in the lab matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ScenarioSpec {
    /// Stable kebab-case identifier used by netns harness scripts and benchmark reports.
    pub id: &'static str,
    /// Scenario variant.
    pub scenario: NatScenario,
    /// Link MTU in bytes enforced on the simulated veth pair.
    pub mtu_bytes: u16,
    /// Simulated one-way latency in milliseconds.
    pub one_way_delay_ms: u16,
    /// Simulated packet loss in basis points (`100` = `1.00%`).
    pub loss_bps: u16,
    /// Expected steady-state transport mode after traversal completes.
    pub expected_mode: TransportMode,
}

/// Static baseline Phase 0 NAT & transport simulation matrix (18 scenarios).
pub const PHASE0_MATRIX: &[ScenarioSpec] = &[
    ScenarioSpec {
        id: "open",
        scenario: NatScenario::Open,
        mtu_bytes: 1500,
        one_way_delay_ms: 10,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "ipv6-stateful-fw-rfc8981",
        scenario: NatScenario::Ipv6StatefulFirewallRfc8981,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "ipv6-only-nat64",
        scenario: NatScenario::Ipv6OnlyNat64,
        mtu_bytes: 1280,
        one_way_delay_ms: 20,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "full-cone",
        scenario: NatScenario::FullCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "restricted-cone",
        scenario: NatScenario::RestrictedCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "port-restricted-cone",
        scenario: NatScenario::PortRestrictedCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "hairpin-on",
        scenario: NatScenario::SharedPublicIpHairpinOn,
        mtu_bytes: 1500,
        one_way_delay_ms: 5,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "hairpin-off",
        scenario: NatScenario::SharedPublicIpHairpinOff,
        mtu_bytes: 1500,
        one_way_delay_ms: 5,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "preserve-sym",
        scenario: NatScenario::PreserveSym,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "easy-sym-drift",
        scenario: NatScenario::EasySymSequentialDrift,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "block-random-dual",
        scenario: NatScenario::BlockRandomSymDualBlock,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "hard-sym-full-random",
        scenario: NatScenario::HardSymFullRandom,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        expected_mode: TransportMode::Relay,
    },
    ScenarioSpec {
        id: "double-nat",
        scenario: NatScenario::DoubleNat,
        mtu_bytes: 1492,
        one_way_delay_ms: 25,
        loss_bps: 0,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "udp-blocked",
        scenario: NatScenario::UdpBlocked,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        expected_mode: TransportMode::TcpFallback,
    },
    ScenarioSpec {
        id: "udp-qos-throttled",
        scenario: NatScenario::UdpQosThrottled,
        mtu_bytes: 1500,
        one_way_delay_ms: 30,
        loss_bps: 2000,
        expected_mode: TransportMode::QuicDirect,
    },
    ScenarioSpec {
        id: "enterprise-http-connect",
        scenario: NatScenario::EnterpriseHttpConnectProxy,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        expected_mode: TransportMode::TcpFallback,
    },
    ScenarioSpec {
        id: "min-ipv6-mtu-1280",
        scenario: NatScenario::MinIpv6Mtu1280,
        mtu_bytes: 1280,
        one_way_delay_ms: 20,
        loss_bps: 0,
        expected_mode: TransportMode::Relay,
    },
    ScenarioSpec {
        id: "deep-bufferbloat-4s",
        scenario: NatScenario::DeepBufferbloat4s,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 200,
        expected_mode: TransportMode::QuicDirect,
    },
];

/// Returns the complete baseline Phase 0 NAT & transport simulation matrix (18 scenarios).
pub const fn default_phase0_matrix() -> &'static [ScenarioSpec] {
    PHASE0_MATRIX
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::*;

    #[test]
    fn phase0_matrix_ids_are_unique_and_mtu_bounds_valid() {
        let matrix = default_phase0_matrix();
        assert_eq!(matrix.len(), 18);

        let mut ids = HashSet::new();
        let mut variants = HashSet::new();
        for spec in matrix {
            assert!(ids.insert(spec.id), "duplicate scenario id: {}", spec.id);
            assert!(
                variants.insert(spec.scenario),
                "duplicate scenario variant: {:?}",
                spec.scenario
            );
            assert!(spec.mtu_bytes >= 1280);
            assert!(spec.loss_bps <= 10_000);
        }
    }
}
