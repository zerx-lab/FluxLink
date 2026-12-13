use fluxlink_proto::nat::FilteringBehavior;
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
    /// UDP `QoS` throttling (1 Mbps cap + 20% packet loss) to measure path degradation.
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
    /// Transport to exercise explicitly, when the scenario targets a specific transport contract.
    pub target_mode: Option<TransportMode>,
}

impl ScenarioSpec {
    /// Ground truth for scenarios that explicitly configure one of the filtering axes.
    pub const fn expected_filtering(&self) -> Option<FilteringBehavior> {
        match self.scenario {
            NatScenario::FullCone => Some(FilteringBehavior::Eif),
            NatScenario::RestrictedCone => Some(FilteringBehavior::Adf),
            NatScenario::PortRestrictedCone => Some(FilteringBehavior::Apdf),
            _ => None,
        }
    }
}

/// Static baseline Phase 0 NAT & transport simulation matrix (18 scenarios).
pub const PHASE0_MATRIX: &[ScenarioSpec] = &[
    ScenarioSpec {
        id: "open",
        scenario: NatScenario::Open,
        mtu_bytes: 1500,
        one_way_delay_ms: 10,
        loss_bps: 0,
        target_mode: Some(TransportMode::QuicDirect),
    },
    ScenarioSpec {
        id: "ipv6-stateful-fw-rfc8981",
        scenario: NatScenario::Ipv6StatefulFirewallRfc8981,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "ipv6-only-nat64",
        scenario: NatScenario::Ipv6OnlyNat64,
        mtu_bytes: 1280,
        one_way_delay_ms: 20,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "full-cone",
        scenario: NatScenario::FullCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "restricted-cone",
        scenario: NatScenario::RestrictedCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "port-restricted-cone",
        scenario: NatScenario::PortRestrictedCone,
        mtu_bytes: 1500,
        one_way_delay_ms: 15,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "hairpin-on",
        scenario: NatScenario::SharedPublicIpHairpinOn,
        mtu_bytes: 1500,
        one_way_delay_ms: 5,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "hairpin-off",
        scenario: NatScenario::SharedPublicIpHairpinOff,
        mtu_bytes: 1500,
        one_way_delay_ms: 5,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "preserve-sym",
        scenario: NatScenario::PreserveSym,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "easy-sym-drift",
        scenario: NatScenario::EasySymSequentialDrift,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "block-random-dual",
        scenario: NatScenario::BlockRandomSymDualBlock,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "hard-sym-full-random",
        scenario: NatScenario::HardSymFullRandom,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "double-nat",
        scenario: NatScenario::DoubleNat,
        mtu_bytes: 1492,
        one_way_delay_ms: 25,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "udp-blocked",
        scenario: NatScenario::UdpBlocked,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "udp-qos-throttled",
        scenario: NatScenario::UdpQosThrottled,
        mtu_bytes: 1500,
        one_way_delay_ms: 30,
        loss_bps: 2000,
        target_mode: None,
    },
    ScenarioSpec {
        id: "enterprise-http-connect",
        scenario: NatScenario::EnterpriseHttpConnectProxy,
        mtu_bytes: 1500,
        one_way_delay_ms: 20,
        loss_bps: 0,
        target_mode: None,
    },
    ScenarioSpec {
        id: "min-ipv6-mtu-1280",
        scenario: NatScenario::MinIpv6Mtu1280,
        mtu_bytes: 1280,
        one_way_delay_ms: 20,
        loss_bps: 0,
        target_mode: Some(TransportMode::Relay),
    },
    ScenarioSpec {
        id: "deep-bufferbloat-4s",
        scenario: NatScenario::DeepBufferbloat4s,
        mtu_bytes: 1500,
        one_way_delay_ms: 25,
        loss_bps: 200,
        target_mode: None,
    },
];

/// Returns the complete baseline Phase 0 NAT & transport simulation matrix (18 scenarios).
pub const fn default_phase0_matrix() -> &'static [ScenarioSpec] {
    PHASE0_MATRIX
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;
    use std::time::Duration;

    use fluxlink_proto::nat::{
        FilteringBehavior, FilteringEvidence, FilteringIsolation, FilteringResponse,
        FilteringTrial, MappingBehavior, NatFinding, NatObservation, NatObservationScope,
        NatProfile,
    };

    use super::{NatScenario, default_phase0_matrix};

    #[test]
    fn phase0_matrix_ids_are_unique_and_mtu_bounds_valid() -> Result<(), Box<dyn std::error::Error>>
    {
        let matrix = default_phase0_matrix();
        assert_eq!(matrix.len(), 18);
        assert_eq!(
            matrix
                .iter()
                .map(|spec| spec.mtu_bytes)
                .min()
                .ok_or("empty NAT matrix")?,
            1280
        );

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
        Ok(())
    }

    fn trial(response: FilteringResponse) -> FilteringTrial {
        FilteringTrial {
            isolation: FilteringIsolation::BaselineOnly,
            response,
        }
    }

    #[test]
    fn filtering_requires_isolation_and_controlled_evidence()
    -> Result<(), Box<dyn std::error::Error>> {
        use FilteringResponse::{AuthenticatedReply, ControlledSilence, Inconclusive};

        let matrix = default_phase0_matrix();
        for (scenario, alternate_port, alternate_ip) in [
            (
                NatScenario::FullCone,
                AuthenticatedReply,
                AuthenticatedReply,
            ),
            (
                NatScenario::RestrictedCone,
                AuthenticatedReply,
                ControlledSilence,
            ),
            (
                NatScenario::PortRestrictedCone,
                ControlledSilence,
                ControlledSilence,
            ),
        ] {
            let spec = matrix
                .iter()
                .find(|spec| spec.scenario == scenario)
                .ok_or("missing filtering scenario")?;
            let expected = spec
                .expected_filtering()
                .ok_or("missing filtering ground truth")?;
            assert_eq!(
                FilteringEvidence {
                    baseline_confirmed: true,
                    alternate_port: trial(alternate_port),
                    alternate_ip: trial(alternate_ip),
                }
                .finding(),
                NatFinding::Observed(expected)
            );
        }

        for isolation in [
            FilteringIsolation::Contaminated,
            FilteringIsolation::Unknown,
        ] {
            let untrusted = FilteringTrial {
                isolation,
                response: AuthenticatedReply,
            };
            assert_eq!(
                FilteringEvidence {
                    baseline_confirmed: true,
                    alternate_port: trial(AuthenticatedReply),
                    alternate_ip: untrusted,
                }
                .finding(),
                NatFinding::Unknown
            );
            assert_eq!(
                FilteringEvidence {
                    baseline_confirmed: true,
                    alternate_port: untrusted,
                    alternate_ip: trial(ControlledSilence),
                }
                .finding(),
                NatFinding::Unknown
            );
        }

        assert_eq!(
            FilteringEvidence {
                baseline_confirmed: true,
                alternate_port: trial(ControlledSilence),
                alternate_ip: trial(Inconclusive),
            }
            .finding(),
            NatFinding::Unknown
        );
        assert_eq!(
            FilteringEvidence {
                baseline_confirmed: true,
                alternate_port: trial(ControlledSilence),
                alternate_ip: trial(AuthenticatedReply),
            }
            .finding(),
            NatFinding::Conflicting
        );
        assert_eq!(
            FilteringEvidence {
                baseline_confirmed: false,
                alternate_port: trial(AuthenticatedReply),
                alternate_ip: trial(AuthenticatedReply),
            }
            .finding(),
            NatFinding::Unknown
        );
        Ok(())
    }

    #[test]
    fn observation_expires_and_stays_bound_to_the_sampled_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        let scope = NatObservationScope {
            network_generation: 1,
            socket_generation: 1,
        };
        let observed_at = Duration::from_secs(1);
        let expires_at = observed_at
            .checked_add(Duration::from_secs(1))
            .ok_or("observation deadline overflow")?;
        let profile = NatProfile {
            filtering: NatObservation::Recorded {
                scope,
                observed_at,
                expires_at,
                finding: FilteringEvidence {
                    baseline_confirmed: true,
                    alternate_port: trial(FilteringResponse::AuthenticatedReply),
                    alternate_ip: trial(FilteringResponse::ControlledSilence),
                }
                .finding(),
            },
            ..NatProfile::default()
        };
        assert_eq!(
            profile.filtering.finding_at(scope, observed_at),
            NatFinding::Observed(&FilteringBehavior::Adf)
        );
        assert_eq!(
            profile.filtering.finding_at(scope, Duration::ZERO),
            NatFinding::Unknown
        );
        assert_eq!(
            profile.filtering.finding_at(scope, expires_at),
            NatFinding::Unknown
        );
        for other_scope in [
            NatObservationScope {
                network_generation: 2,
                ..scope
            },
            NatObservationScope {
                socket_generation: 2,
                ..scope
            },
        ] {
            assert_eq!(
                profile.filtering.finding_at(other_scope, observed_at),
                NatFinding::Unknown
            );
        }
        assert_eq!(
            profile.mapping.finding_at(scope, observed_at),
            NatFinding::Unknown
        );
        Ok(())
    }

    #[test]
    fn conflicting_mapping_evidence_does_not_outlive_its_window()
    -> Result<(), Box<dyn std::error::Error>> {
        let scope = NatObservationScope {
            network_generation: 1,
            socket_generation: 2,
        };
        let observed_at = Duration::from_secs(1);
        let early_expiry = observed_at
            .checked_add(Duration::from_secs(1))
            .ok_or("early deadline overflow")?;
        let late_expiry = early_expiry
            .checked_add(Duration::from_secs(1))
            .ok_or("late deadline overflow")?;
        let records = [
            NatObservation::Recorded {
                scope,
                observed_at,
                expires_at: early_expiry,
                finding: NatFinding::Observed(MappingBehavior::Eim),
            },
            NatObservation::Recorded {
                scope,
                observed_at,
                expires_at: late_expiry,
                finding: NatFinding::Observed(MappingBehavior::Apdm),
            },
            NatObservation::Recorded {
                scope,
                observed_at,
                expires_at: late_expiry,
                finding: NatFinding::Observed(MappingBehavior::Apdm),
            },
        ];

        assert_eq!(
            NatObservation::resolve_at(&records, scope, observed_at),
            NatFinding::Conflicting
        );
        assert_eq!(
            NatObservation::resolve_at(&records, scope, early_expiry),
            NatFinding::Observed(&MappingBehavior::Apdm)
        );
        assert_eq!(
            NatObservation::resolve_at(&records, scope, late_expiry),
            NatFinding::Unknown
        );
        Ok(())
    }
}
