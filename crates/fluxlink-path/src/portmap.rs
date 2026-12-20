use std::time::Duration;

use crab_nat::PortMappingOptions;
use igd_next::{GatewayIpVersion, SearchOptions};

/// Default SSDP / NAT-PMP / PCP discovery timeout (2 seconds).
pub const DEFAULT_PORTMAP_TIMEOUT_SECS: u64 = 2;

/// Combined gateway discovery configuration for `UPnP` IGD / IGD:2 IPv6 (`igd-next`)
/// and NAT-PMP / PCP (`crab_nat`).
#[derive(Debug, Clone)]
pub struct PortMapDiscoveryConfig {
    /// Discovery timeout applied to gateway probes.
    pub timeout: Duration,
    /// Requested IP version scope for `igd-next`.
    pub ip_version: GatewayIpVersion,
    /// Suggested lease duration in seconds.
    pub lease_secs: u32,
}

impl Default for PortMapDiscoveryConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_PORTMAP_TIMEOUT_SECS),
            ip_version: GatewayIpVersion::Both,
            lease_secs: crab_nat::RECOMMENDED_MAPPING_LIFETIME_SECONDS,
        }
    }
}

impl PortMapDiscoveryConfig {
    /// Validate descriptor and service destinations before issuing LAN requests.
    pub fn service_endpoint(
        location: &str,
        control: &str,
        responder: std::net::IpAddr,
    ) -> Result<std::net::SocketAddr, crate::PathError> {
        crate::ports::validate_control_url(
            control,
            crate::validate_ssdp_location(location, responder)?,
        )
    }

    /// Converts discovery settings into `igd_next::SearchOptions` (`aio_tokio` + `ipv6`).
    pub fn to_igd_search_options(&self) -> SearchOptions {
        let mut opts = SearchOptions::default();
        opts.timeout = Some(self.timeout);
        opts.gateway_ip_version = self.ip_version;
        opts
    }

    /// Converts lease settings into `crab_nat::PortMappingOptions`.
    pub fn to_crab_nat_options(&self) -> PortMappingOptions {
        PortMappingOptions {
            lifetime_seconds: Some(self.lease_secs),
            ..PortMappingOptions::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn portmap_discovery_config_builds_igd_and_crab_nat_options()
    -> Result<(), Box<dyn std::error::Error>> {
        let cfg = PortMapDiscoveryConfig {
            ip_version: GatewayIpVersion::V6,
            ..PortMapDiscoveryConfig::default()
        };
        let igd_opts = cfg.to_igd_search_options();
        assert_eq!(igd_opts.gateway_ip_version, GatewayIpVersion::V6);
        assert_eq!(igd_opts.timeout, Some(Duration::from_secs(2)));
        let nat_opts = cfg.to_crab_nat_options();
        assert_eq!(
            nat_opts.lifetime_seconds,
            Some(crab_nat::RECOMMENDED_MAPPING_LIFETIME_SECONDS)
        );
        Ok(())
    }
}
