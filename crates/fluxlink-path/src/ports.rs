use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEvent, TransferReceipt};
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId, SignedTicket, TicketFlags};

use crate::authorization::{check_policy, deny};
use crate::{PathError, PolicyGuard, ProtocolVersion};

/// Result of verifying a [`SignedTicket`] and its opaque `app_claims`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDecision {
    /// Peer and capability ticket authorized.
    Allow,
    /// Connection must be rejected immediately.
    Deny {
        /// Wire code for the peer. Used only with `ticket_verified`; otherwise the peer
        /// receives `PolicyDenied`, so that a forged ticket cannot probe revocations.
        code: AppErrorCode,
        /// Whether this ticket's issuer signature was verified before the denial. Without
        /// it the ticket's identifiers are untrusted and no event is emitted.
        ticket_verified: bool,
        /// Structured rejection reason for audit telemetry. Never sent to the peer.
        reason: String,
    },
}

/// Host-injected capability ticket & `app_claims` verifier used in both `SessionAttach`
/// and the direct-dial quarantine slot (Stream 0 Frame 0).
pub trait SessionAuthorizer: Send + Sync {
    /// Verifies `ticket` against trusted signing keys, `presented_peer` RPK identity,
    /// and host-specific `app_claims`.
    fn authorize(&self, ticket: &SignedTicket, presented_peer: PeerId) -> AuthDecision;
}

/// Host-injected structured observability & transfer receipt sink.
///
/// Called synchronously from I/O tasks and destructors, never while a library lock is
/// held. Implementations must return promptly and must not panic; queue slow work.
pub trait ObservabilitySink: Send + Sync {
    /// Records a lifecycle observability event carrying `audit_trace_id` / `ticket_id`.
    fn emit(&self, event: &ObservabilityEvent);

    /// Records a finalized end-of-session transfer audit receipt.
    fn emit_receipt(&self, receipt: &TransferReceipt);
}

/// Supported router port mapping / IPv6 firewall pinhole protocols.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PortMappingProtocol {
    /// `UPnP` IGD IPv4 UDP/TCP port mapping.
    UpnpIgdV4,
    /// `UPnP` IGD:2 `WANIPv6FirewallControl` IPv6 pinhole.
    UpnpIgd2V6Firewall,
    /// NAT-PMP (RFC 6886).
    NatPmp,
    /// Port Control Protocol (RFC 6887).
    Pcp,
}

/// Request to open an inbound port mapping or IPv6 firewall pinhole.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMappingRequest {
    /// Local socket address to map.
    pub local_addr: SocketAddr,
    /// Requested lease lifetime in seconds.
    pub lease_secs: u32,
}

/// Active router port mapping lease (must be confirmed reachable by RV before marking `Reachable`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PortMappingLease {
    /// Protocol used to establish the lease.
    pub protocol: PortMappingProtocol,
    /// External address reported by the gateway.
    pub external_addr: SocketAddr,
    /// Granted lease duration in seconds.
    pub lease_secs: u32,
}

/// Host-provided port mapping boundary. Enabling `portmap` does not install a mapper.
pub trait PortMapper: Send + Sync {
    /// Requests a gateway port mapping or IPv6 pinhole.
    fn request_mapping(&self, req: PortMappingRequest) -> Result<PortMappingLease, PathError>;
}

/// Host-injected HTTPS/`WebSocket` 443 fallback relay transport boundary.
///
/// Allows hosts (e.g. `FluxDown` `agent/egress.rs`) to tunnel relay traffic through a unified
/// egress policy without embedding public HTTP/WS clients in default `FluxLink` builds.
pub trait RelayTransport: Send + Sync {
    /// Diagnostic name of the transport implementation.
    fn name(&self) -> &'static str;

    /// Whether the host currently permits this transport and can attempt a connection.
    fn is_available(&self) -> bool;

    /// Establishes an authenticated relay control channel over approved non-UDP egress,
    /// negotiates `version`, and completes attach using `ticket` on that very channel.
    /// The host validates the ticket issuer and local claims. It authenticates the relay/instance
    /// before sending the ticket and handles framing, deadlines and cancellation.
    fn open_control(
        &self,
        version: ProtocolVersion,
        ticket: &SignedTicket,
    ) -> Result<Box<dyn RelayControl>, PathError>;
}

/// Live, host-owned relay control channel. Its negotiated protocol comes from the authenticated
/// handshake. Dropping the handle releases its attached control session.
pub trait RelayControl: Send + Sync {
    /// Numeric version from the authenticated relay control handshake.
    fn negotiated_version(&self) -> u8;
}

/// Bootstraps an approved non-UDP relay control channel from a signed capability.
/// The endpoint-to-endpoint connection may be established later using the attached relay.
/// Direct-only tickets cannot grant TCP fallback, even for the control channel.
pub fn open_hosted_relay_control(
    transport: &dyn RelayTransport,
    ticket: &SignedTicket,
    now_unix_secs: i64,
    policy: &dyn PolicyGuard,
) -> Result<Box<dyn RelayControl>, PathError> {
    let version = ProtocolVersion::negotiate(&[ticket.payload.version], PROTOCOL_VERSION)?;
    ticket
        .payload
        .validate_window()
        .map_err(|err| deny(err.to_string()))?;
    if !ticket.payload.is_active_at(now_unix_secs)
        || !ticket
            .payload
            .flags
            .contains(TicketFlags::ALLOW_TCP_FALLBACK)
    {
        return Err(deny("a current ticket permitting fallback is required"));
    }
    check_policy(ticket, policy)?;
    if !transport.is_available() {
        return Err(PathError::RelayControlUnavailable);
    }
    let control = transport.open_control(version, ticket)?;
    version.require(control.negotiated_version())?;
    // The policy may have changed while the host was connecting. Dropping the handle detaches.
    check_policy(ticket, policy)?;
    Ok(control)
}

/// `CallStranger` anti-SSRF guard for SSDP `LOCATION` and `UPnP` SOAP `controlURL` endpoints.
///
/// Call it before sending a request to the URL. All three checks are mandatory:
/// 1. Host MUST be a literal IP address (domain names are strictly forbidden).
/// 2. IP MUST be a private RFC 1918 / link-local / ULA LAN address (rejects public IPs,
///    loopback, unspecified, multicast, and cloud metadata `169.254.169.254`).
/// 3. Literal IP MUST exactly match the `udp_source_ip` that sent the SSDP packet.
pub fn validate_ssdp_location(
    location_url: &str,
    udp_source_ip: IpAddr,
) -> Result<SocketAddr, PathError> {
    if location_url
        .bytes()
        .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(PathError::InvalidSsdpLocation {
            reason: "invalid URL character",
        });
    }
    let (rest, default_port) =
        if let Some(stripped) = strip_prefix_ascii_ci(location_url, "http://") {
            (stripped, 80u16)
        } else if let Some(stripped) = strip_prefix_ascii_ci(location_url, "https://") {
            (stripped, 443u16)
        } else {
            return Err(PathError::InvalidSsdpLocation {
                reason: "unsupported URL scheme (only http/https allowed)",
            });
        };

    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(PathError::InvalidSsdpLocation {
            reason: "empty authority or forbidden userinfo",
        });
    }

    let (ip, port) = parse_literal_ip_authority(authority, default_port)?;
    if port == 0 || !is_allowed_lan_ssdp_ip(ip) {
        return Err(PathError::InvalidSsdpLocation {
            reason: "literal IP is outside allowed LAN RFC1918/link-local/ULA range",
        });
    }
    if ip != udp_source_ip {
        return Err(PathError::SsdpSourceMismatch {
            url_ip: ip,
            udp_source_ip,
        });
    }

    Ok(SocketAddr::new(ip, port))
}

/// Validates a SOAP control endpoint relative to an already validated LOCATION.
/// Absolute URLs must resolve to the same literal gateway IP. Relative paths inherit its authority.
pub fn validate_control_url(control: &str, location: SocketAddr) -> Result<SocketAddr, PathError> {
    if control.starts_with("//")
        || control.is_empty()
        || control
            .bytes()
            .any(|b| b.is_ascii_control() || b == b' ' || b == b'\\')
    {
        return Err(PathError::InvalidSsdpLocation {
            reason: "invalid control URL reference",
        });
    }
    if control
        .split(['/', '?', '#'])
        .next()
        .is_some_and(|head| head.contains(':'))
    {
        return validate_ssdp_location(control, location.ip());
    }
    if !is_allowed_lan_ssdp_ip(location.ip()) || location.port() == 0 {
        return Err(PathError::InvalidSsdpLocation {
            reason: "invalid gateway",
        });
    }
    Ok(location)
}

fn strip_prefix_ascii_ci<'a>(input: &'a str, prefix: &str) -> Option<&'a str> {
    let (head, tail) = input.split_at_checked(prefix.len())?;
    head.eq_ignore_ascii_case(prefix).then_some(tail)
}

fn parse_literal_ip_authority(
    authority: &str,
    default_port: u16,
) -> Result<(IpAddr, u16), PathError> {
    if let Some(after_open) = authority.strip_prefix('[') {
        let Some((ip_str, remainder)) = after_open.split_once(']') else {
            return Err(PathError::InvalidSsdpLocation {
                reason: "unterminated IPv6 bracket",
            });
        };
        let v6: Ipv6Addr = ip_str.parse().map_err(|_| PathError::InvalidSsdpLocation {
            reason: "non-literal or malformed IPv6 host",
        })?;
        let port = parse_optional_port(remainder, default_port)?;
        return Ok((IpAddr::V6(v6), port));
    }

    let (host_str, port) = match authority.rsplit_once(':') {
        Some((host, port_str)) => {
            let parsed_port: u16 =
                port_str
                    .parse()
                    .map_err(|_| PathError::InvalidSsdpLocation {
                        reason: "invalid port number",
                    })?;
            (host, parsed_port)
        }
        None => (authority, default_port),
    };

    let v4: Ipv4Addr = host_str
        .parse()
        .map_err(|_| PathError::InvalidSsdpLocation {
            reason: "host must be a literal IP address (domains forbidden)",
        })?;
    Ok((IpAddr::V4(v4), port))
}

fn parse_optional_port(remainder: &str, default_port: u16) -> Result<u16, PathError> {
    if remainder.is_empty() {
        return Ok(default_port);
    }
    let Some(port_str) = remainder.strip_prefix(':') else {
        return Err(PathError::InvalidSsdpLocation {
            reason: "unexpected trailing characters after IPv6 literal",
        });
    };
    port_str
        .parse()
        .map_err(|_| PathError::InvalidSsdpLocation {
            reason: "invalid IPv6 port number",
        })
}

const fn is_allowed_lan_ssdp_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            // Explicitly block cloud metadata endpoint even within link-local space.
            let octets = v4.octets();
            if matches!(octets, [169, 254, 169, 254]) {
                return false;
            }
            v4.is_private() || v4.is_link_local()
        }
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || v6.is_multicast() {
                return false;
            }
            let [seg0, ..] = v6.segments();
            let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
            let is_ula = (seg0 & 0xFE00) == 0xFC00;
            is_link_local || is_ula
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

    use crate::PathError;

    use super::validate_ssdp_location;

    #[test]
    fn ssdp_guard_accepts_matching_lan_literal_and_blocks_ssrf_vectors()
    -> Result<(), Box<dyn std::error::Error>> {
        let lan_gw = IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1));
        let ok_addr = validate_ssdp_location("http://192.168.1.1:1900/rootDesc.xml", lan_gw)?;
        assert_eq!(ok_addr, SocketAddr::new(lan_gw, 1900));
        assert_eq!(super::validate_control_url("/ctl", ok_addr)?, ok_addr);
        assert!(super::validate_control_url("//other/ctl", ok_addr).is_err());
        assert!(super::validate_control_url("http://192.168.1.2/ctl", ok_addr).is_err());

        // Link-local IPv6 matching source is allowed.
        let lan_v6 = IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1));
        let ok_v6 = validate_ssdp_location("http://[fe80::1]:5000/igd2.xml", lan_v6)?;
        assert_eq!(ok_v6, SocketAddr::new(lan_v6, 5000));

        // Domain name must be rejected (prevents DNS rebinding / public SSRF).
        assert!(matches!(
            validate_ssdp_location("http://attacker.example:80/desc.xml", lan_gw),
            Err(PathError::InvalidSsdpLocation { .. })
        ));

        // Public IP literal must be rejected.
        assert!(matches!(
            validate_ssdp_location(
                "http://93.184.216.34:80/desc.xml",
                IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))
            ),
            Err(PathError::InvalidSsdpLocation { .. })
        ));

        // Cloud metadata IP must be rejected even if spoofed.
        let metadata = IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254));
        assert!(matches!(
            validate_ssdp_location("http://169.254.169.254/latest/meta-data", metadata),
            Err(PathError::InvalidSsdpLocation { .. })
        ));

        // Mismatched LAN IP (lateral SSRF) must be rejected.
        assert_eq!(
            validate_ssdp_location("http://192.168.1.2:8080/admin", lan_gw),
            Err(PathError::SsdpSourceMismatch {
                url_ip: IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)),
                udp_source_ip: lan_gw,
            })
        );
        Ok(())
    }
}
