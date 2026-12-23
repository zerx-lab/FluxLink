use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEvent, TransferReceipt};
use fluxlink_proto::ticket::{PeerId, SignedTicket};
use noq::AsyncUdpSocket;

use crate::PathError;
use crate::relay_control::HostedRelay;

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

/// The pending tunnel of [`RelayTransport::open_tunnel`].
pub type OpenTunnel<'a> =
    Pin<Box<dyn Future<Output = io::Result<Box<dyn AsyncUdpSocket>>> + Send + 'a>>;

/// Host-injected non-UDP egress to a relay, for networks that block UDP.
///
/// The host owns the egress: it dials, passes proxies and decides which outer TLS certificate
/// to trust. Default builds therefore contain no HTTP or `WebSocket` client. With the
/// `ws-relay` feature, `ws_relay::connect` turns a byte stream of the host into a tunnel.
/// [`crate::relay_control::join_hosted`] runs the session.
pub trait RelayTransport: Send + Sync {
    /// Diagnostic name of the transport implementation.
    fn name(&self) -> &'static str;

    /// Whether the host currently permits this transport and can attempt a connection.
    fn is_available(&self) -> bool;

    /// Opens a tunnel that carries whole datagrams to and from `relay`. It is not trusted:
    /// the relay proves its public key inside, before it receives the ticket.
    ///
    /// The library ignores the addresses that the tunnel reports. A full tunnel must drop
    /// datagrams or return `Pending`, never buffer without limit. A tunnel that breaks must
    /// fail `poll_recv`, which ends the session. The library drops the future to cancel it,
    /// and sets the deadline.
    fn open_tunnel<'a>(&'a self, relay: &'a HostedRelay<'a>) -> OpenTunnel<'a>;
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
        Some((host, port_str)) => (host, parse_port(port_str)?),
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
    parse_port(port_str)
}

/// `u16::from_str` also takes a leading `+`, which is not part of a URL port.
fn parse_port(digits: &str) -> Result<u16, PathError> {
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.parse().ok())
        .flatten()
        .ok_or(PathError::InvalidSsdpLocation {
            reason: "invalid port number",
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

        // A port is decimal digits only. `u16::from_str` alone would take the sign.
        for (url, source) in [
            ("http://192.168.1.1:+80/", lan_gw),
            ("http://192.168.1.1:/", lan_gw),
            ("http://[fe80::1]:+80/", lan_v6),
        ] {
            assert_eq!(
                validate_ssdp_location(url, source),
                Err(PathError::InvalidSsdpLocation {
                    reason: "invalid port number",
                }),
                "{url}"
            );
        }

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
