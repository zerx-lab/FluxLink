use std::net::IpAddr;

/// Errors returned by `fluxlink-path` configuration, authorization, QUIC setup, and SSRF guards.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PathError {
    /// SSDP `LOCATION` or SOAP `controlURL` failed `CallStranger` anti-SSRF validation.
    #[error("rejected unsafe SSDP location: {reason}")]
    InvalidSsdpLocation {
        /// Reason the URL was rejected.
        reason: &'static str,
    },
    /// SSDP URL host IP did not match the UDP packet source IP.
    #[error("SSDP location host {url_ip} does not match UDP source {udp_source_ip}")]
    SsdpSourceMismatch {
        /// Literal IP parsed from the URL.
        url_ip: IpAddr,
        /// Source IP observed on the SSDP UDP datagram.
        udp_source_ip: IpAddr,
    },
    /// Direct-dial quarantine configuration violated security invariants.
    #[error("invalid direct-dial quarantine config: {reason}")]
    InvalidQuarantineConfig {
        /// Violation detail.
        reason: &'static str,
    },
    /// Deterministic RFC 7250 RPK placeholder SNI failed validation.
    #[error("invalid RPK placeholder SNI: {reason}")]
    InvalidRpkSni {
        /// Failure detail.
        reason: String,
    },
}
