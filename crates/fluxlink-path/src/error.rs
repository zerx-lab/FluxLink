use std::net::IpAddr;

use fluxlink_proto::AppErrorCode;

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
    /// A congestion control parameter is out of range.
    #[error("invalid congestion control config: {reason}")]
    InvalidCongestionConfig {
        /// Violation detail.
        reason: &'static str,
    },
    /// No mutually supported protocol version at or above the configured minimum.
    #[error("no compatible FluxLink protocol version (minimum {minimum})")]
    IncompatibleVersion {
        /// Lowest acceptable version.
        minimum: u8,
    },
    /// Ticket was denied or the current business authorization expired.
    #[error("session authorization denied ({code}): {reason}")]
    AuthorizationDenied {
        /// Wire error to return to the authenticated peer.
        code: AppErrorCode,
        /// Local diagnosis.
        reason: String,
    },
    /// The injected control transport is unavailable or cannot carry an authenticated attach.
    #[error("hosted relay control unavailable")]
    RelayControlUnavailable,
    /// Native UDP is prohibited by the injected network policy.
    #[error("native UDP forbidden by host network policy")]
    NativeUdpForbidden,
    /// Reconnection is required or the caller used a stale connection/probe generation.
    #[error("inactive or stale connection generation")]
    StaleConnection,
    /// No suitable validated path is available for a transition.
    #[error("path state does not permit the requested transition")]
    InvalidPathState,
    /// A [`PortMapper`](crate::PortMapper) could not obtain a mapping.
    #[error("port mapping failed: {reason}")]
    PortMapping {
        /// Local diagnosis.
        reason: String,
    },
    /// Application DATAGRAM is disabled by the peer, active path, or transport.
    #[error("application datagrams unavailable on the active transport")]
    DatagramsUnavailable,
    /// Payload exceeds the live application DATAGRAM limit, without implicit fragmentation.
    #[error("application datagram too large: {size} bytes (maximum {max})")]
    DatagramTooLarge {
        /// Requested application payload bytes.
        size: usize,
        /// Current maximum payload bytes.
        max: usize,
    },
    /// Deterministic RFC 7250 RPK placeholder SNI failed validation.
    #[error("invalid RPK placeholder SNI: {reason}")]
    InvalidRpkSni {
        /// Failure detail.
        reason: String,
    },
}
