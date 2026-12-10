//! Protocol-agnostic NAT traversal, QUIC `noq` setup, session policy, and host-injected
//! governance boundaries for `FluxLink`.
//!
//! Hard boundaries:
//! - Contains zero hardcoded control-plane domains.
//! - Default build has zero built-in public HTTP/WebSocket clients (`ws-relay` and `portmap` are opt-in).
//! - All host ports (`SessionAuthorizer`, `PolicyGuard`, `ObservabilitySink`, `PortMapper`,
//!   `RelayTransport`) are injected explicitly by the host application.

pub mod error;
#[cfg(feature = "peer-relay")]
pub mod peer_relay;
#[cfg(feature = "portmap")]
pub mod portmap;
pub mod ports;
pub mod quic;
pub mod session;

pub use error::PathError;
#[cfg(feature = "peer-relay")]
pub use peer_relay::PeerRelayEngine;
#[cfg(feature = "portmap")]
pub use portmap::PortMapDiscoveryConfig;
pub use ports::{
    AuthDecision, ObservabilitySink, PolicyDecision, PolicyGuard, PortMapper, PortMappingLease,
    PortMappingProtocol, PortMappingRequest, RelayTransport, SessionAuthorizer,
    validate_ssdp_location,
};
pub use quic::{build_endpoint_config, build_transport_config, rpk_sni_for_peer};
pub use session::{PathEvent, PathStatus, PeerConnConfig, QuarantineConfig, SessionPolicy};
