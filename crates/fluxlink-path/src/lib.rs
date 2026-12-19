//! Protocol-agnostic NAT traversal, QUIC `noq` setup, session policy, and host-injected
//! governance boundaries for `FluxLink`.
//!
//! Hard boundaries:
//! - Contains zero hardcoded control-plane domains.
//! - Relay control and proxy egress are supplied by the host.
//! - All host ports (`SessionAuthorizer`, `PolicyGuard`, `ObservabilitySink`, `PortMapper`,
//!   `RelayTransport`) are injected explicitly by the host application.

pub mod authorization;
pub mod budget;
pub mod community;
pub mod error;
pub mod mux;
pub mod native;
#[cfg(feature = "peer-relay")]
pub mod peer_relay;
#[cfg(feature = "portmap")]
pub mod portmap;
pub mod ports;
pub mod protocol;
pub mod quic;
pub mod relay_control;
pub mod rendezvous;
pub mod rpk;
pub mod session;

pub use authorization::{PeerPair, SessionAuthorization};
pub use budget::BudgetedUdpSocket;
pub use error::PathError;
pub use fluxlink_proto::{PolicyDecision, PolicyGuard};
#[cfg(feature = "peer-relay")]
pub use peer_relay::peer_relay;
#[cfg(feature = "portmap")]
pub use portmap::PortMapDiscoveryConfig;
pub use ports::{
    AuthDecision, ObservabilitySink, PortMapper, PortMappingLease, PortMappingProtocol,
    PortMappingRequest, RelayControl, RelayTransport, SessionAuthorizer, open_hosted_relay_control,
    validate_ssdp_location,
};
pub use protocol::{ProtocolVersion, QUIC_ALPN};
pub use quic::{
    build_endpoint_config, build_transport_config, configure_client_tls, configure_server_tls,
    rpk_sni_for_peer,
};
pub use session::{
    BackupProbe, ConnectionPath, PathEvent, PathStatus, PeerConn, PeerConnConfig, QuarantineConfig,
    Reconnect, SessionPolicy,
};
