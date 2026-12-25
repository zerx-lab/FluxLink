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
pub mod coalescing;
pub mod community;
pub mod congestion;
pub mod error;
pub mod events;
pub mod mux;
pub mod nat64;
pub mod nat_probe;
pub mod nat_traversal;
pub mod native;
#[cfg(feature = "portmap")]
pub mod portmap;
pub mod ports;
pub mod protocol;
pub mod quic;
pub mod relay_control;
pub mod rendezvous;
pub mod rpk;
pub mod session;
#[cfg(feature = "ws-relay")]
pub mod ws_relay;

pub use authorization::{PeerPair, SessionAuthorization};
pub use budget::BudgetedUdpSocket;
pub use coalescing::{CoalescingMonitor, CoalescingStatus, CoalescingUdpSocket};
pub use congestion::{CongestionControl, RateCap, YieldingConfig};
pub use error::PathError;
pub use events::SessionEvents;
pub use fluxlink_proto::{PolicyDecision, PolicyGuard};
pub use nat_probe::{
    NatProbeConfig, NatProbeError, NatProbeObserver, collect_nat_profile, observe_external_address,
};
pub use nat_traversal::{LocalBinding, NatTraversal, NatTraversalConfig};
pub use nat64::{
    Ipv4Route, Nat64Error, Nat64Resolver, SystemResolver, add_nat64_candidates,
    discover_nat64_prefixes,
};
pub use native::{ExternalPorts, Pairing, Traversal, TraversalPlan, TraversalState, WindowBudget};
#[cfg(feature = "portmap")]
pub use portmap::{ActiveLeases, GatewayPortMapper, PortMapDiscoveryConfig, PortMapError};
pub use ports::{
    AuthDecision, ObservabilitySink, OpenTunnel, PortMapper, PortMappingLease, PortMappingProtocol,
    PortMappingRequest, RelayTransport, SessionAuthorizer, validate_ssdp_location,
};
pub use protocol::{ProtocolVersion, QUIC_ALPN};
pub use quic::{
    build_endpoint_config, build_transport_config, configure_client_tls, configure_congestion,
    configure_server_tls, rpk_sni_for_peer,
};
pub use session::{
    BackupProbe, ConnectionPath, PathEvent, PathStatus, PeerConn, PeerConnConfig, QuarantineConfig,
    Reconnect, SessionPolicy,
};
