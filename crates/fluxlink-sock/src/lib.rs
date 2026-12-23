//! Underlying socket abstractions for `FluxLink`:
//! - Bidirectional `MappedAddr <-> RealRoute` table in reserved prefix `fd00:7f10::/32`.
//! - Zero-ambiguity RFC 9443 datagram demultiplexing and Path 0 relay GSO/MTU planning.
//! - Cross-platform non-root UDP socket binding, `noq-udp` offload probing, and RAII low-TTL guards.
//! - Opt-in Windows receive coalescing (URO) and detection of malformed batches.
//! - Host-injected `NetworkPolicy` filtering (including `netdev` RFC 8981 IPv6 flags).
//!
//! Hard boundaries:
//! - Zero `unsafe`.
//! - Default builds contain zero public HTTP/WebSocket clients.

pub mod budget;
pub mod coalescing;
pub mod demux;
pub mod error;
pub mod mapped_addr;
pub mod policy;
pub mod socket;
pub mod transport;

pub use budget::{UplinkBudget, UplinkError, udp_egress_bytes};
pub use coalescing::{BatchAnomaly, BatchDetector, MAX_BATCH_ANOMALIES};
pub use error::SockError;
pub use mapped_addr::{MappedAddr, MappedAddrTable, RealRoute};
pub use policy::{
    DefaultNetworkPolicy, InterfaceAddr, InterfaceInfo, InterfaceKind, Ipv6AddrFlags,
    NetworkPolicy, collect_local_interfaces,
};
pub use socket::{
    LowTtlGuard, UdpOffloadCaps, bind_udp_socket, probe_udp_offload_caps, set_receive_coalescing,
};
pub use transport::TransportMode;
