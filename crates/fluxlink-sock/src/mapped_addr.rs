use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV4, SocketAddrV6};
use std::sync::Arc;

use fluxlink_proto::ticket::RelayTarget;

use crate::SockError;

/// First 16-bit segment of the reserved non-routable virtual IPv6 prefix `fd00:7f10::/32`.
pub const MAPPED_PREFIX_SEG0: u16 = 0xFD00;
/// Second 16-bit segment of the reserved non-routable virtual IPv6 prefix `fd00:7f10::/32`.
pub const MAPPED_PREFIX_SEG1: u16 = 0x7F10;
/// Fixed synthetic UDP port used for virtual `MappedAddr` sockets.
pub const MAPPED_VIRTUAL_PORT: u16 = 443;

/// Synthetic IPv6 socket address inside `fd00:7f10::/32` exposed to QUIC (`local_ip: None`),
/// avoiding `noq#738` while multiplexing multiple OS UDP sockets cleanly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MappedAddr(SocketAddrV6);

impl MappedAddr {
    /// Creates a `MappedAddr` from a non-zero slot ID encoded inside `fd00:7f10::/32`.
    pub const fn from_slot(slot: u64) -> Self {
        let seg2 = 0u16;
        let seg3 = 0u16;
        let seg4 = ((slot >> 48) & 0xFFFF) as u16;
        let seg5 = ((slot >> 32) & 0xFFFF) as u16;
        let seg6 = ((slot >> 16) & 0xFFFF) as u16;
        let seg7 = (slot & 0xFFFF) as u16;
        let ip = Ipv6Addr::new(
            MAPPED_PREFIX_SEG0,
            MAPPED_PREFIX_SEG1,
            seg2,
            seg3,
            seg4,
            seg5,
            seg6,
            seg7,
        );
        Self(SocketAddrV6::new(ip, MAPPED_VIRTUAL_PORT, 0, 0))
    }

    /// Returns the underlying synthetic `SocketAddrV6`.
    pub const fn as_socket_addr_v6(self) -> SocketAddrV6 {
        self.0
    }

    /// Returns the address as a generic [`SocketAddr`].
    pub const fn as_socket_addr(self) -> SocketAddr {
        SocketAddr::V6(self.0)
    }

    /// Returns `true` if `addr` belongs to the `fd00:7f10::/32` virtual address space.
    pub const fn is_in_mapped_prefix(addr: SocketAddr) -> bool {
        match addr {
            SocketAddr::V6(v6) => {
                let [seg0, seg1, ..] = v6.ip().segments();
                seg0 == MAPPED_PREFIX_SEG0 && seg1 == MAPPED_PREFIX_SEG1
            }
            SocketAddr::V4(_) => false,
        }
    }
}

/// Physical or relay route represented by a [`MappedAddr`].
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RealRoute {
    /// Path 0 virtual relay path (`0x0C` UDP or host-provided WebSocket tunnel).
    Relay {
        /// Bound relay node target.
        target: RelayTarget,
        /// Per-hop relay session ID assigned via `SessionAttach`.
        session_id: u32,
    },
    /// Primary IPv4 OS UDP socket direct route.
    MainV4 {
        /// Remote IPv4 endpoint.
        remote: SocketAddrV4,
    },
    /// Primary IPv6 OS UDP socket direct route with explicitly locked local source IPv6.
    MainV6 {
        /// Locked local global unicast IPv6 source address (RFC 8981 consistency).
        local_v6: Ipv6Addr,
        /// Remote IPv6 endpoint.
        remote: SocketAddrV6,
    },
    /// Auxiliary pooled OS socket (birthday-attack winner or single-connection `QoS` migration).
    PooledSock {
        /// Pool socket handle identifier.
        sock_id: u32,
        /// Remote endpoint.
        remote: SocketAddr,
    },
}

/// Bidirectional bounded mapping table between synthetic [`MappedAddr`]s and [`RealRoute`]s.
///
/// Internally shares each [`RealRoute`] via `Arc<RealRoute>` so dual-index lookup performs zero
/// heap deep-copies.
#[derive(Debug)]
pub struct MappedAddrTable {
    max_entries: usize,
    next_slot: u64,
    mapped_to_real: HashMap<MappedAddr, Arc<RealRoute>>,
    real_to_mapped: HashMap<Arc<RealRoute>, MappedAddr>,
}

impl MappedAddrTable {
    /// Creates a new mapping table with a hard capacity ceiling.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            next_slot: 1,
            mapped_to_real: HashMap::new(),
            real_to_mapped: HashMap::new(),
        }
    }

    /// Returns the number of active route mappings.
    pub fn len(&self) -> usize {
        self.mapped_to_real.len()
    }

    /// Returns `true` if no routes are currently mapped.
    pub fn is_empty(&self) -> bool {
        self.mapped_to_real.is_empty()
    }

    /// Returns the existing [`MappedAddr`] for `route`, or allocates a fresh one.
    pub fn get_or_insert(&mut self, route: RealRoute) -> Result<MappedAddr, SockError> {
        if let Some(&existing) = self.real_to_mapped.get(&route) {
            return Ok(existing);
        }
        if self.mapped_to_real.len() >= self.max_entries {
            return Err(SockError::MappedTableFull {
                capacity: self.max_entries,
            });
        }
        let slot = self.next_slot;
        self.next_slot = self
            .next_slot
            .checked_add(1)
            .ok_or(SockError::MappedSpaceExhausted)?;
        let mapped = MappedAddr::from_slot(slot);
        let shared = Arc::new(route);
        self.mapped_to_real.insert(mapped, Arc::clone(&shared));
        self.real_to_mapped.insert(shared, mapped);
        Ok(mapped)
    }

    /// Looks up the physical/relay [`RealRoute`] for a synthetic [`MappedAddr`].
    pub fn lookup_route(&self, mapped: MappedAddr) -> Option<&RealRoute> {
        self.mapped_to_real.get(&mapped).map(Arc::as_ref)
    }

    /// Looks up the synthetic [`MappedAddr`] for a [`RealRoute`].
    pub fn lookup_mapped(&self, route: &RealRoute) -> Option<MappedAddr> {
        self.real_to_mapped.get(route).copied()
    }

    /// Removes a mapping by its synthetic [`MappedAddr`], returning the removed route handle.
    pub fn remove_by_mapped(&mut self, mapped: MappedAddr) -> Option<Arc<RealRoute>> {
        let removed = self.mapped_to_real.remove(&mapped)?;
        let _ = self.real_to_mapped.remove(&removed);
        Some(removed)
    }

    /// Removes a mapping by its [`RealRoute`], returning the removed [`MappedAddr`].
    pub fn remove_by_route(&mut self, route: &RealRoute) -> Option<MappedAddr> {
        let removed = self.real_to_mapped.remove(route)?;
        let _ = self.mapped_to_real.remove(&removed);
        Some(removed)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn mapped_addr_allocation_deduplication_and_removal() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut table = MappedAddrTable::new(2);
        let addr_v4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 10), 4433);
        let r1 = RealRoute::MainV4 { remote: addr_v4 };
        let r2 = RealRoute::PooledSock {
            sock_id: 7,
            remote: SocketAddr::V4(addr_v4),
        };

        let m1 = table.get_or_insert(RealRoute::MainV4 { remote: addr_v4 })?;
        let m1_again = table.get_or_insert(RealRoute::MainV4 { remote: addr_v4 })?;
        assert_eq!(m1, m1_again);
        assert!(MappedAddr::is_in_mapped_prefix(m1.as_socket_addr()));

        // Same remote IP:port on a pooled OS socket must receive a distinct MappedAddr.
        let m2 = table.get_or_insert(RealRoute::PooledSock {
            sock_id: 7,
            remote: SocketAddr::V4(addr_v4),
        })?;
        assert_ne!(m1, m2);
        assert_eq!(table.lookup_route(m1), Some(&r1));
        assert_eq!(table.lookup_route(m2), Some(&r2));
        assert_eq!(table.len(), 2);

        // Table capacity limit is strictly enforced.
        let r3 = RealRoute::PooledSock {
            sock_id: 8,
            remote: SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 11), 5000)),
        };
        assert!(matches!(
            table.get_or_insert(r3),
            Err(SockError::MappedTableFull { capacity: 2 })
        ));

        let removed = table.remove_by_mapped(m1);
        assert_eq!(removed.as_deref(), Some(&r1));
        assert_eq!(table.lookup_mapped(&r1), None);
        assert_eq!(table.len(), 1);
        Ok(())
    }
}
