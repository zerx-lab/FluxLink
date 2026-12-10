use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU32;

use noq_udp::{UdpSockRef, UdpSocketState};
use socket2::{Domain, Protocol, SockAddr, Socket, Type};

use crate::SockError;

/// Observed kernel UDP offload capabilities probed via `noq-udp`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpOffloadCaps {
    /// Maximum GSO segments supported by the socket (`1` = no GSO).
    pub max_gso_segments: usize,
    /// GRO receive batch factor (`1` = no GRO).
    pub gro_segments: usize,
}

/// Probes kernel UDP offload capabilities (GSO/GRO) on an already-bound [`UdpSocket`].
pub fn probe_udp_offload_caps(socket: &UdpSocket) -> Result<UdpOffloadCaps, SockError> {
    let state = UdpSocketState::new(UdpSockRef::from(socket))?;
    Ok(UdpOffloadCaps {
        max_gso_segments: state.max_gso_segments().get(),
        gro_segments: state.gro_segments().get(),
    })
}

/// Binds a non-blocking UDP socket with optional cross-platform non-root interface binding.
///
/// - IPv6 sockets explicitly enable `IPV6_V6ONLY` so dual-stack main IPv4/IPv6 sockets remain strictly separated.
/// - Linux/Android uses `SO_BINDTOIFINDEX`; Apple uses `IP_BOUND_IF`/`IPV6_BOUND_IF`; Windows routes by bound local IP.
pub fn bind_udp_socket(
    local_addr: SocketAddr,
    iface_index: Option<u32>,
) -> Result<UdpSocket, SockError> {
    let domain = match local_addr {
        SocketAddr::V4(_) => Domain::IPV4,
        SocketAddr::V6(_) => Domain::IPV6,
    };
    let sock = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    sock.set_nonblocking(true)?;

    if local_addr.is_ipv6() {
        sock.set_only_v6(true)?;
    }

    if let Some(raw_idx) = iface_index {
        let non_zero = NonZeroU32::new(raw_idx).ok_or(SockError::InvalidInterfaceIndex)?;
        bind_to_interface_index(&sock, local_addr.is_ipv6(), non_zero)?;
    }

    sock.bind(&SockAddr::from(local_addr))?;
    Ok(sock.into())
}

#[cfg(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
))]
fn bind_to_interface_index(
    sock: &Socket,
    is_ipv6: bool,
    ifindex: NonZeroU32,
) -> Result<(), SockError> {
    if is_ipv6 {
        sock.bind_device_by_index_v6(Some(ifindex))?;
    } else {
        sock.bind_device_by_index_v4(Some(ifindex))?;
    }
    Ok(())
}

#[cfg(not(any(
    target_os = "linux",
    target_os = "android",
    target_os = "macos",
    target_os = "ios",
    target_os = "tvos",
    target_os = "visionos"
)))]
fn bind_to_interface_index(
    _sock: &Socket,
    _is_ipv6: bool,
    _ifindex: NonZeroU32,
) -> Result<(), SockError> {
    // On Windows/other platforms, interface egress selection is achieved by binding to the target local IP.
    Ok(())
}

#[derive(Debug, Clone, Copy)]
enum SavedHopLimit {
    V4(u32),
    V6(u32),
}

/// RAII serial low-TTL warmup guard preventing concurrent TTL leakage onto regular QUIC packets.
///
/// Captures the socket's original `IP_TTL` / `IPV6_UNICAST_HOPS` upon creation and unconditionally
/// restores it in `Drop`.
#[derive(Debug)]
pub struct LowTtlGuard<'a> {
    socket: &'a UdpSocket,
    saved: SavedHopLimit,
}

impl<'a> LowTtlGuard<'a> {
    /// Temporarily sets `low_ttl` on `socket` (IPv4 `IP_TTL` or IPv6 `IPV6_UNICAST_HOPS`),
    /// returning a guard that restores the original hop limit on drop.
    pub fn enter(socket: &'a UdpSocket, low_ttl: u32) -> Result<Self, SockError> {
        let local = socket.local_addr()?;
        let sock_ref = socket2::SockRef::from(socket);
        let saved = if local.is_ipv6() {
            let orig = sock_ref.unicast_hops_v6()?;
            sock_ref.set_unicast_hops_v6(low_ttl)?;
            SavedHopLimit::V6(orig)
        } else {
            let orig = sock_ref.ttl_v4()?;
            sock_ref.set_ttl_v4(low_ttl)?;
            SavedHopLimit::V4(orig)
        };
        Ok(Self { socket, saved })
    }
}

impl Drop for LowTtlGuard<'_> {
    fn drop(&mut self) {
        let sock_ref = socket2::SockRef::from(self.socket);
        match self.saved {
            SavedHopLimit::V4(orig) => {
                if let Err(err) = sock_ref.set_ttl_v4(orig) {
                    tracing::warn!(%err, orig_ttl = orig, "failed to restore IPv4 TTL on LowTtlGuard drop");
                }
            }
            SavedHopLimit::V6(orig) => {
                if let Err(err) = sock_ref.set_unicast_hops_v6(orig) {
                    tracing::warn!(%err, orig_hops = orig, "failed to restore IPv6 hop limit on LowTtlGuard drop");
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use super::*;

    #[test]
    fn bind_udp_socket_offload_probe_and_raii_low_ttl_restore()
    -> Result<(), Box<dyn std::error::Error>> {
        let sock = bind_udp_socket(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)),
            None,
        )?;
        let caps = probe_udp_offload_caps(&sock)?;
        assert!(caps.max_gso_segments >= 1);
        assert!(caps.gro_segments >= 1);

        let sock_ref = socket2::SockRef::from(&sock);
        let orig_ttl = sock_ref.ttl_v4()?;
        {
            let _guard = LowTtlGuard::enter(&sock, 2)?;
            assert_eq!(sock_ref.ttl_v4()?, 2);
        }
        assert_eq!(sock_ref.ttl_v4()?, orig_ttl);
        Ok(())
    }
}
