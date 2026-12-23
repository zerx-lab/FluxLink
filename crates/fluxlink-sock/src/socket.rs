use std::net::{SocketAddr, UdpSocket};
use std::num::NonZeroU32;
use std::sync::{Mutex, MutexGuard};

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

/// Turns receive coalescing (URO) on or off where the platform leaves it to the application.
///
/// Only Windows does: `noq-udp` keeps URO off there because some systems merge datagrams
/// without reporting their size (quinn#2041). Check every batch with
/// [`crate::BatchDetector`] while it is on. Returns `false` on other platforms, whose socket
/// keeps the default of `noq-udp`.
#[cfg(windows)]
pub fn set_receive_coalescing(socket: &UdpSocket, enable: bool) -> std::io::Result<bool> {
    UdpSocketState::new(UdpSockRef::from(socket))?.set_gro(UdpSockRef::from(socket), enable)?;
    Ok(true)
}

/// Turns receive coalescing (URO) on or off where the platform leaves it to the application.
///
/// Only Windows does. This platform keeps the default of `noq-udp`, so nothing changes and the
/// result is always `false`.
#[cfg(not(windows))]
pub fn set_receive_coalescing(_socket: &UdpSocket, _enable: bool) -> std::io::Result<bool> {
    Ok(false)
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
        bind_to_interface_index(&sock, local_addr, non_zero)?;
    }

    sock.bind(&SockAddr::from(local_addr))?;
    Ok(sock.into())
}

/// Whether `socket` is an IPv6 socket that cannot reach IPv4 addresses.
pub fn is_ipv6_only(socket: &UdpSocket) -> std::io::Result<bool> {
    Ok(socket.local_addr()?.is_ipv6() && socket2::SockRef::from(socket).only_v6()?)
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
    local_addr: std::net::SocketAddr,
    ifindex: NonZeroU32,
) -> Result<(), SockError> {
    if local_addr.is_ipv6() {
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
    local_addr: std::net::SocketAddr,
    _ifindex: NonZeroU32,
) -> Result<(), SockError> {
    Err(SockError::UnsupportedInterfaceBinding { local_addr })
}

#[derive(Debug, Clone, Copy)]
enum SavedHopLimit {
    V4(u32),
    V6(u32),
}

/// Process-wide mutex serializing low-TTL warmups.
///
/// The hop limit is a socket-wide setting, so two overlapping guards (or a guard held while the
/// QUIC stack sends on the same socket) would leak a low TTL onto regular traffic and could
/// restore it in the wrong order. Holding this lock for the guard's lifetime makes overlapping
/// and nested guards impossible: `enter` fails with [`SockError::LowTtlGuardBusy`] instead.
static LOW_TTL_LOCK: Mutex<()> = Mutex::new(());

/// RAII serial low-TTL warmup guard for one UDP socket.
///
/// The guard holds the process-wide low-TTL lock, so it is not `Send` and cannot
/// be held across `.await` in a spawned task. Prefer a dedicated warmup socket: while a guard is
/// alive every datagram sent on `socket` — including QUIC ACKs and retransmissions — carries
/// `low_ttl` and is dropped by distant routers.
#[derive(Debug)]
pub struct LowTtlGuard<'a> {
    socket: &'a UdpSocket,
    saved: SavedHopLimit,
    _lock: MutexGuard<'static, ()>,
}

impl<'a> LowTtlGuard<'a> {
    /// Temporarily sets `low_ttl` on `socket` (IPv4 `IP_TTL` or IPv6 `IPV6_UNICAST_HOPS`),
    /// returning a guard that restores the original hop limit on drop.
    ///
    /// Fails with [`SockError::LowTtlGuardBusy`] while another guard is alive.
    pub fn enter(socket: &'a UdpSocket, low_ttl: u32) -> Result<Self, SockError> {
        let lock = LOW_TTL_LOCK.try_lock().or_else(|error| match error {
            std::sync::TryLockError::Poisoned(poison) => Ok(poison.into_inner()),
            std::sync::TryLockError::WouldBlock => Err(SockError::LowTtlGuardBusy),
        })?;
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
        Ok(Self {
            socket,
            saved,
            _lock: lock,
        })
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
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};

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
            // Overlapping guards would restore the hop limit in the wrong order.
            assert!(matches!(
                LowTtlGuard::enter(&sock, 3),
                Err(SockError::LowTtlGuardBusy)
            ));
        }
        assert_eq!(sock_ref.ttl_v4()?, orig_ttl);

        let v6_sock = bind_udp_socket(
            SocketAddr::V6(SocketAddrV6::new(Ipv6Addr::LOCALHOST, 0, 0, 0)),
            None,
        )?;
        let v6_ref = socket2::SockRef::from(&v6_sock);
        let orig_hops = v6_ref.unicast_hops_v6()?;
        {
            let _guard = LowTtlGuard::enter(&v6_sock, 2)?;
            assert_eq!(v6_ref.unicast_hops_v6()?, 2);
        }
        assert_eq!(v6_ref.unicast_hops_v6()?, orig_hops);
        Ok(())
    }
}
