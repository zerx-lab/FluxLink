use std::net::{Ipv4Addr, Ipv6Addr};

use netdev::interface::state::OperState;
use netdev::interface::types::InterfaceType;

/// Classification of a local OS network interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceKind {
    /// Physical wired or wireless NIC (Ethernet, Wi-Fi, Cellular).
    Physical,
    /// Host loopback interface (`lo` / `lo0`).
    Loopback,
    /// Virtual, VPN, TUN/TAP, Docker bridge, or proxy interface.
    VirtualOrTunnel,
    /// Unclassified interface type.
    Unknown,
}

/// RFC 8981 / OS IPv6 address lifecycle flags exposed by `netdev`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Ipv6AddrFlags(u8);

impl Ipv6AddrFlags {
    /// RFC 8981 deprecated temporary address (must not be used for new P2P outbound sockets).
    pub const DEPRECATED: Self = Self(1 << 0);
    /// Address still undergoing Duplicate Address Detection (DAD).
    pub const TENTATIVE: Self = Self(1 << 1);
    /// Address detected as duplicated on link.
    pub const DUPLICATED: Self = Self(1 << 2);
    /// RFC 8981 temporary privacy address (usable when not deprecated/tentative/duplicated).
    pub const TEMPORARY: Self = Self(1 << 3);

    /// Empty flag set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Returns `true` if all bits in `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if the IPv6 address is eligible for candidate gathering and source locking.
    pub const fn is_usable_for_p2p(self) -> bool {
        !self.contains(Self::DEPRECATED)
            && !self.contains(Self::TENTATIVE)
            && !self.contains(Self::DUPLICATED)
    }
}

/// Single IP address configured on an OS interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum InterfaceAddr {
    /// IPv4 interface address.
    V4(Ipv4Addr),
    /// IPv6 interface address with RFC 8981 lifecycle flags.
    V6 {
        /// IPv6 address.
        addr: Ipv6Addr,
        /// Lifecycle flags.
        flags: Ipv6AddrFlags,
    },
}

/// Snapshot metadata of a local network interface evaluated by [`NetworkPolicy`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    /// OS interface index (`ifindex`) used for non-root socket binding (`SO_BINDTOIFINDEX` / `IP_BOUND_IF`).
    pub index: u32,
    /// OS interface name (e.g. `en0`, `eth0`, `utun3`).
    pub name: String,
    /// Interface kind classification.
    pub kind: InterfaceKind,
    /// Whether the interface is administratively and operationally up.
    pub is_up: bool,
    /// Addresses assigned to this interface.
    pub addrs: Vec<InterfaceAddr>,
}

/// Host-injected network policy governing interface selection, candidate filtering, and proxy behavior.
pub trait NetworkPolicy: Send + Sync {
    /// Returns `true` if `iface` is permitted for `FluxLink` socket binding and candidate gathering.
    fn allow_interface(&self, iface: &InterfaceInfo) -> bool;

    /// Returns `true` if `addr` on `iface` is eligible to be advertised as a Host candidate.
    fn allow_candidate_addr(&self, iface: &InterfaceInfo, addr: &InterfaceAddr) -> bool;

    /// Returns `true` if the host directs `FluxLink` to avoid direct connections when an enterprise proxy is active.
    fn proxy_environment_active(&self) -> bool {
        false
    }

    /// Whether the host permits native UDP (candidate collection, direct QUIC, and UDP relay).
    /// This describes permission, independently of observed UDP reachability.
    fn allow_native_udp(&self) -> bool {
        !self.proxy_environment_active()
    }
}

/// Conservative default [`NetworkPolicy`] filtering loopback, virtual/TUN interfaces,
/// non-global/ULA/link-local IPv6, and RFC 8981 deprecated/tentative/duplicated addresses.
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultNetworkPolicy;

impl DefaultNetworkPolicy {
    /// Checks whether an IPv6 address is a usable global unicast address (excluding loopback,
    /// unspecified, link-local `fe80::/10`, ULA `fc00::/7`, and multicast).
    pub const fn is_global_unicast_v6(addr: Ipv6Addr) -> bool {
        if addr.is_loopback() || addr.is_unspecified() || addr.is_multicast() {
            return false;
        }
        let [seg0, ..] = addr.segments();
        let is_link_local = (seg0 & 0xFFC0) == 0xFE80;
        let is_ula = (seg0 & 0xFE00) == 0xFC00;
        !is_link_local && !is_ula
    }

    /// Checks whether an IPv4 address is eligible as a Host candidate (excludes loopback,
    /// unspecified, link-local `169.254.0.0/16`, broadcast, and multicast).
    pub const fn is_usable_host_v4(addr: Ipv4Addr) -> bool {
        !addr.is_loopback()
            && !addr.is_unspecified()
            && !addr.is_link_local()
            && !addr.is_broadcast()
            && !addr.is_multicast()
    }
}

impl NetworkPolicy for DefaultNetworkPolicy {
    fn allow_interface(&self, iface: &InterfaceInfo) -> bool {
        iface.is_up && matches!(iface.kind, InterfaceKind::Physical)
    }

    fn allow_candidate_addr(&self, iface: &InterfaceInfo, addr: &InterfaceAddr) -> bool {
        if !self.allow_interface(iface) {
            return false;
        }
        match *addr {
            InterfaceAddr::V4(v4) => Self::is_usable_host_v4(v4),
            InterfaceAddr::V6 { addr: v6, flags } => {
                flags.is_usable_for_p2p() && Self::is_global_unicast_v6(v6)
            }
        }
    }
}

/// Enumerates local OS network interfaces via `netdev` (preserving RFC 8981 IPv6 flags)
/// and filters interfaces and addresses through `policy`.
pub fn collect_local_interfaces(policy: &dyn NetworkPolicy) -> Vec<InterfaceInfo> {
    if !policy.allow_native_udp() {
        return Vec::new();
    }

    netdev::get_interfaces()
        .into_iter()
        .filter_map(|iface| {
            let kind = map_interface_kind(iface.if_type);
            let is_up = matches!(iface.oper_state, OperState::Up);

            let mut addrs = Vec::with_capacity(iface.ipv4.len() + iface.ipv6.len());
            for net in iface.ipv4 {
                addrs.push(InterfaceAddr::V4(net.addr()));
            }
            for (idx, net) in iface.ipv6.into_iter().enumerate() {
                let raw_flags = iface.ipv6_addr_flags.get(idx).copied().unwrap_or_default();
                addrs.push(InterfaceAddr::V6 {
                    addr: net.addr(),
                    flags: map_ipv6_flags(raw_flags),
                });
            }

            let mut info = InterfaceInfo {
                index: iface.index,
                name: iface.name,
                kind,
                is_up,
                addrs: Vec::new(),
            };
            if !policy.allow_interface(&info) {
                return None;
            }
            info.addrs = addrs
                .into_iter()
                .filter(|addr| policy.allow_candidate_addr(&info, addr))
                .collect();
            Some(info)
        })
        .collect()
}

const fn map_interface_kind(kind: InterfaceType) -> InterfaceKind {
    match kind {
        InterfaceType::Ethernet
        | InterfaceType::FastEthernetT
        | InterfaceType::FastEthernetFx
        | InterfaceType::GigabitEthernet
        | InterfaceType::Wireless80211
        | InterfaceType::Wwan
        | InterfaceType::Wwanpp
        | InterfaceType::Wwanpp2 => InterfaceKind::Physical,
        InterfaceType::Loopback => InterfaceKind::Loopback,
        InterfaceType::Tunnel
        | InterfaceType::ProprietaryVirtual
        | InterfaceType::Bridge
        | InterfaceType::Ppp => InterfaceKind::VirtualOrTunnel,
        _ => InterfaceKind::Unknown,
    }
}

const fn map_ipv6_flags(flags: netdev::interface::ipv6_addr_flags::Ipv6AddrFlags) -> Ipv6AddrFlags {
    let mut out = Ipv6AddrFlags::empty();
    if flags.deprecated {
        out = out.union(Ipv6AddrFlags::DEPRECATED);
    }
    if flags.tentative {
        out = out.union(Ipv6AddrFlags::TENTATIVE);
    }
    if flags.duplicated {
        out = out.union(Ipv6AddrFlags::DUPLICATED);
    }
    if flags.temporary {
        out = out.union(Ipv6AddrFlags::TEMPORARY);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_policy_filters_virtual_ula_and_rfc8981_deprecated_ipv6() {
        let policy = DefaultNetworkPolicy;

        let eth0 = InterfaceInfo {
            index: 2,
            name: String::from("eth0"),
            kind: InterfaceKind::Physical,
            is_up: true,
            addrs: Vec::new(),
        };
        let utun = InterfaceInfo {
            index: 9,
            name: String::from("utun3"),
            kind: InterfaceKind::VirtualOrTunnel,
            is_up: true,
            addrs: Vec::new(),
        };

        assert!(policy.allow_interface(&eth0));
        assert!(!policy.allow_interface(&utun));

        let good_v6 = InterfaceAddr::V6 {
            addr: Ipv6Addr::new(0x2409, 0x8a00, 0, 1, 0, 0, 0, 2),
            flags: Ipv6AddrFlags::TEMPORARY,
        };
        let deprecated_v6 = InterfaceAddr::V6 {
            addr: Ipv6Addr::new(0x2409, 0x8a00, 0, 1, 0, 0, 0, 3),
            flags: Ipv6AddrFlags::DEPRECATED.union(Ipv6AddrFlags::TEMPORARY),
        };
        let ula_v6 = InterfaceAddr::V6 {
            addr: Ipv6Addr::new(0xfd12, 0x3456, 0, 1, 0, 0, 0, 1),
            flags: Ipv6AddrFlags::empty(),
        };

        assert!(policy.allow_candidate_addr(&eth0, &good_v6));
        assert!(!policy.allow_candidate_addr(&eth0, &deprecated_v6));
        assert!(!policy.allow_candidate_addr(&eth0, &ula_v6));
        assert!(!policy.allow_candidate_addr(&utun, &good_v6));

        // Unclassified, loopback and down interfaces are never candidate sources.
        let variant = |kind, is_up| InterfaceInfo {
            index: 2,
            name: String::from("eth0"),
            kind,
            is_up,
            addrs: Vec::new(),
        };
        for kind in [
            InterfaceKind::Unknown,
            InterfaceKind::Loopback,
            InterfaceKind::VirtualOrTunnel,
        ] {
            let other = variant(kind, true);
            assert!(!policy.allow_interface(&other));
            assert!(!policy.allow_candidate_addr(&other, &good_v6));
        }
        let down = variant(InterfaceKind::Physical, false);
        assert!(!policy.allow_interface(&down));
        assert!(!policy.allow_candidate_addr(&down, &good_v6));

        // IPv4 loopback, link-local and broadcast addresses are not Host candidates.
        for v4 in [
            Ipv4Addr::LOCALHOST,
            Ipv4Addr::new(169, 254, 10, 1),
            Ipv4Addr::BROADCAST,
            Ipv4Addr::UNSPECIFIED,
        ] {
            assert!(!policy.allow_candidate_addr(&eth0, &InterfaceAddr::V4(v4)));
        }
        assert!(
            policy.allow_candidate_addr(&eth0, &InterfaceAddr::V4(Ipv4Addr::new(192, 168, 1, 20)))
        );

        // Tentative and duplicated IPv6 addresses are excluded even when otherwise global.
        for flags in [Ipv6AddrFlags::TENTATIVE, Ipv6AddrFlags::DUPLICATED] {
            assert!(!policy.allow_candidate_addr(
                &eth0,
                &InterfaceAddr::V6 {
                    addr: Ipv6Addr::new(0x2409, 0x8a00, 0, 1, 0, 0, 0, 4),
                    flags,
                }
            ));
        }
    }

    #[test]
    fn native_udp_denial_yields_no_interfaces() {
        struct ProxyOnly;

        impl NetworkPolicy for ProxyOnly {
            fn allow_interface(&self, _iface: &InterfaceInfo) -> bool {
                true
            }

            fn allow_candidate_addr(&self, _iface: &InterfaceInfo, _addr: &InterfaceAddr) -> bool {
                true
            }

            fn proxy_environment_active(&self) -> bool {
                true
            }
        }

        assert!(!ProxyOnly.allow_native_udp());
        assert_eq!(
            collect_local_interfaces(&ProxyOnly),
            [] as [InterfaceInfo; 0]
        );
    }

    #[test]
    fn collect_local_interfaces_respects_default_policy_invariants() {
        let ifaces = collect_local_interfaces(&DefaultNetworkPolicy);
        for iface in ifaces {
            assert!(iface.is_up);
            assert_eq!(iface.kind, InterfaceKind::Physical);
            for addr in iface.addrs {
                match addr {
                    InterfaceAddr::V4(v4) => assert!(DefaultNetworkPolicy::is_usable_host_v4(v4)),
                    InterfaceAddr::V6 { addr: v6, flags } => {
                        assert!(flags.is_usable_for_p2p());
                        assert!(DefaultNetworkPolicy::is_global_unicast_v6(v6));
                    }
                }
            }
        }
    }
}
