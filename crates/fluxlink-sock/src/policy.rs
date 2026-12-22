use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;

use fluxlink_proto::nat::{Candidate, CandidateKind};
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
    /// Default gateways reached through this interface, where the platform reports them.
    /// A link-local IPv6 gateway is only meaningful together with `index`. Empty does not
    /// prove that there is no default route: on Linux and Android, multipath routes and IPv4
    /// routes through an IPv6 next hop are not listed.
    pub gateways: Vec<IpAddr>,
}

/// Host-injected network policy governing interface selection, candidate filtering, and proxy behavior.
/// Both selection callbacks see the complete address snapshot, before any filtering.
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
    /// Currently allocated global unicast space, excluding documentation and benchmark ranges.
    /// This also excludes IPv4 aliases, ULA (including `MappedAddr`) and scoped addresses.
    pub const fn is_global_unicast_v6(addr: Ipv6Addr) -> bool {
        let [first, second, third, ..] = addr.segments();
        first & 0xe000 == 0x2000
            && !matches!((first, second, third), (0x2001, 0xdb8, _) | (0x2001, 2, 0))
            && !(first == 0x3fff && second < 0x1000)
    }

    /// Accepts IPv4 unicast including private LANs, but not this-network, reserved,
    /// loopback, link-local, multicast, documentation or benchmark addresses.
    /// Also rejects `192.0.0.0/29` (RFC 7335), the host-local side of a 464XLAT translator.
    pub const fn is_usable_host_v4(addr: Ipv4Addr) -> bool {
        let [first, second, third, fourth] = addr.octets();
        first != 0
            && first < 224
            && !addr.is_loopback()
            && !addr.is_link_local()
            && !addr.is_documentation()
            && !matches!((first, second), (198, 18 | 19))
            && !matches!((first, second, third, fourth), (192, 0, 0, 0..=7))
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
    local_interfaces(policy).collect()
}

/// Collects unverified Host candidates for the address returned by a bound UDP socket.
/// Wildcards expand only within their own family, as in [`crate::bind_udp_socket`].
/// For device-bound sockets, restrict the interface index through `policy` as well.
/// No reachability probe is performed; IPv6 candidates carry their required source IP.
pub fn collect_host_candidates(socket: SocketAddr, policy: &dyn NetworkPolicy) -> Vec<Candidate> {
    if socket.port() == 0 {
        return Vec::new();
    }
    host_candidates(socket, local_interfaces(policy))
}

fn host_candidates(
    socket: SocketAddr,
    interfaces: impl Iterator<Item = InterfaceInfo>,
) -> Vec<Candidate> {
    let bound = socket.ip().to_canonical();
    let mut candidates = Vec::new();
    for iface in interfaces {
        if !iface.is_up
            || iface.kind == InterfaceKind::Loopback
            || matches!(socket, SocketAddr::V6(v6) if v6.scope_id() != 0 && v6.scope_id() != iface.index)
        {
            continue;
        }
        for address in iface.addrs {
            let (ip, local_source_v6) = match address {
                InterfaceAddr::V4(v4)
                    if bound.is_ipv4() && DefaultNetworkPolicy::is_usable_host_v4(v4) =>
                {
                    (IpAddr::V4(v4), None)
                }
                InterfaceAddr::V6 { addr, flags }
                    if bound.is_ipv6()
                        && flags.is_usable_for_p2p()
                        && DefaultNetworkPolicy::is_global_unicast_v6(addr) =>
                {
                    (IpAddr::V6(addr), Some(addr))
                }
                _ => continue,
            };
            if !bound.is_unspecified() && ip != bound {
                continue;
            }
            candidates.push(Candidate {
                kind: CandidateKind::Host,
                addr: SocketAddr::new(ip, socket.port()),
                local_source_v6,
                // ICE Host type preference. Reachability is a separate observation.
                priority: 126,
                verified_reachable: false,
            });
        }
    }
    candidates.sort_unstable_by_key(|candidate| candidate.addr);
    candidates.dedup_by_key(|candidate| candidate.addr);
    candidates
}

fn local_interfaces(policy: &dyn NetworkPolicy) -> impl Iterator<Item = InterfaceInfo> {
    let interfaces = if policy.allow_native_udp() {
        netdev::get_interfaces()
    } else {
        Vec::new()
    };
    let sysfs = cfg!(target_os = "linux").then_some(Path::new("/sys/class/net"));
    interfaces
        .into_iter()
        .filter_map(move |iface| filter_interface(describe_interface(iface, sysfs), policy))
}

/// Linux `IFF_NOARP` from `<linux/if.h>`.
const IFF_NOARP: u32 = 0x80;

/// `sysfs` is the Linux `/sys/class/net` directory, or `None` on other systems.
fn describe_interface(iface: netdev::Interface, sysfs: Option<&Path>) -> InterfaceInfo {
    // A `dummy` link has no sysfs marker: Ethernet without ARP or carrier reporting.
    // An L3 `ipvlan` looks the same but has a parent device.
    let maybe_dummy = iface.if_type == InterfaceType::Ethernet
        && iface.oper_state == OperState::Unknown
        && iface.flags & IFF_NOARP != 0;
    let has_default_route = iface.default || iface.gateway.is_some();
    let is_virtual = sysfs.is_some_and(|root| {
        let link = root.join(&iface.name);
        (maybe_dummy && !has_parent(&link)) || is_virtual_link(&link, has_default_route)
    });
    let kind = if is_virtual {
        InterfaceKind::VirtualOrTunnel
    } else {
        map_interface_kind(iface.if_type)
    };
    // Many Linux drivers (cellular modems, for one) never report an operational state.
    // The kernel then requires treating a running link as usable.
    let is_up = match iface.oper_state {
        OperState::Up => true,
        OperState::Unknown => iface.is_running(),
        _ => false,
    };

    let mut addrs = Vec::with_capacity(iface.ipv4.len().saturating_add(iface.ipv6.len()));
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

    let gateways = iface.gateway.map_or_else(Vec::new, |gateway| {
        let v4 = gateway.ipv4.into_iter().map(IpAddr::V4);
        v4.chain(gateway.ipv6.into_iter().map(IpAddr::V6)).collect()
    });

    InterfaceInfo {
        index: iface.index,
        name: iface.name,
        kind,
        is_up,
        addrs,
        gateways,
    }
}

/// Linux gives bridges, TAP devices and overlays the Ethernet link type of a real NIC.
/// A bridge over hardware carries the host's own LAN address and stays physical.
/// A bare `veth` does too, because it is the only uplink inside a container. A bridge
/// over such a `veth` differs from `docker0` only by its default route. That route does
/// not clear a TAP device or overlay, because a VPN takes it over as well.
fn is_virtual_link(link: &Path, has_default_route: bool) -> bool {
    if link.join("bridge").is_dir() {
        return !has_default_route && !reaches_hardware(link);
    }
    link.join("tun_flags").exists()
        || std::fs::read_to_string(link.join("uevent")).is_ok_and(|uevent| {
            uevent.lines().any(|line| {
                matches!(
                    line,
                    "DEVTYPE=vxlan" | "DEVTYPE=geneve" | "DEVTYPE=wireguard"
                )
            })
        })
}

/// A stacked link names its parent in `iflink`; any other link names itself.
fn has_parent(link: &Path) -> bool {
    let index = |file| std::fs::read_to_string(link.join(file));
    matches!((index("iflink"), index("ifindex")), (Ok(parent), Ok(own)) if parent != own)
}

/// Follows the kernel's acyclic `lower_*` links through bonds and VLANs to a device.
fn reaches_hardware(link: &Path) -> bool {
    link.join("device").exists()
        || std::fs::read_dir(link).is_ok_and(|entries| {
            entries.flatten().any(|entry| {
                entry.file_name().as_encoded_bytes().starts_with(b"lower_")
                    && reaches_hardware(&entry.path())
            })
        })
}

fn filter_interface(mut info: InterfaceInfo, policy: &dyn NetworkPolicy) -> Option<InterfaceInfo> {
    if !policy.allow_interface(&info) {
        return None;
    }
    // Retain the original storage when all addresses pass. After the first rejection,
    // build the result separately so later callbacks still see every sibling address.
    let mut filtered: Option<Vec<InterfaceAddr>> = None;
    for (index, addr) in info.addrs.iter().enumerate() {
        if policy.allow_candidate_addr(&info, addr) {
            if let Some(accepted) = &mut filtered {
                accepted.push(*addr);
            }
        } else if filtered.is_none() {
            filtered = Some(info.addrs.get(..index)?.to_vec());
        }
    }
    if let Some(accepted) = filtered {
        info.addrs = accepted;
    }
    Some(info)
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

    fn nic(index: u32, addrs: Vec<InterfaceAddr>) -> InterfaceInfo {
        InterfaceInfo {
            index,
            name: format!("eth{index}"),
            kind: InterfaceKind::Physical,
            is_up: true,
            addrs,
            gateways: Vec::new(),
        }
    }

    /// `UP | RUNNING`, as the kernel reports for operational states `up` and `unknown`.
    const RUNNING: u32 = 0x41;

    fn link(name: &str, if_type: InterfaceType, oper_state: OperState) -> netdev::Interface {
        let mut iface = netdev::Interface::dummy();
        iface.index = 2;
        iface.name = name.into();
        iface.if_type = if_type;
        iface.oper_state = oper_state;
        iface.flags = RUNNING;
        iface
    }

    #[test]
    fn linux_virtual_ethernet_is_not_a_physical_uplink() -> Result<(), Box<dyn std::error::Error>> {
        let sysfs = std::env::temp_dir().join(format!("fluxlink-sysfs-{}", std::process::id()));
        for dir in [
            "eth0/device",
            // A container's own uplink has no device either.
            "veth0",
            // The NAS address lives on a bridge over a bonded physical NIC.
            "br0/bridge",
            "br0/lower_vnet0",
            "br0/lower_bond0/lower_eth0/device",
            "docker0/bridge",
            "docker0/lower_veth1",
            "tap0",
            "flannel.1",
        ] {
            std::fs::create_dir_all(sysfs.join(dir))?;
        }
        std::fs::write(sysfs.join("tap0/tun_flags"), "0x1002\n")?;
        std::fs::write(
            sysfs.join("flannel.1/uevent"),
            "DEVTYPE=vxlan\nINTERFACE=flannel.1\n",
        )?;
        let kinds = ["eth0", "veth0", "br0", "docker0", "tap0", "flannel.1"].map(|name| {
            let iface = link(name, InterfaceType::Ethernet, OperState::Up);
            describe_interface(iface, Some(&sysfs)).kind
        });
        let mut dummy = link("dummy0", InterfaceType::Ethernet, OperState::Unknown);
        dummy.flags = RUNNING | IFF_NOARP;
        let dummy = describe_interface(dummy, Some(&sysfs)).kind;
        std::fs::remove_dir_all(&sysfs)?;
        assert_eq!(dummy, InterfaceKind::VirtualOrTunnel);
        assert_eq!(
            kinds,
            [
                InterfaceKind::Physical,
                InterfaceKind::Physical,
                InterfaceKind::Physical,
                InterfaceKind::VirtualOrTunnel,
                InterfaceKind::VirtualOrTunnel,
                InterfaceKind::VirtualOrTunnel,
            ]
        );
        Ok(())
    }

    #[test]
    fn container_uplinks_without_hardware_stay_physical() -> Result<(), Box<dyn std::error::Error>>
    {
        let sysfs = std::env::temp_dir().join(format!("fluxlink-uplink-{}", std::process::id()));
        for dir in ["br0/bridge", "br0/lower_eth0", "ipvl0", "dummy0"] {
            std::fs::create_dir_all(sysfs.join(dir))?;
        }
        for (file, index) in [
            ("ipvl0/ifindex", "9\n"),
            ("ipvl0/iflink", "2\n"),
            ("dummy0/ifindex", "9\n"),
            ("dummy0/iflink", "9\n"),
        ] {
            std::fs::write(sysfs.join(file), index)?;
        }
        let bridge = |default| {
            let mut iface = link("br0", InterfaceType::Ethernet, OperState::Up);
            iface.default = default;
            describe_interface(iface, Some(&sysfs)).kind
        };
        let bridges = [bridge(true), bridge(false)];
        let [ipvlan, dummy] = ["ipvl0", "dummy0"].map(|name| {
            let mut iface = link(name, InterfaceType::Ethernet, OperState::Unknown);
            iface.flags = RUNNING | IFF_NOARP;
            describe_interface(iface, Some(&sysfs)).kind
        });
        std::fs::remove_dir_all(&sysfs)?;
        // Only the default route tells a container's own uplink from `docker0`.
        assert_eq!(
            bridges,
            [InterfaceKind::Physical, InterfaceKind::VirtualOrTunnel]
        );
        assert_eq!(ipvlan, InterfaceKind::Physical);
        assert_eq!(dummy, InterfaceKind::VirtualOrTunnel);
        Ok(())
    }

    #[test]
    fn a_running_link_without_driver_operstate_still_yields_candidates()
    -> Result<(), Box<dyn std::error::Error>> {
        let gather = |oper_state, flags| -> Result<_, Box<dyn std::error::Error>> {
            let mut modem = link("wwan0", InterfaceType::Wwan, oper_state);
            modem.flags = flags;
            modem.ipv4 = vec!["10.20.0.2/30".parse()?];
            let info = filter_interface(describe_interface(modem, None), &DefaultNetworkPolicy);
            Ok(host_candidates("0.0.0.0:5033".parse()?, info.into_iter()))
        };
        let candidates = gather(OperState::Unknown, RUNNING)?;
        let [candidate] = candidates.as_slice() else {
            return Err("expected the modem address".into());
        };
        assert_eq!(candidate.addr, "10.20.0.2:5033".parse()?);
        assert_eq!(gather(OperState::Unknown, 0)?, []);
        assert_eq!(gather(OperState::Down, RUNNING)?, []);
        assert_eq!(gather(OperState::Dormant, RUNNING)?, []);
        Ok(())
    }

    #[test]
    fn default_gateways_of_both_families_reach_the_host() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut nic = link("en0", InterfaceType::Ethernet, OperState::Up);
        assert_eq!(
            describe_interface(nic.clone(), None).gateways,
            [] as [IpAddr; 0]
        );
        let mut gateway = netdev::NetworkDevice::new();
        gateway.ipv4 = vec!["192.168.1.1".parse()?];
        gateway.ipv6 = vec!["fe80::1".parse()?];
        nic.gateway = Some(gateway);
        let expected: [IpAddr; 2] = ["192.168.1.1".parse()?, "fe80::1".parse()?];
        assert_eq!(describe_interface(nic, None).gateways, expected);
        Ok(())
    }

    #[test]
    fn both_policy_callbacks_can_select_by_an_unadvertised_sibling()
    -> Result<(), Box<dyn std::error::Error>> {
        struct SelectedLan;
        const GATE: InterfaceAddr = InterfaceAddr::V4(Ipv4Addr::new(10, 0, 0, 7));
        const LAN: InterfaceAddr = InterfaceAddr::V4(Ipv4Addr::new(192, 168, 1, 2));

        impl NetworkPolicy for SelectedLan {
            fn allow_interface(&self, iface: &InterfaceInfo) -> bool {
                iface.index == 2 && iface.addrs.contains(&GATE)
            }

            fn allow_candidate_addr(&self, iface: &InterfaceInfo, addr: &InterfaceAddr) -> bool {
                iface.addrs.contains(&GATE) && *addr == LAN
            }
        }

        let selected = filter_interface(nic(2, vec![GATE, LAN]), &SelectedLan)
            .ok_or("missing selected interface")?;
        assert_eq!(selected.addrs, [LAN]);
        assert!(filter_interface(nic(3, vec![GATE, LAN]), &SelectedLan).is_none());
        assert!(filter_interface(nic(2, vec![LAN]), &SelectedLan).is_none());
        let candidates = host_candidates("0.0.0.0:5032".parse()?, std::iter::once(selected));
        let [candidate] = candidates.as_slice() else {
            return Err("expected one permitted address".into());
        };
        assert_eq!(candidate.addr, "192.168.1.2:5032".parse()?);
        assert_eq!(candidate.kind, CandidateKind::Host);
        assert_eq!(candidate.local_source_v6, None);
        assert!(!candidate.verified_reachable);
        Ok(())
    }

    #[test]
    fn host_candidates_match_bound_family_source_and_interface()
    -> Result<(), Box<dyn std::error::Error>> {
        let v4 = Ipv4Addr::new(10, 0, 0, 8);
        let v6 = "2409:8a00::2".parse()?;
        let addresses = || {
            vec![
                InterfaceAddr::V4(v4),
                InterfaceAddr::V4(Ipv4Addr::new(10, 0, 0, 9)),
                InterfaceAddr::V6 {
                    addr: v6,
                    flags: Ipv6AddrFlags::TEMPORARY,
                },
            ]
        };
        let gather = |socket| {
            host_candidates(
                socket,
                [nic(2, addresses()), nic(3, addresses())].into_iter(),
            )
        };
        let ipv4 = gather("0.0.0.0:5040".parse()?);
        assert_eq!(ipv4.len(), 2);
        let locked = gather("10.0.0.8:5040".parse()?);
        let [only] = locked.as_slice() else {
            return Err("an explicit bind must select only its own address".into());
        };
        assert_eq!(only.addr, SocketAddr::from((v4, 5040)));
        assert_eq!(gather("[::ffff:10.0.0.8]:5040".parse()?), locked);
        assert_eq!(gather("10.0.0.10:5040".parse()?), []);

        let ipv6 = gather("[::]:5041".parse()?);
        let [only] = ipv6.as_slice() else {
            return Err("expected a single IPv6 candidate".into());
        };
        assert_eq!(only.addr, SocketAddr::from((v6, 5041)));
        assert_eq!(only.local_source_v6, Some(v6));
        assert!(!only.verified_reachable);
        assert_eq!(gather("[2409:8a00::3]:5041".parse()?), []);
        assert_eq!(gather("[::%4]:5041".parse()?), []);
        assert_eq!(gather("[::%3]:5041".parse()?), ipv6);
        Ok(())
    }

    #[test]
    fn unsafe_host_addresses_stay_excluded_after_permissive_filtering()
    -> Result<(), Box<dyn std::error::Error>> {
        let global = "2409:8a00::1".parse()?;
        let mut addrs = vec![
            InterfaceAddr::V4(Ipv4Addr::UNSPECIFIED),
            InterfaceAddr::V4(Ipv4Addr::LOCALHOST),
            InterfaceAddr::V4(Ipv4Addr::BROADCAST),
            InterfaceAddr::V4(Ipv4Addr::new(0, 1, 2, 3)),
            InterfaceAddr::V4(Ipv4Addr::new(169, 254, 1, 2)),
            InterfaceAddr::V4(Ipv4Addr::new(224, 0, 0, 1)),
            InterfaceAddr::V4(Ipv4Addr::new(240, 0, 0, 1)),
            InterfaceAddr::V4(Ipv4Addr::new(198, 18, 0, 1)),
            InterfaceAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            // macOS puts the 464XLAT address on the physical NIC itself.
            InterfaceAddr::V4(Ipv4Addr::new(192, 0, 0, 2)),
            InterfaceAddr::V4(Ipv4Addr::new(192, 0, 0, 7)),
        ];
        for addr in [
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "fd00:7f10::1",
            "::ffff:127.0.0.1",
            "2001:db8::1",
            "3fff::1",
        ] {
            addrs.push(InterfaceAddr::V6 {
                addr: addr.parse()?,
                flags: Ipv6AddrFlags::empty(),
            });
        }
        for flags in [
            Ipv6AddrFlags::DEPRECATED,
            Ipv6AddrFlags::TENTATIVE,
            Ipv6AddrFlags::DUPLICATED,
        ] {
            addrs.push(InterfaceAddr::V6 {
                addr: global,
                flags,
            });
        }
        let (ipv4, ipv6) = addrs
            .into_iter()
            .partition(|addr| matches!(addr, InterfaceAddr::V4(_)));
        let mut down = nic(3, vec![InterfaceAddr::V4(Ipv4Addr::new(10, 0, 0, 1))]);
        down.is_up = false;
        assert_eq!(
            host_candidates("0.0.0.0:5030".parse()?, [nic(2, ipv4), down].into_iter()),
            []
        );
        assert_eq!(
            host_candidates("[::]:5030".parse()?, std::iter::once(nic(2, ipv6))),
            []
        );
        Ok(())
    }

    #[test]
    fn default_policy_filters_virtual_ula_and_rfc8981_deprecated_ipv6()
    -> Result<(), Box<dyn std::error::Error>> {
        let policy = DefaultNetworkPolicy;

        let eth0 = InterfaceInfo {
            index: 2,
            name: String::from("eth0"),
            kind: InterfaceKind::Physical,
            is_up: true,
            addrs: Vec::new(),
            gateways: Vec::new(),
        };
        let utun = InterfaceInfo {
            index: 9,
            name: String::from("utun3"),
            kind: InterfaceKind::VirtualOrTunnel,
            is_up: true,
            addrs: Vec::new(),
            gateways: Vec::new(),
        };

        assert!(policy.allow_interface(&eth0));
        assert!(!policy.allow_interface(&utun));

        let good_v6 = InterfaceAddr::V6 {
            addr: "2409:8a00:0:1::2".parse()?,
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
            gateways: Vec::new(),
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
        Ok(())
    }

    #[test]
    fn native_udp_denial_yields_no_interfaces() -> Result<(), Box<dyn std::error::Error>> {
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
        assert_eq!(
            collect_host_candidates("0.0.0.0:5031".parse()?, &ProxyOnly),
            []
        );
        Ok(())
    }

    #[test]
    fn collect_local_interfaces_respects_default_policy_invariants()
    -> Result<(), Box<dyn std::error::Error>> {
        let ifaces = collect_local_interfaces(&DefaultNetworkPolicy);
        for iface in ifaces {
            iface
                .is_up
                .then_some(())
                .ok_or_else(|| format!("down interface returned: {}", iface.name))?;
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
        Ok(())
    }
}
