//! Answers `0x0D` NAT probes. A grant exists only while its QUIC connection lives, and is
//! bound to the address that this connection has proved by Retry. A reply goes to that very
//! address, has the length of its request, and needs the connection's exporter key. So no
//! request, forged or replayed, can direct a packet at anyone else.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::num::NonZeroU16;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant};

use fluxlink_path::nat_probe::{ProbeMode, ProbeOffer, probe_key};
use fluxlink_proto::wire::{NatProbeKind, NatProbePacket};
use noq::{Connection, SendStream};
use tokio::time::{sleep, timeout};

use crate::ServiceError;
use crate::server::{Admission, HANDSHAKE_TIMEOUT, source};

/// Longest life of a grant. A client needs a few seconds for its filtering sample.
pub(crate) const GRANT_LIFETIME: Duration = Duration::from_secs(15);
pub(crate) const MAX_GRANTS: usize = 256;
const MAX_GRANTS_PER_SOURCE: usize = 16;
/// Requests accepted under one grant. This also bounds its replay record.
const MAX_REQUESTS: usize = 32;
const RATE_WINDOW: Duration = Duration::from_secs(1);
const MAX_REPLIES: u32 = 2048;
const MAX_REPLIES_PER_SOURCE: u32 = 128;

/// The sockets that never see a client's traffic before they answer for the primary one.
pub(crate) struct Alternates {
    pub(crate) port: UdpSocket,
    pub(crate) ip: Option<UdpSocket>,
}

struct Grant {
    id: u64,
    key: [u8; 32],
    /// Every accepted challenge. The request limit makes this a complete replay window.
    seen: Vec<u64>,
    port_sends: u8,
    ip_sends: u8,
}

/// Replies in the current window. Sources are counted only after authentication, so the
/// map cannot outgrow the global limit.
#[derive(Default)]
struct Rate {
    window: Option<Instant>,
    total: u32,
    sources: HashMap<IpAddr, u32>,
}

impl Rate {
    fn admit(&mut self, source: IpAddr, now: Instant) -> bool {
        if self
            .window
            .is_none_or(|start| now.saturating_duration_since(start) >= RATE_WINDOW)
        {
            self.window = Some(now);
            self.total = 0;
            self.sources.clear();
        }
        if self.total >= MAX_REPLIES {
            return false;
        }
        let count = self.sources.entry(source).or_default();
        if *count >= MAX_REPLIES_PER_SOURCE {
            return false;
        }
        *count = count.saturating_add(1);
        self.total = self.total.saturating_add(1);
        true
    }
}

#[derive(Default)]
struct State {
    grants: HashMap<SocketAddr, Grant>,
    rate: Rate,
    last_id: u64,
}

#[derive(Default)]
pub(crate) struct Probes {
    state: Mutex<State>,
    /// Empty in a service without a probe listener. It then only reports observed addresses.
    pub(crate) alternates: OnceLock<Alternates>,
}

/// Removes its grant on drop, unless a newer connection from the address has replaced it.
pub(crate) struct Lease {
    probes: Arc<Probes>,
    addr: SocketAddr,
    id: u64,
}

impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut state) = self.probes.state.lock()
            && state
                .grants
                .get(&self.addr)
                .is_some_and(|grant| grant.id == self.id)
        {
            state.grants.remove(&self.addr);
        }
    }
}

/// One spelling per client, whatever the family of the receiving socket.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

/// Spells `client` for a socket of the given family. `None` if that socket cannot reach it.
fn spelled(client: SocketAddr, ipv6: bool) -> Option<SocketAddr> {
    if client.is_ipv6() == ipv6 {
        return Some(client);
    }
    match client.ip().to_canonical() {
        IpAddr::V4(ip) if ipv6 => Some(SocketAddr::new(ip.to_ipv6_mapped().into(), client.port())),
        ip @ IpAddr::V4(_) => Some(SocketAddr::new(ip, client.port())),
        IpAddr::V6(_) => None,
    }
}

/// Serves one probe connection. Only the primary listener hands out grants: replies from
/// the alternate sockets mean nothing to a client that has contacted them.
pub(crate) async fn serve(
    probes: &Arc<Probes>,
    connection: &Connection,
    addr: SocketAddr,
    admission: Admission,
    send: &mut SendStream,
    mode: ProbeMode,
    primary: bool,
) -> Result<(), ServiceError> {
    let lease = match mode {
        ProbeMode::Observe => None,
        ProbeMode::Filter if primary => {
            let key = probe_key(connection)?;
            Some(probes.grant(addr, key).ok_or(ServiceError::Unavailable)?)
        }
        ProbeMode::Filter => return Err(ServiceError::Rejected),
    };
    let offer = probes.offer(addr).encode();
    timeout(HANDSHAKE_TIMEOUT, async {
        send.write_all(&offer)
            .await
            .map_err(|_| ServiceError::Transport)?;
        send.finish().map_err(|_| ServiceError::Transport)?;
        // The client may leave as soon as it has read the offer.
        let _delivered = send.stopped().await;
        Ok::<_, ServiceError>(())
    })
    .await
    .map_err(|_| ServiceError::Timeout)??;
    let Some(_lease) = lease else {
        return Ok(());
    };
    // Grants have their own limits.
    drop(admission);
    tokio::select! {
        _ = connection.closed() => Ok(()),
        () = sleep(GRANT_LIFETIME) => Ok(()),
        // This also fails once the connection closes. Only another stream is a violation.
        extra = connection.accept_bi() => extra.map_or(Ok(()), |_| Err(ServiceError::Rejected)),
    }
}

impl Probes {
    pub(crate) fn offer(&self, observed: SocketAddr) -> ProbeOffer {
        let alternates = self.alternates.get();
        ProbeOffer {
            observed,
            alternate_port: alternates
                .and_then(|a| a.port.local_addr().ok())
                .and_then(|addr| NonZeroU16::new(addr.port())),
            alternate_ip: alternates.and_then(|a| a.ip.as_ref()?.local_addr().ok()),
        }
    }

    /// `addr` must be the validated remote address of the connection that exported `key`.
    /// `None` when the table or the source's share of it is full.
    pub(crate) fn grant(self: &Arc<Self>, addr: SocketAddr, key: [u8; 32]) -> Option<Lease> {
        let addr = canonical(addr);
        let mut state = self.state.lock().ok()?;
        if !state.grants.contains_key(&addr) {
            let origin = source(addr);
            let shared = state
                .grants
                .keys()
                .filter(|other| source(**other) == origin)
                .count();
            if state.grants.len() >= MAX_GRANTS || shared >= MAX_GRANTS_PER_SOURCE {
                return None;
            }
        }
        let id = state.last_id.checked_add(1)?;
        state.last_id = id;
        state.grants.insert(
            addr,
            Grant {
                id,
                key,
                seen: Vec::new(),
                port_sends: 0,
                ip_sends: 0,
            },
        );
        Some(Lease {
            probes: Arc::clone(self),
            addr,
            id,
        })
    }

    /// Whether the datagram from `src` earned a reply. Every refusal is silent.
    pub(crate) fn answer(
        &self,
        primary: &UdpSocket,
        src: SocketAddr,
        frame: &[u8],
        now: Instant,
    ) -> bool {
        let Ok(request) = NatProbePacket::decode(frame) else {
            return false;
        };
        let Ok(mut state) = self.state.lock() else {
            return false;
        };
        let State { grants, rate, .. } = &mut *state;
        let Some(grant) = grants.get_mut(&canonical(src)) else {
            return false;
        };
        if !request.verify_auth_tag(&grant.key)
            || grant.seen.len() >= MAX_REQUESTS
            || grant.seen.contains(&request.challenge)
        {
            return false;
        }
        let alternates = self.alternates.get();
        let (reply, socket, count) = match NatProbeKind::from_flags(request.flags) {
            Some(NatProbeKind::RequestReport) => (
                NatProbeKind::Report {
                    port_sends: grant.port_sends,
                    ip_sends: grant.ip_sends,
                },
                Some(primary),
                None,
            ),
            Some(NatProbeKind::RequestAlternatePort) => (
                NatProbeKind::AlternatePort,
                alternates.map(|a| &a.port),
                Some(&mut grant.port_sends),
            ),
            Some(NatProbeKind::RequestAlternateIp) => (
                NatProbeKind::AlternateIp,
                alternates.and_then(|a| a.ip.as_ref()),
                Some(&mut grant.ip_sends),
            ),
            _ => return false,
        };
        let Some(socket) = socket else {
            return false;
        };
        if !rate.admit(source(src), now) {
            return false;
        }
        grant.seen.push(request.challenge);
        let packet =
            NatProbePacket::new_authenticated(&grant.key, reply.flags(), request.challenge)
                .encode();
        let sent = socket
            .local_addr()
            .ok()
            .and_then(|local| spelled(src, local.is_ipv6()))
            .is_some_and(|dst| {
                socket
                    .send_to(&packet, dst)
                    .is_ok_and(|n| n == packet.len())
            });
        if let Some(count) = count
            && sent
        {
            *count = count.saturating_add(1);
        }
        sent
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
    const KEY: [u8; 32] = [7; 32];

    fn udp() -> Test<UdpSocket> {
        let socket = UdpSocket::bind("127.0.0.1:0")?;
        socket.set_read_timeout(Some(Duration::from_secs(4)))?;
        Ok(socket)
    }

    struct Bench {
        probes: Arc<Probes>,
        primary: UdpSocket,
        port: SocketAddr,
        ip: SocketAddr,
        now: Instant,
        challenge: u64,
    }

    impl Bench {
        fn new() -> Test<Self> {
            let (port, ip) = (udp()?, udp()?);
            Ok(Self {
                primary: udp()?,
                port: port.local_addr()?,
                ip: ip.local_addr()?,
                probes: Arc::new(Probes {
                    alternates: OnceLock::from(Alternates { port, ip: Some(ip) }),
                    ..Probes::default()
                }),
                now: Instant::now(),
                challenge: 0,
            })
        }

        fn request(&mut self, kind: NatProbeKind) -> [u8; 20] {
            self.challenge += 1;
            NatProbePacket::new_authenticated(&KEY, kind.flags(), self.challenge).encode()
        }

        fn answer(&self, src: SocketAddr, frame: &[u8]) -> bool {
            self.probes.answer(&self.primary, src, frame, self.now)
        }

        fn ask(&mut self, src: SocketAddr, kind: NatProbeKind) -> bool {
            let frame = self.request(kind);
            self.answer(src, &frame)
        }
    }

    fn received(socket: &UdpSocket) -> Test<(SocketAddr, NatProbePacket)> {
        let mut buf = [0; 64];
        let (len, src) = socket.recv_from(&mut buf)?;
        let frame = buf.get(..len).ok_or("oversized datagram")?;
        Ok((src, NatProbePacket::decode(frame)?))
    }

    /// Loopback delivers in order: anything sent earlier would arrive before the marker.
    fn assert_silent(socket: &UdpSocket) -> Test {
        let marker = udp()?;
        marker.send_to(b"marker", socket.local_addr()?)?;
        let mut buf = [0; 64];
        let (len, src) = socket.recv_from(&mut buf)?;
        assert_eq!(src, marker.local_addr()?);
        assert_eq!(buf.get(..len), Some(b"marker".as_slice()));
        Ok(())
    }

    #[test]
    fn each_request_is_answered_once_from_the_socket_it_names() -> Test {
        let mut bench = Bench::new()?;
        let client = udp()?;
        let addr = client.local_addr()?;
        let _lease = bench.probes.grant(addr, KEY).ok_or("no grant")?;
        for (kind, source, reply) in [
            (
                NatProbeKind::RequestAlternatePort,
                bench.port,
                NatProbeKind::AlternatePort,
            ),
            (
                NatProbeKind::RequestAlternateIp,
                bench.ip,
                NatProbeKind::AlternateIp,
            ),
            (
                NatProbeKind::RequestAlternateIp,
                bench.ip,
                NatProbeKind::AlternateIp,
            ),
            (
                NatProbeKind::RequestReport,
                bench.primary.local_addr()?,
                NatProbeKind::Report {
                    port_sends: 1,
                    ip_sends: 2,
                },
            ),
        ] {
            let frame = bench.request(kind);
            assert!(bench.answer(addr, &frame));
            let (src, packet) = received(&client)?;
            assert_eq!(src, source);
            assert_eq!(packet.challenge, bench.challenge);
            assert_eq!(NatProbeKind::from_flags(packet.flags), Some(reply));
            assert!(packet.verify_auth_tag(&KEY));
            // Neither a replay nor a reflected reply is a request.
            assert!(!bench.answer(addr, &frame));
            assert!(!bench.answer(addr, &packet.encode()));
            assert_silent(&client)?;
        }
        Ok(())
    }

    #[test]
    fn unauthenticated_and_spoofed_requests_reach_nobody() -> Test {
        let mut bench = Bench::new()?;
        let (client, third) = (udp()?, udp()?);
        let (addr, victim) = (client.local_addr()?, third.local_addr()?);
        let kind = NatProbeKind::RequestAlternatePort;
        assert!(!bench.ask(addr, kind));
        let lease = bench.probes.grant(addr, KEY).ok_or("no grant")?;
        // The key is right, but the victim's address never completed a handshake.
        assert!(!bench.ask(victim, kind));
        let forged = NatProbePacket::new_authenticated(&[8; 32], kind.flags(), 1).encode();
        assert!(!bench.answer(addr, &forged));
        assert!(!bench.ask(addr, NatProbeKind::Hairpin));
        let frame = bench.request(kind);
        for len in [0, 1, 19] {
            assert!(!bench.answer(addr, frame.get(..len).ok_or("frame")?));
        }
        // A client on a dual-stack socket has the same address in its mapped form.
        let SocketAddr::V4(v4) = addr else {
            return Err("expected IPv4".into());
        };
        let mapped = SocketAddr::new(v4.ip().to_ipv6_mapped().into(), v4.port());
        assert!(bench.answer(mapped, &frame));
        assert_eq!(received(&client)?.0, bench.port);
        drop(lease);
        assert!(!bench.ask(addr, kind));
        assert_silent(&client)?;
        assert_silent(&third)?;
        Ok(())
    }

    #[test]
    fn grants_and_replies_are_limited_per_connection_source_and_service() -> Test {
        let mut bench = Bench::new()?;
        let kind = NatProbeKind::RequestReport;
        let mut leases = Vec::new();
        let clients = (0..MAX_GRANTS_PER_SOURCE)
            .map(|_| udp())
            .collect::<Test<Vec<_>>>()?;
        for client in &clients {
            let lease = bench.probes.grant(client.local_addr()?, KEY);
            leases.push(lease.ok_or("refused early")?);
        }
        let extra = udp()?.local_addr()?;
        assert!(bench.probes.grant(extra, KEY).is_none());
        // One /64 is one source, and another source still has room.
        assert!(bench.probes.grant("192.0.2.1:1".parse()?, KEY).is_some());

        let mut answered = 0;
        for client in &clients {
            let addr = client.local_addr()?;
            let replies = (0..=MAX_REQUESTS).filter(|_| bench.ask(addr, kind)).count();
            assert!(replies <= MAX_REQUESTS);
            answered += replies;
        }
        assert_eq!(answered, usize::try_from(MAX_REPLIES_PER_SOURCE)?);
        // The next window admits those that still have requests left.
        bench.now += RATE_WINDOW;
        let last = clients.last().ok_or("no client")?.local_addr()?;
        assert!(bench.ask(last, kind));
        let first = clients.first().ok_or("no client")?.local_addr()?;
        assert!(!bench.ask(first, kind));

        let mut rate = Rate::default();
        let admitted = (0..=MAX_REPLIES)
            .filter(|i| rate.admit(IpAddr::V4((*i).into()), bench.now))
            .count();
        assert_eq!(admitted, usize::try_from(MAX_REPLIES)?);
        Ok(())
    }

    #[test]
    fn an_old_lease_cannot_revoke_its_successor() -> Test {
        let mut bench = Bench::new()?;
        let addr = udp()?.local_addr()?;
        let old = bench.probes.grant(addr, [1; 32]).ok_or("no grant")?;
        let new = bench.probes.grant(addr, KEY).ok_or("no grant")?;
        drop(old);
        assert!(bench.ask(addr, NatProbeKind::RequestReport));
        drop(new);
        let state = bench.probes.state.lock().map_err(|_| "state")?;
        assert!(state.grants.is_empty());
        Ok(())
    }
}
