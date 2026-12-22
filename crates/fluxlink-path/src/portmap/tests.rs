use std::collections::{HashMap, VecDeque};
use std::future::pending;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Mutex, mpsc};
use std::time::{Duration, Instant, SystemTime};

use igd_next::SearchError;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{oneshot, watch};

use super::{
    ActiveLeases, Backend, Gateway, GatewayBackend, GatewayIpVersion, GatewayMapping,
    GatewayPortMapper, Grant, IgdService, PortMapDiscoveryConfig, PortMapError, Tokio,
    gateway_restarted, map_igd, next_wait, public_endpoint, search_ipv6_firewall_gateway,
    validate_request,
};
use crate::{PathError, PortMapper, PortMappingProtocol, PortMappingRequest};

type TestResult = Result<(), Box<dyn std::error::Error>>;

#[test]
fn portmap_discovery_config_builds_igd_and_crab_nat_options()
-> Result<(), Box<dyn std::error::Error>> {
    let cfg = PortMapDiscoveryConfig {
        ip_version: GatewayIpVersion::V6,
        ..PortMapDiscoveryConfig::default()
    };
    let igd_opts = cfg.to_igd_search_options();
    assert_eq!(igd_opts.gateway_ip_version, GatewayIpVersion::V6);
    let igd_timeout = igd_opts.timeout.ok_or("search must be bounded")?;
    assert_eq!(igd_timeout, Duration::from_secs(2));
    let nat_opts = cfg.to_crab_nat_options();
    assert_eq!(
        nat_opts.lifetime_seconds,
        Some(crab_nat::RECOMMENDED_MAPPING_LIFETIME_SECONDS)
    );
    Ok(())
}

#[test]
fn nat_pmp_and_pcp_retries_end_within_the_discovery_timeout()
-> Result<(), Box<dyn std::error::Error>> {
    for timeout in [Duration::from_secs(2), Duration::from_millis(300)] {
        let config = PortMapDiscoveryConfig {
            timeout,
            ..PortMapDiscoveryConfig::default()
        };
        let timing = config
            .to_crab_nat_options()
            .timeout_config
            .ok_or("library default timing ignores the discovery timeout")?;
        assert!(!timing.initial_timeout.is_zero());
        // PCP stretches every wait by up to 5% and doubles the stretched value.
        let mut wait = timing.initial_timeout.mul_f64(1.05);
        let mut total = wait;
        for _ in 0..timing.max_retries {
            wait = wait.mul_f64(2.0 * 1.05);
            total = total.saturating_add(wait);
        }
        assert!(total <= timeout, "{total:?} exceeds {timeout:?}");
    }
    Ok(())
}

#[test]
fn ipv6_search_uses_link_local_multicast_on_the_configured_interface() -> TestResult {
    let config = PortMapDiscoveryConfig {
        ip_version: GatewayIpVersion::V6,
        scope_id: 7,
        ..PortMapDiscoveryConfig::default()
    };
    let options = config.to_igd_search_options();
    assert_eq!(options.bind_addr.ip(), IpAddr::V6(Ipv6Addr::UNSPECIFIED));
    let SocketAddr::V6(target) = options.broadcast_address else {
        return Err("IPv6 discovery targets an IPv4 group".into());
    };
    assert_eq!(*target.ip(), igd_next::IPV6_SSDP_LINK_LOCAL);
    assert_eq!((target.port(), target.scope_id()), (1900, 7));
    // The SSRF guard of `igd-next` must keep comparing LOCATION with the responder.
    assert_eq!(options.allowed_gateway_ips, Vec::<IpAddr>::new());
    Ok(())
}

// ---- Worker, against a scripted backend ----

const PATIENCE: Duration = Duration::from_secs(4);
const HOUR: Duration = Duration::from_hours(1);

enum Answer {
    Grant(u16, Duration),
    Fail,
    /// Grants the port once the test says so.
    Late(oneshot::Receiver<()>, u16),
}

#[derive(Debug, PartialEq, Eq)]
enum Event {
    Map,
    Renew(u16),
    Unmap(u16),
}

/// An exhausted script never answers, like an unreachable gateway.
struct Scripted {
    maps: Mutex<VecDeque<Answer>>,
    renewals: Mutex<VecDeque<Answer>>,
    events: mpsc::Sender<Event>,
    deletes: bool,
}

impl Scripted {
    fn record(&self, event: Event) {
        // A finished test no longer listens.
        drop(self.events.send(event));
    }

    async fn next(script: &Mutex<VecDeque<Answer>>) -> Result<(u16, Grant), PortMapError> {
        let answer = script.lock().ok().and_then(|mut script| script.pop_front());
        let (port, lifetime) = match answer {
            Some(Answer::Grant(port, lifetime)) => (port, lifetime),
            Some(Answer::Late(gate, port)) => {
                gate.await.map_err(|_| PortMapError::Stopped)?;
                (port, HOUR)
            }
            Some(Answer::Fail) => return Err(PortMapError::GatewayRestarted),
            None => pending().await,
        };
        let grant = Grant {
            protocol: PortMappingProtocol::Pcp,
            external_addr: external(port),
            lifetime,
        };
        Ok((port, grant))
    }
}

impl Backend for Scripted {
    type Mapping = u16;

    async fn map(&self, _: PortMappingRequest) -> Result<(u16, Grant), PortMapError> {
        self.record(Event::Map);
        Self::next(&self.maps).await
    }

    async fn renew(&self, mapping: &mut u16) -> Result<Grant, PortMapError> {
        self.record(Event::Renew(*mapping));
        Ok(Self::next(&self.renewals).await?.1)
    }

    async fn unmap(&self, mapping: u16) {
        self.record(Event::Unmap(mapping));
        if !self.deletes {
            pending::<()>().await;
        }
    }
}

fn external(port: u16) -> SocketAddr {
    SocketAddr::from(([11, 22, 33, 44], port))
}

fn request(port: u16) -> PortMappingRequest {
    PortMappingRequest {
        local_addr: SocketAddr::from(([192, 168, 1, 9], port)),
        lease_secs: 3600,
    }
}

fn scripted<const M: usize, const R: usize>(
    maps: [Answer; M],
    renewals: [Answer; R],
    limit: Duration,
    deletes: bool,
) -> io::Result<(GatewayPortMapper, mpsc::Receiver<Event>)> {
    let (events, seen) = mpsc::channel();
    let backend = Scripted {
        maps: Mutex::new(maps.into()),
        renewals: Mutex::new(renewals.into()),
        events,
        deletes,
    };
    Ok((GatewayPortMapper::with_backend(backend, limit)?, seen))
}

/// Blocks until the active leases satisfy `done`. Fails once the worker has finished.
fn wait_for(
    leases: &mut watch::Receiver<ActiveLeases>,
    done: impl FnMut(&ActiveLeases) -> bool,
) -> TestResult {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_time()
        .build()?;
    let waited = runtime.block_on(async {
        tokio::time::timeout(PATIENCE, leases.wait_for(done))
            .await
            .map(|found| found.map(drop))
    });
    Ok(waited??)
}

fn wait_closed(leases: &mut watch::Receiver<ActiveLeases>) -> TestResult {
    let closed = wait_for(leases, |_| false).err().ok_or("still open")?;
    assert!(closed.is::<watch::error::RecvError>(), "{closed}");
    Ok(())
}

#[test]
fn lease_reports_the_gateways_port_until_it_is_released() -> TestResult {
    let maps = [Answer::Grant(40_001, HOUR), Answer::Grant(40_002, HOUR)];
    let (mapper, seen) = scripted(maps, [], PATIENCE, true)?;
    let mut leases = mapper.subscribe();
    let local = request(5000).local_addr;

    let lease = mapper.map(request(5000))?;
    assert_eq!(lease.external_addr, external(40_001));
    assert_eq!(lease.lease_secs, 3600);
    assert_eq!(mapper.active_lease(local), Some(lease));
    // Asking again neither contacts the gateway nor moves the port.
    assert_eq!(mapper.map(request(5000))?, lease);
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);

    mapper.release(local);
    wait_for(&mut leases, ActiveLeases::is_empty)?;
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Unmap(40_001));
    assert_eq!(mapper.active_lease(local), None);
    assert_eq!(mapper.map(request(5000))?.external_addr, external(40_002));
    Ok(())
}

#[test]
fn renewal_keeps_the_lease_and_follows_a_changed_address() -> TestResult {
    let short = Duration::from_millis(40);
    let renewals = [Answer::Grant(40_001, short), Answer::Grant(40_009, HOUR)];
    let maps = [Answer::Grant(40_001, short)];
    let (mapper, seen) = scripted(maps, renewals, PATIENCE, true)?;
    let mut leases = mapper.subscribe();
    let local = request(5000).local_addr;
    assert_eq!(mapper.map(request(5000))?.external_addr, external(40_001));
    wait_for(&mut leases, |active| {
        active
            .get(&local)
            .is_some_and(|lease| lease.external_addr == external(40_009))
    })?;
    let renewed = [Event::Map, Event::Renew(40_001), Event::Renew(40_001)];
    for expected in renewed {
        assert_eq!(seen.recv_timeout(PATIENCE)?, expected);
    }
    // The mapping itself was never deleted on the way.
    assert_eq!(seen.try_recv().err(), Some(mpsc::TryRecvError::Empty));
    Ok(())
}

#[test]
fn a_failed_or_unanswered_renewal_withdraws_the_lease() -> TestResult {
    let short = Duration::from_millis(40);
    for unanswered in [false, true] {
        let maps = [Answer::Grant(40_001, short), Answer::Grant(40_002, HOUR)];
        let (mapper, seen) = if unanswered {
            scripted(maps, [], PATIENCE, true)?
        } else {
            scripted(maps, [Answer::Fail], PATIENCE, true)?
        };
        let mut leases = mapper.subscribe();
        mapper.map(request(5000))?;
        wait_for(&mut leases, ActiveLeases::is_empty)?;
        assert_eq!(mapper.active_lease(request(5000).local_addr), None);
        let lost = [Event::Map, Event::Renew(40_001), Event::Unmap(40_001)];
        for expected in lost {
            assert_eq!(seen.recv_timeout(PATIENCE)?, expected);
        }
        let again = mapper.map(request(5000))?;
        assert_eq!(again.external_addr, external(40_002));
    }
    Ok(())
}

#[test]
fn a_grant_after_the_timeout_is_deleted_again() -> TestResult {
    let (open, gate) = oneshot::channel();
    let limit = Duration::from_secs(1);
    let (mapper, seen) = scripted([Answer::Late(gate, 40_001)], [], limit, true)?;
    let started = Instant::now();
    let error = mapper.map(request(5000)).err().ok_or("mapped too late")?;
    assert!(matches!(error, PortMapError::Timeout), "{error}");
    assert!(started.elapsed() >= limit);
    open.send(()).map_err(|()| "the late grant was abandoned")?;
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Unmap(40_001));
    assert_eq!(mapper.active_lease(request(5000).local_addr), None);
    Ok(())
}

#[test]
fn release_withdraws_a_pending_request() -> TestResult {
    let (open, gate) = oneshot::channel();
    let (mapper, seen) = scripted([Answer::Late(gate, 40_001)], [], PATIENCE, true)?;
    std::thread::scope(|scope| -> TestResult {
        let pending = scope.spawn(|| mapper.map(request(5000)));
        assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);
        mapper.release(request(5000).local_addr);
        let result = pending.join().map_err(|_| "the caller panicked")?;
        assert!(matches!(result, Err(PortMapError::Withdrawn)));
        Ok(())
    })?;
    open.send(()).map_err(|()| "the late grant was abandoned")?;
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Unmap(40_001));
    Ok(())
}

#[test]
fn a_withdrawal_in_progress_does_not_use_up_the_next_requests_time() -> TestResult {
    let (open_old, old) = oneshot::channel();
    let (open_new, new) = oneshot::channel();
    let maps = [Answer::Late(old, 40_001), Answer::Late(new, 40_002)];
    let (mapper, seen) = scripted(maps, [], Duration::from_secs(2), true)?;
    // Two of these exceed the limit, one stays well within it.
    let reply_time = Duration::from_millis(1200);
    std::thread::scope(|scope| -> TestResult {
        let released = scope.spawn(|| mapper.map(request(5000)));
        assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);
        mapper.release(request(5000).local_addr);
        let result = released.join().map_err(|_| "the caller panicked")?;
        assert!(matches!(result, Err(PortMapError::Withdrawn)));

        let next = scope.spawn(|| mapper.map(request(5000)));
        std::thread::sleep(reply_time);
        open_old
            .send(())
            .map_err(|()| "the old grant was abandoned")?;
        assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Unmap(40_001));
        assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);
        std::thread::sleep(reply_time);
        open_new
            .send(())
            .map_err(|()| "the new request timed out")?;
        let lease = next.join().map_err(|_| "the caller panicked")??;
        assert_eq!(lease.external_addr, external(40_002));
        Ok(())
    })
}

#[test]
fn drop_deletes_every_mapping_and_ends_the_worker() -> TestResult {
    let maps = [Answer::Grant(40_001, HOUR), Answer::Grant(40_002, HOUR)];
    let (mapper, seen) = scripted(maps, [], PATIENCE, true)?;
    let mut leases = mapper.subscribe();
    mapper.map(request(5000))?;
    mapper.map(request(5001))?;
    drop(mapper);
    wait_closed(&mut leases)?;
    assert!(leases.borrow().is_empty());
    let mut deleted: Vec<_> = seen
        .iter()
        .filter_map(|event| match event {
            Event::Unmap(port) => Some(port),
            Event::Map | Event::Renew(_) => None,
        })
        .collect();
    deleted.sort_unstable();
    assert_eq!(deleted, [40_001, 40_002]);
    Ok(())
}

#[test]
fn drop_neither_waits_for_nor_leaks_an_unanswered_deletion() -> TestResult {
    let maps = [Answer::Grant(40_001, HOUR)];
    let (mapper, seen) = scripted(maps, [], Duration::from_secs(1), false)?;
    let mut leases = mapper.subscribe();
    mapper.map(request(5000))?;
    drop(mapper);
    // The deletion hangs for a second, so an open channel proves that drop did not wait.
    assert!(leases.has_changed().is_ok());
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Map);
    assert_eq!(seen.recv_timeout(PATIENCE)?, Event::Unmap(40_001));
    wait_closed(&mut leases)
}

#[tokio::test]
async fn the_port_mapper_trait_works_on_a_single_threaded_runtime() -> TestResult {
    let maps = [Answer::Grant(40_001, HOUR), Answer::Fail];
    let (mapper, _seen) = scripted(maps, [], PATIENCE, true)?;
    let mapper: &dyn PortMapper = &mapper;
    let lease = mapper.request_mapping(request(5000))?;
    assert_eq!(lease.external_addr, external(40_001));
    assert!(matches!(
        mapper.request_mapping(request(5001)),
        Err(PathError::PortMapping { .. })
    ));
    Ok(())
}

// ---- Address and restart rules ----

#[test]
fn only_dialable_addresses_become_leases() -> TestResult {
    let v4: SocketAddr = "192.168.1.9:5000".parse()?;
    let v6: SocketAddr = "[2606:4700::9]:5000".parse()?;
    for (local, ip, public) in [
        (v4, "11.22.33.44", true),
        (v4, "100.63.255.255", true),
        (v4, "100.64.0.1", false),
        (v4, "100.127.255.255", false),
        (v4, "100.128.0.1", true),
        (v4, "10.0.0.1", false),
        (v4, "172.16.0.1", false),
        (v4, "192.168.0.2", false),
        (v4, "0.0.0.0", false),
        (v4, "169.254.1.1", false),
        (v4, "2606:4700::1", false),
        (v6, "2606:4700::1", true),
        (v6, "fd00::1", false),
        (v6, "fe80::1", false),
        (v6, "11.22.33.44", false),
    ] {
        let ip: IpAddr = ip.parse()?;
        assert_eq!(public_endpoint(local, ip, 9).is_ok(), public, "{ip}");
        assert!(public_endpoint(local, ip, 0).is_err());
    }
    Ok(())
}

#[test]
fn unusable_requests_never_reach_the_gateway() -> TestResult {
    for (addr, lease_secs) in [
        ("192.168.1.9:0", 60),
        ("0.0.0.0:5000", 60),
        ("[::]:5000", 60),
        ("[fe80::1]:5000", 60),
        ("[fd00::1]:5000", 60),
        ("192.168.1.9:5000", 0),
    ] {
        let request = PortMappingRequest {
            local_addr: addr.parse()?,
            lease_secs,
        };
        assert!(validate_request(request).is_err(), "{addr}");
    }
    let mapped = validate_request(PortMappingRequest {
        local_addr: "[::ffff:192.168.1.9]:5000".parse()?,
        lease_secs: 60,
    })?;
    assert_eq!(mapped.local_addr, "192.168.1.9:5000".parse()?);
    Ok(())
}

#[test]
fn a_restart_shows_as_an_uptime_that_fell_behind() {
    for (before, after, elapsed, restarted) in [
        (1000, 4600, 3600, false),
        // An eighth slow, plus rounding.
        (1000, 4148, 3600, false),
        (1000, 4147, 3600, true),
        // Restarted long enough ago to have passed the old value again.
        (1000, 2000, 3600, true),
        (1000, 0, 1, true),
        (0, 0, 2, false),
        // This host slept while the gateway kept running.
        (1000, 9000, 3600, false),
        (u32::MAX, u32::MAX, 0, false),
    ] {
        assert_eq!(
            gateway_restarted(before, after, Duration::from_secs(elapsed)),
            restarted,
            "{before} -> {after} after {elapsed} s"
        );
    }
}

#[test]
fn time_asleep_counts_toward_the_next_renewal() {
    let secs = Duration::from_secs;
    for (awake, wall, wait) in [
        (0, 0, Some(30)),
        (1780, 1780, Some(20)),
        (1800, 1800, None),
        // Asleep for longer than the rest of the period.
        (60, 7200, None),
        // The wall clock was set back.
        (1790, 0, Some(10)),
        (1800, 0, None),
    ] {
        assert_eq!(
            next_wait(secs(1800), secs(awake), secs(wall)),
            wait.map(secs),
            "awake {awake} s, wall {wall} s"
        );
    }
}

// ---- PCP and NAT-PMP, against a fake gateway on the loopback ----

#[derive(Debug, Clone, Copy)]
struct NatGateway {
    pcp: bool,
    external_ip: Ipv4Addr,
    external_port: u16,
    epoch: u32,
}

/// Answers like RFC 6887 §11 (PCP MAP) or RFC 6886 §3 (NAT-PMP).
fn nat_reply(gateway: NatGateway, request: &[u8]) -> Option<Vec<u8>> {
    let epoch = gateway.epoch.to_be_bytes();
    match *request.first()? {
        2 if gateway.pcp => {
            let lifetime = request.get(4..8)?;
            let mut reply = vec![2, 0x81, 0, 0];
            reply.extend_from_slice(lifetime);
            reply.extend_from_slice(&epoch);
            reply.extend_from_slice(&[0; 12]);
            // Nonce, protocol and internal port are echoed.
            reply.extend_from_slice(request.get(24..42)?);
            reply.extend_from_slice(&gateway.external_port.to_be_bytes());
            reply.extend_from_slice(&gateway.external_ip.to_ipv6_mapped().octets());
            Some(reply)
        }
        // Unsupported version, in NAT-PMP's own format.
        2 => Some([&[0, 0x80, 0, 1], epoch.as_slice()].concat()),
        0 if request.get(1) == Some(&0) => {
            let ip = gateway.external_ip.octets();
            Some([&[0, 0x80, 0, 0], epoch.as_slice(), &ip].concat())
        }
        0 => {
            let lifetime = request.get(8..12)?;
            let deletes = lifetime == [0; 4];
            let port = if deletes { 0 } else { gateway.external_port };
            let mut reply = vec![0, 0x81, 0, 0];
            reply.extend_from_slice(&epoch);
            reply.extend_from_slice(request.get(4..6)?);
            reply.extend_from_slice(&port.to_be_bytes());
            reply.extend_from_slice(lifetime);
            Some(reply)
        }
        _ => None,
    }
}

/// Whether a mapping request carries lifetime zero.
fn is_deletion(request: &[u8]) -> bool {
    let lifetime = match request.first() {
        Some(2) => request.get(4..8),
        _ => request.get(8..12),
    };
    lifetime == Some(&[0; 4])
}

/// Both protocols use a fixed port, so a second run of this test on the host waits its turn.
async fn bind_nat_port() -> io::Result<UdpSocket> {
    loop {
        match UdpSocket::bind((Ipv4Addr::LOCALHOST, crab_nat::GATEWAY_PORT)).await {
            Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
            bound => return bound,
        }
    }
}

#[tokio::test]
async fn nat_protocols_map_renew_notice_restarts_and_delete() -> TestResult {
    let socket = tokio::time::timeout(PATIENCE, bind_nat_port()).await??;
    let working = NatGateway {
        pcp: true,
        external_ip: Ipv4Addr::new(11, 22, 33, 44),
        external_port: 40_001,
        epoch: 100_000,
    };
    let (gateway, behaviour) = watch::channel(working);
    let (log, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let mut buffer = [0; 1100];
        while let Ok((size, client)) = socket.recv_from(&mut buffer).await {
            let request = buffer.get(..size).unwrap_or_default();
            let reply = nat_reply(*behaviour.borrow(), request).unwrap_or_default();
            drop(log.send(request.to_vec()));
            drop(socket.send_to(&reply, client).await);
        }
    });
    let local = SocketAddr::from((Ipv4Addr::LOCALHOST, 5000));
    let request = PortMappingRequest {
        local_addr: local,
        lease_secs: 3600,
    };
    let config = PortMapDiscoveryConfig {
        gateway: Some(local.ip()),
        // No such interface: UPnP discovery fails at once and never reaches the real network.
        ip_version: GatewayIpVersion::V6,
        scope_id: u32::MAX,
        ..PortMapDiscoveryConfig::default()
    };
    let backend = GatewayBackend { config };

    for (pcp, protocol) in [
        (true, PortMappingProtocol::Pcp),
        (false, PortMappingProtocol::NatPmp),
    ] {
        gateway.send_replace(NatGateway { pcp, ..working });
        let (mut mapping, grant) = backend.map(request).await?;
        assert_eq!(grant.protocol, protocol);
        assert_eq!(grant.external_addr, external(40_001));
        assert_eq!(grant.lifetime, HOUR);
        assert_eq!(
            backend.renew(&mut mapping).await?.external_addr,
            external(40_001)
        );
        gateway.send_modify(|gateway| gateway.epoch = 5);
        let lost = backend.renew(&mut mapping).await.err();
        assert!(
            matches!(lost, Some(PortMapError::GatewayRestarted)),
            "{lost:?}"
        );
        while seen.try_recv().is_ok() {}
        backend.unmap(mapping).await;
        assert!(is_deletion(&seen.try_recv()?), "the mapping stayed open");

        // Behind a carrier-grade NAT the mapping is useless and must not stay open.
        gateway.send_replace(NatGateway {
            pcp,
            external_ip: Ipv4Addr::new(100, 64, 0, 7),
            ..working
        });
        let refused = backend.map(request).await.err();
        assert!(
            matches!(refused, Some(PortMapError::NotPublic(_))),
            "{refused:?}"
        );
        let mut final_request = Vec::new();
        while let Ok(request) = seen.try_recv() {
            final_request = request;
        }
        assert!(
            is_deletion(&final_request),
            "the refused mapping stayed open"
        );
    }

    // Once requests leave from another address, NAT-PMP would renew or delete its mapping.
    gateway.send_replace(NatGateway {
        pcp: false,
        ..working
    });
    let (mut mapping, _) = backend.map(request).await?;
    if let GatewayMapping::Nat { local, .. } = &mut mapping {
        *local = SocketAddr::from(([192, 0, 2, 11], 5000));
    }
    while seen.try_recv().is_ok() {}
    let moved = backend.renew(&mut mapping).await.err();
    assert!(
        matches!(moved, Some(PortMapError::RouteChanged)),
        "{moved:?}"
    );
    backend.unmap(mapping).await;
    assert!(seen.try_recv().is_err(), "acted for another address");

    server.abort();
    drop(server.await);
    let error = backend.map(request).await.err().ok_or("no gateway left")?;
    assert!(matches!(error, PortMapError::AllFailed { .. }), "{error}");
    Ok(())
}

/// A NAT-PMP gateway maps the address a request comes from, which here is not the one to map.
#[tokio::test]
async fn nat_pmp_is_not_used_when_requests_leave_from_another_address() -> TestResult {
    let socket = tokio::time::timeout(PATIENCE, bind_nat_port()).await??;
    let (log, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let gateway = NatGateway {
        pcp: false,
        external_ip: Ipv4Addr::new(11, 22, 33, 44),
        external_port: 40_001,
        epoch: 100_000,
    };
    let server = tokio::spawn(async move {
        let mut buffer = [0; 1100];
        while let Ok((size, client)) = socket.recv_from(&mut buffer).await {
            let request = buffer.get(..size).unwrap_or_default();
            drop(log.send(request.to_vec()));
            let reply = nat_reply(gateway, request).unwrap_or_default();
            drop(socket.send_to(&reply, client).await);
        }
    });
    let backend = GatewayBackend {
        config: PortMapDiscoveryConfig {
            gateway: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            // No such interface: UPnP discovery fails at once and never reaches the real network.
            ip_version: GatewayIpVersion::V6,
            scope_id: u32::MAX,
            ..PortMapDiscoveryConfig::default()
        },
    };
    let result = backend
        .map(PortMappingRequest {
            local_addr: SocketAddr::from(([192, 0, 2, 11], 5000)),
            lease_secs: 3600,
        })
        .await;
    server.abort();
    drop(server.await);
    let mut versions = Vec::new();
    while let Ok(request) = seen.try_recv() {
        versions.push(request.first().copied());
    }
    let error = result.err().ok_or("mapped another address")?;
    assert!(matches!(error, PortMapError::AllFailed { .. }), "{error}");
    // PCP names the client address, so the gateway itself can refuse it.
    versions.dedup();
    assert_eq!(versions, [Some(2)]);
    Ok(())
}

/// The gateway may act on a request after `crab_nat` has given up on it.
#[tokio::test]
async fn an_unanswered_nat_request_is_withdrawn() -> TestResult {
    let socket = tokio::time::timeout(PATIENCE, bind_nat_port()).await??;
    let (pcp, behaviour) = watch::channel(true);
    let (log, mut seen) = tokio::sync::mpsc::unbounded_channel();
    let server = tokio::spawn(async move {
        let mut buffer = [0; 1100];
        while let Ok((size, client)) = socket.recv_from(&mut buffer).await {
            let request = buffer.get(..size).unwrap_or_default();
            drop(log.send(request.to_vec()));
            // Without PCP the gateway refuses that version and leaves NAT-PMP unanswered.
            if request.first() == Some(&2) && !*behaviour.borrow() {
                drop(socket.send_to(&[0, 0x80, 0, 1, 0, 0, 0, 9], client).await);
            }
        }
    });
    let backend = GatewayBackend {
        config: PortMapDiscoveryConfig {
            timeout: Duration::from_millis(400),
            gateway: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
            // No such interface: UPnP discovery fails at once and never reaches the real network.
            ip_version: GatewayIpVersion::V6,
            scope_id: u32::MAX,
            ..PortMapDiscoveryConfig::default()
        },
    };
    let request = PortMappingRequest {
        local_addr: SocketAddr::from((Ipv4Addr::LOCALHOST, 5000)),
        lease_secs: 3600,
    };
    // PCP deletes by nonce, protocol and port, NAT-PMP by internal port.
    for (supported, version, target) in [(true, 2, 24..42), (false, 0, 4..6)] {
        pcp.send_replace(supported);
        let error = backend.map(request).await.err().ok_or("mapped")?;
        assert!(matches!(error, PortMapError::AllFailed { .. }), "{error}");
        let mut requests = Vec::new();
        while let Ok(request) = seen.try_recv() {
            if request.first() == Some(&version) {
                requests.push(request);
            }
        }
        let first = requests.first().ok_or("no request")?;
        let last = requests.last().ok_or("no request")?;
        assert!(!is_deletion(first));
        assert!(is_deletion(last), "version {version} left its mapping open");
        assert!(last.get(target.clone()).is_some());
        assert_eq!(last.get(target.clone()), first.get(target));
    }
    server.abort();
    drop(server.await);
    Ok(())
}

/// Every step is answered just before `crab_nat` gives up on it, so PCP, its NAT-PMP fallback and
/// the address query together exceed the limit although none of them does.
#[tokio::test]
async fn the_limit_spans_the_fallback_from_a_slow_pcp_refusal() -> TestResult {
    const LIMIT: Duration = Duration::from_secs(2);
    let socket = tokio::time::timeout(PATIENCE, bind_nat_port()).await??;
    let config = PortMapDiscoveryConfig {
        timeout: LIMIT,
        gateway: Some(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        // No such interface: UPnP discovery fails at once and never reaches the real network.
        ip_version: GatewayIpVersion::V6,
        scope_id: u32::MAX,
        ..PortMapDiscoveryConfig::default()
    };
    let mapper = GatewayPortMapper::new(config)?;
    let local_addr = SocketAddr::from((Ipv4Addr::LOCALHOST, 5000));
    let request = PortMappingRequest {
        local_addr,
        lease_secs: 3600,
    };
    let caller = tokio::task::spawn_blocking(move || {
        let started = Instant::now();
        let result = mapper.map(request);
        (mapper, result, started.elapsed())
    });

    let gateway = NatGateway {
        pcp: false,
        external_ip: Ipv4Addr::new(11, 22, 33, 44),
        external_port: 40_001,
        epoch: 100_000,
    };
    let serve = async {
        let mut buffer = [0; 1100];
        let mut steps = Vec::new();
        loop {
            let (size, client) = socket.recv_from(&mut buffer).await?;
            let request = buffer.get(..size).unwrap_or_default();
            let step = request.get(..2).unwrap_or_default().to_vec();
            let deletes = is_deletion(request);
            if !deletes && steps.contains(&step) {
                continue; // A retransmission.
            }
            // The address query stays unanswered.
            if deletes || step != [0, 0] {
                if !deletes {
                    tokio::time::sleep(LIMIT * 3 / 10).await;
                }
                let reply = nat_reply(gateway, request).unwrap_or_default();
                socket.send_to(&reply, client).await?;
            }
            if deletes {
                return Ok::<_, io::Error>(steps);
            }
            steps.push(step);
        }
    };
    let steps = tokio::time::timeout(PATIENCE, serve).await??;
    assert_eq!(steps, [[2, 1], [0, 1], [0, 0]]);
    let (mapper, result, elapsed) = caller.await?;
    assert!(matches!(result, Err(PortMapError::Timeout)), "{result:?}");
    assert!(elapsed < LIMIT * 3 / 2, "{elapsed:?}");
    assert_eq!(mapper.active_lease(local_addr), None);
    Ok(())
}

// ---- `UPnP`, against a fake gateway on the loopback ----

/// Serves one request per connection and logs each as `"<request line>\n<SOAP action>\n<body>"`.
fn serve_http(
    listener: TcpListener,
    respond: impl Fn(&str) -> String + Send + 'static,
) -> tokio::sync::mpsc::UnboundedReceiver<String> {
    let (log, seen) = tokio::sync::mpsc::unbounded_channel();
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let mut raw = Vec::new();
            while !is_complete(&raw) {
                if !matches!(stream.read_buf(&mut raw).await, Ok(1..)) {
                    break;
                }
            }
            let request = String::from_utf8_lossy(&raw).into_owned();
            let body = respond(&request);
            drop(log.send(request));
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            drop(stream.write_all((head + &body).as_bytes()).await);
        }
    });
    seen
}

fn is_complete(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw);
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head.lines().find_map(|line| {
        let (name, value) = line.split_once(':')?;
        let value = value.trim().parse::<usize>().ok()?;
        name.eq_ignore_ascii_case("content-length").then_some(value)
    });
    body.len() >= length.unwrap_or(0)
}

fn soap(content: &str) -> String {
    format!(
        "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body>{content}\
         </s:Body></s:Envelope>"
    )
}

fn soap_error(code: u16) -> String {
    soap(&format!(
        "<s:Fault><detail><UPnPError><errorCode>{code}</errorCode>\
         <errorDescription>refused</errorDescription></UPnPError></detail></s:Fault>"
    ))
}

fn gateway_at(addr: SocketAddr) -> Gateway<Tokio> {
    let arguments = [
        "NewRemoteHost",
        "NewExternalPort",
        "NewProtocol",
        "NewInternalPort",
        "NewInternalClient",
        "NewEnabled",
        "NewPortMappingDescription",
        "NewLeaseDuration",
    ];
    let schema = |count| -> Vec<String> {
        arguments
            .iter()
            .take(count)
            .map(|name| (*name).to_owned())
            .collect()
    };
    Gateway {
        addr,
        root_url: "/root.xml".to_owned(),
        control_url: "/wan".to_owned(),
        control_schema_url: "/wan.xml".to_owned(),
        control_schema: HashMap::from([
            ("AddAnyPortMapping".to_owned(), schema(8)),
            ("AddPortMapping".to_owned(), schema(8)),
            ("DeletePortMapping".to_owned(), schema(3)),
        ]),
        service_type: "urn:schemas-upnp-org:service:WANIPConnection:2".to_owned(),
        ipv6_firewall_control_url: Some("/firewall".to_owned()),
        provider: Tokio,
    }
}

#[tokio::test]
async fn igd_maps_the_assigned_port_and_leaves_a_lost_port_alone() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let gateway = gateway_at(listener.local_addr()?);
    // (external address, answer to AddPortMapping)
    let added = soap("<u:AddPortMappingResponse xmlns:u=\"u\"/>");
    let (state, behaviour) = watch::channel(("11.22.33.44", added));
    let mut seen = serve_http(listener, move |request| {
        let (ip, renewal) = &*behaviour.borrow();
        if request.contains("#GetExternalIPAddress") {
            soap(&format!(
                "<u:GetExternalIPAddressResponse xmlns:u=\"u\"><NewExternalIPAddress>{ip}\
                 </NewExternalIPAddress></u:GetExternalIPAddressResponse>"
            ))
        } else if request.contains("#AddAnyPortMapping") {
            soap(
                "<u:AddAnyPortMappingResponse xmlns:u=\"u\"><NewReservedPort>40001\
                 </NewReservedPort></u:AddAnyPortMappingResponse>",
            )
        } else if request.contains("#AddPortMapping") {
            renewal.to_owned()
        } else {
            soap("<u:DeletePortMappingResponse xmlns:u=\"u\"/>")
        }
    });
    let backend = GatewayBackend {
        config: PortMapDiscoveryConfig::default(),
    };
    let wan = || IgdService::Wan(Box::new(gateway.clone()));

    let (mut mapping, grant) = map_igd(wan(), request(5000)).await?;
    assert_eq!(grant.protocol, PortMappingProtocol::UpnpIgdV4);
    assert_eq!(grant.external_addr, external(40_001));
    state.send_modify(|state| state.0 = "11.22.33.55");
    let renewed = backend.renew(&mut mapping).await?;
    assert_eq!(renewed.external_addr.to_string(), "11.22.33.55:40001");
    while seen.try_recv().is_ok() {}
    backend.unmap(mapping).await;
    let deletion = seen.try_recv()?;
    assert!(deletion.contains("#DeletePortMapping"), "{deletion}");
    assert!(deletion.contains("<NewExternalPort>40001</NewExternalPort>"));
    assert!(deletion.contains("<NewProtocol>UDP</NewProtocol>"));

    // The lease ran out during system sleep, so the port may be another client's by now.
    let (mut mapping, _) = map_igd(wan(), request(5000)).await?;
    if let GatewayMapping::Igd { granted_at, .. } = &mut mapping {
        granted_at.wall = SystemTime::UNIX_EPOCH;
    }
    while seen.try_recv().is_ok() {}
    backend.unmap(mapping).await;
    assert!(seen.try_recv().is_err(), "deleted an expired port");

    // Another client took the port, so it is no longer ours to delete.
    let (mut mapping, _) = map_igd(wan(), request(5000)).await?;
    state.send_modify(|state| state.1 = soap_error(718));
    assert!(backend.renew(&mut mapping).await.is_err());
    while seen.try_recv().is_ok() {}
    backend.unmap(mapping).await;
    assert!(seen.try_recv().is_err());

    // An unusable external address is noticed before anything is opened.
    state.send_modify(|state| state.0 = "192.168.100.2");
    let refused = map_igd(wan(), request(5000)).await.err();
    assert!(
        matches!(refused, Some(PortMapError::NotPublic(_))),
        "{refused:?}"
    );
    assert!(seen.try_recv()?.contains("#GetExternalIPAddress"));
    assert!(seen.try_recv().is_err());
    Ok(())
}

#[tokio::test]
async fn ipv6_pinhole_exposes_the_local_address_until_the_gateway_forgets_it() -> TestResult {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let gateway = gateway_at(listener.local_addr()?);
    let (state, forgotten) = watch::channel(false);
    let mut seen = serve_http(listener, move |request| {
        if request.contains("#AddPinhole") {
            soap(
                "<u:AddPinholeResponse xmlns:u=\"u\"><UniqueID>42</UniqueID></u:AddPinholeResponse>",
            )
        } else if *forgotten.borrow() {
            soap_error(704)
        } else if request.contains("#UpdatePinhole") {
            soap("<u:UpdatePinholeResponse xmlns:u=\"u\"/>")
        } else {
            soap("<u:DeletePinholeResponse xmlns:u=\"u\"/>")
        }
    });
    let client = "[2606:4700::9]:5000".parse()?;
    let request = PortMappingRequest {
        local_addr: SocketAddr::V6(client),
        lease_secs: u32::MAX,
    };
    let backend = GatewayBackend {
        config: PortMapDiscoveryConfig::default(),
    };
    let firewall = gateway.ipv6_firewall().ok_or("no firewall service")?;
    let (mut mapping, grant) = map_igd(IgdService::Firewall(firewall, client), request).await?;
    assert_eq!(grant.protocol, PortMappingProtocol::UpnpIgd2V6Firewall);
    assert_eq!(grant.external_addr, request.local_addr);
    assert_eq!(grant.lifetime, Duration::from_hours(24));
    assert!(backend.renew(&mut mapping).await.is_ok());
    state.send_replace(true);
    assert!(backend.renew(&mut mapping).await.is_err());
    while seen.try_recv().is_ok() {}
    backend.unmap(mapping).await;
    let deletion = seen.try_recv()?;
    assert!(deletion.contains("#DeletePinhole"), "{deletion}");
    assert!(deletion.contains("<UniqueID>42</UniqueID>"));

    // An expired ID may belong to another client until a renewal succeeds.
    state.send_replace(false);
    for renewed in [false, true] {
        let firewall = gateway.ipv6_firewall().ok_or("no firewall service")?;
        let (mut mapping, _) = map_igd(IgdService::Firewall(firewall, client), request).await?;
        if let GatewayMapping::Pinhole { granted_at, .. } = &mut mapping {
            granted_at.wall = SystemTime::UNIX_EPOCH;
        }
        if renewed {
            backend.renew(&mut mapping).await?;
        }
        while seen.try_recv().is_ok() {}
        backend.unmap(mapping).await;
        assert_eq!(seen.try_recv().is_ok(), renewed);
    }
    Ok(())
}

#[tokio::test]
async fn ipv6_search_finds_a_gateway_that_answers_over_ipv6() -> TestResult {
    let loopback = IpAddr::V6(Ipv6Addr::LOCALHOST);
    let ssdp = UdpSocket::bind((loopback, 0)).await?;
    let http = TcpListener::bind((loopback, 0)).await?;
    let location = http.local_addr()?;
    let config = PortMapDiscoveryConfig {
        ip_version: GatewayIpVersion::V6,
        ..PortMapDiscoveryConfig::default()
    };
    let mut options = config.to_igd_search_options();
    options.broadcast_address = ssdp.local_addr()?;
    options.allowed_gateway_ips = vec![loopback];
    let _seen = serve_http(http, |_| {
        "<root><device><serviceList><service>\
         <serviceType>urn:schemas-upnp-org:service:WANIPv6FirewallControl:1</serviceType>\
         <controlURL>/firewall</controlURL></service></serviceList></device></root>"
            .to_owned()
    });
    let responder = async {
        let mut buffer = [0; 1500];
        let (_, client) = ssdp.recv_from(&mut buffer).await?;
        let reply = format!("HTTP/1.1 200 OK\r\nLOCATION: http://{location}/root.xml\r\n\r\n");
        ssdp.send_to(reply.as_bytes(), client).await?;
        pending::<io::Result<()>>().await
    };
    let found = tokio::select! {
        found = search_ipv6_firewall_gateway(options) => found,
        failed = responder => Err(SearchError::from(failed.err().ok_or("responder ended")?)),
    }?;
    assert_eq!(found.addr, location);
    assert_eq!(found.control_url, "/firewall");
    Ok(())
}
