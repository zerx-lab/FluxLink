//! A client profiles its NAT against a real relay. Loopback has no NAT, so the external
//! address is the local one, except behind the small symmetric translator below.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::native::{NativeError, SessionGuards};
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    AuthDecision, NatProbeConfig, NatProbeError, NatProbeObserver, PathError, PolicyDecision,
    PolicyGuard, SessionAuthorizer, collect_nat_profile,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, PolicyEnvelope, PolicyRevision};
use fluxlink_proto::nat::{
    FilteringBehavior, HairpinState, MappingBehavior, NatFinding, NatObservation,
    NatObservationScope, NatProfile, PortAllocation,
};
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket};
use fluxlink_relay::{AuditSink, RelayAuditRecord};
use fluxlink_rv::{
    Activation, Controller, KeyRegistration, RelayServer, RvConfig, ServerStats, ServiceError,
};
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy, bind_udp_socket};
use tokio::sync::oneshot;
use tokio::task::{JoinHandle, JoinSet};
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DEADLINE: Duration = Duration::from_secs(20);
const RELAY: u8 = 1;
const ADMIN: u8 = 2;
const CLIENT: u8 = 3;
const ISSUER: u8 = 4;
const GOVERNANCE: u8 = 5;
const SCOPE: NatObservationScope = NatObservationScope {
    network_generation: 4,
    socket_generation: 9,
};
const VALIDITY: Duration = Duration::from_secs(60);

fn udp() -> Test<UdpSocket> {
    Ok(bind_udp_socket("127.0.0.1:0".parse()?, None)?)
}

fn peer(seed: u8) -> PeerId {
    let key = SigningKey::from_bytes(&[seed; 32]).verifying_key();
    PeerId(key.to_bytes())
}

fn key(id: &str, seed: u8) -> KeyRegistration {
    KeyRegistration {
        id: id.into(),
        key: SigningKey::from_bytes(&[seed; 32]).verifying_key(),
    }
}

struct Quiet;

impl AuditSink for Quiet {
    fn record(&self, _: &RelayAuditRecord) {}
}

/// Permits nothing but native UDP, and that only while the flag is set.
struct Host(AtomicBool);

impl NetworkPolicy for Host {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        false
    }
    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        false
    }
    fn allow_native_udp(&self) -> bool {
        self.0.load(Ordering::Relaxed)
    }
}

/// A probe carries no ticket, so neither of these may ever be asked.
struct NoTicket;

impl SessionAuthorizer for NoTicket {
    fn authorize(&self, _: &SignedTicket, _: PeerId) -> AuthDecision {
        AuthDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            ticket_verified: false,
            reason: "unexpected ticket".into(),
        }
    }
}

impl PolicyGuard for NoTicket {
    fn check_ticket(&self, _: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }
    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

fn guards(host: &Arc<Host>) -> SessionGuards {
    let network: Arc<Host> = Arc::clone(host);
    SessionGuards {
        network,
        policy: Arc::new(NoTicket),
        authorizer: Arc::new(NoTicket),
        min_policy_epoch: 1,
        events: None,
    }
}

fn config(budget: Duration) -> Test<NatProbeConfig> {
    Ok(NatProbeConfig {
        local_ip: "127.0.0.1".parse::<IpAddr>()?,
        interface_index: None,
        scope: SCOPE,
        origin: Instant::now(),
        validity: VALIDITY,
        budget,
    })
}

fn at(address: SocketAddr) -> NatProbeObserver {
    NatProbeObserver {
        address,
        public_key: peer(RELAY),
    }
}

/// Collects under a policy that permits native UDP.
async fn collect(observer: NatProbeObserver, budget: Duration) -> Test<NatProfile> {
    let host = Arc::new(Host(AtomicBool::new(true)));
    let identity = Identity::from_seed([CLIENT; 32])?;
    let (trust, settings) = (guards(&host), config(budget)?);
    let observers = [observer];
    let collecting = collect_nat_profile(&identity, &trust, &observers, &settings);
    Ok(timeout(DEADLINE, collecting).await??)
}

/// The conclusion right after the measurement, in the scope of its samples.
fn finding<T>(observation: &NatObservation<T>) -> Test<NatFinding<&T>> {
    let NatObservation::Recorded { observed_at, .. } = observation else {
        return Err("no record".into());
    };
    Ok(observation.finding_at(SCOPE, *observed_at))
}

struct Service {
    addr: SocketAddr,
    stats: Arc<ServerStats>,
    _stop: oneshot::Sender<()>,
    _server: JoinHandle<Result<(), ServiceError>>,
}

impl Service {
    async fn start(port: Option<UdpSocket>, ip: Option<UdpSocket>) -> Test<Self> {
        let socket = udp()?;
        let addr = socket.local_addr()?;
        let relay = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            ..RvConfig::default()
        };
        let identity = Identity::from_seed([RELAY; 32])?;
        let mut server = RelayServer::new(relay, socket, &identity, Box::new(Quiet))?;
        if let Some(port) = port {
            server = server.with_nat_probe(&identity, port, ip)?;
        }
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            addr,
            peer(RELAY),
        )
        .await?;
        let now = i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?;
        let issued_at = now.saturating_sub(1);
        let snapshot = PolicyEnvelope::sign(
            PolicyRevision {
                sequence: 1,
                base_sequence: None,
                min_policy_epoch: 1,
                issued_at,
                expires_at: issued_at.saturating_add(60),
            },
            Vec::new(),
            "policy".into(),
            &SigningKey::from_bytes(&[GOVERNANCE; 32]),
        );
        admin
            .activate(&Activation {
                target: RelayTarget::Rv {
                    rv_id: "lab".into(),
                },
                min_sequence: 1,
                min_epoch: 1,
                ticket_key: key("issuer", ISSUER),
                policy_key: key("policy", GOVERNANCE),
                snapshot,
            })
            .await?;
        Ok(Self {
            addr,
            stats,
            _stop: stop,
            _server: server,
        })
    }
}

#[tokio::test]
async fn a_relay_with_alternate_sockets_yields_a_scoped_and_expiring_profile() -> Test {
    // Linux serves all of 127.0.0.0/8. Elsewhere the second address may not exist, and the
    // profile must then admit that it cannot tell.
    let second = bind_udp_socket("127.0.0.2:0".parse()?, None).ok();
    let complete = second.is_some();
    let service = Service::start(Some(udp()?), second).await?;
    let profile = collect(at(service.addr), Duration::from_secs(15)).await?;

    assert_eq!(finding(&profile.udp_ok)?, NatFinding::Observed(&true));
    assert_eq!(
        finding(&profile.port_alloc)?,
        NatFinding::Observed(&PortAllocation::Preserve)
    );
    assert_eq!(
        finding(&profile.hairpin)?,
        NatFinding::Observed(&HairpinState::Supported)
    );
    let (mapping, filtering) = if complete {
        (
            NatFinding::Observed(&MappingBehavior::Eim),
            NatFinding::Observed(&FilteringBehavior::Eif),
        )
    } else {
        (NatFinding::Unknown, NatFinding::Unknown)
    };
    assert_eq!(finding(&profile.mapping)?, mapping);
    assert_eq!(finding(&profile.filtering)?, filtering);
    // At least the alternate port and one report have answered.
    assert!(service.stats.nat_probe_replies() >= 2);
    assert_eq!(service.stats.refused_connections(), 0);

    let NatObservation::Recorded {
        observed_at,
        expires_at,
        ..
    } = profile.hairpin
    else {
        return Err("no hairpin record".into());
    };
    // Validity runs from the start of the measurement, not from its end.
    assert!(observed_at < expires_at && expires_at <= observed_at + VALIDITY);
    let data_socket = NatObservationScope {
        socket_generation: 10,
        ..SCOPE
    };
    for (scope, now) in [(data_socket, observed_at), (SCOPE, expires_at)] {
        assert_eq!(profile.hairpin.finding_at(scope, now), NatFinding::Unknown);
    }
    assert_eq!(profile.mapping_ttl_secs, NatObservation::Unobserved);
    Ok(())
}

#[tokio::test]
async fn a_relay_without_alternate_sockets_leaves_filtering_and_mapping_unknown() -> Test {
    let service = Service::start(None, None).await?;
    let profile = collect(at(service.addr), Duration::from_secs(15)).await?;
    assert_eq!(finding(&profile.filtering)?, NatFinding::Unknown);
    assert_eq!(finding(&profile.mapping)?, NatFinding::Unknown);
    assert_eq!(finding(&profile.udp_ok)?, NatFinding::Observed(&true));
    assert_eq!(
        finding(&profile.port_alloc)?,
        NatFinding::Observed(&PortAllocation::Preserve)
    );
    assert_eq!(service.stats.nat_probe_replies(), 0);
    Ok(())
}

/// Gives every client socket its own external port toward `relay`, and passes only the
/// relay's packets back. Traffic to any other destination does not cross it.
async fn translate(front: UdpSocket, relay: SocketAddr) -> std::io::Result<()> {
    let front = Arc::new(tokio::net::UdpSocket::from_std(front)?);
    let mut mappings = HashMap::new();
    let mut tasks = JoinSet::new();
    let mut buf = [0; 2048];
    loop {
        let (len, client) = front.recv_from(&mut buf).await?;
        if let std::collections::hash_map::Entry::Vacant(slot) = mappings.entry(client) {
            let back = Arc::new(tokio::net::UdpSocket::bind("127.0.0.1:0").await?);
            back.connect(relay).await?;
            let (inbound, front) = (Arc::clone(&back), Arc::clone(&front));
            tasks.spawn(async move {
                let mut buf = [0; 2048];
                while let Ok(len) = inbound.recv(&mut buf).await {
                    let packet = buf.get(..len).unwrap_or_default();
                    if front.send_to(packet, client).await.is_err() {
                        return;
                    }
                }
            });
            slot.insert(back);
        }
        if let (Some(back), Some(packet)) = (mappings.get(&client), buf.get(..len)) {
            back.send(packet).await?;
        }
    }
}

#[tokio::test]
async fn a_translator_that_maps_per_destination_port_is_recognized() -> Test {
    let service = Service::start(Some(udp()?), None).await?;
    let front = udp()?;
    let address = front.local_addr()?;
    let mut nat = JoinSet::new();
    nat.spawn(translate(front, service.addr));
    let profile = collect(at(address), Duration::from_secs(15)).await?;
    // The primary port sees the translated address, the alternate port the original one.
    assert_eq!(
        finding(&profile.mapping)?,
        NatFinding::Observed(&MappingBehavior::Apdm)
    );
    // Silence from the alternate port alone does not classify the filter.
    assert_eq!(finding(&profile.filtering)?, NatFinding::Unknown);
    assert_ne!(
        finding(&profile.port_alloc)?,
        NatFinding::Observed(&PortAllocation::Preserve)
    );
    // The translator does not loop back, but with this mapping silence proves nothing.
    assert_eq!(finding(&profile.hairpin)?, NatFinding::Unknown);
    Ok(())
}

#[tokio::test]
async fn silence_and_a_wrong_identity_are_unknown_within_the_budget() -> Test {
    let service = Service::start(None, None).await?;
    let silent = udp()?;
    let impostor = NatProbeObserver {
        public_key: peer(ADMIN),
        ..at(service.addr)
    };
    for observer in [at(silent.local_addr()?), impostor] {
        let started = Instant::now();
        let profile = collect(observer, Duration::from_millis(300)).await?;
        assert!(started.elapsed() < Duration::from_secs(3));
        assert_eq!(finding(&profile.udp_ok)?, NatFinding::Unknown);
        assert_eq!(finding(&profile.mapping)?, NatFinding::Unknown);
        assert_eq!(finding(&profile.filtering)?, NatFinding::Unknown);
        assert_eq!(finding(&profile.port_alloc)?, NatFinding::Unknown);
        assert_eq!(finding(&profile.hairpin)?, NatFinding::Unknown);
    }
    Ok(())
}

#[tokio::test]
async fn the_host_policy_gates_and_interrupts_the_collection() -> Test {
    let silent = udp()?;
    let observer = at(silent.local_addr()?);
    let silent = tokio::net::UdpSocket::from_std(silent)?;
    let identity = Identity::from_seed([CLIENT; 32])?;
    let host = Arc::new(Host(AtomicBool::new(false)));
    let forbidden = |result| {
        matches!(
            result,
            Err(NatProbeError::Native(NativeError::Path(
                PathError::NativeUdpForbidden
            )))
        )
    };
    let settings = config(Duration::from_secs(15))?;
    let result = collect_nat_profile(&identity, &guards(&host), &[observer], &settings).await;
    assert!(forbidden(result));

    host.0.store(true, Ordering::Relaxed);
    let trust = guards(&host);
    let observers = [observer];
    let collecting = collect_nat_profile(&identity, &trust, &observers, &settings);
    let mut buf = [0; 2048];
    let withdraw = async {
        // The first datagram ever is the QUIC Initial of the permitted attempt.
        let (_, client) = silent.recv_from(&mut buf).await?;
        host.0.store(false, Ordering::Relaxed);
        Ok::<_, std::io::Error>(client)
    };
    let (result, client) = timeout(DEADLINE, async { tokio::join!(collecting, withdraw) }).await?;
    assert!(forbidden(result));
    assert_eq!(client?.ip(), observer.address.ip());
    Ok(())
}

#[tokio::test]
async fn a_dropped_collection_releases_its_socket() -> Test {
    let silent = udp()?;
    let observer = at(silent.local_addr()?);
    let silent = tokio::net::UdpSocket::from_std(silent)?;
    let identity = Identity::from_seed([CLIENT; 32])?;
    let trust = guards(&Arc::new(Host(AtomicBool::new(true))));
    let settings = config(Duration::from_secs(15))?;
    let mut buf = [0; 2048];
    let client = {
        let observers = [observer];
        let collecting = collect_nat_profile(&identity, &trust, &observers, &settings);
        tokio::select! {
            _ = collecting => return Err("finished against a silent observer".into()),
            received = silent.recv_from(&mut buf) => received?.1,
        }
    };
    // The endpoint first drains the connection that it has just closed.
    timeout(DEADLINE, async {
        while UdpSocket::bind(client).is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await?;
    Ok(())
}

#[tokio::test]
async fn invalid_settings_are_refused_before_any_packet() -> Test {
    let silent = udp()?;
    let observer = at(silent.local_addr()?);
    let valid = config(Duration::from_secs(5))?;
    let identity = Identity::from_seed([CLIENT; 32])?;
    let trust = guards(&Arc::new(Host(AtomicBool::new(true))));
    let later = Instant::now()
        .checked_add(Duration::from_secs(3600))
        .ok_or("clock")?;
    for (observers, settings) in [
        (vec![], valid),
        (vec![observer; 2], valid),
        (vec![observer; 3], valid),
        (vec![at("[::1]:9".parse()?)], valid),
        (
            vec![observer],
            NatProbeConfig {
                local_ip: "0.0.0.0".parse()?,
                ..valid
            },
        ),
        (
            vec![observer],
            NatProbeConfig {
                budget: Duration::ZERO,
                ..valid
            },
        ),
        (
            vec![observer],
            NatProbeConfig {
                budget: Duration::from_secs(61),
                ..valid
            },
        ),
        (
            vec![observer],
            NatProbeConfig {
                validity: Duration::ZERO,
                ..valid
            },
        ),
        (
            vec![observer],
            NatProbeConfig {
                origin: later,
                ..valid
            },
        ),
    ] {
        let result = collect_nat_profile(&identity, &trust, &observers, &settings).await;
        assert!(matches!(result, Err(NatProbeError::Configuration(_))));
    }
    let mut buf = [0; 64];
    let error = silent.recv_from(&mut buf).err().ok_or("packet sent")?;
    assert_eq!(error.kind(), std::io::ErrorKind::WouldBlock);
    Ok(())
}
