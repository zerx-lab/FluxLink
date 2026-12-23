//! A hostile or careless client against the NAT probe service of a real relay on loopback.

use std::net::{SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use fluxlink_path::mux::multiplex;
use fluxlink_path::nat_probe::{PROBE_MESSAGE_LEN, ProbeMode, ProbeOffer, probe_key};
use fluxlink_path::rendezvous::REGISTER;
use fluxlink_path::rpk::Identity;
use fluxlink_path::{
    ConnectionPath, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{PolicyEnvelope, PolicyRevision};
use fluxlink_proto::ticket::{PeerId, RelayTarget};
use fluxlink_proto::wire::{NatProbeKind, NatProbePacket};
use fluxlink_relay::{AuditSink, RelayAuditRecord};
use fluxlink_rv::{
    Activation, Controller, KeyRegistration, RelayServer, RvConfig, ServerStats, ServiceError,
};
use fluxlink_sock::bind_udp_socket;
use noq::{Connection, ConnectionError, Endpoint, ReadError, ReadToEndError, VarInt};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::timeout;

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const DEADLINE: Duration = Duration::from_secs(4);
const RELAY: u8 = 1;
const ADMIN: u8 = 2;
const CLIENT: u8 = 3;
const ISSUER: u8 = 4;
const GOVERNANCE: u8 = 5;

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

struct Service {
    addr: SocketAddr,
    alternate: SocketAddr,
    stats: Arc<ServerStats>,
    _stop: oneshot::Sender<()>,
    _server: JoinHandle<Result<(), ServiceError>>,
}

impl Service {
    fn passive() -> Test<Self> {
        let (socket, alternate) = (udp()?, udp()?);
        let (addr, port) = (socket.local_addr()?, alternate.local_addr()?);
        let config = RvConfig {
            udp_listen: addr,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            ..RvConfig::default()
        };
        let identity = Identity::from_seed([RELAY; 32])?;
        let server = RelayServer::new(config, socket, &identity, Box::new(Quiet))?
            .with_nat_probe(&identity, alternate, None)?;
        let stats = server.stats();
        let (stop, halt) = oneshot::channel();
        let server = tokio::spawn(server.run(async {
            let _closed = halt.await;
        }));
        Ok(Self {
            addr,
            alternate: port,
            stats,
            _stop: stop,
            _server: server,
        })
    }

    async fn active() -> Test<Self> {
        let service = Self::passive()?;
        let admin = Controller::connect(
            udp()?,
            &Identity::from_seed([ADMIN; 32])?,
            service.addr,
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
        Ok(service)
    }

    /// Waits until the relay has judged `total` probe frames, and returns the replies.
    async fn judged(&self, total: u64) -> Test<u64> {
        Ok(timeout(DEADLINE, async {
            loop {
                let replies = self.stats.nat_probe_replies();
                if replies + self.stats.dropped_packets() >= total {
                    return replies;
                }
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        })
        .await?)
    }
}

/// One UDP socket with a QUIC endpoint and raw access to private frames.
struct Client {
    raw: UdpSocket,
    endpoint: Endpoint,
    frames: mpsc::UnboundedReceiver<(SocketAddr, NatProbePacket)>,
}

impl Client {
    fn new() -> Test<Self> {
        let socket = udp()?;
        let raw = socket.try_clone()?;
        let runtime = noq::default_runtime().ok_or("no runtime")?;
        let (queue, frames) = mpsc::unbounded_channel();
        let (mux, _) = multiplex(runtime.wrap_udp_socket(socket)?, move |src, frame| {
            if let Ok(packet) = NatProbePacket::decode(frame) {
                let _closed = queue.send((src, packet));
            }
        });
        Ok(Self {
            raw,
            endpoint: Endpoint::new_with_abstract_socket(
                build_endpoint_config(),
                None,
                mux,
                runtime,
            )?,
            frames,
        })
    }

    async fn connect(&self, addr: SocketAddr, seed: u8) -> Test<Connection> {
        let tls = Identity::from_seed([seed; 32])?.client_config(
            peer(RELAY),
            build_transport_config(false, ConnectionPath::Direct)?,
        )?;
        let sni = rpk_sni_for_peer(peer(RELAY))?;
        let connecting = self.endpoint.connect_with(tls, addr, &sni.to_str())?;
        Ok(timeout(DEADLINE, connecting).await??)
    }

    /// The reply on stream zero, or the code with which the relay closed the connection.
    async fn request(
        &self,
        addr: SocketAddr,
        seed: u8,
        message: &[u8],
    ) -> Test<(Connection, Result<Vec<u8>, VarInt>)> {
        let connection = self.connect(addr, seed).await?;
        let (mut request, mut response) = connection.open_bi().await?;
        request.write_all(message).await?;
        request.finish()?;
        let reply = match timeout(DEADLINE, response.read_to_end(1024)).await? {
            Ok(reply) => Ok(reply),
            Err(ReadToEndError::Read(ReadError::ConnectionLost(
                ConnectionError::ApplicationClosed(close),
            ))) => Err(close.error_code),
            Err(error) => return Err(error.into()),
        };
        Ok((connection, reply))
    }

    async fn grant(&self, service: &Service) -> Test<(Connection, [u8; 32])> {
        let request = ProbeMode::Filter.encode();
        let (connection, reply) = self.request(service.addr, CLIENT, &request).await?;
        let reply = reply.map_err(|code| format!("refused with {code}"))?;
        assert_eq!(reply.len(), PROBE_MESSAGE_LEN);
        let offer = ProbeOffer::decode(&reply)?;
        assert_eq!(offer.observed, self.raw.local_addr()?);
        assert_eq!(
            offer.alternate_port.map(std::num::NonZeroU16::get),
            Some(service.alternate.port())
        );
        assert_eq!(offer.alternate_ip, None);
        let key = probe_key(&connection)?;
        Ok((connection, key))
    }

    async fn frame(&mut self) -> Test<(SocketAddr, NatProbePacket)> {
        let frame = timeout(DEADLINE, self.frames.recv()).await?;
        Ok(frame.ok_or("endpoint closed")?)
    }
}

fn frame(key: &[u8; 32], kind: NatProbeKind, challenge: u64) -> [u8; 20] {
    NatProbePacket::new_authenticated(key, kind.flags(), challenge).encode()
}

#[tokio::test]
async fn only_a_fresh_authentic_request_from_the_proved_address_is_answered() -> Test {
    let service = Service::active().await?;
    let mut client = Client::new()?;
    let ask = NatProbeKind::RequestAlternatePort;
    // Before any connection, no key can be right.
    client.raw.send_to(&frame(&[0; 32], ask, 1), service.addr)?;
    assert_eq!(service.judged(1).await?, 0);

    let (_connection, key) = client.grant(&service).await?;
    let good = frame(&key, ask, 2);
    let third = udp()?;
    client.raw.send_to(&frame(&[9; 32], ask, 3), service.addr)?;
    // The key leaks to another address, which has not completed a handshake of its own.
    third.send_to(&frame(&key, ask, 4), service.addr)?;
    client.raw.send_to(&good, service.addr)?;
    assert_eq!(service.judged(4).await?, 1);
    let (src, reply) = client.frame().await?;
    assert_eq!(src, service.alternate);
    assert_eq!(
        reply,
        NatProbePacket::new_authenticated(&key, NatProbeKind::AlternatePort.flags(), 2)
    );

    // Replays, from the client and from elsewhere, and the relay's own reply sent back.
    client.raw.send_to(&good, service.addr)?;
    third.send_to(&good, service.addr)?;
    client.raw.send_to(&reply.encode(), service.addr)?;
    // This relay has no alternate IP, and a report still tells what it has sent.
    let other = frame(&key, NatProbeKind::RequestAlternateIp, 5);
    client.raw.send_to(&other, service.addr)?;
    let report = frame(&key, NatProbeKind::RequestReport, 6);
    client.raw.send_to(&report, service.addr)?;
    assert_eq!(service.judged(9).await?, 2);
    let (src, reply) = client.frame().await?;
    assert_eq!((src, reply.challenge), (service.addr, 6));
    assert_eq!(
        NatProbeKind::from_flags(reply.flags),
        Some(NatProbeKind::Report {
            port_sends: 1,
            ip_sends: 0
        })
    );
    // Loopback delivers in order: the marker is the first datagram to reach the third socket.
    let marker = udp()?;
    marker.send_to(b"marker", third.local_addr()?)?;
    let third = tokio::net::UdpSocket::from_std(third)?;
    let mut buf = [0; 64];
    let (_, src) = timeout(DEADLINE, third.recv_from(&mut buf)).await??;
    assert_eq!(src, marker.local_addr()?);
    Ok(())
}

#[tokio::test]
async fn a_grant_has_a_request_limit_and_ends_with_its_connection() -> Test {
    let service = Service::active().await?;
    let mut client = Client::new()?;
    let ask = NatProbeKind::RequestReport;
    let (connection, key) = client.grant(&service).await?;
    for challenge in 0..40 {
        client
            .raw
            .send_to(&frame(&key, ask, challenge), service.addr)?;
    }
    assert_eq!(service.judged(40).await?, 32);
    for challenge in 0..32 {
        assert_eq!(client.frame().await?.1.challenge, challenge);
    }
    // A fresh connection from the same address gets a fresh key and a fresh allowance.
    let (renewed, fresh) = client.grant(&service).await?;
    assert_ne!(key, fresh);
    drop(connection);
    client.raw.send_to(&frame(&key, ask, 50), service.addr)?;
    client.raw.send_to(&frame(&fresh, ask, 51), service.addr)?;
    assert_eq!(service.judged(42).await?, 33);
    assert_eq!(client.frame().await?.1.challenge, 51);

    renewed.close(VarInt::from_u32(0), b"done");
    // The close may still be in flight. At most the unused allowance is answered.
    let mut total = 42;
    let mut replies = 33;
    loop {
        total += 1;
        client
            .raw
            .send_to(&frame(&fresh, ask, total), service.addr)?;
        let now = service.judged(total).await?;
        if now == replies {
            break;
        }
        replies = now;
        assert!(replies < 33 + 31, "the grant outlived its connection");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    Ok(())
}

#[tokio::test]
async fn probes_need_an_active_relay_and_alternate_listeners_serve_nothing_else() -> Test {
    let denied = VarInt::from_u32(AppErrorCode::PolicyDenied.as_u32());
    let unavailable = VarInt::from_u32(AppErrorCode::Unavailable.as_u32());
    let observe = ProbeMode::Observe.encode();
    let client = Client::new()?;
    let passive = Service::passive()?;
    for addr in [passive.addr, passive.alternate] {
        let (_, reply) = client.request(addr, CLIENT, &observe).await?;
        assert_eq!(reply, Err(unavailable));
    }

    let service = Service::active().await?;
    // Both listeners observe the same address. The controller is an ordinary client here.
    for (addr, seed) in [
        (service.addr, CLIENT),
        (service.alternate, CLIENT),
        (service.alternate, ADMIN),
    ] {
        let (_, reply) = client.request(addr, seed, &observe).await?;
        let offer = ProbeOffer::decode(&reply.map_err(|code| format!("refused: {code}"))?)?;
        assert_eq!(offer.observed, client.raw.local_addr()?);
    }
    let mut padded = observe;
    if let Some(last) = padded.last_mut() {
        *last = 1;
    }
    let short = observe.get(..1).ok_or("empty request")?;
    for (addr, message) in [
        (service.alternate, ProbeMode::Filter.encode().as_slice()),
        (service.alternate, &[REGISTER]),
        (service.addr, &padded),
        // A short request would let the reply amplify it.
        (service.addr, short),
    ] {
        let (_, reply) = client.request(addr, CLIENT, message).await?;
        assert_eq!(reply, Err(denied), "{message:?}");
    }
    Ok(())
}

#[tokio::test]
async fn probe_listeners_must_match_the_relay() -> Test {
    let identity = Identity::from_seed([RELAY; 32])?;
    let relay = || -> Test<RelayServer> {
        let socket = udp()?;
        let config = RvConfig {
            udp_listen: socket.local_addr()?,
            controller: Some(peer(ADMIN)),
            ws_listen: None,
            ..RvConfig::default()
        };
        Ok(RelayServer::new(
            config,
            socket,
            &identity,
            Box::new(Quiet),
        )?)
    };
    let stranger = Identity::from_seed([CLIENT; 32])?;
    assert!(relay()?.with_nat_probe(&stranger, udp()?, None).is_err());
    // The second address must differ from the primary one.
    assert!(
        relay()?
            .with_nat_probe(&identity, udp()?, Some(udp()?))
            .is_err()
    );
    let wildcard = bind_udp_socket("0.0.0.0:0".parse()?, None)?;
    assert!(relay()?.with_nat_probe(&identity, wildcard, None).is_err());
    let equipped = relay()?.with_nat_probe(&identity, udp()?, None)?;
    assert!(equipped.with_nat_probe(&identity, udp()?, None).is_err());
    Ok(())
}
