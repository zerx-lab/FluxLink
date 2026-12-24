//! A hostile peer against a real session. It speaks QUIC by hand, so it can send any signal at
//! any time and sees every answer. The relay, which is also the RV, is a small fake that says
//! what the test wants and counts what it is asked.

use std::io::ErrorKind;
use std::net::{Ipv4Addr, UdpSocket};
use std::sync::Arc;

use bytes::Bytes;
use ed25519_dalek::SigningKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::nat::{MappingBehavior, PortAllocation};
use fluxlink_proto::ticket::{MAX_TICKET_BYTES, PROTOCOL_VERSION, SignedTicket};
use noq::{AsyncUdpSocket, Connection, ConnectionError, Endpoint, Incoming, VarInt, WriteError};

use super::*;
use crate::nat_probe::{NatProbeObserver, PROBE_MESSAGE_LEN, ProbeMode, ProbeOffer};
use crate::native::socket::Guarded;
use crate::native::tests::{allow_all, ticket};
use crate::native::{Admission, Message, NativeEndpoint, NativeSession, quarantine_transport};
use crate::relay_control::gate::DirectGate;
use crate::relay_control::{PEER, PeerAddress};
use crate::rpk::Identity;
use crate::{
    LocalBinding, NatTraversalConfig, PeerConnConfig, PeerPair, ProtocolVersion,
    SessionAuthorization, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;

const ATTACKER: [u8; 32] = [1; 32];
const HONEST: [u8; 32] = [2; 32];
const RELAY: [u8; 32] = [3; 32];
/// The kinds of a renewal and its answer.
const RENEW: u8 = 1;
const RENEWED: u8 = 2;
/// The first eight attempts belong to the automatic search.
const PUNCH_BUDGET: u16 = 8 + 4096;
const PAIRS: NonZeroU16 = NonZeroU16::MIN.saturating_add(4095);
/// For anything that should happen at once. Shorter than every limit of the coordinator that
/// could bring about the same result later.
const SOON: Duration = Duration::from_secs(1);
/// Covers [`SETTLE`].
const PATIENCE: Duration = Duration::from_secs(10);

/// The address of the attacker that the relay attests. It is reserved for documentation, and
/// the sockets of the search are bound to the loopback interface, so no probe leaves this host.
fn home() -> SocketAddr {
    SocketAddr::from(([192, 0, 2, 1], 50_000))
}

fn bind() -> std::io::Result<UdpSocket> {
    UdpSocket::bind((Ipv4Addr::LOCALHOST, 0))
}

fn wrap(socket: UdpSocket) -> Test<Box<dyn AsyncUdpSocket>> {
    socket.set_nonblocking(true)?;
    let runtime = noq::default_runtime().ok_or("no runtime")?;
    Ok(runtime.wrap_udp_socket(socket)?)
}

fn profile(
    mapping: NatFinding<MappingBehavior>,
    allocation: NatFinding<PortAllocation>,
) -> Profile {
    Profile {
        mapping,
        filtering: NatFinding::Unknown,
        allocation,
    }
}

/// Two of these search with [`Pairing::Aligned`]. Counts down, because the ports of the test
/// are close to the upper end.
fn counting() -> Profile {
    profile(
        NatFinding::Observed(MappingBehavior::Apdm),
        NatFinding::Observed(PortAllocation::Sequential { delta: -1 }),
    )
}

fn random() -> Profile {
    profile(
        NatFinding::Observed(MappingBehavior::Apdm),
        NatFinding::Observed(PortAllocation::FullRandom),
    )
}

/// Against [`counting`], a search in a grid with a single target.
fn stable() -> Profile {
    profile(
        NatFinding::Observed(MappingBehavior::Eim),
        NatFinding::Unknown,
    )
}

fn unknown() -> Profile {
    profile(NatFinding::Unknown, NatFinding::Unknown)
}

const fn survey(attempt: u32) -> Signal {
    Signal::Survey { attempt }
}

const fn surveyed(attempt: u32, profile: Profile) -> Signal {
    Signal::Surveyed { attempt, profile }
}

const fn declined(attempt: u32, reason: Reason) -> Signal {
    Signal::Declined { attempt, reason }
}

const fn launch_from(attempt: u32, observed: SocketAddr, profile: Profile) -> Signal {
    Signal::Launch {
        attempt,
        observed,
        profile,
        budget: PAIRS,
    }
}

fn launch(attempt: u32, profile: Profile) -> Signal {
    launch_from(attempt, home(), profile)
}

const fn start(attempt: u32, observed: SocketAddr, budget: NonZeroU16) -> Signal {
    Signal::Start {
        attempt,
        observed,
        budget,
    }
}

/// What the relay says about the address of the other peer.
#[derive(Clone, Copy)]
enum Attest {
    Address(SocketAddr),
    Refuse,
    Ignore,
}

struct Desk {
    attest: watch::Sender<Attest>,
    /// Whether NAT probes are answered now. Otherwise they wait.
    probing: watch::Sender<bool>,
    /// Requests for the address of the other peer.
    asked: watch::Sender<usize>,
    /// Control connections and NAT probes.
    connections: watch::Sender<usize>,
}

fn count(counter: &watch::Sender<usize>) {
    counter.send_modify(|count| *count = count.saturating_add(1));
}

impl Desk {
    async fn serve(self: Arc<Self>, incoming: Incoming) {
        let observed = incoming.remote_address();
        let Ok(connection) = incoming.await else {
            return;
        };
        let mut ignored = Vec::new();
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(request) = recv.read_to_end(PROBE_MESSAGE_LEN).await else {
                continue;
            };
            let answer = if request == [PEER] {
                count(&self.asked);
                let attest = *self.attest.borrow();
                match attest {
                    Attest::Address(address) => PeerAddress(address).encode().to_vec(),
                    Attest::Refuse => AppErrorCode::Unavailable.as_u32().to_be_bytes().to_vec(),
                    Attest::Ignore => {
                        ignored.push(send);
                        continue;
                    }
                }
            } else if ProbeMode::decode(&request).is_some() {
                let mut probing = self.probing.subscribe();
                if probing.wait_for(|answers| *answers).await.is_err() {
                    return;
                }
                let offer = ProbeOffer {
                    observed,
                    alternate_port: None,
                    alternate_ip: None,
                };
                offer.encode().to_vec()
            } else {
                continue;
            };
            let _lost = send.write_all(&answer).await;
            let _lost = send.finish();
        }
    }
}

struct FakeRelay {
    endpoint: Endpoint,
    key: PeerId,
    desk: Arc<Desk>,
}

impl FakeRelay {
    fn new(attest: Attest) -> Test<Self> {
        let identity = Identity::from_seed(RELAY)?;
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        transport.send_observed_address_reports(true);
        let endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            Some(identity.server_config(None, transport)?),
            wrap(bind()?)?,
            noq::default_runtime().ok_or("no runtime")?,
        )?;
        let desk = Arc::new(Desk {
            attest: watch::Sender::new(attest),
            probing: watch::Sender::new(true),
            asked: watch::Sender::new(0),
            connections: watch::Sender::new(0),
        });
        let (listener, serving) = (endpoint.clone(), Arc::clone(&desk));
        tokio::spawn(async move {
            while let Some(incoming) = listener.accept().await {
                count(&serving.connections);
                tokio::spawn(Arc::clone(&serving).serve(incoming));
            }
        });
        Ok(Self {
            endpoint,
            key: identity.peer_id(),
            desk,
        })
    }

    /// Attests [`home`].
    fn truthful() -> Test<Self> {
        Self::new(Attest::Address(home()))
    }

    fn traversal(&self) -> Test<NatTraversal> {
        let observer = NatProbeObserver {
            address: self.endpoint.local_addr()?,
            public_key: self.key,
        };
        Ok(NatTraversal::new(NatTraversalConfig::new(
            vec![observer],
            binding(),
        ))?)
    }

    /// A traversal that has already measured `profile`.
    fn measured(&self, profile: Profile) -> Test<NatTraversal> {
        let traversal = self.traversal()?;
        traversal.remember(profile);
        Ok(traversal)
    }

    /// Requests for an address, and connections, since the relay has started.
    fn load(&self) -> (usize, usize) {
        (*self.desk.asked.borrow(), *self.desk.connections.borrow())
    }

    /// As `relay_control::attach`, but without an allocation: the peers of the test send to each
    /// other directly, and only the coordinator uses the relay.
    async fn link(&self, identity: &Identity, peer: SocketAddr, budget: u16) -> Test<RelayLink> {
        let guards = allow_all();
        let socket = bind()?;
        let local = socket.local_addr()?;
        let physical = Guarded::new(wrap(socket)?, ConnectionPath::UdpRelay, guards.network);
        let port = Arc::new(physical.probe_port());
        let control_endpoint = Endpoint::new_with_abstract_socket(
            build_endpoint_config(),
            None,
            Box::new(physical),
            noq::default_runtime().ok_or("no runtime")?,
        )?;
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        transport.receive_observed_address_reports(true);
        let tls = identity.client_config(self.key, transport)?;
        let sni = rpk_sni_for_peer(self.key)?;
        let address = self.endpoint.local_addr()?;
        let control = control_endpoint
            .connect_with(tls, address, &sni.to_str())?
            .await?;
        let (_, challenges) = watch::channel([0; 16]);
        let link = RelayLink {
            control,
            control_endpoint,
            challenges,
            verifier: guards.authorizer,
            gate: Arc::new(DirectGate::new(local, peer, budget.into())),
            side: Arc::default(),
            port,
            identity: Arc::new(identity.share()),
        };
        let reported = async {
            while link.external_address().is_none() {
                sleep(Duration::from_millis(1)).await;
            }
        };
        timeout(SOON, reported).await?;
        Ok(link)
    }

    /// Connects an honest peer in this `role` to an attacker.
    async fn pair(
        &self,
        traversal: Option<&NatTraversal>,
        budget: u16,
        role: Role,
    ) -> Test<(NativeSession, Attacker)> {
        let (near, far) = (bind()?, bind()?);
        let (near_address, far_address) = (near.local_addr()?, far.local_addr()?);
        let (honest, attacker) = (Identity::from_seed(HONEST)?, Identity::from_seed(ATTACKER)?);
        let (honest_key, attacker_key) = (honest.peer_id(), attacker.peer_id());
        let dials = role == Role::Initiator;
        let (initiator, responder) = if dials {
            (honest_key, attacker_key)
        } else {
            (attacker_key, honest_key)
        };
        let mut payload = ticket(initiator, responder)?.payload;
        payload.punch_budget = budget;
        let key = SigningKey::from_bytes(&[9; 32]);
        let signed = SignedTicket::sign("issuer".into(), payload, &key);

        let link = self.link(&honest, far_address, budget).await?;
        let config = PeerConnConfig {
            traversal: traversal.cloned(),
            ..PeerConnConfig::default()
        };
        let route = ConnectionPath::UdpRelay;
        let pin = (!dials).then_some(attacker_key);
        let honest = NativeEndpoint::new(wrap(near)?, honest, allow_all(), config, route, pin)?
            .with_relay(link);
        let config = PeerConnConfig::default();
        let pin = dials.then_some(honest_key);
        let attacker = NativeEndpoint::new(wrap(far)?, attacker, allow_all(), config, route, pin)?;
        let peers = PeerPair {
            initiator,
            responder,
            remote: honest_key,
        };
        let version = ProtocolVersion::negotiate(&[PROTOCOL_VERSION], PROTOCOL_VERSION)?;
        let auth = attacker
            .guards
            .authorize(route, signed.clone(), peers, version)?;
        if dials {
            let connecting = async { Ok(honest.connect(far_address, attacker_key, signed).await?) };
            tokio::try_join!(connecting, Attacker::accept(attacker, auth))
        } else {
            let accepting = async { Ok(honest.accept().await?) };
            tokio::try_join!(accepting, Attacker::dial(attacker, auth, near_address))
        }
    }

    /// An honest responder with all features, and an attacker that has its profile.
    async fn surveyed(&self, traversal: &NatTraversal) -> Test<(NativeSession, Attacker)> {
        let pair = self
            .pair(Some(traversal), PUNCH_BUDGET, Role::Responder)
            .await?;
        pair.1.send(&survey(1)).await?;
        let answer = pair.1.answer().await?;
        assert!(matches!(answer, Signal::Surveyed { attempt: 1, .. }));
        Ok(pair)
    }
}

/// One end of a session without the tasks that serve it.
struct Attacker {
    _endpoint: NativeEndpoint,
    connection: Connection,
    ticket: Bytes,
}

impl Attacker {
    async fn dial(
        endpoint: NativeEndpoint,
        auth: SessionAuthorization,
        address: SocketAddr,
    ) -> Test<Self> {
        let remote = auth.peers().remote;
        let transport = quarantine_transport(endpoint.route, false, &endpoint.config.congestion)?;
        let tls = endpoint.identity.client_config(remote, transport)?;
        let sni = rpk_sni_for_peer(remote)?;
        let connecting = endpoint
            .endpoint
            .connect_with(tls, address, &sni.to_str())?;
        let encoded = endpoint.encode_ticket(&auth)?;
        let dialed = endpoint.dial(connecting, remote, &auth, encoded).await?;
        Self::new(endpoint, dialed.connection, auth)
    }

    async fn accept(endpoint: NativeEndpoint, auth: SessionAuthorization) -> Test<Self> {
        let incoming = endpoint.endpoint.accept().await.ok_or("closed")?;
        let mut admission = Admission::read(incoming, SOON).await?;
        let ack = endpoint.acknowledgement(&admission.connection, &auth)?;
        admission.send.write_all(&ack).await?;
        admission.send.finish()?;
        Self::new(endpoint, admission.connection, auth)
    }

    fn new(
        endpoint: NativeEndpoint,
        connection: Connection,
        auth: SessionAuthorization,
    ) -> Test<Self> {
        let ticket = endpoint.encode_ticket(&auth)?;
        let peer = endpoint.peer(&connection, auth)?;
        endpoint.upgrade(&connection, &peer, endpoint.auth_deadline()?)?;
        Ok(Self {
            _endpoint: endpoint,
            connection,
            ticket,
        })
    }

    async fn send_raw(&self, message: &[u8]) -> Test {
        let mut send = Message::new(self.connection.open_uni().await?);
        send.write_all(message).await?;
        Ok(send.finish()?)
    }

    async fn send(&self, signal: &Signal) -> Test {
        self.send_raw(&wire(signal)).await
    }

    async fn message(&self, limit: Duration) -> Test<(u8, Vec<u8>)> {
        let reading = async {
            let mut recv = self.connection.accept_uni().await?;
            Test::Ok(recv.read_to_end(MAX_TICKET_BYTES).await?)
        };
        let message = timeout(limit, reading).await??;
        let (kind, body) = message.split_first().ok_or("an empty message")?;
        Ok((*kind, body.to_vec()))
    }

    /// The next message, which has to be a signal.
    async fn answer_within(&self, limit: Duration) -> Test<Signal> {
        let (kind, body) = self.message(limit).await?;
        Ok(Signal::decode(kind, &body).ok_or("not a signal")?)
    }

    async fn answer(&self) -> Test<Signal> {
        self.answer_within(SOON).await
    }

    /// Returns once the peer has dealt with all earlier signals. Fails if the session has ended,
    /// or if the peer has answered any of them.
    async fn settle(&self) -> Test {
        // The peer reads its streams in order, and answers the renewal on the ticket that it
        // already has. The second time, its coordinator has run since the last signal.
        for _ in 0..2 {
            self.send_raw(&[&[RENEW], &*self.ticket].concat()).await?;
            let (kind, body) = self.message(SOON).await?;
            if kind != RENEWED {
                return Err(format!("unexpected {:?}", Signal::decode(kind, &body)).into());
            }
            assert!(body.ends_with(&[0; 4]), "the renewal was refused");
        }
        Ok(())
    }

    /// Whether the peer has ended the session because of a violation.
    async fn is_expelled(&self) -> Test<bool> {
        let ended = timeout(SOON, self.connection.closed()).await?;
        let denied = VarInt::from_u32(AppErrorCode::PolicyDenied.as_u32());
        Ok(matches!(
            ended,
            ConnectionError::ApplicationClosed(close) if close.error_code == denied
        ))
    }
}

fn wire(signal: &Signal) -> Vec<u8> {
    let (kind, body) = signal.encode();
    [&[kind], &*body].concat()
}

const fn binding() -> LocalBinding {
    LocalBinding {
        local_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
        interface_index: None,
    }
}

fn attacker_key() -> Test<PeerId> {
    Ok(Identity::from_seed(ATTACKER)?.peer_id())
}

async fn reaches(counter: &watch::Sender<usize>, expected: usize) -> Test {
    let mut counter = counter.subscribe();
    timeout(SOON, counter.wait_for(|count| *count == expected)).await??;
    Ok(())
}

/// Whether the ledger has no entry at all, not even for a search that has ended.
fn is_unused(traversal: &NatTraversal) -> bool {
    let all = usize::from(NatTraversalConfig::DEFAULT_MAX_PAIRS);
    traversal.reserve(all, Role::Initiator).is_some()
}

/// Fails if anything has arrived, or arrives in the time of many probes.
async fn stays_silent(victim: &UdpSocket) -> Test {
    victim.set_nonblocking(true)?;
    sleep(Duration::from_millis(100)).await;
    let heard = victim.recv_from(&mut [0; 64]);
    assert!(
        matches!(&heard, Err(error) if error.kind() == ErrorKind::WouldBlock),
        "{heard:?}"
    );
    Ok(())
}

#[test]
fn only_public_addresses_are_global() -> Test {
    for ip in ["8.8.8.8", "100.128.0.1", "::ffff:8.8.8.8", "2001:db8::1"] {
        assert!(is_global(ip.parse()?), "{ip}");
    }
    for ip in [
        "10.0.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.127.255.255",
        "127.0.0.1",
        "169.254.0.1",
        "::ffff:192.168.1.1",
        "::1",
        "fd00::1",
        "fe80::1",
    ] {
        assert!(!is_global(ip.parse()?), "{ip}");
    }
    Ok(())
}

#[test]
fn permille_stays_in_range() {
    assert_eq!([0.0, 0.0041, 1.0, 1.5].map(permille), [0, 4, 1000, 1000]);
}

#[tokio::test]
async fn a_responder_never_probes_an_address_that_the_relay_does_not_attest() -> Test {
    for (attest, reason) in [
        (Attest::Address(home()), Reason::Unattested),
        (Attest::Refuse, Reason::Unavailable),
    ] {
        let relay = FakeRelay::new(attest)?;
        let traversal = relay.measured(counting())?;
        let (_honest, attacker) = relay.surveyed(&traversal).await?;
        let victim = bind()?;
        let aimed = launch_from(2, victim.local_addr()?, stable());
        attacker.send(&aimed).await?;
        assert_eq!(attacker.answer().await?, declined(2, reason));
        stays_silent(&victim).await?;
        assert_eq!(relay.load().0, 1);
        // The attempt still counts, or the peer could repeat it at will.
        assert!(is_unused(&traversal));
        let wait = traversal.wait_for(attacker_key()?, Role::Responder);
        assert!(wait.is_some());
    }
    Ok(())
}

#[tokio::test]
async fn a_responder_that_cannot_take_part_says_so() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.measured(counting())?;
    for (configured, budget) in [
        (None, PUNCH_BUDGET),
        (Some(&traversal), 8),
        (Some(&traversal), 0),
    ] {
        let (_honest, attacker) = relay.pair(configured, budget, Role::Responder).await?;
        attacker.send(&survey(1)).await?;
        assert_eq!(attacker.answer().await?, declined(1, Reason::Disabled));
        attacker.send(&launch(2, counting())).await?;
        assert_eq!(attacker.answer().await?, declined(2, Reason::Disabled));
    }
    assert_eq!(relay.load(), (0, 3));
    Ok(())
}

#[tokio::test]
async fn a_hopeless_proposal_costs_the_responder_nothing() -> Test {
    for (own, peer, reason) in [
        (stable(), stable(), Reason::LowChance),
        (random(), random(), Reason::LowChance),
        (counting(), unknown(), Reason::UnknownNat),
    ] {
        let relay = FakeRelay::truthful()?;
        let traversal = relay.measured(own)?;
        let (_honest, attacker) = relay
            .pair(Some(&traversal), PUNCH_BUDGET, Role::Responder)
            .await?;
        // An attempt to take the permit would end with `Busy`.
        let held = traversal.try_acquire().ok_or("the permit is taken")?;
        attacker.send(&launch(1, counting())).await?;
        assert_eq!(attacker.answer().await?, declined(1, Reason::Unavailable));
        attacker.send(&survey(2)).await?;
        assert!(matches!(
            attacker.answer().await?,
            Signal::Surveyed { attempt: 2, .. }
        ));
        attacker.send(&launch(3, peer)).await?;
        assert_eq!(attacker.answer().await?, declined(3, reason));
        drop(held);
        assert_eq!(relay.load(), (0, 1));
        assert!(is_unused(&traversal));
        assert_eq!(
            traversal.wait_for(attacker_key()?, Role::Responder),
            None,
            "it does not count as an attempt"
        );
    }
    Ok(())
}

#[tokio::test]
async fn repeated_proposals_reach_neither_the_relay_nor_the_rv() -> Test {
    for peer in [counting(), stable()] {
        let relay = FakeRelay::truthful()?;
        let traversal = relay.measured(counting())?;
        let (_honest, attacker) = relay.surveyed(&traversal).await?;
        attacker.send(&launch(2, peer.clone())).await?;
        let answer = attacker.answer().await?;
        assert!(matches!(answer, Signal::Start { attempt: 2, .. }));
        // The control connection, and one probe for the newest port.
        assert_eq!(relay.load(), (1, 2));
        for attempt in [3, 5, 7, 9, 11] {
            attacker.send(&survey(attempt)).await?;
            assert_eq!(attacker.answer().await?, surveyed(attempt, counting()));
            let next = attempt.saturating_add(1);
            attacker.send(&launch(next, peer.clone())).await?;
            assert_eq!(attacker.answer().await?, declined(next, Reason::Busy));
        }
        assert_eq!(relay.load(), (1, 2));
        // A new session does not help either.
        let (_other, again) = relay.surveyed(&traversal).await?;
        again.send(&launch(2, peer)).await?;
        assert_eq!(again.answer().await?, declined(2, Reason::Busy));
        assert_eq!(relay.load(), (1, 3));
    }
    Ok(())
}

#[tokio::test]
async fn one_survey_allows_three_aligned_searches_but_one_grid() -> Test {
    for (peer, allowed) in [(counting(), 3), (stable(), 1)] {
        let relay = FakeRelay::truthful()?;
        let traversal = relay.measured(counting())?;
        let (_honest, attacker) = relay.surveyed(&traversal).await?;
        for attempt in (2..).take(allowed) {
            attacker.send(&launch(attempt, peer.clone())).await?;
            let answer = attacker.answer().await?;
            assert!(
                matches!(answer, Signal::Start { attempt: number, budget, .. }
                    if number == attempt && budget <= PAIRS),
                "{answer:?}"
            );
        }
        attacker.send(&launch(9, peer)).await?;
        assert_eq!(attacker.answer().await?, declined(9, Reason::Busy));
        assert_eq!(relay.load(), (allowed, allowed.saturating_add(1)));
    }
    Ok(())
}

#[tokio::test]
async fn a_violation_ends_the_session_of_a_responder() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.measured(counting())?;
    let mut no_budget = wire(&launch(9, counting()));
    let tail = no_budget.len().saturating_sub(2);
    no_budget.truncate(tail);
    no_budget.extend_from_slice(&[0; 2]);
    let mut too_long = vec![0; MAX_TICKET_BYTES + 2];
    if let Some(kind) = too_long.first_mut() {
        *kind = RENEW;
    }
    let cases: [(&str, Vec<u8>); 12] = [
        ("the same number", wire(&survey(1))),
        ("a lower number", wire(&survey(0))),
        ("the number of a survey", wire(&launch(1, counting()))),
        ("the answer to a survey", wire(&surveyed(2, counting()))),
        ("the answer to a proposal", wire(&start(2, home(), PAIRS))),
        ("a truncated signal", vec![3, 0, 0, 0]),
        ("trailing bytes", vec![3, 0, 0, 0, 9, 0]),
        ("an unknown reason", vec![7, 0, 0, 0, 9, 7]),
        ("a proposal without budget", no_budget),
        ("an unreadable renewal", vec![RENEW, 0]),
        ("a renewal above the limit", too_long),
        ("nothing", Vec::new()),
    ];
    for (name, message) in cases {
        let (honest, attacker) = relay.surveyed(&traversal).await?;
        attacker.settle().await?;
        attacker.send_raw(&message).await?;
        assert!(attacker.is_expelled().await?, "{name}");
        assert!(honest.ticket().is_err(), "{name}");
    }
    Ok(())
}

/// An unknown message is refused at its type byte. It may have any length or never end, and
/// must not hold up the renewals behind it.
#[tokio::test]
async fn an_unknown_control_message_is_discarded() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.measured(counting())?;
    let (honest, peer) = relay.surveyed(&traversal).await?;
    let unsupported = VarInt::from_u32(AppErrorCode::Unsupported.as_u32());
    let cases = [
        vec![0, 0, 0, 0, 9],
        vec![8, 0, 0, 0, 9],
        vec![u8::MAX],
        vec![8; 2 * MAX_TICKET_BYTES],
    ];
    for message in cases {
        let mut unfinished = peer.connection.open_uni().await?;
        match unfinished.write_all(&message).await {
            Ok(()) | Err(WriteError::Stopped(_)) => {}
            Err(error) => return Err(error.into()),
        }
        // Streams are read in order, so an answered renewal means that this one is dealt with.
        peer.settle().await?;
        let stopped = timeout(SOON, unfinished.stopped()).await??;
        assert_eq!(stopped, Some(unsupported));
        honest.ticket()?;
    }
    Ok(())
}

#[tokio::test]
async fn a_request_to_the_initiator_ends_the_session() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.measured(counting())?;
    // With and without a coordinator that has something to do.
    for configured in [Some(&traversal), None] {
        for request in [survey(1), launch(1, counting())] {
            let (_honest, attacker) = relay
                .pair(configured, PUNCH_BUDGET, Role::Initiator)
                .await?;
            attacker.settle().await?;
            attacker.send(&request).await?;
            assert!(attacker.is_expelled().await?, "{request:?}");
        }
    }
    Ok(())
}

#[tokio::test]
async fn surveys_during_a_measurement_share_it() -> Test {
    let relay = FakeRelay::truthful()?;
    let (identity, guards) = (Identity::from_seed(HONEST)?, allow_all());
    let measured = relay.traversal()?;
    let measured = measured.survey(&identity, &guards, None);
    assert!(measured.await.is_some());
    let (_, each) = relay.load();
    assert!(each > 1);

    let traversal = relay.traversal()?;
    let (_honest, attacker) = relay
        .pair(Some(&traversal), PUNCH_BUDGET, Role::Responder)
        .await?;
    let before = each.saturating_add(1);
    assert_eq!(relay.load(), (0, before));
    relay.desk.probing.send_replace(false);
    for attempt in 1..=20 {
        attacker.send(&survey(attempt)).await?;
    }
    attacker.settle().await?;
    reaches(&relay.desk.connections, before.saturating_add(1)).await?;
    relay.desk.probing.send_replace(true);
    let answer = attacker.answer_within(PATIENCE).await?;
    assert!(
        matches!(answer, Signal::Surveyed { attempt: 20, .. }),
        "{answer:?}"
    );
    // The result is kept.
    attacker.send(&survey(21)).await?;
    let answer = attacker.answer().await?;
    assert!(matches!(answer, Signal::Surveyed { attempt: 21, .. }));
    attacker.settle().await?;
    assert_eq!(relay.load(), (0, before.saturating_add(each)));
    Ok(())
}

#[tokio::test]
async fn a_new_session_does_not_repeat_an_abandoned_measurement() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.traversal()?;
    relay.desk.probing.send_replace(false);
    let session = || relay.pair(Some(&traversal), PUNCH_BUDGET, Role::Responder);
    let (_honest, attacker) = session().await?;
    attacker.send(&survey(1)).await?;
    // Its control connection and the first probe.
    reaches(&relay.desk.connections, 2).await?;
    assert!(traversal.try_acquire().is_none());
    attacker.connection.close(VarInt::from_u32(0), b"");
    drop(timeout(SOON, traversal.acquire()).await??);

    let (_honest, attacker) = session().await?;
    attacker.send(&survey(1)).await?;
    assert_eq!(attacker.answer().await?, declined(1, Reason::Unavailable));
    assert_eq!(relay.load(), (0, 3));
    Ok(())
}

#[tokio::test]
async fn an_abandoned_measurement_passes_to_the_next_peer() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.traversal()?;
    relay.desk.probing.send_replace(false);
    let (_honest, attacker) = relay
        .pair(Some(&traversal), PUNCH_BUDGET, Role::Responder)
        .await?;
    attacker.send(&survey(1)).await?;
    reaches(&relay.desk.connections, 2).await?;
    let (identity, guards) = (Identity::from_seed([8; 32])?, allow_all());
    let next = traversal.survey(&identity, &guards, Some(PeerId([7; 32])));
    let abandoning = async {
        attacker.connection.close(VarInt::from_u32(0), b"");
        // The first probe of the next peer.
        reaches(&relay.desk.connections, 3).await?;
        relay.desk.probing.send_replace(true);
        Test::Ok(())
    };
    let (next, abandoned) = tokio::join!(timeout(PATIENCE, next), abandoning);
    abandoned?;
    assert!(next?.is_some());
    Ok(())
}

#[tokio::test]
async fn a_measurement_starts_again_after_a_network_change() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.traversal()?;
    relay.desk.probing.send_replace(false);
    let (honest, attacker) = relay
        .pair(Some(&traversal), PUNCH_BUDGET, Role::Responder)
        .await?;
    attacker.send(&survey(1)).await?;
    reaches(&relay.desk.connections, 2).await?;
    // The host tells only the session, so the records of the peer stay.
    honest.network_changed();
    reaches(&relay.desk.connections, 3).await?;
    relay.desk.probing.send_replace(true);
    let answer = attacker.answer_within(PATIENCE).await?;
    assert!(
        matches!(answer, Signal::Surveyed { attempt: 1, .. }),
        "{answer:?}"
    );
    Ok(())
}

/// Accompanies an honest initiator up to its proposal, which has the number 2.
async fn proposed(relay: &FakeRelay) -> Test<(NativeSession, Attacker)> {
    let traversal = relay.measured(counting())?;
    let (honest, attacker) = relay
        .pair(Some(&traversal), PUNCH_BUDGET, Role::Initiator)
        .await?;
    assert_eq!(attacker.answer_within(PATIENCE).await?, survey(1));
    // None of these answers the survey.
    for signal in [
        surveyed(9, counting()),
        start(1, home(), PAIRS),
        declined(9, Reason::Busy),
    ] {
        attacker.send(&signal).await?;
    }
    attacker.settle().await?;
    attacker.send(&surveyed(1, counting())).await?;
    let answer = attacker.answer().await?;
    assert!(
        matches!(&answer, Signal::Launch { attempt: 2, observed, profile, budget }
            if observed.ip() == binding().local_ip && *profile == counting() && *budget == PAIRS),
        "{answer:?}"
    );
    Ok((honest, attacker))
}

async fn waits_after(honest: &NativeSession, outcome: TraversalOutcome) -> Test {
    let mut state = honest.live.traversal.subscribe();
    let expected = TraversalState::Waiting(outcome);
    timeout(SOON, state.wait_for(|state| *state == expected)).await??;
    Ok(())
}

#[tokio::test]
async fn a_refused_survey_neither_stops_the_measurement_nor_leads_to_the_next_at_once() -> Test {
    let relay = FakeRelay::truthful()?;
    let traversal = relay.traversal()?;
    let (honest, attacker) = relay
        .pair(Some(&traversal), PUNCH_BUDGET, Role::Initiator)
        .await?;
    relay.desk.probing.send_replace(false);
    assert_eq!(attacker.answer_within(PATIENCE).await?, survey(1));
    attacker.send(&declined(1, Reason::Busy)).await?;
    attacker.settle().await?;
    assert!(traversal.try_acquire().is_none());
    assert_eq!(honest.traversal(), TraversalState::Working);
    relay.desk.probing.send_replace(true);
    let mut state = honest.live.traversal.subscribe();
    let busy = TraversalState::Waiting(TraversalOutcome::Busy);
    timeout(PATIENCE, state.wait_for(|state| *state == busy)).await??;
    let (_, connections) = relay.load();
    assert!(attacker.answer_within(SOON).await.is_err());
    // The result has been kept.
    let identity = Identity::from_seed([8; 32])?;
    let known = traversal.survey(&identity, &honest.live.guards, None);
    assert!(known.await.is_some());
    assert_eq!(relay.load(), (0, connections));
    Ok(())
}

async fn a_larger_budget_is_a_violation() -> Test {
    let relay = FakeRelay::truthful()?;
    let (_honest, attacker) = proposed(&relay).await?;
    let more = PAIRS.saturating_add(1);
    attacker.send(&start(2, home(), more)).await?;
    assert!(attacker.is_expelled().await?);
    Ok(())
}

async fn late_answers_are_ignored() -> Test {
    let relay = FakeRelay::truthful()?;
    let (honest, attacker) = proposed(&relay).await?;
    // Of another request, and of another kind.
    attacker.send(&start(1, home(), PAIRS)).await?;
    attacker.send(&surveyed(2, counting())).await?;
    attacker.settle().await?;
    attacker.send(&declined(2, Reason::Busy)).await?;
    waits_after(&honest, TraversalOutcome::Busy).await?;
    for late in [
        start(2, home(), PAIRS.saturating_add(1)),
        declined(2, Reason::Busy),
        surveyed(1, counting()),
    ] {
        attacker.send(&late).await?;
    }
    attacker.settle().await?;
    honest.ticket()?;
    Ok(())
}

async fn a_budget_that_leaves_no_chance_is_declined() -> Test {
    let relay = FakeRelay::truthful()?;
    let (honest, attacker) = proposed(&relay).await?;
    attacker.send(&start(2, home(), NonZeroU16::MIN)).await?;
    let answer = attacker.answer().await?;
    assert_eq!(answer, declined(2, Reason::LowChance));
    let stopped = TraversalState::Stopped(TraversalOutcome::LowChance);
    let mut state = honest.live.traversal.subscribe();
    timeout(SOON, state.wait_for(|state| *state == stopped)).await??;
    Ok(())
}

async fn a_proposal_without_an_answer_is_withdrawn() -> Test {
    let relay = FakeRelay::truthful()?;
    let (honest, attacker) = proposed(&relay).await?;
    let answer = attacker.answer_within(PATIENCE).await?;
    assert_eq!(answer, declined(2, Reason::Unavailable));
    waits_after(&honest, TraversalOutcome::TimedOut).await?;
    Ok(())
}

async fn an_unattested_start_is_declined() -> Test {
    let relay = FakeRelay::truthful()?;
    let (honest, attacker) = proposed(&relay).await?;
    let victim = bind()?;
    let aimed = start(2, victim.local_addr()?, PAIRS);
    attacker.send(&aimed).await?;
    let answer = attacker.answer().await?;
    assert_eq!(answer, declined(2, Reason::Unavailable));
    waits_after(&honest, TraversalOutcome::Unattested).await?;
    stays_silent(&victim).await
}

/// All in one, because an initiator first waits for [`SETTLE`].
#[tokio::test]
async fn an_initiator_checks_every_answer() -> Test {
    tokio::try_join!(
        a_larger_budget_is_a_violation(),
        late_answers_are_ignored(),
        an_unattested_start_is_declined(),
        a_budget_that_leaves_no_chance_is_declined(),
        a_proposal_without_an_answer_is_withdrawn(),
    )?;
    Ok(())
}

#[tokio::test]
async fn an_abandoned_proposal_releases_the_permit_and_its_reservation() -> Test {
    // `None` stands for the end of the session.
    for (next, answer) in [
        (
            Some(launch(3, unknown())),
            Some(declined(3, Reason::UnknownNat)),
        ),
        (Some(survey(3)), Some(surveyed(3, counting()))),
        (Some(declined(2, Reason::Unavailable)), None),
        (None, None),
    ] {
        // The relay leaves the responder waiting, with everything in its hands.
        let relay = FakeRelay::new(Attest::Ignore)?;
        let traversal = relay.measured(counting())?;
        let (_honest, attacker) = relay.surveyed(&traversal).await?;
        attacker.send(&launch(2, counting())).await?;
        reaches(&relay.desk.asked, 1).await?;
        assert!(traversal.try_acquire().is_none());
        assert!(!is_unused(&traversal));

        match &next {
            Some(signal) => attacker.send(signal).await?,
            None => attacker.connection.close(VarInt::from_u32(0), b""),
        }
        // Well before the relay's time is up.
        drop(timeout(SOON, traversal.acquire()).await??);
        assert!(is_unused(&traversal), "{next:?}");
        let wait = traversal.wait_for(attacker_key()?, Role::Responder);
        assert!(wait.is_some(), "{next:?}");
        if let Some(expected) = answer {
            assert_eq!(attacker.answer().await?, expected);
        }
        if next.is_some() {
            attacker.settle().await?;
        }
    }
    Ok(())
}

#[tokio::test]
async fn a_network_change_cancels_the_work_and_voids_the_survey() -> Test {
    let relay = FakeRelay::new(Attest::Ignore)?;
    let traversal = relay.measured(counting())?;
    let (honest, attacker) = relay.surveyed(&traversal).await?;
    attacker.send(&launch(2, counting())).await?;
    reaches(&relay.desk.asked, 1).await?;
    assert!(traversal.try_acquire().is_none());

    traversal.network_changed(binding());
    honest.network_changed();
    drop(timeout(SOON, traversal.acquire()).await??);
    assert!(is_unused(&traversal));
    let key = attacker_key()?;
    assert_eq!(traversal.wait_for(key, Role::Responder), None);
    assert_eq!(attacker.answer().await?, declined(2, Reason::Unavailable));
    traversal.remember(counting());
    relay.desk.attest.send_replace(Attest::Address(home()));
    attacker.send(&launch(3, counting())).await?;
    assert_eq!(attacker.answer().await?, declined(3, Reason::Unavailable));

    attacker.send(&survey(4)).await?;
    assert_eq!(attacker.answer().await?, surveyed(4, counting()));
    // The host tells the shared state first, so the session may not know yet.
    traversal.network_changed(binding());
    attacker.send(&launch(5, counting())).await?;
    assert_eq!(attacker.answer().await?, declined(5, Reason::Unavailable));
    assert_eq!(relay.load().0, 1);

    traversal.remember(counting());
    attacker.send(&survey(6)).await?;
    assert_eq!(attacker.answer().await?, surveyed(6, counting()));
    attacker.send(&launch(7, counting())).await?;
    let answer = attacker.answer().await?;
    assert!(
        matches!(answer, Signal::Start { attempt: 7, .. }),
        "{answer:?}"
    );
    Ok(())
}

#[tokio::test]
async fn a_session_forgets_its_survey_even_if_the_host_tells_only_the_session() -> Test {
    let relay = FakeRelay::new(Attest::Ignore)?;
    let traversal = relay.measured(counting())?;
    let (honest, attacker) = relay.surveyed(&traversal).await?;
    attacker.send(&launch(2, counting())).await?;
    reaches(&relay.desk.asked, 1).await?;
    honest.network_changed();
    drop(timeout(SOON, traversal.acquire()).await??);
    assert_eq!(attacker.answer().await?, declined(2, Reason::Unavailable));
    // As a second aligned search under the same survey, this would not have to wait.
    attacker.send(&launch(3, counting())).await?;
    assert_eq!(attacker.answer().await?, declined(3, Reason::Unavailable));
    assert_eq!(relay.load().0, 1);
    Ok(())
}
