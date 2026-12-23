//! Active NAT profiling against one or two rendezvous services that the host trusts.
//!
//! Each question gets its own fresh socket. A sample opens a mutually authenticated QUIC
//! connection to the RV, which proves its address by Retry and yields a probe key from the TLS
//! exporter. Stream zero carries one [`ProbeMode`] request and one [`ProbeOffer`]. `0x0D` frames
//! under that key then ask the RV to answer from its other sockets.
//!
//! A profile orders candidates. It is never proof of reachability and never an authorization.

use std::fmt;
use std::future::poll_fn;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, SocketAddr};
use std::num::{NonZeroU16, NonZeroUsize};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant as Clock};

use bytes::BufMut;
use fluxlink_proto::nat::{
    HairpinState, MappingBehavior, NatFinding, NatObservation, NatObservationScope, NatProfile,
    PortAllocation,
};
use fluxlink_proto::ticket::PeerId;
use fluxlink_proto::wire::{NatProbeKind, NatProbePacket};
use fluxlink_sock::{SockError, bind_udp_socket};
use noq::udp::{RecvMeta, Transmit};
use noq::{AsyncUdpSocket, Connection, Endpoint, UdpSender, VarInt};
use tokio::sync::mpsc;
use tokio::time::{Instant, timeout, timeout_at};

use crate::mux::{SharedEgress, multiplex};
use crate::native::socket::Guarded;
use crate::native::{NativeError, SessionGuards};
use crate::rendezvous::{ADDRESS_LEN, decode_address, encode_address, unicast};
use crate::rpk::{Identity, PROVIDER, RpkError, authenticated_peer};
use crate::{
    ConnectionPath, PathError, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};

mod classify;

use classify::{Seen, Trials};

/// Stream-zero operation for a NAT probe. It needs no ticket and grants nothing else.
pub const PROBE: u8 = 3;
/// Exact length of the request and of its reply.
pub const PROBE_MESSAGE_LEN: usize = 2 * ADDRESS_LEN + 2;

/// Longest accepted [`NatProbeConfig::budget`].
pub const MAX_PROBE_BUDGET: Duration = Duration::from_secs(60);
// One handshake with Retry and one stream take at least three round trips, so a sample that
// passes has a round trip below `MAX_WINDOW`, and each window outlasts it.
const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);
const MIN_WINDOW: Duration = Duration::from_millis(150);
const MAX_WINDOW: Duration = Duration::from_millis(750);
const SEND_TIMEOUT: Duration = Duration::from_millis(250);
/// Repetitions before silence means anything.
const ROUNDS: usize = 3;
const ALLOCATION_SAMPLES: usize = 5;
/// Limit if the first ones do not show a pattern: random ports can rise by chance.
const MAX_ALLOCATION_SAMPLES: usize = 8;
const INBOX: usize = 64;

/// What a client wants from its probe connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMode {
    /// Only the observed address and the alternate sockets.
    Observe,
    /// Also accept `0x0D` requests from this address while the connection lives.
    Filter,
}

impl ProbeMode {
    /// Zero padding gives the request the length of the reply.
    pub fn encode(self) -> [u8; PROBE_MESSAGE_LEN] {
        let mut wire = [0; PROBE_MESSAGE_LEN];
        let mut dst = wire.as_mut_slice();
        dst.put_u8(PROBE);
        dst.put_u8(u8::from(self == Self::Filter));
        wire
    }

    /// Accepts only the canonical encoding.
    pub fn decode(message: &[u8]) -> Option<Self> {
        [Self::Observe, Self::Filter]
            .into_iter()
            .find(|mode| mode.encode() == message)
    }
}

/// The RV's reply on stream zero.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProbeOffer {
    /// Validated source address of this connection.
    pub observed: SocketAddr,
    /// Another port on the address that the client has dialed.
    pub alternate_port: Option<NonZeroU16>,
    /// A socket on another address of the same RV.
    pub alternate_ip: Option<SocketAddr>,
}

impl ProbeOffer {
    pub fn encode(&self) -> [u8; PROBE_MESSAGE_LEN] {
        let mut wire = [0; PROBE_MESSAGE_LEN];
        let mut dst = wire.as_mut_slice();
        dst.put_slice(&encode_address(self.observed));
        dst.put_u16(self.alternate_port.map_or(0, NonZeroU16::get));
        if let Some(addr) = self.alternate_ip {
            dst.put_slice(&encode_address(addr));
        }
        wire
    }

    pub fn decode(wire: &[u8]) -> Result<Self, NativeError> {
        let wire: &[u8; PROBE_MESSAGE_LEN] =
            wire.try_into().map_err(|_| NativeError::Quarantine)?;
        let (observed, rest) = wire
            .split_at_checked(ADDRESS_LEN)
            .ok_or(NativeError::Quarantine)?;
        let [hi, lo, ip @ ..] = rest else {
            return Err(NativeError::Quarantine);
        };
        Ok(Self {
            observed: decode_address(observed)?,
            alternate_port: NonZeroU16::new(u16::from_be_bytes([*hi, *lo])),
            alternate_ip: if ip.iter().all(|byte| *byte == 0) {
                None
            } else {
                Some(decode_address(ip)?)
            },
        })
    }
}

/// Key for the `0x0D` frames of one authenticated connection. Never serialize or log it.
pub fn probe_key(connection: &Connection) -> Result<[u8; 32], PathError> {
    let mut key = [0; 32];
    connection
        .export_keying_material(&mut key, b"EXPORTER-FluxLink-v2-nat-probe", &[])
        .map_err(|_| PathError::RelayControlUnavailable)?;
    Ok(key)
}

/// A rendezvous service chosen by the host, with its pinned key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatProbeObserver {
    /// Primary address. The client contacts further addresses that this RV names.
    pub address: SocketAddr,
    pub public_key: PeerId,
}

/// Local side and validity of one profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NatProbeConfig {
    /// Source address of every sample. A wildcard is refused: different sources for different
    /// destinations would look like address-dependent mapping.
    pub local_ip: IpAddr,
    /// Interface to bind to, as in [`bind_udp_socket`].
    pub interface_index: Option<u32>,
    /// Recorded in every observation. `socket_generation` names this set of samples. It must
    /// not be the generation of a data socket, which the evidence does not describe.
    pub scope: NatObservationScope,
    /// Zero point of the host's monotonic observation times.
    pub origin: Clock,
    /// Validity from the start of each measurement. Unrelated to the NAT's mapping lifetime.
    pub validity: Duration,
    /// Limit for the whole collection, up to [`MAX_PROBE_BUDGET`]. Measurements that do not
    /// fit stay `Unknown`.
    pub budget: Duration,
}

/// Local failures. An unreachable or refusing RV yields `Unknown` findings instead.
#[derive(Debug, thiserror::Error)]
pub enum NatProbeError {
    #[error("invalid NAT probe configuration: {0}")]
    Configuration(&'static str),
    #[error(transparent)]
    Socket(#[from] SockError),
    #[error(transparent)]
    Native(#[from] NativeError),
}

/// Measures mapping, filtering, port allocation and hairpinning, one after the other, on
/// sockets that this call opens and closes. Fields without a measurement stay `Unobserved`.
///
/// `observers` holds one RV, or two with different addresses. Filtering needs an RV with both
/// an alternate port and an alternate IP. Mapping needs two destination addresses, from one RV
/// or from two. Ends with [`PathError::NativeUdpForbidden`] once the policy withdraws native
/// UDP. Dropping the future closes all samples.
pub async fn collect_nat_profile(
    identity: &Identity,
    guards: &SessionGuards,
    observers: &[NatProbeObserver],
    config: &NatProbeConfig,
) -> Result<NatProfile, NatProbeError> {
    guards.require_udp().map_err(NativeError::from)?;
    let (primary, second) = check_observers(observers, config.local_ip)?;
    let local_ip = config.local_ip.to_canonical();
    let begun = Clock::now();
    if config.validity.is_zero()
        || begun
            .checked_duration_since(config.origin)
            .and_then(|age| age.checked_add(config.validity)?.checked_add(config.budget))
            .is_none()
    {
        return Err(NatProbeError::Configuration("origin and validity"));
    }
    let end = Instant::now()
        .checked_add(config.budget)
        .filter(|_| !config.budget.is_zero() && config.budget <= MAX_PROBE_BUDGET)
        .ok_or(NatProbeError::Configuration("budget"))?;
    let collector = Collector {
        identity,
        guards,
        config,
        local_ip,
        end,
    };
    guards
        .while_authorized(ConnectionPath::Direct, None, async {
            Ok(Box::pin(collector.run(primary, second)).await)
        })
        .await?
}

/// The external address of a fresh socket, as `observer` sees it. `None` if the RV does not
/// answer in time. Where a NAT counts its ports upwards, this is the newest one: call it right
/// before [`crate::TraversalPlan::new`].
pub async fn observe_external_address(
    identity: &Identity,
    guards: &SessionGuards,
    observer: NatProbeObserver,
    config: &NatProbeConfig,
) -> Result<Option<SocketAddr>, NatProbeError> {
    guards.require_udp().map_err(NativeError::from)?;
    let observer = canonical(observer)?;
    let end = Instant::now()
        .checked_add(EXCHANGE_TIMEOUT)
        .ok_or(NatProbeError::Configuration("budget"))?;
    let collector = Collector {
        identity,
        guards,
        config,
        local_ip: config.local_ip.to_canonical(),
        end,
    };
    guards
        .while_authorized(ConnectionPath::Direct, None, async {
            let sample = match collector.open(None) {
                Ok(sample) => sample,
                Err(error) => return Ok(Err(error)),
            };
            let exchange = collector.exchange(&sample, observer, ProbeMode::Observe);
            Ok(Ok(exchange.await.map(|exchange| exchange.offer.observed)))
        })
        .await?
}

/// The canonical observers, if a profile can be measured with them from `local_ip`.
pub(crate) fn check_observers(
    observers: &[NatProbeObserver],
    local_ip: IpAddr,
) -> Result<(NatProbeObserver, Option<NatProbeObserver>), NatProbeError> {
    let (primary, second) = match observers {
        [one] => (canonical(*one)?, None),
        [one, two] => (canonical(*one)?, Some(canonical(*two)?)),
        _ => return Err(NatProbeError::Configuration("one or two observers")),
    };
    let local_ip = local_ip.to_canonical();
    if local_ip.is_unspecified() || local_ip.is_multicast() {
        return Err(NatProbeError::Configuration("a specific local address"));
    }
    if primary.address.is_ipv4() != local_ip.is_ipv4()
        || second.is_some_and(|other| {
            other.address == primary.address || other.address.is_ipv4() != local_ip.is_ipv4()
        })
    {
        return Err(NatProbeError::Configuration(
            "distinct observers of the local address family",
        ));
    }
    Ok((primary, second))
}

fn canonical(observer: NatProbeObserver) -> Result<NatProbeObserver, NativeError> {
    Ok(NatProbeObserver {
        address: unicast(observer.address)?,
        ..observer
    })
}

pub(crate) fn random<const N: usize>() -> Result<[u8; N], NativeError> {
    let mut bytes = [0; N];
    PROVIDER
        .secure_random
        .fill(&mut bytes)
        .map_err(|error| RpkError::Tls(error.into()))?;
    Ok(bytes)
}

/// The other sockets of `primary` that differ from it in the promised way.
fn alternates(primary: SocketAddr, offer: &ProbeOffer) -> (Option<SocketAddr>, Option<SocketAddr>) {
    let port = offer
        .alternate_port
        .map(|port| SocketAddr::new(primary.ip(), port.get()))
        .filter(|addr| *addr != primary);
    let ip = offer
        .alternate_ip
        .filter(|addr| addr.ip() != primary.ip() && addr.is_ipv4() == primary.is_ipv4());
    (port, ip)
}

struct Exchange {
    offer: ProbeOffer,
    connection: Connection,
    elapsed: Duration,
}

struct Collector<'a> {
    identity: &'a Identity,
    guards: &'a SessionGuards,
    config: &'a NatProbeConfig,
    local_ip: IpAddr,
    end: Instant,
}

impl Collector<'_> {
    async fn run(
        &self,
        primary: NatProbeObserver,
        second: Option<NatProbeObserver>,
    ) -> Result<NatProfile, NatProbeError> {
        // Filtering comes first: no other sample has contacted the alternate sockets yet.
        let filtering_since = Clock::now();
        let trials = self.filter(primary).await?;
        let mut reached = trials.is_some();
        let mapping_since = Clock::now();
        let seen = self.map(primary, second).await?;
        let filtering = trials.map_or(NatFinding::Unknown, |trials| trials.finding(&seen));
        let mapping = classify::mapping(&seen);
        let mut profile = NatProfile {
            filtering: self.record(filtering_since, filtering),
            mapping: self.record(mapping_since, mapping),
            ..NatProfile::default()
        };

        let allocation_since = Clock::now();
        let (mut samples, allocation) = self.allocate(primary).await?;
        reached |= !seen.is_empty() || !samples.is_empty();
        profile.port_alloc = self.record(allocation_since, allocation);
        // One failed handshake says nothing about UDP in general.
        profile.udp_ok = self.record(
            filtering_since,
            if reached {
                NatFinding::Observed(true)
            } else {
                NatFinding::Unknown
            },
        );

        let hairpin_since = Clock::now();
        let hairpin = self.hairpin(primary, &mut samples, mapping).await?;
        profile.hairpin = self.record(hairpin_since, hairpin);
        Ok(profile)
    }

    /// Observed now, valid from the start of the measurement.
    fn record<T>(&self, since: Clock, finding: NatFinding<T>) -> NatObservation<T> {
        let at = |time: Clock| time.saturating_duration_since(self.config.origin);
        NatObservation::Recorded {
            scope: self.config.scope,
            observed_at: at(Clock::now()),
            expires_at: at(since).saturating_add(self.config.validity),
            finding,
        }
    }

    /// Opens a fresh socket. With `only`, it cannot send to any other destination.
    fn open(&self, only: Option<SocketAddr>) -> Result<Sample, NatProbeError> {
        let runtime = noq::default_runtime().ok_or(NativeError::NoRuntime)?;
        let local = SocketAddr::new(self.local_ip, 0);
        let socket = bind_udp_socket(local, self.config.interface_index)?;
        let port = socket.local_addr().map_err(NativeError::from)?.port();
        let socket = runtime.wrap_udp_socket(socket).map_err(NativeError::from)?;
        let mut socket: Box<dyn AsyncUdpSocket> = Box::new(Guarded::new(
            socket,
            ConnectionPath::Direct,
            Arc::clone(&self.guards.network),
        ));
        if let Some(only) = only {
            socket = Box::new(Fenced {
                inner: socket,
                only,
            });
        }
        let (queue, inbox) = mpsc::channel(INBOX);
        let overflow = Arc::new(AtomicBool::new(false));
        let lost = Arc::clone(&overflow);
        let (mux, egress) = multiplex(socket, move |src, frame| {
            if let Ok(packet) = NatProbePacket::decode(frame)
                && queue
                    .try_send((SocketAddr::new(src.ip().to_canonical(), src.port()), packet))
                    .is_err()
            {
                lost.store(true, Ordering::Relaxed);
            }
        });
        let endpoint =
            Endpoint::new_with_abstract_socket(build_endpoint_config(), None, mux, runtime)
                .map_err(NativeError::from)?;
        Ok(Sample {
            endpoint,
            egress,
            port,
            inbox,
            overflow,
        })
    }

    /// `None` if the RV did not answer in time, refused, or proved another identity.
    async fn exchange(
        &self,
        sample: &Sample,
        observer: NatProbeObserver,
        mode: ProbeMode,
    ) -> Option<Exchange> {
        let started = Instant::now();
        let until = started.checked_add(EXCHANGE_TIMEOUT)?.min(self.end);
        let (offer, connection) = timeout_at(until, self.request(sample, observer, mode))
            .await
            .ok()?
            .ok()?;
        Some(Exchange {
            offer,
            connection,
            elapsed: started.elapsed(),
        })
    }

    async fn request(
        &self,
        sample: &Sample,
        observer: NatProbeObserver,
        mode: ProbeMode,
    ) -> Result<(ProbeOffer, Connection), NativeError> {
        let window = VarInt::from_u32(64);
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .receive_window(window)
            .stream_receive_window(window);
        let tls = self
            .identity
            .client_config(observer.public_key, transport)?;
        let sni = rpk_sni_for_peer(observer.public_key)?;
        let connection = sample
            .endpoint
            .connect_with(tls, observer.address, &sni.to_str())?
            .await?;
        connection.handshake_confirmed().await?;
        if authenticated_peer(&connection)? != observer.public_key {
            return Err(NativeError::Quarantine);
        }
        let (mut send, mut recv) = connection.open_bi().await?;
        send.write_all(&mode.encode()).await?;
        send.finish()?;
        let offer = ProbeOffer::decode(&recv.read_to_end(PROBE_MESSAGE_LEN).await?)?;
        Ok((offer, connection))
    }

    /// Ask for replies from sockets that this sample has never contacted.
    async fn filter(&self, primary: NatProbeObserver) -> Result<Option<Trials>, NatProbeError> {
        let mut sample = self.open(Some(primary.address))?;
        // The connection keeps the RV's grant alive until the last report.
        let Some(exchange) = self.exchange(&sample, primary, ProbeMode::Filter).await else {
            return Ok(None);
        };
        let (port, ip) = alternates(primary.address, &exchange.offer);
        let key = probe_key(&exchange.connection).map_err(NativeError::from)?;
        let mut trials = Trials::new(key, primary.address, port, ip);
        if !trials.possible() {
            return Ok(Some(trials));
        }
        let window = exchange.elapsed.clamp(MIN_WINDOW, MAX_WINDOW);
        for _ in 0..ROUNDS {
            for kind in trials.open() {
                self.ask(&sample, &mut trials, kind).await?;
            }
            self.listen(&mut sample, &mut trials, window, Trials::settled)
                .await;
            if trials.settled() {
                break;
            }
        }
        // Counts every reply sent above, and shows that the mapping outlived the silence.
        trials.expect_report();
        for _ in 0..ROUNDS {
            self.ask(&sample, &mut trials, NatProbeKind::RequestReport)
                .await?;
            self.listen(&mut sample, &mut trials, window, Trials::reported)
                .await;
            if trials.reported() {
                break;
            }
        }
        trials.lossless = !sample.overflow.load(Ordering::Relaxed);
        Ok(Some(trials))
    }

    async fn ask(
        &self,
        sample: &Sample,
        trials: &mut Trials,
        kind: NatProbeKind,
    ) -> Result<(), NativeError> {
        let request = trials.request(kind, u64::from_be_bytes(random()?));
        // The RV confirms what it has received. A lost request only leaves its count short.
        let _sent = sample.send(trials.primary(), &request).await;
        Ok(())
    }

    async fn listen(
        &self,
        sample: &mut Sample,
        trials: &mut Trials,
        window: Duration,
        done: fn(&Trials) -> bool,
    ) {
        let until = self.until(window);
        while !done(trials) {
            let Ok(Some((src, packet))) = timeout_at(until, sample.inbox.recv()).await else {
                return;
            };
            trials.receive(src, &packet);
        }
    }

    fn until(&self, window: Duration) -> Instant {
        Instant::now()
            .checked_add(window)
            .map_or(self.end, |until| until.min(self.end))
    }

    /// One socket, all known destinations, and the first of them again at the end.
    async fn map(
        &self,
        primary: NatProbeObserver,
        second: Option<NatProbeObserver>,
    ) -> Result<Vec<Seen>, NatProbeError> {
        let sample = self.open(None)?;
        let mut seen = Vec::new();
        let Some(first) = self.exchange(&sample, primary, ProbeMode::Observe).await else {
            return Ok(seen);
        };
        seen.push(Seen {
            destination: primary.address,
            external: first.offer.observed,
        });
        let (port, ip) = alternates(primary.address, &first.offer);
        let same_key = |address| NatProbeObserver { address, ..primary };
        let visits = [port.map(same_key), ip.map(same_key), second, Some(primary)];
        for observer in visits.into_iter().flatten() {
            if let Some(exchange) = self.exchange(&sample, observer, ProbeMode::Observe).await {
                seen.push(Seen {
                    destination: observer.address,
                    external: exchange.offer.observed,
                });
            }
        }
        Ok(seen)
    }

    /// Consecutive sockets toward one destination. All stay open, so none reuses a port.
    async fn allocate(
        &self,
        primary: NatProbeObserver,
    ) -> Result<(Vec<(Sample, SocketAddr)>, NatFinding<PortAllocation>), NatProbeError> {
        let mut samples = Vec::with_capacity(MAX_ALLOCATION_SAMPLES);
        let mut ports = Vec::with_capacity(MAX_ALLOCATION_SAMPLES);
        let mut finding = NatFinding::Unknown;
        while samples.len() < ALLOCATION_SAMPLES
            || (samples.len() < MAX_ALLOCATION_SAMPLES && finding == NatFinding::Unknown)
        {
            let sample = self.open(None)?;
            // A gap would hide how many ports the NAT has handed out in between.
            let Some(exchange) = self.exchange(&sample, primary, ProbeMode::Observe).await else {
                break;
            };
            ports.push((sample.port, exchange.offer.observed));
            samples.push((sample, exchange.offer.observed));
            finding = classify::allocation(&ports);
        }
        Ok((samples, finding))
    }

    /// Two sockets send to each other's external address. Both directions open their own
    /// filter first, so that only the NAT's loopback decides.
    async fn hairpin(
        &self,
        primary: NatProbeObserver,
        samples: &mut [(Sample, SocketAddr)],
        mapping: NatFinding<MappingBehavior>,
    ) -> Result<NatFinding<HairpinState>, NatProbeError> {
        let [.., (a, a_external), (b, b_external)] = samples else {
            return Ok(NatFinding::Unknown);
        };
        let to_a = NatProbePacket::new_hairpin(random()?);
        let to_b = NatProbePacket::new_hairpin(random()?);
        let mut sent = true;
        for _ in 0..ROUNDS {
            sent &= a.send(*b_external, &to_b).await;
            sent &= b.send(*a_external, &to_a).await;
            let heard = async {
                tokio::select! {
                    () = a.hear(&to_a) => {}
                    () = b.hear(&to_b) => {}
                }
            };
            if timeout_at(self.until(MIN_WINDOW), heard).await.is_ok() {
                return Ok(NatFinding::Observed(HairpinState::Supported));
            }
        }
        // Other mapping types send from a new external port, which the other filter may block.
        if !sent || mapping != NatFinding::Observed(MappingBehavior::Eim) {
            return Ok(NatFinding::Unknown);
        }
        for (sample, external) in [(&*a, *a_external), (&*b, *b_external)] {
            let again = self.exchange(sample, primary, ProbeMode::Observe).await;
            if again.is_none_or(|exchange| exchange.offer.observed != external)
                || sample.overflow.load(Ordering::Relaxed)
            {
                return Ok(NatFinding::Unknown);
            }
        }
        Ok(NatFinding::Observed(HairpinState::Unsupported))
    }
}

/// One isolated socket with its own QUIC endpoint.
struct Sample {
    endpoint: Endpoint,
    egress: SharedEgress,
    port: u16,
    inbox: mpsc::Receiver<(SocketAddr, NatProbePacket)>,
    overflow: Arc<AtomicBool>,
}

impl Sample {
    /// Whether the kernel accepted the frame.
    async fn send(&self, destination: SocketAddr, packet: &NatProbePacket) -> bool {
        let bytes = packet.encode();
        let transmit = Transmit {
            destination,
            ecn: None,
            contents: &bytes,
            segment_size: None,
            src_ip: None,
        };
        let mut sender = self.egress.create_sender();
        // A guarded sender reports a failure to the endpoint and stays pending.
        let sending = poll_fn(|cx| sender.as_mut().poll_send(&transmit, cx));
        matches!(timeout(SEND_TIMEOUT, sending).await, Ok(Ok(())))
    }

    async fn hear(&mut self, expected: &NatProbePacket) {
        while let Some((_, packet)) = self.inbox.recv().await {
            if packet == *expected {
                return;
            }
        }
        std::future::pending::<()>().await;
    }
}

impl Drop for Sample {
    fn drop(&mut self) {
        self.endpoint.close(VarInt::from_u32(0), b"probed");
    }
}

/// Drops everything that would leave for another destination. An endpoint may answer stray
/// packets with a stateless reset, which would open the NAT for their source.
#[derive(Debug)]
struct Fenced {
    inner: Box<dyn AsyncUdpSocket>,
    only: SocketAddr,
}

struct FencedSender {
    inner: Pin<Box<dyn UdpSender>>,
    only: SocketAddr,
}

impl AsyncUdpSocket for Fenced {
    fn create_sender(&self) -> Pin<Box<dyn UdpSender>> {
        Box::pin(FencedSender {
            inner: self.inner.create_sender(),
            only: self.only,
        })
    }

    fn poll_recv(
        &mut self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        self.inner.poll_recv(cx, bufs, meta)
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_receive_segments(&self) -> NonZeroUsize {
        self.inner.max_receive_segments()
    }

    fn may_fragment(&self) -> bool {
        self.inner.may_fragment()
    }
}

impl fmt::Debug for FencedSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("FencedSender").finish_non_exhaustive()
    }
}

impl UdpSender for FencedSender {
    fn poll_send(
        self: Pin<&mut Self>,
        transmit: &Transmit<'_>,
        cx: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if transmit.destination != this.only {
            return Poll::Ready(Ok(()));
        }
        this.inner.as_mut().poll_send(transmit, cx)
    }

    fn max_transmit_segments(&self) -> NonZeroUsize {
        self.inner.max_transmit_segments()
    }
}
