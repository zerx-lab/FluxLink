//! Gateway port mapping over PCP, NAT-PMP and `UPnP` IGD.
//!
//! [`GatewayPortMapper`] opens a mapping, renews it, and deletes it again. A lease only says what
//! the gateway reported: it is a candidate that still needs its own reachability check.

use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV6, UdpSocket};
use std::num::NonZeroU16;
use std::pin::pin;
use std::sync::{Arc, mpsc as reply};
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use crab_nat::{
    GatewayAddress, InternetProtocol, MappingFailure, PortMapping, PortMappingOptions,
    PortMappingType, TimeoutConfig, VersionCode, natpmp, pcp,
};
use fluxlink_sock::policy::DefaultNetworkPolicy;
use igd_next::aio::tokio::{Tokio, search_gateway, search_ipv6_firewall_gateway};
use igd_next::aio::{Gateway, Ipv6FirewallGateway};
use igd_next::{AddPortError, GatewayIpVersion, SearchOptions};
use tokio::sync::{Mutex, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::{sleep, timeout};

use crate::ports::validate_control_url;
use crate::{PathError, PortMapper, PortMappingLease, PortMappingProtocol, PortMappingRequest};

/// Default SSDP / NAT-PMP / PCP discovery timeout (2 seconds).
pub const DEFAULT_PORTMAP_TIMEOUT_SECS: u64 = 2;

/// Combined gateway discovery configuration for `UPnP` IGD / IGD:2 IPv6 (`igd-next`)
/// and NAT-PMP / PCP (`crab_nat`).
#[derive(Debug, Clone, Copy)]
pub struct PortMapDiscoveryConfig {
    /// Discovery timeout applied to gateway probes. [`GatewayPortMapper`] also applies it to each
    /// whole mapping request, renewal and deletion.
    pub timeout: Duration,
    /// IP version used to reach a `UPnP` gateway, which must announce itself over that version.
    /// With `Both`, [`GatewayPortMapper`] uses the version of the local address to map.
    pub ip_version: GatewayIpVersion,
    /// Suggested lease duration in seconds.
    pub lease_secs: u32,
    /// Default gateway to ask over PCP and NAT-PMP, which have no discovery of their own.
    /// `None` leaves only `UPnP`. It is used for local addresses of the same IP version.
    /// `fluxlink_sock::policy::InterfaceInfo::gateways` lists it for each interface.
    pub gateway: Option<IpAddr>,
    /// Index of the LAN interface (`fluxlink_sock::policy::InterfaceInfo::index`). IPv6 discovery
    /// is link-local multicast and needs it; `0` leaves the choice to the OS, which may refuse.
    pub scope_id: u32,
}

impl Default for PortMapDiscoveryConfig {
    fn default() -> Self {
        Self {
            timeout: Duration::from_secs(DEFAULT_PORTMAP_TIMEOUT_SECS),
            ip_version: GatewayIpVersion::Both,
            lease_secs: crab_nat::RECOMMENDED_MAPPING_LIFETIME_SECONDS,
            gateway: None,
            scope_id: 0,
        }
    }
}

impl PortMapDiscoveryConfig {
    /// Validate descriptor and service destinations before issuing LAN requests.
    pub fn service_endpoint(
        location: &str,
        control: &str,
        responder: IpAddr,
    ) -> Result<SocketAddr, PathError> {
        validate_control_url(control, crate::validate_ssdp_location(location, responder)?)
    }

    /// Converts discovery settings into `igd_next::SearchOptions` (`aio_tokio` + `ipv6`).
    /// One search uses one socket, so `Both` searches over IPv4 like the library default.
    pub fn to_igd_search_options(&self) -> SearchOptions {
        let mut opts = match self.ip_version {
            GatewayIpVersion::V6 => SearchOptions::ipv6(self.scope_id),
            GatewayIpVersion::V4 | GatewayIpVersion::Both => SearchOptions::default(),
        };
        opts.timeout = Some(self.timeout);
        opts.gateway_ip_version = self.ip_version;
        opts
    }

    /// Converts lease and timeout settings into `crab_nat::PortMappingOptions`.
    ///
    /// The time limit holds for one protocol. `crab_nat` starts over when it falls back from PCP
    /// to NAT-PMP, so a gateway that refuses PCP late can take nearly twice `timeout`. Callers
    /// need a limit around the whole exchange, as [`GatewayPortMapper`] has.
    pub fn to_crab_nat_options(&self) -> PortMappingOptions {
        PortMappingOptions {
            lifetime_seconds: Some(self.lease_secs),
            // Doubling waits of 1/8, 2/8 and 4/8 leave room for PCP's 5% jitter. The default
            // timeout then starts at the 250 ms that RFC 6886 recommends.
            timeout_config: Some(TimeoutConfig {
                initial_timeout: self.timeout / 8,
                max_retries: 2,
                max_retry_timeout: None,
            }),
            ..PortMappingOptions::default()
        }
    }
}

/// Why no mapping is available. As a [`PortMapper`] error every variant except
/// [`Self::UnsafeGateway`] becomes [`PathError::PortMapping`].
#[derive(Debug, thiserror::Error)]
pub enum PortMapError {
    /// The request can never be granted.
    #[error("invalid port mapping request: {0}")]
    InvalidRequest(&'static str),
    /// The whole request did not finish within [`PortMapDiscoveryConfig::timeout`].
    #[error("the gateway did not grant a mapping in time")]
    Timeout,
    /// The mapping was released, or requested again, before the gateway granted it.
    #[error("the port mapping request was withdrawn")]
    Withdrawn,
    /// The background worker is gone.
    #[error("the port mapping worker has stopped")]
    Stopped,
    /// The gateway is itself behind a NAT (private or carrier-grade address).
    #[error("the gateway's external address {0} is not public")]
    NotPublic(SocketAddr),
    /// The gateway lost its state, so earlier observations of the mapping no longer count.
    #[error("the gateway restarted")]
    GatewayRestarted,
    /// Requests now leave from another local address, which NAT-PMP would map instead.
    #[error("the route to the gateway no longer uses the mapped address")]
    RouteChanged,
    /// PCP or NAT-PMP failure.
    #[error(transparent)]
    Nat(#[from] MappingFailure),
    /// `UPnP` IGD failure.
    #[error("UPnP: {0}")]
    Upnp(#[from] igd_next::Error),
    /// The discovered `UPnP` service failed the SSRF guard.
    #[error(transparent)]
    UnsafeGateway(PathError),
    /// Every protocol failed.
    #[error("{nat}; {upnp}")]
    AllFailed {
        /// PCP or NAT-PMP failure.
        nat: Box<Self>,
        /// `UPnP` IGD failure.
        upnp: Box<Self>,
    },
}

impl From<PortMapError> for PathError {
    fn from(error: PortMapError) -> Self {
        match error {
            PortMapError::UnsafeGateway(error) => error,
            error => Self::PortMapping {
                reason: error.to_string(),
            },
        }
    }
}

/// Leases that are currently maintained, by local address.
pub type ActiveLeases = HashMap<SocketAddr, PortMappingLease>;

/// [`PortMapper`] for the local gateway: PCP, then NAT-PMP, then `UPnP` IGD, UDP only.
///
/// A returned [`PortMappingLease`] is a copy that cannot change, so ask [`Self::active_lease`] or
/// [`Self::subscribe`] whether it still holds. Leases are renewed halfway through their lifetime.
/// One failed renewal, or a gateway restart noticed then, withdraws the lease; request it again to
/// get a new one. A shorter `lease_secs` notices sooner. After system sleep an overdue renewal
/// starts within 30 seconds, but a gateway restart during that sleep can go unnoticed: the renewal
/// then maps the port again and publishes the address it gets. Gateways that report a private or
/// carrier-grade external address, or that offer permanent `UPnP` mappings only, are refused.
///
/// PCP and NAT-PMP requests leave from the address the OS routes to the gateway. If that is not
/// the address to map, NAT-PMP is skipped and gateways following RFC 6887 refuse PCP. This is the
/// normal case for a global IPv6 address behind a link-local gateway, which leaves `UPnP`.
///
/// `igd-next` fetches the `UPnP` device description after checking only that its host is the
/// responder. The private address check runs next, before any mapping request.
///
/// Dropping the mapper returns at once. Its worker thread then tries to delete all mappings and
/// exits; receivers from [`Self::subscribe`] close at that point. This takes up to the configured
/// timeout, or twice that if a request was still unanswered: its late grant is awaited, then deleted.
#[derive(Debug)]
pub struct GatewayPortMapper {
    commands: mpsc::UnboundedSender<Command>,
    leases: watch::Receiver<ActiveLeases>,
}

impl GatewayPortMapper {
    /// Starts the worker thread. Nothing is sent before the first request.
    pub fn new(config: PortMapDiscoveryConfig) -> io::Result<Self> {
        Self::with_backend(GatewayBackend { config }, config.timeout)
    }

    fn with_backend<B: Backend>(backend: B, limit: Duration) -> io::Result<Self> {
        // The trait is synchronous and may be called on a runtime thread, where blocking on that
        // same runtime could never finish. An own thread also outlives the host's runtime.
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_io()
            .enable_time()
            .build()?;
        let (commands, inbox) = mpsc::unbounded_channel();
        let (publisher, leases) = watch::channel(ActiveLeases::new());
        let worker = Worker {
            backend,
            leases: publisher,
            limit,
        };
        thread::Builder::new()
            .name("fluxlink-portmap".to_owned())
            .spawn(move || runtime.block_on(serve(Arc::new(worker), inbox)))?;
        Ok(Self { commands, leases })
    }

    /// Requests a mapping and keeps it alive until [`Self::release`] or drop. An active lease for
    /// the same local address is returned as it is.
    ///
    /// Blocks the calling thread for up to the configured timeout. If an earlier mapping for the
    /// same address is still being withdrawn, that comes first and can take twice the timeout more.
    pub fn map(&self, request: PortMappingRequest) -> Result<PortMappingLease, PortMapError> {
        let request = validate_request(request)?;
        let (answer, result) = reply::sync_channel(1);
        let job = Job { request, answer };
        self.commands
            .send(Command::Map(job))
            .map_err(|_| PortMapError::Stopped)?;
        // The worker enforces the time limit, so a lease granted at the last moment is never lost.
        result.recv().map_err(|_| PortMapError::Stopped)?
    }

    /// Stops maintaining the mapping for `local_addr` and deletes it from the gateway in the
    /// background. Does nothing when there is none.
    pub fn release(&self, local_addr: SocketAddr) {
        // A stopped worker holds no mappings.
        drop(self.commands.send(Command::Release(canonical(local_addr))));
    }

    /// Current lease for `local_addr`. `None` once it was released, lost or not renewed.
    pub fn active_lease(&self, local_addr: SocketAddr) -> Option<PortMappingLease> {
        self.leases.borrow().get(&canonical(local_addr)).copied()
    }

    /// Follows all active leases, including renewals that changed an external address.
    pub fn subscribe(&self) -> watch::Receiver<ActiveLeases> {
        self.leases.clone()
    }
}

impl PortMapper for GatewayPortMapper {
    /// See [`GatewayPortMapper::map`], which also reports the detailed error.
    fn request_mapping(&self, req: PortMappingRequest) -> Result<PortMappingLease, PathError> {
        Ok(self.map(req)?)
    }
}

/// Drops the IPv4-mapped form, flow label and zone, none of which identify a mapping.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

fn validate_request(request: PortMappingRequest) -> Result<PortMappingRequest, PortMapError> {
    let local_addr = canonical(request.local_addr);
    let ip = local_addr.ip();
    if local_addr.port() == 0 || ip.is_unspecified() || ip.is_multicast() {
        return Err(PortMapError::InvalidRequest(
            "a specific local address and port are required",
        ));
    }
    // PCP and NAT-PMP delete on zero, and `UPnP` never expires.
    if request.lease_secs == 0 {
        return Err(PortMapError::InvalidRequest("the lease must be finite"));
    }
    // A pinhole translates nothing, so peers dial the local address itself.
    if ip.is_ipv6() {
        public_endpoint(local_addr, ip, local_addr.port())?;
    }
    Ok(PortMappingRequest {
        local_addr,
        ..request
    })
}

/// Accepts an external address only if a peer on the Internet could dial it.
fn public_endpoint(local: SocketAddr, ip: IpAddr, port: u16) -> Result<SocketAddr, PortMapError> {
    let public = match ip {
        IpAddr::V4(v4) => {
            let [first, second, ..] = v4.octets();
            let carrier_grade = first == 100 && second & 0xC0 == 64;
            local.is_ipv4()
                && !carrier_grade
                && !v4.is_private()
                && DefaultNetworkPolicy::is_usable_host_v4(v4)
        }
        IpAddr::V6(v6) => local.is_ipv6() && DefaultNetworkPolicy::is_global_unicast_v6(v6),
    };
    let external = SocketAddr::new(ip, port);
    if public && port != 0 {
        Ok(external)
    } else {
        Err(PortMapError::NotPublic(external))
    }
}

/// What the gateway granted, from now on.
#[derive(Debug, Clone, Copy)]
struct Grant {
    protocol: PortMappingProtocol,
    external_addr: SocketAddr,
    lifetime: Duration,
}

impl Grant {
    fn lease(&self) -> PortMappingLease {
        PortMappingLease {
            protocol: self.protocol,
            external_addr: self.external_addr,
            lease_secs: u32::try_from(self.lifetime.as_secs()).unwrap_or(u32::MAX),
        }
    }
}

/// Protocol exchanges with a gateway. The worker bounds every call and cancels it by dropping it,
/// except `map`, which it polls on for a while to delete a mapping that was granted too late.
trait Backend: Send + Sync + 'static {
    type Mapping: Send;

    fn map(
        &self,
        request: PortMappingRequest,
    ) -> impl Future<Output = Result<(Self::Mapping, Grant), PortMapError>> + Send;

    fn renew(
        &self,
        mapping: &mut Self::Mapping,
    ) -> impl Future<Output = Result<Grant, PortMapError>> + Send;

    /// Best effort: an unreachable gateway forgets the mapping when it expires.
    fn unmap(&self, mapping: Self::Mapping) -> impl Future<Output = ()> + Send;
}

#[derive(Debug)]
struct Job {
    request: PortMappingRequest,
    answer: reply::SyncSender<Result<PortMappingLease, PortMapError>>,
}

impl Job {
    fn answer(&self, result: Result<PortMappingLease, PortMapError>) {
        // The channel holds the single answer and its receiver waits in `GatewayPortMapper::map`.
        drop(self.answer.send(result));
    }
}

#[derive(Debug)]
enum Command {
    Map(Job),
    Release(SocketAddr),
}

struct Worker<B> {
    backend: B,
    leases: watch::Sender<ActiveLeases>,
    limit: Duration,
}

/// The newest task for one local address. Dropping `stop` ends it.
struct Slot {
    stop: Option<oneshot::Sender<()>>,
    /// Held by the task that may talk to the gateway about this address. PCP and NAT-PMP delete
    /// by local port, so an old deletion must not overtake a new mapping.
    turn: Arc<Mutex<()>>,
}

async fn serve<B: Backend>(worker: Arc<Worker<B>>, mut inbox: mpsc::UnboundedReceiver<Command>) {
    let mut slots: HashMap<SocketAddr, Slot> = HashMap::new();
    let mut tasks = JoinSet::new();
    while let Some(command) = inbox.recv().await {
        while tasks.try_join_next().is_some() {}
        slots.retain(|_, slot| Arc::strong_count(&slot.turn) > 1);
        match command {
            Command::Map(job) => {
                let local = job.request.local_addr;
                let slot = slots.entry(local).or_insert_with(|| Slot {
                    stop: None,
                    turn: Arc::default(),
                });
                if slot.stop.is_some()
                    && let Some(lease) = worker.leases.borrow().get(&local)
                {
                    job.answer(Ok(*lease));
                    continue;
                }
                let (stop, stopped) = oneshot::channel();
                slot.stop = Some(stop);
                let turn = Arc::clone(&slot.turn);
                tasks.spawn(maintain(Arc::clone(&worker), job, turn, stopped));
            }
            Command::Release(local) => {
                if let Some(slot) = slots.get_mut(&local) {
                    slot.stop = None;
                }
            }
        }
    }
    drop(slots);
    while tasks.join_next().await.is_some() {}
}

/// Opens one mapping, renews it until it is stopped or lost, then deletes it.
async fn maintain<B: Backend>(
    worker: Arc<Worker<B>>,
    job: Job,
    turn: Arc<Mutex<()>>,
    mut stopped: oneshot::Receiver<()>,
) {
    let limit = worker.limit;
    // The previous holder was stopped, so it is done after a late grant and a deletion at most.
    let _turn = tokio::select! {
        biased;
        _ = &mut stopped => return job.answer(Err(PortMapError::Withdrawn)),
        turn = turn.lock_owned() => turn,
    };

    let mut opening = pin!(worker.backend.map(job.request));
    let interrupted = tokio::select! {
        biased;
        _ = &mut stopped => PortMapError::Withdrawn,
        opened = timeout(limit, &mut opening) => match opened {
            Ok(Ok((mapping, grant))) => {
                return hold(&worker, &job, mapping, grant, stopped).await;
            }
            Ok(Err(error)) => return job.answer(Err(error)),
            Err(_) => PortMapError::Timeout,
        },
    };
    job.answer(Err(interrupted));
    // The gateway may already have acted on the request.
    if let Ok(Ok((mapping, _))) = timeout(limit, opening).await {
        close(&worker, mapping).await;
    }
}

async fn hold<B: Backend>(
    worker: &Worker<B>,
    job: &Job,
    mut mapping: B::Mapping,
    mut grant: Grant,
    mut stopped: oneshot::Receiver<()>,
) {
    let published = Published {
        leases: &worker.leases,
        local: job.request.local_addr,
    };
    published.set(grant.lease());
    job.answer(Ok(grant.lease()));
    loop {
        let half = grant.lifetime / 2;
        tokio::select! {
            biased;
            _ = &mut stopped => break,
            () = elapse(half) => {}
        }
        // The other half bounds the attempt, so the lease never outlives the gateway's promise.
        let renewed = tokio::select! {
            biased;
            _ = &mut stopped => break,
            renewed = timeout(half.min(worker.limit), worker.backend.renew(&mut mapping)) => renewed,
        };
        let Ok(Ok(next)) = renewed else { break };
        grant = next;
        published.set(grant.lease());
    }
    drop(published);
    close(worker, mapping).await;
}

/// How soon a lease that ran on during system sleep is noticed after waking up.
const WAKE_CHECK: Duration = Duration::from_secs(30);

/// Waits for `period`, including time the system sleeps. `Instant` and timers may stand still
/// then, but the gateway's lease runs on.
async fn elapse(period: Duration) {
    let (awake, wall) = (Instant::now(), SystemTime::now());
    while let Some(wait) = next_wait(period, awake.elapsed(), wall.elapsed().unwrap_or_default()) {
        sleep(wait).await;
    }
}

/// The clock that moved further decides: a wall clock set back cannot delay a renewal, and one
/// set forward only renews early.
fn next_wait(period: Duration, awake: Duration, wall: Duration) -> Option<Duration> {
    let left = period.saturating_sub(awake.max(wall));
    (!left.is_zero()).then(|| left.min(WAKE_CHECK))
}

/// When the gateway last granted a lease, by both clocks. See [`elapse`].
struct GrantedAt {
    awake: Instant,
    wall: SystemTime,
}

impl GrantedAt {
    fn now() -> Self {
        Self {
            awake: Instant::now(),
            wall: SystemTime::now(),
        }
    }

    /// Whether a `UPnP` lease has run out. The gateway may then have given the port or pinhole
    /// ID to another client, and deletion names no owner.
    fn expired(&self, request: PortMappingRequest) -> bool {
        let wall = self.wall.elapsed().unwrap_or_default();
        self.awake.elapsed().max(wall) >= Duration::from_secs(upnp_lease_secs(request).into())
    }
}

async fn close<B: Backend>(worker: &Worker<B>, mapping: B::Mapping) {
    // An unreachable gateway drops the mapping when its lease ends.
    drop(timeout(worker.limit, worker.backend.unmap(mapping)).await);
}

/// Withdraws the lease on every exit, including a panic inside a protocol library.
struct Published<'a> {
    leases: &'a watch::Sender<ActiveLeases>,
    local: SocketAddr,
}

impl Published<'_> {
    fn set(&self, lease: PortMappingLease) {
        self.leases
            .send_if_modified(|active| active.insert(self.local, lease) != Some(lease));
    }
}

impl Drop for Published<'_> {
    fn drop(&mut self) {
        self.leases
            .send_if_modified(|active| active.remove(&self.local).is_some());
    }
}

/// Longest lease `WANIPv6FirewallControl` accepts. Longer `UPnP` requests are renewed instead.
const MAX_UPNP_LEASE_SECS: u32 = 86_400;
const UPNP_DESCRIPTION: &str = "FluxLink";

struct GatewayBackend {
    config: PortMapDiscoveryConfig,
}

enum GatewayMapping {
    Nat {
        mapping: PortMapping,
        local: SocketAddr,
        granted_at: Instant,
    },
    Igd {
        gateway: Box<Gateway<Tokio>>,
        request: PortMappingRequest,
        external_port: u16,
        granted_at: GrantedAt,
        /// Cleared once the gateway says another client has the port.
        owned: bool,
    },
    Pinhole {
        gateway: Ipv6FirewallGateway<Tokio>,
        request: PortMappingRequest,
        id: u16,
        granted_at: GrantedAt,
    },
}

/// `UPnP` service for the IP version of the local address.
enum IgdService {
    Wan(Box<Gateway<Tokio>>),
    Firewall(Ipv6FirewallGateway<Tokio>, SocketAddrV6),
}

impl Backend for GatewayBackend {
    type Mapping = GatewayMapping;

    async fn map(
        &self,
        request: PortMappingRequest,
    ) -> Result<(GatewayMapping, Grant), PortMapError> {
        let local = request.local_addr;
        let mut discovery = pin!(discover_igd(self.config, local));
        let Some(gateway) = self
            .config
            .gateway
            .filter(|gateway| gateway.is_ipv4() == local.is_ipv4())
        else {
            return map_igd(discovery.await?, request).await;
        };

        // A silent gateway takes half the time, and a sixteenth to withdraw the request; the
        // worker cuts off one that answers late. Discovery changes nothing on the gateway, so it
        // can run meanwhile and leave the rest for the mapping itself.
        let options = PortMapDiscoveryConfig {
            timeout: self.config.timeout / 2,
            lease_secs: request.lease_secs,
            ..self.config
        }
        .to_crab_nat_options();
        let mut nat = pin!(map_nat(
            scoped_gateway(gateway, self.config.scope_id),
            local,
            options
        ));
        let mut discovered = None;
        let nat_error = loop {
            tokio::select! {
                biased;
                mapped = &mut nat => match mapped {
                    // Another protocol cannot make the same gateway's address public.
                    Ok(_) | Err(PortMapError::NotPublic(_)) => return mapped,
                    Err(error) => break error,
                },
                service = &mut discovery, if discovered.is_none() => discovered = Some(service),
            }
        };
        let service = match discovered {
            Some(service) => service,
            None => discovery.await,
        };
        let mapped = match service {
            Ok(service) => map_igd(service, request).await,
            Err(error) => Err(error),
        };
        mapped.map_err(|upnp| PortMapError::AllFailed {
            nat: Box::new(nat_error),
            upnp: Box::new(upnp),
        })
    }

    async fn renew(&self, mapping: &mut GatewayMapping) -> Result<Grant, PortMapError> {
        match mapping {
            GatewayMapping::Nat {
                mapping,
                local,
                granted_at,
            } => {
                if misrouted(mapping, *local) {
                    return Err(PortMapError::RouteChanged);
                }
                let before = mapping.gateway_epoch();
                mapping.renew().await?;
                let elapsed = granted_at.elapsed();
                *granted_at = Instant::now();
                if gateway_restarted(before, mapping.gateway_epoch(), elapsed) {
                    return Err(PortMapError::GatewayRestarted);
                }
                nat_grant(mapping, *local).await
            }
            GatewayMapping::Igd {
                gateway,
                request,
                external_port,
                granted_at,
                owned,
            } => {
                let asked_at = GrantedAt::now();
                let added = gateway
                    .add_port(
                        igd_next::PortMappingProtocol::UDP,
                        *external_port,
                        request.local_addr,
                        upnp_lease_secs(*request),
                        UPNP_DESCRIPTION,
                    )
                    .await;
                if matches!(added, Err(AddPortError::PortInUse)) {
                    *owned = false;
                }
                added.map_err(igd_next::Error::from)?;
                *granted_at = asked_at;
                igd_grant(gateway, *request, *external_port).await
            }
            GatewayMapping::Pinhole {
                gateway,
                request,
                id,
                granted_at,
            } => {
                let asked_at = GrantedAt::now();
                gateway
                    .update_pinhole(*id, upnp_lease_secs(*request))
                    .await
                    .map_err(igd_next::Error::from)?;
                *granted_at = asked_at;
                Ok(pinhole_grant(*request))
            }
        }
    }

    async fn unmap(&self, mapping: GatewayMapping) {
        match mapping {
            GatewayMapping::Nat { mapping, local, .. } => {
                // The request would delete a mapping of the other address.
                if !misrouted(&mapping, local) {
                    drop(mapping.try_drop().await);
                }
            }
            GatewayMapping::Igd {
                gateway,
                request,
                external_port,
                granted_at,
                owned,
            } => {
                if owned && !granted_at.expired(request) {
                    let udp = igd_next::PortMappingProtocol::UDP;
                    drop(gateway.remove_port(udp, external_port).await);
                }
            }
            GatewayMapping::Pinhole {
                gateway,
                request,
                id,
                granted_at,
            } => {
                if !granted_at.expired(request) {
                    drop(gateway.remove_pinhole(id).await);
                }
            }
        }
    }
}

fn scoped_gateway(gateway: IpAddr, scope_id: u32) -> GatewayAddress {
    match gateway {
        IpAddr::V6(v6) if v6.is_unicast_link_local() => GatewayAddress::IpV6(v6, Some(scope_id)),
        _ => gateway.into(),
    }
}

/// Whether packets to an IPv4 `gateway` leave from the IP of `local`. Sends nothing.
fn leaves_from(gateway: IpAddr, local: SocketAddr) -> bool {
    let source = || {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.connect((gateway, crab_nat::GATEWAY_PORT))?;
        socket.local_addr()
    };
    source().is_ok_and(|source: SocketAddr| source.ip() == local.ip())
}

/// NAT-PMP requests do not name a client, so the gateway acts for the address they come from.
fn misrouted(mapping: &PortMapping, local: SocketAddr) -> bool {
    matches!(mapping.mapping_type(), PortMappingType::NatPmp)
        && !leaves_from(mapping.gateway().into(), local)
}

/// Identifies one PCP mapping to the gateway. Known in advance, it can also withdraw a request
/// that was never answered.
fn pcp_nonce() -> Option<pcp::Nonce> {
    let word = || {
        let mut bytes = [0; 4];
        crate::rpk::PROVIDER.secure_random.fill(&mut bytes).ok()?;
        Some(u32::from_be_bytes(bytes))
    };
    Some([word()?, word()?, word()?])
}

/// Asks over PCP, then over NAT-PMP if the gateway only knows that. The gateway may act on a
/// request after its time limit, so one that timed out is withdrawn, once and without retries.
async fn map_nat(
    gateway: GatewayAddress,
    local: SocketAddr,
    mut options: PortMappingOptions,
) -> Result<(GatewayMapping, Grant), PortMapError> {
    let port = NonZeroU16::new(local.port()).ok_or(PortMapError::InvalidRequest("no port"))?;
    options.external_port = Some(port);
    let udp = InternetProtocol::Udp;
    let once = options.timeout_config.map(|timing| TimeoutConfig {
        max_retries: 0,
        ..timing
    });
    let nonce = pcp_nonce();
    let request = pcp::BaseMapRequest::new(gateway, local.ip(), udp, port);
    let mapping = match pcp::port_mapping(request, nonce, None, options).await {
        Ok(mapping) => mapping,
        // NAT-PMP is IPv4 only and would map the address that the request comes from. PCP names
        // the address, so the gateway can compare the two.
        Err(pcp::Failure::UnsupportedVersion(VersionCode::NatPmp))
            if local.is_ipv4() && leaves_from(gateway.into(), local) =>
        {
            match natpmp::port_mapping(gateway, udp, port, options).await {
                Ok(mapping) => mapping,
                Err(error) => {
                    if matches!(error, natpmp::Failure::Timeout) {
                        drop(natpmp::try_drop_mapping(gateway, udp, Some(port), once).await);
                    }
                    return Err(MappingFailure::from(error).into());
                }
            }
        }
        Err(error) => {
            if let (pcp::Failure::Timeout, Some(nonce)) = (&error, nonce) {
                let range = pcp::DropMappingRange::Single {
                    protocol: udp,
                    internal_port: port,
                };
                let client = local.ip();
                drop(pcp::try_drop_mapping(gateway, client, nonce, range, once).await);
            }
            return Err(MappingFailure::from(error).into());
        }
    };
    let granted_at = Instant::now();
    match nat_grant(&mapping, local).await {
        Ok(grant) => Ok((
            GatewayMapping::Nat {
                mapping,
                local,
                granted_at,
            },
            grant,
        )),
        Err(error) => {
            drop(mapping.try_drop().await);
            Err(error)
        }
    }
}

async fn nat_grant(mapping: &PortMapping, local: SocketAddr) -> Result<Grant, PortMapError> {
    let (protocol, ip) = match mapping.mapping_type() {
        PortMappingType::Pcp { external_ip, .. } => (PortMappingProtocol::Pcp, external_ip),
        PortMappingType::NatPmp => {
            let ip = natpmp::external_address(mapping.gateway(), Some(mapping.timeout_config))
                .await
                .map_err(MappingFailure::from)?;
            (PortMappingProtocol::NatPmp, IpAddr::V4(ip))
        }
    };
    // A zero lifetime means the mapping is already gone.
    if mapping.lifetime() == 0 {
        return Err(PortMapError::Withdrawn);
    }
    Ok(Grant {
        protocol,
        external_addr: public_endpoint(local, ip, mapping.external_port().get())?,
        lifetime: Duration::from_secs(mapping.lifetime().into()),
    })
}

/// Whether the gateway's uptime counter advanced much less than our clock. RFC 6886 §3.6 allows
/// for a gateway clock that runs an eighth slow, plus two seconds of rounding and delay.
/// `elapsed` may leave out system sleep, which only hides a restart. Counting it by the wall
/// clock would turn every forward correction of that clock into a restart and a lost mapping.
fn gateway_restarted(before: u32, after: u32, elapsed: Duration) -> bool {
    let elapsed = elapsed.as_secs();
    let expected = u64::from(before).saturating_add(elapsed.saturating_sub(elapsed / 8));
    u64::from(after).saturating_add(2) < expected
}

async fn discover_igd(
    mut config: PortMapDiscoveryConfig,
    local: SocketAddr,
) -> Result<IgdService, PortMapError> {
    if config.ip_version == GatewayIpVersion::Both && local.is_ipv6() {
        config.ip_version = GatewayIpVersion::V6;
    }
    let options = config.to_igd_search_options();
    // `igd-next` only accepts a LOCATION on the responder's own IP. Require a LAN address as well
    // before asking its service for anything.
    match local {
        SocketAddr::V4(_) => {
            let gateway = search_gateway(options)
                .await
                .map_err(igd_next::Error::from)?;
            validate_control_url(&gateway.control_url, gateway.addr)
                .map_err(PortMapError::UnsafeGateway)?;
            Ok(IgdService::Wan(Box::new(gateway)))
        }
        SocketAddr::V6(client) => {
            let gateway = search_ipv6_firewall_gateway(options)
                .await
                .map_err(igd_next::Error::from)?;
            validate_control_url(&gateway.control_url, gateway.addr)
                .map_err(PortMapError::UnsafeGateway)?;
            Ok(IgdService::Firewall(gateway, client))
        }
    }
}

async fn map_igd(
    service: IgdService,
    request: PortMappingRequest,
) -> Result<(GatewayMapping, Grant), PortMapError> {
    let udp = igd_next::PortMappingProtocol::UDP;
    let local = request.local_addr;
    let lease_secs = upnp_lease_secs(request);
    match service {
        IgdService::Wan(gateway) => {
            // Ask for the address first, so an unusable one leaves nothing to clean up.
            let mut grant = igd_grant(&gateway, request, local.port()).await?;
            let granted_at = GrantedAt::now();
            let external_port = gateway
                .add_any_port(udp, local, lease_secs, UPNP_DESCRIPTION)
                .await
                .map_err(igd_next::Error::from)?;
            grant.external_addr = public_endpoint(local, grant.external_addr.ip(), external_port)?;
            let mapping = GatewayMapping::Igd {
                gateway,
                request,
                external_port,
                granted_at,
                owned: true,
            };
            Ok((mapping, grant))
        }
        IgdService::Firewall(gateway, client) => {
            let granted_at = GrantedAt::now();
            let id = gateway
                .add_pinhole(udp, client, lease_secs)
                .await
                .map_err(igd_next::Error::from)?;
            let mapping = GatewayMapping::Pinhole {
                gateway,
                request,
                id,
                granted_at,
            };
            Ok((mapping, pinhole_grant(request)))
        }
    }
}

fn upnp_lease_secs(request: PortMappingRequest) -> u32 {
    request.lease_secs.min(MAX_UPNP_LEASE_SECS)
}

/// `UPnP` does not report the granted lease, only the external address.
async fn igd_grant(
    gateway: &Gateway<Tokio>,
    request: PortMappingRequest,
    external_port: u16,
) -> Result<Grant, PortMapError> {
    let ip = gateway
        .get_external_ip()
        .await
        .map_err(igd_next::Error::from)?;
    Ok(Grant {
        protocol: PortMappingProtocol::UpnpIgdV4,
        external_addr: public_endpoint(request.local_addr, ip, external_port)?,
        lifetime: Duration::from_secs(upnp_lease_secs(request).into()),
    })
}

fn pinhole_grant(request: PortMappingRequest) -> Grant {
    Grant {
        protocol: PortMappingProtocol::UpnpIgd2V6Firewall,
        external_addr: request.local_addr,
        lifetime: Duration::from_secs(upnp_lease_secs(request).into()),
    }
}

#[cfg(test)]
mod tests;
