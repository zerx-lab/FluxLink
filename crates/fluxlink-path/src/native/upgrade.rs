//! Moves a relayed session onto a direct path of the same QUIC connection, and back.
//!
//! QUIC validates every path with the session's own keys, so this task decides only which one
//! to prefer. Each side prefers for what it sends. The gate limits where probes may go.
//!
//! An ASSIST session never returns to the relay, which must not carry its payload. It counts as
//! direct only once its relayed path is closed. Until then it has sent no payload, so losing the
//! direct path still costs nothing but time. Afterwards that ends the session, see [`silence`].

use std::future::{pending, poll_fn};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use fluxlink_proto::control::ObservabilityEventKind;
use fluxlink_proto::registry::AppScope;
use fluxlink_sock::MappedAddr;
use fluxlink_sock::policy::collect_host_candidates;
use futures_core::Stream;
use noq::{
    ConnectionError, FourTuple, NetworkChangeHint, Path, PathEvent, PathId, PathStatus, VarInt,
};
use tokio::time::{Instant, MissedTickBehavior, interval, sleep_until};

use super::coordinate::is_internal;
use super::session::Live;
use super::{NativeError, RelayLink, canonical};
use crate::{ConnectionPath, SessionPolicy, relay_control};

/// Addresses that each side may offer to the other.
pub(super) const MAX_ADDRESSES: u8 = 8;
/// The relay, a direct path, and room for one of each to replace a failed one.
pub(super) const MAX_PATHS: u32 = 4;
/// Collects the addresses that arrive together into one round.
const SETTLE: Duration = Duration::from_millis(100);
/// noq probes for about 4 s per round.
const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(300);
/// While the relay stands by, a silent direct path is given up after this time. This is how
/// long a stream stalls. Two lost keep-alives must not suffice, and a mistake costs only some
/// relayed traffic until the next attempt.
const DIRECT_IDLE: Duration = Duration::from_secs(3);
const DIRECT_KEEP_ALIVE: Duration = Duration::from_secs(1);
const STANDBY_IDLE: Duration = Duration::from_secs(15);
const STANDBY_KEEP_ALIVE: Duration = Duration::from_secs(5);
/// How often [`silence`] looks for packets from the peer.
const LISTEN: Duration = Duration::from_secs(1);
/// Pings without any packet from the peer before an ASSIST session ends. A mistake costs the
/// session, so this outlasts a short outage, e.g. a change of the Wi-Fi access point.
const UNANSWERED: u32 = 4;

/// After a network change, direct paths must be replaced. The path through the relay stays:
/// the relay learns the new address of the socket below it.
#[derive(Debug)]
pub(super) struct KeepRelay(pub(super) SocketAddr);

impl NetworkChangeHint for KeepRelay {
    fn is_path_recoverable(&self, _: PathId, path: FourTuple) -> bool {
        path.remote() == self.0
    }
}

struct Paths<'a> {
    live: &'a Live,
    relay: &'a RelayLink,
    relayed: Option<Path>,
    direct: Vec<Path>,
    /// The path on the side socket, which is closed with it.
    pooled: Option<(PathId, SocketAddr)>,
    /// The peer also prefers a direct path, so it no longer needs the relay.
    peer_promoted: bool,
    advertised: Vec<SocketAddr>,
    failures: u32,
    next: Option<Instant>,
}

/// The next item, or never once the stream has ended.
async fn next<S: Stream + Unpin>(stream: &mut S) -> S::Item {
    match poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx)).await {
        Some(item) => item,
        None => pending().await,
    }
}

fn after(delay: Duration) -> Option<Instant> {
    Instant::now().checked_add(delay)
}

/// The candidates that the peer may learn. The peer of a P2SP session is a stranger, so this
/// side keeps the addresses of its own network to itself.
fn offered(scope: AppScope, candidates: impl Iterator<Item = SocketAddr>) -> Vec<SocketAddr> {
    let mut offered = Vec::new();
    for address in candidates {
        let withheld = scope == AppScope::P2SP && is_internal(address.ip());
        if !withheld && offered.len() < usize::from(MAX_ADDRESSES) && !offered.contains(&address) {
            offered.push(address);
        }
    }
    offered
}

fn set_timers(path: &Path, idle: Option<Duration>, keep_alive: Option<Duration>) {
    // An abandoned path has no timers. Its event follows.
    let _closed = path.set_max_idle_timeout(idle);
    let _closed = path.set_keep_alive_interval(keep_alive);
}

/// Returns when the peer of an ASSIST session is silent on a direct route, about 5 s after its
/// last packet. The session cannot go on without that route, and a requester should ask another
/// helper long before the timeout of the connection. Sessions of other scopes wait for that.
///
/// noq does not end a connection when its last path is silent, so this has to.
pub(super) async fn silence(live: &Live) -> NativeError {
    let scope = live.peer.borrow().authorization().payload().app_scope;
    if scope != AppScope::ASSIST {
        return pending().await;
    }
    let mut events = live.connection.path_events();
    // Also those that replace another one after a network change.
    let mut paths = Vec::from_iter(live.connection.path(PathId::ZERO));
    let mut ticks = interval(LISTEN);
    ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (mut heard, mut unanswered) = (0, 0_u32);
    loop {
        tokio::select! {
            event = next(&mut events) => {
                if let Ok(PathEvent::Established { id, .. }) = event {
                    paths.extend(live.connection.path(id));
                }
            }
            _ = ticks.tick() => {
                let received = live.connection.stats().udp_rx.datagrams;
                let direct = live.peer.borrow().route() == ConnectionPath::Direct;
                if !direct || received != heard {
                    (heard, unanswered) = (received, 0);
                    continue;
                }
                // Counts pings rather than time, which also passes while the host sleeps.
                if unanswered == UNANSWERED {
                    return ConnectionError::TimedOut.into();
                }
                unanswered = unanswered.saturating_add(1);
                paths.retain(|path| path.ping().is_ok());
            }
        }
    }
}

/// Runs until dropped, or until there is nothing left to do.
pub(super) async fn run(live: &Live, relay: &RelayLink) {
    tokio::join!(follow_address(relay), switch(live, relay));
}

/// Keeps relayed data flowing when this side's external address changes, whether by a move
/// to another network or because a NAT has replaced its mapping.
async fn follow_address(relay: &RelayLink) {
    let Some(path) = relay.control.path(PathId::ZERO) else {
        return;
    };
    let Ok(mut observed) = path.observed_external_addr() else {
        return;
    };
    let mut current = next(&mut observed).await;
    loop {
        let address = next(&mut observed).await;
        if address != current {
            current = address;
            // Without success the relay path times out, or the next change tries again.
            let _unconfirmed = relay_control::confirm_address(relay).await;
        }
    }
}

async fn switch(live: &Live, relay: &RelayLink) {
    if relay.gate.budget() == 0 {
        return;
    }
    // Before the gate opens, so that no path can be established unnoticed.
    let mut events = live.connection.path_events();
    let mut offers = live.connection.nat_traversal_updates();
    let Some(relayed) = live.connection.path(PathId::ZERO) else {
        return;
    };
    let mut observed = relay
        .control
        .path(PathId::ZERO)
        .and_then(|path| path.observed_external_addr().ok());
    let mut external = None;
    let mut paths = Paths {
        live,
        relay,
        relayed: Some(relayed),
        direct: Vec::new(),
        pooled: None,
        peer_promoted: false,
        advertised: Vec::new(),
        failures: 0,
        next: None,
    };
    relay.gate.open();
    paths.advertise(external).await;
    let mut relay_open = true;
    loop {
        let timer = paths.next;
        tokio::select! {
            event = next(&mut events) => match event {
                Ok(event) => paths.handle(&event),
                Err(_lagged) => paths.resync(),
            },
            _offer = next(&mut offers) => {
                live.moves.send_modify(|moves| moves.peer = moves.peer.wrapping_add(1));
                paths.try_soon();
            }
            address = async {
                match &mut observed {
                    Some(observed) => next(observed).await,
                    None => pending().await,
                }
            } => {
                external = Some(canonical(address));
                paths.advertise(external).await;
                paths.failures = 0;
                paths.try_soon();
            }
            () = live.network_changed.notified() => {
                live.moves.send_modify(|moves| moves.own = moves.own.wrapping_add(1));
                paths.advertise(external).await;
                paths.failures = 0;
                paths.try_soon();
            }
            _closed = relay.control.closed(), if relay_open => {
                relay_open = false;
                observed = None;
                paths.relay_lost();
            }
            () = async {
                match timer {
                    Some(at) => sleep_until(at).await,
                    None => pending().await,
                }
            } => {
                if live.paused.load(Ordering::Acquire) {
                    // New destinations would take ports that the search has predicted.
                    paths.next = after(FIRST_RETRY);
                } else {
                    paths.advertise(external).await;
                    paths.attempt();
                }
            }
        }
    }
}

impl Paths<'_> {
    /// Only the QUIC client can open paths. The server answers its probes.
    fn is_client(&self) -> bool {
        self.live.connection.side().is_client()
    }

    fn scope(&self) -> AppScope {
        self.live.peer.borrow().authorization().payload().app_scope
    }

    fn keeps_standby(&self) -> bool {
        self.scope() != AppScope::ASSIST
            && self.live.peer.borrow().session_policy() == SessionPolicy::Persistent
    }

    fn try_soon(&mut self) {
        let soon = after(SETTLE);
        if self.is_client()
            && self.direct.is_empty()
            && self
                .next
                .is_none_or(|at| soon.is_some_and(|soon| soon < at))
        {
            self.next = soon;
        }
    }

    /// Offers the current addresses of the shared socket, as far as the peer may learn them, and
    /// withdraws those that are gone.
    async fn advertise(&mut self, external: Option<SocketAddr>) {
        let (local, network) = (
            self.relay.gate.local(),
            Arc::clone(&self.live.guards.network),
        );
        let hosts =
            tokio::task::spawn_blocking(move || collect_host_candidates(local, network.as_ref()))
                .await
                .unwrap_or_default();
        let hosts = hosts.into_iter().map(|host| host.addr);
        let current = offered(self.scope(), external.into_iter().chain(hosts));
        let connection = &self.live.connection;
        // An error means that the peer does not support this or that the session has ended.
        // Then the session stays on the relay.
        for old in self.advertised.iter().filter(|old| !current.contains(old)) {
            let _unsupported = connection.remove_nat_traversal_address(*old);
        }
        for new in current.iter().filter(|new| !self.advertised.contains(new)) {
            let _unsupported = connection.add_nat_traversal_address(*new);
        }
        self.advertised = current;
    }

    /// Looks for a direct path, or for a new standby once there is one.
    fn attempt(&mut self) {
        self.next = None;
        if !self.is_client() {
            return;
        }
        if self.direct.is_empty() {
            // Without any address of the peer this fails. Its first offer triggers a retry.
            let _unavailable = self.live.connection.initiate_nat_traversal_round();
        } else if self.relayed.is_none()
            && self.keeps_standby()
            && self.relay.control.close_reason().is_none()
        {
            // Dropping the future does not cancel the attempt. Its event follows.
            drop(
                self.live
                    .connection
                    .open_path(self.relay.gate.relay(), PathStatus::Backup),
            );
        } else {
            return;
        }
        let delay = FIRST_RETRY
            .saturating_mul(3_u32.saturating_pow(self.failures))
            .min(MAX_RETRY);
        self.failures = self.failures.saturating_add(1);
        self.next = after(delay);
    }

    fn handle(&mut self, event: &PathEvent) {
        match event {
            PathEvent::Established { id, .. } => self.established(*id),
            PathEvent::Abandoned { id, .. } => self.abandoned(*id),
            PathEvent::RemoteStatus {
                id,
                status: PathStatus::Backup,
                ..
            } if self.relayed.as_ref().is_some_and(|path| path.id() == *id) => {
                self.peer_promoted = true;
                self.release_relay();
            }
            _ => {}
        }
    }

    /// Events were lost. Those of a path that has closed matter most.
    fn resync(&mut self) {
        let closed: Vec<PathId> = self
            .direct
            .iter()
            .chain(&self.relayed)
            .filter(|path| path.status().is_err())
            .map(Path::id)
            .chain(self.pooled.map(|(id, _)| id).filter(|id| {
                let path = self.live.connection.path(*id);
                path.is_none_or(|path| path.status().is_err())
            }))
            .collect();
        for id in closed {
            self.abandoned(id);
        }
    }

    fn established(&mut self, id: PathId) {
        let known = |path: &Path| path.id() == id;
        if self.relayed.as_ref().is_some_and(known) || self.direct.iter().any(known) {
            return;
        }
        let Some(path) = self.live.connection.path(id) else {
            return;
        };
        let Ok(remote) = path.remote_address() else {
            return;
        };
        if remote == self.relay.gate.relay() {
            // The peer could offer this address as its own. It must not count as direct.
            if self.relayed.is_none() && !self.direct.is_empty() && self.scope() != AppScope::ASSIST
            {
                set_timers(&path, Some(STANDBY_IDLE), Some(STANDBY_KEEP_ALIVE));
                let _closed = path.set_status(PathStatus::Backup);
                self.relayed = Some(path);
                self.watch_direct();
                self.next = None;
                self.failures = 0;
            } else {
                let _closed = path.close();
            }
            return;
        }
        if self.relay.side.claim(remote) {
            self.pooled = Some((id, remote));
        } else if MappedAddr::is_in_mapped_prefix(remote) {
            // Its socket has been closed meanwhile, so the path would swallow all packets.
            let _closed = path.close();
            return;
        }
        // The first one wins, usually the shortest. The client also decides for the server.
        if self.is_client() && !self.direct.is_empty() {
            let _closed = path.close();
            return;
        }
        self.relay.gate.validate(remote);
        // Before the status change: it tells the peer that it may release the relay.
        self.relay.gate.set_carries_session(true);
        let _closed = path.set_status(PathStatus::Available);
        let first = self.direct.is_empty();
        self.direct.push(path);
        self.watch_direct();
        if !first {
            return;
        }
        self.next = None;
        self.failures = 0;
        if let Some(relayed) = &self.relayed {
            set_timers(relayed, Some(STANDBY_IDLE), Some(STANDBY_KEEP_ALIVE));
            let _closed = relayed.set_status(PathStatus::Backup);
        }
        self.promoted();
        self.release_relay();
    }

    /// There is a direct path. Without payload for the relay, the session may use it at once.
    fn promoted(&self) {
        if self.relayed.is_some() && self.scope() == AppScope::ASSIST {
            self.record_carrier();
        } else {
            self.switched(ConnectionPath::Direct);
        }
    }

    fn abandoned(&mut self, id: PathId) {
        if let Some((_, peer)) = self.pooled.take_if(|(pooled, _)| *pooled == id) {
            self.relay.side.detach(peer);
        }
        if self.relayed.as_ref().is_some_and(|path| path.id() == id) {
            self.relayed = None;
            self.watch_direct();
            if !self.direct.is_empty() {
                self.promoted();
            }
            if self.keeps_standby() {
                self.next = after(FIRST_RETRY);
            } else if !self.direct.is_empty() {
                self.relay.control.close(VarInt::from_u32(0), b"detach");
            }
            return;
        }
        let before = self.direct.len();
        self.direct.retain(|path| path.id() != id);
        if self.direct.len() == before || !self.direct.is_empty() {
            self.record_carrier();
            return;
        }
        let Some(relayed) = &self.relayed else {
            // QUIC may already be opening a replacement, e.g. after a network change.
            // Otherwise it ends the connection.
            return;
        };
        self.relay.gate.set_carries_session(false);
        self.peer_promoted = false;
        let _closed = relayed.set_status(PathStatus::Available);
        // Its only path: leave the decision to the longer timeout of the connection.
        set_timers(relayed, None, None);
        self.switched(ConnectionPath::UdpRelay);
        self.failures = 0;
        self.next = after(FIRST_RETRY);
    }

    /// Detects a lost direct path early only if there is another one to change to.
    fn watch_direct(&self) {
        let (idle, keep_alive) = if self.relayed.is_some() {
            (Some(DIRECT_IDLE), Some(DIRECT_KEEP_ALIVE))
        } else {
            (None, None)
        };
        for path in &self.direct {
            set_timers(path, idle, keep_alive);
        }
    }

    fn release_relay(&self) {
        if self.peer_promoted
            && !self.direct.is_empty()
            && !self.keeps_standby()
            && let Some(relayed) = &self.relayed
        {
            let _closed = relayed.close();
        }
    }

    /// The relay has ended the allocation. Without a direct path the socket fails by itself.
    fn relay_lost(&mut self) {
        if !self.direct.is_empty()
            && let Some(relayed) = self.relayed.take()
        {
            let _closed = relayed.close();
            self.watch_direct();
            self.promoted();
        }
    }

    /// The first direct path carries the session, or else the relayed one.
    fn record_carrier(&self) {
        if let Some(path) = self.direct.first().or(self.relayed.as_ref()) {
            self.live.carrier.send_replace(path.id());
        }
    }

    fn switched(&self, route: ConnectionPath) {
        self.record_carrier();
        let limit = self.live.connection.max_datagram_size();
        let mut changed = false;
        self.live.peer.send_if_modified(|peer| {
            changed = peer.route() != route;
            peer.follow(route, limit);
            false
        });
        if changed {
            self.live.path_changed.notify_waiters();
            self.live
                .report(|path| ObservabilityEventKind::SessionPathChanged { path });
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{AddrParseError, SocketAddr};

    use fluxlink_proto::registry::AppScope;

    use super::{MAX_ADDRESSES, offered};

    #[test]
    fn a_p2sp_session_withholds_the_addresses_of_its_own_network() -> Result<(), AddrParseError> {
        let internal = [
            "10.0.0.5:7",
            "192.168.1.23:7",
            "169.254.0.1:7",
            "100.64.0.1:7",
            "[fd00::1]:7",
        ];
        let public = ["8.8.8.8:7", "[2001:db8::1]:7"];
        let parse = |list: &[&str]| -> Result<Vec<SocketAddr>, AddrParseError> {
            list.iter().map(|address| address.parse()).collect()
        };
        let (internal, public) = (parse(&internal)?, parse(&public)?);
        // The external address comes first. It is an internal one if the relay is nearby.
        let all = || internal.iter().chain(&public).copied();
        assert_eq!(offered(AppScope::P2SP, all()), public);
        assert!(offered(AppScope::DEVICE_LINK, all()).into_iter().eq(all()));
        // Withheld addresses do not take the place of others.
        let many = (0..=MAX_ADDRESSES).map(|host| SocketAddr::from(([10, 0, 0, host], 7)));
        assert_eq!(offered(AppScope::P2SP, many.chain(all())), public);
        Ok(())
    }
}
