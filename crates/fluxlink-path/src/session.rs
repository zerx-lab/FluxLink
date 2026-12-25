use std::sync::Arc;
use std::time::{Duration, Instant};

use fluxlink_proto::ticket::{SignedTicket, TicketFlags};
use fluxlink_proto::wire::MAX_RELAY_INNER_PAYLOAD;
use fluxlink_sock::{NetworkPolicy, TransportMode};

use crate::native::WindowBudget;
use crate::{
    CongestionControl, NatTraversal, PathError, PolicyGuard, SessionAuthorization,
    SessionAuthorizer,
};

/// Relay/direct lifecycle strategy for a `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionPolicy {
    /// Short-lived transfer session (e.g. P2SP): closes Path 0 relay immediately once direct Path 1 succeeds.
    Ephemeral,
    /// Long-lived session that keeps a recently validated relay as standby.
    Persistent,
}

/// Operational role of an individual path within a multipath `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathStatus {
    /// Actively carrying data traffic.
    Active,
    /// Standby relay carrying maintenance traffic until takeover.
    Backup,
    /// Path closed and reclaimed.
    Closed,
}

/// A concrete route, including the egress distinction for QUIC relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConnectionPath {
    /// Direct QUIC over native UDP.
    Direct,
    /// QUIC over the native UDP relay.
    UdpRelay,
    /// QUIC over the host's approved non-UDP relay.
    HostedRelay,
    /// Independent authenticated TCP transport.
    TcpFallback,
}

impl ConnectionPath {
    /// Application-facing transport mode.
    pub const fn mode(self) -> TransportMode {
        match self {
            Self::Direct => TransportMode::QuicDirect,
            Self::UdpRelay | Self::HostedRelay => TransportMode::Relay,
            Self::TcpFallback => TransportMode::TcpFallback,
        }
    }

    /// Only routes over native UDP need the host's permission for it.
    pub(crate) fn require_egress(self, network: &dyn NetworkPolicy) -> Result<(), PathError> {
        if matches!(self, Self::Direct | Self::UdpRelay) && !network.allow_native_udp() {
            return Err(PathError::NativeUdpForbidden);
        }
        Ok(())
    }

    /// What a ticket must grant for this route.
    pub(crate) const fn required_flags(self) -> TicketFlags {
        match self {
            Self::Direct => TicketFlags::empty(),
            Self::UdpRelay => TicketFlags::ALLOW_RELAY_DATA,
            Self::HostedRelay => {
                TicketFlags::ALLOW_TCP_FALLBACK.union(TicketFlags::ALLOW_RELAY_DATA)
            }
            Self::TcpFallback => TicketFlags::ALLOW_TCP_FALLBACK,
        }
    }

    pub(crate) fn check(
        self,
        network: &dyn NetworkPolicy,
        auth: &SessionAuthorization,
    ) -> Result<(), PathError> {
        self.require_egress(network)?;
        auth.require_flag(self.required_flags())
    }

    fn datagram_limit(self, negotiated: Option<usize>) -> Option<usize> {
        match self {
            Self::Direct => negotiated,
            // Longest short-header overhead and DATAGRAM frame metadata fit in this reserve.
            Self::UdpRelay | Self::HostedRelay => {
                negotiated.map(|limit| limit.min(MAX_RELAY_INNER_PAYLOAD.saturating_sub(48)))
            }
            Self::TcpFallback => None,
        }
        .filter(|limit| *limit > 0)
    }
}

/// Observable path state transition emitted by `PeerConn`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PathEvent {
    /// A validated direct path took over inside the same QUIC connection.
    DirectPromoted,
    /// The still-fresh relay path took over inside the same QUIC connection.
    FallbackToBackupRelay,
    /// The old transport was retired. Pending business requests require explicit recovery.
    ReconnectRequired(Reconnect),
    /// The replacement transport is admitted. Application streams can now be reopened.
    Reconnected(Reconnect),
    /// The host must release the retained relay allocation.
    BackupRetired,
    /// The live application DATAGRAM payload limit changed.
    DatagramLimitChanged(Option<usize>),
}

/// Identifies the replacement connection a host is required to dial and authenticate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Reconnect {
    /// New application transport generation.
    pub generation: u64,
    /// Policy-approved route to establish.
    pub route: ConnectionPath,
}

/// Opaque correlation token for the host's authenticated backup-health check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct BackupProbe(u64);

#[derive(Debug)]
struct Backup {
    route: ConnectionPath,
    datagram_limit: Option<usize>,
    validated_at: Instant,
    next_check: Instant,
    pending: Option<(BackupProbe, Instant)>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConnectionState {
    Connected,
    Disconnected,
    Reconnecting,
}

/// Library state for an authenticated peer connection driven by the host's transport callbacks.
/// The host owns the real connection, path failover and cancellation of its underlying streams.
#[derive(Debug)]
pub struct PeerConn {
    config: PeerConnConfig,
    // Shared with operations that check it without holding a lock on this state.
    auth: Arc<SessionAuthorization>,
    active: Reconnect,
    state: ConnectionState,
    datagram_limit: Option<usize>,
    backup: Option<Backup>,
    probe_sequence: u64,
}

const BACKUP_PROBE_INTERVAL: Duration = Duration::from_secs(15);
const BACKUP_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

impl PeerConn {
    /// Starts a session after the host has completed authenticated transport establishment.
    pub fn new(
        config: PeerConnConfig,
        auth: SessionAuthorization,
        route: ConnectionPath,
        negotiated_datagram_limit: Option<usize>,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
    ) -> Result<Self, PathError> {
        config.validate()?;
        auth.check(now_unix_secs, policy)?;
        route.check(network, &auth)?;
        Ok(Self {
            config,
            auth: Arc::new(auth),
            active: Reconnect {
                generation: 0,
                route,
            },
            state: ConnectionState::Connected,
            datagram_limit: route.datagram_limit(negotiated_datagram_limit),
            backup: None,
            probe_sequence: 0,
        })
    }

    /// Current bonded business lease. The host can renew it over its authenticated control channel.
    pub fn authorization(&self) -> &SessionAuthorization {
        &self.auth
    }

    pub(crate) fn lease(&self) -> Arc<SessionAuthorization> {
        Arc::clone(&self.auth)
    }

    /// Installs a verified successor of `current`. `false` if the connection is not live or
    /// another renewal came first.
    pub(crate) fn install_lease(
        &mut self,
        current: &Arc<SessionAuthorization>,
        next: Arc<SessionAuthorization>,
    ) -> bool {
        let valid = self.active().is_some() && Arc::ptr_eq(&self.auth, current);
        if valid {
            self.auth = next;
        }
        valid
    }

    pub(crate) const fn session_policy(&self) -> SessionPolicy {
        self.config.session_policy
    }

    pub(crate) const fn traversal(&self) -> Option<&NatTraversal> {
        self.config.traversal.as_ref()
    }

    /// Records the path that QUIC now uses in the same connection. Does not call the host.
    pub(crate) fn follow(&mut self, route: ConnectionPath, negotiated: Option<usize>) {
        self.active.route = route;
        self.datagram_limit = route.datagram_limit(negotiated);
    }

    /// Business ticket renewal does not touch the active or standby relay allocation.
    pub fn renew_authorization(
        &mut self,
        generation: u64,
        replacement: SignedTicket,
        now_unix_secs: i64,
        authorizer: &dyn SessionAuthorizer,
        policy: &dyn PolicyGuard,
    ) -> Result<(), PathError> {
        self.ensure_active(generation)?;
        let renewed = self
            .auth
            .renewed(replacement, now_unix_secs, authorizer, policy)?;
        self.auth = Arc::new(renewed);
        Ok(())
    }

    /// Generation and route that are currently accepting application operations.
    pub const fn active(&self) -> Option<Reconnect> {
        if matches!(self.state, ConnectionState::Connected) {
            Some(self.active)
        } else {
            None
        }
    }

    /// The last route, also of a connection that is no longer live.
    pub(crate) const fn route(&self) -> ConnectionPath {
        self.active.route
    }

    /// Current path status pair (active route, retained relay standby slot).
    pub fn status(&self) -> (PathStatus, PathStatus) {
        (
            if matches!(self.state, ConnectionState::Connected) {
                PathStatus::Active
            } else {
                PathStatus::Closed
            },
            if self.backup.is_some() {
                PathStatus::Backup
            } else {
                PathStatus::Closed
            },
        )
    }

    /// Current live application DATAGRAM size. Query again after any path event or MTU change.
    pub const fn max_datagram_size(&self) -> Option<usize> {
        self.datagram_limit
    }

    /// Admits a stream operation/chunk only for a live generation and current business lease.
    pub fn check_business(
        &self,
        generation: u64,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
    ) -> Result<(), PathError> {
        self.ensure_active(generation)?;
        self.auth.check(now_unix_secs, policy)?;
        self.active.route.check(network, &self.auth)
    }

    /// Dispatches a validated DATAGRAM to the active transport. The callback should return any
    /// underlying QUIC error (including an MTU or availability change while sending).
    pub fn send_datagram(
        &self,
        generation: u64,
        size: usize,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
        send: impl FnOnce() -> Result<(), PathError>,
    ) -> Result<(), PathError> {
        self.check_business(generation, now_unix_secs, network, policy)?;
        let max = self.datagram_limit.ok_or(PathError::DatagramsUnavailable)?;
        if size > max {
            return Err(PathError::DatagramTooLarge { size, max });
        }
        send()
    }

    /// Updates the active path's capacity with the host's current QUIC/path limit.
    pub fn update_datagram_limit(
        &mut self,
        generation: u64,
        negotiated: Option<usize>,
    ) -> Result<Option<PathEvent>, PathError> {
        self.ensure_active(generation)?;
        let limit = self.active.route.datagram_limit(negotiated);
        if limit == self.datagram_limit {
            return Ok(None);
        }
        self.datagram_limit = limit;
        Ok(Some(PathEvent::DatagramLimitChanged(limit)))
    }

    /// Records a verified same-QUIC direct path promotion. The host performs the actual `noq`
    /// path update and has already confirmed the direct path and any retained relay.
    pub fn direct_promoted(
        &mut self,
        generation: u64,
        now: Instant,
        direct_datagram_limit: Option<usize>,
        keep_validated_relay: bool,
        network: &dyn NetworkPolicy,
    ) -> Result<PathEvent, PathError> {
        self.ensure_active(generation)?;
        ConnectionPath::Direct.check(network, &self.auth)?;
        let route = self.active.route;
        if route.mode() != TransportMode::Relay {
            return Err(PathError::InvalidPathState);
        }
        self.backup =
            if keep_validated_relay && self.config.session_policy == SessionPolicy::Persistent {
                Some(Backup {
                    route,
                    datagram_limit: self.datagram_limit,
                    validated_at: now,
                    next_check: deadline(now, BACKUP_PROBE_INTERVAL)?,
                    pending: None,
                })
            } else {
                None
            };
        self.active.route = ConnectionPath::Direct;
        self.datagram_limit = ConnectionPath::Direct.datagram_limit(direct_datagram_limit);
        Ok(PathEvent::DirectPromoted)
    }

    /// Issues a maintenance action when a standby health validation is due. The host sends it
    /// on that specific path via its existing authenticated transport and reports the outcome.
    /// An overdue response invalidates standby eligibility until the path is revalidated.
    pub fn next_backup_probe(
        &mut self,
        generation: u64,
        now: Instant,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
    ) -> Result<Option<BackupProbe>, PathError> {
        self.ensure_active(generation)?;
        let Some(backup) = &mut self.backup else {
            return Ok(None);
        };
        self.auth.check(now_unix_secs, policy)?;
        backup.route.check(network, &self.auth)?;
        if backup.pending.is_some_and(|(_, expires)| now < expires) || now < backup.next_check {
            return Ok(None);
        }
        let next_check = deadline(now, BACKUP_PROBE_INTERVAL)?;
        let expires = deadline(now, BACKUP_PROBE_TIMEOUT)?;
        self.probe_sequence = self
            .probe_sequence
            .checked_add(1)
            .ok_or(PathError::InvalidPathState)?;
        let probe = BackupProbe(self.probe_sequence);
        backup.next_check = next_check;
        backup.pending = Some((probe, expires));
        Ok(Some(probe))
    }

    /// Records a timely authenticated response on the actual standby data path.
    pub fn confirm_backup(
        &mut self,
        generation: u64,
        probe: BackupProbe,
        now: Instant,
        negotiated_datagram_limit: Option<usize>,
    ) -> Result<(), PathError> {
        self.ensure_active(generation)?;
        let backup = self.backup.as_mut().ok_or(PathError::InvalidPathState)?;
        let Some((pending, expires)) = backup.pending else {
            return Err(PathError::StaleConnection);
        };
        let started_at = expires
            .checked_sub(BACKUP_PROBE_TIMEOUT)
            .ok_or(PathError::InvalidPathState)?;
        if pending != probe || now >= expires || now < started_at {
            return Err(PathError::StaleConnection);
        }
        backup.pending = None;
        backup.validated_at = now;
        backup.datagram_limit = backup.route.datagram_limit(negotiated_datagram_limit);
        Ok(())
    }

    /// Promotes a fresh relay after the host reports direct path loss.
    /// The activation callback must confirm the actual relay allocation and update the QUIC path.
    pub fn takeover_backup(
        &mut self,
        generation: u64,
        now: Instant,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
        activate: impl FnOnce(ConnectionPath) -> Result<(), PathError>,
    ) -> Result<PathEvent, PathError> {
        self.ensure_active(generation)?;
        let backup = self.backup.as_ref().ok_or(PathError::InvalidPathState)?;
        self.auth.check(now_unix_secs, policy)?;
        backup.route.check(network, &self.auth)?;
        if backup.pending.is_some_and(|(_, expires)| now >= expires)
            || now
                .checked_duration_since(backup.validated_at)
                .is_none_or(|age| age >= BACKUP_PROBE_INTERVAL + BACKUP_PROBE_TIMEOUT)
        {
            return Err(PathError::InvalidPathState);
        }
        activate(backup.route)?;
        self.active.route = backup.route;
        self.datagram_limit = backup.datagram_limit;
        self.backup = None;
        Ok(PathEvent::FallbackToBackupRelay)
    }

    /// Releases the standby slot while the active route remains usable.
    pub fn retire_backup(&mut self, generation: u64) -> Result<Option<PathEvent>, PathError> {
        self.ensure_active(generation)?;
        Ok(self.backup.take().map(|_| PathEvent::BackupRetired))
    }

    /// Stops admissions when the transport is lost and immediate takeover is unavailable.
    pub fn mark_disconnected(&mut self, generation: u64) -> Result<(), PathError> {
        self.ensure_active(generation)?;
        self.state = ConnectionState::Disconnected;
        self.datagram_limit = None;
        self.backup = None;
        Ok(())
    }

    /// Retires the current generation. The caller cancels old streams and restores only
    /// application checkpoints whose semantics permit retry.
    pub fn begin_reconnect(
        &mut self,
        route: ConnectionPath,
        network: &dyn NetworkPolicy,
    ) -> Result<PathEvent, PathError> {
        route.check(network, &self.auth)?;
        let generation = self
            .active
            .generation
            .checked_add(1)
            .ok_or(PathError::InvalidPathState)?;
        self.active = Reconnect { generation, route };
        self.state = ConnectionState::Reconnecting;
        self.datagram_limit = None;
        self.backup = None;
        Ok(PathEvent::ReconnectRequired(self.active))
    }

    /// Admits a freshly authenticated replacement transport with a matching version and peer pair.
    pub fn finish_reconnect(
        &mut self,
        attempt: Reconnect,
        replacement: SessionAuthorization,
        negotiated_datagram_limit: Option<usize>,
        now_unix_secs: i64,
        network: &dyn NetworkPolicy,
        policy: &dyn PolicyGuard,
    ) -> Result<PathEvent, PathError> {
        if self.state != ConnectionState::Reconnecting || self.active != attempt {
            return Err(PathError::StaleConnection);
        }
        self.auth.require_reconnect_scope(&replacement)?;
        replacement.check(now_unix_secs, policy)?;
        attempt.route.check(network, &replacement)?;
        self.auth = Arc::new(replacement);
        self.state = ConnectionState::Connected;
        self.datagram_limit = attempt.route.datagram_limit(negotiated_datagram_limit);
        Ok(PathEvent::Reconnected(attempt))
    }

    fn ensure_active(&self, generation: u64) -> Result<(), PathError> {
        if self.state != ConnectionState::Connected || self.active.generation != generation {
            Err(PathError::StaleConnection)
        } else {
            Ok(())
        }
    }
}

fn deadline(now: Instant, delay: Duration) -> Result<Instant, PathError> {
    now.checked_add(delay).ok_or(PathError::InvalidPathState)
}

/// Hardened quarantine limits enforced on direct-dial connections prior to Stream 0 Frame 0 ticket auth.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuarantineConfig {
    /// Maximum concurrent streams before ticket verification completes (must be `1`).
    pub max_streams: u8,
    /// Hard authentication deadline in milliseconds (default `2000`, max `5000`).
    pub auth_timeout_ms: u32,
    /// Whether 0-RTT is permitted inside quarantine (must be `false`).
    pub allow_0rtt: bool,
}

impl Default for QuarantineConfig {
    fn default() -> Self {
        Self {
            max_streams: 1,
            auth_timeout_ms: 2_000,
            allow_0rtt: false,
        }
    }
}

impl QuarantineConfig {
    /// Verifies mandatory zero-exposure quarantine security invariants.
    pub const fn validate(&self) -> Result<(), PathError> {
        if self.max_streams != 1 {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "quarantine max_streams must be exactly 1",
            });
        }
        if self.allow_0rtt {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "0-RTT must be disabled in direct-dial quarantine",
            });
        }
        if self.auth_timeout_ms == 0 || self.auth_timeout_ms > 5_000 {
            return Err(PathError::InvalidQuarantineConfig {
                reason: "quarantine auth_timeout_ms must be within 1..=5000",
            });
        }
        Ok(())
    }
}

/// High-level configuration for establishing or accepting a dual-mode `PeerConn`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConnConfig {
    /// Ephemeral vs Persistent backup-relay policy.
    pub session_policy: SessionPolicy,
    /// Direct-dial quarantine invariants.
    pub quarantine: QuarantineConfig,
    /// Congestion controller for the data that this side sends.
    pub congestion: CongestionControl,
    /// Lets a session on an RV look for a direct path by predicting ports, if its ticket has
    /// punch budget beyond the eight attempts of the automatic search. An authorized peer can
    /// then learn the type of this host's NAT and how it assigns ports. `None` turns this off.
    /// Direct endpoints, member relays and tunnels do not use it.
    pub traversal: Option<NatTraversal>,
    /// Memory for flow control windows above what every session has. The default is shared by the
    /// whole process.
    pub windows: WindowBudget,
}

impl Default for PeerConnConfig {
    fn default() -> Self {
        Self {
            session_policy: SessionPolicy::Ephemeral,
            quarantine: QuarantineConfig::default(),
            congestion: CongestionControl::Standard,
            traversal: None,
            windows: WindowBudget::default(),
        }
    }
}

impl PeerConnConfig {
    /// Validates configuration invariants before creating an endpoint or accepting connections.
    pub fn validate(&self) -> Result<(), PathError> {
        self.quarantine.validate()?;
        self.congestion.validate()
    }
}

#[cfg(test)]
mod tests {
    use super::{PeerConnConfig, QuarantineConfig};
    use crate::native::WindowBudget;

    #[test]
    fn endpoints_share_the_window_budget_of_the_process_by_default() {
        let budget = PeerConnConfig::default().windows;
        assert_eq!(budget, PeerConnConfig::default().windows);
        assert_eq!(budget.limit(), 512 * 1024 * 1024);
        // One of the host's own is separate, even with the same size.
        assert_ne!(budget, WindowBudget::new(budget.limit()));
    }

    #[test]
    fn quarantine_invariants_reject_unsafe_settings() -> Result<(), Box<dyn std::error::Error>> {
        let default_cfg = PeerConnConfig::default();
        default_cfg.validate()?;

        let bad_0rtt = QuarantineConfig {
            allow_0rtt: true,
            ..QuarantineConfig::default()
        };
        assert!(bad_0rtt.validate().is_err());

        let bad_streams = QuarantineConfig {
            max_streams: 2,
            ..QuarantineConfig::default()
        };
        assert!(bad_streams.validate().is_err());

        let bad_timeout = QuarantineConfig {
            auth_timeout_ms: 10_000,
            ..QuarantineConfig::default()
        };
        assert!(bad_timeout.validate().is_err());
        Ok(())
    }
}
