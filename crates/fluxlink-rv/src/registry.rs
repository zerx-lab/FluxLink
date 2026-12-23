//! One activation, one replay ledger. The registry never holds a live QUIC handle:
//! connection teardown and all asynchronous waits happen outside its lock.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use fluxlink_path::native::SessionGuards;
use fluxlink_path::relay_control::HopKeys;
use fluxlink_path::rendezvous::RendezvousTable;
use fluxlink_path::{AuthDecision, PolicyDecision, PolicyGuard, SessionAuthorizer};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketId};
use fluxlink_relay::replay::effective_time;
use fluxlink_relay::{
    AuditSink, RelayError, RelaySessionId, RelaySessionTable, SessionAttachRequest,
};
use fluxlink_sock::DefaultNetworkPolicy;
use tokio::sync::{oneshot, watch};

use crate::control::Command;
use crate::{Activation, KeyRegistration, RelayStatus, RvConfig, ServiceError};

const MAX_TICKET_KEYS: usize = 32;
pub(crate) const MAX_PENDING: usize = 512;
const MAX_PENDING_PER_PEER: usize = 8;
const MAX_PENDING_PER_IP: usize = 64;

pub(crate) type Shared = Arc<Mutex<Registry>>;

struct Active {
    instance: [u8; 16],
    table: RelaySessionTable,
    policy_key: KeyRegistration,
    ticket_keys: HashMap<String, VerifyingKey>,
    direct: Arc<RendezvousTable>,
    direct_time: i64,
    waiting: Pending,
    // A sender is removed together with the corresponding session, waking both peers.
    // It first carries the code if the relay, not a departing peer, ended the session.
    controls: HashMap<RelaySessionId, watch::Sender<Option<AppErrorCode>>>,
}

#[derive(Default)]
struct Pending {
    tickets: HashMap<TicketId, Waiting>,
    counts: HashMap<PeerId, usize>,
}

impl Pending {
    fn park(&mut self, waiting: Waiting) -> Result<(), ServiceError> {
        if self.tickets.len() >= MAX_PENDING {
            return Err(ServiceError::Unavailable);
        }
        let count = self.counts.entry(waiting.party.peer).or_default();
        if *count >= MAX_PENDING_PER_PEER {
            return Err(ServiceError::Unavailable);
        }
        *count = count.saturating_add(1);
        self.tickets
            .insert(waiting.ticket.payload.ticket_id, waiting);
        Ok(())
    }

    fn release(counts: &mut HashMap<PeerId, usize>, peer: PeerId) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = counts.entry(peer) {
            if *entry.get() == 1 {
                entry.remove();
            } else {
                *entry.get_mut() = entry.get().saturating_sub(1);
            }
        }
    }

    fn remove(&mut self, ticket: &TicketId) -> Option<Waiting> {
        let waiting = self.tickets.remove(ticket)?;
        Self::release(&mut self.counts, waiting.party.peer);
        Some(waiting)
    }

    /// Tell each peer whose ticket fails `check` why, as a new attach would.
    fn deny(&mut self, check: impl Fn(&SignedTicket) -> Result<(), RelayError>) {
        for (_, waiting) in self
            .tickets
            .extract_if(|_, waiting| check(&waiting.ticket).is_err())
        {
            Self::release(&mut self.counts, waiting.party.peer);
            if let Err(error) = check(&waiting.ticket) {
                let _cancelled = waiting.reply.send(Err(error.into()));
            }
        }
    }

    fn retain(&mut self, keep: impl Fn(&Waiting) -> bool) {
        self.tickets.retain(|_, w| {
            if keep(w) {
                return true;
            }
            Self::release(&mut self.counts, w.party.peer);
            false
        });
    }
}

pub(crate) struct Registry {
    config: RvConfig,
    /// The key that this service proves in its handshakes.
    identity: PeerId,
    active: Option<Active>,
    audit: Option<Box<dyn AuditSink>>,
}

// A private adapter, not a second issuer or policy store. The controller's
// activation installs public verification keys; registrations cannot supply one.
struct DirectTrust(Shared);

impl DirectTrust {
    fn check(
        &self,
        permitted: impl FnOnce(&Active, i64) -> Result<(), RelayError>,
    ) -> PolicyDecision {
        let checked = self
            .0
            .lock()
            .map_or(Err(RelayError::Unauthorized), |mut state| {
                let (Some(active), Ok(now)) = (state.active.as_mut(), crate::server::now()) else {
                    return Err(RelayError::Unauthorized);
                };
                // Follow the shared clock floor without touching the relay ledger. Like the
                // relay, refuse a larger rollback: the floor would freeze the policy lease.
                let floor = active.direct_time.max(active.table.last_observed_time());
                active.direct_time = effective_time(floor, now)?;
                permitted(active, active.direct_time)
            });
        match checked {
            Ok(()) => PolicyDecision::Allow,
            Err(RelayError::Revoked { code, reason }) => PolicyDecision::Deny { code, reason },
            // Passes once the clock has caught up.
            Err(RelayError::ClockRollback) => PolicyDecision::Deny {
                code: AppErrorCode::Unavailable,
                reason: "the clock was set back".into(),
            },
            Err(_) => PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "direct rendezvous unavailable".into(),
            },
        }
    }
}

impl SessionAuthorizer for DirectTrust {
    fn authorize(&self, ticket: &SignedTicket, peer: PeerId) -> AuthDecision {
        let p = &ticket.payload;
        let key = self.0.lock().ok().and_then(|state| {
            state
                .active
                .as_ref()?
                .ticket_keys
                .get(&ticket.key_id)
                .copied()
        });
        if p.relay_target == RelayTarget::Direct
            && (peer == p.initiator_pk || peer == p.responder_pk)
            && key.is_some_and(|key| ticket.verify(&key).is_ok())
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "untrusted rendezvous ticket".into(),
            }
        }
    }
}

impl PolicyGuard for DirectTrust {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        self.check(|active, now| active.permits_direct(ticket, now))
    }

    fn check_content(&self, id: &ContentId) -> PolicyDecision {
        self.check(|active, now| active.table.policy().check_content(*id, now))
    }
}

struct Participant {
    peer: PeerId,
    addr: SocketAddr,
    keys: HopKeys,
}

struct Waiting {
    party: Participant,
    ticket: SignedTicket,
    slot: Arc<AtomicU32>,
    // Dropped without a reply when the ticket or the policy lease expires.
    reply: oneshot::Sender<Offer>,
}

/// Pairing result for a parked peer. `Unavailable` reports the capacity limit that the
/// other peer ran into, `Relay` the policy change that ended this peer's authorization.
pub(crate) type Offer = Result<Grant, ServiceError>;

/// Whether the relay had no room, as opposed to denying the ticket.
pub(crate) const fn at_capacity(error: &RelayError) -> bool {
    matches!(
        error,
        RelayError::PeerLedgerFull { .. }
            | RelayError::LedgerCapacityExceeded { .. }
            | RelayError::SessionTableFull { .. }
    )
}

pub(crate) struct Grant {
    pub(crate) id: RelaySessionId,
    pub(crate) ended: watch::Receiver<Option<AppErrorCode>>,
}

/// Installed before parking a peer. Pairing fills both slots while holding the registry
/// lock, so cancelling either task also covers a grant still in its oneshot queue.
pub(crate) struct Registration {
    registry: Shared,
    ticket: TicketId,
    slot: Arc<AtomicU32>,
}

impl Registration {
    pub(crate) fn begin(
        registry: &Shared,
        peer: PeerId,
        addr: SocketAddr,
        ticket: SignedTicket,
        clock: impl FnOnce() -> Result<i64, ServiceError>,
        derive: impl FnOnce(&SignedTicket) -> Result<HopKeys, ServiceError>,
    ) -> Result<(Self, oneshot::Receiver<Offer>), ServiceError> {
        let lease = Self {
            registry: Arc::clone(registry),
            ticket: ticket.payload.ticket_id,
            slot: Arc::new(AtomicU32::new(0)),
        };
        let (reply, rx) = oneshot::channel();
        {
            let mut state = registry.lock().map_err(|_| ServiceError::Unavailable)?;
            let active = state.active.as_mut().ok_or(ServiceError::Unavailable)?;
            // A concurrent policy update may hold the lock across a ticket deadline.
            let now = clock()?;
            active.validate(peer, &ticket, now)?;
            // Export keys only for an authenticated ticket. Never store a QUIC handle here.
            let keys = derive(&ticket)?;
            let waiting = Waiting {
                party: Participant { peer, addr, keys },
                ticket,
                slot: Arc::clone(&lease.slot),
                reply,
            };
            active.join(waiting, now)?;
        }
        Ok((lease, rx))
    }

    /// Continues the peer's paired session on a fresh ticket. Its end is still reported on
    /// the original [`Grant`].
    pub(crate) fn renew(
        &self,
        id: RelaySessionId,
        peer: PeerId,
        ticket: &SignedTicket,
        clock: impl FnOnce() -> Result<i64, ServiceError>,
    ) -> Result<(), ServiceError> {
        let mut state = self
            .registry
            .lock()
            .map_err(|_| ServiceError::Unavailable)?;
        let active = state.active.as_mut().ok_or(ServiceError::Unavailable)?;
        let now = clock()?;
        let key = *active
            .ticket_keys
            .get(&ticket.key_id)
            .ok_or(ServiceError::Rejected)?;
        if !active.epoch_current(ticket) {
            return Err(ServiceError::Rejected);
        }
        let result = active.table.renew(id, peer, ticket, &key, now);
        // Observing the clock may have retired other sessions.
        active.reconcile_controls();
        Ok(result?)
    }

    /// Moves the peer's hop to an address that its control connection has validated.
    pub(crate) fn rebind(
        &self,
        id: RelaySessionId,
        peer: PeerId,
        addr: SocketAddr,
        generation: u64,
        clock: impl FnOnce() -> Result<i64, ServiceError>,
    ) -> Result<(), ServiceError> {
        let mut state = self
            .registry
            .lock()
            .map_err(|_| ServiceError::Unavailable)?;
        let active = state.active.as_mut().ok_or(ServiceError::Unavailable)?;
        let now = clock()?;
        Ok(active
            .table
            .confirm_control_path(id, peer, addr, generation, now)?)
    }

    /// The address at which the other peer of the session receives its data.
    pub(crate) fn peer_address(
        &self,
        id: RelaySessionId,
        peer: PeerId,
        clock: impl FnOnce() -> Result<i64, ServiceError>,
    ) -> Result<SocketAddr, ServiceError> {
        let mut state = self
            .registry
            .lock()
            .map_err(|_| ServiceError::Unavailable)?;
        let active = state.active.as_mut().ok_or(ServiceError::Unavailable)?;
        active.table.prune(clock()?)?;
        // Observing the clock may have retired sessions.
        active.reconcile_controls();
        Ok(active.table.other_hop_address(id, peer)?)
    }
}

impl Drop for Registration {
    fn drop(&mut self) {
        let Ok(mut state) = self.registry.lock() else {
            return;
        };
        let Some(active) = state.active.as_mut() else {
            return;
        };
        let primary = self.slot.load(Ordering::Relaxed);
        if primary != 0 {
            let id = RelaySessionId(primary);
            active.table.close(id);
            active.controls.remove(&id);
        } else if active
            .waiting
            .tickets
            .get(&self.ticket)
            .is_some_and(|w| Arc::ptr_eq(&w.slot, &self.slot))
        {
            active.waiting.remove(&self.ticket);
        }
    }
}

impl Registry {
    pub(crate) fn new(config: RvConfig, identity: PeerId, audit: Box<dyn AuditSink>) -> Self {
        Self {
            config,
            identity,
            active: None,
            audit: Some(audit),
        }
    }

    pub(crate) fn direct_guards(registry: &Shared) -> SessionGuards {
        let trust = Arc::new(DirectTrust(Arc::clone(registry)));
        let authorizer = Arc::clone(&trust);
        SessionGuards {
            network: Arc::new(DefaultNetworkPolicy),
            authorizer,
            policy: trust,
            // The active signed policy supplies the moving epoch floor.
            min_policy_epoch: 0,
            events: None,
        }
    }

    pub(crate) fn rendezvous(&self) -> Result<Arc<RendezvousTable>, ServiceError> {
        let active = self.active.as_ref().ok_or(ServiceError::Unavailable)?;
        Ok(Arc::clone(&active.direct))
    }

    pub(crate) fn command(
        &mut self,
        command: Command,
        fresh_instance: Option<[u8; 16]>,
        now: i64,
    ) -> Result<RelayStatus, ServiceError> {
        // Retire old leases before replacing an expired snapshot, even between timer ticks.
        // Every successful command returns status at the same observed time as admission.
        let mut direct = self.prune(now)?;
        match command {
            Command::Activate(activation) => {
                self.activate(
                    *activation,
                    fresh_instance.ok_or(ServiceError::Rejected)?,
                    now,
                )?;
            }
            Command::Register { instance, key } => self.active_for(instance)?.register(key)?,
            Command::Apply { instance, envelope } => {
                let active = self.active_for(instance)?;
                if envelope.key_id != active.policy_key.id
                    || envelope.revision.min_policy_epoch > envelope.revision.sequence
                {
                    return Err(ServiceError::Rejected);
                }
                let skipped = active.table.policy().last_sequence().checked_add(1)
                    != Some(envelope.revision.sequence);
                let result =
                    active
                        .table
                        .apply_policy_envelope(envelope, &active.policy_key.key, now);
                for (id, code) in active.table.last_revoked() {
                    if let Some(stop) = active.controls.remove(id) {
                        stop.send_replace(Some(*code));
                    }
                }
                // Even an error can be an authenticated gap: stop forwarding immediately.
                active.reconcile_controls();
                let observed = active.table.last_observed_time();
                active
                    .waiting
                    .deny(|ticket| active.table.policy().check_ticket(ticket, observed));
                // A jumping snapshot restores new admissions but cannot attest to
                // uninterrupted authorization for registrations already in flight.
                direct = active
                    .direct
                    .retain_pending(|ticket| {
                        (result.is_err() || !skipped)
                            && active.permits_direct(ticket, observed).is_ok()
                    })
                    .map_err(|_| ServiceError::Unavailable)?;
                result?;
            }
            Command::Status => {}
        }
        let Some(active) = &self.active else {
            return Ok(RelayStatus::default());
        };
        let observed = active.table.last_observed_time();
        Ok(RelayStatus {
            instance: active.instance,
            sequence: active.table.policy().last_sequence(),
            active_sessions: active.table.len() as u64,
            pending_peers: active.waiting.tickets.len().saturating_add(direct) as u64,
            policy_current: active.table.policy().ensure_current(observed).is_ok(),
        })
    }

    fn activate(
        &mut self,
        activation: Activation,
        instance: [u8; 16],
        now: i64,
    ) -> Result<(), ServiceError> {
        let Activation {
            target,
            min_sequence,
            min_epoch,
            ticket_key,
            policy_key,
            snapshot,
        } = activation;
        if self.active.is_some()
            || policy_key.key.is_weak()
            || snapshot.key_id != policy_key.id
            || snapshot.revision.base_sequence.is_some()
            // The direct and relay paths compare ticket epochs to the applied
            // sequence. A floor above that sequence can never admit a ticket.
            || min_epoch > snapshot.revision.sequence
            || snapshot.revision.min_policy_epoch > snapshot.revision.sequence
        {
            return Err(ServiceError::Rejected);
        }
        let mut table =
            self.config
                .activate(self.identity, target, instance, min_sequence, min_epoch)?;
        table.apply_policy_envelope(snapshot, &policy_key.key, now)?;
        let mut active = Active {
            instance,
            table,
            policy_key,
            ticket_keys: HashMap::new(),
            direct: Arc::new(
                RendezvousTable::managed(MAX_PENDING, MAX_PENDING_PER_PEER, MAX_PENDING_PER_IP)
                    .map_err(|_| ServiceError::Unavailable)?,
            ),
            direct_time: now,
            waiting: Pending::default(),
            controls: HashMap::new(),
        };
        active.register(ticket_key)?;
        active
            .table
            .set_audit_sink(self.audit.take().ok_or(ServiceError::Unavailable)?);
        self.active = Some(active);
        Ok(())
    }

    fn active_for(&mut self, instance: [u8; 16]) -> Result<&mut Active, ServiceError> {
        self.active
            .as_mut()
            .filter(|a| a.instance == instance)
            .ok_or(ServiceError::Rejected)
    }

    pub(crate) fn route(
        &mut self,
        src: SocketAddr,
        frame: &mut [u8],
        now: i64,
    ) -> Result<SocketAddr, ServiceError> {
        let active = self.active.as_mut().ok_or(ServiceError::Unavailable)?;
        let result = active.table.route_datagram_in_place(frame, src, now);
        if result.is_err() {
            // Expiry and quota exhaustion can close a session in the data path.
            active.reconcile_controls();
        }
        Ok(result?)
    }

    /// Return the number of direct waiters still eligible at this clock tick.
    pub(crate) fn prune(&mut self, now: i64) -> Result<usize, ServiceError> {
        let Some(active) = self.active.as_mut() else {
            return Ok(0);
        };
        // Check the raw clock before catching up with direct checks. Their floor would
        // otherwise hide a rollback and keep an expired policy lease current.
        active.table.prune(now)?;
        if active.direct_time > now {
            active.table.prune(active.direct_time)?;
        }
        active.reconcile_controls();
        active.expire_waiting();
        let observed = active.table.last_observed_time();
        let current = active.table.policy().ensure_current(observed).is_ok();
        active
            .direct
            .retain_pending(|ticket| current && ticket.payload.is_active_at(observed))
            .map_err(|_| ServiceError::Unavailable)
    }

    pub(crate) fn shutdown(&mut self) {
        self.audit = None;
        if let Some(mut active) = self.active.take() {
            active.table.shutdown();
        }
    }
}

impl Active {
    fn permits_direct(&self, ticket: &SignedTicket, now: i64) -> Result<(), RelayError> {
        if !self.epoch_current(ticket) {
            return Err(RelayError::Unauthorized);
        }
        self.table.policy().check_ticket(ticket, now)
    }

    fn epoch_current(&self, ticket: &SignedTicket) -> bool {
        ticket.payload.policy_epoch <= self.table.policy().last_sequence()
    }

    fn register(&mut self, key: KeyRegistration) -> Result<(), ServiceError> {
        // Never rebind an identifier or admit an alias for a revoked public key.
        if self.ticket_keys.len() >= MAX_TICKET_KEYS
            || key.key.is_weak()
            || key.key == self.policy_key.key
            || key.id == self.policy_key.id
            || self.ticket_keys.contains_key(&key.id)
            || self
                .ticket_keys
                .values()
                .any(|existing| *existing == key.key)
        {
            return Err(ServiceError::Rejected);
        }
        self.ticket_keys.insert(key.id, key.key);
        Ok(())
    }

    fn reconcile_controls(&mut self) {
        // Only removals can be outstanding: join installs the sender for every new ID.
        if self.table.len() != self.controls.len() {
            self.controls.retain(|id, stop| {
                if self.table.contains_session(*id) {
                    return true;
                }
                // Expiry, spent quota and a lapsed policy lease share the generic denial,
                // as they do when a peer attaches.
                stop.send_replace(Some(AppErrorCode::PolicyDenied));
                false
            });
        }
    }

    fn expire_waiting(&mut self) {
        let observed = self.table.last_observed_time();
        if self.table.policy().ensure_current(observed).is_err() {
            self.waiting.tickets.clear();
            self.waiting.counts.clear();
        } else {
            // Policy updates check all directives synchronously. Between updates only
            // time and cancellation can invalidate a parked peer's authorization.
            self.waiting
                .retain(|w| !w.reply.is_closed() && w.ticket.payload.expires_at > observed);
        }
    }

    fn validate(
        &mut self,
        peer: PeerId,
        ticket: &SignedTicket,
        now: i64,
    ) -> Result<(), ServiceError> {
        let p = &ticket.payload;
        if p.initiator_pk == p.responder_pk || (peer != p.initiator_pk && peer != p.responder_pk) {
            return Err(ServiceError::Rejected);
        }
        let key = self
            .ticket_keys
            .get(&ticket.key_id)
            .ok_or(ServiceError::Rejected)?;
        let result = self
            .table
            .validate_candidate(ticket, key, now)
            .map_err(ServiceError::from)
            .and_then(|()| {
                // Relay and direct rendezvous on this RV share one rule: a ticket
                // epoch may not run ahead of the applied policy sequence.
                if self.epoch_current(ticket) {
                    Ok(())
                } else {
                    Err(ServiceError::Rejected)
                }
            });
        // Validation may evict expired sessions even on rejection. Wake those peers
        // before another allocation can replace the retired session in the table.
        self.reconcile_controls();
        self.expire_waiting();
        if let Err(error) = result {
            // Capacity can disappear between the two arrivals. Reject both halves,
            // but never let an unrelated ticket with the same ID evict a waiter.
            // A clock rollback says nothing about the ticket and may pass in time.
            if !matches!(error, ServiceError::Relay(RelayError::ClockRollback))
                && self
                    .waiting
                    .tickets
                    .get(&p.ticket_id)
                    .is_some_and(|other| other.party.peer != peer && other.ticket == *ticket)
                && let Some(other) = self.waiting.remove(&p.ticket_id)
                && let ServiceError::Relay(full) = &error
                && at_capacity(full)
            {
                let _cancelled = other.reply.send(Err(ServiceError::Unavailable));
            }
            return Err(error);
        }
        Ok(())
    }

    fn join(&mut self, waiting: Waiting, now: i64) -> Result<(), ServiceError> {
        let p = &waiting.ticket.payload;
        let ticket_id = p.ticket_id;
        let Some(other) = self.waiting.tickets.get(&ticket_id) else {
            return self.waiting.park(waiting);
        };
        if waiting.party.peer == other.party.peer
            || waiting.party.addr == other.party.addr
            || waiting.ticket != other.ticket
        {
            return Err(ServiceError::Rejected);
        }
        let other = self
            .waiting
            .remove(&ticket_id)
            .ok_or(ServiceError::Unavailable)?;
        let (a, b) = if waiting.party.peer == p.initiator_pk {
            (waiting, other)
        } else {
            (other, waiting)
        };
        let req = SessionAttachRequest {
            peer_a: a.party.peer,
            addr_a: a.party.addr,
            hop_key_a: a.party.keys.to_relay,
            peer_b: b.party.peer,
            addr_b: b.party.addr,
            hop_key_b: b.party.keys.to_relay,
        };
        let key = self
            .ticket_keys
            .get(&a.ticket.key_id)
            .ok_or(ServiceError::Rejected)?;
        let attached = self.table.attach_directional(
            a.ticket,
            key,
            &req,
            [a.party.keys.from_relay, b.party.keys.from_relay],
            now,
        );
        let (first, second) = match attached {
            Ok(ids) => ids,
            Err(error) => {
                if at_capacity(&error) {
                    // The later peer gets the error directly and ignores this reply.
                    for reply in [a.reply, b.reply] {
                        let _cancelled = reply.send(Err(ServiceError::Unavailable));
                    }
                }
                return Err(error.into());
            }
        };
        a.slot.store(first.0, Ordering::Relaxed);
        b.slot.store(first.0, Ordering::Relaxed);
        let (stop, ended) = watch::channel(None);
        let other_end = stop.subscribe();
        self.controls.insert(first, stop);
        a.reply
            .send(Ok(Grant { id: first, ended }))
            .map_err(|_| ServiceError::Unavailable)?;
        b.reply
            .send(Ok(Grant {
                id: second,
                ended: other_end,
            }))
            .map_err(|_| ServiceError::Unavailable)
    }
}
