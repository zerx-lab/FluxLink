//! One activation, one replay ledger. The registry never holds a live QUIC handle:
//! connection teardown and all asynchronous waits happen outside its lock.

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};

use ed25519_dalek::VerifyingKey;
use fluxlink_path::relay_control::HopKeys;
use fluxlink_proto::ticket::{PeerId, SignedTicket, TicketId};
use fluxlink_relay::{AuditSink, RelaySessionId, RelaySessionTable, SessionAttachRequest};
use tokio::sync::{oneshot, watch};

use crate::control::Command;
use crate::{Activation, KeyRegistration, RelayStatus, RvConfig, ServiceError};

const MAX_TICKET_KEYS: usize = 32;
pub(crate) const MAX_PENDING: usize = 512;
const MAX_PENDING_PER_PEER: usize = 8;

pub(crate) type Shared = Arc<Mutex<Registry>>;

struct Active {
    instance: [u8; 16],
    table: RelaySessionTable,
    policy_key: KeyRegistration,
    ticket_keys: HashMap<String, VerifyingKey>,
    waiting: HashMap<TicketId, Waiting>,
    // A sender is removed together with the corresponding session, waking both peers.
    controls: HashMap<RelaySessionId, watch::Sender<()>>,
}

pub(crate) struct Registry {
    config: RvConfig,
    active: Option<Active>,
    audit: Option<Box<dyn AuditSink>>,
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
    reply: oneshot::Sender<Grant>,
}

pub(crate) struct Grant {
    pub(crate) id: RelaySessionId,
    pub(crate) ended: watch::Receiver<()>,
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
    ) -> Result<(Self, oneshot::Receiver<Grant>), ServiceError> {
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
            .get(&self.ticket)
            .is_some_and(|w| Arc::ptr_eq(&w.slot, &self.slot))
        {
            active.waiting.remove(&self.ticket);
        }
    }
}

impl Registry {
    pub(crate) fn new(config: RvConfig, audit: Box<dyn AuditSink>) -> Self {
        Self {
            config,
            active: None,
            audit: Some(audit),
        }
    }

    pub(crate) fn command(
        &mut self,
        command: Command,
        fresh_instance: Option<[u8; 16]>,
        now: i64,
    ) -> Result<RelayStatus, ServiceError> {
        // Retire old leases before replacing an expired snapshot, even between timer ticks.
        // Every successful command returns status at the same observed time as admission.
        self.prune(now)?;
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
                if envelope.key_id != active.policy_key.id {
                    return Err(ServiceError::Rejected);
                }
                let result =
                    active
                        .table
                        .apply_policy_envelope(envelope, &active.policy_key.key, now);
                // Even an error can be an authenticated gap: stop forwarding immediately.
                active.reconcile_controls();
                let observed = active.table.last_observed_time();
                active.waiting.retain(|_, w| {
                    active
                        .table
                        .policy()
                        .check_ticket(&w.ticket, observed)
                        .is_ok()
                });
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
            pending_peers: active.waiting.len() as u64,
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
            rv_id,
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
        {
            return Err(ServiceError::Rejected);
        }
        let mut table = self
            .config
            .activate(rv_id, instance, min_sequence, min_epoch)?;
        table.apply_policy_envelope(snapshot, &policy_key.key, now)?;
        let mut active = Active {
            instance,
            table,
            policy_key,
            ticket_keys: HashMap::new(),
            waiting: HashMap::new(),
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

    pub(crate) fn prune(&mut self, now: i64) -> Result<(), ServiceError> {
        if let Some(active) = self.active.as_mut() {
            active.table.prune(now)?;
            active.reconcile_controls();
            active.expire_waiting();
        }
        Ok(())
    }

    pub(crate) fn shutdown(&mut self) {
        self.audit = None;
        if let Some(mut active) = self.active.take() {
            active.table.shutdown();
        }
    }
}

impl Active {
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
            self.controls
                .retain(|id, _| self.table.contains_session(*id));
        }
    }

    fn expire_waiting(&mut self) {
        let observed = self.table.last_observed_time();
        if self.table.policy().ensure_current(observed).is_err() {
            self.waiting.clear();
        } else {
            // Policy updates check all directives synchronously. Between updates only
            // time and cancellation can invalidate a parked peer's authorization.
            self.waiting
                .retain(|_, w| !w.reply.is_closed() && w.ticket.payload.expires_at > observed);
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
        let result = self.table.validate_candidate(ticket, key, now);
        // Validation may evict expired sessions even on rejection. Wake those peers
        // before another allocation can replace the retired session in the table.
        self.reconcile_controls();
        self.expire_waiting();
        if let Err(error) = result {
            // Capacity can disappear between the two arrivals. Reject both halves,
            // but never let an unrelated ticket with the same ID evict a waiter.
            if self
                .waiting
                .get(&p.ticket_id)
                .is_some_and(|other| other.party.peer != peer && other.ticket == *ticket)
            {
                self.waiting.remove(&p.ticket_id);
            }
            return Err(error.into());
        }
        Ok(())
    }

    fn join(&mut self, waiting: Waiting, now: i64) -> Result<(), ServiceError> {
        let p = &waiting.ticket.payload;
        let ticket_id = p.ticket_id;
        let Some(other) = self.waiting.get(&ticket_id) else {
            if self.waiting.len() >= MAX_PENDING
                || self
                    .waiting
                    .values()
                    .filter(|w| w.party.peer == waiting.party.peer)
                    .count()
                    >= MAX_PENDING_PER_PEER
            {
                return Err(ServiceError::Unavailable);
            }
            self.waiting.insert(ticket_id, waiting);
            return Ok(());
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
        let (first, second) = self.table.attach_directional(
            a.ticket,
            key,
            &req,
            [a.party.keys.from_relay, b.party.keys.from_relay],
            now,
        )?;
        a.slot.store(first.0, Ordering::Relaxed);
        b.slot.store(first.0, Ordering::Relaxed);
        let (stop, ended) = watch::channel(());
        let other_end = stop.subscribe();
        self.controls.insert(first, stop);
        a.reply
            .send(Grant { id: first, ended })
            .map_err(|_| ServiceError::Unavailable)?;
        b.reply
            .send(Grant {
                id: second,
                ended: other_end,
            })
            .map_err(|_| ServiceError::Unavailable)
    }
}
