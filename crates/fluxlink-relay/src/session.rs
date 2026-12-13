use std::collections::HashMap;
use std::net::SocketAddr;

use bytes::Bytes;
use ed25519_dalek::VerifyingKey;
use fluxlink_proto::control::PolicyEnvelope;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketFlags};
use fluxlink_proto::wire::RelayHeader;

use crate::{RelayError, RevocationStore, SeqReplayWindow, TicketReplayLedger};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelaySessionId(pub u32);

/// Identities, addresses and independent exporter keys from authenticated control connections.
pub struct SessionAttachRequest {
    pub peer_a: PeerId,
    pub addr_a: SocketAddr,
    pub hop_key_a: [u8; 32],
    pub peer_b: PeerId,
    pub addr_b: SocketAddr,
    pub hop_key_b: [u8; 32],
}

impl std::fmt::Debug for SessionAttachRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SessionAttachRequest")
            .field("peer_a", &self.peer_a)
            .field("peer_b", &self.peer_b)
            .finish_non_exhaustive()
    }
}

struct Hop {
    id: RelaySessionId,
    peer: PeerId,
    addr: SocketAddr,
    generation: u64,
    key: [u8; 32],
    replay: SeqReplayWindow,
}

impl Hop {
    fn new(id: RelaySessionId, peer: PeerId, addr: SocketAddr, key: [u8; 32]) -> Self {
        Self {
            id,
            peer,
            addr,
            generation: 0,
            key,
            replay: SeqReplayWindow::new(),
        }
    }
}

struct Session {
    ticket: SignedTicket,
    a: Hop,
    b: Hop,
}

impl Session {
    fn hops(&mut self, id: RelaySessionId) -> (&mut Hop, &Hop) {
        if id == self.a.id {
            (&mut self.a, &self.b)
        } else {
            (&mut self.b, &self.a)
        }
    }
}

/// One activation owns exactly one ledger. Never reuse an activation after losing the ledger.
pub struct RelaySessionTable {
    target: RelayTarget,
    instance: [u8; 16],
    max_sessions: usize,
    next_id: u32,
    sessions: HashMap<RelaySessionId, Session>,
    reverse: HashMap<RelaySessionId, RelaySessionId>,
    ledger: TicketReplayLedger,
    policy: RevocationStore,
    last_time: i64,
}

impl std::fmt::Debug for RelaySessionTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelaySessionTable")
            .field("active", &self.len())
            .field("sequence", &self.policy.last_sequence())
            .finish_non_exhaustive()
    }
}

impl RelaySessionTable {
    /// `instance` must be freshly allocated by the trusted issuer for this activation.
    pub fn new(
        target: RelayTarget,
        instance: [u8; 16],
        min_sequence: u64,
        min_epoch: u64,
        max_sessions: usize,
        max_replay_entries: usize,
    ) -> Result<Self, RelayError> {
        if instance == [0; 16] || min_sequence == 0 {
            return Err(RelayError::Unauthorized);
        }
        Ok(Self {
            target,
            instance,
            max_sessions,
            next_id: 0,
            sessions: HashMap::new(),
            reverse: HashMap::new(),
            ledger: TicketReplayLedger::new(max_replay_entries),
            policy: RevocationStore::new(min_sequence, min_epoch),
            last_time: i64::MIN,
        })
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }
    pub fn policy(&self) -> &RevocationStore {
        &self.policy
    }
    /// Diagnostic count excluding reservations that have not forwarded any bytes.
    pub fn charged_tickets(&self) -> usize {
        self.ledger.charged_tickets()
    }

    fn disconnect_all(&mut self) {
        for (_, session) in self.sessions.drain() {
            self.ledger.release(session.ticket.payload.ticket_id);
        }
        self.reverse.clear();
    }

    fn observe_time(&mut self, now: i64) -> Result<(), RelayError> {
        if now < self.last_time {
            return Err(RelayError::ClockRollback);
        }
        self.last_time = now;
        Ok(())
    }

    /// Policy application and in-flight eviction share a single exclusive state transition.
    pub fn apply_policy_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<usize, RelayError> {
        self.observe_time(now)?;
        // A snapshot received after a partition must not resurrect stale sessions.
        let before = self.len();
        if self.policy.ensure_current(now).is_err() {
            self.disconnect_all();
        }
        match self
            .policy
            .apply_verified_envelope(envelope, trusted_key, now)
        {
            Ok(()) => {
                self.prune(now)?;
            }
            Err(RelayError::PolicyGap) => {
                self.disconnect_all();
                return Err(RelayError::PolicyGap);
            }
            Err(err) => return Err(err),
        }
        Ok(before.saturating_sub(self.len()))
    }

    /// Run on the host timer as well as on policy changes, including when no traffic arrives.
    pub fn prune(&mut self, now: i64) -> Result<usize, RelayError> {
        self.observe_time(now)?;
        let before = self.len();
        self.sessions.retain(|_, session| {
            if self.policy.check_ticket(&session.ticket, now).is_err() {
                self.reverse.remove(&session.b.id);
                self.ledger.release(session.ticket.payload.ticket_id);
                false
            } else {
                true
            }
        });
        self.ledger.prune_expired(now);
        Ok(before.saturating_sub(self.len()))
    }

    /// Only authenticated host inputs. Resolve `trusted_key` by the ticket's key ID in the local trust store.
    pub fn attach(
        &mut self,
        ticket: SignedTicket,
        trusted_key: &VerifyingKey,
        req: &SessionAttachRequest,
        now: i64,
    ) -> Result<(RelaySessionId, RelaySessionId), RelayError> {
        self.observe_time(now)?;
        self.policy.ensure_current(now)?;
        ticket.verify(trusted_key)?;
        self.policy.check_ticket(&ticket, now)?;
        let p = &ticket.payload;
        if p.relay_instance != self.instance
            || p.relay_target != self.target
            || !p.matches_peers(req.peer_a, req.peer_b)
            || !p.flags.contains(TicketFlags::ALLOW_RELAY_DATA)
            || (matches!(self.target, RelayTarget::Peer { .. })
                && !p.flags.contains(TicketFlags::ALLOW_PEER_RELAY))
        {
            return Err(RelayError::Unauthorized);
        }
        if self.len() >= self.max_sessions {
            self.prune(now)?;
        }
        if self.len() >= self.max_sessions {
            return Err(RelayError::SessionTableFull {
                capacity: self.max_sessions,
            });
        }
        // IDs are never recycled in one activation, including after explicit eviction.
        let last = self
            .next_id
            .checked_add(2)
            .ok_or(RelayError::SessionTableFull {
                capacity: self.max_sessions,
            })?;
        let a = RelaySessionId(last.saturating_sub(1));
        let b = RelaySessionId(last);
        // Final fallible admission step, before publishing either hop.
        self.ledger
            .reserve(p.ticket_id, p.expires_at, p.relay_quota_bytes, now)?;
        self.next_id = last;
        self.sessions.insert(
            a,
            Session {
                ticket,
                a: Hop::new(a, req.peer_a, req.addr_a, req.hop_key_a),
                b: Hop::new(b, req.peer_b, req.addr_b, req.hop_key_b),
            },
        );
        self.reverse.insert(b, a);
        Ok((a, b))
    }

    fn primary(&self, id: RelaySessionId) -> RelaySessionId {
        self.reverse.get(&id).copied().unwrap_or(id)
    }

    pub fn close(&mut self, id: RelaySessionId) {
        if let Some(session) = self.sessions.remove(&self.primary(id)) {
            self.reverse.remove(&session.b.id);
            self.ledger.release(session.ticket.payload.ticket_id);
        }
    }

    /// Only the authenticated control adapter calls this after validating return reachability.
    pub fn confirm_control_path(
        &mut self,
        id: RelaySessionId,
        peer: PeerId,
        addr: SocketAddr,
        generation: u64,
        now: i64,
    ) -> Result<(), RelayError> {
        self.observe_time(now)?;
        let key = self.primary(id);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or(RelayError::UnknownSession { session_id: id.0 })?;
        self.policy.check_ticket(&session.ticket, now)?;
        let (hop, _) = session.hops(id);
        if hop.peer != peer || generation <= hop.generation {
            return Err(RelayError::UnconfirmedAddress);
        }
        hop.addr = addr;
        hop.generation = generation;
        Ok(())
    }

    /// Returns the destination and a freshly authenticated frame for its hop.
    pub fn route_datagram(
        &mut self,
        datagram: &[u8],
        src_addr: SocketAddr,
        now: i64,
    ) -> Result<(SocketAddr, Bytes), RelayError> {
        self.observe_time(now)?;
        self.policy.ensure_current(now)?;
        let (header, inner) = RelayHeader::decode_frame(datagram)?;
        let id = RelaySessionId(header.session_id);
        let key = self.primary(id);
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or(RelayError::UnknownSession { session_id: id.0 })?;
        let p = &session.ticket.payload;
        let (ticket_id, expiry, quota) = (p.ticket_id, p.expires_at, p.relay_quota_bytes);
        // Policy updates synchronously evict every affected session. Only time changes between updates.
        if now >= expiry {
            self.close(id);
            return Err(RelayError::TicketExpired {
                expires_at: expiry,
                now,
            });
        }
        let (src, dst) = session.hops(id);
        if !header.verify_hop_tag(&src.key, inner) {
            return Err(RelayError::InvalidMacTag);
        }
        if src.addr != src_addr {
            return Err(RelayError::UnconfirmedAddress);
        }
        src.replay.check_and_accept(header.seq)?;
        if let Err(err) = self
            .ledger
            .charge(ticket_id, expiry, quota, inner.len() as u64, now)
        {
            self.close(id);
            return Err(err);
        }
        Ok((
            dst.addr,
            RelayHeader::seal_frame(&dst.key, dst.id.0, header.seq, inner)?,
        ))
    }
}

#[cfg(test)]
mod tests;
