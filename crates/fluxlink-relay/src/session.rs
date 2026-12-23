use std::collections::HashMap;
use std::net::SocketAddr;

use bytes::{Bytes, BytesMut};
use ed25519_dalek::VerifyingKey;
use fluxlink_proto::control::PolicyEnvelope;
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketFlags};
use fluxlink_proto::wire::{RELAY_HEADER_LEN, RelayHeader};
use fluxlink_proto::{AppErrorCode, ProtoError};

use crate::replay::effective_time;
use crate::{
    AuditSink, RelayAuditOutcome, RelayAuditRecord, RelayError, RevocationStore, SeqReplayWindow,
    TicketReplayLedger,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelaySessionId(pub u32);

impl RelaySessionId {
    /// Each allocation is an odd/even pair. Zero stays invalid, never aliasing pair one.
    fn primary(self) -> Self {
        if self.0.is_multiple_of(2) {
            Self(self.0.saturating_sub(1))
        } else {
            self
        }
    }
}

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

fn independent_keys(mut keys: &[&[u8; 32]]) -> bool {
    while let Some((key, rest)) = keys.split_first() {
        if **key == [0; 32] || rest.contains(key) {
            return false;
        }
        keys = rest;
    }
    true
}

struct Hop {
    id: RelaySessionId,
    peer: PeerId,
    addr: SocketAddr,
    generation: u64,
    inbound: [u8; 32],
    outbound: [u8; 32],
    replay: SeqReplayWindow,
}

impl Hop {
    fn new(
        id: RelaySessionId,
        peer: PeerId,
        addr: SocketAddr,
        inbound: [u8; 32],
        outbound: [u8; 32],
    ) -> Self {
        Self {
            id,
            peer,
            addr,
            generation: 0,
            inbound,
            outbound,
            replay: SeqReplayWindow::new(),
        }
    }
}

struct Session {
    started: i64,
    forwarded: u64,
    ticket: SignedTicket,
    a: Hop,
    b: Hop,
}

impl Session {
    fn audit(&self, sink: Option<&dyn AuditSink>, now: i64, outcome: RelayAuditOutcome) {
        if let Some(sink) = sink {
            sink.record(&RelayAuditRecord {
                audit_trace_id: self.ticket.payload.audit_trace_id,
                ticket_id: self.ticket.payload.ticket_id,
                app_id: self.ticket.payload.app_id,
                duration_ms: now
                    .saturating_sub(self.started)
                    .unsigned_abs()
                    .saturating_mul(1000),
                bytes_forwarded: self.forwarded,
                outcome,
                reason: match outcome {
                    RelayAuditOutcome::Expired => Some("ticket_expired"),
                    RelayAuditOutcome::RejectedRevoked => Some("policy_denied"),
                    RelayAuditOutcome::QuotaExhausted => Some("quota_exhausted"),
                    RelayAuditOutcome::RejectedReplay => Some("sequence_replay"),
                    RelayAuditOutcome::RejectedAuth => Some("unauthorized"),
                    RelayAuditOutcome::Attached | RelayAuditOutcome::ForwardedClosed => None,
                },
            });
        }
    }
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
    ledger: TicketReplayLedger,
    policy: RevocationStore,
    audit: Option<Box<dyn AuditSink>>,
    last_time: i64,
    revoked: Vec<(RelaySessionId, AppErrorCode)>,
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
    /// `instance` must be a trusted activation value unique to this ledger.
    /// The native RV derives it from the authenticated control connection's TLS exporter;
    /// the issuer only copies it into tickets. Other hosts may delegate allocation to a
    /// trusted issuer. Never share the value across ledgers or reuse it after ledger loss.
    pub fn new(
        target: RelayTarget,
        instance: [u8; 16],
        min_sequence: u64,
        min_epoch: u64,
        max_sessions: usize,
        max_replay_entries: usize,
    ) -> Result<Self, RelayError> {
        if matches!(target, RelayTarget::Direct) || instance == [0; 16] || min_sequence == 0 {
            return Err(RelayError::Unauthorized);
        }
        Ok(Self {
            target,
            instance,
            max_sessions,
            next_id: 0,
            sessions: HashMap::new(),
            ledger: TicketReplayLedger::new(max_replay_entries),
            policy: RevocationStore::new(min_sequence, min_epoch),
            audit: None,
            last_time: i64::MIN,
            revoked: Vec::new(),
        })
    }

    pub fn len(&self) -> usize {
        self.sessions.len()
    }
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    /// Either hop identifies the same attached session. Run `prune` on the host timer.
    pub fn contains_session(&self, id: RelaySessionId) -> bool {
        self.sessions.contains_key(&id.primary())
    }

    pub fn set_audit_sink(&mut self, sink: Box<dyn AuditSink>) {
        self.audit = Some(sink);
    }

    pub fn set_per_peer_ledger_limit(&mut self, limit: std::num::NonZeroUsize) {
        self.ledger.set_peer_limit(limit);
    }

    /// Set the maximum accepted signed snapshot lifetime.
    pub fn set_max_policy_lease(&mut self, seconds: std::num::NonZeroU32) {
        self.policy.set_max_lease_secs(seconds);
    }

    pub fn policy(&self) -> &RevocationStore {
        &self.policy
    }

    /// Latest observed Unix time in seconds, or `i64::MIN` before the first observation.
    /// Use this clock for policy and waiting-peer checks after a table operation,
    /// including rejected admissions, so a clock correction cannot extend a lease.
    pub const fn last_observed_time(&self) -> i64 {
        self.last_time
    }

    /// Diagnostic count excluding reservations that have not forwarded any bytes.
    pub fn charged_tickets(&self) -> usize {
        self.ledger.charged_tickets()
    }

    /// Close and audit all sessions at the last observed time. Spent quota is not refunded.
    pub fn shutdown(&mut self) {
        self.disconnect_all(RelayAuditOutcome::ForwardedClosed);
    }

    fn disconnect_all(&mut self, outcome: RelayAuditOutcome) {
        for (_, session) in self.sessions.drain() {
            session.audit(self.audit.as_deref(), self.last_time, outcome);
            self.ledger.release(session.ticket.payload.ticket_id);
        }
    }

    fn observe_time(&mut self, now: i64) -> Result<i64, RelayError> {
        self.last_time = effective_time(self.last_time, now)?;
        Ok(self.last_time)
    }

    /// Sessions that a directive of the last policy update ended, by their first ID, with
    /// the code to report to their peers. Expiry and a lapsed lease are not listed.
    pub fn last_revoked(&self) -> &[(RelaySessionId, AppErrorCode)] {
        &self.revoked
    }

    /// Policy application and in-flight eviction share a single exclusive state transition.
    pub fn apply_policy_envelope(
        &mut self,
        envelope: PolicyEnvelope,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<usize, RelayError> {
        self.revoked.clear();
        let now = self.observe_time(now)?;
        // A snapshot received after a partition must not resurrect stale sessions.
        let before = self.len();
        if self.policy.ensure_current(now).is_err() {
            self.disconnect_all(RelayAuditOutcome::RejectedRevoked);
        }
        if let Err(err) = self
            .policy
            .apply_verified_envelope(envelope, trusted_key, now)
        {
            if self.policy.ensure_current(now).is_err() {
                self.disconnect_all(RelayAuditOutcome::RejectedRevoked);
            }
            return Err(err);
        }
        self.expire_tickets(now);
        // Only a policy change requires checking every live session.
        self.sessions.retain(|id, session| {
            let Err(error) = self.policy.check_ticket(&session.ticket, now) else {
                return true;
            };
            if let RelayError::Revoked { code, .. } = error {
                self.revoked.push((*id, code));
            }
            session.audit(
                self.audit.as_deref(),
                now,
                RelayAuditOutcome::RejectedRevoked,
            );
            self.ledger.release(session.ticket.payload.ticket_id);
            false
        });
        Ok(before.saturating_sub(self.len()))
    }

    fn expire_tickets(&mut self, now: i64) {
        for id in self.ledger.expired_sessions(now).flatten() {
            if let Some(session) = self.sessions.remove(&id) {
                session.audit(self.audit.as_deref(), now, RelayAuditOutcome::Expired);
            }
        }
    }

    /// Run on the host timer, including when no traffic arrives.
    pub fn prune(&mut self, now: i64) -> Result<usize, RelayError> {
        let now = self.observe_time(now)?;
        let before = self.len();
        if self.policy.ensure_current(now).is_err() {
            self.disconnect_all(RelayAuditOutcome::RejectedRevoked);
        }
        self.expire_tickets(now);
        Ok(before.saturating_sub(self.len()))
    }

    /// Verify an unpaired candidate without allocating IDs or reserving capacity.
    /// Like `attach_directional`, this observes the clock and retires expired tickets.
    /// The authenticated peer and its role must be checked by the control adapter.
    /// `attach_directional` checks the ticket again after both peers have arrived.
    pub fn validate_candidate(
        &mut self,
        ticket: &SignedTicket,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), RelayError> {
        self.check_candidate(ticket, trusted_key, now)
            .and_then(|_| self.ledger.check_capacity(&ticket.payload))
            .inspect_err(|err| self.audit_rejection(ticket, err))
    }

    fn check_candidate(
        &mut self,
        ticket: &SignedTicket,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<i64, RelayError> {
        self.prune(now)?;
        let now = self.last_time;
        self.policy.ensure_current(now)?;
        ticket.verify(trusted_key)?;
        self.policy.check_ticket(ticket, now)?;
        let p = &ticket.payload;
        if p.relay_instance != self.instance
            || p.relay_target != self.target
            || !p.flags.contains(TicketFlags::ALLOW_RELAY_DATA)
            || (matches!(self.target, RelayTarget::Peer { .. })
                && !p.flags.contains(TicketFlags::ALLOW_PEER_RELAY))
        {
            return Err(RelayError::Unauthorized);
        }
        self.ledger.check_available(p)?;
        Ok(now)
    }

    fn audit_rejection(&self, ticket: &SignedTicket, err: &RelayError) {
        let Some(sink) = self.audit.as_deref() else {
            return;
        };
        let reason = match err {
            RelayError::Proto(_) => "invalid_ticket",
            RelayError::PolicyUnavailable | RelayError::PolicyGap => "policy_unavailable",
            RelayError::Revoked { .. } => "policy_denied",
            RelayError::TicketExpired { .. } => "ticket_expired",
            RelayError::TicketInUse => "ticket_in_use",
            RelayError::ConflictingLease => "conflicting_lease",
            RelayError::QuotaExhausted { .. } => "quota_exhausted",
            RelayError::PeerLedgerFull { .. } => "peer_limit",
            RelayError::LedgerCapacityExceeded { .. } => "ledger_full",
            RelayError::SessionTableFull { .. } => "session_limit",
            RelayError::ClockRollback => "clock_rollback",
            _ => "unauthorized",
        };
        sink.record(&RelayAuditRecord {
            audit_trace_id: ticket.payload.audit_trace_id,
            ticket_id: ticket.payload.ticket_id,
            app_id: ticket.payload.app_id,
            duration_ms: 0,
            bytes_forwarded: 0,
            outcome: match err {
                RelayError::Revoked { .. } => RelayAuditOutcome::RejectedRevoked,
                _ => RelayAuditOutcome::RejectedAuth,
            },
            reason: Some(reason),
        });
    }

    /// Resolve `trusted_key` by the ticket's key ID in the local trust store.
    /// Use four independent exporter keys. The request keys authenticate peer-to-relay
    /// traffic; `outbound` signs relay-to-peer frames in the order `[a, b]`.
    pub fn attach_directional(
        &mut self,
        ticket: SignedTicket,
        trusted_key: &VerifyingKey,
        req: &SessionAttachRequest,
        outbound: [[u8; 32]; 2],
        now: i64,
    ) -> Result<(RelaySessionId, RelaySessionId), RelayError> {
        let (a, b) = self
            .reserve_pair(&ticket, trusted_key, req, &outbound, now)
            .inspect_err(|err| self.audit_rejection(&ticket, err))?;
        let [out_a, out_b] = outbound;
        let session = Session {
            started: self.last_time,
            forwarded: 0,
            ticket,
            a: Hop::new(a, req.peer_a, req.addr_a, req.hop_key_a, out_a),
            b: Hop::new(b, req.peer_b, req.addr_b, req.hop_key_b, out_b),
        };
        session.audit(
            self.audit.as_deref(),
            self.last_time,
            RelayAuditOutcome::Attached,
        );
        self.sessions.insert(a, session);
        Ok((a, b))
    }

    fn reserve_pair(
        &mut self,
        ticket: &SignedTicket,
        trusted_key: &VerifyingKey,
        req: &SessionAttachRequest,
        [out_a, out_b]: &[[u8; 32]; 2],
        now: i64,
    ) -> Result<(RelaySessionId, RelaySessionId), RelayError> {
        self.check_candidate(ticket, trusted_key, now)?;
        if !ticket.payload.matches_peers(req.peer_a, req.peer_b) {
            return Err(RelayError::Unauthorized);
        }
        if !independent_keys(&[&req.hop_key_a, &req.hop_key_b, out_a, out_b]) {
            return Err(RelayError::Unauthorized);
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
        self.ledger.reserve(&ticket.payload, a)?;
        self.next_id = last;
        Ok((a, b))
    }

    /// Continues a live session on a fresh ticket with the same parties and business scope.
    /// Hop keys, addresses and sequence windows stay. Spent quota stays with the old ticket
    /// until that expires; the new ticket has its own. On error the session keeps its ticket.
    ///
    /// `peer` is the identity that the control adapter authenticated for hop `id`. Both
    /// peers may present the same ticket: the second call changes nothing.
    pub fn renew(
        &mut self,
        id: RelaySessionId,
        peer: PeerId,
        ticket: &SignedTicket,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<(), RelayError> {
        self.check_renewal(id, peer, ticket, trusted_key, now)
            .and_then(|renewed| {
                if renewed {
                    self.replace_ticket(id, ticket.clone())
                } else {
                    Ok(())
                }
            })
            .inspect_err(|err| self.audit_rejection(ticket, err))
    }

    /// `false` if the session already runs on exactly this ticket.
    fn check_renewal(
        &mut self,
        id: RelaySessionId,
        peer: PeerId,
        ticket: &SignedTicket,
        trusted_key: &VerifyingKey,
        now: i64,
    ) -> Result<bool, RelayError> {
        self.prune(now)?;
        let unknown = RelayError::UnknownSession { session_id: id.0 };
        let session = self.sessions.get_mut(&id.primary()).ok_or(unknown)?;
        if session.hops(id).0.peer != peer {
            return Err(RelayError::Unauthorized);
        }
        if session.ticket == *ticket {
            return Ok(false);
        }
        let old = &session.ticket.payload;
        let new = &ticket.payload;
        if !old.flags.contains(TicketFlags::ALLOW_REFRESH)
            || old.initiator_pk != new.initiator_pk
            || old.responder_pk != new.responder_pk
            || old.app_id != new.app_id
            || old.app_scope != new.app_scope
            || old.binding != new.binding
            || old.app_claims != new.app_claims
            || new.policy_epoch < old.policy_epoch
        {
            return Err(RelayError::Unauthorized);
        }
        if old.ticket_id == new.ticket_id || new.expires_at <= old.expires_at {
            return Err(RelayError::ConflictingLease);
        }
        self.check_candidate(ticket, trusted_key, now)?;
        Ok(true)
    }

    /// Accounts for each ticket separately: closes the audit record of the old one.
    fn replace_ticket(
        &mut self,
        id: RelaySessionId,
        ticket: SignedTicket,
    ) -> Result<(), RelayError> {
        let key = id.primary();
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or(RelayError::UnknownSession { session_id: id.0 })?;
        self.ledger.reserve(&ticket.payload, key)?;
        let (sink, now) = (self.audit.as_deref(), self.last_time);
        session.audit(sink, now, RelayAuditOutcome::ForwardedClosed);
        self.ledger.release(session.ticket.payload.ticket_id);
        session.ticket = ticket;
        session.started = now;
        session.forwarded = 0;
        session.audit(sink, now, RelayAuditOutcome::Attached);
        Ok(())
    }

    pub fn close(&mut self, id: RelaySessionId) {
        self.close_with(id, RelayAuditOutcome::ForwardedClosed);
    }

    fn close_with(&mut self, id: RelaySessionId, outcome: RelayAuditOutcome) {
        if let Some(session) = self.sessions.remove(&id.primary()) {
            session.audit(self.audit.as_deref(), self.last_time, outcome);
            self.ledger.release(session.ticket.payload.ticket_id);
        }
    }

    /// Rebinding preserves the sequence window. Before sequence exhaustion, reattach with new
    /// session IDs and fresh exporter keys, even when the address remains unchanged.
    /// Only the authenticated control adapter calls this after validating return reachability.
    pub fn confirm_control_path(
        &mut self,
        id: RelaySessionId,
        peer: PeerId,
        addr: SocketAddr,
        generation: u64,
        now: i64,
    ) -> Result<(), RelayError> {
        let now = self.observe_time(now)?;
        let key = id.primary();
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

    /// The address to which data for the other hop goes: the one of its attach, or the last
    /// one that `confirm_control_path` accepted. `peer` is the identity that the control
    /// adapter authenticated for hop `id`. Call `prune` first to retire expired sessions.
    pub fn other_hop_address(
        &self,
        id: RelaySessionId,
        peer: PeerId,
    ) -> Result<SocketAddr, RelayError> {
        let session = self
            .sessions
            .get(&id.primary())
            .ok_or(RelayError::UnknownSession { session_id: id.0 })?;
        let (hop, other) = if id == session.a.id {
            (&session.a, &session.b)
        } else {
            (&session.b, &session.a)
        };
        if hop.peer != peer {
            return Err(RelayError::Unauthorized);
        }
        Ok(other.addr)
    }

    /// Returns the destination and a freshly authenticated frame for its hop.
    pub fn route_datagram(
        &mut self,
        datagram: &[u8],
        src_addr: SocketAddr,
        now: i64,
    ) -> Result<(SocketAddr, Bytes), RelayError> {
        let (dst, header, inner) = self.forward(datagram, src_addr, now)?;
        let mut packet = BytesMut::with_capacity(datagram.len());
        packet.extend_from_slice(&header.encode());
        packet.extend_from_slice(inner);
        Ok((dst, packet.freeze()))
    }

    /// Authenticate, bill and re-sign a frame in its receive buffer. Only the relay header
    /// changes on success; on error the entire datagram remains untouched.
    pub fn route_datagram_in_place(
        &mut self,
        datagram: &mut [u8],
        src_addr: SocketAddr,
        now: i64,
    ) -> Result<SocketAddr, RelayError> {
        let (dst, header, _) = self.forward(datagram, src_addr, now)?;
        let actual = datagram.len();
        let prefix =
            datagram
                .first_chunk_mut::<RELAY_HEADER_LEN>()
                .ok_or(ProtoError::Truncated {
                    expected: RELAY_HEADER_LEN,
                    actual,
                })?;
        *prefix = header.encode();
        Ok(dst)
    }

    fn forward<'a>(
        &mut self,
        datagram: &'a [u8],
        src_addr: SocketAddr,
        now: i64,
    ) -> Result<(SocketAddr, RelayHeader, &'a [u8]), RelayError> {
        let now = self.observe_time(now)?;
        self.policy.ensure_current(now)?;
        let (header, inner) = RelayHeader::decode_frame(datagram)?;
        let id = RelaySessionId(header.session_id);
        let key = id.primary();
        let session = self
            .sessions
            .get_mut(&key)
            .ok_or(RelayError::UnknownSession { session_id: id.0 })?;
        let p = &session.ticket.payload;
        let (ticket_id, expiry) = (p.ticket_id, p.expires_at);
        // Policy updates synchronously evict every affected session. Only time changes between updates.
        if now >= expiry {
            self.close_with(id, RelayAuditOutcome::Expired);
            return Err(RelayError::TicketExpired {
                expires_at: expiry,
                now,
            });
        }
        let (src, dst) = session.hops(id);
        if !header.verify_hop_tag(&src.inbound, inner) {
            return Err(RelayError::InvalidMacTag);
        }
        if src.addr != src_addr {
            return Err(RelayError::UnconfirmedAddress);
        }
        src.replay.check_and_accept(header.seq)?;
        let bytes = inner.len() as u64;
        if let Err(err) = self.ledger.charge_reserved(ticket_id, key, bytes) {
            self.close_with(id, RelayAuditOutcome::QuotaExhausted);
            return Err(err);
        }
        let outgoing = RelayHeader {
            session_id: dst.id.0,
            seq: header.seq,
            tag: RelayHeader::compute_hop_tag(&dst.outbound, dst.id.0, header.seq, inner),
        };
        let addr = dst.addr;
        session.forwarded = session.forwarded.saturating_add(bytes);
        Ok((addr, outgoing, inner))
    }
}

#[cfg(test)]
mod tests;
