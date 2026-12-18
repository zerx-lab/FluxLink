use std::collections::hash_map::Entry;
use std::collections::{BTreeSet, HashMap};

use fluxlink_proto::ticket::{PeerId, TicketId, TicketPayload};

use crate::{RelayError, RelaySessionId};

/// Tolerate small clock corrections without extending any signed deadline.
pub(crate) fn effective_time(last: i64, now: i64) -> Result<i64, RelayError> {
    if last.saturating_sub(now) > 2 {
        return Err(RelayError::ClockRollback);
    }
    Ok(last.max(now))
}

/// 64-packet sliding anti-replay window for per-hop `0x0C` UDP relay sequence numbers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SeqReplayWindow {
    initialized: bool,
    highest_seq: u32,
    bitmap: u64,
}

impl SeqReplayWindow {
    /// Creates an empty sliding replay window.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest_seq: 0,
            bitmap: 0,
        }
    }

    /// Validates `seq` against the sliding window and marks it seen if accepted.
    pub fn check_and_accept(&mut self, seq: u32) -> Result<(), RelayError> {
        if !self.initialized {
            self.initialized = true;
            self.highest_seq = seq;
            self.bitmap = 1;
            return Ok(());
        }

        if seq > self.highest_seq {
            let shift = seq.saturating_sub(self.highest_seq);
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest_seq = seq;
            return Ok(());
        }

        let delta = self.highest_seq.saturating_sub(seq);
        if delta >= 64 {
            return Err(RelayError::ReplayedSequence { seq });
        }

        let bit = 1u64 << delta;
        if (self.bitmap & bit) != 0 {
            return Err(RelayError::ReplayedSequence { seq });
        }

        self.bitmap |= bit;
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct TicketQuotaState {
    expires_at: i64,
    quota_bytes: u64,
    used_bytes: u64,
    attached: Option<RelaySessionId>,
    peers: Option<[PeerId; 2]>,
}

impl TicketQuotaState {
    fn check_terms(&self, expires_at: i64, quota_bytes: u64) -> Result<(), RelayError> {
        if self.expires_at != expires_at || self.quota_bytes != quota_bytes {
            return Err(RelayError::ConflictingLease);
        }
        Ok(())
    }

    fn charge(&mut self, bytes: u64) -> Result<u64, RelayError> {
        let remaining = self.quota_bytes.saturating_sub(self.used_bytes);
        if bytes > remaining {
            return Err(RelayError::QuotaExhausted {
                remaining,
                requested: bytes,
            });
        }
        self.used_bytes = self.used_bytes.saturating_add(bytes);
        Ok(remaining.saturating_sub(bytes))
    }
}

/// Bounded in-memory TTL ledger keyed by [`TicketId`] that prevents cross-reconnect quota overspend.
#[derive(Debug)]
pub struct TicketReplayLedger {
    max_entries: usize,
    per_peer_limit: usize,
    peer_counts: HashMap<PeerId, usize>,
    entries: HashMap<TicketId, TicketQuotaState>,
    // Exactly one deadline per live record, including spent tickets between connections.
    deadlines: BTreeSet<(i64, TicketId)>,
    last_time: i64,
}

impl TicketReplayLedger {
    /// Creates a new bounded ledger with a hard `max_entries` cap.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            per_peer_limit: max_entries.div_ceil(4).max(2).min(max_entries),
            peer_counts: HashMap::new(),
            entries: HashMap::new(),
            deadlines: BTreeSet::new(),
            last_time: i64::MIN,
        }
    }

    pub(crate) fn set_peer_limit(&mut self, limit: std::num::NonZeroUsize) {
        self.per_peer_limit = limit.get();
    }

    /// Returns the number of tracked ticket records.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Returns `true` if the ledger currently tracks zero tickets.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Removes all ticket records whose `expires_at <= now_unix_secs`.
    pub fn prune_expired(&mut self, now_unix_secs: i64) -> usize {
        self.expired_sessions(now_unix_secs).count()
    }

    /// The session table drains this iterator before admission, so freeing an expired
    /// ledger slot also retires the matching session, even if the table is not full.
    pub(crate) fn expired_sessions(
        &mut self,
        now: i64,
    ) -> impl Iterator<Item = Option<RelaySessionId>> {
        self.last_time = self.last_time.max(now);
        std::iter::from_fn(move || {
            if self.deadlines.first()?.0 > self.last_time {
                return None;
            }
            let (_, id) = self.deadlines.pop_first()?;
            let state = self.entries.remove(&id)?;
            release_counts(&mut self.peer_counts, state.peers);
            Some(state.attached)
        })
    }

    pub(crate) fn charged_tickets(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.used_bytes > 0)
            .count()
    }

    /// Check ticket-specific limits after the session table has drained expired records.
    pub(crate) fn check_available(&self, ticket: &TicketPayload) -> Result<(), RelayError> {
        let mut remaining = ticket.relay_quota_bytes;
        if let Some(state) = self.entries.get(&ticket.ticket_id) {
            state.check_terms(ticket.expires_at, ticket.relay_quota_bytes)?;
            if state.attached.is_some() {
                return Err(RelayError::TicketInUse);
            }
            if state.peers != Some([ticket.initiator_pk, ticket.responder_pk]) {
                return Err(RelayError::ConflictingLease);
            }
            remaining = remaining.saturating_sub(state.used_bytes);
        }
        if remaining == 0 {
            return Err(RelayError::QuotaExhausted {
                remaining,
                requested: 1,
            });
        }
        Ok(())
    }

    /// A first peer must not occupy a waiting slot when a new ticket cannot be billed.
    /// Only a reconnect reuses an existing slot and both peers' reservations.
    pub(crate) fn check_capacity(&self, ticket: &TicketPayload) -> Result<(), RelayError> {
        if self.entries.contains_key(&ticket.ticket_id) {
            return Ok(());
        }
        if self.entries.len() >= self.max_entries {
            return Err(RelayError::LedgerCapacityExceeded {
                capacity: self.max_entries,
            });
        }
        if [ticket.initiator_pk, ticket.responder_pk]
            .iter()
            .any(|peer| self.peer_counts.get(peer).copied().unwrap_or(0) >= self.per_peer_limit)
        {
            return Err(RelayError::PeerLedgerFull {
                capacity: self.per_peer_limit,
            });
        }
        Ok(())
    }

    /// Called under exclusive table access after `check_available` and expiry processing.
    pub(crate) fn reserve(
        &mut self,
        ticket: &TicketPayload,
        id: RelaySessionId,
    ) -> Result<(), RelayError> {
        let peers = [ticket.initiator_pk, ticket.responder_pk];
        self.check_capacity(ticket)?;
        match self.entries.entry(ticket.ticket_id) {
            Entry::Occupied(mut entry) => entry.get_mut().attached = Some(id),
            Entry::Vacant(entry) => {
                entry.insert(TicketQuotaState {
                    expires_at: ticket.expires_at,
                    quota_bytes: ticket.relay_quota_bytes,
                    used_bytes: 0,
                    attached: Some(id),
                    peers: Some(peers),
                });
                self.deadlines.insert((ticket.expires_at, ticket.ticket_id));
                for peer in peers {
                    let count = self.peer_counts.entry(peer).or_default();
                    *count = count.saturating_add(1);
                }
            }
        }
        Ok(())
    }

    /// Unused reservations are recoverable. Spent quota survives until expiry.
    pub(crate) fn release(&mut self, ticket_id: TicketId) {
        if let Entry::Occupied(mut entry) = self.entries.entry(ticket_id) {
            if entry.get().used_bytes == 0 {
                let state = entry.remove();
                self.deadlines.remove(&(state.expires_at, ticket_id));
                release_counts(&mut self.peer_counts, state.peers);
            } else {
                entry.get_mut().attached = None;
            }
        }
    }

    /// The table has already checked time and authenticated this live session.
    pub(crate) fn charge_reserved(
        &mut self,
        ticket_id: TicketId,
        id: RelaySessionId,
        bytes: u64,
    ) -> Result<u64, RelayError> {
        self.entries
            .get_mut(&ticket_id)
            .filter(|state| state.attached == Some(id))
            .ok_or(RelayError::ConflictingLease)?
            .charge(bytes)
    }

    /// Charges `charge_bytes` against `ticket_id`, returning remaining quota bytes.
    /// Reconnections presenting the same `ticket_id` share cumulative `used_bytes`.
    pub fn charge(
        &mut self,
        ticket_id: TicketId,
        expires_at: i64,
        quota_bytes: u64,
        charge_bytes: u64,
        now_unix_secs: i64,
    ) -> Result<u64, RelayError> {
        let now = effective_time(self.last_time, now_unix_secs)?;
        self.prune_expired(now);
        if self.last_time >= expires_at {
            return Err(RelayError::TicketExpired {
                expires_at,
                now: self.last_time,
            });
        }
        let full = self.entries.len() >= self.max_entries;
        match self.entries.entry(ticket_id) {
            Entry::Occupied(mut entry) => {
                let state = entry.get_mut();
                state.check_terms(expires_at, quota_bytes)?;
                state.charge(charge_bytes)
            }
            Entry::Vacant(entry) => {
                if full {
                    return Err(RelayError::LedgerCapacityExceeded {
                        capacity: self.max_entries,
                    });
                }
                let mut state = TicketQuotaState {
                    expires_at,
                    quota_bytes,
                    used_bytes: 0,
                    attached: None,
                    peers: None,
                };
                let remaining = state.charge(charge_bytes)?;
                entry.insert(state);
                self.deadlines.insert((expires_at, ticket_id));
                Ok(remaining)
            }
        }
    }
}

fn release_counts(counts: &mut HashMap<PeerId, usize>, peers: Option<[PeerId; 2]>) {
    for peer in peers.into_iter().flatten() {
        if let Entry::Occupied(mut entry) = counts.entry(peer) {
            if *entry.get() == 1 {
                entry.remove();
            } else {
                *entry.get_mut() = entry.get().saturating_sub(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn replay_window_handles_reordering_duplicates_and_large_jumps()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut win = SeqReplayWindow::new();
        win.check_and_accept(10)?;
        win.check_and_accept(12)?;
        win.check_and_accept(11)?; // within window, out-of-order
        assert_eq!(
            win.check_and_accept(11),
            Err(RelayError::ReplayedSequence { seq: 11 })
        );

        // Jump > 64 advances window cleanly and invalidates old packets.
        win.check_and_accept(100)?;
        assert_eq!(
            win.check_and_accept(36),
            Err(RelayError::ReplayedSequence { seq: 36 })
        );
        win.check_and_accept(37)?;
        Ok(())
    }

    #[test]
    fn failed_debit_keeps_capacity_and_pruning_cannot_restore_quota_on_rollback()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = TicketReplayLedger::new(1);
        let id = TicketId([4; 16]);
        assert_eq!(
            ledger.charge(id, 100, 3, 4, 95),
            Err(RelayError::QuotaExhausted {
                remaining: 3,
                requested: 4,
            })
        );
        assert!(ledger.is_empty());
        assert_eq!(ledger.charge(id, 100, 3, 3, 95)?, 0);
        assert_eq!(ledger.prune_expired(99), 0);
        assert_eq!(ledger.prune_expired(100), 1);
        assert_eq!(
            ledger.charge(id, 100, 3, 1, 99),
            Err(RelayError::TicketExpired {
                expires_at: 100,
                now: 100,
            })
        );
        assert_eq!(
            ledger.charge(id, 100, 3, 1, 97),
            Err(RelayError::ClockRollback)
        );
        assert!(ledger.is_empty());
        Ok(())
    }

    #[test]
    fn ledger_prevents_reconnect_quota_overspend_and_prunes_expired()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut ledger = TicketReplayLedger::new(1);
        let t1 = TicketId([1u8; 16]);
        let t2 = TicketId([2u8; 16]);

        assert_eq!(ledger.charge(t1, 1000, 1000, 600, 900)?, 400);
        // Same ticket reconnecting shares cumulative usage; 500 > 400 must fail.
        assert_eq!(
            ledger.charge(t1, 1000, 1000, 500, 910),
            Err(RelayError::QuotaExhausted {
                remaining: 400,
                requested: 500,
            })
        );
        assert_eq!(
            ledger.charge(t1, 1200, 1000, 100, 910),
            Err(RelayError::ConflictingLease)
        );
        // Capacity full while t1 is active.
        assert_eq!(
            ledger.charge(t2, 1200, 1000, 100, 920),
            Err(RelayError::LedgerCapacityExceeded { capacity: 1 })
        );
        // Once t1 expires, inserting t2 prunes t1 automatically.
        assert_eq!(ledger.charge(t2, 1200, 1000, 100, 1001)?, 900);
        assert_eq!(ledger.len(), 1);
        Ok(())
    }
}
