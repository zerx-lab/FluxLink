use std::collections::HashMap;

use fluxlink_proto::ticket::{PeerId, TicketId};

use crate::RelayError;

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
    attached: bool,
    peers: Option<[PeerId; 2]>,
}

/// Bounded in-memory TTL ledger keyed by [`TicketId`] that prevents cross-reconnect quota overspend.
#[derive(Debug)]
pub struct TicketReplayLedger {
    max_entries: usize,
    per_peer_limit: usize,
    peer_counts: HashMap<PeerId, usize>,
    entries: HashMap<TicketId, TicketQuotaState>,
}

impl TicketReplayLedger {
    /// Creates a new bounded ledger with a hard `max_entries` cap.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            per_peer_limit: max_entries.div_ceil(4).max(2).min(max_entries),
            peer_counts: HashMap::new(),
            entries: HashMap::new(),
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
        let before = self.entries.len();
        self.entries.retain(|_, state| {
            if state.expires_at > now_unix_secs {
                return true;
            }
            release_counts(&mut self.peer_counts, state.peers);
            false
        });
        before.saturating_sub(self.entries.len())
    }

    pub(crate) fn charged_tickets(&self) -> usize {
        self.entries
            .values()
            .filter(|entry| entry.used_bytes > 0)
            .count()
    }

    /// Reserve one slot without billing any bytes. A ticket can own one live session.
    pub(crate) fn reserve(
        &mut self,
        ticket_id: TicketId,
        expires_at: i64,
        quota_bytes: u64,
        now: i64,
        peers: [PeerId; 2],
    ) -> Result<(), RelayError> {
        if quota_bytes == 0 {
            return Err(RelayError::QuotaExhausted {
                remaining: 0,
                requested: 1,
            });
        }
        if !self.entries.contains_key(&ticket_id) {
            if self.entries.len() >= self.max_entries || self.peer_full(peers) {
                self.prune_expired(now);
            }
            if self.entries.len() >= self.max_entries {
                return Err(RelayError::LedgerCapacityExceeded {
                    capacity: self.max_entries,
                });
            }
            if self.peer_full(peers) {
                return Err(RelayError::PeerLedgerFull {
                    capacity: self.per_peer_limit,
                });
            }
        }
        let state = self.entry(ticket_id, expires_at, quota_bytes, now)?;
        if state.attached {
            return Err(RelayError::TicketInUse);
        }
        if state.used_bytes >= state.quota_bytes {
            return Err(RelayError::QuotaExhausted {
                remaining: 0,
                requested: 1,
            });
        }
        if state.peers.is_some_and(|existing| existing != peers) {
            return Err(RelayError::ConflictingLease);
        }
        let new = state.peers.is_none();
        state.peers = Some(peers);
        state.attached = true;
        if new {
            for peer in peers {
                *self.peer_counts.entry(peer).or_default() += 1;
            }
        }
        Ok(())
    }

    fn peer_full(&self, peers: [PeerId; 2]) -> bool {
        peers
            .iter()
            .any(|peer| self.peer_counts.get(peer).copied().unwrap_or(0) >= self.per_peer_limit)
    }

    /// Unused reservations are recoverable. Spent quota survives until expiry.
    pub(crate) fn release(&mut self, ticket_id: TicketId) {
        if let std::collections::hash_map::Entry::Occupied(mut entry) =
            self.entries.entry(ticket_id)
        {
            if entry.get().used_bytes == 0 {
                release_counts(&mut self.peer_counts, entry.remove().peers);
            } else {
                entry.get_mut().attached = false;
            }
        }
    }

    fn entry(
        &mut self,
        ticket_id: TicketId,
        expires_at: i64,
        quota_bytes: u64,
        now_unix_secs: i64,
    ) -> Result<&mut TicketQuotaState, RelayError> {
        if now_unix_secs >= expires_at {
            return Err(RelayError::TicketExpired {
                expires_at,
                now: now_unix_secs,
            });
        }

        if self.entries.len() >= self.max_entries && !self.entries.contains_key(&ticket_id) {
            let _ = self.prune_expired(now_unix_secs);
            if self.entries.len() >= self.max_entries {
                return Err(RelayError::LedgerCapacityExceeded {
                    capacity: self.max_entries,
                });
            }
        }

        let state = self.entries.entry(ticket_id).or_insert(TicketQuotaState {
            expires_at,
            quota_bytes,
            used_bytes: 0,
            attached: false,
            peers: None,
        });

        if state.expires_at != expires_at || state.quota_bytes != quota_bytes {
            return Err(RelayError::ConflictingLease);
        }
        Ok(state)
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
        let state = self.entry(ticket_id, expires_at, quota_bytes, now_unix_secs)?;
        let remaining = state.quota_bytes.saturating_sub(state.used_bytes);
        if charge_bytes > remaining {
            return Err(RelayError::QuotaExhausted {
                remaining,
                requested: charge_bytes,
            });
        }

        state.used_bytes = state.used_bytes.saturating_add(charge_bytes);
        Ok(state.quota_bytes.saturating_sub(state.used_bytes))
    }
}

fn release_counts(counts: &mut HashMap<PeerId, usize>, peers: Option<[PeerId; 2]>) {
    for peer in peers.into_iter().flatten() {
        if let std::collections::hash_map::Entry::Occupied(mut entry) = counts.entry(peer) {
            if *entry.get() == 1 {
                entry.remove();
            } else {
                *entry.get_mut() -= 1;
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
