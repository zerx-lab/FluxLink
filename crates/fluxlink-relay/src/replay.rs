use std::collections::HashMap;

use fluxlink_proto::ticket::TicketId;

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
}

/// Bounded in-memory TTL ledger keyed by [`TicketId`] that prevents cross-reconnect quota overspend.
#[derive(Debug)]
pub struct TicketReplayLedger {
    max_entries: usize,
    entries: HashMap<TicketId, TicketQuotaState>,
}

impl TicketReplayLedger {
    /// Creates a new bounded ledger with a hard `max_entries` cap.
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries,
            entries: HashMap::new(),
        }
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
        self.entries
            .retain(|_, state| state.expires_at > now_unix_secs);
        before.saturating_sub(self.entries.len())
    }

    /// Charges `charge_bytes` against `ticket_id`, returning remaining quota bytes.
    ///
    /// Reconnections presenting the same `ticket_id` share cumulative `used_bytes`.
    pub fn charge(
        &mut self,
        ticket_id: TicketId,
        expires_at: i64,
        quota_bytes: u64,
        charge_bytes: u64,
        now_unix_secs: i64,
    ) -> Result<u64, RelayError> {
        if now_unix_secs >= expires_at {
            return Err(RelayError::TicketExpired {
                expires_at,
                now: now_unix_secs,
            });
        }

        if !self.entries.contains_key(&ticket_id) && self.entries.len() >= self.max_entries {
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
        });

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
