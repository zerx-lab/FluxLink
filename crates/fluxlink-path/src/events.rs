//! Lifecycle events for the host's [`ObservabilitySink`], and the record of the matches whose
//! content or assisted fetch has been claimed.

use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{SystemTime, UNIX_EPOCH};

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEvent, ObservabilityEventKind, SessionPath};
use fluxlink_proto::ticket::{AuditTraceId, TicketId, TicketPayload};

use crate::community::MAX_CLOCK_ROLLBACK_SECS;
use crate::native::{NativeError, unix_time};
use crate::{ConnectionPath, ObservabilitySink};

// A peer can present the same refused ticket any number of times.
const REMEMBERED_REJECTIONS: usize = 256;
// Only matches with a ticket that the issuer has signed count, so a peer cannot fill this at
// will.
const MAX_CLAIMS: usize = 16 * 1024;

/// The event source of one host, and its record of the matches whose content or assisted fetch
/// is claimed. A match is a ticket with all of its renewals, which share one `audit_trace_id`.
///
/// Every event carries the identifiers of a ticket whose issuer signature the host has
/// verified; other refusals emit nothing.
///
/// Share one instance between all endpoints of a node identity. A match is good for one
/// transfer, and separate records would not notice its reuse on another endpoint.
///
/// Repeated rejections of one ticket with the same code are reported once while the
/// ticket is among the last 256 rejected ones.
pub struct SessionEvents {
    sink: Arc<dyn ObservabilitySink>,
    rejected: Mutex<VecDeque<(TicketId, AppErrorCode)>>,
    /// Each claimed match with the latest `expires_at` of its tickets.
    claimed: Mutex<HashMap<AuditTraceId, i64>>,
}

impl fmt::Debug for SessionEvents {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionEvents").finish_non_exhaustive()
    }
}

impl SessionEvents {
    pub fn new(sink: Arc<dyn ObservabilitySink>) -> Self {
        Self {
            sink,
            rejected: Mutex::default(),
            claimed: Mutex::default(),
        }
    }

    /// Refuses another transfer for these matches until the given `expires_at`, which is the
    /// latest one among the tickets of a match. Call this after a restart, before the first
    /// session, with every match whose content or assisted fetch was claimed.
    ///
    /// The record takes all of them, even beyond its limit. It then refuses further claims
    /// until enough matches have expired.
    pub fn restore_claims(&self, claims: impl IntoIterator<Item = (AuditTraceId, i64)>) {
        let mut claimed = self.claimed.lock().unwrap_or_else(PoisonError::into_inner);
        for (trace, expires_at) in claims {
            let end = claimed.entry(trace).or_insert(expires_at);
            *end = expires_at.max(*end);
        }
    }

    /// Records the match of one session. Of two sessions that ask for the same one at the
    /// same time, one is refused.
    pub(crate) fn claim(&self, trace: AuditTraceId, expires_at: i64) -> Result<(), NativeError> {
        let mut claimed = self
            .claimed
            .lock()
            .map_err(|_| NativeError::ClaimLedgerFull)?;
        if claimed.contains_key(&trace) {
            return Err(NativeError::ContentClaimed);
        }
        if claimed.len() >= MAX_CLAIMS {
            // A tolerated correction of the clock can make an expired ticket valid again.
            let now = unix_time()?;
            claimed
                .retain(|_, expires_at| expires_at.saturating_add(MAX_CLOCK_ROLLBACK_SECS) > now);
            if claimed.len() >= MAX_CLAIMS {
                return Err(NativeError::ClaimLedgerFull);
            }
        }
        claimed.insert(trace, expires_at);
        Ok(())
    }

    /// Keeps an existing claim, of whichever session, for a renewed ticket of its match.
    pub(crate) fn extend(&self, trace: AuditTraceId, expires_at: i64) {
        let mut claimed = self.claimed.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(end) = claimed.get_mut(&trace) {
            *end = expires_at.max(*end);
        }
    }

    pub(crate) fn require_unclaimed(&self, trace: AuditTraceId) -> Result<(), NativeError> {
        let claimed = self.claimed.lock().unwrap_or_else(PoisonError::into_inner);
        if claimed.contains_key(&trace) {
            return Err(NativeError::ContentClaimed);
        }
        Ok(())
    }

    pub(crate) fn sink(&self) -> &dyn ObservabilitySink {
        self.sink.as_ref()
    }

    pub(crate) fn emit(&self, keys: EventKeys, kind: ObservabilityEventKind) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| {
                u64::try_from(elapsed.as_millis()).unwrap_or(u64::MAX)
            });
        self.sink.emit(&ObservabilityEvent {
            timestamp_ms,
            audit_trace_id: Some(keys.trace),
            ticket_id: Some(keys.ticket),
            app_id: keys.app,
            kind,
        });
    }

    pub(crate) fn reject(&self, keys: EventKeys, code: AppErrorCode) {
        if self.first_rejection((keys.ticket, code)) {
            self.emit(
                keys,
                ObservabilityEventKind::PolicyRejected {
                    reason: code.to_string(),
                },
            );
        }
    }

    fn first_rejection(&self, rejection: (TicketId, AppErrorCode)) -> bool {
        let Ok(mut rejected) = self.rejected.lock() else {
            return false;
        };
        if rejected.contains(&rejection) {
            return false;
        }
        if rejected.len() >= REMEMBERED_REJECTIONS {
            rejected.pop_front();
        }
        rejected.push_back(rejection);
        true
    }
}

/// Correlation keys, kept after the ticket itself has moved into the session.
#[derive(Clone, Copy)]
pub(crate) struct EventKeys {
    app: u32,
    ticket: TicketId,
    trace: AuditTraceId,
}

impl From<&TicketPayload> for EventKeys {
    fn from(payload: &TicketPayload) -> Self {
        Self {
            app: payload.app_id,
            ticket: payload.ticket_id,
            trace: payload.audit_trace_id,
        }
    }
}

impl From<ConnectionPath> for SessionPath {
    fn from(path: ConnectionPath) -> Self {
        match path {
            ConnectionPath::Direct => Self::Direct,
            ConnectionPath::UdpRelay => Self::UdpRelay,
            ConnectionPath::HostedRelay => Self::HostedRelay,
            ConnectionPath::TcpFallback => Self::TcpFallback,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Barrier};
    use std::thread;

    use fluxlink_proto::control::{ObservabilityEvent, TransferReceipt};
    use fluxlink_proto::ticket::AuditTraceId;

    use super::{MAX_CLAIMS, SessionEvents};
    use crate::ObservabilitySink;
    use crate::native::{NativeError, unix_time};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    struct Silent;

    impl ObservabilitySink for Silent {
        fn emit(&self, _: &ObservabilityEvent) {}

        fn emit_receipt(&self, _: &TransferReceipt) {}
    }

    fn events() -> SessionEvents {
        SessionEvents::new(Arc::new(Silent))
    }

    fn trace(number: u32) -> AuditTraceId {
        let mut id = [0; 16];
        if let Some(head) = id.first_chunk_mut() {
            *head = number.to_be_bytes();
        }
        AuditTraceId(id)
    }

    #[test]
    fn a_full_record_refuses_claims_until_tickets_expire() -> TestResult {
        let now = unix_time()?;
        let later = now.saturating_add(60);
        let limit = u32::try_from(MAX_CLAIMS)?;
        let full = |oldest| {
            let events = events();
            events.restore_claims((1..limit).map(|number| (trace(number), later)));
            events.restore_claims([(trace(0), oldest)]);
            events
        };
        // The oldest one has just expired. A small correction of the clock would revive it.
        assert!(matches!(
            full(now).claim(trace(limit), later),
            Err(NativeError::ClaimLedgerFull)
        ));
        let events = full(0);
        events.claim(trace(limit), later)?;
        // Making room has not released a match that is still valid.
        assert!(matches!(
            events.claim(trace(1), later),
            Err(NativeError::ContentClaimed)
        ));
        Ok(())
    }

    #[test]
    fn a_claim_lasts_until_the_latest_ticket_of_the_match_expires() -> TestResult {
        let later = unix_time()?.saturating_add(60);
        let limit = u32::try_from(MAX_CLAIMS)?;
        let events = events();
        events.restore_claims((0..limit).map(|number| (trace(number), 0)));
        events.extend(trace(0), later);
        // The order in which a host has stored the tickets does not matter.
        events.restore_claims([(trace(1), later), (trace(1), 0)]);
        // This releases every match that has expired.
        events.claim(trace(limit), later)?;
        for number in [0, 1] {
            assert!(
                matches!(
                    events.claim(trace(number), later),
                    Err(NativeError::ContentClaimed)
                ),
                "match {number}"
            );
        }
        // A renewal alone claims nothing.
        events.extend(trace(2), later);
        events.claim(trace(2), later)?;
        Ok(())
    }

    #[test]
    fn simultaneous_claims_of_a_ticket_have_one_winner() -> TestResult {
        let expires_at = unix_time()?.saturating_add(60);
        let events = events();
        for round in 0..64 {
            let start = Barrier::new(2);
            let claim = || {
                start.wait();
                events.claim(trace(round), expires_at).is_ok()
            };
            let (first, second) = thread::scope(|scope| {
                let second = scope.spawn(claim);
                (claim(), second.join())
            });
            let second = second.map_err(|_| "a claim panicked")?;
            assert_ne!(first, second, "round {round}");
        }
        Ok(())
    }
}
