//! Lifecycle events for the host's [`ObservabilitySink`].

use std::collections::VecDeque;
use std::fmt;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEvent, ObservabilityEventKind, SessionPath};
use fluxlink_proto::ticket::{AuditTraceId, TicketId, TicketPayload};

use crate::{ConnectionPath, ObservabilitySink};

// A peer can present the same refused ticket any number of times.
const REMEMBERED_REJECTIONS: usize = 256;

/// The event source of one endpoint. Every event carries the identifiers of a ticket
/// whose issuer signature the host has verified; other refusals emit nothing.
///
/// Repeated rejections of one ticket with the same code are reported once while the
/// ticket is among the last 256 rejected ones.
pub struct SessionEvents {
    sink: Arc<dyn ObservabilitySink>,
    rejected: Mutex<VecDeque<(TicketId, AppErrorCode)>>,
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
        }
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
