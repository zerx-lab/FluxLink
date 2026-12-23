use std::fmt;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use fluxlink_path::native::NativeSession;
use fluxlink_path::{ConnectionPath, ObservabilitySink};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ObservabilityEvent, ObservabilityEventKind, TransferReceipt};
use fluxlink_proto::ticket::{ContentBinding, PeerId};

use crate::stream::{StreamError, serve_partial_range};
use crate::{PartialSeed, RangeRequest, XferError};

/// One per authenticated session. Share this between the local uploader and
/// scheduler. The host signs the emitted statement using its endpoint identity.
/// Verified local sends (accepted by QUIC) are not proof of a remote commit.
pub struct Exchange<'s> {
    pub(super) session: &'s NativeSession,
    sink: &'s dyn ObservabilitySink,
    started: Instant,
    pub(super) binding: ContentBinding,
    pub(super) direct: bool,
    received: AtomicU64,
    sent: AtomicU64,
    changed: AtomicBool,
    receipt: TransferReceipt,
}

impl fmt::Debug for Exchange<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Exchange")
            .field("ticket_id", &self.receipt.ticket_id)
            .field("direct", &self.direct)
            .finish_non_exhaustive()
    }
}

impl<'s> Exchange<'s> {
    pub fn new(
        session: &'s NativeSession,
        sink: &'s dyn ObservabilitySink,
    ) -> Result<Self, StreamError> {
        // A renewal during the exchange does not change the ticket named on its receipt.
        let ticket = session.ticket()?;
        let p = &ticket.payload;
        if p.app_scope != 1 {
            return Err(XferError::PolicyDenied.into());
        }
        let binding = p.binding.ok_or(XferError::BindingMismatch)?;
        let peers = session.peers();
        let local = if peers.remote == peers.initiator {
            peers.responder
        } else {
            peers.initiator
        };
        Ok(Self {
            session,
            sink,
            started: Instant::now(),
            binding,
            direct: session.route()? == ConnectionPath::Direct,
            received: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            changed: AtomicBool::new(false),
            receipt: TransferReceipt {
                audit_trace_id: p.audit_trace_id,
                ticket_id: p.ticket_id,
                app_id: p.app_id,
                local_peer: local,
                remote_peer: peers.remote,
                content_id: Some(binding.content_id),
                verified_bytes: 0,
                sent_bytes: 0,
                duration_ms: 0,
                terminal_code: None,
            },
        })
    }

    pub const fn remote(&self) -> PeerId {
        self.receipt.remote_peer
    }

    /// Serve one verified local range. This never counts proof or framing bytes.
    /// A staged file that no longer matches its proof is reported to the sink once.
    pub async fn serve(&self, seed: Arc<PartialSeed<'_>>) -> Result<RangeRequest, StreamError> {
        let request = serve_partial_range(self.session, seed)
            .await
            .inspect_err(|error| {
                if matches!(error, StreamError::Xfer(XferError::LocalDataChanged))
                    && !self.changed.swap(true, Ordering::Relaxed)
                {
                    self.emit(ObservabilityEventKind::LocalDataChanged {
                        content_id: self.binding.content_id,
                    });
                }
            })?;
        let range = request.byte_range()?;
        add_bytes(&self.sent, range.end.saturating_sub(range.start));
        Ok(request)
    }

    pub(super) fn committed(&self, bytes: u64) {
        add_bytes(&self.received, bytes);
    }

    pub(super) fn bad_proof(&self) {
        self.emit(ObservabilityEventKind::VerificationFailed {
            peer_id: self.remote(),
        });
    }

    fn emit(&self, kind: ObservabilityEventKind) {
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |elapsed| millis(elapsed.as_millis()));
        self.sink.emit(&ObservabilityEvent {
            app_id: self.receipt.app_id,
            ticket_id: Some(self.receipt.ticket_id),
            audit_trace_id: Some(self.receipt.audit_trace_id),
            timestamp_ms,
            kind,
        });
    }

    /// Finish after upload and download work ends, even if the connection is now
    /// closed. Only pass locally confirmed errors, not a remote stream reset.
    pub fn finish(mut self, code: Option<AppErrorCode>) -> TransferReceipt {
        if let Some(code) = code {
            self.receipt.terminal_code = Some(code.to_string());
            if matches!(
                code,
                AppErrorCode::PolicyDenied
                    | AppErrorCode::ContentRevoked
                    | AppErrorCode::MappingRevoked
            ) {
                self.emit(ObservabilityEventKind::PolicyRejected {
                    reason: code.to_string(),
                });
            }
        }
        self.receipt.duration_ms = millis(self.started.elapsed().as_millis());
        let received = self.received.load(Ordering::Relaxed);
        let sent = self.sent.load(Ordering::Relaxed);
        self.receipt.verified_bytes = received;
        self.receipt.sent_bytes = sent;
        self.emit(ObservabilityEventKind::TransferCompleted {
            verified_bytes: received.saturating_add(sent),
        });
        self.sink.emit_receipt(&self.receipt);
        self.receipt
    }
}

fn millis(value: u128) -> u64 {
    u64::try_from(value).unwrap_or(u64::MAX)
}

fn add_bytes(counter: &AtomicU64, bytes: u64) {
    let _previous = counter.try_update(Ordering::Relaxed, Ordering::Relaxed, |old| {
        Some(old.saturating_add(bytes))
    });
}
