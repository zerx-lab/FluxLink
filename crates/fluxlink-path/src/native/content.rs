use std::fmt;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{
    ObservabilityEventKind, TERMINAL_ABORTED, TERMINAL_BAD_BLOCK, TERMINAL_SENT_ONLY,
    TERMINAL_STALLED, TERMINAL_UNUSED, TransferReceipt,
};
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::ContentBinding;

use super::{NativeError, NativeSession, NativeStream};
use crate::SessionEvents;
use crate::events::EventKeys;

/// Everything that a P2SP session may carry, claimed once per match with
/// [`NativeSession::content`].
///
/// This is an interface for implementing the messages registered in [`StreamKind`], not for
/// host data. Hosts transfer content with `fluxlink_xfer::swarm::Exchange`, which counts every
/// byte. Without it, the caller has to use [`Self::count_sent`], [`Self::count_verified`] and
/// [`Self::blame`].
///
/// The receipt goes to the session's event sink, exactly once: on [`Self::finish`], or when
/// this is dropped before. Its terminal code is the error with which this end finished, or
/// else the [`Fault`] of the peer. Without either it is [`TERMINAL_UNUSED`] if nothing was
/// asked or sent, [`TERMINAL_SENT_ONLY`] if an initiator asked for nothing, and
/// [`TERMINAL_ABORTED`] after a drop.
///
/// The receipt names the ticket with which the session was admitted, so both ends name the
/// same one even after a renewal. The host signs the emitted statement using its endpoint
/// identity.
pub struct Content<'s> {
    session: &'s NativeSession,
    events: &'s SessionEvents,
    binding: ContentBinding,
    started: Instant,
    /// This end opened a stream, so it asked for data.
    asked: AtomicBool,
    verified: AtomicU64,
    sent: AtomicU64,
    fault: Mutex<Option<Fault>>,
    finished: bool,
}

/// How the peer failed a request, as this end saw it. The receipt states it, because the
/// control plane compares the peers of one download by it. From mild to severe.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Fault {
    /// It reset the request, was too slow for the deadline, or the session ended other than by
    /// a decision of this end. This counts only while the peer has delivered nothing: later it
    /// may be out of upload slots, short of bandwidth or offline.
    Refused,
    /// It was still there, but sent no part of the reply until the deadline.
    Stalled,
    /// Its reply was malformed or failed verification. Nothing makes up for this.
    BadBlock,
}

/// What a session has transferred so far. A host that stores this can answer for the ticket
/// even after a crash, see [`TransferReceipt::recovered`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Totals {
    /// Payload received from the peer, verified and committed.
    pub verified_bytes: u64,
    /// Payload sent to the peer, each write counted before it starts.
    pub sent_bytes: u64,
    /// Time since the content was claimed.
    pub duration_ms: u64,
}

impl fmt::Debug for Content<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Content")
            .field("binding", &self.binding)
            .finish_non_exhaustive()
    }
}

impl<'s> Content<'s> {
    pub(super) fn new(
        session: &'s NativeSession,
        events: &'s SessionEvents,
        binding: ContentBinding,
    ) -> Self {
        Self {
            session,
            events,
            binding,
            started: Instant::now(),
            asked: AtomicBool::new(false),
            verified: AtomicU64::new(0),
            sent: AtomicU64::new(0),
            fault: Mutex::new(None),
            finished: false,
        }
    }

    pub const fn session(&self) -> &'s NativeSession {
        self.session
    }

    /// The only content that this session may carry. Every renewal keeps it.
    pub const fn binding(&self) -> ContentBinding {
        self.binding
    }

    /// Open a stream and send its type byte and the start of its message in one write.
    pub async fn open_bi(
        &self,
        kind: StreamKind,
        message: &[u8],
    ) -> Result<NativeStream<'s>, NativeError> {
        self.session.ticket()?;
        self.asked.store(true, Ordering::Relaxed);
        let mut stream = self.session.open().await?;
        let mut opening = Vec::with_capacity(message.len().saturating_add(1));
        opening.push(kind.as_u8());
        opening.extend_from_slice(message);
        stream.write_all(&opening).await?;
        Ok(stream)
    }

    /// Accept a stream. [`NativeStream::read_kind`] has to be the first read on it.
    pub async fn accept_bi(&self) -> Result<NativeStream<'s>, NativeError> {
        self.session.accept().await
    }

    /// Datagrams have no type byte. They carry only availability windows, which name their
    /// own format.
    pub fn send_datagram(&self, data: Bytes) -> Result<(), NativeError> {
        self.session.ticket()?;
        self.session.queue_datagram(data)
    }

    pub async fn read_datagram(&self) -> Result<Bytes, NativeError> {
        self.session.next_datagram().await
    }

    /// Count payload, never proof or framing bytes, before writing it. An interrupted write
    /// then counts too much rather than too little, which nobody could tell from fraud.
    pub fn count_sent(&self, bytes: u64) {
        add(&self.sent, bytes);
    }

    /// Count payload from the peer once it is verified and committed. It makes up for earlier
    /// requests that the peer refused or left unanswered.
    pub fn count_verified(&self, bytes: u64) {
        add(&self.verified, bytes);
        let mut fault = self.fault.lock().unwrap_or_else(PoisonError::into_inner);
        if *fault != Some(Fault::BadBlock) {
            *fault = None;
        }
    }

    /// Record a request that the peer failed, never one that this end gave up. The worst fault
    /// since the last verified payload goes on the receipt.
    pub fn blame(&self, fault: Fault) {
        let mut worst = self.fault.lock().unwrap_or_else(PoisonError::into_inner);
        *worst = (*worst).max(Some(fault));
    }

    pub fn totals(&self) -> Totals {
        Totals {
            verified_bytes: self.verified.load(Ordering::Relaxed),
            sent_bytes: self.sent.load(Ordering::Relaxed),
            duration_ms: u64::try_from(self.started.elapsed().as_millis()).unwrap_or(u64::MAX),
        }
    }

    /// Report an event of this transfer to the session's sink.
    pub fn emit(&self, kind: ObservabilityEventKind) {
        let ticket = self.session.admission_ticket();
        self.events.emit(EventKeys::from(&ticket.payload), kind);
    }

    /// Finish after upload and download work ends, even if the connection is now
    /// closed. Only pass locally confirmed errors, not a remote stream reset. Never pass
    /// [`AppErrorCode::Unavailable`] for a failure of this end: on a receipt it accuses the
    /// peer of having refused every request.
    pub fn finish(mut self, code: Option<AppErrorCode>) -> TransferReceipt {
        if let Some(code) = code
            && matches!(
                code,
                AppErrorCode::PolicyDenied
                    | AppErrorCode::ContentRevoked
                    | AppErrorCode::MappingRevoked
            )
        {
            self.emit(ObservabilityEventKind::PolicyRejected {
                reason: code.to_string(),
            });
        }
        self.settle(code.map(|code| code.to_string()), None)
    }

    /// Emits the receipt with the first that applies: the `confirmed` error of this end, the
    /// fault of the peer, that this end did not ask it for anything, or `otherwise`. The flag
    /// comes first, so that unwinding from the sink cannot emit another one.
    fn settle(&mut self, confirmed: Option<String>, otherwise: Option<&str>) -> TransferReceipt {
        self.finished = true;
        let Totals {
            verified_bytes,
            sent_bytes,
            mut duration_ms,
        } = self.totals();
        let fault = *self.fault.get_mut().unwrap_or_else(PoisonError::into_inner);
        let unasked = !*self.asked.get_mut() && verified_bytes == 0;
        let ticket = &self.session.admission_ticket().payload;
        let peers = self.session.peers();
        let terminal_code = confirmed.or_else(|| {
            let code = match fault {
                Some(Fault::BadBlock) => TERMINAL_BAD_BLOCK,
                Some(Fault::Stalled) => TERMINAL_STALLED,
                Some(Fault::Refused) if verified_bytes == 0 => {
                    return Some(AppErrorCode::Unavailable.to_string());
                }
                _ if unasked && sent_bytes == 0 => {
                    duration_ms = 0;
                    TERMINAL_UNUSED
                }
                // For a responder this is the usual case.
                _ if unasked && ticket.initiator_pk == peers.local() => TERMINAL_SENT_ONLY,
                _ => otherwise?,
            };
            Some(code.to_owned())
        });
        let receipt = TransferReceipt {
            audit_trace_id: ticket.audit_trace_id,
            ticket_id: ticket.ticket_id,
            app_id: ticket.app_id,
            local_peer: peers.local(),
            remote_peer: peers.remote,
            content_id: Some(self.binding.content_id),
            verified_bytes,
            sent_bytes,
            duration_ms,
            terminal_code,
        };
        self.emit(ObservabilityEventKind::TransferCompleted {
            verified_bytes: verified_bytes.saturating_add(sent_bytes),
        });
        self.events.sink().emit_receipt(&receipt);
        receipt
    }
}

impl Drop for Content<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.settle(None, Some(TERMINAL_ABORTED));
        }
    }
}

fn add(counter: &AtomicU64, bytes: u64) {
    counter.update(Ordering::Relaxed, Ordering::Relaxed, |total| {
        total.saturating_add(bytes)
    });
}
