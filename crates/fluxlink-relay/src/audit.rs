use fluxlink_proto::ticket::{AuditTraceId, TicketId};

/// Outcome recorded for a relayed session or rejected attach attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RelayAuditOutcome {
    /// Session successfully attached on the relay.
    Attached,
    /// Active session closed normally after forwarding.
    ForwardedClosed,
    /// Session terminated due to `relay_quota_bytes` exhaustion.
    QuotaExhausted,
    /// Rejected due to invalid signature, MAC, or target mismatch.
    RejectedAuth,
    /// Rejected or terminated due to `RevocationStore` match.
    RejectedRevoked,
    /// Rejected due to sequence replay.
    RejectedReplay,
    /// Ticket reached the end of its validity interval.
    Expired,
}

/// Structured relay audit event correlating relay activity with control-plane tickets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RelayAuditRecord {
    /// End-to-end observability correlation trace ID.
    pub audit_trace_id: AuditTraceId,
    /// Capability ticket identifier.
    pub ticket_id: TicketId,
    /// Registered host application ID.
    pub app_id: u32,
    /// Total payload bytes forwarded across this session.
    pub bytes_forwarded: u64,
    /// Session duration in milliseconds.
    pub duration_ms: u64,
    /// Outcome classification.
    pub outcome: RelayAuditOutcome,
    /// Stable reason code, never copied from ticket or policy text.
    pub reason: Option<&'static str>,
}

/// Pluggable relay observability/audit output sink (JSON logs, `OTel`, or host pipeline).
pub trait AuditSink: Send + Sync {
    /// Emits a structured relay audit record.
    fn record(&self, entry: &RelayAuditRecord);
}

/// Zero-overhead no-op [`AuditSink`] for standalone unit tests or local development.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopAuditSink;

impl AuditSink for NoopAuditSink {
    fn record(&self, _entry: &RelayAuditRecord) {}
}
