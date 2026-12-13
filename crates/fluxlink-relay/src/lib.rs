//! Shared relay engine with an in-memory ledger per control-plane activation.
//!
//! Consumed by both the standalone `fluxlink-rv` binary and `fluxlink-path`
//! (when its optional `peer-relay` feature is enabled).
//!
//! Hard boundaries:
//! - Zero business database dependencies.
//! - Zero `unsafe`, zero panics.

pub mod audit;
pub mod error;
pub mod replay;
pub mod revocation;
pub mod session;

pub use audit::{AuditSink, NoopAuditSink, RelayAuditOutcome, RelayAuditRecord};
pub use error::RelayError;
pub use replay::{SeqReplayWindow, TicketReplayLedger};
pub use revocation::RevocationStore;
pub use session::{RelaySessionId, RelaySessionTable, SessionAttachRequest};
