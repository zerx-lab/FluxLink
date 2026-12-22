//! Shared relay engine with an in-memory ledger per control-plane activation.
//!
//! Consumed by `fluxlink-rv`, which serves both official relays and member relays.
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
