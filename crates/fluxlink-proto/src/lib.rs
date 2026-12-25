//! Pure protocol types, wire frame codecs, audit-enhanced capability tickets,
//! NAT profiles, and community control/governance schemas for `FluxLink`.
//!
//! Hard boundaries:
//! - Pure types and deterministic byte codecs only.
//! - Zero I/O, zero `unsafe`, zero panics on untrusted inputs.

pub mod admission;
pub mod assist;
pub mod blocks;
mod codec;
pub mod control;
pub mod error;
pub mod governance;
pub mod nat;
pub mod policy;
pub mod registry;
pub mod revocation;
pub mod ticket;
pub mod transparency;
pub mod wire;

pub use error::{AppErrorCode, ProtoError};
pub use policy::{PolicyDecision, PolicyGuard};
