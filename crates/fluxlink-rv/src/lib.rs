//! Configuration and startup contract for the stateless `fluxlink-rv` rendezvous/relay binary.
//!
//! Hard boundary: zero business database dependencies; reuses `fluxlink-relay` directly.

pub mod config;

pub use config::{CliAction, ConfigError, RvConfig, parse_args};
