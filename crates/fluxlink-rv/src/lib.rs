//! Configuration and activation of one `fluxlink-rv` instance.
//!
//! Hard boundary: zero business database dependencies; reuses `fluxlink-relay` directly.

pub mod config;
mod control;
mod registry;
mod server;

pub use control::{Activation, Controller, KeyRegistration, RelayStatus, ServiceError};
pub use server::{RelayServer, ServerStats};

pub use config::{CliAction, ConfigError, RvConfig, parse_args};

impl RvConfig {
    /// The host obtains a new instance and the current policy floor at registration.
    /// No traffic is accepted until the initial signed snapshot has been applied.
    pub fn activate(
        &self,
        rv_id: String,
        instance: [u8; 16],
        min_sequence: u64,
        min_epoch: u64,
    ) -> Result<fluxlink_relay::RelaySessionTable, fluxlink_relay::RelayError> {
        if rv_id.is_empty() || rv_id.len() > usize::from(u8::MAX) || self.validate().is_err() {
            return Err(fluxlink_relay::RelayError::Unauthorized);
        }
        fluxlink_relay::RelaySessionTable::new(
            fluxlink_proto::ticket::RelayTarget::Rv { rv_id },
            instance,
            min_sequence,
            min_epoch,
            self.max_sessions,
            self.max_replay_entries,
        )
    }
}
