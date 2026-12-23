//! Configuration and activation of one relay instance: an official RV, or a member relay
//! embedded in a host. Both run the same [`RelayServer`]; only the activation target differs.
//!
//! Hard boundary: zero business database dependencies; reuses `fluxlink-relay` directly.

pub mod config;
mod control;
mod nat_probe;
mod registry;
mod server;
mod tunnel;

pub use control::{Activation, Controller, KeyRegistration, RelayStatus, ServiceError};
pub use server::{RelayServer, ServerStats};

pub use config::{CliAction, ConfigError, NatProbeListen, RvConfig, WsCertificate, parse_args};

use fluxlink_proto::ticket::{PeerId, RelayTarget};

impl RvConfig {
    /// The host obtains a new instance and the current policy floor at registration.
    /// No traffic is accepted until the initial signed snapshot has been applied.
    /// `identity` is the key that this service proves in its handshakes. A member relay
    /// can only be activated under that key.
    pub fn activate(
        &self,
        identity: PeerId,
        target: RelayTarget,
        instance: [u8; 16],
        min_sequence: u64,
        min_epoch: u64,
    ) -> Result<fluxlink_relay::RelaySessionTable, fluxlink_relay::RelayError> {
        if control::target_len(&target).is_err()
            || matches!(&target, RelayTarget::Peer { relay_pk, .. } if *relay_pk != identity)
            || self.validate().is_err()
        {
            return Err(fluxlink_relay::RelayError::Unauthorized);
        }
        fluxlink_relay::RelaySessionTable::new(
            target,
            instance,
            min_sequence,
            min_epoch,
            self.max_sessions,
            self.max_replay_entries,
        )
    }
}
