use fluxlink_proto::ticket::{PeerId, RelayTarget};
use fluxlink_relay::{RelayError, RelaySessionTable};
use std::net::SocketAddr;

/// Use the same activation, admission and forwarding implementation as an official relay.
pub fn peer_relay(
    relay_pk: PeerId,
    static_endpoints: Vec<SocketAddr>,
    instance: [u8; 16],
    min_sequence: u64,
    min_epoch: u64,
    max_sessions: usize,
    max_replay_entries: usize,
) -> Result<RelaySessionTable, RelayError> {
    RelaySessionTable::new(
        RelayTarget::Peer {
            relay_pk,
            static_endpoints,
        },
        instance,
        min_sequence,
        min_epoch,
        max_sessions,
        max_replay_entries,
    )
}
