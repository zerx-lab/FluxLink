//! Fixtures shared by the fuzz targets and the seed generator.
//!
//! Every key is a public constant, so a target can sign what the fuzzer decoded. Nothing
//! here is a secret.

use std::collections::HashSet;
use std::sync::LazyLock;

use ed25519_dalek::SigningKey;
use fluxlink_proto::control::{ContentId, TransferReceipt};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, TicketFlags, TicketId,
    TicketPayload,
};

pub const ISSUED_AT: i64 = 1_700_000_000;
pub const MAC_KEY: [u8; 32] = [0x42; 32];
pub const CONTENT: ContentId = ContentId {
    blake3_root_hash: [4; 32],
    total_bytes: 100_000,
};

pub static ISSUER: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_bytes(&[7; 32]));
pub static PEER_A: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_bytes(&[8; 32]));
pub static PEER_B: LazyLock<SigningKey> = LazyLock::new(|| SigningKey::from_bytes(&[9; 32]));

pub fn peer_id(key: &SigningKey) -> PeerId {
    PeerId(key.verifying_key().to_bytes())
}

/// A payload that passes `validate_window` for every relay target. The responder uses app 1000.
pub fn ticket_payload(relay_target: RelayTarget) -> TicketPayload {
    let direct = relay_target == RelayTarget::Direct;
    TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([2; 16]),
        app_id: 1,
        policy_epoch: 5,
        flags: if direct {
            TicketFlags::ALLOW_ROLE_REVERSAL
        } else {
            TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY)
        },
        initiator_pk: peer_id(&PEER_A),
        responder_pk: peer_id(&PEER_B),
        relay_target,
        relay_instance: if direct { [0; 16] } else { [3; 16] },
        binding: Some(ContentBinding {
            content_id: CONTENT,
            mapping_id: [5; 16],
        }),
        relay_quota_bytes: if direct { 0 } else { 65_536 },
        punch_budget: 64,
        issued_at: ISSUED_AT,
        expires_at: ISSUED_AT + 180,
        app_scope: AppScope::P2SP,
        app_claims: vec![1, 0, 0, 0x03, 0xE8],
    }
}

pub fn receipt() -> TransferReceipt {
    TransferReceipt {
        audit_trace_id: AuditTraceId([2; 16]),
        ticket_id: TicketId([1; 16]),
        app_id: 1,
        local_peer: peer_id(&PEER_A),
        remote_peer: peer_id(&PEER_B),
        content_id: Some(CONTENT),
        verified_bytes: 64,
        sent_bytes: 128,
        duration_ms: 32,
        terminal_code: Some("ERR_CONTENT_REVOKED".into()),
    }
}

/// Flips one bit chosen by `selector`. `bytes` must not be empty.
pub fn flip_bit(bytes: &mut [u8], selector: u64) {
    let bit = usize::try_from(selector % (bytes.len() as u64 * 8)).expect("index of a slice");
    bytes[bit / 8] ^= 1 << (bit % 8);
}

/// Reads up to eight leading bytes as a number. Targets use signature or tag bytes, which
/// they otherwise replace, to choose a mutation.
pub fn selector(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .take(8)
        .fold(0, |value, &byte| (value << 8) | u64::from(byte))
}

/// Reference for the 64-entry replay windows: remembers every accepted number.
#[derive(Debug, Default)]
pub struct WindowModel {
    highest: Option<u32>,
    seen: HashSet<u32>,
}

impl WindowModel {
    /// Returns whether `seq` is fresh, and records it if so.
    pub fn accept(&mut self, seq: u32) -> bool {
        let fresh = self
            .highest
            .is_none_or(|top| seq > top || (top - seq < 64 && !self.seen.contains(&seq)));
        if fresh {
            self.seen.insert(seq);
            self.highest = self.highest.max(Some(seq));
        }
        fresh
    }
}
