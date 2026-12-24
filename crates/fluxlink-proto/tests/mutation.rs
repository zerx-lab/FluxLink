//! Deterministic mutation of every signed or authenticated wire message.
//!
//! A decoder must reject damaged input without panicking. Input it accepts must encode
//! back to the same bytes, and must not authenticate unless it is the original message.

use ed25519_dalek::SigningKey;
use fluxlink_proto::admission::SignedReceipt;
use fluxlink_proto::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
    TransferReceipt,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};
use fluxlink_proto::wire::{NatProbePacket, ProbeKind, ProbePacket, RelayHeader};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const ROUNDS: u32 = 20_000;
const MAC_KEY: [u8; 32] = [0x42; 32];
const CONTENT: ContentId = ContentId {
    blake3_root_hash: [4; 32],
    total_bytes: 64,
};

fn issuer() -> SigningKey {
    SigningKey::from_bytes(&[7; 32])
}

fn initiator() -> SigningKey {
    SigningKey::from_bytes(&[8; 32])
}

/// A fixed xorshift sequence keeps every failure reproducible.
struct Mutator(u64);

impl Mutator {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, end: usize) -> Result<usize, std::num::TryFromIntError> {
        usize::try_from(self.next() % u64::try_from(end.max(1))?)
    }

    fn mutate(&mut self, seed: &[u8]) -> Result<Vec<u8>, std::num::TryFromIntError> {
        let mut bytes = seed.to_vec();
        for _ in 0..=self.below(3)? {
            let at = self.below(bytes.len())?;
            let end = at.saturating_add(self.below(9)?).min(bytes.len());
            match self.below(6)? {
                0 => {
                    let bit = self.below(8)?;
                    if let Some(byte) = bytes.get_mut(at) {
                        *byte ^= 1 << bit;
                    }
                }
                // Small and extreme values reach tags, counts and length prefixes.
                1 => {
                    let [value, ..] = self.next().to_le_bytes();
                    if let Some(byte) = bytes.get_mut(at) {
                        *byte = value % 9;
                    }
                }
                2 => {
                    if let Some(range) = bytes.get_mut(at..end) {
                        range.fill(0xFF);
                    }
                }
                3 => bytes.truncate(at),
                4 => {
                    bytes.drain(at..end);
                }
                _ => {
                    let copy = bytes.get(at..end).unwrap_or_default().to_vec();
                    bytes.splice(at..at, copy);
                }
            }
        }
        Ok(bytes)
    }
}

/// `decode` returns the re-encoded message and whether it authenticates.
fn survives(seed: &[u8], decode: impl Fn(&[u8]) -> Option<(Vec<u8>, bool)>) -> TestResult {
    assert_eq!(decode(seed), Some((seed.to_vec(), true)), "seed is invalid");
    let mut mutator = Mutator(0x9E37_79B9_7F4A_7C15);
    let mut accepted = 0_u32;
    for round in 0..ROUNDS {
        let bytes = mutator.mutate(seed)?;
        let Some((encoded, authentic)) = decode(&bytes) else {
            continue;
        };
        assert_eq!(encoded, bytes, "round {round} is not canonical");
        assert_eq!(authentic, bytes == seed, "round {round}: {bytes:02x?}");
        accepted += u32::from(bytes != seed);
    }
    assert!(accepted > 0, "no mutation got past the structural checks");
    Ok(())
}

fn payload(relay_target: RelayTarget) -> TicketPayload {
    let direct = relay_target == RelayTarget::Direct;
    TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([2; 16]),
        app_id: 1,
        policy_epoch: 10,
        flags: if direct {
            TicketFlags::ALLOW_ROLE_REVERSAL
        } else {
            TicketFlags::ALLOW_RELAY_DATA
        },
        initiator_pk: PeerId(initiator().verifying_key().to_bytes()),
        responder_pk: PeerId([0x22; 32]),
        relay_target,
        relay_instance: if direct { [0; 16] } else { [3; 16] },
        binding: Some(ContentBinding {
            content_id: CONTENT,
            mapping_id: [5; 16],
        }),
        relay_quota_bytes: if direct { 0 } else { 65_536 },
        punch_budget: 64,
        issued_at: 1_700_000_000,
        expires_at: 1_700_000_180,
        app_scope: AppScope::P2SP,
        // The responder uses app 1000.
        app_claims: vec![1, 0, 0, 0x03, 0xE8],
    }
}

#[test]
fn mutated_tickets_never_verify() -> TestResult {
    let key = issuer().verifying_key();
    for target in [
        RelayTarget::Direct,
        RelayTarget::Rv {
            rv_id: "cn-sh-1".into(),
        },
        RelayTarget::Peer {
            relay_pk: PeerId([0x77; 32]),
            static_endpoints: vec!["192.0.2.10:443".parse()?, "[2001:db8::1]:3478".parse()?],
        },
    ] {
        let ticket = SignedTicket::sign("issuer".into(), payload(target), &issuer());
        survives(&ticket.encode(), |bytes| {
            let ticket = SignedTicket::decode(bytes).ok()?;
            Some((ticket.encode().to_vec(), ticket.verify(&key).is_ok()))
        })?;
    }
    Ok(())
}

#[test]
fn mutated_policies_never_verify() -> TestResult {
    let key = issuer().verifying_key();
    let entries = [
        PolicyTarget::GlobalKillSwitch,
        PolicyTarget::Content(CONTENT),
        PolicyTarget::Peer(PeerId([7; 32])),
        PolicyTarget::AppId(99),
        PolicyTarget::SigningKeyId("cp-key".into()),
        PolicyTarget::Mapping([9; 16]),
        PolicyTarget::Ticket(TicketId([8; 16])),
        PolicyTarget::Relaying,
    ]
    .map(|target| RevocationEntry {
        target,
        action: PolicyAction::Revoke,
        reason: "audit".into(),
    });
    let policy = PolicyEnvelope::sign(
        PolicyRevision {
            sequence: 12,
            base_sequence: Some(11),
            min_policy_epoch: 3,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_060,
        },
        entries.into(),
        "gov-2026".into(),
        &issuer(),
    );
    survives(&policy.encode(), |bytes| {
        let policy = PolicyEnvelope::decode(bytes).ok()?;
        Some((policy.encode().to_vec(), policy.verify(&key).is_ok()))
    })
}

#[test]
fn mutated_receipts_are_never_credited() -> TestResult {
    let issued = payload(RelayTarget::Direct);
    let receipt = SignedReceipt::sign(
        TransferReceipt {
            audit_trace_id: issued.audit_trace_id,
            ticket_id: issued.ticket_id,
            app_id: issued.app_id,
            local_peer: issued.initiator_pk,
            remote_peer: issued.responder_pk,
            content_id: Some(CONTENT),
            verified_bytes: 64,
            sent_bytes: 0,
            duration_ms: 5,
            terminal_code: Some("ERR_CONTENT_REVOKED".into()),
        },
        &initiator(),
    )?;
    survives(&receipt.encode(), |bytes| {
        let receipt = SignedReceipt::decode(bytes).ok()?;
        let credited = receipt.reconcile(&issued, None).is_ok();
        Some((receipt.encode().to_vec(), credited))
    })
}

#[test]
fn mutated_probes_and_relay_frames_never_authenticate() -> TestResult {
    let probe = ProbePacket::new_authenticated(&MAC_KEY, ProbeKind::Request, 1, [6; 6], 9);
    survives(&probe.encode(), |bytes| {
        let probe = ProbePacket::decode(bytes).ok()?;
        Some((probe.encode().to_vec(), probe.verify_e2e_mac(&MAC_KEY)))
    })?;
    let nat = NatProbePacket::new_authenticated(&MAC_KEY, 1, 0x0102_0304_0506_0708);
    survives(&nat.encode(), |bytes| {
        let nat = NatProbePacket::decode(bytes).ok()?;
        Some((nat.encode().to_vec(), nat.verify_auth_tag(&MAC_KEY)))
    })?;
    let frame = RelayHeader::seal_frame(&MAC_KEY, 3, 4, b"inner QUIC packet")?;
    survives(&frame, |bytes| {
        let (header, inner) = RelayHeader::decode_frame(bytes).ok()?;
        let encoded = [header.encode().as_slice(), inner].concat();
        Some((encoded, header.verify_hop_tag(&MAC_KEY, inner)))
    })
}
