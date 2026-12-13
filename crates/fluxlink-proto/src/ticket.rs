use std::net::SocketAddr;

use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::control::ContentId;

use crate::ProtoError;

pub const PROTOCOL_VERSION: u8 = 2;
const TICKET_SIGN_DOMAIN: &[u8] = b"fluxlink-ticket-v2";

/// Signed governance keys independent of the host's private claims.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ContentBinding {
    pub content_id: ContentId,
    pub mapping_id: [u8; 16],
}

/// 32-byte Ed25519 public key identifying a peer endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PeerId(pub [u8; 32]);

impl PeerId {
    /// Returns the raw 32-byte public key.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 128-bit globally unique capability ticket identifier used for replay & quota accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TicketId(pub [u8; 16]);

/// 128-bit end-to-end observability & governance trace identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AuditTraceId(pub [u8; 16]);

/// Capability flags (`u16` bitfield) embedded in [`TicketPayload`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct TicketFlags(u16);

impl TicketFlags {
    /// Permit opaque payload forwarding. Without this bit only control RPCs are permitted.
    pub const ALLOW_RELAY_DATA: Self = Self(1 << 0);
    /// Allow online ticket/quota refresh for persistent sessions.
    pub const ALLOW_REFRESH: Self = Self(1 << 1);
    /// Allow symmetric NAT birthday-attack / cross-punch probing.
    pub const ALLOW_BIRTHDAY: Self = Self(1 << 2);
    /// Allow controlled TCP or enterprise proxy fallback.
    pub const ALLOW_TCP_FALLBACK: Self = Self(1 << 3);
    /// Allow forwarding through a member peer relay.
    pub const ALLOW_PEER_RELAY: Self = Self(1 << 4);
    /// Allow Stage 2 role reversal (unordered `{initiator_pk, responder_pk}` match).
    pub const ALLOW_ROLE_REVERSAL: Self = Self(1 << 5);

    /// Bitmask of all currently defined flags.
    pub const ALL_KNOWN_MASK: u16 = Self::ALLOW_RELAY_DATA.0
        | Self::ALLOW_REFRESH.0
        | Self::ALLOW_BIRTHDAY.0
        | Self::ALLOW_TCP_FALLBACK.0
        | Self::ALLOW_PEER_RELAY.0
        | Self::ALLOW_ROLE_REVERSAL.0;

    /// Empty flag set.
    pub const fn empty() -> Self {
        Self(0)
    }

    /// Constructs flags strictly rejecting any unknown reserved bits.
    pub const fn from_bits_strict(raw: u16) -> Result<Self, ProtoError> {
        if raw & !Self::ALL_KNOWN_MASK != 0 {
            return Err(ProtoError::UnknownTicketFlags { raw });
        }
        Ok(Self(raw))
    }

    /// Returns the raw `u16` wire bits.
    pub const fn bits(self) -> u16 {
        self.0
    }

    /// Returns `true` if all bits in `other` are set.
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Combines two flag sets.
    #[must_use]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

/// Single bound relay target preventing cross-relay concurrent quota double-spend.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum RelayTarget {
    /// Official or community stateless rendezvous/relay server identified by `rv_id`.
    Rv {
        /// Logical rendezvous node identifier.
        rv_id: String,
    },
    /// First-class member Peer Relay bound to its Ed25519 key and verified static endpoints.
    Peer {
        /// Peer Relay public key.
        relay_pk: PeerId,
        /// Challenge-verified static endpoints advertised by the Peer Relay.
        static_endpoints: Vec<SocketAddr>,
    },
}

/// Audit-enhanced, business-decoupled capability ticket payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPayload {
    /// Ticket schema version.
    pub version: u8,
    /// Unique ticket identifier for bounded replay/quota ledger tracking.
    pub ticket_id: TicketId,
    /// Trace ID correlating control-plane issuance, relay audit logs, and client receipts.
    pub audit_trace_id: AuditTraceId,
    /// Registered host application ID (`1=FluxDown`, `2=fluxlink-node`, `>=1000` third-party).
    pub app_id: u32,
    /// Community governance policy epoch at issuance time.
    pub policy_epoch: u64,
    /// Transport capability bitflags.
    pub flags: TicketFlags,
    /// Initiator peer public key.
    pub initiator_pk: PeerId,
    /// Responder peer public key.
    pub responder_pk: PeerId,
    /// Single bound relay target.
    pub relay_target: RelayTarget,
    /// Fresh activation ID allocated by the control plane per ledger lifetime.
    pub relay_instance: [u8; 16],
    /// Mandatory for P2SP. Neither URLs nor opaque claims are parsed by relays.
    pub binding: Option<ContentBinding>,
    /// Hard relay byte quota enforced by the relay ledger.
    pub relay_quota_bytes: u64,
    /// Maximum punch probe budget allowed for this session.
    pub punch_budget: u16,
    /// Issue time (Unix epoch seconds).
    pub issued_at: i64,
    /// Expiry time (Unix epoch seconds).
    pub expires_at: i64,
    /// Application namespace scope (`1=P2SP`, `2=DeviceLink`, `3=Mesh`, `4=PrivateDist`).
    pub app_scope: u16,
    /// Opaque host-specific claims validated by `SessionAuthorizer`.
    pub app_claims: Vec<u8>,
}

impl TicketPayload {
    /// Validates structural invariants of the ticket validity window.
    pub fn validate_window(&self) -> Result<(), ProtoError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion(self.version));
        }
        if self.relay_instance == [0; 16]
            || (self.app_scope == 1 && self.binding.is_none())
            || matches!(self.binding, Some(b) if b.mapping_id == [0; 16])
        {
            return Err(ProtoError::MissingBinding);
        }
        if self.expires_at <= self.issued_at || self.expires_at.saturating_sub(self.issued_at) > 300
        {
            return Err(ProtoError::InvalidTicketWindow {
                issued_at: self.issued_at,
                expires_at: self.expires_at,
            });
        }
        Ok(())
    }

    /// Returns `true` if `now_unix_secs` falls within `[issued_at, expires_at)`.
    pub const fn is_active_at(&self, now_unix_secs: i64) -> bool {
        now_unix_secs >= self.issued_at && now_unix_secs < self.expires_at
    }

    /// Checks whether `(initiator, responder)` matches this ticket, respecting `ALLOW_ROLE_REVERSAL`.
    pub fn matches_peers(&self, initiator: PeerId, responder: PeerId) -> bool {
        if self.initiator_pk == initiator && self.responder_pk == responder {
            return true;
        }
        self.flags.contains(TicketFlags::ALLOW_ROLE_REVERSAL)
            && self.initiator_pk == responder
            && self.responder_pk == initiator
    }

    /// Encodes the deterministic domain-separated signing transcript for Ed25519 signing/verification.
    pub fn canonical_sign_bytes(&self, key_id: &str) -> Bytes {
        let mut buf = BytesMut::with_capacity(256 + self.app_claims.len());
        buf.put_slice(TICKET_SIGN_DOMAIN);
        put_len_prefixed(&mut buf, key_id.as_bytes());
        buf.put_u8(self.version);
        buf.put_slice(&self.ticket_id.0);
        buf.put_slice(&self.audit_trace_id.0);
        buf.put_u32(self.app_id);
        buf.put_u64(self.policy_epoch);
        buf.put_u16(self.flags.bits());
        buf.put_slice(self.initiator_pk.as_bytes());
        buf.put_slice(self.responder_pk.as_bytes());
        match &self.relay_target {
            RelayTarget::Rv { rv_id } => {
                buf.put_u8(0);
                put_len_prefixed(&mut buf, rv_id.as_bytes());
            }
            RelayTarget::Peer {
                relay_pk,
                static_endpoints,
            } => {
                buf.put_u8(1);
                buf.put_slice(relay_pk.as_bytes());
                buf.put_u32(u32::try_from(static_endpoints.len()).unwrap_or(u32::MAX));
                for ep in static_endpoints {
                    match ep {
                        SocketAddr::V4(v4) => {
                            buf.put_u8(4);
                            buf.put_slice(&v4.ip().octets());
                            buf.put_u16(v4.port());
                        }
                        SocketAddr::V6(v6) => {
                            buf.put_u8(6);
                            buf.put_slice(&v6.ip().octets());
                            buf.put_u16(v6.port());
                        }
                    }
                }
            }
        }
        buf.put_slice(&self.relay_instance);
        if let Some(binding) = self.binding {
            buf.put_u8(1);
            buf.put_slice(&binding.content_id.encode());
            buf.put_slice(&binding.mapping_id);
        } else {
            buf.put_u8(0);
        }
        buf.put_u64(self.relay_quota_bytes);
        buf.put_u16(self.punch_budget);
        buf.put_i64(self.issued_at);
        buf.put_i64(self.expires_at);
        buf.put_u16(self.app_scope);
        put_len_prefixed(&mut buf, &self.app_claims);
        buf.freeze()
    }
}

fn put_len_prefixed(buf: &mut BytesMut, data: &[u8]) {
    buf.put_u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
    buf.put_slice(data);
}

/// Ed25519-signed capability ticket with `key_id` for smooth key rotation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTicket {
    /// Signing key identifier used for offline multi-key verification.
    pub key_id: String,
    /// Ticket payload body.
    pub payload: TicketPayload,
    /// 64-byte Ed25519 signature over canonical payload encoding.
    pub signature: [u8; 64],
}

impl SignedTicket {
    /// Signs `payload` under `signing_key` and binds `key_id` into the signed transcript.
    pub fn sign(key_id: String, payload: TicketPayload, signing_key: &SigningKey) -> Self {
        let msg = payload.canonical_sign_bytes(&key_id);
        let sig = signing_key.sign(&msg);
        Self {
            key_id,
            payload,
            signature: sig.to_bytes(),
        }
    }

    /// Accepts the issuer's pinned Ed25519 verification key in its wire representation.
    pub fn verify_key_bytes(&self, key: &[u8; 32]) -> Result<(), ProtoError> {
        self.verify(&VerifyingKey::from_bytes(key).map_err(|_| ProtoError::InvalidSignature)?)
    }

    /// Verifies ticket window invariants and the Ed25519 signature offline.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtoError> {
        self.payload.validate_window()?;
        let msg = self.payload.canonical_sign_bytes(&self.key_id);
        let sig = Signature::from_bytes(&self.signature);
        verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| ProtoError::InvalidSignature)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_payload(flags: TicketFlags) -> TicketPayload {
        TicketPayload {
            version: PROTOCOL_VERSION,
            relay_instance: [3; 16],
            binding: Some(ContentBinding {
                content_id: ContentId {
                    blake3_root_hash: [4; 32],
                    total_bytes: 64,
                },
                mapping_id: [5; 16],
            }),
            ticket_id: TicketId([1u8; 16]),
            audit_trace_id: AuditTraceId([2u8; 16]),
            app_id: 1,
            policy_epoch: 10,
            flags,
            initiator_pk: PeerId([0x11; 32]),
            responder_pk: PeerId([0x22; 32]),
            relay_target: RelayTarget::Rv {
                rv_id: String::from("cn-sh-1"),
            },
            relay_quota_bytes: 65_536,
            punch_budget: 64,
            issued_at: 1_700_000_000,
            expires_at: 1_700_000_180,
            app_scope: 1,
            app_claims: b"content-claim".to_vec(),
        }
    }

    #[test]
    fn ticket_flags_reject_unknown_bits() -> Result<(), Box<dyn std::error::Error>> {
        let valid = TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_ROLE_REVERSAL);
        assert_eq!(TicketFlags::from_bits_strict(valid.bits())?, valid);
        assert!(valid.contains(TicketFlags::ALLOW_RELAY_DATA));
        assert!(!valid.contains(TicketFlags::ALLOW_BIRTHDAY));

        assert_eq!(
            TicketFlags::from_bits_strict(1 << 15),
            Err(ProtoError::UnknownTicketFlags { raw: 1 << 15 })
        );
        Ok(())
    }

    #[test]
    fn ticket_sign_verify_and_tamper_rejection() -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
        let verifying_key = signing_key.verifying_key();

        let mut signed = SignedTicket::sign(
            String::from("cp-key-2026"),
            sample_payload(TicketFlags::ALLOW_RELAY_DATA),
            &signing_key,
        );
        signed.verify(&verifying_key)?;

        signed.payload.version = 1;
        assert_eq!(
            signed.verify(&verifying_key),
            Err(ProtoError::UnsupportedVersion(1))
        );
        signed.payload.version = PROTOCOL_VERSION;
        signed.payload.relay_instance = [8; 16];
        assert_eq!(
            signed.verify(&verifying_key),
            Err(ProtoError::InvalidSignature)
        );
        signed.payload.relay_instance = [3; 16];
        let binding = signed.payload.binding.take().ok_or("missing binding")?;
        assert_eq!(
            signed.verify(&verifying_key),
            Err(ProtoError::MissingBinding)
        );
        signed.payload.binding = Some(ContentBinding {
            mapping_id: [9; 16],
            ..binding
        });
        assert_eq!(
            signed.verify(&verifying_key),
            Err(ProtoError::InvalidSignature)
        );
        signed.payload.binding = Some(binding);
        // Tampering with quota or key_id must fail Ed25519 verification.
        signed.payload.relay_quota_bytes = 999_999;
        assert_eq!(
            signed.verify(&verifying_key),
            Err(ProtoError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn ticket_peer_matching_respects_role_reversal() -> Result<(), Box<dyn std::error::Error>> {
        let a = PeerId([0x11; 32]);
        let b = PeerId([0x22; 32]);

        let strict = sample_payload(TicketFlags::ALLOW_RELAY_DATA);
        strict.validate_window()?;
        assert!(strict.matches_peers(a, b));
        assert!(!strict.matches_peers(b, a));
        assert!(strict.is_active_at(1_700_000_000));
        assert!(!strict.is_active_at(1_700_000_180));

        let reversible = sample_payload(TicketFlags::ALLOW_ROLE_REVERSAL);
        assert!(reversible.matches_peers(a, b));
        assert!(reversible.matches_peers(b, a));
        Ok(())
    }
}
