use std::net::SocketAddr;

use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::assist::AssistClaims;
use crate::codec::{
    bounded_count, ensure_exhausted, put_len_prefixed, take, take_array, take_domain, take_i64,
    take_len_prefixed, take_str, take_u8, take_u16, take_u32, take_u64,
};
use crate::control::{CONTENT_ID_WIRE_LEN, ContentId, MAX_CONTENT_BYTES};
use crate::registry::AppScope;

use crate::ProtoError;

pub const PROTOCOL_VERSION: u8 = 2;
/// Longest encoded ticket, including its signature.
pub const MAX_TICKET_BYTES: usize = 16 * 1024;
/// Largest relay quota of an [`AppScope::ASSIST`] ticket. It covers the handshake and
/// coordinated punching. The blocks themselves never pass through a relay.
pub const MAX_ASSIST_RELAY_BYTES: u64 = 64 * 1024;
/// Longest claims that the issuer puts into an [`AppScope::DEVICE_LINK`] ticket. They are
/// opaque to the library.
pub const MAX_LINK_CLAIMS_BYTES: usize = 256;
const TICKET_SIGN_DOMAIN: &[u8] = b"fluxlink-ticket-v2";
/// Starts the P2SP claims that name the responder's app, a big-endian `u32`.
const RESPONDER_APP_CLAIM: u8 = 0x01;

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

/// Binds a ticket to at most one relay, preventing cross-relay quota double-spend.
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
    /// Direct UDP only. No relay activation, forwarding, quota or TCP fallback.
    Direct,
}

/// Audit-enhanced, business-decoupled capability ticket payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TicketPayload {
    /// Ticket schema version.
    pub version: u8,
    /// Unique ticket identifier for bounded replay/quota ledger tracking.
    pub ticket_id: TicketId,
    /// Trace ID correlating control-plane issuance, relay audit logs, and client receipts.
    ///
    /// A renewed ticket keeps the trace ID of the ticket it replaces, and a new match gets a
    /// new one. One trace allows one transfer, whichever of its tickets is used.
    pub audit_trace_id: AuditTraceId,
    /// Registered application ID of the initiator (`1=FluxDown`, `2=fluxlink-node`, `>=1000`
    /// third-party). [`Self::responder_app_id`] returns the responder's.
    pub app_id: u32,
    /// Community governance policy epoch at issuance time.
    pub policy_epoch: u64,
    /// Transport capability bitflags.
    pub flags: TicketFlags,
    /// Initiator peer public key.
    pub initiator_pk: PeerId,
    /// Responder peer public key.
    pub responder_pk: PeerId,
    /// Bound relay or explicit direct-only authorization.
    pub relay_target: RelayTarget,
    /// Fresh activation ID per ledger lifetime; all zeroes only for [`RelayTarget::Direct`].
    pub relay_instance: [u8; 16],
    /// Mandatory for P2SP. Neither URLs nor opaque claims are parsed by relays.
    pub binding: Option<ContentBinding>,
    /// Hard relay byte quota enforced by the relay ledger; zero for [`RelayTarget::Direct`].
    pub relay_quota_bytes: u64,
    /// Maximum punch probe budget allowed for this session.
    pub punch_budget: u16,
    /// Issue time (Unix epoch seconds).
    pub issued_at: i64,
    /// Expiry time (Unix epoch seconds).
    pub expires_at: i64,
    /// What the ticket authorizes.
    pub app_scope: AppScope,
    /// For [`AppScope::P2SP`] either empty or the responder's application ID, see
    /// [`Self::responder_app_id`]. For [`AppScope::ASSIST`] the kind of help and the resource,
    /// see [`Self::assist_claims`]. For every other scope they are opaque and validated by the
    /// host's `SessionAuthorizer`.
    pub app_claims: Vec<u8>,
}

/// P2SP claims of a ticket between users of these apps, as read by
/// [`TicketPayload::responder_app_id`].
pub(crate) fn p2sp_claims(app_id: u32, responder_app_id: u32) -> Vec<u8> {
    if app_id == responder_app_id {
        return Vec::new();
    }
    let mut claims = Vec::with_capacity(5);
    claims.put_u8(RESPONDER_APP_CLAIM);
    claims.put_u32(responder_app_id);
    claims
}

impl TicketPayload {
    /// Validates the version, application ID, target, content binding, peer pair and ticket
    /// validity window. Ignores the claims, so relays do not depend on their format.
    pub fn validate_window(&self) -> Result<(), ProtoError> {
        if self.version != PROTOCOL_VERSION {
            return Err(ProtoError::UnsupportedVersion(self.version));
        }
        if self.app_id == 0 {
            return Err(ProtoError::InvalidAppId);
        }
        if matches!(self.relay_target, RelayTarget::Direct) {
            if self.relay_instance != [0; 16]
                || self.relay_quota_bytes != 0
                || self.flags.contains(TicketFlags::ALLOW_RELAY_DATA)
                || self.flags.contains(TicketFlags::ALLOW_PEER_RELAY)
                || self.flags.contains(TicketFlags::ALLOW_TCP_FALLBACK)
            {
                return Err(ProtoError::NonzeroReserved);
            }
        } else if self.relay_instance == [0; 16] {
            return Err(ProtoError::MissingBinding);
        }
        if (self.app_scope == AppScope::P2SP && self.binding.is_none())
            || matches!(self.binding, Some(b) if b.mapping_id == [0; 16])
        {
            return Err(ProtoError::MissingBinding);
        }
        if self.app_scope == AppScope::P2SP
            && let Some(ContentBinding { content_id, .. }) = self.binding
            && !(1..=MAX_CONTENT_BYTES).contains(&content_id.total_bytes)
        {
            return Err(ProtoError::InvalidContentLength {
                total_bytes: content_id.total_bytes,
            });
        }
        if self.initiator_pk == self.responder_pk {
            return Err(ProtoError::InvalidPeerPair);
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

    /// The responder's application ID. It differs from `app_id`, the initiator's, only in a
    /// P2SP ticket between two linked apps.
    ///
    /// Fails if P2SP claims are neither empty nor the ID of another application. An endpoint
    /// must then refuse the ticket, because [`Self::validate_window`] ignores the claims.
    pub fn responder_app_id(&self) -> Result<u32, ProtoError> {
        if self.app_scope != AppScope::P2SP {
            return Ok(self.app_id);
        }
        match *self.app_claims.as_slice() {
            [] => Ok(self.app_id),
            [RESPONDER_APP_CLAIM, a, b, c, d] => {
                let app_id = u32::from_be_bytes([a, b, c, d]);
                if app_id == 0 || app_id == self.app_id {
                    return Err(ProtoError::InvalidClaims);
                }
                Ok(app_id)
            }
            _ => Err(ProtoError::InvalidClaims),
        }
    }

    /// What a ticket for assisted fetching allows.
    ///
    /// Fails if the ticket has another scope, is bound to content, or carries malformed
    /// claims. An endpoint must then refuse the ticket, because [`Self::validate_window`]
    /// checks none of this.
    pub fn assist_claims(&self) -> Result<AssistClaims, ProtoError> {
        if self.app_scope != AppScope::ASSIST || self.binding.is_some() {
            return Err(ProtoError::NotAssistTicket);
        }
        AssistClaims::decode(&self.app_claims)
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
            RelayTarget::Direct => buf.put_u8(2),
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
        buf.put_u16(self.app_scope.get());
        put_len_prefixed(&mut buf, &self.app_claims);
        buf.freeze()
    }
}

/// Decodes one [`RelayTarget`] from the canonical transcript encoding.
fn decode_relay_target(src: &mut &[u8]) -> Result<RelayTarget, ProtoError> {
    match take_u8(src)? {
        0 => Ok(RelayTarget::Rv {
            rv_id: take_str(src)?.to_owned(),
        }),
        1 => {
            let relay_pk = PeerId(take_array::<32>(src)?);
            let count = bounded_count(src, take_u32(src)?, 7)?;
            let mut static_endpoints = Vec::with_capacity(count);
            for _ in 0..count {
                let addr = match take_u8(src)? {
                    4 => SocketAddr::from((
                        std::net::Ipv4Addr::from(take_array::<4>(src)?),
                        take_u16(src)?,
                    )),
                    6 => SocketAddr::from((
                        std::net::Ipv6Addr::from(take_array::<16>(src)?),
                        take_u16(src)?,
                    )),
                    raw => {
                        return Err(ProtoError::UnknownTag {
                            field: "relay endpoint address family",
                            raw,
                        });
                    }
                };
                static_endpoints.push(addr);
            }
            Ok(RelayTarget::Peer {
                relay_pk,
                static_endpoints,
            })
        }
        2 => Ok(RelayTarget::Direct),
        raw => Err(ProtoError::UnknownTag {
            field: "relay target kind",
            raw,
        }),
    }
}

/// Decodes the payload fields that follow the transcript's `key_id`.
fn decode_payload_fields(src: &mut &[u8]) -> Result<TicketPayload, ProtoError> {
    let version = take_u8(src)?;
    let ticket_id = TicketId(take_array::<16>(src)?);
    let audit_trace_id = AuditTraceId(take_array::<16>(src)?);
    let app_id = take_u32(src)?;
    let policy_epoch = take_u64(src)?;
    let flags = TicketFlags::from_bits_strict(take_u16(src)?)?;
    let initiator_pk = PeerId(take_array::<32>(src)?);
    let responder_pk = PeerId(take_array::<32>(src)?);
    let relay_target = decode_relay_target(src)?;
    let relay_instance = take_array::<16>(src)?;
    let binding = match take_u8(src)? {
        0 => None,
        1 => Some(ContentBinding {
            content_id: ContentId::decode(take(src, CONTENT_ID_WIRE_LEN)?)?,
            mapping_id: take_array::<16>(src)?,
        }),
        raw => {
            return Err(ProtoError::UnknownTag {
                field: "ticket content binding",
                raw,
            });
        }
    };
    Ok(TicketPayload {
        version,
        ticket_id,
        audit_trace_id,
        app_id,
        policy_epoch,
        flags,
        initiator_pk,
        responder_pk,
        relay_target,
        relay_instance,
        binding,
        relay_quota_bytes: take_u64(src)?,
        punch_budget: take_u16(src)?,
        issued_at: take_i64(src)?,
        expires_at: take_i64(src)?,
        app_scope: AppScope::new(take_u16(src)?)?,
        app_claims: take_len_prefixed(src)?.to_vec(),
    })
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
    /// Encodes the full wire message: the canonical signing transcript followed by the 64-byte
    /// signature, so the transmitted bytes are exactly the bytes that were signed.
    pub fn encode(&self) -> Bytes {
        let transcript = self.payload.canonical_sign_bytes(&self.key_id);
        let mut buf = BytesMut::with_capacity(transcript.len() + 64);
        buf.put_slice(&transcript);
        buf.put_slice(&self.signature);
        buf.freeze()
    }

    /// Decodes a wire message produced by [`Self::encode`].
    ///
    /// Structural only: call [`Self::verify`] (or [`Self::verify_key_bytes`]) before trusting any
    /// field, and treat the result as untrusted input.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        if bytes.len() > MAX_TICKET_BYTES {
            return Err(ProtoError::TicketTooLarge {
                max: MAX_TICKET_BYTES,
                actual: bytes.len(),
            });
        }
        let mut src = bytes;
        take_domain(&mut src, TICKET_SIGN_DOMAIN)?;
        let key_id = take_str(&mut src)?.to_owned();
        let payload = decode_payload_fields(&mut src)?;
        let signature = take_array::<64>(&mut src)?;
        ensure_exhausted(src)?;
        Ok(Self {
            key_id,
            payload,
            signature,
        })
    }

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
            app_scope: AppScope::P2SP,
            app_claims: p2sp_claims(1, 1000),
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

    fn direct_payload() -> TicketPayload {
        TicketPayload {
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            relay_quota_bytes: 0,
            ..sample_payload(TicketFlags::ALLOW_ROLE_REVERSAL)
        }
    }

    #[test]
    fn direct_ticket_wire_tag_and_signature_bind_the_route()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut tag: &[u8] = &[2];
        assert_eq!(decode_relay_target(&mut tag)?, RelayTarget::Direct);
        assert_eq!(tag, b"");
        let mut unknown: &[u8] = &[3];
        assert_eq!(
            decode_relay_target(&mut unknown),
            Err(ProtoError::UnknownTag {
                field: "relay target kind",
                raw: 3
            })
        );

        let issuer = SigningKey::from_bytes(&[7; 32]);
        let ticket = SignedTicket::sign("issuer".into(), direct_payload(), &issuer);
        let mut decoded = SignedTicket::decode(&ticket.encode())?;
        assert_eq!(decoded, ticket);
        decoded.verify(&issuer.verifying_key())?;
        decoded.payload.relay_target = RelayTarget::Rv {
            rv_id: "other".into(),
        };
        decoded.payload.relay_instance = [1; 16];
        assert_eq!(
            decoded.verify(&issuer.verifying_key()),
            Err(ProtoError::InvalidSignature)
        );
        Ok(())
    }

    #[test]
    fn direct_ticket_rejects_relay_terms_even_when_signed() -> Result<(), Box<dyn std::error::Error>>
    {
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let key = issuer.verifying_key();
        for (instance, quota, flags) in [
            ([1; 16], 0, TicketFlags::empty()),
            ([0; 16], 1, TicketFlags::empty()),
            ([0; 16], 0, TicketFlags::ALLOW_RELAY_DATA),
            ([0; 16], 0, TicketFlags::ALLOW_PEER_RELAY),
            ([0; 16], 0, TicketFlags::ALLOW_TCP_FALLBACK),
        ] {
            let payload = TicketPayload {
                relay_instance: instance,
                relay_quota_bytes: quota,
                flags,
                ..direct_payload()
            };
            let signed = SignedTicket::sign("issuer".into(), payload, &issuer);
            assert_eq!(signed.verify(&key), Err(ProtoError::NonzeroReserved));
        }

        let mut direct = direct_payload();
        direct.validate_window()?;
        direct.binding = None;
        assert_eq!(direct.validate_window(), Err(ProtoError::MissingBinding));
        Ok(())
    }

    #[test]
    fn ticket_wire_roundtrip_and_malformed_input() -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[0x5Au8; 32]);
        let verifying_key = signing_key.verifying_key();

        for target in [
            RelayTarget::Rv {
                rv_id: String::from("cn-sh-1"),
            },
            RelayTarget::Peer {
                relay_pk: PeerId([0x77; 32]),
                static_endpoints: vec!["192.0.2.10:443".parse()?, "[2001:db8::1]:3478".parse()?],
            },
        ] {
            let mut payload = sample_payload(
                TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_ROLE_REVERSAL),
            );
            payload.relay_target = target;
            payload.relay_instance = [0; 16];
            assert_eq!(payload.validate_window(), Err(ProtoError::MissingBinding));
            payload.relay_instance = [3; 16];
            let signed = SignedTicket::sign(String::from("cp-key-2026"), payload, &signing_key);
            let wire = signed.encode();

            let decoded = SignedTicket::decode(&wire)?;
            assert_eq!(decoded, signed);
            decoded.verify(&verifying_key)?;

            // Every truncated prefix and any trailing byte must be rejected without panicking.
            for len in 0..wire.len() {
                assert!(
                    SignedTicket::decode(wire.get(..len).ok_or("ticket prefix")?).is_err(),
                    "prefix of {len} bytes was accepted"
                );
            }
            let mut extended = wire.to_vec();
            extended.push(0);
            assert_eq!(
                SignedTicket::decode(&extended),
                Err(ProtoError::TrailingBytes { actual: 1 })
            );
        }

        // Unknown flag bits are rejected by the decoder even before signature verification.
        let mut unknown_flags = sample_payload(TicketFlags::ALLOW_RELAY_DATA);
        unknown_flags.flags = TicketFlags(1 << 15);
        let wire = SignedTicket {
            key_id: String::from("cp-key-2026"),
            payload: unknown_flags,
            signature: [0; 64],
        }
        .encode();
        assert_eq!(
            SignedTicket::decode(&wire),
            Err(ProtoError::UnknownTicketFlags { raw: 1 << 15 })
        );

        // A ticket bound to a single peer as both ends is structurally invalid.
        let mut self_pair = sample_payload(TicketFlags::ALLOW_RELAY_DATA);
        self_pair.responder_pk = self_pair.initiator_pk;
        assert_eq!(
            self_pair.validate_window(),
            Err(ProtoError::InvalidPeerPair)
        );
        Ok(())
    }

    #[test]
    fn p2sp_claims_are_empty_or_name_another_app() -> Result<(), Box<dyn std::error::Error>> {
        let responder = |scope, claims: &[u8]| -> Result<u32, ProtoError> {
            let payload = TicketPayload {
                app_id: 1000,
                app_scope: scope,
                app_claims: claims.to_vec(),
                ..direct_payload()
            };
            // Relays accept the ticket whatever its claims say.
            payload.validate_window()?;
            payload.responder_app_id()
        };
        assert_eq!(p2sp_claims(1000, 1000), b"");
        assert_eq!(p2sp_claims(1000, 0x0102_0304), [1, 1, 2, 3, 4]);
        assert_eq!(responder(AppScope::P2SP, &[])?, 1000);
        assert_eq!(responder(AppScope::P2SP, &[1, 1, 2, 3, 4])?, 0x0102_0304);
        for (invalid, why) in [
            ([1, 0, 0, 0, 0].as_slice(), "app zero"),
            (&[1, 0, 0, 0x03, 0xE8], "the initiator's own app"),
            (&[0, 0, 0, 0, 1], "wrong tag"),
            (&[2, 0, 0, 0, 1], "wrong tag"),
            (&[1], "no app"),
            (&[1, 0, 0, 1], "short"),
            (&[0, 0, 0, 1], "no tag"),
            (&[1, 0, 0, 0, 1, 0], "long"),
        ] {
            assert_eq!(
                responder(AppScope::P2SP, invalid),
                Err(ProtoError::InvalidClaims),
                "{why}"
            );
            // Other scopes define their own claims.
            assert_eq!(responder(AppScope::DEVICE_LINK, invalid)?, 1000, "{why}");
        }
        Ok(())
    }

    #[test]
    fn assist_claims_need_their_scope_no_content_and_a_valid_encoding()
    -> Result<(), Box<dyn std::error::Error>> {
        let claims = [&[1, 1], [7_u8; 32].as_slice()].concat();
        let ticket = |claims: &[u8]| TicketPayload {
            app_id: 1000,
            app_scope: AppScope::ASSIST,
            binding: None,
            app_claims: claims.to_vec(),
            ..direct_payload()
        };
        let valid = ticket(&claims);
        valid.validate_window()?;
        assert_eq!(valid.assist_claims()?.encode().as_slice(), claims);
        assert_eq!(valid.responder_app_id()?, 1000);
        let community = [&[1, 2], [7_u8; 32].as_slice()].concat();
        let decoded = ticket(&community).assist_claims()?;
        assert_eq!(decoded.kind, crate::assist::AssistKind::Community);

        for scope in [AppScope::P2SP, AppScope::DEVICE_LINK] {
            let other = TicketPayload {
                app_scope: scope,
                ..ticket(&claims)
            };
            assert_eq!(other.assist_claims(), Err(ProtoError::NotAssistTicket));
        }
        let bound = TicketPayload {
            binding: direct_payload().binding,
            ..ticket(&claims)
        };
        assert_eq!(bound.assist_claims(), Err(ProtoError::NotAssistTicket));

        for (invalid, why) in [
            (Vec::new(), "empty"),
            ([&[2, 1], [7_u8; 32].as_slice()].concat(), "unknown version"),
            ([&[1, 3], [7_u8; 32].as_slice()].concat(), "unknown kind"),
            ([&[1, 1], [0_u8; 32].as_slice()].concat(), "zero resource"),
            ([&[1, 1], [7_u8; 31].as_slice()].concat(), "short"),
            ([&[1, 1], [7_u8; 33].as_slice()].concat(), "long"),
        ] {
            let ticket = ticket(&invalid);
            // Relays accept the ticket whatever its claims say.
            ticket.validate_window()?;
            assert!(ticket.assist_claims().is_err(), "{why}");
        }
        Ok(())
    }

    #[test]
    fn application_zero_is_rejected_even_when_signed() -> Result<(), Box<dyn std::error::Error>> {
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let verify = |app_id| {
            let payload = TicketPayload {
                app_id,
                app_claims: Vec::new(),
                ..direct_payload()
            };
            SignedTicket::sign("issuer".into(), payload, &issuer).verify(&issuer.verifying_key())
        };
        for app_id in [1, 999, 1000, u32::MAX] {
            verify(app_id)?;
        }
        assert_eq!(verify(0), Err(ProtoError::InvalidAppId));
        Ok(())
    }

    #[test]
    fn tickets_decode_every_scope_except_the_two_invalid_ones()
    -> Result<(), Box<dyn std::error::Error>> {
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let ticket = SignedTicket::sign("issuer".into(), direct_payload(), &issuer);
        let wire = ticket.encode();
        // The scope is followed by the claims with their length, and by the signature.
        let at = wire
            .len()
            .checked_sub(2 + 4 + ticket.payload.app_claims.len() + 64)
            .ok_or("short ticket")?;
        let with_scope = |raw: u16| -> Result<Vec<u8>, &'static str> {
            let mut wire = wire.to_vec();
            wire.get_mut(at..at + 2)
                .ok_or("no scope")?
                .copy_from_slice(&raw.to_be_bytes());
            Ok(wire)
        };
        assert_eq!(with_scope(1)?, wire);
        // Reserved, unassigned and experimental scopes pass a relay that does not know them.
        for raw in [1, 2, 3, 4, 5, 6, 0xFEFF, 0xFF00, 0xFFFE] {
            let bytes = with_scope(raw)?;
            let decoded = SignedTicket::decode(&bytes)?;
            assert_eq!(decoded.payload.app_scope, AppScope::new(raw)?);
            decoded.payload.validate_window()?;
            assert_eq!(decoded.encode(), bytes, "{raw:#06X}");
        }
        for raw in [0, 0xFFFF] {
            assert_eq!(
                SignedTicket::decode(&with_scope(raw)?),
                Err(ProtoError::InvalidAppScope { raw })
            );
        }
        Ok(())
    }

    #[test]
    fn a_ticket_beyond_16_kib_is_refused_before_it_is_parsed()
    -> Result<(), Box<dyn std::error::Error>> {
        let issuer = SigningKey::from_bytes(&[7; 32]);
        let sign = |claims| {
            let payload = TicketPayload {
                app_scope: AppScope::DEVICE_LINK,
                app_claims: vec![7; claims],
                ..direct_payload()
            };
            SignedTicket::sign("issuer".into(), payload, &issuer)
        };
        let room = MAX_TICKET_BYTES
            .checked_sub(sign(0).encode().len())
            .ok_or("no room for claims")?;
        let largest = sign(room);
        let mut wire = largest.encode().to_vec();
        assert_eq!(wire.len(), MAX_TICKET_BYTES);
        assert_eq!(SignedTicket::decode(&wire)?, largest);
        wire.push(0);
        assert_eq!(
            SignedTicket::decode(&wire),
            Err(ProtoError::TicketTooLarge {
                max: MAX_TICKET_BYTES,
                actual: MAX_TICKET_BYTES + 1
            })
        );
        Ok(())
    }

    #[test]
    fn p2sp_content_has_1_to_2_pow_62_bytes() -> Result<(), Box<dyn std::error::Error>> {
        let validate = |app_scope, total_bytes| {
            let mut payload = TicketPayload {
                app_scope,
                ..direct_payload()
            };
            if let Some(binding) = &mut payload.binding {
                binding.content_id.total_bytes = total_bytes;
            }
            payload.validate_window()
        };
        for total_bytes in [1, 1 << 62] {
            validate(AppScope::P2SP, total_bytes)?;
        }
        for total_bytes in [0, (1 << 62) + 1, u64::MAX] {
            assert_eq!(
                validate(AppScope::P2SP, total_bytes),
                Err(ProtoError::InvalidContentLength { total_bytes })
            );
            // Other scopes decide for themselves what they bind.
            validate(AppScope::DEVICE_LINK, total_bytes)?;
        }
        Ok(())
    }

    // Deployed relays verify exactly these bytes. A change needs a new ticket version.
    #[test]
    fn signing_bytes_of_assigned_scopes_are_fixed() -> Result<(), Box<dyn std::error::Error>> {
        for raw in 1..=4_u8 {
            let payload = TicketPayload {
                app_scope: AppScope::new(u16::from(raw))?,
                ..direct_payload()
            };
            let expected = [
                b"fluxlink-ticket-v2\0\0\0\x06issuer".as_slice(),
                // Version, ticket, trace, application, policy epoch and flags.
                &[2],
                &[1; 16],
                &[2; 16],
                &[0, 0, 0, 1],
                &[0, 0, 0, 0, 0, 0, 0, 10],
                &[0, 0x20],
                // Initiator, responder, direct route and no relay instance.
                &[0x11; 32],
                &[0x22; 32],
                &[2],
                &[0; 16],
                // Content root, size and mapping.
                &[1],
                &[4; 32],
                &[0, 0, 0, 0, 0, 0, 0, 64],
                &[5; 16],
                // Relay quota, punch budget, issue time and expiry.
                &[0; 8],
                &[0, 64],
                &[0, 0, 0, 0, 0x65, 0x53, 0xF1, 0x00],
                &[0, 0, 0, 0, 0x65, 0x53, 0xF1, 0xB4],
                // Scope and claims.
                &[0, raw],
                &[0, 0, 0, 5, 1, 0, 0, 0x03, 0xE8],
            ]
            .concat();
            assert_eq!(payload.canonical_sign_bytes("issuer"), expected);
        }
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
