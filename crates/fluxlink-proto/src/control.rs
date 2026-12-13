use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::ProtoError;
use crate::ticket::{AuditTraceId, PeerId, TicketId};

const POLICY_ENVELOPE_SIGN_DOMAIN: &[u8] = b"fluxlink-policy-envelope-v2";

/// Wire length of [`ContentId`] (`32B blake3_root_hash + 8B total_bytes`).
pub const CONTENT_ID_WIRE_LEN: usize = 40;

/// Protocol-agnostic primary key for immutable verifiable content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ContentId {
    /// BLAKE3 Merkle root hash over 16 KiB chunk groups.
    pub blake3_root_hash: [u8; 32],
    /// Exact total byte length of the content.
    pub total_bytes: u64,
}

impl ContentId {
    /// Encodes `ContentId` into its fixed 40-byte wire form.
    pub fn encode(&self) -> [u8; CONTENT_ID_WIRE_LEN] {
        let mut out = [0u8; CONTENT_ID_WIRE_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_slice(&self.blake3_root_hash);
        dst.put_u64(self.total_bytes);
        out
    }

    /// Decodes a fixed 40-byte `ContentId`.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let raw: &[u8; CONTENT_ID_WIRE_LEN] = bytes.try_into().map_err(|_| {
            if bytes.is_empty() {
                ProtoError::EmptyBuffer
            } else {
                ProtoError::InvalidLength {
                    expected: CONTENT_ID_WIRE_LEN,
                    actual: bytes.len(),
                }
            }
        })?;

        let (root, length) = raw
            .split_first_chunk::<32>()
            .ok_or(ProtoError::EmptyBuffer)?;
        let blake3_root_hash = *root;
        let total_bytes =
            u64::from_be_bytes(length.try_into().map_err(|_| ProtoError::InvalidLength {
                expected: 8,
                actual: length.len(),
            })?);
        Ok(Self {
            blake3_root_hash,
            total_bytes,
        })
    }
}

/// HTTP resource validator used to distinguish immutable versions of a URL.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum HttpValidator {
    /// Strong HTTP `ETag`.
    ETag(String),
    /// HTTP `Last-Modified` header value.
    LastModified(String),
    /// Both `ETag` and `Last-Modified` observed.
    Both {
        /// Strong HTTP `ETag`.
        etag: String,
        /// HTTP `Last-Modified` header value.
        last_modified: String,
    },
}

/// `BitTorrent` torrent infohash (v1 SHA-1 or v2 SHA-256).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BtInfoHash {
    /// `BitTorrent` v1 20-byte SHA-1 infohash.
    V1([u8; 20]),
    /// `BitTorrent` v2 32-byte SHA-256 infohash.
    V2([u8; 32]),
}

/// Supported strong cryptographic digest algorithms for cross-protocol matching.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum StrongDigestAlgo {
    /// SHA-256 (32 bytes).
    Sha256,
    /// SHA-512 (64 bytes).
    Sha512,
    /// BLAKE3 (32 bytes).
    Blake3,
}

/// Unified multi-protocol resource key mapped to [`ContentId`] in the community directory.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ResourceKey {
    /// Public HTTP/HTTPS resource (excluding authenticated/signed/private URLs).
    HttpUrl {
        /// Normalized public URL.
        normalized_url: String,
        /// Exact content byte length.
        total_bytes: u64,
        /// Version validator (`ETag` / `Last-Modified`).
        validator: HttpValidator,
    },
    /// Public anonymous FTP/FTPS resource (non-anonymous FTP is strictly prohibited).
    FtpUrl {
        /// Normalized public FTP URL.
        normalized_url: String,
        /// Exact content byte length.
        total_bytes: u64,
        /// Optional FTP `MDTM` modification timestamp (Unix seconds).
        mdtm: Option<i64>,
    },
    /// Public `BitTorrent` file entry (`private=1` PT torrents are strictly prohibited).
    BtFile {
        /// Torrent v1 or v2 infohash.
        infohash: BtInfoHash,
        /// Zero-based file index within the torrent.
        file_index: u32,
        /// File byte length.
        file_size: u64,
    },
    /// ED2K file resource key.
    Ed2k {
        /// 16-byte ED2K MD4 hash.
        ed2k_md4: [u8; 16],
        /// File byte length.
        file_size: u64,
    },
    /// Protocol-independent strong cryptographic digest.
    StrongDigest {
        /// Digest algorithm.
        algo: StrongDigestAlgo,
        /// Raw digest bytes.
        digest: Vec<u8>,
        /// Exact content byte length.
        total_bytes: u64,
    },
    /// Extensible host-defined resource key namespace.
    Custom {
        /// Namespace identifier.
        namespace: String,
        /// Opaque key string inside `namespace`.
        key: String,
        /// Exact content byte length.
        total_bytes: u64,
    },
}

/// Lifecycle review state of a cataloged content asset.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ContentStatus {
    /// Newly submitted, awaiting trust anchor or review threshold.
    Pending,
    /// Active and eligible for acceleration ticket issuance.
    Active,
    /// Restricted to stricter verification or specific scopes.
    Restricted,
    /// Blocked from distribution.
    Blocked,
    /// Taken down due to compliance or copyright enforcement.
    Takedown,
}

/// Cataloged metadata for a non-blackbox community content asset.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContentMetadata {
    /// Content primary key.
    pub content_id: ContentId,
    /// Canonical file name.
    pub file_name: String,
    /// Optional detected MIME type.
    pub mime_type: Option<String>,
    /// Current governance review status.
    pub status: ContentStatus,
}

/// Scope targeted by a signed [`PolicyEnvelope`] entry.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PolicyTarget {
    /// Global emergency kill-switch stopping all community acceleration.
    GlobalKillSwitch,
    /// Specific content asset.
    Content(ContentId),
    /// Specific peer public key.
    Peer(PeerId),
    /// Specific host application ID.
    AppId(u32),
    /// Revoked ticket signing `key_id`.
    SigningKeyId(String),
    /// Opaque directory mapping ID. Resource rules are expanded by the issuer.
    Mapping([u8; 16]),
    Ticket(TicketId),
}

/// Action enforced for a [`PolicyTarget`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PolicyAction {
    /// Immediately terminate active flows and reject future sessions.
    Revoke,
    /// Restore previously revoked target when superseded by a higher sequence.
    Clear,
}

/// Single governance directive inside a [`PolicyEnvelope`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RevocationEntry {
    /// Target entity affected by this entry.
    pub target: PolicyTarget,
    /// Enforcement action.
    pub action: PolicyAction,
    /// Human-readable audit reason code.
    pub reason: String,
}

/// Unix seconds, validity interval `[issued_at, expires_at)`. Only a full snapshot
/// (`base_sequence == None`) can initialize or resynchronize a consumer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PolicyRevision {
    pub sequence: u64,
    pub base_sequence: Option<u64>,
    pub min_policy_epoch: u64,
    pub issued_at: i64,
    pub expires_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEnvelope {
    pub revision: PolicyRevision,
    /// Directives applied atomically in order.
    pub entries: Vec<RevocationEntry>,
    /// Signing key identifier.
    pub key_id: String,
    /// 64-byte Ed25519 signature.
    pub signature: [u8; 64],
}

impl PolicyEnvelope {
    /// Encodes the deterministic domain-separated signing transcript for Ed25519 verification.
    pub fn canonical_sign_bytes(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(128 + self.entries.len() * 64);
        buf.put_slice(POLICY_ENVELOPE_SIGN_DOMAIN);
        put_len_prefixed(&mut buf, self.key_id.as_bytes());
        buf.put_u64(self.revision.sequence);
        if let Some(base) = self.revision.base_sequence {
            buf.put_u8(1);
            buf.put_u64(base);
        } else {
            buf.put_u8(0);
        }
        buf.put_u64(self.revision.min_policy_epoch);
        buf.put_i64(self.revision.issued_at);
        buf.put_i64(self.revision.expires_at);
        buf.put_u32(u32::try_from(self.entries.len()).unwrap_or(u32::MAX));
        for entry in &self.entries {
            encode_policy_target(&mut buf, &entry.target);
            buf.put_u8(match entry.action {
                PolicyAction::Revoke => 1,
                PolicyAction::Clear => 2,
            });
            put_len_prefixed(&mut buf, entry.reason.as_bytes());
        }
        buf.freeze()
    }

    /// Constructs and Ed25519-signs a [`PolicyEnvelope`].
    pub fn sign(
        revision: PolicyRevision,
        entries: Vec<RevocationEntry>,
        key_id: String,
        signing_key: &SigningKey,
    ) -> Self {
        let mut envelope = Self {
            revision,
            entries,
            key_id,
            signature: [0; 64],
        };
        let msg = envelope.canonical_sign_bytes();
        envelope.signature = signing_key.sign(&msg).to_bytes();
        envelope
    }

    /// Verifies the Ed25519 signature over the canonical envelope transcript.
    pub fn verify(&self, verifying_key: &VerifyingKey) -> Result<(), ProtoError> {
        let msg = self.canonical_sign_bytes();
        let sig = Signature::from_bytes(&self.signature);
        verifying_key
            .verify_strict(&msg, &sig)
            .map_err(|_| ProtoError::InvalidSignature)
    }
}

fn put_len_prefixed(buf: &mut BytesMut, data: &[u8]) {
    buf.put_u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
    buf.put_slice(data);
}

fn encode_policy_target(buf: &mut BytesMut, target: &PolicyTarget) {
    match target {
        PolicyTarget::GlobalKillSwitch => buf.put_u8(0),
        PolicyTarget::Content(id) => {
            buf.put_u8(1);
            buf.put_slice(&id.encode());
        }
        PolicyTarget::Peer(peer) => {
            buf.put_u8(2);
            buf.put_slice(peer.as_bytes());
        }
        PolicyTarget::AppId(app_id) => {
            buf.put_u8(3);
            buf.put_u32(*app_id);
        }
        PolicyTarget::SigningKeyId(key_id) => {
            buf.put_u8(4);
            put_len_prefixed(buf, key_id.as_bytes());
        }
        PolicyTarget::Mapping(id) => {
            buf.put_u8(5);
            buf.put_slice(id);
        }
        PolicyTarget::Ticket(id) => {
            buf.put_u8(6);
            buf.put_slice(&id.0);
        }
    }
}

/// Structured lifecycle event category emitted through `ObservabilitySink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservabilityEventKind {
    /// Active NAT profile was updated.
    NatProfileUpdated,
    /// Connectivity candidate pair raced or selected.
    PathSelected {
        /// Name of the winning traversal strategy or ladder rung.
        strategy: String,
        /// Elapsed milliseconds until selection.
        elapsed_ms: u32,
    },
    /// Path upgraded, degraded, or failed over to backup relay.
    PathTransition {
        /// Transition summary label.
        transition: String,
    },
    /// Session or stream rejected by `PolicyGuard` or `SessionAuthorizer`.
    PolicyRejected {
        /// Rejection reason code.
        reason: String,
    },
    /// Chunk group verification failed and was attributed to `peer_id`.
    VerificationFailed {
        /// Peer that sent invalid chunk data.
        peer_id: PeerId,
    },
    /// Transfer completed or terminated.
    TransferCompleted {
        /// Total verified bytes delivered.
        verified_bytes: u64,
    },
}

/// Full-lifecycle structured observability event carrying governance correlation keys.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservabilityEvent {
    /// Event timestamp in Unix milliseconds.
    pub timestamp_ms: u64,
    /// Correlation trace ID from the active capability ticket (if associated with a session).
    pub audit_trace_id: Option<AuditTraceId>,
    /// Associated ticket ID (if any).
    pub ticket_id: Option<TicketId>,
    /// Host application ID.
    pub app_id: u32,
    /// Event payload.
    pub kind: ObservabilityEventKind,
}

/// A reporter's statement. Even corroboration does not prove the content of a direct transfer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReceipt {
    /// End-to-end audit trace identifier.
    pub audit_trace_id: AuditTraceId,
    /// Capability ticket identifier.
    pub ticket_id: TicketId,
    /// Host application ID.
    pub app_id: u32,
    /// Local peer public key.
    pub local_peer: PeerId,
    /// Remote peer public key.
    pub remote_peer: PeerId,
    /// Optional content ID transferred during this session.
    pub content_id: Option<ContentId>,
    /// Total verified payload bytes transferred.
    pub verified_bytes: u64,
    /// Session duration in milliseconds.
    pub duration_ms: u64,
    /// Optional terminal error/governance code label.
    pub terminal_code: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn content_id_roundtrip_and_invalid_length() -> Result<(), Box<dyn std::error::Error>> {
        let id = ContentId {
            blake3_root_hash: [0x5A; 32],
            total_bytes: 1_073_741_824,
        };
        let encoded = id.encode();
        assert_eq!(encoded.len(), CONTENT_ID_WIRE_LEN);
        assert_eq!(ContentId::decode(&encoded)?, id);

        assert_eq!(ContentId::decode(&[]), Err(ProtoError::EmptyBuffer));
        assert_eq!(
            ContentId::decode(encoded.get(..39).ok_or("short content identifier")?),
            Err(ProtoError::InvalidLength {
                expected: 40,
                actual: 39,
            })
        );
        Ok(())
    }

    #[test]
    fn policy_envelope_sign_verify_detects_tampering() -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let verifying_key = signing_key.verifying_key();

        let mut env = PolicyEnvelope::sign(
            PolicyRevision {
                sequence: 12,
                base_sequence: None,
                min_policy_epoch: 3,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_060,
            },
            vec![RevocationEntry {
                target: PolicyTarget::AppId(99),
                action: PolicyAction::Revoke,
                reason: String::from("policy-violation"),
            }],
            String::from("gov-2026"),
            &signing_key,
        );
        env.verify(&verifying_key)?;

        env.revision.sequence = 13;
        assert_eq!(
            env.verify(&verifying_key),
            Err(ProtoError::InvalidSignature)
        );
        Ok(())
    }
}
