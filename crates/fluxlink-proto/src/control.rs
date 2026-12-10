use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};

use crate::ProtoError;
use crate::ticket::{AuditTraceId, PeerId, TicketId};

const POLICY_ENVELOPE_SIGN_DOMAIN: &[u8] = b"fluxlink-policy-envelope-v1";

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
        out[..32].copy_from_slice(&self.blake3_root_hash);
        out[32..40].copy_from_slice(&self.total_bytes.to_be_bytes());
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

        let mut blake3_root_hash = [0u8; 32];
        blake3_root_hash.copy_from_slice(&raw[..32]);
        let total_bytes = u64::from_be_bytes([
            raw[32], raw[33], raw[34], raw[35], raw[36], raw[37], raw[38], raw[39],
        ]);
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
    /// Specific resource key rule.
    ResourceKey(ResourceKey),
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

/// Signed, monotonically sequenced governance envelope hot-loaded by `RevocationStore` and `PolicyGuard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyEnvelope {
    /// Monotonically increasing anti-rollback sequence number.
    pub sequence: u64,
    /// Minimum accepted `TicketPayload::policy_epoch` after applying this envelope.
    pub min_policy_epoch: u64,
    /// Unix timestamp (seconds) when the envelope was issued.
    pub issued_at: i64,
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
        buf.put_u64(self.sequence);
        buf.put_u64(self.min_policy_epoch);
        buf.put_i64(self.issued_at);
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
        sequence: u64,
        min_policy_epoch: u64,
        issued_at: i64,
        entries: Vec<RevocationEntry>,
        key_id: String,
        signing_key: &SigningKey,
    ) -> Self {
        let mut envelope = Self {
            sequence,
            min_policy_epoch,
            issued_at,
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
            .verify(&msg, &sig)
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
        PolicyTarget::ResourceKey(rk) => {
            buf.put_u8(5);
            encode_resource_key(buf, rk);
        }
    }
}

fn encode_resource_key(buf: &mut BytesMut, key: &ResourceKey) {
    match key {
        ResourceKey::HttpUrl {
            normalized_url,
            total_bytes,
            validator,
        } => {
            buf.put_u8(1);
            put_len_prefixed(buf, normalized_url.as_bytes());
            buf.put_u64(*total_bytes);
            match validator {
                HttpValidator::ETag(etag) => {
                    buf.put_u8(1);
                    put_len_prefixed(buf, etag.as_bytes());
                }
                HttpValidator::LastModified(lm) => {
                    buf.put_u8(2);
                    put_len_prefixed(buf, lm.as_bytes());
                }
                HttpValidator::Both {
                    etag,
                    last_modified,
                } => {
                    buf.put_u8(3);
                    put_len_prefixed(buf, etag.as_bytes());
                    put_len_prefixed(buf, last_modified.as_bytes());
                }
            }
        }
        ResourceKey::FtpUrl {
            normalized_url,
            total_bytes,
            mdtm,
        } => {
            buf.put_u8(2);
            put_len_prefixed(buf, normalized_url.as_bytes());
            buf.put_u64(*total_bytes);
            match mdtm {
                Some(ts) => {
                    buf.put_u8(1);
                    buf.put_i64(*ts);
                }
                None => buf.put_u8(0),
            }
        }
        ResourceKey::BtFile {
            infohash,
            file_index,
            file_size,
        } => {
            buf.put_u8(3);
            match infohash {
                BtInfoHash::V1(h) => {
                    buf.put_u8(1);
                    buf.put_slice(h);
                }
                BtInfoHash::V2(h) => {
                    buf.put_u8(2);
                    buf.put_slice(h);
                }
            }
            buf.put_u32(*file_index);
            buf.put_u64(*file_size);
        }
        ResourceKey::Ed2k {
            ed2k_md4,
            file_size,
        } => {
            buf.put_u8(4);
            buf.put_slice(ed2k_md4);
            buf.put_u64(*file_size);
        }
        ResourceKey::StrongDigest {
            algo,
            digest,
            total_bytes,
        } => {
            buf.put_u8(5);
            buf.put_u8(match algo {
                StrongDigestAlgo::Sha256 => 1,
                StrongDigestAlgo::Sha512 => 2,
                StrongDigestAlgo::Blake3 => 3,
            });
            put_len_prefixed(buf, digest);
            buf.put_u64(*total_bytes);
        }
        ResourceKey::Custom {
            namespace,
            key,
            total_bytes,
        } => {
            buf.put_u8(6);
            put_len_prefixed(buf, namespace.as_bytes());
            put_len_prefixed(buf, key.as_bytes());
            buf.put_u64(*total_bytes);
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

/// Standardized end-of-session transfer audit receipt reported by hosts participating in the community.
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
            ContentId::decode(&encoded[..39]),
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
            12,
            3,
            1_700_000_000,
            vec![RevocationEntry {
                target: PolicyTarget::AppId(99),
                action: PolicyAction::Revoke,
                reason: String::from("policy-violation"),
            }],
            String::from("gov-2026"),
            &signing_key,
        );
        env.verify(&verifying_key)?;

        env.sequence = 13;
        assert_eq!(
            env.verify(&verifying_key),
            Err(ProtoError::InvalidSignature)
        );
        Ok(())
    }
}
