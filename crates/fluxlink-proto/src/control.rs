use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::codec::{
    bounded_count, ensure_exhausted, put_len_prefixed, take, take_array, take_domain, take_i64,
    take_str, take_u8, take_u32, take_u64,
};
use crate::nat::CandidateKind;
use crate::ticket::{AuditTraceId, PeerId, TicketId, TicketPayload};
use crate::{AppErrorCode, ProtoError};

const POLICY_ENVELOPE_SIGN_DOMAIN: &[u8] = b"fluxlink-policy-envelope-v2";

/// Wire length of [`ContentId`] (`32B blake3_root_hash + 8B total_bytes`).
pub const CONTENT_ID_WIRE_LEN: usize = 40;

/// Longest content that can be exchanged. Keeps rounded Bao tree offsets within `u64`.
pub const MAX_CONTENT_BYTES: u64 = 1 << 62;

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
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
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
    /// Every ticket for a relay, by the service or by a member. Direct tickets stay valid.
    Relaying,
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
    /// Encodes the full wire message: the canonical signing transcript followed by the 64-byte
    /// signature, so the transmitted bytes are exactly the bytes that were signed.
    pub fn encode(&self) -> Bytes {
        let transcript = self.canonical_sign_bytes();
        let mut buf = BytesMut::with_capacity(transcript.len() + 64);
        buf.put_slice(&transcript);
        buf.put_slice(&self.signature);
        buf.freeze()
    }

    /// Decodes a wire message produced by [`Self::encode`].
    ///
    /// Structural only: call [`Self::verify`] before applying any directive.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut src = bytes;
        take_domain(&mut src, POLICY_ENVELOPE_SIGN_DOMAIN)?;
        let key_id = take_str(&mut src)?.to_owned();
        let sequence = take_u64(&mut src)?;
        let base_sequence = match take_u8(&mut src)? {
            0 => None,
            1 => Some(take_u64(&mut src)?),
            raw => {
                return Err(ProtoError::UnknownTag {
                    field: "policy base sequence",
                    raw,
                });
            }
        };
        let revision = PolicyRevision {
            sequence,
            base_sequence,
            min_policy_epoch: take_u64(&mut src)?,
            issued_at: take_i64(&mut src)?,
            expires_at: take_i64(&mut src)?,
        };
        let declared_entries = take_u32(&mut src)?;
        let count = bounded_count(src, declared_entries, 6)?;
        let mut entries = Vec::with_capacity(count);
        for _ in 0..count {
            let target = decode_policy_target(&mut src)?;
            let action = match take_u8(&mut src)? {
                1 => PolicyAction::Revoke,
                2 => PolicyAction::Clear,
                raw => {
                    return Err(ProtoError::UnknownTag {
                        field: "policy action",
                        raw,
                    });
                }
            };
            entries.push(RevocationEntry {
                target,
                action,
                reason: take_str(&mut src)?.to_owned(),
            });
        }
        let signature = take_array::<64>(&mut src)?;
        ensure_exhausted(src)?;
        Ok(Self {
            revision,
            entries,
            key_id,
            signature,
        })
    }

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

fn decode_policy_target(src: &mut &[u8]) -> Result<PolicyTarget, ProtoError> {
    match take_u8(src)? {
        0 => Ok(PolicyTarget::GlobalKillSwitch),
        1 => Ok(PolicyTarget::Content(ContentId::decode(take(
            src,
            CONTENT_ID_WIRE_LEN,
        )?)?)),
        2 => Ok(PolicyTarget::Peer(PeerId(take_array::<32>(src)?))),
        3 => Ok(PolicyTarget::AppId(take_u32(src)?)),
        4 => Ok(PolicyTarget::SigningKeyId(take_str(src)?.to_owned())),
        5 => Ok(PolicyTarget::Mapping(take_array::<16>(src)?)),
        6 => Ok(PolicyTarget::Ticket(TicketId(take_array::<16>(src)?))),
        7 => Ok(PolicyTarget::Relaying),
        raw => Err(ProtoError::UnknownTag {
            field: "policy target",
            raw,
        }),
    }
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
        PolicyTarget::Relaying => buf.put_u8(7),
    }
}

/// Data path that carries a session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionPath {
    /// Direct QUIC over native UDP.
    Direct,
    /// QUIC over the native UDP relay.
    UdpRelay,
    /// QUIC over the host's approved non-UDP relay.
    HostedRelay,
    /// Independent authenticated TCP transport.
    TcpFallback,
}

/// Why a session ended, as seen by the reporting endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionCloseReason {
    /// The local host released the session.
    Released,
    /// The local endpoint withdrew authorization, e.g. on expiry or revocation.
    /// The peer receives the same code.
    Denied(AppErrorCode),
    /// The peer closed the session. An ordinary release carries no `FluxLink` code.
    PeerClosed(Option<AppErrorCode>),
    /// The relay ended the session, e.g. on expiry, spent quota or revocation.
    RelayClosed(AppErrorCode),
    /// The transport failed or timed out without an application close.
    TransportLost,
}

/// Result of a coordinated attempt to leave the relay by predicting ports.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TraversalOutcome {
    /// The session is on a direct path.
    Direct,
    /// A search would hardly succeed, so none was started.
    LowChance,
    /// The evidence does not tell how one of the NATs assigns ports.
    UnknownNat,
    /// Neither side's port depends on the destination, so the automatic search has already
    /// tried all there is.
    NothingToGuess,
    /// The relay does not confirm the address of one side.
    Unattested,
    /// The peer does not take part.
    PeerDisabled,
    /// The punch budget of the ticket is used up.
    BudgetSpent,
    /// The peer did not answer in time, or the search found no path.
    TimedOut,
    /// One side is occupied with other attempts.
    Busy,
    /// A step failed for another reason, which may pass.
    Unavailable,
}

/// Structured lifecycle event category emitted through `ObservabilitySink`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservabilityEventKind {
    /// One destination was debited from the signed punch budget and is being tried.
    PunchAttempted {
        /// Origin of the candidate address.
        candidate: CandidateKind,
    },
    /// Both peers accepted the ticket and the session can carry business data.
    SessionEstablished {
        /// Path that carries the session.
        path: SessionPath,
    },
    /// An established session changed its path without interruption, e.g. from the relay to
    /// a direct path or back.
    SessionPathChanged {
        /// Path that carries the session from now on.
        path: SessionPath,
    },
    /// An established session goes on under a renewed ticket, which keeps the trace ID. Both
    /// ends emit it, so that a host can store the later expiry of its claim on the trace.
    SessionRenewed {
        /// ID of the new ticket.
        ticket_id: TicketId,
        /// Expiry of the new ticket (Unix epoch seconds).
        expires_at: i64,
    },
    /// An established session ended. Emitted once for each `SessionEstablished`.
    SessionClosed {
        /// Path that carried the session.
        path: SessionPath,
        /// Which side ended the session, and why.
        reason: SessionCloseReason,
    },
    /// Connectivity candidate pair raced or selected.
    PathSelected {
        /// Name of the winning traversal strategy or ladder rung.
        strategy: String,
        /// Elapsed milliseconds until selection.
        elapsed_ms: u32,
    },
    /// A coordinated attempt to leave the relay by predicting ports has ended. Reported by the
    /// initiator of the ticket. Of successive `Busy` ends, only the first is reported.
    TraversalFinished {
        /// How it ended.
        outcome: TraversalOutcome,
        /// Modelled chance of a search in thousandths, if both NATs are known.
        chance_permille: Option<u16>,
        /// Searches that were started.
        rounds: u8,
        /// Elapsed milliseconds since the start of the attempt.
        elapsed_ms: u32,
    },
    /// The local handle of a business stream was released. May follow the `SessionClosed` of
    /// a session that did not end locally.
    StreamClosed {
        /// QUIC stream ID, unique within the session.
        stream_id: u64,
        /// Bytes that QUIC accepted for sending. Not evidence that the peer has read them.
        sent_bytes: u64,
        /// Bytes delivered to the local application.
        received_bytes: u64,
    },
    /// Session or stream rejected by `PolicyGuard` or `SessionAuthorizer`.
    PolicyRejected {
        /// Rejection code as displayed by `AppErrorCode`, e.g. `ERR_CONTENT_REVOKED`.
        reason: String,
    },
    /// Chunk group verification failed and was attributed to `peer_id`.
    VerificationFailed {
        /// Peer that sent invalid chunk data.
        peer_id: PeerId,
    },
    /// The local file behind a shared range changed or failed its own check, so sharing it
    /// stopped. The remote peer is not at fault.
    LocalDataChanged {
        /// Content whose local copy is no longer valid.
        content_id: ContentId,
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

/// Terminal code of a receipt by an end that asked for no data under the ticket and sent
/// none, see [`TransferReceipt::unused`]. The prefix `OK_` means that nothing went wrong.
pub const TERMINAL_UNUSED: &str = "OK_UNUSED";

/// Terminal code of a receipt by an initiator that asked the responder for no data, but sent
/// it some. This happens between two that download the same file at once.
pub const TERMINAL_SENT_ONLY: &str = "OK_SENT_ONLY";

/// Terminal code of a receipt by an end that tried to connect under the ticket, while no
/// session was ever established or the last one ended before this end could use it, see
/// [`TransferReceipt::unreachable`].
pub const TERMINAL_UNREACHABLE: &str = "ERR_UNREACHABLE";

/// Terminal code of a receipt for a transfer that the host dropped without finishing it.
pub const TERMINAL_ABORTED: &str = "ERR_ABORTED";

/// Terminal code of a receipt that was signed after the process lost the state of the
/// transfer. Its byte counts are lower bounds.
pub const TERMINAL_RECOVERED: &str = "ERR_RECOVERED";

/// Terminal code of a receipt by an end to which the peer sent no part of a reply until the
/// deadline, although it was still there, and no data after that.
pub const TERMINAL_STALLED: &str = "ERR_STALLED";

/// Terminal code of a receipt by an end to which the peer sent a reply that failed verification.
pub const TERMINAL_BAD_BLOCK: &str = "ERR_BAD_BLOCK";

/// A reporter's statement. Even corroboration does not prove the content of a direct transfer.
///
/// Each end makes at most one for a ticket and its renewals, which share one trace ID, and must
/// not use any of them afterwards.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransferReceipt {
    /// End-to-end audit trace identifier.
    pub audit_trace_id: AuditTraceId,
    /// Ticket that the session was admitted with. A renewal does not change it, so both ends
    /// name the same one.
    pub ticket_id: TicketId,
    /// Application ID of the ticket: the initiator's, also in the responder's receipt.
    pub app_id: u32,
    /// Local peer public key.
    pub local_peer: PeerId,
    /// Remote peer public key.
    pub remote_peer: PeerId,
    /// Optional content ID transferred during this session.
    pub content_id: Option<ContentId>,
    /// Payload bytes received from `remote_peer`, verified and committed locally.
    pub verified_bytes: u64,
    /// Payload bytes sent to `remote_peer`, each write counted before it starts. Only in a
    /// [`TERMINAL_RECOVERED`] receipt can this be less than `remote_peer` verified.
    pub sent_bytes: u64,
    /// Session duration in milliseconds, 0 if the ticket carried no transfer.
    pub duration_ms: u64,
    /// Label of the [`AppErrorCode`] that ended the session, a `TERMINAL_*` code, or one that
    /// the host defines. 1 to 64 visible ASCII characters. [`TERMINAL_UNUSED`] and
    /// [`TERMINAL_UNREACHABLE`] deny any transfer, so both byte counts must be 0.
    pub terminal_code: Option<String>,
}

impl TransferReceipt {
    /// Statement of `local`, a party of `ticket`, that it asked for no data under the ticket
    /// and sent none: it never tried to connect, or a session was established but no transfer
    /// started. A responder to which nobody connected states this as well.
    ///
    /// An end that asked for data must not state it, even if none arrived: the other end counts
    /// a write before it starts, and one counted byte makes this a dispute. Its receipt comes
    /// from the transfer, with zero bytes. Use [`Self::unreachable`] if `local` tried and got
    /// no session that it could use, and [`Self::recovered`] if the process lost its state and
    /// cannot tell.
    pub fn unused(ticket: &TicketPayload, local: PeerId) -> Result<Self, ProtoError> {
        Self::empty(ticket, local, TERMINAL_UNUSED)
    }

    /// Statement of `local`, a party of `ticket`, that it tried to connect under the ticket,
    /// but no session was ever established, or the other end left before the transfer could
    /// start. The other end may not have noticed any attempt and state [`Self::unused`].
    pub fn unreachable(ticket: &TicketPayload, local: PeerId) -> Result<Self, ProtoError> {
        Self::empty(ticket, local, TERMINAL_UNREACHABLE)
    }

    /// Statement of `local`, a party of `ticket`, after the process lost the state of the
    /// transfer, for example in a crash. Pass the counts that were stored last, or 0 if there
    /// are none. They are lower bounds, see
    /// [`SignedReceipt::reconcile`](crate::admission::SignedReceipt::reconcile).
    pub fn recovered(
        ticket: &TicketPayload,
        local: PeerId,
        verified_bytes: u64,
        sent_bytes: u64,
        duration_ms: u64,
    ) -> Result<Self, ProtoError> {
        Ok(Self {
            verified_bytes,
            sent_bytes,
            duration_ms,
            ..Self::empty(ticket, local, TERMINAL_RECOVERED)?
        })
    }

    /// Zero counts under this terminal code. Fails if `local` is not a party of `ticket`.
    fn empty(ticket: &TicketPayload, local: PeerId, code: &str) -> Result<Self, ProtoError> {
        let remote_peer = match (local == ticket.initiator_pk, local == ticket.responder_pk) {
            (true, false) => ticket.responder_pk,
            (false, true) => ticket.initiator_pk,
            _ => return Err(ProtoError::InvalidReceipt),
        };
        Ok(Self {
            audit_trace_id: ticket.audit_trace_id,
            ticket_id: ticket.ticket_id,
            app_id: ticket.app_id,
            local_peer: local,
            remote_peer,
            content_id: ticket.binding.map(|binding| binding.content_id),
            verified_bytes: 0,
            sent_bytes: 0,
            duration_ms: 0,
            terminal_code: Some(code.to_owned()),
        })
    }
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

    #[test]
    fn policy_envelope_wire_roundtrip_and_rejects_unknown_tags()
    -> Result<(), Box<dyn std::error::Error>> {
        let signing_key = SigningKey::from_bytes(&[0x33u8; 32]);
        let content = ContentId {
            blake3_root_hash: [0x5A; 32],
            total_bytes: 1_073_741_824,
        };
        let entry = |target, action| RevocationEntry {
            target,
            action,
            reason: String::from("audit-reason"),
        };
        let env = PolicyEnvelope::sign(
            PolicyRevision {
                sequence: 12,
                base_sequence: Some(11),
                min_policy_epoch: 3,
                issued_at: 1_700_000_000,
                expires_at: 1_700_000_060,
            },
            vec![
                entry(PolicyTarget::GlobalKillSwitch, PolicyAction::Revoke),
                entry(PolicyTarget::Content(content), PolicyAction::Clear),
                entry(PolicyTarget::Peer(PeerId([7; 32])), PolicyAction::Revoke),
                entry(PolicyTarget::AppId(99), PolicyAction::Revoke),
                entry(
                    PolicyTarget::SigningKeyId(String::from("cp-key")),
                    PolicyAction::Revoke,
                ),
                entry(PolicyTarget::Mapping([9; 16]), PolicyAction::Clear),
                entry(
                    PolicyTarget::Ticket(TicketId([8; 16])),
                    PolicyAction::Revoke,
                ),
                entry(PolicyTarget::Relaying, PolicyAction::Revoke),
            ],
            String::from("gov-2026"),
            &signing_key,
        );
        let wire = env.encode();
        let decoded = PolicyEnvelope::decode(&wire)?;
        assert_eq!(decoded, env);
        decoded.verify(&signing_key.verifying_key())?;

        for len in 0..wire.len() {
            assert!(
                PolicyEnvelope::decode(wire.get(..len).ok_or("envelope prefix")?).is_err(),
                "prefix of {len} bytes was accepted"
            );
        }

        // An unknown discriminant in an otherwise well-formed envelope must be rejected.
        let unknown_action = PolicyEnvelope::decode(&rebuild_with_unknown_action(&wire)?);
        assert_eq!(
            unknown_action,
            Err(ProtoError::UnknownTag {
                field: "policy action",
                raw: 0x7F,
            })
        );
        Ok(())
    }

    /// Rebuilds `wire` with the first entry's action byte replaced by an unknown discriminant.
    fn rebuild_with_unknown_action(wire: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut src = wire;
        crate::codec::take_domain(&mut src, POLICY_ENVELOPE_SIGN_DOMAIN)?;
        let _ = crate::codec::take_str(&mut src)?;
        let _ = crate::codec::take_u64(&mut src)?;
        match crate::codec::take_u8(&mut src)? {
            0 => {}
            1 => {
                let _ = crate::codec::take_u64(&mut src)?;
            }
            other => return Err(format!("unexpected base tag {other}").into()),
        }
        let _ = crate::codec::take_u64(&mut src)?;
        let _ = crate::codec::take_i64(&mut src)?;
        let _ = crate::codec::take_i64(&mut src)?;
        let _ = crate::codec::take_u32(&mut src)?;
        // Target tag (0 = GlobalKillSwitch) then the action byte.
        let _ = crate::codec::take_u8(&mut src)?;
        let action_offset = wire.len() - src.len();
        let mut rebuilt = wire.to_vec();
        *rebuilt
            .get_mut(action_offset)
            .ok_or("action byte outside wire buffer")? = 0x7F;
        Ok(rebuilt)
    }
}
