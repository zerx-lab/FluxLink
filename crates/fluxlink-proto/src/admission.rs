//! Host admission decisions over verified local observations. No URL parsing, DNS or I/O.
use crate::ProtoError;
use crate::control::{ContentId, ResourceKey, StrongDigestAlgo, TransferReceipt};
use crate::ticket::{AuditTraceId, PeerId, TicketId, TicketPayload};
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::codec::{ensure_exhausted, take, take_array, take_domain, take_u8, take_u32, take_u64};
use crate::control::{
    CONTENT_ID_WIRE_LEN, TERMINAL_RECOVERED, TERMINAL_UNREACHABLE, TERMINAL_UNUSED,
};

/// Classify each origin and redirect using the host's authenticated URL, route,
/// resolved-address and credentials checks. Unknown observations stay private.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceVisibility {
    PublicAnonymous,
    Private,
    Unknown,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// A reviewer recorded independent evidence.
    Verified,
    ProtocolVerified,
    /// Enough independent members reported the same content, but no reviewer confirmed it.
    CommunityAttested,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    OriginOnly,
    IndependentVerification,
    /// Peers may help. The hash tree still protects the transfer, but members could have
    /// agreed on a wrong file, so the host must never present it as verified.
    CommunityEvidence,
    NativePieceVerification,
}

/// Visibility must include the initial resource, every redirect, and the final route.
/// For torrents `PublicAnonymous` requires parsed metadata explicitly permitting public use.
///
/// Set `high_risk` if the control plane accepts only verified evidence for one of the file's
/// classes. Peers may then help only with [`Trust::Verified`].
pub fn admit_resource(
    key: &ResourceKey,
    consent: bool,
    visibility: &[SourceVisibility],
    trust: Trust,
    high_risk: bool,
) -> Admission {
    if !consent
        || visibility.is_empty()
        || visibility
            .iter()
            .any(|v| *v != SourceVisibility::PublicAnonymous)
    {
        return Admission::OriginOnly;
    }
    if let ResourceKey::StrongDigest { algo, digest, .. } = key {
        let size = match algo {
            StrongDigestAlgo::Sha256 | StrongDigestAlgo::Blake3 => 32,
            StrongDigestAlgo::Sha512 => 64,
        };
        if digest.len() != size {
            return Admission::OriginOnly;
        }
    }
    match trust {
        Trust::Verified => Admission::IndependentVerification,
        Trust::ProtocolVerified if !high_risk && matches!(key, ResourceKey::BtFile { .. }) => {
            Admission::NativePieceVerification
        }
        Trust::CommunityAttested if !high_risk => Admission::CommunityEvidence,
        _ => Admission::OriginOnly,
    }
}

/// A statement signed by a single endpoint. The authenticated issuer's own ticket record
/// supplies the authorization context. It does not attest the truth of the reported bytes.
#[derive(Debug)]
pub struct SignedReceipt {
    pub receipt: TransferReceipt,
    pub signature: [u8; 64],
}

#[derive(Debug, PartialEq, Eq)]
pub enum ReceiptEvidence {
    /// Nobody confirms some of the verified bytes, but nobody contradicts them either: the
    /// other receipt is missing, or it is a [`TERMINAL_RECOVERED`] one with a lower count.
    SingleReport,
    /// Each end sent at least what the other one verified. It may have sent far more, so this
    /// is no agreement on an amount.
    Corroborated,
    /// One end verified more than the other one sent, or one denies any transfer while the
    /// other counted bytes.
    Disputed,
}

const RECEIPT_SIGN_DOMAIN: &[u8] = b"fluxlink-receipt-v3";

/// The limits let every implementation store and show the same text.
fn is_terminal_code(code: &str) -> bool {
    (1..=64).contains(&code.len()) && code.bytes().all(|byte| byte.is_ascii_graphic())
}

/// Whether `denial` states that nothing was transferred while `counts`, the receipt of the
/// other end or the same one, has bytes. An end only counts bytes that the other one asked for
/// or sent, so a single byte refutes the statement.
fn denies_bytes(denial: &TransferReceipt, counts: &TransferReceipt) -> bool {
    matches!(
        denial.terminal_code.as_deref(),
        Some(TERMINAL_UNUSED | TERMINAL_UNREACHABLE)
    ) && (counts.verified_bytes > 0 || counts.sent_bytes > 0)
}

fn transcript(r: &TransferReceipt) -> Bytes {
    let mut buf = BytesMut::with_capacity(200);
    buf.put_slice(RECEIPT_SIGN_DOMAIN);
    buf.put_slice(&r.audit_trace_id.0);
    buf.put_slice(&r.ticket_id.0);
    buf.put_u32(r.app_id);
    buf.put_slice(r.local_peer.as_bytes());
    buf.put_slice(r.remote_peer.as_bytes());
    if let Some(id) = r.content_id {
        buf.put_u8(1);
        buf.put_slice(&id.encode());
    } else {
        buf.put_u8(0);
    }
    buf.put_u64(r.verified_bytes);
    buf.put_u64(r.sent_bytes);
    buf.put_u64(r.duration_ms);
    if let Some(code) = &r.terminal_code {
        buf.put_u8(1);
        buf.put_slice(code.as_bytes());
    } else {
        buf.put_u8(0);
    }
    buf.freeze()
}

impl SignedReceipt {
    /// Fails if the terminal code is not 1 to 64 visible ASCII characters, or if it denies any
    /// transfer although the receipt counts bytes.
    pub fn sign(receipt: TransferReceipt, key: &SigningKey) -> Result<Self, ProtoError> {
        if let Some(code) = &receipt.terminal_code
            && !is_terminal_code(code)
        {
            return Err(ProtoError::InvalidTerminalCode);
        }
        if denies_bytes(&receipt, &receipt) {
            return Err(ProtoError::InvalidReceipt);
        }
        Ok(Self {
            signature: key.sign(&transcript(&receipt)).to_bytes(),
            receipt,
        })
    }

    /// Encodes the full wire message: the signing transcript followed by the 64-byte signature.
    pub fn encode(&self) -> Bytes {
        let transcript = transcript(&self.receipt);
        let mut buf = BytesMut::with_capacity(transcript.len() + 64);
        buf.put_slice(&transcript);
        buf.put_slice(&self.signature);
        buf.freeze()
    }

    /// Decodes a wire message produced by [`Self::encode`]. Structural only; reconcile against
    /// the issued ticket with [`Self::reconcile`] before trusting any field.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut src = bytes;
        take_domain(&mut src, RECEIPT_SIGN_DOMAIN)?;
        let audit_trace_id = AuditTraceId(take_array::<16>(&mut src)?);
        let ticket_id = TicketId(take_array::<16>(&mut src)?);
        let app_id = take_u32(&mut src)?;
        let local_peer = PeerId(take_array::<32>(&mut src)?);
        let remote_peer = PeerId(take_array::<32>(&mut src)?);
        let content_id = match take_u8(&mut src)? {
            0 => None,
            1 => Some(ContentId::decode(take(&mut src, CONTENT_ID_WIRE_LEN)?)?),
            raw => {
                return Err(ProtoError::UnknownTag {
                    field: "receipt content",
                    raw,
                });
            }
        };
        let verified_bytes = take_u64(&mut src)?;
        let sent_bytes = take_u64(&mut src)?;
        let duration_ms = take_u64(&mut src)?;
        let terminal_code = match take_u8(&mut src)? {
            0 => None,
            1 => {
                let len = src.len().checked_sub(64).ok_or(ProtoError::Truncated {
                    expected: 64,
                    actual: src.len(),
                })?;
                let code = std::str::from_utf8(take(&mut src, len)?)
                    .ok()
                    .filter(|code| is_terminal_code(code))
                    .ok_or(ProtoError::InvalidTerminalCode)?;
                Some(code.to_owned())
            }
            raw => {
                return Err(ProtoError::UnknownTag {
                    field: "receipt terminal code",
                    raw,
                });
            }
        };
        let signature = take_array::<64>(&mut src)?;
        ensure_exhausted(src)?;
        Ok(Self {
            receipt: TransferReceipt {
                audit_trace_id,
                ticket_id,
                app_id,
                local_peer,
                remote_peer,
                content_id,
                verified_bytes,
                sent_bytes,
                duration_ms,
                terminal_code,
            },
            signature,
        })
    }

    fn validate(&self, issued: &TicketPayload) -> Result<(), ProtoError> {
        let r = &self.receipt;
        if r.ticket_id != issued.ticket_id
            || r.audit_trace_id != issued.audit_trace_id
            || r.app_id != issued.app_id
            || r.content_id != issued.binding.map(|b| b.content_id)
            || r.local_peer == r.remote_peer
            || !((r.local_peer == issued.initiator_pk && r.remote_peer == issued.responder_pk)
                || (r.remote_peer == issued.initiator_pk && r.local_peer == issued.responder_pk))
            || denies_bytes(r, r)
        {
            return Err(ProtoError::InvalidReceipt);
        }
        VerifyingKey::from_bytes(r.local_peer.as_bytes())
            .map_err(|_| ProtoError::InvalidSignature)?
            .verify_strict(&transcript(r), &Signature::from_bytes(&self.signature))
            .map_err(|_| ProtoError::InvalidSignature)
    }

    /// Compares the bytes that each end verified with those that the other end sent. Each side
    /// records its own locally confirmed terminal code, so a one-sided abort leaves different
    /// codes without contradicting either report.
    ///
    /// Three codes change the result. [`TERMINAL_UNUSED`] and [`TERMINAL_UNREACHABLE`] deny any
    /// transfer, so every byte that the other end counted disputes them. The counts of a
    /// [`TERMINAL_RECOVERED`] receipt are lower bounds: if the other end verified more than its
    /// `sent_bytes`, that is no contradiction, but no confirmation either. The recovered
    /// receipt's own `verified_bytes` get no such leniency.
    pub fn reconcile(
        &self,
        issued: &TicketPayload,
        other: Option<&Self>,
    ) -> Result<ReceiptEvidence, ProtoError> {
        self.validate(issued)?;
        let Some(other) = other else {
            return Ok(ReceiptEvidence::SingleReport);
        };
        other.validate(issued)?;
        if self.receipt.local_peer == other.receipt.local_peer {
            return Err(ProtoError::InvalidReceipt);
        }
        let (a, b) = (&self.receipt, &other.receipt);
        // The counts of a recovered receipt are at most too low, so they refute a denial as well.
        if denies_bytes(a, b) || denies_bytes(b, a) {
            return Ok(ReceiptEvidence::Disputed);
        }
        let mut evidence = ReceiptEvidence::Corroborated;
        for (receiver, sender) in [(a, b), (b, a)] {
            if receiver.verified_bytes <= sender.sent_bytes {
                continue;
            }
            if sender.terminal_code.as_deref() != Some(TERMINAL_RECOVERED) {
                return Ok(ReceiptEvidence::Disputed);
            }
            // Go on: the other direction can still be a real dispute.
            evidence = ReceiptEvidence::SingleReport;
        }
        Ok(evidence)
    }

    /// Only locally verified received bytes count as delivery credit for the remote peer.
    pub const fn credited_bytes(&self) -> u64 {
        self.receipt.verified_bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::control::BtInfoHash;
    use crate::registry::AppScope;
    use crate::ticket::{
        AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, TicketFlags, TicketId,
    };

    #[test]
    fn visibility_and_trust_are_independent_requirements() -> Result<(), Box<dyn std::error::Error>>
    {
        use SourceVisibility::{Private, PublicAnonymous, Unknown};
        let bytes = b"public release";
        let digest = ResourceKey::StrongDigest {
            algo: StrongDigestAlgo::Blake3,
            digest: blake3::hash(bytes).as_bytes().to_vec(),
            total_bytes: u64::try_from(bytes.len())?,
        };
        assert_eq!(
            admit_resource(&digest, true, &[PublicAnonymous], Trust::Verified, true),
            Admission::IndependentVerification
        );
        assert_eq!(
            admit_resource(&digest, true, &[Private], Trust::Verified, true),
            Admission::OriginOnly
        );
        let key = ResourceKey::BtFile {
            infohash: BtInfoHash::V1([3; 20]),
            file_index: 1,
            file_size: 42,
        };
        for chain in [
            &[] as &[SourceVisibility],
            &[Unknown],
            &[PublicAnonymous, Private],
            &[Private, PublicAnonymous],
        ] {
            assert_eq!(
                admit_resource(&key, true, chain, Trust::Verified, false),
                Admission::OriginOnly
            );
        }
        assert_eq!(
            admit_resource(
                &key,
                true,
                &[PublicAnonymous],
                Trust::ProtocolVerified,
                false
            ),
            Admission::NativePieceVerification
        );
        assert_eq!(
            admit_resource(
                &key,
                true,
                &[PublicAnonymous],
                Trust::ProtocolVerified,
                true
            ),
            Admission::OriginOnly
        );
        assert_eq!(
            admit_resource(&key, false, &[PublicAnonymous], Trust::Verified, false),
            Admission::OriginOnly
        );
        Ok(())
    }

    #[test]
    fn community_evidence_lets_peers_help_unless_verified_evidence_is_required() {
        use SourceVisibility::{Private, PublicAnonymous};
        let key = ResourceKey::Ed2k {
            ed2k_md4: [4; 16],
            file_size: 42,
        };
        for (consent, visibility, high_risk, expected) in [
            (true, PublicAnonymous, false, Admission::CommunityEvidence),
            (true, PublicAnonymous, true, Admission::OriginOnly),
            (true, Private, false, Admission::OriginOnly),
            (false, PublicAnonymous, false, Admission::OriginOnly),
        ] {
            let admission = admit_resource(
                &key,
                consent,
                &[visibility],
                Trust::CommunityAttested,
                high_risk,
            );
            assert_eq!(admission, expected);
        }
    }

    #[test]
    fn disagreement_and_duplicate_reporting_are_not_corroboration()
    -> Result<(), Box<dyn std::error::Error>> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let issued = TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            policy_epoch: 3,
            flags: TicketFlags::empty(),
            initiator_pk: PeerId(a.verifying_key().to_bytes()),
            responder_pk: PeerId(b.verifying_key().to_bytes()),
            relay_target: RelayTarget::Rv {
                rv_id: "region".into(),
            },
            relay_instance: [2; 16],
            binding: None,
            relay_quota_bytes: 0,
            punch_budget: 0,
            issued_at: 10,
            expires_at: 60,
            app_scope: AppScope::DEVICE_LINK,
            app_claims: vec![],
        };
        let report = |key: &SigningKey, remote_peer, verified_bytes, sent_bytes| {
            SignedReceipt::sign(
                TransferReceipt {
                    ticket_id: issued.ticket_id,
                    audit_trace_id: issued.audit_trace_id,
                    app_id: 1,
                    local_peer: PeerId(key.verifying_key().to_bytes()),
                    remote_peer,
                    content_id: None,
                    verified_bytes,
                    sent_bytes,
                    duration_ms: 333,
                    terminal_code: None,
                },
                key,
            )
        };
        let first = report(&a, issued.responder_pk, 512, 512)?;
        let mut second = report(&b, issued.initiator_pk, 513, 512)?;
        assert_eq!(
            first.reconcile(&issued, None)?,
            ReceiptEvidence::SingleReport
        );
        assert_eq!(
            first.reconcile(&issued, Some(&first)),
            Err(ProtoError::InvalidReceipt)
        );
        assert_eq!(
            first.reconcile(&issued, Some(&second))?,
            ReceiptEvidence::Disputed
        );
        second.receipt.verified_bytes = 512;
        assert_eq!(
            first.reconcile(&issued, Some(&second)),
            Err(ProtoError::InvalidSignature)
        );
        assert_eq!(
            first.reconcile(&issued, Some(&report(&b, issued.initiator_pk, 512, 512)?))?,
            ReceiptEvidence::Corroborated
        );

        // A hedge loser or dropped response can leave a sender crediting more
        // sent bytes than the receiver verified. That is consistent, not disputed.
        let sender = report(&a, issued.responder_pk, 400, 1024)?;
        let receiver = report(&b, issued.initiator_pk, 700, 400)?;
        assert_eq!(
            sender.reconcile(&issued, Some(&receiver))?,
            ReceiptEvidence::Corroborated
        );
        assert_eq!(sender.credited_bytes(), 400);
        assert_eq!(receiver.credited_bytes(), 700);
        assert_eq!(
            sender.reconcile(&issued, Some(&report(&b, issued.initiator_pk, 1025, 400)?))?,
            ReceiptEvidence::Disputed
        );
        let wire = sender.encode();
        assert_eq!(SignedReceipt::decode(&wire)?.receipt, sender.receipt);
        Ok(())
    }

    #[test]
    fn one_sided_local_abort_is_not_a_byte_dispute() -> Result<(), Box<dyn std::error::Error>> {
        let a = SigningKey::from_bytes(&[1; 32]);
        let b = SigningKey::from_bytes(&[2; 32]);
        let issued = TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            policy_epoch: 3,
            flags: TicketFlags::empty(),
            initiator_pk: PeerId(a.verifying_key().to_bytes()),
            responder_pk: PeerId(b.verifying_key().to_bytes()),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            binding: None,
            relay_quota_bytes: 0,
            punch_budget: 0,
            issued_at: 10,
            expires_at: 60,
            app_scope: AppScope::DEVICE_LINK,
            app_claims: vec![],
        };
        let report = |key: &SigningKey, remote_peer, verified_bytes, sent_bytes, code| {
            SignedReceipt::sign(
                TransferReceipt {
                    ticket_id: issued.ticket_id,
                    audit_trace_id: issued.audit_trace_id,
                    app_id: 1,
                    local_peer: PeerId(key.verifying_key().to_bytes()),
                    remote_peer,
                    content_id: None,
                    verified_bytes,
                    sent_bytes,
                    duration_ms: 333,
                    terminal_code: code,
                },
                key,
            )
        };
        // Only the seeder confirms its own file change; the downloader just sees a reset.
        let code = Some(String::from("ERR_LOCAL_DATA_CHANGED"));
        let seeder = report(&a, issued.responder_pk, 0, 1024, code)?;
        let downloader = report(&b, issued.initiator_pk, 512, 0, None)?;
        for (local, remote) in [(&seeder, &downloader), (&downloader, &seeder)] {
            assert_eq!(
                local.reconcile(&issued, Some(remote))?,
                ReceiptEvidence::Corroborated
            );
        }
        let excessive = report(&b, issued.initiator_pk, 1025, 0, None)?;
        assert_eq!(
            seeder.reconcile(&issued, Some(&excessive))?,
            ReceiptEvidence::Disputed
        );
        Ok(())
    }
}
