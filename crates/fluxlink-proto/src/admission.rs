//! Host admission decisions over verified local observations. No URL parsing, DNS or I/O.
use crate::ProtoError;
use crate::control::{ContentId, ResourceKey, StrongDigestAlgo, TransferReceipt};
use crate::ticket::{AuditTraceId, PeerId, TicketId, TicketPayload};
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

use crate::codec::{ensure_exhausted, take, take_array, take_domain, take_u8, take_u32, take_u64};
use crate::control::CONTENT_ID_WIRE_LEN;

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
    Verified,
    ProtocolVerified,
    CommunityAttested,
    Unverified,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    OriginOnly,
    IndependentVerification,
    NativePieceVerification,
}

/// Visibility must include the initial resource, every redirect, and the final route.
/// For torrents `PublicAnonymous` requires parsed metadata explicitly permitting public use.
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
    SingleReport,
    Corroborated,
    Disputed,
}

const RECEIPT_SIGN_DOMAIN: &[u8] = b"fluxlink-receipt-v3";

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
    pub fn sign(receipt: TransferReceipt, key: &SigningKey) -> Self {
        Self {
            signature: key.sign(&transcript(&receipt)).to_bytes(),
            receipt,
        }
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
                Some(
                    std::str::from_utf8(take(&mut src, len)?)
                        .map_err(|_| ProtoError::InvalidUtf8)?
                        .to_owned(),
                )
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
        {
            return Err(ProtoError::InvalidReceipt);
        }
        VerifyingKey::from_bytes(r.local_peer.as_bytes())
            .map_err(|_| ProtoError::InvalidSignature)?
            .verify_strict(&transcript(r), &Signature::from_bytes(&self.signature))
            .map_err(|_| ProtoError::InvalidSignature)
    }

    /// Compares byte counts only. Each side records its own locally confirmed terminal code,
    /// so a one-sided abort leaves different codes without contradicting either report.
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
        let exceeded = self.receipt.verified_bytes > other.receipt.sent_bytes
            || other.receipt.verified_bytes > self.receipt.sent_bytes;
        Ok(if exceeded {
            ReceiptEvidence::Disputed
        } else {
            ReceiptEvidence::Corroborated
        })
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
            admit_resource(
                &key,
                true,
                &[PublicAnonymous],
                Trust::CommunityAttested,
                false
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
            app_scope: 2,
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
        let first = report(&a, issued.responder_pk, 512, 512);
        let mut second = report(&b, issued.initiator_pk, 513, 512);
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
            first.reconcile(&issued, Some(&report(&b, issued.initiator_pk, 512, 512)))?,
            ReceiptEvidence::Corroborated
        );

        // A hedge loser or dropped response can leave a sender crediting more
        // sent bytes than the receiver verified. That is consistent, not disputed.
        let sender = report(&a, issued.responder_pk, 400, 1024);
        let receiver = report(&b, issued.initiator_pk, 700, 400);
        assert_eq!(
            sender.reconcile(&issued, Some(&receiver))?,
            ReceiptEvidence::Corroborated
        );
        assert_eq!(sender.credited_bytes(), 400);
        assert_eq!(receiver.credited_bytes(), 700);
        assert_eq!(
            sender.reconcile(&issued, Some(&report(&b, issued.initiator_pk, 1025, 400)))?,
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
            app_scope: 2,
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
        let seeder = report(&a, issued.responder_pk, 0, 1024, code);
        let downloader = report(&b, issued.initiator_pk, 512, 0, None);
        for (local, remote) in [(&seeder, &downloader), (&downloader, &seeder)] {
            assert_eq!(
                local.reconcile(&issued, Some(remote))?,
                ReceiptEvidence::Corroborated
            );
        }
        let excessive = report(&b, issued.initiator_pk, 1025, 0, None);
        assert_eq!(
            seeder.reconcile(&issued, Some(&excessive))?,
            ReceiptEvidence::Disputed
        );
        Ok(())
    }
}
