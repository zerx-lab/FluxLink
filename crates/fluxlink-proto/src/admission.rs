//! Host admission decisions over verified local observations. No URL parsing, DNS or I/O.
use crate::ProtoError;
use crate::control::{ResourceKey, StrongDigestAlgo, TransferReceipt};
use crate::ticket::TicketPayload;
use bytes::{BufMut, Bytes, BytesMut};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};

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

fn transcript(r: &TransferReceipt) -> Bytes {
    let mut buf = BytesMut::with_capacity(192);
    buf.put_slice(b"fluxlink-receipt-v2");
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
        Ok(
            if self.receipt.verified_bytes == other.receipt.verified_bytes
                && self.receipt.terminal_code == other.receipt.terminal_code
            {
                ReceiptEvidence::Corroborated
            } else {
                ReceiptEvidence::Disputed
            },
        )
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
        let report = |key: &SigningKey, remote_peer, verified_bytes| {
            SignedReceipt::sign(
                TransferReceipt {
                    ticket_id: issued.ticket_id,
                    audit_trace_id: issued.audit_trace_id,
                    app_id: 1,
                    local_peer: PeerId(key.verifying_key().to_bytes()),
                    remote_peer,
                    content_id: None,
                    verified_bytes,
                    duration_ms: 333,
                    terminal_code: None,
                },
                key,
            )
        };
        let first = report(&a, issued.responder_pk, 512);
        let mut second = report(&b, issued.initiator_pk, 513);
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
            first.reconcile(&issued, Some(&report(&b, issued.initiator_pk, 512)))?,
            ReceiptEvidence::Corroborated
        );
        Ok(())
    }
}
