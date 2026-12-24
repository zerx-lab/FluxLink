//! The published vectors in `conformance/v1` and the codecs must agree in both directions.

use ed25519_dalek::{Signature, VerifyingKey};
use fluxlink_proto::admission::{ReceiptEvidence, SignedReceipt};
use fluxlink_proto::control::{ContentId, PolicyEnvelope, PolicyRevision};
use fluxlink_proto::revocation::{PolicyError, PolicyState};
use fluxlink_proto::ticket::SignedTicket;
use fluxlink_proto::{AppErrorCode, ProtoError};

#[path = "conformance/cases.rs"]
mod cases;
#[path = "conformance/check.rs"]
mod check;
#[path = "conformance/format.rs"]
mod format;
#[path = "conformance/unhex.rs"]
mod unhex;

use check::{differences, field, verdict};
use format::{Case, Failure, parse};
use unhex::unhex;

const GENERATOR: &str = "cargo run -p fluxlink-proto --example conformance";

fn vectors(name: &str) -> Result<Vec<Case>, Failure> {
    let files = cases::files()?;
    let file = files
        .iter()
        .find(|file| file.name == name)
        .ok_or_else(|| format!("the generator does not write {name}"))?;
    check::load(file, GENERATOR)
}

fn bytes(case: &Case) -> Result<Vec<u8>, Failure> {
    unhex(field(case, "bytes")?)
}

fn verify_key(case: &Case) -> Result<[u8; 32], Failure> {
    let key = unhex(field(case, "verify_key")?)?;
    <[u8; 32]>::try_from(key.as_slice())
        .map_err(|_| format!("case `{}`: a key has 32 bytes", case.name()).into())
}

/// Separates the refusal of a signature from the refusal of a signed statement.
fn refusal<T>(outcome: &Result<T, ProtoError>) -> Option<&'static str> {
    match outcome {
        Ok(_) => None,
        Err(ProtoError::InvalidSignature) => Some("signature"),
        Err(_) => Some("fields"),
    }
}

#[test]
fn content_id_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("content-id.txt")? {
        let decoded = ContentId::decode(&bytes(&case)?).ok();
        let accepted = verdict(&case, decoded.is_none().then_some("decode"))?;
        if let (true, Some(id)) = (accepted, decoded) {
            assert_eq!(cases::content_case(case.name(), &id), case);
            assert_eq!(cases::content_of(id.total_bytes)?, id);
        }
    }
    Ok(())
}

#[test]
fn ticket_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("ticket.txt")? {
        let Ok(ticket) = SignedTicket::decode(&bytes(&case)?) else {
            verdict(&case, Some("decode"))?;
            continue;
        };
        let refused_at = refusal(&ticket.verify_key_bytes(&verify_key(&case)?)).or_else(|| {
            ticket
                .payload
                .responder_app_id()
                .is_err()
                .then_some("claims")
        });
        if verdict(&case, refused_at)? {
            assert_eq!(cases::ticket_case(case.name(), &ticket)?, case);
        }
    }
    Ok(())
}

/// Applies the envelope at the moment it was issued, right after its predecessor.
fn policy_refusal(envelope: PolicyEnvelope, key: &VerifyingKey) -> Option<&'static str> {
    let PolicyRevision {
        sequence,
        issued_at,
        ..
    } = envelope.revision;
    match PolicyState::new(sequence, 0).apply_verified_envelope(envelope, key, issued_at) {
        // A delta passed every check of its own. Only the snapshot before it is absent here.
        Ok(()) | Err(PolicyError::PolicyGap) => None,
        Err(PolicyError::Proto(ProtoError::InvalidSignature)) => Some("signature"),
        Err(_) => Some("fields"),
    }
}

#[test]
fn policy_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("policy-envelope.txt")? {
        let Ok(envelope) = PolicyEnvelope::decode(&bytes(&case)?) else {
            verdict(&case, Some("decode"))?;
            continue;
        };
        let key = VerifyingKey::from_bytes(&verify_key(&case)?)?;
        let mut described = cases::policy_case(case.name(), &envelope);
        if let Some(ticket) = case.get("refuses_ticket") {
            described = described.with("refuses_ticket", ticket);
        }
        if verdict(&case, policy_refusal(envelope, &key))? {
            assert_eq!(described, case);
        }
    }
    Ok(())
}

fn issued_ticket(tickets: &[Case], name: &str) -> Result<SignedTicket, Failure> {
    let ticket = tickets
        .iter()
        .find(|ticket| ticket.name() == name)
        .ok_or_else(|| format!("ticket.txt has no case `{name}`"))?;
    Ok(SignedTicket::decode(&bytes(ticket)?)?)
}

#[test]
fn policy_vectors_refuse_the_ticket_of_a_revoked_responder_app() -> Result<(), Failure> {
    let tickets = vectors("ticket.txt")?;
    let mut refused = Vec::new();
    for case in vectors("policy-envelope.txt")? {
        let Some(name) = case.get("refuses_ticket") else {
            continue;
        };
        let ticket = issued_ticket(&tickets, name)?;
        let envelope = PolicyEnvelope::decode(&bytes(&case)?)?;
        let key = VerifyingKey::from_bytes(&verify_key(&case)?)?;
        let PolicyRevision {
            sequence,
            issued_at: now,
            ..
        } = envelope.revision;
        let mut policy = PolicyState::new(sequence, 0);
        policy.apply_verified_envelope(envelope, &key, now)?;
        // Nothing else in the policy concerns the ticket, so only the responder's app can
        // cause the refusal.
        policy.check_ticket(&ticket, now)?;
        let payload = &ticket.payload;
        let outcome = policy.check_member(payload.responder_app_id()?, payload.responder_pk, now);
        assert!(
            matches!(
                outcome,
                Err(PolicyError::Revoked {
                    code: AppErrorCode::PolicyDenied,
                    ..
                })
            ),
            "{outcome:?}"
        );
        refused.push(name.to_owned());
    }
    assert_eq!(refused, ["linked-apps"]);
    Ok(())
}

#[test]
fn receipt_vectors_match_the_codec() -> Result<(), Failure> {
    let tickets = vectors("ticket.txt")?;
    for case in vectors("receipt.txt")? {
        let Ok(signed) = SignedReceipt::decode(&bytes(&case)?) else {
            verdict(&case, Some("decode"))?;
            continue;
        };
        assert_eq!(signed.receipt.local_peer.as_bytes(), &verify_key(&case)?);
        let ticket = issued_ticket(&tickets, field(&case, "ticket")?)?;
        let evidence = signed.reconcile(&ticket.payload, None);
        if let Ok(evidence) = &evidence {
            assert_eq!(*evidence, ReceiptEvidence::SingleReport);
        }
        if verdict(&case, refusal(&evidence))? {
            assert_eq!(cases::receipt_case(case.name(), &signed)?, case);
        }
    }
    Ok(())
}

#[test]
fn registration_vectors_match_the_signed_text() -> Result<(), Failure> {
    for case in vectors("peer-registration.txt")? {
        let text = cases::registration_text(
            field(&case, "user_id")?,
            field(&case, "device_id")?,
            field(&case, "app_id")?,
            field(&case, "peer_id")?,
            field(&case, "timestamp")?,
        );
        assert_eq!(bytes(&case)?, text.as_bytes());
        let peer = <[u8; 32]>::try_from(unhex(field(&case, "peer_id")?)?.as_slice())?;
        let refused_at = match Signature::from_slice(&unhex(field(&case, "signature")?)?) {
            Err(_) => Some("decode"),
            Ok(signature) => VerifyingKey::from_bytes(&peer)?
                .verify_strict(text.as_bytes(), &signature)
                .is_err()
                .then_some("signature"),
        };
        verdict(&case, refused_at)?;
    }
    Ok(())
}

#[test]
fn a_drifted_vector_file_is_reported() -> Result<(), Failure> {
    let published = "# heading\r\n\r\ncase = a\r\nvalue = 1\r\n\r\ncase = b\r\nvalue =\r\n";
    let published = parse(published)?;
    let same = parse("case = a\nvalue = 1\n\ncase = b\nvalue =\n")?;
    assert_eq!(differences(&same, &published), Vec::<String>::new());

    let changed = parse("case = a\nvalue = 2\n\ncase = c\nvalue =\n")?;
    assert_eq!(
        differences(&changed, &published),
        [
            "case `a` differs in [\"value\"]",
            "case `c` is missing from the file",
            "case `b` is unknown to the code",
        ]
    );
    let twice = parse("case = a\nvalue = 1\n\ncase = a\nvalue = 1\n")?;
    assert_eq!(
        differences(&parse("case = a\nvalue = 1\n")?, &twice),
        ["case `a` occurs more than once"]
    );
    assert!(parse("value = 1\n").is_err(), "a case without a name");
    assert!(
        parse("case = a\nvalue = 1\nvalue = 2\n").is_err(),
        "a repeated key"
    );
    Ok(())
}
