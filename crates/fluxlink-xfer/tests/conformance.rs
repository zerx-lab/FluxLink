//! The published vectors of the data plane in `conformance/v1` and the codecs must agree in
//! both directions.

use fluxlink_path::native::RenewalMessage;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::{ContentBinding, TicketPayload};
use fluxlink_xfer::availability::{Availability, AvailabilityError};
use fluxlink_xfer::{RangeRequest, XferError, decode_and_verify_range};

#[path = "conformance/cases.rs"]
mod cases;
#[path = "../../fluxlink-proto/tests/conformance/check.rs"]
mod check;
#[path = "../../fluxlink-proto/tests/conformance/format.rs"]
mod format;
#[path = "../../fluxlink-proto/tests/conformance/unhex.rs"]
mod unhex;

use check::{field, verdict};
use format::{Case, Failure};
use unhex::unhex;

const GENERATOR: &str = "cargo run -p fluxlink-xfer --example range-conformance";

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

fn content_id(case: &Case) -> Result<ContentId, Failure> {
    Ok(ContentId {
        blake3_root_hash: unhex(field(case, "root_hash")?)?.as_slice().try_into()?,
        total_bytes: field(case, "total_bytes")?.parse()?,
    })
}

#[test]
fn range_request_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("range-request.txt")? {
        let bytes = bytes(&case)?;
        let request = match bytes.split_first() {
            Some((kind, request)) if StreamKind::from_u8(*kind).is_some() => request,
            _ => {
                verdict(&case, Some("kind"))?;
                continue;
            }
        };
        let request = RangeRequest::decode(request);
        let accepted = verdict(&case, request.is_err().then_some("request"))?;
        if let (true, Ok(request)) = (accepted, request) {
            assert_eq!(cases::range_case(case.name(), &request), case);
        }
    }
    Ok(())
}

#[test]
fn range_response_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("range-response.txt")? {
        let request = RangeRequest {
            content_id: content_id(&case)?,
            start_group: field(&case, "start_group")?.parse()?,
            group_count: field(&case, "group_count")?.parse()?,
            omit_proof: false,
        };
        let range = request.byte_range()?;
        let payload = decode_and_verify_range(&bytes(&case)?, &request);
        let accepted = verdict(&case, payload.is_err().then_some("response"))?;
        if let (true, Ok(payload)) = (accepted, payload) {
            let content = cases::content(request.content_id.total_bytes)?;
            let expected = content.get(usize::try_from(range.start)?..usize::try_from(range.end)?);
            assert_eq!(Some(payload.as_ref()), expected);
            assert_eq!(cases::response_case(case.name(), &request)?, case);
        }
    }
    Ok(())
}

#[test]
fn availability_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("availability.txt")? {
        let binding = ContentBinding {
            content_id: content_id(&case)?,
            mapping_id: unhex(field(&case, "mapping_id")?)?.as_slice().try_into()?,
        };
        let window = Availability::decode(&bytes(&case)?, binding);
        let refused_at = match &window {
            Ok(_) => None,
            Err(AvailabilityError::Xfer(XferError::BindingMismatch)) => Some("binding"),
            Err(_) => Some("decode"),
        };
        let accepted = verdict(&case, refused_at)?;
        if let (true, Ok(window)) = (accepted, window) {
            assert_eq!(cases::datagram_case(case.name(), &window)?, case);
        }
    }
    Ok(())
}

#[test]
fn renewal_vectors_match_the_codec() -> Result<(), Failure> {
    for case in vectors("renewal.txt")? {
        match RenewalMessage::decode(&bytes(&case)?) {
            Ok(Some(message)) => {
                verdict(&case, None)?;
                assert_eq!(cases::renewal_case(case.name(), &message)?, case);
                if let RenewalMessage::Renew(next) = &message {
                    let next = &next.payload;
                    let current = cases::published_ticket(field(&case, "replaces")?)?.payload;
                    assert_ne!(next.ticket_id, current.ticket_id);
                    assert!(next.expires_at > current.expires_at);
                    // All other fields stay, the trace ID included.
                    let expected = TicketPayload {
                        ticket_id: next.ticket_id,
                        issued_at: next.issued_at,
                        expires_at: next.expires_at,
                        ..current
                    };
                    assert_eq!(*next, expected);
                }
            }
            Ok(None) => {
                verdict(&case, Some("kind"))?;
            }
            Err(_) => {
                verdict(&case, Some("decode"))?;
            }
        }
    }
    Ok(())
}
