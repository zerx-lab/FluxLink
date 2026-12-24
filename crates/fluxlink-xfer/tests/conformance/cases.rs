//! The published cases of the data plane. The generator writes them, and the tests rebuild
//! each accepted case from its decoded bytes with the same `*_case` functions.

use std::fs;
use std::ops::Range;

use fluxlink_path::native::RenewalMessage;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::ContentId;
use fluxlink_proto::registry::StreamKind;
use fluxlink_proto::ticket::{ContentBinding, SignedTicket};
use fluxlink_xfer::availability::Availability;
use fluxlink_xfer::{
    MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, RangeRequest, compute_outboard, encode_validated_range,
};

use crate::format::{Case, Failure, VectorFile, hex, parse, vector_dir};
use crate::unhex::unhex;

const THREE_GROUPS: ContentId = ContentId {
    blake3_root_hash: [0x5A; 32],
    total_bytes: 33_268,
};

const TAIL: RangeRequest = RangeRequest {
    content_id: THREE_GROUPS,
    start_group: 1,
    group_count: 2,
    omit_proof: false,
};

const LARGE: ContentId = ContentId {
    total_bytes: 1 << 40,
    ..THREE_GROUPS
};

/// Binding of the ticket under which the availability cases are sent.
const BINDING: ContentBinding = ContentBinding {
    content_id: LARGE,
    mapping_id: [0xA3; 16],
};

/// Case in ticket.txt whose ticket the session uses before the renewal.
const CURRENT_TICKET: &str = "direct";
/// Case in ticket.txt whose ticket the renewal request carries.
const RENEWED_TICKET: &str = "renewed";

pub(crate) fn files() -> Result<Vec<VectorFile>, Failure> {
    Ok(vec![
        VectorFile {
            name: "range-request.txt",
            about: "First bytes of a P2SP stream: stream type, then the range request.\n\
                    Refused at `kind`: reset the stream with 0x464C0006 and keep the session.",
            cases: requests()?,
        },
        VectorFile {
            name: "range-response.txt",
            about: "Bao responses to a range request. Byte i of the content is i mod 251.",
            cases: responses()?,
        },
        VectorFile {
            name: "availability.txt",
            about: "Availability datagrams. root_hash, total_bytes and mapping_id are those of\n\
                    the ticket. A refused datagram is ignored, and the session continues.",
            cases: datagrams()?,
        },
        VectorFile {
            name: "renewal.txt",
            about: "Control streams that renew a ticket. `ticket` and `replaces` name cases in\n\
                    ticket.txt. Refused at `kind`: ignore the stream and keep the session.\n\
                    Refused at `decode`: close the session with 0x464C0003.",
            cases: renewals()?,
        },
    ])
}

fn refused(name: &str, refused_at: &str, bytes: &[u8]) -> Case {
    Case::reject(name, refused_at).with("bytes", &hex(bytes))
}

fn with_extra(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0]].concat()
}

fn without_last(bytes: &[u8]) -> Result<&[u8], Failure> {
    let (_, head) = bytes.split_last().ok_or("empty message")?;
    Ok(head)
}

fn requests() -> Result<Vec<Case>, Failure> {
    let mut cases = vec![
        range_case("tail-with-partial-group", &TAIL),
        range_case(
            "largest-request",
            &RangeRequest {
                content_id: LARGE,
                start_group: 1 << 20,
                group_count: MAX_RANGE_GROUPS,
                ..TAIL
            },
        ),
        range_case("largest-content", &sized_request(MAX_CONTENT_BYTES)),
    ];
    for (name, request) in refused_requests() {
        cases.push(refused(name, "request", &open(&request)));
    }

    let genuine = open(&TAIL);
    cases.push(refused("truncated", "request", without_last(&genuine)?));
    cases.push(refused("trailing-byte", "request", &with_extra(&genuine)));
    // The rest is a valid request, so only the type byte can cause the refusal.
    for (name, kind) in [
        ("kind-invalid-00", 0x00),
        ("kind-never-assigned-e0", 0xE0),
        ("kind-never-assigned-fe", 0xFE),
        ("kind-invalid-ff", 0xFF),
    ] {
        cases.push(refused(name, "kind", &open_as(kind, &TAIL)));
    }
    cases.push(refused("kind-missing", "kind", &[]));
    Ok(cases)
}

/// Asks for the first group of content with this length.
fn sized_request(total_bytes: u64) -> RangeRequest {
    RangeRequest {
        content_id: ContentId {
            total_bytes,
            ..THREE_GROUPS
        },
        start_group: 0,
        group_count: 1,
        omit_proof: false,
    }
}

fn refused_requests() -> [(&'static str, RangeRequest); 7] {
    [
        (
            "no-groups",
            RangeRequest {
                group_count: 0,
                ..TAIL
            },
        ),
        (
            "too-many-groups",
            RangeRequest {
                content_id: LARGE,
                group_count: MAX_RANGE_GROUPS + 1,
                ..TAIL
            },
        ),
        (
            "beyond-content",
            RangeRequest {
                group_count: 3,
                ..TAIL
            },
        ),
        (
            "group-index-overflow",
            RangeRequest {
                start_group: u64::MAX,
                ..TAIL
            },
        ),
        ("empty-content", sized_request(0)),
        (
            "content-over-2-to-the-62",
            sized_request(MAX_CONTENT_BYTES + 1),
        ),
        (
            "without-proof",
            RangeRequest {
                omit_proof: true,
                ..TAIL
            },
        ),
    ]
}

fn open(request: &RangeRequest) -> Vec<u8> {
    open_as(StreamKind::Range.as_u8(), request)
}

fn open_as(kind: u8, request: &RangeRequest) -> Vec<u8> {
    [[kind].as_slice(), &request.encode()].concat()
}

pub(crate) fn range_case(name: &str, request: &RangeRequest) -> Case {
    describe(
        Case::accept(name).with("stream_kind", &StreamKind::Range.as_u8()),
        request,
    )
    .with("omit_proof", &u8::from(request.omit_proof))
    .with("bytes", &hex(&open(request)))
}

fn describe(case: Case, request: &RangeRequest) -> Case {
    case.with("root_hash", &hex(&request.content_id.blake3_root_hash))
        .with("total_bytes", &request.content_id.total_bytes)
        .with("start_group", &request.start_group)
        .with("group_count", &request.group_count)
}

pub(crate) fn content(total_bytes: u64) -> Result<Vec<u8>, Failure> {
    Ok((0..=250)
        .cycle()
        .take(usize::try_from(total_bytes)?)
        .collect())
}

/// Asks for `group_count` groups of the test content with this length.
fn content_request(
    total_bytes: u64,
    start_group: u64,
    group_count: u32,
) -> Result<RangeRequest, Failure> {
    let (content_id, _) = compute_outboard(&content(total_bytes)?)?;
    Ok(RangeRequest {
        content_id,
        start_group,
        group_count,
        omit_proof: false,
    })
}

fn respond(request: &RangeRequest) -> Result<Vec<u8>, Failure> {
    let data = content(request.content_id.total_bytes)?;
    let (_, outboard) = compute_outboard(&data)?;
    Ok(encode_validated_range(&data, &outboard, request)?.to_vec())
}

fn responses() -> Result<Vec<Case>, Failure> {
    // Three groups, the last one with 100 bytes.
    let last = content_request(32_868, 2, 1)?;
    let mut cases = vec![
        // The only group is the root itself, so there is no hash.
        response_case("only-group", &content_request(100, 0, 1)?)?,
        // Two inner nodes, a full group, then the short one.
        response_case("two-groups-with-short-end", &content_request(32_868, 1, 2)?)?,
        response_case("last-short-group", &last)?,
    ];

    let genuine = respond(&last)?;
    let flipped = |index: usize| -> Result<Vec<u8>, Failure> {
        let mut bytes = genuine.clone();
        *bytes.get_mut(index).ok_or("response is too short")? ^= 1;
        Ok(bytes)
    };
    let end = genuine.len().checked_sub(1).ok_or("empty response")?;
    for (name, bytes) in [
        ("tampered-hash", flipped(0)?),
        ("tampered-data", flipped(end)?),
        ("truncated", without_last(&genuine)?.to_vec()),
        ("trailing-byte", with_extra(&genuine)),
        // The data alone, as an implementation without Bao would send it.
        (
            "without-hashes",
            genuine
                .get(64..)
                .ok_or("a response for one of several groups has hashes")?
                .to_vec(),
        ),
    ] {
        cases.push(describe(Case::reject(name, "response"), &last).with("bytes", &hex(&bytes)));
    }
    Ok(cases)
}

pub(crate) fn response_case(name: &str, request: &RangeRequest) -> Result<Case, Failure> {
    Ok(describe(Case::accept(name), request).with("bytes", &hex(&respond(request)?)))
}

/// A window with ranges given as first group and number of groups.
fn window(sequence: u64, ranges: &[(u64, u64)]) -> Availability {
    let span = |&(start, groups): &(u64, u64)| -> Range<u64> { start..start + groups };
    Availability {
        sequence,
        ranges: ranges.iter().map(span).collect(),
    }
}

fn datagrams() -> Result<Vec<Case>, Failure> {
    let largest = u64::from(MAX_RANGE_GROUPS);
    let most: Vec<(u64, u64)> = (0..64).map(|index| (index * 2, 1)).collect();
    let mut cases = vec![
        datagram_case("one-range", &window(0, &[(0, 1)]))?,
        // Ranges may touch. The last one ends with the content.
        datagram_case(
            "several-ranges",
            &window(
                7,
                &[(0, largest), (largest, 1), (1000, 2), ((1 << 26) - 1, 1)],
            ),
        )?,
        datagram_case("empty", &window(8, &[]))?,
        datagram_case("most-ranges", &window(9, &most))?,
    ];

    let too_many: Vec<(u64, u32)> = (0..65).map(|index| (index * 2, 1)).collect();
    let entries: [(&str, &[(u64, u32)]); 7] = [
        ("65-ranges", &too_many),
        ("unsorted", &[(4, 1), (2, 1)]),
        ("overlapping", &[(0, 2), (1, 2)]),
        ("range-without-groups", &[(0, 0)]),
        ("range-over-256-groups", &[(0, 257)]),
        ("beyond-content", &[(1 << 26, 1)]),
        ("group-index-overflow", &[(u64::MAX, 1)]),
    ];
    for (name, entries) in entries {
        let bytes = datagram(BINDING, entries)?;
        cases.push(under_ticket(Case::reject(name, "decode")).with("bytes", &hex(&bytes)));
    }

    let genuine = datagram(BINDING, &[(0, 1)])?;
    let body = genuine
        .strip_prefix(b"FLA1")
        .ok_or("a datagram starts with its tag")?;
    let other_content = ContentBinding {
        content_id: THREE_GROUPS,
        ..BINDING
    };
    let other_mapping = ContentBinding {
        mapping_id: [0xA5; 16],
        ..BINDING
    };
    for (name, refused_at, bytes) in [
        (
            "unknown-format",
            "decode",
            [b"FLA2".as_slice(), body].concat(),
        ),
        ("truncated", "decode", without_last(&genuine)?.to_vec()),
        ("trailing-byte", "decode", with_extra(&genuine)),
        (
            "other-content",
            "binding",
            datagram(other_content, &[(0, 1)])?,
        ),
        (
            "other-mapping",
            "binding",
            datagram(other_mapping, &[(0, 1)])?,
        ),
    ] {
        cases.push(under_ticket(Case::reject(name, refused_at)).with("bytes", &hex(&bytes)));
    }
    Ok(cases)
}

/// Writes a datagram without the checks of the encoder.
fn datagram(binding: ContentBinding, entries: &[(u64, u32)]) -> Result<Vec<u8>, Failure> {
    let mut bytes = b"FLA1".to_vec();
    bytes.extend_from_slice(&binding.content_id.encode());
    bytes.extend_from_slice(&binding.mapping_id);
    bytes.extend_from_slice(&3_u64.to_be_bytes());
    bytes.push(u8::try_from(entries.len())?);
    for (start, groups) in entries {
        bytes.extend_from_slice(&start.to_be_bytes());
        bytes.extend_from_slice(&groups.to_be_bytes());
    }
    Ok(bytes)
}

fn under_ticket(case: Case) -> Case {
    case.with("root_hash", &hex(&BINDING.content_id.blake3_root_hash))
        .with("total_bytes", &BINDING.content_id.total_bytes)
        .with("mapping_id", &hex(&BINDING.mapping_id))
}

pub(crate) fn datagram_case(name: &str, window: &Availability) -> Result<Case, Failure> {
    let ranges: Vec<String> = window
        .ranges
        .iter()
        .map(|range| format!("{}-{}", range.start, range.end))
        .collect();
    Ok(under_ticket(Case::accept(name))
        .with("sequence", &window.sequence)
        .with("ranges", &ranges.join(" "))
        .with("bytes", &hex(&window.encode(BINDING)?)))
}

/// Ticket of a published case. fluxlink-proto generates ticket.txt, so it must exist first.
pub(crate) fn published_ticket(name: &str) -> Result<SignedTicket, Failure> {
    let text = fs::read_to_string(vector_dir().join("ticket.txt")).map_err(|error| {
        format!(
            "conformance/v1/ticket.txt is not readable ({error}): run \
             `cargo run -p fluxlink-proto --example conformance` first"
        )
    })?;
    let cases = parse(&text)?;
    let bytes = cases
        .iter()
        .find(|case| case.name() == name)
        .and_then(|case| case.get("bytes"))
        .ok_or_else(|| format!("ticket.txt has no case `{name}`"))?;
    Ok(SignedTicket::decode(&unhex(bytes)?)?)
}

fn renewals() -> Result<Vec<Case>, Failure> {
    let ticket = published_ticket(RENEWED_TICKET)?;
    let ticket_id = ticket.payload.ticket_id;
    let answer = |code| RenewalMessage::Renewed { ticket_id, code };
    let request = RenewalMessage::Renew(Box::new(ticket));
    let accepted = answer(0);
    let request_bytes = request.encode()?;
    let answer_bytes = accepted.encode()?;
    // The body is a valid answer, so only the type byte can cause the refusal.
    let (_, body) = answer_bytes.split_first().ok_or("empty answer")?;
    let unknown = [[0xFE].as_slice(), body].concat();
    Ok(vec![
        renewal_case("request", &request)?,
        renewal_case("answer-accepted", &accepted)?,
        renewal_case(
            "answer-refused",
            &answer(AppErrorCode::PolicyDenied.as_u32()),
        )?,
        refused("request-truncated", "decode", without_last(&request_bytes)?),
        refused(
            "request-with-trailing-byte",
            "decode",
            &with_extra(&request_bytes),
        ),
        refused("request-without-ticket", "decode", &[1]),
        refused("answer-truncated", "decode", without_last(&answer_bytes)?),
        refused(
            "answer-with-trailing-byte",
            "decode",
            &with_extra(&answer_bytes),
        ),
        refused("kind-unknown-fe", "kind", &unknown),
        refused("kind-missing", "decode", &[]),
    ])
}

pub(crate) fn renewal_case(name: &str, message: &RenewalMessage) -> Result<Case, Failure> {
    let case = Case::accept(name);
    let case = match message {
        RenewalMessage::Renew(_) => case
            .with("message", "renew")
            .with("ticket", RENEWED_TICKET)
            .with("replaces", CURRENT_TICKET),
        RenewalMessage::Renewed { ticket_id, code } => case
            .with("message", "renewed")
            .with("ticket_id", &hex(&ticket_id.0))
            .with("code", code),
    };
    Ok(case.with("bytes", &hex(&message.encode()?)))
}
