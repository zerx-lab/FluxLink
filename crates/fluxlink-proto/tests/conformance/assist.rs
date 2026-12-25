//! The published cases of assisted fetching: requests, refusals, and the blocks of a file.

use std::ops::Range;

use bytes::Bytes;
use fluxlink_proto::assist::{
    FetchRequest, MAX_RESOURCE_BYTES, MAX_VERSION_BYTES, Refusal, RefusalCode, STATUS_BLOCKS,
};
use fluxlink_proto::blocks::{BlockHasher, BlockLayout, MAX_BLOCKS, MAX_FILE_BYTES};
use fluxlink_proto::registry::StreamKind;

use super::{content, content_of, replace, with_extra, without_last};
use crate::format::{Case, Failure, VectorFile, hex};

const MIB: u64 = 1 << 20;

/// Four blocks, the last one with a single byte.
const TOTAL_BYTES: u64 = 3 * MIB + 1;
/// A strong `ETag`, as docs/11 writes it into the version.
const VERSION: &[u8] = b"\x01\"v1\"";
const RESOURCE: &[u8] = b"https://dl.example.com/app.iso?sig=abc";

/// Offsets in a request, after the type byte.
const TOTAL: usize = 1;
const FIRST_BLOCK: usize = TOTAL + 8;
const BLOCK_COUNT: usize = FIRST_BLOCK + 4;
const VERSION_FIELD: usize = BLOCK_COUNT + 4;
const RESOURCE_FIELD: usize = VERSION_FIELD + 2 + VERSION.len();

pub(super) fn files() -> Result<Vec<VectorFile>, Failure> {
    Ok(vec![
        VectorFile {
            name: "fetch-request.txt",
            about: "Fetch streams of an ASSIST session: type byte and request.",
            cases: requests()?,
        },
        VectorFile {
            name: "fetch-refusal.txt",
            about: "Complete replies of a helper that serves nothing.",
            cases: refusals()?,
        },
        VectorFile {
            name: "file-blocks.txt",
            about: "Blocks of a file and their BLAKE3 chain values. Byte i of the file is i mod 251.",
            cases: blocks()?,
        },
    ])
}

fn refused(name: &str, refused_at: &str, bytes: &[u8]) -> Case {
    Case::reject(name, refused_at).with("bytes", &hex(bytes))
}

fn request(total_bytes: u64, blocks: Range<u32>) -> FetchRequest {
    FetchRequest {
        total_bytes,
        blocks,
        version: Bytes::from_static(VERSION),
        resource: Bytes::from_static(RESOURCE),
    }
}

fn open(request: &FetchRequest) -> Result<Vec<u8>, Failure> {
    Ok([[StreamKind::Fetch.as_u8()].as_slice(), &request.encode()?].concat())
}

pub(crate) fn request_case(name: &str, request: &FetchRequest) -> Result<Case, Failure> {
    Ok(Case::accept(name)
        .with("stream_kind", &StreamKind::Fetch.as_u8())
        .with("total_bytes", &request.total_bytes)
        .with("first_block", &request.blocks.start)
        .with("block_count", &request.blocks.len())
        .with("version", &hex(&request.version))
        .with("resource", &hex(&request.resource))
        .with("bytes", &hex(&open(request)?)))
}

fn requests() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    for (name, request) in [
        ("middle-blocks", request(TOTAL_BYTES, 1..3)),
        ("last-short-block", request(TOTAL_BYTES, 3..4)),
        (
            "smallest-request",
            FetchRequest {
                version: Bytes::new(),
                resource: Bytes::from_static(b"r"),
                ..request(1, 0..1)
            },
        ),
        // Blocks have 2 MiB here, so the file has only 32,769 of them.
        (
            "last-block-after-doubling",
            request(65_536 * MIB + 1, 32_768..32_769),
        ),
        (
            "largest-request",
            FetchRequest {
                version: vec![b'v'; MAX_VERSION_BYTES].into(),
                resource: vec![b'r'; MAX_RESOURCE_BYTES].into(),
                ..request(MAX_FILE_BYTES, 0..MAX_BLOCKS)
            },
        ),
    ] {
        cases.push(request_case(name, &request)?);
    }
    cases.extend(refused_numbers()?);
    cases.extend(refused_fields()?);

    let valid = open(&request(TOTAL_BYTES, 1..3))?;
    cases.push(refused("truncated", "request", without_last(&valid)?));
    cases.push(refused("trailing-byte", "request", &with_extra(&valid)));
    let fetch = StreamKind::Fetch.as_u8();
    cases.push(refused("request-missing", "request", &[fetch]));
    // The rest is a valid request, so only the type byte can cause the refusal.
    for (name, kind) in [
        ("kind-of-another-scope", StreamKind::Range.as_u8()),
        ("kind-invalid-00", 0x00),
        ("kind-never-assigned-e0", 0xE0),
        ("kind-never-assigned-fe", 0xFE),
        ("kind-invalid-ff", 0xFF),
    ] {
        cases.push(refused(
            name,
            "kind",
            &replace(&valid, 0, &[fetch], &[kind])?,
        ));
    }
    cases.push(refused("kind-missing", "kind", &[]));
    Ok(cases)
}

/// Requests with a file length or a block range that is not allowed.
fn refused_numbers() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    let valid = open(&request(TOTAL_BYTES, 0..1))?;
    for (name, total_bytes) in [("file-empty", 0), ("file-over-1-tib", MAX_FILE_BYTES + 1)] {
        let altered = replace(
            &valid,
            TOTAL,
            &TOTAL_BYTES.to_be_bytes(),
            &u64::to_be_bytes(total_bytes),
        )?;
        cases.push(refused(name, "request", &altered));
    }
    for (name, total_bytes, first, count) in [
        ("no-blocks", TOTAL_BYTES, 0, 0),
        ("range-beyond-file", TOTAL_BYTES, 3, 2),
        ("first-block-beyond-file", TOTAL_BYTES, 4, 1),
        ("block-index-overflow", TOTAL_BYTES, 1, u32::MAX),
        // Valid only for a receiver that forgets to double the block length.
        ("beyond-file-after-doubling", 65_536 * MIB + 1, 32_769, 1),
    ] {
        let valid = open(&request(total_bytes, 0..1))?;
        let altered = replace(&valid, FIRST_BLOCK, &[0; 4], &u32::to_be_bytes(first))?;
        let altered = replace(
            &altered,
            BLOCK_COUNT,
            &1_u32.to_be_bytes(),
            &u32::to_be_bytes(count),
        )?;
        cases.push(refused(name, "request", &altered));
    }
    Ok(cases)
}

/// Requests whose version or resource has a length that is not allowed or not true.
fn refused_fields() -> Result<Vec<Case>, Failure> {
    let valid = open(&request(TOTAL_BYTES, 1..3))?;
    let version = prefixed(VERSION)?;
    let resource = prefixed(RESOURCE)?;
    let altered = [
        (
            "version-over-512-bytes",
            replace(
                &valid,
                VERSION_FIELD,
                &version,
                &prefixed(&[b'v'; MAX_VERSION_BYTES + 1])?,
            )?,
        ),
        (
            "version-longer-than-message",
            replace(
                &valid,
                VERSION_FIELD,
                &u16::try_from(VERSION.len())?.to_be_bytes(),
                &u16::try_from(MAX_VERSION_BYTES)?.to_be_bytes(),
            )?,
        ),
        (
            "resource-empty",
            replace(&valid, RESOURCE_FIELD, &resource, &prefixed(&[])?)?,
        ),
        (
            "resource-over-8192-bytes",
            replace(
                &valid,
                RESOURCE_FIELD,
                &resource,
                &prefixed(&[b'r'; MAX_RESOURCE_BYTES + 1])?,
            )?,
        ),
    ];
    Ok(altered
        .iter()
        .map(|(name, bytes)| refused(name, "request", bytes))
        .collect())
}

fn prefixed(field: &[u8]) -> Result<Vec<u8>, Failure> {
    let len = u16::try_from(field.len())?;
    Ok([len.to_be_bytes().as_slice(), field].concat())
}

pub(crate) fn refusal_case(name: &str, refusal: Refusal) -> Case {
    let meaning = refusal
        .code
        .map_or_else(|| "unknown".to_owned(), |code| format!("{code:?}"));
    Case::accept(name)
        .with("code", &refusal.raw)
        .with("meaning", &meaning)
        .with("retry_after_secs", &refusal.retry_after_secs)
        .with("bytes", &hex(&refusal.encode()))
}

fn refusals() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    for (name, code, retry_after_secs) in [
        ("not-divisible", RefusalCode::NotDivisible, 0),
        ("changed", RefusalCode::Changed, 0),
        ("origin-denied", RefusalCode::OriginDenied, 0),
        ("origin-busy", RefusalCode::OriginBusy, 120),
        ("origin-unreachable", RefusalCode::OriginUnreachable, 30),
        ("busy", RefusalCode::Busy, 5),
        ("policy", RefusalCode::Policy, 0),
        ("quota", RefusalCode::Quota, u32::MAX),
    ] {
        cases.push(refusal_case(name, Refusal::new(code, retry_after_secs)));
    }
    for (name, raw) in [("unknown-code-9", 9), ("unknown-code-255", u8::MAX)] {
        let refusal = Refusal {
            code: None,
            raw,
            retry_after_secs: 60,
        };
        cases.push(refusal_case(name, refusal));
    }

    let valid = Refusal::new(RefusalCode::OriginBusy, 120).encode();
    let busy = [RefusalCode::OriginBusy.as_u8()];
    cases.push(refused("empty-reply", "response", &[]));
    cases.push(refused("delay-missing", "response", &busy));
    cases.push(refused("truncated", "response", without_last(&valid)?));
    cases.push(refused("trailing-byte", "response", &with_extra(&valid)));
    // This status announces blocks, so the delay would be file content.
    let status_zero = replace(&valid, 0, &busy, &[STATUS_BLOCKS])?;
    cases.push(refused("status-zero", "response", &status_zero));
    Ok(cases)
}

/// Only the block boundaries, for files too long to be hashed in a test.
pub(crate) fn layout_case(name: &str, total_bytes: u64) -> Result<Case, Failure> {
    let layout = BlockLayout::new(total_bytes)?;
    let last = layout
        .count()
        .checked_sub(1)
        .and_then(|last| layout.span(last))
        .ok_or("a file has at least one block")?;
    Ok(Case::accept(name)
        .with("total_bytes", &total_bytes)
        .with("block_len", &layout.block_len())
        .with("block_count", &layout.count())
        .with("last_block_len", &(last.end - last.start)))
}

pub(crate) fn hashed_case(name: &str, total_bytes: u64) -> Result<Case, Failure> {
    let layout = BlockLayout::new(total_bytes)?;
    let file = content(total_bytes)?;
    let mut case = layout_case(name, total_bytes)?;
    for (block, bytes) in (0..).zip(file.chunks(usize::try_from(layout.block_len())?)) {
        let mut hasher = BlockHasher::new(&layout, block)?;
        hasher.update(bytes);
        case = case.with(&format!("chain_{block}"), &hex(hasher.finish()?.as_bytes()));
    }
    // Hashed as a whole. The test proves that the chain values merge into the same root.
    Ok(case.with(
        "root_hash",
        &hex(&content_of(total_bytes)?.blake3_root_hash),
    ))
}

fn blocks() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    for (name, total_bytes) in [
        ("one-byte", 1),
        ("one-full-block", MIB),
        ("one-byte-over-a-block", MIB + 1),
        ("three-full-blocks", 3 * MIB),
        ("six-blocks-with-short-tail", 5 * MIB + 7),
    ] {
        cases.push(hashed_case(name, total_bytes)?);
    }
    for (name, total_bytes) in [
        ("longest-file-with-1-mib-blocks", 65_536 * MIB),
        ("shortest-file-with-2-mib-blocks", 65_536 * MIB + 1),
        ("longest-file-with-2-mib-blocks", 131_072 * MIB),
        ("shortest-file-with-4-mib-blocks", 131_072 * MIB + 1),
        ("shortest-file-with-8-mib-blocks", 262_144 * MIB + 1),
        ("shortest-file-with-16-mib-blocks", 524_288 * MIB + 1),
        ("longest-file", MAX_FILE_BYTES),
    ] {
        cases.push(layout_case(name, total_bytes)?);
    }
    Ok(cases)
}
