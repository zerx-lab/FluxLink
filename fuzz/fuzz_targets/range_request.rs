#![no_main]
//! `RangeRequest` and `ContentId`: canonical wire form and response bounds.

use fluxlink_proto::control::{CONTENT_ID_WIRE_LEN, ContentId};
use fluxlink_xfer::{CHUNK_GROUP_SIZE_BYTES, MAX_RANGE_GROUPS, RangeRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match ContentId::decode(data) {
        Ok(id) => assert_eq!(id.encode(), data),
        Err(_) => assert_ne!(data.len(), CONTENT_ID_WIRE_LEN),
    }

    let Ok(request) = RangeRequest::decode(data) else {
        return;
    };
    assert_eq!(request.encode(), data, "two encodings of one request");
    assert!(!request.omit_proof, "a request may not waive the proof");

    let total = request.content_id.total_bytes;
    let range = request.byte_range().expect("decode checks the range");
    let len = range.end - range.start;
    assert!(range.start < range.end && range.end <= total);
    assert_eq!(range.start % CHUNK_GROUP_SIZE_BYTES, 0);
    assert!(range.end == total || range.end % CHUNK_GROUP_SIZE_BYTES == 0);
    assert_eq!(
        len.div_ceil(CHUNK_GROUP_SIZE_BYTES),
        u64::from(request.group_count)
    );

    let bound = request.max_response_bytes().expect("a valid range") as u64;
    let max_payload = u64::from(MAX_RANGE_GROUPS) * CHUNK_GROUP_SIZE_BYTES;
    assert!(bound >= len && bound <= max_payload + 64 * 1024);
});
