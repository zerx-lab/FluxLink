#![no_main]
//! Bao range responses: the honest response is the only accepted one.
//!
//! Input: content, first group, group count, proof index damage, then four-byte edits of the
//! honest response `[kind, position (2 bytes), value]`. Random bytes almost never form a hash
//! tree, so the fuzzer edits a valid one instead.

use std::sync::LazyLock;

use fluxlink_proto::control::ContentId;
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, RangeRequest, XferError, compute_outboard, decode_and_verify_range,
    encode_validated_range, import_outboard,
};
use libfuzzer_sys::fuzz_target;

/// Below, at and above the borders of a chunk, a group and a tree level.
const SIZES: [usize; 6] = [1, 1024, 16_384, 16_385, 50_000, 98_305];

struct Content {
    data: Vec<u8>,
    id: ContentId,
    index: Vec<u8>,
}

static CONTENTS: LazyLock<Vec<Content>> = LazyLock::new(|| {
    SIZES
        .iter()
        .map(|&len| {
            let data: Vec<u8> = (0..len).map(|at| (at % 251) as u8).collect();
            let (id, outboard) = compute_outboard(&data).expect("in-memory content");
            Content {
                data,
                id,
                index: outboard.data,
            }
        })
        .collect()
});

impl Content {
    fn request(&self, start: u8, count: u8) -> RangeRequest {
        let groups = self.id.total_bytes.div_ceil(CHUNK_GROUP_SIZE_BYTES);
        let start_group = u64::from(start) % groups;
        let group_count = 1 + u64::from(count) % (groups - start_group);
        RangeRequest {
            content_id: self.id,
            start_group,
            group_count: u32::try_from(group_count).expect("few groups"),
            omit_proof: false,
        }
    }

    fn respond(&self, request: &RangeRequest, index: Vec<u8>) -> Result<Vec<u8>, XferError> {
        let outboard = import_outboard(self.id, index)?;
        encode_validated_range(&self.data, &outboard, request).map(|bytes| bytes.to_vec())
    }
}

fuzz_target!(|data: &[u8]| {
    let Some((&[content, start, count, damage], edits)) = data.split_first_chunk::<4>() else {
        return;
    };
    let content = &CONTENTS[usize::from(content) % SIZES.len()];
    let request = content.request(start, count);
    let range = request.byte_range().expect("a range inside the content");
    let expected = &content.data[range.start as usize..range.end as usize];
    let honest = content
        .respond(&request, content.index.clone())
        .expect("honest seeder");
    assert!(honest.len() <= request.max_response_bytes().expect("a valid range"));

    // A damaged proof index is either unused by this range or stops the upload.
    if damage != 0 && !content.index.is_empty() {
        let mut index = content.index.clone();
        let at = usize::from(damage) % index.len();
        index[at] ^= damage;
        match content.respond(&request, index) {
            Ok(response) => assert_eq!(response, honest),
            Err(error) => assert_eq!(error, XferError::LocalDataChanged),
        }
    }

    let mut response = honest.clone();
    for (edit, tail) in edits
        .as_chunks::<4>()
        .0
        .iter()
        .zip(
            (4..)
                .step_by(4)
                .map(|at| edits.get(at..).unwrap_or_default()),
        )
        .take(8)
    {
        let [kind, high, low, value] = *edit;
        let position = usize::from(u16::from_be_bytes([high, low]));
        let at = (position * response.len()) >> 16;
        match kind % 7 {
            0 => {
                if let Some(byte) = response.get_mut(at) {
                    *byte ^= value;
                }
            }
            1 => response.truncate(at),
            2 => response.extend(std::iter::repeat_n(value, 1 + position % 64)),
            3 => {
                if at < response.len() {
                    response.remove(at);
                }
            }
            4 => response.insert(at, value),
            // A valid response to another request for the same content.
            5 => {
                response = content
                    .respond(&content.request(high, low), content.index.clone())
                    .expect("honest seeder");
            }
            _ => {
                response = tail.to_vec();
                break;
            }
        }
    }

    let accepted = decode_and_verify_range(&response, &request);
    if response == honest {
        assert_eq!(accepted.as_deref(), Ok(expected));
    } else {
        assert!(accepted.is_err(), "accepted a changed response");
    }

    // The streaming reader agrees, and stages nothing but verified leading bytes.
    let mut staged = Vec::new();
    let streamed =
        fluxlink_xfer::merkle::verify_range_reader(response.as_slice(), &request, |leaf| {
            staged.extend_from_slice(leaf);
            Ok(())
        });
    assert_eq!(streamed.is_ok(), accepted.is_ok());
    assert!(expected.starts_with(&staged), "staged unverified bytes");
});
