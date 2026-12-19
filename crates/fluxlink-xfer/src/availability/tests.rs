use std::error::Error;
use std::slice;

use bytes::{BufMut, BytesMut};
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::ContentBinding;

use super::{AvailabilityError, ENTRY_LEN, HEADER_LEN, MAX_RANGES, decode, encode};
use crate::{CHUNK_GROUP_SIZE_BYTES, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, XferError};

fn binding(total_bytes: u64) -> ContentBinding {
    ContentBinding {
        content_id: ContentId {
            blake3_root_hash: [73; 32],
            total_bytes,
        },
        mapping_id: [31; 16],
    }
}

#[test]
fn missed_pages_do_not_block_replacement_or_withdrawal() -> Result<(), Box<dyn Error>> {
    let width = u64::from(MAX_RANGE_GROUPS);
    let end = width * 2 + 1;
    let key = binding((end + 5) * CHUNK_GROUP_SIZE_BYTES + 1);
    let spans = [0..end, end + 1..end + 3, end + 5..end + 6];
    let mtu = HEADER_LEN + 2 * ENTRY_LEN + 1;
    let first = encode(key, 0, &spans, mtu)?;
    let window = decode(&first, key, None)?.ok_or("missing first window")?;
    assert_eq!(window.sequence, 0);
    assert_eq!(window.ranges, [0..width, width..width * 2]);
    assert!(first.len() <= mtu);
    assert_eq!(decode(&first, key, Some(0))?, None);

    let last = encode(key, 2, &spans, mtu)?;
    let latest = decode(&last, key, Some(0))?.ok_or("missing short final group")?;
    assert_eq!(latest.sequence, 2);
    assert_eq!(
        latest.ranges.as_slice(),
        slice::from_ref(&(end + 5..end + 6))
    );
    let delayed = encode(key, 1, &spans, mtu)?;
    assert_eq!(decode(&delayed, key, Some(latest.sequence))?, None);
    let refreshed = encode(key, 4, &spans, mtu)?;
    let middle = decode(&refreshed, key, Some(latest.sequence))?.ok_or("missing refresh")?;
    assert_eq!(middle.ranges, [width * 2..end, end + 1..end + 3]);

    let withdrawal = encode(key, u64::MAX, &[], HEADER_LEN)?;
    let empty = decode(&withdrawal, key, Some(middle.sequence))?.ok_or("missing withdrawal")?;
    assert_eq!(empty.ranges, []);
    assert_eq!(decode(&first, key, Some(empty.sequence))?, None);
    Ok(())
}

#[test]
fn rotating_window_respects_both_wire_cap_and_current_mtu() -> Result<(), Box<dyn Error>> {
    let key = binding(MAX_CONTENT_BYTES);
    let groups = MAX_CONTENT_BYTES / CHUNK_GROUP_SIZE_BYTES;
    let span = 0..groups;
    let spans = slice::from_ref(&span);
    let full = encode(key, 0, spans, usize::MAX)?;
    let window = decode(&full, key, None)?.ok_or("no bounded window")?;
    assert_eq!(window.ranges.len(), MAX_RANGES);
    assert_eq!(full.len(), HEADER_LEN + MAX_RANGES * ENTRY_LEN);

    let width = u64::from(MAX_RANGE_GROUPS);
    let mtu = HEADER_LEN + ENTRY_LEN;
    let packet = encode(key, groups / width - 1, spans, mtu)?;
    let tail = decode(&packet, key, Some(0))?.ok_or("no final window")?;
    assert_eq!(
        tail.ranges.as_slice(),
        slice::from_ref(&(groups - width..groups))
    );
    assert!(matches!(
        encode(key, 1, spans, mtu - 1),
        Err(AvailabilityError::NoCapacity)
    ));
    assert!(matches!(
        encode(key, 2, &[], HEADER_LEN - 1),
        Err(AvailabilityError::NoCapacity)
    ));
    Ok(())
}

#[test]
fn identical_groups_do_not_transfer_between_bindings() -> Result<(), Box<dyn Error>> {
    let key = binding(1);
    let packet = encode(key, 0, slice::from_ref(&(0..1)), 1200)?;
    let other_mapping = ContentBinding {
        mapping_id: [32; 16],
        ..key
    };
    let mut other_root = key;
    other_root.content_id.blake3_root_hash = [74; 32];
    for other in [binding(2), other_mapping, other_root] {
        assert!(matches!(
            decode(&packet, other, None),
            Err(AvailabilityError::Xfer(XferError::BindingMismatch))
        ));
    }
    Ok(())
}

// Construct wire entries directly so the local seed's canonicalization cannot
// prevent the decoder from seeing malformed claims.
fn wire(key: ContentBinding, count: u8, entries: &[(u64, u32)]) -> BytesMut {
    let mut data = BytesMut::new();
    data.put_slice(b"FLA1");
    data.put_slice(&key.content_id.encode());
    data.put_slice(&key.mapping_id);
    data.put_u64(9);
    data.put_u8(count);
    for &(start, groups) in entries {
        data.put_u64(start);
        data.put_u32(groups);
    }
    data
}

#[test]
fn rejects_noncanonical_and_unrequestable_claims() -> Result<(), Box<dyn Error>> {
    let key = binding(CHUNK_GROUP_SIZE_BYTES * 1024);
    for entries in [
        [(0, 2), (0, 2)],
        [(0, 2), (1, 2)],
        [(8, 2), (0, 2)],
        [(0, 1), (1, 0)],
        [(0, 1), (1, MAX_RANGE_GROUPS + 1)],
        [(0, 1), (1023, 2)],
        [(0, 1), (u64::MAX, 1)],
    ] {
        let data = wire(key, 2, &entries);
        assert!(matches!(
            decode(&data, key, None),
            Err(AvailabilityError::Malformed)
        ));
    }
    let oversized = binding(MAX_CONTENT_BYTES + 1);
    let data = wire(oversized, 1, &[(0, 1)]);
    assert!(matches!(
        decode(&data, oversized, None),
        Err(AvailabilityError::Malformed)
    ));
    let zero = binding(0);
    assert!(matches!(
        decode(&wire(zero, 1, &[(0, 1)]), zero, None),
        Err(AvailabilityError::Malformed)
    ));
    let valid =
        decode(&wire(key, 2, &[(0, 1), (1023, 1)]), key, None)?.ok_or("valid claims rejected")?;
    assert_eq!(valid.ranges, [0..1, 1023..1024]);
    Ok(())
}

#[test]
fn rejects_wrong_tag_short_or_trailing_data_and_oversized_frames() -> Result<(), Box<dyn Error>> {
    let key = binding(1024 * CHUNK_GROUP_SIZE_BYTES);
    let mut data = wire(key, 1, &[(0, 1)]);
    for len in 0..data.len() {
        let prefix = data.get(..len).ok_or("invalid prefix")?;
        assert!(matches!(
            decode(prefix, key, None),
            Err(AvailabilityError::Malformed)
        ));
    }
    data.put_u8(0);
    assert!(matches!(
        decode(&data, key, None),
        Err(AvailabilityError::Malformed)
    ));
    let mut wrong_tag = wire(key, 0, &[]);
    *wrong_tag.first_mut().ok_or("missing tag")? = 0;
    assert!(matches!(
        decode(&wrong_tag, key, None),
        Err(AvailabilityError::Malformed)
    ));
    let count = u8::try_from(MAX_RANGES + 1)?;
    let entries: Vec<_> = (0..count).map(|index| (u64::from(index) * 2, 1)).collect();
    let oversized = wire(key, count, &entries);
    assert!(matches!(
        decode(&oversized, key, None),
        Err(AvailabilityError::Malformed)
    ));
    assert!(matches!(
        decode(&wire(key, u8::MAX, &[]), key, None),
        Err(AvailabilityError::Malformed)
    ));
    Ok(())
}
