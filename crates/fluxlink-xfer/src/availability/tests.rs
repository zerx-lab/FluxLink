use std::error::Error;
use std::ops::Range;
use std::slice;

use bytes::{BufMut, BytesMut};
use fluxlink_proto::control::ContentId;
use fluxlink_proto::ticket::ContentBinding;

use super::{Availability, AvailabilityError, ENTRY_LEN, HEADER_LEN, MAX_RANGES, page};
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

/// What the peer reads from one announcement, without any earlier one.
fn announced(
    key: ContentBinding,
    sequence: u64,
    spans: &[Range<u64>],
    mtu: usize,
) -> Result<Vec<Range<u64>>, AvailabilityError> {
    let packet = page(sequence, spans, mtu)?.encode(key)?;
    assert!(packet.len() <= mtu);
    let window = Availability::decode(&packet, key)?;
    assert_eq!(window.sequence, sequence);
    Ok(window.ranges)
}

#[test]
fn missed_pages_do_not_block_replacement_or_withdrawal() -> Result<(), Box<dyn Error>> {
    let width = u64::from(MAX_RANGE_GROUPS);
    let end = width * 2 + 1;
    let key = binding((end + 5) * CHUNK_GROUP_SIZE_BYTES + 1);
    let spans = [0..end, end + 1..end + 3, end + 5..end + 6];
    let mtu = HEADER_LEN + 2 * ENTRY_LEN + 1;
    let first = [0..width, width..width * 2];
    let middle = [width * 2..end, end + 1..end + 3];
    let last = slice::from_ref(&(end + 5..end + 6)).to_vec();

    assert_eq!(announced(key, 0, &spans, mtu)?, first);
    assert_eq!(announced(key, 1, &spans, mtu)?, middle);
    assert_eq!(announced(key, 2, &spans, mtu)?, last);
    assert_eq!(announced(key, 4, &spans, mtu)?, middle);
    assert_eq!(announced(key, u64::MAX, &[], HEADER_LEN)?, []);
    Ok(())
}

#[test]
fn rotating_window_respects_both_wire_cap_and_current_mtu() -> Result<(), Box<dyn Error>> {
    let key = binding(MAX_CONTENT_BYTES);
    let groups = MAX_CONTENT_BYTES / CHUNK_GROUP_SIZE_BYTES;
    let span = 0..groups;
    let spans = slice::from_ref(&span);
    assert_eq!(announced(key, 0, spans, usize::MAX)?.len(), MAX_RANGES);

    let width = u64::from(MAX_RANGE_GROUPS);
    let mtu = HEADER_LEN + ENTRY_LEN;
    assert_eq!(
        announced(key, groups / width - 1, spans, mtu)?,
        slice::from_ref(&(groups - width..groups))
    );
    assert!(matches!(
        page(1, spans, mtu - 1),
        Err(AvailabilityError::NoCapacity)
    ));
    assert!(matches!(
        page(2, &[], HEADER_LEN - 1),
        Err(AvailabilityError::NoCapacity)
    ));
    Ok(())
}

#[test]
fn identical_groups_do_not_transfer_between_bindings() -> Result<(), Box<dyn Error>> {
    let key = binding(1);
    let packet = page(0, slice::from_ref(&(0..1)), 1200)?.encode(key)?;
    let other_mapping = ContentBinding {
        mapping_id: [32; 16],
        ..key
    };
    let mut other_root = key;
    other_root.content_id.blake3_root_hash = [74; 32];
    for other in [binding(2), other_mapping, other_root] {
        assert!(matches!(
            Availability::decode(&packet, other),
            Err(AvailabilityError::Xfer(XferError::BindingMismatch))
        ));
    }
    Ok(())
}

// Construct wire entries directly so that the encoder's own checks cannot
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

/// The same claims as in [`wire`], for the encoder.
fn window(entries: &[(u64, u32)]) -> Availability {
    let ranges = entries
        .iter()
        .map(|&(start, groups)| start..start.saturating_add(u64::from(groups)));
    Availability {
        sequence: 9,
        ranges: ranges.collect(),
    }
}

fn malformed<T>(result: &Result<T, AvailabilityError>) -> bool {
    matches!(result, Err(AvailabilityError::Malformed))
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
        let read = Availability::decode(&wire(key, 2, &entries), key);
        assert!(malformed(&read), "{entries:?}: {read:?}");
        let written = window(&entries).encode(key);
        assert!(malformed(&written), "{entries:?}: {written:?}");
    }
    for key in [binding(MAX_CONTENT_BYTES + 1), binding(0)] {
        let entry = [(0, 1)];
        assert!(malformed(&Availability::decode(&wire(key, 1, &entry), key)));
        assert!(malformed(&window(&entry).encode(key)));
    }
    // Touching ranges and the last group are valid.
    let entries = [(0, 1), (1, 1), (1023, 1)];
    let packet = wire(key, 3, &entries);
    assert_eq!(Availability::decode(&packet, key)?, window(&entries));
    assert_eq!(window(&entries).encode(key)?, packet);
    Ok(())
}

#[test]
fn rejects_wrong_tag_short_or_trailing_data_and_oversized_frames() -> Result<(), Box<dyn Error>> {
    let key = binding(1024 * CHUNK_GROUP_SIZE_BYTES);
    let mut data = wire(key, 1, &[(0, 1)]);
    for len in 0..data.len() {
        let prefix = data.get(..len).ok_or("invalid prefix")?;
        assert!(malformed(&Availability::decode(prefix, key)));
    }
    data.put_u8(0);
    assert!(malformed(&Availability::decode(&data, key)));
    let mut wrong_tag = wire(key, 0, &[]);
    *wrong_tag.first_mut().ok_or("missing tag")? = 0;
    assert!(malformed(&Availability::decode(&wrong_tag, key)));
    let count = u8::try_from(MAX_RANGES + 1)?;
    let entries: Vec<_> = (0..count).map(|index| (u64::from(index) * 2, 1)).collect();
    assert!(malformed(&Availability::decode(
        &wire(key, count, &entries),
        key
    )));
    assert!(malformed(&window(&entries).encode(key)));
    assert!(malformed(&Availability::decode(
        &wire(key, u8::MAX, &[]),
        key
    )));
    Ok(())
}
