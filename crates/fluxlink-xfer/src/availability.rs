//! Lossy P2SP availability hints. Reserve the session's DATAGRAM channel for this
//! protocol and use one reader per direction. Range requests still use streams.
//!
//! Send after commits and periodically with increasing sequence numbers, starting
//! at zero. One datagram replaces the entire previous window, including when empty.
//! For large snapshots successive numbers rotate through ordered, MTU-sized pages;
//! never merge pages, wait for gaps, or retransmit history. New commits or a new
//! MTU can change the page boundaries. Duplicate and older numbers do not refresh
//! freshness. Keep the high-water mark even after expiring a window; reset it only
//! on a new session. Start a new session instead of wrapping the sequence number.
//!
//! Set a local refresh deadline around [`receive`]. On expiry, disconnect, or an
//! unavailable range, drop the hint and try another peer or the origin. A hint
//! cannot authorize an upload, establish progress, or replace Bao verification.

use std::ops::Range;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use fluxlink_path::native::{NativeError, NativeSession, SessionTicket};
use fluxlink_proto::control::CONTENT_ID_WIRE_LEN;
use fluxlink_proto::ticket::ContentBinding;

use crate::{CHUNK_GROUP_SIZE_BYTES, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, PartialSeed, XferError};

// Big endian: versioned tag, content ID, mapping ID, sequence, count, then
// count × (start group: u64, group count: u32). There is no continuation state.
const MAGIC: &[u8; 4] = b"FLA1";
const HEADER_LEN: usize = MAGIC.len() + CONTENT_ID_WIRE_LEN + 16 + 8 + 1;
const ENTRY_LEN: usize = 8 + 4;
const MAX_RANGES: usize = 64;
const MAX_STALE: usize = 16;
const P2SP_SCOPE: u16 = 1;

/// One untrusted scheduling window for the requested session and binding.
#[derive(Debug, PartialEq, Eq)]
pub struct Availability {
    pub sequence: u64,
    /// Sorted, disjoint half-open 16 KiB group ranges. Each fits one range request.
    pub ranges: Vec<Range<u64>>,
}

#[derive(Debug, thiserror::Error)]
pub enum AvailabilityError {
    #[error(transparent)]
    Native(#[from] NativeError),
    #[error(transparent)]
    Xfer(#[from] XferError),
    #[error("DATAGRAM unavailable or too small for an availability window")]
    NoCapacity,
    #[error("malformed availability window")]
    Malformed,
    #[error("too many stale availability windows")]
    StaleFlood,
}

fn authorize(
    session: &NativeSession,
    binding: ContentBinding,
) -> Result<SessionTicket, AvailabilityError> {
    let ticket = session.ticket()?;
    if ticket.payload.app_scope != P2SP_SCOPE {
        return Err(XferError::PolicyDenied.into());
    }
    if ticket.payload.binding != Some(binding) {
        return Err(XferError::BindingMismatch.into());
    }
    Ok(ticket)
}

/// Queue one best-effort window, not an acknowledgment. The local seed checks
/// policy and staging metadata synchronously. Recompute on every refresh.
pub fn announce(
    session: &NativeSession,
    seed: &PartialSeed<'_>,
    sequence: u64,
) -> Result<(), AvailabilityError> {
    let binding = seed.binding();
    seed.check_upload(Some(&*authorize(session, binding)?))?;
    let mtu = session
        .max_datagram_size()
        .ok_or(AvailabilityError::NoCapacity)?;
    let packet = encode(binding, sequence, &seed.available()?, mtu)?;
    seed.check_upload(Some(&*session.ticket()?))?;
    session.send_datagram(packet)?;
    Ok(())
}

/// Wait for one snapshot newer than `after` (`None` for the first). Discard up
/// to 16 stale datagrams per call to bound work under a duplicate flood. Invalid
/// frames return an error without advancing the caller's high-water mark.
pub async fn receive(
    session: &NativeSession,
    binding: ContentBinding,
    after: Option<u64>,
) -> Result<Availability, AvailabilityError> {
    authorize(session, binding)?;
    for _ in 0..MAX_STALE {
        let packet = session.read_datagram().await?;
        if let Some(window) = decode(&packet, binding, after)? {
            return Ok(window);
        }
    }
    Err(AvailabilityError::StaleFlood)
}

fn pieces(span: &Range<u64>) -> u64 {
    span.end
        .saturating_sub(span.start)
        .div_ceil(u64::from(MAX_RANGE_GROUPS))
}

// Only PartialSeed's ordered, coalesced spans reach this encoder. Skip whole
// spans arithmetically: a single span can represent billions of range requests.
fn encode(
    binding: ContentBinding,
    sequence: u64,
    spans: &[Range<u64>],
    mtu: usize,
) -> Result<Bytes, AvailabilityError> {
    let budget = mtu
        .checked_sub(HEADER_LEN)
        .ok_or(AvailabilityError::NoCapacity)?;
    let capacity = (budget / ENTRY_LEN).min(MAX_RANGES);
    if capacity == 0 && !spans.is_empty() {
        return Err(AvailabilityError::NoCapacity);
    }
    let width = u64::try_from(capacity.max(1)).map_err(|_| AvailabilityError::NoCapacity)?;
    let total = spans.iter().map(pieces).fold(0, u64::saturating_add);
    let page = sequence % total.div_ceil(width).max(1);
    let mut skip = page.saturating_mul(width);
    let count = u8::try_from(total.saturating_sub(skip).min(width))
        .map_err(|_| AvailabilityError::NoCapacity)?;
    let mut packet = BytesMut::with_capacity(HEADER_LEN + usize::from(count) * ENTRY_LEN);
    packet.put_slice(MAGIC);
    packet.put_slice(&binding.content_id.encode());
    packet.put_slice(&binding.mapping_id);
    packet.put_u64(sequence);
    packet.put_u8(count);

    let mut left = count;
    for span in spans {
        let parts = pieces(span);
        let first = skip.min(parts);
        skip = skip.saturating_sub(first);
        for part in first..parts {
            let start = span
                .start
                .saturating_add(part.saturating_mul(u64::from(MAX_RANGE_GROUPS)));
            let groups = span
                .end
                .saturating_sub(start)
                .min(u64::from(MAX_RANGE_GROUPS));
            packet.put_u64(start);
            packet.put_u32(u32::try_from(groups).map_err(|_| AvailabilityError::Malformed)?);
            left = left.saturating_sub(1);
            if left == 0 {
                return Ok(packet.freeze());
            }
        }
    }
    Ok(packet.freeze())
}

fn decode(
    packet: &[u8],
    binding: ContentBinding,
    after: Option<u64>,
) -> Result<Option<Availability>, AvailabilityError> {
    use AvailabilityError::Malformed;

    if !(HEADER_LEN..=HEADER_LEN + MAX_RANGES * ENTRY_LEN).contains(&packet.len())
        || binding.content_id.total_bytes > MAX_CONTENT_BYTES
    {
        return Err(Malformed);
    }
    let mut data = packet
        .strip_prefix(MAGIC)
        .ok_or(Malformed)?
        .strip_prefix(&binding.content_id.encode())
        .and_then(|tail| tail.strip_prefix(&binding.mapping_id))
        .ok_or(XferError::BindingMismatch)?;
    let sequence = data.try_get_u64().map_err(|_| Malformed)?;
    let count = usize::from(data.try_get_u8().map_err(|_| Malformed)?);
    if data.len() != count * ENTRY_LEN {
        return Err(Malformed);
    }
    if after.is_some_and(|last| sequence <= last) {
        return Ok(None);
    }

    let limit = binding
        .content_id
        .total_bytes
        .div_ceil(CHUNK_GROUP_SIZE_BYTES);
    let mut ranges = Vec::with_capacity(count);
    let mut previous_end = 0;
    for _ in 0..count {
        let start = data.try_get_u64().map_err(|_| Malformed)?;
        let groups = data.try_get_u32().map_err(|_| Malformed)?;
        let end = start.checked_add(u64::from(groups)).ok_or(Malformed)?;
        if !(1..=MAX_RANGE_GROUPS).contains(&groups) || start < previous_end || end > limit {
            return Err(Malformed);
        }
        ranges.push(start..end);
        previous_end = end;
    }
    Ok(Some(Availability { sequence, ranges }))
}

#[cfg(test)]
mod tests;
