//! Lossy P2SP availability hints. [`Exchange::announce`](crate::swarm::Exchange::announce)
//! sends them and [`Swarm::follow`](crate::swarm::Swarm::follow) reads them. The session's
//! DATAGRAM channel carries nothing else. Range requests use streams.
//!
//! Send after commits and periodically with increasing sequence numbers, starting
//! at zero. One datagram replaces the entire previous window, including when empty.
//! For large snapshots successive numbers rotate through ordered, MTU-sized pages;
//! never merge pages, wait for gaps, or retransmit history. New commits or a new
//! MTU can change the page boundaries. Duplicate and older numbers do not refresh
//! freshness. Keep the high-water mark even after expiring a window; reset it only
//! on a new session. Start a new session instead of wrapping the sequence number.
//!
//! On expiry, disconnect, or an unavailable range, the scheduler drops the hint and
//! tries another peer or the origin. A hint cannot authorize an upload, establish
//! progress, or replace Bao verification.

use std::ops::Range;

use bytes::{Buf, BufMut, Bytes, BytesMut};
use fluxlink_path::native::{Content, NativeError};
use fluxlink_proto::control::CONTENT_ID_WIRE_LEN;
use fluxlink_proto::ticket::ContentBinding;

use crate::{CHUNK_GROUP_SIZE_BYTES, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, PartialSeed, XferError};

// Big endian: versioned tag, content ID, mapping ID, sequence, count, then
// count × (start group: u64, group count: u32). There is no continuation state.
const MAGIC: &[u8; 4] = b"FLA1";
const HEADER_LEN: usize = MAGIC.len() + CONTENT_ID_WIRE_LEN + 16 + 8 + 1;
const ENTRY_LEN: usize = 8 + 4;
const MAX_RANGES: usize = 64;
const MAX_SKIPPED: usize = 16;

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
}

impl Availability {
    /// The datagram that announces this window of `binding`.
    pub fn encode(&self, binding: ContentBinding) -> Result<Bytes, AvailabilityError> {
        use AvailabilityError::Malformed;

        self.check(binding)?;
        let count = u8::try_from(self.ranges.len()).map_err(|_| Malformed)?;
        let mut packet = BytesMut::with_capacity(HEADER_LEN + self.ranges.len() * ENTRY_LEN);
        packet.put_slice(MAGIC);
        packet.put_slice(&binding.content_id.encode());
        packet.put_slice(&binding.mapping_id);
        packet.put_u64(self.sequence);
        packet.put_u8(count);
        for range in &self.ranges {
            let groups = range.end.saturating_sub(range.start);
            packet.put_u64(range.start);
            packet.put_u32(u32::try_from(groups).map_err(|_| Malformed)?);
        }
        Ok(packet.freeze())
    }

    /// Reads a datagram of a session that may only carry `binding`.
    pub fn decode(packet: &[u8], binding: ContentBinding) -> Result<Self, AvailabilityError> {
        use AvailabilityError::Malformed;

        if !(HEADER_LEN..=HEADER_LEN + MAX_RANGES * ENTRY_LEN).contains(&packet.len()) {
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
        let mut ranges = Vec::with_capacity(count);
        for _ in 0..count {
            let start = data.try_get_u64().map_err(|_| Malformed)?;
            let groups = data.try_get_u32().map_err(|_| Malformed)?;
            let end = start.checked_add(u64::from(groups)).ok_or(Malformed)?;
            ranges.push(start..end);
        }
        let window = Self { sequence, ranges };
        window.check(binding)?;
        Ok(window)
    }

    /// The rules for the ranges, the same at both ends. Ranges may touch.
    fn check(&self, binding: ContentBinding) -> Result<(), AvailabilityError> {
        let size = binding.content_id.total_bytes;
        let mut end = 0;
        let requestable = self.ranges.iter().all(|range| {
            let groups = range.end.saturating_sub(range.start);
            let fits = range.start >= end && (1..=u64::from(MAX_RANGE_GROUPS)).contains(&groups);
            end = range.end;
            fits
        });
        if !requestable
            || self.ranges.len() > MAX_RANGES
            || end > size.div_ceil(CHUNK_GROUP_SIZE_BYTES)
            || size > MAX_CONTENT_BYTES
        {
            return Err(AvailabilityError::Malformed);
        }
        Ok(())
    }
}

/// Queue one best-effort window, not an acknowledgment. The local seed checks
/// policy and staging metadata synchronously. Recompute on every refresh.
pub(crate) fn announce(
    content: &Content<'_>,
    seed: &PartialSeed<'_>,
    sequence: u64,
) -> Result<(), AvailabilityError> {
    let session = content.session();
    let binding = seed.binding();
    let ticket = session.ticket()?;
    if binding != content.binding() {
        return Err(XferError::BindingMismatch.into());
    }
    seed.check_upload(Some(&*ticket))?;
    let mtu = session
        .max_datagram_size()
        .ok_or(AvailabilityError::NoCapacity)?;
    let packet = page(sequence, &seed.available()?, mtu)?.encode(binding)?;
    seed.check_upload(Some(&*session.ticket()?))?;
    content.send_datagram(packet)?;
    Ok(())
}

/// Wait for one window newer than `after` (`None` for the first). Stale and unreadable
/// datagrams are skipped. `None` after 16 of them bounds the work of one call under a
/// flood. Only the end of the session is an error.
pub(crate) async fn receive(
    content: &Content<'_>,
    after: Option<u64>,
) -> Result<Option<Availability>, NativeError> {
    for _ in 0..MAX_SKIPPED {
        let packet = content.read_datagram().await?;
        if let Ok(window) = Availability::decode(&packet, content.binding())
            && after.is_none_or(|last| window.sequence > last)
        {
            return Ok(Some(window));
        }
    }
    Ok(None)
}

fn pieces(span: &Range<u64>) -> u64 {
    span.end
        .saturating_sub(span.start)
        .div_ceil(u64::from(MAX_RANGE_GROUPS))
}

/// The page of `spans` whose turn it is, as large as a datagram of `mtu` bytes can hold.
// Only PartialSeed's ordered, coalesced spans get here. Skip whole spans
// arithmetically: a single span can represent billions of range requests.
fn page(
    sequence: u64,
    spans: &[Range<u64>],
    mtu: usize,
) -> Result<Availability, AvailabilityError> {
    let budget = mtu
        .checked_sub(HEADER_LEN)
        .ok_or(AvailabilityError::NoCapacity)?;
    let capacity = (budget / ENTRY_LEN).min(MAX_RANGES);
    if capacity == 0 && !spans.is_empty() {
        return Err(AvailabilityError::NoCapacity);
    }
    let width = u64::try_from(capacity.max(1)).map_err(|_| AvailabilityError::NoCapacity)?;
    let total = spans.iter().map(pieces).fold(0, u64::saturating_add);
    let turn = sequence % total.div_ceil(width).max(1);
    let mut skip = turn.saturating_mul(width);
    let mut ranges = Vec::new();
    for span in spans {
        let parts = pieces(span);
        let first = skip.min(parts);
        skip = skip.saturating_sub(first);
        for part in first..parts {
            if ranges.len() == capacity {
                return Ok(Availability { sequence, ranges });
            }
            let start = span
                .start
                .saturating_add(part.saturating_mul(u64::from(MAX_RANGE_GROUPS)));
            let end = start.saturating_add(u64::from(MAX_RANGE_GROUPS));
            ranges.push(start..end.min(span.end));
        }
    }
    Ok(Availability { sequence, ranges })
}

#[cfg(test)]
mod tests;
