//! Deterministic big-endian field readers and writers shared by the ticket, policy envelope
//! and receipt wire codecs.
//!
//! Every reader is checked: short buffers return [`ProtoError::Truncated`] and length-prefixed
//! fields never allocate more than the remaining input.

use bytes::{BufMut, BytesMut};

use crate::ProtoError;

/// Removes `n` leading bytes from `src`, failing when fewer than `n` bytes remain.
pub(crate) fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8], ProtoError> {
    let (head, tail) = src.split_at_checked(n).ok_or(ProtoError::Truncated {
        expected: n,
        actual: src.len(),
    })?;
    *src = tail;
    Ok(head)
}

/// Removes exactly `N` leading bytes as a fixed-size array.
pub(crate) fn take_array<const N: usize>(src: &mut &[u8]) -> Result<[u8; N], ProtoError> {
    let head = take(src, N)?;
    head.try_into().map_err(|_| ProtoError::Truncated {
        expected: N,
        actual: head.len(),
    })
}

/// Reads one big-endian `u8`.
pub(crate) fn take_u8(src: &mut &[u8]) -> Result<u8, ProtoError> {
    take_array::<1>(src).map(|[byte]| byte)
}

/// Reads one big-endian `u16`.
pub(crate) fn take_u16(src: &mut &[u8]) -> Result<u16, ProtoError> {
    take_array::<2>(src).map(u16::from_be_bytes)
}

/// Reads one big-endian `u32`.
pub(crate) fn take_u32(src: &mut &[u8]) -> Result<u32, ProtoError> {
    take_array::<4>(src).map(u32::from_be_bytes)
}

/// Reads one big-endian `u64`.
pub(crate) fn take_u64(src: &mut &[u8]) -> Result<u64, ProtoError> {
    take_array::<8>(src).map(u64::from_be_bytes)
}

/// Reads one big-endian `i64`.
pub(crate) fn take_i64(src: &mut &[u8]) -> Result<i64, ProtoError> {
    take_array::<8>(src).map(i64::from_be_bytes)
}

/// Reads a `u32`-length-prefixed byte string.
pub(crate) fn take_len_prefixed<'a>(src: &mut &'a [u8]) -> Result<&'a [u8], ProtoError> {
    let len = usize::try_from(take_u32(src)?).map_err(|_| ProtoError::Truncated {
        expected: usize::MAX,
        actual: src.len(),
    })?;
    take(src, len)
}

/// Reads a `u32`-length-prefixed UTF-8 string.
pub(crate) fn take_str<'a>(src: &mut &'a [u8]) -> Result<&'a str, ProtoError> {
    core::str::from_utf8(take_len_prefixed(src)?).map_err(|_| ProtoError::InvalidUtf8)
}

/// Consumes the fixed domain-separation prefix of a signing transcript.
pub(crate) fn take_domain(src: &mut &[u8], domain: &[u8]) -> Result<(), ProtoError> {
    if take(src, domain.len())? == domain {
        Ok(())
    } else {
        Err(ProtoError::InvalidSignDomain)
    }
}

/// Rejects trailing bytes after a complete message.
pub(crate) fn ensure_exhausted(src: &[u8]) -> Result<(), ProtoError> {
    if src.is_empty() {
        Ok(())
    } else {
        Err(ProtoError::TrailingBytes { actual: src.len() })
    }
}

/// Bounds a declared element count against the remaining input so a hostile count can never
/// trigger a large allocation up front.
pub(crate) fn bounded_count(
    src: &[u8],
    count: u32,
    min_entry_len: usize,
) -> Result<usize, ProtoError> {
    let count = usize::try_from(count).map_err(|_| ProtoError::Truncated {
        expected: usize::MAX,
        actual: src.len(),
    })?;
    if min_entry_len == 0 || count > src.len() / min_entry_len {
        return Err(ProtoError::Truncated {
            expected: count.saturating_mul(min_entry_len.max(1)),
            actual: src.len(),
        });
    }
    Ok(count)
}

/// Writes a `u32`-length-prefixed byte string.
pub(crate) fn put_len_prefixed(buf: &mut BytesMut, data: &[u8]) {
    buf.put_u32(u32::try_from(data.len()).unwrap_or(u32::MAX));
    buf.put_slice(data);
}
