//! Strict RFC 4648 section 4 decoding. The C2SP formats require canonical, padded input.

use super::{TransparencyError, TreeHash};

pub(super) fn decode(text: &str, field: &'static str) -> Result<Vec<u8>, TransparencyError> {
    decode_canonical(text.as_bytes()).ok_or(TransparencyError::InvalidBase64(field))
}

pub(super) fn decode_hash(text: &str, field: &'static str) -> Result<TreeHash, TransparencyError> {
    decode(text, field)?
        .try_into()
        .map_err(|_| TransparencyError::InvalidBase64(field))
}

fn decode_canonical(text: &[u8]) -> Option<Vec<u8>> {
    let (quads, rest) = text.as_chunks::<4>();
    if !rest.is_empty() {
        return None;
    }
    let mut out = Vec::with_capacity(quads.len().saturating_mul(3));
    let Some((last, body)) = quads.split_last() else {
        return Some(out);
    };
    for quad in body {
        out.extend_from_slice(&group(*quad)?);
    }
    // Bits that padding discards must be zero. Otherwise one value has several encodings.
    match *last {
        [a, b, b'=', b'='] => {
            let [first, 0, 0] = group([a, b, b'A', b'A'])? else {
                return None;
            };
            out.push(first);
        }
        [a, b, c, b'='] => {
            let [first, second, 0] = group([a, b, c, b'A'])? else {
                return None;
            };
            out.extend_from_slice(&[first, second]);
        }
        quad => out.extend_from_slice(&group(quad)?),
    }
    Some(out)
}

fn group(quad: [u8; 4]) -> Option<[u8; 3]> {
    let mut bits = 0u32;
    for symbol in quad {
        bits = (bits << 6) | u32::from(sextet(symbol)?);
    }
    let [_, a, b, c] = bits.to_be_bytes();
    Some([a, b, c])
}

const fn sextet(symbol: u8) -> Option<u8> {
    match symbol {
        b'A'..=b'Z' => Some(symbol - b'A'),
        b'a'..=b'z' => Some(symbol - b'a' + 26),
        b'0'..=b'9' => Some(symbol - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}
