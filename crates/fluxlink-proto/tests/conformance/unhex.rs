//! Reads the byte strings of the vector files.

use crate::format::Failure;

/// Decodes lower-case hex, the only form that the files may use.
pub(crate) fn unhex(text: &str) -> Result<Vec<u8>, Failure> {
    let digits = text
        .bytes()
        .map(|digit| match digit {
            b'0'..=b'9' => Ok(digit - b'0'),
            b'a'..=b'f' => Ok(digit - b'a' + 10),
            _ => Err(format!("`{text}` is not lower-case hex")),
        })
        .collect::<Result<Vec<u8>, String>>()?;
    let (pairs, rest) = digits.as_chunks::<2>();
    if !rest.is_empty() {
        return Err(format!("`{text}` has an odd number of hex digits").into());
    }
    Ok(pairs.iter().map(|[high, low]| (high << 4) | low).collect())
}
