//! C2SP tlog-proof: an entry index, its inclusion proof and a checkpoint in one text.

use super::merkle::TreeHash;
use super::note::MAX_NOTE_LEN;
use super::{TransparencyError, base64, parse_decimal};

/// An inclusion proof has at most one hash per tree level.
pub const MAX_PROOF_HASHES: usize = 64;
/// Bounds the unauthenticated `extra` line and the hashes on top of the checkpoint.
const MAX_LOG_PROOF_LEN: usize = MAX_NOTE_LEN + 16 * 1024;

/// A well-formed, unverified proof. Pass `checkpoint` to [`super::LogState::accept`], then the
/// index and hashes to [`super::LogState::verify_inclusion`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogProof<'a> {
    /// Opaque application data. No signature covers it.
    pub extra: Option<Vec<u8>>,
    pub index: u64,
    pub hashes: Vec<TreeHash>,
    /// The signed checkpoint, verbatim.
    pub checkpoint: &'a [u8],
}

impl<'a> LogProof<'a> {
    pub fn parse(proof: &'a [u8]) -> Result<Self, TransparencyError> {
        if proof.len() > MAX_LOG_PROOF_LEN {
            return Err(TransparencyError::TooLarge {
                field: "log proof",
                max: MAX_LOG_PROOF_LEN,
                actual: proof.len(),
            });
        }
        let mut rest = core::str::from_utf8(proof)
            .map_err(|_| TransparencyError::MalformedProof("not UTF-8"))?;
        if take_line(&mut rest)? != "c2sp.org/tlog-proof@v1" {
            return Err(TransparencyError::MalformedProof("header"));
        }
        let mut line = take_line(&mut rest)?;
        let extra = match line.strip_prefix("extra ") {
            Some(encoded) => {
                line = take_line(&mut rest)?;
                Some(base64::decode(encoded, "extra data")?)
            }
            None => None,
        };
        let index = line
            .strip_prefix("index ")
            .map(|index| parse_decimal(index, "leaf index"))
            .transpose()?
            .flatten()
            .ok_or(TransparencyError::MalformedProof("leaf index"))?;
        let mut hashes = Vec::new();
        loop {
            let line = take_line(&mut rest)?;
            if line.is_empty() {
                break;
            }
            if hashes.len() == MAX_PROOF_HASHES {
                return Err(TransparencyError::MalformedProof("too many hashes"));
            }
            hashes.push(base64::decode_hash(line, "proof hash")?);
        }
        Ok(Self {
            extra,
            index,
            hashes,
            checkpoint: rest.as_bytes(),
        })
    }
}

fn take_line<'a>(rest: &mut &'a str) -> Result<&'a str, TransparencyError> {
    let (line, tail) = rest
        .split_once('\n')
        .ok_or(TransparencyError::MalformedProof("truncated"))?;
    *rest = tail;
    Ok(line)
}
