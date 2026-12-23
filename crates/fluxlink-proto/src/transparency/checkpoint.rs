//! C2SP tlog-checkpoint: a signed note that states the size and root of one log.

use super::merkle::{EMPTY_ROOT, TreeHash};
use super::note::{SignedNote, is_key_name};
use super::{TransparencyError, base64, parse_decimal};

/// Maximum origin and cosigner name length in tlog-cosignature.
pub const MAX_ORIGIN_LEN: usize = 255;

/// Size and root of a log. An empty tree always has [`EMPTY_ROOT`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TreeHead {
    size: u64,
    root: TreeHash,
}

impl TreeHead {
    pub const EMPTY: Self = Self {
        size: 0,
        root: EMPTY_ROOT,
    };

    pub fn new(size: u64, root: TreeHash) -> Result<Self, TransparencyError> {
        if size == 0 && root != EMPTY_ROOT {
            return Err(TransparencyError::MalformedCheckpoint("empty tree root"));
        }
        Ok(Self { size, root })
    }

    pub const fn size(&self) -> u64 {
        self.size
    }

    pub const fn root(&self) -> &TreeHash {
        &self.root
    }
}

/// A well-formed checkpoint. Unverified: only [`super::LogState::accept`] establishes trust.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint<'a> {
    note: SignedNote<'a>,
    origin: &'a str,
    head: TreeHead,
    extensions: &'a str,
}

impl<'a> Checkpoint<'a> {
    pub fn parse(note: &'a [u8]) -> Result<Self, TransparencyError> {
        let note = SignedNote::parse(note)?;
        let mut rest = note.text();
        let origin = take_line(&mut rest, "origin")?;
        if !is_origin(origin) {
            return Err(TransparencyError::MalformedCheckpoint("origin"));
        }
        let size = parse_decimal(take_line(&mut rest, "tree size")?, "tree size")?
            .ok_or(TransparencyError::MalformedCheckpoint("tree size"))?;
        let root = base64::decode_hash(take_line(&mut rest, "root hash")?, "root hash")?;
        let head = TreeHead::new(size, root)?;
        let extensions = rest;
        while !rest.is_empty() {
            take_line(&mut rest, "extension line")?;
        }
        let mut lines = note.signatures().iter();
        while let Some(line) = lines.next() {
            if lines
                .as_slice()
                .iter()
                .any(|other| other.key_id == line.key_id && other.name == line.name)
            {
                return Err(TransparencyError::MalformedCheckpoint("repeated key"));
            }
        }
        Ok(Self {
            note,
            origin,
            head,
            extensions,
        })
    }

    pub const fn origin(&self) -> &'a str {
        self.origin
    }

    pub const fn head(&self) -> TreeHead {
        self.head
    }

    /// Opaque lines after the root hash. Log and witness signatures both cover them.
    pub fn extensions(&self) -> impl Iterator<Item = &'a str> + use<'a> {
        self.extensions.split_terminator('\n')
    }

    pub const fn note(&self) -> &SignedNote<'a> {
        &self.note
    }
}

pub(super) fn is_origin(origin: &str) -> bool {
    origin.len() <= MAX_ORIGIN_LEN && is_key_name(origin)
}

fn take_line<'a>(rest: &mut &'a str, field: &'static str) -> Result<&'a str, TransparencyError> {
    let (line, tail) = rest
        .split_once('\n')
        .filter(|(line, _)| !line.is_empty())
        .ok_or(TransparencyError::MalformedCheckpoint(field))?;
    *rest = tail;
    Ok(line)
}
