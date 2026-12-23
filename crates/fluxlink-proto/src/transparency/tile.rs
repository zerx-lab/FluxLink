//! C2SP tlog-tiles: which tiles a proof needs, and the proof computed from their bytes.
//!
//! Tiles are not authenticated here. A wrong tile yields a proof that fails verification.

use super::TransparencyError;
use super::merkle::{TreeHash, node_hash};

/// Hashes in a full tile.
pub const TILE_WIDTH: u16 = 256;
const TILE_HEIGHT: u32 = TILE_WIDTH.ilog2();
const HASH_LEN: usize = size_of::<TreeHash>();

/// Address of one Merkle tree tile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tile {
    level: u32,
    index: u64,
    width: u16,
}

impl Tile {
    /// The tile as a log of `size` leaves serves it, or `None` when that tree has no such tile.
    pub fn in_tree(level: u32, index: u64, size: u64) -> Option<Self> {
        let hashes = size.checked_shr(level.checked_mul(TILE_HEIGHT)?)?;
        let available = hashes.checked_sub(index.checked_mul(u64::from(TILE_WIDTH))?)?;
        let width = u16::try_from(available).map_or(TILE_WIDTH, |width| width.min(TILE_WIDTH));
        (width > 0).then_some(Self {
            level,
            index,
            width,
        })
    }

    pub const fn level(&self) -> u32 {
        self.level
    }

    pub const fn index(&self) -> u64 {
        self.index
    }

    /// Number of hashes, `1..=256`.
    pub const fn width(&self) -> u16 {
        self.width
    }

    /// The full tile at this address. A log may delete a partial tile once this one exists.
    #[must_use]
    pub const fn full(self) -> Self {
        Self {
            width: TILE_WIDTH,
            ..self
        }
    }

    /// Path below the log's URL prefix, without a leading slash.
    pub fn path(&self) -> String {
        let mut index = format!("{:03}", self.index % 1000);
        let mut rest = self.index / 1000;
        while rest > 0 {
            index = format!("x{:03}/{index}", rest % 1000);
            rest /= 1000;
        }
        let level = self.level;
        if self.width < TILE_WIDTH {
            format!("tile/{level}/{index}.p/{}", self.width)
        } else {
            format!("tile/{level}/{index}")
        }
    }

    /// Splits the served bytes into hashes. The full tile may stand in for a partial one.
    fn hashes<'t>(&self, bytes: &'t [u8]) -> Result<&'t [TreeHash], TransparencyError> {
        let (hashes, rest) = bytes.as_chunks::<HASH_LEN>();
        let complete = [self.width, TILE_WIDTH]
            .into_iter()
            .any(|width| hashes.len() == usize::from(width));
        if complete && rest.is_empty() {
            Ok(hashes)
        } else {
            Err(TransparencyError::InvalidTileLength {
                path: self.path(),
                actual: bytes.len(),
            })
        }
    }
}

/// Plan of a proof. Fetch [`Self::tiles`], then build the hashes with [`Self::resolve`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileProof {
    size: u64,
    /// One subtree per proof hash, in proof order.
    subtrees: Vec<Subtree>,
}

impl TileProof {
    /// Plans the inclusion proof of the entry at `index` in a tree of `size` leaves.
    pub fn inclusion(index: u64, size: u64) -> Result<Self, TransparencyError> {
        if index >= size {
            return Err(TransparencyError::LeafOutOfRange { index, size });
        }
        let mut subtrees = Vec::new();
        let mut around = Subtree {
            start: 0,
            len: size,
        };
        while let Some((left, right)) = around.split() {
            let (inner, sibling) = if index < right.start {
                (left, right)
            } else {
                (right, left)
            };
            subtrees.push(sibling);
            around = inner;
        }
        subtrees.reverse();
        Ok(Self { size, subtrees })
    }

    /// Plans the consistency proof from `old` to `new` leaves, using tiles of the new tree.
    pub fn consistency(old: u64, new: u64) -> Result<Self, TransparencyError> {
        if old > new {
            return Err(TransparencyError::Rollback {
                last: old,
                offered: new,
            });
        }
        let mut subtrees = Vec::new();
        if old > 0 {
            // Descend to the subtree that ends exactly where the old tree ends.
            let mut edge = Subtree { start: 0, len: new };
            while edge.start.saturating_add(edge.len) != old
                && let Some((left, right)) = edge.split()
            {
                let (inner, sibling) = if old <= right.start {
                    (left, right)
                } else {
                    (right, left)
                };
                subtrees.push(sibling);
                edge = inner;
            }
            // From leaf zero, that subtree is the old tree, whose root the verifier knows.
            if edge.start > 0 {
                subtrees.push(edge);
            }
            subtrees.reverse();
        }
        Ok(Self {
            size: new,
            subtrees,
        })
    }

    /// Tiles to fetch, sorted and without repeats.
    pub fn tiles(&self) -> Vec<Tile> {
        let mut tiles: Vec<Tile> = self
            .subtrees
            .iter()
            .flat_map(|subtree| subtree.complete_parts())
            .filter_map(|part| part.locate(self.size))
            .map(|(tile, _)| tile)
            .collect();
        tiles.sort_unstable();
        tiles.dedup();
        tiles
    }

    /// Computes the proof. `read` returns the bytes of a tile from [`Self::tiles`], or of its
    /// [`Tile::full`] version.
    pub fn resolve<'t>(
        &self,
        mut read: impl FnMut(&Tile) -> Option<&'t [u8]>,
    ) -> Result<Vec<TreeHash>, TransparencyError> {
        let mut proof = Vec::with_capacity(self.subtrees.len());
        for subtree in &self.subtrees {
            let mut parts = Vec::new();
            for part in subtree.complete_parts() {
                let (tile, hashes) = part
                    .locate(self.size)
                    .ok_or(TransparencyError::InvalidInclusionProof)?;
                let bytes = read(&tile)
                    .ok_or_else(|| TransparencyError::MissingTile { path: tile.path() })?;
                let root = tile.hashes(bytes)?.get(hashes).and_then(complete_root);
                parts.push(root.ok_or_else(|| TransparencyError::InvalidTileLength {
                    path: tile.path(),
                    actual: bytes.len(),
                })?);
            }
            proof.extend(
                parts
                    .into_iter()
                    .rev()
                    .reduce(|right, left| node_hash(&left, &right)),
            );
        }
        Ok(proof)
    }
}

/// Leaves `start..start + len`. `start` is a multiple of the largest power of two in `len`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Subtree {
    start: u64,
    len: u64,
}

impl Subtree {
    /// RFC 6962 split: the left part is the largest power of two smaller than `len`.
    fn split(self) -> Option<(Self, Self)> {
        let left = 1u64 << self.len.checked_sub(1)?.checked_ilog2()?;
        Some((
            Self {
                start: self.start,
                len: left,
            },
            Self {
                start: self.start.checked_add(left)?,
                len: self.len.checked_sub(left)?,
            },
        ))
    }

    /// Complete subtrees from left to right. Only these have hashes in tiles.
    fn complete_parts(self) -> impl Iterator<Item = Self> {
        let mut rest = Some(self);
        std::iter::from_fn(move || {
            let subtree = rest?;
            if subtree.len.is_power_of_two() {
                rest = None;
                return Some(subtree);
            }
            let (left, right) = subtree.split()?;
            rest = Some(right);
            Some(left)
        })
    }

    /// The tile that covers a complete subtree, and the positions of its hashes there.
    fn locate(self, size: u64) -> Option<(Tile, std::ops::Range<usize>)> {
        let height = self.len.trailing_zeros();
        let level = height / TILE_HEIGHT;
        let first = self.start.checked_shr(level.checked_mul(TILE_HEIGHT)?)?;
        let tile = Tile::in_tree(level, first / u64::from(TILE_WIDTH), size)?;
        let start = usize::try_from(first % u64::from(TILE_WIDTH)).ok()?;
        let end = start.checked_add(1 << (height % TILE_HEIGHT))?;
        Some((tile, start..end))
    }
}

/// Root over a power-of-two number of hashes.
fn complete_root(hashes: &[TreeHash]) -> Option<TreeHash> {
    if let [root] = hashes {
        return Some(*root);
    }
    let (left, right) = hashes.split_at_checked(hashes.len() / 2)?;
    if left.is_empty() {
        return None;
    }
    Some(node_hash(&complete_root(left)?, &complete_root(right)?))
}
