//! RFC 6962 section 2.1 hashing. Verification follows the iterative form in RFC 9162
//! sections 2.1.3.2 and 2.1.4.2, which describe the same trees and proofs.

use sha2::{Digest, Sha256};

use super::{TransparencyError, TreeHead};

pub type TreeHash = [u8; 32];

/// Root of the tree without leaves: SHA-256 of the empty string.
pub const EMPTY_ROOT: TreeHash = [
    0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14, 0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
    0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c, 0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
];

/// Hash of a log entry. The prefix keeps an entry from posing as an interior node.
pub fn leaf_hash(entry: &[u8]) -> TreeHash {
    Sha256::new()
        .chain_update([0x00])
        .chain_update(entry)
        .finalize()
        .into()
}

pub fn node_hash(left: &TreeHash, right: &TreeHash) -> TreeHash {
    Sha256::new()
        .chain_update([0x01])
        .chain_update(left)
        .chain_update(right)
        .finalize()
        .into()
}

/// Verifies that `leaf` is the entry hash at `index` in the tree of `head`.
/// `proof` runs from the leaf's sibling to the root's child.
pub fn verify_inclusion(
    leaf: &TreeHash,
    index: u64,
    head: &TreeHead,
    proof: &[TreeHash],
) -> Result<(), TransparencyError> {
    let size = head.size();
    let Some(last) = size.checked_sub(1).filter(|last| index <= *last) else {
        return Err(TransparencyError::LeafOutOfRange { index, size });
    };
    let mut path = Path { node: index, last };
    let mut root = *leaf;
    for sibling in proof {
        root = match path.ascend() {
            Some(Side::Left) => node_hash(sibling, &root),
            Some(Side::Right) => node_hash(&root, sibling),
            None => return Err(TransparencyError::InvalidInclusionProof),
        };
    }
    if path.last == 0 && root == *head.root() {
        Ok(())
    } else {
        Err(TransparencyError::InvalidInclusionProof)
    }
}

/// Verifies that the tree of `old` is a prefix of the tree of `new`.
/// The proof is empty when either tree is trivial: equal sizes, or an empty `old`.
pub fn verify_consistency(
    old: &TreeHead,
    new: &TreeHead,
    proof: &[TreeHash],
) -> Result<(), TransparencyError> {
    const INVALID: TransparencyError = TransparencyError::InvalidConsistencyProof;
    if old.size() == 0 || old.size() == new.size() {
        let trivial = proof.is_empty() && (old.size() == 0 || old.root() == new.root());
        return if trivial { Ok(()) } else { Err(INVALID) };
    }
    let (Some(node), Some(last)) = (old.size().checked_sub(1), new.size().checked_sub(1)) else {
        return Err(INVALID);
    };
    if node > last {
        return Err(INVALID);
    }
    // Start at the largest complete subtree that ends at the old tree's last leaf.
    let complete = node.trailing_ones();
    let mut path = Path {
        node: node >> complete,
        last: last >> complete,
    };
    // A complete old tree is that subtree, so the proof omits its known hash.
    let (start, siblings) = if old.size().is_power_of_two() {
        (old.root(), proof)
    } else {
        proof.split_first().ok_or(INVALID)?
    };
    let (mut old_root, mut new_root) = (*start, *start);
    for sibling in siblings {
        match path.ascend() {
            Some(Side::Left) => {
                old_root = node_hash(sibling, &old_root);
                new_root = node_hash(sibling, &new_root);
            }
            // To the right of the old tree: only the new root covers it.
            Some(Side::Right) => new_root = node_hash(&new_root, sibling),
            None => return Err(INVALID),
        }
    }
    if path.last == 0 && old_root == *old.root() && new_root == *new.root() {
        Ok(())
    } else {
        Err(INVALID)
    }
}

/// The side on which the next sibling joins.
enum Side {
    Left,
    Right,
}

/// Position of a node and of the last node on the same tree level.
struct Path {
    node: u64,
    last: u64,
}

impl Path {
    /// Moves to the parent, or returns `None` at the root.
    fn ascend(&mut self) -> Option<Side> {
        if self.last == 0 {
            return None;
        }
        let side = if self.node & 1 == 1 {
            Side::Left
        } else if self.node == self.last {
            // The last node has no right sibling until its first ancestor that is a right child.
            // `node` is nonzero here, so the shift stays below 64.
            let lone = self.node.trailing_zeros();
            self.node >>= lone;
            self.last >>= lone;
            Side::Left
        } else {
            Side::Right
        };
        self.node >>= 1;
        self.last >>= 1;
        Some(side)
    }
}
