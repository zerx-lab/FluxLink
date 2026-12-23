//! Merkle proofs and tiles against published vectors and a reference tree.
//!
//! The reference tree follows the recursive definitions in RFC 6962 section 2.1. The library
//! verifies iteratively and plans tile proofs from ranges, so the two share no algorithm.

use fluxlink_proto::transparency::{
    EMPTY_ROOT, TILE_WIDTH, Tile, TileProof, TransparencyError, TreeHash, TreeHead, leaf_hash,
    node_hash, verify_consistency, verify_inclusion,
};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const EXHAUSTIVE_SIZE: usize = 40;

/// Leaf inputs of the RFC 6962 reference tree (certificate-transparency, transparency-dev/merkle).
const LEAVES: [&[u8]; 8] = [
    b"",
    b"\x00",
    b"\x10",
    b"\x20\x21",
    b"\x30\x31",
    b"\x40\x41\x42\x43",
    b"\x50\x51\x52\x53\x54\x55\x56\x57",
    b"\x60\x61\x62\x63\x64\x65\x66\x67\x68\x69\x6a\x6b\x6c\x6d\x6e\x6f",
];

/// Published roots of the trees over the first `n` leaf inputs.
const ROOTS: [&str; 9] = [
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "6e340b9cffb37a989ca544e6bb780a2c78901d3fb33738768511a30617afa01d",
    "fac54203e7cc696cf0dfcb42c92a1d9dbaf70ad9e621f4bd8d98662f00e3c125",
    "aeb6bcfe274b70a14fb067a5e5578264db0fa9b51af5e0ba159158f329e06e77",
    "d37ee418976dd95753c1c73862b9398fa2a2cf9b4ff0fdfe8b30cd95209614b7",
    "4e3bbb1f7b478dcfe71fb631631519a3bca12c9aefca1612bfce4c13a86264d4",
    "76e67dadbcdf1e10e1b74ddc608abd2f98dfb16fbce75277b5232a127f2087ef",
    "ddb89be403809e325750d3d263cd78929c2942b7942a34b77e122c9594a74c8c",
    "5dc9da79a70659a9ad559cb701ded9a2ab9d823aad2f4960cfe370eff4604328",
];

fn hash(hex: &str) -> Result<TreeHash, Box<dyn std::error::Error>> {
    let (digits, _) = hex.as_bytes().as_chunks::<2>();
    let bytes = digits
        .iter()
        .map(|pair| Ok(u8::from_str_radix(std::str::from_utf8(pair)?, 16)?))
        .collect::<Result<Vec<u8>, Box<dyn std::error::Error>>>()?;
    Ok(bytes.as_slice().try_into()?)
}

/// Largest power of two smaller than `n`, for `n > 1`.
fn split_point(n: usize) -> usize {
    n.div_ceil(2).next_power_of_two()
}

fn halves(leaves: &[TreeHash]) -> (&[TreeHash], &[TreeHash]) {
    leaves
        .split_at_checked(split_point(leaves.len()))
        .unwrap_or_default()
}

/// `MTH(D[n])`
fn root(leaves: &[TreeHash]) -> TreeHash {
    match leaves {
        [] => EMPTY_ROOT,
        [leaf] => *leaf,
        _ => {
            let (left, right) = halves(leaves);
            node_hash(&root(left), &root(right))
        }
    }
}

/// `PATH(m, D[n])`
fn path(index: usize, leaves: &[TreeHash]) -> Vec<TreeHash> {
    if leaves.len() <= 1 {
        return Vec::new();
    }
    let (left, right) = halves(leaves);
    let (mut proof, sibling) = match index.checked_sub(left.len()) {
        None => (path(index, left), root(right)),
        Some(index) => (path(index, right), root(left)),
    };
    proof.push(sibling);
    proof
}

/// `SUBPROOF(m, D[n], b)`
fn subproof(old: usize, leaves: &[TreeHash], known: bool) -> Vec<TreeHash> {
    if old == leaves.len() {
        return if known {
            Vec::new()
        } else {
            vec![root(leaves)]
        };
    }
    let (left, right) = halves(leaves);
    let (mut proof, sibling) = match old.checked_sub(left.len()) {
        Some(old) if old > 0 => (subproof(old, right, false), root(left)),
        _ => (subproof(old, left, known), root(right)),
    };
    proof.push(sibling);
    proof
}

fn head(leaves: &[TreeHash]) -> Result<TreeHead, Box<dyn std::error::Error>> {
    Ok(TreeHead::new(u64::try_from(leaves.len())?, root(leaves))?)
}

fn numbered_leaves(count: u32) -> Vec<TreeHash> {
    (0..count).map(|n| leaf_hash(&n.to_be_bytes())).collect()
}

/// Every proof that differs from `proof` by one hash, one bit, or one swap.
fn damaged(proof: &[TreeHash]) -> Vec<Vec<TreeHash>> {
    let mut all = Vec::new();
    for at in 0..proof.len() {
        let mut shorter = proof.to_vec();
        shorter.remove(at);
        all.push(shorter);
        let mut flipped = proof.to_vec();
        if let Some([first, ..]) = flipped.get_mut(at) {
            *first ^= 1;
        }
        all.push(flipped);
        if at > 0 {
            let mut swapped = proof.to_vec();
            swapped.swap(at - 1, at);
            all.push(swapped);
        }
    }
    for at in 0..=proof.len() {
        let mut longer = proof.to_vec();
        longer.insert(at, [0xA5; 32]);
        all.push(longer);
    }
    all
}

#[test]
fn published_roots_and_rfc_proofs() -> TestResult {
    let leaves: Vec<TreeHash> = LEAVES.iter().map(|leaf| leaf_hash(leaf)).collect();
    for (size, expected) in ROOTS.iter().enumerate() {
        let first = leaves.get(..size).ok_or("size")?;
        assert_eq!(root(first), hash(expected)?, "size {size}");
    }

    // The seven-leaf example tree in RFC 6962 section 2.1.3. Names give the covered leaves.
    let [d0, d1, d2, d3, d4, d5, d6, _] = *leaves.as_slice() else {
        return Err("leaf count".into());
    };
    let d01 = hash(ROOTS[2])?;
    let d23 = hash("5f083f0a1a33ca076a95279832580db3e0ef4584bdff1f54c8a360f50de3031e")?;
    let d45 = hash("0ebc5d3437fbe2db158b9f126a1d118e308181031d0a949f8dededebc558ef6a")?;
    let d0123 = hash(ROOTS[4])?;
    let d456 = node_hash(&d45, &d6);
    let tree = TreeHead::new(7, hash(ROOTS[7])?)?;
    verify_inclusion(&d0, 0, &tree, &[d1, d23, d456])?;
    verify_inclusion(&d3, 3, &tree, &[d2, d01, d456])?;
    verify_inclusion(&d4, 4, &tree, &[d5, d6, d0123])?;
    verify_inclusion(&d6, 6, &tree, &[d45, d0123])?;
    let old3 = TreeHead::new(3, hash(ROOTS[3])?)?;
    verify_consistency(&old3, &tree, &[d2, d3, d01, d456])?;
    let old4 = TreeHead::new(4, d0123)?;
    verify_consistency(&old4, &tree, &[d456])?;
    let old6 = TreeHead::new(6, hash(ROOTS[6])?)?;
    verify_consistency(&old6, &tree, &[d45, d6, d0123])?;
    Ok(())
}

#[test]
fn inclusion_holds_for_exactly_the_right_proof() -> TestResult {
    let all = numbered_leaves(u32::try_from(EXHAUSTIVE_SIZE)?);
    for size in 0..=EXHAUSTIVE_SIZE {
        let leaves = all.get(..size).ok_or("size")?;
        let tree = head(leaves)?;
        assert_eq!(
            verify_inclusion(&EMPTY_ROOT, tree.size(), &tree, &[]),
            Err(TransparencyError::LeafOutOfRange {
                index: tree.size(),
                size: tree.size(),
            })
        );
        for (index, leaf) in leaves.iter().enumerate() {
            let proof = path(index, leaves);
            let at = u64::try_from(index)?;
            verify_inclusion(leaf, at, &tree, &proof)?;
            for bad in damaged(&proof) {
                assert_eq!(
                    verify_inclusion(leaf, at, &tree, &bad),
                    Err(TransparencyError::InvalidInclusionProof),
                    "leaf {index} of {size}"
                );
            }
            for other in (0..tree.size()).filter(|other| *other != at) {
                assert_eq!(
                    verify_inclusion(leaf, other, &tree, &proof),
                    Err(TransparencyError::InvalidInclusionProof),
                    "leaf {index} posing as {other} of {size}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn consistency_holds_for_exactly_the_right_proof() -> TestResult {
    let all = numbered_leaves(u32::try_from(EXHAUSTIVE_SIZE)?);
    let invalid = Err(TransparencyError::InvalidConsistencyProof);
    for size in 0..=EXHAUSTIVE_SIZE {
        let leaves = all.get(..size).ok_or("size")?;
        let new = head(leaves)?;
        for old_size in 0..=size {
            let old = head(leaves.get(..old_size).ok_or("old size")?)?;
            let proof = if old_size == 0 {
                Vec::new()
            } else {
                subproof(old_size, leaves, true)
            };
            verify_consistency(&old, &new, &proof)?;
            for bad in damaged(&proof) {
                assert_eq!(
                    verify_consistency(&old, &new, &bad),
                    invalid,
                    "{old_size} to {size}"
                );
            }
            if old_size > 0 {
                let forged_old = TreeHead::new(old.size(), [0x5A; 32])?;
                assert_eq!(verify_consistency(&forged_old, &new, &proof), invalid);
                let forged_new = TreeHead::new(new.size(), [0x5A; 32])?;
                assert_eq!(verify_consistency(&old, &forged_new, &proof), invalid);
            }
            if old_size < size {
                assert_eq!(verify_consistency(&new, &old, &proof), invalid);
            }
        }
    }
    Ok(())
}

#[test]
fn proofs_at_the_top_of_the_size_range() -> TestResult {
    let half = 1u64 << 63;
    let (left, leaf) = ([1; 32], [2; 32]);
    let old = TreeHead::new(half, left)?;
    let new = TreeHead::new(half + 1, node_hash(&left, &leaf))?;
    verify_inclusion(&leaf, half, &new, &[left])?;
    verify_consistency(&old, &new, &[leaf])?;

    let full = TreeHead::new(u64::MAX, [3; 32])?;
    for length in [0, 1, 63, 64, 65, 1000] {
        let proof = vec![[4; 32]; length];
        assert_eq!(
            verify_inclusion(&leaf, u64::MAX - 1, &full, &proof),
            Err(TransparencyError::InvalidInclusionProof)
        );
        assert_eq!(
            verify_consistency(&new, &full, &proof),
            Err(TransparencyError::InvalidConsistencyProof)
        );
    }
    for tile in TileProof::inclusion(u64::MAX - 1, u64::MAX)?.tiles() {
        assert!(tile.level() <= 7);
    }
    assert_eq!(
        TileProof::consistency(half + 1, u64::MAX)?.resolve(|_| None),
        Err(TransparencyError::MissingTile {
            path: "tile/0/x036/x028/x797/x018/x963/968".to_owned()
        })
    );
    Ok(())
}

/// Serves the tiles of one tree, as a log would.
struct TileLog {
    size: u64,
    /// Row `n` holds the roots of all complete subtrees of `256^n` leaves.
    rows: Vec<Vec<TreeHash>>,
}

impl TileLog {
    fn new(leaves: &[TreeHash]) -> Result<Self, std::num::TryFromIntError> {
        let mut rows = vec![leaves.to_vec()];
        while let Some(row) = rows.last().filter(|row| row.len() >= 256) {
            let (tiles, _) = row.as_chunks::<256>();
            let next = tiles.iter().map(|tile| root(tile)).collect();
            rows.push(next);
        }
        Ok(Self {
            size: u64::try_from(leaves.len())?,
            rows,
        })
    }

    fn read(&self, tile: &Tile) -> Option<&[u8]> {
        let row = self.rows.get(usize::try_from(tile.level()).ok()?)?;
        let start = usize::try_from(tile.index()).ok()?.checked_mul(256)?;
        let end = start.checked_add(usize::from(tile.width()))?;
        Some(row.get(start..end)?.as_flattened())
    }
}

#[test]
fn tile_proofs_equal_reference_proofs() -> TestResult {
    let all = numbered_leaves(600);
    let sizes = (1..=EXHAUSTIVE_SIZE).chain([255, 256, 257, 511, 512, 513, 600]);
    for size in sizes {
        let leaves = all.get(..size).ok_or("size")?;
        let log = TileLog::new(leaves)?;
        let step = if size > EXHAUSTIVE_SIZE { 37 } else { 1 };
        for index in (0..size).step_by(step).chain([size - 1]) {
            let plan = TileProof::inclusion(u64::try_from(index)?, log.size)?;
            assert_eq!(
                plan.resolve(|tile| log.read(tile))?,
                path(index, leaves),
                "leaf {index} of {size}"
            );
        }
        for old in (1..=size).step_by(step).chain([size]) {
            let plan = TileProof::consistency(u64::try_from(old)?, log.size)?;
            assert_eq!(
                plan.resolve(|tile| log.read(tile))?,
                subproof(old, leaves, true),
                "{old} to {size}"
            );
        }
        assert_eq!(
            TileProof::consistency(0, log.size)?.resolve(|_| None)?,
            Vec::<TreeHash>::new()
        );
    }
    Ok(())
}

#[test]
fn three_level_tile_tree_matches_the_specification_example() -> TestResult {
    let size = 70_000;
    let width = |level, index| Tile::in_tree(level, index, size).map(|tile| tile.width());
    assert_eq!(width(0, 272), Some(256));
    assert_eq!(width(0, 273), Some(112));
    assert_eq!(width(0, 274), None);
    assert_eq!(width(1, 0), Some(256));
    assert_eq!(width(1, 1), Some(17));
    assert_eq!(width(2, 0), Some(1));
    assert_eq!(width(2, 1), None);
    assert_eq!(width(3, 0), None);
    let of_256 = |level| Tile::in_tree(level, 0, 256).map(|tile| tile.width());
    assert_eq!((of_256(0), of_256(1)), (Some(256), Some(1)));

    let leaves = numbered_leaves(u32::try_from(size)?);
    let log = TileLog::new(&leaves)?;
    let tree = head(&leaves)?;
    for index in [0, 255, 65_535, 65_536, 69_887, 69_888, 69_999] {
        let plan = TileProof::inclusion(index, size)?;
        let proof = plan.resolve(|tile| log.read(tile))?;
        let leaf = leaves.get(usize::try_from(index)?).ok_or("leaf")?;
        verify_inclusion(leaf, index, &tree, &proof)?;
        assert!(plan.tiles().iter().all(|tile| log.read(tile).is_some()));
    }
    for old in [1, 256, 65_536, 65_537, 69_999] {
        let proof = TileProof::consistency(old, size)?.resolve(|tile| log.read(tile))?;
        let prefix = leaves.get(..usize::try_from(old)?).ok_or("prefix")?;
        verify_consistency(&head(prefix)?, &tree, &proof)?;
    }
    Ok(())
}

#[test]
fn tile_paths() -> TestResult {
    let path = |level, index, size| {
        Tile::in_tree(level, index, size)
            .map(|tile| tile.path())
            .ok_or("no such tile")
    };
    assert_eq!(path(0, 0, 1)?, "tile/0/000.p/1");
    assert_eq!(path(0, 0, 256)?, "tile/0/000");
    assert_eq!(path(1, 1, 70_000)?, "tile/1/001.p/17");
    // The index example in tlog-tiles.
    assert_eq!(path(0, 1_234_067, u64::MAX)?, "tile/0/x001/x234/067");
    assert_eq!(path(5, 1000, u64::MAX)?, "tile/5/x001/000");
    let partial = Tile::in_tree(0, 273, 70_000).ok_or("tile")?;
    assert_eq!(partial.full().path(), "tile/0/273");
    assert_eq!(Tile::in_tree(8, 0, u64::MAX), None);
    assert_eq!(Tile::in_tree(u32::MAX, u64::MAX, u64::MAX), None);
    Ok(())
}

#[test]
fn bad_tiles_never_yield_a_valid_proof() -> TestResult {
    let leaves = numbered_leaves(300);
    let log = TileLog::new(&leaves)?;
    let tree = head(&leaves)?;
    let leaf = leaves.get(299).ok_or("leaf")?;
    let plan = TileProof::inclusion(299, 300)?;
    let partial = Tile::in_tree(0, 1, 300).ok_or("tile")?;
    // The first 256 leaves are one hash in the level 1 tile.
    let upper = Tile::in_tree(1, 0, 300).ok_or("tile")?;
    assert_eq!(plan.tiles(), [partial, upper]);

    assert_eq!(
        plan.resolve(|_| None),
        Err(TransparencyError::MissingTile {
            path: partial.path()
        })
    );

    let bytes = log.read(&partial).ok_or("bytes")?;
    // A full tile extends the partial one, so its prefix gives the same proof.
    let mut full = bytes.to_vec();
    full.resize(usize::from(TILE_WIDTH) * 32, 0xEE);
    let swap = |replacement: &[u8]| {
        plan.resolve(|tile| {
            if *tile == partial {
                Some(replacement)
            } else {
                log.read(tile)
            }
        })
    };
    verify_inclusion(leaf, 299, &tree, &swap(&full)?)?;

    for length in [0, 31, bytes.len() - 32, bytes.len() - 1, bytes.len() + 32] {
        assert_eq!(
            swap(full.get(..length).ok_or("length")?),
            Err(TransparencyError::InvalidTileLength {
                path: partial.path(),
                actual: length,
            })
        );
    }

    let mut forged = bytes.to_vec();
    *forged.first_mut().ok_or("byte")? ^= 1;
    assert_eq!(
        verify_inclusion(leaf, 299, &tree, &swap(&forged)?),
        Err(TransparencyError::InvalidInclusionProof)
    );
    assert_eq!(
        TileProof::inclusion(300, 300),
        Err(TransparencyError::LeafOutOfRange {
            index: 300,
            size: 300
        })
    );
    assert_eq!(
        TileProof::consistency(301, 300),
        Err(TransparencyError::Rollback {
            last: 301,
            offered: 300
        })
    );
    Ok(())
}
