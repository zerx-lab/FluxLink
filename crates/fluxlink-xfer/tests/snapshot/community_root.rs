//! A root that rests on community evidence counts until the origin contradicts it.

use std::fs;
use std::io;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use bao_tree::blake3::Hash;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::Outboard;
use bao_tree::{BaoTree, TreeNode};
use fluxlink_xfer::{
    DownloadTask, PartialSeed, RootTrust, XferError, compute_outboard, encode_validated_range,
};

use super::{GROUP, MappingPolicy, Scratch, snapshot};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const GROUPS: u64 = 3;

/// The content that the evidence names, and what the origin really has. Both have the same
/// length and the same middle group.
fn contents() -> TestResult<(Vec<u8>, Vec<u8>)> {
    let named = vec![0x31; GROUP * 2 + 5];
    let mut real = named.clone();
    *real.first_mut().ok_or("first group")? ^= 1;
    *real.last_mut().ok_or("last group")? ^= 1;
    Ok((named, real))
}

fn group(data: &[u8], index: u64) -> TestResult<&[u8]> {
    let mut groups = data.chunks(GROUP);
    Ok(groups.nth(usize::try_from(index)?).ok_or("group")?)
}

/// Peers hold the content that the evidence names. However the groups are split between them
/// and the origin, the file is one whole content, and the origin's if it sent a differing byte.
#[test]
fn a_wrong_community_root_never_publishes_a_mix() -> TestResult {
    let (named, real) = contents()?;
    let (id, index) = compute_outboard(&named)?;
    let version = snapshot(id, 1);
    let revision = version.origin_revision;
    let policy = MappingPolicy::new(version.binding.mapping_id);
    for from_peers in 0..1_u8 << GROUPS {
        for order in [[0, 1, 2], [2, 1, 0]] {
            let case = format!("peers {from_peers:03b}, order {order:?}");
            let scratch = Scratch::new()?;
            let destination = scratch.file("published");
            let mut task = DownloadTask::create(
                version,
                RootTrust::Community,
                &policy,
                scratch.file("stage"),
                &destination,
            )?;
            let mut contradicted = false;
            for start in order {
                let lease = task.begin_range(start, 1)?;
                let (result, refused) = if from_peers & (1 << start) == 0 {
                    // The origin's bytes are refused once, when they reveal the wrong root.
                    let reveals = !contradicted && start != 1;
                    contradicted |= reveals;
                    let bytes = group(&real, start)?;
                    let result = task.commit_origin(&lease, revision, bytes, &index);
                    (result, reveals)
                } else {
                    let wire = encode_validated_range(&named, &index, lease.request())?;
                    let result = task.commit_peer(&lease, &version.binding, &wire);
                    (result, contradicted)
                };
                let expected = if refused {
                    Err(XferError::RootContradicted)
                } else {
                    Ok(())
                };
                assert_eq!(result.map(|_| ()), expected, "{case}");
            }
            if contradicted {
                // At least the group that revealed it is missing.
                assert_eq!(task.publish(), Err(XferError::IncompleteDownload), "{case}");
            }
            for start in 0..GROUPS {
                if !task.confirmed_groups().any(|span| span.contains(&start)) {
                    let lease = task.begin_range(start, 1)?;
                    task.commit_origin(&lease, revision, group(&real, start)?, &index)?;
                }
            }
            task.publish()?;
            let content = if contradicted { &real } else { &named };
            assert!(fs::read(&destination)? == *content, "{case}");
        }
    }
    Ok(())
}

/// The content may be shared while it is downloaded, but not after the origin contradicted it.
#[test]
fn a_contradicted_community_root_ends_seeds_and_peer_claims() -> TestResult {
    let (named, real) = contents()?;
    let (id, index) = compute_outboard(&named)?;
    let index = Arc::new(index);
    let version = snapshot(id, 1);
    let revision = version.origin_revision;
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let scratch = Scratch::new()?;
    let mut task = DownloadTask::create(
        version,
        RootTrust::Community,
        &policy,
        scratch.file("stage"),
        scratch.file("published"),
    )?;
    let first = task.begin_range(0, 1)?;
    let wire = encode_validated_range(&named, &index, first.request())?;
    let checkpoint = task.commit_peer(&first, &version.binding, &wire)?;
    let seed = task.partial_seed(Arc::clone(&index))?;
    assert_eq!(seed.encode(first.request())?, wire);

    let from_peer = task.begin_range(1, 1)?;
    let from_origin = task.begin_range(1, 1)?;
    let last = task.begin_range(2, 1)?;
    assert_eq!(
        task.commit_origin(&last, revision, group(&real, 2)?, index.as_ref()),
        Err(XferError::RootContradicted)
    );
    assert!(task.confirmed_groups().next().is_none());
    assert_eq!(seed.available(), Err(XferError::RootContradicted));
    assert_eq!(
        seed.encode(first.request()),
        Err(XferError::RootContradicted)
    );
    assert!(matches!(
        task.partial_seed(Arc::clone(&index)),
        Err(XferError::RootContradicted)
    ));
    assert_eq!(
        task.restore(&checkpoint, index.as_ref()),
        Err(XferError::RootContradicted)
    );
    let wire = encode_validated_range(&named, &index, from_peer.request())?;
    assert_eq!(
        task.commit_peer(&from_peer, &version.binding, &wire),
        Err(XferError::RootContradicted)
    );
    // What the origin was asked for before still counts.
    task.commit_origin(&from_origin, revision, group(&real, 1)?, index.as_ref())?;
    assert!(task.confirmed_groups().eq(std::iter::once(1..2)));
    Ok(())
}

/// An index whose lookup lets a seed find a revocation, which is lifted right afterwards.
struct RevokedMeanwhile<'a> {
    index: &'a PreOrderOutboard<Vec<u8>>,
    policy: &'a MappingPolicy,
    seed: PartialSeed<'a>,
}

impl Outboard for RevokedMeanwhile<'_> {
    fn root(&self) -> Hash {
        self.index.root
    }
    fn tree(&self) -> BaoTree {
        self.index.tree
    }
    fn load(&self, node: TreeNode) -> io::Result<Option<(Hash, Hash)>> {
        self.policy.revoked.store(true, Ordering::Relaxed);
        assert_eq!(self.seed.available(), Err(XferError::MappingRevoked));
        self.policy.revoked.store(false, Ordering::Relaxed);
        self.index.load(node)
    }
}

/// Going on with the origin opens a new epoch, which must not revive a revoked task.
#[test]
fn a_contradicted_root_does_not_undo_a_revocation() -> TestResult {
    let (named, real) = contents()?;
    let (id, index) = compute_outboard(&named)?;
    let index = Arc::new(index);
    let version = snapshot(id, 1);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let scratch = Scratch::new()?;
    let mut task = DownloadTask::create(
        version,
        RootTrust::Community,
        &policy,
        scratch.file("stage"),
        scratch.file("published"),
    )?;
    let revoking = RevokedMeanwhile {
        index: &index,
        policy: &policy,
        seed: task.partial_seed(Arc::clone(&index))?,
    };
    let lease = task.begin_range(0, 1)?;
    let bytes = group(&real, 0)?;
    assert_eq!(
        task.commit_origin(&lease, version.origin_revision, bytes, &revoking),
        Err(XferError::MappingRevoked)
    );
    assert_eq!(task.check_policy(), Err(XferError::MappingRevoked));
    Ok(())
}
