use std::fs::{self, File};
use std::io;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, mpsc};
use std::time::Duration;

use bao_tree::blake3::Hash;
use bao_tree::io::outboard::PreOrderOutboard;
use bao_tree::io::sync::Outboard;
use bao_tree::{BaoTree, TreeNode};
use fluxlink_proto::AppErrorCode;
use fluxlink_xfer::{
    DownloadTask, RangeRequest, RootTrust, XferError, compute_outboard, decode_and_verify_range,
    encode_validated_range,
};

use super::{GROUP, MappingPolicy, OriginCheck, Scratch, snapshot, write_at};

#[test]
fn only_complete_checkpoints_can_supply_a_response() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    // The sparse gap has the right hash even before it is committed.
    let mut data = vec![0; GROUP * 2];
    data.extend_from_slice(b"tail");
    let (id, index) = compute_outboard(&data)?;
    let index = Arc::new(index);
    let version = snapshot(id, 1);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("published"),
    )?;
    let seed = task.partial_seed(Arc::clone(&index))?;
    let all = task.begin_range(0, 3)?;
    let first = task.begin_range(0, 1)?;
    let tail = task.begin_range(2, 1)?;
    let rejected = task.begin_range(2, 1)?;
    let mut trailing = encode_validated_range(&data, &index, rejected.request())?.to_vec();
    trailing.push(0);
    assert_eq!(
        task.commit_peer(&rejected, &version.binding, &trailing),
        Err(XferError::TrailingResponse)
    );
    assert_eq!(seed.available()?, []);
    assert_eq!(seed.encode(tail.request()), Err(XferError::Unavailable));
    let encoded = encode_validated_range(&data, &index, tail.request())?;
    task.commit_peer(&tail, &version.binding, &encoded)?;
    assert_eq!(seed.encode(tail.request())?, encoded);
    task.commit_origin(
        &first,
        version.origin_revision,
        data.get(..GROUP).ok_or("first")?,
        index.as_ref(),
    )?;
    assert_eq!(seed.available()?, [0..1, 2..3]);
    assert!(task.confirmed_groups().eq([0..1, 2..3]));
    assert_eq!(seed.encode(all.request()), Err(XferError::Unavailable));
    assert_eq!(
        XferError::Unavailable.app_error_code(),
        Some(AppErrorCode::Unavailable)
    );
    let gap = task.begin_range(1, 1)?;
    task.commit_origin(
        &gap,
        version.origin_revision,
        data.get(GROUP..GROUP * 2).ok_or("gap")?,
        index.as_ref(),
    )?;
    assert!(seed.available()?.into_iter().eq(std::iter::once(0..3)));
    let wire = seed.encode(all.request())?;
    assert_eq!(
        decode_and_verify_range(&wire, all.request())?.as_ref(),
        data
    );
    task.publish()?;
    assert_eq!(seed.available(), Err(XferError::Published));
    assert_eq!(seed.encode(all.request()), Err(XferError::Published));
    Ok(())
}

#[test]
fn recovery_uses_disk_proofs_without_reviving_the_old_handle()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    let data = vec![0x57; GROUP + 17];
    let (id, index) = compute_outboard(&data)?;
    let version = snapshot(id, 2);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let sidecar = scratch.file("index");
    fs::write(&sidecar, index.data)?;
    let disk = Arc::new(PreOrderOutboard {
        tree: index.tree,
        root: index.root,
        data: File::open(sidecar)?,
    });
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let lease = task.begin_range(0, 1)?;
    let head = data.get(..GROUP).ok_or("head")?;
    let receipt = task.commit_origin(&lease, version.origin_revision, head, disk.as_ref())?;
    let old = task.partial_seed(Arc::clone(&disk))?;
    drop(task);
    let mut resumed = DownloadTask::resume(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let live = resumed.partial_seed(Arc::clone(&disk))?;
    assert_eq!(live.encode(lease.request()), Err(XferError::Unavailable));
    resumed.restore(&receipt, disk.as_ref())?;
    let wire = live.encode(lease.request())?;
    assert_eq!(
        decode_and_verify_range(&wire, lease.request())?.as_ref(),
        head
    );
    assert_eq!(old.encode(lease.request()), Err(XferError::StaleRange));
    resumed.invalidate_origin();
    assert_eq!(live.available(), Err(XferError::OriginChanged));
    Ok(())
}

#[test]
fn candidate_roots_and_mismatched_indexes_cannot_seed() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let data = b"authenticated bytes";
    let (id, index) = compute_outboard(data)?;
    let version = snapshot(id, 3);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let verifier = OriginCheck {
        expected: data,
        revoke: None,
    };
    let mut candidate = DownloadTask::create(
        version,
        RootTrust::Independent(&verifier),
        &policy,
        scratch.file("candidate"),
        scratch.file("final"),
    )?;
    let lease = candidate.begin_range(0, 1)?;
    candidate.commit_origin(&lease, version.origin_revision, data, &index)?;
    let index = Arc::new(index);
    assert!(matches!(
        candidate.partial_seed(Arc::clone(&index)),
        Err(XferError::PolicyDenied)
    ));
    let task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("final"),
    )?;
    let (_, mut wrong_root) = compute_outboard(b"other")?;
    let wrong_size = PreOrderOutboard {
        root: index.root,
        tree: wrong_root.tree,
        data: Vec::<u8>::new(),
    };
    wrong_root.tree = index.tree;
    for invalid in [wrong_size, wrong_root] {
        assert!(matches!(
            task.partial_seed(Arc::new(invalid)),
            Err(XferError::UnverifiedRange)
        ));
    }
    let seed = task.partial_seed(index)?;
    super::discard_stage(task, &scratch.file("stage"))?;
    assert_eq!(seed.available(), Err(XferError::StaleRange));
    Ok(())
}

#[test]
fn index_error_retires_only_the_seed() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    let mut data = vec![0u8; GROUP * 2 + 7];
    for (i, byte) in data.iter_mut().enumerate() {
        *byte = u8::try_from(i % 251)?;
    }
    let (id, index) = compute_outboard(&data)?;
    let version = snapshot(id, 8);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let good = Arc::new(index);
    let head = task.begin_range(0, 1)?;
    task.commit_origin(
        &head,
        version.origin_revision,
        data.get(..GROUP).ok_or("head")?,
        good.as_ref(),
    )?;
    let mut damaged = good.data.clone();
    *damaged.first_mut().ok_or("empty index")? ^= 1;
    let damaged = Arc::new(PreOrderOutboard {
        root: good.root,
        tree: good.tree,
        data: damaged,
    });
    let seed = task.partial_seed(damaged)?;
    let available = std::iter::once(0_u64..1).collect::<Vec<_>>();
    assert_eq!(seed.available()?, available);
    let request = RangeRequest {
        content_id: id,
        start_group: 0,
        group_count: 1,
        omit_proof: false,
    };
    assert_eq!(seed.encode(&request), Err(XferError::UnverifiedRange));
    assert_eq!(seed.available(), Err(XferError::UnverifiedRange));
    // Only the damaged seed is retired; the local download keeps its index.
    let tail = task.begin_range(1, 2)?;
    task.commit_origin(
        &tail,
        version.origin_revision,
        data.get(GROUP..).ok_or("tail")?,
        good.as_ref(),
    )?;
    task.publish()?;
    assert_eq!(fs::read(&destination)?, data);
    Ok(())
}

// A host index whose backing store ends early, reported the way `Read::read_exact` does.
struct TruncatedIndex(PreOrderOutboard<Vec<u8>>);

impl Outboard for TruncatedIndex {
    fn root(&self) -> Hash {
        self.0.root
    }
    fn tree(&self) -> BaoTree {
        self.0.tree
    }
    fn load(&self, _node: TreeNode) -> io::Result<Option<(Hash, Hash)>> {
        Err(io::ErrorKind::UnexpectedEof.into())
    }
}

#[test]
fn truncated_index_does_not_condemn_the_staged_bytes() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let destination = scratch.file("published");
    let data = vec![3; GROUP + 9];
    let (id, index) = compute_outboard(&data)?;
    let version = snapshot(id, 9);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        &destination,
    )?;
    let lease = task.begin_range(0, 2)?;
    task.commit_origin(&lease, version.origin_revision, &data, &index)?;
    let seed = task.partial_seed(Arc::new(TruncatedIndex(index)))?;
    assert!(matches!(
        seed.encode(lease.request()),
        Err(XferError::Io { .. })
    ));
    assert_eq!(seed.available(), Err(XferError::UnverifiedRange));
    // The download itself is intact and must survive its unusable upload index.
    task.publish()?;
    assert_eq!(fs::read(&destination)?, data);
    Ok(())
}

#[test]
fn a_changed_leaf_retires_all_views_even_if_repaired() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let data = vec![1; GROUP + 1];
    let (id, index) = compute_outboard(&data)?;
    let index = Arc::new(index);
    let version = snapshot(id, 4);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        scratch.file("final"),
    )?;
    let lease = task.begin_range(0, 2)?;
    task.commit_origin(&lease, version.origin_revision, &data, index.as_ref())?;
    let first = task.partial_seed(Arc::clone(&index))?;
    let second = task.partial_seed(Arc::clone(&index))?;
    write_at(&stage, GROUP, &[2])?;
    assert_eq!(
        first.encode(lease.request()),
        Err(XferError::LocalDataChanged)
    );
    write_at(&stage, GROUP, &[1])?;
    assert_eq!(second.available(), Err(XferError::LocalDataChanged));
    assert!(matches!(
        task.partial_seed(index),
        Err(XferError::LocalDataChanged)
    ));
    Ok(())
}

#[test]
fn changed_stage_length_retires_the_view_before_advertising()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let data = b"ok";
    let (id, index) = compute_outboard(data)?;
    let version = snapshot(id, 7);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        scratch.file("final"),
    )?;
    let lease = task.begin_range(0, 1)?;
    task.commit_origin(&lease, version.origin_revision, data, &index)?;
    let seed = task.partial_seed(Arc::new(index))?;
    write_at(&stage, data.len(), b"extra")?;
    assert_eq!(seed.available(), Err(XferError::LocalDataChanged));
    fs::write(&stage, data)?;
    assert_eq!(
        seed.encode(lease.request()),
        Err(XferError::LocalDataChanged)
    );
    Ok(())
}

#[test]
fn a_seed_policy_check_permanently_revokes_the_original_task()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let (id, index) = compute_outboard(b"authorized")?;
    let version = snapshot(id, 5);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("final"),
    )?;
    let seed = task.partial_seed(Arc::new(index))?;
    policy.revoked.store(true, Ordering::Release);
    assert_eq!(seed.available(), Err(XferError::MappingRevoked));
    policy.revoked.store(false, Ordering::Release);
    assert_eq!(task.check_policy(), Err(XferError::MappingRevoked));
    assert_eq!(seed.available(), Err(XferError::MappingRevoked));
    Ok(())
}

// Pause a real proof lookup to exercise invalidation while a worker owns the
// file. Bounded waits make failure deterministic even if a lookup is skipped.
struct PausedIndex {
    index: PreOrderOutboard<Vec<u8>>,
    started: mpsc::Sender<()>,
    resume: Mutex<mpsc::Receiver<()>>,
}

const LIMIT: Duration = Duration::from_secs(5);

impl Outboard for PausedIndex {
    fn root(&self) -> Hash {
        self.index.root
    }
    fn tree(&self) -> BaoTree {
        self.index.tree
    }
    fn load(&self, node: TreeNode) -> io::Result<Option<(Hash, Hash)>> {
        self.started.send(()).map_err(io::Error::other)?;
        self.resume
            .lock()
            .map_err(|_| io::Error::other("gate poisoned"))?
            .recv_timeout(LIMIT)
            .map_err(io::Error::other)?;
        self.index.load(node)
    }
}

#[test]
fn revocation_does_not_wait_for_a_blocked_read_or_leak_its_result()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let data = vec![7; GROUP + 1];
    let (id, index) = compute_outboard(&data)?;
    let version = snapshot(id, 6);
    let policy = MappingPolicy::new(version.binding.mapping_id);
    let mut task = DownloadTask::create(
        version,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("final"),
    )?;
    let lease = task.begin_range(0, 1)?;
    task.commit_origin(
        &lease,
        version.origin_revision,
        data.get(..GROUP).ok_or("head")?,
        &index,
    )?;
    let (started, waiting) = mpsc::channel();
    let (release, resume) = mpsc::channel();
    let seed = task.partial_seed(Arc::new(PausedIndex {
        index,
        started,
        resume: Mutex::new(resume),
    }))?;
    std::thread::scope(|scope| -> Result<(), Box<dyn std::error::Error>> {
        let read = scope.spawn(|| seed.encode(lease.request()));
        waiting.recv_timeout(LIMIT)?;
        task.revoke();
        release.send(())?;
        assert_eq!(
            read.join().map_err(|_| "reader failed")?,
            Err(XferError::ContentRevoked)
        );
        Ok(())
    })
}
