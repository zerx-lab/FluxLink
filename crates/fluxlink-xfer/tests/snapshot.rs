use std::fs::{self, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{ContentBinding, SignedTicket};
use fluxlink_proto::{PolicyDecision, PolicyGuard};
use fluxlink_xfer::{
    CommittedRange, DownloadPolicyGuard, DownloadSnapshot, DownloadTask, IndependentVerifier,
    RootTrust, XferError, compute_outboard, encode_validated_range,
};

#[path = "snapshot/community_root.rs"]
mod community_root;
#[path = "snapshot/partial_seed.rs"]
mod partial_seed;

const GROUP: usize = 16_384;

struct MappingPolicy {
    revoked: AtomicBool,
    blocked_mapping: [u8; 16],
}

impl MappingPolicy {
    const fn new(blocked_mapping: [u8; 16]) -> Self {
        Self {
            revoked: AtomicBool::new(false),
            blocked_mapping,
        }
    }
}

impl PolicyGuard for MappingPolicy {
    fn check_ticket(&self, _ticket: &SignedTicket) -> PolicyDecision {
        PolicyDecision::Allow
    }

    fn check_content(&self, _content_id: &fluxlink_proto::control::ContentId) -> PolicyDecision {
        PolicyDecision::Allow
    }
}

impl DownloadPolicyGuard for MappingPolicy {
    fn check_mapping(&self, binding: &ContentBinding) -> PolicyDecision {
        if self.revoked.load(Ordering::Relaxed) && binding.mapping_id == self.blocked_mapping {
            PolicyDecision::Deny {
                code: AppErrorCode::MappingRevoked,
                reason: String::from("mapping removed"),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fluxlink-xfer-{}-{sequence}", std::process::id()));
            match fs::create_dir(&path) {
                Ok(()) => return Ok(Self(path)),
                Err(err) if err.kind() == io::ErrorKind::AlreadyExists => {}
                Err(err) => return Err(err),
            }
        }
    }

    fn file(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_dir_all(&self.0) {
            eprintln!("failed to remove transfer test directory: {error}");
        }
    }
}

fn discard_stage(task: DownloadTask<'_>, stage: &Path) -> Result<(), Box<dyn std::error::Error>> {
    #[cfg(unix)]
    task.discard()?;
    #[cfg(not(unix))]
    {
        assert!(matches!(task.discard(), Err(XferError::Io { .. })));
        fs::remove_file(stage)?;
    }
    assert!(!stage.try_exists()?);
    Ok(())
}

fn write_at(path: &Path, offset: usize, bytes: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).open(path)?;
    file.seek(SeekFrom::Start(offset as u64))?;
    file.write_all(bytes)?;
    file.sync_data()
}

fn snapshot(content_id: fluxlink_proto::control::ContentId, version: u8) -> DownloadSnapshot {
    DownloadSnapshot {
        epoch: u64::from(version),
        binding: ContentBinding {
            content_id,
            mapping_id: [1; 16],
        },
        origin_revision: [version; 32],
    }
}

#[test]
fn peer_and_origin_publish_once_with_cancellation_and_overlapping_hedges()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    let data = vec![0x45; GROUP * 2 + 4];
    let (id, outboard) = compute_outboard(&data)?;
    let snapshot = snapshot(id, 1);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut task = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;

    let no_authorization = task.begin_range(0, 1)?;
    let wrong_binding = ContentBinding {
        mapping_id: [9; 16],
        ..snapshot.binding
    };
    assert_eq!(
        task.commit_peer(&no_authorization, &wrong_binding, &[]),
        Err(XferError::BindingMismatch)
    );
    let cancelled = task.begin_range(0, 2)?;
    let loser = task.begin_range(0, 2)?;
    let winner = task.begin_range(0, 1)?;
    task.cancel(&cancelled)?;
    assert_eq!(
        task.commit_peer(&cancelled, &snapshot.binding, &[]),
        Err(XferError::StaleRange)
    );

    let partial = task.begin_range(0, 2)?;
    let two_groups = encode_validated_range(&data, &outboard, partial.request())?;
    let short = two_groups
        .get(..two_groups.len().saturating_sub(1))
        .ok_or("short frame")?;
    assert_eq!(
        task.commit_peer_reader(&partial, &snapshot.binding, short),
        Err(XferError::TruncatedResponse)
    );
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    let wire = encode_validated_range(&data, &outboard, winner.request())?;
    task.commit_peer(&winner, &snapshot.binding, &wire)?;
    assert_eq!(
        task.commit_peer(&loser, &snapshot.binding, &[]),
        Err(XferError::RangeOverlap)
    );
    let staged = fs::read(&stage)?;
    assert!(
        staged
            .get(GROUP..)
            .ok_or("tail")?
            .iter()
            .all(|&byte| byte == 0)
    );
    assert_eq!(task.publish(), Err(XferError::IncompleteDownload));
    assert!(!destination.exists());

    let forged = task.begin_range(1, 2)?;
    let error = task.commit_origin(
        &forged,
        snapshot.origin_revision,
        &vec![1; GROUP + 4],
        &outboard,
    );
    assert_eq!(error, Err(XferError::UnverifiedRange));
    assert!(!XferError::UnverifiedRange.should_penalize_peer());
    let tail = task.begin_range(1, 2)?;
    task.commit_origin(
        &tail,
        snapshot.origin_revision,
        data.get(GROUP..).ok_or("tail")?,
        &outboard,
    )?;

    fs::write(&destination, b"previous version")?;
    task.publish()?;
    assert_eq!(fs::read(&destination)?, data);
    assert!(!stage.exists());
    assert_eq!(task.publish(), Err(XferError::Published));
    Ok(())
}

// Interrupts the first read after the payload, where only the end-of-input check remains.
struct InterruptedAtEnd<'a> {
    data: &'a [u8],
    interrupted: bool,
}

impl Read for InterruptedAtEnd<'_> {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
        if self.data.is_empty() && !self.interrupted {
            self.interrupted = true;
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.data.read(buffer)
    }
}

#[test]
fn an_interrupted_end_check_keeps_a_verified_range() -> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let data = vec![0x2A; GROUP + 3];
    let (id, outboard) = compute_outboard(&data)?;
    let snapshot = snapshot(id, 1);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut task = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("published"),
    )?;
    let lease = task.begin_range(0, 2)?;
    let wire = encode_validated_range(&data, &outboard, lease.request())?;
    let mut trailing = wire.to_vec();
    trailing.push(0);
    let extra = task.begin_range(0, 2)?;
    let reader = |data| InterruptedAtEnd {
        data,
        interrupted: false,
    };
    assert_eq!(
        task.commit_peer_reader(&extra, &snapshot.binding, reader(&trailing)),
        Err(XferError::TrailingResponse)
    );
    let committed = task.commit_peer_reader(&lease, &snapshot.binding, reader(&wire))?;
    assert_eq!((committed.start_group, committed.group_count), (0, 2));
    task.publish()?;
    assert_eq!(fs::read(scratch.file("published"))?, data);
    Ok(())
}

#[test]
fn dropped_and_cancelled_leases_release_exactly_one_slot() -> Result<(), Box<dyn std::error::Error>>
{
    let scratch = Scratch::new()?;
    let data = b"final response";
    let (id, outboard) = compute_outboard(data)?;
    let snapshot = snapshot(id, 1);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut task = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        scratch.file("stage"),
        scratch.file("done"),
    )?;
    for _ in 0..512 {
        drop(task.begin_range(0, 1)?);
    }
    let mut pending = (0..256)
        .map(|_| task.begin_range(0, 1))
        .collect::<Result<Vec<_>, _>>()?;
    assert!(matches!(task.begin_range(0, 1), Err(XferError::RangeLimit)));
    let cancelled = pending.pop().ok_or("missing pending lease")?;
    task.cancel(&cancelled)?;
    assert_eq!(task.cancel(&cancelled), Err(XferError::StaleRange));
    let replacement = task.begin_range(0, 1)?;
    drop(cancelled);
    assert!(matches!(task.begin_range(0, 1), Err(XferError::RangeLimit)));
    std::thread::spawn(move || drop(pending))
        .join()
        .map_err(|_| "worker failed")?;
    let winner = task.begin_range(0, 1)?;
    task.commit_origin(&winner, snapshot.origin_revision, data, &outboard)?;
    assert_eq!(
        task.commit_peer(&replacement, &snapshot.binding, &[]),
        Err(XferError::RangeOverlap)
    );
    task.publish()?;
    assert_eq!(fs::read(scratch.file("done"))?, data);
    Ok(())
}

#[test]
fn source_version_change_invalidates_the_epoch_without_writing_replacement_bytes()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("first-stage");
    let destination = scratch.file("published");
    let old_data = vec![7; GROUP + 1];
    let new_data = vec![5; GROUP + 1];
    let (old_id, old_ob) = compute_outboard(&old_data)?;
    let (new_id, new_ob) = compute_outboard(&new_data)?;
    let old_version = snapshot(old_id, 1);
    let new_version = snapshot(new_id, 2);
    let policy = MappingPolicy::new(old_version.binding.mapping_id);
    let mut old = DownloadTask::create(
        old_version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;

    let first = old.begin_range(0, 1)?;
    let late = old.begin_range(1, 1)?;
    let origin = old.begin_range(1, 1)?;
    let wire = encode_validated_range(&old_data, &old_ob, first.request())?;
    let delayed_wire = encode_validated_range(&old_data, &old_ob, late.request())?;
    old.commit_peer(&first, &old_version.binding, &wire)?;
    assert_eq!(
        old.commit_origin(&origin, new_version.origin_revision, &[5], &new_ob),
        Err(XferError::OriginChanged)
    );
    assert_eq!(
        old.commit_peer(&late, &old_version.binding, &delayed_wire),
        Err(XferError::OriginChanged)
    );
    assert_eq!(fs::read(&stage)?.last(), Some(&0));
    assert_eq!(old.publish(), Err(XferError::OriginChanged));
    discard_stage(old, &stage)?;

    let stage = scratch.file("second-stage");
    let mut new = DownloadTask::create(
        new_version,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let replacement = new.begin_range(0, 2)?;
    assert_eq!(
        new.commit_peer(&late, &old_version.binding, &delayed_wire),
        Err(XferError::StaleRange)
    );
    new.commit_origin(
        &replacement,
        new_version.origin_revision,
        &new_data,
        &new_ob,
    )?;
    new.publish()?;
    assert_eq!(fs::read(&destination)?, new_data);
    Ok(())
}

#[test]
fn recovery_uses_durable_receipts_and_rechecks_staged_ranges()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    let data = vec![0x77; GROUP + 12];
    let (id, outboard) = compute_outboard(&data)?;
    let snapshot = snapshot(id, 3);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut original = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let head = original.begin_range(0, 1)?;
    let receipt = original.commit_origin(
        &head,
        snapshot.origin_revision,
        data.get(..GROUP).ok_or("head")?,
        &outboard,
    )?;
    drop(original);

    let tail = data.get(GROUP..).ok_or("tail")?;
    write_at(&stage, GROUP, tail)?;
    let mut resumed = DownloadTask::resume(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let old = CommittedRange {
        snapshot: DownloadSnapshot {
            epoch: 2,
            ..snapshot
        },
        ..receipt
    };
    assert_eq!(
        resumed.restore(&old, &outboard),
        Err(XferError::CheckpointMismatch)
    );
    write_at(&stage, 0, &[0])?;
    assert_eq!(
        resumed.restore(&receipt, &outboard),
        Err(XferError::UnverifiedRange)
    );
    write_at(&stage, 0, &[0x77])?;
    resumed.restore(&receipt, &outboard)?;
    assert_eq!(fs::read(&stage)?, data);
    assert_eq!(resumed.publish(), Err(XferError::IncompleteDownload));
    let lease = resumed.begin_range(1, 1)?;
    resumed.commit_origin(&lease, snapshot.origin_revision, tail, &outboard)?;
    resumed.publish()?;
    assert_eq!(fs::read(&destination)?, data);
    Ok(())
}

struct OriginCheck<'a> {
    expected: &'a [u8],
    revoke: Option<&'a AtomicBool>,
}

impl IndependentVerifier for OriginCheck<'_> {
    fn verify(&self, staged: &mut dyn Read) -> io::Result<bool> {
        let mut actual = Vec::new();
        staged.read_to_end(&mut actual)?;
        if let Some(revoke) = self.revoke {
            revoke.store(true, Ordering::Relaxed);
        }
        Ok(actual == self.expected)
    }
}

#[test]
fn publication_revalidates_disk_and_enforces_independent_origin_authenticity()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let destination = scratch.file("published");
    let data = b"candidate representation";
    let (id, outboard) = compute_outboard(data)?;
    let snapshot = snapshot(id, 4);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);

    let stage = scratch.file("corrupted-stage");
    let mut corrupted = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let lease = corrupted.begin_range(0, 1)?;
    corrupted.commit_origin(&lease, snapshot.origin_revision, data, &outboard)?;
    write_at(&stage, 0, b"X")?;
    assert_eq!(corrupted.publish(), Err(XferError::FinalRootMismatch));
    assert!(!destination.exists());

    let stage = scratch.file("independent-stage");
    let check = OriginCheck {
        expected: b"authoritative origin data",
        revoke: None,
    };
    let mut forged = DownloadTask::create(
        snapshot,
        RootTrust::Independent(&check),
        &policy,
        &stage,
        &destination,
    )?;
    let lease = forged.begin_range(0, 1)?;
    forged.commit_origin(&lease, snapshot.origin_revision, data, &outboard)?;
    assert_eq!(
        forged.publish(),
        Err(XferError::IndependentVerificationFailed)
    );
    assert!(!destination.exists());
    assert!(!XferError::IndependentVerificationFailed.should_penalize_peer());
    Ok(())
}

#[test]
fn replaced_staging_entry_never_overwrites_an_existing_destination()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    fs::write(&destination, b"previous")?;
    let data = b"authentic";
    let (id, outboard) = compute_outboard(data)?;
    let snapshot = snapshot(id, 6);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut task = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let lease = task.begin_range(0, 1)?;
    task.commit_origin(&lease, snapshot.origin_revision, data, &outboard)?;
    fs::rename(&stage, scratch.file("detached"))?;
    fs::write(&stage, b"different")?;
    assert_eq!(task.publish(), Err(XferError::FinalRootMismatch));
    assert_eq!(fs::read(&destination)?, b"previous");
    #[cfg(unix)]
    assert_eq!(task.discard(), Err(XferError::FinalRootMismatch));
    #[cfg(not(unix))]
    assert!(matches!(task.discard(), Err(XferError::Io { .. })));
    assert_eq!(fs::read(&stage)?, b"different");
    Ok(())
}

#[cfg(unix)]
#[test]
fn recovery_rejects_a_stage_hard_linked_to_the_destination()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    fs::write(&destination, b"previous")?;
    fs::hard_link(&destination, &stage)?;
    let (id, _) = compute_outboard(b"new data")?;
    let snapshot = snapshot(id, 7);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    assert!(matches!(
        DownloadTask::resume(
            snapshot,
            RootTrust::AuthenticatedRoot,
            &policy,
            &stage,
            &destination,
        ),
        Err(XferError::FinalRootMismatch)
    ));
    assert_eq!(fs::read(&destination)?, b"previous");
    Ok(())
}

struct FinalCheck<'a> {
    reference: &'a Path,
    append_to: Option<&'a Path>,
}

impl IndependentVerifier for FinalCheck<'_> {
    fn verify(&self, staged: &mut dyn Read) -> io::Result<bool> {
        let mut actual = Vec::new();
        staged.read_to_end(&mut actual)?;
        let expected = fs::read(self.reference)?;
        if let Some(path) = self.append_to {
            write_at(path, actual.len(), b"extra")?;
        }
        Ok(actual == expected)
    }
}

#[test]
fn final_check_rejects_late_growth_and_invalidates_the_snapshot_on_io_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let reference = scratch.file("trusted");
    let stage = scratch.file("stage");
    let destination = scratch.file("published");
    let data = b"approved";
    let (id, outboard) = compute_outboard(data)?;
    let snapshot = snapshot(id, 8);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    for append_to in [None, Some(stage.as_path())] {
        let verifier = FinalCheck {
            reference: &reference,
            append_to,
        };
        let mut task = DownloadTask::create(
            snapshot,
            RootTrust::Independent(&verifier),
            &policy,
            &stage,
            &destination,
        )?;
        let lease = task.begin_range(0, 1)?;
        task.commit_origin(&lease, snapshot.origin_revision, data, &outboard)?;
        if append_to.is_none() {
            assert!(matches!(task.publish(), Err(XferError::Io { .. })));
            fs::write(&reference, data)?;
            assert!(matches!(task.publish(), Err(XferError::Io { .. })));
        } else {
            assert_eq!(task.publish(), Err(XferError::FinalRootMismatch));
        }
        assert!(!destination.try_exists()?);
        discard_stage(task, &stage)?;
    }
    Ok(())
}

#[test]
fn mapping_revocation_blocks_pending_writes_and_publication_after_final_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let scratch = Scratch::new()?;
    let destination = scratch.file("published");
    let stage = scratch.file("stage");
    let idle_stage = scratch.file("idle");
    let data = b"approved data";
    let (id, outboard) = compute_outboard(data)?;
    let snapshot = snapshot(id, 5);
    let policy = MappingPolicy::new(snapshot.binding.mapping_id);
    let mut idle = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &idle_stage,
        &destination,
    )?;
    idle.revoke_mapping([2; 16]);
    let pending = idle.begin_range(0, 1)?;
    idle.revoke_mapping(snapshot.binding.mapping_id);
    assert_eq!(
        idle.commit_origin(&pending, snapshot.origin_revision, data, &outboard),
        Err(XferError::MappingRevoked)
    );
    assert_eq!(
        XferError::MappingRevoked
            .app_error_code()
            .map(AppErrorCode::as_u32)
            .and_then(AppErrorCode::from_u32),
        Some(AppErrorCode::MappingRevoked)
    );
    discard_stage(idle, &idle_stage)?;
    let mut writer = DownloadTask::create(
        snapshot,
        RootTrust::AuthenticatedRoot,
        &policy,
        &stage,
        &destination,
    )?;
    let lease = writer.begin_range(0, 1)?;
    policy.revoked.store(true, Ordering::Relaxed);
    assert_eq!(
        writer.commit_origin(&lease, snapshot.origin_revision, data, &outboard),
        Err(XferError::MappingRevoked)
    );
    assert!(fs::read(&stage)?.iter().all(|&byte| byte == 0));
    policy.revoked.store(false, Ordering::Relaxed);
    assert!(matches!(
        writer.begin_range(0, 1),
        Err(XferError::MappingRevoked)
    ));
    discard_stage(writer, &stage)?;

    let check = OriginCheck {
        expected: data,
        revoke: Some(&policy.revoked),
    };
    let mut publisher = DownloadTask::create(
        snapshot,
        RootTrust::Independent(&check),
        &policy,
        &stage,
        &destination,
    )?;
    let lease = publisher.begin_range(0, 1)?;
    publisher.commit_origin(&lease, snapshot.origin_revision, data, &outboard)?;
    assert_eq!(publisher.publish(), Err(XferError::MappingRevoked));
    assert!(!destination.exists());
    discard_stage(publisher, &stage)?;

    let another = DownloadSnapshot {
        binding: ContentBinding {
            mapping_id: [2; 16],
            ..snapshot.binding
        },
        ..snapshot
    };
    let trusted = OriginCheck {
        expected: data,
        revoke: None,
    };
    let mut unaffected = DownloadTask::create(
        another,
        RootTrust::Independent(&trusted),
        &policy,
        &stage,
        &destination,
    )?;
    let lease = unaffected.begin_range(0, 1)?;
    unaffected.commit_origin(&lease, another.origin_revision, data, &outboard)?;
    unaffected.publish()?;
    assert_eq!(fs::read(&destination)?, data);
    Ok(())
}
