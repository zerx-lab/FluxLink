use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Barrier};
use std::thread;

use fluxlink_proto::control::ContentId;
use fluxlink_xfer::{
    CHUNK_GROUP_SIZE_BYTES, FileSeed, MAX_CONTENT_BYTES, MAX_RANGE_GROUPS, RangeRequest, XferError,
    compute_outboard, decode_and_verify_range, encode_validated_range,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new(data: &[u8]) -> io::Result<Self> {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        loop {
            let sequence = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir()
                .join(format!("fluxlink-seed-{}-{sequence}", std::process::id()));
            match File::create_new(&path) {
                Ok(mut file) => {
                    let scratch = Self(path);
                    file.write_all(data)?;
                    return Ok(scratch);
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(error),
            }
        }
    }

    fn reader(&self) -> io::Result<File> {
        File::open(&self.0)
    }

    fn writer(&self) -> io::Result<File> {
        File::options().read(true).write(true).open(&self.0)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        if let Err(error) = fs::remove_file(&self.0) {
            eprintln!("failed to remove seed test file: {error}");
        }
    }
}

fn request(content_id: ContentId, start_group: u64, group_count: u32) -> RangeRequest {
    RangeRequest {
        content_id,
        start_group,
        group_count,
        omit_proof: false,
    }
}

#[test]
fn binds_the_trusted_root_and_size_before_serving() -> Result<(), Box<dyn std::error::Error>> {
    let data = b"authorized file";
    let scratch = Scratch::new(data)?;
    let (id, _) = compute_outboard(data)?;
    #[cfg(unix)]
    {
        let directory = File::open(std::env::temp_dir())?;
        assert!(matches!(
            FileSeed::open(directory, id),
            Err(XferError::Io { .. })
        ));
    }
    let mut other = id;
    *other.blake3_root_hash.first_mut().ok_or("root")? ^= 1;
    let huge = ContentId {
        total_bytes: MAX_CONTENT_BYTES,
        ..id
    };
    for wrong in [other, huge] {
        assert!(matches!(
            FileSeed::open(scratch.reader()?, wrong),
            Err(XferError::LocalDataChanged)
        ));
    }

    let seed = FileSeed::open(scratch.reader()?, id)?;
    assert_eq!(seed.content_id(), id);
    assert_eq!(
        seed.encode(&request(other, 0, 1)),
        Err(XferError::BindingMismatch)
    );
    for invalid in [
        request(id, 1, 1),
        request(id, u64::MAX, 1),
        request(id, 0, 0),
    ] {
        assert!(matches!(
            seed.encode(&invalid),
            Err(XferError::InvalidRange { .. })
        ));
    }
    let mut no_proof = request(id, 0, 1);
    no_proof.omit_proof = true;
    assert_eq!(seed.encode(&no_proof), Err(XferError::ProofRequired));
    Ok(())
}

#[test]
fn concurrent_ranges_preserve_the_cursor_and_match_memory_proofs()
-> Result<(), Box<dyn std::error::Error>> {
    let group = usize::try_from(CHUNK_GROUP_SIZE_BYTES)?;
    let tail_start = group.saturating_mul(8);
    let mut data = vec![0; tail_start.saturating_add(37)];
    for (i, part) in data.chunks_mut(group).enumerate() {
        part.fill(u8::try_from(i)?);
    }
    let scratch = Scratch::new(&data)?;
    let (id, outboard) = compute_outboard(&data)?;
    let middle = request(id, 1, 6);
    let tail = request(id, 8, 1);
    let expected = encode_validated_range(&data, &outboard, &middle)?;
    let sidecar = Scratch::new(&[])?;
    for disk in [false, true] {
        let mut cursor = scratch.reader()?;
        cursor.seek(SeekFrom::Start(11))?;
        let file = cursor.try_clone()?;
        let seed = Arc::new(if disk {
            let mut index = sidecar.writer()?;
            index.seek(SeekFrom::Start(17))?;
            FileSeed::open_with_outboard(file, id, index)?
        } else {
            FileSeed::open(file, id)?
        });
        let barrier = Barrier::new(2);
        let (worker, last) = thread::scope(|scope| {
            let shared = Arc::clone(&seed);
            let gate = &barrier;
            let worker = scope.spawn(move || {
                gate.wait();
                shared.encode(&middle)
            });
            barrier.wait();
            let last = seed.encode(&tail);
            (worker.join(), last)
        });
        assert_eq!(worker.map_err(|_| "seed worker failed")??, expected);
        assert_eq!(
            decode_and_verify_range(&last?, &tail)?.as_ref(),
            data.get(tail_start..).ok_or("tail")?
        );
        assert_eq!(cursor.stream_position()?, 11);
    }
    Ok(())
}

#[test]
fn disk_index_requires_explicit_empty_separate_storage() -> Result<(), Box<dyn std::error::Error>> {
    let data = vec![1; usize::try_from(CHUNK_GROUP_SIZE_BYTES)?.saturating_add(1)];
    let source = Scratch::new(&data)?;
    let (id, _) = compute_outboard(&data)?;
    assert!(matches!(
        FileSeed::open_with_memory_limit(source.reader()?, id, 0),
        Err(XferError::InvalidRange { .. })
    ));
    let existing = Scratch::new(b"other host data")?;
    for invalid in [source.writer()?, existing.writer()?] {
        assert!(matches!(
            FileSeed::open_with_outboard(source.reader()?, id, invalid),
            Err(XferError::Io { .. })
        ));
    }
    assert_eq!(fs::read(&source.0)?, data);
    assert_eq!(fs::read(&existing.0)?, b"other host data");

    let sidecar = Scratch::new(&[])?;
    let seed = FileSeed::open_with_outboard(source.reader()?, id, sidecar.writer()?)?;
    let mut writer = sidecar.writer()?;
    writer.write_all(&[0; 64])?;
    drop(writer);
    assert_eq!(
        seed.encode(&request(id, 0, 1)),
        Err(XferError::LocalDataChanged)
    );
    Ok(())
}

#[test]
fn a_stored_index_serves_again_without_reading_the_file() -> Result<(), Box<dyn std::error::Error>>
{
    let data = vec![3; usize::try_from(CHUNK_GROUP_SIZE_BYTES)?.saturating_add(1)];
    let (id, _) = compute_outboard(&data)?;
    let source = Scratch::new(&data)?;
    let sidecar = Scratch::new(&[])?;
    let created = FileSeed::create(source.reader()?, sidecar.writer()?, &|| false)?;
    assert_eq!(created.content_id(), id);
    let both = request(id, 0, 2);
    let expected = created.encode(&both)?;
    drop(created);
    let reopened = FileSeed::reopen(source.reader()?, id, sidecar.reader()?)?;
    assert_eq!(reopened.encode(&both)?, expected);

    // The same length with other bytes opens, but never leaves the host.
    let other = Scratch::new(&vec![4; data.len()])?;
    let changed = FileSeed::reopen(other.reader()?, id, sidecar.reader()?)?;
    assert_eq!(changed.encode(&both), Err(XferError::LocalDataChanged));
    // A cut index or an empty file does not open.
    let cut = Scratch::new(&[0; 63])?;
    let nothing = ContentId {
        total_bytes: 0,
        ..id
    };
    let empty = Scratch::new(&[])?;
    assert!(FileSeed::reopen(source.reader()?, id, cut.reader()?).is_err());
    assert!(FileSeed::reopen(empty.reader()?, nothing, empty.reader()?).is_err());
    assert!(FileSeed::create(empty.reader()?, sidecar.writer()?, &|| false).is_err());
    let unfinished = Scratch::new(&[])?;
    assert!(FileSeed::create(source.reader()?, unfinished.writer()?, &|| true).is_err());
    Ok(())
}

#[test]
fn late_mutation_with_restored_timestamp_discards_the_entire_response()
-> Result<(), Box<dyn std::error::Error>> {
    let data = vec![7; usize::try_from(CHUNK_GROUP_SIZE_BYTES)?.saturating_add(1)];
    let scratch = Scratch::new(&data)?;
    let (id, _) = compute_outboard(&data)?;
    let seed = FileSeed::open(scratch.reader()?, id)?;
    let both = request(id, 0, 2);
    assert_eq!(decode_and_verify_range(&seed.encode(&both)?, &both)?, data);
    let mut writer = scratch.writer()?;
    let modified = writer.metadata()?.modified()?;
    writer.seek(SeekFrom::Start(CHUNK_GROUP_SIZE_BYTES))?;
    writer.write_all(&[8])?;
    writer.set_modified(modified)?;
    drop(writer);
    assert_eq!(seed.encode(&both), Err(XferError::LocalDataChanged));
    // Even the unchanged first group is no longer available from this shared seed.
    let prefix = request(id, 0, 1);
    assert_eq!(seed.encode(&prefix), Err(XferError::LocalDataChanged));
    let mut writer = scratch.writer()?;
    writer.seek(SeekFrom::Start(CHUNK_GROUP_SIZE_BYTES))?;
    writer.write_all(&[7])?;
    writer.set_modified(modified)?;
    drop(writer);
    assert_eq!(seed.encode(&both), Err(XferError::LocalDataChanged));
    let reopened = FileSeed::open(scratch.reader()?, id)?;
    assert_eq!(
        decode_and_verify_range(&reopened.encode(&both)?, &both)?,
        data
    );
    Ok(())
}

#[test]
fn size_changes_reject_an_unchanged_prefix() -> Result<(), Box<dyn std::error::Error>> {
    let data = vec![9; usize::try_from(CHUNK_GROUP_SIZE_BYTES)?.saturating_add(2)];
    let (id, _) = compute_outboard(&data)?;
    let shorter = id.total_bytes.saturating_sub(1);
    let longer = id.total_bytes.saturating_add(1);
    for new_len in [shorter, longer] {
        let scratch = Scratch::new(&data)?;
        let seed = FileSeed::open(scratch.reader()?, id)?;
        let writer = scratch.writer()?;
        let modified = writer.metadata()?.modified()?;
        writer.set_len(new_len)?;
        writer.set_modified(modified)?;
        drop(writer);
        assert_eq!(
            seed.encode(&request(id, 0, 1)),
            Err(XferError::LocalDataChanged)
        );
    }
    Ok(())
}

#[test]
fn tiny_frame_cannot_satisfy_a_maximum_range() -> Result<(), Box<dyn std::error::Error>> {
    let id = ContentId {
        blake3_root_hash: [0; 32],
        total_bytes: CHUNK_GROUP_SIZE_BYTES
            .checked_mul(u64::from(MAX_RANGE_GROUPS))
            .ok_or("maximum request size overflows")?,
    };
    assert_eq!(
        decode_and_verify_range(&[0], &request(id, 0, MAX_RANGE_GROUPS)),
        Err(XferError::TruncatedResponse)
    );
    Ok(())
}
