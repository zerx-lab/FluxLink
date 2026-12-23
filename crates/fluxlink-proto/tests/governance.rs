use ed25519_dalek::SigningKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::admission::{SourceVisibility, Trust};
use fluxlink_proto::control::{
    ContentId, ContentStatus, HttpValidator, PolicyAction, PolicyEnvelope, PolicyRevision,
    PolicyTarget, ResourceKey,
};
use fluxlink_proto::governance::{
    Classification, Connectivity, Directory, FileClass, GovernanceError, Grant, Offer, Participant,
    Review, Route, Rules, Selection, SourceKind,
};
use fluxlink_proto::revocation::{PolicyError, PolicyState};
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
};

#[path = "governance/adversarial.rs"]
mod adversarial;

const NOW: i64 = 1_000;
const EXPIRY: i64 = 1_030;
const EXE: &[u8] = b"MZ0123456789abcdef";

fn http(url: &str, id: ContentId) -> ResourceKey {
    ResourceKey::HttpUrl {
        normalized_url: url.into(),
        total_bytes: id.total_bytes,
        validator: HttpValidator::ETag("\"v1\"".into()),
    }
}

fn review(id: u8, classification: Classification, resource: &ResourceKey) -> Review<'_> {
    Review {
        mapping_id: [id; 16],
        classification,
        status: ContentStatus::Active,
        resource,
        visibility: &[SourceVisibility::PublicAnonymous],
        trust: Trust::Verified,
        consent: true,
    }
}

fn member(binding: ContentBinding, id: u8) -> Participant {
    Participant {
        app_id: 1,
        peer: PeerId([id; 32]),
        binding,
        consent: true,
    }
}

fn grant(binding: ContentBinding, id: u8, route: Route) -> Grant {
    Grant {
        initiator: member(binding, 1),
        responder: member(binding, 2),
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([id; 16]),
        lifetime_secs: 120,
        punch_budget: 8,
        renewable: false,
        route,
    }
}

struct Community {
    directory: Directory,
    key: SigningKey,
    original: ContentBinding,
}

impl Community {
    fn new() -> Result<Self, GovernanceError> {
        let mut directory = Directory::new(1, 1, 16);
        let finding = Classification::inspect(EXE, None)?;
        let original = directory.enroll(&review(
            1,
            finding,
            &http("https://a.example/app.exe", finding.content_id()),
        ))?;
        Ok(Self {
            directory,
            key: SigningKey::from_bytes(&[42; 32]),
            original,
        })
    }

    // A fresh receiver may have missed every preceding snapshot, including a temporary ban.
    fn publish(&mut self, sequence: u64, rules: Rules) -> Result<PolicyState, GovernanceError> {
        let revision = PolicyRevision {
            sequence,
            base_sequence: None,
            min_policy_epoch: 1,
            issued_at: NOW,
            expires_at: EXPIRY,
        };
        let wire = self
            .directory
            .publish(rules, revision, "policy".into(), &self.key, NOW)?;
        let envelope = PolicyEnvelope::decode(&wire)?;
        let key = self.key.verifying_key();
        envelope.verify(&key)?;
        let mut receiver = PolicyState::new(1, 1);
        receiver.apply_verified_envelope(envelope, &key, NOW)?;
        Ok(receiver)
    }

    fn issue(&mut self, request: Grant) -> Result<SignedTicket, GovernanceError> {
        let signed = self
            .directory
            .issue(request, "issuer".into(), &self.key, NOW)?;
        let ticket = SignedTicket::decode(&signed.encode())?;
        ticket.verify(&self.key.verifying_key())?;
        Ok(ticket)
    }
}

#[test]
fn class_ban_follows_bytes_across_names_and_protocols_but_source_ban_is_local()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let finding = Classification::inspect(EXE, Some("application/octet-stream"))?;
    let id = finding.content_id();
    let renamed = host.directory.enroll(&review(
        2,
        finding,
        &http("https://b.example/photo.jpg", id),
    ))?;
    let ftp = host.directory.enroll(&review(
        3,
        finding,
        &ResourceKey::FtpUrl {
            normalized_url: "ftp://c.example/book.pdf".into(),
            total_bytes: id.total_bytes,
            mdtm: None,
        },
    ))?;
    let frozen = host.publish(
        1,
        Rules {
            denied_sources: [SourceKind::Ftp].into(),
            ..Rules::default()
        },
    )?;
    assert!(matches!(
        frozen.check_binding(ftp, NOW),
        Err(PolicyError::Revoked {
            code: AppErrorCode::MappingRevoked,
            ..
        })
    ));
    assert!(host.issue(grant(ftp, 1, Route::Direct)).is_err());
    for binding in [host.original, renamed] {
        frozen.check_binding(binding, NOW)?;
        host.directory.admit(member(binding, 1), NOW)?;
    }
    let old = host.issue(grant(renamed, 2, Route::Direct))?;
    frozen.check_ticket(&old, NOW)?;

    let banned = host.publish(
        2,
        Rules {
            denied_classes: [FileClass::Executable].into(),
            ..Rules::default()
        },
    )?;
    for binding in [host.original, renamed, ftp] {
        assert!(matches!(
            banned.check_binding(binding, NOW),
            Err(PolicyError::Revoked {
                code: AppErrorCode::ContentRevoked,
                ..
            })
        ));
        assert!(host.issue(grant(binding, 3, Route::Direct)).is_err());
    }
    assert!(matches!(
        banned.check_ticket(&old, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let cleared = host.publish(3, Rules::default())?;
    assert!(old.payload.is_active_at(NOW));
    assert!(matches!(
        cleared.check_ticket(&old, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let fresh = host.issue(grant(renamed, 4, Route::Direct))?;
    cleared.check_ticket(&fresh, NOW)?;
    Ok(())
}

#[test]
fn new_mapping_waits_for_policy_without_stopping_approved_downloads()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let id = host.original.content_id;
    let mirror = host.directory.enroll(&review(
        9,
        Classification::inspect(EXE, None)?,
        &http("https://b.example/other", id),
    ))?;
    assert!(matches!(
        host.directory.admit(member(mirror, 1), NOW),
        Err(GovernanceError::SnapshotRequired)
    ));
    let old = host.issue(grant(host.original, 1, Route::Direct))?;
    let next = host.publish(2, Rules::default())?;
    next.check_ticket(&old, NOW)?;
    host.directory.admit(member(mirror, 1), NOW)?;
    host.directory.reclassify(Classification::reviewed(
        id,
        &[FileClass::Executable, FileClass::Installer],
    )?)?;
    let blocked = host.publish(
        3,
        Rules {
            denied_classes: [FileClass::Installer].into(),
            ..Rules::default()
        },
    )?;
    assert!(blocked.check_ticket(&old, NOW).is_err());
    assert!(host.directory.admit(member(mirror, 1), NOW).is_err());
    Ok(())
}

#[test]
fn enrollment_requires_consistent_independent_public_evidence()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(matches!(
        Classification::inspect(b"unknown", Some("image/png")),
        Err(GovernanceError::Unclassified)
    ));
    assert!(matches!(
        Classification::inspect(EXE, Some("image/png")),
        Err(GovernanceError::ConflictingEvidence)
    ));
    let mut host = Community::new()?;
    let id = host.original.content_id;
    let source = http("https://b.example/app.bin", id);
    let finding = Classification::inspect(EXE, None)?;
    let valid = review(2, finding, &source);
    for invalid in [
        Review {
            visibility: &[SourceVisibility::PublicAnonymous, SourceVisibility::Private],
            ..valid
        },
        Review {
            visibility: &[SourceVisibility::Unknown],
            ..valid
        },
        Review {
            trust: Trust::Unverified,
            ..valid
        },
        Review {
            status: ContentStatus::Pending,
            ..valid
        },
        Review {
            consent: false,
            ..valid
        },
    ] {
        assert!(matches!(
            host.directory.enroll(&invalid),
            Err(GovernanceError::Ineligible)
        ));
    }
    let conflicting = Classification::reviewed(id, &[FileClass::Image])?;
    assert!(matches!(
        host.directory.enroll(&review(2, conflicting, &source)),
        Err(GovernanceError::ConflictingEvidence)
    ));
    host.directory.enroll(&valid)?;
    assert!(matches!(
        host.directory.enroll(&valid),
        Err(GovernanceError::Duplicate)
    ));
    Ok(())
}

#[test]
fn nested_payload_requires_review_and_remains_subject_to_class_bans()
-> Result<(), Box<dyn std::error::Error>> {
    let archive = b"PK\x03\x04nested";
    let id = ContentId {
        blake3_root_hash: *blake3::hash(archive).as_bytes(),
        total_bytes: u64::try_from(archive.len())?,
    };
    assert!(matches!(
        Classification::inspect(archive, None),
        Err(GovernanceError::Unclassified)
    ));
    assert!(matches!(
        Classification::reviewed(id, &[]),
        Err(GovernanceError::Unclassified)
    ));
    let nested = Classification::reviewed(id, &[FileClass::Archive, FileClass::Script])?;
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let binding =
        host.directory
            .enroll(&review(2, nested, &http("https://a.example/data.zip", id)))?;
    assert!(matches!(
        host.directory.admit(member(binding, 1), NOW),
        Err(GovernanceError::SnapshotRequired)
    ));
    let policy = host.publish(
        2,
        Rules {
            denied_classes: [FileClass::Script].into(),
            ..Rules::default()
        },
    )?;
    assert!(matches!(
        policy.check_binding(binding, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    policy.check_binding(host.original, NOW)?;
    Ok(())
}

// One grayscale pixel with a zlib stream and chunk CRCs.
const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0:~\x9bU\
    \0\0\0\nIDATx\x9cc`\0\0\0\x02\0\x01H\xaf\xa4q\0\0\0\0IEND\xae\x42\x60\x82";
const GIF: &[u8] =
    b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";

// One gray pixel: unit quantization and one-symbol DC/AC Huffman tables.
fn gray_jpeg() -> Vec<u8> {
    let mut jpeg = b"\xff\xd8\xff\xdb\0\x43\0".to_vec();
    jpeg.extend_from_slice(&[1; 64]);
    jpeg.extend_from_slice(b"\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0");
    for table in [0, 0x10] {
        jpeg.extend_from_slice(b"\xff\xc4\0\x14");
        jpeg.extend_from_slice(&[table, 1]);
        jpeg.extend_from_slice(&[0; 16]);
    }
    jpeg.extend_from_slice(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0\x3f\xff\xd9");
    jpeg
}

/// Splice `segment` into a valid image, `tail` bytes before its end.
fn splice(image: &[u8], tail: usize, segment: &[u8]) -> Result<Vec<u8>, &'static str> {
    let at = image.len().checked_sub(tail).ok_or("image too short")?;
    let (head, tail) = image.split_at_checked(at).ok_or("image too short")?;
    Ok([head, segment, tail].concat())
}

#[test]
fn inspection_rejects_archives_hidden_in_image_metadata() -> Result<(), Box<dyn std::error::Error>>
{
    let jpeg = gray_jpeg();
    let after_soi = jpeg.len().checked_sub(2).ok_or("short jpeg")?;
    for (payload, accepted) in [
        (b"plain comment text".as_slice(), true),
        (b"PK\x03\x04 zip member", false),
        (b"Rar!\x1a\x07\x01\0 volume", false),
        (b"7z\xbc\xaf\x27\x1c\0\x04 header", false),
    ] {
        let len = u8::try_from(payload.len())?;
        let segment_len = len.checked_add(2).ok_or("long payload")?;
        let png = [&[0, 0, 0, len], b"prVt".as_slice(), payload, &[0; 4]].concat();
        let gif = [&[0x21, 0xfe, len], payload, &[0]].concat();
        let com = [&[0xff, 0xfe, 0, segment_len], payload].concat();
        for sample in [
            splice(PNG, 12, &png)?,
            splice(GIF, 1, &gif)?,
            splice(&jpeg, after_soi, &com)?,
        ] {
            let result = Classification::inspect(&sample, None);
            if accepted {
                assert!(result?.includes(FileClass::Image));
            } else {
                assert!(matches!(result, Err(GovernanceError::Unclassified)));
            }
        }
    }
    Ok(())
}

/// A valid PNG with a private chunk of `len` zero bytes right after its header.
fn padded_png(len: usize) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let size = u32::try_from(len)?.to_be_bytes();
    let chunk = [&size, b"prVt".as_slice(), &vec![0; len], &[0; 4]].concat();
    let tail = PNG.len().checked_sub(33).ok_or("short png")?;
    Ok(splice(PNG, tail, &chunk)?)
}

#[test]
fn inspection_rejects_images_that_open_as_tar_or_iso() -> Result<(), Box<dyn std::error::Error>> {
    // The image header doubles as the member name of a v7 header, which has no magic.
    let mut tar = padded_png(1024)?;
    assert!(Classification::inspect(&tar, None)?.includes(FileClass::Image));
    let sum = tar
        .iter()
        .take(512)
        .fold(8 * 32, |sum, &byte| sum + u32::from(byte));
    tar.get_mut(148..156)
        .ok_or("short tar")?
        .copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
    assert!(matches!(
        Classification::inspect(&tar, None),
        Err(GovernanceError::Unclassified)
    ));

    // The first 32 KiB of a disc image are unused and hold the image header.
    for magic in [b"CD001", b"NSR02", b"NSR03"] {
        let mut disc = padded_png(40 * 1024)?;
        assert!(Classification::inspect(&disc, None)?.includes(FileClass::Image));
        disc.get_mut(0x8001..0x8006)
            .ok_or("short disc")?
            .copy_from_slice(magic);
        assert!(matches!(
            Classification::inspect(&disc, None),
            Err(GovernanceError::Unclassified)
        ));
    }
    Ok(())
}

#[test]
fn inspection_is_conservative_about_polyglots_and_self_extracting_payloads()
-> Result<(), Box<dyn std::error::Error>> {
    let jpeg = gray_jpeg();
    let clean = Classification::inspect(&jpeg, Some("image/jpeg"))?;
    assert!(clean.includes(FileClass::Image));
    assert!(!clean.includes(FileClass::Archive));
    let mut polyglot = jpeg;
    polyglot.extend_from_slice(b"PK\x03\x04payload");
    assert!(matches!(
        Classification::inspect(&polyglot, Some("image/jpeg")),
        Err(GovernanceError::Unclassified)
    ));

    for (sample, mime) in [(PNG, "image/jpeg"), (b"%PDF-1.7\n", "application/zip")] {
        assert!(matches!(
            Classification::inspect(sample, Some(mime)),
            Err(GovernanceError::ConflictingEvidence)
        ));
    }
    let clean = Classification::inspect(PNG, Some("image/png"))?;
    assert!(clean.includes(FileClass::Image));
    let mut png_polyglot = PNG.to_vec();
    png_polyglot.extend_from_slice(b"PK\x03\x04");
    assert!(matches!(
        Classification::inspect(&png_polyglot, None),
        Err(GovernanceError::Unclassified)
    ));

    let exe = Classification::inspect(EXE, Some("application/octet-stream"))?;
    for class in [
        FileClass::Executable,
        FileClass::Installer,
        FileClass::Archive,
    ] {
        assert!(exe.includes(class));
    }
    let script =
        Classification::inspect(b"#!/bin/sh\ntar xzf payload\n", Some("application/x-sh"))?;
    for class in [FileClass::Script, FileClass::Archive, FileClass::Installer] {
        assert!(script.includes(class));
    }
    let pdf = Classification::inspect(b"%PDF-1.7\n", Some("application/pdf"))?;
    for class in [FileClass::Document, FileClass::Archive, FileClass::Script] {
        assert!(pdf.includes(class));
    }
    Ok(())
}

#[test]
fn inspection_requires_image_structure_and_skips_global_palette()
-> Result<(), Box<dyn std::error::Error>> {
    assert!(Classification::inspect(GIF, Some("image/gif"))?.includes(FileClass::Image));
    let invalid: &[&[u8]] = &[
        b"GIF89a\x01\0\x01\0\0\0\0;",
        b"GIF89a\x01\0\x01\0\0\0\0!\xfe\x07payload\0;",
        b"GIF89a\x01\0\x01\0\0\0\0,\0\0\0\0\x01\0\x01\0\0\x02\0;",
        b"GIF89a\x01\0\x01\0\x80\0\0;",
        b"\x89PNG\r\n\x1a\n\0\0\0\0IEND\xae\x42\x60\x82",
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0:~\x9bU\0\0\0\0IEND\xae\x42\x60\x82",
        b"\xff\xd8\xff\xd9",
        b"\xff\xd8\xff\xda\0\x08\x01\x01\0\0\x3f\0\x3f\xff\xd9",
        b"\xff\xd8\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0\xff\xd9",
    ];
    for sample in invalid {
        assert!(matches!(
            Classification::inspect(sample, None),
            Err(GovernanceError::Unclassified)
        ));
    }
    Ok(())
}

#[test]
fn flac_requires_streaminfo_and_frame_sync() -> Result<(), Box<dyn std::error::Error>> {
    for (block, sync, valid) in [
        (0x81, 0xf8, false),
        (0x80, 0xfa, false),
        (0x80, 0xf8, true),
        (0x80, 0xf9, true),
    ] {
        let mut sample = b"fLaC".to_vec();
        sample.extend_from_slice(&[block, 0, 0, 34]);
        sample.extend_from_slice(&[0; 34]);
        sample.extend_from_slice(&[0xff, sync, 0x19, 0x08, 0, 0, 0, 0, 0, 0, 0]);
        let result = Classification::inspect(&sample, Some("audio/flac"));
        if valid {
            assert!(result?.includes(FileClass::Audio));
        } else {
            assert!(matches!(result, Err(GovernanceError::Unclassified)));
        }
    }
    assert!(matches!(
        Classification::inspect(b"fLaC\x80\0\0\0X", None),
        Err(GovernanceError::Unclassified)
    ));
    Ok(())
}

#[test]
fn delta_publication_applies_relative_to_base_sequence() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let key = host.key.verifying_key();
    let old_peer = PeerId([7; 32]);
    let new_peer = PeerId([8; 32]);
    let revision = |sequence, base_sequence, issued_at, expires_at| PolicyRevision {
        sequence,
        base_sequence,
        min_policy_epoch: 1,
        issued_at,
        expires_at,
    };
    let wire = host.directory.publish(
        Rules {
            revoked: [PolicyTarget::Peer(old_peer)].into(),
            ..Rules::default()
        },
        revision(1, None, NOW, NOW + 30),
        "policy".into(),
        &host.key,
        NOW,
    )?;
    let envelope = PolicyEnvelope::decode(&wire)?;
    envelope.verify(&key)?;
    assert!(envelope.entries.iter().all(|entry| entry.reason.is_empty()));
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(envelope, &key, NOW)?;
    assert!(matches!(
        receiver.check_member(1, old_peer, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    receiver.check_member(1, new_peer, NOW)?;

    let wire = host.directory.publish_delta(
        Rules {
            revoked: [PolicyTarget::Peer(new_peer)].into(),
            ..Rules::default()
        },
        revision(2, Some(1), NOW, NOW + 30),
        "policy".into(),
        &host.key,
        NOW,
    )?;
    let envelope = PolicyEnvelope::decode(&wire)?;
    envelope.verify(&key)?;
    assert_eq!(envelope.entries.len(), 2);
    assert!(envelope.entries.iter().any(|entry| {
        entry.target == PolicyTarget::Peer(old_peer) && entry.action == PolicyAction::Clear
    }));
    assert!(envelope.entries.iter().any(|entry| {
        entry.target == PolicyTarget::Peer(new_peer) && entry.action == PolicyAction::Revoke
    }));
    assert!(envelope.entries.iter().all(|entry| entry.reason.is_empty()));
    receiver.apply_verified_envelope(envelope, &key, NOW)?;
    receiver.check_member(1, old_peer, NOW)?;
    assert!(matches!(
        receiver.check_member(1, new_peer, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    assert_eq!(receiver.last_sequence(), 2);

    for base_sequence in [Some(1), None] {
        assert!(matches!(
            host.directory.publish_delta(
                Rules::default(),
                revision(3, base_sequence, NOW, NOW + 30),
                "policy".into(),
                &host.key,
                NOW,
            ),
            Err(GovernanceError::SnapshotRequired)
        ));
    }
    Ok(())
}

#[test]
fn clock_step_back_does_not_retire_a_healthy_grant() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    let key = host.key.verifying_key();
    let revision = |sequence, issued_at, expires_at| PolicyRevision {
        sequence,
        base_sequence: None,
        min_policy_epoch: 1,
        issued_at,
        expires_at,
    };
    let mut receiver = PolicyState::new(1, 1);
    let wire = host.directory.publish(
        Rules::default(),
        revision(1, 1_000, 1_060),
        "policy".into(),
        &host.key,
        1_000,
    )?;
    receiver.apply_verified_envelope(PolicyEnvelope::decode(&wire)?, &key, 1_000)?;
    let ticket = {
        let signed = host.directory.issue(
            grant(binding, 1, Route::Direct),
            "issuer".into(),
            &host.key,
            1_010,
        )?;
        SignedTicket::decode(&signed.encode())?
    };
    receiver.check_ticket(&ticket, 1_010)?;
    // The wall clock steps back below the grant's issue time, then recovers.
    let wire = host.directory.publish(
        Rules::default(),
        revision(2, 1_005, 1_065),
        "policy".into(),
        &host.key,
        1_005,
    )?;
    receiver.apply_verified_envelope(PolicyEnvelope::decode(&wire)?, &key, 1_005)?;
    let wire = host.directory.publish(
        Rules::default(),
        revision(3, 1_011, 1_071),
        "policy".into(),
        &host.key,
        1_011,
    )?;
    let envelope = PolicyEnvelope::decode(&wire)?;
    envelope.verify(&key)?;
    assert!(
        envelope
            .entries
            .iter()
            .all(|entry| entry.target != PolicyTarget::Ticket(ticket.payload.ticket_id))
    );
    receiver.apply_verified_envelope(envelope, &key, 1_011)?;
    receiver.check_ticket(&ticket, 1_011)?;
    Ok(())
}

#[test]
fn rollback_does_not_hide_a_temporary_ban() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let ticket = host.directory.issue(
        grant(host.original, 1, Route::Direct),
        "issuer".into(),
        &host.key,
        NOW + 10,
    )?;
    let ticket = SignedTicket::decode(&ticket.encode())?;
    let mut ban = Rules::default();
    ban.revoked
        .insert(PolicyTarget::Mapping(host.original.mapping_id));
    host.publish(2, ban)?;
    let receiver = host.publish(3, Rules::default())?;
    receiver.check_binding(host.original, NOW + 11)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, NOW + 11),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn backdated_snapshot_keeps_retired_grants_revoked_until_they_expire_everywhere()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let key = host.key.verifying_key();
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
    let expiry = ticket.payload.expires_at;
    let mut ban = Rules::default();
    ban.revoked
        .insert(PolicyTarget::Mapping(host.original.mapping_id));
    host.publish(2, ban)?;

    // The issuer is already past the ticket's expiry, but dates the lifted ban
    // earlier to tolerate receivers whose clocks run behind.
    let snapshot = |issued_at: i64, sequence| PolicyRevision {
        sequence,
        base_sequence: None,
        min_policy_epoch: 1,
        issued_at,
        expires_at: issued_at.saturating_add(40),
    };
    let wire = host.directory.publish(
        Rules::default(),
        snapshot(expiry.saturating_sub(10), 3),
        "policy".into(),
        &host.key,
        expiry.saturating_add(1),
    )?;
    let slow = expiry.saturating_sub(5);
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(PolicyEnvelope::decode(&wire)?, &key, slow)?;
    receiver.check_binding(host.original, slow)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, slow),
        Err(PolicyError::Revoked { .. })
    ));

    // No receiver can accept this snapshot before the ticket expires.
    let wire = host.directory.publish(
        Rules::default(),
        snapshot(expiry, 4),
        "policy".into(),
        &host.key,
        expiry.saturating_add(1),
    )?;
    let targets: Vec<_> = PolicyEnvelope::decode(&wire)?
        .entries
        .into_iter()
        .map(|entry| entry.target)
        .collect();
    assert_eq!(targets, [PolicyTarget::Relaying]);
    Ok(())
}

#[test]
fn lifting_a_relay_ban_does_not_revive_grants_for_receivers_running_behind()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let key = host.key.verifying_key();
    let relay = || Rules {
        allow_relay: true,
        ..Rules::default()
    };
    host.publish(1, relay())?;
    let route = Route::Relay {
        target: RelayTarget::Rv {
            rv_id: "rv-1".into(),
        },
        instance: [7; 16],
        quota_bytes: 1024,
        tunnel: false,
    };
    let ticket = host.issue(grant(host.original, 1, route))?;
    let expiry = ticket.payload.expires_at;
    let revision = |issued_at: i64, sequence| PolicyRevision {
        sequence,
        base_sequence: None,
        min_policy_epoch: 1,
        issued_at,
        expires_at: issued_at.saturating_add(40),
    };
    // The ban needs no entry for a ticket that expires when the ban takes effect.
    host.directory.publish(
        Rules::default(),
        revision(expiry, 2),
        "policy".into(),
        &host.key,
        expiry.saturating_add(1),
    )?;
    // The next revision is dated earlier, so it can still meet the ticket alive.
    let wire = host.directory.publish(
        relay(),
        revision(expiry.saturating_sub(10), 3),
        "policy".into(),
        &host.key,
        expiry.saturating_add(1),
    )?;
    let slow = expiry.saturating_sub(5);
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(PolicyEnvelope::decode(&wire)?, &key, slow)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, slow),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn a_full_ledger_does_not_forget_grants_a_backdated_snapshot_must_cover()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let binding = host.original;
    let mut expiry = NOW;
    for id in 1..=16 {
        expiry = host
            .issue(grant(binding, id, Route::Direct))?
            .payload
            .expires_at;
    }
    for (sequence, now, full) in [
        (2, expiry.saturating_add(1), true),
        (3, expiry.saturating_add(60), false),
    ] {
        host.directory.publish(
            Rules::default(),
            PolicyRevision {
                sequence,
                base_sequence: None,
                min_policy_epoch: 1,
                issued_at: now.saturating_sub(5),
                expires_at: now.saturating_add(30),
            },
            "policy".into(),
            &host.key,
            now,
        )?;
        let issued = host.directory.issue(
            grant(binding, 17, Route::Direct),
            "issuer".into(),
            &host.key,
            now,
        );
        assert_eq!(matches!(issued, Err(GovernanceError::Capacity)), full);
        assert_eq!(issued.is_ok(), !full);
    }
    Ok(())
}

#[test]
fn raising_the_epoch_floor_does_not_spend_the_target_budget_on_dead_tickets()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let relay = Rules {
        allow_relay: true,
        ..Rules::default()
    };
    host.publish(1, relay)?;
    let ticket = host.issue(grant(
        host.original,
        1,
        Route::Relay {
            target: RelayTarget::Rv {
                rv_id: "rv-1".into(),
            },
            instance: [9; 16],
            quota_bytes: 1024,
            tunnel: false,
        },
    ))?;
    // The bans and the relaying-off target use the whole receiver budget. The floor
    // revokes the ticket.
    let wire = host.directory.publish(
        Rules {
            revoked: (0..16_383_u32)
                .map(|id| PolicyTarget::AppId(id.saturating_add(2)))
                .collect(),
            ..Rules::default()
        },
        PolicyRevision {
            sequence: 2,
            base_sequence: None,
            min_policy_epoch: 2,
            issued_at: NOW,
            expires_at: EXPIRY,
        },
        "policy".into(),
        &host.key,
        NOW,
    )?;
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(
        PolicyEnvelope::decode(&wire)?,
        &host.key.verifying_key(),
        NOW,
    )?;
    assert!(matches!(
        receiver.check_ticket(&ticket, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn turning_relaying_off_takes_one_target_for_any_number_of_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let relay = || Rules {
        allow_relay: true,
        ..Rules::default()
    };
    host.publish(1, relay())?;
    let mut tickets = Vec::new();
    for id in 1..=8 {
        let route = Route::Relay {
            target: RelayTarget::Rv {
                rv_id: "rv-1".into(),
            },
            instance: [9; 16],
            quota_bytes: 1024,
            tunnel: false,
        };
        tickets.push(host.issue(grant(host.original, id, route))?);
    }
    // Other bans leave a single slot.
    let banned = host.publish(2, app_bans(16_383))?;
    for ticket in &tickets {
        assert!(matches!(
            banned.check_ticket(ticket, NOW),
            Err(PolicyError::Revoked { .. })
        ));
    }
    // Lifting the ban must keep the old grants revoked, or not happen at all.
    let lift = |count| Rules {
        allow_relay: true,
        ..app_bans(count)
    };
    assert!(matches!(
        host.publish(3, lift(16_377)),
        Err(GovernanceError::Capacity)
    ));
    let lifted = host.publish(3, lift(16_376))?;
    for ticket in &tickets {
        assert!(matches!(
            lifted.check_ticket(ticket, NOW),
            Err(PolicyError::Revoked { .. })
        ));
    }
    Ok(())
}

fn app_bans(count: u32) -> Rules {
    Rules {
        revoked: (0..count)
            .map(|id| PolicyTarget::AppId(id.saturating_add(2)))
            .collect(),
        ..Rules::default()
    }
}

#[test]
fn retired_grants_do_not_spend_the_target_budget_while_their_mapping_is_banned()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
    host.directory.retire_mapping(host.original.mapping_id)?;
    // Relaying-off and the mapping tombstone take the last two slots, on the first ban
    // and on its renewal.
    for sequence in [2, 3] {
        let receiver = host.publish(sequence, app_bans(16_382))?;
        assert!(matches!(
            receiver.check_ticket(&ticket, NOW),
            Err(PolicyError::Revoked {
                code: AppErrorCode::MappingRevoked,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn an_oversized_ruleset_is_refused_without_dropping_the_current_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    assert!(matches!(
        host.publish(2, app_bans(16_384)),
        Err(GovernanceError::Capacity)
    ));
    // Issuance stops, but a delta still finds the revision it builds on.
    assert!(matches!(
        host.issue(grant(host.original, 1, Route::Direct)),
        Err(GovernanceError::SnapshotRequired)
    ));
    host.directory.publish_delta(
        app_bans(16_383),
        PolicyRevision {
            sequence: 2,
            base_sequence: Some(1),
            min_policy_epoch: 1,
            issued_at: NOW,
            expires_at: EXPIRY,
        },
        "policy".into(),
        &host.key,
        NOW,
    )?;
    host.issue(grant(host.original, 1, Route::Direct))?;
    Ok(())
}

#[test]
fn retirement_delta_and_snapshot_block_binding_without_ticket()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let mut receiver = host.publish(1, Rules::default())?;
    receiver.check_binding(host.original, NOW)?;
    host.directory.retire_mapping(host.original.mapping_id)?;
    let revision = PolicyRevision {
        sequence: 2,
        base_sequence: Some(1),
        min_policy_epoch: 1,
        issued_at: NOW,
        expires_at: EXPIRY,
    };
    let wire = host.directory.publish_delta(
        Rules::default(),
        revision,
        "policy".into(),
        &host.key,
        NOW,
    )?;
    receiver.apply_verified_envelope(
        PolicyEnvelope::decode(&wire)?,
        &host.key.verifying_key(),
        NOW,
    )?;
    for state in [receiver, host.publish(3, Rules::default())?] {
        assert!(matches!(
            state.check_binding(host.original, NOW),
            Err(PolicyError::Revoked {
                code: AppErrorCode::MappingRevoked,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn retiring_a_mapping_withdraws_it_and_revokes_its_live_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(binding, 1, Route::Direct))?;
    host.publish(2, Rules::default())?
        .check_ticket(&ticket, NOW)?;
    host.directory.retire_mapping(binding.mapping_id)?;
    for (data, url) in [
        (EXE, "https://a.example/app.exe"),
        (b"%PDF-1.7", "https://b.example/doc"),
    ] {
        let finding = Classification::inspect(data, None)?;
        assert!(matches!(
            host.directory
                .enroll(&review(1, finding, &http(url, finding.content_id()))),
            Err(GovernanceError::Duplicate)
        ));
    }
    assert!(matches!(
        host.directory.retire_mapping(binding.mapping_id),
        Err(GovernanceError::Ineligible)
    ));
    assert!(matches!(
        host.directory.admit(member(binding, 1), NOW),
        Err(GovernanceError::SnapshotRequired)
    ));
    let id = binding.content_id;
    let replacement = host.directory.enroll(&review(
        2,
        Classification::reviewed(id, &[FileClass::Image])?,
        &http("https://b.example/replacement", id),
    ))?;
    assert_eq!(replacement.content_id, id);
    let retired = host.publish(3, Rules::default())?;
    assert!(matches!(
        retired.check_ticket(&ticket, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    assert!(matches!(
        host.directory.admit(member(binding, 1), NOW),
        Err(GovernanceError::Ineligible)
    ));
    Ok(())
}

#[test]
fn relay_requires_explicit_authority_and_disabling_it_preserves_direct()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    let relay = |quota_bytes| Route::Relay {
        target: RelayTarget::Rv {
            rv_id: "rv-1".into(),
        },
        instance: [9; 16],
        quota_bytes,
        tunnel: false,
    };
    host.publish(1, Rules::default())?;
    assert!(matches!(
        host.issue(grant(binding, 1, relay(1024))),
        Err(GovernanceError::Ineligible)
    ));
    let enabled = host.publish(
        2,
        Rules {
            allow_relay: true,
            ..Rules::default()
        },
    )?;
    assert!(matches!(
        host.issue(grant(binding, 2, relay(0))),
        Err(GovernanceError::Ineligible)
    ));
    // `grant` names peers 1 and 2 as the parties, and neither can be the relay.
    for (id, relay, eligible) in [(5, 1, false), (6, 2, false), (7, 3, true)] {
        let route = Route::Relay {
            target: RelayTarget::Peer {
                relay_pk: PeerId([relay; 32]),
                static_endpoints: vec!["203.0.113.7:443".parse()?],
            },
            instance: [9; 16],
            quota_bytes: 1024,
            tunnel: false,
        };
        match host.issue(grant(binding, id, route)) {
            Ok(ticket) => {
                assert!(eligible, "relay {relay}");
                assert!(
                    ticket.payload.flags.contains(
                        TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY)
                    )
                );
            }
            Err(error) => {
                assert!(!eligible, "relay {relay}: {error}");
                assert!(matches!(error, GovernanceError::Ineligible));
            }
        }
    }
    let direct = host.issue(grant(binding, 3, Route::Direct))?;
    assert_eq!(direct.payload.relay_target, RelayTarget::Direct);
    assert!(!direct.payload.flags.contains(TicketFlags::ALLOW_RELAY_DATA));
    let forwarded = host.issue(grant(binding, 4, relay(1024)))?;
    assert!(
        forwarded
            .payload
            .flags
            .contains(TicketFlags::ALLOW_RELAY_DATA)
    );
    assert_eq!(forwarded.payload.relay_quota_bytes, 1024);
    enabled.check_ticket(&forwarded, NOW)?;
    let disabled = host.publish(3, Rules::default())?;
    assert!(matches!(
        disabled.check_ticket(&forwarded, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    disabled.check_ticket(&direct, NOW)?;
    Ok(())
}

fn selection(binding: ContentBinding) -> Selection {
    Selection {
        requester: member(binding, 1),
        network: Connectivity::default(),
        wanted_bytes: 4..12,
        limit: 16,
    }
}

fn offer(binding: ContentBinding, id: u8) -> Offer<'static> {
    Offer {
        participant: member(binding, id),
        network: Connectivity::default(),
        available_bytes: &[0..2, 4..12],
        co_download: false,
        upload_bytes_per_sec: 100,
        expires_at: EXPIRY,
    }
}

#[test]
fn discovery_and_grants_require_current_policy_and_both_members()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    let request = selection(binding);
    let offers = [offer(binding, 2), offer(binding, 3)];
    assert!(host.directory.select(&request, &offers, NOW).is_err());
    assert!(host.issue(grant(binding, 1, Route::Direct)).is_err());
    let current = host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(binding, 2, Route::Direct))?;
    current.check_ticket(&ticket, NOW)?;
    assert!(host.directory.select(&request, &offers, EXPIRY).is_err());
    assert!(matches!(
        current.check_ticket(&ticket, EXPIRY),
        Err(PolicyError::PolicyUnavailable)
    ));
    let revoked = host.publish(
        2,
        Rules {
            revoked: [PolicyTarget::Peer(ticket.payload.responder_pk)].into(),
            ..Rules::default()
        },
    )?;
    assert_eq!(
        host.directory.select(&request, &offers, NOW)?,
        [member(binding, 3).peer]
    );
    assert!(host.issue(grant(binding, 3, Route::Direct)).is_err());
    assert!(matches!(
        revoked.check_ticket(&ticket, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let blocked = host.publish(
        3,
        Rules {
            revoked: [PolicyTarget::AppId(request.requester.app_id)].into(),
            ..Rules::default()
        },
    )?;
    assert!(host.directory.select(&request, &offers, NOW).is_err());
    assert!(host.issue(grant(binding, 4, Route::Direct)).is_err());
    assert!(matches!(
        blocked.check_member(1, request.requester.peer, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn tracker_excludes_stale_irrelevant_and_ineligible_offers_and_deduplicates_peers()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    host.publish(1, Rules::default())?;
    let offers = [
        offer(binding, 1),
        Offer {
            expires_at: NOW,
            ..offer(binding, 2)
        },
        Offer {
            available_bytes: &[0..1, 2..4],
            ..offer(binding, 3)
        },
        Offer {
            available_bytes: &[0..8, 6..12],
            ..offer(binding, 4)
        },
        Offer {
            participant: Participant {
                consent: false,
                ..member(binding, 5)
            },
            ..offer(binding, 5)
        },
        Offer {
            participant: Participant {
                app_id: 2,
                ..member(binding, 6)
            },
            ..offer(binding, 6)
        },
        Offer {
            available_bytes: &[],
            ..offer(binding, 7)
        },
        offer(binding, 8),
        offer(binding, 8),
    ];
    assert_eq!(
        host.directory.select(&selection(binding), &offers, NOW)?,
        [member(binding, 8).peer]
    );
    Ok(())
}

#[test]
fn tracker_prefers_useful_reachable_peers_on_distinct_exits_and_allows_co_downloads()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    host.publish(1, Rules::default())?;
    let mut request = selection(binding);
    request.limit = 2;
    let reachable = Connectivity {
        inbound: true,
        egress: Some(10),
        ..Connectivity::default()
    };
    let simultaneous = Offer {
        available_bytes: &[],
        co_download: true,
        network: Connectivity {
            egress: Some(30),
            ..reachable
        },
        ..offer(binding, 2)
    };
    assert_eq!(
        host.directory
            .select(&request, std::slice::from_ref(&simultaneous), NOW)?,
        [member(binding, 2).peer]
    );
    let offers = [
        simultaneous,
        Offer {
            network: reachable,
            available_bytes: &[0..1, 4..5],
            ..offer(binding, 6)
        },
        Offer {
            network: reachable,
            ..offer(binding, 4)
        },
        Offer {
            network: Connectivity {
                egress: Some(20),
                ..Connectivity::default()
            },
            upload_bytes_per_sec: 10_000,
            ..offer(binding, 5)
        },
    ];
    assert_eq!(
        host.directory.select(&request, &offers, NOW)?,
        [member(binding, 4).peer, member(binding, 5).peer]
    );
    Ok(())
}

#[test]
fn issuer_alone_decides_on_renewal_and_tunnels() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let binding = host.original;
    host.publish(
        1,
        Rules {
            allow_relay: true,
            ..Rules::default()
        },
    )?;
    let route = |target, tunnel| Route::Relay {
        target,
        instance: [9; 16],
        quota_bytes: 1024,
        tunnel,
    };
    let rv = || RelayTarget::Rv {
        rv_id: "rv-1".into(),
    };

    let plain = host.issue(grant(binding, 1, route(rv(), false)))?;
    assert_eq!(plain.payload.flags, TicketFlags::ALLOW_RELAY_DATA);
    let tunnelled = host.issue(grant(binding, 2, route(rv(), true)))?;
    assert_eq!(
        tunnelled.payload.flags,
        TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_TCP_FALLBACK)
    );
    let member_relay = RelayTarget::Peer {
        relay_pk: PeerId([3; 32]),
        static_endpoints: vec!["203.0.113.7:443".parse()?],
    };
    assert!(matches!(
        host.issue(grant(binding, 3, route(member_relay, true))),
        Err(GovernanceError::Ineligible)
    ));

    let mut request = grant(binding, 4, Route::Direct);
    request.renewable = true;
    let renewable = host.issue(request)?;
    assert_eq!(renewable.payload.flags, TicketFlags::ALLOW_REFRESH);
    Ok(())
}
