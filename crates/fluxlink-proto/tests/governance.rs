use ed25519_dalek::SigningKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::admission::{SourceVisibility, Trust};
use fluxlink_proto::control::{
    ContentId, ContentStatus, HttpValidator, PolicyAction, PolicyEnvelope, PolicyRevision,
    PolicyTarget, ResourceKey,
};
use fluxlink_proto::governance::{
    AppLink, Classification, Connectivity, Directory, Enrollment, FileClass, GovernanceError,
    Grant, Offer, Participant, Review, Route, Rules, Selection, SourceKind,
};
use fluxlink_proto::revocation::{PolicyError, PolicyState};
use fluxlink_proto::ticket::{
    AuditTraceId, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
};

#[path = "governance/adversarial.rs"]
mod adversarial;
#[path = "governance/assist.rs"]
mod assist;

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

fn member(enrollment: Enrollment, id: u8) -> Participant {
    Participant {
        app_id: 1,
        peer: PeerId([id; 32]),
        enrollment,
        consent: true,
    }
}

fn grant(enrollment: Enrollment, id: u8, route: Route) -> Grant {
    Grant {
        initiator: member(enrollment, 1),
        responder: member(enrollment, 2),
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([id; 16]),
        lifetime_secs: 120,
        punch_budget: 8,
        renewable: false,
        route,
    }
}

fn rv_route() -> Route {
    Route::Relay {
        target: RelayTarget::Rv {
            rv_id: "rv-1".into(),
        },
        instance: [9; 16],
        quota_bytes: 1024,
        tunnel: false,
    }
}

struct Community {
    directory: Directory,
    key: SigningKey,
    original: Enrollment,
}

impl Community {
    fn new() -> Result<Self, GovernanceError> {
        let finding = Classification::inspect(EXE, None)?;
        let resource = http("https://a.example/app.exe", finding.content_id());
        let original = review(1, finding, &resource).validate()?;
        Ok(Self {
            directory: Directory::new(1, 1, 16),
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
    let photo = http("https://b.example/photo.jpg", id);
    let renamed = review(2, finding, &photo).validate()?;
    let book = ResourceKey::FtpUrl {
        normalized_url: "ftp://c.example/book.pdf".into(),
        total_bytes: id.total_bytes,
        mdtm: None,
    };
    let ftp = review(3, finding, &book).validate()?;
    host.publish(1, Rules::default())?;
    let from_ftp = host.issue(grant(ftp, 5, Route::Direct))?;
    let frozen = host.publish(
        2,
        Rules {
            denied_sources: [SourceKind::Ftp].into(),
            ..Rules::default()
        },
    )?;
    assert!(matches!(
        frozen.check_binding(ftp.binding(), NOW),
        Err(PolicyError::Revoked {
            code: AppErrorCode::MappingRevoked,
            ..
        })
    ));
    assert!(frozen.check_ticket(&from_ftp, NOW).is_err());
    assert!(matches!(
        host.issue(grant(ftp, 1, Route::Direct)),
        Err(GovernanceError::Policy(PolicyError::Revoked {
            code: AppErrorCode::MappingRevoked,
            ..
        }))
    ));
    for enrollment in [host.original, renamed] {
        frozen.check_binding(enrollment.binding(), NOW)?;
        host.directory.admit(member(enrollment, 1), NOW)?;
    }
    let old = host.issue(grant(renamed, 2, Route::Direct))?;
    frozen.check_ticket(&old, NOW)?;

    let banned = host.publish(
        3,
        Rules {
            denied_classes: [FileClass::Executable].into(),
            ..Rules::default()
        },
    )?;
    for enrollment in [host.original, renamed, ftp] {
        assert!(matches!(
            banned.check_binding(enrollment.binding(), NOW),
            Err(PolicyError::Revoked {
                code: AppErrorCode::ContentRevoked,
                ..
            })
        ));
        assert!(host.issue(grant(enrollment, 3, Route::Direct)).is_err());
    }
    assert!(matches!(
        banned.check_ticket(&old, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let cleared = host.publish(4, Rules::default())?;
    for ticket in [&old, &from_ftp] {
        assert!(ticket.payload.is_active_at(NOW));
        assert!(matches!(
            cleared.check_ticket(ticket, NOW),
            Err(PolicyError::Revoked { .. })
        ));
    }
    let fresh = host.issue(grant(renamed, 4, Route::Direct))?;
    cleared.check_ticket(&fresh, NOW)?;
    Ok(())
}

#[test]
fn a_changed_classification_is_enforced_for_old_and_new_reads()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let id = host.original.binding().content_id;
    let other = http("https://b.example/other", id);
    let mirror = review(9, Classification::inspect(EXE, None)?, &other).validate()?;
    host.directory.admit(member(mirror, 1), NOW)?;
    let old = host.issue(grant(host.original, 1, Route::Direct))?;
    let next = host.publish(2, Rules::default())?;
    next.check_ticket(&old, NOW)?;

    let changed = Classification::reviewed(id, &[FileClass::Executable, FileClass::Document])?;
    let reread = review(9, changed, &other).validate()?;
    // The rule cannot know that the earlier reads are outdated, so the host lists the content.
    let blocked = host.publish(
        3,
        Rules {
            denied_classes: [FileClass::Document].into(),
            revoked: [PolicyTarget::Content(id)].into(),
            ..Rules::default()
        },
    )?;
    assert!(blocked.check_ticket(&old, NOW).is_err());
    for enrollment in [host.original, mirror, reread] {
        assert!(host.directory.admit(member(enrollment, 1), NOW).is_err());
        assert!(host.issue(grant(enrollment, 2, Route::Direct)).is_err());
    }
    // Once no earlier read remains, the rule alone denies the current classification.
    let settled = host.publish(
        4,
        Rules {
            denied_classes: [FileClass::Document].into(),
            ..Rules::default()
        },
    )?;
    assert!(settled.check_ticket(&old, NOW).is_err());
    assert!(host.directory.admit(member(reread, 1), NOW).is_err());
    assert!(host.issue(grant(reread, 2, Route::Direct)).is_err());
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
    let id = host.original.binding().content_id;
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
        let result = invalid.validate();
        assert!(matches!(result, Err(GovernanceError::Ineligible)));
    }
    // Both parties must carry the same finding for the content and the same trust in the
    // mapping.
    let enrollment = valid.validate()?;
    let conflicting = Classification::reviewed(id, &[FileClass::Image])?;
    host.publish(1, Rules::default())?;
    for other in [
        review(2, conflicting, &source),
        Review {
            trust: Trust::CommunityAttested,
            ..valid
        },
    ] {
        let mut request = grant(enrollment, 1, Route::Direct);
        request.responder.enrollment = other.validate()?;
        assert!(matches!(
            host.issue(request),
            Err(GovernanceError::ConflictingEvidence)
        ));
    }
    host.issue(grant(enrollment, 1, Route::Direct))?;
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
    let resource = http("https://a.example/data.zip", id);
    let enrollment = review(2, nested, &resource).validate()?;
    host.issue(grant(enrollment, 1, Route::Direct))?;
    let policy = host.publish(
        2,
        Rules {
            denied_classes: [FileClass::Script].into(),
            ..Rules::default()
        },
    )?;
    assert!(matches!(
        policy.check_binding(enrollment.binding(), NOW),
        Err(PolicyError::Revoked { .. })
    ));
    assert!(host.directory.admit(member(enrollment, 1), NOW).is_err());
    policy.check_binding(host.original.binding(), NOW)?;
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
    let enrollment = host.original;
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
            grant(enrollment, 1, Route::Direct),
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
    host.publish(2, mapping_ban(host.original))?;
    let receiver = host.publish(3, Rules::default())?;
    receiver.check_binding(host.original.binding(), NOW + 11)?;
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
    host.publish(2, mapping_ban(host.original))?;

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
    receiver.check_binding(host.original.binding(), slow)?;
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
    let enrollment = host.original;
    let mut expiry = NOW;
    for id in 1..=16 {
        expiry = host
            .issue(grant(enrollment, id, Route::Direct))?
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
            grant(enrollment, 17, Route::Direct),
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
        tickets.push(host.issue(grant(host.original, id, rv_route()))?);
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

fn mapping_ban(enrollment: Enrollment) -> Rules {
    Rules {
        revoked: [PolicyTarget::Mapping(enrollment.binding().mapping_id)].into(),
        ..Rules::default()
    }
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
    // Relaying-off and the mapping take the last two slots, on the first ban and on its
    // renewal.
    for sequence in [2, 3] {
        let mut rules = app_bans(16_382);
        rules.revoked.extend(mapping_ban(host.original).revoked);
        let receiver = host.publish(sequence, rules)?;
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
    receiver.check_binding(host.original.binding(), NOW)?;
    let revision = PolicyRevision {
        sequence: 2,
        base_sequence: Some(1),
        min_policy_epoch: 1,
        issued_at: NOW,
        expires_at: EXPIRY,
    };
    let wire = host.directory.publish_delta(
        mapping_ban(host.original),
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
    for state in [receiver, host.publish(3, mapping_ban(host.original))?] {
        assert!(matches!(
            state.check_binding(host.original.binding(), NOW),
            Err(PolicyError::Revoked {
                code: AppErrorCode::MappingRevoked,
                ..
            })
        ));
    }
    Ok(())
}

#[test]
fn a_revoked_mapping_blocks_admission_and_issuance_but_not_a_mirror()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let enrollment = host.original;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(enrollment, 1, Route::Direct))?;
    host.publish(2, Rules::default())?
        .check_ticket(&ticket, NOW)?;
    let retired = host.publish(3, mapping_ban(enrollment))?;
    assert!(matches!(
        retired.check_ticket(&ticket, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    for refused in [
        host.directory.admit(member(enrollment, 1), NOW),
        host.issue(grant(enrollment, 2, Route::Direct)).map(drop),
    ] {
        assert!(matches!(
            refused,
            Err(GovernanceError::Policy(PolicyError::Revoked {
                code: AppErrorCode::MappingRevoked,
                ..
            }))
        ));
    }
    let id = enrollment.binding().content_id;
    let resource = http("https://b.example/replacement", id);
    let replacement = review(2, enrollment.classification(), &resource).validate()?;
    assert_eq!(replacement.binding().content_id, id);
    let fresh = host.issue(grant(replacement, 3, Route::Direct))?;
    retired.check_ticket(&fresh, NOW)?;
    Ok(())
}

#[test]
fn a_category_ban_revokes_exactly_the_affected_grants_and_lifting_it_revives_none()
-> Result<(), Box<dyn std::error::Error>> {
    let content = |id: u8, total_bytes| ContentId {
        blake3_root_hash: [id; 32],
        total_bytes,
    };
    let (large, small) = (content(7, 4096), content(8, 64));
    let image = Classification::reviewed(small, &[FileClass::Image])?;
    let ftp = ResourceKey::FtpUrl {
        normalized_url: "ftp://c.example/photo".into(),
        total_bytes: small.total_bytes,
        mdtm: None,
    };
    let enrollments = [
        Community::new()?.original,
        review(
            2,
            Classification::reviewed(large, &[FileClass::Data])?,
            &http("https://b.example/data", large),
        )
        .validate()?,
        review(3, image, &ftp).validate()?,
        // The same content as the FTP mapping, from a source that stays allowed.
        review(4, image, &http("https://b.example/photo", small)).validate()?,
    ];
    let class = Rules {
        denied_classes: [FileClass::Executable].into(),
        ..Rules::default()
    };
    let size = Rules {
        max_file_bytes: Some(4095),
        ..Rules::default()
    };
    let source = Rules {
        denied_sources: [SourceKind::Ftp].into(),
        ..Rules::default()
    };
    for (affected, rules) in [class, size, source].into_iter().enumerate() {
        let mut host = Community::new()?;
        host.publish(1, Rules::default())?;
        let mut tickets = Vec::new();
        for (id, enrollment) in (1..).zip(enrollments) {
            tickets.push(host.issue(grant(enrollment, id, Route::Direct))?);
        }
        let banned = host.publish(2, rules)?;
        for (at, enrollment) in enrollments.into_iter().enumerate() {
            let admitted = host.directory.admit(member(enrollment, 1), NOW);
            assert_eq!(admitted.is_ok(), at != affected, "{at} under {affected}");
        }
        let lifted = host.publish(3, Rules::default())?;
        for receiver in [banned, lifted] {
            for (at, ticket) in tickets.iter().enumerate() {
                let checked = receiver.check_ticket(ticket, NOW);
                assert_eq!(checked.is_ok(), at != affected, "{at} under {affected}");
            }
        }
        for (id, enrollment) in (11..).zip(enrollments) {
            host.issue(grant(enrollment, id, Route::Direct))?;
        }
    }
    Ok(())
}

#[test]
fn lifting_a_class_ban_does_not_revive_grants_for_receivers_running_behind()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
    let expiry = ticket.payload.expires_at;
    let ban = Rules {
        denied_classes: [FileClass::Executable].into(),
        ..Rules::default()
    };
    // The ban has no target for a ticket that expires when it takes effect, but the next
    // revision is dated earlier and can still meet the ticket alive.
    let mut wire = None;
    for (sequence, issued_at, rules) in [
        (2, expiry, ban),
        (3, expiry.saturating_sub(10), Rules::default()),
    ] {
        wire = Some(host.directory.publish(
            rules,
            PolicyRevision {
                sequence,
                base_sequence: None,
                min_policy_epoch: 1,
                issued_at,
                expires_at: issued_at.saturating_add(40),
            },
            "policy".into(),
            &host.key,
            expiry.saturating_add(1),
        )?);
    }
    let slow = expiry.saturating_sub(5);
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(
        PolicyEnvelope::decode(&wire.ok_or("no policy")?)?,
        &host.key.verifying_key(),
        slow,
    )?;
    assert!(matches!(
        receiver.check_ticket(&ticket, slow),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

/// A distinct mapping of a distinct content for each `id`.
fn numbered(id: u128) -> Result<Enrollment, GovernanceError> {
    let content = ContentId {
        blake3_root_hash: *blake3::hash(&id.to_be_bytes()).as_bytes(),
        total_bytes: 16,
    };
    let finding = Classification::reviewed(content, &[FileClass::Data])?;
    Review {
        mapping_id: id.to_be_bytes(),
        ..review(1, finding, &http("https://a.example/data", content))
    }
    .validate()
}

/// Publish a snapshot with the longest lease, dated 5 seconds back for slow receivers.
fn publish_at(
    host: &mut Community,
    now: i64,
    sequence: u64,
    min_policy_epoch: u64,
    rules: Rules,
) -> Result<PolicyEnvelope, GovernanceError> {
    let wire = host.directory.publish(
        rules,
        PolicyRevision {
            sequence,
            base_sequence: None,
            min_policy_epoch,
            issued_at: now.saturating_sub(5),
            expires_at: now.saturating_add(55),
        },
        "policy".into(),
        &host.key,
        now,
    )?;
    Ok(PolicyEnvelope::decode(&wire)?)
}

fn data_ban() -> Rules {
    Rules {
        denied_classes: [FileClass::Data].into(),
        ..Rules::default()
    }
}

#[test]
fn usable_mappings_are_unlimited_and_a_ban_beyond_the_budget_recovers_by_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    const MAPPINGS: u128 = 20_001;
    let mut host = Community::new()?;
    host.directory = Directory::new(1, 1, usize::try_from(MAPPINGS + 1)?);
    host.publish(1, linking(&[(1, 2)]))?;
    for id in 1..=MAPPINGS {
        let enrollment = numbered(id)?;
        host.directory.admit(member(enrollment, 1), NOW)?;
        let request = Grant {
            ticket_id: TicketId(id.to_be_bytes()),
            ..between(enrollment, 1, (1, 2))
        };
        host.directory
            .issue(request, "issuer".into(), &host.key, NOW)?;
    }
    // Healthy grants need no targets; only relaying-off is listed.
    let healthy = publish_at(&mut host, NOW, 2, 1, linking(&[(1, 2)]))?;
    assert_eq!(healthy.entries.len(), 1);
    // Every live grant has its own content, more than one policy can name.
    assert!(matches!(
        publish_at(&mut host, NOW, 3, 1, data_ban()),
        Err(GovernanceError::Capacity)
    ));
    assert!(matches!(
        host.directory.admit(member(host.original, 1), NOW),
        Err(GovernanceError::SnapshotRequired)
    ));
    // The same ban fits next to a target that already covers all those grants.
    for (sequence, cover) in [
        (3, PolicyTarget::GlobalKillSwitch),
        (4, PolicyTarget::AppId(1)),
        (5, PolicyTarget::Peer(PeerId([2; 32]))),
        // Both endpoints of a direct ticket check the responder's app.
        (6, PolicyTarget::AppId(2)),
    ] {
        let mut rules = data_ban();
        rules.revoked.insert(cover);
        let policy = publish_at(&mut host, NOW, sequence, 1, rules)?;
        assert_eq!(policy.entries.len(), 2);
    }
    // Without the cover, each of those grants needs a target of its own again.
    assert!(matches!(
        publish_at(&mut host, NOW, 7, 1, Rules::default()),
        Err(GovernanceError::Capacity)
    ));
    let recovered = publish_at(&mut host, NOW, 7, 7, data_ban())?;
    assert_eq!(recovered.entries.len(), 1);
    let fresh = Grant {
        ticket_id: TicketId([0xff; 16]),
        ..grant(host.original, 1, Route::Direct)
    };
    host.issue(fresh)?;
    Ok(())
}

#[test]
fn admitted_mappings_without_grants_cost_no_targets() -> Result<(), Box<dyn std::error::Error>> {
    for mappings in [0, 1, 20_001] {
        let mut host = Community::new()?;
        host.publish(1, Rules::default())?;
        for id in 1..=mappings {
            host.directory.admit(member(numbered(id)?, 1), NOW)?;
        }
        let policy = publish_at(&mut host, NOW, 2, 1, data_ban())?;
        assert_eq!(policy.entries.len(), 1);
        let denied = member(numbered(1)?, 1);
        assert!(host.directory.admit(denied, NOW).is_err());
    }
    Ok(())
}

#[test]
fn lifting_a_class_ban_by_delta_keeps_the_old_ticket_refused()
-> Result<(), Box<dyn std::error::Error>> {
    // The second ban is also covered by a broader target, which is lifted with it.
    for cover in [None, Some(PolicyTarget::AppId(1))] {
        let mut host = Community::new()?;
        let mut receiver = host.publish(1, Rules::default())?;
        let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
        receiver.check_ticket(&ticket, NOW)?;
        let ban = Rules {
            denied_classes: [FileClass::Executable].into(),
            revoked: cover.into_iter().collect(),
            ..Rules::default()
        };
        for (base, rules) in [(1_u64, ban), (2, Rules::default())] {
            let wire = host.directory.publish_delta(
                rules,
                PolicyRevision {
                    sequence: base.saturating_add(1),
                    base_sequence: Some(base),
                    min_policy_epoch: 1,
                    issued_at: NOW,
                    expires_at: EXPIRY,
                },
                "policy".into(),
                &host.key,
                NOW,
            )?;
            let envelope = PolicyEnvelope::decode(&wire)?;
            receiver.apply_verified_envelope(envelope, &host.key.verifying_key(), NOW)?;
            assert!(matches!(
                receiver.check_ticket(&ticket, NOW),
                Err(PolicyError::Revoked { .. })
            ));
        }
        receiver.check_binding(host.original.binding(), NOW)?;
        let fresh = host.issue(grant(host.original, 2, Route::Direct))?;
        receiver.check_ticket(&fresh, NOW)?;
    }
    Ok(())
}

#[test]
fn a_clock_that_ran_ahead_cannot_make_a_ban_miss_forgotten_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
    let ban = || Rules {
        denied_classes: [FileClass::Executable].into(),
        ..Rules::default()
    };
    // Far enough ahead to forget the grant, which is still valid once the clock returns.
    let ahead = ticket.payload.expires_at.saturating_add(60);
    publish_at(&mut host, ahead, 2, 1, Rules::default())?;
    let now = NOW + 10;
    for rules in [ban(), Rules::default()] {
        assert!(matches!(
            publish_at(&mut host, now, 3, 1, rules),
            Err(GovernanceError::SnapshotRequired)
        ));
    }
    let envelope = publish_at(&mut host, now, 3, 3, ban())?;
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(envelope, &host.key.verifying_key(), now)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, now),
        Err(PolicyError::Revoked { .. })
    ));
    // The floor stays, so later revisions need no further increase.
    publish_at(&mut host, now, 4, 3, Rules::default())?;
    Ok(())
}

#[test]
fn forgetting_expired_grants_never_blocks_publication_under_ordinary_clocks()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let mut sequence = 0;
    // Longer than several ticket lifetimes, with a small step back after every publication.
    for id in 1..=40 {
        let now = NOW + 20 * i64::from(id);
        for clock in [now - 5, now, now - 5, now] {
            sequence += 1;
            publish_at(&mut host, clock, sequence, 1, Rules::default())?;
        }
        host.directory.issue(
            grant(host.original, id, Route::Direct),
            "issuer".into(),
            &host.key,
            now,
        )?;
    }
    Ok(())
}

#[test]
fn withdrawals_beyond_the_budget_are_replaced_by_a_higher_epoch()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(host.original, 1, Route::Direct))?;
    let withdrawn = || {
        let mut rules = mapping_ban(host.original);
        rules
            .revoked
            .extend((1..=16_384_u128).map(|id| PolicyTarget::Mapping(id.to_be_bytes())));
        rules
    };
    let (first, second) = (withdrawn(), withdrawn());
    // The epoch alone does not shrink the targets that the host lists.
    for (epoch, rules) in [(1, first), (2, second)] {
        assert!(matches!(
            publish_at(&mut host, NOW, 2, epoch, rules),
            Err(GovernanceError::Capacity)
        ));
    }
    let envelope = publish_at(&mut host, NOW, 2, 2, Rules::default())?;
    assert_eq!(envelope.entries.len(), 1);
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(envelope, &host.key.verifying_key(), NOW)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let id = host.original.binding().content_id;
    let resource = http("https://b.example/mirror", id);
    let mirror = review(2, host.original.classification(), &resource).validate()?;
    let fresh = host.issue(grant(mirror, 2, Route::Direct))?;
    receiver.check_ticket(&fresh, NOW)?;
    Ok(())
}

#[test]
fn relay_requires_explicit_authority_and_disabling_it_preserves_direct()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let enrollment = host.original;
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
        host.issue(grant(enrollment, 1, relay(1024))),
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
        host.issue(grant(enrollment, 2, relay(0))),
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
        match host.issue(grant(enrollment, id, route)) {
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
    let direct = host.issue(grant(enrollment, 3, Route::Direct))?;
    assert_eq!(direct.payload.relay_target, RelayTarget::Direct);
    assert!(!direct.payload.flags.contains(TicketFlags::ALLOW_RELAY_DATA));
    let forwarded = host.issue(grant(enrollment, 4, relay(1024)))?;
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

fn selection(enrollment: Enrollment) -> Selection {
    Selection {
        requester: member(enrollment, 1),
        network: Connectivity::default(),
        wanted_bytes: 4..12,
        limit: 16,
    }
}

fn offer(enrollment: Enrollment, id: u8) -> Offer<'static> {
    Offer {
        participant: member(enrollment, id),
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
    let enrollment = host.original;
    let request = selection(enrollment);
    let offers = [offer(enrollment, 2), offer(enrollment, 3)];
    assert!(host.directory.select(&request, &offers, NOW).is_err());
    assert!(host.issue(grant(enrollment, 1, Route::Direct)).is_err());
    let current = host.publish(1, Rules::default())?;
    let ticket = host.issue(grant(enrollment, 2, Route::Direct))?;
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
        [member(enrollment, 3).peer]
    );
    assert!(host.issue(grant(enrollment, 3, Route::Direct)).is_err());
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
    assert!(host.issue(grant(enrollment, 4, Route::Direct)).is_err());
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
    let enrollment = host.original;
    host.publish(1, Rules::default())?;
    let offers = [
        offer(enrollment, 1),
        Offer {
            expires_at: NOW,
            ..offer(enrollment, 2)
        },
        Offer {
            available_bytes: &[0..1, 2..4],
            ..offer(enrollment, 3)
        },
        Offer {
            available_bytes: &[0..8, 6..12],
            ..offer(enrollment, 4)
        },
        Offer {
            participant: Participant {
                consent: false,
                ..member(enrollment, 5)
            },
            ..offer(enrollment, 5)
        },
        Offer {
            participant: Participant {
                app_id: 2,
                ..member(enrollment, 6)
            },
            ..offer(enrollment, 6)
        },
        Offer {
            available_bytes: &[],
            ..offer(enrollment, 7)
        },
        offer(enrollment, 8),
        offer(enrollment, 8),
    ];
    assert_eq!(
        host.directory
            .select(&selection(enrollment), &offers, NOW)?,
        [member(enrollment, 8).peer]
    );
    Ok(())
}

#[test]
fn tracker_prefers_useful_reachable_peers_on_distinct_exits_and_allows_co_downloads()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let enrollment = host.original;
    host.publish(1, Rules::default())?;
    let mut request = selection(enrollment);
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
        ..offer(enrollment, 2)
    };
    assert_eq!(
        host.directory
            .select(&request, std::slice::from_ref(&simultaneous), NOW)?,
        [member(enrollment, 2).peer]
    );
    let offers = [
        simultaneous,
        Offer {
            network: reachable,
            available_bytes: &[0..1, 4..5],
            ..offer(enrollment, 6)
        },
        Offer {
            network: reachable,
            ..offer(enrollment, 4)
        },
        Offer {
            network: Connectivity {
                egress: Some(20),
                ..Connectivity::default()
            },
            upload_bytes_per_sec: 10_000,
            ..offer(enrollment, 5)
        },
    ];
    assert_eq!(
        host.directory.select(&request, &offers, NOW)?,
        [member(enrollment, 4).peer, member(enrollment, 5).peer]
    );
    Ok(())
}

#[test]
fn a_large_match_is_bounded_and_takes_every_exit_before_repeating_one()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let enrollment = host.original;
    host.publish(1, Rules::default())?;
    // Two peers on each of 40 exits.
    let offers: Vec<_> = (2..82)
        .map(|id| Offer {
            network: Connectivity {
                egress: Some(u64::from(id / 2)),
                ..Connectivity::default()
            },
            ..offer(enrollment, id)
        })
        .collect();
    let mut request = selection(enrollment);
    request.limit = usize::MAX;
    let mut selected = host.directory.select(&request, &offers, NOW)?;
    assert_eq!(selected.len(), 64);
    let exits: std::collections::BTreeSet<_> = selected
        .iter()
        .take(40)
        .filter_map(|peer| {
            let offer = offers.iter().find(|offer| offer.participant.peer == *peer);
            offer?.network.egress
        })
        .collect();
    assert_eq!(exits.len(), 40);
    selected.sort();
    selected.dedup();
    assert_eq!(selected.len(), 64);
    Ok(())
}

#[test]
fn issuer_alone_decides_on_renewal_and_tunnels() -> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let enrollment = host.original;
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

    let plain = host.issue(grant(enrollment, 1, route(rv(), false)))?;
    assert_eq!(plain.payload.flags, TicketFlags::ALLOW_RELAY_DATA);
    let tunnelled = host.issue(grant(enrollment, 2, route(rv(), true)))?;
    assert_eq!(
        tunnelled.payload.flags,
        TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_TCP_FALLBACK)
    );
    let member_relay = RelayTarget::Peer {
        relay_pk: PeerId([3; 32]),
        static_endpoints: vec!["203.0.113.7:443".parse()?],
    };
    assert!(matches!(
        host.issue(grant(enrollment, 3, route(member_relay, true))),
        Err(GovernanceError::Ineligible)
    ));

    let mut request = grant(enrollment, 4, Route::Direct);
    request.renewable = true;
    let renewable = host.issue(request)?;
    assert_eq!(renewable.payload.flags, TicketFlags::ALLOW_REFRESH);
    Ok(())
}

#[test]
fn a_renewal_keeps_the_trace_id_while_both_tickets_are_live()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let policy = host.publish(1, Rules::default())?;
    let enrollment = host.original;
    let renewable = |id| Grant {
        ticket_id: TicketId([id; 16]),
        renewable: true,
        ..grant(enrollment, 1, Route::Direct)
    };
    let replaced = host.issue(renewable(1))?;
    let renewed = host.issue(renewable(2))?;
    let trace = replaced.payload.audit_trace_id;
    assert_eq!(renewed.payload.audit_trace_id, trace);
    for ticket in [&replaced, &renewed] {
        policy.check_ticket(ticket, NOW)?;
    }
    // Every ticket still needs an ID of its own.
    assert!(matches!(
        host.issue(renewable(2)),
        Err(GovernanceError::Duplicate)
    ));
    Ok(())
}

#[test]
fn a_verified_only_class_denies_community_evidence_but_not_a_verified_mirror()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    let verified = host.original;
    let mirror = http("https://b.example/app.exe", verified.binding().content_id);
    let community = Review {
        trust: Trust::CommunityAttested,
        ..review(2, verified.classification(), &mirror)
    }
    .validate()?;
    let verified_only = |class| Rules {
        verified_only: [class].into(),
        ..Rules::default()
    };
    // Community evidence is enough for a class that the rule does not name.
    host.publish(1, verified_only(FileClass::Document))?;
    let kept = host.issue(grant(verified, 1, Route::Direct))?;
    let denied = host.issue(grant(community, 2, Route::Direct))?;

    let tightened = host.publish(2, verified_only(FileClass::Executable))?;
    tightened.check_ticket(&kept, NOW)?;
    host.issue(grant(verified, 3, Route::Direct))?;
    assert!(matches!(
        tightened.check_ticket(&denied, NOW),
        Err(PolicyError::Revoked {
            code: AppErrorCode::MappingRevoked,
            ..
        })
    ));
    assert!(matches!(
        host.issue(grant(community, 4, Route::Direct)),
        Err(GovernanceError::Policy(PolicyError::Revoked {
            code: AppErrorCode::MappingRevoked,
            ..
        }))
    ));

    // Lifting the rule admits the mapping again, but revives no ticket.
    let lifted = host.publish(3, Rules::default())?;
    assert!(lifted.check_ticket(&denied, NOW).is_err());
    let fresh = host.issue(grant(community, 4, Route::Direct))?;
    lifted.check_ticket(&fresh, NOW)?;
    Ok(())
}

/// Rules that link each of these pairs of apps.
fn linking(pairs: &[(u32, u32)]) -> Rules {
    Rules {
        linked_apps: pairs
            .iter()
            .filter_map(|&(a, b)| AppLink::new(a, b))
            .collect(),
        ..Rules::default()
    }
}

/// A direct grant from a user of the first app to a user of the second.
fn between(enrollment: Enrollment, id: u8, (initiator, responder): (u32, u32)) -> Grant {
    let mut request = grant(enrollment, id, Route::Direct);
    request.initiator.app_id = initiator;
    request.responder.app_id = responder;
    request
}

/// What both endpoints check, like `CommunityGuard`. A relay makes only the first check.
fn check_as_endpoint(receiver: &PolicyState, ticket: &SignedTicket) -> Result<(), PolicyError> {
    receiver.check_ticket(ticket, NOW)?;
    let payload = &ticket.payload;
    receiver.check_member(payload.responder_app_id()?, payload.responder_pk, NOW)
}

#[test]
fn users_of_two_apps_meet_only_under_a_published_link() -> Result<(), Box<dyn std::error::Error>> {
    for (a, b) in [(1, 1), (0, 1), (1, 0)] {
        assert_eq!(AppLink::new(a, b), None);
    }
    for (pairs, linked) in [
        (&[] as &[(u32, u32)], false),
        (&[(1, 2)], true),
        (&[(2, 1)], true),
        // Links are not transitive.
        (&[(1, 3), (3, 2)], false),
    ] {
        let mut host = Community::new()?;
        let enrollment = host.original;
        let receiver = host.publish(1, linking(pairs))?;
        let request = selection(enrollment);
        let foreign = Offer {
            participant: Participant {
                app_id: 2,
                ..member(enrollment, 2)
            },
            ..offer(enrollment, 2)
        };
        let found = host.directory.select(&request, &[foreign], NOW)?;
        assert_eq!(!found.is_empty(), linked, "{pairs:?}");
        for (id, apps) in (1..).zip([(1, 2), (2, 1)]) {
            let issued = host.issue(between(enrollment, id, apps));
            if !linked {
                assert!(matches!(issued, Err(GovernanceError::Ineligible)));
                continue;
            }
            let ticket = issued?;
            receiver.check_ticket(&ticket, NOW)?;
            let responder = ticket.payload.responder_app_id()?;
            assert_eq!((ticket.payload.app_id, responder), apps);
        }
        // Users of one app never need a link.
        let same = host.issue(between(enrollment, 3, (2, 2)))?;
        assert_eq!(same.payload.app_claims, b"");
        assert_eq!(same.payload.responder_app_id()?, 2);
    }
    Ok(())
}

#[test]
fn separating_two_apps_revokes_exactly_their_tickets_and_a_new_link_revives_none()
-> Result<(), Box<dyn std::error::Error>> {
    let links = |pairs: &[(u32, u32)]| Rules {
        allow_relay: true,
        ..linking(pairs)
    };
    let linked = || links(&[(1, 2), (1, 3)]);
    let without = |app_id| Rules {
        revoked: [PolicyTarget::AppId(app_id)].into(),
        ..linked()
    };
    let pairs = [(1, 2), (2, 1), (1, 3), (1, 1), (2, 2)];
    for (rules, separated) in [
        (links(&[(1, 3)]), [true, true, false, false, false]),
        (without(1), [true, true, true, true, false]),
        (without(2), [true, true, false, false, true]),
    ] {
        let mut host = Community::new()?;
        host.publish(1, linked())?;
        let mut tickets = Vec::new();
        for (id, apps) in (1..).zip(pairs) {
            let direct = between(host.original, id, apps);
            let relayed = Grant {
                route: rv_route(),
                ..between(host.original, id + 20, apps)
            };
            tickets.push((host.issue(direct)?, host.issue(relayed)?));
        }
        for receiver in [host.publish(2, rules)?, host.publish(3, linked())?] {
            for (((direct, relayed), apps), revoked) in tickets.iter().zip(pairs).zip(separated) {
                let endpoint = check_as_endpoint(&receiver, direct);
                assert_eq!(endpoint.is_err(), revoked, "direct {apps:?}");
                // The relay has to refuse as well, but knows only the initiator's app.
                let relay = receiver.check_ticket(relayed, NOW);
                assert_eq!(relay.is_err(), revoked, "relayed {apps:?}");
            }
        }
        for (id, apps) in (11..).zip(pairs) {
            host.issue(between(host.original, id, apps))?;
        }
    }
    Ok(())
}

#[test]
fn a_restored_link_does_not_revive_grants_for_receivers_running_behind()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    host.publish(1, linking(&[(1, 2)]))?;
    let ticket = host.issue(between(host.original, 1, (1, 2)))?;
    let expiry = ticket.payload.expires_at;
    // The removal has no target for a ticket that expires when it takes effect, but the
    // next revision is dated earlier and can still meet the ticket alive.
    let removed = publish_at(&mut host, expiry + 5, 2, 1, Rules::default())?;
    assert_eq!(removed.entries.len(), 1);
    let restored = publish_at(&mut host, expiry + 1, 3, 1, linking(&[(1, 2)]))?;
    let slow = expiry - 2;
    let mut receiver = PolicyState::new(1, 1);
    receiver.apply_verified_envelope(restored, &host.key.verifying_key(), slow)?;
    assert!(matches!(
        receiver.check_ticket(&ticket, slow),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

#[test]
fn a_banned_app_covers_its_direct_tickets_while_other_separated_ones_spend_a_target_each()
-> Result<(), Box<dyn std::error::Error>> {
    for (responder_app, relayed, links, targets) in [
        // No target names a link, so only the ticket ID tells that it is gone.
        (u32::MAX, false, &[] as &[(u32, u32)], 3),
        // Endpoints refuse app 2 by itself, so its direct tickets fit into a full policy.
        (2, false, &[(1, 2)], 0),
        // Relays do not see that the responder uses app 2.
        (2, true, &[(1, 2)], 3),
    ] {
        let mut host = Community::new()?;
        let linked = Rules {
            allow_relay: true,
            ..linking(&[(1, responder_app)])
        };
        host.publish(1, linked)?;
        let mut tickets = Vec::new();
        for id in 1..=3 {
            let mut request = between(host.original, id, (1, responder_app));
            if relayed {
                request.route = rv_route();
            }
            tickets.push(host.issue(request)?);
        }
        // The banned apps start at 2.
        let bans = |count| Rules {
            allow_relay: true,
            linked_apps: linking(links).linked_apps,
            ..app_bans(count)
        };
        assert!(matches!(
            host.publish(2, bans(16_385 - targets)),
            Err(GovernanceError::Capacity)
        ));
        let full = host.publish(2, bans(16_384 - targets))?;
        for ticket in &tickets {
            assert!(matches!(
                check_as_endpoint(&full, ticket),
                Err(PolicyError::Revoked { .. })
            ));
            assert!(!relayed || full.check_ticket(ticket, NOW).is_err());
        }
    }
    Ok(())
}

#[test]
fn a_separated_ticket_spends_no_target_if_a_broader_one_covers_it()
-> Result<(), Box<dyn std::error::Error>> {
    let mut host = Community::new()?;
    // The bans below do not include the responder's app.
    let apps = (1, u32::MAX);
    host.publish(1, linking(&[apps]))?;
    for id in 1..=3 {
        host.issue(between(host.original, id, apps))?;
    }
    let mapping_id = host.original.binding().mapping_id;
    // Relaying-off and the cover take the last two slots.
    for (sequence, cover) in (2..).zip([
        PolicyTarget::AppId(1),
        PolicyTarget::Peer(PeerId([2; 32])),
        PolicyTarget::Mapping(mapping_id),
    ]) {
        let mut rules = app_bans(16_382);
        rules.revoked.insert(cover);
        host.publish(sequence, rules)?;
    }
    Ok(())
}
