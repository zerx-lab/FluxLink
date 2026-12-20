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

#[test]
fn inspection_is_conservative_about_polyglots_and_self_extracting_payloads()
-> Result<(), Box<dyn std::error::Error>> {
    // One gray pixel: unit quantization and one-symbol DC/AC Huffman tables.
    let mut jpeg = b"\xff\xd8\xff\xdb\0\x43\0".to_vec();
    jpeg.extend_from_slice(&[1; 64]);
    jpeg.extend_from_slice(b"\xff\xc0\0\x0b\x08\0\x01\0\x01\x01\x01\x11\0");
    for table in [0, 0x10] {
        jpeg.extend_from_slice(b"\xff\xc4\0\x14");
        jpeg.extend_from_slice(&[table, 1]);
        jpeg.extend_from_slice(&[0; 16]);
    }
    jpeg.extend_from_slice(b"\xff\xda\0\x08\x01\x01\0\0\x3f\0\x3f\xff\xd9");
    let clean = Classification::inspect(&jpeg, Some("image/jpeg"))?;
    assert!(clean.includes(FileClass::Image));
    assert!(!clean.includes(FileClass::Archive));
    let mut polyglot = jpeg;
    polyglot.extend_from_slice(b"PK\x03\x04payload");
    assert!(matches!(
        Classification::inspect(&polyglot, Some("image/jpeg")),
        Err(GovernanceError::Unclassified)
    ));

    // One grayscale pixel with a zlib stream and chunk CRCs.
    let png = b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR\0\0\0\x01\0\0\0\x01\x08\0\0\0\0:~\x9bU\
        \0\0\0\nIDATx\x9cc`\0\0\0\x02\0\x01H\xaf\xa4q\0\0\0\0IEND\xae\x42\x60\x82";
    for (sample, mime) in [
        (png.as_slice(), "image/jpeg"),
        (b"%PDF-1.7\n", "application/zip"),
    ] {
        assert!(matches!(
            Classification::inspect(sample, Some(mime)),
            Err(GovernanceError::ConflictingEvidence)
        ));
    }
    let clean = Classification::inspect(png, Some("image/png"))?;
    assert!(clean.includes(FileClass::Image));
    let mut png_polyglot = png.to_vec();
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
    let gif =
        b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff,\0\0\0\0\x01\0\x01\0\0\x02\x02D\x01\0;";
    assert!(Classification::inspect(gif, Some("image/gif"))?.includes(FileClass::Image));
    let invalid: &[&[u8]] = &[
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
