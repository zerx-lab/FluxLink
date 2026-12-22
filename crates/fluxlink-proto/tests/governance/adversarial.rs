//! Attempts by a hostile publisher or node to get around classification, bans and evidence.

use fluxlink_proto::ProtoError;
use fluxlink_proto::admission::SignedReceipt;
use fluxlink_proto::control::{BtInfoHash, RevocationEntry, StrongDigestAlgo, TransferReceipt};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;

fn unclassified(sample: &[u8]) -> bool {
    matches!(
        Classification::inspect(sample, None),
        Err(GovernanceError::Unclassified)
    )
}

fn flac(application: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let [_, len @ ..] = u32::try_from(application.len())?.to_be_bytes();
    let info = [b"fLaC\0\0\0\x22".as_slice(), &[0; 34]].concat();
    let block = [&[0x82], len.as_slice(), application].concat();
    let frame = b"\xff\xf8\x19\x08\0\0\0\0\0\0\0";
    Ok([info.as_slice(), &block, frame].concat())
}

#[test]
fn a_pdf_behind_another_header_cannot_dodge_document_and_script_bans() -> TestResult {
    let pdf = b"%PDF-1.7\n1 0 obj<</S/JavaScript/JS(app.alert\\(1\\))>>endobj";
    let accepted = flac(b"seek data")?;
    assert!(Classification::inspect(&accepted, None)?.includes(FileClass::Audio));
    // PDF readers accept a header after foreign bytes, beyond the first KiB as well.
    assert!(Classification::inspect(&flac(b"about %PDF files")?, None)?.includes(FileClass::Audio));
    assert!(unclassified(&flac(pdf)?));
    assert!(unclassified(&flac(&[&[0; 4096], pdf.as_slice()].concat())?));
    for head in [b"#!/bin/sh\n".as_slice(), b"MZ\0\0", b"\x7fELF\x02\x01"] {
        assert!(unclassified(&[head, pdf].concat()));
        // Code may mention the format further in, for example to write reports.
        let code = [head, &[b' '; 2048], pdf].concat();
        assert!(!Classification::inspect(&code, None)?.includes(FileClass::Document));
    }
    Ok(())
}

/// A PNG with zero padding in which the tests can plant bytes at absolute offsets.
fn planted(plants: &[(usize, &[u8])]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let mut png = padded_png(70_000)?;
    for &(at, bytes) in plants {
        png.get_mut(at..at + bytes.len())
            .ok_or("plant outside sample")?
            .copy_from_slice(bytes);
    }
    Ok(png)
}

/// Unsigned and signed TAR checksums of the first block. The field counts as spaces.
fn tar_sums(image: &[u8]) -> Result<(i64, i64), Box<dyn std::error::Error>> {
    let block = image.first_chunk::<512>().ok_or("short tar")?;
    let mut sums = (8 * 32, 8 * 32);
    for (at, &byte) in block.iter().enumerate() {
        if !(148..156).contains(&at) {
            sums.0 += i64::from(byte);
            sums.1 += i64::from(i8::from_be_bytes([byte]));
        }
    }
    Ok(sums)
}

fn accepted_image(sample: &[u8]) -> bool {
    Classification::inspect(sample, None).is_ok_and(|finding| finding.includes(FileClass::Image))
}

#[test]
fn container_signatures_are_found_across_block_and_chunk_boundaries() -> TestResult {
    assert!(accepted_image(&planted(&[])?));
    let signatures: [&[u8]; 3] = [b"PK\x03\x04", b"MSCF\0\0\0\0", b"%PDF-"];
    // The last boundary is where the padding chunk meets its unverified checksum.
    for boundary in [512, 4096, 64 * 1024, 41 + 70_000] {
        for signature in signatures {
            for before in 0..=signature.len() {
                let start = boundary - before;
                assert!(
                    unclassified(&planted(&[(start, signature)])?),
                    "{signature:?} at {start}"
                );
            }
        }
    }
    Ok(())
}

#[test]
fn a_cabinet_or_disc_image_behind_an_image_header_is_not_an_image() -> TestResult {
    assert!(unclassified(&planted(&[(41, b"MSCF\0\0\0\0cabinet")])?));
    // The four letters alone prove nothing.
    assert!(accepted_image(&planted(&[(41, b"MSCF is a cabinet")])?));
    // Some extractors ignore the reserved bytes and the version, but none opens an empty cabinet.
    let cabinet = |files: u8| {
        [
            b"MSCF\x01\x02\x03\x04".as_slice(),
            &[0x50, 0, 0, 0, 5, 6, 7, 8, 0x2c, 0, 0, 0, 9, 9, 9, 9],
            &[9, 9, 1, 0, files, 0],
        ]
        .concat()
    };
    assert!(unclassified(&planted(&[(41, &cabinet(1))])?));
    assert!(accepted_image(&planted(&[(41, &cabinet(0))])?));

    // A macOS disc image is found by its trailer, exactly 512 bytes before the end.
    let trailer = planted(&[])?.len() - 512;
    assert!(unclassified(&planted(&[(trailer, b"koly\0\0\0\x04")])?));
    for elsewhere in [41, trailer - 1, trailer + 1] {
        assert!(accepted_image(&planted(&[(elsewhere, b"koly\0\0\0\x04")])?));
    }
    Ok(())
}

#[test]
fn a_tar_header_is_found_in_every_checksum_notation_extractors_accept() -> TestResult {
    let size: (usize, &[u8]) = (124, b"00000000022\0");
    let (sum, _) = tar_sums(&planted(&[size])?)?;
    for field in [
        format!("{sum:06o}\0 "),
        format!("\x0b{sum:06o}\0"),
        format!("\x1c{sum:06o}\0"),
        format!("+{sum:06o}\0"),
        format!("\u{a0}{sum:06o}"),
        format!("0o{sum:05o}\0"),
        format!("{:03o}_{:03o}\0", sum >> 9, sum & 0o777),
        format!("{sum:06o}xx"),
    ] {
        assert!(
            unclassified(&planted(&[size, (148, field.as_bytes())])?),
            "{field:?}"
        );
        // The same notation with a wrong sum is only text.
        let wrong = field.replace(['1', '2', '3', '4', '5', '6'], "7");
        assert_ne!(field, wrong);
        assert!(
            accepted_image(&planted(&[size, (148, wrong.as_bytes())])?),
            "{wrong:?}"
        );
    }
    let mut binary = sum.to_be_bytes();
    *binary.first_mut().ok_or("empty field")? = 0x80;
    assert!(unclassified(&planted(&[size, (148, &binary)])?));
    binary.reverse();
    assert!(accepted_image(&planted(&[size, (148, &binary)])?));

    // Signed sums, as some old writers produced them, can be negative.
    let high: (usize, &[u8]) = (257, &[0x80; 200]);
    let (_, signed) = tar_sums(&planted(&[size, high])?)?;
    assert!(signed < 0);
    for field in [
        signed.to_be_bytes().to_vec(),
        format!("-{:06o}\0", signed.abs()).into_bytes(),
    ] {
        assert!(
            unclassified(&planted(&[size, high, (148, &field)])?),
            "{field:?}"
        );
    }
    Ok(())
}

/// Plants a TAR size and checksum, and bytes that bring the signed sum down to `target`.
fn signed_tar(
    size: &[u8],
    field: &[u8],
    target: i64,
) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
    let excess = tar_sums(&planted(&[(124, size)])?)?.1 - target;
    let whole = (excess - 1) / 128;
    let mut fill = vec![0x80; usize::try_from(whole)?];
    fill.push(u8::try_from(256 - (excess - whole * 128))?);
    let sample = planted(&[(124, size), (148, field), (257, &fill)])?;
    assert_eq!(tar_sums(&sample)?.1, target);
    Ok(sample)
}

#[test]
fn tar_numbers_that_extractors_read_leniently_do_not_hide_an_archive() -> TestResult {
    let size = b"00000000022\0".as_slice();
    // An empty checksum reads as zero.
    for field in [
        b"\0\0\0\0\0\0\0\0",
        b"        ",
        b"\x000777777",
        b" \0 77777",
    ] {
        assert!(unclassified(&signed_tar(size, field, 0)?), "{field:?}");
        assert!(accepted_image(&signed_tar(size, field, 1)?), "{field:?}");
    }
    for size in [[0; 12].as_slice(), b"00000000026x", b" -0000000026"] {
        let field = b"000005\0 ";
        assert!(unclassified(&signed_tar(size, field, 5)?), "{size:?}");
        assert!(accepted_image(&signed_tar(size, field, 6)?), "{size:?}");
    }
    Ok(())
}

#[test]
fn compressed_pixels_that_resemble_a_signed_tar_checksum_stay_an_image() -> TestResult {
    // The signed sum of random bytes is near zero, so one stray digit often equals it.
    let high: (usize, &[u8]) = (257, &[0x80; 14]);
    let noise: (usize, &[u8]) = (124, b"\xd1\x07\x9e\x44");
    let missing = 5 - tar_sums(&planted(&[high, noise])?)?.1;
    let mut fill = vec![0x7f; usize::try_from(missing / 0x7f)?];
    fill.push(u8::try_from(missing % 0x7f)?);
    let plants = [high, noise, (300, fill.as_slice())];
    assert_eq!(tar_sums(&planted(&plants)?)?.1, 5);
    for field in [
        b"5\xf3\x9a\x11\xc8\x02\x7f\xe0",
        b"5\0\x9a\x11\xc8\x02\x7f\xe0",
    ] {
        let sample = planted(&[plants.as_slice(), &[(148, field.as_slice())]].concat())?;
        assert!(accepted_image(&sample), "{field:?}");
    }
    Ok(())
}

#[test]
fn truncated_or_overlong_structures_are_never_accepted_as_media() -> TestResult {
    let jpeg = gray_jpeg();
    for sample in [PNG, GIF, &jpeg] {
        for len in 0..sample.len() {
            let prefix = sample.get(..len).ok_or("prefix")?;
            assert!(unclassified(prefix), "{len} of {} bytes", sample.len());
        }
    }
    // Declared lengths past the end, up to the largest the field can hold.
    let after_soi = jpeg.len().checked_sub(2).ok_or("short jpeg")?;
    for sample in [
        splice(PNG, 12, b"\xff\xff\xff\xffprVt")?,
        splice(PNG, 12, b"\x7f\xff\xff\xffprVt")?,
        splice(PNG, 12, b"\0\0\0\x0dprVt")?,
        splice(GIF, 1, b"\x21\xfe\xff")?,
        splice(&jpeg, after_soi, b"\xff\xfe\xff\xff")?,
        b"fLaC\0\0\0\x22".to_vec(),
        [b"fLaC\0\0\0\x22".as_slice(), &[0; 34], b"\x82\xff\xff\xff"].concat(),
    ] {
        assert!(unclassified(&sample), "{sample:?}");
    }
    Ok(())
}

#[test]
fn a_declared_type_is_matched_by_meaning_and_never_overrides_the_bytes() -> TestResult {
    for mime in [
        "IMAGE/PNG",
        " image/png ; charset=binary",
        "Application/Octet-Stream",
    ] {
        assert!(Classification::inspect(PNG, Some(mime))?.includes(FileClass::Image));
    }
    for mime in [
        "",
        ";image/png",
        "image/png\0",
        "image/png, application/zip",
        "image/x-png\u{202e}",
        "\u{131}mage/png",
        "image/\u{ff50}ng",
        "application/x-msdownload; image/png",
    ] {
        assert!(
            matches!(
                Classification::inspect(PNG, Some(mime)),
                Err(GovernanceError::ConflictingEvidence)
            ),
            "{mime:?}"
        );
    }
    Ok(())
}

#[test]
fn no_protocol_can_enroll_with_a_false_length_or_weak_trust() -> TestResult {
    let mut host = Community::new()?;
    let finding = Classification::inspect(EXE, None)?;
    let id = finding.content_id();
    let resources = |total_bytes: u64| {
        [
            http("https://b.example/a", ContentId { total_bytes, ..id }),
            ResourceKey::FtpUrl {
                normalized_url: "ftp://b.example/a".into(),
                total_bytes,
                mdtm: Some(NOW),
            },
            ResourceKey::BtFile {
                infohash: BtInfoHash::V1([3; 20]),
                file_index: 0,
                file_size: total_bytes,
            },
            ResourceKey::Ed2k {
                ed2k_md4: [4; 16],
                file_size: total_bytes,
            },
            ResourceKey::StrongDigest {
                algo: StrongDigestAlgo::Blake3,
                digest: id.blake3_root_hash.to_vec(),
                total_bytes,
            },
            ResourceKey::Custom {
                namespace: "n".into(),
                key: "k".into(),
                total_bytes,
            },
        ]
    };
    // A size limit is only as good as the length bound to the content.
    for total_bytes in [0, 1, id.total_bytes + 1, u64::MAX] {
        for resource in resources(total_bytes) {
            assert!(matches!(
                host.directory.enroll(&review(2, finding, &resource)),
                Err(GovernanceError::ConflictingEvidence)
            ));
        }
    }
    for (mapping, resource) in (2..).zip(resources(id.total_bytes)) {
        for trust in [
            Trust::ProtocolVerified,
            Trust::CommunityAttested,
            Trust::Unverified,
        ] {
            assert!(matches!(
                host.directory.enroll(&Review {
                    trust,
                    ..review(mapping, finding, &resource)
                }),
                Err(GovernanceError::Ineligible)
            ));
        }
        host.directory
            .enroll(&review(mapping, finding, &resource))?;
    }
    for (digest, conflicting) in [(vec![9; 32], true), (vec![9; 31], false), (vec![], false)] {
        let resource = ResourceKey::StrongDigest {
            algo: StrongDigestAlgo::Blake3,
            digest,
            total_bytes: id.total_bytes,
        };
        match host.directory.enroll(&review(20, finding, &resource)) {
            Err(GovernanceError::ConflictingEvidence) => assert!(conflicting),
            Err(GovernanceError::Ineligible) => assert!(!conflicting),
            other => return Err(format!("unexpected enrollment: {other:?}").into()),
        }
    }
    Ok(())
}

#[test]
fn a_content_takedown_follows_the_bytes_to_a_new_mapping_and_protocol() -> TestResult {
    let mut host = Community::new()?;
    let id = host.original.content_id;
    let takedown = || Rules {
        revoked: [PolicyTarget::Content(id)].into(),
        ..Rules::default()
    };
    host.publish(1, takedown())?;
    host.directory.retire_mapping(host.original.mapping_id)?;
    host.publish(2, takedown())?;
    // The publisher returns under a new ID, a new protocol and a harmless-looking review.
    let returned = host.directory.enroll(&review(
        2,
        Classification::reviewed(id, &[FileClass::Data])?,
        &ResourceKey::Ed2k {
            ed2k_md4: [4; 16],
            file_size: id.total_bytes,
        },
    ))?;
    let receiver = host.publish(3, takedown())?;
    assert!(matches!(
        receiver.check_binding(returned, NOW),
        Err(PolicyError::Revoked {
            code: AppErrorCode::ContentRevoked,
            ..
        })
    ));
    assert!(matches!(
        host.issue(grant(returned, 1, Route::Direct)),
        Err(GovernanceError::Policy(PolicyError::Revoked { .. }))
    ));
    Ok(())
}

#[test]
fn churning_mappings_cannot_push_out_an_old_tombstone() -> TestResult {
    let mut host = Community::new()?;
    let finding = Classification::inspect(EXE, None)?;
    let resource = http("https://b.example/app", finding.content_id());
    let churn = |id: u128| Review {
        mapping_id: id.to_be_bytes(),
        ..review(1, finding, &resource)
    };
    host.directory.retire_mapping(host.original.mapping_id)?;
    let mut enrolled = 1_u128;
    let refused = loop {
        match host.directory.enroll(&churn(enrolled)) {
            Ok(binding) => host.directory.retire_mapping(binding.mapping_id)?,
            Err(error) => break error,
        }
        enrolled += 1;
        assert!(enrolled <= 16_384, "tombstones are not bounded");
    };
    assert!(matches!(refused, GovernanceError::Capacity));
    assert!(matches!(
        host.directory.enroll(&review(1, finding, &resource)),
        Err(GovernanceError::Duplicate)
    ));
    // Every tombstone still fits in one policy next to relaying-off and other bans.
    let receiver = host.publish(1, app_bans(8_191))?;
    assert!(matches!(
        receiver.check_binding(host.original, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    Ok(())
}

fn envelope(
    key: &SigningKey,
    sequence: u64,
    base_sequence: Option<u64>,
    entries: Vec<RevocationEntry>,
) -> PolicyEnvelope {
    PolicyEnvelope::sign(
        PolicyRevision {
            sequence,
            base_sequence,
            min_policy_epoch: 1,
            issued_at: NOW,
            expires_at: EXPIRY,
        },
        entries,
        "policy".into(),
        key,
    )
}

#[test]
fn replayed_or_contradictory_revisions_never_lift_a_ban() -> TestResult {
    let key = SigningKey::from_bytes(&[42; 32]);
    let public = key.verifying_key();
    let peer = PeerId([7; 32]);
    let entry = |action| RevocationEntry {
        target: PolicyTarget::Peer(peer),
        action,
        reason: String::new(),
    };
    let mut state = PolicyState::new(1, 1);
    state.apply_verified_envelope(envelope(&key, 1, None, vec![]), &public, NOW)?;
    let ban = || envelope(&key, 2, Some(1), vec![entry(PolicyAction::Revoke)]);
    state.apply_verified_envelope(ban(), &public, NOW)?;
    for replay in [
        envelope(&key, 1, None, vec![]),
        ban(),
        // The same number signed twice with opposite content.
        envelope(&key, 2, None, vec![]),
        envelope(&key, 2, Some(1), vec![entry(PolicyAction::Clear)]),
    ] {
        assert!(matches!(
            state.apply_verified_envelope(replay, &public, NOW),
            Err(PolicyError::StalePolicyEnvelope { .. })
        ));
        assert!(matches!(
            state.check_member(1, peer, NOW),
            Err(PolicyError::Revoked { .. })
        ));
    }
    // A valid signature does not cover another key ID or a changed directive.
    let clear = || envelope(&key, 3, Some(2), vec![entry(PolicyAction::Clear)]);
    let mut renamed = clear();
    renamed.key_id = "Policy".into();
    let mut extended = clear();
    extended.entries.push(entry(PolicyAction::Clear));
    for forged in [renamed, extended] {
        assert!(matches!(
            state.apply_verified_envelope(forged, &public, NOW),
            Err(PolicyError::Proto(ProtoError::InvalidSignature))
        ));
    }
    assert!(state.check_member(1, peer, NOW).is_err());
    state.apply_verified_envelope(clear(), &public, NOW)?;
    state.check_member(1, peer, NOW)?;
    Ok(())
}

#[test]
fn an_envelope_with_hostile_lengths_or_extra_bytes_is_rejected() -> TestResult {
    let key = SigningKey::from_bytes(&[42; 32]);
    let entry = RevocationEntry {
        target: PolicyTarget::GlobalKillSwitch,
        action: PolicyAction::Revoke,
        reason: "abc".into(),
    };
    let wire = envelope(&key, 1, None, vec![entry]).encode();
    let key_len = b"fluxlink-policy-envelope-v2".len();
    // The key ID, sequence, absent base, epoch and window come before the count.
    let count = key_len + 4 + b"policy".len() + 8 + 1 + 8 + 8 + 8;
    // One target tag and one action byte come before the reason.
    let reason_len = count + 4 + 2;
    for (at, original) in [(key_len, 6_u32), (count, 1), (reason_len, 3)] {
        assert_eq!(
            wire.get(at..at + 4),
            Some(original.to_be_bytes().as_slice())
        );
        for declared in [original + 1, 0x7fff_ffff, u32::MAX] {
            let mut hostile = wire.to_vec();
            hostile
                .get_mut(at..at + 4)
                .ok_or("length field")?
                .copy_from_slice(&declared.to_be_bytes());
            assert!(
                PolicyEnvelope::decode(&hostile).is_err(),
                "{declared} at {at}"
            );
        }
    }
    let extended = [wire.as_ref(), &[0]].concat();
    assert_eq!(
        PolicyEnvelope::decode(&extended),
        Err(ProtoError::TrailingBytes { actual: 1 })
    );
    Ok(())
}

#[test]
fn a_receipt_cannot_be_replayed_for_another_ticket_or_forged_with_a_weak_key() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let [a, b, outsider] = [1, 2, 3].map(|seed| SigningKey::from_bytes(&[seed; 32]));
    let id = |key: &SigningKey| PeerId(key.verifying_key().to_bytes());
    // The identity point: anyone can produce a signature that lax verifiers accept.
    let mut weak = [0; 32];
    if let Some(first) = weak.first_mut() {
        *first = 1;
    }
    let mut issue = |ticket: u8, initiator: PeerId| {
        let mut request = grant(host.original, ticket, Route::Direct);
        request.initiator.peer = initiator;
        request.responder.peer = id(&b);
        host.issue(request).map(|ticket| ticket.payload)
    };
    let [first, second, weak_ticket] = [
        issue(1, id(&a))?,
        issue(2, id(&a))?,
        issue(3, PeerId(weak))?,
    ];
    let report = |ticket: &fluxlink_proto::ticket::TicketPayload| TransferReceipt {
        audit_trace_id: ticket.audit_trace_id,
        ticket_id: ticket.ticket_id,
        app_id: ticket.app_id,
        local_peer: ticket.initiator_pk,
        remote_peer: ticket.responder_pk,
        content_id: ticket.binding.map(|binding| binding.content_id),
        verified_bytes: 18,
        sent_bytes: 0,
        duration_ms: 1,
        terminal_code: None,
    };
    let genuine = SignedReceipt::sign(report(&first), &a);
    genuine.reconcile(&first, None)?;
    assert_eq!(
        genuine.reconcile(&second, None),
        Err(ProtoError::InvalidReceipt)
    );
    // Relabeling the evidence for the second ticket breaks the signature.
    let relabeled = SignedReceipt {
        receipt: report(&second),
        signature: genuine.signature,
    };
    assert_eq!(
        relabeled.reconcile(&second, None),
        Err(ProtoError::InvalidSignature)
    );

    let mut other_content = report(&first);
    other_content.content_id = None;
    let mut third_party = report(&first);
    third_party.local_peer = id(&outsider);
    let mut to_self = report(&first);
    to_self.remote_peer = to_self.local_peer;
    for (receipt, key) in [(other_content, &a), (third_party, &outsider), (to_self, &a)] {
        assert_eq!(
            SignedReceipt::sign(receipt, key).reconcile(&first, None),
            Err(ProtoError::InvalidReceipt)
        );
    }

    let mut signature = [0; 64];
    if let Some(first) = signature.first_mut() {
        *first = 1;
    }
    let forged = SignedReceipt {
        receipt: report(&weak_ticket),
        signature,
    };
    assert_eq!(
        forged.reconcile(&weak_ticket, None),
        Err(ProtoError::InvalidSignature)
    );
    Ok(())
}
