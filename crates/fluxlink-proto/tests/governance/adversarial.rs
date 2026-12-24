//! Attempts by a hostile publisher or node to get around classification, bans and evidence.

use ed25519_dalek::Signer;
use fluxlink_proto::ProtoError;
use fluxlink_proto::admission::{ReceiptEvidence, SignedReceipt};
use fluxlink_proto::control::{
    BtInfoHash, RevocationEntry, StrongDigestAlgo, TERMINAL_ABORTED, TERMINAL_RECOVERED,
    TERMINAL_UNREACHABLE, TERMINAL_UNUSED, TransferReceipt,
};
use fluxlink_proto::ticket::TicketPayload;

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
                review(2, finding, &resource).validate(),
                Err(GovernanceError::ConflictingEvidence)
            ));
        }
    }
    for (mapping, resource) in (2..).zip(resources(id.total_bytes)) {
        let enroll = |trust| {
            Review {
                trust,
                ..review(mapping, finding, &resource)
            }
            .validate()
        };
        for weak in [Trust::ProtocolVerified, Trust::Unverified] {
            assert!(matches!(enroll(weak), Err(GovernanceError::Ineligible)));
        }
        for trust in [Trust::Verified, Trust::CommunityAttested] {
            assert_eq!(enroll(trust)?.trust(), trust);
        }
    }
    for (digest, conflicting) in [(vec![9; 32], true), (vec![9; 31], false), (vec![], false)] {
        let resource = ResourceKey::StrongDigest {
            algo: StrongDigestAlgo::Blake3,
            digest,
            total_bytes: id.total_bytes,
        };
        match review(20, finding, &resource).validate() {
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
    let id = host.original.binding().content_id;
    let receiver = host.publish(
        1,
        Rules {
            revoked: [PolicyTarget::Content(id)].into(),
            ..Rules::default()
        },
    )?;
    // The publisher returns under a new ID, a new protocol and a harmless-looking review.
    let resource = ResourceKey::Ed2k {
        ed2k_md4: [4; 16],
        file_size: id.total_bytes,
    };
    let harmless = Classification::reviewed(id, &[FileClass::Data])?;
    let returned = review(2, harmless, &resource).validate()?;
    assert!(matches!(
        receiver.check_binding(returned.binding(), NOW),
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

fn id(key: &SigningKey) -> PeerId {
    PeerId(key.verifying_key().to_bytes())
}

#[test]
fn a_receipt_cannot_be_replayed_for_another_ticket_or_forged_with_a_weak_key() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let [a, b, outsider] = [1, 2, 3].map(|seed| SigningKey::from_bytes(&[seed; 32]));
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
    let report = |ticket: &TicketPayload| TransferReceipt {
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
    let genuine = SignedReceipt::sign(report(&first), &a)?;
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
            SignedReceipt::sign(receipt, key)?.reconcile(&first, None),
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

/// A ticket between users of two linked apps, with the keys of its initiator, its responder
/// and a stranger.
fn ticket_and_keys() -> Result<(TicketPayload, [SigningKey; 3]), Box<dyn std::error::Error>> {
    let keys = [1, 2, 3].map(|seed| SigningKey::from_bytes(&[seed; 32]));
    let [initiator, responder, _] = &keys;
    let mut host = Community::new()?;
    host.publish(1, linking(&[(1, 2)]))?;
    let mut request = between(host.original, 1, (1, 2));
    request.initiator.peer = id(initiator);
    request.responder.peer = id(responder);
    let ticket = host.issue(request)?.payload;
    Ok((ticket, keys))
}

#[test]
fn receipts_without_transfer_reconcile_for_each_party_and_for_nobody_else() -> TestResult {
    let (ticket, [a, b, outsider]) = ticket_and_keys()?;
    for key in [&a, &b] {
        let unused = TransferReceipt::unused(&ticket, id(key))?;
        let unreachable = TransferReceipt::unreachable(&ticket, id(key))?;
        for (receipt, code) in [
            (unused, TERMINAL_UNUSED),
            (unreachable, TERMINAL_UNREACHABLE),
        ] {
            assert_eq!(receipt.terminal_code.as_deref(), Some(code));
            assert_eq!((receipt.verified_bytes, receipt.sent_bytes), (0, 0));
            assert_eq!(receipt.duration_ms, 0);
            let signed = SignedReceipt::sign(receipt, key)?;
            assert_eq!(
                signed.reconcile(&ticket, None)?,
                ReceiptEvidence::SingleReport
            );
        }
    }
    // The initiator tried in vain, and the responder never noticed an attempt.
    let tried = SignedReceipt::sign(TransferReceipt::unreachable(&ticket, id(&a))?, &a)?;
    let idle = SignedReceipt::sign(TransferReceipt::unused(&ticket, id(&b))?, &b)?;
    assert_eq!(
        tried.reconcile(&ticket, Some(&idle))?,
        ReceiptEvidence::Corroborated
    );
    let stranger = id(&outsider);
    for receipt in [
        TransferReceipt::unused(&ticket, stranger),
        TransferReceipt::unreachable(&ticket, stranger),
        TransferReceipt::recovered(&ticket, stranger, 0, 0, 0),
    ] {
        assert_eq!(receipt, Err(ProtoError::InvalidReceipt));
    }
    Ok(())
}

/// Verified bytes, sent bytes and terminal code in the receipt of one end.
type Statement = (u64, u64, Option<&'static str>);

/// The result of comparing two receipts for one ticket, which must not depend on their order.
fn compared(
    initiator: Statement,
    responder: Statement,
) -> Result<ReceiptEvidence, Box<dyn std::error::Error>> {
    let (ticket, [a, b, _]) = ticket_and_keys()?;
    let sign = |key: &SigningKey, (verified, sent, code): Statement| {
        let mut receipt = TransferReceipt::recovered(&ticket, id(key), verified, sent, 1)?;
        receipt.terminal_code = code.map(str::to_owned);
        SignedReceipt::sign(receipt, key)
    };
    let (initiator, responder) = (sign(&a, initiator)?, sign(&b, responder)?);
    let evidence = initiator.reconcile(&ticket, Some(&responder))?;
    assert_eq!(responder.reconcile(&ticket, Some(&initiator))?, evidence);
    Ok(evidence)
}

#[test]
fn a_recovered_receipt_excuses_only_bytes_beyond_its_own_counts() -> TestResult {
    use ReceiptEvidence::{Corroborated, Disputed, SingleReport};
    let lost = Some(TERMINAL_RECOVERED);
    let (ticket, [a, ..]) = ticket_and_keys()?;
    let receipt = TransferReceipt::recovered(&ticket, id(&a), 2, 3, 4)?;
    assert_eq!(receipt.terminal_code.as_deref(), lost);
    let counts = (
        receipt.verified_bytes,
        receipt.sent_bytes,
        receipt.duration_ms,
    );
    assert_eq!(counts, (2, 3, 4));
    for (initiator, responder, expected) in [
        ((100, 0, None), (0, 100, lost), Corroborated),
        // Nobody confirms the last byte, but the responder may have forgotten it.
        ((101, 0, None), (0, 100, lost), SingleReport),
        ((101, 0, lost), (0, 100, lost), SingleReport),
        ((1, 0, None), (0, 0, lost), SingleReport),
        // Whoever states another code answers for its counts.
        ((101, 0, None), (0, 100, None), Disputed),
        ((101, 0, None), (0, 100, Some(TERMINAL_ABORTED)), Disputed),
        // The recovered end claims more than the other one sent. Bytes that it may have
        // forgotten itself do not hide this.
        ((0, 99, None), (100, 0, lost), Disputed),
        ((101, 99, None), (100, 100, lost), Disputed),
    ] {
        let evidence = compared(initiator, responder)?;
        assert_eq!(evidence, expected, "{initiator:?} and {responder:?}");
    }
    Ok(())
}

#[test]
fn a_denied_transfer_is_disputed_by_any_byte_the_other_end_counted() -> TestResult {
    use ReceiptEvidence::{Corroborated, Disputed};
    for code in [TERMINAL_UNUSED, TERMINAL_UNREACHABLE] {
        let denial = (0, 0, Some(code));
        for (other, expected) in [
            ((0, 1, None), Disputed),
            ((1, 0, None), Disputed),
            ((0, 1, Some(TERMINAL_ABORTED)), Disputed),
            // Lower bounds: at least this byte was counted before the state was lost.
            ((0, 1, Some(TERMINAL_RECOVERED)), Disputed),
            ((1, 0, Some(TERMINAL_RECOVERED)), Disputed),
            ((0, 0, Some(TERMINAL_RECOVERED)), Corroborated),
            ((0, 0, Some(TERMINAL_ABORTED)), Corroborated),
            ((0, 0, None), Corroborated),
        ] {
            assert_eq!(compared(denial, other)?, expected, "{code} and {other:?}");
            assert_eq!(compared(other, denial)?, expected, "{other:?} and {code}");
        }
    }
    // A downloader that asked for data and left before any arrived has zero counts too, but
    // does not deny the transfer. The uploader had already counted the batch it was writing.
    for code in [None, Some(TERMINAL_ABORTED), Some(TERMINAL_RECOVERED)] {
        let evidence = compared((0, 0, code), (0, 65_536, None))?;
        assert_eq!(evidence, Corroborated, "{code:?}");
    }
    Ok(())
}

/// Signs without the checks of [`SignedReceipt::sign`] and sends the result, as a modified
/// peer would.
fn sign_unchecked(
    receipt: TransferReceipt,
    key: &SigningKey,
) -> Result<SignedReceipt, Box<dyn std::error::Error>> {
    let mut signed = SignedReceipt {
        receipt,
        signature: [0; 64],
    };
    let wire = signed.encode();
    let (transcript, _) = wire.split_last_chunk::<64>().ok_or("no signature")?;
    signed.signature = key.sign(transcript).to_bytes();
    Ok(SignedReceipt::decode(&signed.encode())?)
}

#[test]
fn a_receipt_that_denies_its_own_bytes_is_neither_signed_nor_accepted() -> TestResult {
    let (ticket, [a, ..]) = ticket_and_keys()?;
    let unused = TransferReceipt::unused(&ticket, id(&a))?;
    let stated = |code: &str, verified_bytes, sent_bytes| TransferReceipt {
        verified_bytes,
        sent_bytes,
        terminal_code: Some(code.into()),
        ..unused.clone()
    };
    // The signature is valid, so below only the statement itself is at fault.
    sign_unchecked(stated(TERMINAL_ABORTED, 1, 1), &a)?.reconcile(&ticket, None)?;
    let refused = Some(ProtoError::InvalidReceipt);
    for code in [TERMINAL_UNUSED, TERMINAL_UNREACHABLE] {
        for receipt in [stated(code, 1, 0), stated(code, 0, 1)] {
            let signed = SignedReceipt::sign(receipt.clone(), &a);
            assert_eq!(signed.err(), refused, "{receipt:?}");
            let received = sign_unchecked(receipt, &a)?;
            assert_eq!(received.reconcile(&ticket, None).err(), refused);
        }
    }
    Ok(())
}

#[test]
fn terminal_codes_outside_the_limits_are_neither_signed_nor_decoded() -> TestResult {
    let (ticket, [a, ..]) = ticket_and_keys()?;
    let unused = TransferReceipt::unused(&ticket, id(&a))?;
    let coded = |code: &str| TransferReceipt {
        terminal_code: Some(code.into()),
        ..unused.clone()
    };
    let longest = "x".repeat(64);
    for code in ["!", "~", longest.as_str()] {
        let wire = SignedReceipt::sign(coded(code), &a)?.encode();
        let decoded = SignedReceipt::decode(&wire)?;
        assert_eq!(decoded.receipt, coded(code));
        decoded.reconcile(&ticket, None)?;
    }
    let refused = Some(ProtoError::InvalidTerminalCode);
    let too_long = "x".repeat(65);
    for code in ["", " ", "\x7F", "é", "a b", "a\n", too_long.as_str()] {
        let signed = SignedReceipt::sign(coded(code), &a);
        assert_eq!(signed.err(), refused, "{code:?}");
        // What a signer without these limits would send.
        let unchecked = SignedReceipt {
            receipt: coded(code),
            signature: [0; 64],
        };
        let decoded = SignedReceipt::decode(&unchecked.encode());
        assert_eq!(decoded.err(), refused, "{code:?}");
    }
    // The code directly precedes the signature. The byte 0xFF never occurs in UTF-8.
    let mut wire = SignedReceipt::sign(coded("x"), &a)?.encode().to_vec();
    *wire.iter_mut().rev().nth(64).ok_or("no code")? = 0xFF;
    assert_eq!(SignedReceipt::decode(&wire).err(), refused);
    Ok(())
}
