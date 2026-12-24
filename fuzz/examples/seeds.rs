//! Writes a small seed corpus of valid inputs for every target to `fuzz/corpus/<target>/`:
//!
//! `cargo run --manifest-path fuzz/Cargo.toml --example seeds`
//!
//! The seeds come from the current encoders, so they follow every format change. An example
//! is used because cargo-fuzz takes each binary of this package for a target.

use std::error::Error;
use std::path::Path;

use fluxlink_fuzz::{
    CONTENT, ISSUED_AT, ISSUER, MAC_KEY, PEER_A, peer_id, receipt, ticket_payload,
};
use fluxlink_proto::admission::SignedReceipt;
use fluxlink_proto::control::{
    PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry, TransferReceipt,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{RelayTarget, SignedTicket, TicketId, TicketPayload};
use fluxlink_proto::wire::{NatProbePacket, ProbeKind, ProbePacket, RelayHeader};
use fluxlink_xfer::RangeRequest;

type Seeds = Vec<(&'static str, Vec<u8>)>;

fn main() -> Result<(), Box<dyn Error>> {
    let corpus = Path::new(env!("CARGO_MANIFEST_DIR")).join("corpus");
    let mut total = 0;
    for (target, seeds) in [
        ("wire_frames", wire_frames()?),
        ("signed_ticket", signed_tickets()?),
        ("policy_envelope", policy_envelopes()),
        ("signed_receipt", signed_receipts()?),
        ("classification", files()),
        ("range_request", range_requests()),
        ("range_response", range_responses()),
        ("relay_table", relay_scripts()),
        ("replay_window", replay_steps()),
        ("ssdp_location", locations()),
    ] {
        let dir = corpus.join(target);
        std::fs::create_dir_all(&dir)?;
        for (name, bytes) in seeds {
            total += bytes.len();
            std::fs::write(dir.join(format!("seed-{name}")), bytes)?;
        }
    }
    println!("{total} bytes of seeds in {}", corpus.display());
    Ok(())
}

fn wire_frames() -> Result<Seeds, Box<dyn Error>> {
    let probe = |kind| ProbePacket::new_authenticated(&MAC_KEY, kind, 0, [6; 6], 9).encode();
    Ok(vec![
        ("probe-request", probe(ProbeKind::Request).to_vec()),
        ("probe-response", probe(ProbeKind::Response).to_vec()),
        (
            "nat-probe",
            NatProbePacket::new_authenticated(&MAC_KEY, 1, 7)
                .encode()
                .to_vec(),
        ),
        (
            "relay",
            RelayHeader::seal_frame(&MAC_KEY, 1, 2, b"inner QUIC packet")?.to_vec(),
        ),
        ("quic-long", vec![0xC0, 0, 0, 0, 1]),
        ("stun", vec![0, 1, 0, 8]),
        ("error-code", vec![0x46, 0x4C, 0, 1]),
    ])
}

fn signed_tickets() -> Result<Seeds, Box<dyn Error>> {
    let sign = |payload| {
        SignedTicket::sign("issuer".into(), payload, &ISSUER)
            .encode()
            .to_vec()
    };
    let direct = || ticket_payload(RelayTarget::Direct);
    let same_app = TicketPayload {
        app_claims: Vec::new(),
        ..direct()
    };
    let device_link = TicketPayload {
        app_scope: AppScope::DEVICE_LINK,
        app_claims: b"claim".to_vec(),
        ..direct()
    };
    Ok(vec![
        ("direct", sign(direct())),
        ("same-app", sign(same_app)),
        ("device-link", sign(device_link)),
        (
            "rv",
            sign(ticket_payload(RelayTarget::Rv {
                rv_id: "cn-sh-1".into(),
            })),
        ),
        (
            "peer",
            sign(ticket_payload(RelayTarget::Peer {
                relay_pk: peer_id(&PEER_A),
                static_endpoints: vec!["192.0.2.1:443".parse()?, "[2001:db8::1]:443".parse()?],
            })),
        ),
    ])
}

fn policy_envelopes() -> Seeds {
    let sign = |base_sequence, action, targets: Vec<PolicyTarget>| {
        let entries = targets
            .into_iter()
            .map(|target| RevocationEntry {
                target,
                action,
                reason: "audit".into(),
            })
            .collect();
        PolicyEnvelope::sign(
            PolicyRevision {
                sequence: 2,
                base_sequence,
                min_policy_epoch: 1,
                issued_at: ISSUED_AT,
                expires_at: ISSUED_AT + 60,
            },
            entries,
            "gov".into(),
            &ISSUER,
        )
        .encode()
        .to_vec()
    };
    vec![
        ("empty", sign(None, PolicyAction::Revoke, Vec::new())),
        (
            "delta",
            sign(
                Some(1),
                PolicyAction::Clear,
                vec![PolicyTarget::GlobalKillSwitch, PolicyTarget::Relaying],
            ),
        ),
        (
            "targets",
            sign(
                None,
                PolicyAction::Revoke,
                vec![
                    PolicyTarget::Content(CONTENT),
                    PolicyTarget::Peer(peer_id(&PEER_A)),
                    PolicyTarget::AppId(1),
                    PolicyTarget::SigningKeyId("issuer".into()),
                    PolicyTarget::Mapping([5; 16]),
                    PolicyTarget::Ticket(TicketId([1; 16])),
                ],
            ),
        ),
    ]
}

fn signed_receipts() -> Result<Seeds, Box<dyn Error>> {
    let mut plain = receipt();
    plain.content_id = None;
    plain.terminal_code = None;
    let ticket = ticket_payload(RelayTarget::Direct);
    let local = peer_id(&PEER_A);
    let unused = TransferReceipt::unused(&ticket, local)?;
    let unreachable = TransferReceipt::unreachable(&ticket, local)?;
    let recovered = TransferReceipt::recovered(&ticket, local, 64, 128, 32)?;
    let mut seeds = Seeds::new();
    for (name, receipt) in [
        ("full", receipt()),
        ("plain", plain),
        ("unused", unused),
        ("unreachable", unreachable),
        ("recovered", recovered),
    ] {
        let signed = SignedReceipt::sign(receipt, &PEER_A)?;
        seeds.push((name, signed.encode().to_vec()));
    }
    Ok(seeds)
}

/// The smallest files that each format check accepts. None of them decodes to anything.
fn files() -> Seeds {
    let png = [
        b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR".as_slice(),
        &[0; 17],
        b"\0\0\0\x01IDAT\0\0\0\0\0",
        b"\0\0\0\0IEND\0\0\0\0",
    ];
    let jpeg = [
        b"\xff\xd8\xff\xc0\0\x0b".as_slice(),
        &[1; 9],
        b"\xff\xda\0\x08",
        &[1; 6],
        b"scan\xff\0\xff\xd9",
    ];
    let gif = [
        b"GIF89a\x01\0\x01\0\0\0\0".as_slice(),
        b"\x21\xfe\x01c\0",
        b"\x2c\0\0\0\0\x01\0\x01\0\0\x02\x01\0\0",
        b"\x3b",
    ];
    let flac = [
        b"fLaC\x80\0\0\x22".as_slice(),
        &[1; 34],
        b"\xff\xf8",
        &[1; 8],
    ];
    vec![
        ("png", png.concat()),
        ("jpeg", jpeg.concat()),
        ("gif", gif.concat()),
        ("flac", flac.concat()),
        ("pdf", b"%PDF-1.7\n%%EOF".to_vec()),
        ("script", b"#!/bin/sh\n".to_vec()),
        ("elf", b"\x7fELF\x02\x01\x01".to_vec()),
        ("pe", b"MZ\x90\0".to_vec()),
    ]
}

fn range_requests() -> Seeds {
    let encode = |start_group, group_count| {
        RangeRequest {
            content_id: CONTENT,
            start_group,
            group_count,
            omit_proof: false,
        }
        .encode()
        .to_vec()
    };
    vec![
        ("first", encode(0, 1)),
        ("tail", encode(5, 2)),
        ("content-id", CONTENT.encode().to_vec()),
    ]
}

fn range_responses() -> Seeds {
    vec![
        ("one-byte", vec![0, 0, 0, 0]),
        ("whole", vec![5, 0, 6, 0]),
        ("middle", vec![5, 2, 2, 0]),
        ("damaged-index", vec![5, 6, 0, 1]),
        ("flipped", vec![4, 1, 1, 0, 0, 0x80, 0, 1]),
        ("truncated", vec![4, 1, 1, 0, 1, 0x80, 0, 0]),
        ("trailing", vec![4, 1, 1, 0, 2, 0, 0, 0]),
        ("other-range", vec![5, 0, 1, 0, 5, 1, 0, 0]),
    ]
}

/// `[op, pick, flags, clock, a, b, c, d]`, as described in the target.
fn relay_scripts() -> Seeds {
    let attach = |ticket| [1, ticket, 0, 0, 0, 0, 0, 0];
    let send = |flags, seq, len| [0, 0, flags, 0, 0, seq, len, 0];
    let replay = [2, 0, 0, 0, 0, 0, 0, 0];
    let close = [3, 0, 0, 0, 0, 0, 0, 0];
    let prune = |clock| [4, 0, 0, clock, 0, 0, 0, 0];
    let policy = |flags, clock, mask, kind| [5, 0, flags, clock, mask, 59, kind, 0];
    vec![
        // Both directions, a replay, a damaged frame and a wrong source address.
        (
            "forward",
            [
                attach(1),
                send(0, 1, 9),
                send(1, 1, 9),
                send(0x40, 2, 9),
                replay,
                send(0b0000_1100, 3, 9),
                send(0b0011_0000, 4, 9),
            ]
            .concat(),
        ),
        // Reconnecting does not refund spent quota.
        (
            "quota",
            [
                attach(1),
                send(0, 1, 255),
                close,
                attach(1),
                replay,
                send(0, 1, 200),
                send(0, 2, 200),
                attach(1),
            ]
            .concat(),
        ),
        (
            "revoke",
            [
                attach(0),
                attach(1),
                policy(1, 0, 0b10, 0),
                policy(0, 0, 0, 1),
                policy(0, 0, 0, 2),
                policy(0b1100, 0, 0, 0),
                attach(2),
            ]
            .concat(),
        ),
        (
            "expire",
            [
                attach(0),
                attach(1),
                prune(168),
                policy(0, 150, 0, 0),
                prune(255),
                prune(228),
            ]
            .concat(),
        ),
        // A lapsed policy ends every session, and a delta cannot restore service.
        (
            "lapse",
            [
                attach(1),
                prune(188),
                policy(1, 0, 0, 0),
                policy(0, 0, 0, 0),
                attach(1),
            ]
            .concat(),
        ),
        (
            "limits",
            [
                attach(0),
                attach(1),
                attach(2),
                attach(3),
                close,
                attach(3),
                attach(6),
            ]
            .concat(),
        ),
        (
            "rebind",
            [
                attach(1),
                [6, 0, 0, 0, 1, 2, 0, 0],
                send(0, 1, 1),
                [6, 0, 0, 0, 2, 1, 0, 0],
                [6, 0, 2, 0, 2, 2, 0, 0],
            ]
            .concat(),
        ),
    ]
}

fn replay_steps() -> Seeds {
    vec![
        ("ordered", vec![0, 0, 0, 1, 2, 2, 2]),
        ("window-edge", vec![0, 0, 1, 0, 0xC2, 0xFE, 126, 2]),
        (
            "jump",
            vec![0, 0, 0, 1, 1, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE, 1, 0, 0, 0, 0],
        ),
    ]
}

fn locations() -> Seeds {
    [
        ("v4", 0, "http://192.168.1.1:1900/rootDesc.xml"),
        ("v4-default-port", 1, "https://10.0.0.1/d?x#y"),
        ("v6", 5, "http://[fe80::1]:5000/"),
        ("v6-ula", 6, "HTTP://[fd00::1]"),
        ("relative", 0, "/upnp/control"),
        ("other-host", 0, "http://10.0.0.1/ctl"),
        ("metadata", 2, "http://169.254.169.254/latest"),
        ("userinfo", 0, "http://192.168.1.1@8.8.8.8/"),
        ("signed-port", 0, "http://192.168.1.1:+80/"),
        ("v6-signed-port", 5, "http://[fe80::1]:+80/"),
    ]
    .into_iter()
    .map(|(name, source, url)| (name, [&[source], url.as_bytes()].concat()))
    .collect()
}
