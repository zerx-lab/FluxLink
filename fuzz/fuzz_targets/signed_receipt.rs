#![no_main]
//! `SignedReceipt`: canonical wire form, terminal code limits, tamper rejection and two-sided
//! reconciliation.

use fluxlink_fuzz::{PEER_A, PEER_B, flip_bit, peer_id, selector, ticket_payload};
use fluxlink_proto::ProtoError;
use fluxlink_proto::admission::{ReceiptEvidence, SignedReceipt};
use fluxlink_proto::control::{
    TERMINAL_RECOVERED, TERMINAL_UNREACHABLE, TERMINAL_UNUSED, TransferReceipt,
};
use fluxlink_proto::ticket::{ContentBinding, RelayTarget};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(decoded) = SignedReceipt::decode(data) else {
        return;
    };
    assert_eq!(decoded.encode(), data, "two encodings of one receipt");
    if let Some(code) = &decoded.receipt.terminal_code {
        assert!((1..=64).contains(&code.len()));
        assert!(code.bytes().all(|byte| (0x21..=0x7E).contains(&byte)));
    }

    // Keep every reported value, but let both endpoints of one ticket sign it.
    let choice = selector(&decoded.signature);
    let [.., last] = decoded.signature;
    let mut issued = ticket_payload(RelayTarget::Direct);
    issued.ticket_id = decoded.receipt.ticket_id;
    issued.audit_trace_id = decoded.receipt.audit_trace_id;
    issued.app_id = decoded.receipt.app_id;
    issued.binding = decoded.receipt.content_id.map(|content_id| ContentBinding {
        content_id,
        mapping_id: [5; 16],
    });
    let local = TransferReceipt {
        local_peer: peer_id(&PEER_A),
        remote_peer: peer_id(&PEER_B),
        ..decoded.receipt
    };
    let states =
        |receipt: &TransferReceipt, code: &str| receipt.terminal_code.as_deref() == Some(code);
    let denies = |receipt: &TransferReceipt| {
        states(receipt, TERMINAL_UNUSED) || states(receipt, TERMINAL_UNREACHABLE)
    };
    let moved = |receipt: &TransferReceipt| (receipt.verified_bytes, receipt.sent_bytes) != (0, 0);
    if denies(&local) && moved(&local) {
        let refused = SignedReceipt::sign(local, &PEER_A).err();
        assert_eq!(refused, Some(ProtoError::InvalidReceipt));
        return;
    }
    let (verified_bytes, sent_bytes, code) = match last % 4 {
        0 => (local.duration_ms, choice, None),
        1 => (local.duration_ms, choice, Some(TERMINAL_RECOVERED)),
        2 => (0, 0, Some(TERMINAL_UNUSED)),
        _ => (0, 0, Some(TERMINAL_UNREACHABLE)),
    };
    let remote = TransferReceipt {
        local_peer: local.remote_peer,
        remote_peer: local.local_peer,
        verified_bytes,
        sent_bytes,
        terminal_code: code.map(str::to_owned),
        ..local.clone()
    };
    // For each direction: whether more was verified than sent, and whether the sender may
    // have forgotten the rest.
    let directions = [
        (
            local.verified_bytes > remote.sent_bytes,
            states(&remote, TERMINAL_RECOVERED),
        ),
        (
            remote.verified_bytes > local.sent_bytes,
            states(&local, TERMINAL_RECOVERED),
        ),
    ];
    let denied = (denies(&local) && moved(&remote)) || (denies(&remote) && moved(&local));
    let expected = if denied || directions.contains(&(true, false)) {
        ReceiptEvidence::Disputed
    } else if directions.contains(&(true, true)) {
        ReceiptEvidence::SingleReport
    } else {
        ReceiptEvidence::Corroborated
    };
    let local = SignedReceipt::sign(local, &PEER_A).expect("a decoded terminal code");
    let remote = SignedReceipt::sign(remote, &PEER_B).expect("a terminal code of the protocol");

    assert_eq!(
        local.reconcile(&issued, None),
        Ok(ReceiptEvidence::SingleReport)
    );
    assert_eq!(
        local.reconcile(&issued, Some(&remote)).as_ref(),
        Ok(&expected)
    );
    assert_eq!(remote.reconcile(&issued, Some(&local)), Ok(expected));
    assert!(
        local.reconcile(&issued, Some(&local)).is_err(),
        "one endpoint corroborated itself"
    );

    let mut damaged = local.encode().to_vec();
    flip_bit(&mut damaged, choice);
    if let Ok(damaged) = SignedReceipt::decode(&damaged) {
        assert!(damaged.reconcile(&issued, None).is_err());
        assert!(remote.reconcile(&issued, Some(&damaged)).is_err());
    }
});
