#![no_main]
//! `SignedReceipt`: canonical wire form, tamper rejection and two-sided reconciliation.

use fluxlink_fuzz::{PEER_A, PEER_B, flip_bit, peer_id, selector, ticket_payload};
use fluxlink_proto::admission::{ReceiptEvidence, SignedReceipt};
use fluxlink_proto::control::TransferReceipt;
use fluxlink_proto::ticket::{ContentBinding, RelayTarget};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(decoded) = SignedReceipt::decode(data) else {
        return;
    };
    assert_eq!(decoded.encode(), data, "two encodings of one receipt");

    // Keep every reported value, but let both endpoints of one ticket sign it.
    let choice = selector(&decoded.signature);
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
    let remote = TransferReceipt {
        local_peer: local.remote_peer,
        remote_peer: local.local_peer,
        verified_bytes: local.duration_ms,
        sent_bytes: choice,
        terminal_code: None,
        ..local.clone()
    };
    let disputed =
        local.verified_bytes > remote.sent_bytes || remote.verified_bytes > local.sent_bytes;
    let local = SignedReceipt::sign(local, &PEER_A);
    let remote = SignedReceipt::sign(remote, &PEER_B);

    assert_eq!(
        local.reconcile(&issued, None),
        Ok(ReceiptEvidence::SingleReport)
    );
    let expected = if disputed {
        ReceiptEvidence::Disputed
    } else {
        ReceiptEvidence::Corroborated
    };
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
