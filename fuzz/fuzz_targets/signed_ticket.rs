#![no_main]
//! `SignedTicket`: canonical wire form, window rules and rejection of any changed bit.

use fluxlink_fuzz::{ISSUER, flip_bit, selector};
use fluxlink_proto::ticket::{RelayTarget, SignedTicket, TicketFlags};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(ticket) = SignedTicket::decode(data) else {
        return;
    };
    assert_eq!(ticket.encode(), data, "two encodings of one ticket");

    let key = ISSUER.verifying_key();
    let window = ticket.payload.validate_window();
    let signed = SignedTicket::sign(ticket.key_id.clone(), ticket.payload.clone(), &ISSUER);
    assert_eq!(signed.verify(&key), window);
    // Only the issuer's own deterministic signature may verify.
    assert_eq!(
        ticket.verify(&key).is_ok(),
        window.is_ok() && ticket.signature == signed.signature
    );
    if window.is_err() {
        return;
    }

    let payload = &ticket.payload;
    assert!(payload.is_active_at(payload.issued_at));
    assert!(!payload.is_active_at(payload.expires_at));
    assert!(matches!(
        payload.expires_at.checked_sub(payload.issued_at),
        Some(1..=300)
    ));
    assert!(payload.matches_peers(payload.initiator_pk, payload.responder_pk));
    assert_eq!(
        payload.matches_peers(payload.responder_pk, payload.initiator_pk),
        payload.flags.contains(TicketFlags::ALLOW_ROLE_REVERSAL)
    );
    if payload.relay_target == RelayTarget::Direct {
        assert_eq!(payload.relay_quota_bytes, 0);
        assert!(!payload.flags.contains(TicketFlags::ALLOW_RELAY_DATA));
    }

    let mut damaged = signed.encode().to_vec();
    flip_bit(&mut damaged, selector(&ticket.signature));
    if let Ok(damaged) = SignedTicket::decode(&damaged) {
        assert!(damaged.verify(&key).is_err(), "a changed ticket verified");
    }
});
