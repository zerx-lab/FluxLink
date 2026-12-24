#![no_main]
//! `SignedTicket`: canonical wire form, window, content and claims rules, and rejection of any
//! changed bit.

use fluxlink_fuzz::{ISSUER, flip_bit, selector};
use fluxlink_proto::registry::AppScope;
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
    if payload.app_scope == AppScope::P2SP {
        let binding = payload.binding.expect("content of a P2SP ticket");
        assert!((1..=1 << 62).contains(&binding.content_id.total_bytes));
    }
    let responder_app = payload.responder_app_id();
    if payload.app_scope != AppScope::P2SP {
        assert_eq!(responder_app, Ok(payload.app_id));
    } else if let Ok(app_id) = responder_app {
        assert_ne!(app_id, 0);
        let claims = if app_id == payload.app_id {
            Vec::new()
        } else {
            [&[1], app_id.to_be_bytes().as_slice()].concat()
        };
        assert_eq!(payload.app_claims, claims, "two forms of the same claims");
    }

    let mut damaged = signed.encode().to_vec();
    flip_bit(&mut damaged, selector(&ticket.signature));
    if let Ok(damaged) = SignedTicket::decode(&damaged) {
        assert!(damaged.verify(&key).is_err(), "a changed ticket verified");
    }
});
