#![no_main]
//! `PolicyEnvelope`: canonical wire form, tamper rejection, and the effect of every directive
//! once a correctly signed snapshot is applied.

use std::collections::HashMap;

use fluxlink_fuzz::{ISSUER, flip_bit, selector};
use fluxlink_proto::control::{ContentId, PolicyAction, PolicyEnvelope, PolicyTarget};
use fluxlink_proto::revocation::{PolicyError, PolicyState};
use fluxlink_proto::ticket::{ContentBinding, PeerId};
use libfuzzer_sys::fuzz_target;

const OTHER_CONTENT: ContentId = ContentId {
    blake3_root_hash: [0; 32],
    total_bytes: 0,
};

fuzz_target!(|data: &[u8]| {
    let Ok(envelope) = PolicyEnvelope::decode(data) else {
        return;
    };
    assert_eq!(envelope.encode(), data, "two encodings of one envelope");

    let key = ISSUER.verifying_key();
    let signed = PolicyEnvelope::sign(
        envelope.revision,
        envelope.entries.clone(),
        envelope.key_id.clone(),
        &ISSUER,
    );
    assert_eq!(signed.verify(&key), Ok(()));
    assert_eq!(
        envelope.verify(&key).is_ok(),
        envelope.signature == signed.signature
    );

    let revision = envelope.revision;
    let now = revision.issued_at;
    let mut state = PolicyState::new(1, 0);
    let mut damaged = signed.encode().to_vec();
    flip_bit(&mut damaged, selector(&envelope.signature));
    if let Ok(damaged) = PolicyEnvelope::decode(&damaged) {
        assert!(state.apply_verified_envelope(damaged, &key, now).is_err());
        assert_eq!(state.last_sequence(), 0, "a forgery moved the sequence");
        assert!(state.ensure_current(now).is_err());
    }

    // The first revision must be a full snapshot with a lease of at most 60 seconds.
    let usable = revision.sequence > 0
        && revision.base_sequence.is_none()
        && matches!(revision.expires_at.checked_sub(now), Some(1..=60));
    let applied = state.apply_verified_envelope(signed.clone(), &key, now);
    assert_eq!(applied.is_ok(), usable, "{applied:?}");
    assert_eq!(state.ensure_current(now).is_ok(), usable);
    if !usable {
        return;
    }
    assert_eq!(state.last_sequence(), revision.sequence);
    assert!(state.ensure_current(revision.expires_at).is_err());
    assert!(matches!(
        state.apply_verified_envelope(signed, &key, now),
        Err(PolicyError::StalePolicyEnvelope { .. })
    ));

    // The last directive for a target wins.
    let last: HashMap<_, _> = envelope
        .entries
        .iter()
        .map(|entry| (&entry.target, entry.action))
        .collect();
    let revoked = |target: PolicyTarget| last.get(&target) == Some(&PolicyAction::Revoke);
    let killed = revoked(PolicyTarget::GlobalKillSwitch);
    let app = |id| killed || revoked(PolicyTarget::AppId(id));
    for target in last.keys() {
        let (blocked, checked) = match target {
            PolicyTarget::Content(id) => (
                killed || revoked(PolicyTarget::Content(*id)),
                state.check_content(*id, now),
            ),
            PolicyTarget::Mapping(mapping_id) => (
                killed
                    || revoked(PolicyTarget::Content(OTHER_CONTENT))
                    || revoked(PolicyTarget::Mapping(*mapping_id)),
                state.check_binding(
                    ContentBinding {
                        content_id: OTHER_CONTENT,
                        mapping_id: *mapping_id,
                    },
                    now,
                ),
            ),
            PolicyTarget::Peer(peer) => (
                app(0) || revoked(PolicyTarget::Peer(*peer)),
                state.check_member(0, *peer, now),
            ),
            PolicyTarget::AppId(id) => (
                app(*id) || revoked(PolicyTarget::Peer(PeerId([0; 32]))),
                state.check_member(*id, PeerId([0; 32]), now),
            ),
            PolicyTarget::SigningKeyId(id) => (
                app(0) || revoked(PolicyTarget::SigningKeyId(id.clone())),
                state.check_issuer(0, id, now),
            ),
            // The relay_table target covers these through admission.
            PolicyTarget::GlobalKillSwitch | PolicyTarget::Ticket(_) | PolicyTarget::Relaying => {
                continue;
            }
        };
        assert_eq!(checked.is_err(), blocked, "{target:?}: {checked:?}");
    }
});
