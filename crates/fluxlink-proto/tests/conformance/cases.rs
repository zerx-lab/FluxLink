//! The published cases of `fluxlink-proto`. The generator writes them, and the tests rebuild
//! each accepted case from its decoded bytes with the same `*_case` functions.

use ed25519_dalek::{Signer, SigningKey};
use fluxlink_proto::admission::SignedReceipt;
use fluxlink_proto::assist::{AssistClaims, AssistKind, ResourceHash};
use fluxlink_proto::control::{
    ContentId, MAX_CONTENT_BYTES, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget,
    RevocationEntry, TERMINAL_ABORTED, TERMINAL_UNREACHABLE, TERMINAL_UNUSED, TransferReceipt,
};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, ContentBinding, MAX_ASSIST_RELAY_BYTES, MAX_TICKET_BYTES, PROTOCOL_VERSION,
    PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId, TicketPayload,
};

use crate::format::{Case, Failure, VectorFile, hex};

pub(crate) mod assist;

/// Each test key is one byte repeated 32 times. They are public: never trust them.
const INITIATOR: u8 = 0x11;
const RESPONDER: u8 = 0x22;
const RELAY: u8 = 0x33;
const ISSUER: u8 = 0x44;
const GOVERNANCE: u8 = 0x55;
const STRANGER: u8 = 0x66;

const TICKET_KEY_ID: &str = "issuer-2026";
const POLICY_KEY_ID: &str = "policy-2026";
const ISSUED_AT: i64 = 1_700_000_000;

/// Encoding of the neutral curve point. Under this key a lax verifier accepts `WEAK_SIGNATURE`
/// for every message.
const WEAK_KEY: [u8; 32] = {
    let mut point = [0; 32];
    point[0] = 1;
    point
};
/// The neutral point as `R`, and zero as `s`.
const WEAK_SIGNATURE: [u8; 64] = {
    let mut signature = [0; 64];
    signature[0] = 1;
    signature
};
/// Order of the Ed25519 base point, little endian. A canonical `s` is smaller.
const GROUP_ORDER: [u8; 32] = [
    0xED, 0xD3, 0xF5, 0x5C, 0x1A, 0x63, 0x12, 0x58, 0xD6, 0x9C, 0xF7, 0xA2, 0xDE, 0xF9, 0xDE, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// Offset of the version byte in a ticket.
const TICKET_BODY: usize = b"fluxlink-ticket-v2".len() + 4 + TICKET_KEY_ID.len();
const TICKET_FLAGS: usize = TICKET_BODY + 1 + 16 + 16 + 4 + 8;
const TICKET_TARGET: usize = TICKET_FLAGS + 2 + 32 + 32;
/// Offset of the binding tag in a direct-only ticket.
const TICKET_BINDING: usize = TICKET_TARGET + 1 + 16;
/// Offset of the first address tag in a ticket that names a member relay.
const TICKET_ADDRESS: usize = TICKET_TARGET + 1 + 32 + 4;
/// Offset of the `base_sequence` tag in a policy envelope.
const POLICY_BASE: usize = b"fluxlink-policy-envelope-v2".len() + 4 + POLICY_KEY_ID.len() + 8;
/// Offset of the entry count in a full policy envelope.
const POLICY_COUNT: usize = POLICY_BASE + 1 + 8 + 8 + 8;
/// Offset of the content tag in a receipt.
const RECEIPT_CONTENT: usize = b"fluxlink-receipt-v3".len() + 16 + 16 + 4 + 32 + 32;
/// Offset of the terminal tag in a receipt that names its content.
const RECEIPT_TERMINAL: usize = RECEIPT_CONTENT + 1 + 40 + 8 + 8 + 8;

pub(crate) fn files() -> Result<Vec<VectorFile>, Failure> {
    let mut files = vec![
        VectorFile {
            name: "ticket.txt",
            about: "Capability tickets, format v2.",
            cases: tickets()?,
        },
        VectorFile {
            name: "policy-envelope.txt",
            about: "Signed policy envelopes, format v2.",
            cases: policies()?,
        },
        VectorFile {
            name: "receipt.txt",
            about: "Signed transfer receipts, format v3. `ticket` names a case in ticket.txt.",
            cases: receipts()?,
        },
        VectorFile {
            name: "content-id.txt",
            about: "Content IDs. Byte i of the content is i mod 251.",
            cases: contents()?,
        },
        VectorFile {
            name: "peer-registration.txt",
            about: "Proof of key possession for POST /peers/register. `bytes` is the signed text.",
            cases: registrations()?,
        },
    ];
    files.extend(assist::files()?);
    Ok(files)
}

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

fn peer(seed: u8) -> PeerId {
    PeerId(key(seed).verifying_key().to_bytes())
}

fn signed_by(case: Case, seed: u8) -> Case {
    case.with("signing_seed", &hex(&[seed; 32]))
        .with("verify_key", &hex(peer(seed).as_bytes()))
}

fn refused(name: &str, refused_at: &str, verify_key: u8, bytes: &[u8]) -> Case {
    Case::reject(name, refused_at)
        .with("verify_key", &hex(peer(verify_key).as_bytes()))
        .with("bytes", &hex(bytes))
}

/// Appends a valid signature, so that only the altered field can cause the refusal.
fn sign(transcript: &[u8], seed: u8) -> Vec<u8> {
    [transcript, &key(seed).sign(transcript).to_bytes()].concat()
}

/// Fails unless `old` is found at `offset`, so that a case cannot alter another field.
fn replace(bytes: &[u8], offset: usize, old: &[u8], new: &[u8]) -> Result<Vec<u8>, Failure> {
    let (head, rest) = bytes
        .split_at_checked(offset)
        .ok_or_else(|| format!("offset {offset} is outside the message"))?;
    let tail = rest
        .strip_prefix(old)
        .ok_or_else(|| format!("offset {offset} does not hold {}", hex(old)))?;
    Ok([head, new, tail].concat())
}

fn with_extra(bytes: &[u8]) -> Vec<u8> {
    [bytes, &[0]].concat()
}

fn without_last(bytes: &[u8]) -> Result<&[u8], Failure> {
    let (_, head) = bytes.split_last().ok_or("empty message")?;
    Ok(head)
}

/// Content of the given length. Byte i is i mod 251.
fn content(total_bytes: u64) -> Result<Vec<u8>, Failure> {
    let len = usize::try_from(total_bytes)?;
    let period: Vec<u8> = (0..=250).collect();
    let mut content = period.repeat(len.div_ceil(period.len()));
    content.truncate(len);
    Ok(content)
}

/// ID of the content with the given length.
pub(crate) fn content_of(total_bytes: u64) -> Result<ContentId, Failure> {
    Ok(ContentId {
        blake3_root_hash: *blake3::hash(&content(total_bytes)?).as_bytes(),
        total_bytes,
    })
}

fn contents() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    for (name, total_bytes) in [
        ("one-byte", 1),
        ("one-full-group", 16_384),
        ("one-byte-over-a-group", 16_385),
        ("three-groups", 33_268),
    ] {
        cases.push(content_case(name, &content_of(total_bytes)?));
    }
    let id = content_of(1)?.encode();
    cases.push(Case::reject("truncated", "decode").with("bytes", &hex(without_last(&id)?)));
    cases.push(Case::reject("trailing-byte", "decode").with("bytes", &hex(&with_extra(&id))));
    Ok(cases)
}

pub(crate) fn content_case(name: &str, id: &ContentId) -> Case {
    let ContentId {
        blake3_root_hash,
        total_bytes,
    } = id;
    Case::accept(name)
        .with("root_hash", &hex(blake3_root_hash))
        .with("total_bytes", total_bytes)
        .with("bytes", &hex(&id.encode()))
}

fn direct_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([0xA1; 16]),
        audit_trace_id: AuditTraceId([0xA2; 16]),
        app_id: 1000,
        policy_epoch: 7,
        flags: TicketFlags::ALLOW_REFRESH,
        initiator_pk: peer(INITIATOR),
        responder_pk: peer(RESPONDER),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: Some(ContentBinding {
            content_id: content_of(33_268)?,
            mapping_id: [0xA3; 16],
        }),
        relay_quota_bytes: 0,
        punch_budget: 64,
        issued_at: ISSUED_AT,
        expires_at: ISSUED_AT + 300,
        app_scope: AppScope::P2SP,
        app_claims: Vec::new(),
    })
}

/// Replaces the direct ticket within its session. A renewal keeps the trace ID and changes
/// only the ticket ID and the window.
fn renewed_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        ticket_id: TicketId([0xB1; 16]),
        issued_at: ISSUED_AT + 240,
        expires_at: ISSUED_AT + 540,
        ..direct_ticket()?
    })
}

fn relayed_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        flags: TicketFlags::ALLOW_RELAY_DATA
            .union(TicketFlags::ALLOW_REFRESH)
            .union(TicketFlags::ALLOW_TCP_FALLBACK),
        relay_target: RelayTarget::Rv {
            rv_id: "cn-sh-1".to_owned(),
        },
        relay_instance: [0xA4; 16],
        relay_quota_bytes: 1_048_576,
        ..direct_ticket()?
    })
}

fn member_relayed_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        flags: TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY),
        relay_target: RelayTarget::Peer {
            relay_pk: peer(RELAY),
            static_endpoints: vec!["192.0.2.10:443".parse()?, "[2001:db8::1]:3478".parse()?],
        },
        ..relayed_ticket()?
    })
}

/// A ticket with a scope that this library does not know, so its claims stay opaque.
fn experimental_ticket(app_claims: Vec<u8>) -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        binding: None,
        app_scope: AppScope::new(0xFF00)?,
        app_claims,
        ..relayed_ticket()?
    })
}

fn linked_ticket(claims: &[u8]) -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        app_claims: claims.to_vec(),
        ..direct_ticket()?
    })
}

/// A session between two devices of one user. Only their host reads the claims.
fn device_link_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        binding: None,
        app_scope: AppScope::DEVICE_LINK,
        app_claims: vec![0xC0, 0xDE],
        ..direct_ticket()?
    })
}

fn assist_claims(kind: AssistKind) -> Result<Vec<u8>, Failure> {
    let claims = AssistClaims {
        kind,
        resource: ResourceHash::new([0xA5; 32])?,
    };
    Ok(claims.encode().to_vec())
}

/// Claims for help between two devices of one user.
fn own_device_claims() -> Result<Vec<u8>, Failure> {
    assist_claims(AssistKind::OwnDevices)
}

fn assist_ticket(app_claims: Vec<u8>) -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        binding: None,
        app_scope: AppScope::ASSIST,
        app_claims,
        ..direct_ticket()?
    })
}

/// The relay serves only the handshake and coordinated punching.
fn relayed_assist_ticket() -> Result<TicketPayload, Failure> {
    Ok(TicketPayload {
        binding: None,
        relay_quota_bytes: MAX_ASSIST_RELAY_BYTES,
        app_scope: AppScope::ASSIST,
        app_claims: own_device_claims()?,
        ..relayed_ticket()?
    })
}

fn issue(payload: TicketPayload) -> SignedTicket {
    SignedTicket::sign(TICKET_KEY_ID.to_owned(), payload, &key(ISSUER))
}

fn tickets() -> Result<Vec<Case>, Failure> {
    let mut cases = Vec::new();
    for (name, payload) in [
        ("direct", direct_ticket()?),
        ("renewed", renewed_ticket()?),
        ("relayed-by-service", relayed_ticket()?),
        ("relayed-by-member", member_relayed_ticket()?),
        // The responder belongs to app 1001.
        ("linked-apps", linked_ticket(&[1, 0, 0, 0x03, 0xE9])?),
        // A relay forwards a scope that it does not know.
        ("experimental-scope", experimental_ticket(vec![0xC0, 0xDE])?),
        ("assist-direct", assist_ticket(own_device_claims()?)?),
        ("assist-relayed", relayed_assist_ticket()?),
        (
            "assist-community",
            assist_ticket(assist_claims(AssistKind::Community)?)?,
        ),
        ("device-link", device_link_ticket()?),
    ] {
        cases.push(ticket_case(name, &issue(payload))?);
    }
    for (name, payload) in refused_ticket_fields()?
        .into_iter()
        .chain(refused_relay_rights()?)
        .chain(refused_bindings()?)
    {
        cases.push(refused(name, "fields", ISSUER, &issue(payload).encode()));
    }
    let claims: [(&str, &[u8]); 5] = [
        ("claims-name-own-app", &[1, 0, 0, 0x03, 0xE8]),
        ("claims-name-app-zero", &[1, 0, 0, 0, 0]),
        ("claims-unknown-tag", &[2, 0, 0, 0x03, 0xE9]),
        ("claims-truncated", &[1, 0, 0, 0x03]),
        ("claims-trailing-byte", &[1, 0, 0, 0x03, 0xE9, 0]),
    ];
    for (name, claims) in claims {
        let ticket = issue(linked_ticket(claims)?);
        cases.push(refused(name, "claims", ISSUER, &ticket.encode()));
    }
    for (name, payload) in refused_assist_claims()? {
        cases.push(refused(name, "claims", ISSUER, &issue(payload).encode()));
    }
    cases.extend(refused_ticket_bytes()?);
    cases.extend(refused_ticket_signatures()?);
    Ok(cases)
}

/// Assist tickets that a relay forwards, but that every endpoint must refuse.
fn refused_assist_claims() -> Result<Vec<(&'static str, TicketPayload)>, Failure> {
    let valid = own_device_claims()?;
    // Version, kind and resource follow each other.
    let altered =
        |offset, old: &[u8], new: &[u8]| replace(&valid, offset, old, new).and_then(assist_ticket);
    Ok(vec![
        (
            "assist-with-content",
            TicketPayload {
                binding: direct_ticket()?.binding,
                ..assist_ticket(own_device_claims()?)?
            },
        ),
        ("assist-claims-empty", assist_ticket(Vec::new())?),
        ("assist-claims-version-2", altered(0, &[1], &[2])?),
        ("assist-kind-zero", altered(1, &[1], &[0])?),
        ("assist-kind-unassigned", altered(1, &[1], &[3])?),
        ("assist-resource-zero", altered(2, &[0xA5; 32], &[0; 32])?),
        (
            "assist-claims-truncated",
            assist_ticket(without_last(&valid)?.to_vec())?,
        ),
        (
            "assist-claims-trailing-byte",
            assist_ticket(with_extra(&valid))?,
        ),
    ])
}

/// Correctly signed and well-formed tickets that break one rule.
fn refused_ticket_fields() -> Result<Vec<(&'static str, TicketPayload)>, Failure> {
    let direct = direct_ticket;
    Ok(vec![
        (
            "version-1",
            TicketPayload {
                version: 1,
                ..direct()?
            },
        ),
        (
            "version-3",
            TicketPayload {
                version: 3,
                ..direct()?
            },
        ),
        (
            "app-zero",
            TicketPayload {
                app_id: 0,
                ..direct()?
            },
        ),
        (
            "relay-without-instance",
            TicketPayload {
                relay_instance: [0; 16],
                ..relayed_ticket()?
            },
        ),
        (
            "same-peer-twice",
            TicketPayload {
                responder_pk: peer(INITIATOR),
                ..direct()?
            },
        ),
        (
            "window-empty",
            TicketPayload {
                expires_at: ISSUED_AT,
                ..direct()?
            },
        ),
        (
            "window-over-300-seconds",
            TicketPayload {
                expires_at: ISSUED_AT + 301,
                ..direct()?
            },
        ),
    ])
}

/// Relay rights in a ticket that allows only a direct connection.
fn refused_relay_rights() -> Result<Vec<(&'static str, TicketPayload)>, Failure> {
    let flagged = |flags| direct_ticket().map(|ticket| TicketPayload { flags, ..ticket });
    Ok(vec![
        (
            "direct-with-relay-flag",
            flagged(TicketFlags::ALLOW_RELAY_DATA)?,
        ),
        (
            "direct-with-tcp-flag",
            flagged(TicketFlags::ALLOW_TCP_FALLBACK)?,
        ),
        (
            "direct-with-peer-relay-flag",
            flagged(TicketFlags::ALLOW_PEER_RELAY)?,
        ),
        (
            "direct-with-relay-quota",
            TicketPayload {
                relay_quota_bytes: 1,
                ..direct_ticket()?
            },
        ),
        (
            "direct-with-relay-instance",
            TicketPayload {
                relay_instance: [0xA4; 16],
                ..direct_ticket()?
            },
        ),
    ])
}

/// P2SP tickets that do not name usable content.
fn refused_bindings() -> Result<Vec<(&'static str, TicketPayload)>, Failure> {
    let binding = direct_ticket()?
        .binding
        .ok_or("a P2SP ticket has a binding")?;
    let bound = |binding| direct_ticket().map(|ticket| TicketPayload { binding, ..ticket });
    let sized = |total_bytes| {
        bound(Some(ContentBinding {
            content_id: ContentId {
                total_bytes,
                ..binding.content_id
            },
            ..binding
        }))
    };
    Ok(vec![
        ("p2sp-without-content", bound(None)?),
        (
            "zero-mapping",
            bound(Some(ContentBinding {
                mapping_id: [0; 16],
                ..binding
            }))?,
        ),
        ("content-empty", sized(0)?),
        ("content-over-2-to-the-62", sized(MAX_CONTENT_BYTES + 1)?),
    ])
}

/// Bytes that the ticket types cannot express.
fn refused_ticket_bytes() -> Result<Vec<Case>, Failure> {
    let payload = direct_ticket()?;
    let transcript = payload.canonical_sign_bytes(TICKET_KEY_ID);
    let genuine = sign(&transcript, ISSUER);
    // Scope and the length of the empty claims end the transcript.
    let scope = transcript
        .len()
        .checked_sub(6)
        .ok_or("ticket without scope")?;
    let altered = |offset, old: &[u8], new: &[u8]| {
        replace(&transcript, offset, old, new).map(|bytes| sign(&bytes, ISSUER))
    };
    let member = member_relayed_ticket()?.canonical_sign_bytes(TICKET_KEY_ID);
    // Without the size limit this ticket would be valid: nobody reads its opaque claims.
    let padding = (MAX_TICKET_BYTES + 1)
        .checked_sub(issue(experimental_ticket(Vec::new())?).encode().len())
        .ok_or("a ticket without claims is over the limit")?;
    let oversized = issue(experimental_ticket(vec![0; padding])?).encode();
    let case = |name, bytes: &[u8]| refused(name, "decode", ISSUER, bytes);
    Ok(vec![
        case(
            "foreign-domain",
            &altered(0, b"fluxlink-ticket-v2", b"fluxlink-ticket-v1")?,
        ),
        case("scope-zero", &altered(scope, &[0, 1], &[0, 0])?),
        case("scope-ffff", &altered(scope, &[0, 1], &[0xFF, 0xFF])?),
        case("unknown-flag", &altered(TICKET_FLAGS, &[0, 2], &[0x80, 2])?),
        case("unknown-target", &altered(TICKET_TARGET, &[2], &[3])?),
        case("unknown-binding", &altered(TICKET_BINDING, &[1], &[2])?),
        case(
            "unknown-address-family",
            &sign(&replace(&member, TICKET_ADDRESS, &[4], &[5])?, ISSUER),
        ),
        case("truncated", without_last(&genuine)?),
        case("trailing-byte", &with_extra(&genuine)),
        case("one-byte-over-16-kib", &oversized),
    ])
}

/// Well-formed tickets whose signature does not prove that the issuer made them.
fn refused_ticket_signatures() -> Result<Vec<Case>, Failure> {
    let transcript = direct_ticket()?.canonical_sign_bytes(TICKET_KEY_ID);
    let genuine = sign(&transcript, ISSUER);
    let case = |name, bytes: &[u8]| refused(name, "signature", ISSUER, bytes);
    Ok(vec![
        case("foreign-key", &sign(&transcript, STRANGER)),
        // Only the policy epoch differs from the signed ticket.
        case(
            "altered-after-signing",
            &replace(&genuine, TICKET_FLAGS - 1, &[7], &[8])?,
        ),
        case("non-canonical-signature", &with_larger_s(genuine)?),
        Case::reject("small-order-key", "signature")
            .with("verify_key", &hex(&WEAK_KEY))
            .with(
                "bytes",
                &hex(&[transcript.as_ref(), &WEAK_SIGNATURE].concat()),
            ),
    ])
}

/// Adds the group order to `s`. The signature equation still holds, but `s` is not canonical.
fn with_larger_s(mut message: Vec<u8>) -> Result<Vec<u8>, Failure> {
    let s = message
        .last_chunk_mut::<32>()
        .ok_or("a signed message ends with s")?;
    let mut carry = 0;
    for (byte, order) in s.iter_mut().zip(GROUP_ORDER) {
        let [low, high] = (u16::from(*byte) + u16::from(order) + carry).to_le_bytes();
        *byte = low;
        carry = u16::from(high);
    }
    Ok(message)
}

pub(crate) fn ticket_case(name: &str, ticket: &SignedTicket) -> Result<Case, Failure> {
    let SignedTicket {
        key_id,
        payload,
        signature,
    } = ticket;
    let TicketPayload {
        version,
        ticket_id,
        audit_trace_id,
        app_id,
        policy_epoch,
        flags,
        initiator_pk,
        responder_pk,
        relay_target,
        relay_instance,
        binding,
        relay_quota_bytes,
        punch_budget,
        issued_at,
        expires_at,
        app_scope,
        app_claims,
    } = payload;
    let case = signed_by(Case::accept(name), ISSUER)
        .with("key_id", key_id)
        .with("version", version)
        .with("ticket_id", &hex(&ticket_id.0))
        .with("audit_trace_id", &hex(&audit_trace_id.0))
        .with("app_id", app_id)
        .with("policy_epoch", policy_epoch)
        .with("flags", &flags.bits())
        .with("initiator_pk", &hex(initiator_pk.as_bytes()))
        .with("responder_pk", &hex(responder_pk.as_bytes()));
    let case = match relay_target {
        RelayTarget::Direct => case.with("relay_target", "direct"),
        RelayTarget::Rv { rv_id } => case.with("relay_target", "rv").with("rv_id", rv_id),
        RelayTarget::Peer {
            relay_pk,
            static_endpoints,
        } => {
            let endpoints: Vec<String> = static_endpoints.iter().map(ToString::to_string).collect();
            case.with("relay_target", "peer")
                .with("relay_pk", &hex(relay_pk.as_bytes()))
                .with("static_endpoints", &endpoints.join(" "))
        }
    };
    let case = case.with("relay_instance", &hex(relay_instance));
    let case = match binding {
        None => case.with("binding", "none"),
        Some(ContentBinding {
            content_id,
            mapping_id,
        }) => case
            .with("binding", "content")
            .with("root_hash", &hex(&content_id.blake3_root_hash))
            .with("total_bytes", &content_id.total_bytes)
            .with("mapping_id", &hex(mapping_id)),
    };
    Ok(case
        .with("relay_quota_bytes", relay_quota_bytes)
        .with("punch_budget", punch_budget)
        .with("issued_at", issued_at)
        .with("expires_at", expires_at)
        .with("app_scope", &app_scope.get())
        .with("app_claims", &hex(app_claims))
        .with("responder_app_id", &payload.responder_app_id()?)
        .with("signature", &hex(signature))
        .with("bytes", &hex(&ticket.encode())))
}

const FULL: PolicyRevision = PolicyRevision {
    sequence: 12,
    base_sequence: None,
    min_policy_epoch: 3,
    issued_at: ISSUED_AT,
    expires_at: ISSUED_AT + 60,
};

fn entry(target: PolicyTarget, action: PolicyAction) -> RevocationEntry {
    RevocationEntry {
        target,
        action,
        reason: "audit reason".to_owned(),
    }
}

fn revise(revision: PolicyRevision, entries: Vec<RevocationEntry>) -> PolicyEnvelope {
    PolicyEnvelope::sign(
        revision,
        entries,
        POLICY_KEY_ID.to_owned(),
        &key(GOVERNANCE),
    )
}

fn policies() -> Result<Vec<Case>, Failure> {
    let everything = [
        PolicyTarget::GlobalKillSwitch,
        PolicyTarget::Content(content_of(33_268)?),
        PolicyTarget::Peer(peer(RESPONDER)),
        PolicyTarget::AppId(1001),
        PolicyTarget::SigningKeyId(TICKET_KEY_ID.to_owned()),
        PolicyTarget::Mapping([0xA3; 16]),
        PolicyTarget::Ticket(TicketId([0xA1; 16])),
        PolicyTarget::Relaying,
    ]
    .into_iter()
    .map(|target| entry(target, PolicyAction::Revoke))
    .collect();
    let delta = PolicyRevision {
        sequence: 13,
        base_sequence: Some(12),
        ..FULL
    };
    let changes = vec![
        entry(PolicyTarget::GlobalKillSwitch, PolicyAction::Clear),
        entry(PolicyTarget::AppId(1002), PolicyAction::Revoke),
    ];
    let mut cases = vec![
        policy_case("full-without-entries", &revise(FULL, Vec::new())),
        policy_case("full-with-every-target", &revise(FULL, everything)),
        policy_case("delta", &revise(delta, changes)),
        // The responder of that ticket belongs to app 1001, its initiator to app 1000.
        policy_case(
            "revokes-responder-app",
            &revise(
                FULL,
                vec![entry(PolicyTarget::AppId(1001), PolicyAction::Revoke)],
            ),
        )
        .with("refuses_ticket", "linked-apps"),
    ];
    cases.extend(refused_policies()?);
    Ok(cases)
}

fn refused_policies() -> Result<Vec<Case>, Failure> {
    let stop = revise(
        FULL,
        vec![entry(PolicyTarget::GlobalKillSwitch, PolicyAction::Revoke)],
    );
    let lasting = |seconds| {
        let revision = PolicyRevision {
            expires_at: ISSUED_AT + seconds,
            ..FULL
        };
        revise(revision, Vec::new()).encode()
    };
    let transcript = stop.canonical_sign_bytes();
    let genuine = stop.encode();
    let altered = |offset, old: &[u8], new: &[u8]| {
        replace(&transcript, offset, old, new).map(|bytes| sign(&bytes, GOVERNANCE))
    };
    let case = |name, refused_at, bytes: &[u8]| refused(name, refused_at, GOVERNANCE, bytes);
    Ok(vec![
        case(
            "foreign-domain",
            "decode",
            &altered(
                0,
                b"fluxlink-policy-envelope-v2",
                b"fluxlink-policy-envelope-v1",
            )?,
        ),
        case(
            "unknown-base-sequence",
            "decode",
            &altered(POLICY_BASE, &[0], &[2])?,
        ),
        case("window-empty", "fields", &lasting(0)),
        case("window-over-60-seconds", "fields", &lasting(61)),
        case(
            "unknown-target",
            "decode",
            &altered(POLICY_COUNT + 4, &[0, 1], &[8, 1])?,
        ),
        case(
            "unknown-action",
            "decode",
            &altered(POLICY_COUNT + 4, &[0, 1], &[0, 3])?,
        ),
        case(
            "entry-count-beyond-message",
            "decode",
            &altered(POLICY_COUNT, &[0, 0, 0, 1], &[0xFF; 4])?,
        ),
        case("truncated", "decode", without_last(&genuine)?),
        case("trailing-byte", "decode", &with_extra(&genuine)),
        case("foreign-key", "signature", &sign(&transcript, STRANGER)),
        // The revocation became a clearance after signing.
        case(
            "altered-after-signing",
            "signature",
            &replace(&genuine, POLICY_COUNT + 4, &[0, 1], &[0, 2])?,
        ),
    ])
}

pub(crate) fn policy_case(name: &str, envelope: &PolicyEnvelope) -> Case {
    let PolicyEnvelope {
        revision,
        entries,
        key_id,
        signature,
    } = envelope;
    let PolicyRevision {
        sequence,
        base_sequence,
        min_policy_epoch,
        issued_at,
        expires_at,
    } = revision;
    let mut case = signed_by(Case::accept(name), GOVERNANCE)
        .with("key_id", key_id)
        .with("sequence", sequence)
        .with(
            "base_sequence",
            &base_sequence.map_or_else(|| "none".to_owned(), |base| base.to_string()),
        )
        .with("min_policy_epoch", min_policy_epoch)
        .with("issued_at", issued_at)
        .with("expires_at", expires_at)
        .with("entries", &entries.len());
    for (index, entry) in entries.iter().enumerate() {
        let RevocationEntry {
            target,
            action,
            reason,
        } = entry;
        let action = match action {
            PolicyAction::Revoke => "revoke",
            PolicyAction::Clear => "clear",
        };
        let target = match target {
            PolicyTarget::GlobalKillSwitch => "everything".to_owned(),
            PolicyTarget::Content(id) => {
                format!("content {} {}", hex(&id.blake3_root_hash), id.total_bytes)
            }
            PolicyTarget::Peer(id) => format!("peer {}", hex(id.as_bytes())),
            PolicyTarget::AppId(id) => format!("app {id}"),
            PolicyTarget::SigningKeyId(id) => format!("signing-key {id}"),
            PolicyTarget::Mapping(id) => format!("mapping {}", hex(id)),
            PolicyTarget::Ticket(id) => format!("ticket {}", hex(&id.0)),
            PolicyTarget::Relaying => "relaying".to_owned(),
        };
        case = case
            .with(&format!("entry_{index}"), &format!("{action} {target}"))
            .with(&format!("reason_{index}"), reason);
    }
    case.with("signature", &hex(signature))
        .with("bytes", &hex(&envelope.encode()))
}

/// The initiator of the direct ticket received the whole content.
fn received() -> Result<TransferReceipt, Failure> {
    let ticket = direct_ticket()?;
    Ok(TransferReceipt {
        audit_trace_id: ticket.audit_trace_id,
        ticket_id: ticket.ticket_id,
        app_id: ticket.app_id,
        local_peer: ticket.initiator_pk,
        remote_peer: ticket.responder_pk,
        content_id: ticket.binding.map(|binding| binding.content_id),
        verified_bytes: 33_268,
        sent_bytes: 0,
        duration_ms: 1500,
        terminal_code: None,
    })
}

/// The responder of the direct ticket sent the whole content.
fn sent() -> Result<TransferReceipt, Failure> {
    let received = received()?;
    Ok(TransferReceipt {
        local_peer: received.remote_peer,
        remote_peer: received.local_peer,
        verified_bytes: 0,
        sent_bytes: 33_268,
        ..received
    })
}

fn receipts() -> Result<Vec<Case>, Failure> {
    let ticket = direct_ticket()?;
    let aborted = TransferReceipt {
        verified_bytes: 16_384,
        terminal_code: Some(TERMINAL_ABORTED.to_owned()),
        ..received()?
    };
    let unused = TransferReceipt::unused(&ticket, ticket.initiator_pk)?;
    let unreachable = TransferReceipt::unreachable(&ticket, ticket.initiator_pk)?;
    let recovered = TransferReceipt::recovered(&ticket, ticket.initiator_pk, 16_384, 0, 900)?;
    let recovered_empty = TransferReceipt::recovered(&ticket, ticket.responder_pk, 0, 0, 0)?;
    // The longest code, with the first and the last character that are allowed.
    let longest = TransferReceipt {
        terminal_code: Some(format!("!{}~", "x".repeat(62))),
        ..received()?
    };
    let mut cases = Vec::new();
    for (name, receipt, seed) in [
        ("initiator", received()?, INITIATOR),
        ("responder", sent()?, RESPONDER),
        ("aborted", aborted, INITIATOR),
        ("unused", unused, INITIATOR),
        ("unreachable", unreachable, INITIATOR),
        ("recovered", recovered, INITIATOR),
        ("recovered-without-counts", recovered_empty, RESPONDER),
        ("terminal-code-of-64-bytes", longest, INITIATOR),
    ] {
        cases.push(receipt_case(
            name,
            &SignedReceipt::sign(receipt, &key(seed))?,
        )?);
    }
    cases.extend(refused_terminal_codes()?);
    // Both codes deny any transfer, so they contradict the byte counts.
    for (name, receipt, seed, code) in [
        (
            "unused-with-verified-bytes",
            received()?,
            INITIATOR,
            TERMINAL_UNUSED,
        ),
        (
            "unreachable-with-sent-bytes",
            sent()?,
            RESPONDER,
            TERMINAL_UNREACHABLE,
        ),
    ] {
        let bytes = with_ending(receipt, seed, 1, code.as_bytes())?;
        cases.push(refused(name, "fields", seed, &bytes).with("ticket", "direct"));
    }
    cases.extend(refused_receipts()?);
    Ok(cases)
}

/// Gives a receipt without terminal code an ending that [`SignedReceipt::sign`] may refuse,
/// and signs the result.
fn with_ending(
    receipt: TransferReceipt,
    seed: u8,
    tag: u8,
    code: &[u8],
) -> Result<Vec<u8>, Failure> {
    let genuine = SignedReceipt::sign(receipt, &key(seed))?;
    let bytes = genuine.encode();
    let transcript = bytes
        .strip_suffix(genuine.signature.as_slice())
        .ok_or("a receipt ends with its signature")?;
    let ending = [[tag].as_slice(), code].concat();
    let altered = replace(transcript, RECEIPT_TERMINAL, &[0], &ending)?;
    Ok(sign(&altered, seed))
}

/// Correctly signed receipts whose terminal code is not 1 to 64 visible ASCII characters.
fn refused_terminal_codes() -> Result<Vec<Case>, Failure> {
    let too_long = [b'x'; 65];
    let endings: [(&str, u8, &[u8]); 6] = [
        ("unknown-terminal-tag", 2, b"ERR_ABORTED"),
        ("terminal-code-empty", 1, b""),
        ("terminal-code-of-65-bytes", 1, &too_long),
        ("terminal-code-with-space", 1, b"user cancelled"),
        ("terminal-code-with-delete", 1, b"ERR\x7F"),
        ("terminal-code-not-ascii", 1, "ERR_É".as_bytes()),
    ];
    endings
        .into_iter()
        .map(|(name, tag, code)| {
            let bytes = with_ending(received()?, INITIATOR, tag, code)?;
            Ok(refused(name, "decode", INITIATOR, &bytes).with("ticket", "direct"))
        })
        .collect()
}

fn refused_receipts() -> Result<Vec<Case>, Failure> {
    let genuine = SignedReceipt::sign(received()?, &key(INITIATOR))?;
    let bytes = genuine.encode();
    let transcript = bytes
        .strip_suffix(genuine.signature.as_slice())
        .ok_or("a receipt ends with its signature")?;
    let inflated = SignedReceipt {
        receipt: TransferReceipt {
            verified_bytes: 33_269,
            ..received()?
        },
        signature: genuine.signature,
    };
    let outsider = TransferReceipt {
        local_peer: peer(STRANGER),
        ..received()?
    };
    let other_content = TransferReceipt {
        content_id: Some(content_of(1)?),
        ..received()?
    };
    let case = |name, refused_at, seed, bytes: &[u8]| {
        refused(name, refused_at, seed, bytes).with("ticket", "direct")
    };
    Ok(vec![
        case(
            "foreign-domain",
            "decode",
            INITIATOR,
            &sign(
                &replace(
                    transcript,
                    0,
                    b"fluxlink-receipt-v3",
                    b"fluxlink-receipt-v2",
                )?,
                INITIATOR,
            ),
        ),
        case(
            "unknown-content-tag",
            "decode",
            INITIATOR,
            &sign(
                &replace(transcript, RECEIPT_CONTENT, &[1], &[2])?,
                INITIATOR,
            ),
        ),
        case("truncated", "decode", INITIATOR, without_last(&bytes)?),
        case("trailing-byte", "decode", INITIATOR, &with_extra(&bytes)),
        case(
            "not-a-party",
            "fields",
            STRANGER,
            &SignedReceipt::sign(outsider, &key(STRANGER))?.encode(),
        ),
        case(
            "other-content",
            "fields",
            INITIATOR,
            &SignedReceipt::sign(other_content, &key(INITIATOR))?.encode(),
        ),
        case(
            "signed-by-remote-peer",
            "signature",
            INITIATOR,
            &sign(transcript, RESPONDER),
        ),
        case(
            "altered-after-signing",
            "signature",
            INITIATOR,
            &inflated.encode(),
        ),
    ])
}

pub(crate) fn receipt_case(name: &str, signed: &SignedReceipt) -> Result<Case, Failure> {
    let SignedReceipt { receipt, signature } = signed;
    let TransferReceipt {
        audit_trace_id,
        ticket_id,
        app_id,
        local_peer,
        remote_peer,
        content_id,
        verified_bytes,
        sent_bytes,
        duration_ms,
        terminal_code,
    } = receipt;
    let seed = [INITIATOR, RESPONDER]
        .into_iter()
        .find(|&seed| peer(seed) == *local_peer)
        .ok_or("an accepted receipt comes from a party")?;
    let case = signed_by(Case::accept(name), seed)
        .with("ticket", "direct")
        .with("audit_trace_id", &hex(&audit_trace_id.0))
        .with("ticket_id", &hex(&ticket_id.0))
        .with("app_id", app_id)
        .with("local_peer", &hex(local_peer.as_bytes()))
        .with("remote_peer", &hex(remote_peer.as_bytes()));
    let case = match content_id {
        None => case.with("content", "none"),
        Some(id) => case
            .with("content", "present")
            .with("root_hash", &hex(&id.blake3_root_hash))
            .with("total_bytes", &id.total_bytes),
    };
    Ok(case
        .with("verified_bytes", verified_bytes)
        .with("sent_bytes", sent_bytes)
        .with("duration_ms", duration_ms)
        .with("terminal_code", terminal_code.as_deref().unwrap_or("none"))
        .with("signature", &hex(signature))
        .with("bytes", &hex(&signed.encode())))
}

/// Text that a device signs to register its key. The control plane rebuilds it from the
/// authenticated account and device, never from the request.
pub(crate) fn registration_text(
    user_id: &str,
    device_id: &str,
    app_id: &str,
    peer_id: &str,
    timestamp: &str,
) -> String {
    format!("fluxlink-peer-register-v1\n{user_id}\n{device_id}\n{app_id}\n{peer_id}\n{timestamp}")
}

fn registrations() -> Result<Vec<Case>, Failure> {
    let peer_id = hex(peer(INITIATOR).as_bytes());
    let timestamp = ISSUED_AT.to_string();
    let text = |user: &str| registration_text(user, "device-1", "1000", &peer_id, &timestamp);
    let describe = |case: Case, user: &str, signature: &[u8]| {
        case.with("user_id", user)
            .with("device_id", "device-1")
            .with("app_id", "1000")
            .with("peer_id", &peer_id)
            .with("timestamp", &timestamp)
            .with("signature", &hex(signature))
            .with("bytes", &hex(text(user).as_bytes()))
    };
    let proof = |user: &str, seed| key(seed).sign(text(user).as_bytes()).to_bytes();
    let genuine = proof("user-1", INITIATOR);
    let foreign_text = text("user-1").replacen("register-v1", "register-v2", 1);
    let foreign = key(INITIATOR).sign(foreign_text.as_bytes()).to_bytes();
    Ok(vec![
        describe(
            signed_by(Case::accept("registration"), INITIATOR),
            "user-1",
            &genuine,
        ),
        describe(
            Case::reject("signed-by-other-key", "signature"),
            "user-1",
            &proof("user-1", STRANGER),
        ),
        describe(
            Case::reject("signed-for-other-domain", "signature"),
            "user-1",
            &foreign,
        ),
        // A proof made for one account must not register the key for another.
        describe(
            Case::reject("replayed-for-other-account", "signature"),
            "user-2",
            &genuine,
        ),
        describe(
            Case::reject("truncated-signature", "decode"),
            "user-1",
            without_last(&genuine)?,
        ),
    ])
}
