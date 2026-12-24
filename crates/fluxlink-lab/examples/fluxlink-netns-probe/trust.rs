//! Public, deterministic lab credentials. Never use these outside isolated namespaces.
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use ed25519_dalek::{SigningKey, VerifyingKey};
use fluxlink_path::native::SessionGuards;
use fluxlink_path::rpk::Identity;
use fluxlink_path::{AuthDecision, PolicyDecision, PolicyGuard, SessionAuthorizer};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, PolicyEnvelope, PolicyRevision};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    AuditTraceId, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId,
    TicketPayload,
};
use fluxlink_rv::{Activation, Controller, KeyRegistration};
use fluxlink_sock::{DefaultNetworkPolicy, bind_udp_socket};

use super::Result;

pub(super) const RV: &str = "netns";
pub(super) const SERVER: u8 = 1;
pub(super) const ADMIN: u8 = 2;
pub(super) const ALICE: u8 = 3;
pub(super) const BOB: u8 = 4;
const ISSUER: &str = "netns-ticket";
const POLICY: &str = "netns-policy";
const SIGNER: u8 = 5;
const GOVERNANCE: u8 = 6;

fn key(seed: u8) -> SigningKey {
    SigningKey::from_bytes(&[seed; 32])
}

pub(super) fn peer(seed: u8) -> PeerId {
    PeerId(key(seed).verifying_key().to_bytes())
}

pub(super) async fn activate(addr: SocketAddr) -> Result<([u8; 16], i64)> {
    let controller = Controller::connect(
        bind_udp_socket(SocketAddr::new(addr.ip(), 0), None)?,
        &Identity::from_seed([ADMIN; 32])?,
        addr,
        peer(SERVER),
    )
    .await?;
    let issued_at =
        i64::try_from(SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs())?.saturating_sub(1);
    let status = controller
        .activate(&Activation {
            target: RelayTarget::Rv { rv_id: RV.into() },
            min_sequence: 1,
            min_epoch: 1,
            ticket_key: KeyRegistration {
                id: ISSUER.into(),
                key: key(SIGNER).verifying_key(),
            },
            policy_key: KeyRegistration {
                id: POLICY.into(),
                key: key(GOVERNANCE).verifying_key(),
            },
            snapshot: PolicyEnvelope::sign(
                PolicyRevision {
                    sequence: 1,
                    base_sequence: None,
                    min_policy_epoch: 1,
                    issued_at,
                    expires_at: issued_at.saturating_add(60),
                },
                Vec::new(),
                POLICY.into(),
                &key(GOVERNANCE),
            ),
        })
        .await?;
    Ok((status.instance, issued_at))
}

// Direct rendezvous has no relay privileges. Fallback uses a separate instance-bound grant,
// whose punch budget allows it to leave the relay again.
pub(super) fn ticket(issued_at: i64, relay: Option<([u8; 16], u16)>) -> SignedTicket {
    let mut payload = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([7; 16]),
        app_id: 1000,
        policy_epoch: 1,
        flags: TicketFlags::empty(),
        initiator_pk: peer(ALICE),
        responder_pk: peer(BOB),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: None,
        relay_quota_bytes: 0,
        punch_budget: 1,
        issued_at,
        expires_at: issued_at.saturating_add(60),
        app_scope: AppScope::DEVICE_LINK,
        app_claims: Vec::new(),
    };
    if let Some((instance, punch_budget)) = relay {
        payload.ticket_id = TicketId([2; 16]);
        payload.flags = TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_TCP_FALLBACK);
        payload.relay_target = RelayTarget::Rv { rv_id: RV.into() };
        payload.relay_instance = instance;
        payload.relay_quota_bytes = 4_000_000;
        payload.punch_budget = punch_budget;
    }
    SignedTicket::sign(ISSUER.into(), payload, &key(SIGNER))
}

struct Trust {
    key: VerifyingKey,
    signature: [u8; 64],
}

impl SessionAuthorizer for Trust {
    fn authorize(&self, ticket: &SignedTicket, presented: PeerId) -> AuthDecision {
        let p = &ticket.payload;
        if ticket.key_id == ISSUER
            && ticket.signature == self.signature
            && ticket.verify(&self.key).is_ok()
            && (presented == p.initiator_pk || presented == p.responder_pk)
        {
            AuthDecision::Allow
        } else {
            AuthDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                ticket_verified: false,
                reason: "wrong grant or peer".into(),
            }
        }
    }
}

impl PolicyGuard for Trust {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        if ticket.signature == self.signature && ticket.payload.app_scope == AppScope::DEVICE_LINK {
            PolicyDecision::Allow
        } else {
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: "wrong session".into(),
            }
        }
    }

    fn check_content(&self, _: &ContentId) -> PolicyDecision {
        PolicyDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            reason: "no content grant".into(),
        }
    }
}

pub(super) fn guards(ticket: &SignedTicket) -> SessionGuards {
    let host = Arc::new(Trust {
        key: key(SIGNER).verifying_key(),
        signature: ticket.signature,
    });
    let authorizer = Arc::clone(&host);
    SessionGuards {
        network: Arc::new(DefaultNetworkPolicy),
        policy: host,
        authorizer,
        min_policy_epoch: 1,
        events: None,
    }
}
