//! Issuance of tickets between two devices of one user: for assisted fetching and for
//! general-purpose sessions.

use fluxlink_proto::ProtoError;
use fluxlink_proto::assist::{AssistClaims, AssistKind, ResourceHash};
use fluxlink_proto::governance::{AssistGrant, LinkGrant};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::ticket::{
    MAX_ASSIST_RELAY_BYTES, MAX_LINK_CLAIMS_BYTES, PROTOCOL_VERSION, TicketPayload,
};

use super::*;

type TestResult = Result<(), Box<dyn std::error::Error>>;
/// A named change that makes a valid grant ineligible.
type Change<T> = (&'static str, fn(&mut T));

fn claims() -> Result<AssistClaims, ProtoError> {
    Ok(AssistClaims {
        kind: AssistKind::OwnDevices,
        resource: ResourceHash::new([7; 32])?,
    })
}

fn assist(id: u8, route: Route) -> Result<AssistGrant, ProtoError> {
    Ok(AssistGrant {
        initiator_app: 1,
        initiator_peer: PeerId([1; 32]),
        responder_peer: PeerId([2; 32]),
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([id; 16]),
        lifetime_secs: 120,
        punch_budget: 8,
        renewable: false,
        route,
        claims: claims()?,
    })
}

fn relay(target: RelayTarget, quota_bytes: u64) -> Route {
    Route::Relay {
        target,
        instance: [9; 16],
        quota_bytes,
        tunnel: false,
    }
}

fn service() -> RelayTarget {
    RelayTarget::Rv {
        rv_id: "rv-1".into(),
    }
}

fn member_relay(id: u8) -> Result<RelayTarget, std::net::AddrParseError> {
    Ok(RelayTarget::Peer {
        relay_pk: PeerId([id; 32]),
        static_endpoints: vec!["192.0.2.10:443".parse()?],
    })
}

fn relaying(revoked: impl IntoIterator<Item = PolicyTarget>) -> Rules {
    Rules {
        allow_relay: true,
        revoked: revoked.into_iter().collect(),
        ..Rules::default()
    }
}

fn issue_at(
    host: &mut Community,
    request: AssistGrant,
    now: i64,
) -> Result<SignedTicket, GovernanceError> {
    let signed = host
        .directory
        .issue_assist(request, "issuer".into(), &host.key, now)?;
    let ticket = SignedTicket::decode(&signed.encode())?;
    ticket.verify(&host.key.verifying_key())?;
    Ok(ticket)
}

fn issue(host: &mut Community, request: AssistGrant) -> Result<SignedTicket, GovernanceError> {
    issue_at(host, request, NOW)
}

fn denied(outcome: &Result<SignedTicket, GovernanceError>) -> bool {
    matches!(
        outcome,
        Err(GovernanceError::Policy(PolicyError::Revoked {
            code: AppErrorCode::PolicyDenied,
            ..
        }))
    )
}

#[test]
fn a_ticket_between_own_devices_names_the_resource_and_no_content() -> TestResult {
    let mut host = Community::new()?;
    let receiver = host.publish(1, relaying([]))?;
    let direct = issue(&mut host, assist(1, Route::Direct)?)?;
    let expected = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([1; 16]),
        app_id: 1,
        policy_epoch: 1,
        flags: TicketFlags::empty(),
        initiator_pk: PeerId([1; 32]),
        responder_pk: PeerId([2; 32]),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: None,
        relay_quota_bytes: 0,
        punch_budget: 8,
        issued_at: NOW,
        expires_at: NOW + 120,
        app_scope: AppScope::ASSIST,
        app_claims: claims()?.encode().to_vec(),
    };
    assert_eq!(direct.payload, expected);
    assert_eq!(direct.payload.assist_claims()?, claims()?);
    assert_eq!(direct.payload.responder_app_id()?, 1);
    receiver.check_ticket(&direct, NOW)?;

    // The largest quota still covers only the handshake and coordinated punching.
    for (id, target, flags) in [
        (2, service(), TicketFlags::ALLOW_RELAY_DATA),
        (
            3,
            member_relay(3)?,
            TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY),
        ),
    ] {
        let relayed = issue(
            &mut host,
            assist(id, relay(target, MAX_ASSIST_RELAY_BYTES))?,
        )?;
        assert_eq!(relayed.payload.relay_quota_bytes, 65_536);
        assert_eq!(relayed.payload.flags, flags);
        assert_eq!(relayed.payload.assist_claims()?, claims()?);
        receiver.check_ticket(&relayed, NOW)?;
    }
    Ok(())
}

#[test]
fn ineligible_assist_grants_are_refused_and_not_recorded() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, relaying([]))?;
    let valid = || assist(1, Route::Direct);
    let changes: [Change<AssistGrant>; 8] = [
        ("app zero", |grant| grant.initiator_app = 0),
        ("one device twice", |grant| {
            grant.responder_peer = grant.initiator_peer;
        }),
        ("requester zero", |grant| {
            grant.initiator_peer = PeerId([0; 32]);
        }),
        ("helper zero", |grant| {
            grant.responder_peer = PeerId([0; 32]);
        }),
        ("ticket zero", |grant| grant.ticket_id = TicketId([0; 16])),
        ("trace zero", |grant| {
            grant.audit_trace_id = AuditTraceId([0; 16]);
        }),
        ("empty window", |grant| grant.lifetime_secs = 0),
        ("window over 300 seconds", |grant| grant.lifetime_secs = 301),
    ];
    let mut refused = Vec::new();
    for (why, change) in changes {
        let mut request = valid()?;
        change(&mut request);
        refused.push((why, request));
    }
    for (why, target, quota_bytes) in [
        ("no quota", service(), 0),
        ("quota for payload", service(), MAX_ASSIST_RELAY_BYTES + 1),
        ("a party as the relay", member_relay(2)?, 1024),
    ] {
        refused.push((why, assist(1, relay(target, quota_bytes))?));
    }
    for (why, request) in refused {
        let outcome = issue(&mut host, request);
        assert!(
            matches!(
                outcome,
                Err(GovernanceError::Ineligible | GovernanceError::Protocol(_))
            ),
            "{why}: {outcome:?}"
        );
    }
    let nameless = host
        .directory
        .issue_assist(valid()?, String::new(), &host.key, NOW);
    assert!(matches!(nameless, Err(GovernanceError::Ineligible)));

    // None of them used up the ticket ID. A ticket of either kind does.
    issue(&mut host, valid()?)?;
    assert!(matches!(
        issue(&mut host, valid()?),
        Err(GovernanceError::Duplicate)
    ));
    assert!(matches!(
        host.issue(grant(host.original, 1, Route::Direct)),
        Err(GovernanceError::Duplicate)
    ));
    Ok(())
}

#[test]
fn every_policy_target_of_an_assist_ticket_stops_its_issuance() -> TestResult {
    for target in [
        PolicyTarget::GlobalKillSwitch,
        PolicyTarget::AppId(1),
        PolicyTarget::Peer(PeerId([1; 32])),
        PolicyTarget::Peer(PeerId([2; 32])),
        PolicyTarget::Ticket(TicketId([1; 16])),
        PolicyTarget::SigningKeyId("issuer".into()),
    ] {
        let why = format!("{target:?}");
        let mut host = Community::new()?;
        host.publish(1, relaying([target]))?;
        let outcome = issue(&mut host, assist(1, Route::Direct)?);
        assert!(denied(&outcome), "{why}: {outcome:?}");
    }

    // Targets of other tickets do not matter, and neither do content and mapping.
    let mut host = Community::new()?;
    let binding = host.original.binding();
    host.publish(
        1,
        relaying([
            PolicyTarget::AppId(2),
            PolicyTarget::Peer(PeerId([3; 32])),
            PolicyTarget::Ticket(TicketId([9; 16])),
            PolicyTarget::SigningKeyId("other".into()),
            PolicyTarget::Content(binding.content_id),
            PolicyTarget::Mapping(binding.mapping_id),
        ]),
    )?;
    issue(&mut host, assist(1, Route::Direct)?)?;
    // Peer 3 is revoked, so it cannot be the relay either.
    let outcome = issue(&mut host, assist(2, relay(member_relay(3)?, 1024))?);
    assert!(denied(&outcome), "{outcome:?}");
    Ok(())
}

#[test]
fn a_relaying_stop_refuses_only_relayed_assist_tickets() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, relaying([PolicyTarget::Relaying]))?;
    let outcome = issue(&mut host, assist(1, relay(service(), 1024))?);
    assert!(denied(&outcome), "{outcome:?}");
    issue(&mut host, assist(1, Route::Direct)?)?;

    // Rules that do not approve relaying refuse it as well.
    host.publish(2, Rules::default())?;
    assert!(matches!(
        issue(&mut host, assist(2, relay(service(), 1024))?),
        Err(GovernanceError::Ineligible)
    ));
    issue(&mut host, assist(2, Route::Direct)?)?;
    Ok(())
}

#[test]
fn assist_issuance_needs_a_current_policy() -> TestResult {
    let mut host = Community::new()?;
    assert!(matches!(
        issue(&mut host, assist(1, Route::Direct)?),
        Err(GovernanceError::SnapshotRequired)
    ));
    host.publish(1, Rules::default())?;
    assert!(matches!(
        issue_at(&mut host, assist(1, Route::Direct)?, EXPIRY),
        Err(GovernanceError::Policy(PolicyError::PolicyUnavailable))
    ));
    // A publication that failed never leaves issuance on the old rules.
    assert!(host.publish(1, Rules::default()).is_err());
    assert!(matches!(
        issue(&mut host, assist(1, Route::Direct)?),
        Err(GovernanceError::SnapshotRequired)
    ));
    Ok(())
}

#[test]
fn a_live_assist_ticket_stays_revoked_after_the_ban_is_lifted() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let old = issue(&mut host, assist(1, Route::Direct)?)?;
    let ban = Rules {
        revoked: [PolicyTarget::Peer(PeerId([2; 32]))].into(),
        ..Rules::default()
    };
    assert!(host.publish(2, ban)?.check_ticket(&old, NOW).is_err());
    let lifted = host.publish(3, Rules::default())?;
    assert!(matches!(
        lifted.check_ticket(&old, NOW),
        Err(PolicyError::Revoked { .. })
    ));
    let fresh = issue(&mut host, assist(2, Route::Direct)?)?;
    lifted.check_ticket(&fresh, NOW)?;
    Ok(())
}

#[test]
fn a_renewed_assist_ticket_changes_only_its_id_and_window() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let renewable = |id| -> Result<AssistGrant, ProtoError> {
        Ok(AssistGrant {
            audit_trace_id: AuditTraceId([5; 16]),
            renewable: true,
            ..assist(id, Route::Direct)?
        })
    };
    let old = issue(&mut host, renewable(1)?)?.payload;
    let new = issue_at(&mut host, renewable(2)?, NOW + 20)?.payload;
    assert_eq!(old.flags, TicketFlags::ALLOW_REFRESH);
    assert_eq!(new.app_scope, old.app_scope);
    assert_eq!(new.app_claims, old.app_claims);
    let expected = TicketPayload {
        ticket_id: TicketId([2; 16]),
        issued_at: NOW + 20,
        expires_at: NOW + 140,
        ..old
    };
    assert_eq!(new, expected);
    Ok(())
}

fn link(id: u8, route: Route) -> LinkGrant {
    LinkGrant {
        app: 1,
        initiator_peer: PeerId([1; 32]),
        responder_peer: PeerId([2; 32]),
        ticket_id: TicketId([id; 16]),
        audit_trace_id: AuditTraceId([id; 16]),
        lifetime_secs: 120,
        punch_budget: 8,
        renewable: false,
        route,
        claims: b"host".to_vec(),
    }
}

fn issue_link(
    host: &mut Community,
    request: LinkGrant,
    now: i64,
) -> Result<SignedTicket, GovernanceError> {
    let signed = host
        .directory
        .issue_link(request, "issuer".into(), &host.key, now)?;
    let ticket = SignedTicket::decode(&signed.encode())?;
    ticket.verify(&host.key.verifying_key())?;
    Ok(ticket)
}

#[test]
fn a_device_link_ticket_carries_the_claims_and_the_relay_quota_of_its_grant() -> TestResult {
    let mut host = Community::new()?;
    let receiver = host.publish(1, relaying([]))?;
    let direct = issue_link(&mut host, link(1, Route::Direct), NOW)?;
    receiver.check_ticket(&direct, NOW)?;
    let expected = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([1; 16]),
        app_id: 1,
        policy_epoch: 1,
        flags: TicketFlags::empty(),
        initiator_pk: PeerId([1; 32]),
        responder_pk: PeerId([2; 32]),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: None,
        relay_quota_bytes: 0,
        punch_budget: 8,
        issued_at: NOW,
        expires_at: NOW + 120,
        app_scope: AppScope::DEVICE_LINK,
        app_claims: b"host".to_vec(),
    };
    assert_eq!(direct.payload, expected);
    assert_eq!(direct.payload.responder_app_id()?, 1);
    assert_eq!(
        direct.payload.assist_claims(),
        Err(ProtoError::NotAssistTicket)
    );

    // The relay carries the data of the session, so the limit for assist tickets does not
    // apply.
    let relayed = issue_link(&mut host, link(2, relay(service(), 1 << 30)), NOW)?;
    receiver.check_ticket(&relayed, NOW)?;
    assert_eq!(relayed.payload.relay_quota_bytes, 1 << 30);
    assert_eq!(relayed.payload.flags, TicketFlags::ALLOW_RELAY_DATA);

    for (id, len) in [(3, 0), (4, MAX_LINK_CLAIMS_BYTES)] {
        let mut request = link(id, Route::Direct);
        request.claims = vec![0xFF; len];
        let ticket = issue_link(&mut host, request, NOW)?;
        assert_eq!(ticket.payload.app_claims, vec![0xFF; len]);
    }
    Ok(())
}

#[test]
fn ineligible_device_link_grants_are_refused_and_not_recorded() -> TestResult {
    let mut host = Community::new()?;
    assert!(matches!(
        issue_link(&mut host, link(1, Route::Direct), NOW),
        Err(GovernanceError::SnapshotRequired)
    ));
    host.publish(1, Rules::default())?;
    let changes: [Change<LinkGrant>; 9] = [
        ("app zero", |grant| grant.app = 0),
        ("one device twice", |grant| {
            grant.responder_peer = grant.initiator_peer;
        }),
        ("initiator zero", |grant| {
            grant.initiator_peer = PeerId([0; 32]);
        }),
        ("responder zero", |grant| {
            grant.responder_peer = PeerId([0; 32]);
        }),
        ("ticket zero", |grant| grant.ticket_id = TicketId([0; 16])),
        ("trace zero", |grant| {
            grant.audit_trace_id = AuditTraceId([0; 16]);
        }),
        ("window over 300 seconds", |grant| grant.lifetime_secs = 301),
        ("claims over 256 bytes", |grant| grant.claims = vec![0; 257]),
        ("relaying is off", |grant| {
            grant.route = relay(service(), 1024);
        }),
    ];
    for (why, change) in changes {
        let mut request = link(1, Route::Direct);
        change(&mut request);
        let outcome = issue_link(&mut host, request, NOW);
        assert!(
            matches!(
                outcome,
                Err(GovernanceError::Ineligible | GovernanceError::Protocol(_))
            ),
            "{why}: {outcome:?}"
        );
    }

    // None of them used up the ticket ID. A ticket of any kind does.
    issue_link(&mut host, link(1, Route::Direct), NOW)?;
    assert!(matches!(
        issue(&mut host, assist(1, Route::Direct)?),
        Err(GovernanceError::Duplicate)
    ));
    Ok(())
}

#[test]
fn every_policy_target_of_a_device_link_stops_issuance_and_the_live_ticket() -> TestResult {
    let targets: [fn() -> PolicyTarget; 6] = [
        || PolicyTarget::GlobalKillSwitch,
        || PolicyTarget::AppId(1),
        || PolicyTarget::Peer(PeerId([1; 32])),
        || PolicyTarget::Peer(PeerId([2; 32])),
        || PolicyTarget::Ticket(TicketId([1; 16])),
        || PolicyTarget::SigningKeyId("issuer".into()),
    ];
    for target in targets {
        let why = format!("{:?}", target());
        let mut host = Community::new()?;
        host.publish(1, relaying([]))?;
        let live = issue_link(&mut host, link(1, Route::Direct), NOW)?;
        let receiver = host.publish(2, relaying([target()]))?;
        assert!(
            matches!(
                receiver.check_ticket(&live, NOW),
                Err(PolicyError::Revoked { .. })
            ),
            "{why}"
        );

        let mut host = Community::new()?;
        host.publish(1, relaying([target()]))?;
        let outcome = issue_link(&mut host, link(1, Route::Direct), NOW);
        assert!(denied(&outcome), "{why}: {outcome:?}");
    }

    let mut host = Community::new()?;
    host.publish(1, relaying([PolicyTarget::Relaying]))?;
    let outcome = issue_link(&mut host, link(1, relay(service(), 1024)), NOW);
    assert!(denied(&outcome), "{outcome:?}");
    issue_link(&mut host, link(1, Route::Direct), NOW)?;
    Ok(())
}

#[test]
fn a_renewed_device_link_changes_only_its_id_and_window() -> TestResult {
    let mut host = Community::new()?;
    host.publish(1, Rules::default())?;
    let renewable = |id| LinkGrant {
        audit_trace_id: AuditTraceId([5; 16]),
        renewable: true,
        ..link(id, Route::Direct)
    };
    let old = issue_link(&mut host, renewable(1), NOW)?.payload;
    let new = issue_link(&mut host, renewable(2), NOW + 20)?.payload;
    assert_eq!(old.flags, TicketFlags::ALLOW_REFRESH);
    let expected = TicketPayload {
        ticket_id: TicketId([2; 16]),
        issued_at: NOW + 20,
        expires_at: NOW + 140,
        ..old
    };
    assert_eq!(new, expected);
    Ok(())
}

#[test]
fn p2sp_tickets_keep_every_field() -> TestResult {
    let mut host = Community::new()?;
    host.publish(
        1,
        Rules {
            linked_apps: AppLink::new(1, 2).into_iter().collect(),
            ..relaying([])
        },
    )?;
    let direct = host.issue(grant(host.original, 1, Route::Direct))?.payload;
    let expected = TicketPayload {
        version: PROTOCOL_VERSION,
        ticket_id: TicketId([1; 16]),
        audit_trace_id: AuditTraceId([1; 16]),
        app_id: 1,
        policy_epoch: 1,
        flags: TicketFlags::empty(),
        initiator_pk: PeerId([1; 32]),
        responder_pk: PeerId([2; 32]),
        relay_target: RelayTarget::Direct,
        relay_instance: [0; 16],
        binding: Some(host.original.binding()),
        relay_quota_bytes: 0,
        punch_budget: 8,
        issued_at: NOW,
        expires_at: NOW + 120,
        app_scope: AppScope::P2SP,
        app_claims: Vec::new(),
    };
    assert_eq!(direct, expected);

    // The assist limit on the quota does not apply, and the claims name a linked app.
    let mut request = grant(host.original, 2, relay(service(), 1 << 30));
    request.responder.app_id = 2;
    request.renewable = true;
    let relayed = host.issue(request)?.payload;
    let expected = TicketPayload {
        ticket_id: TicketId([2; 16]),
        audit_trace_id: AuditTraceId([2; 16]),
        flags: TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_REFRESH),
        relay_target: service(),
        relay_instance: [9; 16],
        relay_quota_bytes: 1 << 30,
        app_claims: vec![1, 0, 0, 0, 2],
        ..expected
    };
    assert_eq!(relayed, expected);
    Ok(())
}
