//! Pinned community authorization for native sessions and long-lived downloads.

use std::collections::{BTreeSet, HashMap, VecDeque};
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::{Arc, OnceLock, RwLock, Weak};

use ed25519_dalek::VerifyingKey;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, PolicyEnvelope};
use fluxlink_proto::registry::AppScope;
use fluxlink_proto::revocation::{PolicyError, PolicyState};
use fluxlink_proto::ticket::{
    ContentBinding, MAX_ASSIST_RELAY_BYTES, PeerId, SignedTicket, TicketId, TicketPayload,
};

use crate::native::unix_time;
use crate::{AuthDecision, PolicyDecision, PolicyGuard, SessionAuthorizer};

/// Share one instance between the session verifier, live policy checks and task watches.
/// Cold starts require a fresh signed snapshot at the authenticated sequence and epoch floors.
#[derive(Debug)]
pub struct CommunityGuard(Arc<Community>);

struct Community {
    app_id: u32,
    issuer_id: String,
    issuer: VerifyingKey,
    governance_id: String,
    governance: VerifyingKey,
    clock: Clock,
    state: RwLock<LivePolicy>,
}

impl std::fmt::Debug for Community {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Community")
            .field("app_id", &self.app_id)
            .field("issuer_id", &self.issuer_id)
            .field("governance_id", &self.governance_id)
            .finish_non_exhaustive()
    }
}

struct LivePolicy {
    policy: PolicyState,
    /// The other apps that the host accepts tickets with.
    linked_apps: BTreeSet<u32>,
    watches: Vec<Weak<Registration>>,
    verified: VerifiedTickets,
}

/// Protects memory only. It has to exceed the live tickets of a busy host by far, because every
/// poll of a session checks its ticket, and one that is missing here costs a signature check.
/// Only the issuer can fill this, with tickets that live for at most five minutes.
const MAX_VERIFIED: usize = 16 * 1024;

/// Only caches signature verification for exactly equal tickets. Time, scope and governance
/// are evaluated against live state on every I/O poll, including hits.
#[derive(Default)]
struct VerifiedTickets {
    tickets: HashMap<TicketId, SignedTicket>,
    /// Every key of `tickets` once, in the order of insertion. Tickets live for a similar
    /// time, so this is roughly the order in which they expire.
    order: VecDeque<TicketId>,
}

impl VerifiedTickets {
    fn contains(&self, ticket: &SignedTicket) -> bool {
        self.tickets.get(&ticket.payload.ticket_id) == Some(ticket)
    }

    /// Takes amortized constant time, because every entry is removed only once.
    fn remember(&mut self, ticket: &SignedTicket, now: i64) {
        if ticket.payload.expires_at <= now || self.contains(ticket) {
            return;
        }
        while let Some(oldest) = self.order.front()
            && (self.tickets.len() >= MAX_VERIFIED
                || self
                    .tickets
                    .get(oldest)
                    .is_none_or(|cached| cached.payload.expires_at <= now))
        {
            self.tickets.remove(oldest);
            self.order.pop_front();
        }
        let id = ticket.payload.ticket_id;
        if self.tickets.insert(id, ticket.clone()).is_none() {
            self.order.push_back(id);
        }
    }
}

/// One task, one exact binding. A new permission requires a new watch, never a reset.
#[derive(Debug)]
pub struct CommunityWatch {
    guard: CommunityGuard,
    registration: Arc<Registration>,
}

#[derive(Debug)]
struct Registration {
    binding: ContentBinding,
    denied: OnceLock<PolicyError>,
}

/// Largest backward step of the wall clock, in seconds, that leaves the policy usable.
/// It must stay small: a clock that stopped, or that was set back further, would otherwise
/// hold the time at the latest reading and extend the policy lease without limit.
pub(crate) const MAX_CLOCK_ROLLBACK_SECS: i64 = 5;

#[derive(Default)]
struct Clock(AtomicI64);

impl Clock {
    fn raw() -> Result<i64, PolicyError> {
        unix_time().map_err(|_| PolicyError::PolicyUnavailable)
    }

    fn now(&self) -> Result<i64, PolicyError> {
        self.sample(Self::raw)
    }

    fn sample(&self, read: impl FnOnce() -> Result<i64, PolicyError>) -> Result<i64, PolicyError> {
        // Compare against the floor *before* sampling. Concurrent readers may finish
        // out of order, in which case both use the later trustworthy observation.
        let floor = self.0.load(Ordering::Acquire);
        let now = read()?;
        // Judge a small correction at the floor, because sessions end on the first denial.
        // The floor never moves back, so this cannot revive an expired policy.
        // A larger rollback or a clock read failure is a denial, but this guard does not
        // latch it: it recovers once the time is back within the tolerance.
        if floor.saturating_sub(now) > MAX_CLOCK_ROLLBACK_SECS {
            return Err(PolicyError::PolicyUnavailable);
        }
        let latest = self.0.fetch_max(now, Ordering::AcqRel).max(now);
        Ok(latest)
    }

    // Only a valid newer snapshot may re-establish the floor after a larger rollback.
    fn rebase(&self, now: i64) {
        self.0.store(now, Ordering::Release);
    }
}

impl CommunityGuard {
    /// Pin the ticket issuer and policy signer independently of all wire messages.
    pub fn new(
        app_id: u32,
        issuer_id: String,
        issuer: VerifyingKey,
        governance_id: String,
        governance: VerifyingKey,
        min_sequence: u64,
        min_epoch: u64,
    ) -> Self {
        Self(Arc::new(Community {
            app_id,
            issuer_id,
            issuer,
            governance_id,
            governance,
            clock: Clock::default(),
            state: RwLock::new(LivePolicy {
                policy: PolicyState::new(min_sequence, min_epoch),
                linked_apps: BTreeSet::new(),
                watches: Vec::new(),
                verified: VerifiedTickets::default(),
            }),
        }))
    }

    /// The other apps whose users this host helps and is helped by. The operator must have
    /// linked them to its own app as well. Empty by default. Each call replaces the list, and
    /// sessions with an app that is no longer on it end.
    pub fn accept_linked_apps(&self, apps: impl IntoIterator<Item = u32>) {
        let apps = apps.into_iter().collect();
        // A poisoned lock already refuses every ticket.
        if let Ok(mut state) = self.0.state.write() {
            state.linked_apps = apps;
        }
    }

    /// Install a revision and latch affected tasks in the same exclusive transition.
    pub fn apply(&self, envelope: PolicyEnvelope) -> Result<(), PolicyError> {
        let community = &self.0;
        if community.governance_id.is_empty() || envelope.key_id != community.governance_id {
            return Err(PolicyError::Unauthorized);
        }
        let mut state = community
            .state
            .write()
            .map_err(|_| PolicyError::PolicyUnavailable)?;
        let now = match community.clock.now() {
            Ok(now) => now,
            Err(PolicyError::PolicyUnavailable) => {
                // A rolled-back wall clock must not permanently brick the guard.
                // A valid newer signed snapshot re-establishes the time anchor.
                let raw = Clock::raw()?;
                state.apply(community, envelope, raw)?;
                community.clock.rebase(raw);
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        state.apply(community, envelope, now)
    }

    /// Register atomically with the initial authorization. Also catches revocations
    /// that are cleared between two operations, while no stream or task is polling.
    pub fn watch(&self, binding: ContentBinding) -> Result<CommunityWatch, PolicyError> {
        let mut state = self
            .0
            .state
            .write()
            .map_err(|_| PolicyError::PolicyUnavailable)?;
        self.0
            .binding(&state.policy, binding, self.0.clock.now()?)?;
        let registration = Arc::new(Registration {
            binding,
            denied: OnceLock::new(),
        });
        if state.watches.len() == state.watches.capacity() {
            state.watches.retain(|watch| watch.strong_count() != 0);
        }
        state.watches.push(Arc::downgrade(&registration));
        Ok(CommunityWatch {
            guard: Self(Arc::clone(&self.0)),
            registration,
        })
    }

    pub fn check_binding(&self, binding: &ContentBinding) -> PolicyDecision {
        decision(
            self.0
                .with_policy(|policy, now| self.0.binding(policy, *binding, now)),
        )
    }
}

impl LivePolicy {
    fn check_ticket(&self, ticket: &SignedTicket, now: i64) -> Result<(), PolicyError> {
        if ticket.payload.policy_epoch > self.policy.last_sequence() {
            return Err(PolicyError::PolicyUnavailable);
        }
        self.policy.check_ticket(ticket, now)?;
        // The ticket check covers only `app_id`, the initiator's app.
        let p = &ticket.payload;
        let responder_app = p.responder_app_id()?;
        if responder_app != p.app_id {
            self.policy
                .check_member(responder_app, p.responder_pk, now)?;
        }
        Ok(())
    }

    fn apply(
        &mut self,
        owner: &Community,
        envelope: PolicyEnvelope,
        now: i64,
    ) -> Result<(), PolicyError> {
        // During a wall-clock rollback `now` runs behind the last trusted reading. Judge
        // the old policy at that reading: a rollback must neither expire healthy tasks
        // nor undo a deadline that was already reached.
        let seen = owner.clock.0.load(Ordering::Acquire).max(now);
        let expired = self.policy.ensure_current(seen).is_err();
        let skipped =
            self.policy.last_sequence().checked_add(1) != Some(envelope.revision.sequence);
        let applied = self
            .policy
            .apply_verified_envelope(envelope, &owner.governance, now);
        // Invalid signatures or replays must not retire healthy tasks. A signed gap,
        // however, invalidates the current policy even though application failed.
        if applied.is_err() && self.policy.ensure_current(seen).is_ok() {
            return applied;
        }
        self.watches.retain(|weak| {
            let Some(watch) = weak.upgrade() else {
                return false;
            };
            let error = if expired {
                PolicyError::PolicyUnavailable
            } else if matches!(applied, Err(PolicyError::PolicyGap)) {
                PolicyError::PolicyGap
            } else if let Err(error) = owner.binding(&self.policy, watch.binding, now) {
                error
            } else if skipped {
                // A full snapshot can restore service, not prove uninterrupted access.
                PolicyError::PolicyGap
            } else {
                return true;
            };
            watch.denied.get_or_init(|| error);
            false
        });
        applied
    }
}

impl Community {
    fn with_policy(
        &self,
        check: impl FnOnce(&PolicyState, i64) -> Result<(), PolicyError>,
    ) -> Result<(), PolicyError> {
        let state = self
            .state
            .read()
            .map_err(|_| PolicyError::PolicyUnavailable)?;
        check(&state.policy, self.clock.now()?)
    }

    fn issuer_allowed(&self, policy: &PolicyState, now: i64) -> Result<(), PolicyError> {
        if self.app_id == 0 || self.issuer_id.is_empty() {
            return Err(PolicyError::Unauthorized);
        }
        policy.check_issuer(self.app_id, &self.issuer_id, now)
    }

    fn binding(
        &self,
        policy: &PolicyState,
        binding: ContentBinding,
        now: i64,
    ) -> Result<(), PolicyError> {
        validate_binding(binding)?;
        policy.check_binding(binding, now)?;
        self.issuer_allowed(policy, now)
    }

    /// Sets `verified` once the issuer signature is known to be valid.
    fn ticket(&self, ticket: &SignedTicket, verified: &mut bool) -> Result<(), PolicyError> {
        let p = &ticket.payload;
        let responder_app = p.responder_app_id()?;
        // Equals this app unless the ticket is one between linked apps.
        let other_app = if self.app_id == p.app_id {
            responder_app
        } else {
            p.app_id
        };
        if self.app_id == 0
            || (self.app_id != p.app_id && self.app_id != responder_app)
            || self.issuer_id.is_empty()
            || ticket.key_id != self.issuer_id
        {
            return Err(PolicyError::Unauthorized);
        }
        validate_scope(p)?;
        {
            let state = self
                .state
                .read()
                .map_err(|_| PolicyError::PolicyUnavailable)?;
            if other_app != self.app_id && !state.linked_apps.contains(&other_app) {
                return Err(PolicyError::Unauthorized);
            }
            if state.verified.contains(ticket) {
                *verified = true;
                return state.check_ticket(ticket, self.clock.now()?);
            }
        }
        // Keep public-key verification outside the lock. Recheck current policy and
        // time after verifying: a policy update may have raced the signature check.
        ticket.verify(&self.issuer)?;
        *verified = true;
        {
            let state = self
                .state
                .read()
                .map_err(|_| PolicyError::PolicyUnavailable)?;
            let now = self.clock.now()?;
            state.check_ticket(ticket, now)?;
            if state.verified.contains(ticket) {
                return Ok(());
            }
        }
        // Own an immutable admission snapshot once; an ID or signature alone cannot
        // prove that the caller has not subsequently changed the payload. Take the
        // exclusive lock only for insertion; hits stay read-only.
        let mut state = self
            .state
            .write()
            .map_err(|_| PolicyError::PolicyUnavailable)?;
        let now = self.clock.now()?;
        state.check_ticket(ticket, now)?;
        state.verified.remember(ticket, now);
        Ok(())
    }
}

/// A P2SP ticket names its content, an ASSIST ticket only a resource in its claims. An
/// assisted fetch may use a relay to connect, but never for payload, so its quota is small.
///
/// A `DEVICE_LINK` ticket opens a general channel, which names no content. The issuer signs it
/// only for two devices of one user. Its claims are for the host to interpret.
fn validate_scope(p: &TicketPayload) -> Result<(), PolicyError> {
    match p.app_scope {
        AppScope::DEVICE_LINK if p.binding.is_none() => Ok(()),
        AppScope::P2SP => validate_binding(p.binding.ok_or(PolicyError::Unauthorized)?),
        AppScope::ASSIST => {
            // This also refuses a content binding.
            p.assist_claims()?;
            if p.relay_quota_bytes > MAX_ASSIST_RELAY_BYTES {
                return Err(PolicyError::Unauthorized);
            }
            Ok(())
        }
        _ => Err(PolicyError::Unauthorized),
    }
}

fn validate_binding(binding: ContentBinding) -> Result<(), PolicyError> {
    if binding.mapping_id == [0; 16] || binding.content_id.total_bytes == 0 {
        return Err(PolicyError::Unauthorized);
    }
    Ok(())
}

impl SessionAuthorizer for CommunityGuard {
    fn authorize(&self, ticket: &SignedTicket, presented_peer: PeerId) -> AuthDecision {
        let p = &ticket.payload;
        let refused = |reason: &str| AuthDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            ticket_verified: false,
            reason: reason.into(),
        };
        // The presented peer is the remote party. This app has to be that of the other one.
        let local_app = if presented_peer == p.initiator_pk {
            p.responder_app_id()
        } else if presented_peer == p.responder_pk {
            Ok(p.app_id)
        } else {
            return refused("peer is not a party to this ticket");
        };
        if local_app != Ok(self.0.app_id) {
            return refused("ticket names another app for the local party");
        }
        let mut ticket_verified = false;
        match decision(self.0.ticket(ticket, &mut ticket_verified)) {
            PolicyDecision::Allow => AuthDecision::Allow,
            PolicyDecision::Deny { code, reason } => AuthDecision::Deny {
                code,
                ticket_verified,
                reason,
            },
        }
    }
}

impl PolicyGuard for CommunityGuard {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        decision(self.0.ticket(ticket, &mut false))
    }

    fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
        decision(self.0.with_policy(|policy, now| {
            policy.check_content(*content_id, now)?;
            self.0.issuer_allowed(policy, now)
        }))
    }
}

impl CommunityWatch {
    fn check(&self, matches: bool, live: impl FnOnce() -> PolicyDecision) -> PolicyDecision {
        if !matches {
            return denial(&PolicyError::Unauthorized);
        }
        // Read the latch after the live check. A restoring writer cannot expose a
        // new Allow without first publishing the permanent denial for this watch.
        let current = live();
        self.registration.denied.get().map_or(current, denial)
    }

    pub fn check_binding(&self, binding: &ContentBinding) -> PolicyDecision {
        self.check(*binding == self.registration.binding, || {
            self.guard.check_binding(binding)
        })
    }
}

impl PolicyGuard for CommunityWatch {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        self.check(
            ticket.payload.binding == Some(self.registration.binding),
            || self.guard.check_ticket(ticket),
        )
    }

    fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
        let binding = &self.registration.binding;
        self.check(*content_id == binding.content_id, || {
            self.guard.check_binding(binding)
        })
    }
}

fn decision(result: Result<(), PolicyError>) -> PolicyDecision {
    match result {
        Ok(()) => PolicyDecision::Allow,
        Err(error) => denial(&error),
    }
}

fn denial(error: &PolicyError) -> PolicyDecision {
    match error {
        PolicyError::Revoked { code, reason } => PolicyDecision::Deny {
            code: *code,
            reason: reason.to_string(),
        },
        _ => PolicyDecision::Deny {
            code: AppErrorCode::PolicyDenied,
            reason: error.to_string(),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use ed25519_dalek::SigningKey;
    use fluxlink_proto::ProtoError;
    use fluxlink_proto::assist::{AssistClaims, AssistKind, ResourceHash};
    use fluxlink_proto::control::{PolicyAction, PolicyRevision, PolicyTarget, RevocationEntry};
    use fluxlink_proto::ticket::{AuditTraceId, PROTOCOL_VERSION, RelayTarget, TicketFlags};

    use fluxlink_sock::DefaultNetworkPolicy;
    use tokio::time::{sleep, timeout};

    use super::*;
    use crate::native::{NativeEndpoint, NativeError, NativeSession, SessionGuards};
    use crate::rpk::Identity;
    use crate::{ObservabilitySink, PathError, PeerConnConfig, SessionEvents};

    const LIMIT: Duration = Duration::from_secs(5);
    const BINDING: ContentBinding = ContentBinding {
        content_id: ContentId {
            blake3_root_hash: [6; 32],
            total_bytes: 4096,
        },
        mapping_id: [7; 16],
    };

    fn issuer() -> SigningKey {
        SigningKey::from_bytes(&[8; 32])
    }

    fn governance() -> SigningKey {
        SigningKey::from_bytes(&[9; 32])
    }

    fn guard() -> CommunityGuard {
        guard_of(1)
    }

    fn guard_of(app_id: u32) -> CommunityGuard {
        CommunityGuard::new(
            app_id,
            "issuer".into(),
            issuer().verifying_key(),
            "gov".into(),
            governance().verifying_key(),
            3,
            2,
        )
    }

    fn envelope(
        now: i64,
        sequence: u64,
        base_sequence: Option<u64>,
        target: Option<PolicyTarget>,
    ) -> PolicyEnvelope {
        let entries = target
            .into_iter()
            .map(|target| RevocationEntry {
                target,
                action: PolicyAction::Revoke,
                reason: "restricted by reviewer".into(),
            })
            .collect();
        PolicyEnvelope::sign(
            PolicyRevision {
                sequence,
                base_sequence,
                min_policy_epoch: 2,
                issued_at: now,
                expires_at: now.saturating_add(60),
            },
            entries,
            "gov".into(),
            &governance(),
        )
    }

    fn payload(now: i64) -> TicketPayload {
        TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: TicketId([1; 16]),
            audit_trace_id: AuditTraceId([2; 16]),
            app_id: 1,
            policy_epoch: 3,
            flags: TicketFlags::empty(),
            initiator_pk: PeerId([3; 32]),
            responder_pk: PeerId([4; 32]),
            relay_target: RelayTarget::Direct,
            relay_instance: [0; 16],
            binding: Some(BINDING),
            relay_quota_bytes: 0,
            punch_budget: 5,
            issued_at: now,
            expires_at: now.saturating_add(120),
            app_scope: AppScope::P2SP,
            app_claims: Vec::new(),
        }
    }

    /// The initiator uses app 1 and the responder app 2.
    fn linked_payload(now: i64) -> TicketPayload {
        TicketPayload {
            app_claims: vec![1, 0, 0, 0, 2],
            ..payload(now)
        }
    }

    fn assist_payload(now: i64) -> Result<TicketPayload, ProtoError> {
        let claims = AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([5; 32])?,
        };
        Ok(TicketPayload {
            app_scope: AppScope::ASSIST,
            app_claims: claims.encode().to_vec(),
            binding: None,
            ..payload(now)
        })
    }

    fn link_payload(now: i64) -> TicketPayload {
        TicketPayload {
            app_scope: AppScope::DEVICE_LINK,
            binding: None,
            ..payload(now)
        }
    }

    /// The same ticket, but it may use a relay up to `quota`.
    fn relayed(payload: TicketPayload, quota: u64) -> TicketPayload {
        TicketPayload {
            relay_target: RelayTarget::Rv { rv_id: "rv".into() },
            flags: TicketFlags::ALLOW_RELAY_DATA,
            relay_instance: [1; 16],
            relay_quota_bytes: quota,
            ..payload
        }
    }

    fn sign(payload: TicketPayload) -> SignedTicket {
        SignedTicket::sign("issuer".into(), payload, &issuer())
    }

    struct Silent;

    impl ObservabilitySink for Silent {
        fn emit(&self, _: &fluxlink_proto::control::ObservabilityEvent) {}

        fn emit_receipt(&self, _: &fluxlink_proto::control::TransferReceipt) {}
    }

    fn endpoint(
        seed: u8,
        guard: &Arc<CommunityGuard>,
    ) -> Result<(NativeEndpoint, PeerId), Box<dyn std::error::Error>> {
        let identity = Identity::from_seed([seed; 32])?;
        let peer = identity.peer_id();
        let policy = Arc::clone(guard);
        let authorizer = Arc::clone(guard);
        let endpoint = NativeEndpoint::from_udp(
            std::net::UdpSocket::bind("127.0.0.1:0")?,
            identity,
            SessionGuards {
                network: Arc::new(DefaultNetworkPolicy),
                policy,
                authorizer,
                min_policy_epoch: 2,
                events: Some(Arc::new(SessionEvents::new(Arc::new(Silent)))),
            },
            PeerConnConfig::default(),
        )?;
        Ok((endpoint, peer))
    }

    #[test]
    fn linked_app_ticket_needs_the_opt_in() -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let ticket = sign(linked_payload(now));
        let p = &ticket.payload;
        for (app, other, remote) in [(1, 2, p.responder_pk), (2, 1, p.initiator_pk)] {
            let guard = guard_of(app);
            guard.apply(envelope(now, 3, None, None))?;
            // Neither its own app nor a third one stands in for the app of the other party.
            for accepted in [vec![], vec![app, 3], vec![3, other], vec![]] {
                let expected = accepted.contains(&other);
                guard.accept_linked_apps(accepted);
                let authorized = guard.authorize(&ticket, remote) == AuthDecision::Allow;
                let live = guard.check_ticket(&ticket) == PolicyDecision::Allow;
                assert_eq!((authorized, live), (expected, expected), "app {app}");
            }
            let untouched = guard_of(app);
            untouched.apply(envelope(now, 3, None, None))?;
            assert!(matches!(
                untouched.authorize(&ticket, remote),
                AuthDecision::Deny { .. }
            ));
        }
        Ok(())
    }

    #[test]
    fn linked_app_ticket_is_refused_in_the_wrong_role() -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let ticket = sign(linked_payload(now));
        let p = &ticket.payload;
        for (app, remote) in [
            (1, p.initiator_pk),
            (2, p.responder_pk),
            (3, p.initiator_pk),
            (3, p.responder_pk),
        ] {
            let guard = guard_of(app);
            guard.apply(envelope(now, 3, None, None))?;
            guard.accept_linked_apps([1, 2]);
            assert!(
                matches!(guard.authorize(&ticket, remote), AuthDecision::Deny { .. }),
                "app {app}"
            );
        }
        Ok(())
    }

    type Side = (NativeEndpoint, NativeSession, Arc<CommunityGuard>);

    /// An initiator of app 1 and a responder of app 2 that accept each other.
    async fn linked_session() -> Result<[Side; 2], Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let [near, far] = [1, 2].map(|app| Arc::new(guard_of(app)));
        for guard in [&near, &far] {
            guard.apply(envelope(now, 3, None, None))?;
            guard.accept_linked_apps([1, 2]);
        }
        let (client, initiator_pk) = endpoint(1, &near)?;
        let (server, responder_pk) = endpoint(2, &far)?;
        let ticket = sign(TicketPayload {
            initiator_pk,
            responder_pk,
            ..linked_payload(now)
        });
        let address = server.local_addr()?;
        let (initiator, responder) = tokio::try_join!(
            client.connect(address, responder_pk, ticket),
            server.accept()
        )?;
        Ok([(client, initiator, near), (server, responder, far)])
    }

    fn is_refused(session: &NativeSession) -> bool {
        matches!(
            session.ticket(),
            Err(NativeError::Path(PathError::AuthorizationDenied { .. }))
        )
    }

    #[tokio::test]
    async fn revoking_either_app_cuts_a_linked_session() -> Result<(), Box<dyn std::error::Error>> {
        for (revoked, at_initiator) in [(1, true), (1, false), (2, true), (2, false)] {
            let [near, far] = linked_session().await?;
            // Only one side learns of the revocation, so the other cannot end the session.
            let (_, session, guard) = if at_initiator { &near } else { &far };
            session.ticket()?;
            guard.apply(envelope(
                unix_time()?,
                4,
                Some(3),
                Some(PolicyTarget::AppId(revoked)),
            ))?;
            assert!(
                is_refused(session),
                "app {revoked}, at the initiator: {at_initiator}"
            );
        }
        Ok(())
    }

    #[tokio::test]
    async fn removing_a_linked_app_ends_its_sessions() -> Result<(), Box<dyn std::error::Error>> {
        for at_initiator in [true, false] {
            let [near, far] = linked_session().await?;
            // Only one side changes its list, so the other cannot end the session.
            let (_, session, guard) = if at_initiator { &near } else { &far };
            session.ticket()?;
            guard.accept_linked_apps([]);
            assert!(is_refused(session), "at the initiator: {at_initiator}");
        }
        Ok(())
    }

    #[test]
    fn assist_ticket_is_admitted_for_both_parties() -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let guard = guard();
        guard.apply(envelope(now, 3, None, None))?;
        for payload in [
            assist_payload(now)?,
            relayed(assist_payload(now)?, MAX_ASSIST_RELAY_BYTES),
        ] {
            let ticket = sign(TicketPayload {
                ticket_id: TicketId([if payload.relay_quota_bytes == 0 { 1 } else { 2 }; 16]),
                ..payload
            });
            for remote in [ticket.payload.initiator_pk, ticket.payload.responder_pk] {
                assert_eq!(guard.authorize(&ticket, remote), AuthDecision::Allow);
            }
            assert_eq!(guard.check_ticket(&ticket), PolicyDecision::Allow);
            assert!(matches!(
                guard.authorize(&ticket, PeerId([5; 32])),
                AuthDecision::Deny { .. }
            ));
        }
        Ok(())
    }

    #[test]
    fn assist_ticket_needs_its_own_scope_claims_and_a_small_relay_quota()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let guard = guard();
        guard.apply(envelope(now, 3, None, None))?;
        let assist = assist_payload(now)?;
        let claims = assist.app_claims.as_slice();
        let with_claims = |app_claims: Vec<u8>| -> Result<_, ProtoError> {
            Ok(TicketPayload {
                app_claims,
                ..assist_payload(now)?
            })
        };
        let (version, rest) = claims.split_first().ok_or("empty claims")?;
        let (_, resource) = rest.split_first().ok_or("short claims")?;
        let unassigned = [&[*version, 3][..], resource].concat();
        let no_resource = [&[*version, 1][..], &[0; 32]].concat();
        let short = claims.split_last().ok_or("empty claims")?.1.to_vec();
        let long = [claims, &[0]].concat();
        for (case, refused) in [
            (
                "names content",
                TicketPayload {
                    binding: Some(BINDING),
                    ..assist_payload(now)?
                },
            ),
            (
                "P2SP without content",
                TicketPayload {
                    app_scope: AppScope::P2SP,
                    app_claims: Vec::new(),
                    ..assist_payload(now)?
                },
            ),
            (
                "P2SP with the claims of ASSIST",
                TicketPayload {
                    app_scope: AppScope::P2SP,
                    binding: Some(BINDING),
                    ..assist_payload(now)?
                },
            ),
            (
                "claims of ASSIST in another scope",
                TicketPayload {
                    app_scope: AppScope::MESH,
                    ..assist_payload(now)?
                },
            ),
            ("no claims", with_claims(Vec::new())?),
            ("claims of a linked app", with_claims(vec![1, 0, 0, 0, 2])?),
            ("unassigned kind", with_claims(unassigned)?),
            ("no resource", with_claims(no_resource)?),
            ("short claims", with_claims(short)?),
            ("long claims", with_claims(long)?),
            (
                "relay quota for payload",
                relayed(
                    assist_payload(now)?,
                    MAX_ASSIST_RELAY_BYTES.saturating_add(1),
                ),
            ),
        ] {
            let ticket = sign(refused);
            let remote = ticket.payload.initiator_pk;
            assert!(
                matches!(guard.authorize(&ticket, remote), AuthDecision::Deny { .. }),
                "{case}"
            );
            assert!(
                matches!(guard.check_ticket(&ticket), PolicyDecision::Deny { .. }),
                "{case}"
            );
        }
        Ok(())
    }

    #[test]
    fn device_link_ticket_is_admitted_whatever_its_claims_and_relay_quota()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let guard = guard();
        guard.apply(envelope(now, 3, None, None))?;
        for payload in [
            link_payload(now),
            TicketPayload {
                app_claims: vec![0xFF; 256],
                ..link_payload(now)
            },
            relayed(link_payload(now), 1 << 30),
        ] {
            let ticket = sign(payload);
            for remote in [ticket.payload.initiator_pk, ticket.payload.responder_pk] {
                assert_eq!(guard.authorize(&ticket, remote), AuthDecision::Allow);
            }
            assert_eq!(guard.check_ticket(&ticket), PolicyDecision::Allow);
            assert!(matches!(
                guard.authorize(&ticket, PeerId([5; 32])),
                AuthDecision::Deny { .. }
            ));
        }
        let bound = sign(TicketPayload {
            binding: Some(BINDING),
            ..link_payload(now)
        });
        assert!(matches!(
            guard.authorize(&bound, bound.payload.initiator_pk),
            AuthDecision::Deny { .. }
        ));
        assert!(matches!(
            guard.check_ticket(&bound),
            PolicyDecision::Deny { .. }
        ));
        Ok(())
    }

    #[test]
    fn own_device_ticket_of_another_app_is_refused_even_if_linked()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let foreign = guard_of(2);
        foreign.apply(envelope(now, 3, None, None))?;
        foreign.accept_linked_apps([1]);
        for payload in [assist_payload(now)?, link_payload(now)] {
            let ticket = sign(payload);
            let scope = ticket.payload.app_scope;
            for remote in [ticket.payload.initiator_pk, ticket.payload.responder_pk] {
                assert!(
                    matches!(
                        foreign.authorize(&ticket, remote),
                        AuthDecision::Deny { .. }
                    ),
                    "{scope:?}"
                );
            }
            assert!(
                matches!(foreign.check_ticket(&ticket), PolicyDecision::Deny { .. }),
                "{scope:?}"
            );
        }
        Ok(())
    }

    /// Two devices of app 1, each with a guard of its own, and a ticket of theirs.
    struct Devices {
        client: (NativeEndpoint, Arc<CommunityGuard>),
        server: NativeEndpoint,
        ticket: SignedTicket,
    }

    impl Devices {
        fn new(payload: TicketPayload) -> Result<Self, Box<dyn std::error::Error>> {
            let [near, far] = [Arc::new(guard()), Arc::new(guard())];
            for guard in [&near, &far] {
                guard.apply(envelope(payload.issued_at, 3, None, None))?;
            }
            let (client, initiator_pk) = endpoint(1, &near)?;
            let (server, responder_pk) = endpoint(2, &far)?;
            let ticket = sign(TicketPayload {
                initiator_pk,
                responder_pk,
                ..payload
            });
            Ok(Self {
                client: (client, near),
                server,
                ticket,
            })
        }

        async fn connect(&self) -> Result<[NativeSession; 2], Box<dyn std::error::Error>> {
            let (client, _) = &self.client;
            let responder = self.ticket.payload.responder_pk;
            let address = self.server.local_addr()?;
            let connecting = async {
                tokio::try_join!(
                    client.connect(address, responder, self.ticket.clone()),
                    self.server.accept()
                )
            };
            Ok(Box::pin(timeout(LIMIT, connecting)).await??.into())
        }
    }

    #[tokio::test]
    async fn a_device_link_carries_host_data_in_several_sessions_of_one_ticket()
    -> Result<(), Box<dyn std::error::Error>> {
        let devices = Devices::new(link_payload(unix_time()?))?;
        let sessions = [devices.connect().await?, devices.connect().await?];
        for [near, far] in &sessions {
            for (from, to) in [(near, far), (far, near)] {
                let mut asking = from.open_bi().await?;
                asking.write_all(b"request").await?;
                asking.finish()?;
                let mut answering = timeout(LIMIT, to.accept_bi()).await??;
                let request = timeout(LIMIT, answering.read_to_end(64)).await??;
                assert_eq!(request, b"request");
                answering.write_all(b"reply").await?;
                answering.finish()?;
                let reply = timeout(LIMIT, asking.read_to_end(64)).await??;
                assert_eq!(reply, b"reply");
                from.send_datagram(Bytes::from_static(b"datagram"))?;
                let datagram = timeout(LIMIT, to.read_datagram()).await??;
                assert_eq!(datagram.as_ref(), b"datagram");
                // Nothing here is claimed or has a receipt.
                assert!(from.content().is_err() && from.assist().is_err());
            }
        }
        Ok(())
    }

    #[tokio::test]
    async fn a_live_revocation_ends_the_sessions_of_own_devices()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        for payload in [assist_payload(now)?, link_payload(now)] {
            for target in [
                PolicyTarget::Ticket(payload.ticket_id),
                PolicyTarget::Peer(Identity::from_seed([1; 32])?.peer_id()),
                PolicyTarget::Peer(Identity::from_seed([2; 32])?.peer_id()),
                PolicyTarget::AppId(payload.app_id),
                PolicyTarget::SigningKeyId("issuer".into()),
                PolicyTarget::GlobalKillSwitch,
            ] {
                let case = format!("{:?}, {target:?}", payload.app_scope);
                let devices = Devices::new(payload.clone())?;
                let [near, far] = devices.connect().await?;
                near.ticket()?;
                // Only this side learns of the revocation. The other one sees the session end.
                let (_, guard) = &devices.client;
                guard.apply(envelope(unix_time()?, 4, Some(3), Some(target)))?;
                assert!(is_refused(&near), "{case}");
                let ending = async {
                    while far.ticket().is_ok() {
                        sleep(Duration::from_millis(1)).await;
                    }
                };
                timeout(LIMIT, ending).await.map_err(|_| case)?;
            }
        }
        Ok(())
    }

    #[test]
    fn pinned_keys_claims_identity_and_epoch_gate_both_checks()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        let mut ticket = sign(payload(now));
        let peer = ticket.payload.initiator_pk;
        assert!(matches!(
            guard.watch(BINDING),
            Err(PolicyError::PolicyUnavailable)
        ));
        assert!(matches!(
            guard.authorize(&ticket, peer),
            AuthDecision::Deny { .. }
        ));
        let revision = envelope(now, 3, None, None).revision;
        let wrong_id = PolicyEnvelope::sign(revision, vec![], "other".into(), &governance());
        assert_eq!(guard.apply(wrong_id), Err(PolicyError::Unauthorized));
        let wrong_key = PolicyEnvelope::sign(revision, vec![], "gov".into(), &issuer());
        assert_eq!(
            guard.apply(wrong_key),
            Err(PolicyError::Proto(ProtoError::InvalidSignature))
        );
        guard.apply(envelope(now, 3, None, None))?;
        assert_eq!(guard.authorize(&ticket, peer), AuthDecision::Allow);
        assert!(matches!(
            guard.authorize(&ticket, PeerId([5; 32])),
            AuthDecision::Deny { .. }
        ));
        assert_eq!(guard.check_ticket(&ticket), PolicyDecision::Allow);
        // A cached ID and signature cannot attest to a changed signed field.
        ticket.payload.punch_budget = 6;
        assert!(matches!(
            guard.check_ticket(&ticket),
            PolicyDecision::Deny { .. }
        ));

        let future = sign(TicketPayload {
            policy_epoch: 4,
            ..payload(now)
        });
        for invalid in [
            SignedTicket::sign("other".into(), payload(now), &issuer()),
            SignedTicket::sign("issuer".into(), payload(now), &governance()),
            sign(TicketPayload {
                app_id: 2,
                ..payload(now)
            }),
            sign(TicketPayload {
                app_scope: AppScope::MESH,
                binding: None,
                ..payload(now)
            }),
            sign(TicketPayload {
                app_claims: vec![1],
                ..payload(now)
            }),
            sign(TicketPayload {
                binding: None,
                ..payload(now)
            }),
            sign(TicketPayload {
                policy_epoch: 1,
                ..payload(now)
            }),
            sign(TicketPayload {
                issued_at: now.saturating_sub(60),
                expires_at: now,
                ..payload(now)
            }),
        ]
        .iter()
        .chain(std::iter::once(&future))
        {
            assert!(matches!(
                guard.authorize(invalid, peer),
                AuthDecision::Deny { .. }
            ));
            assert!(matches!(
                guard.check_ticket(invalid),
                PolicyDecision::Deny { .. }
            ));
        }
        guard.apply(envelope(now, 4, Some(3), None))?;
        assert_eq!(guard.authorize(&future, peer), AuthDecision::Allow);
        Ok(())
    }

    #[test]
    fn admission_reports_the_revoked_target_only_for_an_authentic_ticket()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        for (target, revoked) in [
            (
                PolicyTarget::Content(BINDING.content_id),
                AppErrorCode::ContentRevoked,
            ),
            (
                PolicyTarget::Mapping(BINDING.mapping_id),
                AppErrorCode::MappingRevoked,
            ),
            (
                PolicyTarget::Peer(payload(now).responder_pk),
                AppErrorCode::PolicyDenied,
            ),
        ] {
            let guard = guard();
            guard.apply(envelope(now, 3, None, Some(target)))?;
            let ticket = sign(payload(now));
            let denied = |ticket: &SignedTicket, presented| match guard.authorize(ticket, presented)
            {
                AuthDecision::Deny {
                    code,
                    ticket_verified,
                    ..
                } => Some((code, ticket_verified)),
                AuthDecision::Allow => None,
            };
            let peer = ticket.payload.initiator_pk;
            assert_eq!(denied(&ticket, peer), Some((revoked, true)));
            let forged = SignedTicket::sign("issuer".into(), payload(now), &governance());
            for (ticket, presented) in [(&forged, peer), (&ticket, PeerId([5; 32]))] {
                assert_eq!(
                    denied(ticket, presented),
                    Some((AppErrorCode::PolicyDenied, false))
                );
            }
        }
        Ok(())
    }

    #[test]
    fn revoked_mapping_stays_blocked_for_idle_watch_only() -> Result<(), Box<dyn std::error::Error>>
    {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let watch = guard.watch(BINDING)?;
        let other = ContentBinding {
            mapping_id: [8; 16],
            ..BINDING
        };
        let sibling = guard.watch(other)?;
        let ticket = sign(payload(now));
        assert_eq!(watch.check_ticket(&ticket), PolicyDecision::Allow);
        assert!(matches!(
            sibling.check_ticket(&ticket),
            PolicyDecision::Deny { .. }
        ));
        guard.apply(envelope(
            now,
            4,
            None,
            Some(PolicyTarget::Mapping(BINDING.mapping_id)),
        ))?;
        let denied = PolicyDecision::Deny {
            code: AppErrorCode::MappingRevoked,
            reason: "restricted by reviewer".into(),
        };
        assert_eq!(guard.check_ticket(&ticket), denied);
        assert_eq!(guard.check_binding(&other), PolicyDecision::Allow);
        guard.apply(envelope(now, 5, None, None))?;
        assert_eq!(watch.check_binding(&BINDING), denied);
        assert_eq!(watch.check_content(&BINDING.content_id), denied);
        assert_eq!(watch.check_ticket(&ticket), denied);
        assert_eq!(sibling.check_binding(&other), PolicyDecision::Allow);
        let fresh = guard.watch(BINDING)?;
        assert_eq!(fresh.check_binding(&BINDING), PolicyDecision::Allow);
        guard.apply(envelope(
            now,
            6,
            Some(5),
            Some(PolicyTarget::Content(BINDING.content_id)),
        ))?;
        for blocked in [&fresh, &sibling] {
            assert!(matches!(
                blocked.check_content(&BINDING.content_id),
                PolicyDecision::Deny {
                    code: AppErrorCode::ContentRevoked,
                    ..
                }
            ));
        }
        assert_eq!(watch.check_binding(&BINDING), denied);
        Ok(())
    }

    #[test]
    fn signed_gap_and_partition_retire_even_unpolled_tasks()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let watch = guard.watch(BINDING)?;
        let mut forged = envelope(now, 5, Some(4), None);
        forged.signature = [0; 64];
        assert_eq!(
            guard.apply(forged),
            Err(PolicyError::Proto(ProtoError::InvalidSignature))
        );
        assert_eq!(watch.check_binding(&BINDING), PolicyDecision::Allow);
        assert_eq!(
            guard.apply(envelope(now, 5, Some(4), None)),
            Err(PolicyError::PolicyGap)
        );
        assert!(matches!(
            guard.watch(BINDING),
            Err(PolicyError::PolicyUnavailable)
        ));
        guard.apply(envelope(now, 5, None, None))?;
        assert!(matches!(
            watch.check_binding(&BINDING),
            PolicyDecision::Deny { .. }
        ));
        let next = guard.watch(BINDING)?;
        let cutoff = now.checked_add(60).ok_or("time overflow")?;
        // Exercise an exact deadline without sleeping or racing a one-second timer.
        {
            let mut state = guard.0.state.write().map_err(|_| "policy lock poisoned")?;
            assert_eq!(
                state.policy.ensure_current(cutoff),
                Err(PolicyError::PolicyUnavailable)
            );
            state.apply(&guard.0, envelope(cutoff, 6, None, None), cutoff)?;
            state.policy.ensure_current(cutoff)?;
        }
        assert_eq!(
            next.registration.denied.get(),
            Some(&PolicyError::PolicyUnavailable)
        );
        Ok(())
    }

    #[test]
    fn both_relay_routes_obey_live_peer_revocations() -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let relay = PeerId([5; 32]);
        let rv = sign(TicketPayload {
            relay_target: RelayTarget::Rv { rv_id: "rv".into() },
            flags: TicketFlags::ALLOW_RELAY_DATA,
            relay_instance: [1; 16],
            relay_quota_bytes: 8192,
            ..payload(now)
        });
        let member = sign(TicketPayload {
            ticket_id: TicketId([2; 16]),
            relay_target: RelayTarget::Peer {
                relay_pk: relay,
                static_endpoints: vec!["192.0.2.1:443".parse()?],
            },
            flags: TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY),
            relay_instance: [2; 16],
            relay_quota_bytes: 8192,
            ..payload(now)
        });
        for ticket in [&rv, &member] {
            assert_eq!(
                guard.authorize(ticket, ticket.payload.responder_pk),
                AuthDecision::Allow
            );
        }
        guard.apply(envelope(now, 4, None, Some(PolicyTarget::Peer(relay))))?;
        assert!(matches!(
            guard.check_ticket(&member),
            PolicyDecision::Deny { .. }
        ));
        assert_eq!(guard.check_ticket(&rv), PolicyDecision::Allow);
        guard.apply(envelope(
            now,
            5,
            Some(4),
            Some(PolicyTarget::Peer(rv.payload.responder_pk)),
        ))?;
        assert!(matches!(
            guard.check_ticket(&rv),
            PolicyDecision::Deny { .. }
        ));
        Ok(())
    }

    #[test]
    fn clock_rollback_is_temporary_and_a_newer_snapshot_recovers()
    -> Result<(), Box<dyn std::error::Error>> {
        let clock = Clock::default();
        assert_eq!(clock.sample(|| Ok(100))?, 100);
        // A small step back is judged at the latest time seen, which it does not move.
        assert_eq!(clock.sample(|| Ok(99))?, 100);
        assert_eq!(clock.sample(|| Ok(95))?, 100);
        assert_eq!(clock.sample(|| Ok(94)), Err(PolicyError::PolicyUnavailable));
        assert_eq!(
            clock.sample(|| Err(PolicyError::PolicyUnavailable)),
            Err(PolicyError::PolicyUnavailable)
        );
        assert_eq!(clock.sample(|| Ok(100))?, 100);
        assert_eq!(clock.sample(|| Ok(101))?, 101);

        let guard = guard();
        let now = unix_time()?;
        guard
            .0
            .clock
            .0
            .store(now.saturating_add(1000), Ordering::Release);
        assert_eq!(
            guard.check_binding(&BINDING),
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: PolicyError::PolicyUnavailable.to_string(),
            }
        );
        guard.apply(envelope(now, 3, None, None))?;
        assert_eq!(guard.check_binding(&BINDING), PolicyDecision::Allow);
        Ok(())
    }

    #[test]
    fn small_clock_rollback_does_not_revive_an_expired_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now.saturating_sub(57), 3, None, None))?;
        assert_eq!(guard.check_binding(&BINDING), PolicyDecision::Allow);
        // The guard has already read the exact policy deadline, 3 s ahead of the clock.
        guard
            .0
            .clock
            .0
            .store(now.saturating_add(3), Ordering::Release);
        assert!(matches!(
            guard.check_binding(&BINDING),
            PolicyDecision::Deny { .. }
        ));
        Ok(())
    }

    #[test]
    fn an_admitted_ticket_survives_a_small_rollback_behind_its_issue_time()
    -> Result<(), Box<dyn std::error::Error>> {
        let now = unix_time()?;
        let community = guard();
        community.apply(envelope(now, 3, None, None))?;
        let admit = |clock| -> Result<_, Box<dyn std::error::Error>> {
            let ticket = sign(payload(now));
            let peers = crate::PeerPair {
                initiator: ticket.payload.initiator_pk,
                responder: ticket.payload.responder_pk,
                remote: ticket.payload.initiator_pk,
            };
            let version = ticket.payload.version;
            Ok(crate::SessionAuthorization::authorize(
                ticket,
                peers,
                crate::ProtocolVersion::negotiate(&[version], version)?,
                2,
                clock,
                &community,
                &community,
            )?)
        };
        // Admission itself stays strict.
        assert!(admit(now.saturating_sub(1)).is_err());
        let lease = admit(now)?;
        for (clock, valid) in [
            (now.saturating_sub(5), true),
            (now.saturating_sub(6), false),
            (lease.expires_at().saturating_sub(1), true),
            (lease.expires_at(), false),
        ] {
            assert_eq!(lease.check(clock, &community).is_ok(), valid, "{clock}");
        }
        Ok(())
    }

    #[tokio::test]
    async fn small_clock_rollback_does_not_end_a_session() -> Result<(), Box<dyn std::error::Error>>
    {
        let now = unix_time()?;
        let community = Arc::new(guard());
        community.apply(envelope(now, 3, None, None))?;
        let (client, initiator_pk) = endpoint(1, &community)?;
        let (server, responder_pk) = endpoint(2, &community)?;
        let ticket = sign(TicketPayload {
            initiator_pk,
            responder_pk,
            ..payload(now)
        });
        let address = server.local_addr()?;
        let (session, _peer) = tokio::try_join!(
            client.connect(address, responder_pk, ticket),
            server.accept()
        )?;
        // The guard has read a time that the clock only reaches again in 4 s.
        community
            .0
            .clock
            .0
            .store(unix_time()?.saturating_add(4), Ordering::Release);
        session.ticket()?;
        Ok(())
    }

    #[test]
    fn rejected_envelopes_during_a_clock_rollback_do_not_retire_tasks()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let watch = guard.watch(BINDING)?;
        let mut forged = envelope(now, 4, Some(3), None);
        forged.signature = [0; 64];
        // One second before the snapshot was issued, while the clock floor is at `now`.
        let behind = now.saturating_sub(1);
        {
            let mut state = guard.0.state.write().map_err(|_| "policy lock poisoned")?;
            assert_eq!(
                state.apply(&guard.0, forged, behind),
                Err(PolicyError::Proto(ProtoError::InvalidSignature))
            );
            assert!(matches!(
                state.apply(&guard.0, envelope(now, 3, None, None), behind),
                Err(PolicyError::StalePolicyEnvelope { .. })
            ));
        }
        assert_eq!(watch.check_binding(&BINDING), PolicyDecision::Allow);
        Ok(())
    }

    #[test]
    fn clock_rollback_cannot_revive_a_task_whose_policy_expired()
    -> Result<(), Box<dyn std::error::Error>> {
        let guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let watch = guard.watch(BINDING)?;
        // The guard has already read a time at the exact policy deadline.
        guard
            .0
            .clock
            .0
            .store(now.saturating_add(60), Ordering::Release);
        guard.apply(envelope(now, 4, None, None))?;
        assert_eq!(guard.check_binding(&BINDING), PolicyDecision::Allow);
        assert_eq!(
            watch.check_binding(&BINDING),
            PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: PolicyError::PolicyUnavailable.to_string(),
            }
        );
        Ok(())
    }

    fn numbered(now: i64, number: u32) -> TicketPayload {
        let mut id = [0; 16];
        if let Some(head) = id.first_chunk_mut() {
            *head = number.to_be_bytes();
        }
        TicketPayload {
            ticket_id: TicketId(id),
            ..payload(now)
        }
    }

    #[test]
    fn every_live_ticket_of_a_busy_host_is_verified_once() -> Result<(), Box<dyn std::error::Error>>
    {
        let mut guard = guard();
        let now = unix_time()?;
        guard.apply(envelope(now, 3, None, None))?;
        let tickets: Vec<_> = (0..2000)
            .map(|number| sign(numbered(now, number)))
            .collect();
        for ticket in &tickets {
            assert_eq!(guard.check_ticket(ticket), PolicyDecision::Allow);
        }
        // From here on no signature of the issuer passes, so a second check would refuse.
        let community = Arc::get_mut(&mut guard.0).ok_or("the guard is shared")?;
        community.issuer = governance().verifying_key();
        for _ in 0..3 {
            for ticket in &tickets {
                assert_eq!(guard.check_ticket(ticket), PolicyDecision::Allow);
            }
        }
        assert!(matches!(
            guard.check_ticket(&sign(numbered(now, 2000))),
            PolicyDecision::Deny { .. }
        ));
        Ok(())
    }

    #[test]
    fn verified_tickets_leave_when_they_expire_or_the_oldest_make_room()
    -> Result<(), Box<dyn std::error::Error>> {
        // Nothing here checks the signature.
        let ticket = |number, expires_at| SignedTicket {
            key_id: "issuer".into(),
            payload: TicketPayload {
                expires_at,
                ..numbered(0, number)
            },
            signature: [0; 64],
        };
        let limit = u32::try_from(MAX_VERIFIED)?;
        let mut verified = VerifiedTickets::default();
        for number in 0..limit {
            verified.remember(&ticket(number, 100), 0);
        }
        assert!(verified.contains(&ticket(0, 100)));
        verified.remember(&ticket(limit, 200), 0);
        assert_eq!(verified.tickets.len(), MAX_VERIFIED);
        assert!(!verified.contains(&ticket(0, 100)));
        for kept in [ticket(1, 100), ticket(limit, 200)] {
            assert!(verified.contains(&kept));
        }
        // Another ticket with a known ID takes the place of the first one.
        verified.remember(&ticket(limit, 300), 0);
        assert!(!verified.contains(&ticket(limit, 200)));
        assert_eq!(verified.order.len(), verified.tickets.len());
        // All but that one have expired.
        verified.remember(&ticket(0, 300), 100);
        assert_eq!((verified.tickets.len(), verified.order.len()), (2, 2));
        for kept in [ticket(limit, 300), ticket(0, 300)] {
            assert!(verified.contains(&kept));
        }
        Ok(())
    }
}
