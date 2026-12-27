//! Deterministic, I/O-free issuer for a trusted community host. One instance owns
//! the active grants for a signing domain; the host owns the catalog. Serialize
//! writes, persist the catalog, issued tickets and revision floors in the host. Never
//! reuse mapping or ticket IDs, or roll back the policy high-water mark.

use std::collections::{BTreeSet, HashMap, HashSet};

use bytes::Bytes;
use ed25519_dalek::SigningKey;

use crate::admission::Trust;
use crate::assist::AssistClaims;
use crate::control::{PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry};
use crate::registry::AppScope;
use crate::revocation::{MAX_POLICY_LEASE_SECS, MAX_REVOKED_TARGETS, PolicyError, PolicyState};
use crate::ticket::{
    AuditTraceId, ContentBinding, MAX_ASSIST_RELAY_BYTES, MAX_LINK_CLAIMS_BYTES, PROTOCOL_VERSION,
    PeerId, RelayTarget, SignedTicket, TicketFlags, TicketId, TicketPayload, p2sp_claims,
};
use crate::{AppErrorCode, ProtoError};

mod classification;
mod matching;

pub use classification::{Classification, Enrollment, FileClass, Review, SourceKind};
pub use matching::{Connectivity, Offer, Selection};

#[derive(Debug, thiserror::Error)]
pub enum GovernanceError {
    #[error("missing independent, complete file classification")]
    Unclassified,
    #[error("classification, resource or immutable content evidence conflicts")]
    ConflictingEvidence,
    #[error("resource, participant or transport is not eligible for community exchange")]
    Ineligible,
    #[error("a successful publication of a fresh policy revision is required")]
    SnapshotRequired,
    #[error("an active ticket already has this ID")]
    Duplicate,
    #[error("the grant ledger or the policy target budget is full")]
    Capacity,
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Protocol(#[from] ProtoError),
}

/// Two different apps whose operators agreed that their users may help each other. The
/// order of the apps does not matter, and links are not transitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppLink {
    lower: u32,
    higher: u32,
}

impl AppLink {
    /// `None` for equal IDs, which need no link, and for the invalid ID 0.
    pub fn new(a: u32, b: u32) -> Option<Self> {
        (a != b && a != 0 && b != 0).then(|| Self {
            lower: a.min(b),
            higher: a.max(b),
        })
    }
}

/// Complete ruleset, not a patch. Resolve private business keys (account, region,
/// domain) to their peer/app/mapping targets before publishing. Never send a URL
/// or file name to a peer, observer or forwarding service.
///
/// The issuer applies the category rules (`denied_classes`, `denied_sources`,
/// `max_file_bytes` and `verified_only`) to every admission, and `linked_apps` to every
/// selection and issuance. Endpoints learn of them only as targets for the live grants
/// they deny.
#[derive(Debug, Default)]
pub struct Rules {
    pub denied_classes: HashSet<FileClass>,
    pub denied_sources: HashSet<SourceKind>,
    pub max_file_bytes: Option<u64>,
    /// Classes for which [`Trust::CommunityAttested`] is not enough. The rule denies the
    /// mapping, so a mirror with verified evidence for the same content stays usable.
    pub verified_only: HashSet<FileClass>,
    /// Apps whose users may be paired with each other. Users of one app need no link.
    pub linked_apps: BTreeSet<AppLink>,
    /// Always published as given, and counted in full against the target budget whatever
    /// `min_policy_epoch` is. Must include every mapping and content that the host
    /// withdrew while a ticket issued from an earlier read may still be valid. See the
    /// host contract on [`Directory`].
    pub revoked: BTreeSet<PolicyTarget>,
    /// Default downloads need no relay allocation. Enabling this still requires an
    /// explicit, separately approved target, activation and positive byte budget.
    pub allow_relay: bool,
}

impl Rules {
    /// The target that enforces the category rule this enrollment breaks, if any, and
    /// the code endpoints report for it. A denied content covers its mappings.
    fn denial(&self, enrollment: &Enrollment) -> Option<(PolicyTarget, AppErrorCode)> {
        let finding = enrollment.classification();
        let includes_any =
            |classes: &HashSet<FileClass>| classes.iter().any(|&class| finding.includes(class));
        let id = finding.content_id();
        if self.max_file_bytes.is_some_and(|max| id.total_bytes > max)
            || includes_any(&self.denied_classes)
        {
            return Some((PolicyTarget::Content(id), AppErrorCode::ContentRevoked));
        }
        if self.denied_sources.contains(&enrollment.source())
            || (enrollment.trust() != Trust::Verified && includes_any(&self.verified_only))
        {
            let id = enrollment.binding().mapping_id;
            return Some((PolicyTarget::Mapping(id), AppErrorCode::MappingRevoked));
        }
        None
    }

    /// Whether users of these apps may be paired. Whether an app is revoked is a separate
    /// question.
    fn pairs(&self, a: u32, b: u32) -> bool {
        a == b || AppLink::new(a, b).is_some_and(|link| self.linked_apps.contains(&link))
    }
}

/// Identity authenticated by the host, after account, geography and quota checks.
/// Used for lookup and announcement as well as issuance. A peer advertisement is
/// never evidence of another participant's identity or consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Participant {
    pub app_id: u32,
    pub peer: PeerId,
    /// From the host's current review of the mapping, not from the peer.
    pub enrollment: Enrollment,
    pub consent: bool,
}

/// Issuer-selected transport capabilities, not client-supplied claims.
#[derive(Debug)]
pub enum Route {
    Direct,
    Relay {
        target: RelayTarget,
        instance: [u8; 16],
        quota_bytes: u64,
        /// Also let the holders reach an RV through its `WebSocket` tunnel, for networks
        /// without UDP. A member relay has no tunnel.
        tunnel: bool,
    },
}

/// The ticket carries the initiator's app ID. If the responder uses another app, which
/// needs a link in the published [`Rules`], the claims of the ticket name it.
#[derive(Debug)]
pub struct Grant {
    pub initiator: Participant,
    pub responder: Participant,
    pub ticket_id: TicketId,
    /// A new one for each match. To renew a ticket, pass the trace ID of the ticket it
    /// replaces, because endpoints refuse a renewal with another one. One trace allows one
    /// transfer, so a match under a used trace ID gets a ticket that no endpoint accepts.
    pub audit_trace_id: AuditTraceId,
    pub lifetime_secs: u16,
    pub punch_budget: u16,
    /// The parties may replace this ticket by a later one of the same scope without
    /// interrupting the session. Each replacement is a new grant and passes every check.
    pub renewable: bool,
    pub route: Route,
}

impl Grant {
    fn payload(
        self,
        now: i64,
        epoch: u64,
        rules: &Rules,
    ) -> Result<TicketPayload, GovernanceError> {
        let binding = self.initiator.enrollment.binding();
        if !rules.pairs(self.initiator.app_id, self.responder.app_id)
            || binding != self.responder.enrollment.binding()
            || self.ticket_id.0 == [0; 16]
            || self.audit_trace_id.0 == [0; 16]
        {
            return Err(GovernanceError::Ineligible);
        }
        if self.initiator.enrollment != self.responder.enrollment {
            return Err(GovernanceError::ConflictingEvidence);
        }
        Terms {
            app_id: self.initiator.app_id,
            initiator: self.initiator.peer,
            responder: self.responder.peer,
            ticket_id: self.ticket_id,
            audit_trace_id: self.audit_trace_id,
            lifetime_secs: self.lifetime_secs,
            punch_budget: self.punch_budget,
            renewable: self.renewable,
            route: self.route,
            app_scope: AppScope::P2SP,
            binding: Some(binding),
            app_claims: p2sp_claims(self.initiator.app_id, self.responder.app_id),
        }
        .payload(now, epoch, rules)
    }
}

/// Lets one device fetch from an origin with the help of another. It names no mapping and no
/// verified content, so no enrollment is involved. The host must have authenticated both peers
/// and have their consent to this use. The kind in `claims` must state whether they are devices
/// of one user: the endpoints rely on it to decide how far to trust each other.
#[derive(Debug)]
pub struct AssistGrant {
    /// The app of both devices.
    pub initiator_app: u32,
    /// The device that requests blocks.
    pub initiator_peer: PeerId,
    /// The device that fetches them from the origin.
    pub responder_peer: PeerId,
    pub ticket_id: TicketId,
    /// As [`Grant::audit_trace_id`].
    pub audit_trace_id: AuditTraceId,
    pub lifetime_secs: u16,
    pub punch_budget: u16,
    /// As [`Grant::renewable`]. A replacement must carry the same claims.
    pub renewable: bool,
    /// A relay serves only the handshake and coordinated punching, so its quota is at most
    /// [`MAX_ASSIST_RELAY_BYTES`].
    pub route: Route,
    pub claims: AssistClaims,
}

impl AssistGrant {
    fn payload(
        self,
        now: i64,
        epoch: u64,
        rules: &Rules,
    ) -> Result<TicketPayload, GovernanceError> {
        let over_quota = matches!(
            self.route,
            Route::Relay { quota_bytes, .. } if quota_bytes > MAX_ASSIST_RELAY_BYTES
        );
        if over_quota {
            return Err(GovernanceError::Ineligible);
        }
        Terms {
            app_id: self.initiator_app,
            initiator: self.initiator_peer,
            responder: self.responder_peer,
            ticket_id: self.ticket_id,
            audit_trace_id: self.audit_trace_id,
            lifetime_secs: self.lifetime_secs,
            punch_budget: self.punch_budget,
            renewable: self.renewable,
            route: self.route,
            app_scope: AppScope::ASSIST,
            binding: None,
            app_claims: self.claims.encode().to_vec(),
        }
        .named()?
        .payload(now, epoch, rules)
    }
}

/// Lets two devices of one user exchange whatever their host wants, over raw streams and
/// datagrams. The host must have authenticated both peers as devices of the same user that
/// consent to this use. Never grant this to strangers, because nobody can audit an
/// unrestricted channel.
#[derive(Debug)]
pub struct LinkGrant {
    /// The app of both devices.
    pub app: u32,
    pub initiator_peer: PeerId,
    pub responder_peer: PeerId,
    pub ticket_id: TicketId,
    /// A new one for each match. To renew a ticket, pass the trace ID of the ticket it
    /// replaces, because endpoints refuse a renewal with another one.
    pub audit_trace_id: AuditTraceId,
    pub lifetime_secs: u16,
    pub punch_budget: u16,
    /// As [`Grant::renewable`]. A replacement must carry the same claims.
    pub renewable: bool,
    /// A relay also carries the data of the session, up to its quota.
    pub route: Route,
    /// Only the host reads them. At most [`MAX_LINK_CLAIMS_BYTES`].
    pub claims: Vec<u8>,
}

impl LinkGrant {
    fn payload(
        self,
        now: i64,
        epoch: u64,
        rules: &Rules,
    ) -> Result<TicketPayload, GovernanceError> {
        if self.claims.len() > MAX_LINK_CLAIMS_BYTES {
            return Err(GovernanceError::Ineligible);
        }
        Terms {
            app_id: self.app,
            initiator: self.initiator_peer,
            responder: self.responder_peer,
            ticket_id: self.ticket_id,
            audit_trace_id: self.audit_trace_id,
            lifetime_secs: self.lifetime_secs,
            punch_budget: self.punch_budget,
            renewable: self.renewable,
            route: self.route,
            app_scope: AppScope::DEVICE_LINK,
            binding: None,
            app_claims: self.claims,
        }
        .named()?
        .payload(now, epoch, rules)
    }
}

/// What every ticket states, whatever it authorizes. A [`Grant`] checks its parties and IDs
/// itself, and the other grants use [`Self::named`].
struct Terms {
    app_id: u32,
    initiator: PeerId,
    responder: PeerId,
    ticket_id: TicketId,
    audit_trace_id: AuditTraceId,
    lifetime_secs: u16,
    punch_budget: u16,
    renewable: bool,
    route: Route,
    app_scope: AppScope,
    binding: Option<ContentBinding>,
    app_claims: Vec<u8>,
}

impl Terms {
    /// Refuses a zero app, peer or ID. A grant between own devices names them directly.
    fn named(self) -> Result<Self, GovernanceError> {
        if self.app_id == 0
            || self.initiator.0 == [0; 32]
            || self.responder.0 == [0; 32]
            || self.ticket_id.0 == [0; 16]
            || self.audit_trace_id.0 == [0; 16]
        {
            return Err(GovernanceError::Ineligible);
        }
        Ok(self)
    }

    fn payload(
        self,
        now: i64,
        epoch: u64,
        rules: &Rules,
    ) -> Result<TicketPayload, GovernanceError> {
        let (relay_target, relay_instance, relay_quota_bytes, flags) = match self.route {
            Route::Direct => (RelayTarget::Direct, [0; 16], 0, TicketFlags::empty()),
            Route::Relay {
                target,
                instance,
                quota_bytes,
                tunnel,
            } => {
                if !rules.allow_relay || quota_bytes == 0 {
                    return Err(GovernanceError::Ineligible);
                }
                let flags = match &target {
                    RelayTarget::Rv { rv_id } if !rv_id.is_empty() => {
                        if tunnel {
                            TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_TCP_FALLBACK)
                        } else {
                            TicketFlags::ALLOW_RELAY_DATA
                        }
                    }
                    // A party cannot also be the independent relay between both.
                    RelayTarget::Peer {
                        relay_pk,
                        static_endpoints,
                    } if !tunnel
                        && !static_endpoints.is_empty()
                        && *relay_pk != self.initiator
                        && *relay_pk != self.responder =>
                    {
                        TicketFlags::ALLOW_RELAY_DATA.union(TicketFlags::ALLOW_PEER_RELAY)
                    }
                    _ => return Err(GovernanceError::Ineligible),
                };
                (target, instance, quota_bytes, flags)
            }
        };
        let flags = if self.renewable {
            flags.union(TicketFlags::ALLOW_REFRESH)
        } else {
            flags
        };
        let payload = TicketPayload {
            version: PROTOCOL_VERSION,
            ticket_id: self.ticket_id,
            audit_trace_id: self.audit_trace_id,
            app_id: self.app_id,
            policy_epoch: epoch,
            flags,
            initiator_pk: self.initiator,
            responder_pk: self.responder,
            relay_target,
            relay_instance,
            binding: self.binding,
            relay_quota_bytes,
            punch_budget: self.punch_budget,
            issued_at: now,
            expires_at: now
                .checked_add(i64::from(self.lifetime_secs))
                .ok_or(GovernanceError::Ineligible)?,
            app_scope: self.app_scope,
            app_claims: self.app_claims,
        };
        payload.validate_window()?;
        Ok(payload)
    }
}

#[derive(Debug)]
struct LiveGrant {
    ticket: SignedTicket,
    /// `None` for an [`AssistGrant`] or a [`LinkGrant`], to which no category rule applies.
    enrollment: Option<Enrollment>,
    responder_app_id: u32,
    retired: bool,
}

impl LiveGrant {
    /// The target that enforces the rule this grant breaks, if any. Policies cannot name a
    /// link, and relays compare a revoked app only with the initiator's. So a grant between
    /// two separated apps is denied by its ticket ID. [`covered`] tells where a broader target
    /// is enough.
    fn denial(&self, rules: &Rules) -> Option<PolicyTarget> {
        if let Some((target, _)) = self
            .enrollment
            .as_ref()
            .and_then(|enrollment| rules.denial(enrollment))
        {
            return Some(target);
        }
        let ticket = &self.ticket.payload;
        let separated = ticket.app_id != self.responder_app_id
            && (!rules.pairs(ticket.app_id, self.responder_app_id)
                || rules
                    .revoked
                    .contains(&PolicyTarget::AppId(self.responder_app_id)));
        separated.then_some(PolicyTarget::Ticket(ticket.ticket_id))
    }
}

/// Issuer over live grants. It keeps no catalog, so neither the number of usable
/// mappings nor the cost of a publication depends on how many the host has reviewed.
///
/// Admission and issuance apply the published [`Rules`] to the [`Enrollment`] that each
/// participant carries. Publication compiles category rules into signed, exact v2
/// content and mapping targets, only for live grants that the rules deny. A live grant
/// between two apps is denied by its ticket ID once their link is gone, and a relayed one
/// also once the responder's app is revoked: relays compare a revoked app only with the
/// initiator's. Endpoints check both, so the app's own target covers its direct grants.
///
/// # Host contract
///
/// A mapping ID names one content and one source forever, and all mirrors of a content
/// share one classification. This type cannot notice that an [`Enrollment`] is outdated,
/// so [`Rules::revoked`] must contain at every publication:
///
/// - [`PolicyTarget::Mapping`] for each mapping that was frozen, retired or blocked;
/// - [`PolicyTarget::Content`] for each content that was taken down or blocked;
/// - [`PolicyTarget::Content`] for each reclassified content whose current classes these
///   rules deny. Track every reclassified content, because a rule that denies its new
///   classes can come later than the change;
/// - [`PolicyTarget::Mapping`] for each mapping that [`Rules::verified_only`] denies with
///   its current trust and classes, if either has changed. Track these changes as well.
///
/// The duty starts with the first revision after the change. It ends once no earlier read
/// can still reach [`Self::issue`], and the revision that omits the target either
///
/// - has an `issued_at` no earlier than the `expires_at` of every ticket issued from an
///   earlier read, or
/// - has a `min_policy_epoch` above the last sequence published before it, which revokes
///   all those tickets. Use this when the withdrawn targets do not fit in one policy.
///
/// Raising `min_policy_epoch` alone is not enough: it neither shrinks [`Rules::revoked`]
/// nor stops a later issuance from an outdated read.
///
/// Live grants keep the classes and the trust they were issued with. After a content is
/// corrected from a denied class to an allowed one, or a mapping gains verified evidence, it
/// can therefore stay refused until the grants issued before the correction expire or fall
/// below `min_policy_epoch`.
///
/// A new instance does not know the grants of the previous process, and its first full
/// policy replaces every target that endpoints hold. Until those tickets expire, the host
/// must itself list targets for all of them that the rules deny or that were ever
/// revoked, including by category rules and by bans lifted since. For a ticket between two
/// apps that means [`PolicyTarget::Ticket`] if their link was ever removed or the
/// responder's app ever revoked since it was issued. Only a direct ticket needs none while
/// that app is still revoked. Alternatively, raise `min_policy_epoch` above the last
/// sequence of the previous process, which revokes all of its tickets.
#[derive(Debug)]
pub struct Directory {
    policy: PolicyState,
    /// The rules in force, with `revoked` extended to all published targets.
    rules: Rules,
    dirty: bool,
    capacity: usize,
    live: HashMap<TicketId, LiveGrant>,
    /// Highest expiry and policy epoch among the grants that `prune` dropped.
    pruned_expiry: i64,
    pruned_epoch: u64,
}

/// Copy a target for wire entries while keeping the published set owned separately.
fn copy_target(target: &PolicyTarget) -> PolicyTarget {
    match target {
        PolicyTarget::GlobalKillSwitch => PolicyTarget::GlobalKillSwitch,
        PolicyTarget::Content(id) => PolicyTarget::Content(*id),
        PolicyTarget::Peer(peer) => PolicyTarget::Peer(*peer),
        PolicyTarget::AppId(app_id) => PolicyTarget::AppId(*app_id),
        PolicyTarget::SigningKeyId(key_id) => PolicyTarget::SigningKeyId(key_id.to_owned()),
        PolicyTarget::Mapping(id) => PolicyTarget::Mapping(*id),
        PolicyTarget::Ticket(id) => PolicyTarget::Ticket(*id),
        PolicyTarget::Relaying => PolicyTarget::Relaying,
    }
}

/// Whether a broader target already denies this grant, so its ticket needs no entry.
fn covered(revoked: &BTreeSet<PolicyTarget>, grant: &LiveGrant) -> bool {
    let ticket = &grant.ticket.payload;
    // Targets that deny the ticket only on this route.
    let routed = match &ticket.relay_target {
        // No relay carries its data, and the endpoints check both apps.
        RelayTarget::Direct => [Some(PolicyTarget::AppId(grant.responder_app_id)), None],
        RelayTarget::Rv { .. } => [Some(PolicyTarget::Relaying), None],
        RelayTarget::Peer { relay_pk, .. } => [
            Some(PolicyTarget::Relaying),
            Some(PolicyTarget::Peer(*relay_pk)),
        ],
    };
    let binding = ticket.binding.map(|binding| {
        [
            PolicyTarget::Mapping(binding.mapping_id),
            PolicyTarget::Content(binding.content_id),
        ]
    });
    [
        PolicyTarget::GlobalKillSwitch,
        PolicyTarget::AppId(ticket.app_id),
        PolicyTarget::Peer(ticket.initiator_pk),
        PolicyTarget::Peer(ticket.responder_pk),
    ]
    .iter()
    .chain(binding.iter().flatten())
    .chain(routed.iter().flatten())
    .any(|target| revoked.contains(target))
}

impl Directory {
    /// `live_grant_limit` bounds the grants kept for revocation. Each one stays for its
    /// lifetime plus the longest policy lease, 60 seconds, so allow for the peak issue rate
    /// times that sum. A full ledger refuses new grants.
    ///
    /// One policy holds at most 16,384 targets. A target in [`Rules::revoked`], or turning
    /// relaying off, covers any number of grants. Rules that do not allow relaying, the
    /// default, always spend one. A category rule needs one target per distinct content or
    /// mapping that it denies among the live grants, except for grants that such a broader
    /// target already covers. With the same exception, removing a link needs one target per
    /// live grant between the two apps, and revoking an app one per live relayed grant whose
    /// responder, but not initiator, uses it. Lifting a ban needs one target per live grant
    /// that it revoked, so it may have to wait for those grants to expire. See
    /// [`Self::publish`] for recovery when the targets do not fit.
    pub fn new(min_sequence: u64, min_epoch: u64, live_grant_limit: usize) -> Self {
        Self {
            policy: PolicyState::new(min_sequence, min_epoch),
            rules: Rules::default(),
            dirty: true,
            capacity: live_grant_limit,
            live: HashMap::new(),
            pruned_expiry: i64::MIN,
            pruned_epoch: 0,
        }
    }

    /// A receiver may apply any revision from its `issued_at`, which can precede the
    /// issuer's clock by up to one policy lease. Forget a grant only once no such
    /// revision could reach a receiver that still sees the ticket as active. That relies
    /// on a clock that does not step back, so remember what the forgotten grants need.
    fn prune(&mut self, now: i64) {
        let horizon = now.saturating_sub(i64::from(MAX_POLICY_LEASE_SECS));
        self.live.retain(|_, grant| {
            let ticket = &grant.ticket.payload;
            let keep = ticket.expires_at > horizon;
            if !keep {
                self.pruned_expiry = self.pruned_expiry.max(ticket.expires_at);
                self.pruned_epoch = self.pruned_epoch.max(ticket.policy_epoch);
            }
            keep
        });
    }

    /// Whether this revision could reach a receiver on which a forgotten grant is active.
    /// A revision that is current at `now` is dated less than one policy lease earlier,
    /// so this needs a clock that ran ahead and then stepped back.
    fn exposes_pruned(&self, revision: &PolicyRevision) -> bool {
        revision.issued_at < self.pruned_expiry && revision.min_policy_epoch <= self.pruned_epoch
    }

    /// Extend the given targets to every live grant that the rules deny or that an
    /// earlier policy revoked.
    fn targets(&self, rules: &mut Rules, revision: &PolicyRevision) {
        if !rules.allow_relay {
            rules.revoked.insert(PolicyTarget::Relaying);
        }
        let keys: HashSet<&str> = rules
            .revoked
            .iter()
            .filter_map(|target| match target {
                PolicyTarget::SigningKeyId(id) => Some(id.as_str()),
                _ => None,
            })
            .collect();
        // A set, because many grants can share one denied content or mapping. Only the
        // given targets count as cover, so the result does not depend on iteration order.
        let expanded: HashSet<PolicyTarget> = self
            .live
            .iter()
            .filter_map(|(&id, grant)| {
                let ticket = &grant.ticket.payload;
                // Expiry or the epoch floor, which never decreases, already denies these.
                if ticket.expires_at <= revision.issued_at
                    || ticket.policy_epoch < revision.min_policy_epoch
                    || keys.contains(grant.ticket.key_id.as_str())
                {
                    return None;
                }
                let target = match grant.denial(rules) {
                    Some(target) => target,
                    None if grant.retired => PolicyTarget::Ticket(id),
                    None => return None,
                };
                (!covered(&rules.revoked, grant)).then_some(target)
            })
            .collect();
        rules.revoked.extend(expanded);
    }

    fn entries(&self, targets: &BTreeSet<PolicyTarget>, full: bool) -> Vec<RevocationEntry> {
        let entry = |target: &PolicyTarget, action: PolicyAction| RevocationEntry {
            target: copy_target(target),
            action,
            // Policy envelopes carry audit metadata; the host logs richer reasons.
            reason: String::new(),
        };
        if full {
            return targets
                .iter()
                .map(|target| entry(target, PolicyAction::Revoke))
                .collect();
        }
        let mut entries = Vec::new();
        // Free replaced targets first so a full ledger can rotate bans atomically.
        for target in self.rules.revoked.difference(targets) {
            entries.push(entry(target, PolicyAction::Clear));
        }
        for target in targets.difference(&self.rules.revoked) {
            entries.push(entry(target, PolicyAction::Revoke));
        }
        entries
    }

    /// Apply locally before returning the exact signed bytes to distribute to all
    /// endpoints and relays. A failed publication never leaves issuance on old rules.
    /// The host must supply its complete, durable rules and a trusted timestamp.
    ///
    /// [`GovernanceError::Capacity`] means the rules and the affected live grants need
    /// more targets than one policy holds. Endpoints keep the previous policy until its
    /// lease ends. To recover at once, raise `min_policy_epoch` above the last published
    /// sequence: that revokes every older ticket, including tickets the rules would allow,
    /// and live grants then need no targets. [`Rules::revoked`] still counts in full. If it
    /// does not fit by itself, also omit the withdrawn targets as the host contract on
    /// [`Directory`] permits.
    ///
    /// [`GovernanceError::SnapshotRequired`] means the revision is malformed or expired, or
    /// is dated before the expiry of a grant that this instance has already forgotten. The
    /// latter happens only when `now` steps back after running ahead. Raise
    /// `min_policy_epoch` above the last published sequence, or wait until the clock has
    /// passed that expiry.
    pub fn publish(
        &mut self,
        rules: Rules,
        revision: PolicyRevision,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<Bytes, GovernanceError> {
        self.publish_inner(rules, revision, key_id, key, now, true)
    }

    /// Publish only changes from the previously published target set. The revision must
    /// name the current sequence as `base_sequence`; use [`Self::publish`] to recover
    /// from a gap or expired snapshot.
    pub fn publish_delta(
        &mut self,
        rules: Rules,
        revision: PolicyRevision,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<Bytes, GovernanceError> {
        self.publish_inner(rules, revision, key_id, key, now, false)
    }

    fn publish_inner(
        &mut self,
        mut rules: Rules,
        revision: PolicyRevision,
        key_id: String,
        key: &SigningKey,
        now: i64,
        full: bool,
    ) -> Result<Bytes, GovernanceError> {
        self.dirty = true;
        let window_valid = revision.min_policy_epoch <= revision.sequence
            && revision.expires_at > now
            && !key_id.is_empty();
        let base_valid = if full {
            revision.base_sequence.is_none()
        } else {
            revision.base_sequence == Some(self.policy.last_sequence())
                && revision.base_sequence.and_then(|base| base.checked_add(1))
                    == Some(revision.sequence)
        };
        if !window_valid || !base_valid {
            return Err(GovernanceError::SnapshotRequired);
        }
        self.prune(now);
        if self.exposes_pruned(&revision) {
            return Err(GovernanceError::SnapshotRequired);
        }
        self.targets(&mut rules, &revision);
        if rules.revoked.len() > MAX_REVOKED_TARGETS {
            return Err(GovernanceError::Capacity);
        }
        let entries = self.entries(&rules.revoked, full);
        let signed = PolicyEnvelope::sign(revision, entries, key_id, key);
        let wire = signed.encode();
        self.policy
            .apply_verified_envelope(signed, &key.verifying_key(), now)?;
        // Clearing a class or peer rule can admit new grants, never resurrect a
        // still-unexpired grant that was invalidated by an earlier snapshot.
        // A temporary clock step-back is not a policy denial; only revocation retires.
        // Ask the rules themselves too: a denied grant that expires by `issued_at` has no
        // target, but the next revision may be dated earlier.
        for grant in self.live.values_mut().filter(|grant| !grant.retired) {
            let revoked = matches!(
                self.policy
                    .check_revocations(&grant.ticket.payload, &grant.ticket.key_id, now),
                Err(PolicyError::Revoked { .. })
            );
            grant.retired = revoked || grant.denial(&rules).is_some();
        }
        self.rules = rules;
        self.dirty = false;
        Ok(wire)
    }

    /// Required before any announcement, directory answer or peer selection. Applies the
    /// published rules to the enrollment as given; the host contract on [`Directory`]
    /// covers a review that changed after the host read it.
    pub fn admit(&self, member: Participant, now: i64) -> Result<(), GovernanceError> {
        if self.dirty {
            return Err(GovernanceError::SnapshotRequired);
        }
        if member.app_id == 0 || !member.consent {
            return Err(GovernanceError::Ineligible);
        }
        let binding = member.enrollment.binding();
        self.policy.check_member(member.app_id, member.peer, now)?;
        if let Some((_, code)) = self.rules.denial(&member.enrollment) {
            return Err(PolicyError::Revoked {
                code,
                reason: "denied by a category rule".into(),
            }
            .into());
        }
        self.policy.check_binding(binding, now)?;
        Ok(())
    }

    /// Both independently authenticated participants must opt in. Persist the
    /// result before returning its encoded bytes to either participant. The host
    /// allocates a globally unique ID for each ticket and a trace ID for each match,
    /// see [`Grant::audit_trace_id`], and pins approved relay instances.
    ///
    /// Both parties pass [`Self::admit`] under the rules in force during this call, not
    /// those at the time of an earlier selection. The same rules must link their apps,
    /// unless both use one app. They must carry the same enrollment; different findings or
    /// trust for one binding are [`GovernanceError::ConflictingEvidence`].
    pub fn issue(
        &mut self,
        grant: Grant,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<&SignedTicket, GovernanceError> {
        self.admit(grant.initiator, now)?;
        self.admit(grant.responder, now)?;
        let enrollment = grant.initiator.enrollment;
        let responder_app_id = grant.responder.app_id;
        let payload = grant.payload(now, self.policy.last_sequence(), &self.rules)?;
        self.record(
            payload,
            Some(enrollment),
            responder_app_id,
            key_id,
            key,
            now,
        )
    }

    /// Issue a ticket for assisted fetching between two devices of one user. The duties of
    /// the host for tickets, IDs and trace IDs are those of [`Self::issue`].
    ///
    /// The policy must allow the app, both peers, the ticket, the signing key and, on a relay
    /// route, relaying. Rules about classes, sources, content and mappings do not apply,
    /// because the ticket names none. To withdraw a resource, list the
    /// [`PolicyTarget::Ticket`] of each live ticket for it in [`Rules::revoked`], and issue
    /// no more.
    pub fn issue_assist(
        &mut self,
        grant: AssistGrant,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<&SignedTicket, GovernanceError> {
        if self.dirty {
            return Err(GovernanceError::SnapshotRequired);
        }
        let app_id = grant.initiator_app;
        let payload = grant.payload(now, self.policy.last_sequence(), &self.rules)?;
        self.record(payload, None, app_id, key_id, key, now)
    }

    /// Issue a ticket for a general-purpose session between two devices of one user. The
    /// duties of the host for tickets and IDs are those of [`Self::issue`].
    ///
    /// The policy must allow the app, both peers, the ticket, the signing key and, on a relay
    /// route, relaying. Rules about classes, sources, content and mappings do not apply.
    pub fn issue_link(
        &mut self,
        grant: LinkGrant,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<&SignedTicket, GovernanceError> {
        if self.dirty {
            return Err(GovernanceError::SnapshotRequired);
        }
        let app_id = grant.app;
        let payload = grant.payload(now, self.policy.last_sequence(), &self.rules)?;
        self.record(payload, None, app_id, key_id, key, now)
    }

    /// Check the payload against the policy, then sign it and keep it for revocation.
    fn record(
        &mut self,
        payload: TicketPayload,
        enrollment: Option<Enrollment>,
        responder_app_id: u32,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<&SignedTicket, GovernanceError> {
        if key_id.is_empty() {
            return Err(GovernanceError::Ineligible);
        }
        self.policy.check_lease(&payload, &key_id, now)?;
        if self.live.len() >= self.capacity {
            self.prune(now);
            if self.live.len() >= self.capacity {
                return Err(GovernanceError::Capacity);
            }
        }
        let std::collections::hash_map::Entry::Vacant(slot) = self.live.entry(payload.ticket_id)
        else {
            return Err(GovernanceError::Duplicate);
        };
        let ticket = SignedTicket::sign(key_id, payload, key);
        Ok(&slot
            .insert(LiveGrant {
                ticket,
                enrollment,
                responder_app_id,
                retired: false,
            })
            .ticket)
    }
}
