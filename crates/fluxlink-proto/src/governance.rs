//! Deterministic, I/O-free issuer for a trusted community host. One instance owns
//! the catalog and active grants for a signing domain. Serialize writes, persist
//! the catalog, issued tickets and revision floors in the host. A fresh instance
//! must not reuse mapping or ticket IDs, or roll back the policy high-water mark.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use bytes::Bytes;
use ed25519_dalek::SigningKey;

use crate::ProtoError;
use crate::control::{
    ContentId, PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use crate::revocation::{MAX_POLICY_LEASE_SECS, MAX_REVOKED_TARGETS, PolicyError, PolicyState};
use crate::ticket::{
    AuditTraceId, ContentBinding, PROTOCOL_VERSION, PeerId, RelayTarget, SignedTicket, TicketFlags,
    TicketId, TicketPayload,
};

mod classification;
mod matching;

pub use classification::{Classification, FileClass, Review, SourceKind};
pub use matching::{Connectivity, Offer, Selection};

#[derive(Debug, thiserror::Error)]
pub enum GovernanceError {
    #[error("missing independent, complete file classification")]
    Unclassified,
    #[error("classification, resource or immutable content evidence conflicts")]
    ConflictingEvidence,
    #[error("resource, participant or transport is not eligible for community exchange")]
    Ineligible,
    #[error("a fresh full policy covering the current directory is required")]
    SnapshotRequired,
    #[error("a mapping or an active ticket already has this ID")]
    Duplicate,
    #[error("the grant ledger, the mapping ledger or the policy target budget is full")]
    Capacity,
    #[error(transparent)]
    Policy(#[from] PolicyError),
    #[error(transparent)]
    Protocol(#[from] ProtoError),
}

/// Complete ruleset, not a patch. Resolve private business keys (account, region,
/// domain) to their peer/app/mapping targets before publishing. Never send a URL
/// or file name to a peer, observer or forwarding service.
#[derive(Debug, Default)]
pub struct Rules {
    pub denied_classes: HashSet<FileClass>,
    pub denied_sources: HashSet<SourceKind>,
    pub max_file_bytes: Option<u64>,
    pub revoked: BTreeSet<PolicyTarget>,
    /// Default downloads need no relay allocation. Enabling this still requires an
    /// explicit, separately approved target, activation and positive byte budget.
    pub allow_relay: bool,
}

/// Identity authenticated by the host, after account, geography and quota checks.
/// Used for lookup and announcement as well as issuance. A peer advertisement is
/// never evidence of another participant's identity or consent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Participant {
    pub app_id: u32,
    pub peer: PeerId,
    pub binding: ContentBinding,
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

#[derive(Debug)]
pub struct Grant {
    pub initiator: Participant,
    pub responder: Participant,
    pub ticket_id: TicketId,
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
        allow_relay: bool,
    ) -> Result<TicketPayload, GovernanceError> {
        if self.initiator.app_id != self.responder.app_id
            || self.initiator.binding != self.responder.binding
            || self.ticket_id.0 == [0; 16]
            || self.audit_trace_id.0 == [0; 16]
        {
            return Err(GovernanceError::Ineligible);
        }
        let (relay_target, relay_instance, relay_quota_bytes, flags) = match self.route {
            Route::Direct => (RelayTarget::Direct, [0; 16], 0, TicketFlags::empty()),
            Route::Relay {
                target,
                instance,
                quota_bytes,
                tunnel,
            } => {
                if !allow_relay || quota_bytes == 0 {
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
                        && *relay_pk != self.initiator.peer
                        && *relay_pk != self.responder.peer =>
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
            app_id: self.initiator.app_id,
            policy_epoch: epoch,
            flags,
            initiator_pk: self.initiator.peer,
            responder_pk: self.responder.peer,
            relay_target,
            relay_instance,
            binding: Some(self.initiator.binding),
            relay_quota_bytes,
            punch_budget: self.punch_budget,
            issued_at: now,
            expires_at: now
                .checked_add(i64::from(self.lifetime_secs))
                .ok_or(GovernanceError::Ineligible)?,
            app_scope: 1,
            app_claims: Vec::new(),
        };
        payload.validate_window()?;
        Ok(payload)
    }
}

#[derive(Debug)]
struct LiveGrant {
    ticket: SignedTicket,
    retired: bool,
}

/// Compile category rules into signed, exact v2 content and mapping targets.
/// A new mirror waits for publication without interrupting unrelated downloads.
#[derive(Debug)]
pub struct Directory {
    contents: BTreeMap<ContentId, Classification>,
    mappings: BTreeMap<[u8; 16], Mapping>,
    retired_mappings: BTreeSet<[u8; 16]>,
    policy: PolicyState,
    published: BTreeSet<PolicyTarget>,
    dirty: bool,
    allow_relay: bool,
    capacity: usize,
    live: HashMap<TicketId, LiveGrant>,
}

#[derive(Debug)]
struct Mapping {
    id: ContentId,
    kind: SourceKind,
    registered_at: u64,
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

/// Whether a broader target already denies this ticket, so it needs no entry of its own.
fn covered(revoked: &BTreeSet<PolicyTarget>, ticket: &TicketPayload) -> bool {
    let (relaying, relay) = match &ticket.relay_target {
        RelayTarget::Direct => (None, None),
        RelayTarget::Rv { .. } => (Some(PolicyTarget::Relaying), None),
        RelayTarget::Peer { relay_pk, .. } => (
            Some(PolicyTarget::Relaying),
            Some(PolicyTarget::Peer(*relay_pk)),
        ),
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
    .chain(&relaying)
    .chain(&relay)
    .any(|target| revoked.contains(target))
}

impl Directory {
    /// `live_grant_limit` bounds the grants kept for revocation. Each one stays for its
    /// lifetime plus [`MAX_POLICY_LEASE_SECS`], so allow for the peak issue rate times
    /// that sum. A full ledger refuses new grants.
    ///
    /// One policy holds at most 16,384 targets. A ban, including turning relaying off, needs
    /// one target for any number of grants. Rules that do not allow relaying, the default,
    /// always spend that one. Lifting a ban needs one target per live grant that it
    /// revoked, so a ban can always be published, while lifting it may have to wait for
    /// those grants to expire. See [`Self::publish`].
    pub fn new(min_sequence: u64, min_epoch: u64, live_grant_limit: usize) -> Self {
        Self {
            contents: BTreeMap::new(),
            mappings: BTreeMap::new(),
            retired_mappings: BTreeSet::new(),
            policy: PolicyState::new(min_sequence, min_epoch),
            published: BTreeSet::new(),
            dirty: true,
            allow_relay: false,
            capacity: live_grant_limit,
            live: HashMap::new(),
        }
    }

    /// Register a reviewed immutable mapping, not a raw peer report. Registering a
    /// second mirror cannot reclassify existing content or reuse an old mapping ID.
    pub fn enroll(&mut self, review: &Review<'_>) -> Result<ContentBinding, GovernanceError> {
        let (binding, source) = review.validate()?;
        if self.mappings.contains_key(&binding.mapping_id)
            || self.retired_mappings.contains(&binding.mapping_id)
        {
            return Err(GovernanceError::Duplicate);
        }
        // Reserve a tombstone for every active mapping; retirement must never
        // require evicting an old ID. Leave half the policy budget for other bans.
        if self
            .mappings
            .len()
            .saturating_add(self.retired_mappings.len())
            >= MAX_REVOKED_TARGETS / 2
        {
            return Err(GovernanceError::Capacity);
        }
        let stored = self
            .contents
            .entry(binding.content_id)
            .or_insert(review.classification);
        if *stored != review.classification {
            return Err(GovernanceError::ConflictingEvidence);
        }
        self.mappings.insert(
            binding.mapping_id,
            Mapping {
                id: binding.content_id,
                kind: source,
                registered_at: self.policy.last_sequence(),
            },
        );
        Ok(binding)
    }

    /// Replace the trusted finding for *all* mirrors after independent review.
    pub fn reclassify(&mut self, review: Classification) -> Result<(), GovernanceError> {
        let previous = self
            .contents
            .get_mut(&review.content_id())
            .ok_or(GovernanceError::Ineligible)?;
        *previous = review;
        self.dirty = true;
        Ok(())
    }

    /// Remove a mapping from the catalog and retire live grants bound to it.
    /// When no other mapping refers to the content, its classification is removed too.
    /// Publish a new snapshot or delta to propagate the retirement to endpoints.
    pub fn retire_mapping(&mut self, mapping_id: [u8; 16]) -> Result<(), GovernanceError> {
        let mapping = self
            .mappings
            .remove(&mapping_id)
            .ok_or(GovernanceError::Ineligible)?;
        self.retired_mappings.insert(mapping_id);
        let orphaned = !self.mappings.values().any(|other| other.id == mapping.id);
        if orphaned {
            self.contents.remove(&mapping.id);
        }
        for grant in self.live.values_mut() {
            let Some(binding) = grant.ticket.payload.binding else {
                continue;
            };
            if binding.mapping_id == mapping_id || (orphaned && binding.content_id == mapping.id) {
                grant.retired = true;
            }
        }
        self.dirty = true;
        Ok(())
    }

    /// A receiver may apply any revision from its `issued_at`, which can precede the
    /// issuer's clock by up to one policy lease. Forget a grant only once no such
    /// revision could reach a receiver that still sees the ticket as active.
    fn prune(&mut self, now: i64) {
        let horizon = now.saturating_sub(i64::from(MAX_POLICY_LEASE_SECS));
        self.live
            .retain(|_, grant| grant.ticket.payload.expires_at > horizon);
    }

    fn targets(&self, rules: &mut Rules, revision: &PolicyRevision) {
        if !rules.allow_relay {
            rules.revoked.insert(PolicyTarget::Relaying);
        }
        rules.revoked.extend(
            self.retired_mappings
                .iter()
                .copied()
                .map(PolicyTarget::Mapping),
        );
        for (&id, finding) in &self.contents {
            if rules.max_file_bytes.is_some_and(|max| id.total_bytes > max)
                || rules
                    .denied_classes
                    .iter()
                    .any(|&class| finding.includes(class))
            {
                rules.revoked.insert(PolicyTarget::Content(id));
            }
        }
        for (&id, mapping) in &self.mappings {
            if rules.denied_sources.contains(&mapping.kind) {
                rules.revoked.insert(PolicyTarget::Mapping(id));
            }
        }
        let keys: HashSet<&str> = rules
            .revoked
            .iter()
            .filter_map(|target| match target {
                PolicyTarget::SigningKeyId(id) => Some(id.as_str()),
                _ => None,
            })
            .collect();
        let tickets: Vec<_> = self
            .live
            .iter()
            .filter(|(_, grant)| {
                let ticket = &grant.ticket.payload;
                // Expiry or the epoch floor, which never decreases, already denies these.
                ticket.expires_at > revision.issued_at
                    && ticket.policy_epoch >= revision.min_policy_epoch
                    && grant.retired
                    && !keys.contains(grant.ticket.key_id.as_str())
                    && !covered(&rules.revoked, ticket)
            })
            .map(|(&id, _)| PolicyTarget::Ticket(id))
            .collect();
        rules.revoked.extend(tickets);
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
        for target in self.published.difference(targets) {
            entries.push(entry(target, PolicyAction::Clear));
        }
        for target in targets.difference(&self.published) {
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
    /// lease ends. To recover at once, raise `min_policy_epoch`: that revokes every older
    /// ticket without spending targets, including tickets the rules would allow.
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
        for grant in self.live.values_mut() {
            if matches!(
                self.policy
                    .check_revocations(&grant.ticket.payload, &grant.ticket.key_id, now),
                Err(PolicyError::Revoked { .. })
            ) {
                grant.retired = true;
            }
        }
        self.published = rules.revoked;
        self.allow_relay = rules.allow_relay;
        self.dirty = false;
        Ok(wire)
    }

    /// Required before any announcement, directory answer or peer selection.
    pub fn admit(&self, member: Participant, now: i64) -> Result<(), GovernanceError> {
        if self.dirty {
            return Err(GovernanceError::SnapshotRequired);
        }
        let mapping = self
            .mappings
            .get(&member.binding.mapping_id)
            .ok_or(GovernanceError::Ineligible)?;
        if member.app_id == 0 || !member.consent || mapping.id != member.binding.content_id {
            return Err(GovernanceError::Ineligible);
        }
        if mapping.registered_at >= self.policy.last_sequence() {
            return Err(GovernanceError::SnapshotRequired);
        }
        self.policy.check_member(member.app_id, member.peer, now)?;
        self.policy.check_binding(member.binding, now)?;
        Ok(())
    }

    /// Both independently authenticated participants must opt in. Persist the
    /// result before returning its encoded bytes to either participant. The host
    /// allocates globally unique ticket/trace IDs and pins approved relay instances.
    pub fn issue(
        &mut self,
        grant: Grant,
        key_id: String,
        key: &SigningKey,
        now: i64,
    ) -> Result<&SignedTicket, GovernanceError> {
        self.admit(grant.initiator, now)?;
        self.admit(grant.responder, now)?;
        let payload = grant.payload(now, self.policy.last_sequence(), self.allow_relay)?;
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
                retired: false,
            })
            .ticket)
    }
}
