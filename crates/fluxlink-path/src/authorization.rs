use fluxlink_proto::AppErrorCode;
use fluxlink_proto::ticket::{PeerId, SignedTicket, TicketFlags, TicketPayload};

use crate::community::MAX_CLOCK_ROLLBACK_SECS;
use crate::{
    AuthDecision, PathError, PolicyDecision, PolicyGuard, ProtocolVersion, SessionAuthorizer,
};

/// The authenticated transport peers, in their actual dialing roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPair {
    /// Initiator of this authenticated transport connection.
    pub initiator: PeerId,
    /// Responder of this authenticated transport connection.
    pub responder: PeerId,
    /// The remote authenticated identity presented to the host verifier.
    pub remote: PeerId,
}

impl PeerPair {
    /// The identity with which this endpoint authenticated itself.
    pub fn local(&self) -> PeerId {
        if self.remote == self.initiator {
            self.responder
        } else {
            self.initiator
        }
    }
}

/// A denial, and whether the ticket's identifiers may be trusted for correlation.
#[derive(Debug)]
pub(crate) struct Refusal {
    pub(crate) error: PathError,
    pub(crate) ticket_verified: bool,
}

impl From<PathError> for Refusal {
    fn from(error: PathError) -> Self {
        Self {
            error,
            ticket_verified: false,
        }
    }
}

/// Short-lived authorization independent of transport connectivity and relay allocation.
#[derive(Debug)]
pub struct SessionAuthorization {
    ticket: SignedTicket,
    peers: PeerPair,
    version: ProtocolVersion,
    min_policy_epoch: u64,
}

impl SessionAuthorization {
    /// Admits a ticket after host verification of its signature, scope claims and peer identity.
    pub fn authorize(
        ticket: SignedTicket,
        peers: PeerPair,
        version: ProtocolVersion,
        min_policy_epoch: u64,
        now_unix_secs: i64,
        authorizer: &dyn SessionAuthorizer,
        policy: &dyn PolicyGuard,
    ) -> Result<Self, PathError> {
        let lease = Self::identify(ticket, peers, version, min_policy_epoch, authorizer)
            .map_err(|refusal| refusal.error)?;
        lease.admit(now_unix_secs, policy)?;
        Ok(lease)
    }

    /// Verifies only the ticket and its parties. Call `admit` before using the result.
    pub(crate) fn identify(
        ticket: SignedTicket,
        peers: PeerPair,
        version: ProtocolVersion,
        min_policy_epoch: u64,
        authorizer: &dyn SessionAuthorizer,
    ) -> Result<Self, Refusal> {
        let lease = Self {
            ticket,
            peers,
            version,
            min_policy_epoch,
        };
        lease.verify_identity(&lease.ticket, authorizer)?;
        Ok(lease)
    }

    pub(crate) const fn payload(&self) -> &TicketPayload {
        &self.ticket.payload
    }

    pub(crate) const fn ticket(&self) -> &SignedTicket {
        &self.ticket
    }

    pub(crate) fn into_ticket(self) -> SignedTicket {
        self.ticket
    }

    /// The authenticated roles, not necessarily the originally requested dialing order.
    pub const fn peers(&self) -> PeerPair {
        self.peers
    }

    /// Current version agreed by both transport peers.
    pub const fn version(&self) -> ProtocolVersion {
        self.version
    }

    /// Exclusive deadline for the current business lease, also when the transport stays up.
    pub const fn expires_at(&self) -> i64 {
        self.ticket.payload.expires_at
    }

    /// The first check of time and governance. Unlike later ones it requires a clock that has
    /// reached the ticket's issue time.
    pub(crate) fn admit(
        &self,
        now_unix_secs: i64,
        policy: &dyn PolicyGuard,
    ) -> Result<(), PathError> {
        self.check_ticket(&self.ticket, now_unix_secs, 0, policy)
    }

    /// Rechecks time and live governance before admitting a business operation or transferring a chunk.
    /// The clock may have been set back by up to 5 seconds, even to before the ticket was issued.
    pub fn check(
        &self,
        now_unix_secs: i64,
        policy: &dyn PolicyGuard,
    ) -> Result<&SignedTicket, PathError> {
        self.check_ticket(&self.ticket, now_unix_secs, MAX_CLOCK_ROLLBACK_SECS, policy)?;
        Ok(&self.ticket)
    }

    /// Atomically installs a fresh ticket with the same business scope before expiration.
    /// This has no effect on any separate relay allocation, including its quota or expiry.
    pub fn renew(
        &mut self,
        replacement: SignedTicket,
        now_unix_secs: i64,
        authorizer: &dyn SessionAuthorizer,
        policy: &dyn PolicyGuard,
    ) -> Result<(), PathError> {
        *self = self.renewed(replacement, now_unix_secs, authorizer, policy)?;
        Ok(())
    }

    /// As `renew`, but leaves this lease in place until the caller installs the result.
    pub(crate) fn renewed(
        &self,
        replacement: SignedTicket,
        now_unix_secs: i64,
        authorizer: &dyn SessionAuthorizer,
        policy: &dyn PolicyGuard,
    ) -> Result<Self, PathError> {
        self.check(now_unix_secs, policy)?;
        self.require_flag(TicketFlags::ALLOW_REFRESH)?;
        let old = &self.ticket.payload;
        let new = &replacement.payload;
        if old.ticket_id == new.ticket_id
            || new.issued_at < old.issued_at
            || new.expires_at <= old.expires_at
            || new.policy_epoch < old.policy_epoch
            || old.app_id != new.app_id
            || old.app_scope != new.app_scope
            || old.binding != new.binding
            || old.app_claims != new.app_claims
            || old.audit_trace_id != new.audit_trace_id
        {
            return Err(deny(
                "replacement must extend the lease without changing its business scope",
            ));
        }
        self.verify_identity(&replacement, authorizer)
            .map_err(|refusal| refusal.error)?;
        self.check_ticket(&replacement, now_unix_secs, 0, policy)?;
        Ok(Self {
            ticket: replacement,
            peers: self.peers,
            version: self.version,
            min_policy_epoch: self.min_policy_epoch,
        })
    }

    pub(crate) fn require_reconnect_scope(&self, replacement: &Self) -> Result<(), PathError> {
        self.version.require(replacement.version.get())?;
        let old = &self.ticket.payload;
        let new = &replacement.ticket.payload;
        if self.peers.remote != replacement.peers.remote
            || !old.matches_peers(replacement.peers.initiator, replacement.peers.responder)
            || old.app_id != new.app_id
            || old.app_scope != new.app_scope
            || old.binding != new.binding
            || old.app_claims != new.app_claims
            || new.policy_epoch < old.policy_epoch
        {
            return Err(deny(
                "reconnected transport changes the authenticated business scope",
            ));
        }
        Ok(())
    }

    pub(crate) fn require_flag(&self, flag: TicketFlags) -> Result<(), PathError> {
        if self.ticket.payload.flags.contains(flag) {
            Ok(())
        } else {
            Err(deny(
                "required transport capability missing from signed ticket",
            ))
        }
    }

    fn verify_identity(
        &self,
        ticket: &SignedTicket,
        authorizer: &dyn SessionAuthorizer,
    ) -> Result<(), Refusal> {
        self.version.require(ticket.payload.version)?;
        let PeerPair {
            initiator,
            responder,
            remote,
        } = self.peers;
        if initiator == responder
            || (remote != initiator && remote != responder)
            || !ticket.payload.matches_peers(initiator, responder)
        {
            return Err(deny("authenticated transport peers do not match the ticket").into());
        }
        ticket
            .payload
            .validate_window()
            .map_err(|err| deny(err.to_string()))?;
        verify_ticket(ticket, remote, authorizer)
    }

    fn check_ticket(
        &self,
        ticket: &SignedTicket,
        now_unix_secs: i64,
        rollback: i64,
        policy: &dyn PolicyGuard,
    ) -> Result<(), PathError> {
        let p = &ticket.payload;
        if !active_despite_rollback(p, now_unix_secs, rollback) {
            return Err(deny(
                "ticket is outside the short business authorization window",
            ));
        }
        if p.policy_epoch < self.min_policy_epoch {
            return Err(deny("ticket policy epoch is below the local minimum"));
        }
        check_policy(ticket, policy)
    }
}

/// Whether the ticket is active, on a clock that may have been set back by up to `rollback`
/// seconds since admission. This never extends the expiry.
pub(crate) fn active_despite_rollback(p: &TicketPayload, now: i64, rollback: i64) -> bool {
    let early = p.issued_at.saturating_sub(now);
    p.is_active_at(if early <= rollback {
        now.max(p.issued_at)
    } else {
        now
    })
}

/// Runs the host verifier. An unverified ticket never selects the wire code.
pub(crate) fn verify_ticket(
    ticket: &SignedTicket,
    presented: PeerId,
    authorizer: &dyn SessionAuthorizer,
) -> Result<(), Refusal> {
    match authorizer.authorize(ticket, presented) {
        AuthDecision::Allow => Ok(()),
        AuthDecision::Deny {
            code,
            ticket_verified,
            reason,
        } => Err(Refusal {
            error: PathError::AuthorizationDenied {
                code: if ticket_verified {
                    code
                } else {
                    AppErrorCode::PolicyDenied
                },
                reason,
            },
            ticket_verified,
        }),
    }
}

pub(crate) fn check_policy(
    ticket: &SignedTicket,
    policy: &dyn PolicyGuard,
) -> Result<(), PathError> {
    permit(policy.check_ticket(ticket))?;
    if let Some(binding) = &ticket.payload.binding {
        permit(policy.check_content(&binding.content_id))?;
    }
    Ok(())
}

pub(crate) fn deny(reason: impl Into<String>) -> PathError {
    PathError::AuthorizationDenied {
        code: AppErrorCode::PolicyDenied,
        reason: reason.into(),
    }
}

fn permit(decision: PolicyDecision) -> Result<(), PathError> {
    match decision {
        PolicyDecision::Allow => Ok(()),
        PolicyDecision::Deny { code, reason } => {
            Err(PathError::AuthorizationDenied { code, reason })
        }
    }
}
