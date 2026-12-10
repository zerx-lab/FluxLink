use std::net::SocketAddr;

use bytes::Bytes;
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::control::{ContentId, PolicyEnvelope};
use fluxlink_proto::ticket::SignedTicket;
use fluxlink_proto::wire::RelayHeader;
use fluxlink_relay::{
    RelayError, RelaySessionId, RelaySessionTable, RevocationStore, SessionAttachRequest,
    TicketReplayLedger,
};

use crate::ports::{PolicyDecision, PolicyGuard};

/// First-class member Peer Relay state machine reusing `fluxlink-relay` directly
/// under identical revocation, quota, MAC authentication, and anti-replay rules as `fluxlink-rv`.
#[derive(Debug)]
pub struct PeerRelayEngine {
    sessions: RelaySessionTable,
    ledger: TicketReplayLedger,
    revocations: RevocationStore,
}

impl PeerRelayEngine {
    /// Creates a bounded `PeerRelayEngine`.
    pub fn new(max_sessions: usize, max_replay_entries: usize) -> Self {
        Self {
            sessions: RelaySessionTable::new(max_sessions),
            ledger: TicketReplayLedger::new(max_replay_entries),
            revocations: RevocationStore::new(),
        }
    }

    /// Returns the number of active relayed peer sessions.
    pub fn active_sessions(&self) -> usize {
        self.sessions.len()
    }

    /// Hot-loads a verified [`PolicyEnvelope`] and immediately evicts affected active sessions.
    pub fn apply_policy_envelope(&mut self, envelope: PolicyEnvelope) -> Result<usize, RelayError> {
        self.revocations.apply_envelope(envelope)?;
        Ok(self.sessions.evict_revoked(&self.revocations))
    }

    /// Validates `ticket` against `RevocationStore` and attaches a bidirectional relay session.
    pub fn attach_session(
        &mut self,
        ticket: &SignedTicket,
        addr_a: SocketAddr,
        hop_key_a: [u8; 32],
        addr_b: SocketAddr,
        hop_key_b: [u8; 32],
    ) -> Result<(RelaySessionId, RelaySessionId), RelayError> {
        self.revocations.check_ticket(ticket)?;
        self.sessions.attach(SessionAttachRequest {
            ticket_id: ticket.payload.ticket_id,
            audit_trace_id: ticket.payload.audit_trace_id,
            app_id: ticket.payload.app_id,
            expires_at: ticket.payload.expires_at,
            quota_bytes: ticket.payload.relay_quota_bytes,
            peer_a: ticket.payload.initiator_pk,
            addr_a,
            hop_key_a,
            peer_b: ticket.payload.responder_pk,
            addr_b,
            hop_key_b,
        })
    }

    /// Authenticates and routes a raw 17B-prefixed `0x0C` UDP datagram through the shared relay engine.
    pub fn route_datagram(
        &mut self,
        datagram: &[u8],
        src_addr: SocketAddr,
        now_unix_secs: i64,
    ) -> Result<(SocketAddr, RelayHeader, Bytes), RelayError> {
        self.sessions
            .route_datagram(datagram, src_addr, now_unix_secs, &mut self.ledger)
    }
}

impl PolicyGuard for PeerRelayEngine {
    fn check_ticket(&self, ticket: &SignedTicket) -> PolicyDecision {
        match self.revocations.check_ticket(ticket) {
            Ok(()) => PolicyDecision::Allow,
            Err(err) => PolicyDecision::Deny {
                code: AppErrorCode::PolicyDenied,
                reason: err.to_string(),
            },
        }
    }

    fn check_content(&self, content_id: &ContentId) -> PolicyDecision {
        if self.revocations.is_content_revoked(content_id) {
            PolicyDecision::Deny {
                code: AppErrorCode::ContentRevoked,
                reason: String::from("content revoked in peer relay"),
            }
        } else {
            PolicyDecision::Allow
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use fluxlink_proto::control::{PolicyAction, PolicyTarget, RevocationEntry};
    use fluxlink_proto::ticket::{
        AuditTraceId, PeerId, RelayTarget, TicketFlags, TicketId, TicketPayload,
    };

    use super::*;

    #[test]
    fn peer_relay_enforces_mac_and_revocation_on_attach_and_active_sessions()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut engine = PeerRelayEngine::new(8, 8);
        let ticket = SignedTicket {
            key_id: String::from("k1"),
            payload: TicketPayload {
                version: 1,
                ticket_id: TicketId([3; 16]),
                audit_trace_id: AuditTraceId([4; 16]),
                app_id: 2,
                policy_epoch: 5,
                flags: TicketFlags::ALLOW_PEER_RELAY.union(TicketFlags::ALLOW_RELAY_DATA),
                initiator_pk: PeerId([0x10; 32]),
                responder_pk: PeerId([0x20; 32]),
                relay_target: RelayTarget::Peer {
                    relay_pk: PeerId([0x30; 32]),
                    static_endpoints: Vec::new(),
                },
                relay_quota_bytes: 4096,
                punch_budget: 16,
                issued_at: 100,
                expires_at: 300,
                app_scope: 1,
                app_claims: Vec::new(),
            },
            signature: [0; 64],
        };

        let key_a = [0xA1u8; 32];
        let key_b = [0xB2u8; 32];
        let a = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 5001));
        let b = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 5002));
        let (sid_a, _sid_b) = engine.attach_session(&ticket, a, key_a, b, key_b)?;
        assert_eq!(engine.active_sessions(), 1);

        let frame = RelayHeader::seal_frame(&key_a, sid_a.0, 1, &[0xC0u8; 1200])?;
        let (dst, _, inner) = engine.route_datagram(&frame, a, 150)?;
        assert_eq!(dst, b);
        assert_eq!(inner.len(), 1200);

        let evicted = engine.apply_policy_envelope(PolicyEnvelope {
            sequence: 1,
            min_policy_epoch: 5,
            issued_at: 160,
            entries: vec![RevocationEntry {
                target: PolicyTarget::AppId(2),
                action: PolicyAction::Revoke,
                reason: String::from("app suspended"),
            }],
            key_id: String::from("gov"),
            signature: [0; 64],
        })?;
        assert_eq!(evicted, 1);
        assert_eq!(engine.active_sessions(), 0);
        assert!(engine.attach_session(&ticket, a, key_a, b, key_b).is_err());
        Ok(())
    }
}
