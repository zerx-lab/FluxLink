use std::collections::HashMap;
use std::net::SocketAddr;

use bytes::Bytes;
use fluxlink_proto::ticket::{AuditTraceId, PeerId, TicketId};
use fluxlink_proto::wire::RelayHeader;

use crate::RelayError;
use crate::replay::{SeqReplayWindow, TicketReplayLedger};
use crate::revocation::RevocationStore;

/// Per-hop 32-bit relay session identifier placed in `0x0C` outer relay headers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelaySessionId(pub u32);

/// Parameters required to attach a bidirectional relay session.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionAttachRequest {
    /// Capability ticket identifier shared with `TicketReplayLedger`.
    pub ticket_id: TicketId,
    /// Audit trace identifier for structured logging.
    pub audit_trace_id: AuditTraceId,
    /// Registered host application ID.
    pub app_id: u32,
    /// Ticket expiry timestamp (Unix seconds).
    pub expires_at: i64,
    /// Hard byte quota from `TicketPayload::relay_quota_bytes`.
    pub quota_bytes: u64,
    /// Side A peer identity.
    pub peer_a: PeerId,
    /// Side A initial UDP socket address.
    pub addr_a: SocketAddr,
    /// Side A per-hop 32-byte BLAKE3 MAC key derived via `export_keying_material`.
    pub hop_key_a: [u8; 32],
    /// Side B peer identity.
    pub peer_b: PeerId,
    /// Side B initial UDP socket address.
    pub addr_b: SocketAddr,
    /// Side B per-hop 32-byte BLAKE3 MAC key derived via `export_keying_material`.
    pub hop_key_b: [u8; 32],
}

#[derive(Debug, Clone, Copy)]
struct HopState {
    peer_id: PeerId,
    bound_addr: SocketAddr,
    mac_key: [u8; 32],
    seq_window: SeqReplayWindow,
}

/// Active two-hop relay session state bound to a single capability ticket.
#[derive(Debug, Clone)]
pub struct RelaySession {
    /// Ticket identifier shared with `TicketReplayLedger`.
    pub ticket_id: TicketId,
    /// Audit trace identifier for structured logging.
    pub audit_trace_id: AuditTraceId,
    /// Registered host application ID.
    pub app_id: u32,
    /// Ticket expiry timestamp (Unix seconds).
    pub expires_at: i64,
    /// Hard byte quota from `TicketPayload::relay_quota_bytes`.
    pub quota_bytes: u64,
    /// Session ID used by side A when sending to the relay.
    pub session_id_a: RelaySessionId,
    /// Session ID used by side B when sending to the relay.
    pub session_id_b: RelaySessionId,
    hop_a: HopState,
    hop_b: HopState,
}

impl RelaySession {
    /// Returns the currently bound UDP address for side A.
    pub const fn addr_a(&self) -> SocketAddr {
        self.hop_a.bound_addr
    }

    /// Returns the currently bound UDP address for side B.
    pub const fn addr_b(&self) -> SocketAddr {
        self.hop_b.bound_addr
    }
}

#[derive(Debug, Clone, Copy)]
enum HopSide {
    A,
    B,
}

/// Stateless in-memory relay forwarding table managing active sessions and hot revocation.
#[derive(Debug)]
pub struct RelaySessionTable {
    max_sessions: usize,
    next_session_id: u32,
    sessions: HashMap<u64, RelaySession>,
    by_hop_id: HashMap<RelaySessionId, (u64, HopSide)>,
    next_internal_key: u64,
}

impl RelaySessionTable {
    /// Creates a new bounded relay session table.
    pub fn new(max_sessions: usize) -> Self {
        Self {
            max_sessions,
            next_session_id: 1,
            sessions: HashMap::new(),
            by_hop_id: HashMap::new(),
            next_internal_key: 1,
        }
    }

    /// Returns the count of currently active relay sessions.
    pub fn len(&self) -> usize {
        self.sessions.len()
    }

    /// Returns `true` if there are no active relay sessions.
    pub fn is_empty(&self) -> bool {
        self.sessions.is_empty()
    }

    fn alloc_session_id(&mut self) -> RelaySessionId {
        let mut candidate = self.next_session_id;
        loop {
            self.next_session_id = self.next_session_id.wrapping_add(1);
            if self.next_session_id == 0 {
                self.next_session_id = 1;
            }
            let id = RelaySessionId(candidate);
            if !self.by_hop_id.contains_key(&id) {
                return id;
            }
            candidate = self.next_session_id;
        }
    }

    /// Attaches a bidirectional relay session, allocating independent `session_id_a` and `session_id_b`.
    pub fn attach(
        &mut self,
        req: SessionAttachRequest,
    ) -> Result<(RelaySessionId, RelaySessionId), RelayError> {
        if self.sessions.len() >= self.max_sessions {
            return Err(RelayError::SessionTableFull {
                capacity: self.max_sessions,
            });
        }

        let session_id_a = self.alloc_session_id();
        let session_id_b = self.alloc_session_id();
        let key = self.next_internal_key;
        self.next_internal_key = self.next_internal_key.wrapping_add(1);

        let session = RelaySession {
            ticket_id: req.ticket_id,
            audit_trace_id: req.audit_trace_id,
            app_id: req.app_id,
            expires_at: req.expires_at,
            quota_bytes: req.quota_bytes,
            session_id_a,
            session_id_b,
            hop_a: HopState {
                peer_id: req.peer_a,
                bound_addr: req.addr_a,
                mac_key: req.hop_key_a,
                seq_window: SeqReplayWindow::new(),
            },
            hop_b: HopState {
                peer_id: req.peer_b,
                bound_addr: req.addr_b,
                mac_key: req.hop_key_b,
                seq_window: SeqReplayWindow::new(),
            },
        };

        self.sessions.insert(key, session);
        self.by_hop_id.insert(session_id_a, (key, HopSide::A));
        self.by_hop_id.insert(session_id_b, (key, HopSide::B));
        Ok((session_id_a, session_id_b))
    }

    /// Parses and authenticates a raw 17B-prefixed `0x0C` UDP datagram:
    /// 1. Validates wire header and `<= 1200B` inner payload cap.
    /// 2. Verifies per-hop 8B keyed BLAKE3 `tag` BEFORE deducting quota or mutating state (prevents quota `DoS`).
    /// 3. Enforces 64-packet sliding anti-replay window and charges `TicketReplayLedger`.
    /// 4. Heals NAT port rebinding by updating `bound_addr` and returns `(peer_dst, header, inner_payload)`.
    pub fn route_datagram(
        &mut self,
        datagram: &[u8],
        src_addr: SocketAddr,
        now_unix_secs: i64,
        ledger: &mut TicketReplayLedger,
    ) -> Result<(SocketAddr, RelayHeader, Bytes), RelayError> {
        let (header, inner) = RelayHeader::decode_frame(datagram)?;
        let session_id = RelaySessionId(header.session_id);

        let Some(&(key, side)) = self.by_hop_id.get(&session_id) else {
            return Err(RelayError::UnknownSession {
                session_id: session_id.0,
            });
        };

        let Some(session) = self.sessions.get_mut(&key) else {
            return Err(RelayError::UnknownSession {
                session_id: session_id.0,
            });
        };

        let (src_hop, dst_addr) = match side {
            HopSide::A => (&mut session.hop_a, session.hop_b.bound_addr),
            HopSide::B => (&mut session.hop_b, session.hop_a.bound_addr),
        };

        // Mandatory MAC verification BEFORE replay update, quota deduction, or NAT rebinding.
        if !header.verify_hop_tag(&src_hop.mac_key, inner) {
            return Err(RelayError::InvalidMacTag);
        }

        src_hop.seq_window.check_and_accept(header.seq)?;

        if let Err(err) = ledger.charge(
            session.ticket_id,
            session.expires_at,
            session.quota_bytes,
            inner.len() as u64,
            now_unix_secs,
        ) {
            if matches!(
                err,
                RelayError::QuotaExhausted { .. } | RelayError::TicketExpired { .. }
            ) {
                self.remove_internal(key);
            }
            return Err(err);
        }

        src_hop.bound_addr = src_addr;
        Ok((dst_addr, header, Bytes::copy_from_slice(inner)))
    }

    /// Drops all active sessions affected by `revocations`, returning the count removed.
    pub fn evict_revoked(&mut self, revocations: &RevocationStore) -> usize {
        let keys_to_remove: Vec<u64> = self
            .sessions
            .iter()
            .filter_map(|(&key, session)| {
                let revoked = revocations.is_global_kill_switch_active()
                    || revocations.is_app_revoked(session.app_id)
                    || revocations.is_peer_revoked(&session.hop_a.peer_id)
                    || revocations.is_peer_revoked(&session.hop_b.peer_id);
                revoked.then_some(key)
            })
            .collect();

        let count = keys_to_remove.len();
        for key in keys_to_remove {
            self.remove_internal(key);
        }
        count
    }

    fn remove_internal(&mut self, key: u64) {
        if let Some(session) = self.sessions.remove(&key) {
            let _ = self.by_hop_id.remove(&session.session_id_a);
            let _ = self.by_hop_id.remove(&session.session_id_b);
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};

    use fluxlink_proto::control::{PolicyAction, PolicyEnvelope, PolicyTarget, RevocationEntry};

    use super::*;

    #[test]
    fn forged_0x0c_mac_is_rejected_with_zero_quota_deduction_and_no_rebind()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut table = RelaySessionTable::new(16);
        let mut ledger = TicketReplayLedger::new(16);

        let key_a = [0x11u8; 32];
        let key_b = [0x22u8; 32];
        let a1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 10001));
        let attacker = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 99), 6666));
        let a2_rebound = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 1), 20002));
        let b1 = SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 2), 30003));

        let (sid_a, sid_b) = table.attach(SessionAttachRequest {
            ticket_id: TicketId([7; 16]),
            audit_trace_id: AuditTraceId([8; 16]),
            app_id: 1,
            expires_at: 2000,
            quota_bytes: 2400,
            peer_a: PeerId([1; 32]),
            addr_a: a1,
            hop_key_a: key_a,
            peer_b: PeerId([2; 32]),
            addr_b: b1,
            hop_key_b: key_b,
        })?;
        assert_ne!(sid_a, sid_b);

        // Forged 0x0C packet from attacker must fail MAC check with 0 quota deducted and 0 address hijack.
        let forged = RelayHeader::seal_frame(&[0xFFu8; 32], sid_a.0, 1, &[0xC0u8; 1200])?;
        assert_eq!(
            table.route_datagram(&forged, attacker, 1500, &mut ledger),
            Err(RelayError::InvalidMacTag)
        );
        assert!(ledger.is_empty());

        // Authentic packet from A's new NAT port heals rebinding and consumes 1200B quota.
        let pkt_a = RelayHeader::seal_frame(&key_a, sid_a.0, 1, &[0xC0u8; 1200])?;
        let (dst, _, inner) = table.route_datagram(&pkt_a, a2_rebound, 1500, &mut ledger)?;
        assert_eq!(dst, b1);
        assert_eq!(inner.len(), 1200);

        // Return traffic from B routes directly to A's rebound address and uses remaining 1200B quota.
        let pkt_b = RelayHeader::seal_frame(&key_b, sid_b.0, 1, &[0xC0u8; 1200])?;
        let (dst_back, _, _) = table.route_datagram(&pkt_b, b1, 1501, &mut ledger)?;
        assert_eq!(dst_back, a2_rebound);

        // Hot revocation drops active sessions immediately.
        let mut revocations = RevocationStore::new();
        revocations.apply_envelope(PolicyEnvelope {
            sequence: 1,
            min_policy_epoch: 1,
            issued_at: 1502,
            entries: vec![RevocationEntry {
                target: PolicyTarget::Peer(PeerId([2; 32])),
                action: PolicyAction::Revoke,
                reason: String::from("abuse"),
            }],
            key_id: String::from("gov"),
            signature: [0; 64],
        })?;

        assert_eq!(table.evict_revoked(&revocations), 1);
        assert!(table.is_empty());
        Ok(())
    }
}
