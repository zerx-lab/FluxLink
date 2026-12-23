#![no_main]
//! `RelaySessionTable` against a model that predicts the exact outcome of every operation.
//!
//! Input: eight-byte operations `[op, pick, flags, clock, a, b, c, d]`, see [`Op`]. The model
//! holds the invariants: quota is spent once per ticket across reconnects, a sequence number
//! or an accepted datagram works once, session IDs never return, and a session ends exactly
//! when it is closed, spent, expired, revoked, or left without a current policy.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock, Mutex};

use fluxlink_fuzz::{ISSUED_AT, ISSUER, WindowModel, flip_bit, ticket_payload};
use fluxlink_proto::control::{
    PolicyAction, PolicyEnvelope, PolicyRevision, PolicyTarget, RevocationEntry,
};
use fluxlink_proto::ticket::{PeerId, RelayTarget, SignedTicket, TicketId};
use fluxlink_proto::wire::RelayHeader;
use fluxlink_proto::{AppErrorCode, ProtoError};
use fluxlink_relay::{
    AuditSink, RelayAuditRecord, RelayError, RelaySessionId, RelaySessionTable,
    SessionAttachRequest,
};
use libfuzzer_sys::fuzz_target;

const MAX_OPS: usize = 64;
const MAX_SESSIONS: usize = 3;
const MAX_LEDGER: usize = 5;
/// The table's default: a quarter of the ledger, but at least two.
const PEER_LIMIT: usize = 2;
const MAX_HISTORY: usize = 8;

/// Quota in bytes and lifetime in seconds.
const TICKETS: [(u64, i64); 8] = [
    (1200, 40),
    (2400, 300),
    (1, 300),
    (5000, 120),
    (1200, 300),
    (2400, 60),
    (100, 300),
    (3000, 300),
];

static SIGNED: LazyLock<Vec<SignedTicket>> = LazyLock::new(|| {
    (0_u8..)
        .zip(TICKETS)
        .map(|(index, (quota, lifetime))| {
            let mut payload = ticket_payload(target());
            payload.ticket_id = TicketId([index; 16]);
            payload.initiator_pk = PeerId([10 + index % 3; 32]);
            payload.responder_pk = PeerId([20 + index % 4; 32]);
            payload.relay_quota_bytes = quota;
            payload.expires_at = ISSUED_AT + lifetime;
            SignedTicket::sign("issuer".into(), payload, &ISSUER)
        })
        .collect()
});

fn target() -> RelayTarget {
    RelayTarget::Peer {
        relay_pk: PeerId([3; 32]),
        static_endpoints: Vec::new(),
    }
}

fn address(port: u16) -> SocketAddr {
    SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port)
}

struct Op {
    kind: u8,
    pick: usize,
    flags: u8,
    clock: i64,
    args: [u8; 4],
}

impl Op {
    fn new([kind, pick, flags, clock, args @ ..]: [u8; 8]) -> Self {
        Self {
            kind: kind % 7,
            pick: usize::from(pick),
            flags,
            // Mostly still, sometimes forward, sometimes back across the two-second tolerance.
            clock: match clock {
                0..=127 => 0,
                128..=223 => i64::from(clock) - 128,
                224.. => -i64::from(clock % 5),
            },
            args,
        }
    }

    fn flag(&self, bit: u8) -> bool {
        self.flags & (1 << bit) != 0
    }
}

struct Live {
    first: u32,
    ticket: usize,
    /// Inbound A, inbound B, outbound A, outbound B.
    keys: [[u8; 32]; 4],
    addrs: [SocketAddr; 2],
    generations: [u64; 2],
    windows: [WindowModel; 2],
}

struct Sent {
    datagram: Vec<u8>,
    source: SocketAddr,
    id: u32,
    seq: u32,
    len: u64,
}

struct Model {
    now: i64,
    sequence: u64,
    lease_until: Option<i64>,
    killed: bool,
    revoked: BTreeSet<usize>,
    spent: [u64; TICKETS.len()],
    live: Vec<Live>,
    attached: u32,
    history: Vec<Sent>,
}

fn expires_at(ticket: usize) -> i64 {
    ISSUED_AT + TICKETS[ticket].1
}

impl Model {
    fn observe(&mut self, now: i64) -> Result<(), RelayError> {
        if self.now - now > 2 {
            return Err(RelayError::ClockRollback);
        }
        self.now = self.now.max(now);
        Ok(())
    }

    fn policy(&self) -> Result<(), RelayError> {
        self.lease_until
            .filter(|&until| self.now < until)
            .map(|_| ())
            .ok_or(RelayError::PolicyUnavailable)
    }

    fn expired(&self, ticket: usize) -> Result<(), RelayError> {
        if self.now >= expires_at(ticket) {
            return Err(RelayError::TicketExpired {
                expires_at: expires_at(ticket),
                now: self.now,
            });
        }
        Ok(())
    }

    fn permitted(&self, ticket: usize) -> Result<(), RelayError> {
        self.policy()?;
        self.expired(ticket)?;
        let (code, reason) = if self.killed {
            (AppErrorCode::ContentRevoked, "content unavailable")
        } else if self.revoked.contains(&ticket) {
            (AppErrorCode::PolicyDenied, "authorization revoked")
        } else {
            return Ok(());
        };
        Err(RelayError::Revoked {
            code,
            reason: reason.into(),
        })
    }

    /// What every maintenance step does before anything else.
    fn retire(&mut self) {
        if self.policy().is_err() {
            self.live.clear();
        }
        let now = self.now;
        self.live.retain(|live| now < expires_at(live.ticket));
    }

    fn position(&self, id: u32) -> Option<usize> {
        self.live
            .iter()
            .position(|live| id == live.first || id == live.first + 1)
    }

    /// Unexpired tickets that hold a ledger entry. Call after `retire`.
    fn ledger(&self) -> Vec<usize> {
        (0..TICKETS.len())
            .filter(|&ticket| {
                self.expired(ticket).is_ok()
                    && (self.spent[ticket] > 0
                        || self.live.iter().any(|live| live.ticket == ticket))
            })
            .collect()
    }

    fn admit(&mut self, ticket: usize, now: i64, defect: Defect) -> Result<(), RelayError> {
        self.observe(now)?;
        self.retire();
        self.policy()?;
        if matches!(defect, Defect::Signature) {
            return Err(ProtoError::InvalidSignature.into());
        }
        self.permitted(ticket)?;
        if self.live.iter().any(|live| live.ticket == ticket) {
            return Err(RelayError::TicketInUse);
        }
        if self.spent[ticket] == TICKETS[ticket].0 {
            return Err(RelayError::QuotaExhausted {
                remaining: 0,
                requested: 1,
            });
        }
        if !matches!(defect, Defect::None) {
            return Err(RelayError::Unauthorized);
        }
        if self.live.len() == MAX_SESSIONS {
            return Err(RelayError::SessionTableFull {
                capacity: MAX_SESSIONS,
            });
        }
        let ledger = self.ledger();
        if !ledger.contains(&ticket) {
            if ledger.len() == MAX_LEDGER {
                return Err(RelayError::LedgerCapacityExceeded {
                    capacity: MAX_LEDGER,
                });
            }
            let load = |peer: fn(usize) -> usize| {
                ledger
                    .iter()
                    .filter(|&&other| peer(other) == peer(ticket))
                    .count()
            };
            if load(|ticket| ticket % 3) >= PEER_LIMIT || load(|ticket| ticket % 4) >= PEER_LIMIT {
                return Err(RelayError::PeerLedgerFull {
                    capacity: PEER_LIMIT,
                });
            }
        }
        Ok(())
    }

    fn route(&mut self, sent: &Sent, now: i64, authentic: bool) -> Result<(), RelayError> {
        self.observe(now)?;
        self.policy()?;
        let Some(at) = self.position(sent.id) else {
            return Err(RelayError::UnknownSession {
                session_id: sent.id,
            });
        };
        let ticket = self.live[at].ticket;
        if let Err(error) = self.expired(ticket) {
            self.live.remove(at);
            return Err(error);
        }
        if !authentic {
            return Err(RelayError::InvalidMacTag);
        }
        let live = &mut self.live[at];
        let side = usize::from(sent.id != live.first);
        if live.addrs[side] != sent.source {
            return Err(RelayError::UnconfirmedAddress);
        }
        if !live.windows[side].accept(sent.seq) {
            return Err(RelayError::ReplayedSequence { seq: sent.seq });
        }
        let remaining = TICKETS[ticket].0 - self.spent[ticket];
        if sent.len > remaining {
            self.live.remove(at);
            return Err(RelayError::QuotaExhausted {
                remaining,
                requested: sent.len,
            });
        }
        self.spent[ticket] += sent.len;
        Ok(())
    }
}

#[derive(Clone, Copy)]
enum Defect {
    None,
    Signature,
    WrongPeer,
    SharedKey,
    ZeroKey,
}

/// Bytes forwarded per ticket, as reported to the audit log.
#[derive(Clone, Default)]
struct Audited(Arc<Mutex<HashMap<TicketId, u64>>>);

impl AuditSink for Audited {
    fn record(&self, entry: &RelayAuditRecord) {
        *self
            .0
            .lock()
            .expect("single thread")
            .entry(entry.ticket_id)
            .or_default() += entry.bytes_forwarded;
    }
}

struct Harness {
    table: RelaySessionTable,
    model: Model,
}

impl Harness {
    fn attach(&mut self, op: &Op) {
        let ticket = op.pick % TICKETS.len();
        let defect = match op.flags {
            0..=199 => Defect::None,
            200..=214 => Defect::Signature,
            215..=229 => Defect::WrongPeer,
            230..=244 => Defect::SharedKey,
            245.. => Defect::ZeroKey,
        };
        let mut signed = SIGNED[ticket].clone();
        let mut keys = [1_u8, 2, 3, 4].map(|side| {
            let mut key = [side; 32];
            key[..4].copy_from_slice(&self.model.attached.to_be_bytes());
            key
        });
        let mut peer_a = signed.payload.initiator_pk;
        match defect {
            Defect::None => {}
            Defect::Signature => flip_bit(&mut signed.signature, u64::from(op.args[0])),
            Defect::WrongPeer => peer_a = PeerId([99; 32]),
            Defect::SharedKey => keys[3] = keys[usize::from(op.args[0] % 3)],
            Defect::ZeroKey => keys[usize::from(op.args[0] % 4)] = [0; 32],
        }
        let addrs = [address(1000), address(2000)];
        let request = SessionAttachRequest {
            peer_a,
            addr_a: addrs[0],
            hop_key_a: keys[0],
            peer_b: signed.payload.responder_pk,
            addr_b: addrs[1],
            hop_key_b: keys[1],
        };
        let now = self.model.now + op.clock;
        let expected = self.model.admit(ticket, now, defect);
        let result = self.table.attach_directional(
            signed,
            &ISSUER.verifying_key(),
            &request,
            [keys[2], keys[3]],
            now,
        );
        let ids = result.as_ref().ok().copied();
        assert_eq!(result.map(|_| ()), expected);
        if let Some((a, b)) = ids {
            // Odd and even halves of a pair that was never used before.
            self.model.attached += 1;
            let first = 2 * self.model.attached - 1;
            assert_eq!((a.0, b.0), (first, first + 1));
            self.model.live.push(Live {
                first,
                ticket,
                keys,
                addrs,
                generations: [0; 2],
                windows: Default::default(),
            });
        }
    }

    fn send(&mut self, op: &Op) {
        let Some(live) = pick(&self.model.live, op.pick) else {
            return;
        };
        let side = usize::from(op.flag(0));
        let id = live.first + u32::from(op.flag(0));
        let [high, low, len, bit] = op.args;
        let seq = u32::from(u16::from_be_bytes([high, low]));
        let seq = if op.flag(1) { u32::MAX - seq } else { seq };
        let inner = vec![bit; 1 + usize::from(len) * 1199 / 255];
        let mut datagram = RelayHeader::seal_frame(&live.keys[side], id, seq, &inner)
            .expect("payload fits a frame")
            .to_vec();
        // Keep the type and the session ID, so that the frame reaches authentication.
        let authentic = !(op.flag(2) && op.flag(3));
        if !authentic {
            flip_bit(&mut datagram[5..], u64::from(bit));
        }
        let source = if op.flag(4) && op.flag(5) {
            address(9)
        } else {
            live.addrs[side]
        };
        let (out_id, out_key, out_addr) = (
            live.first + u32::from(!op.flag(0)),
            live.keys[3 - side],
            live.addrs[1 - side],
        );

        let sent = Sent {
            datagram,
            source,
            id,
            seq,
            len: inner.len() as u64,
        };
        let now = self.model.now + op.clock;
        let expected = self.model.route(&sent, now, authentic);
        let routed = if op.flag(6) {
            let mut buffer = sent.datagram.clone();
            let result = self.table.route_datagram_in_place(&mut buffer, source, now);
            if result.is_err() {
                assert_eq!(buffer, sent.datagram, "a rejected datagram was changed");
            }
            result.map(|addr| (addr, buffer))
        } else {
            self.table
                .route_datagram(&sent.datagram, source, now)
                .map(|(addr, packet)| (addr, packet.to_vec()))
        };
        match (routed, expected) {
            (Ok((addr, packet)), Ok(())) => {
                assert_eq!(addr, out_addr);
                let (header, payload) = RelayHeader::decode_frame(&packet).expect("relayed frame");
                assert_eq!((header.session_id, header.seq), (out_id, seq));
                assert!(header.verify_hop_tag(&out_key, payload));
                assert_eq!(payload, inner);
                if self.model.history.len() == MAX_HISTORY {
                    self.model.history.remove(0);
                }
                self.model.history.push(sent);
            }
            (routed, expected) => assert_eq!(routed.map(|_| ()), expected),
        }
    }

    /// A captured datagram never works twice, on a live session or after it ended.
    fn replay(&mut self, op: &Op) {
        if self.model.history.is_empty() {
            return;
        }
        let at = op.pick % self.model.history.len();
        let sent = self.model.history.remove(at);
        let now = self.model.now + op.clock;
        let expected = self.model.route(&sent, now, true);
        assert!(expected.is_err(), "the model accepted a replay");
        let routed = self.table.route_datagram(&sent.datagram, sent.source, now);
        assert_eq!(routed.map(|_| ()), expected);
        self.model.history.push(sent);
    }

    fn close(&mut self, op: &Op) {
        if let Some(live) = pick(&self.model.live, op.pick) {
            let first = live.first;
            self.table
                .close(RelaySessionId(first + u32::from(op.flag(0))));
            self.model.live.retain(|live| live.first != first);
        }
    }

    fn prune(&mut self, op: &Op) {
        let now = self.model.now + op.clock;
        let before = self.model.live.len();
        let expected = self.model.observe(now).map(|()| {
            self.model.retire();
            before - self.model.live.len()
        });
        let pruned = expected.is_ok();
        assert_eq!(self.table.prune(now), expected);
        if pruned {
            let charged = self
                .model
                .ledger()
                .into_iter()
                .filter(|&ticket| self.model.spent[ticket] > 0)
                .count();
            assert_eq!(self.table.charged_tickets(), charged);
        }
    }

    fn policy(&mut self, op: &Op) {
        let now = self.model.now + op.clock;
        let [mask, lease, kind, bit] = op.args;
        let (delta, clear) = (op.flag(0), op.flag(1));
        let (forged, stale) = (kind % 8 == 1, kind % 8 == 2);
        let kill = op.flag(2) && op.flag(3);
        let named: BTreeSet<usize> = (0..TICKETS.len())
            .filter(|ticket| mask & (1 << ticket) != 0)
            .collect();
        let entries = named
            .iter()
            .map(|&ticket| PolicyTarget::Ticket(SIGNED[ticket].payload.ticket_id))
            .chain(kill.then_some(PolicyTarget::GlobalKillSwitch))
            .map(|target| RevocationEntry {
                target,
                action: if clear {
                    PolicyAction::Clear
                } else {
                    PolicyAction::Revoke
                },
                reason: "fuzz".into(),
            })
            .collect();
        let sequence = self.model.sequence + u64::from(!stale);
        let issued_at = self.model.now.max(now);
        let lease_until = issued_at + 1 + i64::from(lease % 60);
        let mut envelope = PolicyEnvelope::sign(
            PolicyRevision {
                sequence,
                base_sequence: delta.then_some(self.model.sequence),
                min_policy_epoch: 1,
                issued_at,
                expires_at: lease_until,
            },
            entries,
            "gov".into(),
            &ISSUER,
        );
        if forged {
            flip_bit(&mut envelope.signature, u64::from(bit));
        }

        let before = self.model.live.len();
        let mut evicted = Vec::new();
        let model = &mut self.model;
        let expected = model.observe(now).and_then(|()| {
            let lapsed = model.policy().is_err();
            if lapsed {
                model.live.clear();
            }
            if forged {
                return Err(ProtoError::InvalidSignature.into());
            }
            if stale {
                return Err(RelayError::StalePolicyEnvelope {
                    current_sequence: sequence,
                    incoming_sequence: sequence,
                });
            }
            if delta && lapsed {
                model.lease_until = None;
                return Err(RelayError::PolicyGap);
            }
            if !delta {
                model.revoked.clear();
                model.killed = false;
            }
            if clear {
                model.revoked.retain(|ticket| !named.contains(ticket));
                model.killed &= !kill;
            } else {
                model.revoked.extend(&named);
                model.killed |= kill;
            }
            model.sequence = sequence;
            model.lease_until = Some(lease_until);
            model.retire();
            for live in std::mem::take(&mut model.live) {
                match model.permitted(live.ticket) {
                    Ok(()) => model.live.push(live),
                    Err(RelayError::Revoked { code, .. }) => {
                        evicted.push((RelaySessionId(live.first), code));
                    }
                    Err(error) => panic!("retired session is still live: {error}"),
                }
            }
            Ok(before - model.live.len())
        });
        let applied = self
            .table
            .apply_policy_envelope(envelope, &ISSUER.verifying_key(), now);
        assert_eq!(applied, expected);
        let mut reported = self.table.last_revoked().to_vec();
        reported.sort_unstable_by_key(|(id, _)| *id);
        evicted.sort_unstable_by_key(|(id, _)| *id);
        assert_eq!(reported, evicted);
    }

    fn rebind(&mut self, op: &Op) {
        let Some(live) = pick(&self.model.live, op.pick) else {
            return;
        };
        let side = usize::from(op.flag(0));
        let (first, ticket, current) = (live.first, live.ticket, live.generations[side]);
        let [port, step, ..] = op.args;
        let addr = address(3000 + u16::from(port));
        let generation = (current + u64::from(step % 4)).saturating_sub(1);
        let payload = &SIGNED[ticket].payload;
        // Naming the other side's peer must not move this side.
        let peer = if (side == 0) != op.flag(1) {
            payload.initiator_pk
        } else {
            payload.responder_pk
        };
        let now = self.model.now + op.clock;
        let expected = self
            .model
            .observe(now)
            .and_then(|()| self.model.permitted(ticket))
            .and_then(|()| {
                if op.flag(1) || generation <= current {
                    return Err(RelayError::UnconfirmedAddress);
                }
                let at = self.model.position(first).expect("picked from live");
                self.model.live[at].addrs[side] = addr;
                self.model.live[at].generations[side] = generation;
                Ok(())
            });
        let id = RelaySessionId(first + u32::from(op.flag(0)));
        assert_eq!(
            self.table
                .confirm_control_path(id, peer, addr, generation, now),
            expected
        );
    }

    fn check(&self) {
        let Model { live, spent, .. } = &self.model;
        assert_eq!(self.table.len(), live.len());
        for live in live {
            assert!(self.table.contains_session(RelaySessionId(live.first)));
            assert!(self.table.contains_session(RelaySessionId(live.first + 1)));
        }
        assert!(!self.table.contains_session(RelaySessionId(0)));
        assert_eq!(self.table.policy().last_sequence(), self.model.sequence);
        assert_eq!(self.table.last_observed_time(), self.model.now);
        for (spent, (quota, _)) in spent.iter().zip(TICKETS) {
            assert!(*spent <= quota, "quota overspent");
        }
    }
}

fn pick<T>(items: &[T], index: usize) -> Option<&T> {
    items.get(index.checked_rem(items.len())?)
}

fuzz_target!(|data: &[u8]| {
    let audited = Audited::default();
    let mut table = RelaySessionTable::new(target(), [3; 16], 1, 1, MAX_SESSIONS, MAX_LEDGER)
        .expect("valid activation");
    table.set_audit_sink(Box::new(audited.clone()));
    let mut harness = Harness {
        table,
        model: Model {
            now: ISSUED_AT,
            sequence: 0,
            lease_until: None,
            killed: false,
            revoked: BTreeSet::new(),
            spent: [0; TICKETS.len()],
            live: Vec::new(),
            attached: 0,
            history: Vec::new(),
        },
    };
    // Start in service: a 60-second snapshot without any revocation.
    harness.policy(&Op::new([5, 0, 0, 0, 0, 59, 0, 0]));
    harness.check();

    let (ops, rest) = data.as_chunks::<8>();
    for op in ops.iter().take(MAX_OPS) {
        let op = Op::new(*op);
        match op.kind {
            0 => harness.send(&op),
            1 => harness.attach(&op),
            2 => harness.replay(&op),
            3 => harness.close(&op),
            4 => harness.prune(&op),
            5 => harness.policy(&op),
            _ => harness.rebind(&op),
        }
        harness.check();
    }

    let Harness { mut table, model } = harness;
    for bytes in [data, rest] {
        assert!(
            table
                .route_datagram(bytes, address(1000), model.now)
                .is_err()
        );
    }
    table.shutdown();
    assert!(table.is_empty());
    // Every forwarded byte is audited once, under the ticket that paid for it.
    let audited = audited.0.lock().expect("single thread");
    for (signed, spent) in SIGNED.iter().zip(model.spent) {
        let bytes = audited.get(&signed.payload.ticket_id).copied();
        assert_eq!(bytes.unwrap_or(0), spent);
    }
});
