//! Which addresses a relayed session may reach directly.
//!
//! The peer names the addresses that noq probes, and it may start any number of rounds. The
//! limits therefore apply where packets leave: a peer cannot aim this host at third parties.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use crate::native::{canonical, reachable};

/// As for a punch: at most this many destinations, whatever the ticket allows.
const MAX_TARGETS: usize = 8;
/// Packets to an address that has not proved to be the peer. Two full noq rounds fit.
const PACKETS_PER_TARGET: usize = 32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Target {
    Probed(usize),
    /// QUIC has validated a path of this session to the address.
    Validated,
}

#[derive(Debug)]
pub(crate) struct DirectGate {
    open: AtomicBool,
    /// A direct path carries the session, so it can outlive the relay.
    carries_session: AtomicBool,
    /// The physical socket's address.
    local: SocketAddr,
    /// The relayed peer's address within the session's endpoint.
    relay: SocketAddr,
    budget: usize,
    /// Whether the ticket has paid for more than the automatic search.
    can_traverse: bool,
    /// Rest of the ticket's punch budget, for a traversal.
    spare: AtomicUsize,
    targets: Mutex<HashMap<SocketAddr, Target>>,
}

impl DirectGate {
    /// `punch_budget` counts destinations, as it does for a punch.
    pub(crate) fn new(local: SocketAddr, relay: SocketAddr, punch_budget: usize) -> Self {
        let budget = punch_budget.min(MAX_TARGETS);
        Self {
            open: AtomicBool::new(false),
            carries_session: AtomicBool::new(false),
            local,
            relay,
            budget,
            can_traverse: punch_budget > budget,
            spare: AtomicUsize::new(punch_budget.saturating_sub(budget)),
            targets: Mutex::new(HashMap::new()),
        }
    }

    /// Lets direct packets through. Until then the session exists only on the relay.
    pub(crate) fn open(&self) {
        self.open.store(true, Ordering::Release);
    }

    pub(crate) fn is_open(&self) -> bool {
        self.open.load(Ordering::Acquire)
    }

    pub(crate) fn set_carries_session(&self, carries: bool) {
        self.carries_session.store(carries, Ordering::Release);
    }

    pub(crate) fn carries_session(&self) -> bool {
        self.carries_session.load(Ordering::Acquire)
    }

    pub(crate) const fn budget(&self) -> usize {
        self.budget
    }

    pub(crate) const fn can_traverse(&self) -> bool {
        self.can_traverse
    }

    pub(crate) const fn relay(&self) -> SocketAddr {
        self.relay
    }

    pub(crate) const fn local(&self) -> SocketAddr {
        self.local
    }

    /// What is left of the ticket's budget for traversals.
    pub(crate) fn spare(&self) -> usize {
        self.spare.load(Ordering::Acquire)
    }

    /// Takes up to `wanted` attempts for a traversal. They are never given back.
    pub(crate) fn take_spare(&self, wanted: usize) -> usize {
        self.spare
            .update(Ordering::AcqRel, Ordering::Acquire, |spare| {
                spare.saturating_sub(wanted)
            })
            .min(wanted)
    }

    /// Admits an address from which the peer has answered an authenticated probe.
    pub(crate) fn grant(&self, target: SocketAddr) {
        self.targets
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(canonical(target), Target::Validated);
    }

    /// Charges `packets` to `target`. `false` means that they must not be sent.
    pub(super) fn admit(&self, target: SocketAddr, packets: usize) -> bool {
        if !self.is_open() {
            return false;
        }
        let target = canonical(target);
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        let known = targets.len();
        match targets.entry(target) {
            Entry::Occupied(mut entry) => match entry.get_mut() {
                Target::Validated => true,
                Target::Probed(sent) => {
                    let total = sent.saturating_add(packets);
                    let allowed = total <= PACKETS_PER_TARGET;
                    if allowed {
                        *sent = total;
                    }
                    allowed
                }
            },
            Entry::Vacant(entry) => {
                let allowed = known < self.budget
                    && packets <= PACKETS_PER_TARGET
                    && reachable(self.local, false, target);
                if allowed {
                    entry.insert(Target::Probed(packets));
                }
                allowed
            }
        }
    }

    /// Lifts the packet limit once QUIC has validated a path to `target`.
    pub(crate) fn validate(&self, target: SocketAddr) {
        let mut targets = self.targets.lock().unwrap_or_else(PoisonError::into_inner);
        // Only an address that passed `admit` can have been validated by our own challenge.
        if let Some(state) = targets.get_mut(&canonical(target)) {
            *state = Target::Validated;
        }
    }
}

#[cfg(test)]
mod tests {
    use fluxlink_sock::MappedAddr;

    use super::*;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn closed(budget: usize) -> Result<DirectGate, std::net::AddrParseError> {
        let relay = MappedAddr::from_slot(1).as_socket_addr();
        Ok(DirectGate::new("192.0.2.1:4000".parse()?, relay, budget))
    }

    fn gate(budget: usize) -> Result<DirectGate, std::net::AddrParseError> {
        let gate = closed(budget)?;
        gate.open();
        Ok(gate)
    }

    #[test]
    fn a_closed_gate_and_a_ticket_without_budget_send_nothing() -> Test {
        let peer = "198.51.100.1:1".parse()?;
        assert!(!closed(8)?.admit(peer, 1));
        assert!(!gate(0)?.admit(peer, 1));
        Ok(())
    }

    #[test]
    fn budget_counts_destinations_and_never_exceeds_the_hard_cap() -> Test {
        for (budget, expected) in [(2, 2), (1000, MAX_TARGETS)] {
            let gate = gate(budget)?;
            let admitted = (1..=20_u16)
                .filter(|port| gate.admit(SocketAddr::new([198, 51, 100, 1].into(), *port), 1))
                .count();
            assert_eq!(admitted, expected);
            // A known destination does not count again.
            assert!(gate.admit("198.51.100.1:1".parse()?, 1));
        }
        Ok(())
    }

    #[test]
    fn repeated_rounds_stop_at_the_packet_limit_until_the_path_is_validated() -> Test {
        let gate = gate(1)?;
        let peer: SocketAddr = "198.51.100.1:1".parse()?;
        let mapped: SocketAddr = "[::ffff:198.51.100.1]:1".parse()?;
        assert!(gate.admit(peer, PACKETS_PER_TARGET - 1));
        assert!(!gate.admit(mapped, 2), "a batch must not overshoot");
        assert!(gate.admit(mapped, 1));
        assert!(!gate.admit(peer, 1));
        gate.validate("198.51.100.2:1".parse()?);
        assert!(!gate.admit(peer, 1), "another address was validated");
        gate.validate(mapped);
        assert!(gate.admit(peer, 1000));
        Ok(())
    }

    #[test]
    fn a_traversal_gets_only_what_the_automatic_upgrade_leaves() -> Test {
        assert_eq!(closed(MAX_TARGETS)?.take_spare(1), 0);
        let gate = gate(MAX_TARGETS + 10)?;
        assert_eq!(gate.take_spare(4), 4);
        assert_eq!(gate.take_spare(100), 6);
        assert_eq!(gate.take_spare(1), 0);
        Ok(())
    }

    #[test]
    fn a_proven_address_needs_no_budget() -> Test {
        let gate = gate(1)?;
        assert!(gate.admit("198.51.100.1:1".parse()?, 1));
        let proven = "198.51.100.1:2".parse()?;
        assert!(!gate.admit(proven, 1));
        gate.grant(proven);
        assert!(gate.admit(proven, 1000));
        Ok(())
    }

    #[test]
    fn unusable_destinations_do_not_spend_budget() -> Test {
        let gate = gate(1)?;
        for target in [
            "127.0.0.1:1",
            "0.0.0.0:1",
            "224.0.0.1:1",
            "255.255.255.255:1",
            "169.254.0.1:1",
            "198.51.100.1:0",
            "192.0.2.1:4000",
            "[2001:db8::1]:1",
        ] {
            assert!(!gate.admit(target.parse()?, 1), "{target}");
        }
        assert!(gate.admit("198.51.100.1:1".parse()?, 1));
        Ok(())
    }
}
