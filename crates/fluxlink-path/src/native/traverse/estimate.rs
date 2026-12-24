//! The chance that a search finds a path, from what both sides know about their NATs.
//!
//! QUIC needs one pair of addresses that works in both directions. A NAT with a port per socket
//! answers from the port that was hit, so one lucky guess can be enough. A NAT with a port per
//! destination answers from yet another port, so there both sides usually have to guess right.
//!
//! The formulas are approximations. A packet-level simulation of the search differs by about
//! 0.2 at most, with two exceptions. For blocks of less than some 200 ports, the chance can be
//! higher than estimated. If an open NAT has hardly more ports than the peer has sockets, the
//! delay decides, which is unknown: see [`ANSWER_ROOM`].
//!
//! If a NAT may use several addresses, the model takes its new ports as spread evenly over all
//! of them, and one counter as shared by all. Of these cases, the simulation covers only random
//! ports on two addresses, searched by a peer with a known port. Otherwise it knows one address
//! per side.

use std::f64::consts::LN_2;

use fluxlink_proto::nat::{FilteringBehavior, MappingBehavior, NatFinding, PortAllocation};

use super::{ExternalPorts, Layout};

/// Chance of two open NATs that count, from a simulation, as are the constants in [`per_pair`].
/// All belong to the guesses of [`ExternalPorts::predict_aligned`].
const OPEN_COUNTING: f64 = 0.14;
/// Ports that a NAT gives out in 40 milliseconds: nine batches of the search. It must have more
/// left than it gives out before the first guess arrives, or it cannot answer. The estimate
/// takes every one-way delay up to that as equally likely.
const ANSWER_ROOM: f64 = 72.0;

/// The external ports that a side's sockets get.
#[derive(Clone, Copy)]
enum Ports {
    /// The observed one, which the peer tries.
    Known,
    /// The next ones, with this many left before the range ends.
    Next(f64),
    /// Any of this many on all addresses together, besides the observed one of each.
    Random(f64),
}

/// One side of the search.
#[derive(Clone, Copy)]
pub(super) struct Side {
    ports: Ports,
    /// Every pair of socket and target gets a port of its own.
    per_pair: bool,
    /// Its NAT admits the peer from any port, once this side has sent to the peer's address.
    open: bool,
    /// How many addresses its NAT may use.
    addresses: f64,
    sockets: f64,
    targets: f64,
}

impl Side {
    /// `None` if the evidence does not tell how the NAT chooses ports, or names none.
    pub(super) fn new(external: &ExternalPorts, layout: &Layout) -> Option<Self> {
        let addresses = float(external.addresses().len());
        let ports = match (&external.mapping, &external.allocation) {
            (NatFinding::Observed(MappingBehavior::Eim), _)
            | (NatFinding::Observed(_), NatFinding::Observed(PortAllocation::Preserve)) => {
                Ports::Known
            }
            (NatFinding::Observed(_), NatFinding::Observed(allocation)) => {
                choice(external, allocation, addresses)?
            }
            _ => return None,
        };
        Some(Self {
            ports,
            per_pair: external.mapping == NatFinding::Observed(MappingBehavior::Apdm)
                && !matches!(ports, Ports::Known),
            open: matches!(
                external.filtering,
                NatFinding::Observed(FilteringBehavior::Eif | FilteringBehavior::Adf)
            ),
            addresses,
            sockets: float(layout.sockets.max(1)),
            targets: float(layout.targets),
        })
    }

    /// How many ports of the peer this side tries: see [`Self::tries`].
    fn guesses(self, peer: Self) -> f64 {
        self.tries(peer, f64::INFINITY)
    }

    /// How many ports of the peer the first `limit` targets try. On each address, the first one
    /// is the observed port, which none of the peer's new sockets gets. For a NAT that counts,
    /// a port is tried once it has been tried on every address.
    fn tries(self, peer: Self, limit: f64) -> f64 {
        let targets = self.targets.min(limit);
        match peer.ports {
            Ports::Known => 1.0,
            Ports::Next(left) => (targets / peer.addresses - 1.0).min(left).max(0.0),
            Ports::Random(space) => (targets - peer.addresses).min(space).max(0.0),
        }
    }

    /// The chance that a guess hits one of the ports that the peer's sockets have, if each has
    /// one.
    fn finds(self, peer: Self) -> f64 {
        let guesses = self.guesses(peer);
        match peer.ports {
            Ports::Known => 1.0,
            Ports::Next(_) => guesses.min(1.0),
            Ports::Random(space) => {
                let ports = peer.sockets.min(space);
                1.0 - (1.0 - ports.max(guesses) / space).powf(ports.min(guesses))
            }
        }
    }

    /// How many guesses of a side with a port per pair count. Once its NAT has used up its
    /// `Random` ports, or has counted beyond the `window` that the peer tries, more do not.
    fn useful(self, peer: Self, window: f64) -> f64 {
        let ports = match self.ports {
            Ports::Random(space) => self.supply(space, peer),
            Ports::Known | Ports::Next(_) => window,
        };
        self.tries(peer, ports / self.sockets)
    }

    /// How many pairs of a side with a port per pair get one of `space` ports. An open NAT also
    /// spends them on answers to the peer, whose equally many packets hit a growing share `m`
    /// of the ports: each pair takes `1 + m` of them. That ends when the peer has no port left
    /// to send from.
    fn supply(self, space: f64, peer: Self) -> f64 {
        if !self.open {
            return space;
        }
        let all = space * LN_2;
        let answered = match peer.ports {
            Ports::Random(ports) if peer.per_pair => all.min(ports),
            _ => all,
        };
        let taken = space * (answered / space).exp_m1();
        answered + (space - taken).max(0.0)
    }
}

/// The chance from 0 to 1. The order of the sides makes no difference.
pub(super) fn success(a: Side, b: Side) -> f64 {
    let chance = match (a.per_pair, b.per_pair) {
        (false, false) => per_socket(a, b),
        (false, true) => mixed(a, b),
        (true, false) => mixed(b, a),
        (true, true) => per_pair(a, b),
    };
    chance.clamp(0.0, 1.0)
}

/// Both NATs keep the port of a socket for the whole peer, so one hit opens the path if the
/// NAT that was hit is open. Otherwise each side has to hit the other.
fn per_socket(a: Side, b: Side) -> f64 {
    let (from_a, from_b) = (a.finds(b), b.finds(a));
    let only = |hit: f64, miss: f64, open: bool| if open { hit * (1.0 - miss) } else { 0.0 };
    from_a * from_b + (only(from_a, from_b, b.open) + only(from_b, from_a, a.open))
}

/// `a` keeps the port of a socket, `b` has one per pair.
fn mixed(a: Side, b: Side) -> f64 {
    let guesses = a.guesses(b);
    // `b` hits a socket of `a`, which has to know that very port of `b` unless it is open.
    let window = if a.open { f64::INFINITY } else { guesses };
    let hits = b.useful(a, window);
    let answered = if a.open { 1.0 } else { a.finds(b) };
    let missed = match a.ports {
        Ports::Known => 1.0 - answered,
        Ports::Next(_) => (1.0 - answered).powf(hits.min(a.sockets)),
        Ports::Random(space) => (1.0 - answered * (a.sockets / space).min(1.0)).powf(hits),
    };
    if !b.open {
        return 1.0 - missed;
    }
    // `a` hits any port of `b`, whose answer opens a new port for each such socket of `a`. If
    // `a` is not open, it has to hit one of those as well.
    let met = match b.ports {
        Ports::Random(space) => {
            // `b` goes on taking ports while `a` sends its first packets to the observed one.
            let room = (space - a.sockets).max(0.0);
            let live = (b.sockets * b.targets / space).min(1.0);
            let learned = if a.open {
                1.0
            } else {
                1.0 - (1.0 - guesses / space).powf(a.sockets)
            };
            let heard = guesses.min(room / a.sockets);
            (room / ANSWER_ROOM).min(1.0) * (1.0 - (1.0 - live * learned).powf(heard))
        }
        // The new ports lie beyond those that `a` tries.
        Ports::Known | Ports::Next(_) if a.open => guesses.min(1.0),
        Ports::Known | Ports::Next(_) => 0.0,
    };
    1.0 - missed * (1.0 - met)
}

/// Every pair has a port of its own on both sides, so two pairs have to hit each other.
fn per_pair(a: Side, b: Side) -> f64 {
    // Two NATs that count are tried on their observed addresses only, so a pair can meet only
    // if both take those.
    let elsewhere = a.addresses * b.addresses;
    if a.open && b.open {
        // Any hit gets through, but its answer comes from another port. The search ends on
        // such a pair, on which QUIC cannot start. Only NATs that count can meet before that,
        // on their very first ports.
        return match (a.ports, b.ports) {
            (Ports::Next(left_a), Ports::Next(left_b)) => {
                OPEN_COUNTING * left_a.min(left_b).min(1.0) / elsewhere
            }
            _ => 0.0,
        };
    }
    let share = |side: Side, peer: Side, space: f64| {
        side.sockets * side.useful(peer, f64::INFINITY) / space
    };
    let one_random = |random: Side, space: f64, next: Side| {
        // The first pairs of `next` go to the ports that `random` no longer hands out.
        let met = random
            .useful(next, f64::INFINITY)
            .min(next.sockets * next.targets);
        random.sockets * (met - next.sockets * random.addresses).max(0.0) / space
    };
    let expected = match (a.ports, b.ports) {
        (Ports::Random(space_a), Ports::Random(space_b)) => {
            share(a, b, space_a) * share(b, a, space_b)
        }
        (Ports::Random(space), _) => one_random(a, space, b),
        (_, Ports::Random(space)) => one_random(b, space, a),
        (Ports::Next(left_a), Ports::Next(left_b)) => {
            let steps = a.targets.min(b.targets).min(left_a.min(left_b));
            // Each doubling of the steps adds the same expectation, because the guess for step
            // `n` lies within a fixed range of ratios to `n`. The answers of an open NAT take
            // ports too, which moves it to where the guesses are densest.
            let (rate, first) = if a.open || b.open {
                (0.47, 5.2)
            } else {
                (0.25, 3.2)
            };
            rate * (steps / first).ln_1p() / elsewhere
        }
        (Ports::Known, _) | (_, Ports::Known) => return per_socket(a, b),
    };
    1.0 - (-expected).exp()
}

fn choice(external: &ExternalPorts, allocation: &PortAllocation, addresses: f64) -> Option<Ports> {
    let observed = external.observed.port();
    Some(match allocation {
        PortAllocation::Preserve => Ports::Known,
        PortAllocation::Sequential { delta } => {
            let room = if *delta > 0 {
                u16::MAX.saturating_sub(observed)
            } else {
                observed.saturating_sub(1)
            };
            Ports::Next(f64::from(room.checked_div(delta.unsigned_abs())?))
        }
        PortAllocation::BlockRandom { .. } | PortAllocation::FullRandom => {
            match external.count_random_ports(allocation) {
                0 => return None,
                space => Ports::Random(float(space) * addresses),
            }
        }
    })
}

/// Exact for all counts of ports, sockets and targets.
fn float(count: usize) -> f64 {
    u32::try_from(count).map_or(f64::INFINITY, f64::from)
}
