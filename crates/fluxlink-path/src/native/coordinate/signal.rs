//! Messages with which two peers arrange a traversal. Each takes one control stream of the
//! session. All integers are big-endian, and every message has exactly one encoding.

use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::ops::RangeInclusive;

use bytes::{BufMut, Bytes, BytesMut};
use fluxlink_proto::nat::{FilteringBehavior, MappingBehavior, NatFinding, PortAllocation};

use crate::nat_traversal::Profile;
use crate::rendezvous::{decode_address, encode_address};

const SURVEY: u8 = 3;
const SURVEYED: u8 = 4;
const LAUNCH: u8 = 5;
const START: u8 = 6;
const DECLINED: u8 = 7;

/// Port blocks that a profile can name. The classifier never finds more.
const MAX_BLOCKS: usize = 2;

/// Why one side does not go on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::native) enum Reason {
    Disabled = 1,
    Busy = 2,
    LowChance = 3,
    UnknownNat = 4,
    Unattested = 5,
    Unavailable = 6,
}

impl Reason {
    const ALL: [Self; 6] = [
        Self::Disabled,
        Self::Busy,
        Self::LowChance,
        Self::UnknownNat,
        Self::Unattested,
        Self::Unavailable,
    ];
}

/// `attempt` counts the requests of the initiator. An answer repeats the one of its request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(in crate::native) enum Signal {
    /// Asks the responder for the profile of its NAT.
    Survey {
        attempt: u32,
    },
    Surveyed {
        attempt: u32,
        profile: Profile,
    },
    /// Asks the responder to search now, for at most `budget` pairs.
    Launch {
        attempt: u32,
        observed: SocketAddr,
        profile: Profile,
        budget: NonZeroU16,
    },
    /// The responder starts, with this budget for both sides.
    Start {
        attempt: u32,
        observed: SocketAddr,
        budget: NonZeroU16,
    },
    Declined {
        attempt: u32,
        reason: Reason,
    },
}

impl Signal {
    pub(in crate::native) const KINDS: RangeInclusive<u8> = SURVEY..=DECLINED;

    pub(super) const fn attempt(&self) -> u32 {
        match self {
            Self::Survey { attempt }
            | Self::Surveyed { attempt, .. }
            | Self::Launch { attempt, .. }
            | Self::Start { attempt, .. }
            | Self::Declined { attempt, .. } => *attempt,
        }
    }

    pub(super) fn answers(&self, request: &Self) -> bool {
        self.attempt() == request.attempt()
            && matches!(
                (request, self),
                (_, Self::Declined { .. })
                    | (Self::Survey { .. }, Self::Surveyed { .. })
                    | (Self::Launch { .. }, Self::Start { .. })
            )
    }

    /// The kind, which is the first byte of the stream, and the rest.
    pub(super) fn encode(&self) -> (u8, Bytes) {
        let mut body = BytesMut::with_capacity(64);
        body.put_u32(self.attempt());
        let kind = match self {
            Self::Survey { .. } => SURVEY,
            Self::Surveyed { profile, .. } => {
                put_profile(&mut body, profile);
                SURVEYED
            }
            Self::Launch {
                observed,
                profile,
                budget,
                ..
            } => {
                body.put_slice(&encode_address(*observed));
                put_profile(&mut body, profile);
                body.put_u16(budget.get());
                LAUNCH
            }
            Self::Start {
                observed, budget, ..
            } => {
                body.put_slice(&encode_address(*observed));
                body.put_u16(budget.get());
                START
            }
            Self::Declined { reason, .. } => {
                body.put_u8(*reason as u8);
                DECLINED
            }
        };
        (kind, body.freeze())
    }

    /// `None` for an unknown kind and for anything but the canonical encoding.
    pub(in crate::native) fn decode(kind: u8, body: &[u8]) -> Option<Self> {
        let mut wire = Reader(body);
        let attempt = u32::from_be_bytes(wire.take()?);
        let signal = match kind {
            SURVEY => Self::Survey { attempt },
            SURVEYED => Self::Surveyed {
                attempt,
                profile: wire.profile()?,
            },
            LAUNCH => Self::Launch {
                attempt,
                observed: wire.address()?,
                profile: wire.profile()?,
                budget: NonZeroU16::new(wire.u16()?)?,
            },
            START => Self::Start {
                attempt,
                observed: wire.address()?,
                budget: NonZeroU16::new(wire.u16()?)?,
            },
            DECLINED => {
                let code = wire.u8()?;
                Self::Declined {
                    attempt,
                    reason: Reason::ALL
                        .into_iter()
                        .find(|reason| *reason as u8 == code)?,
                }
            }
            _ => return None,
        };
        wire.0.is_empty().then_some(signal)
    }
}

fn put_profile(body: &mut BytesMut, profile: &Profile) {
    body.put_u8(match profile.mapping {
        NatFinding::Observed(MappingBehavior::Eim) => 1,
        NatFinding::Observed(MappingBehavior::Adm) => 2,
        NatFinding::Observed(MappingBehavior::Apdm) => 3,
        NatFinding::Unknown | NatFinding::Conflicting => 0,
    });
    body.put_u8(match profile.filtering {
        NatFinding::Observed(FilteringBehavior::Eif) => 1,
        NatFinding::Observed(FilteringBehavior::Adf) => 2,
        NatFinding::Observed(FilteringBehavior::Apdf) => 3,
        NatFinding::Unknown | NatFinding::Conflicting => 0,
    });
    match &profile.allocation {
        NatFinding::Observed(PortAllocation::Preserve) => body.put_u8(1),
        NatFinding::Observed(PortAllocation::Sequential { delta }) => {
            body.put_u8(2);
            body.put_i16(*delta);
        }
        NatFinding::Observed(PortAllocation::FullRandom) => body.put_u8(3),
        NatFinding::Observed(PortAllocation::BlockRandom { blocks }) => {
            body.put_u8(4);
            body.put_u8(u8::try_from(blocks.len()).unwrap_or(u8::MAX));
            for block in blocks {
                body.put_u16(*block.start());
                body.put_u16(*block.end());
            }
        }
        NatFinding::Unknown | NatFinding::Conflicting => body.put_u8(0),
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn take<const N: usize>(&mut self) -> Option<[u8; N]> {
        let (head, rest) = self.0.split_first_chunk()?;
        self.0 = rest;
        Some(*head)
    }

    fn u8(&mut self) -> Option<u8> {
        self.take().map(u8::from_be_bytes)
    }

    fn u16(&mut self) -> Option<u16> {
        self.take().map(u16::from_be_bytes)
    }

    fn address(&mut self) -> Option<SocketAddr> {
        decode_address(&self.take::<18>()?).ok()
    }

    fn profile(&mut self) -> Option<Profile> {
        let mapping = match self.u8()? {
            0 => NatFinding::Unknown,
            1 => NatFinding::Observed(MappingBehavior::Eim),
            2 => NatFinding::Observed(MappingBehavior::Adm),
            3 => NatFinding::Observed(MappingBehavior::Apdm),
            _ => return None,
        };
        let filtering = match self.u8()? {
            0 => NatFinding::Unknown,
            1 => NatFinding::Observed(FilteringBehavior::Eif),
            2 => NatFinding::Observed(FilteringBehavior::Adf),
            3 => NatFinding::Observed(FilteringBehavior::Apdf),
            _ => return None,
        };
        let allocation = match self.u8()? {
            0 => NatFinding::Unknown,
            1 => NatFinding::Observed(PortAllocation::Preserve),
            2 => {
                let delta = self.take().map(i16::from_be_bytes)?;
                if delta == 0 {
                    return None;
                }
                NatFinding::Observed(PortAllocation::Sequential { delta })
            }
            3 => NatFinding::Observed(PortAllocation::FullRandom),
            4 => {
                let count = usize::from(self.u8()?);
                if !(1..=MAX_BLOCKS).contains(&count) {
                    return None;
                }
                let blocks = (0..count).map(|_| self.block()).collect::<Option<_>>()?;
                NatFinding::Observed(PortAllocation::BlockRandom { blocks })
            }
            _ => return None,
        };
        Some(Profile {
            mapping,
            filtering,
            allocation,
        })
    }

    fn block(&mut self) -> Option<RangeInclusive<u16>> {
        let (low, high) = (self.u16()?, self.u16()?);
        (low != 0 && low <= high).then_some(low..=high)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    type Test = Result<(), Box<dyn std::error::Error>>;

    fn profile(allocation: NatFinding<PortAllocation>) -> Profile {
        Profile {
            mapping: NatFinding::Observed(MappingBehavior::Apdm),
            filtering: NatFinding::Observed(FilteringBehavior::Adf),
            allocation,
        }
    }

    fn samples() -> Result<Vec<Signal>, Box<dyn std::error::Error>> {
        let budget = NonZeroU16::new(4096).ok_or("zero")?;
        let mut signals = vec![
            Signal::Survey { attempt: 1 },
            Signal::Start {
                attempt: u32::MAX,
                observed: "[2001:db8::1]:9".parse()?,
                budget,
            },
        ];
        signals.extend(Reason::ALL.map(|reason| Signal::Declined { attempt: 7, reason }));
        for allocation in [
            NatFinding::Unknown,
            NatFinding::Observed(PortAllocation::Preserve),
            NatFinding::Observed(PortAllocation::Sequential { delta: -2 }),
            NatFinding::Observed(PortAllocation::FullRandom),
            NatFinding::Observed(PortAllocation::BlockRandom {
                blocks: vec![1..=1, 4000..=u16::MAX],
            }),
        ] {
            signals.push(Signal::Surveyed {
                attempt: 2,
                profile: profile(allocation.clone()),
            });
            signals.push(Signal::Launch {
                attempt: 3,
                observed: "203.0.113.7:4000".parse()?,
                profile: profile(allocation),
                budget,
            });
        }
        Ok(signals)
    }

    #[test]
    fn a_signal_survives_the_wire_and_nothing_shorter_or_longer_does() -> Test {
        for signal in samples()? {
            let (kind, body) = signal.encode();
            assert_eq!(Signal::decode(kind, &body), Some(signal));
            for len in 0..body.len() {
                assert_eq!(Signal::decode(kind, body.get(..len).ok_or("length")?), None);
            }
            let mut longer = body.to_vec();
            longer.push(0);
            assert_eq!(Signal::decode(kind, &longer), None);
        }
        Ok(())
    }

    #[test]
    fn only_canonical_values_are_accepted() {
        let surveyed = |profile: &[u8]| {
            let body = [&[0, 0, 0, 1], profile].concat();
            Signal::decode(SURVEYED, &body).is_some()
        };
        assert!(surveyed(&[3, 3, 3]));
        assert!(surveyed(&[1, 0, 4, 1, 0, 5, 0, 5]));
        for wrong in [
            &[4, 0, 0][..],
            &[0, 4, 0],
            &[0, 0, 5],
            // No step.
            &[3, 0, 2, 0, 0],
            // No block, three blocks, port zero, and a reversed block.
            &[3, 0, 4, 0],
            &[3, 0, 4, 3, 0, 1, 0, 2, 0, 3, 0, 4, 0, 5, 0, 6],
            &[3, 0, 4, 1, 0, 0, 0, 5],
            &[3, 0, 4, 1, 0, 5, 0, 4],
        ] {
            assert!(!surveyed(wrong), "{wrong:?}");
        }
        let start = |port: u8, budget: u8| {
            let mut body = vec![0, 0, 0, 1];
            body.extend([0; 10]);
            body.extend([0xff, 0xff, 192, 0, 2, 1, 0, port, 0, budget]);
            Signal::decode(START, &body).is_some()
        };
        assert!(start(9, 1));
        assert!(!start(0, 1));
        assert!(!start(9, 0));
        for (kind, body) in [(DECLINED, 0), (DECLINED, 7), (2, 1), (8, 1)] {
            assert_eq!(Signal::decode(kind, &[0, 0, 0, 1, body]), None);
        }
    }
}
