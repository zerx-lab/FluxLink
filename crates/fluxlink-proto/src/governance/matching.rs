//! Pure selection over the host's authenticated, short-lived tracker records.
//! Network classifications and advertised bytes are ranking hints, never proof.

use std::ops::Range;

use crate::ticket::PeerId;

use super::{Directory, GovernanceError, Participant};

/// Bounds the work of one match, not the peers of a download: the host asks again without the
/// ones that it already has.
const MAX_PEERS: usize = 64;
const MAX_SPANS: usize = 4096;

/// Fresh observations scoped to the active network/socket. Missing data must
/// remain unknown. `egress` is an opaque host-local diversity bucket, not an IP.
#[derive(Debug, Default, Clone, Copy)]
pub struct Connectivity {
    pub ipv6: bool,
    pub inbound: bool,
    pub stable_mapping: bool,
    pub carrier: Option<u32>,
    pub region: Option<u32>,
    pub egress: Option<u64>,
}

impl Connectivity {
    fn affinity(self, other: Self) -> (u8, bool, bool) {
        let direct = if self.inbound || other.inbound || (self.ipv6 && other.ipv6) {
            3
        } else {
            u8::from(self.stable_mapping) + u8::from(other.stable_mapping)
        };
        (
            direct,
            self.carrier.is_some() && self.carrier == other.carrier,
            self.region.is_some() && self.region == other.region,
        )
    }
}

/// Authenticated announcement. Advertise disjoint, sorted, verified byte spans.
/// Two explicitly opted-in downloaders can meet before either owns a group.
#[derive(Debug)]
pub struct Offer<'a> {
    pub participant: Participant,
    pub network: Connectivity,
    pub available_bytes: &'a [Range<u64>],
    pub co_download: bool,
    pub upload_bytes_per_sec: u64,
    pub expires_at: i64,
}

impl Offer<'_> {
    fn useful(&self, wanted: &Range<u64>) -> Option<u64> {
        if self.available_bytes.len() > MAX_SPANS || self.upload_bytes_per_sec == 0 {
            return None;
        }
        let content = self.participant.enrollment.binding().content_id;
        let mut end = 0;
        let mut useful = 0_u64;
        for span in self.available_bytes {
            if span.start < end || span.is_empty() || span.end > content.total_bytes {
                return None;
            }
            end = span.end;
            useful = useful.saturating_add(
                span.end
                    .min(wanted.end)
                    .saturating_sub(span.start.max(wanted.start)),
            );
        }
        (useful != 0 || self.co_download).then_some(useful)
    }
}

#[derive(Debug)]
pub struct Selection {
    pub requester: Participant,
    pub network: Connectivity,
    pub wanted_bytes: Range<u64>,
    /// At most 64 are selected, however high this is.
    pub limit: usize,
}

#[derive(Debug, Clone, Copy)]
struct Candidate {
    peer: PeerId,
    egress: Option<u64>,
    fresh_exit: bool,
    useful: bool,
    affinity: (u8, bool, bool),
    matched: u64,
    upload: u64,
}

impl Directory {
    /// Validate the requester *before* ranking. Return identities, never arbitrary
    /// dial addresses. Call `issue` again under the current policy for each match.
    /// Offers from another app count only while the published rules link it to the
    /// requester's.
    pub fn select(
        &self,
        request: &Selection,
        offers: &[Offer<'_>],
        now: i64,
    ) -> Result<Vec<PeerId>, GovernanceError> {
        let local = request.requester;
        self.admit(local, now)?;
        if request.wanted_bytes.is_empty()
            || request.wanted_bytes.end > local.enrollment.binding().content_id.total_bytes
        {
            return Err(GovernanceError::Ineligible);
        }
        let limit = request.limit.min(MAX_PEERS).min(offers.len());
        let mut selected = Vec::with_capacity(limit);
        // Validate and score each offer once; only exit diversity changes per round.
        let mut candidates = Vec::new();
        for offer in offers {
            let peer = offer.participant;
            if peer.peer == local.peer
                || peer.enrollment != local.enrollment
                || !self.rules.pairs(local.app_id, peer.app_id)
                || offer.expires_at <= now
                || self.admit(peer, now).is_err()
            {
                continue;
            }
            let Some(useful) = offer.useful(&request.wanted_bytes) else {
                continue;
            };
            candidates.push(Candidate {
                peer: peer.peer,
                egress: offer.network.egress,
                fresh_exit: true,
                useful: useful != 0,
                affinity: request.network.affinity(offer.network),
                matched: useful.min(offer.upload_bytes_per_sec),
                upload: offer.upload_bytes_per_sec,
            });
        }
        // Greedy diversity: prefer another exit over a second correlated path.
        // The registry supplies a bounded, content-indexed slice, and a round passes over it
        // twice.
        for _ in 0..limit {
            let best = candidates.iter().copied().max_by_key(|candidate| {
                (
                    candidate.useful,
                    candidate.fresh_exit,
                    candidate.affinity,
                    candidate.matched,
                    candidate.upload,
                    candidate.peer,
                )
            });
            let Some(best) = best else { break };
            selected.push(best.peer);
            candidates.retain_mut(|candidate| {
                if best.egress.is_some() && candidate.egress == best.egress {
                    candidate.fresh_exit = false;
                }
                candidate.peer != best.peer
            });
        }
        Ok(selected)
    }
}
