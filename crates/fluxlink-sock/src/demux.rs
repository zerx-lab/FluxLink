use fluxlink_proto::ProtoError;
use fluxlink_proto::wire::{
    MAX_RELAY_INNER_PAYLOAD, NatProbePacket, ProbePacket, RelayHeader, WireFirstByte,
};

use crate::SockError;

/// Zero-ambiguity RFC 9443 datagram routing decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DemuxDecision {
    /// 20B direct path probe (`0x0A` or `0x0B`). Not yet authenticated: the caller must run
    /// `ProbePacket::verify_e2e_mac` and `ProbeReplayWindow` before trusting it.
    FluxLinkProbe(ProbePacket),
    /// 17B `0x0C` UDP relay packet header (inner payload offset is `17`). Not yet authenticated.
    FluxLinkRelay {
        /// Decoded 17B outer relay header.
        header: RelayHeader,
        /// Byte length of the inner encrypted QUIC datagram (`1..=1200`).
        inner_len: usize,
    },
    /// 20B NAT filtering probe (`0x0D`). Not yet authenticated.
    FluxLinkNatProbe(NatProbePacket),
    /// Reserved byte in `[0x04..=0x0F]` for forward protocol extensions.
    FluxLinkReserved(u8),
    /// Standard QUIC packet (`[64..=127]` Short or `[192..=255]` Long with `grease_quic_bit(false)`).
    QuicDatagram,
    /// Private-range frame whose structure is invalid. Dropped silently.
    MalformedPrivate {
        /// First byte of the rejected datagram.
        first: u8,
        /// Structural decode failure.
        error: ProtoError,
    },
    /// Zero-length datagram.
    Empty,
    /// Unrecognized non-QUIC/non-FluxLink datagram (dropped silently).
    DropUnknown(u8),
}

impl DemuxDecision {
    /// Whether the datagram must be handed to the QUIC stack.
    pub const fn is_quic(&self) -> bool {
        matches!(self, Self::QuicDatagram)
    }
}

/// Classifies an incoming UDP datagram using RFC 9443 first-byte demultiplexing.
///
/// Total function: it never fails and never returns an error for attacker-controlled bytes, so a
/// receive loop cannot be turned into a denial of service by one malformed datagram. Frames that
/// fail structural decoding are reported as [`DemuxDecision::MalformedPrivate`] for metrics and
/// dropped by the caller.
pub fn classify_datagram(datagram: &[u8]) -> DemuxDecision {
    let Some(&first) = datagram.first() else {
        return DemuxDecision::Empty;
    };

    match WireFirstByte::classify(first) {
        WireFirstByte::ProbeReq | WireFirstByte::ProbeResp => match ProbePacket::decode(datagram) {
            Ok(packet) => DemuxDecision::FluxLinkProbe(packet),
            Err(error) => DemuxDecision::MalformedPrivate { first, error },
        },
        WireFirstByte::RelayData => match RelayHeader::decode_frame(datagram) {
            Ok((header, inner)) => DemuxDecision::FluxLinkRelay {
                header,
                inner_len: inner.len(),
            },
            Err(error) => DemuxDecision::MalformedPrivate { first, error },
        },
        WireFirstByte::NatProbe => match NatProbePacket::decode(datagram) {
            Ok(packet) => DemuxDecision::FluxLinkNatProbe(packet),
            Err(error) => DemuxDecision::MalformedPrivate { first, error },
        },
        WireFirstByte::ReservedPrivate(byte) => DemuxDecision::FluxLinkReserved(byte),
        WireFirstByte::QuicShortHeader | WireFirstByte::QuicLongHeader => {
            DemuxDecision::QuicDatagram
        }
        WireFirstByte::Other(byte) => DemuxDecision::DropUnknown(byte),
    }
}

/// GSO split plan for encapsulating outbound Path 0 QUIC transmits into individual `0x0C` packets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelaySegmentPlan {
    /// Total inner QUIC datagram bytes to send.
    pub total_bytes: usize,
    /// Per-packet inner payload size (`<= MAX_RELAY_INNER_PAYLOAD`).
    pub segment_size: usize,
    /// Number of separate `0x0C` packets required (each receives its own 17B outer header).
    pub packet_count: usize,
}

/// Computes the deterministic Path 0 GSO split plan enforcing `segment_size <= 1200B`.
pub fn plan_relay_segments(
    total_bytes: usize,
    gso_segment_size: Option<usize>,
) -> Result<RelaySegmentPlan, SockError> {
    if total_bytes == 0 {
        return Err(SockError::Proto(ProtoError::EmptyBuffer));
    }

    let segment_size = gso_segment_size.unwrap_or(total_bytes).min(total_bytes);
    if segment_size == 0 || segment_size > MAX_RELAY_INNER_PAYLOAD {
        return Err(SockError::InvalidRelaySegmentSize {
            segment_size,
            max_allowed: MAX_RELAY_INNER_PAYLOAD,
        });
    }

    let packet_count = total_bytes.div_ceil(segment_size);
    Ok(RelaySegmentPlan {
        total_bytes,
        segment_size,
        packet_count,
    })
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::wire::{FRAME_RELAY_DATA, ProbeKind};

    use super::*;

    #[test]
    fn demux_routes_quic_private_and_unknown_packets() -> Result<(), Box<dyn std::error::Error>> {
        let probe = ProbePacket {
            kind: ProbeKind::Response,
            flags: 0,
            session_tag: [7; 6],
            seq_nonce: 99,
            truncated_mac: [0xAB; 8],
        };
        assert_eq!(
            classify_datagram(&probe.encode()),
            DemuxDecision::FluxLinkProbe(probe)
        );

        let quic_initial = [0xC0u8, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            classify_datagram(&quic_initial),
            DemuxDecision::QuicDatagram
        );
        assert!(classify_datagram(quic_initial.get(..1).ok_or("prefix")?).is_quic());

        let stun = [0x00u8, 0x01, 0x00, 0x08];
        assert_eq!(classify_datagram(&stun), DemuxDecision::DropUnknown(0x00));

        let mut relay_pkt = vec![FRAME_RELAY_DATA];
        relay_pkt.extend_from_slice(&42u32.to_be_bytes());
        relay_pkt.extend_from_slice(&7u32.to_be_bytes());
        relay_pkt.extend_from_slice(&[0x55; 8]);
        relay_pkt.extend_from_slice(&[0xC0; 1200]);
        assert_eq!(
            classify_datagram(&relay_pkt),
            DemuxDecision::FluxLinkRelay {
                header: RelayHeader {
                    session_id: 42,
                    seq: 7,
                    tag: [0x55; 8],
                },
                inner_len: 1200,
            }
        );
        Ok(())
    }

    #[test]
    fn demux_never_fails_on_hostile_or_truncated_datagrams()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_eq!(classify_datagram(&[]), DemuxDecision::Empty);

        // One spoofed short private frame must classify as droppable, never as an error.
        for (first, expected_len) in [(FRAME_RELAY_DATA, 17), (0x0A, 20), (0x0B, 20), (0x0D, 20)] {
            let truncated = vec![first; usize::try_from(expected_len - 1)?];
            assert!(
                matches!(
                    classify_datagram(&truncated),
                    DemuxDecision::MalformedPrivate { first: f, .. } if f == first
                ),
                "first byte {first:#04X} was not classified as malformed"
            );
        }

        // An inner payload above the relay ceiling is rejected structurally, not forwarded.
        let mut oversized = vec![FRAME_RELAY_DATA];
        oversized.extend_from_slice(&[0u8; 16]);
        oversized.extend_from_slice(&[0xC0; MAX_RELAY_INNER_PAYLOAD + 1]);
        assert_eq!(
            classify_datagram(&oversized),
            DemuxDecision::MalformedPrivate {
                first: FRAME_RELAY_DATA,
                error: ProtoError::RelayPayloadTooLarge {
                    max: MAX_RELAY_INNER_PAYLOAD,
                    actual: MAX_RELAY_INNER_PAYLOAD + 1,
                },
            }
        );

        assert_eq!(
            classify_datagram(&[0x07, 0x01]),
            DemuxDecision::FluxLinkReserved(0x07)
        );
        Ok(())
    }

    #[test]
    fn relay_segment_plan_preserves_udp_boundaries() -> Result<(), Box<dyn std::error::Error>> {
        let plan = plan_relay_segments(3600, Some(1200))?;
        assert_eq!(plan.packet_count, 3);
        assert_eq!(plan.segment_size, 1200);

        for (len, stride) in [(1280, None), (2904, Some(1452))] {
            assert!(matches!(
                plan_relay_segments(len, stride),
                Err(SockError::InvalidRelaySegmentSize { .. })
            ));
        }

        assert!(matches!(
            plan_relay_segments(1200, Some(0)),
            Err(SockError::InvalidRelaySegmentSize {
                segment_size: 0,
                max_allowed: MAX_RELAY_INNER_PAYLOAD,
            })
        ));
        assert!(matches!(
            plan_relay_segments(0, None),
            Err(SockError::Proto(ProtoError::EmptyBuffer))
        ));
        Ok(())
    }
}
