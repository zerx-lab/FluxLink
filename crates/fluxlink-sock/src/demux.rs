use fluxlink_proto::ProtoError;
use fluxlink_proto::wire::{
    MAX_RELAY_INNER_PAYLOAD, NatProbePacket, ProbePacket, RelayHeader, WireFirstByte,
};

use crate::SockError;

/// Zero-ambiguity RFC 9443 datagram routing decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DemuxDecision {
    /// Authenticated 20B direct path probe (`0x0A` or `0x0B`).
    FluxLinkProbe(ProbePacket),
    /// Authenticated 17B `0x0C` UDP relay packet header (inner payload offset is `17`).
    FluxLinkRelay {
        /// Decoded 17B outer relay header.
        header: RelayHeader,
        /// Byte length of the inner encrypted QUIC datagram (`<= 1200`).
        inner_len: usize,
    },
    /// Authenticated 20B NAT filtering probe (`0x0D`).
    FluxLinkNatProbe(NatProbePacket),
    /// Reserved byte in `[0x04..=0x0F]` for forward protocol extensions.
    FluxLinkReserved(u8),
    /// Standard QUIC packet (`[64..=127]` Short or `[192..=255]` Long with `grease_quic_bit(false)`).
    QuicDatagram,
    /// Unrecognized non-QUIC/non-FluxLink datagram (dropped silently).
    DropUnknown(u8),
}

/// Classifies an incoming UDP datagram using RFC 9443 first-byte demultiplexing.
pub fn classify_datagram(datagram: &[u8]) -> Result<DemuxDecision, SockError> {
    let Some(&first) = datagram.first() else {
        return Err(SockError::Proto(ProtoError::EmptyBuffer));
    };

    match WireFirstByte::classify(first) {
        WireFirstByte::ProbeReq | WireFirstByte::ProbeResp => {
            Ok(DemuxDecision::FluxLinkProbe(ProbePacket::decode(datagram)?))
        }
        WireFirstByte::RelayData => {
            let (header, inner) = RelayHeader::decode_frame(datagram)?;
            Ok(DemuxDecision::FluxLinkRelay {
                header,
                inner_len: inner.len(),
            })
        }
        WireFirstByte::NatProbe => Ok(DemuxDecision::FluxLinkNatProbe(NatProbePacket::decode(
            datagram,
        )?)),
        WireFirstByte::ReservedPrivate(byte) => Ok(DemuxDecision::FluxLinkReserved(byte)),
        WireFirstByte::QuicShortHeader | WireFirstByte::QuicLongHeader => {
            Ok(DemuxDecision::QuicDatagram)
        }
        WireFirstByte::Other(byte) => Ok(DemuxDecision::DropUnknown(byte)),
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

    let segment_size = gso_segment_size.unwrap_or(total_bytes);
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
            classify_datagram(&probe.encode())?,
            DemuxDecision::FluxLinkProbe(probe)
        );

        let quic_initial = [0xC0u8, 0x00, 0x00, 0x00, 0x01];
        assert_eq!(
            classify_datagram(&quic_initial)?,
            DemuxDecision::QuicDatagram
        );

        let stun = [0x00u8, 0x01, 0x00, 0x08];
        assert_eq!(classify_datagram(&stun)?, DemuxDecision::DropUnknown(0x00));

        let mut relay_pkt = vec![FRAME_RELAY_DATA];
        relay_pkt.extend_from_slice(&42u32.to_be_bytes());
        relay_pkt.extend_from_slice(&7u32.to_be_bytes());
        relay_pkt.extend_from_slice(&[0x55; 8]);
        relay_pkt.extend_from_slice(&[0xC0; 1200]);
        assert_eq!(
            classify_datagram(&relay_pkt)?,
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
    fn relay_segment_plan_splits_gso_and_rejects_oversized_inner_mtu()
    -> Result<(), Box<dyn std::error::Error>> {
        let plan = plan_relay_segments(3600, Some(1200))?;
        assert_eq!(plan.packet_count, 3);
        assert_eq!(plan.segment_size, 1200);

        assert!(matches!(
            plan_relay_segments(1280, None),
            Err(SockError::InvalidRelaySegmentSize {
                segment_size: 1280,
                max_allowed: MAX_RELAY_INNER_PAYLOAD,
            })
        ));
        Ok(())
    }
}
