#![no_main]
//! First-byte demultiplexing and the probe, NAT probe and relay frame codecs.

use fluxlink_fuzz::{MAC_KEY, flip_bit, selector};
use fluxlink_proto::AppErrorCode;
use fluxlink_proto::wire::{MAX_RELAY_INNER_PAYLOAD, NatProbePacket, ProbePacket, RelayHeader};
use fluxlink_sock::demux::{DemuxDecision, classify_datagram};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let decision = classify_datagram(data);
    let first = data.first().copied();
    assert_eq!(
        decision.is_quic(),
        matches!(first, Some(64..=127 | 192..=255)),
        "only QUIC first bytes may reach the QUIC stack"
    );
    match decision {
        DemuxDecision::Empty => assert!(data.is_empty()),
        DemuxDecision::QuicDatagram => {}
        DemuxDecision::FluxLinkProbe(probe) => check_probe(data, &probe),
        DemuxDecision::FluxLinkNatProbe(probe) => check_nat_probe(data, &probe),
        DemuxDecision::FluxLinkRelay { header, inner_len } => {
            check_relay(data, &header, inner_len);
        }
        DemuxDecision::FluxLinkReserved(byte) => {
            assert_eq!(first, Some(byte));
            assert!(matches!(byte, 0x04..=0x09 | 0x0E..=0x0F));
        }
        DemuxDecision::MalformedPrivate { first: byte, .. } => {
            assert_eq!(first, Some(byte));
            // Each frame type has exactly these structural reasons to be rejected.
            assert!(match byte {
                0x0A | 0x0B => data.len() != 20,
                0x0C => !(18..=17 + MAX_RELAY_INNER_PAYLOAD).contains(&data.len()),
                0x0D => data.len() != 20 || data[2..4] != [0, 0],
                _ => false,
            });
        }
        DemuxDecision::DropUnknown(byte) => {
            assert_eq!(first, Some(byte));
            assert!(matches!(byte, 0x00..=0x03 | 0x10..=0x3F | 0x80..=0xBF));
        }
    }

    if let Some(code) = data.first_chunk::<4>() {
        let raw = u32::from_be_bytes(*code);
        if let Some(code) = AppErrorCode::from_u32(raw) {
            assert_eq!(code.as_u32(), raw);
        }
    }
});

fn check_probe(data: &[u8], probe: &ProbePacket) {
    assert_eq!(probe.encode(), data);
    let signed = ProbePacket::new_authenticated(
        &MAC_KEY,
        probe.kind,
        probe.flags,
        probe.session_tag,
        probe.seq_nonce,
    );
    assert!(signed.verify_e2e_mac(&MAC_KEY));
    assert_eq!(probe.verify_e2e_mac(&MAC_KEY), *probe == signed);
    let mut damaged = signed.encode();
    flip_bit(&mut damaged, selector(&probe.truncated_mac));
    if let Ok(damaged) = ProbePacket::decode(&damaged) {
        assert!(!damaged.verify_e2e_mac(&MAC_KEY));
    }
}

fn check_nat_probe(data: &[u8], probe: &NatProbePacket) {
    assert_eq!(probe.encode(), data);
    let signed = NatProbePacket::new_authenticated(&MAC_KEY, probe.flags, probe.challenge);
    assert!(signed.verify_auth_tag(&MAC_KEY));
    assert_eq!(probe.verify_auth_tag(&MAC_KEY), *probe == signed);
    let mut damaged = signed.encode();
    flip_bit(&mut damaged, selector(&probe.auth_tag));
    if let Ok(damaged) = NatProbePacket::decode(&damaged) {
        assert!(!damaged.verify_auth_tag(&MAC_KEY));
    }
}

fn check_relay(data: &[u8], header: &RelayHeader, inner_len: usize) {
    let (decoded, inner) = RelayHeader::decode_frame(data).expect("classified as a relay frame");
    assert_eq!((decoded, inner.len()), (*header, inner_len));
    assert!((1..=MAX_RELAY_INNER_PAYLOAD).contains(&inner_len));
    assert_eq!([header.encode().as_slice(), inner].concat(), data);

    let sealed = RelayHeader::seal_frame(&MAC_KEY, header.session_id, header.seq, inner)
        .expect("a decoded payload fits a frame");
    let (signed, _) = RelayHeader::decode_frame(&sealed).expect("sealed frame");
    assert!(signed.verify_hop_tag(&MAC_KEY, inner));
    assert_eq!(header.verify_hop_tag(&MAC_KEY, inner), *header == signed);
    let mut damaged = sealed.to_vec();
    flip_bit(&mut damaged, selector(&header.tag));
    if let Ok((damaged, inner)) = RelayHeader::decode_frame(&damaged) {
        assert!(!damaged.verify_hop_tag(&MAC_KEY, inner));
    }
}
