use bytes::{Buf, BufMut, Bytes, BytesMut};

use crate::ProtoError;

/// Inclusive RFC 9443 unallocated first-byte range reserved for `FluxLink` private frames.
///
/// Requires `grease_quic_bit(false)` on both QUIC endpoints so QUIC headers remain strictly
/// within `[64..=127]` (Short) and `[192..=255]` (Long).
pub const PRIVATE_FRAME_RANGE_START: u8 = 0x04;
/// Upper inclusive bound of the `FluxLink` private frame range.
pub const PRIVATE_FRAME_RANGE_END: u8 = 0x0F;

/// `ProbeReq` frame type byte (20B fixed).
pub const FRAME_PROBE_REQ: u8 = 0x0A;
/// `ProbeResp` frame type byte (20B fixed).
pub const FRAME_PROBE_RESP: u8 = 0x0B;
/// `RelayData` frame type byte (17B outer header + encrypted QUIC payload).
pub const FRAME_RELAY_DATA: u8 = 0x0C;
/// `NatProbe` frame type byte (20B fixed).
pub const FRAME_NAT_PROBE: u8 = 0x0D;

/// Fixed byte length of `ProbeReq`, `ProbeResp`, and `NatProbe` frames.
///
/// Strictly `< 21` bytes to stay below the RFC 9000 §10.3 Stateless Reset minimum.
pub const PROBE_PACKET_LEN: usize = 20;

/// Fixed byte length of the `0x0C` outer relay header.
pub const RELAY_HEADER_LEN: usize = 17;

/// Hard upper bound for the inner QUIC datagram carried inside a `0x0C` UDP relay packet.
///
/// `1200 + 17 = 1217 <= 1232` (IPv6 minimum 1280B MTU minus 40B IPv6 + 8B UDP headers),
/// assuming the baseline IPv6 and UDP headers without extra encapsulation.
pub const MAX_RELAY_INNER_PAYLOAD: usize = 1200;

const PROBE_MAC_DOMAIN: &[u8] = b"fluxlink-probe-v1";
const PUNCH_KEY_CONTEXT: &str = "fluxlink 2026-12 punch probe key v1";
const RELAY_MAC_DOMAIN: &[u8] = b"fluxlink-relay-0x0c-v1";
const NAT_PROBE_MAC_DOMAIN: &[u8] = b"fluxlink-natprobe-v1";

/// Constant-time 8-byte MAC tag equality check.
#[inline]
fn ct_eq_8(a: [u8; 8], b: [u8; 8]) -> bool {
    let mut diff = 0u8;
    for (x, y) in a.into_iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Classification of the first byte of an incoming UDP datagram under RFC 9443.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WireFirstByte {
    /// `FluxLink` private frame (`0x0A` `ProbeReq`).
    ProbeReq,
    /// `FluxLink` private frame (`0x0B` `ProbeResp`).
    ProbeResp,
    /// `FluxLink` private frame (`0x0C` `RelayData`).
    RelayData,
    /// `FluxLink` private frame (`0x0D` `NatProbe`).
    NatProbe,
    /// Other byte in the reserved `FluxLink` `[0x04..=0x0F]` range for future extensions.
    ReservedPrivate(u8),
    /// QUIC Short Header (`[64..=127]`, Fixed Bit = 1, Header Form = 0).
    QuicShortHeader,
    /// QUIC Long Header (`[192..=255]`, Fixed Bit = 1, Header Form = 1).
    QuicLongHeader,
    /// Unrecognized or non-QUIC byte (STUN/ZRTP/DTLS/RTP/greased QUIC).
    Other(u8),
}

impl WireFirstByte {
    /// Classifies the first byte of a UDP datagram according to RFC 9443 demux rules.
    pub const fn classify(first: u8) -> Self {
        match first {
            FRAME_PROBE_REQ => Self::ProbeReq,
            FRAME_PROBE_RESP => Self::ProbeResp,
            FRAME_RELAY_DATA => Self::RelayData,
            FRAME_NAT_PROBE => Self::NatProbe,
            PRIVATE_FRAME_RANGE_START..=PRIVATE_FRAME_RANGE_END => Self::ReservedPrivate(first),
            64..=127 => Self::QuicShortHeader,
            192..=255 => Self::QuicLongHeader,
            other => Self::Other(other),
        }
    }

    /// Returns `true` when the datagram belongs to QUIC (Long or Short header).
    pub const fn is_quic(self) -> bool {
        matches!(self, Self::QuicShortHeader | Self::QuicLongHeader)
    }

    /// Returns `true` when the datagram falls in the `FluxLink` `[0x04..=0x0F]` private range.
    pub const fn is_fluxlink_private(self) -> bool {
        matches!(
            self,
            Self::ProbeReq
                | Self::ProbeResp
                | Self::RelayData
                | Self::NatProbe
                | Self::ReservedPrivate(_)
        )
    }
}

/// Direction/kind of a 20-byte micro-probe packet (`0x0A` or `0x0B`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ProbeKind {
    /// Direct path probe request (`0x0A`).
    Request,
    /// Direct path probe response (`0x0B`).
    Response,
}

impl ProbeKind {
    /// Returns the wire frame type byte.
    pub const fn frame_byte(self) -> u8 {
        match self {
            Self::Request => FRAME_PROBE_REQ,
            Self::Response => FRAME_PROBE_RESP,
        }
    }
}

/// 20-byte authenticated direct path micro-probe (`0x0A` `ProbeReq` / `0x0B` `ProbeResp`).
///
/// Layout: `[type: 1B][flags: 1B][session_tag: 6B][seq_nonce: 4B][truncated_mac: 8B]`.
///
/// The MAC is deterministic over `(kind, flags, session_tag, seq_nonce)`, so it carries no
/// freshness of its own. A requester MUST pick a fresh `seq_nonce` per request (the responder
/// echoes it) and reject already-seen values with [`ProbeReplayWindow`]; otherwise a captured
/// `ProbeResp` can be replayed to keep a dead path looking validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ProbePacket {
    /// Request or response marker.
    pub kind: ProbeKind,
    /// Probe option flags.
    pub flags: u8,
    /// Session discriminator tag.
    pub session_tag: [u8; 6],
    /// Monotonic sequence/nonce echoed by the responder.
    pub seq_nonce: u32,
    /// 8-byte truncated MAC derived strictly from E2E key material.
    pub truncated_mac: [u8; 8],
}

impl ProbePacket {
    /// Key for probes before the peers have a session, from the signature of their ticket.
    ///
    /// Only the peers, the issuer and a relay that has seen the ticket know that signature.
    /// Such a probe may therefore locate a path but must never authorize anything.
    pub fn punch_key(ticket_signature: &[u8; 64]) -> [u8; 32] {
        blake3::derive_key(PUNCH_KEY_CONTEXT, ticket_signature)
    }

    /// Computes the 8-byte truncated keyed BLAKE3 MAC using an E2E-derived 32-byte key.
    pub fn compute_e2e_mac(
        e2e_key: &[u8; 32],
        kind: ProbeKind,
        flags: u8,
        session_tag: [u8; 6],
        seq_nonce: u32,
    ) -> [u8; 8] {
        let mut hasher = blake3::Hasher::new_keyed(e2e_key);
        hasher.update(PROBE_MAC_DOMAIN);
        hasher.update(&[kind.frame_byte(), flags]);
        hasher.update(&session_tag);
        hasher.update(&seq_nonce.to_be_bytes());
        let hash = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        [b0, b1, b2, b3, b4, b5, b6, b7]
    }

    /// Constructs a MAC-authenticated 20-byte probe packet.
    pub fn new_authenticated(
        e2e_key: &[u8; 32],
        kind: ProbeKind,
        flags: u8,
        session_tag: [u8; 6],
        seq_nonce: u32,
    ) -> Self {
        let truncated_mac = Self::compute_e2e_mac(e2e_key, kind, flags, session_tag, seq_nonce);
        Self {
            kind,
            flags,
            session_tag,
            seq_nonce,
            truncated_mac,
        }
    }

    /// Verifies `self.truncated_mac` in constant time against `e2e_key`.
    pub fn verify_e2e_mac(&self, e2e_key: &[u8; 32]) -> bool {
        let expected = Self::compute_e2e_mac(
            e2e_key,
            self.kind,
            self.flags,
            self.session_tag,
            self.seq_nonce,
        );
        ct_eq_8(self.truncated_mac, expected)
    }

    /// Encodes the packet into its fixed 20-byte wire representation.
    pub fn encode(&self) -> [u8; PROBE_PACKET_LEN] {
        let mut out = [0u8; PROBE_PACKET_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_u8(self.kind.frame_byte());
        dst.put_u8(self.flags);
        dst.put_slice(&self.session_tag);
        dst.put_u32(self.seq_nonce);
        dst.put_slice(&self.truncated_mac);
        out
    }

    /// Decodes a fixed 20-byte `ProbeReq` or `ProbeResp` packet.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let raw: &[u8; PROBE_PACKET_LEN] = bytes.try_into().map_err(|_| {
            if bytes.is_empty() {
                ProtoError::EmptyBuffer
            } else {
                ProtoError::InvalidLength {
                    expected: PROBE_PACKET_LEN,
                    actual: bytes.len(),
                }
            }
        })?;

        let mut src = raw.as_slice();
        let kind = match src.get_u8() {
            FRAME_PROBE_REQ => ProbeKind::Request,
            FRAME_PROBE_RESP => ProbeKind::Response,
            other => {
                return Err(ProtoError::UnexpectedFrameType {
                    expected: FRAME_PROBE_REQ,
                    actual: other,
                });
            }
        };

        let flags = src.get_u8();
        let mut session_tag = [0u8; 6];
        src.copy_to_slice(&mut session_tag);
        let seq_nonce = src.get_u32();
        let mut truncated_mac = [0u8; 8];
        src.copy_to_slice(&mut truncated_mac);

        Ok(Self {
            kind,
            flags,
            session_tag,
            seq_nonce,
            truncated_mac,
        })
    }
}

/// 64-entry sliding anti-replay window for micro-probe `seq_nonce` values.
///
/// One window per peer and probe direction; it rejects replayed and out-of-window nonces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ProbeReplayWindow {
    initialized: bool,
    highest: u32,
    bitmap: u64,
}

impl ProbeReplayWindow {
    /// Creates an empty window.
    pub const fn new() -> Self {
        Self {
            initialized: false,
            highest: 0,
            bitmap: 0,
        }
    }

    /// Returns `true` when `nonce` is fresh and marks it seen; `false` for replays and nonces
    /// older than the 64-entry window.
    pub fn check_and_accept(&mut self, nonce: u32) -> bool {
        if !self.initialized {
            self.initialized = true;
            self.highest = nonce;
            self.bitmap = 1;
            return true;
        }
        if nonce > self.highest {
            let shift = nonce.saturating_sub(self.highest);
            self.bitmap = if shift >= 64 {
                1
            } else {
                (self.bitmap << shift) | 1
            };
            self.highest = nonce;
            return true;
        }
        let delta = self.highest.saturating_sub(nonce);
        if delta >= 64 {
            return false;
        }
        let bit = 1u64 << delta;
        if self.bitmap & bit != 0 {
            return false;
        }
        self.bitmap |= bit;
        true
    }
}

/// 17-byte authenticated outer header for `0x0C` UDP relay packets.
///
/// Layout: `[0x0C: 1B][session_id: 4B][seq: 4B][keyed_blake3_tag: 8B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RelayHeader {
    /// Per-hop relay session identifier assigned via `SessionAttach`.
    pub session_id: u32,
    /// Per-hop monotonically increasing packet sequence number for replay protection.
    pub seq: u32,
    /// 8-byte keyed BLAKE3 authentication tag verified before forwarding or quota deduction.
    pub tag: [u8; 8],
}

impl RelayHeader {
    /// Computes the per-hop 8-byte keyed BLAKE3 authentication tag covering `(session_id, seq, inner_payload)`.
    pub fn compute_hop_tag(
        hop_key: &[u8; 32],
        session_id: u32,
        seq: u32,
        inner_payload: &[u8],
    ) -> [u8; 8] {
        let mut hasher = blake3::Hasher::new_keyed(hop_key);
        hasher.update(RELAY_MAC_DOMAIN);
        hasher.update(&[FRAME_RELAY_DATA]);
        hasher.update(&session_id.to_be_bytes());
        hasher.update(&seq.to_be_bytes());
        hasher.update(inner_payload);
        let hash = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        [b0, b1, b2, b3, b4, b5, b6, b7]
    }

    /// Verifies `self.tag` in constant time against `hop_key` and `inner_payload`.
    pub fn verify_hop_tag(&self, hop_key: &[u8; 32], inner_payload: &[u8]) -> bool {
        let expected = Self::compute_hop_tag(hop_key, self.session_id, self.seq, inner_payload);
        ct_eq_8(self.tag, expected)
    }

    /// Encapsulates `inner_payload` (`1..=1200B`) with a freshly authenticated 17-byte `0x0C` header.
    ///
    /// A relay-path sender MUST silently drop (never report as a send error) a QUIC packet that
    /// exceeds [`MAX_RELAY_INNER_PAYLOAD`]: `noq` treats any `UdpSender::poll_send` error as fatal
    /// for the whole connection, and path MTU discovery still probes above 1200B. Cap the relay
    /// path's MTU instead of failing the send.
    pub fn seal_frame(
        hop_key: &[u8; 32],
        session_id: u32,
        seq: u32,
        inner_payload: &[u8],
    ) -> Result<Bytes, ProtoError> {
        if inner_payload.is_empty() {
            return Err(ProtoError::EmptyBuffer);
        }
        if inner_payload.len() > MAX_RELAY_INNER_PAYLOAD {
            return Err(ProtoError::RelayPayloadTooLarge {
                max: MAX_RELAY_INNER_PAYLOAD,
                actual: inner_payload.len(),
            });
        }
        let header = Self {
            session_id,
            seq,
            tag: Self::compute_hop_tag(hop_key, session_id, seq, inner_payload),
        };
        let mut buf = BytesMut::with_capacity(RELAY_HEADER_LEN + inner_payload.len());
        buf.put_slice(&header.encode());
        buf.put_slice(inner_payload);
        Ok(buf.freeze())
    }

    /// Encodes the 17-byte outer relay header.
    pub fn encode(&self) -> [u8; RELAY_HEADER_LEN] {
        let mut out = [0u8; RELAY_HEADER_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_u8(FRAME_RELAY_DATA);
        dst.put_u32(self.session_id);
        dst.put_u32(self.seq);
        dst.put_slice(&self.tag);
        out
    }

    /// Decodes a `0x0C` outer relay header and returns `(header, inner_payload_slice)`.
    ///
    /// Enforces `1 <= inner_payload.len() <= MAX_RELAY_INNER_PAYLOAD` (`1200` bytes): an empty
    /// inner payload is rejected so a session cannot be kept alive at zero quota cost.
    pub fn decode_frame(bytes: &[u8]) -> Result<(Self, &[u8]), ProtoError> {
        if bytes.is_empty() {
            return Err(ProtoError::EmptyBuffer);
        }
        let Some((head_slice, payload)) = bytes.split_at_checked(RELAY_HEADER_LEN) else {
            return Err(ProtoError::Truncated {
                expected: RELAY_HEADER_LEN,
                actual: bytes.len(),
            });
        };
        let head: &[u8; RELAY_HEADER_LEN] =
            head_slice.try_into().map_err(|_| ProtoError::Truncated {
                expected: RELAY_HEADER_LEN,
                actual: head_slice.len(),
            })?;

        let mut src = head.as_slice();
        let actual = src.get_u8();
        if actual != FRAME_RELAY_DATA {
            return Err(ProtoError::UnexpectedFrameType {
                expected: FRAME_RELAY_DATA,
                actual,
            });
        }
        if payload.is_empty() {
            return Err(ProtoError::EmptyBuffer);
        }
        if payload.len() > MAX_RELAY_INNER_PAYLOAD {
            return Err(ProtoError::RelayPayloadTooLarge {
                max: MAX_RELAY_INNER_PAYLOAD,
                actual: payload.len(),
            });
        }

        let session_id = src.get_u32();
        let seq = src.get_u32();
        let mut tag = [0u8; 8];
        src.copy_to_slice(&mut tag);

        Ok((
            Self {
                session_id,
                seq,
                tag,
            },
            payload,
        ))
    }
}

/// Meaning of a `0x0D` frame, carried in [`NatProbePacket::flags`]. The tag covers the flags, so
/// a request can never be reflected as a reply. Every reply has the length of its request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatProbeKind {
    /// Client to primary: answer from the primary socket with a [`Self::Report`].
    RequestReport,
    /// Client to primary: answer from the alternate port.
    RequestAlternatePort,
    /// Client to primary: answer from the alternate IP.
    RequestAlternateIp,
    /// Hairpin self-test between two sockets of one host. Not meant for a rendezvous.
    Hairpin,
    /// Reply from the primary socket. How many replies the kernel has accepted so far on each
    /// alternate socket for this client, saturating at [`NatProbeKind::MAX_REPORTED_SENDS`].
    Report {
        /// Replies sent from the alternate port.
        port_sends: u8,
        /// Replies sent from the alternate IP.
        ip_sends: u8,
    },
    /// Reply from the alternate port.
    AlternatePort,
    /// Reply from the alternate IP.
    AlternateIp,
}

impl NatProbeKind {
    /// Largest send count that a [`Self::Report`] can carry.
    pub const MAX_REPORTED_SENDS: u8 = 3;
    const REPORT: u8 = 0xC0;

    /// Encodes the kind. Larger send counts saturate.
    pub fn flags(self) -> u8 {
        match self {
            Self::RequestReport => 0x01,
            Self::RequestAlternatePort => 0x02,
            Self::RequestAlternateIp => 0x03,
            Self::Hairpin => 0x04,
            Self::AlternatePort => 0x82,
            Self::AlternateIp => 0x83,
            Self::Report {
                port_sends,
                ip_sends,
            } => {
                Self::REPORT
                    | (port_sends.min(Self::MAX_REPORTED_SENDS) << 2)
                    | ip_sends.min(Self::MAX_REPORTED_SENDS)
            }
        }
    }

    /// Decodes a flags byte. Unassigned values yield `None`.
    pub const fn from_flags(flags: u8) -> Option<Self> {
        match flags {
            0x01 => Some(Self::RequestReport),
            0x02 => Some(Self::RequestAlternatePort),
            0x03 => Some(Self::RequestAlternateIp),
            0x04 => Some(Self::Hairpin),
            0x82 => Some(Self::AlternatePort),
            0x83 => Some(Self::AlternateIp),
            Self::REPORT..=0xCF => Some(Self::Report {
                port_sends: (flags >> 2) & Self::MAX_REPORTED_SENDS,
                ip_sends: flags & Self::MAX_REPORTED_SENDS,
            }),
            _ => None,
        }
    }
}

/// 20-byte NAT filtering probe frame (`0x0D` `NatProbe`).
///
/// Layout: `[0x0D: 1B][flags: 1B][reserved: 2B][challenge: 8B][auth_tag: 8B]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NatProbePacket {
    /// Probe flags. See [`NatProbeKind`].
    pub flags: u8,
    /// 64-bit random challenge echoed by the rendezvous probe responder.
    pub challenge: u64,
    /// 8-byte authentication tag preventing unauthenticated reflection.
    pub auth_tag: [u8; 8],
}

impl NatProbePacket {
    /// Computes the 8-byte keyed BLAKE3 authentication tag over `(flags, challenge)` using the
    /// probe key shared with the authenticated peer.
    pub fn compute_auth_tag(key: &[u8; 32], flags: u8, challenge: u64) -> [u8; 8] {
        let mut hasher = blake3::Hasher::new_keyed(key);
        hasher.update(NAT_PROBE_MAC_DOMAIN);
        hasher.update(&[FRAME_NAT_PROBE, flags]);
        hasher.update(&challenge.to_be_bytes());
        let hash = hasher.finalize();
        let [b0, b1, b2, b3, b4, b5, b6, b7, ..] = *hash.as_bytes();
        [b0, b1, b2, b3, b4, b5, b6, b7]
    }

    /// Constructs a tag-authenticated `0x0D` probe. `challenge` must be freshly random per probe.
    pub fn new_authenticated(key: &[u8; 32], flags: u8, challenge: u64) -> Self {
        Self {
            flags,
            challenge,
            auth_tag: Self::compute_auth_tag(key, flags, challenge),
        }
    }

    /// Verifies `self.auth_tag` in constant time against `key`.
    pub fn verify_auth_tag(&self, key: &[u8; 32]) -> bool {
        ct_eq_8(
            self.auth_tag,
            Self::compute_auth_tag(key, self.flags, self.challenge),
        )
    }

    /// Builds a hairpin self-test frame. The 128-bit random `nonce` fills the challenge and tag
    /// fields: the sender and the receiver are one host, so there is no key to authenticate with.
    pub fn new_hairpin(nonce: [u8; 16]) -> Self {
        let [c0, c1, c2, c3, c4, c5, c6, c7, auth_tag @ ..] = nonce;
        Self {
            flags: NatProbeKind::Hairpin.flags(),
            challenge: u64::from_be_bytes([c0, c1, c2, c3, c4, c5, c6, c7]),
            auth_tag,
        }
    }

    /// Encodes the packet into its fixed 20-byte wire representation.
    pub fn encode(&self) -> [u8; PROBE_PACKET_LEN] {
        let mut out = [0u8; PROBE_PACKET_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_u8(FRAME_NAT_PROBE);
        dst.put_u8(self.flags);
        dst.put_u16(0);
        dst.put_u64(self.challenge);
        dst.put_slice(&self.auth_tag);
        out
    }

    /// Decodes a fixed 20-byte `NatProbe` packet.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let raw: &[u8; PROBE_PACKET_LEN] = bytes.try_into().map_err(|_| {
            if bytes.is_empty() {
                ProtoError::EmptyBuffer
            } else {
                ProtoError::InvalidLength {
                    expected: PROBE_PACKET_LEN,
                    actual: bytes.len(),
                }
            }
        })?;

        let mut src = raw.as_slice();
        let actual = src.get_u8();
        if actual != FRAME_NAT_PROBE {
            return Err(ProtoError::UnexpectedFrameType {
                expected: FRAME_NAT_PROBE,
                actual,
            });
        }
        let flags = src.get_u8();
        if src.get_u16() != 0 {
            return Err(ProtoError::NonzeroReserved);
        }
        let challenge = src.get_u64();
        let mut auth_tag = [0u8; 8];
        src.copy_to_slice(&mut auth_tag);

        Ok(Self {
            flags,
            challenge,
            auth_tag,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nat_probe_kinds_have_one_canonical_flags_byte() -> Result<(), Box<dyn std::error::Error>> {
        let mut assigned = 0;
        for flags in 0..=u8::MAX {
            if let Some(kind) = NatProbeKind::from_flags(flags) {
                assert_eq!(kind.flags(), flags);
                assigned += 1;
            }
        }
        // Six plain kinds and every pair of two-bit counts.
        assert_eq!(assigned, 6 + 16);
        let report = NatProbeKind::Report {
            port_sends: 200,
            ip_sends: 1,
        };
        assert_eq!(
            NatProbeKind::from_flags(report.flags()),
            Some(NatProbeKind::Report {
                port_sends: 3,
                ip_sends: 1
            })
        );
        let nonce = std::array::from_fn(|i| u8::try_from(i).unwrap_or(u8::MAX));
        let wire = NatProbePacket::new_hairpin(nonce).encode();
        assert_eq!(wire.get(..4), Some([0x0D, 0x04, 0, 0].as_slice()));
        assert_eq!(wire.get(4..), Some(nonce.as_slice()));
        assert_eq!(
            NatProbePacket::decode(&wire)?,
            NatProbePacket::new_hairpin(nonce)
        );
        Ok(())
    }

    #[test]
    fn first_byte_classification_covers_all_rfc9443_buckets()
    -> Result<(), Box<dyn std::error::Error>> {
        let frame = RelayHeader::seal_frame(&[1; 32], 1, 1, &[192])?;
        assert_eq!(
            WireFirstByte::classify(*frame.first().ok_or("missing relay header")?),
            WireFirstByte::RelayData
        );
        for byte in 0u8..=u8::MAX {
            let class = WireFirstByte::classify(byte);
            match byte {
                0x0A => assert_eq!(class, WireFirstByte::ProbeReq),
                0x0B => assert_eq!(class, WireFirstByte::ProbeResp),
                0x0C => assert_eq!(class, WireFirstByte::RelayData),
                0x0D => assert_eq!(class, WireFirstByte::NatProbe),
                0x04..=0x09 | 0x0E..=0x0F => {
                    assert_eq!(class, WireFirstByte::ReservedPrivate(byte));
                    assert!(class.is_fluxlink_private());
                    assert!(!class.is_quic());
                }
                64..=127 => {
                    assert_eq!(class, WireFirstByte::QuicShortHeader);
                    assert!(class.is_quic());
                    assert!(!class.is_fluxlink_private());
                }
                192..=255 => {
                    assert_eq!(class, WireFirstByte::QuicLongHeader);
                    assert!(class.is_quic());
                    assert!(!class.is_fluxlink_private());
                }
                _ => {
                    assert_eq!(class, WireFirstByte::Other(byte));
                    assert!(!class.is_quic());
                    assert!(!class.is_fluxlink_private());
                }
            }
        }
        Ok(())
    }

    #[test]
    fn probe_packet_roundtrip_and_e2e_mac_verification() -> Result<(), Box<dyn std::error::Error>> {
        let key = [0x42u8; 32];
        let wrong_key = [0x99u8; 32];
        let req = ProbePacket::new_authenticated(
            &key,
            ProbeKind::Request,
            0x03,
            [1, 2, 3, 4, 5, 6],
            0x1122_3344,
        );
        let encoded = req.encode();
        assert_eq!(encoded.len(), 20);
        let decoded = ProbePacket::decode(&encoded)?;
        assert_eq!(decoded, req);
        assert!(decoded.verify_e2e_mac(&key));
        assert!(!decoded.verify_e2e_mac(&wrong_key));

        assert_eq!(ProbePacket::decode(&[]), Err(ProtoError::EmptyBuffer));
        assert_eq!(
            ProbePacket::decode(encoded.get(..19).ok_or("short encoded probe")?),
            Err(ProtoError::InvalidLength {
                expected: 20,
                actual: 19,
            })
        );
        Ok(())
    }

    #[test]
    fn relay_header_seal_verify_and_mtu_cap() -> Result<(), Box<dyn std::error::Error>> {
        let hop_key = [0x7Au8; 32];
        let mut payload = vec![0xC0u8; MAX_RELAY_INNER_PAYLOAD];
        let sealed = RelayHeader::seal_frame(&hop_key, 0xDEAD_BEEF, 42, &payload)?;
        assert_eq!(sealed.len(), RELAY_HEADER_LEN + MAX_RELAY_INNER_PAYLOAD);

        let (decoded, inner) = RelayHeader::decode_frame(&sealed)?;
        assert_eq!(decoded.session_id, 0xDEAD_BEEF);
        assert_eq!(decoded.seq, 42);
        assert!(decoded.verify_hop_tag(&hop_key, inner));

        // Single-byte payload tampering must fail MAC verification.
        if let Some(last) = payload.last_mut() {
            *last ^= 0x01;
        }
        assert!(!decoded.verify_hop_tag(&hop_key, &payload));

        // Exceeding the 1200B inner MTU limit must fail deterministically.
        let oversized = vec![0xC0u8; MAX_RELAY_INNER_PAYLOAD + 1];
        assert_eq!(
            RelayHeader::seal_frame(&hop_key, 1, 1, &oversized),
            Err(ProtoError::RelayPayloadTooLarge {
                max: MAX_RELAY_INNER_PAYLOAD,
                actual: MAX_RELAY_INNER_PAYLOAD + 1,
            })
        );

        // An empty inner payload would let a peer hold a relay session open at zero quota cost.
        assert_eq!(
            RelayHeader::seal_frame(&hop_key, 1, 1, &[]),
            Err(ProtoError::EmptyBuffer)
        );
        let mut header_only = RelayHeader {
            session_id: 1,
            seq: 1,
            tag: [0; 8],
        }
        .encode()
        .to_vec();
        header_only.truncate(RELAY_HEADER_LEN);
        assert_eq!(
            RelayHeader::decode_frame(&header_only),
            Err(ProtoError::EmptyBuffer)
        );
        Ok(())
    }

    #[test]
    fn nat_probe_auth_tag_and_probe_replay_window() -> Result<(), Box<dyn std::error::Error>> {
        let key = [0x5Au8; 32];
        let probe = NatProbePacket::new_authenticated(&key, 0x01, 0xDEAD_BEEF_CAFE_F00D);
        let decoded = NatProbePacket::decode(&probe.encode())?;
        assert_eq!(decoded, probe);
        assert!(decoded.verify_auth_tag(&key));
        assert!(!decoded.verify_auth_tag(&[0x11u8; 32]));

        let mut window = ProbeReplayWindow::new();
        assert!(window.check_and_accept(10));
        assert!(!window.check_and_accept(10));
        assert!(window.check_and_accept(11));
        assert!(window.check_and_accept(9));
        assert!(!window.check_and_accept(9));
        assert!(window.check_and_accept(200));
        assert!(!window.check_and_accept(100));
        Ok(())
    }

    #[test]
    fn nat_probe_roundtrip_and_wrong_type() -> Result<(), Box<dyn std::error::Error>> {
        let packet = NatProbePacket {
            flags: 0x01,
            challenge: 0x0102_0304_0506_0708,
            auth_tag: [9, 8, 7, 6, 5, 4, 3, 2],
        };
        let encoded = packet.encode();
        assert_eq!(NatProbePacket::decode(&encoded)?, packet);

        let mut bad = encoded;
        *bad.get_mut(2).ok_or("missing reserved field")? = 1;
        assert_eq!(
            NatProbePacket::decode(&bad),
            Err(ProtoError::NonzeroReserved)
        );
        *bad.first_mut().ok_or("missing frame type")? = FRAME_PROBE_REQ;
        assert_eq!(
            NatProbePacket::decode(&bad),
            Err(ProtoError::UnexpectedFrameType {
                expected: FRAME_NAT_PROBE,
                actual: FRAME_PROBE_REQ,
            })
        );
        Ok(())
    }
}
