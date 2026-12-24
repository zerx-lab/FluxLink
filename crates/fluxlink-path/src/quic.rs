use std::sync::Arc;
use std::time::Duration;

use fluxlink_proto::ticket::PeerId;
use noq::{AckFrequencyConfig, EndpointConfig, IdleTimeout, TransportConfig, VarInt};
use rustls::CipherSuite;
use rustls::pki_types::ServerName;

use crate::{CongestionControl, PathError, QUIC_ALPN};

/// Default maximum idle timeout for `FluxLink` QUIC connections (60 seconds).
pub const DEFAULT_IDLE_TIMEOUT_SECS: u64 = 60;
/// Default keep-alive interval for NAT mapping refresh (25 seconds).
pub const DEFAULT_KEEP_ALIVE_SECS: u64 = 25;
/// Ack-eliciting packets the peer may receive before it must acknowledge.
const ACK_ELICITING_THRESHOLD: u32 = 10;
/// Longest acknowledgement delay requested from the peer. A sender whose window is below the
/// threshold waits for it every round trip, so it stays close to the 1 ms timer granularity and
/// `min_ack_delay` of `noq`. Faster transfers reach the threshold first.
const REQUESTED_MAX_ACK_DELAY: Duration = Duration::from_millis(2);
/// Default RFC 9221 DATAGRAM receive buffer size when datagrams are enabled (256 KiB).
pub const DEFAULT_DATAGRAM_RECV_BUF: usize = 256 * 1024;
/// Default RFC 9221 DATAGRAM send buffer size when datagrams are enabled (256 KiB).
pub const DEFAULT_DATAGRAM_SEND_BUF: usize = 256 * 1024;

/// Builds a `noq::EndpointConfig` enforcing the RFC 9443 zero-ambiguity demux invariant:
/// `grease_quic_bit(false)` MUST be enabled on both client and rendezvous/Peer Relay endpoints
/// so QUIC headers stay strictly in `[64..=127]` and `[192..=255]`.
pub fn build_endpoint_config() -> EndpointConfig {
    let mut cfg = EndpointConfig::default();
    cfg.grease_quic_bit(false);
    cfg
}

/// Builds a baseline `noq::TransportConfig` for dual-mode (`Stream` + optional RFC 9221 `DATAGRAM`)
/// `PeerConn` connections.
pub fn build_transport_config(
    enable_datagrams: bool,
    route: crate::ConnectionPath,
) -> Result<TransportConfig, PathError> {
    let mut cfg = TransportConfig::default();
    if matches!(
        route,
        crate::ConnectionPath::UdpRelay | crate::ConnectionPath::HostedRelay
    ) {
        cfg.initial_mtu(1200);
        cfg.mtu_discovery_config(None);
    }
    let idle =
        IdleTimeout::try_from(Duration::from_secs(DEFAULT_IDLE_TIMEOUT_SECS)).map_err(|_| {
            PathError::InvalidQuarantineConfig {
                reason: "idle timeout exceeds QUIC VarInt limit",
            }
        })?;
    cfg.max_idle_timeout(Some(idle));
    cfg.keep_alive_interval(Some(Duration::from_secs(DEFAULT_KEEP_ALIVE_SECS)));
    // The default reordering threshold already equals `packet_threshold - 1`.
    let mut ack_frequency = AckFrequencyConfig::default();
    ack_frequency
        .ack_eliciting_threshold(VarInt::from_u32(ACK_ELICITING_THRESHOLD))
        .max_ack_delay(Some(REQUESTED_MAX_ACK_DELAY));
    cfg.ack_frequency_config(Some(ack_frequency));

    if enable_datagrams {
        cfg.datagram_receive_buffer_size(Some(DEFAULT_DATAGRAM_RECV_BUF));
        cfg.datagram_send_buffer_size(DEFAULT_DATAGRAM_SEND_BUF);
    } else {
        cfg.datagram_receive_buffer_size(None);
        cfg.datagram_send_buffer_size(0);
    }
    Ok(cfg)
}

/// Selects the congestion controller for connections that use `transport`.
/// [`CongestionControl::Standard`] keeps the controller that `transport` already has.
pub fn configure_congestion(
    transport: &mut TransportConfig,
    congestion: &CongestionControl,
) -> Result<(), PathError> {
    congestion.validate()?;
    match congestion {
        CongestionControl::Standard => {}
        CongestionControl::Bbr => {
            transport
                .congestion_controller_factory(Arc::new(noq::congestion::Bbr3Config::default()));
        }
        CongestionControl::Yielding(config) => {
            transport.congestion_controller_factory(Arc::new(config.clone()));
        }
    }
    Ok(())
}

/// Prefer hybrid key exchange in the host's TLS provider, preserving its fallback groups.
#[cfg(feature = "pq-hybrid")]
pub fn prefer_hybrid_key_exchange(provider: &mut rustls::crypto::CryptoProvider) {
    let hybrid = noq::crypto::rustls::X25519MLKEM768;
    provider
        .kx_groups
        .retain(|group| group.name() != hybrid.name());
    provider.kx_groups.insert(0, hybrid);
}

/// Whether this CPU has the AES and carry-less multiply instructions that AES-GCM needs to be fast.
/// Architectures without a stable detection macro report `false`.
pub fn has_aes_instructions() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        // This name covers both FEAT_AES and FEAT_PMULL.
        std::arch::is_aarch64_feature_detected!("aes")
    }
    #[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
    {
        false
    }
}

/// Moves the fastest TLS 1.3 suite for the CPU to the front: AES-128-GCM with AES instructions
/// (see [`has_aes_instructions`]), otherwise ChaCha20-Poly1305. Every other suite stays available,
/// both for peers with other hardware and because QUIC Initial packets always need AES-128-GCM.
pub fn prefer_fast_cipher_suite(
    provider: &mut rustls::crypto::CryptoProvider,
    aes_instructions: bool,
) {
    let preferred = if aes_instructions {
        CipherSuite::TLS13_AES_128_GCM_SHA256
    } else {
        CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
    };
    // `false` sorts first and the sort is stable.
    provider
        .cipher_suites
        .sort_by_key(|suite| suite.suite() != preferred);
}

/// Sets the v2 ALPN on the host's QUIC TLS client config. App data starts after authentication.
pub fn configure_client_tls(config: &mut rustls::ClientConfig) {
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    config.enable_early_data = false;
}

/// Sets the v2 ALPN on the host's QUIC TLS server config and rejects early application data.
pub fn configure_server_tls(config: &mut rustls::ServerConfig) {
    config.alpn_protocols = vec![QUIC_ALPN.to_vec()];
    config.max_early_data_size = 0;
}

/// Builds the deterministic RFC 7250 Raw Public Key placeholder SNI (`<hex>.rpk.fluxlink.invalid`)
/// used to satisfy `rustls::pki_types::ServerName` without depending on X.509 DNS names or CAs.
pub fn rpk_sni_for_peer(peer_id: PeerId) -> Result<ServerName<'static>, PathError> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut sni = String::with_capacity(32 + ".rpk.fluxlink.invalid".len());
    // Encode the first 16 bytes (32 hex chars, well within 63-byte DNS label limit).
    for &byte in peer_id.as_bytes().iter().take(16) {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        if let (Some(&c1), Some(&c2)) = (HEX.get(hi), HEX.get(lo)) {
            sni.push(char::from(c1));
            sni.push(char::from(c2));
        }
    }
    sni.push_str(".rpk.fluxlink.invalid");
    ServerName::try_from(sni).map_err(|err| PathError::InvalidRpkSni {
        reason: err.to_string(),
    })
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::ticket::PeerId;

    use super::{build_endpoint_config, build_transport_config, rpk_sni_for_peer};

    #[test]
    fn endpoint_config_and_rpk_sni_are_valid() -> Result<(), Box<dyn std::error::Error>> {
        let _ep = build_endpoint_config();
        let _tr_dual = build_transport_config(true, crate::ConnectionPath::UdpRelay)?;
        let _tr_stream_only = build_transport_config(false, crate::ConnectionPath::Direct)?;

        let sni = rpk_sni_for_peer(PeerId([0xAB; 32]))?;
        assert_eq!(
            sni.to_str().as_ref(),
            "abababababababababababababababab.rpk.fluxlink.invalid"
        );
        Ok(())
    }
}
