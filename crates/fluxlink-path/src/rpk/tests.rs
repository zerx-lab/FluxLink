use std::sync::Arc;

use ed25519_dalek::SigningKey;
use noq::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::quic::{ClientConnection, KeyChange, ServerConnection, Space, Version};
use rustls::{
    CertificateError, CipherSuite, ClientConfig, Error as TlsError, HandshakeKind, ServerConfig,
};

use super::{ED25519_SPKI, Identity, PROVIDER, crypto_provider, parse_spki};
use crate::{QUIC_ALPN, quic};

// Exchange the real QUIC TLS flights, keeping Initial and Handshake spaces separate.
fn handshake(
    client: Arc<ClientConfig>,
    server: Arc<ServerConfig>,
    name: ServerName<'static>,
) -> Result<(ClientConnection, ServerConnection), TlsError> {
    let mut client = ClientConnection::new(client, Version::V1, name, Vec::new())?;
    let mut server = ServerConnection::new(server, Version::V1, Vec::new())?;
    let mut flight = Vec::new();
    assert!(client.zero_rtt_keys().is_none());
    assert!(client.write_hs(&mut flight).is_none());
    server.read_hs_in_space(&flight, Space::Initial)?;
    flight.clear();
    assert!(matches!(
        server.write_hs(&mut flight),
        Some(KeyChange::Handshake { .. })
    ));
    client.read_hs_in_space(&flight, Space::Initial)?;
    flight.clear();
    assert!(matches!(
        client.write_hs(&mut flight),
        Some(KeyChange::Handshake { .. })
    ));
    assert_eq!(flight, [0_u8; 0]);
    assert!(matches!(
        server.write_hs(&mut flight),
        Some(KeyChange::OneRtt { .. })
    ));
    client.read_hs_in_space(&flight, Space::Handshake)?;
    flight.clear();
    assert!(matches!(
        client.write_hs(&mut flight),
        Some(KeyChange::OneRtt { .. })
    ));
    server.read_hs_in_space(&flight, Space::Handshake)?;
    flight.clear();
    assert!(server.write_hs(&mut flight).is_none());
    assert!(flight.is_empty(), "server sent post-handshake tickets");
    assert!(!client.is_handshaking() && !server.is_handshaking());
    Ok((client, server))
}

#[test]
fn mutual_rpk_reauthenticates_even_without_client_pin() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_seed([1; 32])?;
    let bob = Identity::from_seed([2; 32])?;
    let expected = SigningKey::from_bytes(&[1; 32]).verifying_key();
    assert_eq!(alice.peer_id().as_bytes(), expected.as_bytes());
    let client = Arc::new(alice.client_tls(&PROVIDER, bob.peer_id())?);
    for pin in [Some(alice.peer_id()), None] {
        let server = Arc::new(bob.server_tls(&PROVIDER, pin)?);
        for _ in 0..2 {
            let (outbound, inbound) = handshake(
                Arc::clone(&client),
                Arc::clone(&server),
                quic::rpk_sni_for_peer(bob.peer_id())?,
            )?;
            assert_eq!(outbound.alpn_protocol(), Some(QUIC_ALPN));
            assert_eq!(inbound.alpn_protocol(), Some(QUIC_ALPN));
            assert_eq!(outbound.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(inbound.handshake_kind(), Some(HandshakeKind::Full));
            assert_eq!(
                outbound.peer_certificates(),
                Some(bob.certified.cert.as_slice())
            );
            assert_eq!(
                inbound.peer_certificates(),
                Some(alice.certified.cert.as_slice())
            );
        }
    }
    Ok(())
}

#[test]
fn rejects_wrong_pin_in_either_direction() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_seed([1; 32])?;
    let bob = Identity::from_seed([2; 32])?;
    let other = Identity::from_seed([3; 32])?.peer_id();
    for (remote, pinned) in [(other, alice.peer_id()), (bob.peer_id(), other)] {
        let result = handshake(
            Arc::new(alice.client_tls(&PROVIDER, remote)?),
            Arc::new(bob.server_tls(&PROVIDER, Some(pinned))?),
            quic::rpk_sni_for_peer(remote)?,
        );
        assert_eq!(
            result.err(),
            Some(CertificateError::ApplicationVerificationFailure.into())
        );
    }
    Ok(())
}

#[test]
fn rejects_bad_certificate_verify_in_both_roles() -> Result<(), Box<dyn std::error::Error>> {
    let mut forged = Identity::from_seed([1; 32])?;
    let honest = Identity::from_seed([2; 32])?;
    let wrong_key = Identity::from_seed([3; 32])?;
    // Keep the advertised SPKI and the correct pin; sign the transcript with another key.
    Arc::get_mut(&mut forged.certified)
        .ok_or("shared test key")?
        .key = Arc::clone(&wrong_key.certified.key);
    for (client, server) in [(&forged, &honest), (&honest, &forged)] {
        let result = handshake(
            Arc::new(client.client_tls(&PROVIDER, server.peer_id())?),
            Arc::new(server.server_tls(&PROVIDER, None)?),
            quic::rpk_sni_for_peer(server.peer_id())?,
        );
        assert_eq!(result.err(), Some(CertificateError::BadSignature.into()));
    }
    Ok(())
}

#[test]
fn quarantine_still_requires_exactly_one_key() -> Result<(), Box<dyn std::error::Error>> {
    let mut alice = Identity::from_seed([1; 32])?;
    let bob = Identity::from_seed([2; 32])?;
    let server = Arc::new(bob.server_tls(&PROVIDER, None)?);
    let extra = bob.certified.end_entity_cert()?.as_ref().to_vec();
    Arc::get_mut(&mut alice.certified)
        .ok_or("shared test key")?
        .cert
        .push(CertificateDer::from(extra));
    let attempt = |client: &Identity| -> Result<_, Box<dyn std::error::Error>> {
        Ok(handshake(
            Arc::new(client.client_tls(&PROVIDER, bob.peer_id())?),
            Arc::clone(&server),
            quic::rpk_sni_for_peer(bob.peer_id())?,
        )
        .err())
    };
    assert_eq!(attempt(&alice)?, Some(CertificateError::BadEncoding.into()));
    Arc::get_mut(&mut alice.certified)
        .ok_or("shared test key")?
        .cert
        .clear();
    assert_eq!(attempt(&alice)?, Some(TlsError::NoCertificatesPresented));
    Ok(())
}

#[test]
fn rejects_non_ed25519_weak_and_non_der_keys() -> Result<(), Box<dyn std::error::Error>> {
    let peer = Identity::from_seed([7; 32])?.peer_id();
    let mut der = [ED25519_SPKI, peer.as_bytes()].concat();
    let invalid = Err(CertificateError::BadEncoding.into());
    assert_eq!(parse_spki(&[]), invalid);
    assert_eq!(parse_spki(peer.as_bytes()), invalid);
    assert_eq!(parse_spki(&[ED25519_SPKI, &[0; 32]].concat()), invalid);
    der.push(0);
    assert_eq!(parse_spki(&der), invalid);
    der.pop().ok_or("missing extra byte")?;
    *der.get_mut(8).ok_or("missing algorithm identifier")? = 0x6e; // X25519
    assert_eq!(parse_spki(&der), invalid);
    Ok(())
}

#[test]
fn rejects_old_or_absent_alpn() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_seed([1; 32])?;
    let bob = Identity::from_seed([2; 32])?;
    for offered in [vec![b"fluxlink/1".to_vec()], Vec::new()] {
        let mut client = alice.client_tls(&PROVIDER, bob.peer_id())?;
        client.alpn_protocols = offered;
        let result = handshake(
            Arc::new(client),
            Arc::new(bob.server_tls(&PROVIDER, Some(alice.peer_id()))?),
            quic::rpk_sni_for_peer(bob.peer_id())?,
        );
        assert_eq!(result.err(), Some(TlsError::NoApplicationProtocol));
    }
    Ok(())
}

#[test]
fn the_cpu_only_reorders_cipher_suites() {
    const AES: CipherSuite = CipherSuite::TLS13_AES_128_GCM_SHA256;
    const CHACHA: CipherSuite = CipherSuite::TLS13_CHACHA20_POLY1305_SHA256;
    for (aes_instructions, first) in [(true, AES), (false, CHACHA)] {
        let provider = crypto_provider(aes_instructions);
        let mut suites = Vec::new();
        for suite in &provider.cipher_suites {
            suites.push(suite.suite());
        }
        assert_eq!(suites.first(), Some(&first));
        suites.sort_unstable_by_key(|suite| u16::from(*suite));
        assert_eq!(suites, [AES, CipherSuite::TLS13_AES_256_GCM_SHA384, CHACHA]);
    }
}

#[test]
fn chacha_wins_when_either_end_lacks_aes_instructions() -> Result<(), Box<dyn std::error::Error>> {
    let alice = Identity::from_seed([1; 32])?;
    let bob = Identity::from_seed([2; 32])?;
    let provider = |aes_instructions| Arc::new(crypto_provider(aes_instructions));
    for (client_aes, server_aes, expected) in [
        (true, true, CipherSuite::TLS13_AES_128_GCM_SHA256),
        (true, false, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        (false, true, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
        (false, false, CipherSuite::TLS13_CHACHA20_POLY1305_SHA256),
    ] {
        let client = Arc::new(alice.client_tls(&provider(client_aes), bob.peer_id())?);
        let server = Arc::new(bob.server_tls(&provider(server_aes), None)?);
        // Both conversions fail without AES-128-GCM for the Initial packets.
        QuicClientConfig::try_from(Arc::clone(&client))?;
        QuicServerConfig::try_from(Arc::clone(&server))?;
        let (outbound, inbound) =
            handshake(client, server, quic::rpk_sni_for_peer(bob.peer_id())?)?;
        for suite in [
            outbound.negotiated_cipher_suite(),
            inbound.negotiated_cipher_suite(),
        ] {
            assert_eq!(suite.map(|s| s.suite()), Some(expected));
        }
    }
    Ok(())
}
