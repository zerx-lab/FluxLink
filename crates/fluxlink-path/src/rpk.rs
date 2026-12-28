//! Mutual TLS 1.3 with RFC 7250 raw public keys. A peer identity is not a session grant.

use std::fmt;
use std::pin::pin;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll, Waker};

use ed25519_dalek::VerifyingKey;
use fluxlink_proto::ticket::{PROTOCOL_VERSION, PeerId};
use noq::crypto::rustls::{NoInitialCipherSuite, QuicClientConfig, QuicServerConfig};
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::{AlwaysResolvesClientRawPublicKeys, Resumption};
use rustls::crypto::{CryptoProvider, verify_tls13_signature_with_raw_key};
use rustls::pki_types::{
    CertificateDer, PrivatePkcs8KeyDer, ServerName, SubjectPublicKeyInfoDer, UnixTime,
};
use rustls::server::danger::{ClientCertVerified, ClientCertVerifier};
use rustls::server::{AlwaysResolvesServerRawPublicKeys, NoServerSessionStorage};
use rustls::sign::CertifiedKey;
use rustls::{
    CertificateError, CipherSuite, DigitallySignedStruct, DistinguishedName, Error as TlsError,
    PeerIncompatible, PeerMisbehaved, SignatureScheme,
};

use crate::{PathError, ProtocolVersion, quic};

// RFC 8410: id-Ed25519 (1.3.101.112), absent parameters, 32 bytes in a byte-aligned BIT STRING.
const ED25519_SPKI: &[u8] = b"\x30\x2a\x30\x05\x06\x03\x2b\x65\x70\x03\x21\x00";

pub(crate) static PROVIDER: LazyLock<Arc<CryptoProvider>> =
    LazyLock::new(|| Arc::new(crypto_provider(quic::has_aes_instructions())));

fn crypto_provider(aes_instructions: bool) -> CryptoProvider {
    // Set the provider locally; never depend on a host's process-wide rustls defaults.
    #[expect(
        deprecated,
        reason = "ring is the only provider; optional hybrid KX comes from noq"
    )]
    let mut provider = rustls::crypto::ring::default_provider();
    quic::prefer_fast_cipher_suite(&mut provider, aes_instructions);
    #[cfg(feature = "pq-hybrid")]
    quic::prefer_hybrid_key_exchange(&mut provider);
    provider
}

/// Errors building the TLS configuration or extracting a verified peer identity.
#[derive(Debug, thiserror::Error)]
pub enum RpkError {
    #[error("raw public key TLS: {0}")]
    Tls(#[from] TlsError),
    #[error("QUIC cipher setup: {0}")]
    Cipher(#[from] NoInitialCipherSuite),
    #[error(transparent)]
    Protocol(#[from] PathError),
    #[error("the TLS provider did not return a public key")]
    MissingPublicKey,
    #[error("no authenticated QUIC peer identity")]
    Unauthenticated,
}

/// A local Ed25519 identity. The resolver shares the signing key, never the seed.
pub struct Identity {
    peer: PeerId,
    certified: Arc<CertifiedKey>,
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Identity")
            .field("peer", &self.peer)
            .finish_non_exhaustive()
    }
}

impl Identity {
    /// Imports a host-managed 32-byte Ed25519 seed, not an expanded private key.
    pub fn from_seed(seed: [u8; 32]) -> Result<Self, RpkError> {
        // RFC 8410 PKCS#8 v1 wraps the seed in two OCTET STRINGs. The ring key provider
        // takes ownership and zeroizes this temporary encoding after loading the key.
        const PREFIX: &[u8] = b"\x30\x2e\x02\x01\x00\x30\x05\x06\x03\x2b\x65\x70\x04\x22\x04\x20";
        let der = [PREFIX, &seed].concat();
        let key = PROVIDER
            .key_provider
            .load_private_key(PrivatePkcs8KeyDer::from(der).into())?;
        let spki = key.public_key().ok_or(RpkError::MissingPublicKey)?;
        let peer = parse_spki(spki.as_ref())?;
        let cert = CertificateDer::from(spki.as_ref().to_vec());
        Ok(Self {
            peer,
            certified: Arc::new(CertifiedKey::new(vec![cert], key)),
        })
    }

    /// The same identity for another endpoint of this library.
    pub(crate) fn share(&self) -> Self {
        Self {
            peer: self.peer,
            certified: Arc::clone(&self.certified),
        }
    }

    /// Raw Ed25519 public key for ticket and session identity checks.
    pub const fn peer_id(&self) -> PeerId {
        self.peer
    }

    /// Requires the server to prove possession of `remote`, independently of its SNI.
    pub fn client_config(
        &self,
        remote: PeerId,
        transport: noq::TransportConfig,
    ) -> Result<noq::ClientConfig, RpkError> {
        let crypto = QuicClientConfig::try_from(self.client_tls(&PROVIDER, remote)?)?;
        let mut config = noq::ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    /// Requires client authentication even without a pin. In that case the caller must
    /// quarantine the connection until its ticket authorizes the authenticated peer.
    pub fn server_config(
        &self,
        pinned: Option<PeerId>,
        transport: noq::TransportConfig,
    ) -> Result<noq::ServerConfig, RpkError> {
        let crypto = QuicServerConfig::try_from(self.server_tls(&PROVIDER, pinned)?)?;
        let mut config = noq::ServerConfig::with_crypto(Arc::new(crypto));
        config.transport_config(Arc::new(transport));
        Ok(config)
    }

    fn client_tls(
        &self,
        provider: &Arc<CryptoProvider>,
        remote: PeerId,
    ) -> Result<rustls::ClientConfig, TlsError> {
        let resolver = AlwaysResolvesClientRawPublicKeys::new(Arc::clone(&self.certified));
        let mut config = rustls::ClientConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(ServerPin(remote)))
            .with_client_cert_resolver(Arc::new(resolver));
        quic::configure_client_tls(&mut config);
        config.resumption = Resumption::disabled();
        Ok(config)
    }

    fn server_tls(
        &self,
        provider: &Arc<CryptoProvider>,
        pinned: Option<PeerId>,
    ) -> Result<rustls::ServerConfig, TlsError> {
        let resolver = AlwaysResolvesServerRawPublicKeys::new(Arc::clone(&self.certified));
        // Follow the client's order unless this server lacks AES instructions. ChaCha20 then wins
        // whenever either end lacks them, and costs a peer that has them comparatively little.
        let prefers_chacha = provider
            .cipher_suites
            .first()
            .is_some_and(|suite| suite.suite() == CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        let mut config = rustls::ServerConfig::builder_with_provider(Arc::clone(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_client_cert_verifier(Arc::new(ClientPin(pinned)))
            .with_cert_resolver(Arc::new(resolver));
        quic::configure_server_tls(&mut config);
        config.ignore_client_order = prefers_chacha;
        config.session_storage = Arc::new(NoServerSessionStorage {});
        config.send_tls13_tickets = 0;
        config.max_tls13_tickets = 0;
        Ok(config)
    }
}

/// Reads the authenticated v2 peer on a connection configured by [`Identity`].
/// A client must also await `handshake_confirmed()` to know its own key was accepted.
pub fn authenticated_peer(connection: &noq::Connection) -> Result<PeerId, RpkError> {
    // A raw connection can be obtained before Finished via `into_0rtt`. In particular,
    // rustls can already expose the certificate after CertificateVerify at that point.
    let mut cx = Context::from_waker(Waker::noop());
    let Poll::Ready(Ok(())) = pin!(connection.authenticated()).poll(&mut cx) else {
        return Err(RpkError::Unauthenticated);
    };
    ProtocolVersion::from_quic(connection, PROTOCOL_VERSION)?;
    let chain = connection
        .peer_identity()
        .and_then(|value| value.downcast::<Vec<CertificateDer<'static>>>().ok())
        .ok_or(RpkError::Unauthenticated)?;
    let (leaf, extra) = chain
        .split_first()
        .ok_or(TlsError::NoCertificatesPresented)?;
    Ok(check_peer(leaf, extra, None)?)
}

fn parse_spki(der: &[u8]) -> Result<PeerId, TlsError> {
    let bytes = der
        .strip_prefix(ED25519_SPKI)
        .ok_or(CertificateError::BadEncoding)?;
    let raw = bytes
        .try_into()
        .map_err(|_| CertificateError::BadEncoding)?;
    let key = VerifyingKey::from_bytes(&raw).map_err(|_| CertificateError::BadEncoding)?;
    // Dalek accepts ZIP-215 encodings. Require a non-weak point with one canonical PeerId.
    if key.is_weak() || key.to_edwards().compress().to_bytes() != raw {
        return Err(CertificateError::BadEncoding.into());
    }
    Ok(PeerId(raw))
}

fn check_peer(
    leaf: &CertificateDer<'_>,
    extra: &[CertificateDer<'_>],
    pin: Option<PeerId>,
) -> Result<PeerId, TlsError> {
    if !extra.is_empty() {
        return Err(CertificateError::BadEncoding.into());
    }
    let peer = parse_spki(leaf.as_ref())?;
    if pin.is_some_and(|expected| expected != peer) {
        return Err(CertificateError::ApplicationVerificationFailure.into());
    }
    Ok(peer)
}

fn verify_signature(
    message: &[u8],
    cert: &CertificateDer<'_>,
    signature: &DigitallySignedStruct,
) -> Result<HandshakeSignatureValid, TlsError> {
    if signature.scheme != SignatureScheme::ED25519 {
        return Err(PeerMisbehaved::SignedHandshakeWithUnadvertisedSigScheme.into());
    }
    verify_tls13_signature_with_raw_key(
        message,
        &SubjectPublicKeyInfoDer::from(cert.as_ref()),
        signature,
        &PROVIDER.signature_verification_algorithms,
    )
}

#[derive(Debug)]
struct ServerPin(PeerId);

impl ServerCertVerifier for ServerPin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, TlsError> {
        check_peer(end_entity, intermediates, Some(self.0))?;
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(PeerIncompatible::Tls13RequiredForQuic.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[derive(Debug)]
struct ClientPin(Option<PeerId>);

impl ClientCertVerifier for ClientPin {
    fn root_hint_subjects(&self) -> &[DistinguishedName] {
        &[]
    }

    fn verify_client_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _now: UnixTime,
    ) -> Result<ClientCertVerified, TlsError> {
        check_peer(end_entity, intermediates, self.0)?;
        Ok(ClientCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        Err(PeerIncompatible::Tls13RequiredForQuic.into())
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        signature: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        verify_signature(message, cert, signature)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ED25519]
    }

    fn requires_raw_public_keys(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests;
