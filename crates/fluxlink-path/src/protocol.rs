use fluxlink_proto::ticket::PROTOCOL_VERSION;

use crate::PathError;

/// TLS ALPN identifier shared by `FluxLink` v2 QUIC clients and servers.
pub const QUIC_ALPN: &[u8] = b"fluxlink/2";

/// A mutually supported `FluxLink` version at or above the local security floor.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProtocolVersion(u8);

impl ProtocolVersion {
    /// Validates an authenticated numeric version offer for hosted control or TCP fallback.
    /// Only v2 is implemented. A v1-only or future-only peer fails closed.
    pub fn negotiate(peer_versions: &[u8], minimum: u8) -> Result<Self, PathError> {
        let minimum = minimum.max(PROTOCOL_VERSION);
        if PROTOCOL_VERSION < minimum || !peer_versions.contains(&PROTOCOL_VERSION) {
            return Err(PathError::IncompatibleVersion { minimum });
        }
        Ok(Self(PROTOCOL_VERSION))
    }

    /// Checks the negotiated ALPN from the authenticated QUIC handshake.
    pub fn from_quic(connection: &noq::Connection, minimum: u8) -> Result<Self, PathError> {
        let protocol = connection
            .handshake_data()
            .and_then(|data| data.downcast::<noq::crypto::rustls::HandshakeData>().ok());
        if protocol.as_ref().and_then(|data| data.protocol.as_deref()) != Some(QUIC_ALPN) {
            return Err(PathError::IncompatibleVersion {
                minimum: minimum.max(PROTOCOL_VERSION),
            });
        }
        Self::negotiate(&[PROTOCOL_VERSION], minimum)
    }

    /// Numeric version for the ticket and authenticated transport transcript.
    pub const fn get(self) -> u8 {
        self.0
    }

    /// Rejects a selected version that differs from the already agreed version.
    pub const fn require(self, selected: u8) -> Result<(), PathError> {
        if self.0 == selected {
            Ok(())
        } else {
            Err(PathError::IncompatibleVersion { minimum: self.0 })
        }
    }
}

#[cfg(test)]
mod tests {
    use fluxlink_proto::ticket::PROTOCOL_VERSION;

    use super::ProtocolVersion;
    use crate::PathError;

    #[test]
    fn protocol_floor_rejects_downgrade_and_unknown_versions()
    -> Result<(), Box<dyn std::error::Error>> {
        let agreed = ProtocolVersion::negotiate(&[1, 3, 2], 1)?;
        assert_eq!(agreed.get(), PROTOCOL_VERSION);
        assert!(agreed.require(1).is_err());
        assert_eq!(
            ProtocolVersion::negotiate(&[1, 3], 1),
            Err(PathError::IncompatibleVersion { minimum: 2 })
        );
        assert_eq!(
            ProtocolVersion::negotiate(&[2], 3),
            Err(PathError::IncompatibleVersion { minimum: 3 })
        );
        Ok(())
    }
}
