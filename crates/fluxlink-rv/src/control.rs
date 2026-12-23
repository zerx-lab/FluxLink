//! One authenticated v2 controller connection, one request and reply per bidirectional stream.

use std::borrow::Cow;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use ed25519_dalek::VerifyingKey;
use fluxlink_path::rpk::{Identity, RpkError, authenticated_peer};
use fluxlink_path::{
    ConnectionPath, build_endpoint_config, build_transport_config, rpk_sni_for_peer,
};
use fluxlink_proto::control::PolicyEnvelope;
use fluxlink_proto::ticket::{PeerId, RelayTarget};
use noq::{Connection, Endpoint, VarInt};
use tokio::sync::Mutex;
use tokio::time::timeout;

mod codec;
#[cfg(test)]
mod tests;

pub(crate) use codec::target_len;

const DEADLINE: Duration = Duration::from_secs(10);
pub(crate) const MAX_COMMAND: usize = 1024 * 1024;
const STATUS_LEN: usize = 1 + 16 + 3 * 8 + 1;

#[derive(Debug, thiserror::Error)]
pub enum ServiceError {
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    Relay(#[from] fluxlink_relay::RelayError),
    #[error(transparent)]
    Rpk(#[from] RpkError),
    #[error(transparent)]
    Path(#[from] fluxlink_path::PathError),
    #[error(transparent)]
    Proto(#[from] fluxlink_proto::ProtoError),
    #[error(transparent)]
    Config(#[from] crate::ConfigError),
    #[error("cannot read PEM file {}: {source}", file.display())]
    Pem {
        file: std::path::PathBuf,
        source: tokio_rustls::rustls::pki_types::pem::Error,
    },
    #[error("unusable WebSocket certificate: {0}")]
    Certificate(#[source] tokio_rustls::rustls::Error),
    #[error("relay rejected request")]
    Rejected,
    #[error("invalid relay control message")]
    InvalidCommand,
    #[error("relay service unavailable")]
    Unavailable,
    #[error("relay operation timed out")]
    Timeout,
    #[error("relay transport failed")]
    Transport,
}

/// An issuer's public verification key. IDs are 1–255 UTF-8 bytes.
#[derive(Debug, PartialEq, Eq)]
pub struct KeyRegistration {
    pub id: String,
    pub key: VerifyingKey,
}

/// Trusted cold-start inputs. The server derives the ledger instance from this handshake,
/// never from the snapshot or any other reusable activation field.
#[derive(Debug, PartialEq, Eq)]
pub struct Activation {
    /// What tickets must name, compared verbatim. An RV name has 1–255 UTF-8 bytes. A
    /// member relay needs its own identity key and 1–255 endpoints in canonical form;
    /// whoever issues the tickets has already challenged them. `Direct` is refused.
    pub target: RelayTarget,
    pub min_sequence: u64,
    pub min_epoch: u64,
    pub ticket_key: KeyRegistration,
    pub policy_key: KeyRegistration,
    pub snapshot: PolicyEnvelope,
}

/// The all-zero instance and sequence indicate that the relay has not been activated.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RelayStatus {
    pub instance: [u8; 16],
    pub sequence: u64,
    pub active_sessions: u64,
    pub pending_peers: u64,
    pub policy_current: bool,
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Command {
    Activate(Box<Activation>),
    Apply {
        instance: [u8; 16],
        envelope: PolicyEnvelope,
    },
    Register {
        instance: [u8; 16],
        key: KeyRegistration,
    },
    Status,
}

/// A successful activation consumes the connection's activation context. Replacing a ledger
/// requires a fresh handshake; the same connection and target yield the same exporter value.
pub(crate) fn activation_instance(
    conn: &Connection,
    target: &RelayTarget,
) -> Result<[u8; 16], ServiceError> {
    let size = target_len(target)?;
    let (label, context) = if let RelayTarget::Rv { rv_id } = target {
        (
            b"EXPORTER-FluxLink-v2-rv-activation".as_slice(),
            Cow::Borrowed(rv_id.as_bytes()),
        )
    } else {
        let mut encoded = Vec::with_capacity(size);
        codec::put_target(&mut encoded, target)?;
        (
            b"EXPORTER-FluxLink-v2-peer-relay-activation".as_slice(),
            Cow::Owned(encoded),
        )
    };
    let mut instance = [0; 16];
    conn.export_keying_material(&mut instance, label, &context)
        .map_err(|_| ServiceError::Transport)?;
    if instance == [0; 16] {
        return Err(ServiceError::Unavailable);
    }
    Ok(instance)
}

/// A controller pinned to a relay's raw public key. Calls serialize on the connection.
/// A timeout does not imply rollback: check status before issuing another mutation.
#[derive(Debug)]
pub struct Controller {
    connection: Connection,
    _endpoint: Endpoint,
    serial: Mutex<()>,
}

impl Controller {
    /// Bind a host-supplied UDP socket to a fresh, mutually authenticated v2 connection.
    /// The relay separately checks whether the client's public key is its controller.
    pub async fn connect(
        socket: UdpSocket,
        identity: &Identity,
        server: SocketAddr,
        remote: PeerId,
    ) -> Result<Self, ServiceError> {
        let runtime = noq::default_runtime().ok_or(ServiceError::Unavailable)?;
        let mut transport = build_transport_config(false, ConnectionPath::Direct)?;
        transport
            .max_concurrent_bidi_streams(VarInt::from_u32(0))
            .max_concurrent_uni_streams(VarInt::from_u32(0))
            .stream_receive_window(VarInt::from_u32(1024))
            .receive_window(VarInt::from_u32(1024));
        let config = identity.client_config(remote, transport)?;
        let sni = rpk_sni_for_peer(remote)?;
        socket.set_nonblocking(true)?;
        let endpoint = Endpoint::new(build_endpoint_config(), None, socket, runtime)?;
        let connecting = endpoint
            .connect_with(config, server, &sni.to_str())
            .map_err(|_| ServiceError::Transport)?;
        timeout(DEADLINE, async {
            let connection = connecting.await.map_err(|_| ServiceError::Transport)?;
            connection
                .handshake_confirmed()
                .await
                .map_err(|_| ServiceError::Transport)?;
            if authenticated_peer(&connection)? != remote {
                return Err(ServiceError::Rejected);
            }
            Ok(Self {
                connection,
                _endpoint: endpoint,
                serial: Mutex::new(()),
            })
        })
        .await
        .map_err(|_| ServiceError::Timeout)?
    }

    /// Activate once and confirm that the relay used this connection's ledger instance.
    pub async fn activate(&self, activation: &Activation) -> Result<RelayStatus, ServiceError> {
        let header = codec::activation_header(activation)?;
        let expected = activation_instance(&self.connection, &activation.target)?;
        self.request(header.into(), Some(&activation.snapshot), Some(expected))
            .await
    }

    pub async fn status(&self) -> Result<RelayStatus, ServiceError> {
        self.request(Cow::Borrowed(&[codec::STATUS]), None, None)
            .await
    }

    /// Send a signed snapshot or delta to this exact ledger generation.
    pub async fn apply(
        &self,
        instance: [u8; 16],
        envelope: &PolicyEnvelope,
    ) -> Result<RelayStatus, ServiceError> {
        let header = codec::apply_header(instance)?;
        self.request(header.into(), Some(envelope), Some(instance))
            .await
    }

    /// Register a ticket issuer for this ledger generation.
    pub async fn register(
        &self,
        instance: [u8; 16],
        key: &KeyRegistration,
    ) -> Result<RelayStatus, ServiceError> {
        let header = codec::registration_header(instance, key)?;
        self.request(header.into(), None, Some(instance)).await
    }

    async fn request(
        &self,
        header: Cow<'static, [u8]>,
        policy: Option<&PolicyEnvelope>,
        expected: Option<[u8; 16]>,
    ) -> Result<RelayStatus, ServiceError> {
        timeout(DEADLINE, async {
            let _guard = self.serial.lock().await;
            if let Some(policy) = policy {
                codec::validate_policy(policy)?;
            }
            let body = policy.map(PolicyEnvelope::encode);
            if body
                .as_ref()
                .is_some_and(|data| header.len().saturating_add(data.len()) > MAX_COMMAND)
            {
                return Err(ServiceError::InvalidCommand);
            }
            let (mut send, mut recv) = self
                .connection
                .open_bi()
                .await
                .map_err(|_| ServiceError::Transport)?;
            // Keep the canonical envelope as a separate owned chunk, not a second 1 MiB copy.
            let prefix = match header {
                Cow::Borrowed(bytes) => bytes.into(),
                Cow::Owned(bytes) => bytes.into(),
            };
            send.write_chunk(prefix)
                .await
                .map_err(|_| ServiceError::Transport)?;
            if let Some(body) = body {
                send.write_chunk(body)
                    .await
                    .map_err(|_| ServiceError::Transport)?;
            }
            send.finish().map_err(|_| ServiceError::Transport)?;
            let status = read_status(&mut recv).await?;
            if expected.is_some_and(|instance| instance != status.instance)
                || policy.is_some_and(|envelope| {
                    !status.policy_current || status.sequence != envelope.revision.sequence
                })
            {
                return Err(ServiceError::Rejected);
            }
            Ok(status)
        })
        .await
        .map_err(|_| ServiceError::Timeout)?
    }
}

async fn read_status(recv: &mut noq::RecvStream) -> Result<RelayStatus, ServiceError> {
    // Leave room for a trailing byte so a full success frame still requires FIN.
    let mut buf = [0; STATUS_LEN + 1];
    let mut used = 0_usize;
    loop {
        let space = buf
            .get_mut(used..)
            .filter(|s| !s.is_empty())
            .ok_or(ServiceError::InvalidCommand)?;
        let Some(n) = recv
            .read(space)
            .await
            .map_err(|_| ServiceError::Transport)?
        else {
            return RelayStatus::decode(buf.get(..used).ok_or(ServiceError::InvalidCommand)?);
        };
        used = used.saturating_add(n);
    }
}
