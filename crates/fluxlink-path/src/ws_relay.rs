//! Relay datagrams inside a `WebSocket`, for networks that let only TLS on TCP pass.
//!
//! One binary message carries one datagram. The tunnel keeps datagram semantics: queues are
//! bounded and a full one drops. It adds no trust either: inside, the relay and both peers
//! authenticate as they do over UDP, so the outer TLS only makes the tunnel pass.
//!
//! The host supplies the byte stream, e.g. a TCP connection or one that an HTTP proxy opened
//! with `CONNECT`. This module never dials and resolves no names.

use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::task::Poll;
use std::time::Duration;

use fluxlink_proto::ticket::PROTOCOL_VERSION;
use noq::AsyncUdpSocket;
use rustls::pki_types::ServerName;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite;
use tungstenite::ClientRequestBuilder;
use tungstenite::client::IntoClientRequest;
use tungstenite::handshake::client::ClientHandshake;
use tungstenite::handshake::server::{ErrorResponse, Request, Response, ServerHandshake};
use tungstenite::handshake::{HandshakeError, HandshakeRole, MidHandshake};
use tungstenite::http::{HeaderValue, StatusCode, Uri, header};
use tungstenite::protocol::WebSocketConfig;

mod pump;
mod socket;

pub use bytes::Bytes;
pub use pump::Tunnel;

/// Request path of the upgrade.
pub const PATH: &str = "/fluxlink/relay";
/// `WebSocket` subprotocol. It names the protocol version, and there is no fallback.
pub const SUBPROTOCOL: &str = "fluxlink.v2";
const _: () = assert!(PROTOCOL_VERSION == 2);
/// The only ALPN protocol of the outer TLS: HTTP/2 has another way to open a `WebSocket`.
pub const TLS_ALPN: &[u8] = b"http/1.1";
/// Largest datagram. An Ethernet MTU, so that it never limits what QUIC sends.
pub const MAX_MESSAGE: usize = 1500;
/// Datagrams that wait in each direction of one tunnel. The rest is dropped.
pub const QUEUE_DEPTH: usize = 256;

const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const READ_BUFFER: usize = 16 * 1024;
const WRITE_BUFFER: usize = 32 * 1024;

#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum WsRelayError {
    /// Includes a certificate that the host's configuration does not trust.
    #[error("tunnel TLS handshake failed: {0}")]
    Tls(#[source] io::Error),
    #[error("tunnel WebSocket failed: {0}")]
    WebSocket(#[source] Box<tungstenite::Error>),
    #[error("tunnel handshake timed out")]
    HandshakeTimeout,
    #[error("the tunnel carries binary messages only")]
    NotBinary,
    #[error("the other end of the tunnel stopped responding")]
    Unresponsive,
}

impl From<tungstenite::Error> for WsRelayError {
    fn from(error: tungstenite::Error) -> Self {
        Self::WebSocket(Box::new(error))
    }
}

/// For [`crate::RelayTransport::open_tunnel`]. The source stays available.
impl From<WsRelayError> for io::Error {
    fn from(error: WsRelayError) -> Self {
        let kind = match &error {
            WsRelayError::Tls(source) => source.kind(),
            WsRelayError::HandshakeTimeout | WsRelayError::Unresponsive => io::ErrorKind::TimedOut,
            WsRelayError::WebSocket(_) | WsRelayError::NotBinary => io::ErrorKind::InvalidData,
        };
        Self::new(kind, error)
    }
}

/// Opens a tunnel over `stream`, which must already lead to the relay's TLS port.
///
/// `tls` decides which certificates are trusted for `server_name`. Its ALPN list is replaced.
/// Must run in a Tokio runtime. Dropping the socket closes the tunnel.
pub async fn connect<S>(
    stream: S,
    server_name: ServerName<'static>,
    tls: Arc<rustls::ClientConfig>,
) -> Result<Box<dyn AsyncUdpSocket>, WsRelayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let mut tls = Arc::unwrap_or_clone(tls);
    tls.alpn_protocols = vec![TLS_ALPN.to_vec()];
    tls.enable_early_data = false;
    let host = match &server_name {
        ServerName::IpAddress(rustls::pki_types::IpAddr::V6(ip)) => {
            format!("[{}]", std::net::Ipv6Addr::from(*ip))
        }
        name => name.to_str().into_owned(),
    };
    let handshake = async {
        let stream = TlsConnector::from(Arc::new(tls))
            .connect(server_name, stream)
            .await
            .map_err(WsRelayError::Tls)?;
        upgrade(stream, &host).await
    };
    timeout(HANDSHAKE_TIMEOUT, handshake)
        .await
        .map_err(|_| WsRelayError::HandshakeTimeout)?
}

/// As [`connect`], over a stream that the host has already protected with its own TLS.
/// `host` becomes the HTTP `Host` header, with a port unless it is the default one.
pub async fn upgrade<S>(stream: S, host: &str) -> Result<Box<dyn AsyncUdpSocket>, WsRelayError>
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let uri = Uri::builder()
        .scheme("wss")
        .authority(host)
        .path_and_query(PATH)
        .build()
        .map_err(tungstenite::Error::from)?;
    let request = ClientRequestBuilder::new(uri)
        .with_sub_protocol(SUBPROTOCOL)
        .into_client_request()?;
    let handshake = ClientHandshake::start(pump::Blocking::new(stream), request, Some(config()))?;
    let (socket, _response) = timeout(HANDSHAKE_TIMEOUT, complete(handshake))
        .await
        .map_err(|_| WsRelayError::HandshakeTimeout)??;
    Ok(Box::new(socket::TunnelSocket::spawn(Tunnel::new(socket))))
}

/// The relay's side of [`upgrade`]. The caller limits the time.
/// Refuses any other path and any request without the subprotocol.
pub async fn accept<S>(stream: S) -> Result<Tunnel<S>, WsRelayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let handshake = ServerHandshake::start(pump::Blocking::new(stream), admit, Some(config()));
    Ok(Tunnel::new(complete(handshake).await?))
}

fn admit(request: &Request, mut response: Response) -> Result<Response, ErrorResponse> {
    let refuse = |status| {
        let mut refusal = ErrorResponse::new(None);
        *refusal.status_mut() = status;
        Err(refusal)
    };
    if request.uri().path() != PATH {
        return refuse(StatusCode::NOT_FOUND);
    }
    let offered = request
        .headers()
        .get_all(header::SEC_WEBSOCKET_PROTOCOL)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .any(|protocol| protocol.trim() == SUBPROTOCOL);
    if !offered {
        return refuse(StatusCode::BAD_REQUEST);
    }
    response.headers_mut().insert(
        header::SEC_WEBSOCKET_PROTOCOL,
        HeaderValue::from_static(SUBPROTOCOL),
    );
    Ok(response)
}

fn config() -> WebSocketConfig {
    WebSocketConfig::default()
        .read_buffer_size(READ_BUFFER)
        .write_buffer_size(WRITE_BUFFER)
        // The pump stops writing once the stream blocks. Room for the message that found out,
        // and for answers to pings.
        .max_write_buffer_size(2 * WRITE_BUFFER)
        .max_message_size(Some(MAX_MESSAGE))
        .max_frame_size(Some(MAX_MESSAGE))
}

async fn complete<S, R>(handshake: MidHandshake<R>) -> Result<R::FinalResult, WsRelayError>
where
    S: AsyncRead + AsyncWrite + Unpin,
    R: HandshakeRole<InternalStream = pump::Blocking<S>>,
{
    let mut state = Some(handshake);
    poll_fn(|cx| {
        // Empty only after completion, when nobody polls again.
        let Some(mut handshake) = state.take() else {
            return Poll::Pending;
        };
        handshake.get_mut().get_mut().wake_with(cx.waker());
        match handshake.handshake() {
            Ok(done) => Poll::Ready(Ok(done)),
            Err(HandshakeError::Interrupted(next)) => {
                state = Some(next);
                Poll::Pending
            }
            Err(HandshakeError::Failure(error)) => Poll::Ready(Err(error.into())),
        }
    })
    .await
}
