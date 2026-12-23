//! An enterprise network's only way out: an HTTP `CONNECT` proxy, and the way through it.
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use fluxlink_path::relay_control::HostedRelay;
use fluxlink_path::{OpenTunnel, RelayTransport, ws_relay};
use fluxlink_sock::{InterfaceAddr, InterfaceInfo, NetworkPolicy};
use tokio::io::{AsyncReadExt, AsyncWriteExt, copy_bidirectional};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;
use tokio_rustls::rustls::crypto::ring;
use tokio_rustls::rustls::pki_types::pem::PemObject;
use tokio_rustls::rustls::pki_types::{CertificateDer, ServerName};
use tokio_rustls::rustls::{ClientConfig, RootCertStore, version::TLS13};

/// Name in the relay's lab certificate.
const NAME: &str = "relay.test";
const AUTHORITY: &[u8] = include_bytes!("../../tests/tls/ca.pem");
const MAX_HEAD: usize = 1024;
const HEAD_TIMEOUT: Duration = Duration::from_secs(5);

/// Forbids native UDP, as a host does that has found a proxy.
pub(super) struct TcpOnly;

impl NetworkPolicy for TcpOnly {
    fn allow_interface(&self, _: &InterfaceInfo) -> bool {
        true
    }
    fn allow_candidate_addr(&self, _: &InterfaceInfo, _: &InterfaceAddr) -> bool {
        true
    }
    fn proxy_environment_active(&self) -> bool {
        true
    }
}

pub(super) struct Egress {
    pub(super) proxy: SocketAddr,
    pub(super) relay: SocketAddr,
}

impl RelayTransport for Egress {
    fn name(&self) -> &'static str {
        "http-connect"
    }

    fn is_available(&self) -> bool {
        true
    }

    fn open_tunnel<'a>(&'a self, _: &'a HostedRelay<'a>) -> OpenTunnel<'a> {
        Box::pin(async move {
            let mut stream = TcpStream::connect(self.proxy).await?;
            let request = format!("CONNECT {0} HTTP/1.1\r\nHost: {0}\r\n\r\n", self.relay);
            stream.write_all(request.as_bytes()).await?;
            let response = head(&mut stream).await?;
            if !response.starts_with("HTTP/1.1 200 ") {
                return Err(io::Error::other(response));
            }
            let name = ServerName::try_from(NAME).map_err(io::Error::other)?;
            Ok(ws_relay::connect(stream, name, trust()?).await?)
        })
    }
}

#[expect(deprecated, reason = "the only approved provider")]
fn trust() -> io::Result<Arc<ClientConfig>> {
    let mut roots = RootCertStore::empty();
    let authority = CertificateDer::from_pem_slice(AUTHORITY).map_err(io::Error::other)?;
    roots.add(authority).map_err(io::Error::other)?;
    let config = ClientConfig::builder_with_provider(Arc::new(ring::default_provider()))
        .with_protocol_versions(&[&TLS13])
        .map_err(io::Error::other)?;
    Ok(Arc::new(
        config.with_root_certificates(roots).with_no_client_auth(),
    ))
}

/// Reads an HTTP message head, and nothing behind it.
async fn head(stream: &mut TcpStream) -> io::Result<String> {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        if head.len() >= MAX_HEAD {
            return Err(io::ErrorKind::InvalidData.into());
        }
        head.push(stream.read_u8().await?);
    }
    String::from_utf8(head).map_err(io::Error::other)
}

/// Serves until the process is killed. Connects to `allowed` only.
pub(super) async fn proxy(listen: SocketAddr, allowed: SocketAddr) -> io::Result<()> {
    let listener = TcpListener::bind(listen).await?;
    loop {
        let (client, _) = listener.accept().await?;
        // One client's failure must not end the proxy.
        tokio::spawn(async move {
            let _ended = forward(client, allowed).await;
        });
    }
}

async fn forward(mut client: TcpStream, allowed: SocketAddr) -> io::Result<()> {
    let request = timeout(HEAD_TIMEOUT, head(&mut client)).await??;
    if !request.starts_with(&format!("CONNECT {allowed} HTTP/1.1\r\n")) {
        return client
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n")
            .await;
    }
    let mut upstream = TcpStream::connect(allowed).await?;
    client
        .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
        .await?;
    copy_bidirectional(&mut client, &mut upstream).await?;
    Ok(())
}
