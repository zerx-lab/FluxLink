/// Active transport mode of a `FluxLink` peer connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TransportMode {
    /// End-to-end encrypted QUIC direct path over UDP.
    QuicDirect,
    /// End-to-end encrypted QUIC carried over a 17B `0x0C` UDP or WS relay path.
    Relay,
    /// Controlled TCP + TLS 1.3 RPK fallback (ladder rung 13).
    TcpFallback,
}
