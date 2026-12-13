use fluxlink_proto::ProtoError;

/// Errors returned by `fluxlink-sock` operations.
#[derive(Debug, thiserror::Error)]
pub enum SockError {
    /// Wire-level protocol frame parsing failed.
    #[error("protocol error: {0}")]
    Proto(#[from] ProtoError),
    /// Underlying OS socket I/O error.
    #[error("socket I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// `MappedAddrTable` reached its configured capacity limit.
    #[error("mapped address table full (capacity={capacity})")]
    MappedTableFull {
        /// Maximum allowed concurrent virtual route mappings.
        capacity: usize,
    },
    /// Monotonic virtual address slot space was exhausted.
    #[error("virtual mapped address space exhausted")]
    MappedSpaceExhausted,
    /// Relay segment size was zero or exceeded the 1200B inner MTU ceiling.
    #[error("invalid relay segment size {segment_size} (must be in 1..={max_allowed})")]
    InvalidRelaySegmentSize {
        /// Requested segment size.
        segment_size: usize,
        /// Hard upper bound (`MAX_RELAY_INNER_PAYLOAD`).
        max_allowed: usize,
    },
    /// Non-zero interface index was required for OS binding (`bind_device_by_index`).
    #[error("interface index must be non-zero for device binding")]
    InvalidInterfaceIndex,
    /// This platform cannot enforce a requested interface index.
    #[error("interface-index binding is unsupported for {local_addr}")]
    UnsupportedInterfaceBinding {
        /// Local address that was requested together with an interface index.
        local_addr: std::net::SocketAddr,
    },
    /// Another low-TTL warmup guard is already active in this process.
    #[error("another low-TTL warmup guard is already active")]
    LowTtlGuardBusy,
}
