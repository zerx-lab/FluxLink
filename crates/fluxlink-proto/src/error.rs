use core::fmt;
use std::net::Ipv6Addr;

/// Application-level error codes carried in QUIC `RESET_STREAM` / `STOP_SENDING`
/// or governance termination events.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u32)]
pub enum AppErrorCode {
    /// Sender-side `encode_ranges_validated` detected local file mutation before transmission.
    /// Receivers must abort this stream gracefully without blacklisting `peer_pk`.
    LocalDataChanged = 0x464C_0001,
    /// Content or session revoked via signed `PolicyEnvelope` / `PolicyGuard`.
    ContentRevoked = 0x464C_0002,
    /// Rejected due to stale `policy_epoch`, missing authorization, or policy denial.
    PolicyDenied = 0x464C_0003,
    /// The source mapping is revoked. Other mappings of the same content remain independent.
    MappingRevoked = 0x464C_0004,
    /// The seeder lacks this range or has no free upload slot. Try another source.
    Unavailable = 0x464C_0005,
    /// The peer does not implement this [`StreamKind`](crate::registry::StreamKind). Only the
    /// stream ends, and nobody is penalized. Do not use the kind again in this session.
    Unsupported = 0x464C_0006,
}

impl AppErrorCode {
    /// Returns the wire `u32` representation of the application error code.
    pub const fn as_u32(self) -> u32 {
        self as u32
    }

    /// Parses a wire `u32` error code if it matches a known `FluxLink` code.
    pub const fn from_u32(code: u32) -> Option<Self> {
        match code {
            0x464C_0001 => Some(Self::LocalDataChanged),
            0x464C_0002 => Some(Self::ContentRevoked),
            0x464C_0003 => Some(Self::PolicyDenied),
            0x464C_0004 => Some(Self::MappingRevoked),
            0x464C_0005 => Some(Self::Unavailable),
            0x464C_0006 => Some(Self::Unsupported),
            _ => None,
        }
    }
}

impl fmt::Display for AppErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::LocalDataChanged => f.write_str("ERR_LOCAL_DATA_CHANGED"),
            Self::ContentRevoked => f.write_str("ERR_CONTENT_REVOKED"),
            Self::PolicyDenied => f.write_str("ERR_POLICY_DENIED"),
            Self::MappingRevoked => f.write_str("ERR_MAPPING_REVOKED"),
            Self::Unavailable => f.write_str("ERR_UNAVAILABLE"),
            Self::Unsupported => f.write_str("ERR_UNSUPPORTED"),
        }
    }
}

/// Errors produced when parsing, validating, or cryptographically verifying `fluxlink-proto` types.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ProtoError {
    /// Input buffer was empty when at least one byte was required.
    #[error("empty protocol buffer")]
    EmptyBuffer,
    /// Input buffer had fewer bytes than required.
    #[error("truncated buffer: expected at least {expected} bytes, got {actual}")]
    Truncated {
        /// Minimum required byte length.
        expected: usize,
        /// Actual byte length observed.
        actual: usize,
    },
    /// Fixed-size wire packet had an exact length mismatch.
    #[error("invalid fixed length: expected {expected} bytes, got {actual}")]
    InvalidLength {
        /// Exact expected byte length.
        expected: usize,
        /// Actual byte length observed.
        actual: usize,
    },
    /// First-byte frame type did not match the expected frame variant.
    #[error("unexpected frame type: expected 0x{expected:02X}, got 0x{actual:02X}")]
    UnexpectedFrameType {
        /// Expected wire frame byte.
        expected: u8,
        /// Actual wire frame byte observed.
        actual: u8,
    },
    /// Inner payload exceeded the hard MTU budget for relayed packets.
    #[error("relay inner payload too large: max {max} bytes, got {actual}")]
    RelayPayloadTooLarge {
        /// Maximum allowed inner payload bytes.
        max: usize,
        /// Actual inner payload bytes.
        actual: usize,
    },
    /// Encoded ticket exceeds [`MAX_TICKET_BYTES`](crate::ticket::MAX_TICKET_BYTES).
    #[error("encoded ticket too large: max {max} bytes, got {actual}")]
    TicketTooLarge {
        /// Maximum allowed encoded length.
        max: usize,
        /// Actual encoded length.
        actual: usize,
    },
    /// Unknown or reserved flag bits were set in `TicketFlags`.
    #[error("unknown ticket flag bits set: 0x{raw:04X}")]
    UnknownTicketFlags {
        /// Raw flag bits containing unsupported bits.
        raw: u16,
    },
    /// The number is 0 or 0xFFFF, which never name a scope.
    #[error("invalid application scope 0x{raw:04X}")]
    InvalidAppScope {
        /// Number found in the ticket.
        raw: u16,
    },
    /// Application ID 0 names no application.
    #[error("ticket application ID must not be zero")]
    InvalidAppId,
    /// The claims of a P2SP ticket are neither empty nor the ID of another application.
    #[error("invalid claims in a P2SP ticket")]
    InvalidClaims,
    /// A P2SP ticket names empty content, or more than
    /// [`MAX_CONTENT_BYTES`](crate::control::MAX_CONTENT_BYTES).
    #[error("invalid content length in a P2SP ticket: {total_bytes} bytes")]
    InvalidContentLength {
        /// Length found in the content binding.
        total_bytes: u64,
    },
    /// Assist claims were requested from a ticket of another scope, or from one that is bound to
    /// content.
    #[error("ticket is not for assisted fetching: other scope, or bound to content")]
    NotAssistTicket,
    /// The resource hash of assist claims is all zero.
    #[error("resource hash must not be zero")]
    ZeroResourceHash,
    /// The file is empty or longer than [`MAX_FILE_BYTES`](crate::blocks::MAX_FILE_BYTES).
    #[error("file length must be 1 byte to 1 TiB, got {total_bytes} bytes")]
    InvalidFileLength {
        /// Length of the file.
        total_bytes: u64,
    },
    /// A block range is empty or leaves the file.
    #[error("invalid block range: {count} blocks from block {first} in a file of {blocks} blocks")]
    InvalidBlockRange {
        /// First block of the range.
        first: u32,
        /// Number of blocks in the range.
        count: u32,
        /// Number of blocks in the file.
        blocks: u32,
    },
    /// A block was hashed with too few or too many bytes.
    #[error("invalid block length: expected {expected} bytes, got {actual}")]
    InvalidBlockLength {
        /// Length of the block in its layout.
        expected: u64,
        /// Number of bytes that were hashed.
        actual: u64,
    },
    /// The root needs exactly one chain value for each block.
    #[error("file has {expected} blocks, but got {actual} chain values")]
    ChainValueCount {
        /// Number of blocks in the file.
        expected: u32,
        /// Number of chain values.
        actual: usize,
    },
    /// A variable field of a fetch request is too short or too long.
    #[error("{field} must be {min} to {max} bytes long, got {actual}")]
    InvalidFieldLength {
        /// Name of the field.
        field: &'static str,
        /// Shortest allowed length.
        min: usize,
        /// Longest allowed length.
        max: usize,
        /// Declared or actual length.
        actual: usize,
    },
    /// The status byte of a reply announces blocks, not a refusal.
    #[error("status 0 announces blocks and is not a refusal")]
    NotARefusal,
    /// A receipt does not fit its ticket or the other receipt, or it denies any transfer but
    /// counts bytes.
    #[error("receipt contradicts its ticket, the other receipt or itself")]
    InvalidReceipt,
    /// The terminal code of a receipt is empty, too long, or not visible ASCII.
    #[error("terminal code must be 1 to 64 visible ASCII characters")]
    InvalidTerminalCode,
    /// Length-prefixed string field was not valid UTF-8.
    #[error("wire string field is not valid UTF-8")]
    InvalidUtf8,
    /// Signing transcript did not start with the expected domain-separation prefix.
    #[error("unexpected signing transcript domain")]
    InvalidSignDomain,
    /// Decoder finished a message with unread bytes left over.
    #[error("trailing bytes after complete message: {actual} bytes")]
    TrailingBytes {
        /// Number of unconsumed bytes.
        actual: usize,
    },
    /// Ticket bound the same peer as both initiator and responder.
    #[error("ticket initiator and responder must be distinct peers")]
    InvalidPeerPair,
    /// A tagged wire variant carried an unknown discriminant.
    #[error("unknown {field} tag: 0x{raw:02X}")]
    UnknownTag {
        /// Logical field that carried the tag.
        field: &'static str,
        /// Unknown discriminant byte.
        raw: u8,
    },
    #[error("reserved protocol field must be zero")]
    NonzeroReserved,
    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u8),
    #[error("missing relay instance or content binding")]
    MissingBinding,
    /// Not an RFC 6052 prefix length, nonzero bits 64 to 71, or not a unicast translation prefix.
    #[error("invalid NAT64 prefix {address}/{length}")]
    InvalidNat64Prefix {
        /// Address the prefix was taken from.
        address: Ipv6Addr,
        /// Requested prefix length in bits.
        length: u8,
    },
    /// Ticket lifetime must be within 1..=300 seconds.
    #[error("invalid ticket validity window: issued_at={issued_at}, expires_at={expires_at}")]
    InvalidTicketWindow {
        /// Ticket issue timestamp (Unix seconds).
        issued_at: i64,
        /// Ticket expiration timestamp (Unix seconds).
        expires_at: i64,
    },
    /// Ed25519 signature verification failed.
    #[error("ed25519 signature verification failed")]
    InvalidSignature,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_unsupported_stream_kind_has_its_own_code() -> Result<(), Box<dyn std::error::Error>> {
        let code = AppErrorCode::from_u32(0x464C_0006).ok_or("unknown code")?;
        assert_eq!(code, AppErrorCode::Unsupported);
        assert_eq!(code.as_u32(), 0x464C_0006);
        assert_eq!(code.to_string(), "ERR_UNSUPPORTED");
        Ok(())
    }
}
