//! Numbers that every host sees: the specification version, ticket scopes and stream kinds.
//! Error codes are in [`AppErrorCode`](crate::AppErrorCode), ticket flags in
//! [`TicketFlags`](crate::ticket::TicketFlags) and terminal codes in
//! [`control`](crate::control).
//!
//! An assigned number keeps its meaning forever and is never reused.
//!
//! Application IDs: 0 is invalid, 1 to 999 are built in, 1000 and above are third-party.

use crate::ProtoError;

/// Version of the host specification that this library implements. A host declares it to the
/// control plane, which never pairs endpoints of different versions.
pub const HOST_SPEC_VERSION: u32 = 1;

/// What a ticket authorizes. Decoding accepts every valid number, because relays forward
/// without interpreting it. An endpoint refuses a scope that it does not implement.
///
/// | Number | Use |
/// |---|---|
/// | 0 and 0xFFFF | invalid |
/// | 1 to 5 | assigned, see the constants |
/// | 6 to 0xFEFF | unassigned |
/// | 0xFF00 to 0xFFFE | experimental, never valid in a public community |
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AppScope(u16);

impl AppScope {
    /// Exchange of the content that the ticket names, between members of the community.
    pub const P2SP: Self = Self(1);
    /// Session between two devices of one user.
    pub const DEVICE_LINK: Self = Self(2);
    /// Session between nodes of a private network.
    pub const MESH: Self = Self(3);
    /// Distribution inside a private group.
    pub const PRIVATE_DIST: Self = Self(4);
    /// A helper downloads blocks of a file from its origin and passes them on to the requester.
    /// The claims are [`AssistClaims`](crate::assist::AssistClaims).
    pub const ASSIST: Self = Self(5);

    /// Rejects 0 and 0xFFFF.
    pub const fn new(raw: u16) -> Result<Self, ProtoError> {
        match raw {
            0 | u16::MAX => Err(ProtoError::InvalidAppScope { raw }),
            _ => Ok(Self(raw)),
        }
    }

    /// Returns the wire number.
    pub const fn get(self) -> u16 {
        self.0
    }

    /// Name of the constant, for assigned scopes only.
    pub const fn name(self) -> Option<&'static str> {
        match self {
            Self::P2SP => Some("P2SP"),
            Self::DEVICE_LINK => Some("DEVICE_LINK"),
            Self::MESH => Some("MESH"),
            Self::PRIVATE_DIST => Some("PRIVATE_DIST"),
            Self::ASSIST => Some("ASSIST"),
            _ => None,
        }
    }
}

/// First byte of every stream on a P2SP or ASSIST session. It tells the receiver how to read the
/// rest. Each kind belongs to one scope. A receiver treats it as unknown in any other session.
///
/// 0x00 and 0xFF are invalid. 0xE0 to 0xFE are never assigned, so that conformance tests can
/// probe how a receiver treats an unknown kind. All other numbers are unassigned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum StreamKind {
    /// Request for one range of the content that the ticket names, answered with its proof.
    /// Only on P2SP sessions.
    Range = 0x01,
    /// [`FetchRequest`](crate::assist::FetchRequest) for blocks of the resource that the ticket
    /// names, answered with their bytes or a [`Refusal`](crate::assist::Refusal). Only on ASSIST
    /// sessions.
    Fetch = 0x02,
}

impl StreamKind {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// `None` for a kind that this library does not implement. The receiver then resets the
    /// stream with [`AppErrorCode::Unsupported`](crate::AppErrorCode::Unsupported) and keeps
    /// the session.
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            0x01 => Some(Self::Range),
            0x02 => Some(Self::Fetch),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scopes_exclude_both_ends_and_only_assigned_ones_have_a_name()
    -> Result<(), Box<dyn std::error::Error>> {
        for raw in [0, 0xFFFF] {
            assert_eq!(
                AppScope::new(raw),
                Err(ProtoError::InvalidAppScope { raw }),
                "{raw:#06X}"
            );
        }
        for (raw, constant, name) in [
            (1, AppScope::P2SP, "P2SP"),
            (2, AppScope::DEVICE_LINK, "DEVICE_LINK"),
            (3, AppScope::MESH, "MESH"),
            (4, AppScope::PRIVATE_DIST, "PRIVATE_DIST"),
            (5, AppScope::ASSIST, "ASSIST"),
        ] {
            assert_eq!(AppScope::new(raw)?, constant);
            assert_eq!((constant.get(), constant.name()), (raw, Some(name)));
        }
        // Unassigned and experimental numbers are valid, but have no name.
        for raw in [6, 0xFEFF, 0xFF00, 0xFFFE] {
            let scope = AppScope::new(raw)?;
            assert_eq!((scope.get(), scope.name()), (raw, None), "{raw:#06X}");
        }
        Ok(())
    }

    #[test]
    fn stream_kinds_round_trip_and_leave_invalid_and_probe_bytes_unassigned()
    -> Result<(), Box<dyn std::error::Error>> {
        let range = StreamKind::from_u8(0x01).ok_or("0x01 is unassigned")?;
        assert_eq!(range, StreamKind::Range);
        let fetch = StreamKind::from_u8(0x02).ok_or("0x02 is unassigned")?;
        assert_eq!(fetch, StreamKind::Fetch);
        for raw in 0..=u8::MAX {
            if let Some(kind) = StreamKind::from_u8(raw) {
                assert_eq!(kind.as_u8(), raw);
                assert!(!matches!(raw, 0x00 | 0xE0..=0xFF), "{raw:#04X} is assigned");
            }
        }
        Ok(())
    }
}
