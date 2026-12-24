//! The messages with which a session continues on a fresh ticket. Each takes one control
//! stream, and its first byte is its kind.

use bytes::{BufMut, Bytes, BytesMut};
use fluxlink_proto::ticket::{MAX_TICKET_BYTES, SignedTicket, TicketId};

use super::NativeError;

/// Kind of a control stream with one canonical ticket that is to replace the current one.
pub(super) const RENEW: u8 = 1;
/// Kind of the answer: ticket ID, then a big-endian `u32` with zero or the refusal code.
pub(super) const RENEWED: u8 = 2;

/// One message of a renewal, as it appears on its stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RenewalMessage {
    /// Asks the peer to continue the session on this ticket.
    Renew(Box<SignedTicket>),
    /// Answers the request that carried the ticket with this ID.
    Renewed {
        ticket_id: TicketId,
        /// Zero, or the [`AppErrorCode`](fluxlink_proto::AppErrorCode) of the refusal.
        code: u32,
    },
}

impl RenewalMessage {
    /// Fails for a ticket that is longer than [`MAX_TICKET_BYTES`].
    pub fn encode(&self) -> Result<Bytes, NativeError> {
        let (kind, body) = match self {
            Self::Renew(ticket) => (RENEW, request(ticket)?),
            Self::Renewed { ticket_id, code } => (RENEWED, answer(*ticket_id, *code)),
        };
        let mut message = BytesMut::with_capacity(body.len().saturating_add(1));
        message.put_u8(kind);
        message.put_slice(&body);
        Ok(message.freeze())
    }

    /// `None` for a message of another kind, which does not concern a renewal. An error is a
    /// protocol violation, and the session ends.
    pub fn decode(message: &[u8]) -> Result<Option<Self>, NativeError> {
        let (kind, body) = message.split_first().ok_or(NativeError::Quarantine)?;
        Self::decode_body(*kind, body)
    }

    pub(super) fn decode_body(kind: u8, body: &[u8]) -> Result<Option<Self>, NativeError> {
        match kind {
            RENEW => Ok(Some(Self::Renew(Box::new(SignedTicket::decode(body)?)))),
            RENEWED => {
                let (ticket, code) = body
                    .split_first_chunk::<16>()
                    .ok_or(NativeError::Quarantine)?;
                let code = code.try_into().map_err(|_| NativeError::Quarantine)?;
                Ok(Some(Self::Renewed {
                    ticket_id: TicketId(*ticket),
                    code: u32::from_be_bytes(code),
                }))
            }
            _ => Ok(None),
        }
    }
}

/// Everything after the kind of a [`RENEW`] message.
pub(super) fn request(ticket: &SignedTicket) -> Result<Bytes, NativeError> {
    let encoded = ticket.encode();
    if encoded.len() > MAX_TICKET_BYTES {
        return Err(NativeError::TooLong);
    }
    Ok(encoded)
}

/// Everything after the kind of a [`RENEWED`] message.
pub(super) fn answer(ticket: TicketId, code: u32) -> Bytes {
    let mut body = BytesMut::with_capacity(20);
    body.put_slice(&ticket.0);
    body.put_u32(code);
    body.freeze()
}
