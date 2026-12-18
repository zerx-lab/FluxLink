//! Control integers use network order. IDs carry a one-byte UTF-8 byte count. Policy
//! envelopes are terminal fields: their canonical decoder consumes everything up to FIN.

use ed25519_dalek::VerifyingKey;
use fluxlink_proto::control::{PolicyEnvelope, PolicyTarget};

use super::ServiceError::InvalidCommand;
use super::{
    Activation, Command, KeyRegistration, MAX_COMMAND, RelayStatus, STATUS_LEN, ServiceError,
};

// 0x01 belongs to peer attach, never to the management dispatcher.
const ACTIVATE: u8 = 0x10;
const APPLY: u8 = 0x11;
const REGISTER: u8 = 0x12;
pub(super) const STATUS: u8 = 0x13;

pub(super) fn id_len(id: &str) -> Result<u8, ServiceError> {
    let len = u8::try_from(id.len()).map_err(|_| InvalidCommand)?;
    if len == 0 {
        return Err(InvalidCommand);
    }
    Ok(len)
}

fn check_key(key: &VerifyingKey) -> Result<(), ServiceError> {
    if key.is_weak() || key.to_edwards().compress().to_bytes() != key.to_bytes() {
        return Err(InvalidCommand);
    }
    Ok(())
}

pub(super) fn validate_policy(policy: &PolicyEnvelope) -> Result<(), ServiceError> {
    id_len(&policy.key_id)?;
    // Bound variable-length input before allocating the signing transcript on the client.
    // Every entry needs at least two tags and a four-byte reason length. Check the final
    // canonical length including all framing separately rather than duplicate its codec.
    let mut remaining = MAX_COMMAND;
    for entry in &policy.entries {
        remaining = remaining
            .checked_sub(6)
            .and_then(|n| n.checked_sub(entry.reason.len()))
            .ok_or(InvalidCommand)?;
        if let PolicyTarget::SigningKeyId(id) = &entry.target {
            id_len(id)?;
            remaining = remaining.checked_sub(id.len()).ok_or(InvalidCommand)?;
        }
    }
    Ok(())
}

fn put_key(out: &mut Vec<u8>, key: &KeyRegistration, len: u8) {
    out.push(len);
    out.extend_from_slice(key.id.as_bytes());
    out.extend_from_slice(key.key.as_bytes());
}

pub(super) fn activation_header(activation: &Activation) -> Result<Vec<u8>, ServiceError> {
    const FIXED: usize = 1 + 3 + 2 * 8 + 2 * 32;
    let name = id_len(&activation.rv_id)?;
    let ticket = id_len(&activation.ticket_key.id)?;
    let policy = id_len(&activation.policy_key.id)?;
    check_key(&activation.ticket_key.key)?;
    check_key(&activation.policy_key.key)?;
    let size = FIXED
        .saturating_add(name.into())
        .saturating_add(ticket.into())
        .saturating_add(policy.into());
    let mut out = Vec::with_capacity(size);
    out.push(ACTIVATE);
    out.push(name);
    out.extend_from_slice(activation.rv_id.as_bytes());
    out.extend_from_slice(&activation.min_sequence.to_be_bytes());
    out.extend_from_slice(&activation.min_epoch.to_be_bytes());
    put_key(&mut out, &activation.ticket_key, ticket);
    put_key(&mut out, &activation.policy_key, policy);
    Ok(out)
}

fn check_instance(instance: [u8; 16]) -> Result<[u8; 16], ServiceError> {
    if instance == [0; 16] {
        return Err(InvalidCommand);
    }
    Ok(instance)
}

pub(super) fn apply_header(instance: [u8; 16]) -> Result<Vec<u8>, ServiceError> {
    check_instance(instance)?;
    let mut out = Vec::with_capacity(1 + 16);
    out.push(APPLY);
    out.extend_from_slice(&instance);
    Ok(out)
}

pub(super) fn registration_header(
    instance: [u8; 16],
    key: &KeyRegistration,
) -> Result<Vec<u8>, ServiceError> {
    check_instance(instance)?;
    let len = id_len(&key.id)?;
    check_key(&key.key)?;
    let mut out = Vec::with_capacity(usize::from(len).saturating_add(1 + 16 + 1 + 32));
    out.push(REGISTER);
    out.extend_from_slice(&instance);
    put_key(&mut out, key, len);
    Ok(out)
}

fn take<const N: usize>(input: &mut &[u8]) -> Result<[u8; N], ServiceError> {
    let (value, rest) = input.split_first_chunk::<N>().ok_or(InvalidCommand)?;
    *input = rest;
    Ok(*value)
}

fn take_id(input: &mut &[u8]) -> Result<String, ServiceError> {
    let [len] = take::<1>(input)?;
    if len == 0 {
        return Err(InvalidCommand);
    }
    let (bytes, rest) = input
        .split_at_checked(usize::from(len))
        .ok_or(InvalidCommand)?;
    *input = rest;
    Ok(str::from_utf8(bytes)
        .map_err(|_| InvalidCommand)?
        .to_owned())
}

fn take_key(input: &mut &[u8]) -> Result<KeyRegistration, ServiceError> {
    let id = take_id(input)?;
    let key = VerifyingKey::from_bytes(&take(input)?).map_err(|_| InvalidCommand)?;
    check_key(&key)?;
    Ok(KeyRegistration { id, key })
}

fn decode_policy(input: &[u8]) -> Result<PolicyEnvelope, ServiceError> {
    let envelope = PolicyEnvelope::decode(input)?;
    validate_policy(&envelope)?;
    Ok(envelope)
}

impl Command {
    /// Structural decoding only. The server authorizes the controller before decoding,
    /// then verifies the snapshot or delta under the trusted key selected by its ID.
    pub(crate) fn decode(input: &[u8]) -> Result<Self, ServiceError> {
        if input.len() > MAX_COMMAND {
            return Err(InvalidCommand);
        }
        let (&tag, mut rest) = input.split_first().ok_or(InvalidCommand)?;
        match tag {
            ACTIVATE => Ok(Self::Activate(Box::new(Activation {
                rv_id: take_id(&mut rest)?,
                min_sequence: u64::from_be_bytes(take(&mut rest)?),
                min_epoch: u64::from_be_bytes(take(&mut rest)?),
                ticket_key: take_key(&mut rest)?,
                policy_key: take_key(&mut rest)?,
                snapshot: decode_policy(rest)?,
            }))),
            APPLY => Ok(Self::Apply {
                instance: check_instance(take(&mut rest)?)?,
                envelope: decode_policy(rest)?,
            }),
            REGISTER => {
                let instance = check_instance(take(&mut rest)?)?;
                let key = take_key(&mut rest)?;
                if !rest.is_empty() {
                    return Err(InvalidCommand);
                }
                Ok(Self::Register { instance, key })
            }
            STATUS if rest.is_empty() => Ok(Self::Status),
            _ => Err(InvalidCommand),
        }
    }
}

impl RelayStatus {
    pub(crate) fn encode(&self) -> [u8; STATUS_LEN] {
        let mut out = [0; STATUS_LEN];
        let bytes = [0]
            .into_iter()
            .chain(self.instance)
            .chain(self.sequence.to_be_bytes())
            .chain(self.active_sessions.to_be_bytes())
            .chain(self.pending_peers.to_be_bytes())
            .chain([u8::from(self.policy_current)]);
        for (dst, byte) in out.iter_mut().zip(bytes) {
            *dst = byte;
        }
        out
    }

    pub(super) fn decode(input: &[u8]) -> Result<Self, ServiceError> {
        let mut rest = match input {
            [1] => return Err(ServiceError::Rejected),
            [0, body @ ..] if input.len() == STATUS_LEN => body,
            _ => return Err(InvalidCommand),
        };
        let status = Self {
            instance: take(&mut rest)?,
            sequence: u64::from_be_bytes(take(&mut rest)?),
            active_sessions: u64::from_be_bytes(take(&mut rest)?),
            pending_peers: u64::from_be_bytes(take(&mut rest)?),
            policy_current: match rest {
                [0] => false,
                [1] => true,
                _ => return Err(InvalidCommand),
            },
        };
        if ((status.instance == [0; 16] || status.sequence == 0) && status != Self::default())
            || (!status.policy_current
                && (status.active_sessions != 0 || status.pending_peers != 0))
        {
            return Err(InvalidCommand);
        }
        Ok(status)
    }
}
