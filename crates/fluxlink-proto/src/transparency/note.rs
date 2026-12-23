//! C2SP signed-note: text, a blank line, then signature lines.

use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::{TransparencyError, base64};

/// Fits the 16 signatures every verifier must accept, even at post-quantum sizes.
pub const MAX_NOTE_LEN: usize = 128 * 1024;
pub const MAX_NOTE_SIGNATURES: usize = 64;

const KEY_ID_LEN: usize = 4;

/// Signature algorithms this client verifies. Lines of other types are ignored as unknown keys.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum SignatureType {
    /// Ed25519 over the note text. Identifies the log.
    Ed25519 = 0x01,
    /// Timestamped Ed25519 checkpoint cosignature (`cosignature/v1`). Identifies a witness.
    CosignatureV1 = 0x04,
}

/// A pinned Ed25519 verifier key. The key ID always matches the other fields.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteKey {
    name: String,
    kind: SignatureType,
    key: VerifyingKey,
    id: [u8; KEY_ID_LEN],
}

impl NoteKey {
    pub fn new(
        name: &str,
        kind: SignatureType,
        key: VerifyingKey,
    ) -> Result<Self, TransparencyError> {
        if !is_key_name(name) {
            return Err(TransparencyError::InvalidVerifierKey("name"));
        }
        if key.is_weak() {
            return Err(TransparencyError::InvalidVerifierKey("weak public key"));
        }
        let digest: [u8; 32] = Sha256::new()
            .chain_update(name)
            .chain_update([b'\n', kind as u8])
            .chain_update(key.as_bytes())
            .finalize()
            .into();
        let [a, b, c, d, ..] = digest;
        Ok(Self {
            name: name.to_owned(),
            kind,
            key,
            id: [a, b, c, d],
        })
    }

    /// Parses `<name>+<hex key ID>+<base64(type || public key)>`.
    pub fn from_vkey(vkey: &str) -> Result<Self, TransparencyError> {
        // Base64 may itself contain a plus, so only the first two separate fields.
        let mut parts = vkey.splitn(3, '+');
        let (Some(name), Some(id), Some(material)) = (parts.next(), parts.next(), parts.next())
        else {
            return Err(TransparencyError::InvalidVerifierKey("format"));
        };
        let material = base64::decode(material, "verifier key")?;
        let (kind, public) = material
            .split_first()
            .ok_or(TransparencyError::InvalidVerifierKey("empty key"))?;
        let kind = match kind {
            0x01 => SignatureType::Ed25519,
            0x04 => SignatureType::CosignatureV1,
            _ => return Err(TransparencyError::InvalidVerifierKey("signature type")),
        };
        let key = VerifyingKey::try_from(public)
            .map_err(|_| TransparencyError::InvalidVerifierKey("public key"))?;
        let parsed = Self::new(name, kind, key)?;
        if format!("{:08x}", u32::from_be_bytes(parsed.id)) != id {
            return Err(TransparencyError::KeyIdMismatch);
        }
        Ok(parsed)
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub const fn kind(&self) -> SignatureType {
        self.kind
    }

    pub const fn key_id(&self) -> [u8; KEY_ID_LEN] {
        self.id
    }

    pub const fn public_key(&self) -> &VerifyingKey {
        &self.key
    }

    /// Name and ID together select a key. Either one alone may collide with an unknown key.
    pub(super) fn signed(&self, line: &NoteSignature<'_>) -> bool {
        self.id == line.key_id && self.name == line.name
    }

    pub(super) fn verify(&self, message: &[u8], signature: &[u8]) -> Result<(), TransparencyError> {
        Signature::from_slice(signature)
            .and_then(|signature| self.key.verify_strict(message, &signature))
            .map_err(|_| self.invalid_signature())
    }

    pub(super) fn invalid_signature(&self) -> TransparencyError {
        TransparencyError::InvalidSignature {
            name: self.name.clone(),
        }
    }
}

/// One signature line. Nothing about it is verified yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoteSignature<'a> {
    pub name: &'a str,
    pub key_id: [u8; KEY_ID_LEN],
    /// Algorithm-specific bytes after the key ID.
    pub signature: Vec<u8>,
}

/// A well-formed note. The text is untrusted until a pinned key verifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedNote<'a> {
    text: &'a str,
    signatures: Vec<NoteSignature<'a>>,
}

impl<'a> SignedNote<'a> {
    pub fn parse(note: &'a [u8]) -> Result<Self, TransparencyError> {
        if note.len() > MAX_NOTE_LEN {
            return Err(TransparencyError::TooLarge {
                field: "signed note",
                max: MAX_NOTE_LEN,
                actual: note.len(),
            });
        }
        let note = core::str::from_utf8(note)
            .map_err(|_| TransparencyError::MalformedNote("not UTF-8"))?;
        if note.bytes().any(|byte| byte < 0x20 && byte != b'\n') {
            return Err(TransparencyError::MalformedNote("control character"));
        }
        // The text may contain blank lines. The last one separates the signatures.
        let (body, lines) = note
            .rsplit_once("\n\n")
            .ok_or(TransparencyError::MalformedNote("no signature block"))?;
        let (text, _) = note
            .split_at_checked(body.len().saturating_add(1))
            .ok_or(TransparencyError::MalformedNote("no signature block"))?;
        let lines = lines
            .strip_suffix('\n')
            .ok_or(TransparencyError::MalformedNote("unterminated signature"))?;
        let mut signatures = Vec::new();
        for line in lines.split('\n') {
            if signatures.len() == MAX_NOTE_SIGNATURES {
                return Err(TransparencyError::MalformedNote("too many signatures"));
            }
            signatures.push(parse_signature(line)?);
        }
        Ok(Self { text, signatures })
    }

    /// The signed text, including its final newline.
    pub const fn text(&self) -> &'a str {
        self.text
    }

    pub fn signatures(&self) -> &[NoteSignature<'a>] {
        &self.signatures
    }
}

fn parse_signature(line: &str) -> Result<NoteSignature<'_>, TransparencyError> {
    let (name, encoded) = line
        .strip_prefix("\u{2014} ")
        .and_then(|line| line.split_once(' '))
        .ok_or(TransparencyError::MalformedNote("signature line"))?;
    if !is_key_name(name) {
        return Err(TransparencyError::MalformedNote("key name"));
    }
    let mut signature = base64::decode(encoded, "signature line")?;
    let key_id = *signature
        .first_chunk()
        .ok_or(TransparencyError::MalformedNote("short signature"))?;
    signature.drain(..KEY_ID_LEN);
    if signature.is_empty() {
        return Err(TransparencyError::MalformedNote("short signature"));
    }
    Ok(NoteSignature {
        name,
        key_id,
        signature,
    })
}

/// Shared by key names, cosigner names and origins.
pub(super) fn is_key_name(name: &str) -> bool {
    !name.is_empty()
        && !name
            .chars()
            .any(|c| c.is_whitespace() || c == '+' || c < ' ')
}
