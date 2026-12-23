//! Trust policy and the monotonic client view of one log.

use std::num::{NonZeroU32, NonZeroUsize};

use bytes::{BufMut, Bytes, BytesMut};

use super::TransparencyError;
use super::checkpoint::{Checkpoint, MAX_ORIGIN_LEN, TreeHead, is_origin};
use super::merkle::{TreeHash, verify_consistency, verify_inclusion};
use super::note::{NoteKey, SignatureType};
use crate::codec::{
    ensure_exhausted, put_len_prefixed, take_array, take_domain, take_str, take_u64,
};

const LOG_STATE_DOMAIN: &[u8] = b"fluxlink-tlog-state-v1";

/// Pinned keys and limits. The host ships them. They never come from the log or the network.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPolicy {
    log: NoteKey,
    witnesses: Vec<NoteKey>,
    threshold: NonZeroUsize,
    max_age_secs: NonZeroU32,
    clock_skew_secs: u32,
}

impl TrustPolicy {
    /// The log key's name is the pinned origin.
    ///
    /// A witness is a distinct name. Several keys may share a name during key rotation and still
    /// count once. Whether two names have independent operators is the host's decision.
    pub fn new(
        log: NoteKey,
        witnesses: Vec<NoteKey>,
        threshold: NonZeroUsize,
        max_age_secs: NonZeroU32,
        clock_skew_secs: u32,
    ) -> Result<Self, TransparencyError> {
        if log.kind() != SignatureType::Ed25519 {
            return Err(TransparencyError::InvalidPolicy("log key type"));
        }
        if !is_origin(log.name()) {
            return Err(TransparencyError::InvalidPolicy("log origin"));
        }
        let mut distinct = 0usize;
        let mut rest = witnesses.iter();
        while let Some(witness) = rest.next() {
            if witness.kind() != SignatureType::CosignatureV1 {
                return Err(TransparencyError::InvalidPolicy("witness key type"));
            }
            if witness.name().len() > MAX_ORIGIN_LEN {
                return Err(TransparencyError::InvalidPolicy("witness name"));
            }
            if witness.name() == log.name() || witness.public_key() == log.public_key() {
                return Err(TransparencyError::InvalidPolicy("log as its own witness"));
            }
            let later = rest.as_slice();
            // The cosigned message omits the witness name. One key under two names would let a
            // single signature count twice.
            if later
                .iter()
                .any(|other| other.public_key() == witness.public_key())
            {
                return Err(TransparencyError::InvalidPolicy("repeated witness key"));
            }
            let mut same_name = later.iter().filter(|other| other.name() == witness.name());
            if same_name
                .clone()
                .any(|other| other.key_id() == witness.key_id())
            {
                return Err(TransparencyError::InvalidPolicy("ambiguous witness key ID"));
            }
            if same_name.next().is_none() {
                distinct = distinct.saturating_add(1);
            }
        }
        if threshold.get() > distinct {
            return Err(TransparencyError::InvalidPolicy("unreachable threshold"));
        }
        Ok(Self {
            log,
            witnesses,
            threshold,
            max_age_secs,
            clock_skew_secs,
        })
    }

    pub fn origin(&self) -> &str {
        self.log.name()
    }

    /// Checks everything that does not depend on earlier checkpoints.
    fn verify(&self, note: &[u8], now: i64) -> Result<TreeHead, TransparencyError> {
        let checkpoint = Checkpoint::parse(note)?;
        if checkpoint.origin() != self.origin() {
            return Err(TransparencyError::OriginMismatch);
        }
        let text = checkpoint.note().text();
        let lines = checkpoint.note().signatures();
        let line = lines
            .iter()
            .find(|line| self.log.signed(line))
            .ok_or(TransparencyError::MissingLogSignature)?;
        self.log.verify(text.as_bytes(), &line.signature)?;

        let mut witnesses: Vec<(&str, Age)> = Vec::new();
        for line in lines {
            let Some(key) = self.witnesses.iter().find(|key| key.signed(line)) else {
                continue;
            };
            let age = self.age(verify_cosignature(key, text, &line.signature)?, now);
            match witnesses.iter_mut().find(|(name, _)| *name == key.name()) {
                Some((_, known)) if age == Age::Fresh => *known = age,
                Some(_) => {}
                None => witnesses.push((key.name(), age)),
            }
        }
        let count = |age| witnesses.iter().filter(|(_, other)| *other == age).count();
        let fresh = count(Age::Fresh);
        if fresh < self.threshold.get() {
            return Err(TransparencyError::InsufficientWitnesses {
                required: self.threshold.get(),
                fresh,
                stale: count(Age::Stale),
                future: count(Age::Future),
            });
        }
        Ok(checkpoint.head())
    }

    fn age(&self, timestamp: u64, now: i64) -> Age {
        let timestamp = i64::try_from(timestamp).unwrap_or(i64::MAX);
        if timestamp > now.saturating_add(i64::from(self.clock_skew_secs)) {
            Age::Future
        } else if now.saturating_sub(timestamp) > i64::from(self.max_age_secs.get()) {
            Age::Stale
        } else {
            Age::Fresh
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Age {
    Fresh,
    Stale,
    Future,
}

/// Returns the authenticated cosignature time in Unix seconds.
fn verify_cosignature(
    key: &NoteKey,
    text: &str,
    signature: &[u8],
) -> Result<u64, TransparencyError> {
    let (timestamp, signature) = signature
        .split_first_chunk()
        .ok_or_else(|| key.invalid_signature())?;
    let timestamp = u64::from_be_bytes(*timestamp);
    let message = format!("cosignature/v1\ntime {timestamp}\n{text}");
    key.verify(message.as_bytes(), signature)?;
    Ok(timestamp)
}

/// Last accepted size and root of one log.
///
/// The host must store it durably and protect it like the pinned keys. A lost or restored older
/// state also loses the rollback and fork protection it carried.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogState {
    origin: String,
    head: TreeHead,
}

impl LogState {
    /// Starts from the empty tree, so the first accepted checkpoint is trusted on first use.
    pub fn new(origin: &str) -> Result<Self, TransparencyError> {
        Self::pinned(origin, TreeHead::EMPTY)
    }

    /// Starts from a tree head shipped with the host, which also protects the first use.
    pub fn pinned(origin: &str, head: TreeHead) -> Result<Self, TransparencyError> {
        if !is_origin(origin) {
            return Err(TransparencyError::MalformedCheckpoint("origin"));
        }
        Ok(Self {
            origin: origin.to_owned(),
            head,
        })
    }

    pub fn origin(&self) -> &str {
        &self.origin
    }

    pub const fn head(&self) -> TreeHead {
        self.head
    }

    /// Advances to a signed checkpoint. Any error leaves the state unchanged.
    ///
    /// `consistency` connects the current size to the offered size. It is empty when the current
    /// tree is empty or the sizes are equal. `now` is Unix seconds.
    pub fn accept(
        &mut self,
        policy: &TrustPolicy,
        note: &[u8],
        consistency: &[TreeHash],
        now: i64,
    ) -> Result<TreeHead, TransparencyError> {
        if self.origin != policy.origin() {
            return Err(TransparencyError::OriginMismatch);
        }
        let offered = policy.verify(note, now)?;
        if offered.size() < self.head.size() {
            return Err(TransparencyError::Rollback {
                last: self.head.size(),
                offered: offered.size(),
            });
        }
        if offered.size() == self.head.size() && offered.root() != self.head.root() {
            return Err(TransparencyError::Fork {
                size: offered.size(),
            });
        }
        verify_consistency(&self.head, &offered, consistency)?;
        self.head = offered;
        Ok(offered)
    }

    /// Verifies an entry hash against the accepted tree. This does not check its age again.
    pub fn verify_inclusion(
        &self,
        leaf: &TreeHash,
        index: u64,
        proof: &[TreeHash],
    ) -> Result<(), TransparencyError> {
        verify_inclusion(leaf, index, &self.head, proof)
    }

    /// Canonical form: domain, length-prefixed origin, big-endian size, root.
    pub fn encode(&self) -> Bytes {
        let mut buf = BytesMut::with_capacity(
            LOG_STATE_DOMAIN
                .len()
                .saturating_add(self.origin.len())
                .saturating_add(4 + 8 + 32),
        );
        buf.put_slice(LOG_STATE_DOMAIN);
        put_len_prefixed(&mut buf, self.origin.as_bytes());
        buf.put_u64(self.head.size());
        buf.put_slice(self.head.root());
        buf.freeze()
    }

    pub fn decode(mut bytes: &[u8]) -> Result<Self, TransparencyError> {
        let src = &mut bytes;
        take_domain(src, LOG_STATE_DOMAIN)?;
        let origin = take_str(src)?;
        let head = TreeHead::new(take_u64(src)?, take_array(src)?)?;
        ensure_exhausted(src)?;
        Self::pinned(origin, head)
    }
}
