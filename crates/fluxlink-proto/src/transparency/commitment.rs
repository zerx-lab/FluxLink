//! Opaque log entry for one directory mapping.

use sha2::{Digest, Sha256};

use super::TransparencyError;
use super::merkle::{TreeHash, leaf_hash};
use crate::control::{BtInfoHash, HttpValidator, ResourceKey, StrongDigestAlgo};
use crate::ticket::ContentBinding;

/// Resource keys are guessable, so the salt alone must resist enumeration.
pub const MIN_COMMITMENT_SALT_LEN: usize = 32;

const MAPPING_COMMITMENT_DOMAIN: &[u8] = b"fluxlink-mapping-commitment-v1";

/// Salted hash of a resource key and its content binding. This is the complete log entry.
///
/// The salt must be random, secret from log readers, and unique per mapping. Whoever learns a
/// salt can test guesses against every entry that uses it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MappingCommitment([u8; 32]);

impl MappingCommitment {
    pub fn new(
        salt: &[u8],
        resource: &ResourceKey,
        binding: ContentBinding,
    ) -> Result<Self, TransparencyError> {
        if salt.len() < MIN_COMMITMENT_SALT_LEN {
            return Err(TransparencyError::SaltTooShort {
                min: MIN_COMMITMENT_SALT_LEN,
                actual: salt.len(),
            });
        }
        let mut transcript = Transcript(Sha256::new_with_prefix(MAPPING_COMMITMENT_DOMAIN));
        transcript.bytes(salt);
        transcript.resource(resource);
        transcript.fixed(&binding.content_id.encode());
        transcript.fixed(&binding.mapping_id);
        Ok(Self(transcript.0.finalize().into()))
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Merkle leaf hash to look up and prove in the log.
    pub fn leaf_hash(&self) -> TreeHash {
        leaf_hash(&self.0)
    }
}

/// Injective field encoding: one tag per variant, a length before every variable-size field.
struct Transcript(Sha256);

impl Transcript {
    fn tag(&mut self, tag: u8) {
        self.0.update([tag]);
    }

    fn fixed(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }

    fn number(&mut self, value: u64) {
        self.0.update(value.to_be_bytes());
    }

    fn bytes(&mut self, bytes: &[u8]) {
        self.number(bytes.len() as u64);
        self.0.update(bytes);
    }

    fn resource(&mut self, resource: &ResourceKey) {
        match resource {
            ResourceKey::HttpUrl {
                normalized_url,
                total_bytes,
                validator,
            } => {
                self.tag(1);
                self.bytes(normalized_url.as_bytes());
                self.number(*total_bytes);
                self.validator(validator);
            }
            ResourceKey::FtpUrl {
                normalized_url,
                total_bytes,
                mdtm,
            } => {
                self.tag(2);
                self.bytes(normalized_url.as_bytes());
                self.number(*total_bytes);
                match mdtm {
                    None => self.tag(0),
                    Some(mdtm) => {
                        self.tag(1);
                        self.fixed(&mdtm.to_be_bytes());
                    }
                }
            }
            ResourceKey::BtFile {
                infohash,
                file_index,
                file_size,
            } => {
                self.tag(3);
                match infohash {
                    BtInfoHash::V1(hash) => {
                        self.tag(1);
                        self.fixed(hash);
                    }
                    BtInfoHash::V2(hash) => {
                        self.tag(2);
                        self.fixed(hash);
                    }
                }
                self.fixed(&file_index.to_be_bytes());
                self.number(*file_size);
            }
            ResourceKey::Ed2k {
                ed2k_md4,
                file_size,
            } => {
                self.tag(4);
                self.fixed(ed2k_md4);
                self.number(*file_size);
            }
            ResourceKey::StrongDigest {
                algo,
                digest,
                total_bytes,
            } => {
                self.tag(5);
                self.tag(match algo {
                    StrongDigestAlgo::Sha256 => 1,
                    StrongDigestAlgo::Sha512 => 2,
                    StrongDigestAlgo::Blake3 => 3,
                });
                self.bytes(digest);
                self.number(*total_bytes);
            }
            ResourceKey::Custom {
                namespace,
                key,
                total_bytes,
            } => {
                self.tag(6);
                self.bytes(namespace.as_bytes());
                self.bytes(key.as_bytes());
                self.number(*total_bytes);
            }
        }
    }

    fn validator(&mut self, validator: &HttpValidator) {
        match validator {
            HttpValidator::ETag(etag) => {
                self.tag(1);
                self.bytes(etag.as_bytes());
            }
            HttpValidator::LastModified(date) => {
                self.tag(2);
                self.bytes(date.as_bytes());
            }
            HttpValidator::Both {
                etag,
                last_modified,
            } => {
                self.tag(3);
                self.bytes(etag.as_bytes());
                self.bytes(last_modified.as_bytes());
            }
        }
    }
}
