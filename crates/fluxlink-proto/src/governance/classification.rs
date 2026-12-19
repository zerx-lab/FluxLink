//! Only trusted reviewers call this module. A peer's file name, Content-Type or
//! hash report is not a classification. No paths, origin URLs or samples are retained.

use crate::admission::{Admission, SourceVisibility, Trust, admit_resource};
use crate::control::{ContentId, ContentStatus, ResourceKey, StrongDigestAlgo};
use crate::ticket::ContentBinding;

use super::GovernanceError;

/// A content can have several classes, including its container and embedded payloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum FileClass {
    Executable,
    Installer,
    Script,
    Archive,
    ContainerImage,
    Model,
    Document,
    Image,
    Audio,
    Video,
    /// Explicitly reviewed non-executable data. Never the fallback for an unknown format.
    Data,
}

/// A trusted finding for one exact representation, shared across all mirrors.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classification {
    id: ContentId,
    classes: u16,
}

impl Classification {
    /// Import an independent, complete review (e.g. a verified publisher manifest or
    /// archive inspection). Include *all* nested classes. Incomplete or encrypted
    /// containers without such a review are ineligible, not generic data.
    pub fn reviewed(id: ContentId, classes: &[FileClass]) -> Result<Self, GovernanceError> {
        if id.total_bytes == 0 || classes.is_empty() {
            return Err(GovernanceError::Unclassified);
        }
        let classes = classes.iter().fold(0, |mask, class| mask | bit(*class));
        Ok(Self { id, classes })
    }

    /// Inspect a complete, trusted origin sample, deriving its identity rather than
    /// accepting a separate claimed hash. These signatures are conservative hints for
    /// review, not a general parser. Ambiguous containers require `reviewed` instead.
    /// A filename is deliberately not an input. `ContentStatus::Active` and independent
    /// origin verification are still required before this finding can be enrolled.
    pub fn inspect(data: &[u8], mime: Option<&str>) -> Result<Self, GovernanceError> {
        let classes: &[FileClass] = if data.starts_with(b"MZ") || data.starts_with(b"\x7fELF") {
            // Self-extracting archives and embedded payloads share these signatures.
            &[
                FileClass::Executable,
                FileClass::Installer,
                FileClass::Archive,
            ]
        } else if data.starts_with(b"#!") {
            // Interpreter scripts can unpack archives, for example makeself installers.
            &[FileClass::Script, FileClass::Archive, FileClass::Installer]
        } else if data.starts_with(b"%PDF-") {
            // PDF allows embedded files and scripts.
            &[FileClass::Document, FileClass::Archive, FileClass::Script]
        } else if data.starts_with(b"\x89PNG\r\n\x1a\n") {
            if !png_complete(data) {
                return Err(GovernanceError::Unclassified);
            }
            &[FileClass::Image]
        } else if data.starts_with(b"\xff\xd8\xff") {
            if !jpeg_complete(data) {
                return Err(GovernanceError::Unclassified);
            }
            &[FileClass::Image]
        } else if data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a") {
            if !gif_complete(data) {
                return Err(GovernanceError::Unclassified);
            }
            &[FileClass::Image]
        } else if data.starts_with(b"fLaC") {
            if !flac_metadata_complete(data) {
                return Err(GovernanceError::Unclassified);
            }
            // FLAC frames have no end marker, so appended payloads cannot be ruled out.
            &[FileClass::Audio, FileClass::Archive]
        } else {
            return Err(GovernanceError::Unclassified);
        };
        if let Some(mime) = mime {
            let kind = mime.split_once(';').map_or(mime, |(kind, _)| kind).trim();
            if !kind.eq_ignore_ascii_case("application/octet-stream")
                && !classes.iter().any(|&class| consistent(class, kind))
            {
                return Err(GovernanceError::ConflictingEvidence);
            }
        }
        let id = ContentId {
            blake3_root_hash: *blake3::hash(data).as_bytes(),
            total_bytes: u64::try_from(data.len()).map_err(|_| GovernanceError::Unclassified)?,
        };
        Self::reviewed(id, classes)
    }

    pub const fn content_id(self) -> ContentId {
        self.id
    }

    pub const fn includes(self, class: FileClass) -> bool {
        self.classes & bit(class) != 0
    }
}

const fn bit(class: FileClass) -> u16 {
    1_u16 << (class as u8)
}

fn consistent(class: FileClass, kind: &str) -> bool {
    let types: &[&str] = match class {
        FileClass::Executable => &[
            "application/vnd.microsoft.portable-executable",
            "application/x-msdownload",
            "application/x-executable",
            "application/x-elf",
        ],
        FileClass::Installer => &[
            "application/vnd.microsoft.portable-executable",
            "application/x-msdownload",
            "application/x-msi",
            "application/x-installer",
        ],
        FileClass::Script => &["text/x-shellscript", "application/x-sh", "text/x-python"],
        FileClass::Archive => &[
            "application/zip",
            "application/x-zip-compressed",
            "application/x-tar",
            "application/gzip",
            "application/x-gzip",
            "application/x-7z-compressed",
            "application/vnd.rar",
            "application/x-rar-compressed",
        ],
        FileClass::Document => &["application/pdf"],
        FileClass::Image => &["image/png", "image/jpeg", "image/gif"],
        FileClass::Audio => &["audio/flac", "audio/x-flac"],
        _ => &[],
    };
    types
        .iter()
        .any(|expected| kind.eq_ignore_ascii_case(expected))
}

/// A PNG container must end exactly at its `IEND` chunk.
fn png_complete(data: &[u8]) -> bool {
    let Some(mut rest) = data.get(8..) else {
        return false;
    };
    loop {
        let Some(header) = rest.get(..8) else {
            return false;
        };
        let len = match header
            .get(..4)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        {
            Some(bytes) => match usize::try_from(u32::from_be_bytes(bytes)) {
                Ok(len) => len,
                Err(_) => return false,
            },
            None => return false,
        };
        let Some(kind) = header.get(4..8) else {
            return false;
        };
        let Some(total) = len.checked_add(12) else {
            return false;
        };
        rest = match rest.get(total..) {
            Some(rest) => rest,
            None => return false,
        };
        if kind == b"IEND".as_slice() {
            return len == 0 && rest.is_empty();
        }
    }
}

/// A JPEG container must end exactly at its `EOI` marker.
fn jpeg_complete(data: &[u8]) -> bool {
    let Some(mut rest) = data.get(2..) else {
        return false;
    };
    loop {
        let Some(&byte) = rest.first() else {
            return false;
        };
        let mut marker = byte;
        if marker != 0xFF {
            return false;
        }
        while marker == 0xFF {
            rest = match rest.get(1..) {
                Some(rest) => rest,
                None => return false,
            };
            marker = match rest.first() {
                Some(&byte) => byte,
                None => return false,
            };
        }
        let code = marker;
        rest = match rest.get(1..) {
            Some(rest) => rest,
            None => return false,
        };
        match code {
            0xD9 => return rest.is_empty(),
            0x01 | 0xD0..=0xD7 | 0xD8 => continue,
            0x00 => return false,
            _ => {}
        }
        let len = match rest
            .get(..2)
            .and_then(|bytes| <[u8; 2]>::try_from(bytes).ok())
        {
            Some(bytes) => usize::from(u16::from_be_bytes(bytes)),
            None => return false,
        };
        if len < 2 {
            return false;
        }
        rest = match rest.get(len..) {
            Some(rest) => rest,
            None => return false,
        };
        if code != 0xDA {
            continue;
        }
        loop {
            let Some(pos) = rest.iter().position(|&byte| byte == 0xFF) else {
                return false;
            };
            let Some(at) = rest.get(pos..) else {
                return false;
            };
            let mut after = at;
            while after.first() == Some(&0xFF) {
                after = match after.get(1..) {
                    Some(after) => after,
                    None => return false,
                };
            }
            match after.first() {
                Some(&0x00 | &(0xD0..=0xD7)) => {
                    rest = match after.get(1..) {
                        Some(rest) => rest,
                        None => return false,
                    };
                }
                Some(_) => {
                    rest = at;
                    break;
                }
                None => return false,
            }
        }
    }
}

/// A GIF container must end exactly at its `0x3B` trailer block.
fn gif_complete(data: &[u8]) -> bool {
    let Some(mut rest) = data.get(13..) else {
        return false;
    };
    loop {
        let Some((&block, after)) = rest.split_first() else {
            return false;
        };
        rest = after;
        match block {
            0x3B => return rest.is_empty(),
            0x21 => {
                rest = match rest.get(1..) {
                    Some(rest) => rest,
                    None => return false,
                };
                rest = match gif_sub_blocks(rest) {
                    Some(rest) => rest,
                    None => return false,
                };
            }
            0x2C => {
                let packed = match rest.get(..9) {
                    Some([_, _, _, _, _, _, _, _, packed]) => *packed,
                    _ => return false,
                };
                rest = match rest.get(9..) {
                    Some(rest) => rest,
                    None => return false,
                };
                if packed & 0x80 != 0 {
                    let size = 3usize << ((packed & 0x07) + 1);
                    rest = match rest.get(size..) {
                        Some(rest) => rest,
                        None => return false,
                    };
                }
                rest = match rest.get(1..) {
                    Some(rest) => rest,
                    None => return false,
                };
                rest = match gif_sub_blocks(rest) {
                    Some(rest) => rest,
                    None => return false,
                };
            }
            _ => return false,
        }
    }
}

fn gif_sub_blocks(mut rest: &[u8]) -> Option<&[u8]> {
    loop {
        let (&len, after) = rest.split_first()?;
        if len == 0 {
            return Some(after);
        }
        rest = after.get(usize::from(len)..)?;
    }
}

/// Validate the FLAC metadata block chain and require at least one audio frame.
fn flac_metadata_complete(data: &[u8]) -> bool {
    let Some(mut rest) = data.get(4..) else {
        return false;
    };
    loop {
        let Some((&header, after)) = rest.split_first() else {
            return false;
        };
        let Some(len_bytes) = after.get(..3) else {
            return false;
        };
        let block_len = len_bytes
            .iter()
            .fold(0usize, |acc, &byte| (acc << 8) | usize::from(byte));
        rest = match after.get(3..).and_then(|tail| tail.get(block_len..)) {
            Some(rest) => rest,
            None => return false,
        };
        if header & 0x80 != 0 {
            return !rest.is_empty();
        }
    }
}

/// Source restrictions revoke mappings, not all mirrors of their content.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKind {
    Http,
    Ftp,
    BitTorrent,
    Ed2k,
    StrongDigest,
    Custom,
}

/// Evidence for one mapping, supplied by the authenticated catalog reviewer.
/// The host validates privacy, credentials, redirects, version, and independent
/// origin evidence before submitting this record. Never deserialize it from a peer.
#[derive(Debug)]
pub struct Review<'a> {
    pub mapping_id: [u8; 16],
    pub classification: Classification,
    pub status: ContentStatus,
    pub resource: &'a ResourceKey,
    pub visibility: &'a [SourceVisibility],
    pub trust: Trust,
    pub consent: bool,
}

impl Review<'_> {
    pub(super) fn validate(&self) -> Result<(ContentBinding, SourceKind), GovernanceError> {
        let id = self.classification.id;
        if self.mapping_id == [0; 16]
            || self.status != ContentStatus::Active
            || admit_resource(
                self.resource,
                self.consent,
                self.visibility,
                self.trust,
                true,
            ) != Admission::IndependentVerification
        {
            return Err(GovernanceError::Ineligible);
        }
        let (length, source) = match self.resource {
            ResourceKey::HttpUrl { total_bytes, .. } => (*total_bytes, SourceKind::Http),
            ResourceKey::FtpUrl { total_bytes, .. } => (*total_bytes, SourceKind::Ftp),
            ResourceKey::BtFile { file_size, .. } => (*file_size, SourceKind::BitTorrent),
            ResourceKey::Ed2k { file_size, .. } => (*file_size, SourceKind::Ed2k),
            ResourceKey::Custom { total_bytes, .. } => (*total_bytes, SourceKind::Custom),
            ResourceKey::StrongDigest {
                algo,
                digest,
                total_bytes,
            } => {
                if *algo == StrongDigestAlgo::Blake3 && digest.as_slice() != id.blake3_root_hash {
                    return Err(GovernanceError::ConflictingEvidence);
                }
                (*total_bytes, SourceKind::StrongDigest)
            }
        };
        if length != id.total_bytes {
            return Err(GovernanceError::ConflictingEvidence);
        }
        Ok((
            ContentBinding {
                content_id: id,
                mapping_id: self.mapping_id,
            },
            source,
        ))
    }
}
