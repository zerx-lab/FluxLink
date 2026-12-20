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
        // Risk classes include possible embedded payloads, not MIME aliases.
        let executable: &[FileClass] = &[
            FileClass::Executable,
            FileClass::Installer,
            FileClass::Archive,
        ];
        let (classes, types): (&[FileClass], &[&str]) = if data.starts_with(b"MZ") {
            (
                executable,
                &[
                    "application/vnd.microsoft.portable-executable",
                    "application/x-msdownload",
                    "application/x-executable",
                ],
            )
        } else if data.starts_with(b"\x7fELF") {
            (
                executable,
                &["application/x-elf", "application/x-executable"],
            )
        } else if data.starts_with(b"#!") {
            // Interpreter scripts can unpack archives, for example makeself installers.
            (
                &[FileClass::Script, FileClass::Archive, FileClass::Installer],
                &["text/x-shellscript", "application/x-sh", "text/x-python"],
            )
        } else if data.starts_with(b"%PDF-") {
            // PDF allows embedded files and scripts.
            (
                &[FileClass::Document, FileClass::Archive, FileClass::Script],
                &["application/pdf"],
            )
        } else if data.starts_with(b"\x89PNG\r\n\x1a\n") && png_complete(data) {
            (&[FileClass::Image], &["image/png"])
        } else if data.starts_with(b"\xff\xd8\xff") && jpeg_complete(data) {
            (&[FileClass::Image], &["image/jpeg"])
        } else if (data.starts_with(b"GIF87a") || data.starts_with(b"GIF89a")) && gif_complete(data)
        {
            (&[FileClass::Image], &["image/gif"])
        } else if data.starts_with(b"fLaC") && flac_metadata_complete(data) {
            // FLAC frames have no end marker, so appended payloads cannot be ruled out.
            (
                &[FileClass::Audio, FileClass::Archive],
                &["audio/flac", "audio/x-flac"],
            )
        } else {
            return Err(GovernanceError::Unclassified);
        };
        if let Some(mime) = mime {
            let kind = mime.split_once(';').map_or(mime, |(kind, _)| kind).trim();
            if !kind.eq_ignore_ascii_case("application/octet-stream")
                && !types
                    .iter()
                    .any(|expected| kind.eq_ignore_ascii_case(expected))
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

/// A PNG container must end exactly at its `IEND` chunk.
fn png_complete(data: &[u8]) -> bool {
    if data.get(8..16) != Some(b"\0\0\0\rIHDR".as_slice()) {
        return false;
    }
    // Signature plus the mandatory 13-byte IHDR and its framing.
    let Some(mut rest) = data.get(33..) else {
        return false;
    };
    let mut has_data = false;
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
        match kind {
            b"IHDR" => return false,
            b"IDAT" => has_data |= len != 0,
            b"IEND" => return has_data && len == 0 && rest.is_empty(),
            _ => {}
        }
    }
}

/// A JPEG container must end exactly at its `EOI` marker.
fn jpeg_complete(data: &[u8]) -> bool {
    let Some(mut rest) = data.get(2..) else {
        return false;
    };
    let mut has_frame = false;
    let mut has_scan = false;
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
            0xD9 => return has_scan && rest.is_empty(),
            0x01 | 0xD0..=0xD7 => continue,
            0x00 | 0xD8 => return false,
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
        if matches!(code, 0xC0..=0xC3 | 0xC5..=0xC7 | 0xC9..=0xCB | 0xCD..=0xCF) {
            if len < 11 {
                return false;
            }
            has_frame = true;
        }
        if code != 0xDA {
            continue;
        }
        if !has_frame || len < 8 {
            return false;
        }
        let scan_start = rest.len();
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
                    if at.len() == scan_start {
                        return false;
                    }
                    has_scan = true;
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
    let Some(&packed) = data.get(10) else {
        return false;
    };
    let Some(mut rest) = data.get(13..).and_then(|rest| skip_palette(rest, packed)) else {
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
                let Some(after_palette) = skip_palette(rest, packed) else {
                    return false;
                };
                rest = match after_palette.get(1..) {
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

fn skip_palette(rest: &[u8], packed: u8) -> Option<&[u8]> {
    let size = if packed & 0x80 == 0 {
        0
    } else {
        6usize << (packed & 7)
    };
    rest.get(size..)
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
    let mut first = true;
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
        let block_type = header & 0x7f;
        if first {
            if block_type != 0 || block_len != 34 {
                return false;
            }
            first = false;
        } else if block_type == 0 || block_type == 127 {
            return false;
        }
        rest = match after.get(3..).and_then(|tail| tail.get(block_len..)) {
            Some(rest) => rest,
            None => return false,
        };
        if header & 0x80 != 0 {
            // Minimum header, subframe and CRC-16, with a valid frame sync.
            return rest.len() >= 10 && matches!(rest, [0xff, 0xf8 | 0xf9, ..]);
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
