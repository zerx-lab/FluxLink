//! Messages of assisted fetching, where a helper downloads blocks of a file from the origin and
//! passes them on to the requester.
//!
//! `FluxLink` does not interpret the resource and the version. Only the hosts on both ends know
//! what they mean.

use core::ops::{Range, RangeInclusive};

use bytes::{BufMut, Bytes};

use crate::ProtoError;
use crate::blocks::BlockLayout;
use crate::codec::{ensure_exhausted, take, take_u16, take_u32, take_u64};

/// Wire length of [`AssistClaims`] (`1B version + 1B kind + 32B resource hash`).
pub const ASSIST_CLAIMS_LEN: usize = 34;

const ASSIST_CLAIMS_VERSION: u8 = 0x01;

/// Longest version in a [`FetchRequest`]. It can be empty.
pub const MAX_VERSION_BYTES: usize = 512;

/// Longest resource in a [`FetchRequest`]. It must not be empty.
pub const MAX_RESOURCE_BYTES: usize = 8192;

/// Longest encoding of a [`FetchRequest`].
pub const MAX_FETCH_REQUEST_BYTES: usize =
    FETCH_REQUEST_FIXED_LEN + MAX_VERSION_BYTES + MAX_RESOURCE_BYTES;

/// File length, first block, block count and the two length prefixes.
const FETCH_REQUEST_FIXED_LEN: usize = 8 + 4 + 4 + 2 + 2;

const VERSION_LEN: RangeInclusive<usize> = 0..=MAX_VERSION_BYTES;
const RESOURCE_LEN: RangeInclusive<usize> = 1..=MAX_RESOURCE_BYTES;

/// First byte of a reply whose blocks follow. Every other value starts a [`Refusal`].
pub const STATUS_BLOCKS: u8 = 0;

/// Wire length of [`Refusal`] (`1B code + 4B retry delay`).
pub const REFUSAL_LEN: usize = 5;

/// Hash that binds a ticket to one resource. The hosts define what goes into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct ResourceHash([u8; 32]);

impl ResourceHash {
    /// Rejects the all-zero hash, which stands for a field that nobody filled in.
    pub fn new(raw: [u8; 32]) -> Result<Self, ProtoError> {
        if raw == [0; 32] {
            Err(ProtoError::ZeroResourceHash)
        } else {
            Ok(Self(raw))
        }
    }

    /// Returns the raw bytes.
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Relation between requester and helper. Decoding refuses every number without a variant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum AssistKind {
    /// Both devices belong to one user.
    OwnDevices = 1,
    /// The devices belong to different users. The helper agreed to serve the community, while
    /// the protocol asks nothing of the requester: who may get help is up to the control plane.
    /// Neither trusts the other: the host MUST NOT send a URL that carries a secret.
    Community = 2,
}

impl AssistKind {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// `None` for a kind that this library does not implement.
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::OwnDevices),
            2 => Some(Self::Community),
            _ => None,
        }
    }
}

/// Claims of a ticket with [`AppScope::ASSIST`](crate::registry::AppScope::ASSIST).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AssistClaims {
    /// Relation between the two devices.
    pub kind: AssistKind,
    /// The only resource that the session may fetch.
    pub resource: ResourceHash,
}

impl AssistClaims {
    /// Encodes the claims into their fixed 34-byte wire form.
    pub fn encode(&self) -> [u8; ASSIST_CLAIMS_LEN] {
        let mut out = [0; ASSIST_CLAIMS_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_u8(ASSIST_CLAIMS_VERSION);
        dst.put_u8(self.kind.as_u8());
        dst.put_slice(self.resource.as_bytes());
        out
    }

    /// Decodes claims of exactly 34 bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let raw: &[u8; ASSIST_CLAIMS_LEN] =
            bytes.try_into().map_err(|_| ProtoError::InvalidLength {
                expected: ASSIST_CLAIMS_LEN,
                actual: bytes.len(),
            })?;
        let [version, kind, resource @ ..] = *raw;
        if version != ASSIST_CLAIMS_VERSION {
            return Err(ProtoError::UnsupportedVersion(version));
        }
        Ok(Self {
            kind: AssistKind::from_u8(kind).ok_or(ProtoError::UnknownTag {
                field: "assist kind",
                raw: kind,
            })?,
            resource: ResourceHash::new(resource)?,
        })
    }
}

/// Request for consecutive blocks of a file. It follows the byte of
/// [`StreamKind::Fetch`](crate::registry::StreamKind::Fetch) and ends with FIN.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FetchRequest {
    /// Length of the whole file, which determines the block boundaries.
    pub total_bytes: u64,
    /// Requested blocks, at least one.
    pub blocks: Range<u32>,
    /// Version of the file that the requester already has parts of, at most
    /// [`MAX_VERSION_BYTES`]. Empty when the origin names none.
    pub version: Bytes,
    /// What to fetch, 1 to [`MAX_RESOURCE_BYTES`] bytes. It must hash to the
    /// [`ResourceHash`] of the ticket, which the helper's host checks.
    pub resource: Bytes,
}

impl FetchRequest {
    /// Encodes the request. Fails for every request that [`decode`](Self::decode) would reject.
    pub fn encode(&self) -> Result<Vec<u8>, ProtoError> {
        let layout = BlockLayout::new(self.total_bytes)?;
        let count = self.blocks.end.saturating_sub(self.blocks.start);
        let blocks = checked_blocks(&layout, self.blocks.start, count)?;
        let version_len = checked_len("version", self.version.len(), &VERSION_LEN)?;
        let resource_len = checked_len("resource", self.resource.len(), &RESOURCE_LEN)?;

        let mut out =
            Vec::with_capacity(FETCH_REQUEST_FIXED_LEN + self.version.len() + self.resource.len());
        out.put_u64(self.total_bytes);
        out.put_u32(blocks.start);
        out.put_u32(count);
        out.put_u16(version_len);
        out.put_slice(&self.version);
        out.put_u16(resource_len);
        out.put_slice(&self.resource);
        Ok(out)
    }

    /// Decodes a complete request.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let mut src = bytes;
        let total_bytes = take_u64(&mut src)?;
        let layout = BlockLayout::new(total_bytes)?;
        let first = take_u32(&mut src)?;
        let count = take_u32(&mut src)?;
        let blocks = checked_blocks(&layout, first, count)?;
        let version = take_field(&mut src, "version", &VERSION_LEN)?;
        let resource = take_field(&mut src, "resource", &RESOURCE_LEN)?;
        ensure_exhausted(src)?;
        Ok(Self {
            total_bytes,
            blocks,
            version: Bytes::copy_from_slice(version),
            resource: Bytes::copy_from_slice(resource),
        })
    }

    /// Block boundaries of the file. A request with an invalid file length can only be built by
    /// hand and never encoded. Its layout is of no use.
    pub fn layout(&self) -> BlockLayout {
        BlockLayout::divide(self.total_bytes)
    }
}

/// Rejects an empty range and one that leaves the file.
fn checked_blocks(layout: &BlockLayout, first: u32, count: u32) -> Result<Range<u32>, ProtoError> {
    first
        .checked_add(count)
        .filter(|end| count > 0 && *end <= layout.count())
        .map(|end| first..end)
        .ok_or(ProtoError::InvalidBlockRange {
            first,
            count,
            blocks: layout.count(),
        })
}

/// Returns `len` as a length prefix when the field allows it.
fn checked_len(
    field: &'static str,
    len: usize,
    allowed: &RangeInclusive<usize>,
) -> Result<u16, ProtoError> {
    u16::try_from(len)
        .ok()
        .filter(|_| allowed.contains(&len))
        .ok_or(ProtoError::InvalidFieldLength {
            field,
            min: *allowed.start(),
            max: *allowed.end(),
            actual: len,
        })
}

/// Reads a `u16`-length-prefixed byte string. Checks its length before its presence.
fn take_field<'a>(
    src: &mut &'a [u8],
    field: &'static str,
    allowed: &RangeInclusive<usize>,
) -> Result<&'a [u8], ProtoError> {
    let len = usize::from(take_u16(src)?);
    checked_len(field, len, allowed)?;
    take(src, len)
}

/// Why a helper does not serve a [`FetchRequest`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[repr(u8)]
pub enum RefusalCode {
    /// The origin cannot deliver parts of the file.
    NotDivisible = 1,
    /// The origin has another version or length than requested.
    Changed = 2,
    /// The origin denies the helper access.
    OriginDenied = 3,
    /// The origin throttles the helper.
    OriginBusy = 4,
    /// The helper cannot reach the origin.
    OriginUnreachable = 5,
    /// The helper has no memory left for another request.
    Busy = 6,
    /// The settings or the policy of the helper forbid it.
    Policy = 7,
    /// The helper used up the traffic that its user allows.
    Quota = 8,
}

impl RefusalCode {
    /// Returns the wire byte.
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// `None` for a code that this library does not know.
    pub const fn from_u8(raw: u8) -> Option<Self> {
        match raw {
            1 => Some(Self::NotDivisible),
            2 => Some(Self::Changed),
            3 => Some(Self::OriginDenied),
            4 => Some(Self::OriginBusy),
            5 => Some(Self::OriginUnreachable),
            6 => Some(Self::Busy),
            7 => Some(Self::Policy),
            8 => Some(Self::Quota),
            _ => None,
        }
    }
}

/// Complete reply of a helper that serves nothing. It ends with FIN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Refusal {
    /// `None` for a number that this library does not know. The request is refused all the same.
    pub code: Option<RefusalCode>,
    /// Number on the wire, never [`STATUS_BLOCKS`].
    pub raw: u8,
    /// Earliest time for another request. 0 when the helper names none.
    pub retry_after_secs: u32,
}

impl Refusal {
    /// Creates a refusal with a known code.
    pub const fn new(code: RefusalCode, retry_after_secs: u32) -> Self {
        Self {
            code: Some(code),
            raw: code.as_u8(),
            retry_after_secs,
        }
    }

    /// Encodes the refusal into its fixed 5-byte wire form, including the status byte.
    pub fn encode(&self) -> [u8; REFUSAL_LEN] {
        let mut out = [0; REFUSAL_LEN];
        let mut dst = out.as_mut_slice();
        dst.put_u8(self.code.map_or(self.raw, RefusalCode::as_u8));
        dst.put_u32(self.retry_after_secs);
        out
    }

    /// Decodes a complete reply of exactly 5 bytes, including the status byte.
    pub fn decode(bytes: &[u8]) -> Result<Self, ProtoError> {
        let raw: &[u8; REFUSAL_LEN] = bytes.try_into().map_err(|_| ProtoError::InvalidLength {
            expected: REFUSAL_LEN,
            actual: bytes.len(),
        })?;
        let [code, retry_after @ ..] = *raw;
        if code == STATUS_BLOCKS {
            return Err(ProtoError::NotARefusal);
        }
        Ok(Self {
            code: RefusalCode::from_u8(code),
            raw: code,
            retry_after_secs: u32::from_be_bytes(retry_after),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::blocks::MAX_FILE_BYTES;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const MIB: u64 = 1 << 20;

    fn claims() -> Result<AssistClaims, ProtoError> {
        Ok(AssistClaims {
            kind: AssistKind::OwnDevices,
            resource: ResourceHash::new([0xAB; 32])?,
        })
    }

    /// Blocks 1 and 2 of a file with 4 blocks.
    fn request() -> FetchRequest {
        FetchRequest {
            total_bytes: 3 * MIB + 1,
            blocks: 1..3,
            version: Bytes::from_static(b"v1"),
            resource: Bytes::from_static(b"file"),
        }
    }

    /// Encoding of [`request`] with the bytes at `offset` replaced.
    fn patched(offset: usize, bytes: &[u8]) -> Result<Vec<u8>, Box<dyn std::error::Error>> {
        let mut wire = request().encode()?;
        wire.get_mut(offset..offset + bytes.len())
            .ok_or("patch beyond the message")?
            .copy_from_slice(bytes);
        Ok(wire)
    }

    #[test]
    fn claims_round_trip_in_the_specified_layout() -> TestResult {
        let wire = claims()?.encode();
        let mut expected = vec![0x01, 0x01];
        expected.extend([0xAB; 32]);
        assert_eq!(wire.as_slice(), expected);
        assert_eq!(AssistClaims::decode(&wire)?, claims()?);

        let community = AssistClaims {
            kind: AssistKind::Community,
            ..claims()?
        };
        let wire = community.encode();
        assert_eq!(wire.get(..2), Some([0x01, 0x02].as_slice()));
        assert_eq!(AssistClaims::decode(&wire)?, community);
        Ok(())
    }

    #[test]
    fn claims_reject_every_other_length_version_kind_and_the_zero_hash() -> TestResult {
        let wire = claims()?.encode();
        let mut long = wire.to_vec();
        long.push(0);
        for actual in (0..ASSIST_CLAIMS_LEN).chain([ASSIST_CLAIMS_LEN + 1]) {
            let bytes = long.get(..actual).ok_or("too long")?;
            assert_eq!(
                AssistClaims::decode(bytes),
                Err(ProtoError::InvalidLength {
                    expected: ASSIST_CLAIMS_LEN,
                    actual
                })
            );
        }

        let [_, _, hash @ ..] = wire;
        let with_head = |version, kind| {
            let mut bytes = vec![version, kind];
            bytes.extend(hash);
            AssistClaims::decode(&bytes)
        };
        for version in [0, 2, u8::MAX] {
            assert_eq!(
                with_head(version, 1),
                Err(ProtoError::UnsupportedVersion(version))
            );
        }
        for raw in [0, 3, u8::MAX] {
            assert_eq!(
                with_head(1, raw),
                Err(ProtoError::UnknownTag {
                    field: "assist kind",
                    raw
                })
            );
        }

        let mut zero = [0; ASSIST_CLAIMS_LEN];
        zero.as_mut_slice().put_slice(&[1, 1]);
        assert_eq!(
            AssistClaims::decode(&zero),
            Err(ProtoError::ZeroResourceHash)
        );
        Ok(())
    }

    #[test]
    fn requests_round_trip_in_the_specified_layout() -> TestResult {
        let wire = request().encode()?;
        let mut expected = Vec::new();
        expected.extend([0, 0, 0, 0, 0, 0x30, 0, 1]);
        expected.extend([0, 0, 0, 1]);
        expected.extend([0, 0, 0, 2]);
        expected.extend(*b"\x00\x02v1");
        expected.extend(*b"\x00\x04file");
        assert_eq!(wire, expected);
        assert_eq!(FetchRequest::decode(&wire)?, request());
        assert_eq!(request().layout(), BlockLayout::new(3 * MIB + 1)?);
        Ok(())
    }

    #[test]
    fn the_largest_request_has_exactly_the_maximum_length() -> TestResult {
        let largest = FetchRequest {
            total_bytes: MAX_FILE_BYTES,
            blocks: 0..65_536,
            version: vec![1; MAX_VERSION_BYTES].into(),
            resource: vec![2; MAX_RESOURCE_BYTES].into(),
        };
        let wire = largest.encode()?;
        assert_eq!(wire.len(), MAX_FETCH_REQUEST_BYTES);
        assert_eq!(FetchRequest::decode(&wire)?, largest);

        let smallest = FetchRequest {
            total_bytes: 1,
            blocks: 0..1,
            version: Bytes::new(),
            resource: Bytes::from_static(b"r"),
        };
        assert_eq!(FetchRequest::decode(&smallest.encode()?)?, smallest);
        Ok(())
    }

    #[test]
    fn requests_reject_truncation_and_trailing_bytes() -> TestResult {
        let mut wire = request().encode()?;
        for len in 0..wire.len() {
            let bytes = wire.get(..len).ok_or("too long")?;
            assert!(
                matches!(
                    FetchRequest::decode(bytes),
                    Err(ProtoError::Truncated { .. })
                ),
                "{len} bytes"
            );
        }
        wire.push(0);
        assert_eq!(
            FetchRequest::decode(&wire),
            Err(ProtoError::TrailingBytes { actual: 1 })
        );
        Ok(())
    }

    #[test]
    fn requests_reject_file_lengths_without_a_layout() -> TestResult {
        for total_bytes in [0, MAX_FILE_BYTES + 1, u64::MAX] {
            let error = ProtoError::InvalidFileLength { total_bytes };
            let wire = patched(0, &total_bytes.to_be_bytes())?;
            assert_eq!(FetchRequest::decode(&wire).as_ref(), Err(&error));
            let request = FetchRequest {
                total_bytes,
                ..request()
            };
            assert_eq!(request.encode(), Err(error));
        }
        Ok(())
    }

    #[test]
    fn requests_reject_empty_ranges_and_blocks_beyond_the_file() -> TestResult {
        for (first, count) in [
            (1_u32, 0_u32),
            (0, 5),
            (3, 2),
            (4, 1),
            (u32::MAX, 1),
            (1, u32::MAX),
        ] {
            let mut range = first.to_be_bytes().to_vec();
            range.extend(count.to_be_bytes());
            assert_eq!(
                FetchRequest::decode(&patched(8, &range)?),
                Err(ProtoError::InvalidBlockRange {
                    first,
                    count,
                    blocks: 4
                })
            );
        }
        // The last block alone is fine.
        let mut last = 3_u32.to_be_bytes().to_vec();
        last.extend(1_u32.to_be_bytes());
        assert_eq!(FetchRequest::decode(&patched(8, &last)?)?.blocks, 3..4);

        for (start, end, count) in [(1, 1, 0), (3, 1, 0), (2, 5, 3)] {
            let request = FetchRequest {
                blocks: Range { start, end },
                ..request()
            };
            assert_eq!(
                request.encode(),
                Err(ProtoError::InvalidBlockRange {
                    first: start,
                    count,
                    blocks: 4
                })
            );
        }
        Ok(())
    }

    #[test]
    fn requests_reject_fields_outside_their_limits() -> TestResult {
        let version = |actual| ProtoError::InvalidFieldLength {
            field: "version",
            min: 0,
            max: MAX_VERSION_BYTES,
            actual,
        };
        let resource = |actual| ProtoError::InvalidFieldLength {
            field: "resource",
            min: 1,
            max: MAX_RESOURCE_BYTES,
            actual,
        };
        // The declared length alone is refused, before the missing bytes matter.
        for (offset, declared, error) in [
            (16, 513_u16, version(513)),
            (16, u16::MAX, version(65_535)),
            (20, 0, resource(0)),
            (20, 8193, resource(8193)),
        ] {
            let wire = patched(offset, &declared.to_be_bytes())?;
            assert_eq!(FetchRequest::decode(&wire), Err(error));
        }

        let long_version = FetchRequest {
            version: vec![0; 513].into(),
            ..request()
        };
        assert_eq!(long_version.encode(), Err(version(513)));
        // 65,536 does not even fit the length prefix.
        for len in [0, 8193, 65_536] {
            let request = FetchRequest {
                resource: vec![0; len].into(),
                ..request()
            };
            assert_eq!(request.encode(), Err(resource(len)));
        }
        Ok(())
    }

    #[test]
    fn refusals_round_trip_for_every_number() -> TestResult {
        assert_eq!(
            Refusal::new(RefusalCode::OriginBusy, 0x0102_0304).encode(),
            [4, 1, 2, 3, 4]
        );
        for raw in 1..=u8::MAX {
            let wire = [raw, 0, 0, 0, 30];
            let refusal = Refusal::decode(&wire)?;
            assert_eq!((refusal.raw, refusal.retry_after_secs), (raw, 30));
            assert_eq!(
                refusal.code.map(RefusalCode::as_u8),
                (raw <= 8).then_some(raw)
            );
            assert_eq!(refusal.encode(), wire);
        }
        Ok(())
    }

    #[test]
    fn refusals_reject_the_success_status_and_every_other_length() -> TestResult {
        assert_eq!(
            Refusal::decode(&[STATUS_BLOCKS, 0, 0, 0, 0]),
            Err(ProtoError::NotARefusal)
        );
        let long = [1; REFUSAL_LEN + 1];
        for actual in (0..REFUSAL_LEN).chain([REFUSAL_LEN + 1]) {
            let bytes = long.get(..actual).ok_or("too long")?;
            assert_eq!(
                Refusal::decode(bytes),
                Err(ProtoError::InvalidLength {
                    expected: REFUSAL_LEN,
                    actual
                })
            );
        }
        Ok(())
    }
}
