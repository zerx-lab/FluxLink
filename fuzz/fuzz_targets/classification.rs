#![no_main]
//! `Classification::inspect` over untrusted file content.

use fluxlink_proto::governance::{Classification, FileClass, GovernanceError};
use libfuzzer_sys::fuzz_target;

#[derive(Debug, Clone, Copy, PartialEq)]
enum Rejected {
    Unclassified,
    Conflict,
}

fn inspect(data: &[u8], mime: Option<&str>) -> Result<Classification, Rejected> {
    Classification::inspect(data, mime).map_err(|error| match error {
        GovernanceError::Unclassified => Rejected::Unclassified,
        GovernanceError::ConflictingEvidence => Rejected::Conflict,
        other => panic!("unexpected error {other}"),
    })
}

fuzz_target!(|data: &[u8]| {
    let result = inspect(data, None);
    // A generic type is no evidence. A wrong type is a conflict, but only for a known format.
    assert_eq!(inspect(data, Some("application/octet-stream")), result);
    assert_eq!(
        inspect(data, Some("text/html; charset=utf-8")),
        result.and(Err(Rejected::Conflict))
    );
    let Ok(class) = result else {
        return;
    };

    // The finding is bound to the same identity that the transfer layer verifies.
    let (id, _) = fluxlink_xfer::compute_outboard(data).expect("in-memory content");
    assert_eq!(class.content_id(), id);
    assert!(!class.includes(FileClass::Data), "data is never a fallback");

    if class.includes(FileClass::Image) {
        for risky in [
            FileClass::Executable,
            FileClass::Installer,
            FileClass::Script,
            FileClass::Archive,
            FileClass::Document,
        ] {
            assert!(!class.includes(risky));
        }
        for magic in [b"%PDF-".as_slice(), b"PK\x03\x04", b"Rar!\x1a\x07"] {
            // The scan compares eight-byte windows, so a match in the last bytes has no body.
            let body = &data[..data.len().saturating_sub(8 - magic.len())];
            assert!(!body.windows(magic.len()).any(|window| window == magic));
        }
        // An image ends exactly at its end marker.
        let longer = [data, &[0]].concat();
        for changed in [longer.as_slice(), &data[..data.len() - 1]] {
            assert_eq!(inspect(changed, None), Err(Rejected::Unclassified));
        }
    }
});
