//! Writes the conformance vectors of `fluxlink-proto` to `conformance/v1`.
//!
//! `cargo run -p fluxlink-proto --example conformance`

#[path = "../tests/conformance/cases.rs"]
mod cases;
#[path = "../tests/conformance/format.rs"]
mod format;
#[path = "../tests/conformance/publish.rs"]
mod publish;

fn main() -> Result<(), format::Failure> {
    publish::publish(&cases::files()?)
}
