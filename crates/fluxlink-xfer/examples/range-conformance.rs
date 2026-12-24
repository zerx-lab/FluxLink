//! Writes the conformance vectors of the data plane to `conformance/v1`. The generator of
//! `fluxlink-proto` must run first, because the renewal cases carry a ticket from ticket.txt.
//!
//! `cargo run -p fluxlink-xfer --example range-conformance`

#[path = "../tests/conformance/cases.rs"]
mod cases;
#[path = "../../fluxlink-proto/tests/conformance/format.rs"]
mod format;
#[path = "../../fluxlink-proto/tests/conformance/publish.rs"]
mod publish;
#[path = "../../fluxlink-proto/tests/conformance/unhex.rs"]
mod unhex;

fn main() -> Result<(), format::Failure> {
    publish::publish(&cases::files()?)
}
