//! Development & CI NAT matrix simulation and transport benchmark definitions for `FluxLink`.
//!
//! Hard boundary: development/CI crate only; must never be depended on by production crates.

pub mod matrix;
pub mod smoke;

pub use matrix::{NatScenario, PHASE0_MATRIX, ScenarioSpec, default_phase0_matrix};
pub use smoke::{LabPolicyGuard, run_cross_crate_contract_smoke};
