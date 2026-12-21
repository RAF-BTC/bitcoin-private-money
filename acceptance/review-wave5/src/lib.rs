//! Adversarial review of the Halo 2 port of R_transfer v0.1 (spec/PBIT-v0.md DRAFT 0.13 §5). Owner: F.
//!
//! The circuit under test is compiled from its own source file, `crates/pbit-circuit/src/circuit.rs`,
//! which this crate includes without copying it; `layout::the_included_circuit_is_the_protocol_circuit`
//! checks that it yields the verifying key of `pbit_circuit`. The public API (`prove`, `verify`) and
//! `pbit-core` are used as any other crate would use them.
//!
//! Everything here is a test: `cargo test --release --offline` (about five minutes on ten cores, four
//! of them in `layout::no_advice_cell_is_free`).
#![cfg(test)]

// rustfmt must not rewrite the file under review when it formats this crate.
#[rustfmt::skip]
#[allow(dead_code)]
#[path = "../../../crates/pbit-circuit/src/circuit.rs"]
mod circuit;

use pbit_circuit::TransferWitness;

mod core_decoding;
mod forgeries;
mod kit;
mod layout;
mod ranges;
mod wrapper;
