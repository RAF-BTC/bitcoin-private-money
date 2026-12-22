//! Writes the pinned text of the verifying key derived from this source to standard output, without
//! a final newline. Its SHA256 is `vk_sha256` of the manifest:
//! `cargo run --release -p pbit-circuit --example vk_text | shasum -a 256`
use std::io::Write;

use pbit_circuit::{vk_pinned_text, VerifierContext};

fn main() -> std::io::Result<()> {
    std::io::stdout().write_all(vk_pinned_text(&VerifierContext::new()).as_bytes())
}
