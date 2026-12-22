//! Test deployment helper for the regtest scenario (C). NOT part of the wallet binary.
//!
//!   manifest <out.json> <activation_height> <issuer_xonly> <vk_inscription>
//!            <poseidon_params_inscription> <source_sha256> <source_inscription>
//!            <spec_sha256> <spec_inscription>
//!
//! Writes the canonical manifest JSON (spec §9) and prints it, then its SHA256 (the deployment's
//! `manifest_sha256` pin). Inscription ids are `<txid>i<n>`. The pins of the verifying key and of the
//! Poseidon parameters are those of this source tree; `cargo run --release -p pbit-circuit --example
//! vk_text` writes the key text to inscribe.
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::hashes::{sha256, Hash};
use pbit_circuit::{vk_id, VerifierContext};
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry, SYSTEM_V0};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = args.iter().map(String::as_str).collect();
    let ["manifest", out, activation, issuer, vk_inscription, params_inscription, source_sha256, source_inscription, spec_sha256, spec_inscription] =
        a[..]
    else {
        bail!(
            "usage: manifest <out.json> <activation> <issuer_xonly> <vk_inscription> <poseidon_inscription> \
             <source_sha256> <source_inscription> <spec_sha256> <spec_inscription>"
        );
    };
    let m = Manifest {
        activation_height: activation.parse().context("activation height")?,
        anchor_window: 2016,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: issuer.into(),
            name: "PBIT-TEST".into(),
            supply_cap: 21_000_000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: params_inscription.into(),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        source_inscription: source_inscription.into(),
        source_sha256: source_sha256.into(),
        spec_inscription: spec_inscription.into(),
        spec_sha256: spec_sha256.into(),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            system: SYSTEM_V0.into(),
            vk_inscription: vk_inscription.into(),
            vk_sha256: hex::encode(vk_id(&VerifierContext::new())),
        }],
    };
    let json = m.canonical_json();
    Manifest::from_canonical_json(&json).map_err(|e| anyhow!("invalid manifest: {e}"))?;
    std::fs::write(out, &json)?;
    println!("{json}");
    println!("{}", sha256::Hash::hash(json.as_bytes()));
    Ok(())
}
