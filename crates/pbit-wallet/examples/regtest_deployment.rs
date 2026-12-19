//! Test deployment helper for the regtest scenario (C). NOT part of the wallet binary.
//!
//!   keys <out_dir> <seed_hex32>
//!       INSECURE single-party Groth16 setup -> pk.bin (compressed), vk.bin; prints vk_id, then the
//!       SHA256 of the pk.bin bytes, which is the manifest `pk_sha256` (spec §8.5.10, Δ10)
//!   manifest <out.json> <activation_height> <issuer_xonly> <vk_sha256> <vk_inscription> <pk_sha256>
//!            <poseidon_params_sha256> <poseidon_params_inscription> <spec_sha256> <spec_inscription>
//!       canonical manifest JSON (spec §9), checked with `Manifest::from_canonical_json`; prints it,
//!       then its SHA256 (the deployment's `manifest_sha256` pin). Inscription ids are `<txid>i<n>`.
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::hashes::{sha256, Hash};
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry};
use std::path::PathBuf;

fn main() -> Result<()> {
    let a: Vec<String> = std::env::args().skip(1).collect();
    match a.first().map(String::as_str) {
        Some("keys") if a.len() == 3 => {
            let out = PathBuf::from(&a[1]);
            let seed: [u8; 32] = hex::decode(&a[2])?
                .try_into()
                .map_err(|_| anyhow!("seed must be 32 bytes"))?;
            std::fs::create_dir_all(&out)?;
            let k = pbit_circuit::setup_insecure_single_party(seed);
            pbit_circuit::pk_save(&k.pk, &out.join("pk.bin"))?;
            std::fs::write(out.join("vk.bin"), pbit_circuit::vk_to_bytes(&k.vk))?;
            println!("{}", hex::encode(pbit_circuit::vk_id(&k.vk)));
            println!("{}", sha256::Hash::hash(&std::fs::read(out.join("pk.bin"))?));
        }
        Some("manifest") if a.len() == 11 => {
            let m = Manifest {
                activation_height: a[2].parse().context("activation height")?,
                anchor_window: 2016,
                asset: AssetInfo {
                    decimals: 0,
                    issuer_xonly: a[3].clone(),
                    name: "PBIT-TEST".into(),
                    supply_cap: 21_000_000,
                },
                min_carrier_feerate: 1,
                network: "regtest".into(),
                poseidon_params_inscription: a[8].clone(),
                poseidon_params_sha256: a[7].clone(),
                protocol: "PBIT".into(),
                spec_inscription: a[10].clone(),
                spec_sha256: a[9].clone(),
                version: 0,
                vks: vec![VkEntry {
                    index: 0,
                    pk_sha256: a[6].clone(),
                    system: "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into(),
                    vk_inscription: a[5].clone(),
                    vk_sha256: a[4].clone(),
                }],
            };
            let json = m.canonical_json();
            Manifest::from_canonical_json(&json).map_err(|e| anyhow!("invalid manifest: {e}"))?;
            std::fs::write(&a[1], &json)?;
            println!("{json}");
            println!("{}", sha256::Hash::hash(json.as_bytes()));
        }
        _ => bail!(
            "usage: keys <out_dir> <seed_hex32> | manifest <out.json> <activation> <issuer_xonly> <vk_sha256> \
             <vk_inscription> <pk_sha256> <poseidon_sha256> <poseidon_inscription> <spec_sha256> <spec_inscription>"
        ),
    }
    Ok(())
}
