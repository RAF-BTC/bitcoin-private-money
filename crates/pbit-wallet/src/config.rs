//! Deployment file: which PBIT deployment this wallet follows and how to reach the node.
//! The manifest pin (inscription id and SHA256) is the only trust root outside the chain (spec §9).
//!
//! ```json
//! {"network":"regtest","manifest_path":"manifest.json","manifest_id":"<72 hex: txid internal order || u32 le index>",
//!  "manifest_sha256":"<64 hex: SHA256 of the canonical manifest bytes>",
//!  "rpc_url":"http://127.0.0.1:18503","cookie_file":".../regtest/.cookie","core_wallet":"alice",
//!  "feerate_sat_vb":1.0}
//! ```
//! Relative paths are resolved against the directory of the deployment file. No key file is named: the
//! wallet derives its keys from the circuit and compares them with the manifest.
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::hashes::{sha256, Hash};
use pbit_core::manifest::Manifest;
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// The manifest is authentic but was not made for this version of the wallet.
pub const VERSION_MISMATCH: &str =
    "This wallet version does not match the deployment. Use the wallet version \
     the deployment was made for, or ask for a current deployment file.";

#[derive(Clone, Debug, Deserialize)]
pub struct Deployment {
    pub network: String,
    pub manifest_path: PathBuf,
    pub manifest_id: String,
    /// SHA256 of the canonical manifest bytes, lowercase hex (spec §9 pin).
    pub manifest_sha256: String,
    pub rpc_url: String,
    pub cookie_file: PathBuf,
    /// Bitcoin Core wallet used only for self-publishing.
    pub core_wallet: String,
    #[serde(default = "default_feerate")]
    pub feerate_sat_vb: f64,
}

fn default_feerate() -> f64 {
    1.0
}

impl Deployment {
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .with_context(|| format!("cannot read deployment file {}", path.display()))?;
        let mut d: Deployment = serde_json::from_str(&text)
            .with_context(|| format!("{} is not a valid deployment file", path.display()))?;
        if d.network != "regtest" {
            bail!(
                "This wallet only runs on regtest (deployment says {:?}).",
                d.network
            );
        }
        let base = path.parent().unwrap_or(Path::new("."));
        for p in [&mut d.manifest_path, &mut d.cookie_file] {
            if p.is_relative() {
                *p = base.join(&*p);
            }
        }
        d.manifest_id_bytes()?;
        d.manifest_pin()?;
        Ok(d)
    }

    pub fn manifest_pin(&self) -> Result<[u8; 32]> {
        hex::decode(&self.manifest_sha256)
            .ok()
            .filter(|_| self.manifest_sha256 == self.manifest_sha256.to_lowercase())
            .and_then(|b| b.try_into().ok())
            .context(
                "manifest_sha256 must be 64 lowercase hex characters (the SHA256 of the manifest).",
            )
    }

    /// 36 bytes: inscription txid (internal byte order) || u32 little-endian index (spec §9).
    pub fn manifest_id_bytes(&self) -> Result<[u8; 36]> {
        let b = hex::decode(&self.manifest_id).context("manifest_id must be hex")?;
        b.try_into()
            .map_err(|_| anyhow::anyhow!("manifest_id must be 36 bytes (72 hex characters)"))
    }

    /// The manifest, only if its canonical bytes hash to the pin (spec §9; Δ2: a changed file is never
    /// adopted silently). One trailing newline is tolerated, as in the relayer's `--manifest-sha256`.
    pub fn manifest(&self) -> Result<Manifest> {
        let text = std::fs::read_to_string(&self.manifest_path)
            .with_context(|| format!("cannot read manifest {}", self.manifest_path.display()))?;
        let canonical = text.strip_suffix('\n').unwrap_or(&text);
        if sha256::Hash::hash(canonical.as_bytes()).to_string() != self.manifest_sha256 {
            bail!("The manifest file {} does not match the deployment's manifest_sha256. Nothing was done. Get the manifest again from whoever gave you the deployment file.", self.manifest_path.display());
        }
        let m = Manifest::from_canonical_json(canonical)
            .map_err(|e| anyhow!("{VERSION_MISMATCH} Nothing was done. Details: {e}"))?;
        if m.network != "regtest" || m.protocol != "PBIT" || m.version != 0 {
            bail!("Manifest is not a PBIT v0 regtest manifest.");
        }
        Ok(m)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn load_resolves_relative_paths_and_checks_network() {
        let dir = std::env::temp_dir().join(format!("pbit-config-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ok = format!(
            r#"{{"network":"regtest","manifest_path":"m.json","manifest_id":"{}","manifest_sha256":"{}",
               "rpc_url":"http://127.0.0.1:18503","cookie_file":"/abs/c","core_wallet":"w"}}"#,
            "ab".repeat(36),
            "cd".repeat(32)
        );
        std::fs::write(dir.join("d.json"), &ok).unwrap();
        let d = Deployment::load(&dir.join("d.json")).unwrap();
        assert_eq!(d.manifest_path, dir.join("m.json"));
        assert_eq!(d.cookie_file, PathBuf::from("/abs/c"));
        assert_eq!(d.feerate_sat_vb, 1.0);
        std::fs::write(dir.join("bad.json"), ok.replace("regtest", "mainnet")).unwrap();
        assert!(Deployment::load(&dir.join("bad.json")).is_err());
        std::fs::write(dir.join("short.json"), ok.replace(&"ab".repeat(36), "abcd")).unwrap();
        assert!(Deployment::load(&dir.join("short.json")).is_err());
        std::fs::write(
            dir.join("nopin.json"),
            ok.replace(&format!(r#""manifest_sha256":"{}","#, "cd".repeat(32)), ""),
        )
        .unwrap();
        assert!(
            Deployment::load(&dir.join("nopin.json")).is_err(),
            "the SHA256 pin is mandatory"
        );
        std::fs::write(
            dir.join("upper.json"),
            ok.replace(&"cd".repeat(32), &"CD".repeat(32)),
        )
        .unwrap();
        assert!(Deployment::load(&dir.join("upper.json")).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }

    /// Spec §9 (A REVIEW-of-C-code C1, attack A3): a manifest whose bytes differ from the pin is refused,
    /// and so is a non-canonical one, even when the pin is its own hash.
    #[test]
    fn manifest_must_match_the_sha256_pin_and_be_canonical() {
        use pbit_core::manifest::{AssetInfo, VkEntry, SYSTEM_V0};
        let dir = std::env::temp_dir().join(format!("pbit-config-pin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let manifest = |issuer: &str, cap: u64| {
            Manifest {
                activation_height: 115,
                anchor_window: 2016,
                asset: AssetInfo {
                    decimals: 0,
                    issuer_xonly: issuer.into(),
                    name: "PBIT-TEST".into(),
                    supply_cap: cap,
                },
                min_carrier_feerate: 1,
                network: "regtest".into(),
                poseidon_params_inscription: format!("{}i0", "66".repeat(32)),
                poseidon_params_sha256: "22".repeat(32),
                protocol: "PBIT".into(),
                source_inscription: format!("{}i0", "99".repeat(32)),
                source_sha256: "55".repeat(32),
                spec_inscription: format!("{}i0", "77".repeat(32)),
                spec_sha256: "33".repeat(32),
                version: 0,
                vks: vec![VkEntry {
                    index: 0,
                    system: SYSTEM_V0.into(),
                    vk_sha256: "44".repeat(32),
                    vk_inscription: format!("{}i0", "88".repeat(32)),
                }],
            }
            .canonical_json()
        };
        let pin = |bytes: &str| sha256::Hash::hash(bytes.as_bytes()).to_string();
        let deployment = |manifest_sha256: String| Deployment {
            network: "regtest".into(),
            manifest_path: dir.join("m.json"),
            manifest_id: "ab".repeat(36),
            manifest_sha256,
            rpc_url: String::new(),
            cookie_file: dir.join("c"),
            core_wallet: String::new(),
            feerate_sat_vb: 1.0,
        };
        let good = manifest(&"11".repeat(32), 21_000_000);
        std::fs::write(dir.join("m.json"), format!("{good}\n")).unwrap();
        assert_eq!(
            deployment(pin(&good)).manifest().unwrap().canonical_json(),
            good,
            "pinned file accepted"
        );
        // A3: another issuer key, or another supply cap, in the same file; the pin is unchanged
        for forged in [
            manifest(&"66".repeat(32), 21_000_000),
            manifest(&"11".repeat(32), 42_000_000),
        ] {
            std::fs::write(dir.join("m.json"), &forged).unwrap();
            let e = deployment(pin(&good)).manifest().unwrap_err().to_string();
            assert!(
                e.contains("does not match the deployment's manifest_sha256"),
                "{e}"
            );
        }
        let pretty = serde_json::to_string_pretty(
            &serde_json::from_str::<serde_json::Value>(&good).unwrap(),
        )
        .unwrap();
        std::fs::write(dir.join("m.json"), &pretty).unwrap();
        let e = deployment(pin(&pretty)).manifest().unwrap_err().to_string();
        assert!(e.contains("not canonical"), "{e}");
        // an authentic manifest of another proof system, or without the source archive
        for other in [
            good.replace(SYSTEM_V0, "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1"),
            good.replace(&format!(r#""source_sha256":"{}","#, "55".repeat(32)), ""),
        ] {
            assert_ne!(other, good);
            std::fs::write(dir.join("m.json"), &other).unwrap();
            let e = deployment(pin(&other)).manifest().unwrap_err().to_string();
            assert!(e.starts_with(VERSION_MISMATCH), "{e}");
        }
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
