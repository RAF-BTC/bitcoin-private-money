//! Genesis manifest (spec §9). Owner: B.
use crate::CoreError;
use serde::{Deserialize, Serialize};
use serde_json::Value;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct AssetInfo {
    pub decimals: u8,
    pub issuer_xonly: String,
    pub name: String,
    pub supply_cap: u64,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
/// `pk_sha256` (spec 0.7 §8.5.10): SHA256 of the canonical compressed proving key, for wallets.
pub struct VkEntry {
    pub index: u8,
    pub system: String,
    pub vk_sha256: String,
    pub vk_inscription: String,
    pub pk_sha256: String,
}
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub activation_height: u32,
    pub anchor_window: u32,
    pub asset: AssetInfo,
    pub min_carrier_feerate: u64,
    pub network: String,
    pub poseidon_params_sha256: String,
    pub protocol: String,
    pub spec_sha256: String,
    pub version: u32,
    pub vks: Vec<VkEntry>,
}

/// Serialise a JSON value with object keys sorted by their UTF-8 bytes and no insignificant whitespace.
/// For the ASCII keys of the manifest this equals the RFC 8785 (JCS) key order. Sorting is done here
/// explicitly so the result does not depend on serde_json's map implementation.
fn write_canonical(v: &Value, out: &mut String) {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort_by(|a, b| a.as_bytes().cmp(b.as_bytes()));
            out.push('{');
            for (i, k) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                out.push_str(&serde_json::to_string(k).expect("string serialises"));
                out.push(':');
                write_canonical(&m[k], out);
            }
            out.push('}');
        }
        Value::Array(a) => {
            out.push('[');
            for (i, x) in a.iter().enumerate() {
                if i > 0 {
                    out.push(',');
                }
                write_canonical(x, out);
            }
            out.push(']');
        }
        other => out.push_str(&serde_json::to_string(other).expect("scalar serialises")),
    }
}

fn hex32(s: &str) -> Result<[u8; 32], CoreError> {
    let v = hex::decode(s).map_err(|_| CoreError::Malformed("hex"))?;
    v.try_into()
        .map_err(|_| CoreError::Malformed("expected 32 bytes"))
}

impl Manifest {
    /// Canonical JSON: sorted keys, no whitespace (spec §9).
    pub fn canonical_json(&self) -> String {
        let v = serde_json::to_value(self).expect("manifest serialises");
        let mut out = String::new();
        write_canonical(&v, &mut out);
        out
    }

    /// Parse a manifest and require that the input is already in canonical form (so that the pinned
    /// SHA256 of the inscription content and the parsed object describe the same bytes).
    pub fn from_canonical_json(s: &str) -> Result<Self, CoreError> {
        let m: Manifest =
            serde_json::from_str(s).map_err(|_| CoreError::Malformed("manifest json"))?;
        if m.canonical_json() != s {
            return Err(CoreError::Malformed("manifest not canonical"));
        }
        Ok(m)
    }

    /// Issuer x-only key used to verify MINT signatures (spec §6.5).
    pub fn issuer_xonly(&self) -> Result<[u8; 32], CoreError> {
        hex32(&self.asset.issuer_xonly)
    }

    /// Pinned SHA256 of the proving key with this index (spec 0.7 §8.5.10).
    pub fn pk_sha256(&self, index: u8) -> Result<[u8; 32], CoreError> {
        let e = self
            .vks
            .iter()
            .find(|e| e.index == index)
            .ok_or(CoreError::Unsupported)?;
        hex32(&e.pk_sha256)
    }

    /// Pinned SHA256 of the verifying key with this index (spec §6.3 `vk_id`).
    pub fn vk_sha256(&self, index: u8) -> Result<[u8; 32], CoreError> {
        let e = self
            .vks
            .iter()
            .find(|e| e.index == index)
            .ok_or(CoreError::Unsupported)?;
        hex32(&e.vk_sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> Manifest {
        Manifest {
            activation_height: 200,
            anchor_window: 2016,
            asset: AssetInfo {
                decimals: 0,
                issuer_xonly: "11".repeat(32),
                name: "PBIT-TEST".into(),
                supply_cap: 21_000_000,
            },
            min_carrier_feerate: 1,
            network: "regtest".into(),
            poseidon_params_sha256: "22".repeat(32),
            protocol: "PBIT".into(),
            spec_sha256: "33".repeat(32),
            version: 0,
            vks: vec![VkEntry {
                index: 0,
                system: "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into(),
                vk_sha256: "44".repeat(32),
                vk_inscription: "ab".repeat(32) + "i0",
                pk_sha256: "55".repeat(32),
            }],
        }
    }

    #[test]
    fn canonical_matches_spec_shape() {
        let j = sample().canonical_json();
        assert!(j.starts_with(r#"{"activation_height":200,"anchor_window":2016,"asset":{"decimals":0,"issuer_xonly":""#));
        // vk_inscription sorts before vk_sha256 even though the struct declares them the other way round
        assert!(j.contains(&format!(r#""index":0,"pk_sha256":"{}","system":"groth16-bls12-381/arkworks-0.6/R_transfer-v0.1","vk_inscription":"#, "55".repeat(32))));
        assert!(!j.contains(' ')); // no insignificant whitespace (no value contains a space)
        assert!(!j.contains('\n'));
        assert_eq!(Manifest::from_canonical_json(&j).unwrap(), sample());
        let pretty = serde_json::to_string_pretty(&sample()).unwrap();
        assert_eq!(
            Manifest::from_canonical_json(&pretty),
            Err(CoreError::Malformed("manifest not canonical"))
        );
        assert_eq!(sample().issuer_xonly().unwrap(), [0x11; 32]);
        assert_eq!(sample().vk_sha256(0).unwrap(), [0x44; 32]);
        assert_eq!(sample().vk_sha256(1), Err(CoreError::Unsupported));
    }
}
