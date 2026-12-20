//! Genesis manifest (spec §9). Owner: B.
//!
//! Struct fields are declared in canonical key order; `canonical_json` sorts keys explicitly anyway.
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

/// The only proof system of version 0 (spec §9): `halo2_proofs` 0.4.2, IPA over Vesta, R_transfer v0.1
/// in the two-lane layout with k = 11.
pub const SYSTEM_V0: &str = "halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2";

/// One verifying key of the deployment. `vk_sha256` is the SHA256 of the pinned verifying-key text and
/// `vk_inscription` the ord id of the inscription that holds that text (spec §9).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct VkEntry {
    pub index: u8,
    pub system: String,
    pub vk_inscription: String,
    pub vk_sha256: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Manifest {
    pub activation_height: u32,
    pub anchor_window: u32,
    pub asset: AssetInfo,
    pub min_carrier_feerate: u64,
    pub network: String,
    pub poseidon_params_inscription: String,
    pub poseidon_params_sha256: String,
    pub protocol: String,
    pub spec_inscription: String,
    pub spec_sha256: String,
    pub version: u32,
    pub vks: Vec<VkEntry>,
}

/// Serialise a JSON value with object keys sorted by their bytes and no insignificant whitespace.
/// `validate` restricts the manifest to ASCII, where byte order equals the RFC 8785 (JCS) key order.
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
    if s.len() != 64 || s.bytes().any(|c| !matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return Err(CoreError::Malformed("expected 64 lowercase hex digits"));
    }
    let v = hex::decode(s).map_err(|_| CoreError::Malformed("hex"))?;
    v.try_into()
        .map_err(|_| CoreError::Malformed("expected 32 bytes"))
}

/// ord inscription id `<txid>i<index>`: 64 lowercase hex digits, `i`, a decimal u32 without leading
/// zeros. Returns the 36-byte form `txid (internal order) || u32 LE index` (spec §9).
pub fn parse_inscription_id(s: &str) -> Result<[u8; 36], CoreError> {
    let bad = || CoreError::Malformed("inscription id");
    let (txid, index) = s.split_once('i').ok_or_else(bad)?;
    let txid = hex32(txid).map_err(|_| bad())?;
    let canonical_index = !index.is_empty()
        && index.bytes().all(|c| c.is_ascii_digit())
        && (index == "0" || !index.starts_with('0'));
    if !canonical_index {
        return Err(bad());
    }
    let index: u32 = index.parse().map_err(|_| bad())?;
    let mut out = [0u8; 36];
    out[..32]
        .iter_mut()
        .zip(txid.iter().rev())
        .for_each(|(o, t)| *o = *t);
    out[32..].copy_from_slice(&index.to_le_bytes());
    Ok(out)
}

impl Manifest {
    /// Canonical JSON: sorted keys, no whitespace (spec §9).
    pub fn canonical_json(&self) -> String {
        let v = serde_json::to_value(self).expect("manifest serialises");
        let mut out = String::new();
        write_canonical(&v, &mut out);
        out
    }

    /// Parse a manifest, require that the input is already in canonical form (so that the pinned
    /// SHA256 of the inscription content and the parsed object describe the same bytes) and validate it.
    pub fn from_canonical_json(s: &str) -> Result<Self, CoreError> {
        let m: Manifest =
            serde_json::from_str(s).map_err(|_| CoreError::Malformed("manifest json"))?;
        if m.canonical_json() != s {
            return Err(CoreError::Malformed("manifest not canonical"));
        }
        m.validate()?;
        Ok(m)
    }

    /// Rules of spec §9: the fixed version-0 parameters (Δ11), ASCII text, 32-byte pins as lowercase
    /// hex, ord inscription ids for the Poseidon parameters, the spec and every VK, and a proof system
    /// this client implements (Δ12): `vks[0]` exists and every entry names `SYSTEM_V0`.
    pub fn validate(&self) -> Result<(), CoreError> {
        if self.version != 0 {
            return Err(CoreError::Malformed("only manifest version 0 is defined"));
        }
        if self.anchor_window != 2016 {
            return Err(CoreError::Malformed("anchor_window must be 2016 in v0"));
        }
        if self.min_carrier_feerate != 1 {
            return Err(CoreError::Malformed("min_carrier_feerate must be 1 in v0"));
        }
        if self.asset.decimals != 0 {
            return Err(CoreError::Malformed("decimals must be 0 in v0"));
        }
        if !(1..=1u64 << 63).contains(&self.asset.supply_cap) {
            return Err(CoreError::Malformed("supply_cap must be in 1..=2^63"));
        }
        let name = self.asset.name.as_bytes();
        if name.is_empty() || name.len() > 32 || !name.iter().all(|c| (0x20..=0x7e).contains(c)) {
            return Err(CoreError::Malformed(
                "asset name must be 1 to 32 printable ASCII characters",
            ));
        }
        if !self.canonical_json().is_ascii() {
            return Err(CoreError::Malformed("manifest must be ASCII"));
        }
        hex32(&self.asset.issuer_xonly)?;
        hex32(&self.poseidon_params_sha256)?;
        hex32(&self.spec_sha256)?;
        parse_inscription_id(&self.poseidon_params_inscription)?;
        parse_inscription_id(&self.spec_inscription)?;
        if self.vks.is_empty() {
            return Err(CoreError::Malformed("manifest without vks[0]"));
        }
        for e in &self.vks {
            if e.system != SYSTEM_V0 {
                return Err(CoreError::Malformed("unknown proof system"));
            }
            hex32(&e.vk_sha256)?;
            parse_inscription_id(&e.vk_inscription)?;
        }
        Ok(())
    }

    /// Issuer x-only key used to verify MINT signatures (spec §6.5).
    pub fn issuer_xonly(&self) -> Result<[u8; 32], CoreError> {
        hex32(&self.asset.issuer_xonly)
    }

    fn vk_entry(&self, index: u8) -> Result<&VkEntry, CoreError> {
        self.vks
            .iter()
            .find(|e| e.index == index)
            .ok_or(CoreError::Unsupported)
    }

    /// Pinned SHA256 of the verifying-key text with this index (spec §6.3 `vk_id`).
    pub fn vk_sha256(&self, index: u8) -> Result<[u8; 32], CoreError> {
        hex32(&self.vk_entry(index)?.vk_sha256)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(b: &str, i: u32) -> String {
        format!("{}i{i}", b.repeat(32))
    }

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
            poseidon_params_inscription: id("66", 0),
            poseidon_params_sha256: "22".repeat(32),
            protocol: "PBIT".into(),
            spec_inscription: id("77", 1),
            spec_sha256: "33".repeat(32),
            version: 0,
            vks: vec![VkEntry {
                index: 0,
                system: SYSTEM_V0.into(),
                vk_inscription: id("ab", 0),
                vk_sha256: "44".repeat(32),
            }],
        }
    }

    #[test]
    fn canonical_matches_spec_shape() {
        let j = sample().canonical_json();
        assert!(j.starts_with(
            r#"{"activation_height":200,"anchor_window":2016,"asset":{"decimals":0,"issuer_xonly":""#
        ));
        let expected_tail = format!(
            r#""network":"regtest","poseidon_params_inscription":"{}","poseidon_params_sha256":"{}","protocol":"PBIT","spec_inscription":"{}","spec_sha256":"{}","version":0,"vks":[{{"index":0,"system":"halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2","vk_inscription":"{}","vk_sha256":"{}"}}]}}"#,
            id("66", 0),
            "22".repeat(32),
            id("77", 1),
            "33".repeat(32),
            id("ab", 0),
            "44".repeat(32)
        );
        assert!(j.ends_with(&expected_tail), "{j}");
        assert!(!j.contains(' ') && !j.contains('\n'));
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

    #[test]
    fn required_fields_and_formats() {
        // a manifest without the Δ10 fields does not parse
        let mut v: Value = serde_json::from_str(&sample().canonical_json()).unwrap();
        v.as_object_mut().unwrap().remove("spec_inscription");
        let mut s = String::new();
        write_canonical(&v, &mut s);
        assert_eq!(
            Manifest::from_canonical_json(&s),
            Err(CoreError::Malformed("manifest json"))
        );
        // malformed inscription ids and pins are rejected
        for bad in [
            "none".to_string(),
            "ab".repeat(32),
            format!("{}i", "ab".repeat(32)),
            format!("{}i01", "ab".repeat(32)),
            format!("{}i4294967296", "ab".repeat(32)),
            format!("{}i0", "AB".repeat(32)),
        ] {
            let mut m = sample();
            m.spec_inscription = bad.clone();
            assert!(
                Manifest::from_canonical_json(&m.canonical_json()).is_err(),
                "{bad}"
            );
        }
        let mut m = sample();
        m.vks[0].vk_sha256 = "44".repeat(31);
        assert!(m.validate().is_err());
        let mut m = sample();
        m.network = "regtést".into();
        assert_eq!(
            m.validate(),
            Err(CoreError::Malformed("manifest must be ASCII"))
        );
    }

    /// Spec §9 Δ12: the proof system string is fixed, and `pk_sha256` is not a manifest field.
    #[test]
    fn only_the_v0_proof_system_is_accepted() {
        let system = "unknown proof system";
        for other in [
            "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1",
            "halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k12-lanes1",
            "halo2-ipa-vesta/halo2_proofs-0.4.3/R_transfer-v0.1/k11-lanes2",
            "",
            " halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2",
        ] {
            let mut m = sample();
            m.vks[0].system = other.into();
            assert_eq!(m.validate(), Err(CoreError::Malformed(system)), "{other}");
            assert!(Manifest::from_canonical_json(&m.canonical_json()).is_err());
        }
        // a second entry does not hide an unknown system, and `vks[0]` must exist
        let mut m = sample();
        let mut second = m.vks[0].clone();
        second.index = 1;
        m.vks.push(second);
        assert_eq!(m.validate(), Ok(()));
        m.vks[1].system = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into();
        assert_eq!(m.validate(), Err(CoreError::Malformed(system)));
        let mut m = sample();
        m.vks.clear();
        assert_eq!(
            m.validate(),
            Err(CoreError::Malformed("manifest without vks[0]"))
        );
        // a vks entry that still carries pk_sha256 is not the canonical form of any v0 manifest
        let with_pk = sample().canonical_json().replace(
            r#""index":0,"#,
            &format!(r#""index":0,"pk_sha256":"{}","#, "55".repeat(32)),
        );
        assert_eq!(
            Manifest::from_canonical_json(&with_pk),
            Err(CoreError::Malformed("manifest not canonical"))
        );
    }

    /// Spec §9 Δ11 (F URGENT 27): fixed version-0 parameters.
    #[test]
    fn fixed_v0_parameters() {
        let rejects = |f: &dyn Fn(&mut Manifest), why: &'static str| {
            let mut m = sample();
            f(&mut m);
            assert_eq!(m.validate(), Err(CoreError::Malformed(why)));
            assert!(Manifest::from_canonical_json(&m.canonical_json()).is_err());
        };
        let accepts = |f: &dyn Fn(&mut Manifest)| {
            let mut m = sample();
            f(&mut m);
            assert_eq!(m.validate(), Ok(()));
        };
        let window = "anchor_window must be 2016 in v0";
        rejects(&|m| m.anchor_window = 0, window);
        rejects(&|m| m.anchor_window = 2015, window);
        rejects(&|m| m.anchor_window = u32::MAX, window);
        let feerate = "min_carrier_feerate must be 1 in v0";
        rejects(&|m| m.min_carrier_feerate = 0, feerate);
        rejects(&|m| m.min_carrier_feerate = 2, feerate);
        rejects(&|m| m.asset.decimals = 8, "decimals must be 0 in v0");
        rejects(&|m| m.asset.decimals = 255, "decimals must be 0 in v0");
        let cap = "supply_cap must be in 1..=2^63";
        rejects(&|m| m.asset.supply_cap = 0, cap);
        rejects(&|m| m.asset.supply_cap = (1 << 63) + 1, cap);
        rejects(&|m| m.asset.supply_cap = u64::MAX, cap);
        accepts(&|m| m.asset.supply_cap = 1);
        accepts(&|m| m.asset.supply_cap = 1 << 63);
        let name = "asset name must be 1 to 32 printable ASCII characters";
        rejects(&|m| m.asset.name = String::new(), name);
        rejects(&|m| m.asset.name = "N".repeat(33), name);
        rejects(&|m| m.asset.name = "PBIT\nTEST".into(), name);
        rejects(&|m| m.asset.name = "PBIT\u{7f}".into(), name);
        rejects(&|m| m.asset.name = "PBIT\u{0}".into(), name);
        rejects(&|m| m.asset.name = "PBIT-TÉST".into(), name);
        accepts(&|m| m.asset.name = "N".repeat(32));
        accepts(&|m| m.asset.name = " ".into());
        accepts(&|m| m.asset.name = "~\"\\ !".into());
        rejects(&|m| m.version = 1, "only manifest version 0 is defined");
    }

    #[test]
    fn inscription_id_bytes() {
        let txid = format!("{}{}", "00".repeat(31), "01");
        let b = parse_inscription_id(&format!("{txid}i7")).unwrap();
        assert_eq!(b[0], 0x01, "txid in internal byte order");
        assert_eq!(&b[1..32], &[0u8; 31]);
        assert_eq!(&b[32..], &7u32.to_le_bytes());
        assert!(parse_inscription_id(&format!("{txid}i4294967295")).is_ok());
    }
}
