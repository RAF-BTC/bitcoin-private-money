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
    pub source_inscription: String,
    pub source_sha256: String,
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
    /// hex, ord inscription ids for the Poseidon parameters, the source archive, the spec and the VK,
    /// exactly one `vks` entry with `index` 0 (Δ13), and a proof system this client implements (Δ12).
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
        hex32(&self.source_sha256)?;
        hex32(&self.spec_sha256)?;
        parse_inscription_id(&self.poseidon_params_inscription)?;
        parse_inscription_id(&self.source_inscription)?;
        parse_inscription_id(&self.spec_inscription)?;
        let [vk] = self.vks.as_slice() else {
            return Err(CoreError::Malformed("vks must have exactly one entry"));
        };
        if vk.index != 0 {
            return Err(CoreError::Malformed("vks[0].index must be 0"));
        }
        if vk.system != SYSTEM_V0 {
            return Err(CoreError::Malformed("unknown proof system"));
        }
        hex32(&vk.vk_sha256)?;
        parse_inscription_id(&vk.vk_inscription)?;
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
            source_inscription: id("88", 2),
            source_sha256: "55".repeat(32),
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

    /// The whole canonical text, keys in the normative order of spec §9 (Δ13).
    #[test]
    fn canonical_matches_spec_shape() {
        let j = sample().canonical_json();
        let expected = format!(
            concat!(
                r#"{{"activation_height":200,"anchor_window":2016,"#,
                r#""asset":{{"decimals":0,"issuer_xonly":"{}","name":"PBIT-TEST","supply_cap":21000000}},"#,
                r#""min_carrier_feerate":1,"network":"regtest","#,
                r#""poseidon_params_inscription":"{}","poseidon_params_sha256":"{}","protocol":"PBIT","#,
                r#""source_inscription":"{}","source_sha256":"{}","#,
                r#""spec_inscription":"{}","spec_sha256":"{}","version":0,"#,
                r#""vks":[{{"index":0,"system":"halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2","#,
                r#""vk_inscription":"{}","vk_sha256":"{}"}}]}}"#
            ),
            "11".repeat(32),
            id("66", 0),
            "22".repeat(32),
            id("88", 2),
            "55".repeat(32),
            id("77", 1),
            "33".repeat(32),
            id("ab", 0),
            "44".repeat(32)
        );
        assert_eq!(j, expected);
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
        // a manifest without one of the Δ10 or Δ13 fields does not parse
        for field in [
            "poseidon_params_inscription",
            "spec_inscription",
            "source_inscription",
            "source_sha256",
        ] {
            let mut v: Value = serde_json::from_str(&sample().canonical_json()).unwrap();
            v.as_object_mut().unwrap().remove(field);
            let mut s = String::new();
            write_canonical(&v, &mut s);
            assert_eq!(
                Manifest::from_canonical_json(&s),
                Err(CoreError::Malformed("manifest json")),
                "{field}"
            );
        }
        // malformed inscription ids and pins are rejected
        let fields: [fn(&mut Manifest) -> &mut String; 4] = [
            |m| &mut m.poseidon_params_inscription,
            |m| &mut m.source_inscription,
            |m| &mut m.spec_inscription,
            |m| &mut m.vks[0].vk_inscription,
        ];
        for field in fields {
            for bad in [
                "none".to_string(),
                "ab".repeat(32),
                format!("{}i", "ab".repeat(32)),
                format!("{}i01", "ab".repeat(32)),
                format!("{}i4294967296", "ab".repeat(32)),
                format!("{}i0", "AB".repeat(32)),
            ] {
                let mut m = sample();
                *field(&mut m) = bad.clone();
                assert!(
                    Manifest::from_canonical_json(&m.canonical_json()).is_err(),
                    "{bad}"
                );
            }
        }
        let pins: [fn(&mut Manifest) -> &mut String; 5] = [
            |m| &mut m.asset.issuer_xonly,
            |m| &mut m.poseidon_params_sha256,
            |m| &mut m.source_sha256,
            |m| &mut m.spec_sha256,
            |m| &mut m.vks[0].vk_sha256,
        ];
        for pin in pins {
            for bad in [
                "44".repeat(31),
                "44".repeat(33),
                "4G".repeat(32),
                "AB".repeat(32),
            ] {
                let mut m = sample();
                *pin(&mut m) = bad.clone();
                assert!(m.validate().is_err(), "{bad}");
            }
        }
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

    /// Spec §9 Δ13 (D U14): `vks` has exactly one entry, and its `index` is 0.
    #[test]
    fn vks_has_exactly_one_entry_with_index_0() {
        let rejects = |m: &Manifest, why: &'static str| {
            assert_eq!(m.validate(), Err(CoreError::Malformed(why)));
            assert!(Manifest::from_canonical_json(&m.canonical_json()).is_err());
        };
        let one = "vks must have exactly one entry";
        let mut m = sample();
        m.vks.clear();
        rejects(&m, one);
        // a second entry is refused whatever it holds: a copy, another index, another system
        let mut m = sample();
        m.vks.push(m.vks[0].clone());
        rejects(&m, one);
        m.vks[1].index = 1;
        rejects(&m, one);
        m.vks[1].system = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into();
        rejects(&m, one);
        for index in [1, 2, 255] {
            let mut m = sample();
            m.vks[0].index = index;
            rejects(&m, "vks[0].index must be 0");
        }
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
