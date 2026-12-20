//! Poseidon instances H_tag (spec §2.1). Owner: D.
//!
//! Permutation: `P128Pow5T3` of `halo2_poseidon` 0.2.1 on the Pallas base field (width 3, rate 2, S-box
//! x^5, R_F = 8, R_P = 56), the instance used by Zcash Orchard. No constants are generated here.
//!
//! Sponge: the state starts as (0, 0, tag); the inputs, zero-padded to an even count, are added two at a
//! time to state[0] and state[1], each pair followed by one permutation; the output is state[0].
//! The tags are below 2^64, so they never equal the capacity values L·2^64 of Orchard's fixed-length
//! domains. The circuit gadget (pbit-circuit) runs the same `Spec`.
use crate::Fr;
use ff::{Field, PrimeField};
use halo2_poseidon::{P128Pow5T3, Spec};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u64)]
pub enum Tag {
    Ak = 1,
    Nk = 2,
    Own = 3,
    Cm = 4,
    Nf = 5,
    Rho = 6,
    Mt = 7,
    Asset = 8,
}

impl Tag {
    /// Number of inputs n (spec §2.1 table). The sponge runs ceil(n / 2) permutations.
    pub const fn arity(self) -> usize {
        match self {
            Tag::Ak | Tag::Nk | Tag::Asset => 1,
            Tag::Own | Tag::Nf | Tag::Mt => 2,
            Tag::Rho => 3,
            Tag::Cm => 5,
        }
    }
}

const WIDTH: usize = 3;
const RATE: usize = 2;

fn permute(state: [Fr; WIDTH]) -> [Fr; WIDTH] {
    <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::try_permute(state)
        .expect("P128Pow5T3 has precomputed constants")
}

fn sponge(capacity: Fr, inputs: &[Fr]) -> Fr {
    let mut state = [Fr::ZERO, Fr::ZERO, capacity];
    for pair in inputs.chunks(RATE) {
        for (word, x) in state.iter_mut().zip(pair) {
            *word += x;
        }
        state = permute(state);
    }
    state[0]
}

/// H_tag(inputs); inputs.len() must match the tag's arity (spec §2.1 table).
pub fn hash(tag: Tag, inputs: &[Fr]) -> Fr {
    assert_eq!(
        inputs.len(),
        tag.arity(),
        "H_tag arity mismatch for {tag:?}"
    );
    sponge(Fr::from(tag as u64), inputs)
}

/// "0x" followed by the 64 hexadecimal digits of the canonical integer, most significant first.
fn hex_be(x: &Fr) -> String {
    let mut be = x.to_repr();
    be.reverse();
    format!("0x{}", hex::encode(be))
}

/// The text of params/poseidon-pallas-p128pow5t3-v0.json: the round constants and the MDS matrix that
/// `halo2_poseidon` 0.2.1 defines for `P128Pow5T3` on the Pallas base field, with the sponge rules of
/// spec §2.1. The SHA256 of this text is the manifest's `poseidon_params_sha256`.
pub fn export_params_json() -> String {
    let (round_constants, mds, _) = <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::constants();
    let rows = |m: &[[Fr; WIDTH]]| -> Vec<Vec<String>> {
        m.iter()
            .map(|row| row.iter().map(hex_be).collect())
            .collect()
    };
    // Keys are written in sorted order, so the text is the same with or without serde_json's
    // `preserve_order` feature.
    let v = serde_json::json!({
        "alpha": 5,
        "capacity": WIDTH - RATE,
        "element_encoding": "0x-prefixed big-endian hexadecimal integer, 64 digits, canonical (< field_modulus)",
        "field": "Pallas base field (scalar field of Vesta)",
        "field_modulus": Fr::MODULUS,
        "full_rounds": <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::full_rounds(),
        "mds": rows(&mds),
        "name": "pbit-poseidon-pallas-p128pow5t3-v0",
        "partial_rounds": <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::partial_rounds(),
        "permutation": "R_F/2 full rounds, R_P partial rounds, R_F/2 full rounds; each round, in order: add round_constants[round][i] to state[i]; apply x^alpha to every state element in a full round, to state[0] only in a partial round; multiply by mds (new[i] = sum_j mds[i][j]*state[j])",
        "rate": RATE,
        "round_constants": rows(&round_constants),
        "source": "halo2_poseidon 0.2.1, P128Pow5T3 for the Pallas base field (Spec::constants), exported without change",
        "sponge": "H_tag(x_1..x_n): state = (0, 0, tag); pad the inputs with zeros to an even count; for each pair (a, b): state[0] += a, state[1] += b, apply the permutation; output state[0]",
        "tags": {"AK": 1, "ASSET": 8, "CM": 4, "MT": 7, "NF": 5, "NK": 2, "OWN": 3, "RHO": 6},
        "width": WIDTH,
    });
    serde_json::to_string_pretty(&v).expect("serializable") + "\n"
}

#[cfg(test)]
mod tests {
    use super::*;
    use halo2_poseidon::{ConstantLength, Hash, Mds};
    use sha2::{Digest, Sha256};

    const PARAMS_FILE: &str = "params/poseidon-pallas-p128pow5t3-v0.json";

    #[test]
    fn arity_and_domain_separation() {
        let x = Fr::from(42u64);
        // same input, different tags -> different outputs (tag in capacity)
        assert_ne!(hash(Tag::Ak, &[x]), hash(Tag::Nk, &[x]));
        assert_ne!(hash(Tag::Ak, &[x]), hash(Tag::Asset, &[x]));
        assert_ne!(hash(Tag::Own, &[x, x]), hash(Tag::Mt, &[x, x]));
        assert_ne!(hash(Tag::Own, &[x, x]), hash(Tag::Nf, &[x, x]));
        // deterministic
        assert_eq!(hash(Tag::Cm, &[x; 5]), hash(Tag::Cm, &[x; 5]));
    }

    #[test]
    #[should_panic(expected = "arity mismatch")]
    fn wrong_arity_panics() {
        let _ = hash(Tag::Cm, &[Fr::from(1u64)]);
    }

    /// With the capacity element of Orchard's `ConstantLength<L>` domain (L·2^64) the sponge is the
    /// library hash, for an even and for an odd (zero-padded) input count.
    #[test]
    fn sponge_matches_library_constant_length() {
        let (a, b, c) = (Fr::from(12345u64), Fr::from(678u64), -Fr::from(9u64));
        assert_eq!(
            sponge(Fr::from_u128(2u128 << 64), &[a, b]),
            Hash::<Fr, P128Pow5T3, ConstantLength<2>, WIDTH, RATE>::init().hash([a, b])
        );
        assert_eq!(
            sponge(Fr::from_u128(5u128 << 64), &[a, b, c, a, b]),
            Hash::<Fr, P128Pow5T3, ConstantLength<5>, WIDTH, RATE>::init().hash([a, b, c, a, b])
        );
        assert_eq!(
            sponge(Fr::from_u128(1u128 << 64), &[c]),
            Hash::<Fr, P128Pow5T3, ConstantLength<1>, WIDTH, RATE>::init().hash([c])
        );
    }

    fn parse(v: &serde_json::Value) -> Fr {
        let s = v.as_str().expect("hex string");
        let mut le: [u8; 32] = hex::decode(&s[2..]).unwrap().try_into().unwrap();
        le.reverse();
        crate::field::fr_from_le_canonical(&le).expect("canonical element")
    }

    /// Independent re-implementation of H_tag from the exported file alone: the constants, the round
    /// order of spec §8.5.8 and the sponge of spec §2.1.
    #[test]
    fn manual_permutation_from_exported_params_matches_hash() {
        let params: serde_json::Value = serde_json::from_str(&export_params_json()).unwrap();
        let matrix = |k: &str| -> Vec<Vec<Fr>> {
            params[k]
                .as_array()
                .unwrap()
                .iter()
                .map(|row| row.as_array().unwrap().iter().map(parse).collect())
                .collect()
        };
        let (rc, mds) = (matrix("round_constants"), matrix("mds"));
        let (rf, rp) = (
            params["full_rounds"].as_u64().unwrap() as usize,
            params["partial_rounds"].as_u64().unwrap() as usize,
        );
        assert_eq!((rf, rp, rc.len(), mds.len()), (8, 56, 64, 3));
        let permute_manual = |s: &mut Vec<Fr>| {
            for (r, constants) in rc.iter().enumerate() {
                for (e, c) in s.iter_mut().zip(constants) {
                    *e += c;
                }
                if r < rf / 2 || r >= rf / 2 + rp {
                    for e in s.iter_mut() {
                        *e = e.pow([5u64]);
                    }
                } else {
                    s[0] = s[0].pow([5u64]);
                }
                let old = s.clone();
                for (i, e) in s.iter_mut().enumerate() {
                    *e = (0..3).map(|j| mds[i][j] * old[j]).sum();
                }
            }
        };
        let tags = [
            (Tag::Ak, "AK"),
            (Tag::Nk, "NK"),
            (Tag::Own, "OWN"),
            (Tag::Cm, "CM"),
            (Tag::Nf, "NF"),
            (Tag::Rho, "RHO"),
            (Tag::Mt, "MT"),
            (Tag::Asset, "ASSET"),
        ];
        for (tag, name) in tags {
            assert_eq!(params["tags"][name].as_u64().unwrap(), tag as u64);
            let xs: Vec<Fr> = (0..tag.arity())
                .map(|i| -Fr::from(1000 + i as u64))
                .collect();
            let mut padded = xs.clone();
            padded.resize(xs.len().div_ceil(2) * 2, Fr::ZERO);
            let mut s = vec![Fr::ZERO, Fr::ZERO, Fr::from(tag as u64)];
            for pair in padded.chunks(2) {
                s[0] += pair[0];
                s[1] += pair[1];
                permute_manual(&mut s);
            }
            assert_eq!(s[0], hash(tag, &xs), "{tag:?}");
        }
    }

    /// First round constant and MDS entry as printed in the `halo2_poseidon` source (fp.rs), and the
    /// modulus of spec §1: the export carries the library values unchanged.
    #[test]
    fn exported_values_are_the_library_constants() {
        let j: serde_json::Value = serde_json::from_str(&export_params_json()).unwrap();
        assert_eq!(
            j["field_modulus"],
            "0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001"
        );
        assert_eq!(
            j["round_constants"][0][0],
            "0x360d7470611e473d353f628f76d110f34e71162f31003b7057538c2596426303"
        );
        let (rc, mds, _) = <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::constants();
        assert_eq!(parse(&j["round_constants"][63][2]), rc[63][2]);
        assert_eq!(parse(&j["mds"][2][1]), mds[2][1]);
    }

    /// The hard-coded library tables equal what the library's own Grain LFSR generator derives for
    /// (width 3, R_F = 8, R_P = 56) with the first MDS candidate. This is not the independent
    /// regeneration that spec §2.1 asks of F: generator and tables come from the same crate.
    #[test]
    fn library_constants_match_the_library_generator() {
        #[derive(Debug)]
        struct Generated;
        impl Spec<Fr, WIDTH, RATE> for Generated {
            fn full_rounds() -> usize {
                8
            }
            fn partial_rounds() -> usize {
                56
            }
            fn sbox(val: Fr) -> Fr {
                val.pow([5u64])
            }
            fn secure_mds() -> usize {
                0
            }
            fn constants() -> (Vec<[Fr; WIDTH]>, Mds<Fr, WIDTH>, Mds<Fr, WIDTH>) {
                halo2_poseidon::generate_constants::<Fr, Self, WIDTH, RATE>()
            }
        }
        let (rc, mds, mds_inv) = Generated::constants();
        let (lib_rc, lib_mds, lib_mds_inv) = <P128Pow5T3 as Spec<Fr, WIDTH, RATE>>::constants();
        assert_eq!(rc, lib_rc);
        assert_eq!(mds, lib_mds);
        assert_eq!(mds_inv, lib_mds_inv);
    }

    /// The file under params/ is exactly `export_params_json()`. PBIT_WRITE_VECTORS=1 rewrites it.
    #[test]
    fn params_file_is_the_export() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(PARAMS_FILE);
        let text = export_params_json();
        if std::env::var("PBIT_WRITE_VECTORS").is_ok() {
            std::fs::write(&path, &text).unwrap();
        }
        let on_disk = std::fs::read(&path)
            .unwrap_or_else(|_| panic!("{PARAMS_FILE} missing (run with PBIT_WRITE_VECTORS=1)"));
        assert_eq!(
            on_disk,
            text.as_bytes(),
            "{PARAMS_FILE} differs from the export"
        );
        println!(
            "{PARAMS_FILE}: {} bytes, sha256 {}",
            on_disk.len(),
            hex::encode(Sha256::digest(&on_disk))
        );
    }
}
