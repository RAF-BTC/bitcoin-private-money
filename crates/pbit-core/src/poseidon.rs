//! Poseidon instances H_tag (spec §2.1): tag in the capacity element, one permutation, output state[1].
//! Owner: D. Parameters MUST equal those used by the circuit gadget (pbit-circuit).
//!
//! Parameters: width t = n + 1, x^5 S-box, R_F = 8, R_P = {t=2: 56, 3: 57, 4: 56, 5: 60, 6: 60}; round
//! constants and MDS from `ark_crypto_primitives::sponge::poseidon::find_poseidon_ark_and_mds` (Grain
//! LFSR, field_size 255, skip_matrices 0). The MDS security tests of the reference script are NOT
//! applied by that function (spec §2.1 open obligation, owner F).
use crate::Fr;
use ark_crypto_primitives::sponge::{
    poseidon::{find_poseidon_ark_and_mds, PoseidonConfig, PoseidonSponge},
    CryptographicSponge,
};
use ark_ff::PrimeField;
use std::sync::OnceLock;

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
    /// Number of inputs n (spec §2.1 table); the permutation width is n + 1.
    pub const fn arity(self) -> usize {
        match self {
            Tag::Ak | Tag::Nk | Tag::Asset => 1,
            Tag::Own | Tag::Nf | Tag::Mt => 2,
            Tag::Rho => 3,
            Tag::Cm => 5,
        }
    }
}

const FULL_ROUNDS: usize = 8;
const ALPHA: u64 = 5;
const WIDTHS: [usize; 5] = [2, 3, 4, 5, 6];

fn partial_rounds(t: usize) -> usize {
    match t {
        2 => 56,
        3 => 57,
        4 => 56,
        5 => 60,
        6 => 60,
        _ => unreachable!("width outside 2..=6"),
    }
}

/// Configs indexed by rate n (= width - 1), n in 1..=5.
fn configs() -> &'static [PoseidonConfig<Fr>; 5] {
    static CFG: OnceLock<[PoseidonConfig<Fr>; 5]> = OnceLock::new();
    CFG.get_or_init(|| {
        WIDTHS.map(|t| {
            let n = t - 1;
            let rp = partial_rounds(t);
            let (ark, mds) = find_poseidon_ark_and_mds::<Fr>(
                Fr::MODULUS_BIT_SIZE as u64,
                n,
                FULL_ROUNDS as u64,
                rp as u64,
                0,
            );
            PoseidonConfig::new(FULL_ROUNDS, rp, ALPHA, mds, ark, n, 1)
        })
    })
}

/// H_tag(inputs); inputs.len() must match the tag's arity (spec §2.1 table).
pub fn hash(tag: Tag, inputs: &[Fr]) -> Fr {
    assert_eq!(
        inputs.len(),
        tag.arity(),
        "H_tag arity mismatch for {tag:?}"
    );
    let mut sponge = PoseidonSponge::new(&configs()[inputs.len() - 1]);
    sponge.state[0] = Fr::from(tag as u64);
    // rate == n: the inputs fill the rate without a permutation; squeezing applies exactly one.
    sponge.absorb(&inputs.to_vec());
    sponge.squeeze_field_elements::<Fr>(1)[0]
}

fn dec(x: &Fr) -> String {
    x.into_bigint().to_string()
}

/// JSON export of all round constants and MDS matrices for widths 2..=6 (params/poseidon-bls12-381-v0.json).
/// Field elements are decimal strings of the canonical integer. Output is deterministic (sorted keys).
pub fn export_params_json() -> String {
    let widths: Vec<serde_json::Value> = WIDTHS.iter().map(|&t| {
        let c = &configs()[t - 2];
        serde_json::json!({
            "width": t,
            "rate": c.rate,
            "capacity": c.capacity,
            "full_rounds": c.full_rounds,
            "partial_rounds": c.partial_rounds,
            "alpha": c.alpha,
            "ark": c.ark.iter().map(|row| row.iter().map(dec).collect::<Vec<_>>()).collect::<Vec<_>>(),
            "mds": c.mds.iter().map(|row| row.iter().map(dec).collect::<Vec<_>>()).collect::<Vec<_>>(),
        })
    }).collect();
    let v = serde_json::json!({
        "name": "pbit-poseidon-bls12-381-v0",
        "field_modulus": Fr::MODULUS.to_string(),
        "field_bits": Fr::MODULUS_BIT_SIZE,
        "generator": "ark-crypto-primitives 0.6.1 find_poseidon_ark_and_mds(prime_bits=255, rate=t-1, full_rounds=8, partial_rounds=R_P(t), skip_matrices=0)",
        "mds_security_tests_applied": false,
        "permutation": "state = (tag, x_1..x_n); R_F/2 full rounds, R_P partial rounds (S-box on state[0]), R_F/2 full rounds; each round: add ark[round], S-box x^alpha, multiply by mds (new_i = sum_j mds[i][j]*state[j]); output state[1]",
        "tags": {"AK": 1, "NK": 2, "OWN": 3, "CM": 4, "NF": 5, "RHO": 6, "MT": 7, "ASSET": 8},
        "widths": widths,
    });
    serde_json::to_string_pretty(&v).expect("serializable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::Field;

    #[test]
    fn arity_and_domain_separation() {
        let x = Fr::from(42u64);
        // same input, different tags -> different outputs (tag in capacity)
        assert_ne!(hash(Tag::Ak, &[x]), hash(Tag::Nk, &[x]));
        assert_ne!(hash(Tag::Own, &[x, x]), hash(Tag::Mt, &[x, x]));
        // deterministic
        assert_eq!(hash(Tag::Cm, &[x; 5]), hash(Tag::Cm, &[x; 5]));
    }

    #[test]
    #[should_panic(expected = "arity mismatch")]
    fn wrong_arity_panics() {
        let _ = hash(Tag::Cm, &[Fr::from(1u64)]);
    }

    #[test]
    fn manual_permutation_matches_sponge() {
        // independent re-implementation of the permutation from the exported parameters
        for tag in [Tag::Ak, Tag::Own, Tag::Rho, Tag::Cm] {
            let n = tag.arity();
            let c = &configs()[n - 1];
            let xs: Vec<Fr> = (0..n).map(|i| Fr::from(1000 + i as u64)).collect();
            let mut s = vec![Fr::from(tag as u64)];
            s.extend_from_slice(&xs);
            let rounds = c.full_rounds + c.partial_rounds;
            for r in 0..rounds {
                for (i, e) in s.iter_mut().enumerate() {
                    *e += c.ark[r][i];
                }
                let full = r < c.full_rounds / 2 || r >= c.full_rounds / 2 + c.partial_rounds;
                if full {
                    for e in s.iter_mut() {
                        *e = e.pow([ALPHA]);
                    }
                } else {
                    s[0] = s[0].pow([ALPHA]);
                }
                let old = s.clone();
                for i in 0..s.len() {
                    s[i] = (0..old.len()).map(|j| c.mds[i][j] * old[j]).sum();
                }
            }
            assert_eq!(s[1], hash(tag, &xs), "{tag:?}");
        }
    }

    #[test]
    fn params_json_modulus() {
        let j: serde_json::Value = serde_json::from_str(&export_params_json()).unwrap();
        assert_eq!(
            j["field_modulus"].as_str().unwrap(),
            Fr::MODULUS.to_string()
        );
        assert_eq!(j["widths"].as_array().unwrap().len(), 5);
    }
}
