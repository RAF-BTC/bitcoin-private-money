//! In-circuit Poseidon H_tag. The parameters are parsed from `pbit_core::poseidon::export_params_json()`,
//! i.e. the circuit consumes exactly the parameter set that is exported to params/ and pinned in the
//! manifest; there is no second copy of the constants in this crate.
use ark_bls12_381::Fr;
use ark_crypto_primitives::sponge::{
    constraints::CryptographicSpongeVar,
    poseidon::{constraints::PoseidonSpongeVar, PoseidonConfig},
};
use ark_r1cs_std::fields::fp::FpVar;
use ark_relations::gr1cs::{ConstraintSystemRef, SynthesisError};
use pbit_core::poseidon::Tag;
use std::{str::FromStr, sync::OnceLock};

fn parse(v: &serde_json::Value) -> Fr {
    Fr::from_str(v.as_str().expect("decimal string")).expect("field element")
}

/// Configs indexed by rate n - 1 (n = number of inputs, 1..=5).
pub(crate) fn configs() -> &'static Vec<PoseidonConfig<Fr>> {
    static CFG: OnceLock<Vec<PoseidonConfig<Fr>>> = OnceLock::new();
    CFG.get_or_init(|| {
        let j: serde_json::Value =
            serde_json::from_str(&pbit_core::poseidon::export_params_json()).expect("params json");
        j["widths"]
            .as_array()
            .expect("widths")
            .iter()
            .map(|w| {
                let mat = |k: &str| -> Vec<Vec<Fr>> {
                    w[k].as_array()
                        .expect("matrix")
                        .iter()
                        .map(|row| row.as_array().expect("row").iter().map(parse).collect())
                        .collect()
                };
                PoseidonConfig::new(
                    w["full_rounds"].as_u64().expect("rf") as usize,
                    w["partial_rounds"].as_u64().expect("rp") as usize,
                    w["alpha"].as_u64().expect("alpha"),
                    mat("mds"),
                    mat("ark"),
                    w["rate"].as_u64().expect("rate") as usize,
                    w["capacity"].as_u64().expect("capacity") as usize,
                )
            })
            .collect()
    })
}

/// Gadget for H_tag: tag in the capacity element, one permutation, output state[1].
pub(crate) fn h(
    cs: &ConstraintSystemRef<Fr>,
    tag: Tag,
    xs: &[FpVar<Fr>],
) -> Result<FpVar<Fr>, SynthesisError> {
    assert_eq!(xs.len(), tag.arity(), "H_tag arity mismatch for {tag:?}");
    let cfg = &configs()[xs.len() - 1];
    assert_eq!(cfg.rate, xs.len());
    let mut s = PoseidonSpongeVar::new(cs.clone(), cfg);
    s.state[0] = FpVar::Constant(Fr::from(tag as u64));
    s.absorb(&xs.to_vec())?;
    Ok(s.squeeze_field_elements(1)?[0].clone())
}
