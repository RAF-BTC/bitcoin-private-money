//! pbit-circuit — R_transfer v0.1 (spec/PBIT-v0.md §5) with Groth16 over BLS12-381. Owner: D.
//!
//! INSECURE BY CONSTRUCTION: `setup_insecure_single_party` derives all toxic waste from a 32-byte seed
//! held by one party. Anyone who knows the seed can forge proofs. Regtest prototype only.
//!
//! Proof bytes: arkworks compressed (A: G1 48, B: G2 96, C: G1 48) = 192 bytes (spec §6.2).
//! VK bytes: arkworks canonical compressed serialization; `vk_id = SHA256(vk_to_bytes(vk))` (spec §6.3).
mod circuit;
mod gadget;

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::Zero;
use ark_groth16::{Groth16, Proof};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ark_snark::SNARK;
use circuit::{TransferCircuit, N_PUBLIC};
use pbit_core::merkle::{root_from_path, MerklePath};
use pbit_core::note::{rho_out, Note};
use pbit_core::poseidon::{hash, Tag};
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};
use std::path::Path;

pub use ark_groth16::{ProvingKey, VerifyingKey};

pub struct InputWitness {
    pub v: u64,
    pub rho: Fr,
    pub rcm: Fr,
    pub path: MerklePath,
}
pub struct OutputWitness {
    pub owner: Fr,
    pub v: u64,
    pub rcm: Fr,
}
pub struct TransferWitness {
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 3],
}
pub struct Keys {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

/// INSECURE: prototype only. Deterministic in `seed` (ChaCha12 `StdRng::from_seed`).
pub fn setup_insecure_single_party(seed: [u8; 32]) -> Keys {
    let mut rng = StdRng::from_seed(seed);
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(TransferCircuit::blank(), &mut rng)
        .expect("setup of a well-formed circuit");
    Keys { pk, vk }
}

/// Number of R1CS constraints of R_transfer v0.1 (for measurements).
pub fn num_constraints() -> usize {
    let cs = ConstraintSystem::<Fr>::new_ref();
    TransferCircuit::blank()
        .generate_constraints(cs.clone())
        .expect("synthesis");
    cs.finalize();
    cs.num_constraints()
}

/// Native check of the relation with the pbit-core primitives (same functions the wallet and the
/// ledger use). Returns a precise error before any proving work.
fn native_check(public: &[Fr; N_PUBLIC], w: &TransferWitness) -> anyhow::Result<()> {
    let ak = hash(Tag::Ak, &[w.ask]);
    let nk = hash(Tag::Nk, &[w.nsk]);
    let a_pk = hash(Tag::Own, &[ak, nk]);
    for i in 0..2 {
        let n = Note {
            owner: a_pk,
            v: w.inputs[i].v,
            asset: w.asset,
            rho: w.inputs[i].rho,
            rcm: w.inputs[i].rcm,
        };
        let cm = n.cm();
        if w.inputs[i].v != 0 {
            anyhow::ensure!(
                root_from_path(&cm, &w.inputs[i].path) == public[0],
                "input {i}: Merkle path does not reach the anchor"
            );
        }
        anyhow::ensure!(
            n.nullifier(&nk) == public[1 + i],
            "input {i}: nullifier mismatch"
        );
    }
    anyhow::ensure!(public[1] != public[2], "C13: nf_0 == nf_1");
    for j in 0..3 {
        let o = &w.outputs[j];
        let n = Note {
            owner: o.owner,
            v: o.v,
            asset: w.asset,
            rho: rho_out(&public[1], &public[2], j as u8),
            rcm: o.rcm,
        };
        anyhow::ensure!(n.cm() == public[3 + j], "output {j}: commitment mismatch");
    }
    Ok(())
}

/// Prove. Fails (without producing a proof) if the witness does not satisfy every constraint.
pub fn prove(
    pk: &ProvingKey<Bls12_381>,
    public: &[Fr; 10],
    w: &TransferWitness,
) -> anyhow::Result<[u8; 192]> {
    native_check(public, w)?;
    let c = TransferCircuit::from_witness(public, w);
    let cs = ConstraintSystem::<Fr>::new_ref();
    c.clone().generate_constraints(cs.clone())?;
    if !cs.is_satisfied()? {
        anyhow::bail!("unsatisfied constraint: {:?}", cs.which_is_unsatisfied()?);
    }
    let proof = Groth16::<Bls12_381>::prove(pk, c, &mut rand::thread_rng())?;
    let mut out = [0u8; 192];
    proof.serialize_compressed(&mut out[..])?;
    Ok(out)
}

/// Strict proof decoding: on-curve and prime-order-subgroup checks (Validate::Yes) and no point at infinity.
fn proof_from_bytes(b: &[u8; 192]) -> Option<Proof<Bls12_381>> {
    let p = Proof::<Bls12_381>::deserialize_with_mode(&b[..], Compress::Yes, Validate::Yes).ok()?;
    if p.a.is_zero() || p.b.is_zero() || p.c.is_zero() {
        return None;
    }
    Some(p)
}

/// Random-linear-combination check over n proofs (n = 1 with r = 1 is plain Groth16 verification):
/// prod_i e(r_i A_i, B_i) * e(-(sum r_i) alpha, beta) * e(-acc, gamma) * e(-sum r_i C_i, delta) == 1,
/// acc = MSM(IC, (sum r_i, sum_i r_i x_i,1, ..)).
fn check(vk: &VerifyingKey<Bls12_381>, items: &[(&[Fr; 10], Proof<Bls12_381>)], rs: &[Fr]) -> bool {
    if vk.gamma_abc_g1.len() != N_PUBLIC + 1 {
        return false;
    }
    let mut agg = vec![Fr::zero(); N_PUBLIC + 1];
    let mut rsum = Fr::zero();
    for ((x, _), r) in items.iter().zip(rs) {
        rsum += r;
        agg[0] += r;
        for j in 0..N_PUBLIC {
            agg[j + 1] += *r * x[j];
        }
    }
    let acc = G1Projective::msm(&vk.gamma_abc_g1, &agg).expect("lengths match");
    let cs: Vec<G1Affine> = items.iter().map(|(_, p)| p.c).collect();
    let csum = G1Projective::msm(&cs, rs).expect("lengths match");
    let mut g1: Vec<G1Affine> = items
        .iter()
        .zip(rs)
        .map(|((_, p), r)| (p.a * r).into_affine())
        .collect();
    let mut g2: Vec<G2Affine> = items.iter().map(|(_, p)| p.b).collect();
    g1.push((-(vk.alpha_g1 * rsum)).into_affine());
    g2.push(vk.beta_g2);
    g1.push((-acc).into_affine());
    g2.push(vk.gamma_g2);
    g1.push((-csum).into_affine());
    g2.push(vk.delta_g2);
    Bls12_381::multi_pairing(g1, g2).is_zero()
}

/// Verify one proof; subgroup checks included (spec §6.2, V2).
pub fn verify(vk: &VerifyingKey<Bls12_381>, public: &[Fr; 10], proof: &[u8; 192]) -> bool {
    match proof_from_bytes(proof) {
        Some(p) => check(vk, &[(public, p)], &[Fr::from(1u64)]),
        None => false,
    }
}

/// Deterministic batch weight (spec 0.5 §8.2 point 3):
/// r_i = 1 + (int_BE(SHA256("PBIT/v0/batch" || vk_id || txid || u32_le(i) || x_i || proof_i)) mod (2^128 - 1)),
/// x_i = the 10 public inputs as 32-byte LE canonical encodings, proof_i = the 192 proof bytes.
/// r_i is in [1, 2^128 - 1], never 0.
pub fn batch_weight(
    vk_id: &[u8; 32],
    txid: &[u8; 32],
    i: u32,
    x: &[Fr; 10],
    proof: &[u8; 192],
) -> u128 {
    let mut h = Sha256::new();
    h.update(b"PBIT/v0/batch");
    h.update(vk_id);
    h.update(txid);
    h.update(i.to_le_bytes());
    for e in x {
        h.update(pbit_core::field::fr_to_le(e));
    }
    h.update(proof);
    let d: [u8; 32] = h.finalize().into();
    1 + mod_2_128_minus_1(&d)
}

/// int_BE(d) mod (2^128 - 1), using 2^128 = 1 (mod 2^128 - 1): value = hi*2^128 + lo = hi + lo.
fn mod_2_128_minus_1(d: &[u8; 32]) -> u128 {
    let hi = u128::from_be_bytes(d[..16].try_into().expect("16 bytes"));
    let lo = u128::from_be_bytes(d[16..].try_into().expect("16 bytes"));
    let (s, carry) = hi.overflowing_add(lo);
    let s = if carry { s + 1 } else { s }; // s + 2^128 = s + 1; cannot overflow because s <= 2^128 - 2 here
    if s == u128::MAX {
        0
    } else {
        s
    }
}

/// Batch verification with the deterministic weights of `batch_weight`: two readers reach the same verdict
/// on the same bytes; a false batch that passes requires about 2^128 work. `txid` is the carrier
/// transaction id in internal byte order (`Txid::to_byte_array()`), the order used for block hashes in M.
/// True iff every proof decodes strictly and the batch equation holds. An empty batch is true.
pub fn batch_verify(
    vk: &VerifyingKey<Bls12_381>,
    txid: &[u8; 32],
    items: &[([Fr; 10], [u8; 192])],
) -> bool {
    let mut decoded = Vec::with_capacity(items.len());
    for (x, b) in items {
        match proof_from_bytes(b) {
            Some(p) => decoded.push((x, p)),
            None => return false,
        }
    }
    if decoded.is_empty() {
        return true;
    }
    let id = vk_id(vk);
    let rs: Vec<Fr> = items
        .iter()
        .enumerate()
        .map(|(i, (x, b))| Fr::from(batch_weight(&id, txid, i as u32, x, b)))
        .collect();
    check(vk, &decoded, &rs)
}

pub fn vk_to_bytes(vk: &VerifyingKey<Bls12_381>) -> Vec<u8> {
    let mut v = Vec::new();
    vk.serialize_compressed(&mut v).expect("serialize vk");
    v
}
/// Strict decoding: canonical compressed points in the subgroup, exactly 10 public inputs,
/// no point at infinity, gamma != delta (a VK without a phase-2 style delta is forgeable).
pub fn vk_from_bytes(b: &[u8]) -> anyhow::Result<VerifyingKey<Bls12_381>> {
    let mut rd = b;
    let vk =
        VerifyingKey::<Bls12_381>::deserialize_with_mode(&mut rd, Compress::Yes, Validate::Yes)?;
    anyhow::ensure!(rd.is_empty(), "trailing bytes after VK");
    anyhow::ensure!(
        vk.gamma_abc_g1.len() == N_PUBLIC + 1,
        "VK has {} IC points, expected {}",
        vk.gamma_abc_g1.len(),
        N_PUBLIC + 1
    );
    anyhow::ensure!(
        !vk.alpha_g1.is_zero()
            && !vk.beta_g2.is_zero()
            && !vk.gamma_g2.is_zero()
            && !vk.delta_g2.is_zero(),
        "VK point at infinity"
    );
    anyhow::ensure!(vk.gamma_g2 != vk.delta_g2, "VK with gamma == delta");
    anyhow::ensure!(vk_to_bytes(&vk) == b, "non-canonical VK encoding");
    Ok(vk)
}
pub fn vk_id(vk: &VerifyingKey<Bls12_381>) -> [u8; 32] {
    Sha256::digest(vk_to_bytes(vk)).into()
}

/// SHA256 of the canonical compressed proving-key bytes (spec APPENDIX-A §6; manifest field of spec 0.7
/// §8.5.10). Streams the serialization into the hash: the 6.3 MB buffer is never materialized.
pub fn pk_sha256(pk: &ProvingKey<Bls12_381>) -> [u8; 32] {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.update(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut w = HashWriter(Sha256::new());
    pk.serialize_compressed(&mut w)
        .expect("hashing cannot fail");
    w.0.finalize().into()
}

/// Saved uncompressed; loaded without point validation (the proving key is prover-side data: a corrupted
/// key can only produce proofs that fail verification).
pub fn pk_save(pk: &ProvingKey<Bls12_381>, path: &Path) -> anyhow::Result<()> {
    let mut f = std::io::BufWriter::new(std::fs::File::create(path)?);
    pk.serialize_uncompressed(&mut f)?;
    Ok(())
}
pub fn pk_load(path: &Path) -> anyhow::Result<ProvingKey<Bls12_381>> {
    let f = std::io::BufReader::new(std::fs::File::open(path)?);
    Ok(ProvingKey::<Bls12_381>::deserialize_with_mode(
        f,
        Compress::No,
        Validate::No,
    )?)
}

fn g1_json(p: &G1Affine) -> serde_json::Value {
    serde_json::json!([p.x.to_string(), p.y.to_string(), "1"])
}
fn g2_json(p: &G2Affine) -> serde_json::Value {
    serde_json::json!([
        [p.x.c0.to_string(), p.x.c1.to_string()],
        [p.y.c0.to_string(), p.y.c1.to_string()],
        ["1", "0"]
    ])
}
/// snarkjs 0.8 `groth16 verify` format, curve "bls12381" (verified against snarkjs 0.8.0 by D, bench log).
pub fn snarkjs_vk_json(vk: &VerifyingKey<Bls12_381>) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "protocol": "groth16", "curve": "bls12381", "nPublic": N_PUBLIC,
        "vk_alpha_1": g1_json(&vk.alpha_g1), "vk_beta_2": g2_json(&vk.beta_g2),
        "vk_gamma_2": g2_json(&vk.gamma_g2), "vk_delta_2": g2_json(&vk.delta_g2),
        "IC": vk.gamma_abc_g1.iter().map(g1_json).collect::<Vec<_>>(),
    }))
    .expect("json")
}
/// Panics if `proof` is not a valid encoding (pass only proofs accepted by `verify` or produced by `prove`).
pub fn snarkjs_proof_json(proof: &[u8; 192]) -> String {
    let p = proof_from_bytes(proof).expect("invalid proof encoding");
    serde_json::to_string_pretty(&serde_json::json!({
        "protocol": "groth16", "curve": "bls12381",
        "pi_a": g1_json(&p.a), "pi_b": g2_json(&p.b), "pi_c": g1_json(&p.c),
    }))
    .expect("json")
}
pub fn snarkjs_public_json(public: &[Fr; 10]) -> String {
    serde_json::to_string_pretty(&public.iter().map(|x| x.to_string()).collect::<Vec<_>>())
        .expect("json")
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
#[cfg(test)]
pub(crate) fn batch_weight_mod_for_test(d: &[u8; 32]) -> u128 {
    mod_2_128_minus_1(d)
}
