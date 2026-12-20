//! CPU per proof of verification (F URGENT 26). Reads the VK and the tx1 proof of
//! vectors/crypto/groth16.json, so the process does no setup and no proving: run it under
//! `/usr/bin/time -l` and divide user + sys by the number of proofs.
//! Usage: verify_cpu <mode> <n>, mode = single | batch1 | fanout
//! - single: `verify` (one-thread pool, prepared VK);
//! - batch1: `batch_verify` with one record, the worst-case envelope of T19;
//! - fanout: the previous path, arkworks called from the main thread with the global rayon pool.
use ark_bls12_381::{Bls12_381, Fr, G1Projective};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::Zero;
use ark_groth16::Proof;
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use pbit_circuit::*;
use std::time::Instant;

fn verify_fanout(vk: &VerifyingKey<Bls12_381>, x: &[Fr; 10], b: &[u8; 192]) -> bool {
    let Ok(p) = Proof::<Bls12_381>::deserialize_with_mode(&b[..], Compress::Yes, Validate::Yes)
    else {
        return false;
    };
    if p.a.is_zero() || p.b.is_zero() || p.c.is_zero() {
        return false;
    }
    let mut s = vec![Fr::from(1u64)];
    s.extend_from_slice(x);
    let acc = G1Projective::msm(&vk.gamma_abc_g1, &s).unwrap();
    let g1 = [p.a, -vk.alpha_g1, (-acc).into_affine(), -p.c];
    let g2 = [p.b, vk.beta_g2, vk.gamma_g2, vk.delta_g2];
    Bls12_381::multi_pairing(g1, g2).is_zero()
}

fn main() {
    let mode = std::env::args().nth(1).expect("mode");
    let n: usize = std::env::args()
        .nth(2)
        .map(|s| s.parse().unwrap())
        .unwrap_or(2000);
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/crypto/groth16.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let vk = vk_from_bytes(&hex::decode(v["vk_hex"].as_str().unwrap()).unwrap()).unwrap();
    let tx = &v["txs"][1];
    let x: Vec<Fr> = tx["public"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let b: [u8; 32] = hex::decode(e["le"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            pbit_core::field::fr_from_le_canonical(&b).unwrap()
        })
        .collect();
    let x: [Fr; 10] = x.try_into().unwrap();
    let proof: [u8; 192] = hex::decode(tx["proof_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let t = Instant::now();
    for i in 0..n {
        let ok = match mode.as_str() {
            "single" => verify(&vk, &x, &proof),
            "batch1" => batch_verify(&vk, &[i as u8; 32], &[(x, proof)]),
            "fanout" => verify_fanout(&vk, &x, &proof),
            m => panic!("unknown mode {m}"),
        };
        assert!(ok);
    }
    println!(
        "{{\"mode\":\"{mode}\",\"n\":{n},\"wall_ms_per_proof\":{}}}",
        t.elapsed().as_secs_f64() * 1e3 / n as f64
    );
}
