//! Verify cost before and after the prepared-VK change (F URGENT 21), interleaved in one process so that
//! both paths see the same machine load. "before" re-implements the previous `verify`: strict decoding and
//! one 4-pair multi-pairing with an unprepared VK. "after" is the current `verify` (cached prepared VK).
//! Usage: cargo run --release -p pbit-circuit --example verify_compare [iterations]
use ark_bls12_381::{Bls12_381, Fr, G1Projective};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::Zero;
use ark_groth16::Proof;
use ark_serialize::{CanonicalDeserialize, Compress, Validate};
use pbit_circuit::*;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, rho_out, Note, SpendingKey};
use std::time::Instant;

fn verify_before(vk: &VerifyingKey<Bls12_381>, x: &[Fr; 10], b: &[u8; 192]) -> bool {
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

fn stats(mut v: Vec<f64>) -> (f64, f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    (v[0], v[v.len() / 10], v[v.len() / 2])
}

fn main() {
    let n: usize = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(300);
    let keys = setup_insecure_single_party([42u8; 32]);
    let alice = SpendingKey::from_seed64(&[1u8; 64]);
    let fvk = alice.fvk();
    let a = fvk.a_pk();
    let asset = asset_from_manifest_id(&[7u8; 36]);
    let n100 = Note {
        owner: a,
        v: 100,
        asset,
        rho: Fr::from(11u64),
        rcm: rcm_from_rseed(&[5u8; 32]),
    };
    let mut tree = Tree::new();
    let pos = tree.append(n100.cm());
    let dummy = Note {
        owner: a,
        v: 0,
        asset,
        rho: Fr::from(12u64),
        rcm: Fr::from(13u64),
    };
    let (nf0, nf1) = (n100.nullifier(&fvk.nk), dummy.nullifier(&fvk.nk));
    let outs = [(a, 37u64), (a, 63u64), (a, 0u64)];
    let rcms: Vec<Fr> = (0..3u8).map(|j| rcm_from_rseed(&[20 + j; 32])).collect();
    let cms: Vec<Fr> = (0..3)
        .map(|j| {
            Note {
                owner: outs[j].0,
                v: outs[j].1,
                asset,
                rho: rho_out(&nf0, &nf1, j as u8),
                rcm: rcms[j],
            }
            .cm()
        })
        .collect();
    let x = [
        tree.root(),
        nf0,
        nf1,
        cms[0],
        cms[1],
        cms[2],
        Fr::zero(),
        Fr::zero(),
        Fr::zero(),
        Fr::from(1u64),
    ];
    let w = TransferWitness {
        ask: alice.ask,
        nsk: alice.nsk,
        asset,
        inputs: [
            InputWitness {
                v: 100,
                rho: n100.rho,
                rcm: n100.rcm,
                path: tree.path(pos).unwrap(),
            },
            InputWitness {
                v: 0,
                rho: dummy.rho,
                rcm: dummy.rcm,
                path: MerklePath {
                    siblings: [Fr::zero(); DEPTH],
                    bits: [false; DEPTH],
                },
            },
        ],
        outputs: std::array::from_fn(|j| OutputWitness {
            owner: outs[j].0,
            v: outs[j].1,
            rcm: rcms[j],
        }),
    };
    let proof = prove(&keys.pk, &x, &w).unwrap();
    assert!(verify_before(&keys.vk, &x, &proof) && verify(&keys.vk, &x, &proof));
    let (mut tb, mut ta) = (Vec::with_capacity(n), Vec::with_capacity(n));
    for _ in 0..n {
        let t = Instant::now();
        assert!(verify_before(&keys.vk, &x, &proof));
        tb.push(t.elapsed().as_secs_f64() * 1e3);
        let t = Instant::now();
        assert!(verify(&keys.vk, &x, &proof));
        ta.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let (b, a) = (stats(tb), stats(ta));
    println!(
        "{}",
        serde_json::json!({
            "iterations": n,
            "threads": std::env::var("RAYON_NUM_THREADS").unwrap_or("default".into()),
            "before_ms": {"min": b.0, "p10": b.1, "median": b.2},
            "after_ms": {"min": a.0, "p10": a.1, "median": a.2},
        })
    );
}
