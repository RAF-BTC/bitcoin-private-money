//! Measurements of R_transfer v0.1 (release build): constraints, insecure setup, key sizes, prove,
//! verify, batch_verify. Usage: cargo run --release -p pbit-circuit --example measure [reps]
//! Writes nothing; prints one JSON object.
use ark_bls12_381::Fr;
use ark_ff::{UniformRand, Zero};
use ark_serialize::{CanonicalSerialize, Compress};
use pbit_circuit::*;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, rho_out, Note, SpendingKey};
use std::time::Instant;

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let reps: usize = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(10);
    let mut rng = rand::thread_rng();
    let t = Instant::now();
    let n_constraints = num_constraints();
    let synth_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    let keys = setup_insecure_single_party([42u8; 32]);
    let setup_ms = t.elapsed().as_secs_f64() * 1e3;

    // one realistic transfer: alice spends a 100 note (real Merkle path in a 3-leaf tree) + a dummy
    let alice = SpendingKey::from_seed64(&[1u8; 64]);
    let bob = SpendingKey::from_seed64(&[2u8; 64]).fvk().a_pk();
    let fvk = alice.fvk();
    let a = fvk.a_pk();
    let asset = asset_from_manifest_id(&[7u8; 36]);
    let n100 = Note {
        owner: a,
        v: 100,
        asset,
        rho: Fr::rand(&mut rng),
        rcm: rcm_from_rseed(&[5u8; 32]),
    };
    let mut tree = Tree::new();
    tree.append(Fr::rand(&mut rng));
    let pos = tree.append(n100.cm());
    tree.append(Fr::rand(&mut rng));
    let dummy = Note {
        owner: a,
        v: 0,
        asset,
        rho: Fr::rand(&mut rng),
        rcm: Fr::rand(&mut rng),
    };
    let (nf0, nf1) = (n100.nullifier(&fvk.nk), dummy.nullifier(&fvk.nk));
    let outs = [(bob, 37u64), (a, 63u64), (a, 0u64)];
    let rcms: Vec<Fr> = (0..3u8).map(|j| rcm_from_rseed(&[10 + j; 32])).collect();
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
    let public = [
        tree.root(),
        nf0,
        nf1,
        cms[0],
        cms[1],
        cms[2],
        Fr::zero(),
        Fr::zero(),
        Fr::zero(),
        Fr::from(12345u64),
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
        outputs: [
            OutputWitness {
                owner: outs[0].0,
                v: 37,
                rcm: rcms[0],
            },
            OutputWitness {
                owner: outs[1].0,
                v: 63,
                rcm: rcms[1],
            },
            OutputWitness {
                owner: outs[2].0,
                v: 0,
                rcm: rcms[2],
            },
        ],
    };
    let mut pt = vec![];
    let mut proof = [0u8; 192];
    for _ in 0..reps {
        let t = Instant::now();
        proof = prove(&keys.pk, &public, &w).unwrap();
        pt.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let pk_path = std::env::temp_dir().join(format!("pbit-measure-{}.pk", std::process::id()));
    let t = Instant::now();
    pk_save(&keys.pk, &pk_path).unwrap();
    let pk_save_ms = t.elapsed().as_secs_f64() * 1e3;
    let pk_file_bytes = std::fs::metadata(&pk_path).unwrap().len();
    let t = Instant::now();
    let pk_loaded = pk_load_checked(&pk_path, &pk_sha256(&keys.pk)).unwrap();
    let pk_load_checked_ms = t.elapsed().as_secs_f64() * 1e3;
    let t = Instant::now();
    pk_check(&pk_loaded, &keys.vk).unwrap();
    let pk_check_ms = t.elapsed().as_secs_f64() * 1e3;
    std::fs::remove_file(&pk_path).unwrap();
    let mut vt = vec![];
    for _ in 0..(reps * 10) {
        let t = Instant::now();
        assert!(verify(&keys.vk, &public, &proof));
        vt.push(t.elapsed().as_secs_f64() * 1e3);
    }
    let mut bt = serde_json::Map::new();
    for n in [8usize, 64, 668] {
        let items: Vec<([Fr; 10], [u8; 192])> = (0..n).map(|_| (public, proof)).collect();
        let mut v = vec![];
        for _ in 0..3 {
            let t = Instant::now();
            assert!(batch_verify(&keys.vk, &[0u8; 32], &items));
            v.push(t.elapsed().as_secs_f64() * 1e3 / n as f64);
        }
        bt.insert(format!("n{n}_ms_per_proof"), median(v).into());
    }
    let out = serde_json::json!({
        "relation": "R_transfer v0.1 (2 in, 3 out, C1-C14)",
        "threads": std::env::var("RAYON_NUM_THREADS").unwrap_or("default".into()),
        "num_constraints": n_constraints, "synthesis_ms": synth_ms,
        "setup_insecure_ms": setup_ms,
        "pk_bytes_compressed": keys.pk.serialized_size(Compress::Yes), "pk_bytes_uncompressed": keys.pk.serialized_size(Compress::No),
        "vk_bytes": vk_to_bytes(&keys.vk).len(), "vk_id": hex::encode(vk_id(&keys.vk)),
        "proof_bytes": 192,
        "prove_ms_median": median(pt.clone()), "prove_ms_all": pt, "prove_includes": "native check + constraint satisfaction check + Groth16 prove",
        "pk_file_bytes": pk_file_bytes, "pk_save_ms": pk_save_ms, "pk_load_checked_ms": pk_load_checked_ms,
        "pk_check_ms": pk_check_ms,
        "verify_ms_median": median(vt), "verify_includes": "strict decoding with subgroup checks + 3 Miller loops (2 with prepared lines) + 1 final exponentiation, prepared VK cached",
        "batch_verify": bt,
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
