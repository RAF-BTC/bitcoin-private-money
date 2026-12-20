//! Measurements of R_transfer v0.1 (release build): key derivation, proof size, prove, verify, peak
//! memory. Wall time and process CPU time (user + system, all threads) are reported side by side.
//! Usage: cargo run --release -p pbit-circuit --example measure [reps]
//! Set RAYON_NUM_THREADS=1 for the one-thread prover. Writes nothing; prints one JSON object.
use pbit_circuit::*;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, rho_out, Note, SpendingKey};
use pbit_core::Fr;
use std::time::Instant;

fn rusage() -> libc::rusage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `ru` is a valid, writable rusage and RUSAGE_SELF is a valid target.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    ru
}

/// Process CPU time in milliseconds.
fn cpu_ms() -> f64 {
    let ru = rusage();
    let ms = |tv: libc::timeval| tv.tv_sec as f64 * 1e3 + tv.tv_usec as f64 / 1e3;
    ms(ru.ru_utime) + ms(ru.ru_stime)
}

/// Runs `f`; returns its result with the wall and CPU milliseconds it took.
fn timed<T>(f: impl FnOnce() -> T) -> (T, f64, f64) {
    let (t, c) = (Instant::now(), cpu_ms());
    let out = f();
    (out, t.elapsed().as_secs_f64() * 1e3, cpu_ms() - c)
}

fn median_p95(mut v: Vec<f64>) -> (f64, f64) {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let p95 = ((v.len() as f64) * 0.95).ceil() as usize - 1;
    (v[v.len() / 2], v[p95.min(v.len() - 1)])
}

fn main() {
    let reps: usize = std::env::args()
        .nth(1)
        .map(|s| s.parse().unwrap())
        .unwrap_or(10);
    let (reader, verifier_wall, verifier_cpu) = timed(VerifierContext::new);
    let (ctx, prover_wall, prover_cpu) = timed(ProverContext::new);
    assert_eq!(vk_id(&reader), vk_id(ctx.verifier()));

    // one realistic transfer: alice spends a 100 note (real Merkle path in a 3-leaf tree) and a dummy
    let alice = SpendingKey::from_seed64(&[1u8; 64]);
    let bob = SpendingKey::from_seed64(&[2u8; 64]).fvk().a_pk();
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
    tree.append(Fr::from(1u64));
    let pos = tree.append(n100.cm());
    tree.append(Fr::from(2u64));
    let dummy = Note {
        owner: a,
        v: 0,
        asset,
        rho: Fr::from(12u64),
        rcm: Fr::from(13u64),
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
    let zero = Fr::from(0u64);
    let public = [
        tree.root(),
        nf0,
        nf1,
        cms[0],
        cms[1],
        cms[2],
        zero,
        zero,
        zero,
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
                    siblings: [zero; DEPTH],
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

    let (mut prove_wall, mut prove_cpu) = (vec![], vec![]);
    let mut proof = [0u8; PROOF_LEN];
    for _ in 0..reps {
        let (p, wall, cpu) = timed(|| prove(&ctx, &public, &w).unwrap());
        proof = p;
        prove_wall.push(wall);
        prove_cpu.push(cpu);
    }
    let rss_after_proving = rusage().ru_maxrss;

    let mut altered = public;
    altered[3] += Fr::from(1u64);
    let (mut ok_wall, mut ok_cpu, mut bad_wall, mut bad_cpu) = (vec![], vec![], vec![], vec![]);
    for _ in 0..(reps * 10) {
        let (ok, wall, cpu) = timed(|| verify(&reader, &public, &proof));
        assert!(ok);
        ok_wall.push(wall);
        ok_cpu.push(cpu);
        let (ok, wall, cpu) = timed(|| verify(&reader, &altered, &proof));
        assert!(!ok);
        bad_wall.push(wall);
        bad_cpu.push(cpu);
    }
    let stat = |v: Vec<f64>| {
        let (median, p95) = median_p95(v);
        serde_json::json!({"median": median, "p95": p95})
    };
    let out = serde_json::json!({
        "relation": "R_transfer v0.1 (2 in, 3 out, C1-C14), halo2_proofs 0.4.2, IPA over Vesta, two lanes",
        "k": K,
        "rayon_threads": std::env::var("RAYON_NUM_THREADS").unwrap_or("default (all cores)".into()),
        "vk_id": hex::encode(vk_id(&reader)),
        "vk_pinned_text_bytes": vk_pinned_text(&reader).len(),
        "proof_bytes": proof.len(),
        "verifier_context_new_ms": {"wall": verifier_wall, "cpu": verifier_cpu, "includes": "Params::new + keygen_vk + pinned text + SHA256"},
        "prover_context_new_ms": {"wall": prover_wall, "cpu": prover_cpu, "includes": "Params::new + keygen_vk + keygen_pk"},
        "prove_ms": {"wall": stat(prove_wall), "cpu": stat(prove_cpu), "reps": reps, "includes": "native check + create_proof + self-verification"},
        "verify_valid_ms": {"wall": stat(ok_wall), "cpu": stat(ok_cpu), "reps": reps * 10},
        "verify_invalid_ms": {"wall": stat(bad_wall), "cpu": stat(bad_cpu), "reps": reps * 10, "case": "cm_0 + 1"},
        "max_rss_after_proving": rss_after_proving,
        "max_rss_unit": "bytes on macOS, kilobytes on Linux (getrusage ru_maxrss)",
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
