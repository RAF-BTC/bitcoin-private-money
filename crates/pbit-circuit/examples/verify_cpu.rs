//! CPU per verification (spec §8.5.11). The process builds only a `VerifierContext` and reads the tx1
//! proof of vectors/halo2/proofs.json: no proving key, no proving. `callers` threads each verify `n`
//! proofs; wall time and process CPU time (user + system, all threads) are measured around that loop
//! only, with rayon left at its default thread count. One verification occupying one thread shows as
//! cpu_ms_per_verification ≈ wall_ms_per_verification × callers.
//! Usage: cargo run --release -p pbit-circuit --example verify_cpu [n] [callers]
use pbit_circuit::*;
use pbit_core::field::fr_from_le_canonical;
use pbit_core::Fr;
use std::time::Instant;

fn rusage() -> libc::rusage {
    let mut ru: libc::rusage = unsafe { std::mem::zeroed() };
    // SAFETY: `ru` is a valid, writable rusage and RUSAGE_SELF is a valid target.
    unsafe { libc::getrusage(libc::RUSAGE_SELF, &mut ru) };
    ru
}

fn cpu_ms() -> f64 {
    let ru = rusage();
    let ms = |tv: libc::timeval| tv.tv_sec as f64 * 1e3 + tv.tv_usec as f64 / 1e3;
    ms(ru.ru_utime) + ms(ru.ru_stime)
}

fn case(v: &serde_json::Value, name: &str) -> ([Fr; 10], Vec<u8>) {
    let c = v["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["name"] == name)
        .unwrap_or_else(|| panic!("case {name}"));
    let x: Vec<Fr> = c["public_le"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| {
            let b: [u8; 32] = hex::decode(e.as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            fr_from_le_canonical(&b).unwrap()
        })
        .collect();
    (
        x.try_into().unwrap(),
        hex::decode(c["proof_hex"].as_str().unwrap()).unwrap(),
    )
}

fn main() {
    let arg = |i: usize, default: usize| {
        std::env::args()
            .nth(i)
            .map(|s| s.parse().unwrap())
            .unwrap_or(default)
    };
    let (n, callers) = (arg(1, 500), arg(2, 1));
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../vectors/halo2/proofs.json"
    );
    let v: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
    let (c0, t0) = (cpu_ms(), Instant::now());
    let ctx = VerifierContext::new();
    let (setup_cpu, setup_wall) = (cpu_ms() - c0, t0.elapsed().as_secs_f64() * 1e3);
    assert_eq!(v["vk_id"], hex::encode(vk_id(&ctx)));

    let mut results = serde_json::Map::new();
    for (name, expect) in [("tx1_valid", true), ("tx1_altered_cm_0", false)] {
        let (x, proof) = case(&v, name);
        let (c0, t0) = (cpu_ms(), Instant::now());
        std::thread::scope(|s| {
            for _ in 0..callers {
                s.spawn(|| {
                    for _ in 0..n {
                        assert_eq!(verify(&ctx, &x, &proof), expect);
                    }
                });
            }
        });
        let (cpu, wall) = (cpu_ms() - c0, t0.elapsed().as_secs_f64() * 1e3);
        let total = (n * callers) as f64;
        results.insert(
            name.into(),
            serde_json::json!({
                "cpu_ms_per_verification": cpu / total,
                "wall_ms_per_verification": wall / total,
                "cpu_over_wall": cpu / wall,
            }),
        );
    }
    let out = serde_json::json!({
        "n_per_caller": n,
        "callers": callers,
        "rayon_threads": std::env::var("RAYON_NUM_THREADS").unwrap_or("default (all cores)".into()),
        "cores": std::thread::available_parallelism().map_or(0, |c| c.get()),
        "verifier_context_new_ms": {"wall": setup_wall, "cpu": setup_cpu},
        "verify": results,
        "max_rss": rusage().ru_maxrss,
        "max_rss_unit": "bytes on macOS, kilobytes on Linux (getrusage ru_maxrss)",
    });
    println!("{}", serde_json::to_string_pretty(&out).unwrap());
}
