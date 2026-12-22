#!/usr/bin/env python3
"""Proof and scanning costs of the real circuit (R_transfer v0.1, Halo 2, spec §8).

Runs the `measure` example of pbit-circuit in fresh processes, with all cores and with one thread, and
D's scanning benchmark (ECDH and trial decryption, research/D-crypto/bench/scan). The 1-minute load
average is recorded before every process: the figures are meant for an otherwise idle machine.

  cargo build --release --offline -p pbit-circuit --examples
  (cd research/D-crypto/bench/scan && cargo build --release)

Usage: python3 -I benchmarks/bench_crypto.py [runs=5] [reps=5]
Writes benchmarks/results/crypto_samples.csv, crypto_summary.csv and crypto_meta.json.
"""
import csv
import json
import os
import statistics
import subprocess
import sys
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RES = os.path.join(ROOT, "benchmarks", "results")
MEASURE = os.path.join(ROOT, "target", "release", "examples", "measure")
SCAN = os.path.join(ROOT, "research", "D-crypto", "bench", "scan", "target", "release", "d-scan-bench")
RSS_UNIT = 1 if sys.platform == "darwin" else 1024
LOADS = []


def run(cmd, threads=None):
    env = dict(os.environ)
    if threads:
        env["RAYON_NUM_THREADS"] = str(threads)
    LOADS.append(os.getloadavg()[0])
    out = subprocess.run(cmd, env=env, capture_output=True, text=True, check=True).stdout
    return json.loads(out[out.index("{"):])


def main():
    runs = int(sys.argv[1]) if len(sys.argv) > 1 else 5
    reps = sys.argv[2] if len(sys.argv) > 2 else "5"
    samples = []   # (metric, threads, value, unit, run)
    for threads in (None, 1):
        t = threads or "all"
        for i in range(runs):
            m = run([MEASURE, reps], threads)
            for kind in ("wall", "cpu"):
                samples.append((f"prover_context_{kind}", t, m["prover_context_new_ms"][kind], "ms", i))
                samples.append((f"verifier_context_{kind}", t, m["verifier_context_new_ms"][kind], "ms", i))
                samples.append((f"prove_{kind}", t, m["prove_ms"][kind]["median"], "ms", i))
                samples.append((f"verify_valid_{kind}", t, m["verify_valid_ms"][kind]["median"], "ms", i))
                samples.append((f"verify_invalid_{kind}", t, m["verify_invalid_ms"][kind]["median"], "ms", i))
            samples.append(("max_rss_after_proving", t, m["max_rss_after_proving"] * RSS_UNIT, "B", i))
    samples.append(("proof_bytes", "-", m["proof_bytes"], "B", 0))
    samples.append(("vk_pinned_text_bytes", "-", m["vk_pinned_text_bytes"], "B", 0))
    for i in range(runs):
        s = run([SCAN])
        for k in ("secp256k1_ecdh_us", "chacha20poly1305_decrypt_89B_us"):
            samples.append((f"scan_{k}", 1, s[k], "us", i))

    with open(os.path.join(RES, "crypto_samples.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "threads", "value", "unit", "run"])
        w.writerows(samples)
    groups = {}
    for metric, t, v, u, _ in samples:
        groups.setdefault((metric, str(t), u), []).append(v)
    with open(os.path.join(RES, "crypto_summary.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["metric", "threads", "unit", "runs", "median", "min", "max"])
        for (metric, t, u), vs in sorted(groups.items()):
            w.writerow([metric, t, u, len(vs), round(statistics.median(vs), 3), round(min(vs), 3), round(max(vs), 3)])
    with open(os.path.join(RES, "crypto_meta.json"), "w") as f:
        json.dump({"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "relation": m["relation"],
                   "vk_id": m["vk_id"], "runs": runs, "reps_per_run": int(reps), "cores": os.cpu_count(),
                   "sample": "median of the reps of one process", "load1_min": round(min(LOADS), 2),
                   "load1_max": round(max(LOADS), 2)}, f, indent=1)
    print(open(os.path.join(RES, "crypto_summary.csv")).read())


if __name__ == "__main__":
    main()
