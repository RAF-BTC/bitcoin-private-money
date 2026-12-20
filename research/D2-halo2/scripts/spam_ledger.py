"""Verifier CPU per vB of an invalid record, Halo2 layouts against Groth16, from the paired logs.

Two denominators:
- record: marginal vB of one record in an envelope (D's method, E's cost model);
- ledger: the worst case F measured on pbit-ledger (T19: one record per envelope, 20 envelopes
  per transaction). The Groth16 row repeats that measurement. The Halo2 rows are an estimate:
  the CPU spent outside proof verification in that run, and the slowdown with 4 workers, are
  assumed to carry over [INF].

Run from the repository root:
  python3 -I research/D2-halo2/scripts/spam_ledger.py <tag> [out.csv]
"""
import csv, json, re, sys

D = "research/D2-halo2"
T19 = ["acceptance/results/T19-T34/t19-worstcase-ws11.json",
       "acceptance/results/T19-T34/t19-worstcase-ws11-r2.json"]
THRESHOLD = 10.0
MARGINAL_G16, PROOF_G16 = 167.72, 192
BLOCK_VB = 1_000_000
SYSTEMS = {"groth16": ("Groth16 BLS12-381", 192), "halo2_a": ("Halo2 k=12, 1 lane", 3232),
           "halo2_b": ("Halo2 k=11, 2 lanes", 4224)}
CPU = re.compile(r"cpu median ([0-9.]+) ms p95 ([0-9.]+) ms")


def classify(line):
    if line.startswith("groth16 verify"):
        return "groth16", 1
    if line.startswith("[2-lane"):
        return "halo2_b", int(re.search(r"threads (\d+)", line).group(1))
    if line.startswith("verify "):
        return "halo2_a", 1
    return None


def read(path, samples):
    for line in open(path):
        key = classify(line)
        m = CPU.search(line)
        if key and m:
            samples.setdefault(key, []).append((float(m.group(1)), float(m.group(2))))


def main():
    tag = sys.argv[1]
    samples = {}
    read(f"{D}/logs/12-pairs-{tag}.log", samples)
    read(f"{D}/logs/14-threads-{tag}.log", samples)

    runs = [json.load(open(p))["per_record"]["worst"] for p in T19]
    ledger_vb = runs[0]["vsize_per_record"]
    ledger_us_1t = max(r["1"]["cpu_us"] for r in runs)
    ledger_us_4t = max(r["4"]["cpu_us"] for r in runs)
    slowdown_4t = ledger_us_4t / min(r["1"]["cpu_us"] for r in runs)
    g16_fastest_ms = min(m for m, _ in samples[("groth16", 1)])
    overhead_us = ledger_us_1t - g16_fastest_ms * 1000

    rows = []
    for (system, threads), vals in sorted(samples.items()):
        name, proof = SYSTEMS[system]
        extra = (proof - PROOF_G16) / 4
        med_lo, med_hi = min(m for m, _ in vals), max(m for m, _ in vals)
        rec_vb, led_vb = MARGINAL_G16 + extra, ledger_vb + extra
        per_record = med_hi * 1000 / rec_vb
        row = {
            "system": name, "proof_bytes": proof, "verifier_threads": threads, "runs": len(vals),
            "verify_cpu_ms_median_min": med_lo, "verify_cpu_ms_median_max": med_hi,
            "verify_cpu_ms_p95_max": max(p for _, p in vals),
            "record_vb": round(rec_vb, 2), "record_us_per_vb": round(per_record, 2),
            "ledger_vb": "", "ledger_us_per_vb": "", "ledger_us_per_vb_4_workers": "",
            "full_block_cpu_s": "", "threshold_us_per_vb": THRESHOLD,
            "within_threshold": "yes" if per_record <= THRESHOLD else "no",
            "kind": "MEASURED verify CPU / MODEL vB (cost_model.csv)",
        }
        if threads == 1:
            if system == "groth16":
                cpu_us, cpu_us_4t = ledger_us_1t, ledger_us_4t
                kind = "MEASURED verify CPU / MODEL vB; ledger columns MEASURED (T19)"
            else:
                cpu_us = med_hi * 1000 + overhead_us
                cpu_us_4t = cpu_us * slowdown_4t
                kind = "MEASURED verify CPU / MODEL vB; ledger columns INFERRED from T19"
            led = cpu_us / led_vb
            row.update({
                "ledger_vb": round(led_vb, 1), "ledger_us_per_vb": round(led, 2),
                "ledger_us_per_vb_4_workers": round(cpu_us_4t / led_vb, 2),
                "full_block_cpu_s": round(BLOCK_VB / led_vb * cpu_us / 1e6, 1),
                "within_threshold": "yes" if max(per_record, led) <= THRESHOLD else "no",
                "kind": kind,
            })
        rows.append(row)

    print(f"# spam_ledger.py, tag {tag}")
    print(f"# T19 worst case: {ledger_vb} vB per Groth16 record, {ledger_us_1t:.0f} us CPU per record "
          f"at 1 thread, x{slowdown_4t:.2f} at 4 workers")
    print(f"# CPU outside proof verification: {ledger_us_1t:.0f} - {g16_fastest_ms * 1000:.0f} = "
          f"{overhead_us:.0f} us per record")
    cols = list(rows[0].keys())
    print("| " + " | ".join(cols) + " |")
    print("|" + "---|" * len(cols))
    for r in rows:
        print("| " + " | ".join(str(r[c]) for c in cols) + " |")
    if len(sys.argv) > 2:
        with open(sys.argv[2], "w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols)
            w.writeheader()
            w.writerows(rows)
        print(f"# written {sys.argv[2]}")


main()
