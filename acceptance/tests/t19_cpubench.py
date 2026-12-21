"""T19 microbenchmark: CPU time of D's pbit_circuit::verify on invalid proofs (tools/f-circuit bench).

The input is a valid proof (D's vector tx1) checked against statements that differ in `ext_hash`:
every check decodes all points and scalars and fails only at the final equation, which is the
most a spammer can make a verifier pay per record. CPU = user + sys of the child process
(/usr/bin/time -l), minus the same run in mode "gen" (start-up, key derivation, no verification).
`pbit_circuit::verify` runs on one thread. The load average is sampled during the whole run.

Usage (from the repository root): python3 -m acceptance.tests.t19_cpubench [--reps 5] [--tag X]
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import tempfile
import threading
import time

from acceptance.tools.wallet import F_CIRCUIT

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "acceptance", "results", "T19")
# vB of carrier per record, measured by A on regtest (spec §7.2): alone in its envelope, and as one more record of a batch.
VB_PER_RECORD = {"one_record_per_carrier": 1286, "further_record_in_an_envelope": 1181.53}


def cpu(mode, n, path):
    r = subprocess.run(["/usr/bin/time", "-l", F_CIRCUIT, "bench", mode, str(n), path], capture_output=True, text=True)
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    if r.returncode != 0 or not m:
        raise RuntimeError(r.stderr[-500:])
    return float(m.group(2)) + float(m.group(3)), float(m.group(1)), json.loads(r.stdout)["rejected"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    with open(os.path.join(ROOT, "vectors", "halo2", "proofs.json")) as f:
        case = next(c for c in json.load(f)["cases"] if c["name"] == "tx1_valid")
    samples, stop = [], threading.Event()

    def sampler():
        while not stop.is_set():
            samples.append(os.getloadavg()[0])
            time.sleep(1.0)
    out = {"load_before": os.getloadavg(), "ncpu": os.cpu_count(), "vB_per_record": VB_PER_RECORD, "rows": []}
    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    with tempfile.NamedTemporaryFile("w", suffix=".txt") as f:
        f.write("\n".join([case["proof_hex"]] + case["public_le"]) + "\n")
        f.flush()
        try:
            for n in (16, 128, 512):
                row = {"n": n}
                for mode in ("gen", "verify"):
                    runs = [cpu(mode, n, f.name) for _ in range(a.reps)]
                    row[mode + "_cpu_s"] = sorted(x[0] for x in runs)
                    row[mode + "_wall_s"] = sorted(x[1] for x in runs)
                    row[mode + "_rejected"] = runs[0][2]
                per = (statistics.median(row["verify_cpu_s"]) - statistics.median(row["gen_cpu_s"])) * 1e6 / n
                row["cpu_us_per_proof"] = round(per, 1)
                row["cpu_us_per_vB"] = {k: round(per / v, 2) for k, v in VB_PER_RECORD.items()}
                row["load_1min_now"] = os.getloadavg()[0]
                print(json.dumps({k: row[k] for k in ("n", "verify_rejected", "cpu_us_per_proof", "cpu_us_per_vB", "load_1min_now")}), flush=True)
                out["rows"].append(row)
        finally:
            stop.set()
            th.join()
    out["load_after"] = os.getloadavg()
    out["load_1min_during"] = {"min": min(samples), "max": max(samples), "median": statistics.median(samples), "n": len(samples)}
    os.makedirs(OUT, exist_ok=True)
    with open(os.path.join(OUT, "bench-halo2-cpu%s.json" % a.tag), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({"load_before": out["load_before"], "during": out["load_1min_during"], "after": out["load_after"]}))


if __name__ == "__main__":
    main()
