"""T19 microbenchmark: CPU time of D's pbit_circuit::verify (one proof) and batch_verify (n proofs) on
invalid proofs made of valid curve points (tools/f-spam-bench). CPU = user + sys of the child process
(/usr/bin/time -l), minus the same run in mode "gen" (input generation only). Single thread.
The load average is sampled every second during the whole run.
Usage (from the repo root): python3 -m acceptance.tests.t19_cpubench <vk.bin> [--reps 5]
"""
import argparse
import json
import os
import re
import statistics
import subprocess
import threading
import time

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BENCH = os.path.join(ROOT, "acceptance", "tools", "target", "release", "f-spam-bench")
OUT = os.path.join(ROOT, "acceptance", "results", "T19")


def cpu(vk, mode, k, threads="1"):
    env = dict(os.environ, RAYON_NUM_THREADS=threads)
    r = subprocess.run(["/usr/bin/time", "-l", BENCH, vk, "mode=" + mode, str(k)], capture_output=True, text=True, env=env)
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    return float(m.group(2)) + float(m.group(3)), float(m.group(1))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("vk")
    ap.add_argument("--reps", type=int, default=5)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    samples, stop = [], threading.Event()

    def sampler():
        while not stop.is_set():
            samples.append((round(time.time(), 1), os.getloadavg()[0]))
            time.sleep(1.0)
    th = threading.Thread(target=sampler, daemon=True)
    out = {"load_before": os.getloadavg(), "ncpu": os.cpu_count(), "rows": []}
    th.start()
    for k in (1, 16, 128, 512):
        row = {"k": k, "threads": 1}
        for mode in ("gen", "ind", "bat", "bat1"):
            runs = [cpu(a.vk, mode, k) for _ in range(a.reps)]
            row[mode + "_cpu_s"] = sorted(x[0] for x in runs)
            row[mode + "_wall_s"] = sorted(x[1] for x in runs)
        g = statistics.median(row["gen_cpu_s"])
        row["individual_cpu_us_per_proof"] = round((statistics.median(row["ind_cpu_s"]) - g) * 1e6 / k, 1)
        row["batch_cpu_us_per_proof"] = round((statistics.median(row["bat_cpu_s"]) - g) * 1e6 / k, 1)
        row["batch_of_one_cpu_us_per_proof"] = round((statistics.median(row["bat1_cpu_s"]) - g) * 1e6 / k, 1)
        row["load_1min_now"] = os.getloadavg()[0]
        print(json.dumps({x: row[x] for x in ("k", "individual_cpu_us_per_proof", "batch_cpu_us_per_proof", "batch_of_one_cpu_us_per_proof", "load_1min_now")}), flush=True)
        out["rows"].append(row)
    stop.set()
    th.join()
    out["load_after"] = os.getloadavg()
    out["load_1min_during"] = {"min": min(s[1] for s in samples), "max": max(s[1] for s in samples),
                               "median": statistics.median(s[1] for s in samples), "n": len(samples)}
    os.makedirs(OUT, exist_ok=True)
    json.dump(out, open(os.path.join(OUT, "bench-rust-cpu%s.json" % a.tag), "w"), indent=1)
    print(json.dumps({"load_before": out["load_before"], "during": out["load_1min_during"], "after": out["load_after"]}))


if __name__ == "__main__":
    main()
