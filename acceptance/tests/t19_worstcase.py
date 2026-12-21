"""T19 on the full pbit-ledger: CPU (user + sys) per vB of invalid records that pass V0-V6 and fail V7
at its final equation. Two spam blocks of 700 records each (a block holds at most 842 records of
4,696 bytes, spec §7.2):
  worst    : one record per ENVELOPE, 20 envelopes per transaction;
  batch100 : 7 transactions, one envelope of 100 records each (above the relay limit of 84: they are
             mined directly).
Each block is synced from a saved state 3 times per configuration: production default (no flag) and
`--threads 1`, 2, 4, minus an empty block. The 1-minute load average is sampled every second.
Usage (from the repository root):
  PBIT_BIN_DIR=... python3 -m acceptance.tests.t19_worstcase --rpcport PORT --datadir DIR [--tag X]
"""
import argparse
import json
import os
import shutil
import statistics
import threading
import time

from acceptance.reader import record as rec
from acceptance.tests import run_cross, run_live, run_t19_t34 as t

N = 700
CONFIGS = ["default", "1", "2", "4"]


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    run = t.Run(a, N, 3)
    H = run.H
    samples, stop = [], threading.Event()

    def sampler():
        while not stop.is_set():
            samples.append(os.getloadavg()[0])
            time.sleep(1.0)
    out = {"load_before": os.getloadavg(), "ncpu": os.cpu_count(), "ledger_binary": run_cross.binary_label()}

    def commits(n_tx, per_tx, recs_per_env):
        groups = []
        for _ in range(n_tx):
            groups.append([H.commit(rec.encode_payload([H.junk() for _ in range(recs_per_env)]), feerate=1.0)
                           for _ in range(per_tx)])
            run.chain.mine()
        return groups

    layouts = {"worst": commits(N // 20, 20, 1), "batch100": commits(N // 100, 1, 100)}
    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    try:
        for name in ["empty"] + list(layouts):
            run.b_sync()
            snap = run.state + "." + name
            shutil.copyfile(run.state, snap)
            if name == "empty":
                run.chain.mine()
                vs = 0
            else:
                raws = [H.pub.reveal_multi(cs, feerate=1.0) for cs in layouts[name]]
                assert run.chain.mine([r[0] for r in raws])
                vs = run.vsize([r[1] for r in raws])
            res = {"vsize_total": vs}
            for cfg in CONFIGS:
                runs = []
                for _ in range(3):
                    tmp = run.state + ".tmp"
                    shutil.copyfile(snap, tmp)
                    env = {k: v for k, v in os.environ.items() if k != "RAYON_NUM_THREADS"}
                    runs.append(run.b_sync(tmp, [] if cfg == "default" else ["--threads", cfg], env))
                    os.remove(tmp)
                res[cfg] = {"cpu_s": sorted(x[0] for x in runs), "wall_s": sorted(x[1] for x in runs), "sys_s": sorted(x[2] for x in runs)}
            out[name] = res
            os.remove(snap)
            run.b_sync()
    finally:
        stop.set()
        th.join()
        run.prover.close()
    out["per_record"] = {}
    for name in layouts:
        out["per_record"][name] = {"vsize_per_record": round(out[name]["vsize_total"] / N, 1)}
        for cfg in CONFIGS:
            c = statistics.median(out[name][cfg]["cpu_s"]) - statistics.median(out["empty"][cfg]["cpu_s"])
            w = statistics.median(out[name][cfg]["wall_s"]) - statistics.median(out["empty"][cfg]["wall_s"])
            out["per_record"][name][cfg] = {"cpu_us": round(c * 1e6 / N, 1), "cpu_us_per_vB": round(c * 1e6 / out[name]["vsize_total"], 2),
                                            "wall_us": round(w * 1e6 / N, 1)}
    out["load_after"] = os.getloadavg()
    out["load_1min_during"] = {"min": min(samples), "max": max(samples), "median": statistics.median(samples), "n": len(samples)}
    with open(os.path.join(t.OUT, "t19-worstcase%s.json" % a.tag), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps({"per_record": out["per_record"], "load_before": out["load_before"],
                      "during": out["load_1min_during"], "after": out["load_after"]}, indent=1))


if __name__ == "__main__":
    main()
