"""T19 on the full pbit-ledger: CPU (user + sys) per vB of invalid records that pass V0-V6 and fail V7.
Two spam blocks of 1000 records each:
  worst    : one record per ENVELOPE, 20 envelopes per transaction (each envelope is a batch of one);
  batch100 : 10 transactions, one envelope of 100 records each.
Each block is synced from a saved state 3 times per configuration: production default (no flag),
`--threads 1`, 2, 4 (pbit-ledger >= wave 4; older binaries ignore the flag and are run with
RAYON_NUM_THREADS instead), minus an empty block. The 1-minute load average is sampled every second.
Usage (from the repo root, node F on 18506): PBIT_BIN_DIR=... python3 -m acceptance.tests.t19_worstcase [--tag X]
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import threading
import time

from acceptance.reader import record as rec
from acceptance.reader.rpc import RPC
from acceptance.tests import run_t19_t34 as t
from acceptance.tools import btc

N = 1000
CONFIGS = ["default", "1", "2", "4"]


def has_threads_flag():
    r = subprocess.run([t.BIN, "sync", "--help"], capture_output=True, text=True)
    return "--threads" in r.stdout


def cpu(args, cfg, flag):
    env = dict(os.environ)
    env.pop("RAYON_NUM_THREADS", None)
    if cfg != "default":
        if flag:
            args = args + ["--threads", cfg]
        else:
            env["RAYON_NUM_THREADS"] = cfg
    r = subprocess.run(["/usr/bin/time", "-l"] + args, capture_output=True, text=True, env=env)
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    if r.returncode != 0 or not m:
        raise RuntimeError(r.stderr[-500:])
    return float(m.group(2)) + float(m.group(3)), float(m.group(1)), float(m.group(3))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    rpc = RPC(18506, t.DATADIR, wallet="f")
    rpc.assert_regtest()
    flag = has_threads_flag()
    run = t.Run(rpc, N, 3)
    H = run.H
    samples, stop = [], threading.Event()

    def sampler():
        while not stop.is_set():
            samples.append(os.getloadavg()[0])
            time.sleep(1.0)
    out = {"load_before": os.getloadavg(), "ncpu": os.cpu_count(), "threads_flag": flag,
           "ledger_binary": os.path.relpath(t.BIN, t.ROOT)}

    def commits(n_tx, per_tx, recs_per_env):
        groups = []
        for _ in range(n_tx):
            cs = [H.pub.commit(rec.encode_payload([H.make(proof="junk") for _ in range(recs_per_env)]),
                               amount_sat=20000 + 400 * recs_per_env) for _ in range(per_tx)]
            H.rpc.call("generateblock", H.addr, [c["txid"] for c in cs])
            groups.append(cs)
        return groups

    layouts = {"worst": commits(50, 20, 1), "batch100": commits(10, 1, 100)}
    th = threading.Thread(target=sampler, daemon=True)
    th.start()
    for name in ["empty"] + list(layouts):
        run.b_sync(run.state)
        snap = run.state + "." + name
        shutil.copyfile(run.state, snap)
        if name == "empty":
            H.rpc.call("generateblock", H.addr, [])
            vs = 0
        else:
            raws = [btc.reveal_multi(H.pub, cs, feerate=1.0) for cs in layouts[name]]
            H.rpc.call("generateblock", H.addr, [r[0] for r in raws])
            vs = sum(H.rpc.call("getrawtransaction", r[1], True)["vsize"] for r in raws)
        res = {"vsize_total": vs}
        for cfg in CONFIGS:
            runs = []
            for _ in range(3):
                tmp = run.state + ".tmp"
                shutil.copyfile(snap, tmp)
                runs.append(cpu([t.BIN, "sync", "--rpc-url", "http://127.0.0.1:18506", "--cookie", t.COOKIE, "--state", tmp,
                                 "--manifest-sha256", H.manifest_sha256], cfg, flag))
                os.remove(tmp)
            res[cfg] = {"cpu_s": sorted(x[0] for x in runs), "wall_s": sorted(x[1] for x in runs), "sys_s": sorted(x[2] for x in runs)}
        out[name] = res
        os.remove(snap)
        run.b_sync(run.state)
    stop.set()
    th.join()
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
    json.dump(out, open(os.path.join(t.OUT, "t19-worstcase%s.json" % a.tag), "w"), indent=1)
    print(json.dumps({"per_record": out["per_record"], "load_before": out["load_before"],
                      "during": out["load_1min_during"], "after": out["load_after"]}, indent=1))


if __name__ == "__main__":
    main()
