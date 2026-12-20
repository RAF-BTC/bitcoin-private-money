"""T19 worst case: 1000 invalid records, one record per ENVELOPE, envelopes packed 20 per transaction
(one per input, spec 0.7 §8.2.3 makes each a batch of one). Measures pbit-ledger CPU (user + sys) on
that block with RAYON_NUM_THREADS = 1, 2, 4 and the default pool, 3 runs each, versus an empty block.
Usage (from the repo root, node F on 18506): PBIT_BIN_DIR=... python3 -m acceptance.tests.t19_worstcase
"""
import json
import os
import re
import shutil
import statistics
import subprocess

from acceptance.reader import record as rec
from acceptance.reader.rpc import RPC
from acceptance.tests import run_t19_t34 as t
from acceptance.tools import btc

N_TX, PER_TX = 50, 20


def cpu(args, threads):
    env = dict(os.environ)
    if threads != "default":
        env["RAYON_NUM_THREADS"] = threads
    r = subprocess.run(["/usr/bin/time", "-l"] + args, capture_output=True, text=True, env=env)
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    return float(m.group(2)) + float(m.group(3)), float(m.group(1))


def main():
    rpc = RPC(18506, t.DATADIR, wallet="f")
    rpc.assert_regtest()
    run = t.Run(rpc, N_TX * PER_TX, 3)
    H = run.H
    out = {"load_before": os.getloadavg(), "layout": "%d tx x %d envelopes x 1 record" % (N_TX, PER_TX)}
    groups = []
    for _ in range(N_TX):
        cs = [H.pub.commit(rec.encode_payload([H.make(proof="junk")])) for _ in range(PER_TX)]
        H.rpc.call("generateblock", H.addr, [c["txid"] for c in cs])
        groups.append(cs)
    snaps = {}
    for name in ("empty", "spam"):
        run.b_sync(run.state)
        snaps[name] = run.state + "." + name
        shutil.copyfile(run.state, snaps[name])
        if name == "empty":
            H.rpc.call("generateblock", H.addr, [])
        else:
            raws = [btc.reveal_multi(H.pub, cs, feerate=1.0) for cs in groups]
            H.rpc.call("generateblock", H.addr, [r[0] for r in raws])
            out["vsize_total"] = sum(H.rpc.call("getrawtransaction", r[1], True)["vsize"] for r in raws)
            out["vsize_per_record"] = round(out["vsize_total"] / (N_TX * PER_TX), 1)
        res = {}
        for th in ("1", "2", "4", "default"):
            runs = []
            for _ in range(3):
                tmp = run.state + ".tmp"
                shutil.copyfile(snaps[name], tmp)
                runs.append(cpu([t.BIN, "sync", "--rpc-url", "http://127.0.0.1:18506", "--cookie", t.COOKIE, "--state", tmp,
                                 "--manifest-sha256", H.manifest_sha256], th))
                os.remove(tmp)
            res[th] = {"cpu_s": sorted(x[0] for x in runs), "wall_s": sorted(x[1] for x in runs)}
        out[name] = res
        run.b_sync(run.state)
    n = N_TX * PER_TX
    out["per_record"] = {}
    for th in ("1", "2", "4", "default"):
        c = statistics.median(out["spam"][th]["cpu_s"]) - statistics.median(out["empty"][th]["cpu_s"])
        w = statistics.median(out["spam"][th]["wall_s"]) - statistics.median(out["empty"][th]["wall_s"])
        out["per_record"][th] = {"cpu_us": round(c * 1e6 / n, 1), "cpu_us_per_vB": round(c * 1e6 / out["vsize_total"], 2),
                                 "wall_us": round(w * 1e6 / n, 1)}
    out["load_after"] = os.getloadavg()
    for s in snaps.values():
        os.remove(s)
    json.dump(out, open(os.path.join(t.OUT, "t19-worstcase.json"), "w"), indent=1)
    print(json.dumps({"vsize_per_record": out["vsize_per_record"], "per_record": out["per_record"],
                      "load_before": out["load_before"], "load_after": out["load_after"]}))


if __name__ == "__main__":
    main()
