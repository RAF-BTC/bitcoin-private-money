"""T19 (spam of invalid records, client CPU per vB) and T34 (anchor older than W) on a regtest node.

A fresh deployment, as in run_live.py:
  * T34 uses records with a real, valid proof: the only defect is the age of the anchor;
  * T19 uses records that pass every cheap check (valid anchor, fresh nullifiers, valid epk) and
    carry a valid proof of another statement, so V7 runs to its final equation before it fails:
    the most expensive path for a client.
Client measured: B's pbit-ledger. CPU time (user + sys, /usr/bin/time -l) of a sync of exactly one
block, from a copy of the state saved just before that block, minus the same for an empty block.
F's Python reader is timed too (wall clock): informative only, it is not a production client.

Usage (from the repository root):
  PBIT_BIN_DIR=<dir with pbit-ledger> python3 -m acceptance.tests.run_t19_t34 --rpcport PORT --datadir DIR [--n 100] [--reps 3]
"""
import argparse
import json
import os
import re
import shutil
import statistics
import subprocess
import tempfile
import time

from acceptance.reader import record as rec
from acceptance.tests import run_cross, run_live
from acceptance.tools.wallet import Prover

ROOT = run_live.ROOT
OUT = os.path.join(ROOT, "acceptance", "results", "T19-T34")
BIN = run_cross.BIN


def cpu_of(args, env=None):
    """(user + sys, wall, sys, stdout) of a child process (macOS /usr/bin/time -l)."""
    r = subprocess.run(["/usr/bin/time", "-l"] + args, capture_output=True, text=True, env=env)
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    if r.returncode != 0 or not m:
        raise RuntimeError("failed: %s\n%s" % (" ".join(args), r.stderr[-800:]))
    return float(m.group(2)) + float(m.group(3)), float(m.group(1)), float(m.group(3)), r.stdout


class Run:
    def __init__(self, a, n, reps):
        os.makedirs(OUT, exist_ok=True)
        self.chain = run_live.node_chain(a)
        self.rpc, self.n, self.reps = self.chain.rpc, n, reps
        self.prover = Prover()
        self.H = run_live.Harness(self.chain, self.prover)
        manifest_path = os.path.join(OUT, "manifest.json")
        with open(manifest_path, "w") as f:
            f.write(self.H.manifest_text)
        self.B = run_cross.RustLedger(a.rpcport, a.datadir, os.path.join(tempfile.mkdtemp(prefix="f-t19-"), "b.state"),
                                      manifest_path, self.H.manifest_sha256, self.H.manifest_id)
        self.state = self.B.state
        txid, _ = self.H.publish(records=[self.H.mint(100, [50, 49, 1])])   # notes for T34, two blocks before its anchor
        assert self.H.client(txid) == ["ACCEPTED"]
        self.chain.mine()
        self.chain.mine()
        self.b_sync()
        self.H.sync()
        self.out = {"manifest": json.loads(self.H.manifest_text), "manifest_id": self.H.manifest_id, "n_records": n,
                    "reps": reps, "load_avg_at_start": os.getloadavg(), "t19": {}, "t34": {}}

    def b_sync(self, state=None, extra=(), env=None):
        return cpu_of(self.B.sync_args(state) + ["--verbose"] + list(extra), env)

    def vsize(self, txids):
        return sum(self.rpc.call("getrawtransaction", t, True)["vsize"] for t in txids)

    def time_block(self, label, mine, f_sync=True):
        """Snapshot B's state, mine one block (mine() returns info), time B on that block reps times."""
        self.b_sync()
        snap = self.state + ".snap"
        shutil.copyfile(self.state, snap)
        info = mine()
        cpus, walls, lines = [], [], []
        for _ in range(self.reps):
            tmp = self.state + ".tmp"
            shutil.copyfile(snap, tmp)
            c, w, _, o = self.b_sync(tmp)
            cpus.append(c); walls.append(w); lines.append(o.strip().splitlines()[-1:] if o.strip() else [])
            os.remove(tmp)
        self.b_sync()
        t0 = time.time()
        h = self.rpc.call("getblockcount")
        f_res = []
        if f_sync:
            self.H.sync()
            f_res = [x[4] for x in self.H.L.log if x[0] == h]
        os.remove(snap)
        res = {"height": h, "b_cpu_s": cpus, "b_cpu_median_s": statistics.median(cpus), "b_wall_s": walls,
               "b_verbose_last_line": lines[0], "f_python_wall_s": round(time.time() - t0, 2),
               "f_results": {k: f_res.count(k) for k in sorted(set(f_res))}, "load_avg": os.getloadavg()}
        res.update(info)
        print(label, json.dumps({k: res[k] for k in ("height", "b_cpu_median_s", "f_python_wall_s", "f_results")}), flush=True)
        return res

    # ------------------------------------------------------------------ T19
    def t19(self):
        H, n = self.H, self.n

        def empty():
            self.chain.mine()
            return {"reveal_vsize_total": 0, "n_records": 0}
        self.out["t19"]["empty_block"] = self.time_block("T19 empty", empty)

        def one_envelope():
            c = H.commit(rec.encode_payload([H.junk() for _ in range(n)]), feerate=1.0)
            self.chain.mine()
            raw, txid, fee, _ = H.pub.reveal(c, feerate=1.0)
            self.chain.mine([raw])
            return {"layout": "1 carrier, 1 envelope, %d records" % n, "n_records": n, "carriers": 1,
                    "reveal_vsize_total": self.vsize([txid]), "fee_sat": fee}
        self.out["t19"]["one_envelope"] = self.time_block("T19 one envelope", one_envelope)

        def many_carriers():
            cs = [H.commit(rec.encode_payload([H.junk()]), feerate=1.0) for _ in range(n)]
            self.chain.mine()
            revs = [H.pub.reveal(c, feerate=1.0) for c in cs]
            self.chain.mine([r[0] for r in revs])
            total = self.vsize([r[1] for r in revs])
            return {"layout": "%d carriers, 1 record each" % n, "n_records": n, "carriers": n,
                    "reveal_vsize_total": total, "reveal_vsize_each": total // n}
        self.out["t19"]["many_carriers"] = self.time_block("T19 many carriers", many_carriers)

        base = self.out["t19"]["empty_block"]["b_cpu_median_s"]
        for k in ("one_envelope", "many_carriers"):
            r = self.out["t19"][k]
            extra = max(0.0, r["b_cpu_median_s"] - base)
            r["b_cpu_minus_empty_s"] = round(extra, 4)
            r["b_us_per_record"] = round(extra * 1e6 / r["n_records"], 1)
            r["b_us_per_vB"] = round(extra * 1e6 / r["reveal_vsize_total"], 2)
            r["threshold_us_per_vB"] = 10
            r["verdict"] = "entro la soglia" if r["b_us_per_vB"] <= 10 else "oltre la soglia"

    # ------------------------------------------------------------------ T34
    def t34(self):
        H, W = self.H, self.H.cfg.window
        H.sync()
        a1 = self.rpc.call("getblockcount")
        left = W - 1
        while left > 0:
            k = min(500, left)
            self.rpc.call("generatetoaddress", k, self.chain.addr)
            left -= k
        H.sync()
        h = self.rpc.call("getblockcount") + 1
        assert h - W == a1
        p_edge = H.transfer(anchor_height=a1)          # anchor = h - W: the oldest one allowed
        p_old = H.transfer(anchor_height=a1 - 1)       # anchor = h - W - 1: one block too old
        c1, c2 = H.commit(rec.encode_payload([p_edge])), H.commit(rec.encode_payload([p_old]))
        (hx1, t1, _, _), (hx2, t2, _, _) = H.pub.reveal(c1), H.pub.reveal(c2)
        self.chain.mine([hx1, hx2])
        assert self.rpc.call("getblockcount") == h
        e1, e2 = H.client(t1), H.client(t2)
        _, _, _, o = self.b_sync()
        bd, _ = self.B.digests()
        hs = [x for x in H.L.digests if x >= H.cfg.activation]
        diff = [x for x in hs if bd.get(x) != H.L.digests[x].hex()]
        self.out["t34"] = {
            "W": W, "inclusion_height": h,
            "edge": {"anchor_height": a1, "age": h - a1, "f_python": e1, "expected": ["ACCEPTED"]},
            "too_old": {"anchor_height": a1 - 1, "age": h - a1 + 1, "f_python": e2, "expected": ["V3_ANCHOR_WINDOW"]},
            "b_verbose_block_line": [l for l in o.splitlines() if l.split()[:1] == [str(h)]],
            "readers_compared_heights": len(hs), "readers_differ_at": diff[:10],
            "pass": e1 == ["ACCEPTED"] and e2 == ["V3_ANCHOR_WINDOW"] and not diff}
        print("T34", json.dumps(self.out["t34"]), flush=True)


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--skip-t34", action="store_true")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    run = Run(a, a.n, a.reps)
    try:
        run.out["ledger_binary"] = run_cross.binary_label()
        run.t19()
        if not a.skip_t34:
            run.t34()
    finally:
        run.prover.close()
    run.out["load_avg_at_end"] = os.getloadavg()
    with open(os.path.join(OUT, "t19-t34-results%s.json" % a.tag), "w") as f:
        json.dump(run.out, f, indent=1)


if __name__ == "__main__":
    main()
