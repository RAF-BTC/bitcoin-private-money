"""T19 (spam of invalid records, client CPU per vB) and T34 (anchor older than W) on F's regtest node.

Deployment: a fresh TEST-ONLY trapdoor VK manifest (tools/fakevk.py, as in run_live.py), so that
  * T34 can use records whose (simulated) proof is valid: the only defect is the anchor age;
  * T19 can use records that pass every cheap check (valid anchor, fresh nullifiers, valid curve points)
    and fail only V7, which is the most expensive path for a client.
Clients measured: B's pbit-ledger (Rust, D's batch_verify): CPU time (user + sys, /usr/bin/time -l) of a
sync of exactly one block, from a copy of the state saved just before that block, minus the same for an
empty block. F's Python reader is timed too (wall clock, snarkjs): informative only.
Usage (from ., node F up on 18506 with wallet 'f'):
  python3 -m acceptance.tests.run_t19_t34 [--n 100] [--reps 3]
"""
import argparse
import json
import os
import re
import shutil
import statistics
import struct
import subprocess
import time

from acceptance.reader import record as rec
from acceptance.reader.rpc import RPC
from acceptance.tests import run_live

ROOT = run_live.ROOT
BIN_DIR = os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release"))  # binaries under test
OUT = os.path.join(ROOT, "acceptance", "results", "T19-T34")
BIN = os.path.join(BIN_DIR, "pbit-ledger")
DATADIR = os.path.join(ROOT, "acceptance", ".regtest-F")
COOKIE = os.path.join(DATADIR, "regtest", ".cookie")


def cpu_of(args):
    """user + sys seconds of a child process (macOS /usr/bin/time -l)."""
    r = subprocess.run(["/usr/bin/time", "-l"] + args, capture_output=True, text=True)
    if r.returncode != 0:
        raise RuntimeError("failed: %s\n%s" % (" ".join(args), r.stderr[-800:]))
    m = re.search(r"([\d.]+) real\s+([\d.]+) user\s+([\d.]+) sys", r.stderr)
    return float(m.group(2)) + float(m.group(3)), float(m.group(1)), r.stdout


class Run:
    def __init__(self, rpc, n, reps):
        os.makedirs(OUT, exist_ok=True)
        run_live.OUT = OUT  # the harness writes its manifest and TEST VK here, not in results/live
        self.H = run_live.Harness(rpc)
        self.rpc, self.n, self.reps = rpc, n, reps
        t, i = self.H.manifest_id.split("i")
        self.mid_hex = (bytes.fromhex(t)[::-1] + struct.pack("<I", int(i))).hex()
        self.state = os.path.join(OUT, "b.state")
        if os.path.exists(self.state):
            os.remove(self.state)
        self.H.rpc.call("generatetoaddress", 2, self.H.addr)
        self.b_sync(self.state, first=True)
        self.H.sync()
        self.out = {"manifest": self.H.manifest, "manifest_id": self.H.manifest_id, "n_records": n, "reps": reps,
                    "load_avg_at_start": os.getloadavg(), "t19": {}, "t34": {}}

    def b_sync(self, state, first=False):
        args = [BIN, "sync", "--rpc-url", "http://127.0.0.1:18506", "--cookie", COOKIE, "--state", state, "--verbose",
                "--manifest-sha256", self.H.manifest_sha256]
        if first:
            args += ["--manifest", os.path.join(OUT, "manifest.json"), "--manifest-id", self.mid_hex,
                     "--vk", os.path.join(OUT, "vk-test-trapdoor.bin")]
        return cpu_of(args)

    def b_digests(self):
        r = subprocess.run([BIN, "digest", "--state", self.state, "--all"], capture_output=True, text=True, check=True)
        d = {}
        for line in r.stdout.splitlines():
            p = line.split()
            if len(p) >= 2 and p[0].isdigit() and len(p[-1]) == 64:
                d[int(p[0])] = p[-1]
        return d

    def time_block(self, label, mine, f_sync=True):
        """Snapshot B state, mine one block (mine() returns info), time B on that block reps times."""
        self.b_sync(self.state)
        snap = self.state + ".snap"
        shutil.copyfile(self.state, snap)
        info = mine()
        cpus, walls, lines = [], [], []
        for _ in range(self.reps):
            tmp = self.state + ".tmp"
            shutil.copyfile(snap, tmp)
            c, w, o = self.b_sync(tmp)
            cpus.append(c); walls.append(w); lines.append(o.strip().splitlines()[-1:] if o.strip() else [])
            os.remove(tmp)
        self.b_sync(self.state)
        t0 = time.time()
        h = self.rpc.call("getblockcount")
        f_res = []
        if f_sync:  # F's Python reader: informative only (snarkjs through Node)
            self.H.sync()
            f_res = [x[4] for x in self.H.L.log if x[0] == h]
        f_wall = time.time() - t0
        os.remove(snap)
        res = {"height": h, "b_cpu_s": cpus, "b_cpu_median_s": statistics.median(cpus), "b_wall_s": walls,
               "b_verbose_last_line": lines[0], "f_python_wall_s": round(f_wall, 2),
               "f_results": {k: f_res.count(k) for k in sorted(set(f_res))}, "load_avg": os.getloadavg()}
        res.update(info)
        print(label, json.dumps({k: res[k] for k in ("height", "b_cpu_median_s", "f_python_wall_s", "f_results")}), flush=True)
        return res

    # ------------------------------------------------------------------ T19
    def t19(self):
        H, n = self.H, self.n
        empty = lambda: {"reveal_vsize_total": 0, "n_records": 0, "block": H.rpc.call("generateblock", H.addr, [])["hash"]}
        self.out["t19"]["empty_block"] = self.time_block("T19 empty", empty)

        def one_envelope():
            recs = [H.make(proof="junk") for _ in range(n)]
            c = H.pub.commit(rec.encode_payload(recs), amount_sat=400000)
            H.rpc.call("generateblock", H.addr, [c["txid"]])
            hexr, txid, fee, vsize = H.pub.reveal(c, feerate=1.0)
            blk = H.rpc.call("generateblock", H.addr, [hexr])["hash"]
            tx = H.rpc.call("getrawtransaction", txid, True)
            return {"layout": "1 carrier, 1 envelope, %d records (one batch)" % n, "n_records": n, "carriers": 1,
                    "reveal_vsize_total": tx["vsize"], "reveal_weight_total": tx["weight"], "fee_sat": fee, "block": blk}
        self.out["t19"]["batch_one_envelope"] = self.time_block("T19 batch", one_envelope)

        def many_carriers():
            cs = [H.pub.commit(rec.encode_payload([H.make(proof="junk")])) for _ in range(n)]
            H.rpc.call("generateblock", H.addr, [c["txid"] for c in cs])
            revs = [H.pub.reveal(c, feerate=1.0) for c in cs]
            blk = H.rpc.call("generateblock", H.addr, [r[0] for r in revs])["hash"]
            txs = [H.rpc.call("getrawtransaction", r[1], True) for r in revs]
            return {"layout": "%d carriers, 1 record each (n batches of 1)" % n, "n_records": n, "carriers": n,
                    "reveal_vsize_total": sum(t["vsize"] for t in txs), "reveal_weight_total": sum(t["weight"] for t in txs),
                    "reveal_vsize_each": txs[0]["vsize"], "block": blk}
        self.out["t19"]["individual_many_carriers"] = self.time_block("T19 individual", many_carriers)

        base = self.out["t19"]["empty_block"]["b_cpu_median_s"]
        for k in ("batch_one_envelope", "individual_many_carriers"):
            r = self.out["t19"][k]
            extra = max(0.0, r["b_cpu_median_s"] - base)
            r["b_cpu_minus_empty_s"] = round(extra, 4)
            r["b_us_per_record"] = round(extra * 1e6 / r["n_records"], 1)
            r["b_us_per_vB"] = round(extra * 1e6 / r["reveal_vsize_total"], 2)
            r["threshold_us_per_vB"] = 10
            r["verdict"] = "entro la soglia" if r["b_us_per_vB"] <= 10 else "oltre la soglia"

    # ------------------------------------------------------------------ T34
    def t34(self):
        H, W = self.H, int(self.H.manifest["anchor_window"])
        a1 = self.rpc.call("getblockcount")
        left = W - 1
        while left > 0:
            k = min(500, left)
            self.rpc.call("generatetoaddress", k, H.addr)
            left -= k
        H.sync()
        h = self.rpc.call("getblockcount") + 1
        assert h - W == a1
        p_edge = H.make(anchor_height=a1)          # anchor = h - W: inside the window
        p_old = H.make(anchor_height=a1 - 1)       # anchor = h - W - 1: one block too old
        c1 = H.pub.commit(rec.encode_payload([p_edge])); c2 = H.pub.commit(rec.encode_payload([p_old]))
        hx1, t1, _, _ = H.pub.reveal(c1); hx2, t2, _, _ = H.pub.reveal(c2)
        H.rpc.call("generateblock", H.addr, [c1["txid"], c2["txid"], hx1, hx2])
        assert self.rpc.call("getblockcount") == h
        e1, e2 = H.client(t1), H.client(t2)
        _, _, o = self.b_sync(self.state)
        bd = self.b_digests()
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
    ap.add_argument("--n", type=int, default=100)
    ap.add_argument("--reps", type=int, default=3)
    ap.add_argument("--skip-t34", action="store_true")
    ap.add_argument("--tag", default="")
    a = ap.parse_args()
    rpc = RPC(18506, DATADIR, wallet="f")
    rpc.assert_regtest()
    R = Run(rpc, a.n, a.reps)
    R.out["ledger_binary"] = {"path": BIN, "mtime": time.ctime(os.path.getmtime(BIN))}
    R.t19()
    if not a.skip_t34:
        R.t34()
    R.out["load_avg_at_end"] = os.getloadavg()
    json.dump(R.out, open(os.path.join(OUT, "t19-t34-results%s.json" % a.tag), "w"), indent=1)


if __name__ == "__main__":
    main()
