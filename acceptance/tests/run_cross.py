"""T36 + T11 across implementations: F's Python reader vs B's Rust ledger (pbit-ledger) on the same chain,
including a 2-block reorg that B must follow from its saved state.

Reuses the manifest and TEST-ONLY trapdoor VK of the last run_live.py run (results/live/).
Usage (from .): python3 -m acceptance.tests.run_cross
"""
import io
import json
import os
import re
import struct
import subprocess

from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import sync_once
from acceptance.reader.rpc import RPC
from acceptance.tests import run_live

ROOT = run_live.ROOT
BIN_DIR = os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release"))  # binaries under test
OUT = run_live.OUT
BIN = os.path.join(BIN_DIR, "pbit-ledger")


class Cross(run_live.Harness):
    def __init__(self, rpc):  # load the existing deployment instead of creating a new one
        self.rpc = rpc
        res = json.load(open(os.path.join(OUT, "live-results.json")))
        self.manifest, self.manifest_id = res["manifest"], res["manifest_id"]
        self.setup = run_live.fakevk.FakeSetup(b"F-acceptance-test-vk-v0")
        self.vkb = open(os.path.join(OUT, "vk-test-trapdoor.bin"), "rb").read()
        assert self.vkb == self.setup.vk_bytes()
        self.vk_id = run_live.hashlib.sha256(self.vkb).digest()
        self.issuer_k = int.from_bytes(run_live.h256("F test issuer key"), "big") % run_live.secp.N
        self.pub = run_live.btc.Publisher(rpc, int.from_bytes(run_live.h256("F test publisher key"), "big") % run_live.secp.N)
        self.addr = rpc.call("getnewaddress")
        self.cfg = Config(self.manifest, self.manifest_id, {0: self.vkb}, params_file=run_live.PARAMS)
        self.L = Ledger(self.cfg)
        self.start = max(0, self.cfg.activation - self.cfg.window)
        self.digest_out, self.log_out = io.StringIO(), io.StringIO()
        self.sync()
        self.counter = 10_000
        self.results = []


def b_sync(state, mid_hex, first=False):
    args = [BIN, "sync", "--rpc-url", "http://127.0.0.1:18506", "--cookie", os.path.join(ROOT, "acceptance", ".regtest-F", "regtest", ".cookie"),
            "--state", state, "--verbose",
            "--manifest-sha256", run_live.hashlib.sha256(open(os.path.join(OUT, "manifest.json"), "rb").read()).hexdigest()]
    if first:
        args += ["--manifest", os.path.join(OUT, "manifest.json"), "--manifest-id", mid_hex, "--vk", os.path.join(OUT, "vk-test-trapdoor.bin")]
    r = subprocess.run(args, capture_output=True, text=True, check=True)
    return r.stdout, r.stderr


def b_digests(state):
    r = subprocess.run([BIN, "digest", "--state", state, "--all"], capture_output=True, text=True, check=True)
    d = {}
    for line in r.stdout.splitlines():
        parts = line.split()  # "<height> <digest>" (spec 0.6 §8.5.5) or older "<height> <block hash> <digest>"
        if len(parts) >= 2 and parts[0].isdigit() and len(parts[-1]) == 64:
            d[int(parts[0])] = parts[-1]
    return d, r.stdout


def main():
    rpc = RPC(18506, os.path.join(ROOT, "acceptance", ".regtest-F"), wallet="f")
    rpc.assert_regtest()
    H = Cross(rpc)
    t, i = H.manifest_id.split("i")
    mid_hex = (bytes.fromhex(t)[::-1] + struct.pack("<I", int(i))).hex()
    state = os.path.join(OUT, "b-cross.state")
    if os.path.exists(state):
        os.remove(state)
    log = []
    o, e = b_sync(state, mid_hex, first=True)
    log.append(("B initial sync", o, e))
    # follower F ledger kept across the reorg
    F = Ledger(H.cfg)
    sync_once(F, rpc, io.StringIO(), io.StringIO(), H.start)
    # two blocks with accepted records, both readers follow
    ta, _, _, ca = H.publish(records=[H.make()])
    tb, _, _, cb = H.publish(records=[H.make(), H.make()])
    o, e = b_sync(state, mid_hex)
    log.append(("B sync before reorg", o, e))
    sync_once(F, rpc, io.StringIO(), io.StringIO(), H.start)
    tip = rpc.call("getblockcount")
    raw_ca, raw_cb = rpc.call("getrawtransaction", ca["txid"]), rpc.call("getrawtransaction", cb["txid"])
    rpc.call("invalidateblock", rpc.call("getblockhash", tip - 1))
    rpc.call("generateblock", H.addr, [raw_ca])
    rpc.call("generateblock", H.addr, [raw_cb])
    H.sync()
    tc, _, _, _ = H.publish(records=[H.make()])
    o, e = b_sync(state, mid_hex)
    log.append(("B sync after reorg", o, e))
    sync_once(F, rpc, io.StringIO(), io.StringIO(), H.start)
    fresh = Ledger(H.cfg)
    sync_once(fresh, rpc, io.StringIO(), io.StringIO(), H.start)
    cfg04 = Config(H.manifest, H.manifest_id, {0: H.vkb}, digest_version="0.4", params_file=run_live.PARAMS)
    fresh04 = Ledger(cfg04)
    sync_once(fresh04, rpc, io.StringIO(), io.StringIO(), H.start)
    bd, braw = b_digests(state)
    tip2 = rpc.call("getblockcount")
    hs = list(range(H.cfg.activation, tip2 + 1))
    fd = {h: fresh.digests[h].hex() for h in hs}
    fol = {h: F.digests[h].hex() for h in hs}
    diff_bf = [h for h in hs if bd.get(h) != fd[h]]
    diff_bf04 = [h for h in hs if bd.get(h) != fresh04.digests[h].hex()]
    b_version = "0.5" if not diff_bf else ("0.4" if not diff_bf04 else "nessuna delle due")
    diff_ff = [h for h in hs if fol[h] != fd[h]]
    rolled = re.findall(r'"rolled_back":(\d+)', o)
    res = {"heights": len(hs), "tip": tip2, "B_digest_matches_spec_version": b_version,
           "B_vs_F_0.5_differences": diff_bf, "B_vs_F_0.4_differences": diff_bf04, "F_follower_vs_F_fresh_differences": diff_ff,
           "B_rolled_back_last_sync": rolled, "orphaned_txids": [ta, tb], "new_branch_txid": tc,
           "pass": (not diff_bf or not diff_bf04) and not diff_ff}
    json.dump(res, open(os.path.join(OUT, "cross-results.json"), "w"), indent=1)
    with open(os.path.join(OUT, "cross-log.txt"), "w") as f:
        for name, o, e in log:
            f.write("== %s\n%s\n%s\n" % (name, o, e))
        f.write("== B digest --all\n" + braw)
    print(json.dumps(res, indent=1))


if __name__ == "__main__":
    main()
