"""T36 and T11 across implementations: F's Python reader against B's Rust ledger (pbit-ledger) on the
same chain, including a 2-block reorg that B must follow from its saved state.

Run it after run_live.py on the same node: it reuses that deployment (results/live/live-manifest.json),
so B reads every case L01-L32 too. It then adds accepted records, a reorg and one more record.
The records carry real proofs (tools/f-circuit); each reader verifies them with its own verifier.

Usage (from the repository root, node of run_live.py still up):
  PBIT_BIN_DIR=<dir with pbit-ledger> python3 -m acceptance.tests.run_cross --rpcport PORT --datadir DIR [--tag X]
"""
import argparse
import hashlib
import io
import json
import os
import re
import subprocess
import tempfile

from acceptance.reader import manifest as mf
from acceptance.reader.ledger import Ledger
from acceptance.reader.main import sync_once
from acceptance.tests import run_live
from acceptance.tools.wallet import Prover

ROOT = run_live.ROOT
OUT = run_live.OUT
BIN = os.path.join(os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release")), "pbit-ledger")


def binary_label() -> str:
    """The binary under test, without machine paths: its path inside the repository, or its name and SHA256."""
    if os.path.abspath(BIN).startswith(ROOT + os.sep):
        return os.path.relpath(BIN, ROOT)
    return "%s sha256=%s (outside the repository)" % (os.path.basename(BIN), hashlib.sha256(run_live.read(BIN)).hexdigest())


class RustLedger:
    """pbit-ledger with a state file. It derives its verifying key from the circuit code and checks
    it against the manifest, so it takes no key file."""

    def __init__(self, rpcport, datadir, state, manifest_path, manifest_sha256, manifest_id):
        self.base = [BIN, "sync", "--rpc-url", "http://127.0.0.1:%d" % rpcport,
                     "--cookie", os.path.join(datadir, "regtest", ".cookie"), "--state", state,
                     "--manifest-sha256", manifest_sha256]
        self.first = ["--manifest", manifest_path, "--manifest-id", mf.id_bytes(manifest_id).hex()]
        self.state = state

    def sync_args(self, state=None):
        """Arguments of a sync on `state` (default: this ledger's own state file)."""
        args = list(self.base)
        if state is not None:
            args[args.index("--state") + 1] = state
        return args + ([] if os.path.exists(state or self.state) else self.first)

    def sync(self, verbose=True):
        r = subprocess.run(self.sync_args() + (["--verbose"] if verbose else []), capture_output=True, text=True, check=True)
        return r.stdout, r.stderr

    def digests(self):
        r = subprocess.run([BIN, "digest", "--state", self.state, "--all"], capture_output=True, text=True, check=True)
        d = {}
        for line in r.stdout.splitlines():
            m = re.fullmatch(r"(\d+) ([0-9a-f]{64})", line.strip())   # spec §8.5.5
            if m:
                d[int(m.group(1))] = m.group(2)
        return d, r.stdout


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--tag", default="", help="suffix of the result files")
    a = ap.parse_args()
    chain = run_live.node_chain(a)
    manifest_path = os.path.join(OUT, "live-manifest.json")
    prover = Prover()
    H = run_live.Harness(chain, prover, manifest_text=run_live.read(manifest_path).decode())
    state = os.path.join(tempfile.mkdtemp(prefix="f-cross-"), "b.state")
    B = RustLedger(a.rpcport, a.datadir, state, manifest_path, H.manifest_sha256, H.manifest_id)
    log = []
    try:
        # a new wallet has no notes on this chain: mint, then spend
        txid, _ = H.publish(records=[H.mint(50, [20, 20, 10])])
        assert H.client(txid) == ["ACCEPTED"]
        log.append(("B initial sync",) + B.sync())
        F = Ledger(H.cfg)
        sync_once(F, chain, io.StringIO(), io.StringIO(), H.start)
        ta, _ = H.publish(records=[H.transfer()])
        H.sync()
        tb, _ = H.publish(records=[H.transfer(), H.transfer()])
        log.append(("B sync before reorg",) + B.sync())
        sync_once(F, chain, io.StringIO(), io.StringIO(), H.start)
        chain.reorg(2)
        H.sync()
        tc, _ = H.publish(records=[H.transfer()])
        out, err = B.sync()
        log.append(("B sync after reorg", out, err))
        sync_once(F, chain, io.StringIO(), io.StringIO(), H.start)
        fresh = Ledger(H.cfg)
        sync_once(fresh, chain, io.StringIO(), io.StringIO(), H.start)
    finally:
        prover.close()
    bd, braw = B.digests()
    hs = list(range(H.cfg.activation, H.tip() + 1))
    diff_bf = [h for h in hs if bd.get(h) != fresh.digests[h].hex()]
    diff_ff = [h for h in hs if F.digests[h] != fresh.digests[h]]
    res = {"heights": len(hs), "tip": H.tip(), "accepted_records": sum(1 for x in fresh.log if x[4] == "ACCEPTED"),
           "refused_records": sum(1 for x in fresh.log if x[4] != "ACCEPTED"),
           "B_vs_F_differences": diff_bf, "F_follower_vs_F_fresh_differences": diff_ff,
           "B_rolled_back_last_sync": re.findall(r'"rolled_back":(\d+)', out + err),
           "orphaned_txids": [ta, tb], "new_branch_txid": tc, "ledger_binary": binary_label(),
           "pass": not diff_bf and not diff_ff and len(bd) >= len(hs)}
    with open(os.path.join(OUT, "cross-results%s.json" % a.tag), "w") as f:
        json.dump(res, f, indent=1)
    with open(os.path.join(OUT, "cross-log%s.txt" % a.tag), "w") as f:
        for name, o, e in log:
            f.write("== %s\n%s\n%s\n" % (name, o, e))
        f.write("== B digest --all\n" + braw)
    print(json.dumps(res, indent=1))
    raise SystemExit(0 if res["pass"] else 1)


if __name__ == "__main__":
    main()
