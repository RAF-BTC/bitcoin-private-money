"""Which manifests does pbit-ledger accept? Every case of manifest_cases.py, built from the deployment
of the last run_live.py run, is pinned by its own SHA256 and given to `pbit-ledger sync` on a fresh
state. F's reader judges the same texts. The two must agree, and both must follow spec §9.

Usage (from the repository root, node of run_live.py still up):
  PBIT_BIN_DIR=... python3 -m acceptance.tests.manifest_probe --rpcport PORT --datadir DIR [--tag X]
"""
import argparse
import hashlib
import json
import os
import subprocess
import tempfile

from acceptance.reader.ledger import Config
from acceptance.tests import manifest_cases, run_cross, run_live

ROOT = run_live.ROOT


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--tag", default="", help="suffix of the result file")
    a = ap.parse_args()
    run_live.node_chain(a)
    with open(os.path.join(run_live.OUT, "live-results.json")) as f:
        res = json.load(f)
    base, manifest_id = res["manifest"], res["manifest_id"]
    vk, params = run_live.read(run_live.VK_TEXT_PATH), run_live.read(run_live.PARAMS_PATH)
    cases = [(name, text, True) for name, text in manifest_cases.accepted(base).items()]
    cases += [(name, text, False) for name, text in manifest_cases.refused(base).items()]
    out = {}
    with tempfile.TemporaryDirectory() as tmp:
        for name, text, want in cases:
            path = os.path.join(tmp, "m.json")
            with open(path, "w") as f:
                f.write(text)
            sha = hashlib.sha256(text.encode()).hexdigest()
            B = run_cross.RustLedger(a.rpcport, a.datadir, os.path.join(tmp, name + ".state"), path, sha, manifest_id)
            r = subprocess.run(B.sync_args(), capture_output=True, text=True)
            try:
                Config(text, sha, manifest_id, vk, params)
                f_res = "accepted"
            except ValueError as e:
                f_res = "refused: %s" % str(e)[:120]
            b_res = "accepted" if r.returncode == 0 else "refused: %s" % (r.stderr.strip().splitlines() or ["?"])[-1][:160]
            out[name] = {"spec": "accept" if want else "refuse", "b": b_res, "f_reader": f_res,
                         "agree": b_res.startswith("accepted") == f_res.startswith("accepted") == want}
            print("%-32s %-7s B: %-56s F: %s" % (name, out[name]["spec"], b_res[:56], f_res[:60]))
    with open(os.path.join(ROOT, "acceptance", "results", "manifest-probe%s.json" % a.tag), "w") as f:
        json.dump(out, f, indent=1)
    wrong = [k for k, v in out.items() if not v["agree"]]
    print("cases %d, not as spec §9 in B or F: %s" % (len(out), wrong))
    raise SystemExit(1 if wrong else 0)


if __name__ == "__main__":
    main()
