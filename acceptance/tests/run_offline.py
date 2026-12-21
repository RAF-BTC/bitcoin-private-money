"""Everything that needs no node and no Rust binary, in one command. From the repository root:

    python3 -I acceptance/tests/run_offline.py           # about 1.5 minutes on one core
    python3 -I acceptance/tests/run_offline.py --full    # adds the differential test on 2,251 mutated proofs

Suites:
  test_unit     records, envelope, manifest, start-up pins, Merkle tree, BIP340/BIP341 helpers
  test_vectors  the reader against the vectors of the Rust side (crypto, records, halo2, transport)
  test_halo2    Pasta arithmetic, generators, pinned-text parser, verifier, Poseidon
  test_ledger   acceptance cases L01-L32 on an in-memory chain, with stored real proofs
With --full it also regenerates the Poseidon constants (reader/regen_params_pallas.py) and runs
tests/run_halo2.py. Writes acceptance/results/offline-summary.json; exit status 0 only if all pass.
"""
import argparse
import json
import os
import subprocess
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

SUITES = ["test_unit", "test_vectors", "test_halo2", "test_ledger"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--full", action="store_true")
    a = ap.parse_args()
    summary = {"python": sys.version.split()[0], "suites": {}, "extra": {}}
    ok = True
    for name in SUITES:
        t0 = time.time()
        suite = unittest.defaultTestLoader.loadTestsFromName("acceptance.tests." + name)
        res = unittest.TextTestRunner(verbosity=1).run(suite)
        summary["suites"][name] = {"tests": res.testsRun, "failures": len(res.failures), "errors": len(res.errors),
                                   "skipped": len(res.skipped), "seconds": round(time.time() - t0, 1)}
        ok = ok and res.wasSuccessful()
    if a.full:
        for label, args in (("regen_params_pallas", ["-m", "acceptance.reader.regen_params_pallas"]),
                            ("run_halo2", [os.path.join("acceptance", "tests", "run_halo2.py"), "--skip-unit"])):
            t0 = time.time()
            r = subprocess.run([sys.executable] + args, cwd=ROOT, stdout=subprocess.DEVNULL)
            summary["extra"][label] = {"exit_status": r.returncode, "seconds": round(time.time() - t0, 1)}
            ok = ok and r.returncode == 0
    summary["result"] = "ok" if ok else "FAILED"
    total = sum(s["tests"] for s in summary["suites"].values())
    print("offline: %d tests in %d suites, %s%s" % (total, len(SUITES), summary["result"],
                                                     "".join(", %s exit %d" % (k, v["exit_status"]) for k, v in summary["extra"].items())))
    with open(os.path.join(ROOT, "acceptance", "results", "offline-summary.json"), "w") as f:
        json.dump(summary, f, indent=1)
        f.write("\n")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    main()
