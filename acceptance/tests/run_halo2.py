"""Acceptance run of the Halo 2 reader: unit tests, negative groups, differential test, timing.

From the repository root:

    python3 -I acceptance/tests/run_halo2.py            # everything (about 1.5 minutes on 10 cores)
    python3 -I acceptance/tests/run_halo2.py --jobs 4 --skip-unit

Every case of acceptance/vectors/halo2/mutants.json is a mutated proof that the Rust verifier
(`halo2_proofs` 0.4.2) judged when the vectors were generated. This script judges the same bytes with
the Python verifier and compares. Trailing bytes are the one expected difference: Rust accepts
them, the spec (V1/V7) does not. Writes acceptance/results/halo2/verifier-results.json and exits
with status 0 only if every group passes.
"""
import argparse
import collections
import json
import multiprocessing
import os
import platform
import statistics
import sys
import time
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from acceptance.reader import halo2_verifier
from acceptance.tests import halo2_vectors

RESULTS = os.path.join(ROOT, "acceptance", "results", "halo2", "verifier-results.json")
_v = None


def _init():
    global _v
    _v = halo2_vectors.Vectors()


def _judge(m):
    proof, public = _v.mutant(m)
    ok, why = halo2_verifier.verify_detail(_v.vk, _v.params, [public], proof)
    return m["id"], ok, why


def _slot(m):
    """Index of the 32-byte proof item a single-item mutant touches."""
    return m["patch"][0][0] // 32


def groups(mutants, verdicts, layout):
    """(name, cases, passed, note) for each group the acceptance plan asks for."""
    by_id = {i: (ok, why) for i, ok, why in verdicts}
    out = []

    def add(name, select, expect_accept=False, reason=None):
        cases = [m for m in mutants if select(m)]
        good = 0
        for m in cases:
            ok, why = by_id[m["id"]]
            if ok == expect_accept and (reason is None or reason in why):
                good += 1
        out.append({"group": name, "cases": len(cases), "passed": good,
                    "expected": "accept" if expect_accept else "reject" + (" (%s)" % reason if reason else "")})

    def kind(k):
        return lambda m: m["kind"] == k

    def item(k, c):
        return lambda m: m["kind"] == k and layout[_slot(m)] == c

    add("valid proofs of the scenario (tx0, tx1, tx2)", kind("valid"), expect_accept=True)
    add("further valid proofs of the same statements", kind("valid-fresh"), expect_accept=True)
    add("other true statements proved by the real prover", lambda m: m["kind"] == "statement" and m["rust"] == "accept",
        expect_accept=True)
    add("false statements proved by the real prover (one constraint broken)",
        lambda m: m["kind"] == "statement" and m["rust"] == "reject")
    add("one public input + 1 (10 inputs x 3 proofs)", kind("public+1"))
    add("one public input replaced (0, p-1, its neighbour)", kind("public-set"))
    add("proof with the public inputs of another transaction", kind("other-public"))
    add("one bit flipped (4 positions in each of the 132 items)", kind("bit"))
    add("2 to 8 bits flipped", kind("bits"))
    add("one byte replaced", kind("byte"))
    add("splice of two valid proofs", kind("splice"))
    add("truncated proof", kind("truncated"), reason="proof length")
    add("trailing bytes after a valid proof", kind("trailing"), reason="proof length")
    add("trailing bytes after an invalid proof", kind("bit+trailing"), reason="proof length")
    add("scalar replaced by scalar + p", item("slot+p", "S"), reason="scalar: non-canonical")
    add("scalar replaced by scalar + q", item("slot+q", "S"), reason="scalar: non-canonical")
    add("point: x replaced by x + q", item("slot+q", "P"), reason="point: non-canonical")
    add("point: x replaced by x + p", item("slot+p", "P"), reason="point: ")
    add("point replaced by the encoding of the point at infinity", item("slot-zero", "P"), reason="point at infinity")
    add("scalar replaced by zero", item("slot-zero", "S"))
    add("item replaced by another item of the same proof", kind("slot-swap"))
    add("item replaced by the same item of another proof", kind("slot-other"))
    add("item replaced by a boundary encoding (moduli, 2^255, all ones, ...)", kind("slot-edge"))
    add("item replaced by a generator (G_0, W, U)", kind("slot-generator"))
    add("proof made of one repeated byte", kind("fill"))
    return out


def differential(mutants, verdicts):
    by_id = {i: ok for i, ok, _ in verdicts}
    agree = 0
    disagree = collections.Counter()
    rust = collections.Counter()
    for m in mutants:
        rust[m["rust"]] += 1
        mine = "accept" if by_id[m["id"]] else "reject"
        if mine == m["rust"]:
            agree += 1
        else:
            disagree["%s: rust %s, python %s" % (m["kind"], m["rust"], mine)] += 1
    unexpected = {k: v for k, v in disagree.items() if not k.startswith("trailing: rust accept, python reject")}
    return {"cases": len(mutants), "agree": agree, "disagree": dict(disagree), "unexpected": unexpected,
            "rust_verdicts": dict(rust)}


def timing(reps: int):
    """Seconds per verification on one thread, for valid proofs and for a proof that fails the final check."""
    _init()
    valid, invalid = [], []
    bad_public = list(_v.publics[1])
    bad_public[3] = (bad_public[3] + 1) % halo2_vectors.P
    for _ in range(reps):
        for public, proof in zip(_v.publics, _v.proofs):
            t = time.perf_counter()
            assert halo2_verifier.verify_transfer(_v.vk, _v.params, public, proof)
            valid.append(time.perf_counter() - t)
        t = time.perf_counter()
        assert not halo2_verifier.verify_transfer(_v.vk, _v.params, bad_public, _v.proofs[1])
        invalid.append(time.perf_counter() - t)
    return {"valid_median_s": round(statistics.median(valid), 4), "valid_max_s": round(max(valid), 4),
            "invalid_median_s": round(statistics.median(invalid), 4), "samples_valid": len(valid),
            "samples_invalid": len(invalid)}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--jobs", type=int, default=os.cpu_count() or 1)
    ap.add_argument("--skip-unit", action="store_true", help="do not run acceptance.tests.test_halo2")
    ap.add_argument("--reps", type=int, default=5, help="timing repetitions")
    a = ap.parse_args()
    report = {"python": platform.python_version(), "jobs": a.jobs, "vk_id": halo2_vectors.VK_ID}
    failed = False

    if not a.skip_unit:
        suite = unittest.defaultTestLoader.loadTestsFromName("acceptance.tests.test_halo2")
        res = unittest.TextTestRunner(verbosity=1).run(suite)
        report["unit_tests"] = {"run": res.testsRun, "failures": len(res.failures), "errors": len(res.errors)}
        failed |= not res.wasSuccessful()

    t0 = time.time()
    report["params_load_s"] = None
    t = time.perf_counter()
    _init()
    report["params_load_s"] = round(time.perf_counter() - t, 3)
    mutants = halo2_vectors.read_json("mutants.json")["mutants"]
    with multiprocessing.Pool(a.jobs, initializer=_init) as pool:
        verdicts = pool.map(_judge, mutants, chunksize=4)
    report["mutants_wall_s"] = round(time.time() - t0, 1)

    report["groups"] = groups(mutants, verdicts, _v.vk.proof_layout)
    for g in report["groups"]:
        failed |= g["passed"] != g["cases"] or g["cases"] == 0
    report["differential"] = differential(mutants, verdicts)
    failed |= bool(report["differential"]["unexpected"])
    reasons = collections.Counter(why.split(" is ")[0] for _, _, why in verdicts)
    report["python_reasons"] = dict(reasons.most_common())
    report["timing_single_thread"] = timing(a.reps)
    report["result"] = "FAIL" if failed else "PASS"

    os.makedirs(os.path.dirname(RESULTS), exist_ok=True)
    with open(RESULTS, "w") as f:
        json.dump(report, f, indent=1, sort_keys=True)
        f.write("\n")

    print()
    for g in report["groups"]:
        print("%-62s %4d/%-4d %s" % (g["group"], g["passed"], g["cases"], g["expected"]))
    d = report["differential"]
    print("\ndifferential: %d cases, %d equal verdicts, differences: %s" % (d["cases"], d["agree"], d["disagree"] or "none"))
    print("unexpected differences: %s" % (d["unexpected"] or "none"))
    print("timing (one thread): %s" % report["timing_single_thread"])
    if "unit_tests" in report:
        print("unit tests: %s" % report["unit_tests"])
    print(report["result"])
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
