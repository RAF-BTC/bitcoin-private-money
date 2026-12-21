"""T19 breakdown: where pbit-ledger spends CPU on a block of 100 one-record carriers.
Layouts (100 carriers each, same size): V7 (valid proof of another statement, everything else valid),
V3 (anchor in the future), V2 (non-canonical nullifier), V1 (record version 0x00), framing (payload
that does not decode).
Usage (from the repository root):
  PBIT_BIN_DIR=... python3 -m acceptance.tests.t19_breakdown --rpcport PORT --datadir DIR [--tag X]
"""
import argparse
import json
import os

from acceptance.reader import record as rec
from acceptance.reader.pasta import P
from acceptance.tests import run_cross, run_live, run_t19_t34 as t
from acceptance.tools.wallet import fe, le

N = 100


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--tag", default="", help="suffix of the result file")
    a = ap.parse_args()
    run = t.Run(a, N, 5)
    H = run.H
    res = {"load_before": os.getloadavg(), "ledger_binary": run_cross.binary_label()}

    def carriers(make):
        def mine():
            cs = [H.commit(make(), feerate=1.0) for _ in range(N)]
            run.chain.mine()
            revs = [H.pub.reveal(c, feerate=1.0) for c in cs]
            run.chain.mine([r[0] for r in revs])
            return {"n_records": N, "reveal_vsize_total": run.vsize([r[1] for r in revs])}
        return mine

    def empty():
        run.chain.mine()
        return {"n_records": 0, "reveal_vsize_total": 0}

    layouts = {
        "empty": empty,
        "V7_proof_of_another_statement": carriers(lambda: rec.encode_payload([H.junk()])),
        "V3_future_anchor": carriers(lambda: rec.encode_payload([H.junk(anchor_height=H.tip() + 50)])),
        "V2_noncanonical_nf": carriers(lambda: rec.encode_payload([H.junk(nf_bytes=[(P + 1).to_bytes(32, "little"), le(fe("o"))])])),
        "V1_record_version_00": carriers(lambda: rec.encode_payload([b"\x00" + H.junk()[1:]])),
        "framing_error": carriers(lambda: b"\x01\xfd\x58\x13" + H.junk()[:4600]),
    }
    try:
        for name, mine in layouts.items():
            r = run.time_block("T19b " + name, mine, f_sync=False)
            res[name] = {k: r[k] for k in ("b_cpu_s", "b_cpu_median_s", "b_verbose_last_line", "reveal_vsize_total", "load_avg")}
    finally:
        run.prover.close()
    base = res["empty"]["b_cpu_median_s"]
    for name in layouts:
        if name != "empty":
            res[name]["b_us_per_carrier"] = round((res[name]["b_cpu_median_s"] - base) * 1e6 / N, 1)
    res["load_after"] = os.getloadavg()
    with open(os.path.join(t.OUT, "t19-breakdown%s.json" % a.tag), "w") as f:
        json.dump(res, f, indent=1)
    print(json.dumps({k: v.get("b_us_per_carrier") for k, v in res.items() if isinstance(v, dict)}))


if __name__ == "__main__":
    main()
