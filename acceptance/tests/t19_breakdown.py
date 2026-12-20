"""T19 breakdown: where pbit-ledger spends CPU on a block of 100 one-record carriers.
Layouts (100 carriers each, same size): V7 (junk proof, everything else valid), V3 (anchor in the future,
junk proof), V2 (non-canonical nullifier), framing (payload that does not decode).
Usage (from the repo root, node F on 18506): PBIT_BIN_DIR=... python3 -m acceptance.tests.t19_breakdown
"""
import json
import os
import statistics

from acceptance.reader import record as rec
from acceptance.reader.field import R
from acceptance.reader.rpc import RPC
from acceptance.tests import run_t19_t34 as t

N = 100


def main():
    rpc = RPC(18506, t.DATADIR, wallet="f")
    rpc.assert_regtest()
    run = t.Run(rpc, N, 5)
    H = run.H
    res = {"load_before": os.getloadavg(), "ledger_binary_mtime": os.path.getmtime(t.BIN)}

    def carriers(make):
        def mine():
            cs = [H.pub.commit(make()) for _ in range(N)]
            H.rpc.call("generateblock", H.addr, [c["txid"] for c in cs])
            revs = [H.pub.reveal(c, feerate=1.0) for c in cs]
            blk = H.rpc.call("generateblock", H.addr, [r[0] for r in revs])["hash"]
            vs = sum(H.rpc.call("getrawtransaction", r[1], True)["vsize"] for r in revs)
            return {"n_records": N, "reveal_vsize_total": vs, "block": blk}
        return mine

    tip = lambda: rpc.call("getblockcount")
    layouts = {
        "empty": lambda: {"n_records": 0, "reveal_vsize_total": 0, "block": H.rpc.call("generateblock", H.addr, [])["hash"]},
        "V7_junk_proof": carriers(lambda: rec.encode_payload([H.make(proof="junk")])),
        "V3_future_anchor": carriers(lambda: rec.encode_payload([H.make(anchor_height=tip() + 50, proof="junk")])),
        "V2_noncanonical_nf": carriers(lambda: rec.encode_payload([H.make(
            nf_bytes=[(H.fe("nc") + R).to_bytes(32, "little"), H.fe("o").to_bytes(32, "little")], proof="junk")])),
        "framing_error": carriers(lambda: b"\x01\xfd\x98\x02" + H.make(proof="junk")[:600]),
    }
    for name, mine in layouts.items():
        r = run.time_block("T19b " + name, mine, f_sync=False)
        res[name] = {k: r[k] for k in ("b_cpu_s", "b_cpu_median_s", "b_verbose_last_line", "reveal_vsize_total", "load_avg")}
    base = res["empty"]["b_cpu_median_s"]
    for name in layouts:
        if name != "empty":
            res[name]["b_us_per_carrier"] = round((res[name]["b_cpu_median_s"] - base) * 1e6 / N, 1)
    res["load_after"] = os.getloadavg()
    json.dump(res, open(os.path.join(t.OUT, "t19-breakdown.json"), "w"), indent=1)
    print(json.dumps({k: v.get("b_us_per_carrier") for k, v in res.items() if isinstance(v, dict)}))


if __name__ == "__main__":
    main()
