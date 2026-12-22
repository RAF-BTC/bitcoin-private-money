#!/usr/bin/env python3
"""Fills one regtest block with relayer carriers of 84 TRANSFER records each, close to the 4 MWU
block limit, then times the reader on that block (fetch over JSON-RPC + strict extraction).
This measures the per-block cost a restoring wallet pays when PBIT data fills whole blocks.

Usage: python3 -I benchmarks/bench_fullblock.py <datadir> <rpcport> [carriers=10]
Writes benchmarks/results/fullblock.json.
"""
import json
import os
import statistics
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pbit_tx as T  # noqa: E402
from regtest_rpc import Node  # noqa: E402
import scan_blocks as S  # noqa: E402

RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
PER_CARRIER = 84               # the largest standard envelope (spec §7.2)


def main():
    datadir, rpcport = sys.argv[1], sys.argv[2]
    carriers = int(sys.argv[3]) if len(sys.argv) > 3 else 10
    node = Node(datadir, rpcport)
    S.configure(datadir, rpcport)
    node.wallet("relayer")
    node.split("relayer", carriers + 2, 0.01)
    for _ in range(carriers):
        node.publish("relayer", [T.random_record() for _ in range(PER_CARRIER)], 1.0)
    bh = node.mine(1)[0]
    blk = node.cli("getblock", bh, 1)
    h = blk["height"]
    fetch, parse, nrec = [], [], 0
    for _ in range(10):
        t0 = time.perf_counter()
        b = S.rpc("getblock", bh, 3)
        t1 = time.perf_counter()
        n = sum(len(S.records_of_input(v)) for tx in b["tx"] for v in tx["vin"])
        t2 = time.perf_counter()
        fetch.append((t1 - t0) * 1e3)
        parse.append((t2 - t1) * 1e3)
        nrec = n
    out = {"load1_at_end": round(os.getloadavg()[0], 2), "height": h, "block_weight": blk["weight"], "n_tx": blk["nTx"], "records": nrec,
           "expected_records": carriers * PER_CARRIER,
           "fetch_ms_median": round(statistics.median(fetch), 2), "fetch_ms_max": round(max(fetch), 2),
           "parse_ms_median": round(statistics.median(parse), 2),
           "parse_us_per_record": round(statistics.median(parse) * 1e3 / max(1, nrec), 2),
           "samples": 10, "reader": "Python strict reader, JSON-RPC getblock verbosity 3"}
    os.makedirs(RES, exist_ok=True)
    with open(os.path.join(RES, "fullblock.json"), "w") as f:
        json.dump(out, f, indent=1)
    print(json.dumps(out, indent=1))


if __name__ == "__main__":
    main()
