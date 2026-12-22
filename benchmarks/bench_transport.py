#!/usr/bin/env python3
"""Transport benchmark on an isolated regtest node (Bitcoin Core v32.1).

For N in {1, 2, 8, 32, 84} payments it builds, broadcasts and mines:
  - self-publish: N independent (commit, reveal) pairs, each reveal carrying 1 TRANSFER record;
  - relayer batch: 1 commit + 1 reveal carrying N TRANSFER records in one envelope.
Weights and vsizes are read back from the node and compared with ceil(weight/4) and with the
serialization formula in pbit_tx.weight_of. Records have the exact spec §6.2 length with random bytes.

Usage: python3 -I benchmarks/bench_transport.py <datadir> <rpcport> [feerate_sat_vb=1]
Writes benchmarks/results/transport_txs.csv, transport_summary.csv, transport_meta.json.
"""
import csv
import json
import math
import os
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pbit_tx as T  # noqa: E402
from regtest_rpc import Node  # noqa: E402

NS = [1, 2, 8, 32, 84]         # 84 records: the largest standard envelope (spec §7.2)
RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")


def row(node, mode, n, role, txid, pub=None):
    info = node.cli("getrawtransaction", txid, 2)
    r = {"mode": mode, "n_payments": n, "role": role, "txid": txid,
         "n_inputs": len(info["vin"]), "n_outputs": len(info["vout"]),
         "payload_bytes": pub["payload_bytes"] if pub else 0, "leaf_bytes": pub["leaf_bytes"] if pub else 0,
         "node_weight": info["weight"], "computed_weight": pub["computed_weight"] if pub else "",
         "node_vsize": info["vsize"], "ceil_weight_4": math.ceil(info["weight"] / 4),
         "mempool_vsize": pub["mempool_vsize"] if pub else "", "fee_sat": round(info["fee"] * 1e8),
         "mined_height": node.cli("getblockheader", info["blockhash"])["height"] if info.get("blockhash") else ""}
    r["computed_weight_matches"] = (r["computed_weight"] == r["node_weight"]) if pub else ""
    r["vsize_matches"] = r["node_vsize"] == r["ceil_weight_4"]
    r["feerate_sat_vb"] = round(r["fee_sat"] / r["node_vsize"], 3)
    return r


def main():
    datadir, rpcport = sys.argv[1], sys.argv[2]
    feerate = float(sys.argv[3]) if len(sys.argv) > 3 else 1.0
    node = Node(datadir, rpcport)
    os.makedirs(RES, exist_ok=True)
    for w in ["miner", "relayer", "user"]:
        node.wallet(w)
    if node.cli("getblockcount") < 200:
        node.mine(200)
    node.split("relayer", 10, 1)
    node.split("user", 200, 0.001)   # confirmed UTXOs: commits never chain unconfirmed change

    pubs = []   # (mode, n, publish-result)
    for n in NS:
        for i in range(n):
            pubs.append(("self_publish", n, node.publish("user", [T.random_record()], feerate)))
            if (i + 1) % 10 == 0:
                node.mine(1)
        node.mine(1)
        pubs.append(("relayer_batch", n, node.publish("relayer", [T.random_record() for _ in range(n)], feerate)))
        node.mine(1)

    rows = []
    for mode, n, p in pubs:
        rows.append(row(node, mode, n, "commit", p["commit"]))
        rows.append(row(node, mode, n, "reveal", p["reveal"], p))
    fields = list(rows[1].keys())
    with open(os.path.join(RES, "transport_txs.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)

    summ = []
    for mode in ["self_publish", "relayer_batch"]:
        for n in NS:
            rs = [r for r in rows if r["mode"] == mode and r["n_payments"] == n]
            tot_w = sum(r["node_weight"] for r in rs)
            tot_v = sum(r["node_vsize"] for r in rs)
            summ.append({"mode": mode, "n_payments": n, "n_txs": len(rs),
                         "commit_vsize_total": sum(r["node_vsize"] for r in rs if r["role"] == "commit"),
                         "reveal_vsize_total": sum(r["node_vsize"] for r in rs if r["role"] == "reveal"),
                         "total_weight": tot_w, "total_vsize": tot_v,
                         "vsize_per_payment": round(tot_v / n, 2), "weight_per_payment": round(tot_w / n, 2),
                         "all_vsize_match": all(r["vsize_matches"] for r in rs),
                         "all_computed_weight_match": all(r["computed_weight_matches"] for r in rs if r["role"] == "reveal"),
                         "all_mined": all(r["mined_height"] != "" for r in rs)})
    with open(os.path.join(RES, "transport_summary.csv"), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(summ[0].keys()))
        w.writeheader()
        w.writerows(summ)
    with open(os.path.join(RES, "transport_meta.json"), "w") as f:
        json.dump({"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                   "core": node.cli("getnetworkinfo")["subversion"], "feerate_sat_vb": feerate,
                   "record_len_transfer": T.RECORD_LEN["TRANSFER"],
                   "first_height": min(r["mined_height"] for r in rows)}, f, indent=1)
    for s in summ:
        print(s)


if __name__ == "__main__":
    main()
