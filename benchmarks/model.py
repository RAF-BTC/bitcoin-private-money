#!/usr/bin/env python3
"""Fees, throughput, storage and restore figures derived from the measured CSV/JSON files.

Every output row says whether a number is MEASURED (read from a results file) or MODEL (arithmetic on
measured inputs, with the assumption written in the row).
Inputs: results/transport_txs.csv, crypto_summary.csv, scan_summary.json, fullblock.json.
Usage: python3 -I benchmarks/model.py
"""
import csv
import json
import math
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pbit_tx as T  # noqa: E402

RES = os.path.join(os.path.dirname(os.path.abspath(__file__)), "results")
NS = [1, 2, 8, 32, 84]
FEERATES = [1, 5, 10, 25, 50, 100]
SHARES = [0.001, 0.01, 0.05]
BLOCK_WU = 4_000_000
INTERVAL_S = 600
BLOCKS_PER_YEAR = 365 * 24 * 3600 // INTERVAL_S


def load():
    txs = list(csv.DictReader(open(os.path.join(RES, "transport_txs.csv"))))
    for r in txs:
        for k in ("n_payments", "node_weight", "node_vsize", "fee_sat"):
            r[k] = int(r[k])
    crypto = {}
    for r in csv.DictReader(open(os.path.join(RES, "crypto_summary.csv"))):
        crypto[(r["metric"], r["threads"])] = r
    scan = json.load(open(os.path.join(RES, "scan_summary.json")))
    full = json.load(open(os.path.join(RES, "fullblock.json")))
    return txs, crypto, scan, full


def write(name, rows):
    with open(os.path.join(RES, name), "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader()
        w.writerows(rows)


def main():
    txs, crypto, scan, full = load()
    cmeta = json.load(open(os.path.join(RES, "crypto_meta.json")))
    load_note = f"; {cmeta['runs']} processes, load1 {cmeta['load1_min']:.1f}-{cmeta['load1_max']:.1f} on {cmeta['cores']} cores"
    commits = [r for r in txs if r["role"] == "commit"]
    canon_commit = min(commits, key=lambda r: r["node_vsize"])           # 1 P2TR input, 2 P2TR outputs
    rev = {(r["mode"], r["n_payments"]): r for r in txs if r["role"] == "reveal" and r["mode"] == "relayer_batch"}
    rv1, rvmax = rev[("relayer_batch", 1)], rev[("relayer_batch", NS[-1])]
    marginal_vb = (rvmax["node_vsize"] - rv1["node_vsize"]) / (NS[-1] - 1)
    marginal_wu = (rvmax["node_weight"] - rv1["node_weight"]) / (NS[-1] - 1)
    fixed_vb = canon_commit["node_vsize"] + rv1["node_vsize"] - marginal_vb
    fixed_wu = canon_commit["node_weight"] + rv1["node_weight"] - marginal_wu
    write("cost_model.csv", [
        {"item": "commit (1 P2TR in, commit + change P2TR out)", "vsize": canon_commit["node_vsize"],
         "weight": canon_commit["node_weight"], "kind": "MEASURED (min over commits; wallet coin selection can add inputs)"},
        {"item": "reveal with 1 TRANSFER record", "vsize": rv1["node_vsize"], "weight": rv1["node_weight"], "kind": "MEASURED"},
        {"item": "marginal record in the same envelope", "vsize": round(marginal_vb, 2), "weight": round(marginal_wu, 2),
         "kind": f"MEASURED slope (reveal N={NS[-1]} minus N=1)/{NS[-1] - 1}"},
        {"item": "fixed cost per carrier (commit + reveal without its record)", "vsize": round(fixed_vb, 2),
         "weight": round(fixed_wu, 2), "kind": "MEASURED difference"},
        {"item": "self-publish per payment", "vsize": canon_commit["node_vsize"] + rv1["node_vsize"],
         "weight": canon_commit["node_weight"] + rv1["node_weight"], "kind": "MEASURED (canonical commit)"}])

    # ---- fees: per-tx ceil(feerate x vsize), as a wallet pays them ----
    fees = []
    for mode in ["self_publish", "relayer_batch"]:
        for n in NS:
            rs = [r for r in txs if r["mode"] == mode and r["n_payments"] == n]
            for fr in FEERATES:
                tot = sum(math.ceil(fr * r["node_vsize"]) for r in rs)
                fixed = math.ceil(fr * fixed_vb)
                fees.append({"mode": mode, "n_payments": n, "feerate_sat_vb": fr,
                             "total_vsize_measured": sum(r["node_vsize"] for r in rs), "fee_total_sat": tot,
                             "fee_per_payment_sat": round(tot / n, 1),
                             "fixed_sat_per_carrier": fixed, "marginal_sat_per_payment": round(fr * marginal_vb, 1),
                             "btc_payer": "user" if mode == "self_publish" else "relayer",
                             "user_btc_sat_per_payment": round(tot / n, 1) if mode == "self_publish" else 0,
                             "relayer_btc_sat_per_payment": round(tot / n, 1) if mode == "relayer_batch" else 0,
                             "kind": "MODEL: measured vsize x feerate"})
    write("fees.csv", fees)

    # ---- throughput: carriers must fit in the share of one block ----
    thr = []
    for share in SHARES:
        budget = int(BLOCK_WU * share)
        cases = [("self_publish", 1, canon_commit["node_weight"] + rv1["node_weight"])]
        cases += [("relayer_batch", n, canon_commit["node_weight"] + rev[("relayer_batch", n)]["node_weight"]) for n in NS]
        for mode, per, carrier_wu in cases:
            carriers = budget // carrier_wu
            ppb = carriers * per
            avg = budget * per / carrier_wu
            thr.append({"share_of_block_weight": share, "budget_wu_per_block": budget, "mode": mode,
                        "records_per_carrier": per, "carrier_weight_wu": carrier_wu,
                        "carriers_per_block": carriers, "payments_per_block": ppb,
                        "payments_per_second": round(ppb / INTERVAL_S, 4), "payments_per_day": ppb * 144,
                        "payments_per_block_averaged": round(avg, 2),
                        "payments_per_second_averaged": round(avg / INTERVAL_S, 4),
                        "kind": "MODEL: measured weights, 4,000,000 WU per block, mean interval 600 s; "
                                "'averaged' lets one carrier use the share of several blocks"})
    write("throughput.csv", thr)

    # ---- latency ----
    g = lambda m, t: crypto[(m, t)]
    steps = [("derive the proving key from the source, once per wallet process, all cores", "prover_context_wall", "all"),
             ("prove, all cores (self-verification included)", "prove_wall", "all"),
             ("prove, 1 thread (self-verification included)", "prove_wall", "1"),
             ("derive the verifying key, once per reader process, all cores", "verifier_context_wall", "all"),
             ("verify one valid proof, 1 thread", "verify_valid_wall", "1"),
             ("verify one invalid proof, 1 thread", "verify_invalid_wall", "1")]
    lat = [{"step": name, "median": g(m, t)["median"], "max": g(m, t)["max"], "unit": "ms", "kind": "MEASURED" + load_note}
           for name, m, t in steps]
    lat += [
        {"step": "first confirmation", "median": round(INTERVAL_S * math.log(2)), "max": round(-INTERVAL_S * math.log(0.05)), "unit": "s",
         "kind": "MODEL: exponential block intervals, mean 600 s; max = 95th percentile"},
        {"step": "receiver can spend (anchor depth >= 6, spec §10)", "median": 6 * INTERVAL_S, "max": "",
         "unit": "s", "kind": "MODEL: mean of 6 intervals"}]
    write("latency.csv", lat)

    # ---- storage (ledger) per record: spec §4/§8 sizes ----
    tiers = [("nullifiers + leaves only", 2 * 32 + 3 * 32),
             ("+ full Merkle tree for path serving (~1 internal node per leaf)", 2 * 32 + 3 * 32 + 3 * 32),
             ("+ record archive for wallet scanning (record + 44 B id)", 2 * 32 + 3 * 32 + 3 * 32 + T.RECORD_LEN["TRANSFER"] + 44)]
    sto = []
    for name, b in tiers:
        for n in NS:
            sto.append({"layout": name, "bytes_per_record": b, "n_payments": n, "db_growth_bytes": b * n,
                        "kind": "MODEL from spec sizes; replace with pbit-ledger save() measurement"})
    write("storage_model.csv", sto)

    # ---- restore: blocks x fetch + records x (ECDH + 3 AEAD tries) + records x parse ----
    ecdh_us = float(g("scan_secp256k1_ecdh_us", "1")["median"])
    aead_us = float(g("scan_chacha20poly1305_decrypt_89B_us", "1")["median"])
    rec_us = ecdh_us + 3 * aead_us + full["parse_us_per_record"]
    fetch_full_ms = full["fetch_ms_median"]
    rest = []
    for share in SHARES:
        for mode, n in [("self_publish", 1), ("relayer_batch", 32)]:
            ppb = [t for t in thr if t["share_of_block_weight"] == share and t["mode"] == mode
                   and t["records_per_carrier"] == n][0]["payments_per_block_averaged"]
            recs = round(ppb * BLOCKS_PER_YEAR)
            t_rec = recs * rec_us / 1e6
            t_blk = BLOCKS_PER_YEAR * fetch_full_ms / 1e3
            rest.append({"share": share, "mode": mode, "records_per_carrier": n, "records_per_year": recs,
                         "crypto_scan_s": round(t_rec, 1), "block_fetch_s_full_blocks": round(t_blk, 1),
                         "restore_one_year_s": round(t_rec + t_blk, 1),
                         "per_record_us": round(rec_us, 2), "fetch_ms_per_full_block": fetch_full_ms,
                         "kind": "MODEL: measured ECDH and AEAD per record, proofs not verified again, and Python strict "
                                 "reader on a full regtest block of PBIT records; 1 thread; mainnet blocks differ"})
    write("restore_model.csv", rest)
    # ---- components: record fields (spec §6.2) and envelope framing (measured leaf/payload sizes) ----
    comp = [{"component": f"record.{name}", "bytes": b, "where": "witness (tapscript push)",
             "kind": "SPEC §6.2"} for name, b in T.RECORD_FIELDS]
    for n in NS:
        r = rev[("relayer_batch", n)]
        pl, lf = int(r["payload_bytes"]), int(r["leaf_bytes"])
        comp.append({"component": f"envelope N={n}: payload framing (varint count + varbytes lengths)",
                     "bytes": pl - n * T.RECORD_LEN["TRANSFER"], "where": "witness", "kind": "MEASURED"})
        comp.append({"component": f"envelope N={n}: leaf overhead (key, CHECKSIG, IF/ENDIF, tag, version, push opcodes)",
                     "bytes": lf - pl, "where": "witness", "kind": "MEASURED"})
    comp.append({"component": "reveal witness: Schnorr signature + control block + element lengths",
                 "bytes": 64 + 33 + 1 + 1 + 1 + 3, "where": "witness", "kind": "SPEC (BIP341), leaf length prefix 3 B"})
    write("components.csv", comp)

    # ---- per N: sizes measured, CPU and storage as MODEL from measured unit costs ----
    prove_ms = float(g("prove_wall", "all")["median"])
    verify_ms = float(g("verify_valid_wall", "1")["median"])
    pern = []
    for n in NS:
        selfr = [r for r in txs if r["mode"] == "self_publish" and r["n_payments"] == n]
        batr = [r for r in txs if r["mode"] == "relayer_batch" and r["n_payments"] == n]
        pern.append({"n_payments": n, "record_bytes_total": n * T.RECORD_LEN["TRANSFER"],
                     "self_publish_weight": sum(r["node_weight"] for r in selfr),
                     "self_publish_vsize": sum(r["node_vsize"] for r in selfr),
                     "relayer_batch_weight": sum(r["node_weight"] for r in batr),
                     "relayer_batch_vsize": sum(r["node_vsize"] for r in batr),
                     "prove_total_s_all_cores": round(n * prove_ms / 1e3, 2),
                     "verify_total_ms_1_thread": round(n * verify_ms, 2),
                     "scan_ms_for_n_records": round(n * rec_us / 1e3, 3),
                     "db_growth_bytes_min_max": f"{tiers[0][1] * n}-{tiers[2][1] * n}",
                     "kind": "sizes MEASURED; CPU = n x measured unit cost (MODEL)"})
    write("per_n.csv", pern)
    print("cost_model:", open(os.path.join(RES, "cost_model.csv")).read())


if __name__ == "__main__":
    main()
