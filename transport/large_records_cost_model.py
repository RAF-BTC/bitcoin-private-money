#!/usr/bin/env python3
"""Cost model for records of 4,696 B, derived from the measured rows of transport/large_records.csv.

Writes transport/large_records_cost_model.csv in the layout of benchmarks/results/cost_model.csv,
with a `records` column added. Every figure is a node-reported size or a difference of two.

Usage: python3 transport/large_records_cost_model.py
"""
import csv
import os
import re

HERE = os.path.dirname(os.path.abspath(__file__))


def main():
    with open(os.path.join(HERE, "large_records.csv"), newline="") as f:
        rows = {r["experiment"]: r for r in csv.DictReader(f)}

    def size(name, what):
        return int(rows[name][f"{what}_vsize"]), int(rows[name][f"{what}_weight"])

    def block_weight(name):
        return int(re.search(r"block weight (\d+) WU", rows[name]["node_result"]).group(1))

    commit = size("self_publish_1_transfer_package", "commit")
    one = size("self_publish_1_transfer_package", "reveal")
    mint = size("self_publish_1_mint_package", "reveal")
    full = size("batch_84_package", "reveal")
    full_mint = size("batch_83_mint_package", "reveal")
    per_input = size("envelopes_79_one_commit", "reveal")
    old = size("control_1_groth16_record_664", "reveal")
    marginal = [(full[i] - one[i]) / 83 for i in (0, 1)]
    single = [commit[i] + one[i] for i in (0, 1)]
    with_commit = [commit[i] + full[i] for i in (0, 1)]

    out = [
        ("commit (1 P2TR in, commit + change P2TR out)", "", *commit, "MEASURED"),
        ("reveal with 1 TRANSFER record of 4,696 B", 1, *one, "MEASURED"),
        ("self-publish per payment (commit + reveal)", 1, *single, "MEASURED"),
        ("reveal with 1 MINT record of 4,768 B", 1, *mint, "MEASURED"),
        ("self-publish of a MINT (commit + reveal)", 1, commit[0] + mint[0], commit[1] + mint[1],
         "MEASURED"),
        ("marginal record in the same envelope", 1, round(marginal[0], 2), round(marginal[1], 2),
         "MEASURED slope (reveal N=84 minus N=1)/83"),
        ("fixed cost per carrier (commit + reveal without its record)", "",
         round(single[0] - marginal[0], 2), round(single[1] - marginal[1], 2),
         "MEASURED difference"),
        ("largest standard envelope, reveal alone", 84, *full,
         "MEASURED (85 records: " + rows["batch_85"]["node_result"].split(";")[0] + ")"),
        ("largest standard envelope with its commit", 84, *with_commit, "MEASURED"),
        ("per record in the largest standard envelope, commit included", 1,
         round(with_commit[0] / 84, 2), round(with_commit[1] / 84, 2), "MEASURED ratio"),
        ("largest standard envelope of MINT records, reveal alone", 83, *full_mint, "MEASURED"),
        ("largest standard reveal with one envelope per input", 79, *per_input,
         "MEASURED (77 while the commit is unconfirmed)"),
        ("block from the default template: 10 envelopes of 84 and one of 2",
         int(rows["block_template_10x84_plus_2"]["records"]),
         int(rows["block_template_10x84_plus_2"]["total_vsize"]),
         block_weight("block_template_10x84_plus_2"),
         "MEASURED (vsize of the carriers; weight of the block)"),
        ("block built by hand, commits included: 10 envelopes of 84 and one of 3",
         int(rows["block_by_hand_10x84_plus_3"]["records"]),
         int(rows["block_by_hand_10x84_plus_3"]["total_vsize"]),
         block_weight("block_by_hand_10x84_plus_3"),
         "MEASURED (vsize of the carriers; weight of the block; one record more: bad-blk-weight)"),
        ("control: reveal with 1 record of 664 B (Groth16), same reveal format", 1, *old,
         "MEASURED"),
    ]
    path = os.path.join(HERE, "large_records_cost_model.csv")
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["item", "records", "vsize", "weight", "kind"])
        w.writerows(out)
    for row in out:
        print("COST", *row, sep=" | ")


if __name__ == "__main__":
    main()
