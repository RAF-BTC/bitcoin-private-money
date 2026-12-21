"""Independent regeneration of the Poseidon constants of the spec (§2.1, §11.2).

P128Pow5T3 on the Pallas base field: width 3, R_F = 8, R_P = 56, x^5. The constants are produced by
grain.py (written from the reference script of the Poseidon authors) and compared with
  * the constants of halo2_poseidon 0.2.1, exported by acceptance/tools/f-halo2-vectors;
  * the file D exports to params/ (--compare), which the manifest pins.

Usage (from the repository root):
  python3 -m acceptance.reader.regen_params_pallas [--compare params/poseidon-pallas-p128pow5t3-v0.json]

Writes:
  acceptance/params/poseidon-pallas-p128pow5t3-v0.F.json
  acceptance/results/poseidon-pallas-regen-report.json
"""
import argparse
import hashlib
import json
import os
import time

from . import grain, poseidon_pallas
from .pasta import P

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
T, R_F, R_P = 3, poseidon_pallas.R_F, poseidon_pallas.R_P


def constants_bytes(ark, mds) -> bytes:
    """Round constants row-major, then the MDS matrix row-major; 32 bytes little-endian each."""
    return b"".join(int(x).to_bytes(32, "little") for rows in (ark, mds) for row in rows for x in row)


def _le_rows(rows):
    return [[int.from_bytes(bytes.fromhex(h), "little") for h in row] for row in rows]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--compare", default=os.path.join("params", "poseidon-pallas-p128pow5t3-v0.json"),
                    help="params JSON exported by D (round_constants and mds as 0x big-endian hex)")
    a = ap.parse_args()
    ark, mds = grain.p128pow5t3_pallas()
    a1, a2, a3 = grain.algorithm_1(mds, T, P), grain.algorithm_2(mds, T, P), grain.algorithm_3(mds, T, P)
    rf_ref, rp_ref = grain.round_numbers(T, P, 255)
    lfsr = grain.GrainLFSR(field=1, sbox=0, n=255, t=T, r_f=R_F, r_p=R_P)
    grain.round_constants(lfsr, 255, T, R_F, R_P, P)
    mds_ref, drawn, _ = grain.mds_reference(lfsr, 255, T, P)
    script = os.path.join(HERE, "params", "generate_params_poseidon.reference.sage")
    report = {
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "instance": "P128Pow5T3, Pallas base field, t=3, R_F=8, R_P=56, alpha=5",
        "reference_script_sha256": hashlib.sha256(open(script, "rb").read()).hexdigest(),
        "round_constants": len(ark) * T,
        "mds_first_candidate_passes_reference_tests": bool(a1[0] and a2[0] and a3[0]),
        "reference_mds_procedure": {"candidates_drawn": drawn, "equals_first_candidate": mds_ref == mds},
        "algorithm_1": list(a1), "algorithm_2": list(a2), "algorithm_3": list(a3),
        "charpoly_of_M^i_irreducible_i_1_to_2t": grain.minimal_poly_irreducible_up_to(mds, T, 2 * T, P),
        "reference_round_numbers_M128_with_margin": {"R_F": rf_ref, "R_P": rp_ref},
        "spec_round_numbers": {"R_F": R_F, "R_P": R_P},
        "spec_vs_reference_rounds": "equal" if (rf_ref, rp_ref) == (R_F, R_P) else "DIFFERENT",
        "F_constants_sha256_le32": hashlib.sha256(constants_bytes(ark, mds)).hexdigest(),
        "F_constants_bytes": len(constants_bytes(ark, mds)),
    }

    lib_path = os.path.join(HERE, "vectors", "halo2", "poseidon.json")
    lib = json.load(open(lib_path))
    lib_ark, lib_mds = _le_rows(lib["round_constants"]), _le_rows(lib["mds"])
    report["comparison_with_halo2_poseidon_0.2.1"] = {
        "source": "acceptance/vectors/halo2/poseidon.json (Spec::constants() of P128Pow5T3, exported by tools/f-halo2-vectors)",
        "rounds_equal": (lib["full_rounds"], lib["partial_rounds"]) == (R_F, R_P),
        "round_constants_equal": lib_ark == ark,
        "mds_equal": lib_mds == mds,
        "library_constants_sha256_le32": hashlib.sha256(constants_bytes(lib_ark, lib_mds)).hexdigest(),
    }

    try:
        raw = open(os.path.join(os.path.dirname(HERE), a.compare), "rb").read()
        d = json.loads(raw)
        d_ark = [[int(x, 16) for x in r] for r in d["round_constants"]]
        d_mds = [[int(x, 16) for x in r] for r in d["mds"]]
        report["comparison_with_D_export"] = {
            "path": a.compare,
            "sha256_file": hashlib.sha256(raw).hexdigest(),
            "modulus_equal": int(d["field_modulus"], 16) == P,
            "shape_equal": (d["width"], d["rate"], d["alpha"], d["full_rounds"], d["partial_rounds"]) == (T, 2, 5, R_F, R_P),
            "tags_equal": d["tags"] == poseidon_pallas.TAGS,
            "round_constants_equal": d_ark == ark,
            "mds_equal": d_mds == mds,
            "D_constants_sha256_le32": hashlib.sha256(constants_bytes(d_ark, d_mds)).hexdigest(),
        }
    except FileNotFoundError:
        report["comparison_with_D_export"] = {"path": a.compare, "status": "file not found"}

    out = {"name": "pbit-poseidon-pallas-p128pow5t3-v0", "field_modulus": str(P), "field_bits": 255,
           "generator": "F acceptance/reader/grain.py: Grain LFSR of generate_params_poseidon.sage (field=1, sbox=0, n=255, t=3, R_F=8, R_P=56); constants by rejection sampling; MDS = first Cauchy candidate",
           "mds_security_tests_applied": True,
           "permutation": "width 3; 4 full rounds, 56 partial rounds (S-box on state[0]), 4 full rounds; each round: add ark[round], S-box x^5, multiply by mds (new_i = sum_j mds[i][j]*state[j])",
           "sponge": "state (0, 0, tag); inputs zero-padded to an even count, added two at a time to state[0], state[1], then the permutation; output state[0]",
           "tags": poseidon_pallas.TAGS,
           "widths": [{"width": T, "rate": 2, "capacity": 1, "full_rounds": R_F, "partial_rounds": R_P, "alpha": 5,
                       "ark": [[str(x) for x in row] for row in ark], "mds": [[str(x) for x in row] for row in mds]}]}
    with open(os.path.join(HERE, "params", "poseidon-pallas-p128pow5t3-v0.F.json"), "w") as f:
        json.dump(out, f, indent=2, sort_keys=True)
        f.write("\n")
    with open(os.path.join(HERE, "results", "poseidon-pallas-regen-report.json"), "w") as f:
        json.dump(report, f, indent=2, sort_keys=True)
        f.write("\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    ok = (report["mds_first_candidate_passes_reference_tests"] and report["spec_vs_reference_rounds"] == "equal"
          and report["reference_mds_procedure"] == {"candidates_drawn": 1, "equals_first_candidate": True}
          and all(report["comparison_with_halo2_poseidon_0.2.1"][k] for k in ("rounds_equal", "round_constants_equal", "mds_equal"))
          and all(v for k, v in report["comparison_with_D_export"].items() if k.endswith("_equal")))
    raise SystemExit(0 if ok else 1)


if __name__ == "__main__":
    main()
