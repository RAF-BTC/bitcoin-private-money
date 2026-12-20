"""Phase 11: which manifests does pbit-ledger accept? (B `Manifest::from_canonical_json` + `validate()` +
`Ledger::with_verifier`). Each variant of the run_live manifest is written canonically (unless the case
is about non-canonical text), pinned by its own SHA256, and given to `pbit-ledger sync` on a fresh state.
Also checks F's reader (Config) on the same variants.
Usage (from the repo root, node F on 18506, after run_live): PBIT_BIN_DIR=... python3 -m acceptance.tests.manifest_probe
"""
import copy
import hashlib
import json
import os
import subprocess
import tempfile

from acceptance.reader.ledger import Config
from acceptance.tests import run_live

ROOT = run_live.ROOT
BIN_DIR = os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release"))
LEDGER = os.path.join(BIN_DIR, "pbit-ledger")
LIVE = os.path.join(ROOT, "acceptance", "results", "live")
COOKIE = os.path.join(ROOT, "acceptance", ".regtest-F", "regtest", ".cookie")


def canon(m):
    return json.dumps(m, sort_keys=True, separators=(",", ":"))


def main():
    res = json.load(open(os.path.join(LIVE, "live-results.json")))
    base, mid = res["manifest"], res["manifest_id"]
    t, i = mid.split("i")
    mid_hex = (bytes.fromhex(t)[::-1] + int(i).to_bytes(4, "little")).hex()
    vk = os.path.join(LIVE, "vk-test-trapdoor.bin")

    def var(f):
        m = copy.deepcopy(base)
        f(m)
        return canon(m)

    cases = {
        "baseline": canon(base),
        "anchor_window_0": var(lambda m: m.update(anchor_window=0)),
        "anchor_window_u32_max": var(lambda m: m.update(anchor_window=4294967295)),
        "min_carrier_feerate_0": var(lambda m: m.update(min_carrier_feerate=0)),
        "activation_height_0": var(lambda m: m.update(activation_height=0)),
        "name_with_terminal_escape": var(lambda m: m["asset"].update(name="PBIT\u001b[31mRED\u001b[0m")),
        "decimals_255": var(lambda m: m["asset"].update(decimals=255)),
        "supply_cap_2^63+1": var(lambda m: m["asset"].update(supply_cap=2 ** 63 + 1)),
        "supply_cap_2^63": var(lambda m: m["asset"].update(supply_cap=2 ** 63)),
        "supply_cap_0": var(lambda m: m["asset"].update(supply_cap=0)),
        "name_32_chars": var(lambda m: m["asset"].update(name="N" * 32)),
        "name_33_chars": var(lambda m: m["asset"].update(name="N" * 33)),
        "name_empty": var(lambda m: m["asset"].update(name="")),
        "name_with_DEL_0x7f": var(lambda m: m["asset"].update(name="PBIT\u007f")),
        "network_mainnet": var(lambda m: m.update(network="mainnet")),
        "version_1": var(lambda m: m.update(version=1)),
        "vk_index_1_only": var(lambda m: m["vks"][0].update(index=1)),
        "spec_inscription_index_01": var(lambda m: m.update(spec_inscription=m["spec_inscription"].split("i")[0] + "i01")),
        "params_inscription_uppercase": var(lambda m: m.update(poseidon_params_inscription=m["poseidon_params_inscription"].upper().replace("I", "i"))),
        "extra_field": var(lambda m: m.update(extra="x")),
        "missing_spec_inscription": var(lambda m: m.pop("spec_inscription")),
        "issuer_not_on_curve": var(lambda m: m["asset"].update(issuer_xonly="ff" * 32)),
        "non_canonical_whitespace": canon(base).replace(",", ", ", 1),
        "duplicate_key": canon(base).replace('{"activation_height":', '{"activation_height":1,"activation_height":', 1),
        "unicode_escape_in_name": canon(base).replace('"PBIT-TEST"', '"PBIT\\u002dTEST"'),
    }
    out = {}
    tmp = tempfile.mkdtemp()
    for name, text in cases.items():
        p = os.path.join(tmp, "m.json")
        open(p, "w").write(text)
        sha = hashlib.sha256(text.encode()).hexdigest()
        st = os.path.join(tmp, name + ".state")
        r = subprocess.run([LEDGER, "sync", "--rpc-url", "http://127.0.0.1:18506", "--cookie", COOKIE, "--state", st,
                            "--manifest-sha256", sha, "--manifest", p, "--manifest-id", mid_hex, "--vk", vk],
                           capture_output=True, text=True)
        try:
            Config(json.loads(text), mid, {0: open(vk, "rb").read()}, params_file=run_live.PARAMS,
                   manifest_sha256=sha, manifest_text=text)
            f_res = "accepted"
        except Exception as e:
            f_res = "refused: %s" % str(e)[:120]
        out[name] = {"b_rc": r.returncode, "b": "accepted" if r.returncode == 0 else (r.stderr.strip().splitlines() or ["?"])[-1][:160],
                     "f_reader": f_res}
        print("%-30s B: %-60s F: %s" % (name, out[name]["b"][:60], f_res[:60]))
    json.dump(out, open(os.path.join(ROOT, "acceptance", "results", "manifest-probe.json"), "w"), indent=1)


if __name__ == "__main__":
    main()
