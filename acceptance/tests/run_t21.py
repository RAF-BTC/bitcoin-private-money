"""T21: the reader starts from the manifest inscription id and its SHA256 alone (spec §9).

On a regtest node, this script inscribes the pinned verifying-key text, the Poseidon parameters,
the spec, a source archive and a manifest that names them, with the content types of spec §7.3. The
inscriptions are written by the harness itself (tools/btc.py), so no ord wallet is needed. Then:
  * reader/bootstrap.py fetches the five artifacts with getrawtransaction and checks every pin,
    and the reader starts from them;
  * manifests that must be refused are inscribed too (wrong pins, non-canonical text);
  * a manifest that pins the key of a circuit WITHOUT the output range check is accepted: the
    reader has no circuit code and cannot tell (F URGENT 30, spec §8.5.4);
  * with --rebuild-vk the source archive fetched from the chain is unpacked and built, and the
    verifying key derived from it is compared with `vk_sha256`: equal for the honest manifest,
    different for the other one. This is the check that gives the pinned key its meaning;
  * with --ord-url each artifact is compared with what an ord 0.29.2 server returns for its id.

Usage (regtest node with -txindex, funded wallet):
  python3 -m acceptance.tests.run_t21 --rpcport PORT --datadir DIR [--rebuild-vk] [--ord-url http://127.0.0.1:PORT]
"""
import argparse
import hashlib
import io
import json
import lzma
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.request

from acceptance.reader import manifest as mf, secp
from acceptance.reader.bootstrap import BootstrapError, bootstrap
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import first_height, sync_once
from acceptance.tests import run_live
from acceptance.tools import btc

ROOT = run_live.ROOT
OUT = os.path.join(ROOT, "acceptance", "results", "t21")
SOURCE_PATHS = ["Cargo.toml", "Cargo.lock", "crates/pbit-core", "crates/pbit-circuit"]
MUTANT_KEY = os.path.join(ROOT, "acceptance", "vectors", "halo2", "vk-pinned-k11-lanes2-mutant-c6.txt")
CONTENT_TYPES = {"manifest": "application/json", "vk": "text/plain", "source": "application/x-xz",
                 "poseidon_params": "application/json", "spec": "text/markdown"}


def source_archive() -> bytes:
    """tar + xz of the committed circuit crates, the workspace manifest and Cargo.lock (spec §9)."""
    tar = subprocess.run(["git", "-C", ROOT, "archive", "--format=tar", "HEAD"] + SOURCE_PATHS,
                         capture_output=True, check=True).stdout
    return lzma.compress(tar, format=lzma.FORMAT_XZ, preset=9 | lzma.PRESET_EXTREME)


class Inscriber:
    def __init__(self, chain):
        self.chain = chain
        self.pub = btc.Publisher(chain, int.from_bytes(hashlib.sha256(b"F test inscriber key").digest(), "big") % secp.N)

    def inscribe(self, content_type: str, body: bytes) -> str:
        leaf = btc.ord_envelope_script(self.pub.xonly, content_type, body)
        c = self.pub.commit(b"", amount_sat=len(leaf) // 2 + 20000, leaf_override=leaf)
        raw, txid, _, _ = self.pub.reveal(c)
        if not self.chain.mine([raw]):
            raise RuntimeError("the reveal of a %d-byte inscription was not mined" % len(body))
        return txid + "i0"


def rebuild_vk(source: bytes, work: str) -> str:
    """Unpack the archive, build D's circuit from it with tools/f-circuit as the driver crate, and
    return the SHA256 of the pinned text of the key it derives."""
    src = os.path.join(work, "source")
    with tarfile.open(fileobj=io.BytesIO(lzma.decompress(source))) as t:
        for m in t.getmembers():
            if m.name.startswith("/") or ".." in m.name.split("/") or not (m.isfile() or m.isdir()):
                raise RuntimeError("unexpected member in the source archive: %s" % m.name)
        t.extractall(src)
    driver = os.path.join(src, "acceptance", "tools", "f-circuit")
    shutil.copytree(os.path.join(ROOT, "acceptance", "tools", "f-circuit"), driver)
    env = dict(os.environ, CARGO_TARGET_DIR=os.path.join(work, "target"))
    cargo = shutil.which("cargo") or os.path.expanduser("~/.cargo/bin/cargo")
    subprocess.run([cargo, "build", "--release", "--offline"], cwd=driver, env=env, check=True, capture_output=True)
    out = os.path.join(work, "vk")
    printed = subprocess.run([os.path.join(work, "target", "release", "f-circuit"), "vk", out],
                             capture_output=True, text=True, check=True).stdout.strip()
    with open(os.path.join(out, "vk-pinned.txt"), "rb") as f:
        digest = hashlib.sha256(f.read()).hexdigest()
    if digest != printed:
        raise RuntimeError("f-circuit printed a vk_id that is not the SHA256 of the text it wrote")
    return digest


def main():
    ap = argparse.ArgumentParser()
    run_live.node_arguments(ap)
    ap.add_argument("--rebuild-vk", action="store_true", help="build the fetched source archive and compare the key (needs cargo)")
    ap.add_argument("--ord-url", default=None, help="base URL of an ord server indexing the same node")
    a = ap.parse_args()
    chain = run_live.node_chain(a)
    rpc = chain.rpc
    ins = Inscriber(chain)
    steps = []

    def step(name, ok, detail=""):
        steps.append({"step": name, "result": "ok" if ok else "FALLITO", "detail": detail})
        print("[%s] %s %s" % ("ok" if ok else "FALLITO", name, detail), flush=True)

    local = {"vk": run_live.read(run_live.VK_TEXT_PATH), "poseidon_params": run_live.read(run_live.PARAMS_PATH),
             "spec": run_live.read(os.path.join(ROOT, "spec", "PBIT-v0.md")), "source": source_archive()}
    ids = {k: ins.inscribe(CONTENT_TYPES[k], v) for k, v in local.items()}
    issuer_x = secp.xonly(secp.point_mul(secp.G, int.from_bytes(hashlib.sha256(b"F test issuer key").digest(), "big") % secp.N))

    def manifest(**changes):
        sha = lambda b: hashlib.sha256(b).hexdigest()
        m = {"activation_height": rpc.call("getblockcount") + 2, "anchor_window": 2016,
             "asset": {"decimals": 0, "issuer_xonly": issuer_x.hex(), "name": "PBIT-TEST", "supply_cap": 21000000},
             "min_carrier_feerate": 1, "network": "regtest",
             "poseidon_params_inscription": ids["poseidon_params"], "poseidon_params_sha256": sha(local["poseidon_params"]),
             "protocol": "PBIT", "source_inscription": ids["source"], "source_sha256": sha(local["source"]),
             "spec_inscription": ids["spec"], "spec_sha256": sha(local["spec"]), "version": 0,
             "vks": [{"index": 0, "system": mf.SYSTEM_V0, "vk_inscription": ids["vk"], "vk_sha256": sha(local["vk"])}]}
        vk_changes = {k[3:]: v for k, v in changes.items() if k.startswith("vk_")}
        m.update({k: v for k, v in changes.items() if not k.startswith("vk_")})
        m["vks"][0].update(vk_changes)
        return mf.canonical(m)

    # the honest deployment
    text = manifest()
    local["manifest"] = text.encode()
    sha = hashlib.sha256(local["manifest"]).hexdigest()
    ids["manifest"] = ins.inscribe(CONTENT_TYPES["manifest"], local["manifest"])
    art, report = bootstrap(rpc, ids["manifest"], sha)
    step("dal solo id del manifest e dal suo SHA256: cinque artefatti letti dalla catena, pin tutti ok",
         len(report) == 5 and all(r["ok"] for r in report), json.dumps([(r["artifact"], r["bytes"]) for r in report]))
    step("ogni artefatto letto dalla catena è uguale al file locale", all(art[k] == local[k] for k in local))
    step("content-type come in spec §7.3", all(r["content_type"] == CONTENT_TYPES[r["artifact"]] for r in report),
         json.dumps({r["artifact"]: r["content_type"] for r in report}))
    cfg = Config(art["manifest"], sha, ids["manifest"], art["vk"], art["poseidon_params"])
    chain.mine()
    L = Ledger(cfg)
    out = io.StringIO()
    sync_once(L, rpc, out, io.StringIO(), first_height(cfg))
    step("il lettore parte dagli artefatti letti dalla catena e stampa i digest", len(out.getvalue().splitlines()) == 1,
         out.getvalue().strip())

    # manifests that must be refused
    def refused(name, manifest_id, pin):
        try:
            bootstrap(rpc, manifest_id, pin)
            step(name, False, "accettato")
        except BootstrapError as e:
            step(name, True, str(e)[:110])

    refused("pin del manifest sbagliato", ids["manifest"], "00" * 32)
    refused("id di un'inscription che non è un manifest (la spec)", ids["spec"], hashlib.sha256(local["spec"]).hexdigest())
    refused("id inesistente", hashlib.sha256(b"no such tx").hexdigest() + "i0", sha)
    for name, bad in {
        "vk_sha256 diverso dal testo inscritto": manifest(vk_vk_sha256=hashlib.sha256(b"another key").hexdigest()),
        "vk_inscription punta ai parametri Poseidon": manifest(vk_vk_inscription=ids["poseidon_params"]),
        "source_sha256 diverso dall'archivio inscritto": manifest(source_sha256="11" * 32),
        "spec_inscription punta all'archivio del sorgente": manifest(spec_inscription=ids["source"]),
        "manifest non canonico (spazio dopo una virgola)": text.replace(",", ", ", 1),
        "manifest della bozza 0.12 (senza source_*)": mf.canonical({k: v for k, v in json.loads(text).items() if not k.startswith("source_")}),
    }.items():
        refused(name, ins.inscribe("application/json", bad.encode()), hashlib.sha256(bad.encode()).hexdigest())

    # URGENT 30: a manifest that pins the key of a circuit without the output range check
    mutant = run_live.read(MUTANT_KEY)
    ids["mutant_vk"] = ins.inscribe("text/plain", mutant)
    mtext = manifest(vk_vk_inscription=ids["mutant_vk"], vk_vk_sha256=hashlib.sha256(mutant).hexdigest())
    mid = ins.inscribe("application/json", mtext.encode())
    msha = hashlib.sha256(mtext.encode()).hexdigest()
    m_art, m_report = bootstrap(rpc, mid, msha)
    Config(m_art["manifest"], msha, mid, m_art["vk"], m_art["poseidon_params"])
    step("LIMITE (URGENT 30): manifest che fissa la chiave del circuito senza controllo di intervallo: il lettore parte",
         all(r["ok"] for r in m_report), "il testo della chiave non dice quale relazione codifica")

    rebuilt = None
    if a.rebuild_vk:
        work = tempfile.mkdtemp(prefix="f-t21-")
        try:
            t0 = time.time()
            rebuilt = rebuild_vk(art["source"], work)
            step("chiave rigenerata dall'archivio del sorgente letto dalla catena = vk_sha256 del manifest onesto",
                 rebuilt == cfg.manifest["vks"][0]["vk_sha256"], "%s (%.0f s)" % (rebuilt, time.time() - t0))
            step("la stessa chiave rigenerata è diversa dal vk_sha256 del manifest con la chiave sbagliata: il difetto si vede",
                 rebuilt != json.loads(mtext)["vks"][0]["vk_sha256"])
        finally:
            shutil.rmtree(work)

    via_ord = None
    if a.ord_url:
        via_ord = {}
        want = dict(local, mutant_vk=mutant)
        tip = rpc.call("getblockcount")
        for _ in range(240):
            if int(urllib.request.urlopen(a.ord_url + "/blockcount", timeout=5).read()) > tip:
                break
            time.sleep(0.25)
        for k, iid in ids.items():
            with urllib.request.urlopen("%s/content/%s" % (a.ord_url, iid), timeout=20) as r:
                via_ord[k] = {"equal": r.read() == want[k], "content_type": r.headers.get("content-type")}
        step("ord 0.29.2 restituisce gli stessi byte per ogni id", all(v["equal"] for v in via_ord.values()),
             json.dumps({k: v["content_type"] for k, v in via_ord.items()}))

    os.makedirs(OUT, exist_ok=True)
    res = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "node": rpc.call("getnetworkinfo")["subversion"],
           "inscriptions": ids, "manifest_sha256": sha, "bootstrap_report": report, "source_archive_paths": SOURCE_PATHS,
           "source_archive_commit": subprocess.run(["git", "-C", ROOT, "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip(),
           "vk_rebuilt_from_source": rebuilt, "ord_server": via_ord, "steps": steps,
           "result": "ok" if all(s["result"] == "ok" for s in steps) else "FALLITO"}
    with open(os.path.join(OUT, "t21.json"), "w") as f:
        json.dump(res, f, indent=1)
    print("T21: %d / %d" % (sum(s["result"] == "ok" for s in steps), len(steps)))
    raise SystemExit(0 if res["result"] == "ok" else 1)


if __name__ == "__main__":
    main()
