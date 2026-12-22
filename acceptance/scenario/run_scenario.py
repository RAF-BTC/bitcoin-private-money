"""Acceptance scenario (mandate §5, decisions/02-wave2-plan.md): Alice 100 -> Bob 37 / 63 -> Carla 12 / 25.

Two runs on a fresh regtest node each:
  self    : no optional service (every record self-published by the wallet);
  relayer : as 'self', but Bob -> Carla goes through A's relayer (internal fee 0, so balances stay 63/25/12).
In each run:
  * deployment: the pinned verifying-key text written by tools/f-circuit from D's pbit-circuit (no setup,
    no key file), a canonical manifest pinning it and D's Poseidon parameters; the manifest id is
    SHA256(manifest) || u32 0 and the inscription ids are synthetic (T21 inscribes them: run_extra.py ext);
  * three wallets with separate --home directories (no shared database);
  * after every step F's Python reader (proofs verified by its own Halo 2 verifier) and B's pbit-ledger
    print the same state digest at every height;
  * Bob is restored from scratch (home deleted; backup = 12 words + birth height) and must see 25;
  * an invalid record (valid anchor, wrong proof) plus a malformed one are injected: the state does not change;
  * a 2-block reorg: both readers converge on the new chain and balances are unchanged.
Usage (from the repository root; the ports must be free):
  python3 -m acceptance.scenario.run_scenario [--mode both|self|relayer] [--workdir DIR]
The node, the wallets and the relayer state live under --workdir (default: a new temporary directory,
outside the repository); only the status and the command log are written to results/scenario/.
Exit code: 0 all ok; 1 a step failed (see results/scenario/scenario-status.json); 2 not executed (missing binary).
"""
import argparse
import hashlib
import json
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import time

from acceptance.reader import manifest as mf, record as rec, secp
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import first_height, sync_once
from acceptance.reader.rpc import RPC
from acceptance.tests import run_cross, run_live
from acceptance.tools import btc
from acceptance.tools.chain import NodeChain
from acceptance.tools.wallet import F_CIRCUIT, fe, le

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN_DIR = os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release"))  # binaries under test
RES = os.path.join(ROOT, "acceptance", "results", "scenario")
PBIT = os.path.join(BIN_DIR, "pbit")
RELAYER = os.path.join(BIN_DIR, "pbit-relayer")
LEDGER = os.path.join(BIN_DIR, "pbit-ledger")
PARAMS = run_live.PARAMS_PATH
ISSUER_K = int.from_bytes(hashlib.sha256(b"F scenario issuer").digest(), "big") % secp.N
CONF = int(os.environ.get("PBIT_CONF", "7"))  # blocks mined per step; wallets anchor at depth >= 6 (spec §10)


class Fail(Exception):
    pass


class Scenario:
    def __init__(self, a):
        self.a = a
        os.makedirs(RES, exist_ok=True)
        self.work = a.workdir or tempfile.mkdtemp(prefix="f-scenario-")
        self.status = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs": {}}
        self.cmdlog = open(self.cmdlog_path(), "w")

    def cmdlog_path(self):
        return os.path.join(RES, "commands.log")

    # ------------------------------------------------------------------ plumbing
    def sh(self, args, check=True):
        r = subprocess.run(args, capture_output=True, text=True, timeout=1800)
        # charter: no seeds or keys in logs, even ephemeral test ones. Redact secret arguments and the output
        # of commands that print backup words.
        shown = []
        for k, x in enumerate(args):
            shown.append("<redacted>" if k > 0 and args[k - 1] in ("--words", "--issuer-key") else x)
        secret_out = any(x in ("init", "restore", "create") for x in args[1:4])
        so = "<output redacted: may contain backup words>\n" if secret_out else r.stdout[-3000:]
        self.cmdlog.write("$ %s\n[rc=%d]\n%s%s\n" % (" ".join(shown), r.returncode, so, r.stderr[-3000:]))
        self.cmdlog.flush()
        if check and r.returncode != 0:
            raise Fail("command failed: %s\n%s" % (" ".join(shown), (r.stderr or r.stdout)[-800:]))
        return r.stdout

    def cli(self, *args, wallet=None):
        base = ["bitcoin-cli", "-regtest", "-datadir=" + self.datadir, "-rpcport=%d" % self.a.rpcport]
        if wallet:
            base.append("-rpcwallet=" + wallet)
        return self.sh(base + list(args)).strip()

    def mine(self, n):
        self.cli("-generate", str(n), wallet="scenario")

    def step(self, name, ok, detail=""):
        self.cur["steps"].append({"step": name, "result": "ok" if ok else "FALLITO", "detail": detail})
        print("[%s] %s %s" % ("ok" if ok else "FALLITO", name, detail), flush=True)
        if not ok:
            raise Fail(name + " " + detail)

    # ------------------------------------------------------------------ node + deployment
    def start(self, tag):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", self.a.rpcport)) == 0:
                raise Fail("port %d busy: stop the node using it first" % self.a.rpcport)
        self.dir = os.path.join(self.work, tag)
        if os.path.exists(self.dir):
            shutil.rmtree(self.dir)   # only the scenario's own run directory
        os.makedirs(self.dir)
        self.datadir = os.path.join(self.dir, "regtest-node")
        env = dict(os.environ, RPCPORT=str(self.a.rpcport), P2PPORT=str(self.a.p2pport), DATADIR=self.datadir)
        subprocess.run([os.path.join(ROOT, "infra", "regtest.sh"), "start", "scenario-" + tag], env=env, check=True,
                       stdout=subprocess.DEVNULL)
        self.rpc = RPC(self.a.rpcport, self.datadir)
        self.rpc.assert_regtest()
        self.cli("createwallet", "scenario")
        self.mine(110)
        dep = os.path.join(self.dir, "deploy")
        self.write_deployment(dep, int(self.cli("getblockcount")) + 1, {})
        self.manifest_id = (hashlib.sha256(self.manifest_text.encode()).digest() + struct.pack("<I", 0)).hex()
        self.deployment = self.wallet_deployment(dep, "scenario")
        self.cur["deployment"] = {"manifest_sha256": self.manifest_sha256, "vk_id": self.vk_id,
                                  "activation": self.manifest["activation_height"]}
        self.mine(1 + CONF)
        self.L = self.B = None

    def write_deployment(self, dep, activation, ids):
        """The pinned VK text from D's circuit, the artifacts, and the canonical manifest that pins them.
        `ids` gives the real inscription ids, when the artifacts are inscribed (run_extra.py)."""
        self.vk_id = self.sh([F_CIRCUIT, "vk", dep]).strip()
        self.vk_path = os.path.join(dep, "vk-pinned.txt")
        self.params_path = os.path.join(dep, "poseidon-params.json")
        self.spec_path = os.path.join(dep, "PBIT-v0.md")
        shutil.copyfile(PARAMS, self.params_path)
        shutil.copyfile(os.path.join(ROOT, "spec", "PBIT-v0.md"), self.spec_path)
        sha = lambda path: hashlib.sha256(run_live.read(path)).hexdigest()
        synthetic = lambda name: hashlib.sha256(("F synthetic %s inscription" % name).encode()).hexdigest() + "i0"
        assert sha(self.vk_path) == self.vk_id
        manifest = {"activation_height": activation, "anchor_window": 2016, "min_carrier_feerate": 1,
                    "asset": {"decimals": 0, "issuer_xonly": secp.xonly(secp.point_mul(secp.G, ISSUER_K)).hex(),
                              "name": "PBIT-TEST", "supply_cap": 21000000},
                    "network": "regtest", "protocol": "PBIT", "version": 0,
                    "poseidon_params_inscription": ids.get("params", synthetic("params")),
                    "poseidon_params_sha256": sha(self.params_path),
                    "source_inscription": ids.get("source", synthetic("source")),
                    "source_sha256": ids.get("source_sha256", hashlib.sha256(b"F synthetic source archive").hexdigest()),
                    "spec_inscription": ids.get("spec", synthetic("spec")), "spec_sha256": sha(self.spec_path),
                    "vks": [{"index": 0, "system": mf.SYSTEM_V0, "vk_inscription": ids.get("vk", synthetic("vk")),
                             "vk_sha256": self.vk_id}]}
        self.manifest_text = mf.canonical(manifest)
        self.manifest = manifest
        self.manifest_path = os.path.join(dep, "manifest.json")
        with open(self.manifest_path, "w") as f:
            f.write(self.manifest_text)
        self.manifest_sha256 = hashlib.sha256(self.manifest_text.encode()).hexdigest()

    def wallet_deployment(self, dep, core_wallet):
        """The deployment file handed to `pbit init`. Since Δ12 it names no key file: the wallet
        derives both keys from its circuit code and checks the verifying key against the manifest."""
        path = os.path.join(dep, "deployment-%s.json" % core_wallet)
        with open(path, "w") as f:
            json.dump({"network": "regtest", "manifest_path": self.manifest_path, "manifest_id": self.manifest_id,
                       "manifest_sha256": self.manifest_sha256, "rpc_url": "http://127.0.0.1:%d" % self.a.rpcport,
                       "cookie_file": os.path.join(self.datadir, "regtest", ".cookie"), "core_wallet": core_wallet,
                       "feerate_sat_vb": 2.0}, f, indent=1)
        return path

    def stop(self):
        try:
            self.cli("stop")
        except Fail:
            pass
        for _ in range(60):  # wait until the RPC port is released before the next run
            with socket.socket() as s:
                if s.connect_ex(("127.0.0.1", self.a.rpcport)) != 0:
                    return
            time.sleep(0.5)

    def relayer_init(self, state, core_wallet, extra=()):
        """`pbit-relayer init`. The relayer derives its verifying key from the circuit, as the ledger does."""
        self.sh([RELAYER, "init", "--state", state, "--rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                 "--cookie", os.path.join(self.datadir, "regtest", ".cookie"), "--wallet", core_wallet,
                 "--manifest", self.manifest_path, "--manifest-id", self.manifest_id,
                 "--manifest-sha256", self.manifest_sha256, "--min-fee", "0"] + list(extra))
        return state

    # ------------------------------------------------------------------ readers
    def py_ledger(self):
        """F's reader, kept for the whole run and brought to the tip (it follows reorgs itself)."""
        if self.L is None:
            cfg = Config(run_live.read(self.manifest_path), self.manifest_sha256, self.manifest_id,
                         run_live.read(self.vk_path), run_live.read(self.params_path))
            self.L = Ledger(cfg)
        with open(os.devnull, "w") as null:
            sync_once(self.L, self.rpc, null, null, first_height(self.L.cfg))
        return self.L

    def b_ledger(self, state=None):
        return run_cross.RustLedger(self.a.rpcport, self.datadir, state or os.path.join(self.dir, "pbit-ledger.state"),
                                    self.manifest_path, self.manifest_sha256, self.manifest_id)

    def b_digests(self):
        if self.B is None:
            self.B = self.b_ledger()
        self.sh(self.B.sync_args())
        return self.B.digests()[0]

    def readers_agree(self, label):
        L = self.py_ledger()
        b = self.b_digests()
        hs = sorted(L.digests)
        diff = [h for h in hs if b.get(h) != L.digests[h].hex()]
        self.step("lettori Python e Rust concordi: " + label, not diff and len(hs) > 0, "altezze %d, diverse %s" % (len(hs), diff[:5]))
        return L

    # ------------------------------------------------------------------ wallets
    def pbit(self, who, *args):
        return self.sh([PBIT, "--home", self.homes[who]] + list(args))

    def balance(self, who):
        self.pbit(who, "sync")
        m = re.search(r"Balance:\s+(\d+)\s+spendable", self.pbit(who, "balance"))
        return int(m.group(1)) if m else None

    def balances(self):
        return tuple(self.balance(w) for w in ("alice", "bob", "carla"))

    # ------------------------------------------------------------------ one run
    def once(self, mode):
        self.cur = {"mode": mode, "steps": []}
        self.status["runs"][mode] = self.cur
        try:
            self.start(mode)
            self.homes = {w: os.path.join(self.dir, "home-" + w) for w in ("alice", "bob", "carla")}
            birth = int(self.cli("getblockcount"))
            for w in self.homes:
                self.pbit(w, "init", "--deployment", self.deployment, "--birth", str(birth))
            addr = {w: self.pbit(w, "address").strip() for w in self.homes}
            self.pbit("alice", "sync")
            self.pbit("alice", "mint", "--issuer-key", "%064x" % ISSUER_K, "--to", addr["alice"], "100")
            self.mine(CONF)
            self.step("Alice riceve 100", self.balance("alice") == 100)
            self.readers_agree("dopo MINT")
            self.pbit("alice", "send", "37", addr["bob"], "--self-publish")
            self.mine(CONF)
            b = self.balances()
            self.step("Alice 63 / Bob 37", b[:2] == (63, 37), str(b))
            self.readers_agree("dopo Alice -> Bob")
            if mode == "relayer":
                rstate = self.relayer_init(os.path.join(self.dir, "relayer-state"), "scenario")
                raddr = self.sh([RELAYER, "address", "--state", rstate]).strip()
                self.pbit("bob", "sync")
                self.pbit("bob", "send", "12", addr["carla"], "--relayer-fee", "0", "--relayer-address", raddr)
                f = os.path.join(self.dir, "bob-to-carla.pbit")
                self.pbit("bob", "export-record", "--out", f)
                self.sh([RELAYER, "submit", "--state", rstate, f])
                self.sh([RELAYER, "publish", "--state", rstate, "--max-batch", "8"])
            else:
                self.pbit("bob", "sync")
                self.pbit("bob", "send", "12", addr["carla"], "--self-publish")
            self.mine(CONF)
            b = self.balances()
            self.step("saldi 63 / 25 / 12", b == (63, 25, 12), str(b))
            self.readers_agree("dopo Bob -> Carla")
            # Bob from scratch: backup = 12 words + birth height
            words = json.load(open(os.path.join(self.homes["bob"], "wallet.json")))["mnemonic"]
            shutil.rmtree(self.homes["bob"])
            self.pbit("bob", "restore", "--words", words, "--birth", str(birth), "--deployment", self.deployment)
            self.step("ripristino di Bob da zero: 25", self.balance("bob") == 25)
            # invalid records: anchor valid, proof wrong; plus a truncated record
            L = self.py_ledger()
            before = (L.root, L.leaf_count, len(L.nullifiers), L.minted, L.burned)
            self.inject_invalid()
            self.mine(1)
            L = self.py_ledger()
            after = (L.root, L.leaf_count, len(L.nullifiers), L.minted, L.burned)
            rej = [x[4] for x in L.log if x[0] == max(L.digests)]
            self.step("record invalidi non alterano lo stato", after == before and len(rej) >= 2, "esiti %s" % rej)
            self.readers_agree("dopo record invalidi")
            # 2-block reorg
            tip = int(self.cli("getblockcount"))
            self.cli("invalidateblock", self.cli("getblockhash", str(tip - 1)))
            for _ in range(3):
                self.cli("generateblock", self.cli("getnewaddress", wallet="scenario"), "[]")
            L = self.readers_agree("dopo reorg di 2 blocchi")
            b = self.balances()
            self.step("saldi dopo la reorg", b == (63, 25, 12), str(b))
            self.fresh_reader_agrees(L)
            self.cur["result"] = "ok"
        except Fail as e:
            self.cur["result"] = "FALLITO"
            self.cur["error"] = str(e)[:1500]
        finally:
            self.stop()

    def fresh_reader_agrees(self, L):
        """A reader started from scratch must give the digests of the one that followed the whole run."""
        self.L = None
        fresh = self.py_ledger()
        self.step("lettore Python nuovo = lettore che ha seguito tutta la corsa", fresh.digests == L.digests,
                  "altezze %d" % len(fresh.digests))

    def inject_invalid(self):
        """One carrier with a record that passes every cheap check and carries the valid proof of another
        statement, and a truncated copy of it."""
        chain = NodeChain(RPC(self.a.rpcport, self.datadir, wallet="scenario"))
        pub = btc.Publisher(chain, int.from_bytes(hashlib.sha256(b"F scenario injector").digest(), "big") % secp.N)
        tip = int(self.cli("getblockcount"))
        epk = b"\x02" + secp.G[0].to_bytes(32, "big")
        bad = rec.encode_record(rec.KIND_TRANSFER, 0, tip, rec.EXPIRY_NONE, [le(fe("scenario", "a")), le(fe("scenario", "b"))],
                                [le(fe("scenario", c)) for c in "cde"], epk, [bytes(89)] * 3, run_live.foreign_proof())
        raw, _, _, _ = pub.reveal(pub.commit(rec.encode_payload([bad, bad[:-1]])))
        chain.rpc.call("sendrawtransaction", raw)

    def main(self):
        missing = [os.path.relpath(p, ROOT) for p in (PBIT, RELAYER, LEDGER, F_CIRCUIT, PARAMS) if not os.path.exists(p)]
        if missing:
            self.status["result"] = "NON ESEGUITO"
            self.status["missing"] = missing
            print("NON ESEGUITO: mancano", missing)
            json.dump(self.status, open(os.path.join(RES, "scenario-status.json"), "w"), indent=1)
            sys.exit(2)
        for m in (["self", "relayer"] if self.a.mode == "both" else [self.a.mode]):
            self.once(m)
        ok = all(r.get("result") == "ok" for r in self.status["runs"].values())
        self.status["result"] = "ESEGUITO" if ok else "FALLITO"
        json.dump(self.status, open(os.path.join(RES, "scenario-status.json"), "w"), indent=1)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpcport", type=int, default=18506)
    ap.add_argument("--p2pport", type=int, default=18516)
    ap.add_argument("--mode", choices=["both", "self", "relayer"], default="both")
    ap.add_argument("--workdir", default=None, help="directory for the node, the wallets and the relayer (default: a new temporary one)")
    Scenario(ap.parse_args()).main()
