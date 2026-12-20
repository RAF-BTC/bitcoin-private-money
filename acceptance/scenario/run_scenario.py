"""Acceptance scenario (mandate §5, decisions/02-wave2-plan.md): Alice 100 -> Bob 37 / 63 -> Carla 12 / 25.

Two runs on a fresh regtest node each:
  self    : no optional service (every record self-published by the wallet);
  relayer : as 'self', but Bob -> Carla goes through A's relayer (internal fee 0, so balances stay 63/25/12).
In each run:
  * deployment: INSECURE single-party Groth16 keys (tools/f-deploy, D's pbit-circuit), canonical manifest
    pinning D's Poseidon params and the VK; manifest id = SHA256(manifest) || u32 0 (not inscribed: T21 pending);
  * three wallets with separate --home directories (no shared database);
  * after every step F's Python reader (proofs verified with snarkjs) and B's pbit-ledger print the same
    state digest at every height;
  * Bob is restored from scratch (home deleted; backup = 12 words + birth height) and must see 25;
  * an invalid record (valid anchor, wrong proof) plus a malformed one are injected: the state does not change;
  * a 2-block reorg: both readers converge on the new chain and balances are unchanged.
Usage (from .; ports 18506/18516 must be free):
  python3 -m acceptance.scenario.run_scenario [--mode both|self|relayer]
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
import time

from acceptance.reader import record as rec, secp
from acceptance.reader.field import R
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import sync_once
from acceptance.reader.rpc import RPC

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BIN_DIR = os.environ.get("PBIT_BIN_DIR", os.path.join(ROOT, "target", "release"))  # binaries under test
RES = os.path.join(ROOT, "acceptance", "results", "scenario")
PBIT = os.path.join(BIN_DIR, "pbit")
RELAYER = os.path.join(BIN_DIR, "pbit-relayer")
LEDGER = os.path.join(BIN_DIR, "pbit-ledger")
DEPLOY = os.path.join(ROOT, "acceptance", "tools", "target", "release", "f-deploy")
PARAMS = os.path.join(ROOT, "params", "poseidon-bls12-381-v0.json")
SEED = "46" * 32                      # f-deploy seed (INSECURE, public)
ISSUER_K = int.from_bytes(hashlib.sha256(b"F scenario issuer").digest(), "big") % secp.N
CONF = int(os.environ.get("PBIT_CONF", "4"))  # blocks mined per step; the wallet anchors at plan::ANCHOR_CONFIRMATIONS (3 until 12-17, 6 in spec 0.8)


class Fail(Exception):
    pass


class Scenario:
    def __init__(self, a):
        self.a = a
        os.makedirs(RES, exist_ok=True)
        self.status = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "runs": {}}
        self.cmdlog = open(os.path.join(RES, "commands.log"), "w")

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
        self.dir = os.path.join(RES, tag)
        if os.path.exists(self.dir):
            shutil.rmtree(self.dir)   # only the scenario's own run directory
        os.makedirs(self.dir)
        self.datadir = os.path.join(self.dir, "regtest-node")
        env = dict(os.environ, RPCPORT=str(self.a.rpcport), P2PPORT=str(self.a.p2pport), DATADIR=self.datadir)
        subprocess.run([os.path.join(ROOT, "infra", "regtest.sh"), "start", "scenario-" + tag], env=env, check=True)
        self.rpc = RPC(self.a.rpcport, self.datadir)
        self.rpc.assert_regtest()
        self.cli("createwallet", "scenario")
        self.mine(110)
        dep = os.path.join(self.dir, "deploy")
        vk_id = self.sh([DEPLOY, SEED, dep]).strip()
        self.vk_path, self.pk_path = os.path.join(dep, "vk.bin"), os.path.join(dep, "pk.bin")
        assert hashlib.sha256(open(self.vk_path, "rb").read()).hexdigest() == vk_id
        act = int(self.cli("getblockcount")) + 1
        manifest = {"activation_height": act, "anchor_window": 2016, "min_carrier_feerate": 1,
                    "asset": {"decimals": 0, "issuer_xonly": secp.xonly(secp.point_mul(secp.G, ISSUER_K)).hex(),
                              "name": "PBIT-TEST", "supply_cap": 21000000},
                    "network": "regtest", "poseidon_params_sha256": hashlib.sha256(open(PARAMS, "rb").read()).hexdigest(),
                    "protocol": "PBIT", "spec_sha256": hashlib.sha256(open(os.path.join(ROOT, "spec", "PBIT-v0.md"), "rb").read()).hexdigest(),
                    # spec 0.10: ord ids of params and spec; synthetic here (not inscribed), real in run_extra ext (T21)
                    "poseidon_params_inscription": hashlib.sha256(b"F synthetic params inscription").hexdigest() + "i0",
                    "spec_inscription": hashlib.sha256(b"F synthetic spec inscription").hexdigest() + "i0",
                    "version": 0,
                    "vks": [{"index": 0, "system": "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1 (INSECURE single-party setup)",
                             "vk_inscription": hashlib.sha256(b"F synthetic vk inscription").hexdigest() + "i0", "vk_sha256": vk_id,
                             "pk_sha256": open(os.path.join(dep, "pk_sha256.txt")).read().strip()}]}
        text = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        self.manifest_path = os.path.join(dep, "manifest.json")
        open(self.manifest_path, "w").write(text)
        mid = hashlib.sha256(text.encode()).digest() + struct.pack("<I", 0)
        self.mid_hex = mid.hex()
        self.manifest = manifest
        self.deployment = os.path.join(dep, "deployment.json")
        self.manifest_sha256 = hashlib.sha256(text.encode()).hexdigest()
        json.dump({"network": "regtest", "manifest_path": self.manifest_path, "manifest_id": self.mid_hex,
                   "manifest_sha256": self.manifest_sha256,
                   "vk_path": self.vk_path, "pk_path": self.pk_path, "rpc_url": "http://127.0.0.1:%d" % self.a.rpcport,
                   "cookie_file": os.path.join(self.datadir, "regtest", ".cookie"), "core_wallet": "scenario",
                   "feerate_sat_vb": 2.0}, open(self.deployment, "w"), indent=1)
        self.cur["deployment"] = {"manifest_sha256": hashlib.sha256(text.encode()).hexdigest(), "vk_id": vk_id, "activation": act}
        # activation block plus CONF blocks: C's wallet anchors at >= 3 confirmations and does not use
        # pre-activation heights as anchors (see URGENT: root(h) for h < activation)
        self.mine(1 + CONF)
        self.b_state = os.path.join(self.dir, "pbit-ledger.state")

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

    def manifest_sha_arg(self):
        """pbit-relayer after 12-19 requires --manifest-sha256 (the client-side manifest pin, spec §9)."""
        r = subprocess.run([RELAYER, "init", "--help"], capture_output=True, text=True)
        if "--manifest-sha256" not in r.stdout:
            return []
        return ["--manifest-sha256", hashlib.sha256(open(self.manifest_path, "rb").read()).hexdigest()]

    # ------------------------------------------------------------------ readers
    def py_ledger(self):
        cfg = Config(self.manifest, self.mid_hex, {0: open(self.vk_path, "rb").read()}, params_file=PARAMS,
                     manifest_sha256=hashlib.sha256(open(self.manifest_path, "rb").read()).hexdigest())
        L = Ledger(cfg)
        sync_once(L, self.rpc, open(os.devnull, "w"), open(os.devnull, "w"), max(0, cfg.activation - cfg.window))
        return L

    def b_digests(self):
        args = [LEDGER, "sync", "--rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                "--cookie", os.path.join(self.datadir, "regtest", ".cookie"), "--state", self.b_state,
                "--manifest-sha256", hashlib.sha256(open(self.manifest_path, "rb").read()).hexdigest()]
        if not os.path.exists(self.b_state):
            args += ["--manifest", self.manifest_path, "--manifest-id", self.mid_hex, "--vk", self.vk_path]
        self.sh(args)
        out = self.sh([LEDGER, "digest", "--state", self.b_state, "--all"])
        d = {}
        for line in out.splitlines():
            p = line.split()
            if len(p) >= 2 and p[0].isdigit():  # "<h> <digest>" (spec 0.6 §8.5.5) or older "<h> <hash> <digest>"
                d[int(p[0])] = p[-1]
        return d

    def readers_agree(self, label):
        L = self.py_ledger()
        b = self.b_digests()
        hs = [h for h in L.digests if h >= self.manifest["activation_height"]]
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
                rstate = os.path.join(self.dir, "relayer-state")
                self.sh([RELAYER, "init", "--state", rstate, "--rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                         "--cookie", os.path.join(self.datadir, "regtest", ".cookie"), "--wallet", "scenario",
                         "--manifest", self.manifest_path, "--manifest-id", self.mid_hex, "--vk", self.vk_path, "--min-fee", "0"] + self.manifest_sha_arg())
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
            L0 = self.py_ledger()
            before = (L0.root, L0.leaf_count, len(L0.nullifiers), L0.minted, L0.burned)
            self.inject_invalid(L0)
            self.mine(1)
            L1 = self.py_ledger()
            after = (L1.root, L1.leaf_count, len(L1.nullifiers), L1.minted, L1.burned)
            rej = [x[4] for x in L1.log if x[0] == max(L1.digests)]
            self.step("record invalidi non alterano lo stato", after == before and len(rej) >= 2, "esiti %s" % rej)
            self.readers_agree("dopo record invalidi")
            # 2-block reorg
            tip = int(self.cli("getblockcount"))
            self.cli("invalidateblock", self.cli("getblockhash", str(tip - 1)))
            for _ in range(3):
                self.cli("generateblock", self.cli("getnewaddress", wallet="scenario"), "[]")
            self.readers_agree("dopo reorg di 2 blocchi")
            b = self.balances()
            self.step("saldi dopo la reorg", b == (63, 25, 12), str(b))
            self.cur["result"] = "ok"
        except Fail as e:
            self.cur["result"] = "FALLITO"
            self.cur["error"] = str(e)[:1500]
        finally:
            self.stop()

    def inject_invalid(self, L):
        from acceptance.tools import btc, fakevk
        pub = btc.Publisher(RPC(self.a.rpcport, self.datadir, wallet="scenario"),
                            int.from_bytes(hashlib.sha256(b"F scenario injector").digest(), "big") % secp.N)
        tip = int(self.cli("getblockcount"))
        fe = lambda s: (int.from_bytes(hashlib.sha256(s).digest(), "little") % R).to_bytes(32, "little")
        epk = b"\x02" + secp.G[0].to_bytes(32, "big")
        bad = rec.encode_record(rec.KIND_TRANSFER, 0, tip, rec.EXPIRY_NONE, [fe(b"a"), fe(b"b")],
                                [fe(b"c"), fe(b"d"), fe(b"e")], epk, [bytes(89)] * 3, fakevk.junk_proof(b"scenario"))
        c = pub.commit(rec.encode_payload([bad, bad[:-1]]))
        hexr, _, _, _ = pub.reveal(c, feerate=2.0)
        pub.rpc.call("sendrawtransaction", hexr)

    def main(self):
        missing = [p for p in (PBIT, RELAYER, LEDGER, DEPLOY, PARAMS) if not os.path.exists(p)]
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
    Scenario(ap.parse_args()).main()
