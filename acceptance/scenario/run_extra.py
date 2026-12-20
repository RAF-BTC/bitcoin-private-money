"""Extra acceptance runs with the real CLIs (C wallet, A relayer, B ledger) and F's reader:

  ext  : T21 + T14 + T15. The manifest, the VK, the Poseidon params and the spec are inscribed with ord 0.29.2
         on regtest; the readers and wallets use the REAL manifest inscription id and the artifacts
         re-extracted from the chain by F's own ord-envelope parser (tools/ordenv.py). Every user has a
         separate Bitcoin Core wallet, so T15 can say which UTXOs link whom.
         mode self   : every record self-published;
         mode relayer: Bob's payments go through relayers; T14 = relayer down, then the same record is
                       republished by Bob himself, by a second relayer, by two relayers in the same block, and
                       again by Bob's wallet.
  t23  : restore from a pruned node (-prune=1 -fastprune, pruneblockchain). Expected: fails.

Usage (from .; ports must be free; default rpc 18536, p2p 18546, ord 18526):
  PBIT_BIN_DIR=<dir with pbit, pbit-ledger, pbit-relayer> python3 -m acceptance.scenario.run_extra ext --mode both
  PBIT_BIN_DIR=... python3 -m acceptance.scenario.run_extra t23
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
import urllib.request

from acceptance.reader import secp
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import sync_once
from acceptance.reader.rpc import RPC
from acceptance.scenario import run_scenario as base
from acceptance.tools import ordenv

ROOT = base.ROOT
RES = os.path.join(ROOT, "acceptance", "results", "extra")
ORD = shutil.which("ord") or "/opt/homebrew/bin/ord"
CONF = int(os.environ.get("PBIT_CONF", "7"))   # spec 0.8 §10: anchors at depth >= 6
USERS = ("alice", "bob", "carla")
Fail = base.Fail


class Extra(base.Scenario):
    def __init__(self, a):
        super().__init__(a)
        os.makedirs(RES, exist_ok=True)
        self.cmdlog = open(os.path.join(RES, "commands-%s.log" % a.cmd), "w")
        self.ord_proc = None
        self.btc_wallets = []

    # ------------------------------------------------------------------ node, wallets, ord
    def start_node(self, tag, extra=()):
        with socket.socket() as s:
            if s.connect_ex(("127.0.0.1", self.a.rpcport)) == 0:
                raise Fail("port %d busy" % self.a.rpcport)
        self.dir = os.path.join(RES, tag)
        if os.path.exists(self.dir):
            shutil.rmtree(self.dir)
        os.makedirs(self.dir)
        self.datadir = os.path.join(self.dir, "regtest-node")
        env = dict(os.environ, RPCPORT=str(self.a.rpcport), P2PPORT=str(self.a.p2pport), DATADIR=self.datadir)
        subprocess.run([os.path.join(ROOT, "infra", "regtest.sh"), "start", "extra-" + tag] + list(extra), env=env, check=True)
        self.rpc = RPC(self.a.rpcport, self.datadir)
        self.rpc.assert_regtest()
        self.cli("createwallet", "scenario")   # miner / faucet
        self.mine(110)

    def btc_wallet(self, name, btc=1):
        self.cli("createwallet", name)
        self.btc_wallets.append(name)
        addr = self.cli("getnewaddress", wallet=name)
        self.cli("sendtoaddress", addr, str(btc), wallet="scenario")

    def ord(self, *args, check=True):
        g = [ORD, "--chain", "regtest", "--bitcoin-rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
             "--cookie-file", os.path.join(self.datadir, "regtest", ".cookie"), "--datadir", os.path.join(self.dir, "ord-data")]
        return self.sh(g + list(args), check=check)

    def ord_wallet(self, *args, check=True):
        return self.ord("wallet", "--name", "ord", "--server-url", "http://127.0.0.1:%d" % self.a.ordport, *args, check=check)

    def start_ord(self):
        g = [ORD, "--chain", "regtest", "--bitcoin-rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
             "--cookie-file", os.path.join(self.datadir, "regtest", ".cookie"), "--datadir", os.path.join(self.dir, "ord-data"),
             "server", "--address", "127.0.0.1", "--http-port", str(self.a.ordport), "--polling-interval", "100ms"]
        self.ord_log = open(os.path.join(self.dir, "ord-server.log"), "w")
        self.ord_proc = subprocess.Popen(g, stdout=self.ord_log, stderr=subprocess.STDOUT)
        for _ in range(120):
            try:
                urllib.request.urlopen("http://127.0.0.1:%d/blockcount" % self.a.ordport, timeout=1).read()
                return
            except Exception:
                time.sleep(0.5)
        raise Fail("ord server did not start")

    def ord_synced(self):
        tip = int(self.cli("getblockcount"))
        for _ in range(240):
            try:
                if int(urllib.request.urlopen("http://127.0.0.1:%d/blockcount" % self.a.ordport, timeout=2).read()) >= tip + 1:
                    return
            except Exception:
                pass
            time.sleep(0.25)
        raise Fail("ord server not synced")

    def inscribe(self, path):
        self.ord_synced()
        r = subprocess.run([ORD, "--chain", "regtest", "--bitcoin-rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                            "--cookie-file", os.path.join(self.datadir, "regtest", ".cookie"),
                            "--datadir", os.path.join(self.dir, "ord-data"), "wallet", "--name", "ord", "--server-url",
                            "http://127.0.0.1:%d" % self.a.ordport, "inscribe", "--fee-rate", "2", "--file", path],
                           capture_output=True, text=True, timeout=600)
        self.cmdlog.write("$ ord wallet inscribe --file %s\n[rc=%d]\n%s%s\n" % (path, r.returncode, r.stdout, r.stderr[-2000:]))
        if r.returncode != 0:
            raise Fail("ord inscribe %s: %s" % (path, r.stderr[-500:]))
        out = json.loads(r.stdout)
        self.mine(1)
        return out["inscriptions"][0]["id"], out

    def stop(self):
        if self.ord_proc is not None:
            self.ord_proc.terminate()
            try:
                self.ord_proc.wait(20)
            except subprocess.TimeoutExpired:
                self.ord_proc.kill()
            self.ord_proc = None
        super().stop()

    # ------------------------------------------------------------------ deployment
    def deploy(self, use_ord, pk_override=None):
        dep = os.path.join(self.dir, "deploy")
        vk_id = self.sh([base.DEPLOY, base.SEED, dep]).strip()
        self.vk_path, self.pk_path = os.path.join(dep, "vk.bin"), os.path.join(dep, "pk.bin")
        if pk_override:   # pin whatever PK file is given (attack test): pk_sha256 = SHA256 of its bytes
            shutil.copyfile(pk_override, self.pk_path)
            open(os.path.join(dep, "pk_sha256.txt"), "w").write(hashlib.sha256(open(self.pk_path, "rb").read()).hexdigest())
        self.params_path = base.PARAMS
        spec_path = os.path.join(dep, "PBIT-v0.md")
        shutil.copyfile(os.path.join(ROOT, "spec", "PBIT-v0.md"), spec_path)   # the exact bytes pinned below
        params_copy = os.path.join(dep, "poseidon-bls12-381-v0.json")
        shutil.copyfile(base.PARAMS, params_copy)
        ids = {}
        if use_ord:
            self.start_ord()
            # `ord wallet create` prints the wallet mnemonic: discard it (charter: no seeds in logs)
            g = [ORD, "--chain", "regtest", "--bitcoin-rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                 "--cookie-file", os.path.join(self.datadir, "regtest", ".cookie"), "--datadir", os.path.join(self.dir, "ord-data"),
                 "wallet", "--name", "ord", "--server-url", "http://127.0.0.1:%d" % self.a.ordport, "create"]
            self.ord_synced()
            if subprocess.run(g, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE).returncode != 0:
                raise Fail("ord wallet create failed")
            rcv = json.loads(self.ord_wallet("receive"))
            addr = rcv["addresses"][0] if "addresses" in rcv else rcv["address"]
            self.cli("sendtoaddress", addr, "2", wallet="scenario")
            self.mine(1)
            ids["vk"], _ = self.inscribe(self.vk_path)
            ids["params"], _ = self.inscribe(params_copy)
            ids["spec"], _ = self.inscribe(spec_path)
        act = int(self.cli("getblockcount")) + (2 if use_ord else 1)
        manifest = {"activation_height": act, "anchor_window": 2016, "min_carrier_feerate": 1,
                    "asset": {"decimals": 0, "issuer_xonly": secp.xonly(secp.point_mul(secp.G, base.ISSUER_K)).hex(),
                              "name": "PBIT-TEST", "supply_cap": 21000000},
                    "network": "regtest", "poseidon_params_sha256": hashlib.sha256(open(params_copy, "rb").read()).hexdigest(),
                    "protocol": "PBIT", "spec_sha256": hashlib.sha256(open(spec_path, "rb").read()).hexdigest(), "version": 0,
                    # spec 0.10 §9: every artifact reachable from the manifest (synthetic ids when ord is not used)
                    "poseidon_params_inscription": ids.get("params", hashlib.sha256(b"F synthetic params").hexdigest() + "i0"),
                    "spec_inscription": ids.get("spec", hashlib.sha256(b"F synthetic spec").hexdigest() + "i0"),
                    "vks": [{"index": 0, "pk_sha256": open(os.path.join(dep, "pk_sha256.txt")).read().strip(),
                             "system": "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1 (INSECURE single-party setup)",
                             "vk_inscription": ids.get("vk", hashlib.sha256(b"F synthetic vk").hexdigest() + "i0"), "vk_sha256": vk_id}]}
        text = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
        mpath = os.path.join(dep, "manifest.json")
        open(mpath, "w").write(text)
        if use_ord:
            ids["manifest"], _ = self.inscribe(mpath)
            t, i = ids["manifest"].split("i")
            self.mid_hex = (bytes.fromhex(t)[::-1] + struct.pack("<I", int(i))).hex()
            assert int(self.cli("getblockcount")) + 1 == act
            self.manifest_sha256 = hashlib.sha256(text.encode()).hexdigest()
            self.t21(ids, {"vk": self.vk_path, "params": params_copy, "spec": spec_path, "manifest": mpath})
        else:
            self.mid_hex = (hashlib.sha256(text.encode()).digest() + struct.pack("<I", 0)).hex()
            self.manifest_path = mpath
            self.manifest_sha256 = hashlib.sha256(text.encode()).hexdigest()
        self.manifest = json.loads(open(self.manifest_path).read())
        self.ids = ids
        self.deployments = {}
        for w in list(USERS) + ["issuer"]:
            p = os.path.join(dep, "deployment-%s.json" % w)
            json.dump({"network": "regtest", "manifest_path": self.manifest_path, "manifest_id": self.mid_hex,
                       "manifest_sha256": self.manifest_sha256, "vk_path": self.vk_path, "pk_path": self.pk_path, "rpc_url": "http://127.0.0.1:%d" % self.a.rpcport,
                       "cookie_file": os.path.join(self.datadir, "regtest", ".cookie"), "core_wallet": "%s-btc" % w,
                       "feerate_sat_vb": 2.0}, open(p, "w"), indent=1)
            self.deployments[w] = p
        self.deployment = self.deployments["alice"]
        self.cur["deployment"] = {"manifest_sha256": hashlib.sha256(text.encode()).hexdigest(), "vk_id": vk_id,
                                  "activation": act, "manifest_id_hex": self.mid_hex, "inscriptions": ids}
        self.mine(1 + CONF)
        self.b_state = os.path.join(self.dir, "pbit-ledger.state")

    def t21(self, ids, local):
        """spec 0.10: starting from the manifest id and its SHA256 ALONE, reach VK, params and spec on the chain
        (reader/bootstrap.py, F's own ord parser, node RPC only) and check every pin. Then cross-check each
        artifact against the local file and ord's /content."""
        from acceptance.reader.bootstrap import bootstrap
        out = {"inscriptions": ids, "checks": []}
        chain_dir = os.path.join(self.dir, "from-chain")
        os.makedirs(chain_dir)
        m0, text0, vks0, params0, spec0, report = bootstrap(self.rpc, ids["manifest"], self.manifest_sha256)
        out["bootstrap_from_manifest_id_only"] = report
        self.step("T21 dal solo id del manifest (+ pin) il lettore raggiunge VK, parametri e spec, pin tutti ok",
                  all(r["ok"] for r in report) and len(report) == 4, json.dumps([(r["artifact"], r["bytes"]) for r in report]))
        got = {}
        for k, iid in ids.items():
            ct, body = ordenv.inscription_from_tx(self.rpc, iid)
            self.ord_synced()
            try:
                via_ord = urllib.request.urlopen("http://127.0.0.1:%d/content/%s" % (self.a.ordport, iid), timeout=10).read()
            except Exception as e:
                raise Fail("ord server /content/%s: %s" % (iid, e))
            p = os.path.join(chain_dir, os.path.basename(local[k]))
            open(p, "wb").write(body)
            got[k] = p
            same = body == open(local[k], "rb").read()
            out["checks"].append({"artifact": k, "id": iid, "content_type": ct, "bytes": len(body),
                                  "sha256": hashlib.sha256(body).hexdigest(), "equals_local_file": same,
                                  "equals_ord_server_content": body == via_ord})
            self.step("T21 %s ricostruito dalla catena (%d B, %s)" % (k, len(body), ct), same and body == via_ord)
        m = json.loads(open(got["manifest"]).read())
        self.step("T21 pin vk_sha256 del manifest = SHA256 della VK inscritta",
                  m["vks"][0]["vk_sha256"] == hashlib.sha256(open(got["vk"], "rb").read()).hexdigest())
        self.step("T21 vk_inscription del manifest = id reale della VK", m["vks"][0]["vk_inscription"] == ids["vk"])
        self.step("T21 pin poseidon_params_sha256 = SHA256 dei parametri inscritti",
                  m["poseidon_params_sha256"] == hashlib.sha256(open(got["params"], "rb").read()).hexdigest())
        self.step("T21 pin spec_sha256 = SHA256 della spec inscritta",
                  m["spec_sha256"] == hashlib.sha256(open(got["spec"], "rb").read()).hexdigest())
        self.step("T21 poseidon_params_inscription e spec_inscription del manifest = id reali",
                  m["poseidon_params_inscription"] == ids["params"] and m["spec_inscription"] == ids["spec"])
        out["manifest_fields_locating_artifacts"] = ["vks[%d].vk_inscription" % v["index"] for v in m["vks"]] + \
            ["poseidon_params_inscription", "spec_inscription"]
        out["not_on_chain"] = "proving key (off-chain artifact pinned by pk_sha256, spec 0.10 §9)"
        json.dump(out, open(os.path.join(self.dir, "t21.json"), "w"), indent=1)
        # from here on wallets and readers use only the chain-extracted artifacts
        self.manifest_path, self.vk_path, self.params_path = got["manifest"], got["vk"], got["params"]

    def py_ledger(self):
        cfg = Config(self.manifest, self.mid_hex, {0: open(self.vk_path, "rb").read()}, params_file=self.params_path,
                     manifest_sha256=self.manifest_sha256)
        L = Ledger(cfg)
        sync_once(L, self.rpc, open(os.devnull, "w"), open(os.devnull, "w"), max(0, cfg.activation - cfg.window))
        return L

    def init_wallets(self):
        self.homes = {w: os.path.join(self.dir, "home-" + w) for w in USERS}
        self.birth = int(self.cli("getblockcount"))
        for w in USERS:
            self.pbit(w, "init", "--deployment", self.deployments[w], "--birth", str(self.birth))
        self.addr = {w: self.pbit(w, "address").strip() for w in USERS}

    def mark(self, label):
        """Attach to `label` the PBIT carriers mined since the previous mark (from F's reader log)."""
        L = self.py_ledger()
        new = []
        for h, txid, ii, ri, res in L.log:
            if h > self.last_mark and (txid, ii) not in [(x["reveal"], x["input"]) for x in new]:
                new.append({"height": h, "reveal": txid, "input": ii, "results": []})
        for x in new:
            x["results"] = [r[4] for r in L.log if r[1] == x["reveal"] and r[2] == x["input"]]
        self.carriers.append({"step": label, "carriers": new})
        self.last_mark = max(L.digests)
        return L

    # ------------------------------------------------------------------ ext run
    def ext(self, mode):
        self.cur = {"mode": mode, "steps": []}
        self.status["runs"][mode] = self.cur
        self.carriers, self.last_mark = [], 0
        try:
            self.start_node("ext-" + mode)
            for w in list(USERS) + ["issuer", "relayer", "relayer2", "relayer3"]:
                self.btc_wallet(w + "-btc")
            self.mine(1)
            self.deploy(use_ord=True)
            self.last_mark = int(self.cli("getblockcount"))
            self.init_wallets()
            a = self.addr
            self.pbit("alice", "sync")
            # the issuer publishes the MINT from its own Bitcoin wallet
            issuer_home = os.path.join(self.dir, "home-issuer")
            self.sh([base.PBIT, "--home", issuer_home, "init", "--deployment", self.deployments["issuer"], "--birth", str(self.birth)])
            self.sh([base.PBIT, "--home", issuer_home, "sync"])
            self.sh([base.PBIT, "--home", issuer_home, "mint", "--issuer-key", "%064x" % base.ISSUER_K, "--to", a["alice"], "100"])
            self.mine(CONF)
            self.mark("MINT 100 -> Alice (emittente, autopubblicato)")
            self.step("Alice riceve 100 (manifest inscritto, id reale)", self.balance("alice") == 100)
            self.readers_agree("dopo MINT")
            self.pbit("alice", "send", "37", a["bob"], "--self-publish")
            self.mine(CONF)
            self.mark("Alice -> Bob 37 (autopubblicato)")
            b = self.balances()
            self.step("Alice 63 / Bob 37", b[:2] == (63, 37), str(b))
            self.readers_agree("dopo Alice -> Bob")
            if mode == "self":
                out = self.pbit("bob", "send", "12", a["carla"], "--self-publish")
                pid = int(re.search(r"payment #(\d+)", out).group(1))
                self.mine(1)
                self.mark("Bob -> Carla 12 (autopubblicato)")
                # T14 (self variant): the wallet republishes the same record after 1 confirmation
                self.wallet_republish("Bob ripubblica lo stesso record dal wallet dopo 1 conferma", (63, 25, 12), pid)
                self.cancel_test(a)
            else:
                self.t14(a)
            json.dump(self.carriers, open(os.path.join(self.dir, "carriers.json"), "w"), indent=1)
            self.t15(mode)
            self.cur["result"] = "ok"
        except Exception as e:  # Fail or unexpected: record it, never leave the node running
            self.cur["result"] = "FALLITO"
            self.cur["error"] = ("%s: %s" % (type(e).__name__, e))[:1500]
        finally:
            self.stop()

    def relayer(self, name, wallet, extra=()):
        st = os.path.join(self.dir, name + "-state")
        self.sh([base.RELAYER, "init", "--state", st, "--rpc-url", "http://127.0.0.1:%d" % self.a.rpcport,
                 "--cookie", os.path.join(self.datadir, "regtest", ".cookie"), "--wallet", wallet,
                 "--manifest", self.manifest_path, "--manifest-id", self.mid_hex, "--vk", self.vk_path, "--min-fee", "0"]
                + self.manifest_sha_arg() + list(extra))
        return st

    def bob_payment(self, amount, raddr, tag):
        self.pbit("bob", "sync")
        out = self.pbit("bob", "send", str(amount), self.addr["carla"], "--relayer-fee", "0", "--relayer-address", raddr)
        f = os.path.join(self.dir, "bob-%s.pbit" % tag)
        exp = self.pbit("bob", "export-record", "--out", f)
        pid = int(re.search(r"payment #(\d+)", exp).group(1))
        return f, pid

    def t14(self, a):
        r1 = self.relayer("relayer1", "relayer-btc")
        r2 = self.relayer("relayer2", "relayer2-btc", ["--accept-unpaid"])
        raddr = self.sh([base.RELAYER, "address", "--state", r1]).strip()
        t14 = []
        # (a) relayer 1 accepts the record and then is unavailable (never publishes)
        fx, idx = self.bob_payment(12, raddr, "X")
        q = self.sh([base.RELAYER, "submit", "--state", r1, fx])
        self.mine(7)
        msg = self.pbit("bob", "sync")
        b = self.balances()
        t14.append({"case": "a: relayer 1 in coda e poi indisponibile, 7 blocchi", "submit": q.strip(), "balances": b,
                    "wallet_sync_message": msg.strip().splitlines()[:6]})
        self.step("T14a relayer indisponibile: nessun effetto (63/25*/0) e il wallet lo segnala",
                  b[0] == 63 and b[2] == 0 and "relayer" in msg.lower(), str(b))
        # (b) Bob republishes the same record himself
        out = self.pbit("bob", "publish", "--id", str(idx))
        self.mine(CONF)
        L = self.mark("T14b Bob ripubblica da sé il record X dato al relayer 1")
        b = self.balances()
        t14.append({"case": "b: Bob ripubblica da sé", "balances": b, "wallet_out": out.strip().splitlines()[-2:]})
        self.step("T14b autopubblicazione dopo relayer indisponibile: 63/25/12", b == (63, 25, 12), str(b))
        self.readers_agree("dopo T14b")
        # (c) relayer 1 comes back and tries to publish its queue
        out = self.sh([base.RELAYER, "publish", "--state", r1, "--max-batch", "8"])
        rej = open(os.path.join(r1, "rejected.jsonl")).read() if os.path.exists(os.path.join(r1, "rejected.jsonl")) else ""
        self.mine(1)
        self.mark("T14c relayer 1 torna e pubblica la coda")
        b = self.balances()
        t14.append({"case": "c: relayer 1 torna", "publish": out.strip(), "rejected_jsonl": rej.strip(), "balances": b})
        self.step("T14c il relayer 1 scarta il record già speso", '"published":0' in out.replace(" ", "") and b == (63, 25, 12), out.strip())
        # (d) relayer 1 accepted Y and is down again. A relayer with the default policy refuses Y (fee note
        # addressed to relayer 1); relayer 2, run with --accept-unpaid (spec 0.10 §10), publishes it.
        fy, idy = self.bob_payment(5, raddr, "Y")
        self.sh([base.RELAYER, "submit", "--state", r1, fy])
        rdef = self.relayer("relayer-default", "relayer3-btc")
        r = subprocess.run([base.RELAYER, "submit", "--state", rdef, fy], capture_output=True, text=True)
        t14.append({"case": "d: relayer con politica di default riceve Y (fee note del relayer 1)", "rc": r.returncode,
                    "out": (r.stdout + r.stderr).strip()})
        self.step("T14d relayer con politica di default rifiuta (FeeNoteUnreadable)", r.returncode != 0, (r.stdout + r.stderr).strip()[-80:])
        q2 = self.sh([base.RELAYER, "submit", "--state", r2, fy])
        out = self.sh([base.RELAYER, "publish", "--state", r2, "--max-batch", "8"])
        self.mine(CONF)
        self.mark("T14d relayer 2 (accept_unpaid) pubblica Y gratis")
        b = self.balances()
        t14.append({"case": "d: relayer 2 con --accept-unpaid", "submit": q2.strip(), "publish": out.strip(), "balances": b})
        self.step("T14d ripiego su un secondo relayer (accept_unpaid): 63/20/17", b == (63, 20, 17) and '"unpaid":true' in q2.replace(" ", ""), str(b))
        self.readers_agree("dopo T14d")
        out = self.sh([base.RELAYER, "publish", "--state", r1, "--max-batch", "8"])
        t14.append({"case": "d2: relayer 1 torna dopo la pubblicazione di Y", "publish": out.strip()})
        # (e) the same record Z from relayer 1 and from Bob himself, both before the next block
        fz, idz = self.bob_payment(3, raddr, "Z")
        self.sh([base.RELAYER, "submit", "--state", r1, fz])
        ob = self.pbit("bob", "publish", "--id", str(idz))
        o1 = self.sh([base.RELAYER, "publish", "--state", r1, "--max-batch", "8"])
        mp = json.loads(self.cli("getrawmempool"))
        self.mine(1)
        L = self.mark("T14e Z pubblicato da Bob e dal relayer 1 nello stesso blocco")
        res = [r[4] for r in L.log if r[0] == max(L.digests)]
        t14.append({"case": "e: stesso record da Bob e dal relayer 1 prima del blocco", "publish_r1": o1.strip(),
                    "bob": ob.strip().splitlines()[-2:], "mempool_txs": len(mp), "f_results_in_block": res})
        self.step("T14e doppia pubblicazione nello stesso blocco: un solo ACCEPTED", res.count("ACCEPTED") == 1, "esiti %s" % res)
        # T14f: Bob's wallet republishes Z after 1 confirmation; balances checked after CONF blocks
        self.wallet_republish("T14f Bob ripubblica Z dal wallet dopo 1 conferma", (63, 17, 20), idz)
        # for T15: one payment that a relayer really publishes (relayer 2, record addressed to it)
        raddr2 = self.sh([base.RELAYER, "address", "--state", r2]).strip()
        fw, idw = self.bob_payment(1, raddr2, "W")
        q = self.sh([base.RELAYER, "submit", "--state", r2, fw])
        out = self.sh([base.RELAYER, "publish", "--state", r2, "--max-batch", "8"])
        self.mine(1)
        self.mark("Bob -> Carla 1 pubblicato dal relayer 2")
        # URGENT 18: the record is mined (by the relayer); the wallet must refuse to self-publish it again
        self.wallet_republish("T14g Bob prova ad autopubblicare W già minato dal relayer", (63, 16, 21), idw)
        b = self.balances()
        t14.append({"case": "g: pagamento pubblicato davvero dal relayer 2 (per T15)", "submit": q.strip(), "publish": out.strip(), "balances": b})
        self.step("pagamento tramite relayer 2: 63/16/21", b == (63, 16, 21), str(b))
        self.readers_agree("dopo il pagamento tramite relayer 2")
        t14.append({"case": "h: accept_unpaid come lavoro gratuito", "result": self.unpaid_spam(r2)})
        json.dump(t14, open(os.path.join(self.dir, "t14.json"), "w"), indent=1)

    def wallet_republish(self, label, expect, pid=None):
        """The wallet keeps a payment in its outbox until FINAL_CONFIRMATIONS; can it publish it twice?"""
        hist = self.pbit("bob", "history")
        args = ["publish"] + (["--id", str(pid)] if pid is not None else [])
        r = subprocess.run([base.PBIT, "--home", self.homes["bob"]] + args, capture_output=True, text=True)
        self.cmdlog.write("$ pbit %s\n[rc=%d]\n%s%s\n" % (" ".join(args), r.returncode, r.stdout, r.stderr))
        self.mine(1)
        L = self.mark(label)
        res = [x[4] for x in L.log if x[0] == max(L.digests)]
        self.mine(CONF - 1)
        b = self.balances()
        self.cur.setdefault("wallet_republish", []).append({"label": label, "history_before": hist.strip().splitlines()[-6:],
                                                            "rc": r.returncode, "stdout": r.stdout.strip()[-400:],
                                                            "stderr": r.stderr.strip()[-400:], "f_results": res, "balances": b})
        self.step(label + ": saldi invariati", b == expect, str(b))
        self.finding(label + ": rifiutata dal wallet, nessuna portante duplicata",
                     r.returncode != 0 and not res, "rc=%d esiti=%s" % (r.returncode, res))
        self.readers_agree("dopo " + label)

    def finding(self, name, ok, detail=""):
        """Adversarial check: a failure is recorded as a defect (DIFETTO) and the run continues."""
        self.cur["steps"].append({"step": name, "result": "ok" if ok else "DIFETTO", "detail": detail})
        print("[%s] %s %s" % ("ok" if ok else "DIFETTO", name, detail), flush=True)
        self.cur.setdefault("defects", []) if ok else self.cur.setdefault("defects", []).append(name)

    def btc_balance(self, wallet):
        return float(self.cli("getbalance", wallet=wallet))

    def unpaid_spam(self, r2):
        """URGENT 25: users pay themselves through relayer 2 (accept_unpaid) with the fee note addressed to
        their own address (unreadable for the relayer: unpaid; the 'fee' returns to them). Two rounds of
        three simultaneous records (Alice, Bob, Carla); relayer 2 publishes once per block. Checks the
        default budget: at most 1 unpaid record per block and 5,000 sat per day."""
        users = ("alice", "bob", "carla")
        wallets = ["%s-btc" % u for u in users] + ["relayer2-btc"]
        before = {w: self.btc_balance(w) for w in wallets}
        pbit_before = self.balances()
        rounds = []
        for rnd in range(2):
            subs = {}
            for u in users:
                self.pbit(u, "sync")
                r = subprocess.run([base.PBIT, "--home", self.homes[u], "send", "1", self.addr[u], "--relayer-fee", "1",
                                    "--relayer-address", self.addr[u]], capture_output=True, text=True)
                if r.returncode != 0:
                    subs[u] = "send refused: " + (r.stdout + r.stderr).strip().splitlines()[-1][:120]
                    continue
                f = os.path.join(self.dir, "%s-unpaid-%d.pbit" % (u, rnd))
                self.pbit(u, "export-record", "--out", f)
                q = subprocess.run([base.RELAYER, "submit", "--state", r2, f], capture_output=True, text=True)
                subs[u] = (q.stdout + q.stderr).strip()[-200:]
            pubs = []
            for _ in range(4):
                o = self.sh([base.RELAYER, "publish", "--state", r2, "--max-batch", "8"]).strip()
                tip = int(self.cli("getblockcount"))
                try:
                    j = json.loads(o.splitlines()[-1])
                except ValueError:
                    j = {"raw": o[-200:]}
                n_unpaid = sum(e.get("unpaid", 0) for e in j.get("envelopes", [])) if isinstance(j, dict) else None
                pubs.append({"tip": tip, "published": j.get("published"), "unpaid_published": n_unpaid,
                             "left_in_queue": j.get("left_in_queue")})
                self.mine(1)
            self.mine(CONF)
            rounds.append({"submits": subs, "publishes": pubs})
        self.mark("utenti che pagano se stessi tramite il relayer 2 (unpaid, oltre il budget)")
        after = {w: self.btc_balance(w) for w in wallets}
        spent = {w: round((before[w] - after[w]) * 1e8) for w in wallets}
        ledger = os.path.join(r2, "unpaid.jsonl")
        log = [json.loads(x) for x in open(ledger).read().splitlines()] if os.path.exists(ledger) else []
        per_block = max([p["unpaid_published"] or 0 for rd in rounds for p in rd["publishes"]] + [0])
        total_unpaid = sum(p["unpaid_published"] or 0 for rd in rounds for p in rd["publishes"])
        res = {"rounds": rounds, "btc_spent_sat": spent, "unpaid_jsonl": log, "max_unpaid_per_publish": per_block,
               "unpaid_published_total": total_unpaid, "balances_before_after": [pbit_before, self.balances()]}
        self.finding("budget unpaid: al più 1 record non pagato per blocco", per_block <= 1, "massimo per publish %d" % per_block)
        self.finding("budget unpaid: spesa del relayer per record non pagati <= 5000 sat al giorno",
                     sum(x.get("sat", 0) for x in log) <= 5000, "unpaid.jsonl: %d sat in %d pubblicazioni, relayer -%d sat in tutto" %
                     (sum(x.get("sat", 0) for x in log), len(log), spent["relayer2-btc"]))
        self.finding("budget unpaid: oltre il budget i record restano in coda", total_unpaid < 6,
                     "pubblicati %d su %s inviati" % (total_unpaid, sum(1 for rd in rounds for v in rd["submits"].values() if v.startswith("{"))))
        self.readers_agree("dopo lo spam gratuito oltre il budget")
        return res

    def restart_node(self):
        """Restart Core without the saved mempool: the node forgets unconfirmed transactions."""
        self.cli("stop")
        for _ in range(60):
            with socket.socket() as so:
                if so.connect_ex(("127.0.0.1", self.a.rpcport)) != 0:
                    break
            time.sleep(0.5)
        time.sleep(1)
        env = dict(os.environ, RPCPORT=str(self.a.rpcport), P2PPORT=str(self.a.p2pport), DATADIR=self.datadir)
        subprocess.run([os.path.join(ROOT, "infra", "regtest.sh"), "start", "extra-restart", "-persistmempool=0"],
                       env=env, check=True, stdout=subprocess.DEVNULL)
        self.rpc = RPC(self.a.rpcport, self.datadir)   # new cookie after the restart
        for w in ["scenario"] + self.btc_wallets + (["ord"] if self.ord_proc else []):
            self.cli("loadwallet", w)

    def cancel_test(self, a):
        """Outbox and `pbit cancel` (spec 0.9 §3.2): can a cancelled payment still be executed by a third party?"""
        res = {}
        self.pbit("bob", "sync")
        out = self.pbit("bob", "send", "5", a["carla"], "--self-publish")
        pid = int(re.search(r"payment #(\d+)", out).group(1))
        reveal = re.search(r"reveal ([0-9a-f]{64})", out).group(1)
        seen = self.cli("getrawtransaction", reveal)          # a third party that watched the mempool
        r = subprocess.run([base.PBIT, "--home", self.homes["bob"], "cancel", str(pid)], capture_output=True, text=True)
        res["cancel_with_reveal_in_mempool"] = {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-300:]}
        self.step("cancel rifiutato mentre la reveal è nel mempool", r.returncode != 0, res["cancel_with_reveal_in_mempool"]["out"][-90:])
        self.restart_node()
        self.step("dopo il riavvio il nodo non ha più la reveal", reveal not in json.loads(self.cli("getrawmempool")))
        r = subprocess.run([base.PBIT, "--home", self.homes["bob"], "cancel", str(pid)], capture_output=True, text=True)
        res["cancel_after_mempool_loss"] = {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-400:]}
        self.step("cancel eseguito (commit spesa per key path)", r.returncode == 0, res["cancel_after_mempool_loss"]["out"][-90:])
        self.mine(1)
        rr = subprocess.run(["bitcoin-cli", "-regtest", "-datadir=" + self.datadir, "-rpcport=%d" % self.a.rpcport,
                             "sendrawtransaction", seen], capture_output=True, text=True)
        res["third_party_rebroadcast_of_reveal"] = (rr.stdout + rr.stderr).strip()[-200:]
        r = subprocess.run([base.PBIT, "--home", self.homes["bob"], "publish", "--id", str(pid)], capture_output=True, text=True)
        res["republish_after_cancel"] = {"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-300:]}
        self.step("il wallet rifiuta di ripubblicare un record annullato", r.returncode != 0)
        bal = self.pbit("bob", "balance")
        res["bob_balance_after_cancel"] = bal.strip().splitlines()[:4]
        # the record bytes are in the reveal witness the third party saw: it publishes them in its own envelope
        from acceptance.reader import record as rec
        from acceptance.tools import btc
        tx = json.loads(self.cli("decoderawtransaction", seen))
        payload = rec.parse_envelope(bytes.fromhex(tx["vin"][0]["txinwitness"][-2]))
        third = btc.Publisher(RPC(self.a.rpcport, self.datadir, wallet="scenario"),
                              int.from_bytes(hashlib.sha256(b"F third party").digest(), "big") % secp.N)
        c = third.commit(payload)
        hexr, txid, _, _ = third.reveal(c, feerate=2.0)
        third.rpc.call("sendrawtransaction", hexr)
        self.mine(CONF)
        L = self.mark("cancel: un terzo ripubblica il record annullato")
        got = [x[4] for x in L.log if x[1] == txid]
        b = self.balances()
        res.update({"third_party_carrier": txid, "f_results": got, "balances": b})
        self.step("il pagamento annullato viene eseguito da un terzo che ha visto la reveal (63/20/17)",
                  got == ["ACCEPTED"] and b == (63, 20, 17), "esiti %s saldi %s" % (got, b))
        self.readers_agree("dopo la ripubblicazione del terzo")
        json.dump(res, open(os.path.join(self.dir, "cancel.json"), "w"), indent=1)

    # ------------------------------------------------------------------ T15
    def owner(self, spk_hex, addr):
        if addr is None:
            return "OP_RETURN" if spk_hex.startswith("6a") else "?"
        for w in ["scenario", "ord"] + self.btc_wallets:
            try:
                if json.loads(self.cli("getaddressinfo", addr, wallet=w)).get("ismine"):
                    return "miner" if w == "scenario" else w
            except Fail:
                continue
        return "nobody-in-test"

    def t15(self, mode):
        carrier_txids = {}
        rows = []
        for st in self.carriers:
            for c in st["carriers"]:
                carrier_txids[c["reveal"]] = st["step"]
        for st in self.carriers:
            for c in st["carriers"]:
                rv = json.loads(self.cli("getrawtransaction", c["reveal"], "true"))
                commit_txid = rv["vin"][c["input"]]["txid"]
                cm = json.loads(self.cli("getrawtransaction", commit_txid, "true"))
                carrier_txids[commit_txid] = st["step"]
                fund = []
                for v in cm["vin"]:
                    pt = json.loads(self.cli("getrawtransaction", v["txid"], "true"))
                    o = pt["vout"][v["vout"]]
                    fund.append({"outpoint": "%s:%d" % (v["txid"], v["vout"]), "value": str(o["value"]),
                                 "owner": self.owner(o["scriptPubKey"]["hex"], o["scriptPubKey"].get("address")),
                                 "created_by_carrier_of": carrier_txids.get(v["txid"])})
                outs = lambda tx: [{"n": o["n"], "value": str(o["value"]), "type": o["scriptPubKey"]["type"],
                                    "owner": self.owner(o["scriptPubKey"]["hex"], o["scriptPubKey"].get("address"))} for o in tx["vout"]]
                rows.append({"step": st["step"], "height": c["height"], "results": c["results"], "reveal": c["reveal"],
                             "commit": commit_txid, "commit_inputs": fund, "commit_outputs": outs(cm),
                             "reveal_outputs": outs(rv), "reveal_n_inputs": len(rv["vin"])})
        # links an observer can draw from the chain alone: a carrier funded by an output of an earlier carrier
        links = []
        for r in rows:
            for f in r["commit_inputs"]:
                if f["created_by_carrier_of"]:
                    links.append({"from": f["created_by_carrier_of"], "to": r["step"], "via": f["outpoint"], "owner": f["owner"]})
        summary = []
        for r in rows:
            payers = sorted({f["owner"] for f in r["commit_inputs"]})
            back = sorted({o["owner"] for o in r["commit_outputs"] + r["reveal_outputs"]} - {"nobody-in-test"})
            summary.append({"step": r["step"], "results": r["results"], "funded_by": payers, "outputs_back_to": back})
        out = {"mode": mode, "rows": rows, "observer_links": links, "summary": summary}
        json.dump(out, open(os.path.join(self.dir, "t15.json"), "w"), indent=1)
        self.cur["t15_summary"] = summary
        self.cur["t15_links"] = links
        self.step("T15 analisi delle portanti (%d portanti, %d collegamenti)" % (len(rows), len(links)), True)

    # ------------------------------------------------------------------ T23
    def t23(self):
        self.cur = {"mode": "t23", "steps": []}
        self.status["runs"]["t23"] = self.cur
        try:
            self.start_node("t23-pruned", ["-txindex=0", "-prune=1", "-fastprune"])
            info = json.loads(self.cli("getblockchaininfo"))
            self.step("nodo pruned avviato", bool(info.get("pruned")), "pruned=%s" % info.get("pruned"))
            for w in list(USERS) + ["issuer"]:
                self.btc_wallet(w + "-btc")
            self.mine(1)
            self.deploy(use_ord=False)
            self.init_wallets()
            a = self.addr
            issuer_home = os.path.join(self.dir, "home-issuer")
            self.sh([base.PBIT, "--home", issuer_home, "init", "--deployment", self.deployments["issuer"], "--birth", str(self.birth)])
            self.sh([base.PBIT, "--home", issuer_home, "sync"])
            self.sh([base.PBIT, "--home", issuer_home, "mint", "--issuer-key", "%064x" % base.ISSUER_K, "--to", a["alice"], "100"])
            self.mine(CONF)
            self.pbit("alice", "send", "37", a["bob"], "--self-publish")
            self.mine(CONF)
            b = self.balances()
            self.step("prima della potatura: 63/37/0", b == (63, 37, 0), str(b))
            L0 = self.readers_agree("prima della potatura")
            words = json.load(open(os.path.join(self.homes["bob"], "wallet.json")))["mnemonic"]
            act = self.manifest["activation_height"]
            tip0 = int(self.cli("getblockcount"))
            sizes = {}
            for h in range(self.birth, tip0 + 1):
                blk = self.rpc.call("getblock", self.rpc.call("getblockhash", h), 1)
                sizes[h] = {"size": blk["size"], "weight": blk["weight"], "ntx": blk["nTx"]}
            rec_heights = sorted({x[0] for x in L0.log if x[4] == "ACCEPTED"})
            rec_bytes = 0
            for h, txid, ii, ri, res in L0.log:
                if res == "ACCEPTED":
                    tx = json.loads(self.cli("getblock", self.cli("getblockhash", str(h)), "2"))
                    t = next(t for t in tx["tx"] if t["txid"] == txid)
                    rec_bytes += len(bytes.fromhex(t["vin"][ii]["txinwitness"][-2]))
            # fill block files (fastprune: small files) and go past the 288 blocks Core always keeps
            for _ in range(4):
                self.mine(250)
            tip1 = int(self.cli("getblockcount"))
            self.pbit("alice", "sync")   # Alice keeps up with the chain before the pruning
            for h in range(tip0 + 1, tip1 + 1):
                blk = self.rpc.call("getblock", self.rpc.call("getblockhash", h), 1)
                sizes[h] = {"size": blk["size"], "weight": blk["weight"], "ntx": blk["nTx"]}
            ph = int(self.cli("pruneblockchain", str(tip1 - 300)))
            info = json.loads(self.cli("getblockchaininfo"))
            pruned_h = info.get("pruneheight")
            self.step("pruneblockchain eseguito", pruned_h is not None and pruned_h > max(rec_heights),
                      "pruneheight=%s, record alle altezze %s" % (pruned_h, rec_heights))
            missing = [h for h in range(self.birth, pruned_h)]
            err_getblock = subprocess.run(["bitcoin-cli", "-regtest", "-datadir=" + self.datadir, "-rpcport=%d" % self.a.rpcport,
                                           "getblock", self.cli("getblockhash", str(rec_heights[0]))], capture_output=True, text=True)
            # (1) an already-synced client keeps working
            ok_alice = self.balance("alice")
            # (2) Bob restores from the 12 words + birth height
            shutil.rmtree(self.homes["bob"])
            rb = subprocess.run([base.PBIT, "--home", self.homes["bob"], "restore", "--words", words, "--birth", str(self.birth),
                                 "--deployment", self.deployments["bob"]], capture_output=True, text=True)
            sy = subprocess.run([base.PBIT, "--home", self.homes["bob"], "sync"], capture_output=True, text=True)
            sb = subprocess.run([base.PBIT, "--home", self.homes["bob"], "balance"], capture_output=True, text=True)
            # (3) B's ledger from scratch
            st = os.path.join(self.dir, "b-fresh.state")
            bl = subprocess.run([base.LEDGER, "sync", "--rpc-url", "http://127.0.0.1:%d" % self.a.rpcport, "--cookie",
                                 os.path.join(self.datadir, "regtest", ".cookie"), "--state", st, "--manifest-sha256", self.manifest_sha256,
                                 "--manifest", self.manifest_path,
                                 "--manifest-id", self.mid_hex, "--vk", self.vk_path], capture_output=True, text=True)
            # (4) F's reader from scratch (spec 0.7 §8.5.7: must halt, not skip)
            fr = subprocess.run([sys.executable, "-m", "acceptance.reader.main", "sync", "--rpcport", str(self.a.rpcport),
                                 "--datadir", self.datadir, "--manifest", self.manifest_path, "--manifest-sha256", self.manifest_sha256,
                                 "--manifest-id", self.mid_hex, "--vk", "0=" + self.vk_path, "--params", self.params_path,
                                 "--digests", os.path.join(self.dir, "f-fresh-digests.txt")],
                                capture_output=True, text=True, cwd=ROOT)
            res = {"birth": self.birth, "activation": act, "tip_before_fill": tip0, "tip": tip1, "pruneblockchain_returned": ph,
                   "pruneheight": pruned_h, "record_heights": rec_heights, "envelope_leaf_bytes_with_records": rec_bytes,
                   "missing_heights": [missing[0], missing[-1]] if missing else [], "n_missing_blocks_from_birth": len(missing),
                   "bytes_missing_from_birth": sum(sizes[h]["size"] for h in missing if h in sizes),
                   "bytes_of_blocks_with_records": sum(sizes[h]["size"] for h in rec_heights),
                   "getblock_on_pruned": (err_getblock.stderr or err_getblock.stdout).strip()[:300],
                   "already_synced_alice_balance": ok_alice,
                   "bob_restore": {"rc": rb.returncode, "out": (rb.stdout + rb.stderr).strip()[-600:]},
                   "bob_sync_after_restore": {"rc": sy.returncode, "out": (sy.stdout + sy.stderr).strip()[-600:]},
                   "bob_balance_after_restore": {"rc": sb.returncode, "out": (sb.stdout + sb.stderr).strip()[-400:]},
                   "b_ledger_fresh": {"rc": bl.returncode, "out": (bl.stdout + bl.stderr).strip()[-600:]},
                   "f_reader_fresh": {"rc": fr.returncode, "out": (fr.stdout + fr.stderr).strip()[-600:]}}
            json.dump(res, open(os.path.join(self.dir, "t23.json"), "w"), indent=1)
            self.cur["t23"] = res
            self.step("T23 cliente già sincronizzato continua (Alice 63)", ok_alice == 63, str(ok_alice))
            self.step("T23 ripristino di Bob dal nodo pruned fallisce (atteso)",
                      sy.returncode != 0 and "37" not in sb.stdout, "restore rc=%d, sync rc=%d, balance rc=%d" % (rb.returncode, sy.returncode, sb.returncode))
            self.step("T23 ledger di B da zero si ferma (atteso)", bl.returncode != 0, "rc=%d" % bl.returncode)
            self.step("T23 lettore F da zero si ferma con HALT (atteso, §8.5.7)", fr.returncode == 3 and "HALT" in fr.stderr,
                      "rc=%d" % fr.returncode)
            self.cur["result"] = "ok"
        except Fail as e:
            self.cur["result"] = "FALLITO"
            self.cur["error"] = str(e)[:1500]
        finally:
            self.stop()

    # ------------------------------------------------------------------ subverted proving key (live)
    def pkevil(self):
        """A deployment whose pinned PK is tools/f-attack-w3's evil PK (same VK as f-deploy seed 46): the
        wallet loads it (pin over the file bytes and VK id both match), proves, and self-publishes."""
        self.cur = {"mode": "pkevil", "variant": self.a.variant, "steps": []}
        self.status["runs"]["pkevil"] = self.cur
        try:
            self.start_node("pkevil-" + self.a.variant)
            for w in list(USERS) + ["issuer"]:
                self.btc_wallet(w + "-btc")
            self.mine(1)
            evil_dir = os.path.join(self.dir, "evil")
            rep = json.loads(self.sh([os.path.join(ROOT, "acceptance", "tools", "target", "release", "f-attack-w3"), evil_dir, "--keep"]).strip().splitlines()[-1])
            self.cur["attack_tool"] = rep
            base.SEED  # f-deploy seed 46: the VK pinned below equals the evil PK's embedded VK
            # variant a: delta_g1 = 0 + fingerprint wire (wave 3 attack); c: a_query[v_pub_in] shifted (passes
            # pk_load_verified, breaks MINT proofs). "w3" = the wave-3 file pk-evil.bin (same as a).
            name = {"w3": "pk-evil.bin"}.get(self.a.variant, "pk-evil-%s.bin" % self.a.variant)
            self.deploy(use_ord=False, pk_override=os.path.join(evil_dir, name))
            self.init_wallets()
            issuer_home = os.path.join(self.dir, "home-issuer")
            self.sh([base.PBIT, "--home", issuer_home, "init", "--deployment", self.deployments["issuer"], "--birth", str(self.birth)])
            self.sh([base.PBIT, "--home", issuer_home, "sync"])
            outs = []
            for v in ("100", "50"):
                r = subprocess.run([base.PBIT, "--home", issuer_home, "mint", "--issuer-key", "%064x" % base.ISSUER_K,
                                    "--to", self.addr["alice"], v], capture_output=True, text=True)
                outs.append({"rc": r.returncode, "out": (r.stdout + r.stderr).strip()[-300:]})
                self.mine(1)
            self.mine(CONF)
            L = self.py_ledger()
            recs = []
            for h, txid, ii, ri, res in L.log:
                tx = self.rpc.call("getrawtransaction", txid, True)
                from acceptance.reader import record as rec
                payload = rec.parse_envelope(bytes.fromhex(tx["vin"][ii]["txinwitness"][-2]))
                raw = rec.decode_payload(payload)[ri]
                recs.append({"height": h, "txid": txid, "result": res, "proof_A": raw[471:471 + 48].hex()})
            self.cur["wallet_mint_outputs"] = outs
            self.cur["records_on_chain"] = recs
            self.finding("PK sovvertito: il wallet di C non pubblica prove che non verificano",
                         not any(r["result"].startswith("V7") for r in recs), json.dumps([(r["result"], r["proof_A"][:16]) for r in recs]))
            same = len(recs) >= 2 and len({r["proof_A"] for r in recs}) == 1
            self.finding("PK sovvertito: nessuna impronta del wallet nelle prove pubblicate", not same,
                         "A identico nei %d record dello stesso wallet: %s" % (len(recs), same))
            self.readers_agree("PK sovvertito")
            self.cur["result"] = "ok"
        except Exception as e:
            self.cur["result"] = "FALLITO"
            self.cur["error"] = ("%s: %s" % (type(e).__name__, e))[:1500]
        finally:
            self.stop()

    def main(self):
        missing = [p for p in (base.PBIT, base.RELAYER, base.LEDGER, base.DEPLOY, base.PARAMS, ORD) if not os.path.exists(p)]
        if missing:
            print("NON ESEGUITO: mancano", missing)
            sys.exit(2)
        self.status["binaries"] = {p: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(os.path.getmtime(p)))
                                   for p in (base.PBIT, base.RELAYER, base.LEDGER)}
        if self.a.cmd == "t23":
            self.t23()
        elif self.a.cmd == "pkevil":
            self.pkevil()
        else:
            for m in (["self", "relayer"] if self.a.mode == "both" else [self.a.mode]):
                self.ext(m)
                json.dump(self.status["runs"][m], open(os.path.join(RES, "status-ext-%s.json" % m), "w"), indent=1)
        ok = all(r.get("result") == "ok" for r in self.status["runs"].values())
        self.status["result"] = "ESEGUITO" if ok else "FALLITO"
        tag = self.a.cmd + ("-" + self.a.variant if self.a.cmd == "pkevil" else "")
        json.dump(self.status, open(os.path.join(RES, "status-%s.json" % tag), "w"), indent=1)
        sys.exit(0 if ok else 1)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["ext", "t23", "pkevil"])
    ap.add_argument("--rpcport", type=int, default=18536)
    ap.add_argument("--p2pport", type=int, default=18546)
    ap.add_argument("--ordport", type=int, default=18526)
    ap.add_argument("--mode", choices=["both", "self", "relayer"], default="both")
    ap.add_argument("--variant", choices=["w3", "a", "c"], default="c", help="pkevil: which subverted PK")
    Extra(ap.parse_args()).main()
