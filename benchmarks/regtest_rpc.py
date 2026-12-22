"""bitcoin-cli helpers and PBIT publish routine shared by the transport benchmarks (regtest only)."""
import json
import math
import os
import subprocess

import pbit_tx as T


class Node:
    def __init__(self, datadir, rpcport):
        self.base = ["bitcoin-cli", "-regtest", f"-datadir={datadir}", f"-rpcport={rpcport}"]
        if self.cli("getblockchaininfo")["chain"] != "regtest":
            raise SystemExit("FATAL: node is not regtest")
        self.miner = None

    def cli(self, *args, wallet=None):
        cmd = list(self.base)
        if wallet:
            cmd.append(f"-rpcwallet={wallet}")
        cmd += [a if isinstance(a, str) else json.dumps(a) for a in args]
        r = subprocess.run(cmd, capture_output=True, text=True)
        if r.returncode:
            raise RuntimeError(f"{args[0]}: {r.stderr.strip()}")
        out = r.stdout.strip()
        try:
            return json.loads(out)
        except json.JSONDecodeError:
            return out

    def wallet(self, name):
        try:
            self.cli("createwallet", name)
        except RuntimeError as e:
            if "already exists" not in str(e):
                raise
            try:
                self.cli("loadwallet", name)
            except RuntimeError as e2:
                if "already loaded" not in str(e2):
                    raise

    def mine(self, n=1):
        if self.miner is None:
            self.wallet("miner")
            self.miner = self.cli("getnewaddress", wallet="miner")
        return self.cli("generatetoaddress", n, self.miner)

    def addr_of(self, qx):
        d = f"rawtr({qx.hex()})"
        return self.cli("deriveaddresses", d + "#" + self.cli("getdescriptorinfo", d)["checksum"])[0]

    def split(self, wallet, n, btc):
        outs = [{self.cli("getnewaddress", "", "bech32m", wallet=wallet): btc} for _ in range(n)]
        self.cli("send", outs, wallet="miner")
        self.mine(1)

    def publish(self, wallet, records, feerate):
        """Commit funded by `wallet`, reveal carrying `records`. Returns dict with txids and sizes."""
        sk = int.from_bytes(os.urandom(32), "big") % T.N or 1
        pl = T.payload(records)
        leaf = T.envelope_leaf(T.xonly(sk), pl)
        qx, lh, control = T.taproot_commit(leaf)
        spk = T.spk_p2tr(qx)
        dummy = T.reveal_tx("00" * 32, 0, 10**8, spk, leaf, lh, control, sk)
        amt = max(330, math.ceil(feerate * math.ceil(T.weight_of(dummy) / 4)))
        ctxid = self.cli("send", [{self.addr_of(qx): f"{amt / 1e8:.8f}"}], None, "unset", feerate,
                         {"change_type": "bech32m"}, wallet=wallet)["txid"]
        cinfo = self.cli("getrawtransaction", ctxid, 2)
        vout = [o["n"] for o in cinfo["vout"] if o["scriptPubKey"]["hex"] == spk.hex()][0]
        raw = T.reveal_tx(ctxid, vout, amt, spk, leaf, lh, control, sk)
        tma = self.cli("testmempoolaccept", [raw.hex()])[0]
        if not tma["allowed"]:
            raise RuntimeError(f"reveal rejected: {tma.get('reject-reason')}")
        rtxid = self.cli("sendrawtransaction", raw.hex())
        return {"commit": ctxid, "reveal": rtxid, "payload_bytes": len(pl), "leaf_bytes": len(leaf),
                "computed_weight": T.weight_of(raw), "mempool_vsize": tma["vsize"]}
