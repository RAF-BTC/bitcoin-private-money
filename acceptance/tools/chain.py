"""Test-only chain back ends for the acceptance harness.

Both expose what the harness needs to publish carriers and what the reader needs to sync:
  call(method, *params)   the RPC calls of reader/main.py (getblockcount, getblockhash,
                          getblockheader, getblock with verbosity 3);
  fund(spk, sats)         create an output and return its (txid, vout);
  dest_spk()              a script to send change to;
  accepts(raw_hex)        mempool verdict, or None when there is no mempool;
  mine(raws)              one block with the pending funding transactions and the given raw
                          transactions; returns True if the block contains them;
  reorg(n)                replace the last n blocks by n blocks without the carriers mined in them.

NodeChain drives a regtest bitcoind. FakeChain keeps blocks in memory, shaped like the output of
`getblock <hash> 3`; it checks nothing a node would check, so it is for the reader's own logic only.
"""
import hashlib
from decimal import Decimal

from acceptance.reader.rpc import RPCError
from acceptance.tools import btc

SATS = Decimal(100_000_000)


class NodeChain:
    def __init__(self, rpc):
        self.rpc = rpc
        self.addr = rpc.call("getnewaddress")
        self.pending = []      # funding txids not yet mined
        self.funding = {}      # height -> funding txids mined in that block

    def call(self, method, *params):
        return self.rpc.call(method, *params)

    def fund(self, spk: bytes, sats: int):
        witness_version = 1 if spk[0] == 0x51 else 0
        txid = self.rpc.call("sendtoaddress", btc.segwit_address("bcrt", witness_version, spk[2:]), "%.8f" % (sats / 1e8))
        tx = self.rpc.call("getrawtransaction", txid, True)
        self.pending.append(txid)
        return txid, next(o["n"] for o in tx["vout"] if o["scriptPubKey"]["hex"] == spk.hex())

    def dest_spk(self) -> bytes:
        a = self.rpc.call("getnewaddress", "", "bech32")
        return bytes.fromhex(self.rpc.call("getaddressinfo", a)["scriptPubKey"])

    def accepts(self, raw_hex: str):
        r = self.rpc.call("testmempoolaccept", [raw_hex])[0]
        return {"allowed": r.get("allowed"), "reject_reason": r.get("reject-reason"), "vsize": r.get("vsize")}

    def mine(self, raws=()):
        funding, self.pending = self.pending, []
        try:
            self.rpc.call("generateblock", self.addr, funding + list(raws))
            mined = True
        except RPCError:
            self.rpc.call("generateblock", self.addr, funding)
            mined = False
        self.funding[self.rpc.call("getblockcount")] = funding
        return mined

    def reorg(self, n: int):
        tip = self.rpc.call("getblockcount")
        kept = [[self.rpc.call("getrawtransaction", t) for t in self.funding.get(h, [])] for h in range(tip - n + 1, tip + 1)]
        self.rpc.call("invalidateblock", self.rpc.call("getblockhash", tip - n + 1))
        for raws in kept:  # same heights as before: the wallet's anti-fee-sniping locktime forbids earlier ones
            self.rpc.call("generateblock", self.addr, raws)


class FakeChain:
    def __init__(self, height: int = 110):
        self.blocks = []
        self.utxos = {}        # (txid, vout) -> (sats, spk)
        self.counter = 0
        self.branch = 0
        for _ in range(height + 1):
            self.mine()

    def _id(self, *parts) -> str:
        return hashlib.sha256(b"|".join(str(p).encode() for p in parts)).hexdigest()

    def call(self, method, *params):
        if method == "getblockcount":
            return len(self.blocks) - 1
        if method == "getblockhash":
            return self.blocks[params[0]]["hash"]
        if method in ("getblockheader", "getblock"):
            return next(b for b in self.blocks if b["hash"] == params[0])
        raise NotImplementedError(method)

    def fund(self, spk: bytes, sats: int):
        self.counter += 1
        outpoint = (self._id("funding", self.counter), 0)
        self.utxos[outpoint] = (sats, spk)
        return outpoint

    def dest_spk(self) -> bytes:
        return b"\x00\x14" + bytes(20)

    def accepts(self, raw_hex: str):
        return None

    def _tx(self, raw_hex: str) -> dict:
        t = btc.parse_tx(bytes.fromhex(raw_hex))
        vin = []
        for (txid, vout, _), w in zip(t["vins"], t["witnesses"]):
            sats, spk = self.utxos[(txid, vout)]
            vin.append({"txid": txid, "vout": vout, "txinwitness": [x.hex() for x in w],
                        "prevout": {"value": Decimal(sats) / SATS, "scriptPubKey": {"hex": spk.hex()}}})
        for n, (value, spk) in enumerate(t["vouts"]):
            self.utxos[(t["txid"], n)] = (value, spk)
        return {"txid": t["txid"], "weight": t["weight"], "vin": vin,
                "vout": [{"value": Decimal(value) / SATS, "n": n} for n, (value, _) in enumerate(t["vouts"])]}

    def mine(self, raws=()):
        height = len(self.blocks)
        prev = self.blocks[-1]["hash"] if self.blocks else "00" * 32
        txs = [{"txid": self._id("coinbase", height, self.branch), "weight": 400, "vin": [{"coinbase": "00"}], "vout": []}]
        txs += [self._tx(r) for r in raws]
        self.blocks.append({"hash": self._id("block", prev, self.branch, *[t["txid"] for t in txs]), "height": height,
                            "previousblockhash": prev, "tx": txs})
        return True

    def reorg(self, n: int):
        del self.blocks[-n:]
        self.branch += 1
        for _ in range(n):
            self.mine()
