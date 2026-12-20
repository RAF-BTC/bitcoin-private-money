"""Independent PBIT v0 ledger (spec PBIT-v0 §8): V-1..V8, staging per carrier transaction, reorg undo,
state digest. Written from spec/PBIT-v0.md DRAFT 0.2, not from the Rust code. Python 3.9 stdlib only.
Proofs are verified with snarkjs 0.8.0 (reader/verifier.py), never with arkworks.
"""
import hashlib
import json
import re
import struct
from decimal import Decimal

from . import bls, record as rec, secp
from .field import R
from .poseidon import Poseidon
from .verifier import verify_batch

DEPTH = 32
SATS = Decimal(100_000_000)


def sats(v) -> int:
    d = Decimal(str(v)) * SATS
    if d != d.to_integral_value():
        raise ValueError("non-integral satoshi amount")
    return int(d)


class MissingData(Exception):
    """Spec 0.7 §8.5.7: a block or a prevout is unavailable. The reader stops at the previous height."""


INSCRIPTION_ID = re.compile(r"^[0-9a-f]{64}i(0|[1-9][0-9]*)$")


MANIFEST_KEYS = {"activation_height", "anchor_window", "asset", "min_carrier_feerate", "network", "poseidon_params_inscription",
                 "poseidon_params_sha256", "protocol", "spec_inscription", "spec_sha256", "version", "vks"}
ASSET_KEYS = {"decimals", "issuer_xonly", "name", "supply_cap"}
VK_KEYS = {"index", "pk_sha256", "system", "vk_inscription", "vk_sha256"}


def check_manifest_010(manifest: dict):
    """spec 0.10 §9: exactly the fields of §9, canonical form, ASCII, every artifact reachable by an ord
    inscription id, issuer key on secp256k1 (B refuses the same manifests, results/manifest-probe.json)."""
    if set(manifest) != MANIFEST_KEYS or set(manifest["asset"]) != ASSET_KEYS or any(set(v) != VK_KEYS for v in manifest["vks"]):
        raise ValueError("manifest fields differ from spec §9 (unknown or missing keys)")
    if secp.lift_x(int(manifest["asset"]["issuer_xonly"], 16)) is None:
        raise ValueError("issuer_xonly is not a valid x-only key")
    # spec 0.11 §9 (Δ11, F URGENT 27): fixed v0 parameters
    a = manifest["asset"]
    name = a["name"]
    if not (manifest["anchor_window"] == 2016 and manifest["min_carrier_feerate"] == 1 and a["decimals"] == 0
            and isinstance(a["supply_cap"], int) and 1 <= a["supply_cap"] <= 2 ** 63
            and isinstance(name, str) and 1 <= len(name) <= 32 and all(0x20 <= ord(c) <= 0x7E for c in name)):
        raise ValueError("manifest breaks the fixed v0 parameters (spec 0.11 §9)")
    for k in ("poseidon_params_inscription", "spec_inscription"):
        if not INSCRIPTION_ID.match(str(manifest.get(k, ""))) or int(manifest[k].split("i")[1]) > 0xFFFFFFFF:
            raise ValueError("manifest %s missing or not an inscription id <txid>i<n> (spec 0.10 §9)" % k)
    for v in manifest["vks"]:
        if not INSCRIPTION_ID.match(str(v.get("vk_inscription", ""))):
            raise ValueError("vks[%s].vk_inscription not an inscription id (spec 0.10 §9)" % v.get("index"))
    idx = [int(v["index"]) for v in manifest["vks"]]
    if sorted(idx) != list(range(len(idx))):
        raise ValueError("vks indices must be 0..n-1 without repeats")
    text = json.dumps(manifest, sort_keys=True, separators=(",", ":"))
    if not text.isascii():
        raise ValueError("manifest must be ASCII")
    return text


class Config:
    def __init__(self, manifest: dict, manifest_id: str, vk_bytes: dict, nf_sort: str = "bytes",
                 digest_version: str = "0.5", params_file: str = None, poseidon: Poseidon = None,
                 manifest_sha256: str = None, manifest_text: str = None):
        self.manifest = manifest
        text = check_manifest_010(manifest)
        if manifest_text is not None and manifest_text != text:
            raise ValueError("manifest file is not in canonical form (spec §9)")
        if manifest_sha256 is not None and hashlib.sha256(text.encode()).hexdigest() != manifest_sha256:
            raise ValueError("manifest SHA256 differs from the configured pin (spec §9)")
        if manifest.get("protocol") != "PBIT" or manifest.get("version") != 0:
            raise ValueError("protocol PBIT version 0 expected")
        if "i" in manifest_id:  # "<txid display hex>i<index>"
            txid_hex, idx = manifest_id.split("i")
            self.manifest_id_bytes = bytes.fromhex(txid_hex)[::-1] + struct.pack("<I", int(idx))
        else:                   # 72 hex chars: txid internal order || u32 LE (pbit-ledger format)
            self.manifest_id_bytes = bytes.fromhex(manifest_id)
        if len(self.manifest_id_bytes) != 36:
            raise ValueError("manifest id must be 36 bytes")
        self.digest_version = digest_version
        self.poseidon = poseidon or Poseidon()
        # spec 0.5 Delta5 (D B3): start-up pin check of the Poseidon parameter export. The reader computes
        # with its OWN regenerated constants; the pinned file must hash to the pin AND carry the same values.
        pin = manifest.get("poseidon_params_sha256", "")
        self.params_pin_checked = False
        if pin:
            if params_file is None:
                raise ValueError("manifest pins poseidon_params_sha256: a params file is required")
            pb = open(params_file, "rb").read()
            if hashlib.sha256(pb).hexdigest() != pin:
                raise ValueError("poseidon params sha256 != manifest pin")
            other = json.loads(pb)
            for w in other["widths"]:
                t = int(w["width"])
                ark = [[int(x) for x in row] for row in w["ark"]]
                mds = [[int(x) for x in row] for row in w["mds"]]
                if (ark, mds) != self.poseidon.cfg[t]:
                    raise ValueError("pinned poseidon params differ from F's regeneration (width %d)" % t)
            self.params_pin_checked = True
        self.activation = int(manifest["activation_height"])
        self.window = int(manifest["anchor_window"])
        self.min_feerate = Decimal(str(manifest["min_carrier_feerate"]))
        self.supply_cap = int(manifest["asset"]["supply_cap"])
        if not (0 <= self.supply_cap <= 2 ** 63):  # spec 0.7 §8.5.6
            raise ValueError("supply_cap must be <= 2^63")
        self.issuer_xonly = bytes.fromhex(manifest["asset"]["issuer_xonly"])
        self.magic = rec.MAGIC_REGTEST
        if manifest.get("network") != "regtest":
            raise ValueError("this reader supports only regtest manifests")
        self.vks = {}
        for v in manifest["vks"]:
            i = int(v["index"])
            pk_pin = v.get("pk_sha256", "")  # spec 0.7 §8.5.10: carried for wallets; readers only check the form
            if len(pk_pin) != 64 or any(c not in "0123456789abcdef" for c in pk_pin):
                raise ValueError("vks[%d].pk_sha256 missing or not 64 lowercase hex (spec 0.7 §8.5.10)" % i)
            b = vk_bytes.get(i)
            if b is None:
                continue  # unknown vk_index in records using it -> ignored (V1)
            vk_id = hashlib.sha256(b).digest()
            if vk_id.hex() != v["vk_sha256"]:
                raise ValueError("vk %d sha256 %s != manifest %s" % (i, vk_id.hex(), v["vk_sha256"]))
            vkj = bls.vk_to_snarkjs(b)
            if len(vkj["IC"]) != 11:  # spec 0.6 §8.5.4: 10 public inputs + 1
                raise ValueError("vk %d has %d IC points, expected 11" % (i, len(vkj["IC"])))
            if vkj["vk_gamma_2"] == vkj["vk_delta_2"]:
                raise ValueError("vk %d has gamma == delta (forgeable)" % i)
            self.vks[i] = (vk_id, vkj)
        self.nf_sort = nf_sort


class Ledger:
    def __init__(self, cfg: Config, poseidon: Poseidon = None):
        self.cfg = cfg
        self.P = poseidon or cfg.poseidon
        h = self.P.h
        self.zeros = [0]
        for k in range(DEPTH):
            self.zeros.append(h("MT", [self.zeros[k], self.zeros[k]]))
        asset_id = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + cfg.manifest_id_bytes).digest(), "little") % R
        self.asset = h("ASSET", [asset_id])
        self.filled = [0] * DEPTH
        self.leaf_count = 0
        self.root = self.zeros[DEPTH]
        self.nullifiers = set()
        self.minted = 0
        self.burned = 0
        self.roots = {}         # height -> root after block
        self.hashes = {}        # height -> block hash (display hex)
        self.undo = {}          # height -> undo record
        self.digests = {}       # height -> state digest computed right after the block (spec §8.4)
        self.nf_acc = bytes(32) # spec 0.5 Delta5: nf_acc(activation - 1) = 32 zero bytes
        self.nf_accs = {}       # height -> nf_acc(h)
        self.block_nfs = []     # nullifiers inserted in the block being applied
        self.log = []           # (height, txid, input, index, result)

    # ---------------------------------------------------------------- tree
    def _append(self, cm: int):
        idx = self.leaf_count
        cur = cm
        for k in range(DEPTH):
            if (idx >> k) & 1 == 0:
                self.filled[k] = cur
                cur = self.P.h("MT", [cur, self.zeros[k]])
            else:
                cur = self.P.h("MT", [self.filled[k], cur])
        self.leaf_count += 1
        self.root = cur

    # ---------------------------------------------------------------- digest (spec §8.4)
    def nf_digest(self) -> bytes:
        if self.cfg.nf_sort == "int":
            items = [x.to_bytes(32, "little") for x in sorted(self.nullifiers)]
        else:
            items = sorted(x.to_bytes(32, "little") for x in self.nullifiers)
        return hashlib.sha256(b"".join(items)).digest()

    def state_digest(self, height: int) -> bytes:
        """Spec §8.4. DRAFT 0.5 (default): nf_acc(h); DRAFT 0.4: SHA256(all nullifiers sorted by bytes)."""
        root = self.roots.get(height, self.zeros[DEPTH])
        nfpart = self.nf_acc if self.cfg.digest_version == "0.5" else self.nf_digest()
        m = b"PBIT/v0/state" + struct.pack("<I", height) + root.to_bytes(32, "little") + struct.pack("<Q", self.leaf_count)
        m += nfpart + struct.pack("<QQ", self.minted, self.burned)
        return hashlib.sha256(m).digest()

    def _close_block_acc(self, height: int):
        inserted = b"".join(sorted(x.to_bytes(32, "little") for x in self.block_nfs))
        self.nf_acc = hashlib.sha256(b"PBIT/v0/nfacc" + self.nf_acc + inserted).digest()
        self.nf_accs[height] = self.nf_acc
        self.block_nfs = []

    # ---------------------------------------------------------------- roots before activation
    def note_pre_activation(self, height: int, block_hash: str):
        self.hashes[height] = block_hash
        self.roots[height] = self.zeros[DEPTH]
        self.digests[height] = self.state_digest(height)

    # ---------------------------------------------------------------- block application
    def apply_block(self, blk: dict):
        """blk: getblock verbosity 3 (parsed with Decimal). Returns list of per-record results."""
        height = int(blk["height"])
        for tx in blk["tx"]:  # §8.5.7: check before touching the state
            for v in tx["vin"]:
                if "coinbase" not in v and "prevout" not in v:
                    raise MissingData("height %d tx %s: prevout unavailable (undo data missing?)" % (height, tx["txid"]))
        self.undo[height] = {"leaf_count": self.leaf_count, "filled": list(self.filled), "root": self.root,
                             "nfs": [], "minted": self.minted, "burned": self.burned, "nf_acc": self.nf_acc}
        self.block_nfs = []
        results = []
        if height >= self.cfg.activation:
            for ti, tx in enumerate(blk["tx"]):
                if "coinbase" in tx["vin"][0]:
                    continue
                results += self._apply_tx(height, ti, tx)
        self.roots[height] = self.root
        self.hashes[height] = blk["hash"]
        if height >= self.cfg.activation:
            self._close_block_acc(height)
        self.digests[height] = self.state_digest(height)
        return results

    def _envelopes(self, tx):
        out = []
        for ii, vin in enumerate(tx["vin"]):
            w = vin.get("txinwitness") or []
            script = rec.tapscript_of_input(w, vin["prevout"]["scriptPubKey"]["hex"])
            if script is None:
                continue
            try:
                payload = rec.parse_envelope(script)
            except rec.Reject as e:
                if e.code != "ENVELOPE" or "not a PBIT envelope" not in str(e):
                    out.append((ii, None, e.code + ":" + str(e)))
                continue
            try:
                out.append((ii, rec.decode_payload(payload), None))
            except rec.Reject as e:
                out.append((ii, None, "ENVELOPE_PAYLOAD:" + str(e)))
        return out

    def _apply_tx(self, height, ti, tx):
        txid = tx["txid"]
        envs = self._envelopes(tx)
        if not envs:
            return []
        results = []
        # V-1 fee floor (before decoding any record)
        fee = sum(sats(v["prevout"]["value"]) for v in tx["vin"]) - sum(sats(o["value"]) for o in tx["vout"])
        vsize = int(tx["vsize"])
        if Decimal(fee) < self.cfg.min_feerate * vsize:
            for ii, recs, err in envs:
                for ri in range(len(recs or [])):
                    results.append((height, txid, ii, ri, "V-1_FEE_FLOOR"))
            self.log += results
            return results
        # spec 0.7 §8.2.2-3: cheap checks per record against a staged state; proof check all-or-nothing
        # per ENVELOPE (one input). A failed envelope rolls the staged state back to its start; later
        # envelopes of the same transaction are processed normally. Accepted envelopes are applied at once,
        # which is the same as committing the staged state at the end of the transaction.
        for ii, recs, err in envs:
            if err:
                results.append((height, txid, ii, -1, err))
                continue
            staged_nfs = set()
            minted, burned = self.minted, self.burned
            passed = []  # (ii, ri, record, public inputs, proof json, vk_index)
            for ri, raw in enumerate(recs):
                try:
                    r, pub, pj = self._cheap_checks(height, raw, staged_nfs, minted, burned)
                except rec.Reject as e:
                    results.append((height, txid, ii, ri, e.code))
                    continue
                staged_nfs.update(r.nf)
                minted += r.v_pub_in
                burned += r.v_pub_out
                passed.append((ii, ri, r, pub, pj, r.vk_index))
            if not passed:
                continue
            by_vk = {}
            for k, p in enumerate(passed):
                by_vk.setdefault(p[5], []).append(k)
            verdict = [False] * len(passed)
            for vki, ks in by_vk.items():
                res = verify_batch(self.cfg.vks[vki][1], [(passed[k][3], passed[k][4]) for k in ks])
                for k, ok in zip(ks, res):
                    verdict[k] = ok
            if not all(verdict):
                for k, p in enumerate(passed):
                    results.append((height, txid, p[0], p[1], "V7_BATCH_FAILED" + ("" if not verdict[k] else "_BY_OTHER")))
                continue
            for p in passed:
                r = p[2]
                for n in r.nf:
                    self.nullifiers.add(n)
                    self.undo[height]["nfs"].append(n)
                    self.block_nfs.append(n)
                for c in r.cm:
                    self._append(c)
                self.minted += r.v_pub_in
                self.burned += r.v_pub_out
                results.append((height, txid, p[0], p[1], "ACCEPTED"))
        results.sort(key=lambda x: (x[2], x[3]))
        self.log += results
        return results

    def _cheap_checks(self, height, raw, staged_nfs, minted, burned):
        cfg = self.cfg
        r = rec.decode_record(raw)                          # V1 + V2 (field elements)
        if r.vk_index not in cfg.vks:
            raise rec.Reject("V1_UNKNOWN_VK")
        if secp.decode_compressed(r.epk) is None:          # V2 epk
            raise rec.Reject("V2_EPK")
        try:
            pj = bls.proof_to_snarkjs(r.proof)             # V2 proof points (curve + subgroup)
        except bls.InvalidPoint:
            raise rec.Reject("V2_PROOF_POINT")
        if not (height - cfg.window <= r.anchor_height <= height - 1):   # V3
            raise rec.Reject("V3_ANCHOR_WINDOW")
        if height > r.expiry_height:
            raise rec.Reject("V3_EXPIRED")
        anchor = self.roots.get(r.anchor_height)
        ahash = self.hashes.get(r.anchor_height)
        if anchor is None or ahash is None:
            raise rec.Reject("V3_ANCHOR_UNKNOWN")
        if r.nf[0] == r.nf[1]:                              # V4
            raise rec.Reject("V4_NF_EQUAL")
        for n in r.nf:
            if n in self.nullifiers or n in staged_nfs:
                raise rec.Reject("V4_NF_SPENT")
        if r.kind == rec.KIND_TRANSFER:                     # V5
            pass
        elif r.kind == rec.KIND_MINT:
            if r.v_pub_in == 0:
                raise rec.Reject("V5_MINT_ZERO")
            if not secp.schnorr_verify(rec.mint_sighash(raw), cfg.issuer_xonly, r.issuer_sig):
                raise rec.Reject("V5_MINT_SIG")
            if minted + r.v_pub_in > cfg.supply_cap:
                raise rec.Reject("V5_SUPPLY_CAP")
        elif r.kind == rec.KIND_BURN:
            if r.v_pub_out == 0:
                raise rec.Reject("V5_BURN_ZERO")
            if r.v_pub_out > minted - burned:
                raise rec.Reject("V5_TURNSTILE")
        vk_id = cfg.vks[r.vk_index][0]
        m = rec.message_m(r, cfg.magic, vk_id, bytes.fromhex(ahash)[::-1])   # V6
        ext = rec.ext_hash(m)
        pub = rec.public_inputs(r, anchor, self.asset, ext)
        return r, pub, pj

    # ---------------------------------------------------------------- reorg
    def undo_block(self, height: int):
        u = self.undo.pop(height)
        self.leaf_count, self.filled, self.root = u["leaf_count"], u["filled"], u["root"]
        for n in u["nfs"]:
            self.nullifiers.discard(n)
        self.minted, self.burned = u["minted"], u["burned"]
        self.nf_acc = u["nf_acc"]
        self.nf_accs.pop(height, None)
        self.roots.pop(height, None)
        self.hashes.pop(height, None)
        self.digests.pop(height, None)
        self.log = [x for x in self.log if x[0] != height]
