"""Independent PBIT v0 ledger (spec PBIT-v0 §8): V-1, V0..V8, staging per envelope, reorg undo, state
digest. Written from spec/PBIT-v0.md DRAFT 0.13, not from the Rust code. Python 3.9 stdlib only.
Proofs are verified by the pure-Python Halo 2 verifier (reader/verifier.py).
"""
import hashlib
import struct
from decimal import Decimal

from . import manifest as mf, poseidon_pallas, record as rec, secp
from .pasta import P
from .verifier import Verifier

DEPTH = 32
SATS = Decimal(100_000_000)
H = poseidon_pallas.h


def sats(v) -> int:
    d = Decimal(str(v)) * SATS
    if d != d.to_integral_value():
        raise ValueError("non-integral satoshi amount")
    return int(d)


class MissingData(Exception):
    """Spec §8.5.7: a block or a prevout is unavailable. The reader stops at the previous height."""


class Config:
    """Start-up checks of spec §9. Every artifact is given as bytes and checked against its pin:
    the manifest against the configured SHA256, the Poseidon parameter file and the pinned
    verifying-key text against the manifest."""

    def __init__(self, manifest_text, manifest_sha256: str, manifest_id: str, vk_text: bytes, params: bytes):
        raw = manifest_text.encode() if isinstance(manifest_text, str) else bytes(manifest_text)
        if hashlib.sha256(raw).hexdigest() != manifest_sha256:
            raise mf.ManifestError("manifest SHA256 differs from the configured pin")
        m = mf.parse(raw)
        self.manifest = m
        self.manifest_id_bytes = mf.id_bytes(manifest_id)
        poseidon_pallas.check_params_file(params, m["poseidon_params_sha256"])
        vk = m["vks"][0]
        self.verifier = Verifier(vk["system"], vk_text, vk["vk_sha256"])
        self.vk_id = self.verifier.vk_id
        self.activation = m["activation_height"]
        self.window = m["anchor_window"]
        self.min_feerate = m["min_carrier_feerate"]
        self.supply_cap = m["asset"]["supply_cap"]
        self.issuer_xonly = bytes.fromhex(m["asset"]["issuer_xonly"])
        self.magic = rec.MAGIC_REGTEST


class Ledger:
    def __init__(self, cfg: Config):
        self.cfg = cfg
        self.zeros = [0]
        for k in range(DEPTH):
            self.zeros.append(H("MT", [self.zeros[k], self.zeros[k]]))
        asset_id = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + cfg.manifest_id_bytes).digest(), "little") % P
        self.asset = H("ASSET", [asset_id])
        self.filled = [0] * DEPTH
        self.leaf_count = 0
        self.root = self.zeros[DEPTH]
        self.nullifiers = set()
        self.minted = 0
        self.burned = 0
        self.roots = {}          # height -> root after the block
        self.hashes = {}         # height -> block hash (display hex)
        self.undo = {}           # height -> undo record
        self.digests = {}        # height -> state digest (spec §8.4), heights >= activation
        self.nf_acc = bytes(32)  # nf_acc(activation - 1)
        self.log = []            # (height, txid, input, record index, result)

    # ---------------------------------------------------------------- tree
    def _append(self, cm: int):
        idx = self.leaf_count
        cur = cm
        for k in range(DEPTH):
            if (idx >> k) & 1 == 0:
                self.filled[k] = cur
                cur = H("MT", [cur, self.zeros[k]])
            else:
                cur = H("MT", [self.filled[k], cur])
        self.leaf_count += 1
        self.root = cur

    # ---------------------------------------------------------------- digest (spec §8.4)
    def _state_digest(self, height: int) -> bytes:
        m = b"PBIT/v0/state" + struct.pack("<I", height) + self.root.to_bytes(32, "little")
        m += struct.pack("<Q", self.leaf_count) + self.nf_acc + struct.pack("<QQ", self.minted, self.burned)
        return hashlib.sha256(m).digest()

    # ---------------------------------------------------------------- blocks
    def note_pre_activation(self, height: int, block_hash: str):
        """Spec §8.5.1: before activation the root is the empty-tree root; only the hash is kept."""
        self.hashes[height] = block_hash
        self.roots[height] = self.zeros[DEPTH]

    def apply_block(self, blk: dict):
        """blk: getblock verbosity 3 (amounts as Decimal) of a block at height >= activation (V0).
        Returns the per-record results."""
        height = int(blk["height"])
        if height < self.cfg.activation:
            raise ValueError("block below the activation height")
        for tx in blk["tx"]:
            for v in tx["vin"]:
                if "coinbase" not in v and "prevout" not in v:
                    raise MissingData("height %d tx %s: prevout unavailable" % (height, tx["txid"]))
        self.undo[height] = {"leaf_count": self.leaf_count, "filled": list(self.filled), "root": self.root,
                             "nfs": [], "minted": self.minted, "burned": self.burned, "nf_acc": self.nf_acc}
        results = []
        try:
            for tx in blk["tx"]:
                if "coinbase" not in tx["vin"][0]:
                    results += self._apply_tx(height, tx)
        except MissingData:
            self.undo_block(height)
            raise
        inserted = b"".join(sorted(x.to_bytes(32, "little") for x in self.undo[height]["nfs"]))
        self.nf_acc = hashlib.sha256(b"PBIT/v0/nfacc" + self.nf_acc + inserted).digest()
        self.roots[height] = self.root
        self.hashes[height] = blk["hash"]
        self.digests[height] = self._state_digest(height)
        self.log += results
        return results

    def _envelopes(self, tx):
        """(input index, raw records or None, error or None) for every PBIT envelope, in input order."""
        out = []
        for ii, vin in enumerate(tx["vin"]):
            script = rec.tapscript_of_input(vin.get("txinwitness") or [], vin["prevout"]["scriptPubKey"]["hex"])
            if script is None:
                continue
            try:
                payload = rec.parse_envelope(script)
            except rec.Reject as e:
                if "not a PBIT envelope" not in str(e):
                    out.append((ii, None, str(e)))
                continue
            try:
                out.append((ii, rec.decode_payload(payload), None))
            except rec.Reject as e:
                out.append((ii, None, "ENVELOPE_PAYLOAD: %s" % e.detail))
        return out

    def _apply_tx(self, height, tx):
        txid = tx["txid"]
        envs = self._envelopes(tx)
        if not envs:
            return []
        # V-1: fee floor of the carrier alone, before decoding any record.
        fee = sum(sats(v["prevout"]["value"]) for v in tx["vin"]) - sum(sats(o["value"]) for o in tx["vout"])
        vsize = -(-int(tx["weight"]) // 4)
        if fee < self.cfg.min_feerate * vsize:
            return [(height, txid, ii, ri, "V-1_FEE_FLOOR") for ii, recs, _ in envs for ri in range(len(recs or []))]
        results = []
        for ii, recs, err in envs:
            if err:
                results.append((height, txid, ii, -1, err))
            else:
                results += self._apply_envelope(height, txid, ii, recs)
        return results

    def _apply_envelope(self, height, txid, ii, recs):
        """Spec §8.2 rules 2-4. Cheap checks run record by record against the state staged for this
        envelope; a record that fails one is dropped alone. Then every remaining proof must be
        valid on its own, or the whole envelope is void. Earlier envelopes of the transaction are
        already applied, so a void envelope leaves the state as it was at its start."""
        results = []
        staged_nfs = set()
        minted, burned = self.minted, self.burned
        passed = []
        for ri, raw in enumerate(recs):
            try:
                r, x = self._cheap_checks(height, raw, staged_nfs, minted, burned)
            except rec.Reject as e:
                results.append((height, txid, ii, ri, e.code))
                continue
            staged_nfs.update(r.nf)
            minted += r.v_pub_in
            burned += r.v_pub_out
            passed.append((ri, r, x))
        bad = next((ri for ri, r, x in passed if not self.cfg.verifier.verify(x, r.proof)), None)  # V7
        for ri, r, _ in passed:
            if bad is not None:
                results.append((height, txid, ii, ri, "V7_PROOF_INVALID" if ri == bad else "V7_ENVELOPE_VOID"))
                continue
            for n in r.nf:                                   # V8
                self.nullifiers.add(n)
                self.undo[height]["nfs"].append(n)
            for c in r.cm:
                self._append(c)
            self.minted += r.v_pub_in
            self.burned += r.v_pub_out
            results.append((height, txid, ii, ri, "ACCEPTED"))
        results.sort(key=lambda x: x[3])
        return results

    def _cheap_checks(self, height, raw, staged_nfs, minted, burned):
        """V1..V6 for one record; returns the record and its ten public inputs."""
        cfg = self.cfg
        r = rec.decode_record(raw)                           # V1, V2 (field elements)
        if r.vk_index != 0:
            raise rec.Reject("V1_UNKNOWN_VK")
        if secp.decode_compressed(r.epk) is None:           # V2 (epk)
            raise rec.Reject("V2_EPK")
        if not height - cfg.window <= r.anchor_height <= height - 1:   # V3
            raise rec.Reject("V3_ANCHOR_WINDOW")
        if height > r.expiry_height:
            raise rec.Reject("V3_EXPIRED")
        anchor = self.roots.get(r.anchor_height)
        anchor_hash = self.hashes.get(r.anchor_height)
        if anchor is None or anchor_hash is None:
            raise MissingData("height %d: no block %d on record (anchor of a record)" % (height, r.anchor_height))
        if r.nf[0] == r.nf[1]:                               # V4
            raise rec.Reject("V4_NF_EQUAL")
        if any(n in self.nullifiers or n in staged_nfs for n in r.nf):
            raise rec.Reject("V4_NF_SPENT")
        if r.kind == rec.KIND_MINT:                          # V5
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
        m = rec.message_m(r, cfg.magic, cfg.vk_id, bytes.fromhex(anchor_hash)[::-1])   # V6
        return r, rec.public_inputs(r, anchor, self.asset, rec.ext_hash(m))

    # ---------------------------------------------------------------- reorg
    def undo_block(self, height: int):
        u = self.undo.pop(height)
        self.leaf_count, self.filled, self.root = u["leaf_count"], u["filled"], u["root"]
        self.nullifiers.difference_update(u["nfs"])
        self.minted, self.burned, self.nf_acc = u["minted"], u["burned"], u["nf_acc"]
        self.roots.pop(height, None)
        self.hashes.pop(height, None)
        self.digests.pop(height, None)
        self.log = [x for x in self.log if x[0] != height]
