"""The reader's ledger on an in-memory chain, with real Halo 2 proofs (no node, no Rust binary).

Runs the acceptance cases of run_live.py on tools/chain.py FakeChain. The proofs were made once by
D's prover (tools/f-circuit) and are stored in acceptance/vectors/ledger/proofs.json; the reader
verifies each of them with its Python verifier. If a statement is missing from the store, the store
is stale: rebuild tools/f-circuit and run `python3 -m acceptance.tests.run_live --offline`.

    python3 -m unittest acceptance.tests.test_ledger -v
"""
import contextlib
import hashlib
import io
import re
import struct
import unittest

from acceptance.reader import poseidon_pallas, record as rec
from acceptance.reader.ledger import Ledger, MissingData
from acceptance.reader.main import sync_once
from acceptance.tests import run_live
from acceptance.tools.chain import FakeChain
from acceptance.tools.wallet import Prover

H = poseidon_pallas.h
_run = None


class Remembering:
    """Keeps the verdicts of the reader's verifier, so that the extra ledgers these tests sync over
    the same chain do not verify every proof again. The scenario itself runs without it."""

    def __init__(self, verifier):
        self.verifier, self.verdicts = verifier, {}

    def verify(self, public_inputs, proof):
        key = (tuple(public_inputs), proof)
        if key not in self.verdicts:
            self.verdicts[key] = self.verifier.verify(public_inputs, proof)
        return self.verdicts[key]


def scenario():
    global _run
    if _run is None:
        prover = Prover(run_live.PROOF_STORE)
        with contextlib.redirect_stdout(io.StringIO()):
            harness = run_live.run_all(FakeChain(), prover)
        harness.cfg.verifier = Remembering(harness.cfg.verifier)
        _run = harness, prover
    return _run


class TestCases(unittest.TestCase):
    def test_every_case_passes(self):
        harness, _ = scenario()
        failed = [r["id"] for r in harness.results if not r["pass"]]
        self.assertEqual(failed, [])
        self.assertEqual(len(harness.results), 45)

    def test_proofs_come_from_the_store(self):
        _, prover = scenario()
        self.assertEqual(prover.proved, 0, "the proof store is stale: run_live --offline rewrites it")

    def test_new_rules_are_covered(self):
        got = {r["id"]: r["client_python"] for r in scenario()[0].results}
        self.assertEqual(got["L17c"], ["V1_UNKNOWN_VERSION", "V1_UNKNOWN_VERSION", "ACCEPTED"])   # record 0x00 ignored
        self.assertEqual(got["L13b"], ["V5_MINT_SIG"])                                           # signature range 0..4703
        self.assertEqual(got["L24"], ["V7_ENVELOPE_VOID", "V7_PROOF_INVALID"])                   # proof opaque until V7
        self.assertEqual(got["L28"], ["V7_ENVELOPE_VOID", "V7_PROOF_INVALID", "ACCEPTED"])       # all or nothing per envelope
        self.assertEqual(got["L29"], ["ACCEPTED"] + ["V4_NF_SPENT"] * 100)                       # no bound on records


class TestState(unittest.TestCase):
    """The state of §8.4 recomputed from the blocks, without the ledger's own bookkeeping."""

    def accepted_records(self, harness, height):
        blk = harness.chain.blocks[height]
        out = []
        for h, txid, ii, ri, res in harness.fresh.log:
            if h == height and res == "ACCEPTED":
                tx = next(t for t in blk["tx"] if t["txid"] == txid)
                payload = rec.parse_envelope(bytes.fromhex(tx["vin"][ii]["txinwitness"][-2]))
                out.append(rec.decode_record(rec.decode_payload(payload)[ri]))
        return out

    def test_digest_at_every_height(self):
        harness, _ = scenario()
        L = harness.fresh
        zeros = [0]
        for k in range(32):
            zeros.append(H("MT", [zeros[k], zeros[k]]))
        leaves, minted, burned, nf_acc = [], 0, 0, bytes(32)
        act = harness.cfg.activation
        self.assertEqual(sorted(L.digests), list(range(act, harness.tip() + 1)))
        for height in range(act, harness.tip() + 1):
            nfs = []
            for r in self.accepted_records(harness, height):
                nfs += [x.to_bytes(32, "little") for x in r.nf]
                leaves += r.cm
                minted += r.v_pub_in
                burned += r.v_pub_out
            level = list(leaves)
            for k in range(32):
                if len(level) & 1:
                    level.append(zeros[k])
                level = [H("MT", [level[i], level[i + 1]]) for i in range(0, len(level), 2)]
            root = level[0] if level else zeros[32]
            nf_acc = hashlib.sha256(b"PBIT/v0/nfacc" + nf_acc + b"".join(sorted(nfs))).digest()
            want = hashlib.sha256(b"PBIT/v0/state" + struct.pack("<I", height) + root.to_bytes(32, "little")
                                  + struct.pack("<Q", len(leaves)) + nf_acc + struct.pack("<QQ", minted, burned)).digest()
            self.assertEqual(L.digests[height], want, height)
        self.assertEqual((minted, burned, len(leaves)), (L.minted, L.burned, L.leaf_count))
        self.assertEqual((minted, burned), (2000, 1000))

    def test_output_lines(self):
        harness, _ = scenario()
        out = io.StringIO()
        L = Ledger(harness.cfg)
        sync_once(L, harness.chain, out, io.StringIO(), harness.start)
        lines = out.getvalue().splitlines()
        self.assertEqual(len(lines), harness.tip() - harness.cfg.activation + 1)
        for n, line in enumerate(lines):
            m = re.fullmatch(r"(\d+) ([0-9a-f]{64})", line)
            self.assertIsNotNone(m, line)
            self.assertEqual(int(m.group(1)), harness.cfg.activation + n)
            self.assertEqual(m.group(2), harness.fresh.digests[int(m.group(1))].hex())

    def test_undo_restores_every_height(self):
        harness, _ = scenario()
        L = Ledger(harness.cfg)
        sync_once(L, harness.chain, io.StringIO(), io.StringIO(), harness.start)
        tip, act = harness.tip(), harness.cfg.activation
        for h in range(tip, act, -1):
            L.undo_block(h)
            self.assertEqual((L.root, L.leaf_count, L.minted, L.burned), (L.roots[h - 1], *self.totals(harness, h - 1)), h)
            self.assertEqual(L._state_digest(h - 1), harness.fresh.digests[h - 1], h)

    def totals(self, harness, height):
        leaves = minted = burned = 0
        for h in range(harness.cfg.activation, height + 1):
            for r in self.accepted_records(harness, h):
                leaves, minted, burned = leaves + 3, minted + r.v_pub_in, burned + r.v_pub_out
        return leaves, minted, burned


class TestHalt(unittest.TestCase):
    """Spec §8.5.7: missing data stops the reader at the previous height and changes nothing."""

    def test_missing_prevout(self):
        harness, _ = scenario()
        chain = harness.chain
        L = Ledger(harness.cfg)
        height = next(h for h in range(harness.cfg.activation, harness.tip() + 1) if len(chain.blocks[h]["tx"]) > 1)
        original = chain.blocks[height]
        broken = dict(original, tx=[dict(t, vin=[{k: v for k, v in i.items() if k != "prevout"} for i in t["vin"]])
                                    for t in original["tx"]])
        chain.blocks[height] = broken
        try:
            with self.assertRaises(MissingData):
                sync_once(L, chain, io.StringIO(), io.StringIO(), harness.start)
        finally:
            chain.blocks[height] = original
        self.assertEqual(max(L.hashes), height - 1)
        self.assertNotIn(height, L.digests)
        self.assertNotIn(height, L.undo)
        sync_once(L, chain, io.StringIO(), io.StringIO(), harness.start)
        self.assertEqual(L.digests, harness.fresh.digests)

    def test_unknown_anchor_block_halts_and_rolls_back(self):
        harness, _ = scenario()
        L = Ledger(harness.cfg)
        act = harness.cfg.activation
        for h in range(harness.start, act - 1):          # the block before activation is not on record
            L.note_pre_activation(h, harness.chain.blocks[h]["hash"])
        before = (L.root, L.leaf_count, set(L.nullifiers), L.minted)
        with self.assertRaises(MissingData):
            L.apply_block(harness.chain.blocks[act])
        self.assertEqual((L.root, L.leaf_count, L.nullifiers, L.minted), before)
        self.assertNotIn(act, L.undo)


if __name__ == "__main__":
    unittest.main()
