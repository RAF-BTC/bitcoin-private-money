"""Test-only wallet of the acceptance harness: keys, notes, Merkle paths and witnesses of R_transfer
(spec PBIT-v0 §3-§6), written from the spec with the reader's own Poseidon. It builds records whose
proofs are real: the witness goes to tools/f-circuit, which runs D's prover. Ciphertexts are random
bytes: the ledger never opens them. Keys are derived from public labels. Never use outside tests.
"""
import hashlib
import json
import os
import subprocess

from acceptance.reader import poseidon_pallas, record as rec, secp
from acceptance.reader.ledger import DEPTH, Ledger
from acceptance.reader.pasta import P

H = poseidon_pallas.h
ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
F_CIRCUIT = os.path.join(ROOT, "acceptance", "tools", "target", "release", "f-circuit")


def le(x: int) -> bytes:
    return x.to_bytes(32, "little")


def fe(*parts) -> int:
    """A field element derived from a label (512-bit reduction)."""
    return int.from_bytes(hashlib.sha512(b"|".join(str(p).encode() for p in parts)).digest(), "little") % P


class ProverError(Exception):
    """The prover refused the witness: it is outside the relation."""


class Prover:
    """Proofs from `f-circuit prove`, kept in a file so that a run with the same statements needs
    no Rust binary. A statement is identified by the SHA256 of its request line."""

    def __init__(self, cache_path: str = None):
        self.cache_path = cache_path
        self.cache = {}
        if cache_path and os.path.exists(cache_path):
            with open(cache_path) as f:
                self.cache = json.load(f)
        self.proc = None
        self.proved = 0
        self.used = set()

    def prove(self, public, ask, nsk, asset, inputs, outputs) -> bytes:
        """inputs: two (v, rho, rcm, position, siblings); outputs: three (owner, v, rcm)."""
        tok = [le(x).hex() for x in public] + [le(ask).hex(), le(nsk).hex(), le(asset).hex()]
        for v, rho, rcm, pos, siblings in inputs:
            tok += [str(v), le(rho).hex(), le(rcm).hex(), str(pos)] + [le(s).hex() for s in siblings]
        for owner, v, rcm in outputs:
            tok += [le(owner).hex(), str(v), le(rcm).hex()]
        line = " ".join(tok)
        key = hashlib.sha256(line.encode()).hexdigest()
        if key not in self.cache:
            if self.proc is None:
                if not os.path.exists(F_CIRCUIT):
                    raise RuntimeError("no stored proof for this statement and tools/f-circuit is not built")
                self.proc = subprocess.Popen([F_CIRCUIT, "prove"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)
            self.proc.stdin.write(line + "\n")
            self.proc.stdin.flush()
            self.cache[key] = self.proc.stdout.readline().strip()
            self.proved += 1
        self.used.add(key)
        answer = self.cache[key]
        if answer.startswith("ERR"):
            raise ProverError(answer[4:])
        return bytes.fromhex(answer)

    def close(self):
        if self.proc is not None:
            self.proc.stdin.close()
            self.proc.wait()
            self.proc = None
        if self.cache_path and self.proved:   # rewrite the store with the statements of this run only
            with open(self.cache_path, "w") as f:
                json.dump({k: self.cache[k] for k in self.used}, f, indent=0, sort_keys=True)
                f.write("\n")


class TreeLedger(Ledger):
    """The reader's ledger, also remembering every leaf: a wallet needs Merkle paths, a reader does not."""

    def __init__(self, cfg):
        super().__init__(cfg)
        self.leaves = []
        self.counts = {}       # height -> number of leaves after the block

    def _append(self, cm: int):
        del self.leaves[self.leaf_count:]
        self.leaves.append(cm)
        super()._append(cm)

    def apply_block(self, blk):
        res = super().apply_block(blk)
        self.counts[int(blk["height"])] = self.leaf_count
        return res

    def leaves_at(self, height: int):
        return self.leaves[:self.counts.get(height, 0)]

    def path(self, pos: int, height: int):
        """Siblings of leaf `pos` in the tree as it was after block `height`."""
        level = self.leaves_at(height)
        siblings = []
        for k in range(DEPTH):
            sib = pos ^ 1
            siblings.append(level[sib] if sib < len(level) else self.zeros[k])
            if len(level) & 1:
                level = level + [self.zeros[k]]
            level = [H("MT", [level[i], level[i + 1]]) for i in range(0, len(level), 2)]
            pos >>= 1
        return siblings


class Note:
    def __init__(self, owner, v, asset, rho, rcm):
        self.owner, self.v, self.rho, self.rcm = owner, v, rho, rcm
        self.cm = H("CM", [owner, v, asset, rho, rcm])


class Built:
    """A record with what the wallet knows about it."""

    def __init__(self, raw, nf, notes):
        self.raw, self.nf, self.notes = raw, nf, notes


class Wallet:
    def __init__(self, label: str, ledger: TreeLedger, prover: Prover, issuer_key: int = None, session: str = ""):
        """`label` fixes the keys. `session` separates the randomness of two runs of the same wallet
        on one chain: without it both would draw the same dummy notes, hence the same nullifiers."""
        self.label, self.L, self.prover, self.issuer_key, self.session = label, ledger, prover, issuer_key, session
        self.ask, self.nsk = fe(label, "ask"), fe(label, "nsk")
        self.nk = H("NK", [self.nsk])
        self.a_pk = H("OWN", [H("AK", [self.ask]), self.nk])
        self.notes = {}        # cm -> Note addressed to this wallet
        self.reserved = set()  # cms used by records built since the last release
        self.counter = 0

    def nullifier(self, note: Note) -> int:
        return H("NF", [self.nk, note.cm])

    def spendable(self, anchor_height: int):
        """Unspent notes of this wallet that are in the tree at the anchor, largest first."""
        pos = {cm: i for i, cm in enumerate(self.L.leaves_at(anchor_height))}
        out = [(n, pos[cm]) for cm, n in self.notes.items()
               if cm in pos and n.v > 0 and cm not in self.reserved and self.nullifier(n) not in self.L.nullifiers]
        return sorted(out, key=lambda x: (-x[0].v, x[1]))

    def release(self):
        self.reserved.clear()

    def build(self, kind, anchor_height, inputs, outputs, v_pub_in=0, v_pub_out=0, dest=b"", memo=b"",
              expiry=rec.EXPIRY_NONE, asset=None, anchor_hash=None, sign_range=rec.MINT_SIG_OFFSET) -> Built:
        """inputs: up to two (note, position) pairs, dummies fill the rest; outputs: up to three
        (owner, value) pairs, zero-value notes to this wallet fill the rest. `asset`, `anchor_hash`
        and `sign_range` exist to build records that must be refused."""
        self.counter += 1
        tag = (self.label, self.session, self.counter)
        asset = self.L.asset if asset is None else asset
        ins = []
        for i in range(2):
            if i < len(inputs):
                note, pos = inputs[i]
                self.reserved.add(note.cm)
                ins.append((note, pos, self.L.path(pos, anchor_height)))
            else:
                ins.append((Note(self.a_pk, 0, asset, fe(tag, "rho", i), fe(tag, "rcm", i)), 0, [0] * DEPTH))
        nf = [self.nullifier(n) for n, _, _ in ins]
        outs = list(outputs) + [(self.a_pk, 0)] * (3 - len(outputs))
        notes = [Note(owner, v, asset, H("RHO", [nf[0], nf[1], j]), fe(tag, "rcm_out", j)) for j, (owner, v) in enumerate(outs)]
        esk = fe(tag, "esk") % secp.N or 1
        point = secp.point_mul(secp.G, esk)
        epk = bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")
        ct = [hashlib.sha512(repr((tag, "ct", j)).encode()).digest() * 2 for j in range(3)]
        raw = rec.encode_record(kind, 0, anchor_height, expiry, [le(x) for x in nf], [le(n.cm) for n in notes], epk,
                                [c[:rec.CT_LEN] for c in ct], bytes(rec.PROOF_LEN),
                                v_pub_in=v_pub_in, v_pub_out=v_pub_out, dest=dest, memo=memo)
        r = rec.decode_record(raw)
        block_hash = anchor_hash or bytes.fromhex(self.L.hashes[anchor_height])[::-1]
        m = rec.message_m(r, self.L.cfg.magic, self.L.cfg.vk_id, block_hash)
        public = rec.public_inputs(r, self.L.roots[anchor_height], asset, rec.ext_hash(m))
        proof = self.prover.prove(public, self.ask, self.nsk, asset,
                                  [(n.v, n.rho, n.rcm, pos, path) for n, pos, path in ins],
                                  [(n.owner, n.v, n.rcm) for n in notes])
        raw = raw[:rec.PROOF_OFFSET] + proof + raw[rec.TAIL_OFFSET:]
        if kind == rec.KIND_MINT:
            digest = hashlib.sha256(b"PBIT/v0/mint" + raw[:sign_range]).digest()
            sig = secp.schnorr_sign(digest, self.issuer_key)
            raw = raw[:rec.MINT_SIG_OFFSET] + sig + raw[rec.MINT_SIG_OFFSET + 64:]
        for n in notes:
            if n.owner == self.a_pk:
                self.notes[n.cm] = n
        return Built(raw, nf, notes)
