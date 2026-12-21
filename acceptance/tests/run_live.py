"""Acceptance cases L01-L32 of the F reader, on a regtest node or on an in-memory chain.

The client under test is the F reader (acceptance/reader). The records are built by the test wallet
(tools/wallet.py) with real Halo 2 proofs from D's prover (tools/f-circuit); the reader verifies
them with its own Python verifier. No ledger, wallet or relayer binary is involved.

  node mode    python3 -m acceptance.tests.run_live --rpcport PORT --datadir DIR [--wallet f]
               (regtest node started with infra/regtest.sh, wallet funded). Each case also records
               what Bitcoin Core says: testmempoolaccept and inclusion in a block. The deployment is
               left in results/live/live-manifest.json for run_cross.py and manifest_probe.py.
  offline      python3 -m acceptance.tests.run_live --offline
               the same cases on tools/chain.py FakeChain, with the proofs stored in
               acceptance/vectors/ledger/proofs.json; needs no node and no Rust binary. Statements
               that are not stored are proved with tools/f-circuit and added to the file.
"""
import argparse
import hashlib
import io
import json
import os
import struct
import time

from acceptance.reader import manifest as mf, poseidon_pallas, record as rec, secp
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import first_height, sync_once
from acceptance.reader.pasta import P
from acceptance.reader.rpc import RPC
from acceptance.tools import btc
from acceptance.tools.chain import FakeChain, NodeChain
from acceptance.tools.wallet import Prover, ProverError, TreeLedger, Wallet, fe, le

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "acceptance", "results", "live")
PROOF_STORE = os.path.join(ROOT, "acceptance", "vectors", "ledger", "proofs.json")
VK_TEXT_PATH = os.path.join(ROOT, "vectors", "halo2", "vk-pinned.txt")
PARAMS_PATH = os.path.join(ROOT, "params", "poseidon-pallas-p128pow5t3-v0.json")
A = ["ACCEPTED"]
poseidon = poseidon_pallas.h


def h256(*parts) -> bytes:
    return hashlib.sha256(b"".join(p if isinstance(p, bytes) else str(p).encode() for p in parts)).digest()


def read(path) -> bytes:
    with open(path, "rb") as f:
        return f.read()


def foreign_proof() -> bytes:
    """A valid proof of another statement (D's vector tx1): a record carrying it passes every cheap
    check and fails V7 only at the final equation, the most expensive way to be refused."""
    j = json.loads(read(os.path.join(ROOT, "vectors", "halo2", "proofs.json")))
    return bytes.fromhex(next(c["proof_hex"] for c in j["cases"] if c["name"] == "tx1_valid"))


def deployment(activation: int, issuer_xonly: bytes):
    """A canonical manifest for a test deployment. The artifacts are not inscribed here, so the
    inscription ids and the source pin are synthetic (T21 inscribes them: scenario/run_extra.py)."""
    sha = lambda b: hashlib.sha256(b).hexdigest()
    m = {"activation_height": activation, "anchor_window": mf.ANCHOR_WINDOW_V0,
         "asset": {"decimals": 0, "issuer_xonly": issuer_xonly.hex(), "name": "PBIT-TEST", "supply_cap": 21000000},
         "min_carrier_feerate": mf.MIN_CARRIER_FEERATE_V0, "network": "regtest",
         "poseidon_params_inscription": sha(b"F synthetic params inscription") + "i0",
         "poseidon_params_sha256": sha(read(PARAMS_PATH)), "protocol": "PBIT",
         "source_inscription": sha(b"F synthetic source inscription") + "i0",
         "source_sha256": sha(b"F synthetic source archive"),
         "spec_inscription": sha(b"F synthetic spec inscription") + "i0",
         "spec_sha256": sha(read(os.path.join(ROOT, "spec", "PBIT-v0.md"))), "version": 0,
         "vks": [{"index": 0, "system": mf.SYSTEM_V0, "vk_inscription": sha(b"F synthetic vk inscription") + "i0",
                  "vk_sha256": sha(read(VK_TEXT_PATH))}]}
    return mf.canonical(m)


class Harness:
    def __init__(self, chain, prover, manifest_text=None):
        """A new deployment activating at the next block, or the one of `manifest_text`."""
        self.chain = chain
        self.issuer_k = int.from_bytes(h256("F test issuer key"), "big") % secp.N
        self.pub = btc.Publisher(chain, int.from_bytes(h256("F test publisher key"), "big") % secp.N)
        issuer_x = secp.xonly(secp.point_mul(secp.G, self.issuer_k))
        self.manifest_text = manifest_text or deployment(chain.call("getblockcount") + 1, issuer_x)
        self.manifest_sha256 = hashlib.sha256(self.manifest_text.encode()).hexdigest()
        self.manifest_id = h256("F test manifest").hex() + "i0"
        self.cfg = Config(self.manifest_text, self.manifest_sha256, self.manifest_id, read(VK_TEXT_PATH), read(PARAMS_PATH))
        self.L = TreeLedger(self.cfg)
        self.start = first_height(self.cfg)
        self.w = Wallet("F live wallet", self.L, prover, self.issuer_k, session=chain.call("getblockhash", self.tip()))
        self.junk_proof = foreign_proof()
        self.counter = 0
        self.results = []
        self.sync()

    def sync(self):
        sync_once(self.L, self.chain, io.StringIO(), io.StringIO(), self.start)
        self.w.release()

    def tip(self) -> int:
        return self.chain.call("getblockcount")

    # ------------------------------------------------------------ records
    def transfer(self, anchor_height=None, **kw) -> bytes:
        """A valid TRANSFER: the largest spendable note, split into (v - 1, 1) to this wallet."""
        return self.transfer_built(anchor_height, **kw).raw

    def transfer_built(self, anchor_height=None, **kw):
        ah = self.tip() if anchor_height is None else anchor_height
        note, pos = self.w.spendable(ah)[0]
        outs = [(self.w.a_pk, note.v - 1), (self.w.a_pk, 1)] if note.v > 1 else [(self.w.a_pk, note.v)]
        return self.w.build(rec.KIND_TRANSFER, ah, [(note, pos)], outs, **kw)

    def mint(self, v, outputs=None, **kw) -> bytes:
        outs = outputs or [v]
        return self.w.build(rec.KIND_MINT, self.tip(), [], [(self.w.a_pk, x) for x in outs], v_pub_in=v, **kw).raw

    def burn(self, value, dest) -> bytes:
        """A valid BURN of a note worth exactly `value`."""
        ah = self.tip()
        note, pos = next(x for x in self.w.spendable(ah) if x[0].v == value)
        return self.w.build(rec.KIND_BURN, ah, [(note, pos)], [], v_pub_out=value, dest=dest).raw

    def junk(self, kind=rec.KIND_TRANSFER, nf=None, nf_bytes=None, anchor_height=None, expiry=rec.EXPIRY_NONE,
             v_pub_in=0, v_pub_out=0, dest=b"", memo=b"") -> bytes:
        """A record with fresh random nullifiers and commitments and the proof of another statement."""
        self.counter += 1
        x = lambda name: fe("junk", self.w.session, self.counter, name)
        nfb = nf_bytes or [le(v) for v in (nf or [x("nf0"), x("nf1")])]
        point = secp.point_mul(secp.G, x("esk") % secp.N or 1)
        epk = bytes([2 + (point[1] & 1)]) + point[0].to_bytes(32, "big")
        raw = rec.encode_record(kind, 0, self.tip() if anchor_height is None else anchor_height, expiry, nfb,
                                [le(x("cm%d" % j)) for j in range(3)], epk,
                                [(h256("ct", j, self.counter) * 3)[:rec.CT_LEN] for j in range(3)], self.junk_proof,
                                v_pub_in=v_pub_in, v_pub_out=v_pub_out, dest=dest, memo=memo)
        if kind == rec.KIND_MINT:
            sig = secp.schnorr_sign(rec.mint_sighash(raw), self.issuer_k)
            raw = raw[:rec.MINT_SIG_OFFSET] + sig + raw[rec.MINT_SIG_OFFSET + 64:]
        return raw

    # ------------------------------------------------------------ publication
    def commit(self, payload, leaf_override=None, feerate=2.0):
        amount = max(20000, int(len(leaf_override or payload) * feerate / 4) + 20000)
        return self.pub.commit(payload, amount_sat=amount, leaf_override=leaf_override)

    def publish(self, records=None, payload=None, feerate=2.0, leaf_override=None):
        """One carrier with one envelope, mined at once. Returns (reveal txid, what Core said)."""
        payload = payload if payload is not None else rec.encode_payload(records)
        raw, txid, fee, _ = self.pub.reveal(self.commit(payload, leaf_override, feerate), feerate=feerate)
        return txid, self.mine_carrier(raw, fee)

    def publish_envelopes(self, payloads):
        """One carrier with one envelope per input."""
        raw, txid, fee, _ = self.pub.reveal_multi([self.commit(p) for p in payloads])
        return txid, self.mine_carrier(raw, fee)

    def mine_carrier(self, raw, fee=None):
        acc = self.chain.accepts(raw)
        core = {"fee_sat": fee, "mined": self.chain.mine([raw])}
        if acc is not None:
            core.update(testmempoolaccept=acc["allowed"], reject_reason=acc["reject_reason"], vsize=acc["vsize"])
        return core

    def client(self, txid):
        self.sync()
        return [x[4] for x in self.L.log if x[1] == txid]

    def record_test(self, tid, plan_ref, desc, core, client_codes, expected_core, expected_client):
        """expected_core = (testmempoolaccept, mined), checked only where there is a node."""
        ok_core = expected_core is None or "testmempoolaccept" not in core or \
            (core["testmempoolaccept"], core["mined"]) == tuple(expected_core)
        ok = bool(ok_core and client_codes == expected_client)
        self.results.append({"id": tid, "plan": plan_ref, "desc": desc, "core": core, "client_python": client_codes,
                             "expected_core": expected_core, "expected_client_python": expected_client, "pass": ok})
        shown = client_codes if len(client_codes) <= 6 else client_codes[:3] + ["... %d in all" % len(client_codes)]
        print("%-6s %-10s %-4s core=%s client=%s" % (
            tid, plan_ref, "PASS" if ok else "FAIL",
            (core.get("testmempoolaccept"), core.get("mined"), core.get("reject_reason")), shown), flush=True)


def run(H):
    T = H.record_test
    BOTH = (True, True)
    void, invalid = "V7_ENVELOPE_VOID", "V7_PROOF_INVALID"
    dest = b"\x00\x14" + h256("burn destination")[:20]

    # L01: first MINT, anchored one block before activation (spec §8.5.1); notes of 600 and 400
    txid, core = H.publish(records=[H.mint(1000, [600, 400])])
    T("L01", "T24/T28", "MINT 1000, firma emittente valida, anchor = attivazione - 1", core, H.client(txid), BOTH, A)
    # L15, L16: turnstile. S = 1000: BURN 1001 refused, BURN 400 accepted, BURN 600 = S accepted, then S = 0
    txid, core = H.publish(records=[H.junk(rec.KIND_BURN, v_pub_out=1001, dest=dest)])
    T("L15a", "T35", "BURN 1001 con S = 1000", core, H.client(txid), BOTH, ["V5_TURNSTILE"])
    txid, core = H.publish(records=[H.burn(400, dest)])
    T("L15b", "T35/T17", "BURN 400 con S = 1000 (prova reale)", core, H.client(txid), BOTH, A)
    txid, core = H.publish(records=[H.burn(600, dest)])
    T("L16b", "T35", "BURN 600 = S residuo (prova reale)", core, H.client(txid), BOTH, A)
    txid, core = H.publish(records=[H.junk(rec.KIND_BURN, v_pub_out=1, dest=dest)])
    T("L16c", "T35", "BURN 1 con S = 0", core, H.client(txid), BOTH, ["V5_TURNSTILE"])
    assert (H.L.minted, H.L.burned) == (1000, 1000)
    # second MINT: three notes (997, 2, 1) that fund the rest
    txid, core = H.publish(records=[H.mint(1000, [997, 2, 1])])
    T("L01b", "T24", "secondo MINT 1000 in tre note", core, H.client(txid), BOTH, A)
    # L02: valid TRANSFER, kept for the replay
    r02 = H.transfer()
    txid, core = H.publish(records=[r02])
    T("L02", "T24", "TRANSFER valido (prova reale)", core, H.client(txid), BOTH, A)
    # L03: T01, altered proof and proof of another record
    r = bytearray(H.transfer()); r[rec.TAIL_OFFSET - 1] ^= 0x01
    txid, core = H.publish(records=[bytes(r)])
    T("L03a", "T01", "prova con un bit alterato", core, H.client(txid), BOTH, [invalid])
    r = H.transfer(); r = r[:rec.PROOF_OFFSET] + r02[rec.PROOF_OFFSET:rec.TAIL_OFFSET] + r[rec.TAIL_OFFSET:]
    txid, core = H.publish(records=[r])
    T("L03b", "T01", "prova valida di un altro record", core, H.client(txid), BOTH, [invalid])
    # L04: nf_0 = nf_1
    x = fe("dup")
    txid, core = H.publish(records=[H.junk(nf=[x, x])])
    T("L04", "T04c", "nf_0 = nf_1", core, H.client(txid), BOTH, ["V4_NF_EQUAL"])
    # L05: nf_0 encoded as nf + p
    txid, core = H.publish(records=[H.junk(nf_bytes=[(fe("nc") % (2 ** 256 - P) + P).to_bytes(32, "little"), le(fe("o"))])])
    T("L05", "T04d", "nf_0 codificato come nf + p", core, H.client(txid), BOTH, ["V2_NONCANONICAL"])
    # L06: replay of the record of L02 in another transaction
    txid, core = H.publish(records=[r02])
    T("L06", "T04a/T10", "replay del record di L02 in un'altra tx", core, H.client(txid), BOTH, ["V4_NF_SPENT"])
    # L07: the same nullifier in two records of one envelope: the second is dropped alone
    a = H.transfer_built()
    txid, core = H.publish(records=[a.raw, H.junk(nf=[a.nf[0], fe("l07")])])
    T("L07", "T04b/T31", "stesso nullifier in due record dello stesso envelope", core, H.client(txid), BOTH, A + ["V4_NF_SPENT"])
    # L08: one invalid proof voids the envelope, in either order
    txid, core = H.publish(records=[H.transfer(), H.junk()])
    T("L08", "T31", "prova invalida nello stesso envelope: tutto annullato", core, H.client(txid), BOTH, [void, invalid])
    txid, core = H.publish(records=[H.junk(), H.transfer()])
    T("L08b", "T31", "come L08 con l'ordine invertito", core, H.client(txid), BOTH, [invalid, void])
    # L09: two transactions of one block with the same nullifier
    p1 = H.transfer_built()
    c1, c2 = H.commit(rec.encode_payload([p1.raw])), H.commit(rec.encode_payload([H.junk(nf=[p1.nf[0], fe("l09")])]))
    (hx1, t1, _, _), (hx2, t2, _, _) = H.pub.reveal(c1), H.pub.reveal(c2)
    acc = [H.chain.accepts(hx) for hx in (hx1, hx2)]
    core = {"mined": H.chain.mine([hx1, hx2])}
    if acc[0] is not None:
        core["testmempoolaccept"] = acc[0]["allowed"] and acc[1]["allowed"]
    T("L09", "T04b/T04e", "due tx dello stesso blocco con lo stesso nullifier", core, H.client(t1) + H.client(t2), BOTH,
      A + ["V4_NF_SPENT"])
    # L10: fee floor. The record is mined but ignored; republished above the floor it is accepted
    r10 = H.transfer()
    txid, core = H.publish(records=[r10], feerate=0.5)
    T("L10", "T30", "tx portante a 0,5 sat/vB (sotto il minimo del manifest)", core, H.client(txid), BOTH, ["V-1_FEE_FLOOR"])
    txid, core = H.publish(records=[r10], feerate=1.0)
    T("L10b", "T30", "lo stesso record ripubblicato a 1 sat/vB", core, H.client(txid), BOTH, A)
    # L11: expiry
    tip = H.tip()
    txid, core = H.publish(records=[H.transfer(expiry=tip)])
    T("L11", "T33", "expiry_height = altezza di inclusione - 1", core, H.client(txid), BOTH, ["V3_EXPIRED"])
    tip = H.tip()
    txid, core = H.publish(records=[H.transfer(expiry=tip + 1)])
    T("L11b", "T33", "expiry_height = altezza di inclusione", core, H.client(txid), BOTH, A)
    # L12: anchor = inclusion height
    tip = H.tip()
    txid, core = H.publish(records=[H.junk(anchor_height=tip + 1)])
    T("L12", "T03/T34", "anchor_height = altezza di inclusione", core, H.client(txid), BOTH, ["V3_ANCHOR_WINDOW"])
    # L13: MINT authorisation
    m = bytearray(H.mint(10)); m[rec.MINT_SIG_OFFSET] ^= 1
    txid, core = H.publish(records=[bytes(m)])
    T("L13", "T02/T28", "MINT con firma dell'emittente errata", core, H.client(txid), BOTH, ["V5_MINT_SIG"])
    txid, core = H.publish(records=[H.mint(10, sign_range=671)])
    T("L13b", "T28", "MINT firmato su record[0..671], l'intervallo del record 0x00", core, H.client(txid), BOTH, ["V5_MINT_SIG"])
    # L14: MINT over the supply cap (valid proof)
    txid, core = H.publish(records=[H.mint(21000000)])
    T("L14", "T35", "MINT oltre supply_cap", core, H.client(txid), BOTH, ["V5_SUPPLY_CAP"])
    # L17: malformed and unknown records
    good = H.transfer()
    txid, core = H.publish(records=[good + b"\x00", good[:1] + bytes([4]) + good[2:], good[:2] + bytes([7]) + good[3:], good[:-1]])
    T("L17", "T08", "record con byte in coda, kind ignoto, vk_index ignoto, troncato", core, H.client(txid), BOTH,
      ["V1_FORMAT", "V1_UNKNOWN_KIND", "V1_UNKNOWN_VK", "V1_FORMAT"])
    txid, core = H.publish(payload=rec.encode_payload([good]) + b"\x00")
    T("L17b", "T08", "payload con byte in coda dopo l'ultimo record", core, H.client(txid), BOTH,
      ["ENVELOPE_PAYLOAD: trailing bytes"])
    old = bytes([0, rec.KIND_TRANSFER, 0]) + good[3:471] + bytes(192) + b"\x00"
    txid, core = H.publish(records=[b"\x00" + good[1:], old, good])
    T("L17c", "T08/Δ12", "record 0x00 (nuovo layout e layout Groth16 da 664 B) ignorati, il record valido accanto accettato",
      core, H.client(txid), BOTH, ["V1_UNKNOWN_VERSION", "V1_UNKNOWN_VERSION", "ACCEPTED"])
    # L18: OP_SUCCESS byte outside a push inside the envelope
    payload = rec.encode_payload([H.junk()])
    leaf = rec.build_envelope_script(H.pub.xonly, payload)
    txid, core = H.publish(payload=payload, leaf_override=leaf[:-1] + b"\x50\x68")
    T("L18", "T26", "byte 0x50 (OP_SUCCESS) fuori da una push nell'envelope", core, H.client(txid), (False, True),
      ["ENVELOPE: non-push opcode 0x50"])
    # L19: push of 521 bytes (consensus); only a node can refuse it
    if isinstance(H.chain, NodeChain):
        leaf = rec.build_envelope_script(H.pub.xonly, b"\x00")[:36] + b"\x04PBIT\x01\x00\x4d" + (521).to_bytes(2, "little") + bytes(521) + b"\x68"
        txid, core = H.publish(payload=b"", leaf_override=leaf)
        T("L19", "T08b", "push da 521 B nel leaf", core, H.client(txid), (False, False), [])
    # L20: non-minimal push inside the envelope (Core accepts, the reader ignores)
    leaf = rec.build_envelope_script(H.pub.xonly, payload)
    txid, core = H.publish(payload=payload, leaf_override=leaf[:36] + b"\x4c\x04PBIT" + leaf[41:])
    T("L20", "T08", "push non minimale (PUSHDATA1 per 4 byte)", core, H.client(txid), BOTH, ["ENVELOPE: non-minimal PUSHDATA1"])
    # L21: a field of M changed after proving
    r = bytearray(H.transfer()); r[204] ^= 0xFF
    txid, core = H.publish(records=[bytes(r)])
    T("L21", "T32/T07b", "ciphertext alterato dopo la prova", core, H.client(txid), BOTH, [invalid])
    r = bytearray(H.transfer(memo=b"abc")); r[-1] ^= 0x01
    txid, core = H.publish(records=[bytes(r)])
    T("L21b", "T32", "memo alterato dopo la prova", core, H.client(txid), BOTH, [invalid])
    r = bytearray(H.transfer(expiry=H.tip() + 500)); r[7:11] = struct.pack("<I", H.tip() + 501)
    txid, core = H.publish(records=[bytes(r)])
    T("L21c", "T32", "expiry_height alterato dopo la prova", core, H.client(txid), BOTH, [invalid])
    H.chain.mine()
    H.chain.mine()
    H.sync()
    tip = H.tip()
    assert H.L.roots[tip] == H.L.roots[tip - 1]
    r = bytearray(H.transfer(anchor_height=tip)); r[3:7] = struct.pack("<I", tip - 1)
    txid, core = H.publish(records=[bytes(r)])
    T("L21d", "T32/T09b", "anchor_height spostato su un blocco con la stessa radice: cambia solo l'hash del blocco", core,
      H.client(txid), BOTH, [invalid])
    # L22: proof bound to the block hash of another branch
    txid, core = H.publish(records=[H.transfer(anchor_hash=h256("other branch"))])
    T("L22", "T09b", "ext_hash calcolato con l'hash di un altro ramo", core, H.client(txid), BOTH, [invalid])
    # L24: the proof is opaque until V7, so a point at infinity in it voids the envelope like any invalid proof
    inf = bytearray(H.transfer()); inf[rec.PROOF_OFFSET:rec.PROOF_OFFSET + 32] = bytes(32)
    txid, core = H.publish(records=[H.transfer(), bytes(inf)])
    T("L24", "T01/AT1", "envelope [onesto, prova con il primo punto all'infinito]", core, H.client(txid), BOTH, [void, invalid])
    # L30: T06, a MINT proved for the asset of another deployment
    other = poseidon("ASSET", [fe("another manifest")])
    txid, core = H.publish(records=[H.mint(10, asset=other)])
    T("L30", "T06", "MINT provato per l'asset di un altro manifest", core, H.client(txid), BOTH, [invalid])
    # L29: no bound on the records of an envelope: one valid record and 100 copies of it
    r = H.transfer()
    txid, core = H.publish(records=[r] * 101)
    T("L29", "Δ13", "envelope da 101 record: uno valido e 100 copie", core, H.client(txid), (False, True), A + ["V4_NF_SPENT"] * 100)


def envelope_tests(H):
    """Input filter (spec §7.1) and proof check per envelope (§8.2 rule 3)."""
    T = H.record_test
    void, invalid = "V7_ENVELOPE_VOID", "V7_PROOF_INVALID"
    # L25: a P2WSH input whose second-to-last witness element is an envelope template is never read.
    # Segwit v0 caps witness items at 520 bytes, so the template carries only the head of a record.
    leaf = rec.build_envelope_script(H.pub.xonly, rec.encode_payload([H.junk()[:300]]))
    raw, txid = btc.p2wsh_carrier(H.chain, leaf)
    T("L25", "T07", "input P2WSH con template nel penultimo elemento: mai letto", H.mine_carrier(raw), H.client(txid), (False, True), [])
    # L25b: a script-path input with an annex is not read either
    raw, txid, fee, _ = H.pub.reveal(H.commit(rec.encode_payload([H.junk()])), annex=b"\x50\x01")
    T("L25b", "T07", "input taproot script-path con annex: mai letto", H.mine_carrier(raw, fee), H.client(txid), (False, True), [])
    # L26: two envelopes in one transaction, the second with an invalid proof: only the second is void
    txid, core = H.publish_envelopes([rec.encode_payload([H.transfer()]), rec.encode_payload([H.junk()])])
    T("L26", "T31", "due envelope nella stessa tx, il secondo con prova invalida", core, H.client(txid), (True, True), A + [invalid])
    # L27: envelope 1 reuses a nullifier committed by envelope 0 of the same transaction
    a = H.transfer_built()
    txid, core = H.publish_envelopes([rec.encode_payload([a.raw]), rec.encode_payload([H.junk(nf=[a.nf[0], fe("l27")])])])
    T("L27", "T04b", "envelope 1 riusa un nullifier dell'envelope 0 della stessa tx", core, H.client(txid), (True, True),
      A + ["V4_NF_SPENT"])
    # L28: envelope 0 void, envelope 1 valid; the void one holds a valid record too
    txid, core = H.publish_envelopes([rec.encode_payload([H.transfer(), H.junk()]), rec.encode_payload([H.transfer()])])
    T("L28", "T31", "envelope 0 annullato (un record valido e uno no), envelope 1 valido", core, H.client(txid), (True, True),
      [void, invalid] + A)


def prover_tests(H):
    """T05, T29 and the forger of T18 without a trapdoor: D's prover refuses witnesses outside the
    relation, and the same statements published with a borrowed proof are refused by V7. A refusal
    by the prover shows its own check, not that no proof exists (that is what T27 is for)."""
    w, tip = H.w, H.tip()
    spendable = w.spendable(tip)
    (n0, p0), (n1, p1) = spendable[0], spendable[1]
    attempts = {
        "C10 crea valore: 1 nota in ingresso, uscite per il doppio": lambda: w.build(
            rec.KIND_TRANSFER, tip, [(n0, p0)], [(w.a_pk, n0.v), (w.a_pk, n0.v)]),
        "C14 record a valore zero: nessun ingresso reale": lambda: w.build(rec.KIND_TRANSFER, tip, [], []),
        "C13 la stessa nota in entrambi gli ingressi": lambda: w.build(
            rec.KIND_TRANSFER, tip, [(n0, p0), (n0, p0)], [(w.a_pk, 2 * n0.v)]),
        "C4 nota non presente nell'albero all'anchor": lambda: w.build(
            rec.KIND_TRANSFER, tip, [(n0, p1)], [(w.a_pk, n0.v)]),
    }
    out = {}
    for name, f in attempts.items():
        try:
            f()
            out[name] = "PROVA PRODOTTA"
        except ProverError as e:
            out[name] = "rifiutato: %s" % e
        print("L31    T05/T29    %s %s: %s" % ("PASS" if out[name].startswith("rifiutato") else "FAIL", name, out[name][:70]), flush=True)
    w.release()
    H.results.append({"id": "L31", "plan": "T05/T29", "desc": "il prover di D rifiuta i testimoni fuori dalla relazione",
                      "core": {}, "client_python": out, "expected_core": None,
                      "expected_client_python": "ogni tentativo rifiutato", "pass": all(v.startswith("rifiutato") for v in out.values())})
    # the forger: a TRANSFER whose commitments claim twice the input value, with the proof of an honest record
    honest = H.transfer_built()
    nf = honest.nf
    notes = [(w.a_pk, 10 ** 6, poseidon("RHO", [nf[0], nf[1], j]), fe("forged rcm", j)) for j in range(3)]
    cms = [le(poseidon("CM", [o, v, H.L.asset, rho, rcm])) for o, v, rho, rcm in notes]
    forged = honest.raw[:75] + b"".join(cms) + honest.raw[171:]
    txid, core = H.publish(records=[forged])
    H.record_test("L32", "T18", "falsificatore senza trapdoor: note da 10^6 con la prova di un record onesto", core,
                  H.client(txid), (True, True), ["V7_PROOF_INVALID"])


def reorg_test(H):
    """L23, T11: a 2-block reorg with state. A follower must equal a fresh ledger at every height."""
    chain = H.chain
    F = Ledger(H.cfg)
    sync_once(F, chain, io.StringIO(), io.StringIO(), H.start)
    ta, _ = H.publish(records=[H.transfer()])
    H.sync()
    tb, _ = H.publish(records=[H.transfer()])
    sync_once(F, chain, io.StringIO(), io.StringIO(), H.start)
    tip = H.tip()
    before = F.digests[tip]
    chain.reorg(2)
    H.sync()   # the wallet's ledger follows the reorg, so the next proof is bound to the new branch
    tc, core = H.publish(records=[H.transfer()])
    H.sync()
    follower_out = io.StringIO()
    sync_once(F, chain, follower_out, io.StringIO(), H.start)
    fresh = Ledger(H.cfg)
    sync_once(fresh, chain, io.StringIO(), io.StringIO(), H.start)
    hs = range(H.cfg.activation, H.tip() + 1)
    agree = all(F.digests.get(h) == fresh.digests[h] for h in hs) and len(F.digests) == len(fresh.digests)
    state = lambda L: (L.root, L.leaf_count, sorted(L.nullifiers), L.minted, L.burned, L.nf_acc)
    same_state = state(F) == state(fresh) == state(H.L)
    gone = not any(x[1] in (ta, tb) for x in F.log)
    c_in = any(x[1] == tc and x[4] == "ACCEPTED" for x in F.log)
    ok = bool(agree and same_state and gone and c_in and F.digests[tip] != before)
    H.results.append({"id": "L23", "plan": "T11", "desc": "reorg di 2 blocchi con stato: follower = lettore nuovo a ogni altezza",
                      "core": {"new_tip": H.tip()}, "client_python": {
                          "follower_equals_fresh_all_heights": agree, "same_final_state": same_state,
                          "records_of_orphaned_blocks_removed": gone, "record_of_new_branch_accepted": c_in,
                          "digest_at_old_tip_changed": F.digests[tip] != before, "heights": len(hs),
                          "follower_reported_rollback": "# reorg: rolled back" in follower_out.getvalue()},
                      "expected_core": None, "expected_client_python": "tutto vero", "pass": ok})
    print("L23    T11        %s follower==fresh=%s orphaned_removed=%s new_accepted=%s" % ("PASS" if ok else "FAIL", agree, gone, c_in), flush=True)
    return F, fresh


def run_all(chain, prover):
    H = Harness(chain, prover)
    run(H)
    envelope_tests(H)
    prover_tests(H)
    H.fresh = reorg_test(H)[1]
    return H


def node_arguments(ap):
    ap.add_argument("--rpcport", type=int, default=18506)
    ap.add_argument("--datadir", default=os.environ.get("F_DATADIR"),
                    help="data directory of the regtest node (default: $F_DATADIR); keep it outside the repository")
    ap.add_argument("--wallet", default="f")


def node_chain(a) -> NodeChain:
    if not a.datadir:
        raise SystemExit("give --datadir or set F_DATADIR to the data directory of the regtest node")
    rpc = RPC(a.rpcport, a.datadir, wallet=a.wallet)
    rpc.assert_regtest()
    return NodeChain(rpc)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--offline", action="store_true", help="in-memory chain and stored proofs; no node")
    node_arguments(ap)
    a = ap.parse_args()
    t0 = time.time()
    if a.offline:
        chain, prover, tag = FakeChain(), Prover(PROOF_STORE), "offline"
        os.makedirs(os.path.dirname(PROOF_STORE), exist_ok=True)
    else:
        chain, prover, tag = node_chain(a), Prover(), "live"
    try:
        H = run_all(chain, prover)
    finally:
        prover.close()
    os.makedirs(OUT, exist_ok=True)
    res = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": round(time.time() - t0, 1), "mode": tag,
           "node": chain.call("getnetworkinfo")["subversion"] if not a.offline else "FakeChain (no node)",
           "manifest": json.loads(H.manifest_text), "manifest_id": H.manifest_id, "manifest_sha256": H.manifest_sha256,
           "proofs_made_by_f_circuit": prover.proved, "accepted_records": sum(1 for x in H.L.log if x[4] == "ACCEPTED"),
           "tip_digest": "%d %s" % (H.tip(), H.L.digests[H.tip()].hex()), "results": H.results}
    with open(os.path.join(OUT, "%s-results.json" % tag), "w") as f:
        json.dump(res, f, indent=1, default=str)
    with open(os.path.join(OUT, "%s-manifest.json" % tag), "w") as f:
        f.write(H.manifest_text)
    with open(os.path.join(OUT, "%s-reader-log.jsonl" % tag), "w") as f:
        f.writelines(json.dumps({"height": x[0], "txid": x[1], "input": x[2], "record": x[3], "result": x[4]}) + "\n" for x in H.L.log)
    with open(os.path.join(OUT, "%s-digests.txt" % tag), "w") as f:
        f.writelines("%d %s\n" % (h, H.fresh.digests[h].hex()) for h in sorted(H.fresh.digests))
    passed = sum(r["pass"] for r in H.results)
    print("passed %d / %d" % (passed, len(H.results)))
    raise SystemExit(0 if passed == len(H.results) else 1)


if __name__ == "__main__":
    main()
