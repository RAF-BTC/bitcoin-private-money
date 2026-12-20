"""Live acceptance tests on F's isolated regtest node (rpc 18506), Python 3.9 stdlib + snarkjs (Node).

Runs the tests that do NOT need the Rust binaries of A/B/C/D, using:
  * the F reader (acceptance/reader) as the client under test;
  * a TEST-ONLY verifying key with a known trapdoor (tools/fakevk.py): simulated proofs verify, so the
    accept paths of the ledger can be exercised before D's prover exists. These proofs prove nothing.
Each test records: Core (testmempoolaccept / inclusion), Python client result codes, expected codes.
Usage (from ., node already started with infra/regtest.sh, wallet 'f' funded):
  python3 -m acceptance.tests.run_live --rpcport 18506 --datadir acceptance/.regtest-F
"""
import argparse
import hashlib
import io
import json
import os
import struct
import time

from acceptance.reader import record as rec, secp
from acceptance.reader.field import R
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.main import sync_once
from acceptance.reader.rpc import RPC, RPCError
from acceptance.tools import btc, fakevk

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OUT = os.path.join(ROOT, "acceptance", "results", "live")
PARAMS = os.path.join(ROOT, "params", "poseidon-bls12-381-v0.json")
PARAMS_SHA = hashlib.sha256(open(PARAMS, "rb").read()).hexdigest()


def h256(*parts):
    return hashlib.sha256(b"".join(p if isinstance(p, bytes) else str(p).encode() for p in parts)).digest()


class Harness:
    def __init__(self, rpc):
        self.rpc = rpc
        os.makedirs(OUT, exist_ok=True)
        self.setup = fakevk.FakeSetup(b"F-acceptance-test-vk-v0")
        self.vkb = self.setup.vk_bytes()
        self.vk_id = hashlib.sha256(self.vkb).digest()
        self.issuer_k = int.from_bytes(h256("F test issuer key"), "big") % secp.N
        self.issuer_x = secp.xonly(secp.point_mul(secp.G, self.issuer_k))
        self.pub = btc.Publisher(rpc, int.from_bytes(h256("F test publisher key"), "big") % secp.N)
        self.addr = rpc.call("getnewaddress")
        tip = rpc.call("getblockcount")
        self.manifest = {"activation_height": tip + 1, "anchor_window": 2016, "min_carrier_feerate": 1,
                         "asset": {"decimals": 0, "issuer_xonly": self.issuer_x.hex(), "name": "PBIT-TEST",
                                   "supply_cap": 21000000},
                         "network": "regtest", "poseidon_params_sha256": PARAMS_SHA, "protocol": "PBIT",
                         "poseidon_params_inscription": h256("F synthetic params inscription").hex() + "i0",  # not inscribed here (T21 in run_extra)
                         "spec_inscription": h256("F synthetic spec inscription").hex() + "i0",
                         "spec_sha256": hashlib.sha256(open(os.path.join(ROOT, "spec", "PBIT-v0.md"), "rb").read()).hexdigest(),
                         "version": 0,
                         "vks": [{"index": 0, "system": "TEST-ONLY trapdoor VK (F)", "vk_sha256": self.vk_id.hex(),
                                  "vk_inscription": h256("F synthetic vk inscription").hex() + "i0",
                                  "pk_sha256": hashlib.sha256(b"").hexdigest()}]}  # no PK exists for the trapdoor VK
        self.manifest_id = h256("F test manifest").hex() + "i0"
        json.dump(self.manifest, open(os.path.join(OUT, "manifest.json"), "w"), sort_keys=True, separators=(",", ":"))
        self.manifest_sha256 = hashlib.sha256(open(os.path.join(OUT, "manifest.json"), "rb").read()).hexdigest()
        open(os.path.join(OUT, "vk-test-trapdoor.bin"), "wb").write(self.vkb)
        self.cfg = Config(self.manifest, self.manifest_id, {0: self.vkb}, params_file=PARAMS)
        self.L = Ledger(self.cfg)
        self.start = max(0, self.cfg.activation - self.cfg.window)
        self.digest_out = io.StringIO()
        self.log_out = io.StringIO()
        self.sync()
        self.counter = 0
        self.results = []

    def sync(self):
        return sync_once(self.L, self.rpc, self.digest_out, self.log_out, self.start)

    # ------------------------------------------------------------ record construction
    def fe(self, label):
        self.counter += 1
        return int.from_bytes(h256("fe", label, self.counter), "little") % R

    def make(self, kind=rec.KIND_TRANSFER, nf=None, cm=None, anchor_height=None, expiry=rec.EXPIRY_NONE,
             v_pub_in=0, v_pub_out=0, dest=b"", memo=b"", proof="sim", anchor_hash_override=None, vk_index=0,
             nf_bytes=None, sign=True):
        tip = self.rpc.call("getblockcount")
        ah = tip if anchor_height is None else anchor_height
        nf = nf or [self.fe("nf0"), self.fe("nf1")]
        cm = cm or [self.fe("cm0"), self.fe("cm1"), self.fe("cm2")]
        epk = b"\x02" + secp.point_mul(secp.G, self.fe("esk") % secp.N)[0].to_bytes(32, "big")  # x of a point: 02 prefix is valid
        ct = [h256("ct", j, self.counter) * 3 for j in range(3)]
        ct = [c[:89] for c in ct]
        nfb = nf_bytes or [x.to_bytes(32, "little") for x in nf]
        raw = rec.encode_record(kind, vk_index, ah, expiry, nfb, [x.to_bytes(32, "little") for x in cm], epk, ct,
                                bytes(192), v_pub_in=v_pub_in, v_pub_out=v_pub_out, dest=dest, memo=memo)
        if proof == "sim":
            r = rec.decode_record(raw) if nf_bytes is None else None
            if r is not None and ah in self.L.roots:
                ahash = anchor_hash_override or bytes.fromhex(self.L.hashes[ah])[::-1]
                m = rec.message_m(r, self.cfg.magic, self.vk_id, ahash)
                pub = rec.public_inputs(r, self.L.roots[ah], self.L.asset, rec.ext_hash(m))
                pr = self.setup.simulate(pub, nonce=h256(self.counter))
            else:
                pr = fakevk.junk_proof(h256("junk", self.counter))
        elif proof == "junk":
            pr = fakevk.junk_proof(h256("junk", self.counter))
        else:
            pr = proof
        raw = raw[:471] + pr + raw[663:]
        if kind == rec.KIND_MINT and sign:
            sig = secp.schnorr_sign(rec.mint_sighash(raw), self.issuer_k)
            raw = raw[:671] + sig + raw[735:]
        return raw

    # ------------------------------------------------------------ publication
    def publish(self, payload=None, records=None, feerate=2.0, leaf_override=None, mine=True, extra_reveals=()):
        payload = payload if payload is not None else rec.encode_payload(records)
        c = self.pub.commit(payload, leaf_override=leaf_override)
        hexr, txid, fee, vsz = self.pub.reveal(c, feerate=feerate)
        tma = self.rpc.call("testmempoolaccept", [hexr])[0]
        core = {"testmempoolaccept": tma.get("allowed"), "reject_reason": tma.get("reject-reason"),
                "fee_sat": fee, "vsize": tma.get("vsize")}
        if mine:
            try:
                blk = self.rpc.call("generateblock", self.addr, [c["txid"], hexr] + list(extra_reveals))
                core["mined"] = True
                core["block"] = blk["hash"]
            except RPCError as e:
                core["mined"] = False
                core["generateblock_error"] = str(e)[:200]
                self.rpc.call("generateblock", self.addr, [c["txid"]])
        return txid, core, hexr, c

    def client(self, txid):
        self.sync()
        return [x[4] for x in self.L.log if x[1] == txid]

    def record_test(self, tid, plan_ref, desc, core, client_codes, expected_core, expected_client):
        ok_core = expected_core is None or core.get("testmempoolaccept") == expected_core[0] and core.get("mined") == expected_core[1]
        ok_client = expected_client is None or client_codes == expected_client
        self.results.append({"id": tid, "plan": plan_ref, "desc": desc, "core": core, "client_python": client_codes,
                             "expected_core": expected_core, "expected_client_python": expected_client,
                             "pass": bool(ok_core and ok_client)})
        print("%-6s %-10s %-4s core=%s client=%s" % (tid, plan_ref, "PASS" if ok_core and ok_client else "FAIL",
                                                     (core.get("testmempoolaccept"), core.get("mined"), core.get("reject_reason")), client_codes))


def run(rpc):
    H = Harness(rpc)
    T = H.record_test
    A = ["ACCEPTED"]

    # L01 MINT 1000 with valid issuer signature and (simulated) proof
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_MINT, v_pub_in=1000)])
    T("L01", "T24/T28", "MINT 1000, firma emittente valida", core, H.client(txid), (True, True), A)
    # L02 TRANSFER accepted; keep it for replay
    r02 = H.make()
    txid, core, _, _ = H.publish(records=[r02])
    T("L02", "T24", "TRANSFER valido", core, H.client(txid), (True, True), A)
    # L03 T01: proof altered (bit flip) and foreign proof
    r = bytearray(H.make()); r[471 + 191] ^= 0x01
    txid, core, _, _ = H.publish(records=[bytes(r)])
    T("L03a", "T01", "prova con un bit alterato", core, H.client(txid), (True, True), ["V2_PROOF_POINT"])
    r = H.make(); r = r[:471] + r02[471:663] + r[663:]
    txid, core, _, _ = H.publish(records=[r])
    T("L03b", "T01", "prova di un altro record", core, H.client(txid), (True, True), ["V7_BATCH_FAILED"])
    # L04 T04(c) nf0 == nf1
    x = H.fe("dup")
    txid, core, _, _ = H.publish(records=[H.make(nf=[x, x])])
    T("L04", "T04c", "nf_0 = nf_1", core, H.client(txid), (True, True), ["V4_NF_EQUAL"])
    # L05 T04(d) nf + r (non-canonical)
    y = H.fe("nc")
    txid, core, _, _ = H.publish(records=[H.make(nf_bytes=[(y + R).to_bytes(32, "little"), H.fe("o").to_bytes(32, "little")], proof="junk")])
    T("L05", "T04d", "nf_0 codificato come nf + r", core, H.client(txid), (True, True), ["V2_NONCANONICAL"])
    # L06 T04(a)/T10 replay of L02 record in a new transaction
    txid, core, _, _ = H.publish(records=[r02])
    T("L06", "T04a/T10", "replay del record di L02 in un'altra tx", core, H.client(txid), (True, True), ["V4_NF_SPENT"])
    # L07 T04(b): same nullifier twice in one carrier tx -> second dropped alone, first accepted
    a = H.make(); ra = rec.decode_record(a)
    b = H.make(nf=[ra.nf[0], H.fe("x")])
    txid, core, _, _ = H.publish(records=[a, b])
    T("L07", "T04b/T31", "stesso nullifier in due record della stessa tx", core, H.client(txid), (True, True), ["ACCEPTED", "V4_NF_SPENT"])
    # L08 T31: one record with an invalid proof voids the whole carrier batch
    txid, core, _, _ = H.publish(records=[H.make(), H.make(proof="junk")])
    T("L08", "T31", "prova invalida nello stesso batch: tutto annullato", core, H.client(txid), (True, True),
      ["V7_BATCH_FAILED_BY_OTHER", "V7_BATCH_FAILED"])
    # L09 T04(b)/(e): two transactions in the same block with the same nullifier
    p1 = H.make(); n1 = rec.decode_record(p1).nf
    p2 = H.make(nf=[n1[0], H.fe("z")])
    c1 = H.pub.commit(rec.encode_payload([p1])); c2 = H.pub.commit(rec.encode_payload([p2]))
    hx1, t1, _, _ = H.pub.reveal(c1); hx2, t2, _, _ = H.pub.reveal(c2)
    tma = rpc.call("testmempoolaccept", [hx1])[0]["allowed"], rpc.call("testmempoolaccept", [hx2])[0]["allowed"]
    rpc.call("generateblock", H.addr, [c1["txid"], c2["txid"], hx1, hx2])
    cc = H.client(t1) + H.client(t2)
    T("L09", "T04b/T04e", "due tx dello stesso blocco con lo stesso nullifier", {"testmempoolaccept": all(tma), "mined": True}, cc,
      (True, True), ["ACCEPTED", "V4_NF_SPENT"])
    # L10 T30 fee floor: 0.5 sat/vB carrier
    txid, core, _, _ = H.publish(records=[H.make()], feerate=0.5)
    T("L10", "T30", "tx portante a 0,5 sat/vB (sotto il minimo del manifest)", core, H.client(txid), (True, True), ["V-1_FEE_FLOOR"])
    # L11 T33 expiry already passed at inclusion
    tip = rpc.call("getblockcount")
    txid, core, _, _ = H.publish(records=[H.make(expiry=tip)])
    T("L11", "T33", "expiry_height < altezza di inclusione", core, H.client(txid), (True, True), ["V3_EXPIRED"])
    # L12 T34 anchor = inclusion height (future)
    tip = rpc.call("getblockcount")
    txid, core, _, _ = H.publish(records=[H.make(anchor_height=tip + 2, proof="junk")])
    T("L12", "T34", "anchor_height = altezza di inclusione", core, H.client(txid), (True, True), ["V3_ANCHOR_WINDOW"])
    # L13 T28 MINT with wrong issuer signature
    m = bytearray(H.make(rec.KIND_MINT, v_pub_in=10)); m[671] ^= 1
    txid, core, _, _ = H.publish(records=[bytes(m)])
    T("L13", "T28", "MINT con firma dell'emittente errata", core, H.client(txid), (True, True), ["V5_MINT_SIG"])
    # L14 T35 MINT over supply cap
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_MINT, v_pub_in=21000000)])
    T("L14", "T35", "MINT oltre supply_cap", core, H.client(txid), (True, True), ["V5_SUPPLY_CAP"])
    # L15 T35 turnstile: BURN > S rejected, BURN <= S accepted
    dest = bytes.fromhex(rpc.call("getaddressinfo", rpc.call("getnewaddress"))["scriptPubKey"])
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_BURN, v_pub_out=1001, dest=dest)])
    T("L15a", "T35", "BURN 1001 con S = 1000", core, H.client(txid), (True, True), ["V5_TURNSTILE"])
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_BURN, v_pub_out=400, dest=dest)])
    T("L15b", "T35/T17", "BURN 400 con S = 1000", core, H.client(txid), (True, True), A)
    # L16 T18 forger with trapdoor: TRANSFER statements are accepted whatever they claim; exits bounded by S
    txid, core, _, _ = H.publish(records=[H.make(), H.make()])
    T("L16a", "T18", "falsificatore con trapdoor: 2 TRANSFER arbitrari accettati", core, H.client(txid), (True, True), A + A)
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_BURN, v_pub_out=600, dest=dest)])
    T("L16b", "T18", "falsificatore svuota il turnstile: BURN 600 = S residuo", core, H.client(txid), (True, True), A)
    txid, core, _, _ = H.publish(records=[H.make(rec.KIND_BURN, v_pub_out=1, dest=dest)])
    T("L16c", "T18", "oltre S nessuna uscita: BURN 1 con S = 0", core, H.client(txid), (True, True), ["V5_TURNSTILE"])
    # L17 T08 malformed records / framing
    good = H.make()
    txid, core, _, _ = H.publish(records=[good + b"\x00", bytes([0]) + bytes([4]) + good[2:], good[:2] + bytes([7]) + good[3:], good[:-1]])
    T("L17", "T08", "record con byte in coda, kind ignoto, vk_index ignoto, troncato", core, H.client(txid), (True, True),
      ["V1_FORMAT", "V1_UNKNOWN_KIND", "V1_UNKNOWN_VK", "V1_FORMAT"])
    txid, core, _, _ = H.publish(payload=rec.encode_payload([H.make()]) + b"\x00")
    T("L17b", "T08", "payload con byte in coda dopo l'ultimo record", core, H.client(txid), (True, True),
      ["ENVELOPE_PAYLOAD:ENVELOPE_PAYLOAD: trailing bytes"])
    # L18 T26 OP_SUCCESS byte outside a push inside the envelope
    payload = rec.encode_payload([H.make()])
    leaf = rec.build_envelope_script(H.pub.xonly, payload)
    leaf = leaf[:-1] + b"\x50\x68"
    txid, core, _, _ = H.publish(payload=payload, leaf_override=leaf)
    T("L18", "T26", "byte 0x50 (OP_SUCCESS) fuori da una push nell'envelope", core, H.client(txid), (False, True),
      ["ENVELOPE:ENVELOPE: non-push opcode 0x50"])
    # L19 T08b push > 520 bytes (consensus)
    leaf = rec.build_envelope_script(H.pub.xonly, b"")[:-1]
    leaf = leaf[:36] + b"\x04PBIT\x01\x00" + b"\x4d" + (521).to_bytes(2, "little") + bytes(521) + b"\x68"
    txid, core, _, _ = H.publish(payload=b"", leaf_override=leaf)
    T("L19", "T08b", "push da 521 B nel leaf", core, H.client(txid) if core.get("mined") else [], (False, False), [])
    # L20 T25-bis non-minimal push inside the envelope (Core accepts, reader ignores)
    payload = rec.encode_payload([H.make()])
    leaf = rec.build_envelope_script(H.pub.xonly, payload)
    leaf = leaf[:36] + b"\x4c\x04PBIT" + leaf[41:]
    txid, core, _, _ = H.publish(payload=payload, leaf_override=leaf)
    T("L20", "T08", "push non minimale (PUSHDATA1 per 4 byte)", core, H.client(txid), (True, True),
      ["ENVELOPE:ENVELOPE: non-minimal PUSHDATA1"])
    # L21 T32 a byte of M changed after proving (ciphertext)
    r = bytearray(H.make()); r[204] ^= 0xFF
    txid, core, _, _ = H.publish(records=[bytes(r)])
    T("L21", "T32/T07b", "ciphertext alterato dopo la prova", core, H.client(txid), (True, True), ["V7_BATCH_FAILED"])
    # L22 T09(b) proof bound to another branch's anchor block hash
    txid, core, _, _ = H.publish(records=[H.make(anchor_hash_override=h256("other branch"))])
    T("L22", "T09b", "ext_hash calcolato con l'hash di un altro ramo", core, H.client(txid), (True, True), ["V7_BATCH_FAILED"])
    # L24 AT1 (D REVIEW-of-B-code B1): batch [honest record, record whose proof A is the point at infinity]
    hon = H.make()
    inf = bytearray(H.make()); inf[471:519] = bytes([0xC0]) + bytes(47)
    txid, core, _, _ = H.publish(records=[hon, bytes(inf)])
    T("L24", "T01/AT1", "batch [onesto, prova con A all'infinito]: solo il secondo scartato in V2", core, H.client(txid), (True, True),
      ["ACCEPTED", "V2_PROOF_POINT"])
    return H


def spec07_tests(H):
    """spec 0.7: input filter (§7.1) and batch unit = envelope (§8.2.3)."""
    T, rpc = H.record_test, H.rpc
    # L25: P2WSH input whose second-to-last witness element is an envelope template. Segwit v0 caps witness
    # items at 520 bytes (consensus), so the template can carry only a truncated record (300 B): the 0.6
    # rule would read it and log a V1 reject, the 0.7 rule never reads it (no result at all).
    leaf = btc.build_envelope_script(H.pub.xonly, rec.encode_payload([H.make()[:300]]))
    assert len(leaf) <= 520
    ctxid, raw, txid = btc.p2wsh_carrier(rpc, leaf)
    tma = rpc.call("testmempoolaccept", [raw])[0]
    rpc.call("generateblock", H.addr, [ctxid, raw])
    T("L25", "T07/0.7", "input P2WSH con template nel penultimo elemento (record troncato, limite 520 B): mai letto",
      {"testmempoolaccept": tma.get("allowed"), "reject_reason": tma.get("reject-reason"), "mined": True}, H.client(txid),
      (False, True), [])
    # L26: two envelopes in one tx, the second with an invalid proof: only the second is void
    c1 = H.pub.commit(rec.encode_payload([H.make()])); c2 = H.pub.commit(rec.encode_payload([H.make(proof="junk")]))
    raw, txid, _, _ = btc.reveal_multi(H.pub, [c1, c2])
    tma = rpc.call("testmempoolaccept", [raw])[0]
    rpc.call("generateblock", H.addr, [c1["txid"], c2["txid"], raw])
    T("L26", "T31/0.7", "due envelope nella stessa tx, il secondo con prova invalida: annullato solo il secondo",
      {"testmempoolaccept": tma.get("allowed"), "mined": True}, H.client(txid), (True, True), ["ACCEPTED", "V7_BATCH_FAILED"])
    # L27: envelope 1 reuses a nullifier committed by envelope 0 of the same tx: V4 in envelope 1 only
    a = H.make(); n0 = rec.decode_record(a).nf[0]
    b = H.make(nf=[n0, H.fe("l27")])
    c1 = H.pub.commit(rec.encode_payload([a])); c2 = H.pub.commit(rec.encode_payload([b]))
    raw, txid, _, _ = btc.reveal_multi(H.pub, [c1, c2])
    tma = rpc.call("testmempoolaccept", [raw])[0]
    rpc.call("generateblock", H.addr, [c1["txid"], c2["txid"], raw])
    T("L27", "T04b/0.7", "envelope 1 riusa un nullifier impegnato dall'envelope 0 della stessa tx",
      {"testmempoolaccept": tma.get("allowed"), "mined": True}, H.client(txid), (True, True), ["ACCEPTED", "V4_NF_SPENT"])
    # L28: envelope 0 invalid, envelope 1 valid: envelope 1 accepted (order does not matter)
    c1 = H.pub.commit(rec.encode_payload([H.make(proof="junk")])); c2 = H.pub.commit(rec.encode_payload([H.make()]))
    raw, txid, _, _ = btc.reveal_multi(H.pub, [c1, c2])
    tma = rpc.call("testmempoolaccept", [raw])[0]
    rpc.call("generateblock", H.addr, [c1["txid"], c2["txid"], raw])
    T("L28", "T31/0.7", "envelope 0 con prova invalida, envelope 1 valido: accettato il secondo",
      {"testmempoolaccept": tma.get("allowed"), "mined": True}, H.client(txid), (True, True), ["V7_BATCH_FAILED", "ACCEPTED"])


def reorg_test(H):
    """L23 T11: 2-block reorg with state. A follower ledger must equal a fresh ledger at every height."""
    rpc = H.rpc
    follower_digests = io.StringIO()
    F = Ledger(H.cfg)
    sync_once(F, rpc, follower_digests, io.StringIO(), H.start)
    # two more blocks with accepted records
    ta, _, _, ca = H.publish(records=[H.make()])
    tb, _, _, cb = H.publish(records=[H.make()])
    sync_once(F, rpc, follower_digests, io.StringIO(), H.start)
    tip = rpc.call("getblockcount")
    before = {h: F.digests[h].hex() for h in range(H.cfg.activation, tip + 1)}
    # invalidate the last 2 blocks; mine an alternative branch with a different record
    raw_ca = rpc.call("getrawtransaction", ca["txid"])
    raw_cb = rpc.call("getrawtransaction", cb["txid"])
    rpc.call("invalidateblock", rpc.call("getblockhash", tip - 1))
    # replacement block: re-confirm the two commits (wallet change chains) but NOT the two reveals
    rpc.call("generateblock", H.addr, [raw_ca])   # same heights as before, commits only (wallet
    rpc.call("generateblock", H.addr, [raw_cb])   # anti-fee-sniping nLockTime forbids an earlier height)
    H.sync()  # the model ledger follows the reorg too, so the new proof is bound to the new branch
    tc, core, _, _ = H.publish(records=[H.make()])
    sync_once(F, rpc, follower_digests, io.StringIO(), H.start)
    fresh = Ledger(H.cfg)
    sync_once(fresh, rpc, io.StringIO(), io.StringIO(), H.start)
    tip2 = rpc.call("getblockcount")
    hs = range(H.cfg.activation, tip2 + 1)
    agree = all(h in F.digests and h in fresh.digests and F.digests[h] == fresh.digests[h] for h in hs)
    changed = before.get(tip) != F.digests[tip].hex()
    a_gone = not any(x[1] in (ta, tb) for x in F.log)
    c_in = any(x[1] == tc and x[4] == "ACCEPTED" for x in F.log)
    H.results.append({"id": "L23", "plan": "T11", "desc": "reorg di 2 blocchi con stato: follower = lettore nuovo a ogni altezza",
                      "core": {"invalidateblock": True, "new_tip": tip2}, "client_python": {
                          "follower_equals_fresh_all_heights": agree, "records_of_orphaned_blocks_removed": a_gone,
                          "record_of_new_branch_accepted": c_in, "digest_at_old_tip_changed": changed},
                      "expected_core": None, "expected_client_python": "tutto vero", "pass": bool(agree and a_gone and c_in)})
    print("L23    T11        %s follower==fresh=%s orphaned_removed=%s new_accepted=%s" % ("PASS" if agree and a_gone and c_in else "FAIL", agree, a_gone, c_in))
    open(os.path.join(OUT, "digests-follower.txt"), "w").write(follower_digests.getvalue())
    out = io.StringIO()
    for h in hs:
        out.write("h=%d digest=%s\n" % (h, fresh.digests[h].hex()))
    open(os.path.join(OUT, "digests-fresh.txt"), "w").write(out.getvalue())


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--rpcport", type=int, default=18506)
    ap.add_argument("--datadir", default=os.path.join(ROOT, "acceptance", ".regtest-F"))
    ap.add_argument("--wallet", default="f")
    a = ap.parse_args()
    rpc = RPC(a.rpcport, a.datadir, wallet=a.wallet)
    rpc.assert_regtest()
    t0 = time.time()
    H = run(rpc)
    spec07_tests(H)
    reorg_test(H)
    res = {"utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "seconds": round(time.time() - t0, 1),
           "node": rpc.call("getnetworkinfo")["subversion"], "chain": rpc.call("getblockchaininfo")["chain"],
           "manifest": H.manifest, "manifest_id": H.manifest_id, "vk": "TEST-ONLY trapdoor VK, simulated proofs",
           "results": H.results}
    json.dump(res, open(os.path.join(OUT, "live-results.json"), "w"), indent=1, default=str)
    open(os.path.join(OUT, "reader-log.jsonl"), "w").write(
        "".join(json.dumps({"height": x[0], "txid": x[1], "input": x[2], "record": x[3], "result": x[4]}) + "\n" for x in H.L.log))
    print("passed %d / %d" % (sum(r["pass"] for r in H.results), len(H.results)))


if __name__ == "__main__":
    main()
