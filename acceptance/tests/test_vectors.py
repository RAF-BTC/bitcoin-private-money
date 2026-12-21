"""F reader against the vectors published by the Rust side: vectors/crypto and vectors/halo2 (D),
vectors/records (B), transport/vectors (A). The reader was written from the spec; a disagreement
with a vector is a finding. Run from the repository root:
    python3 -m unittest acceptance.tests.test_vectors -v
"""
import glob
import hashlib
import hmac
import json
import os
import unittest

from acceptance.reader import halo2_params, halo2_verifier, manifest as mf, poseidon_pallas, record as rec, secp
from acceptance.reader.field import NonCanonical, from_le32_canonical
from acceptance.reader.ledger import Ledger
from acceptance.reader.pasta import P
from acceptance.reader.verifier import Verifier
from acceptance.tests.test_unit import TestStartUpPins

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
V = lambda *p: os.path.join(ROOT, "vectors", *p)
H = poseidon_pallas.h
le = lambda d: int.from_bytes(bytes.fromhex(d["le"]), "little")


def load(*p):
    with open(V(*p)) as f:
        return json.load(f)


class TestCrypto(unittest.TestCase):
    def test_field(self):
        j = load("crypto", "field.json")
        for c in j["decode"]:
            if c["result"] == "ok":
                self.assertEqual(from_le32_canonical(bytes.fromhex(c["le"])), int(c["value"]["dec"]))
            else:
                with self.assertRaises(NonCanonical):
                    from_le32_canonical(bytes.fromhex(c["le"]))
        m = j["mod_order_le_64"]
        self.assertEqual(int.from_bytes(bytes.fromhex(m["bytes"]), "little") % P, int(m["value"]["dec"]))
        for c in j["sha256_be_253"]:
            self.assertEqual(int.from_bytes(bytes.fromhex(c["sha256"]), "big") % (1 << 253), int(c["value"]["dec"]))

    def test_poseidon(self):
        j = load("crypto", "poseidon.json")
        with open(os.path.join(ROOT, j["params_file"]), "rb") as f:
            poseidon_pallas.check_params_file(f.read(), j["params_sha256"])
        for c in j["cases"]:
            self.assertEqual(poseidon_pallas.TAGS[c["tag"]], c["tag_value"])
            self.assertEqual(H(c["tag"], [int(x["dec"]) for x in c["inputs"]]), int(c["output"]["dec"]), c["tag"])

    def test_merkle(self):
        j = load("crypto", "merkle.json")
        leaves = [le(x) for x in j["leaves"]]
        roots = {case["n"]: le(case["root"]) for case in j["roots"]}
        L = Ledger(TestStartUpPins().config())
        seen = {0: L.root}
        frontier = {}
        for n, x in enumerate(leaves, 1):
            L._append(x)
            seen[n] = L.root
            frontier[n] = (L.leaf_count, list(L.filled), L.root)
        for n, root in roots.items():
            self.assertEqual(seen[n], root, "n=%d" % n)
        L.leaf_count, L.filled, L.root = frontier[3]      # what a reorg undo restores
        L._append(leaves[3])
        L._append(leaves[4])
        self.assertEqual(L.root, roots[5])
        pth = j["path_pos2_in_5"]
        cur = le(pth["leaf"])
        for k in range(32):
            s = le(pth["siblings"][k])
            cur = H("MT", [s, cur]) if pth["bits"][k] else H("MT", [cur, s])
        self.assertEqual(cur, le(pth["root"]))
        self.assertEqual(cur, roots[5])

    def test_keys_and_notes(self):
        for k in load("crypto", "keys.json")["keys"]:
            seed64 = bytes.fromhex(k["seed64"])
            kdf = lambda label: hmac.new(b"PBIT/v0/" + label, seed64, hashlib.sha512).digest()
            ask = int.from_bytes(kdf(b"ask"), "little") % P
            nsk = int.from_bytes(kdf(b"nsk"), "little") % P
            self.assertEqual(ask, le(k["ask"]))
            self.assertEqual(nsk, le(k["nsk"]))
            ak, nk = H("AK", [ask]), H("NK", [nsk])
            self.assertEqual((ak, nk), (le(k["ak"]), le(k["nk"])))
            self.assertEqual(H("OWN", [ak, nk]), le(k["a_pk"]))
            ivk = int.from_bytes(kdf(b"enc")[:32], "big") % secp.N
            self.assertEqual(ivk, int(k["ivk_enc_be"], 16))
            pk = secp.point_mul(secp.G, ivk)
            self.assertEqual(bytes([2 + (pk[1] & 1)]) + pk[0].to_bytes(32, "big"), bytes.fromhex(k["pk_enc"]))
            c = k["commit_key_for_payload"]
            pl = bytes.fromhex(c["payload_hex"])
            self.assertEqual(hashlib.sha256(pl).hexdigest(), c["payload_sha256"])
            ck = int.from_bytes(kdf(b"commit/" + hashlib.sha256(pl).digest())[:32], "big") % secp.N
            self.assertEqual(ck, int(c["key_be"], 16))
        n = load("crypto", "notes.json")
        mid = bytes.fromhex(n["manifest_id"])
        asset_id = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + mid).digest(), "little") % P
        self.assertEqual(asset_id, le(n["asset_id"]))
        self.assertEqual(H("ASSET", [asset_id]), le(n["asset"]))
        rcm = int.from_bytes(hashlib.sha512(b"PBIT/v0/rcm" + bytes.fromhex(n["rseed"])).digest(), "little") % P
        self.assertEqual(rcm, le(n["rcm"]))
        note = n["note"]
        cm = H("CM", [le(note["owner"]), note["v"], le(note["asset"]), le(note["rho"]), le(note["rcm"])])
        self.assertEqual(cm, le(n["cm"]))
        self.assertEqual(H("NF", [le(n["nk"]), cm]), le(n["nf"]))
        for j, ro in enumerate(n["rho_out"]):
            self.assertEqual(H("RHO", [le(n["nf_0"]), le(n["nf_1"]), j]), le(ro))


class TestHalo2(unittest.TestCase):
    """V7 through the reader's entry point (verifier.Verifier) on the production vectors of D."""

    @classmethod
    def setUpClass(cls):
        cls.j = load("halo2", "proofs.json")
        with open(V("halo2", cls.j["vk_text_file"]), "rb") as f:
            text = f.read()
        cls.verifier = Verifier(cls.j["system"], text, cls.j["vk_id"])
        cls.cases = {c["name"]: c for c in cls.j["cases"]}

    def judge(self, case, public=None):
        x = public if public is not None else [from_le32_canonical(bytes.fromhex(h)) for h in case["public_le"]]
        return self.verifier.verify(x, bytes.fromhex(case["proof_hex"]))

    def test_key(self):
        self.assertEqual((self.j["system"], self.j["k"], self.j["proof_len"]), (mf.SYSTEM_V0, 11, rec.PROOF_LEN))
        self.assertEqual(self.verifier.vk_id.hex(), self.j["vk_id"])
        self.assertEqual(len(self.verifier.vk.sha256), 64)
        self.assertEqual(self.j["public_input_order"],
                         ["anchor", "nf_0", "nf_1", "cm_0", "cm_1", "cm_2", "v_pub_in", "v_pub_out", "asset_pub", "ext_hash"])

    def test_cases(self):
        self.assertEqual(len(self.cases), 26)
        for name, c in self.cases.items():
            self.assertEqual(len(bytes.fromhex(c["proof_hex"])), c["proof_len"], name)
            self.assertEqual(self.judge(c), c["expect"], name)
        self.assertEqual(sum(c["expect"] for c in self.cases.values()), 3)

    def test_exactly_ten_public_inputs(self):
        """Spec V7 (Δ13): the number of public inputs is not in the key; the caller fixes it."""
        c = self.cases["tx1_valid"]
        x = [from_le32_canonical(bytes.fromhex(h)) for h in c["public_le"]]
        proof = bytes.fromhex(c["proof_hex"])
        p = self.verifier.params
        eleven = halo2_params.Params(p.k, p.g, p.w, p.u, p.g_lagrange + [halo2_params.lagrange_generator(p.g, p.k, 10)])
        self.assertTrue(halo2_verifier.verify(self.verifier.vk, eleven, [x + [0]], proof))   # the key allows it
        self.assertFalse(halo2_verifier.verify(self.verifier.vk, eleven, [x + [1]], proof))
        self.assertTrue(self.judge(c, x))
        self.assertFalse(self.judge(c, x + [0]))                                             # the reader does not
        self.assertFalse(self.judge(c, x + [0, 0]))
        self.assertFalse(self.judge(c, x[:9]))
        self.assertFalse(self.judge(c, []))
        self.assertFalse(self.judge(c, x[:9] + [0]))


class TestEnvelopeInputs(unittest.TestCase):
    """transport/vectors/envelope_v0.json of A: input filter and strict leaf parser (spec §7.1)."""

    def test_input_vectors(self):
        with open(os.path.join(ROOT, "transport", "vectors", "envelope_v0.json")) as f:
            d = json.load(f)
        for v in d["input_vectors"]:
            script = rec.tapscript_of_input(v["witness_hex"], v["prevout_spk_hex"])
            got = None
            if script is not None:
                try:
                    got = rec.parse_envelope(script).hex()
                except rec.Reject:
                    got = None
            self.assertEqual(got, v["expected_payload_hex"], v["name"])
        for v in d["decoder_vectors"]:
            try:
                got = rec.parse_envelope(bytes.fromhex(v["tapscript_hex"])).hex()
            except rec.Reject:
                got = None
            self.assertEqual(got, v["expected_payload_hex"], v["name"])
        self.assertEqual((len(d["input_vectors"]), len(d["decoder_vectors"])), (9, 19))


def reject_code(raw: bytes):
    """Reader verdict on one record through V1 and V2, as the ledger applies them."""
    try:
        r = rec.decode_record(raw)
    except rec.Reject as e:
        return e.code
    return "V2_EPK" if secp.decode_compressed(r.epk) is None else None


class TestRecords(unittest.TestCase):
    def vectors(self):
        for path in sorted(glob.glob(V("records", "*.json"))):
            with open(path) as f:
                yield os.path.basename(path), json.load(f)

    def test_valid_records(self):
        sizes = {}
        for name, j in self.vectors():
            if j.get("expect") != "ok":
                continue
            raw = bytes.fromhex(j["record_hex"])
            self.assertEqual(len(raw), j["length"], name)
            self.assertIsNone(reject_code(raw), name)
            r = rec.decode_record(raw)
            f = j["fields"]
            self.assertEqual((r.version, r.kind, r.vk_index, r.anchor_height, r.expiry_height, r.v_pub_in, r.v_pub_out),
                             (1, f["kind"], f["vk_index"], f["anchor_height"], f["expiry_height"], f["v_pub_in"], f["v_pub_out"]), name)
            self.assertEqual([x.to_bytes(32, "little").hex() for x in r.nf], f["nf_le"], name)
            self.assertEqual([x.to_bytes(32, "little").hex() for x in r.cm], f["cm_le"], name)
            self.assertEqual((r.epk.hex(), r.dest.hex(), r.memo.hex()), (f["epk"], f["dest"], f["memo"]), name)
            self.assertEqual(r.proof, bytes(i % 251 for i in range(rec.PROOF_LEN)), name)
            mi = j["m_inputs"]
            m = rec.message_m(r, bytes.fromhex(mi["magic"]), bytes.fromhex(mi["vk_id"]), bytes.fromhex(mi["anchor_block_hash_internal"]))
            self.assertEqual(m.hex(), j["m_hex"], name)
            self.assertEqual(rec.ext_hash(m).to_bytes(32, "little").hex(), j["ext_hash_le"], name)
            if r.kind == rec.KIND_MINT:
                self.assertEqual(j["mint_signed_prefix_length"], rec.MINT_SIG_OFFSET)
                self.assertEqual(rec.mint_sighash(raw).hex(), j["mint_sighash"])
                self.assertTrue(secp.schnorr_verify(rec.mint_sighash(raw), bytes.fromhex(j["issuer_xonly"]), r.issuer_sig))
            sizes[r.kind] = len(raw)
        self.assertEqual(sizes, {rec.KIND_TRANSFER: 4696, rec.KIND_MINT: 4768, rec.KIND_BURN: 4727})

    def test_invalid_records(self):
        want = {"neg_epk_bad_prefix.json": "V2_EPK", "neg_memo_too_long.json": "V1_FORMAT",
                "neg_nf0_plus_p.json": "V2_NONCANONICAL", "neg_trailing_byte.json": "V1_FORMAT",
                "neg_truncated.json": "V1_FORMAT", "neg_unknown_kind.json": "V1_UNKNOWN_KIND",
                "neg_unknown_version.json": "V1_UNKNOWN_VERSION", "neg_varint_nonminimal.json": "V1_FORMAT",
                "neg_version_00.json": "V1_UNKNOWN_VERSION", "neg_version_00_groth16_layout.json": "V1_UNKNOWN_VERSION"}
        seen = {}
        for name, j in self.vectors():
            if j.get("expect") == "error":
                seen[name] = reject_code(bytes.fromhex(j["record_hex"]))
        self.assertEqual(seen, want)

    def test_payload(self):
        j = dict(self.vectors())["payload_two_records.json"]
        records = rec.decode_payload(bytes.fromhex(j["payload_hex"]))
        self.assertEqual(len(records), j["records"])
        self.assertEqual([rec.decode_record(x).kind for x in records], [rec.KIND_TRANSFER, rec.KIND_MINT])
        self.assertEqual(rec.encode_payload(records).hex(), j["payload_hex"])

    def test_manifest_example(self):
        j = dict(self.vectors())["manifest_example.json"]
        text = j["manifest_canonical"]
        self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), j["sha256"])
        m = mf.parse(text)
        self.assertEqual(mf.canonical(m), text)
        self.assertEqual((len(m["vks"]), m["vks"][0]["index"], m["vks"][0]["system"]), (1, 0, mf.SYSTEM_V0))
        self.assertIn("source_inscription", m)
        self.assertIn("source_sha256", m)


if __name__ == "__main__":
    unittest.main()
