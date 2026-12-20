"""F reader against the canonical vectors of D (vectors/crypto) and B (vectors/records).
Independent: the reader was written from the spec; these vectors come from the Rust implementations.
Run from .:  python3 -m unittest acceptance.tests.test_vectors -v
"""
import glob
import hashlib
import hmac
import json
import os
import unittest

from acceptance.reader import bls, record as rec, secp, verifier
from acceptance.reader.field import R, NonCanonical, from_le32_canonical
from acceptance.reader.poseidon import Poseidon

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
V = lambda *p: os.path.join(ROOT, "vectors", *p)
P = Poseidon()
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
        self.assertEqual(int.from_bytes(bytes.fromhex(m["bytes"]), "little") % R, int(m["value"]["dec"]))
        for c in j["sha256_be_253"]:
            self.assertEqual(int.from_bytes(bytes.fromhex(c["sha256"]), "big") % (1 << 253), int(c["value"]["dec"]))

    def test_poseidon(self):
        for c in load("crypto", "poseidon.json")["cases"]:
            self.assertEqual(P.h(c["tag"], [int(x["dec"]) for x in c["inputs"]]), int(c["output"]["dec"]), c["tag"])

    def test_merkle(self):
        j = load("crypto", "merkle.json")
        zeros = [0]
        for k in range(32):
            zeros.append(P.h("MT", [zeros[k], zeros[k]]))
        leaves = [le(x) for x in j["leaves"]]
        for case in j["roots"]:
            n = case["n"]
            level = leaves[:n]
            for k in range(32):
                if len(level) % 2:
                    level = level + [zeros[k]]
                level = [P.h("MT", [level[i], level[i + 1]]) for i in range(0, len(level), 2)] if level else []
            root = level[0] if level else zeros[32]
            self.assertEqual(root, le(case["root"]), "n=%d" % n)
        pth = j["path_pos2_in_5"]
        cur = le(pth["leaf"])
        for k in range(32):
            s = le(pth["siblings"][k])
            cur = P.h("MT", [s, cur]) if pth["bits"][k] else P.h("MT", [cur, s])
        self.assertEqual(cur, le(pth["root"]))

    def test_keys_and_notes(self):
        for k in load("crypto", "keys.json")["keys"]:
            seed64 = bytes.fromhex(k["seed64"])
            kdf = lambda label: hmac.new(b"PBIT/v0/" + label, seed64, hashlib.sha512).digest()
            ask = int.from_bytes(kdf(b"ask"), "little") % R
            nsk = int.from_bytes(kdf(b"nsk"), "little") % R
            self.assertEqual(ask, le(k["ask"]))
            self.assertEqual(nsk, le(k["nsk"]))
            ak, nk = P.h("AK", [ask]), P.h("NK", [nsk])
            self.assertEqual((ak, nk), (le(k["ak"]), le(k["nk"])))
            self.assertEqual(P.h("OWN", [ak, nk]), le(k["a_pk"]))
            ivk = int.from_bytes(kdf(b"enc")[:32], "big") % secp.N
            self.assertEqual(ivk, int(k["ivk_enc_be"], 16))
            pk = secp.point_mul(secp.G, ivk)
            self.assertEqual(bytes([2 + (pk[1] & 1)]) + pk[0].to_bytes(32, "big"), bytes.fromhex(k["pk_enc"]))
            # spec 0.9 §3.2 Δ9: commit key derived from the envelope payload
            c = k["commit_key_for_payload"]
            pl = bytes.fromhex(c["payload_hex"])
            self.assertEqual(hashlib.sha256(pl).hexdigest(), c["payload_sha256"])
            ck = int.from_bytes(kdf(b"commit/" + hashlib.sha256(pl).digest())[:32], "big") % secp.N
            self.assertEqual(ck, int(c["key_be"], 16))
        n = load("crypto", "notes.json")
        mid = bytes.fromhex(n["manifest_id"])
        asset_id = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + mid).digest(), "little") % R
        self.assertEqual(asset_id, le(n["asset_id"]))
        self.assertEqual(P.h("ASSET", [asset_id]), le(n["asset"]))
        rcm = int.from_bytes(hashlib.sha512(b"PBIT/v0/rcm" + bytes.fromhex(n["rseed"])).digest(), "little") % R
        self.assertEqual(rcm, le(n["rcm"]))
        note = n["note"]
        cm = P.h("CM", [le(note["owner"]), note["v"], le(note["asset"]), le(note["rho"]), le(note["rcm"])])
        self.assertEqual(cm, le(n["cm"]))
        self.assertEqual(P.h("NF", [le(n["nk"]), cm]), le(n["nf"]))
        for j, ro in enumerate(n["rho_out"]):
            self.assertEqual(P.h("RHO", [le(n["nf_0"]), le(n["nf_1"]), j]), le(ro))

    def test_groth16_snarkjs(self):
        g = load("crypto", "groth16.json")
        vkb = bytes.fromhex(g["vk_hex"])
        self.assertEqual(hashlib.sha256(vkb).hexdigest(), g["vk_id"])
        vk = bls.vk_to_snarkjs(vkb)
        for k in ("vk_alpha_1", "vk_beta_2", "vk_gamma_2", "vk_delta_2", "IC"):
            self.assertEqual(vk[k], g["vk_snarkjs"][k], k)
        items, bad = [], []
        for t in g["txs"]:
            pj = bls.proof_to_snarkjs(bytes.fromhex(t["proof_hex"]))
            for k in ("pi_a", "pi_b", "pi_c"):
                self.assertEqual(pj[k], t["proof_snarkjs"][k])
            pub = [le(x) for x in t["public"]]
            items.append((pub, pj))
            for i in range(10):
                b = list(pub); b[i] = (b[i] + 1) % R
                bad.append((b, pj))
        res = verifier.verify_batch(vk, items + bad)
        self.assertEqual(res[:len(items)], [True] * len(items))
        self.assertEqual(res[len(items):], [False] * len(bad))


class TestEnvelopeInputs(unittest.TestCase):
    """A's transport/vectors/envelope_v0.json input_vectors (spec 0.7 §7.1 input filter, A U-A2)."""
    def test_input_vectors(self):
        path = os.path.join(ROOT, "transport", "vectors", "envelope_v0.json")
        d = json.load(open(path))
        for v in d["input_vectors"]:
            script = rec.tapscript_of_input(v["witness_hex"], v["prevout_spk_hex"])
            got = None
            if script is not None:
                try:
                    got = rec.parse_envelope(script).hex()
                except rec.Reject:
                    got = None
            want = v["expected_payload_hex"]
            self.assertEqual(got, want, v["name"])
        for v in d["decoder_vectors"]:  # strict leaf parser (§7.1 Δ3)
            try:
                got = rec.parse_envelope(bytes.fromhex(v["tapscript_hex"])).hex()
            except rec.Reject:
                got = None
            self.assertEqual(got, v["expected_payload_hex"], v["name"])  # 19/19 since spec 0.10 (URGENT 15 closed)


class TestRecords(unittest.TestCase):
    def test_all_record_vectors(self):
        n_ok = n_err = 0
        for path in sorted(glob.glob(V("records", "*.json"))):
            j = json.load(open(path))
            name = os.path.basename(path)
            if "manifest_canonical" in j:  # spec 0.7 §9: canonical JSON with pk_sha256 in vks entries
                text = j["manifest_canonical"]
                m = json.loads(text)
                self.assertEqual(json.dumps(m, sort_keys=True, separators=(",", ":")), text, name)
                self.assertEqual(hashlib.sha256(text.encode()).hexdigest(), j["sha256"], name)
                self.assertTrue(all(len(v["pk_sha256"]) == 64 for v in m["vks"]), name)
                continue
            if "payload_hex" in j:
                self.assertEqual(len(rec.decode_payload(bytes.fromhex(j["payload_hex"]))), j["records"])
                continue
            raw = bytes.fromhex(j["record_hex"])
            if j["expect"] == "ok":
                r = rec.decode_record(raw)
                f = j["fields"]
                self.assertEqual((r.kind, r.vk_index, r.anchor_height, r.expiry_height, r.v_pub_in, r.v_pub_out),
                                 (f["kind"], f["vk_index"], f["anchor_height"], f["expiry_height"], f["v_pub_in"], f["v_pub_out"]), name)
                self.assertEqual([x.to_bytes(32, "little").hex() for x in r.nf], f["nf_le"])
                self.assertEqual([x.to_bytes(32, "little").hex() for x in r.cm], f["cm_le"])
                mi = j["m_inputs"]
                m = rec.message_m(r, bytes.fromhex(mi["magic"]), bytes.fromhex(mi["vk_id"]), bytes.fromhex(mi["anchor_block_hash_internal"]))
                self.assertEqual(m.hex(), j["m_hex"], name)
                self.assertEqual(rec.ext_hash(m).to_bytes(32, "little").hex(), j["ext_hash_le"], name)
                self.assertIsNotNone(secp.decode_compressed(r.epk))
                bls.proof_to_snarkjs(r.proof)
                if r.kind == rec.KIND_MINT:
                    self.assertEqual(rec.mint_sighash(raw).hex(), j["mint_sighash"])
                    self.assertTrue(secp.schnorr_verify(rec.mint_sighash(raw), bytes.fromhex(j["issuer_xonly"]), r.issuer_sig))
                n_ok += 1
            else:
                rejected = False
                try:
                    r = rec.decode_record(raw)
                    if secp.decode_compressed(r.epk) is None:
                        rejected = True
                    else:
                        bls.proof_to_snarkjs(r.proof)
                except (rec.Reject, bls.InvalidPoint):
                    rejected = True
                self.assertTrue(rejected, name)
                n_err += 1
        self.assertGreater(n_ok, 0)
        self.assertGreater(n_err, 0)


if __name__ == "__main__":
    unittest.main()
