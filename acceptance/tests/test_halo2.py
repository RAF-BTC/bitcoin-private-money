"""Unit tests of the Halo 2 reader: Pasta arithmetic, generators, pinned-text parser, verifier, Poseidon.

Run from the repository root:  python3 -m unittest acceptance.tests.test_halo2
(or, with everything else, python3 -I acceptance/tests/run_halo2.py).
The vectors come from acceptance/tools/f-halo2-vectors; the Rust side only generates them.
"""
import hashlib
import json
import os
import random
import shutil
import tempfile
import unittest

from acceptance.reader import grain, halo2_params, halo2_verifier, halo2_vk, pasta, poseidon_pallas
from acceptance.reader.pasta import P, Q
from acceptance.tests import halo2_vectors
from acceptance.tests.halo2_vectors import VK_ID, fe, read, read_json

_vectors = None


def vectors():
    global _vectors
    if _vectors is None:
        _vectors = halo2_vectors.Vectors()
    return _vectors


class TestPasta(unittest.TestCase):
    def test_field_constants(self):
        for m in (P, Q):
            root = pasta.ROOT_OF_UNITY[m]
            self.assertEqual(pow(root, 1 << 32, m), 1)
            self.assertNotEqual(pow(root, 1 << 31, m), 1)
            self.assertEqual(pow(pasta.DELTA[m], (m - 1) >> 32, m), 1)
        for v in read_json("poseidon.json")["from_uniform_bytes"]:
            b = bytes.fromhex(v["in"])
            self.assertEqual(pasta.from_uniform_bytes(b, P), fe(v["fp"]))
            self.assertEqual(pasta.from_uniform_bytes(b, Q), fe(v["fq"]))

    def test_sqrt(self):
        rnd = random.Random(1)
        for m in (P, Q):
            self.assertIsNone(pasta.sqrt(5, m))
            for _ in range(50):
                a = rnd.randrange(m)
                r = pasta.sqrt(a * a % m, m)
                self.assertIn(r, (a, m - a))

    def test_hash_to_curve_vector(self):
        # pasta_curves test vector for Vesta: domain "z.cash:test", message "hello" (Jacobian).
        x = 0x12763505036E0E1A6684B7A7D8D5AFB7378CC2B191A95E34F44824A06FCBD08E
        y = 0x0256EAFC0188B79BFA7C4B2B393893DDC298E90DA500FA4A9AEE17C2EA4240E6
        z = 0x1B58D4AA4D68C3F4D9916B77C79FF9911597A27F2EE46244E98EB9615172D2AD
        self.assertEqual(pasta.hash_to_curve("z.cash:test", b"hello"), pasta.j_to_affine((x, y, z)))

    def test_isogeny_is_a_homomorphism(self):
        a, b = pasta._map_to_iso_vesta(3), pasta._map_to_iso_vesta(4)
        for pt in (a, b):
            self.assertEqual((pt[1] ** 2 - pasta._iso_gx(pt[0])) % Q, 0)
            self.assertTrue(pasta.is_on_curve(pasta._isogeny(pt)))
        self.assertEqual(pasta._isogeny(pasta.add(a, b, pasta.ISO_VESTA_A)),
                         pasta.add(pasta._isogeny(a), pasta._isogeny(b)))
        self.assertEqual(pasta._isogeny(pasta.add(a, a, pasta.ISO_VESTA_A)),
                         pasta.add(pasta._isogeny(a), pasta._isogeny(a)))

    def test_group_order(self):
        g = pasta.hash_to_curve("test", b"g")
        self.assertIsNone(pasta.mul(P, g))
        self.assertEqual(pasta.mul(P - 1, g), pasta.neg(g))
        self.assertEqual(pasta.j_to_affine(pasta.j_add(pasta.j_double((g[0], g[1], 1)), (g[0], g[1], 1))),
                         pasta.mul(3, g))

    def test_point_decoding_is_canonical(self):
        g = pasta.hash_to_curve("test", b"g")
        enc = pasta.encode_point(g)
        self.assertEqual(pasta.decode_point(enc), g)
        self.assertEqual(pasta.decode_point(pasta.encode_point(pasta.neg(g))), pasta.neg(g))
        self.assertIsNone(pasta.decode_point(bytes(32)))
        v = int.from_bytes(enc, "little")
        sign, x = v >> 255, v & ((1 << 255) - 1)
        bad = [
            ((x + Q) | (sign << 255)).to_bytes(32, "little"),      # x + q: same point, non-canonical
            (1 << 255).to_bytes(32, "little"),                     # x = 0 with the sign bit: not the identity
            (Q | (0 << 255)).to_bytes(32, "little"),               # x = q: alias of the identity encoding
            b"\xff" * 32,
        ]
        x_off = next(c for c in range(1, 100) if pasta.sqrt((c ** 3 + 5) % Q, Q) is None)
        bad.append(x_off.to_bytes(32, "little"))
        for b in bad:
            with self.assertRaises(pasta.DecodeError):
                pasta.decode_point(b)
        for b in (enc[:31], enc + b"\x00"):
            with self.assertRaises(pasta.DecodeError):
                pasta.decode_point(b)

    def test_scalar_decoding_is_canonical(self):
        self.assertEqual(pasta.decode_scalar((P - 1).to_bytes(32, "little")), P - 1)
        for v in (P, P + 1, (1 << 256) - 1, 1 << 255):
            with self.assertRaises(pasta.DecodeError):
                pasta.decode_scalar(v.to_bytes(32, "little"))

    def test_msm_against_known_discrete_logs(self):
        rnd = random.Random(2)
        base = pasta.hash_to_curve("test", b"base")
        ks = [rnd.randrange(1, P) for _ in range(24)]
        pts = [pasta.mul(k, base) for k in ks]
        for n in (1, 2, 7, 24, 80, 500):
            idx = [rnd.randrange(len(pts)) for _ in range(n)]
            scalars = [rnd.choice([0, 1, 2, P - 1, 127, 128, 129, 255, 256, rnd.randrange(P)]) for _ in range(n)]
            want = pasta.mul(sum(s * ks[i] for s, i in zip(scalars, idx)) % P, base)
            self.assertEqual(pasta.msm(scalars, [pts[i] for i in idx]), want)

    def test_msm_with_related_points(self):
        # Equal points, opposite points and points that are sums of others exercise the paths where
        # two bucket entries share an x coordinate.
        rnd = random.Random(3)
        a = pasta.hash_to_curve("test", b"a")
        b = pasta.hash_to_curve("test", b"b")
        ab = pasta.add(a, b)
        pts = [a, a, pasta.neg(a), b, ab, pasta.neg(ab), pasta.add(a, a), None]
        for _ in range(300):
            scalars = [rnd.choice([0, 1, 2, 3, P - 1, P - 2, 17, 255, 256, rnd.randrange(P)]) for _ in pts]
            want = None
            for s, pt in zip(scalars, pts):
                want = pasta.add(want, pasta.mul(s, pt))
            self.assertEqual(pasta.msm(scalars, pts), want)
        self.assertIsNone(pasta.msm([5, 5], [a, pasta.neg(a)]))
        self.assertIsNone(pasta.msm([1, 1, P - 1], [a, b, ab]))


class TestParams(unittest.TestCase):
    def test_derivation_from_scratch(self):
        p = halo2_params.derive(11, 10)
        self.assertEqual(hashlib.sha256(halo2_params.serialize(p)).hexdigest(), halo2_params.PINNED_DIGEST[(11, 10)])
        for pt in p.g + [p.w, p.u] + p.g_lagrange:
            self.assertTrue(pt is not None and pasta.is_on_curve(pt))
        self.assertEqual(len(set(p.g + [p.w, p.u])), 2050)
        # Cross-check with halo2_proofs Params::new(11). Test vector only: never loaded by the verifier.
        chk = read_json("params-check.json")
        self.assertEqual(hashlib.sha256(b"".join(pasta.encode_point(g) for g in p.g)).hexdigest(), chk["g_sha256"])
        self.assertEqual(pasta.encode_point(p.w).hex(), chk["w"])
        self.assertEqual(pasta.encode_point(p.u).hex(), chk["u"])
        for i, h in chk["g"]:
            self.assertEqual(pasta.encode_point(p.g[i]).hex(), h)
        for i, h in chk["g_lagrange"]:
            self.assertEqual(pasta.encode_point(p.g_lagrange[i]).hex(), h)

    def test_tampered_cache_is_not_used(self):
        good = halo2_params.load(11, 10)
        saved = halo2_params._CACHE_DIR
        tmp = tempfile.mkdtemp()
        try:
            halo2_params._CACHE_DIR = tmp
            data = bytearray(halo2_params.serialize(good))
            data[-1] ^= 1
            with open(halo2_params._cache_path(11, 10), "wb") as f:
                f.write(data)
            again = halo2_params.load(11, 10)
            self.assertEqual(halo2_params.serialize(again), halo2_params.serialize(good))
            with open(halo2_params._cache_path(11, 10), "rb") as f:
                self.assertEqual(hashlib.sha256(f.read()).hexdigest(), halo2_params.PINNED_DIGEST[(11, 10)])
        finally:
            halo2_params._CACHE_DIR = saved
            shutil.rmtree(tmp)


class TestPinnedText(unittest.TestCase):
    def test_expected_key(self):
        v = vectors()
        self.assertEqual(len(v.text), 55992)
        self.assertEqual(v.vk.sha256, VK_ID)
        self.assertEqual((v.vk.k, v.vk.num_advice_columns, v.vk.num_fixed_columns, v.vk.num_instance_columns),
                         (11, 9, 22, 1))
        self.assertEqual((v.vk.degree, len(v.vk.lookups), v.vk.proof_len), (6, 1, 4224))

    def test_wrong_hash_is_rejected(self):
        text = vectors().text
        with self.assertRaises(halo2_vk.VkError):
            halo2_vk.load(text, VK_ID[:-1] + "e")
        with self.assertRaises(halo2_vk.VkError):
            halo2_vk.load(text, hashlib.sha256(text + b" ").hexdigest())
        for changed in (text + b" ", text[:-1], text.replace(b"k: 11", b"k: 12", 1), text.replace(b"Sum(", b"Product(", 1)):
            with self.assertRaises(halo2_vk.VkError):
                halo2_vk.load(changed, VK_ID)

    def test_malformed_text_is_rejected(self):
        # Defence in depth: these texts fail even when the caller pins their own hash.
        t = vectors().text.decode()
        pt = t[t.index("fixed_commitments: [(") + 20:][:136]
        x_hex, y_hex = pt[3:67], pt[71:135]
        self.assertEqual(pt, "(0x%s, 0x%s)" % (x_hex, y_hex))
        neg_y = "%064x" % (Q - int(y_hex, 16))
        cases = {
            "trailing space": t + " ",
            "leading space": " " + t,
            "truncated": t[:-2],
            "double space": t.replace("k: 11", "k:  11", 1),
            "leading zero": t.replace("k: 11", "k: 011", 1),
            "uppercase hex": t.replace(x_hex, x_hex.upper(), 1),
            "short hex": t.replace(x_hex, x_hex[1:], 1),
            "selector": t.replace("Constant(0x" + "0" * 63 + "1)", "Selector(Selector(0, true))", 1),
            "unknown node": t.replace("Negated(", "Inverted(", 1),
            "unbalanced": t.replace("Negated(", "Negated((", 1),
            "infinity commitment": t.replace(pt, "Infinity", 1),
            "commitment off curve": t.replace(y_hex, "%064x" % (int(y_hex, 16) ^ 1), 1),
            "coordinate not canonical": t.replace(x_hex, "%064x" % (int(x_hex, 16) + Q), 1),
            "wrong omega": t.replace("omega: 0x18", "omega: 0x19", 1),
            "wrong k": t.replace("k: 11", "k: 12", 1),
            "k = 0": t.replace("k: 11", "k: 0", 1),
            "wrong extended_k": t.replace("extended_k: 14", "extended_k: 13", 1),
            "moduli swapped": t.replace("224698fc0994a8dd8c46eb2100000001", "224698fc094cf91b992d30ed00000001", 1),
            "fewer advice columns": t.replace("num_advice_columns: 9", "num_advice_columns: 8", 1),
            "fewer fixed columns": t.replace("num_fixed_columns: 22", "num_fixed_columns: 21", 1),
            "query index mismatch": t.replace("Advice { query_index: 0, column_index: 0", "Advice { query_index: 1, column_index: 0", 1),
            "query rotation mismatch": t.replace("Advice { query_index: 0, column_index: 0, rotation: Rotation(0)",
                                                 "Advice { query_index: 0, column_index: 0, rotation: Rotation(1)", 1),
            "duplicate query": t.replace("(Column { index: 1, column_type: Advice }, Rotation(0))",
                                         "(Column { index: 0, column_type: Advice }, Rotation(0))", 1),
            "negative zero": t.replace("Rotation(0)", "Rotation(-0)", 1),
            "minimum degree raised": t.replace("minimum_degree: None", "minimum_degree: Some(11)", 1),
            "missing commitment": t.replace(pt + ", ", "", 1),
            "lookup lengths": t.replace("table_expressions: [", "table_expressions: [Constant(0x" + "0" * 64 + "), ", 1),
            "non-ascii": t.replace("PinnedVerificationKey", "PinnedVerificationKeу", 1),
            "empty": "",
        }
        for name, text in cases.items():
            self.assertNotEqual(text, t, name)
            with self.assertRaises(halo2_vk.VkError, msg=name):
                halo2_vk.VerifyingKey(text)
            raw = text.encode("utf-8")
            with self.assertRaises(halo2_vk.VkError, msg=name):
                halo2_vk.load(raw, hashlib.sha256(raw).hexdigest())
        # A consistent change is a different key, not a malformed one: it parses.
        other = halo2_vk.VerifyingKey(t.replace(y_hex, neg_y, 1))
        self.assertNotEqual(other.transcript_repr, vectors().vk.transcript_repr)

    def test_random_edits_never_pass_as_the_same_key(self):
        # One character replaced, removed or inserted at a random place: the parser either refuses
        # the text or returns a different key. It raises nothing but VkError.
        v = vectors()
        t = v.text.decode()
        rnd = random.Random(4)
        alphabet = "0123456789abcdefx(){}[], :-ASPRNIn\""
        refused = parsed = 0
        for _ in range(400):
            i = rnd.randrange(len(t))
            op = rnd.randrange(3)
            if op == 0:
                c = rnd.choice(alphabet)
                if c == t[i]:
                    continue
                edited = t[:i] + c + t[i + 1:]
            elif op == 1:
                edited = t[:i] + t[i + 1:]
            else:
                edited = t[:i] + rnd.choice(alphabet) + t[i:]
            try:
                vk = halo2_vk.VerifyingKey(edited)
            except halo2_vk.VkError:
                refused += 1
                continue
            parsed += 1
            self.assertNotEqual(vk.sha256, VK_ID)
            self.assertNotEqual(vk.transcript_repr, v.vk.transcript_repr)
        self.assertGreater(refused, 0)
        self.assertGreater(parsed, 0)

    def test_proof_is_bound_to_every_part_of_the_text(self):
        # Well-formed variants of the key: none of them may accept the proofs of the real key.
        v = vectors()
        t = v.text.decode()
        fc = t.index("fixed_commitments: [(") + 20
        p0, p1 = t[fc:fc + 136], t[fc + 138:fc + 274]
        y_hex = p0[71:135]
        variants = {
            "unused field num_selectors": t.replace("num_selectors: 17", "num_selectors: 18", 1),
            "commitment negated": t.replace(y_hex, "%064x" % (Q - int(y_hex, 16)), 1),
            "two commitments swapped": t.replace(p0 + ", " + p1, p1 + ", " + p0, 1),
            "gate constant": t.replace("0x0ab5e5b874a68de7b3d59fbdc8c9ead497d7a0ab23850b56323f2486d7e11b63",
                                       "0x0ab5e5b874a68de7b3d59fbdc8c9ead497d7a0ab23850b56323f2486d7e11b64", 1),
            "gate removed": t.replace("gates: [", "gates: [Constant(0x" + "0" * 64 + "), ", 1),
            "constants column": t.replace("constants: [Column { index: 3,", "constants: [Column { index: 4,", 1),
        }
        for name, text in variants.items():
            self.assertNotEqual(text, t, name)
            vk = halo2_vk.VerifyingKey(text)
            self.assertEqual(vk.proof_len, 4224, name)
            self.assertFalse(halo2_verifier.verify(vk, v.params, [v.publics[1]], v.proofs[1]), name)

    def test_other_circuits_are_read_from_their_text(self):
        v = vectors()
        alt = read_json("alt.json")
        public = [fe(h) for h in alt["public"]]

        one = alt["one_lane"]
        vk1 = halo2_vk.load(read(one["text"]), one["vk_id"])
        self.assertEqual((vk1.k, vk1.num_advice_columns, vk1.proof_len), (12, 5, 3232))
        proof1 = bytes.fromhex(one["proof"])
        params12 = halo2_params.load(12, 10)
        self.assertTrue(halo2_verifier.verify(vk1, params12, [public], proof1))
        self.assertFalse(halo2_verifier.verify_transfer(vk1, params12, public, proof1))
        self.assertFalse(halo2_verifier.verify(vk1, params12, [public[:9] + [(public[9] + 1) % P]], proof1))
        self.assertFalse(halo2_verifier.verify(v.vk, v.params, [public], proof1))

        mu = alt["mutant_c6"]
        vkm = halo2_vk.load(read(mu["text"]), mu["vk_id"])
        proofm = bytes.fromhex(mu["proof"])
        self.assertTrue(halo2_verifier.verify(vkm, v.params, [public], proofm))
        cross = {True: "accept", False: "reject"}
        self.assertEqual(cross[halo2_verifier.verify(v.vk, v.params, [public], proofm)], mu["rust_mutant_proof_under_honest_key"])
        self.assertEqual(cross[halo2_verifier.verify(vkm, v.params, [v.publics[1]], v.proofs[1])], mu["rust_honest_proof_under_mutant_key"])
        self.assertEqual(mu["rust_mutant_proof_under_honest_key"], "reject")
        self.assertEqual(mu["rust_honest_proof_under_mutant_key"], "reject")
        # The key without the output range check differs from the real one only in commitments,
        # and it accepts a proof that turns 100 into 200 + (p - 100).
        t, tm = v.text.decode(), read(mu["text"]).decode()
        cut = t.index("fixed_commitments")
        self.assertEqual(t[:cut], tm[:cut])
        self.assertNotEqual(t, tm)
        inflation = mu["inflation"]
        x = [fe(h) for h in inflation["public"]]
        proof = bytes.fromhex(inflation["proof"])
        self.assertEqual(cross[halo2_verifier.verify(vkm, v.params, [x], proof)], inflation["rust_under_mutant_key"])
        self.assertEqual(cross[halo2_verifier.verify(v.vk, v.params, [x], proof)], inflation["rust_under_honest_key"])
        self.assertEqual((inflation["rust_under_mutant_key"], inflation["rust_under_honest_key"]), ("accept", "reject"))


class TestVerifier(unittest.TestCase):
    def test_valid_proofs(self):
        v = vectors()
        for public, proof in zip(v.publics, v.proofs):
            self.assertEqual(len(proof), 4224)
            self.assertTrue(halo2_verifier.verify_transfer(v.vk, v.params, public, proof))

    def test_public_inputs_are_bound(self):
        v = vectors()
        for j in range(10):
            x = list(v.publics[0])
            x[j] = (x[j] + 1) % P
            self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, x, v.proofs[0]), j)
        self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, v.publics[1], v.proofs[0]))
        x = list(v.publics[0])
        x[3] += P
        self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, x, v.proofs[0]))

    def test_length_rules(self):
        v = vectors()
        public, proof = v.publics[0], v.proofs[0]
        for bad in (proof + b"\x00", proof[:-1], proof[:-32], proof + proof, b""):
            ok, why = halo2_verifier.verify_detail(v.vk, v.params, [public], bad)
            self.assertFalse(ok)
            self.assertIn("proof length", why)
            self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, public, bad))
        self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, public[:9], proof))
        self.assertFalse(halo2_verifier.verify_transfer(v.vk, v.params, public + [0], proof))

    def test_number_of_public_inputs_is_not_in_the_key(self):
        # halo2 commits to the instance column as a polynomial: appending zeros changes nothing.
        # The count (10) comes from the spec; verify_transfer enforces it.
        v = vectors()
        alt = read_json("alt.json")["instance_length"]
        public, proof = v.publics[alt["base"]], v.proofs[alt["base"]]
        row10 = halo2_params.lagrange_generator(v.params.g, 11, 10)
        params = halo2_params.Params(11, v.params.g, v.params.w, v.params.u, v.params.g_lagrange + [row10])
        verdict = {True: "accept", False: "reject"}
        self.assertEqual(verdict[halo2_verifier.verify(v.vk, params, [public + [0]], proof)], alt["rust_eleven_inputs_last_zero"])
        self.assertEqual(verdict[halo2_verifier.verify(v.vk, params, [public + [1]], proof)], alt["rust_eleven_inputs_last_one"])
        self.assertEqual((alt["rust_eleven_inputs_last_zero"], alt["rust_eleven_inputs_last_one"]), ("accept", "reject"))
        self.assertFalse(halo2_verifier.verify_transfer(v.vk, params, public + [0], proof))

    def test_every_item_is_decoded_canonically(self):
        v = vectors()
        public, proof = v.publics[2], v.proofs[2]
        layout = v.vk.proof_layout
        self.assertEqual((layout.count("P"), layout.count("S")), (46, 86))
        for i, kind in enumerate(layout):
            item = proof[32 * i:32 * i + 32]
            value = int.from_bytes(item, "little")
            if kind == "S":
                bad = (value + P).to_bytes(32, "little")
                want = "scalar: non-canonical"
            else:
                bad = (value + Q).to_bytes(32, "little")
                want = "point: non-canonical"
            ok, why = halo2_verifier.verify_detail(v.vk, v.params, [public], proof[:32 * i] + bad + proof[32 * i + 32:])
            self.assertFalse(ok)
            self.assertIn(want, why)
            if kind == "P":
                ok, why = halo2_verifier.verify_detail(v.vk, v.params, [public], proof[:32 * i] + bytes(32) + proof[32 * i + 32:])
                self.assertFalse(ok)
                self.assertEqual(why, "point at infinity")


class TestProductionVectors(unittest.TestCase):
    """D's vectors of the production crate (vectors/halo2), read as their README describes."""

    DIR = os.path.join(os.path.dirname(halo2_vectors.DIR), os.pardir, os.pardir, "vectors", "halo2")

    def test_cases(self):
        path = os.path.join(self.DIR, "proofs.json")
        if not os.path.exists(path):
            self.skipTest("vectors/halo2 not published yet")
        with open(os.path.join(self.DIR, "vk-pinned.txt"), "rb") as f:
            vk = halo2_vk.load(f.read(), VK_ID)
        with open(path) as f:
            doc = json.load(f)
        self.assertEqual((doc["vk_id"], doc["k"], doc["proof_len"]), (VK_ID, vk.k, vk.proof_len))
        params = vectors().params
        accepted = 0
        for case in doc["cases"]:
            proof = bytes.fromhex(case["proof_hex"])
            try:
                public = [pasta.decode_scalar(bytes.fromhex(h)) for h in case["public_le"]]
            except pasta.DecodeError:
                public = None
            ok = public is not None and halo2_verifier.verify_transfer(vk, params, public, proof)
            self.assertEqual(ok, case["expect"], case["name"])
            accepted += ok
        self.assertGreaterEqual(len(doc["cases"]), 26)
        self.assertEqual(accepted, sum(1 for c in doc["cases"] if c["expect"]))


class TestProductionCrypto(unittest.TestCase):
    """D's vectors of pbit-core on the Pallas field (vectors/crypto), where they exist in that form."""

    DIR = os.path.join(os.path.dirname(halo2_vectors.DIR), os.pardir, os.pardir, "vectors", "crypto")

    def load(self, name):
        try:
            with open(os.path.join(self.DIR, "poseidon.json")) as f:
                marker = json.load(f).get("_format", "")
            with open(os.path.join(self.DIR, name)) as f:
                doc = json.load(f)
        except FileNotFoundError:
            self.skipTest("vectors/crypto is incomplete")
        if "Pallas" not in marker:
            self.skipTest("vectors/crypto is not on the Pallas field")
        return doc

    def test_field_decoding(self):
        doc = self.load("field.json")
        for c in doc["decode"]:
            b = bytes.fromhex(c["le"])
            if c["result"] == "ok":
                self.assertEqual(pasta.decode_scalar(b), int(c["value"]["dec"]))
            else:
                with self.assertRaises(pasta.DecodeError):
                    pasta.decode_scalar(b)
        m = doc["mod_order_le_64"]
        self.assertEqual(pasta.from_uniform_bytes(bytes.fromhex(m["bytes"]), P), int(m["value"]["dec"]))

    def test_poseidon(self):
        doc = self.load("poseidon.json")
        for c in doc["cases"]:
            self.assertEqual(poseidon_pallas.h(c["tag"], [int(x["dec"]) for x in c["inputs"]]), int(c["output"]["dec"]), c["tag"])

    def test_merkle(self):
        doc = self.load("merkle.json")
        def mt(a, b):
            return poseidon_pallas.h("MT", [a, b])

        zeros = [0]
        for k in range(32):
            zeros.append(mt(zeros[k], zeros[k]))
        leaves = [fe(x["le"]) for x in doc["leaves"]]
        for case in doc["roots"]:
            level = leaves[:case["n"]]
            for k in range(32):
                if len(level) % 2:
                    level = level + [zeros[k]]
                level = [mt(level[i], level[i + 1]) for i in range(0, len(level), 2)]
            self.assertEqual(level[0] if level else zeros[32], fe(case["root"]["le"]), case["n"])
        path = doc["path_pos2_in_5"]
        cur = fe(path["leaf"]["le"])
        for k in range(32):
            sib = fe(path["siblings"][k]["le"])
            cur = mt(sib, cur) if path["bits"][k] else mt(cur, sib)
        self.assertEqual(cur, fe(path["root"]["le"]))


class TestPoseidon(unittest.TestCase):
    def test_regenerated_constants_equal_the_library(self):
        pj = read_json("poseidon.json")
        ark, mds = grain.p128pow5t3_pallas()
        self.assertEqual((pj["full_rounds"], pj["partial_rounds"]), (poseidon_pallas.R_F, poseidon_pallas.R_P))
        self.assertEqual(len(ark), 64)
        self.assertEqual(ark, [[fe(h) for h in row] for row in pj["round_constants"]])
        self.assertEqual(mds, [[fe(h) for h in row] for row in pj["mds"]])

    def test_mds_security_and_round_numbers(self):
        _, mds = grain.p128pow5t3_pallas()
        self.assertTrue(grain.algorithm_1(mds, 3, P)[0])
        self.assertTrue(grain.algorithm_2(mds, 3, P)[0])
        self.assertTrue(grain.algorithm_3(mds, 3, P)[0])
        self.assertEqual(grain.round_numbers(3, P, 255), (8, 56))

    def test_vectors(self):
        pj = read_json("poseidon.json")
        for v in pj["permutations"]:
            self.assertEqual(poseidon_pallas.permute([fe(x) for x in v["in"]]), [fe(x) for x in v["out"]])
        self.assertEqual(len(pj["hashes"]), 32)
        for v in pj["hashes"]:
            self.assertEqual(poseidon_pallas.TAGS[v["name"]], v["tag"])
            self.assertEqual(poseidon_pallas.h(v["name"], [fe(x) for x in v["in"]]), fe(v["out"]))
        c = pj["constant_length_2"]
        self.assertEqual(poseidon_pallas.sponge(fe(c["capacity"]), [fe(x) for x in c["in"]]), fe(c["out"]))
        with self.assertRaises(ValueError):
            poseidon_pallas.h("CM", [1, 2, 3, 4])


if __name__ == "__main__":
    unittest.main()
