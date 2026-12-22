"""Unit tests of the F reader (spec PBIT-v0 DRAFT 0.13). Run from the repository root:
    python3 -m unittest acceptance.tests.test_unit -v
"""
import csv
import hashlib
import io
import json
import os
import struct
import unittest

from acceptance.reader import manifest as mf, poseidon_pallas, record as rec, secp
from acceptance.reader.ledger import Config, Ledger
from acceptance.reader.pasta import P
from acceptance.tests import manifest_cases
from acceptance.tools import btc

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
J = lambda *p: os.path.join(ROOT, *p)
H = poseidon_pallas.h


def read(*p):
    with open(J(*p), "rb") as f:
        return f.read()


class TestSecp(unittest.TestCase):
    def test_bip340_vectors(self):
        for row in csv.DictReader(io.StringIO(read("acceptance", "vectors", "bips", "bip-0340-test-vectors.csv").decode())):
            exp = row["verification result"] == "TRUE"
            self.assertEqual(secp.schnorr_verify(bytes.fromhex(row["message"]), bytes.fromhex(row["public key"]),
                                                 bytes.fromhex(row["signature"])), exp, row["index"])
            if row["secret key"]:
                s = secp.schnorr_sign(bytes.fromhex(row["message"]), int(row["secret key"], 16), bytes.fromhex(row["aux_rand"]))
                self.assertEqual(s.hex().upper(), row["signature"].upper())

    def test_bip341_vectors(self):
        j = json.loads(read("acceptance", "vectors", "bips", "bip-0341-wallet-test-vectors.json"))
        n = 0
        for v in j["scriptPubKey"]:
            st = v["given"]["scriptTree"]
            if not isinstance(st, dict):
                continue
            leaf = bytes.fromhex(st["script"])
            spk, control = btc.commit_spk_and_control(leaf, int(v["given"]["internalPubkey"], 16))
            self.assertEqual(spk.hex(), v["expected"]["scriptPubKey"])
            self.assertEqual(control.hex(), v["expected"]["scriptPathControlBlocks"][0])
            self.assertEqual(btc.segwit_address("bc", 1, spk[2:]), v["expected"]["bip350Address"])
            n += 1
        self.assertGreater(n, 0)
        kp = j["keyPathSpending"][0]
        tx = btc.parse_tx(bytes.fromhex(kp["given"]["rawUnsignedTx"]))
        version, vins, vouts, lock = tx["version"], tx["vins"], tx["vouts"], tx["locktime"]
        spent = [(u["amountSats"], bytes.fromhex(u["scriptPubKey"])) for u in kp["given"]["utxosSpent"]]
        checked = 0
        for s in kp["inputSpending"]:
            ht = s["given"]["hashType"]
            if ht & 0x80 or ht & 3 == 3:
                continue
            sh, msg = btc.sighash_taproot(version, vins, vouts, lock, spent, s["given"]["txinIndex"], ht)
            self.assertEqual("00" + msg.hex(), s["intermediary"]["sigMsg"])  # vector includes the epoch byte
            self.assertEqual(sh.hex(), s["intermediary"]["sigHash"])
            checked += 1
        self.assertGreater(checked, 0)


def sample_record(kind=rec.KIND_TRANSFER, nf=(1, 2), **kw):
    fe = lambda x: x.to_bytes(32, "little")
    epk = b"\x02" + secp.G[0].to_bytes(32, "big")
    proof = bytes(i % 251 for i in range(rec.PROOF_LEN))
    return rec.encode_record(kind, 0, 100, rec.EXPIRY_NONE, [fe(nf[0]), fe(nf[1])], [fe(3), fe(4), fe(5)], epk,
                             [bytes([j]) * 89 for j in range(3)], proof, **kw)


def code_of(raw):
    try:
        rec.decode_record(raw)
    except rec.Reject as e:
        return e.code
    return "ok"


class TestRecord(unittest.TestCase):
    def test_sizes_and_offsets(self):
        t = sample_record()
        self.assertEqual(len(t), 4696)
        self.assertEqual(len(sample_record(rec.KIND_MINT, v_pub_in=5)), 4768)
        self.assertEqual((rec.PROOF_OFFSET, rec.PROOF_LEN, rec.TAIL_OFFSET, rec.MINT_SIG_OFFSET), (471, 4224, 4695, 4703))
        r = rec.decode_record(t)
        self.assertEqual(r.proof, t[471:4695])
        self.assertEqual(r.memo, b"")
        r = rec.decode_record(sample_record(rec.KIND_BURN, v_pub_out=7, dest=b"\x00\x14" + bytes(20), memo=b"m" * 512))
        self.assertEqual((r.kind, r.v_pub_out, len(r.dest), len(r.memo)), (rec.KIND_BURN, 7, 22, 512))
        r = rec.decode_record(sample_record(rec.KIND_BURN, v_pub_out=7, dest=bytes(80)))
        self.assertEqual(len(r.dest), 80)

    def test_strictness(self):
        raw = sample_record()
        self.assertEqual(code_of(raw + b"\x00"), "V1_FORMAT")                     # trailing byte
        self.assertEqual(code_of(raw[:-1]), "V1_FORMAT")                          # truncated
        self.assertEqual(code_of(b""), "V1_FORMAT")
        bad = bytearray(raw); bad[11:43] = P.to_bytes(32, "little")
        self.assertEqual(code_of(bytes(bad)), "V2_NONCANONICAL")                  # nf_0 = p
        bad = bytearray(raw); bad[139:171] = (P + 5).to_bytes(32, "little")
        self.assertEqual(code_of(bytes(bad)), "V2_NONCANONICAL")                  # cm_2 = 5 + p
        ok = bytearray(raw); ok[11:43] = (P - 1).to_bytes(32, "little")
        self.assertEqual(code_of(bytes(ok)), "ok")
        self.assertEqual(code_of(raw[:-1] + b"\xfd\x00\x00"), "V1_FORMAT")        # memo length 0, non-minimal varint
        self.assertEqual(code_of(sample_record(memo=b"x" * 513)), "V1_FORMAT")
        self.assertEqual(code_of(sample_record(rec.KIND_BURN, v_pub_out=1, dest=bytes(81))), "V1_FORMAT")
        self.assertEqual(code_of(sample_record(rec.KIND_MINT, v_pub_in=5)[:-2]), "V1_FORMAT")
        for kind in (0, 4, 255):
            x = bytearray(raw); x[1] = kind
            self.assertEqual(code_of(bytes(x)), "V1_UNKNOWN_KIND")
        mint_as_transfer = bytearray(sample_record(rec.KIND_MINT, v_pub_in=5)); mint_as_transfer[1] = rec.KIND_TRANSFER
        self.assertEqual(code_of(bytes(mint_as_transfer)), "V1_FORMAT")           # exact length for the kind

    def test_version_00_is_unknown(self):
        """Spec §6.2 (Δ12): record_version 0x00 was the Groth16 layout and is ignored, whatever its length."""
        new_layout = bytearray(sample_record()); new_layout[0] = 0x00
        groth16_layout = bytes([0x00, rec.KIND_TRANSFER, 0]) + bytes(661)
        self.assertEqual(len(groth16_layout), 664)
        for raw in (bytes(new_layout), groth16_layout, groth16_layout[:5], b"\x00\x01"):
            self.assertEqual(code_of(raw), "V1_UNKNOWN_VERSION")
        for v in (2, 0x80, 0xFF):
            x = bytearray(sample_record()); x[0] = v
            self.assertEqual(code_of(bytes(x)), "V1_UNKNOWN_VERSION")

    def test_mint_signature_range(self):
        """Spec §6.5: issuer_sig signs SHA256("PBIT/v0/mint" || record[0..4703]), everything before it."""
        k = int.from_bytes(hashlib.sha256(b"unit issuer").digest(), "big") % secp.N
        xonly = secp.xonly(secp.point_mul(secp.G, k))
        raw = bytearray(sample_record(rec.KIND_MINT, v_pub_in=5, memo=b"memo"))
        self.assertEqual(rec.mint_sighash(bytes(raw)), hashlib.sha256(b"PBIT/v0/mint" + bytes(raw[:4703])).digest())
        raw[4703:4767] = secp.schnorr_sign(rec.mint_sighash(bytes(raw)), k)
        r = rec.decode_record(bytes(raw))
        self.assertEqual((r.v_pub_in, r.issuer_sig, r.memo), (5, bytes(raw[4703:4767]), b"memo"))
        self.assertTrue(secp.schnorr_verify(rec.mint_sighash(bytes(raw)), xonly, r.issuer_sig))
        base = rec.mint_sighash(bytes(raw))
        for i in (0, 1, 2, 3, 10, 11, 170, 171, 203, 470, 471, 2000, 4694, 4695, 4702):
            x = bytearray(raw); x[i] ^= 1
            self.assertNotEqual(rec.mint_sighash(bytes(x)), base, i)             # inside the signed range
        for i in (4703, 4766, 4767, 4768, len(raw) - 1):
            x = bytearray(raw); x[i] ^= 1
            self.assertEqual(rec.mint_sighash(bytes(x)), base, i)                # signature and memo: outside
        old_range = hashlib.sha256(b"PBIT/v0/mint" + bytes(raw[:671])).digest()   # the range of record version 0x00
        self.assertFalse(secp.schnorr_verify(old_range, xonly, r.issuer_sig))

    def test_message_binding(self):
        r = rec.decode_record(sample_record())
        vk_id = hashlib.sha256(read("vectors", "halo2", "vk-pinned.txt")).digest()
        m = rec.message_m(r, rec.MAGIC_REGTEST, vk_id, bytes(range(32)))
        self.assertEqual(len(m), 4 + 1 + 1 + 32 + 4 + 32 + 4 + 33 + 3 * 89 + 1)
        self.assertEqual(m[:6], bytes.fromhex("fabfb5da0101"))
        self.assertEqual(m[6:38], vk_id)
        e0 = rec.ext_hash(m)
        self.assertLess(e0, 1 << 253)
        for i in range(len(m)):  # T32 at the hash level: every byte of M changes ext_hash
            mm = bytearray(m); mm[i] ^= 1
            self.assertNotEqual(rec.ext_hash(bytes(mm)), e0, i)
        burn = rec.decode_record(sample_record(rec.KIND_BURN, v_pub_out=7, dest=b"\x51\x20" + bytes(32), memo=b"hi"))
        mb = rec.message_m(burn, rec.MAGIC_REGTEST, vk_id, bytes(32))
        self.assertEqual(mb[-(8 + 1 + 34 + 1 + 2):], struct.pack("<Q", 7) + b"\x22\x51\x20" + bytes(32) + b"\x02hi")
        mint = rec.decode_record(sample_record(rec.KIND_MINT, v_pub_in=9))
        mm = rec.message_m(mint, rec.MAGIC_REGTEST, vk_id, bytes(32))
        self.assertEqual(mm[-9:], struct.pack("<Q", 9) + b"\x00")                # the signature is not in M

    def test_public_inputs_are_ten(self):
        for kind, kw, asset_pub in ((rec.KIND_TRANSFER, {}, 0), (rec.KIND_MINT, {"v_pub_in": 5}, 77),
                                    (rec.KIND_BURN, {"v_pub_out": 6}, 77)):
            r = rec.decode_record(sample_record(kind, **kw))
            x = rec.public_inputs(r, 11, 77, 99)
            self.assertEqual(x, [11, 1, 2, 3, 4, 5, kw.get("v_pub_in", 0), kw.get("v_pub_out", 0), asset_pub, 99])


class TestEnvelope(unittest.TestCase):
    def test_envelope(self):
        key = bytes(range(32))
        payload = rec.encode_payload([sample_record(), sample_record(nf=(7, 8))])
        s = rec.build_envelope_script(key, payload)
        self.assertEqual(rec.parse_envelope(s), payload)
        self.assertEqual(len(rec.decode_payload(payload)), 2)
        bad = s[:-1] + b"\x50" + b"\x68"                             # OP_SUCCESS80 byte outside a push
        with self.assertRaises(rec.Reject):
            rec.parse_envelope(bad)
        with self.assertRaises(rec.Reject):
            rec.parse_envelope(s + b"\x00")                          # bytes after OP_ENDIF
        nonmin = s[:36] + b"\x4c\x04PBIT" + s[41:]                  # PUSHDATA1 for a 4-byte push
        with self.assertRaises(rec.Reject):
            rec.parse_envelope(nonmin)
        with self.assertRaises(rec.Reject):
            rec.decode_payload(payload + b"\x00")
        no_chunk = s[:43] + b"\x68"                                  # "PBIT", version, no chunk (Δ10)
        self.assertEqual(no_chunk[36:43], b"\x04PBIT\x01\x00")
        with self.assertRaises(rec.Reject) as c:
            rec.parse_envelope(no_chunk)
        self.assertIn("not a PBIT envelope", str(c.exception))
        with self.assertRaises(rec.Reject) as c:
            rec.parse_envelope(s[:42] + b"\x01" + s[43:])            # envelope version 1
        self.assertEqual(c.exception.code, "ENVELOPE_UNKNOWN_VERSION")
        with self.assertRaises(rec.Reject):
            rec.parse_envelope(s[:41] + b"\x00" + s[43:])            # version pushed as OP_0

    def test_payload_has_no_record_limit(self):
        """Spec §8.2 (Δ13): no bound on the records of an envelope other than the block weight."""
        records = [bytes([i & 0xFF]) * 3 for i in range(5000)]
        self.assertEqual(rec.decode_payload(rec.encode_payload(records)), records)
        with self.assertRaises(rec.Reject):
            rec.decode_payload(b"\xff" + (2 ** 64 - 1).to_bytes(8, "little") + b"\x01\x00")   # count far beyond the data
        with self.assertRaises(rec.Reject):
            rec.decode_payload(b"\x02\x01\x00")                                                # second record missing

    def test_input_filter(self):
        """Spec §7.1: only taproot script-path inputs are read."""
        script = rec.build_envelope_script(b"\x11" * 32, rec.encode_payload([b"x"]))
        cb = (b"\xc0" + b"\x22" * 32).hex()
        p2tr = "5120" + "33" * 32
        p2wsh = "0020" + "33" * 32
        sig = "44" * 64
        self.assertEqual(rec.tapscript_of_input([sig, script.hex(), cb], p2tr), script)
        self.assertEqual(rec.tapscript_of_input([sig, script.hex(), (b"\xc1" + b"\x22" * 64).hex()], p2tr), script)
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex(), cb], p2wsh))           # P2WSH: never read
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex()], p2tr))                # last is not a control block
        self.assertIsNone(rec.tapscript_of_input([sig], p2tr))                              # key path
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex(), cb, "50aa"], p2tr))    # annex
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex(), (b"\xc2" + b"\x22" * 32).hex()], p2tr))  # leaf version
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex(), (b"\xc0" + b"\x22" * 33).hex()], p2tr))  # length
        self.assertIsNone(rec.tapscript_of_input([sig, script.hex(), (b"\xc0" + b"\x22" * 32 * 130).hex()], p2tr))  # k > 128


VK_TEXT = read("vectors", "halo2", "vk-pinned.txt")
PARAMS = read("params", "poseidon-pallas-p128pow5t3-v0.json")
ISSUER_X = secp.xonly(secp.point_mul(secp.G, 7)).hex()


def base_manifest():
    h = lambda s: hashlib.sha256(s).hexdigest()
    return {"activation_height": 1000, "anchor_window": 2016,
            "asset": {"decimals": 0, "issuer_xonly": ISSUER_X, "name": "PBIT-TEST", "supply_cap": 21000000},
            "min_carrier_feerate": 1, "network": "regtest",
            "poseidon_params_inscription": h(b"params") + "i0", "poseidon_params_sha256": h(PARAMS), "protocol": "PBIT",
            "source_inscription": h(b"source") + "i0", "source_sha256": h(b"source archive"),
            "spec_inscription": h(b"spec") + "i0", "spec_sha256": h(read("spec", "PBIT-v0.md")), "version": 0,
            "vks": [{"index": 0, "system": mf.SYSTEM_V0, "vk_inscription": h(b"vk") + "i0", "vk_sha256": h(VK_TEXT)}]}


def refused(text) -> bool:
    try:
        mf.parse(text)
    except mf.ManifestError:
        return True
    return False


class TestManifest(unittest.TestCase):
    def test_shape_of_draft_013(self):
        text = mf.canonical(base_manifest())
        m = mf.parse(text)
        self.assertEqual(list(m), sorted(m))
        self.assertEqual(sorted(m), ["activation_height", "anchor_window", "asset", "min_carrier_feerate", "network",
                                     "poseidon_params_inscription", "poseidon_params_sha256", "protocol",
                                     "source_inscription", "source_sha256", "spec_inscription", "spec_sha256",
                                     "version", "vks"])
        self.assertEqual(m["vks"][0]["system"], "halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2")
        self.assertEqual(mf.parse(text.encode()), m)

    def test_accepted_limits(self):
        cases = manifest_cases.accepted(base_manifest())
        self.assertEqual(len(cases), 7)
        for name, text in cases.items():
            self.assertFalse(refused(text), name)

    def test_refused_variants(self):
        cases = manifest_cases.refused(base_manifest())
        self.assertEqual(len(cases), 54)
        self.assertEqual(len(set(cases.values())), 54)
        self.assertTrue(cases["unsorted_keys"].startswith('{"anchor_window":2016,"activation_height":1000,'))
        self.assertIn('"name":"\\u0050BIT-TEST"', cases["unicode_escape_in_name"])
        for name, text in cases.items():
            self.assertTrue(refused(text), name)
        self.assertTrue(refused(mf.canonical(base_manifest()).encode() + b"\xff"))

    def test_manifest_id(self):
        txid = hashlib.sha256(b"manifest tx").hexdigest()
        want = bytes.fromhex(txid)[::-1] + struct.pack("<I", 3)
        self.assertEqual(mf.id_bytes(txid + "i3"), want)
        self.assertEqual(mf.id_bytes(want.hex()), want)
        for bad in (txid, txid + "i", txid + "i03", txid.upper() + "i0", want.hex()[:-2], ""):
            with self.assertRaises(mf.ManifestError):
                mf.id_bytes(bad)


class TestStartUpPins(unittest.TestCase):
    """Spec §9: the manifest, the Poseidon parameter file and the pinned VK text against their pins."""

    def config(self, manifest=None, sha=None, vk=VK_TEXT, params=PARAMS):
        text = mf.canonical(manifest or base_manifest())
        return Config(text, sha or hashlib.sha256(text.encode()).hexdigest(), "ab" * 32 + "i0", vk, params)

    def test_accepts_the_pinned_artifacts(self):
        cfg = self.config()
        self.assertEqual(cfg.vk_id.hex(), "7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd")
        self.assertEqual((cfg.activation, cfg.window, cfg.min_feerate, cfg.supply_cap), (1000, 2016, 1, 21000000))

    def test_manifest_pin(self):
        with self.assertRaises(ValueError):
            self.config(sha="00" * 32)

    def test_vk_text_pin(self):
        with self.assertRaises(ValueError):
            self.config(vk=VK_TEXT + b" ")
        with self.assertRaises(ValueError):
            self.config(vk=VK_TEXT[:-1])
        m = base_manifest()
        m["vks"][0]["vk_sha256"] = "00" * 32
        with self.assertRaises(ValueError):
            self.config(manifest=m)

    def test_key_of_another_layout_is_refused_even_if_pinned(self):
        text = read("acceptance", "vectors", "halo2", "vk-pinned-k12-lanes1.txt")
        m = base_manifest()
        m["vks"][0]["vk_sha256"] = hashlib.sha256(text).hexdigest()
        with self.assertRaises(ValueError):
            self.config(manifest=m, vk=text)

    def test_poseidon_params_pin(self):
        with self.assertRaises(ValueError):
            self.config(params=PARAMS + b"\n")
        d = json.loads(PARAMS)
        d["round_constants"][17][1] = "0x%064x" % (int(d["round_constants"][17][1], 16) ^ 1)
        other = json.dumps(d).encode()
        m = base_manifest()
        m["poseidon_params_sha256"] = hashlib.sha256(other).hexdigest()
        with self.assertRaises(ValueError) as c:      # the pin matches, the constants are not this reader's
            self.config(manifest=m, params=other)
        self.assertIn("regeneration", str(c.exception))
        d = json.loads(PARAMS)
        d["mds"][0][0] = d["mds"][0][0][2:]            # element without the 0x prefix
        other = json.dumps(d).encode()
        m["poseidon_params_sha256"] = hashlib.sha256(other).hexdigest()
        with self.assertRaises(ValueError):
            self.config(manifest=m, params=other)


class TestMerkle(unittest.TestCase):
    def test_incremental_equals_naive(self):
        L = Ledger(TestStartUpPins().config())
        self.assertEqual(L.root, L.zeros[32])
        leaves = [11, 22, 33, 44, 55]
        for x in leaves:
            L._append(x)
        level = list(leaves)
        for k in range(32):
            if len(level) % 2:
                level.append(L.zeros[k])
            level = [H("MT", [level[i], level[i + 1]]) for i in range(0, len(level), 2)]
        self.assertEqual(L.root, level[0])
        self.assertEqual(L.leaf_count, 5)

    def test_asset_from_manifest_id(self):
        L = Ledger(TestStartUpPins().config())
        mid = bytes.fromhex("ab" * 32)[::-1] + struct.pack("<I", 0)
        asset_id = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + mid).digest(), "little") % P
        self.assertEqual(L.asset, H("ASSET", [asset_id]))


if __name__ == "__main__":
    unittest.main()
