"""Independent generator of PBIT v0 envelope vectors (spec/PBIT-v0.md §7.1).

Uses research/A-core/scripts/btclib.py (Python stdlib only; BIP340/341 test vectors pass),
NOT the Rust code, so the Rust unit tests in crates/pbit-btc check against an independent
implementation. Output: transport/vectors/envelope_v0.json
run: python3 -I transport/gen_vectors.py
"""
import hashlib
import json
import os
import struct
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "research", "A-core", "scripts"))
import btclib as b  # noqa: E402



def canon_push(d):
    n = len(d)
    assert 1 <= n <= 520
    if n <= 75:
        return bytes([n]) + d
    if n <= 255:
        return bytes([0x4C, n]) + d
    return bytes([0x4D]) + struct.pack("<H", n) + d


def envelope(payload):
    s = bytes([0x00, 0x63]) + canon_push(b"PBIT") + canon_push(b"\x00")
    for i in range(0, len(payload), 520):
        s += canon_push(payload[i:i + 520])
    return s + bytes([0x68])


def leaf(xonly, payload):
    return bytes([0x20]) + xonly + bytes([0xAC]) + envelope(payload)


def pattern(n, seed):
    return bytes((i * 7 + seed) % 256 for i in range(n))


sk = bytes([0x01] * 32)
xonly = b.pubkey_gen(sk)
pos = []
for n in (1, 75, 76, 255, 256, 520, 521, 1040, 1041, 50000):
    p = pattern(n, n)
    l = leaf(xonly, p)
    lh = b.tapleaf_hash(l)
    q, parity = b.taproot_tweak_pubkey(xonly, lh)  # internal key = signing key (spec 0.3 §7.2)
    pos.append({
        "payload_len": n,
        "payload_rule": "byte[i] = (7*i + payload_len) mod 256",
        "leaf_sha256": hashlib.sha256(l).hexdigest(),
        "leaf_len": len(l),
        "leaf_hex": l.hex() if len(l) <= 1200 else None,
        "tapleaf_hash": lh.hex(),
        "output_key": q.hex(),
        "output_parity": parity,
        "control_block": b.control_block(xonly, parity).hex(),
        "address_regtest": b.p2tr_addr(q),
    })

P = pattern(30, 1)
P2 = pattern(600, 2)
X = xonly
neg = []
HEAD = bytes([0x20]) + X + bytes([0xAC, 0x00, 0x63]) + canon_push(b"PBIT") + canon_push(b"\x00")


def case(name, script, expect):
    neg.append({"name": name, "tapscript_hex": script.hex(),
                "expected_payload_hex": None if expect is None else expect.hex()})


case("valid leaf, 30 B", leaf(X, P), P)
case("valid leaf, 600 B (two chunks)", leaf(X, P2), P2)
case("valid header, zero chunks -> none (spec DRAFT 0.10 §7.1: at least one chunk)", HEAD + bytes([0x68]), None)
case("envelope without the <key> OP_CHECKSIG prefix -> none", envelope(P), None)
case("two envelopes in one leaf -> none (one envelope per input)", leaf(X, P) + envelope(P2), None)
case("trailing opcode after OP_ENDIF -> none", leaf(X, P) + bytes([0x51]), None)
case("non-push opcode OP_NOP inside envelope -> none", HEAD + canon_push(P) + bytes([0x61, 0x68]), None)
case("OP_SUCCESS80 byte (0x50) inside envelope -> none", HEAD + bytes([0x50]) + canon_push(P) + bytes([0x68]), None)
case("empty push OP_0 as a chunk -> none", HEAD + bytes([0x00]) + canon_push(P) + bytes([0x68]), None)
case("OP_1 instead of a 1-byte push -> none", HEAD + bytes([0x51, 0x68]), None)
case("non-minimal OP_PUSHDATA1 for 30 bytes -> none", HEAD + bytes([0x4C, 30]) + P + bytes([0x68]), None)
case("non-minimal OP_PUSHDATA2 for 200 bytes -> none", HEAD + bytes([0x4D]) + struct.pack("<H", 200) + pattern(200, 3) + bytes([0x68]), None)
case("version 0x01 -> none", bytes([0x20]) + X + bytes([0xAC, 0x00, 0x63]) + canon_push(b"PBIT") + canon_push(b"\x01") + canon_push(P) + bytes([0x68]), None)
case("version as OP_0 instead of push 0x00 -> none", bytes([0x20]) + X + bytes([0xAC, 0x00, 0x63]) + canon_push(b"PBIT") + bytes([0x00]) + canon_push(P) + bytes([0x68]), None)
case("tag 'ord' -> none", bytes([0x20]) + X + bytes([0xAC, 0x00, 0x63]) + canon_push(b"ord") + canon_push(b"\x00") + canon_push(P) + bytes([0x68]), None)
case("missing OP_ENDIF -> none", HEAD + canon_push(P), None)
case("truncated push -> none", HEAD + bytes([0x4C, 0x10, 0x01]), None)
case("key pushed with OP_PUSHDATA1 -> none", bytes([0x4C, 0x20]) + X + bytes([0xAC, 0x00, 0x63]) + canon_push(b"PBIT") + canon_push(b"\x00") + canon_push(P) + bytes([0x68]), None)
case("OP_CHECKSIGVERIFY instead of OP_CHECKSIG -> none", bytes([0x20]) + X + bytes([0xAD, 0x00, 0x63]) + canon_push(b"PBIT") + canon_push(b"\x00") + canon_push(P) + bytes([0x68]), None)

# input-level vectors (spec DRAFT 0.7 §7.1): prevout scriptPubKey + witness -> expected payload or null
P2TR = bytes([0x51, 0x20]) + bytes([7] * 32)
P2WSH = bytes([0x00, 0x20]) + bytes([7] * 32)
P2WPKH = bytes([0x00, 0x14]) + bytes([7] * 20)
SIG = bytes(64)
CB = bytes([0xC0]) + xonly
iv = []


def icase(name, spk, wit, expect):
    iv.append({"name": name, "prevout_spk_hex": spk.hex(), "witness_hex": [w.hex() for w in wit],
               "expected_payload_hex": None if expect is None else expect.hex()})


L = leaf(X, P)
icase("taproot script path, valid leaf", P2TR, [SIG, L, CB], P)
icase("taproot script path, control block depth 1, parity 1", P2TR, [SIG, L, bytes([0xC1]) + xonly + bytes(32)], P)
icase("taproot key path (1 element)", P2TR, [SIG], None)
icase("annex present", P2TR, [SIG, L, CB, bytes([0x50, 1])], None)
icase("leaf version 0xc2 in control block", P2TR, [SIG, L, bytes([0xC2]) + xonly], None)
icase("control block of 34 bytes", P2TR, [SIG, L, CB + b"\x00"], None)
icase("P2WSH input whose second-to-last element is the template", P2WSH, [SIG, L, CB], None)
icase("P2WSH input whose witnessScript is the template", P2WSH, [SIG, L], None)
icase("P2WPKH input imitating a script path", P2WPKH, [SIG, L, CB], None)

out = {"spec": "PBIT-v0 DRAFT 0.10 §7.1: taproot script-path inputs only, exact leaf match, at least one chunk (transport/README.md)", "generator": "transport/gen_vectors.py (research/A-core/scripts/btclib.py)",
       "internal_key_rule": "internal key = signing x-only key (spec DRAFT 0.3 §7.2)", "signing_secret_key": sk.hex(), "signing_xonly": xonly.hex(),
       "leaf_vectors": pos, "decoder_vectors": neg, "input_vectors": iv}
json.dump(out, open(os.path.join(HERE, "vectors", "envelope_v0.json"), "w"), indent=1)
print("wrote", len(pos), "leaf vectors,", len(neg), "decoder vectors,", len(iv), "input vectors")
