"""PBIT v0 transport for benchmarks: envelope (spec §7.1), commit/reveal transactions, BIP340/341 signing.

Self-contained (stdlib only) so the measurements do not depend on the Rust crates that are still being
written. Choices where spec DRAFT 0.2 is ambiguous (see research/E-custody/REVIEW-of-spec.md):
  - envelope version push = OP_PUSHBYTES_1 0x00 (bytes 01 00), not OP_0;
  - strict leaf template: <0x20 key> OP_CHECKSIG OP_FALSE OP_IF <"PBIT"> <0x00> <chunks> OP_ENDIF;
  - chunks of at most 520 bytes, minimal push opcodes.
Record bytes are random with the exact lengths of spec §6.2: they measure transport, not proofs.
"""
import hashlib
import os
import struct

# ---------------- secp256k1 / BIP340 (own code) ----------------
P = 2**256 - 2**32 - 977
N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
     0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)
NUMS_X = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")


def _add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and a[1] != b[1]:
        return None
    if a == b:
        lam = 3 * a[0] * a[0] * pow(2 * a[1], P - 2, P) % P
    else:
        lam = (b[1] - a[1]) * pow(b[0] - a[0], P - 2, P) % P
    x = (lam * lam - a[0] - b[0]) % P
    return (x, (lam * (a[0] - x) - a[1]) % P)


def _mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _add(r, pt)
        pt = _add(pt, pt)
        k >>= 1
    return r


def _lift_x(x):
    y2 = (pow(x, 3, P) + 7) % P
    y = pow(y2, (P + 1) // 4, P)
    if y * y % P != y2:
        raise ValueError("x not on curve")
    return (x, y if y % 2 == 0 else P - y)


def tagged(tag, msg):
    t = hashlib.sha256(tag.encode()).digest()
    return hashlib.sha256(t + t + msg).digest()


def xonly(sk):
    return _mul(sk, G)[0].to_bytes(32, "big")


def schnorr_sign(sk, msg32, aux=None):
    pub = _mul(sk, G)
    d = sk if pub[1] % 2 == 0 else N - sk
    aux = aux if aux is not None else os.urandom(32)
    t = (d ^ int.from_bytes(tagged("BIP0340/aux", aux), "big")).to_bytes(32, "big")
    k0 = int.from_bytes(tagged("BIP0340/nonce", t + pub[0].to_bytes(32, "big") + msg32), "big") % N
    R = _mul(k0, G)
    k = k0 if R[1] % 2 == 0 else N - k0
    e = int.from_bytes(tagged("BIP0340/challenge", R[0].to_bytes(32, "big") + pub[0].to_bytes(32, "big") + msg32), "big") % N
    return R[0].to_bytes(32, "big") + ((k + e * d) % N).to_bytes(32, "big")


# ---------------- serialization helpers ----------------
def cs(n):
    if n < 0xfd:
        return bytes([n])
    if n <= 0xffff:
        return b"\xfd" + n.to_bytes(2, "little")
    if n <= 0xffffffff:
        return b"\xfe" + n.to_bytes(4, "little")
    return b"\xff" + n.to_bytes(8, "little")


def push(data):
    n = len(data)
    if n == 0 or n > 520:
        raise ValueError("push length must be 1..520")
    if n <= 75:
        return bytes([n]) + data
    if n <= 255:
        return b"\x4c" + bytes([n]) + data
    return b"\x4d" + n.to_bytes(2, "little") + data


# ---------------- PBIT records and envelope ----------------
RECORD_LEN = {"TRANSFER": 4696, "MINT": 4768}          # spec §6.2 (memo length 0)
RECORD_FIELDS = [                                     # spec §6.2 field sizes (bytes)
    ("record_version", 1), ("kind", 1), ("vk_index", 1), ("anchor_height", 4), ("expiry_height", 4),
    ("nf_0", 32), ("nf_1", 32), ("cm_0", 32), ("cm_1", 32), ("cm_2", 32), ("epk", 33),
    ("ct_0", 89), ("ct_1", 89), ("ct_2", 89), ("proof", 4224), ("memo_len", 1)]


def random_record(kind="TRANSFER"):
    """Exact-length record with random content (transport measurement only)."""
    return os.urandom(RECORD_LEN[kind])


def payload(records):
    return cs(len(records)) + b"".join(cs(len(r)) + r for r in records)


def envelope_leaf(key_x, pl, chunk=520):
    s = b"\x20" + key_x + b"\xac" + b"\x00\x63" + push(b"PBIT") + push(b"\x00")
    for i in range(0, len(pl), chunk):
        s += push(pl[i:i + chunk])
    return s + b"\x68"


def taproot_commit(leaf, internal_x=NUMS_X):
    lh = tagged("TapLeaf", b"\xc0" + cs(len(leaf)) + leaf)
    Pk = _lift_x(int.from_bytes(internal_x, "big"))
    t = int.from_bytes(tagged("TapTweak", internal_x + lh), "big")
    Q = _add(Pk, _mul(t, G))
    control = bytes([0xc0 | (Q[1] & 1)]) + internal_x
    return Q[0].to_bytes(32, "big"), lh, control


def spk_p2tr(qx):
    return b"\x51\x20" + qx


REVEAL_SPK = b"\x6a\x04" + bytes(4)                   # spec §7.2: OP_RETURN with four zero bytes


# ---------------- reveal transaction ----------------
def reveal_tx(prev_txid_hex, prev_vout, prev_value, prev_spk, leaf, leaf_hash, control, sk,
              out_spk=REVEAL_SPK):
    """One script-path input spending the commit, one zero-value output: the whole commit is the fee."""
    if prev_value < 330:
        raise ValueError("commit below the dust limit")
    version = struct.pack("<I", 2)
    locktime = struct.pack("<I", 0)
    outpoint = bytes.fromhex(prev_txid_hex)[::-1] + struct.pack("<I", prev_vout)
    seq = struct.pack("<I", 0xfffffffd)
    out = struct.pack("<q", 0) + cs(len(out_spk)) + out_spk
    sha = lambda b: hashlib.sha256(b).digest()
    sigmsg = (b"\x00" + b"\x00" + version + locktime
              + sha(outpoint) + sha(struct.pack("<q", prev_value)) + sha(cs(len(prev_spk)) + prev_spk)
              + sha(seq) + sha(out) + b"\x02" + struct.pack("<I", 0)
              + leaf_hash + b"\x00" + b"\xff\xff\xff\xff")
    sig = schnorr_sign(sk, tagged("TapSighash", sigmsg))
    wit = cs(3) + cs(len(sig)) + sig + cs(len(leaf)) + leaf + cs(len(control)) + control
    raw = (version + b"\x00\x01" + cs(1) + outpoint + b"\x00" + seq + cs(1) + out + wit + locktime)
    return raw


def weight_of(raw):
    """Weight from serialization: non-witness bytes x4 + witness bytes x1 (BIP141)."""
    assert raw[4] == 0 and raw[5] == 1
    p = 6

    def vi(p):
        x = raw[p]
        if x < 0xfd:
            return x, p + 1
        if x == 0xfd:
            return int.from_bytes(raw[p + 1:p + 3], "little"), p + 3
        if x == 0xfe:
            return int.from_bytes(raw[p + 1:p + 5], "little"), p + 5
        return int.from_bytes(raw[p + 1:p + 9], "little"), p + 9
    nin, p = vi(p)
    for _ in range(nin):
        p += 36
        l, p = vi(p)
        p += l + 4
    nout, p = vi(p)
    for _ in range(nout):
        p += 8
        l, p = vi(p)
        p += l
    end_outputs = p
    base = 4 + (end_outputs - 6) + 4
    total = len(raw)
    return base * 3 + total
