"""Test-only Bitcoin helpers for F acceptance (regtest): bech32m, taproot script-path commit/reveal with
a PBIT envelope, BIP341 sighash. Written from BIP341/BIP350; validated against the BIP341 test vectors
(tests/test_unit.py). Python 3.9 stdlib only. Keys are ephemeral test keys.

Funding and mining go through a chain object (tools/chain.py): a regtest node or an in-memory chain.
"""
import hashlib
import struct

from acceptance.reader import secp
from acceptance.reader.record import build_envelope_script, read_varint, write_varint

NUMS_X = 0x50929B74C1A04954B78B4B6035E97A5E078A5A0F28EC96D547BFEE9ACE803AC0

# ----------------------------------------------------------------------------- bech32m (BIP350)
_CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"


def _polymod(values):
    gen = [0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3]
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            chk ^= gen[i] if ((b >> i) & 1) else 0
    return chk


def _hrp_expand(hrp):
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(data, frombits, tobits, pad=True):
    acc = bits = 0
    ret = []
    maxv = (1 << tobits) - 1
    for v in data:
        acc = (acc << frombits) | v
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad and bits:
        ret.append((acc << (tobits - bits)) & maxv)
    return ret


def segwit_address(hrp, witver, prog):
    data = [witver] + _convertbits(prog, 8, 5)
    const = 0x2BC830A3 if witver else 1
    poly = _polymod(_hrp_expand(hrp) + data + [0] * 6) ^ const
    return hrp + "1" + "".join(_CS[d] for d in data + [(poly >> 5 * (5 - i)) & 31 for i in range(6)])

# ----------------------------------------------------------------------------- taproot


def tapleaf_hash(script: bytes) -> bytes:
    return secp.tagged_hash("TapLeaf", bytes([0xC0]) + write_varint(len(script)) + script)


def taproot_output(internal_x: int, merkle_root: bytes):
    P = secp.lift_x(internal_x)
    t = int.from_bytes(secp.tagged_hash("TapTweak", internal_x.to_bytes(32, "big") + merkle_root), "big")
    Q = secp._add(P, secp.point_mul(secp.G, t))
    return Q


def commit_spk_and_control(leaf: bytes, internal_x: int = NUMS_X):
    Q = taproot_output(internal_x, tapleaf_hash(leaf))
    spk = b"\x51\x20" + Q[0].to_bytes(32, "big")
    control = bytes([0xC0 | (Q[1] & 1)]) + internal_x.to_bytes(32, "big")
    return spk, control

# ----------------------------------------------------------------------------- transactions


def ser_tx(version, vins, vouts, locktime, witnesses=None):
    """vins: [(txid_display_hex, vout, sequence)], vouts: [(value_sat, spk bytes)]."""
    b = struct.pack("<i", version)
    if witnesses is not None:
        b += b"\x00\x01"
    b += write_varint(len(vins))
    for txid, n, seq in vins:
        b += bytes.fromhex(txid)[::-1] + struct.pack("<I", n) + b"\x00" + struct.pack("<I", seq)
    b += write_varint(len(vouts))
    for v, spk in vouts:
        b += struct.pack("<q", v) + write_varint(len(spk)) + spk
    if witnesses is not None:
        for w in witnesses:
            b += write_varint(len(w)) + b"".join(write_varint(len(x)) + x for x in w)
    return b + struct.pack("<I", locktime)


def txid_of(raw_nowit: bytes) -> str:
    return hashlib.sha256(hashlib.sha256(raw_nowit).digest()).digest()[::-1].hex()


def parse_tx(raw: bytes) -> dict:
    """Decode a serialized transaction (with or without witness)."""
    version = struct.unpack_from("<i", raw, 0)[0]
    off = 4
    segwit = raw[4:6] == b"\x00\x01"
    if segwit:
        off = 6
    n, off = read_varint(raw, off)
    vins = []
    for _ in range(n):
        txid = raw[off:off + 32][::-1].hex()
        vout = struct.unpack_from("<I", raw, off + 32)[0]
        sl, off = read_varint(raw, off + 36)
        vins.append((txid, vout, struct.unpack_from("<I", raw, off + sl)[0]))
        off += sl + 4
    n, off = read_varint(raw, off)
    vouts = []
    for _ in range(n):
        value = struct.unpack_from("<q", raw, off)[0]
        sl, off = read_varint(raw, off + 8)
        vouts.append((value, raw[off:off + sl]))
        off += sl
    witnesses = []
    if segwit:
        for _ in vins:
            items, off = read_varint(raw, off)
            w = []
            for _ in range(items):
                ln, off = read_varint(raw, off)
                w.append(raw[off:off + ln])
                off += ln
            witnesses.append(w)
    locktime = struct.unpack_from("<I", raw, off)[0]
    stripped = ser_tx(version, vins, vouts, locktime)
    return {"version": version, "vins": vins, "vouts": vouts, "locktime": locktime, "witnesses": witnesses,
            "txid": txid_of(stripped), "weight": 3 * len(stripped) + len(raw)}


def sighash_taproot(version, vins, vouts, locktime, spent, idx, hash_type=0, leaf=None, annex=None):
    """BIP341 signature message; spent = [(value_sat, spk)] for every input; leaf = tapscript (ext_flag 1)."""
    sha = lambda b: hashlib.sha256(b).digest()
    m = bytes([hash_type]) + struct.pack("<iI", version, locktime)
    if not (hash_type & 0x80):
        m += sha(b"".join(bytes.fromhex(t)[::-1] + struct.pack("<I", n) for t, n, _ in vins))
        m += sha(b"".join(struct.pack("<q", v) for v, _ in spent))
        m += sha(b"".join(write_varint(len(s)) + s for _, s in spent))
        m += sha(b"".join(struct.pack("<I", q) for _, _, q in vins))
    if hash_type & 3 not in (2, 3):
        m += sha(b"".join(struct.pack("<q", v) + write_varint(len(s)) + s for v, s in vouts))
    ext_flag = 1 if leaf is not None else 0
    m += bytes([ext_flag * 2 + (1 if annex is not None else 0)])
    if hash_type & 0x80:
        raise NotImplementedError("ANYONECANPAY not needed")
    m += struct.pack("<I", idx)
    if annex is not None:
        m += sha(write_varint(len(annex)) + annex)
    if hash_type & 3 == 3:
        raise NotImplementedError("SINGLE not needed")
    if leaf is not None:
        m += tapleaf_hash(leaf) + b"\x00" + b"\xff\xff\xff\xff"
    return secp.tagged_hash("TapSighash", b"\x00" + m), m


class Publisher:
    """Publication of a raw PBIT payload: a commit output funded by the chain object, a reveal signed here."""

    def __init__(self, chain, seckey: int):
        self.chain = chain
        self.k = seckey
        self.xonly = secp.xonly(secp.point_mul(secp.G, seckey))

    def commit(self, payload: bytes, amount_sat=20000, leaf_override: bytes = None):
        leaf = leaf_override if leaf_override is not None else build_envelope_script(self.xonly, payload)
        # The internal key is the signing key (spec §7.2), so an unrevealed commit can be swept by key path.
        spk, control = commit_spk_and_control(leaf, int.from_bytes(self.xonly, "big"))
        txid, n = self.chain.fund(spk, amount_sat)
        return {"txid": txid, "vout": n, "value": amount_sat, "spk": spk, "leaf": leaf, "control": control}

    def reveal(self, c, feerate=2.0, annex: bytes = None):
        return self.reveal_multi([c], feerate, annex)

    def reveal_multi(self, cs, feerate=2.0, annex: bytes = None):
        """One reveal spending several commits: one envelope per input. Returns (raw hex, txid, fee, vsize)."""
        dest_spk = self.chain.dest_spk()
        vins = [(c["txid"], c["vout"], 0xFFFFFFFD) for c in cs]
        spent = [(c["value"], c["spk"]) for c in cs]
        wit = sum(1 + 65 + len(write_varint(len(c["leaf"]))) + len(c["leaf"]) + 34 for c in cs)
        wit += len(cs) * (len(annex) + 1) if annex else 0
        base = 4 + 1 + 41 * len(cs) + 1 + 8 + 1 + len(dest_spk) + 4
        vsize = -(-(base * 4 + 2 + wit) // 4)
        fee = int(-(-vsize * feerate // 1))
        vouts = [(sum(c["value"] for c in cs) - fee, dest_spk)]
        ws = []
        for i, c in enumerate(cs):
            sh, _ = sighash_taproot(2, vins, vouts, 0, spent, i, 0, leaf=c["leaf"], annex=annex)
            ws.append([secp.schnorr_sign(sh, self.k), c["leaf"], c["control"]] + ([annex] if annex else []))
        raw = ser_tx(2, vins, vouts, 0, ws)
        return raw.hex(), txid_of(ser_tx(2, vins, vouts, 0)), fee, vsize


def p2wsh_carrier(chain, template: bytes, amount_sat=20000, feerate=2.0):
    """A P2WSH input whose second-to-last witness element is a PBIT envelope template (witnessScript
    OP_DROP OP_1). Third parties can replace that element: spec §7.1 says readers never read it.
    Non-standard (witness item > 80 bytes): it is mined directly. Returns (raw hex, txid)."""
    ws = b"\x75\x51"
    spk = b"\x00\x20" + hashlib.sha256(ws).digest()
    txid, n = chain.fund(spk, amount_sat)
    dest = chain.dest_spk()
    vins = [(txid, n, 0xFFFFFFFD)]
    vsize = -(-((4 + 1 + 41 + 1 + 8 + 1 + len(dest) + 4) * 4 + 2 + 1 + 3 + len(template) + 1 + len(ws)) // 4)
    fee = int(-(-vsize * feerate // 1))
    vouts = [(amount_sat - fee, dest)]
    raw = ser_tx(2, vins, vouts, 0, [[template, ws]])
    return raw.hex(), txid_of(ser_tx(2, vins, vouts, 0))


def ord_envelope_script(xonly_key: bytes, content_type: str, body: bytes) -> bytes:
    """A tapscript with one ord inscription, in the form ord itself writes (test inscriptions for T21)."""
    def push(d):
        n = len(d)
        if n <= 75:
            return bytes([n]) + d
        if n <= 255:
            return b"\x4c" + bytes([n]) + d
        return b"\x4d" + n.to_bytes(2, "little") + d
    s = b"\x20" + xonly_key + b"\xac\x00\x63" + push(b"ord") + push(b"\x01") + push(content_type.encode()) + b"\x00"
    for k in range(0, len(body), 520):
        s += push(body[k:k + 520])
    return s + b"\x68"
