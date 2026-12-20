"""Public parameters of the inner-product argument (halo2_proofs `Params::new(k)`), derived here.

The 2^k generators G_i, and the points W and U, come from hash-to-curve on Vesta with the domain
"Halo2-Parameters": G_i from the 5-byte message 0x00 || u32_le(i), W from 0x01, U from 0x02. Nobody
knows a discrete-log relation between them; a reader that loaded such points from a file written
by someone else would lose soundness. So this module computes them, and never imports points.

The instance commitment needs the Lagrange-basis generators of the rows that carry public inputs:
L_i = (1/n) * sum_j omega^(-i j) * G_j.

Deriving everything takes a few seconds, so the result is cached in a file that git ignores. The
cache is trusted only if its SHA256 equals the digest pinned below, which is the digest of what this
module itself computes (acceptance/tests/test_halo2.py recomputes it from scratch).
"""
import hashlib
import os

from . import pasta
from .pasta import P

DOMAIN = "Halo2-Parameters"
_MAGIC = b"PBIT-F halo2 params v1\x00"
_CACHE_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".cache")

# (k, rows) -> SHA256 of serialize(derive(k, rows)).
PINNED_DIGEST = {
    (11, 10): "e8176146bb85de6f8b20a0318484246b2cf4d46d8cce9b8568e7b64880548d82",
}


class Params:
    def __init__(self, k, g, w, u, g_lagrange):
        self.k = k
        self.n = 1 << k
        self.g = g
        self.w = w
        self.u = u
        self.g_lagrange = g_lagrange


def derive(k: int, rows: int) -> Params:
    if not 0 < k < 32 or not 0 <= rows <= 1 << k:
        raise ValueError("bad parameters")
    n = 1 << k
    g = [pasta.hash_to_curve(DOMAIN, b"\x00" + i.to_bytes(4, "little")) for i in range(n)]
    w = pasta.hash_to_curve(DOMAIN, b"\x01")
    u = pasta.hash_to_curve(DOMAIN, b"\x02")
    if any(pt is None for pt in g) or w is None or u is None:
        raise ArithmeticError("a generator is the point at infinity")
    return Params(k, g, w, u, [lagrange_generator(g, k, i) for i in range(rows)])


def lagrange_generator(g, k: int, i: int):
    """L_i = (1/n) * sum_j omega^(-i j) * G_j: the commitment to the i-th Lagrange basis polynomial."""
    n = 1 << k
    step = pow(pasta.domain_generator(k), -i, P)
    scalars = []
    s = pow(n, -1, P)
    for _ in range(n):
        scalars.append(s)
        s = s * step % P
    return pasta.msm(scalars, g)


def serialize(p: Params) -> bytes:
    out = bytearray(_MAGIC)
    out += p.k.to_bytes(4, "little") + len(p.g_lagrange).to_bytes(4, "little")
    for x, y in p.g + [p.w, p.u] + p.g_lagrange:
        out += x.to_bytes(32, "little") + y.to_bytes(32, "little")
    return bytes(out)


def _deserialize(data: bytes, k: int, rows: int) -> Params:
    n = 1 << k
    head = len(_MAGIC) + 8
    pts = [(int.from_bytes(data[o:o + 32], "little"), int.from_bytes(data[o + 32:o + 64], "little"))
           for o in range(head, len(data), 64)]
    return Params(k, pts[:n], pts[n], pts[n + 1], pts[n + 2:n + 2 + rows])


def _cache_path(k: int, rows: int) -> str:
    return os.path.join(_CACHE_DIR, "halo2-params-k%d-r%d.bin" % (k, rows))


def load(k: int = 11, rows: int = 10, use_cache: bool = True) -> Params:
    """Parameters for 2^k rows and `rows` public-input rows. The cache is used only for a pinned
    (k, rows) and only if its digest matches; otherwise everything is recomputed."""
    pin = PINNED_DIGEST.get((k, rows))
    path = _cache_path(k, rows)
    if use_cache and pin is not None:
        try:
            with open(path, "rb") as f:
                data = f.read()
        except OSError:
            data = b""
        if hashlib.sha256(data).hexdigest() == pin:
            return _deserialize(data, k, rows)
    params = derive(k, rows)
    data = serialize(params)
    if pin is not None and hashlib.sha256(data).hexdigest() != pin:
        raise RuntimeError("derived parameters do not match the pinned digest")
    if use_cache and pin is not None:
        try:
            os.makedirs(_CACHE_DIR, exist_ok=True)
            tmp = path + ".tmp%d" % os.getpid()
            with open(tmp, "wb") as f:
                f.write(data)
            os.replace(tmp, path)
        except OSError:
            pass
    return params
