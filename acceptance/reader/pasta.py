"""Pasta arithmetic for the Halo 2 reader (spec PBIT-v0 §1, §5 Δ12). Python 3.9 stdlib only.

Two prime fields and the Vesta curve:
  P  base field of Pallas = scalar field of Vesta (the field `F` of the spec);
  Q  base field of Vesta  = scalar field of Pallas;
  Vesta: y^2 = x^3 + 5 over F_Q, prime order P.

Encodings are those of `pasta_curves`: a scalar is 32 bytes little-endian and must be < P; a point is
the x coordinate (32 bytes little-endian, < Q) with the parity of y in the top bit; 32 zero bytes
are the point at infinity. Every decoder rejects non-canonical input and never reduces.

Hash-to-curve is the "simplified SWU" map to iso-Vesta followed by the degree-3 isogeny, with
BLAKE2b expand_message_xmd, as in the Zcash protocol specification §5.4.9.8.
"""
import hashlib

P = 0x40000000000000000000000000000000224698FC094CF91B992D30ED00000001
Q = 0x40000000000000000000000000000000224698FC0994A8DD8C46EB2100000001
TWO_ADICITY = 32
MULTIPLICATIVE_GENERATOR = 5
VESTA_B = 5

# 2^32-th root of unity and the generator of the odd-order subgroup, for each field.
ROOT_OF_UNITY = {m: pow(MULTIPLICATIVE_GENERATOR, (m - 1) >> TWO_ADICITY, m) for m in (P, Q)}
DELTA = {m: pow(MULTIPLICATIVE_GENERATOR, 1 << TWO_ADICITY, m) for m in (P, Q)}

ISO_VESTA_A = 0x267F9B2EE592271A81639C4D96F787739673928C7D01B212C515AD7242EAA6B1
ISO_VESTA_B = 1265
SWU_Z = Q - 13
# Coefficients of the isogeny iso-Vesta -> Vesta (Zcash protocol specification, §5.4.9.8).
ISOGENY = (
    0x38E38E38E38E38E38E38E38E38E38E390205DD51CFA0961A43CD42C800000001,
    0x1D935247B4473D17ACECF10F5F7C09A2216B8861EC72BD5D8B95C6AAF703BCC5,
    0x18760C7F7A9AD20DED7EE4A9CDF78F8FD59D03D23B39CB11AEAC67BBEB586A3D,
    0x31C71C71C71C71C71C71C71C71C71C71E1C521A795AC8356FB539A6F0000002B,
    0x0A2DE485568125D51454798A5B5C56B2A3AD678129B604D3B7284F7EAF21A2E9,
    0x14735171EE5427780C621DE8B91C242A30CD6D53DF49D235F169C187D2533465,
    0x12F684BDA12F684BDA12F684BDA12F685601F4709A8ADCB36BEF1642AAAAAAAB,
    0x2EC9A923DA239E8BD6767887AFBE04D121D910AEFB03B31D8BEE58E5FB81DE63,
    0x19B0D87E16E2578866D1466E9DE10E6497A3CA5C24E9EA634986913AB4443034,
    0x1ED097B425ED097B425ED097B425ED098BC32D36FB21A6A38F64842C55555533,
    0x2F44D6C801C1B8BF9E7EB64F890A820C06A767BFC35B5BAC58DFECCE86B2745E,
    0x3D59F455CAFC7668252659BA2B546C7E926847FB9DDD76A1D43D449776F99D2F,
    0x40000000000000000000000000000000224698FC0994A8DD8C46EB20FFFFFDE5,
)


class DecodeError(ValueError):
    """Non-canonical or invalid encoding of a scalar or a point."""


# --------------------------------------------------------------------------- fields


def decode_scalar(b: bytes) -> int:
    """32 bytes little-endian -> element of F_P; rejects integers >= P."""
    if len(b) != 32:
        raise DecodeError("scalar: need 32 bytes")
    v = int.from_bytes(b, "little")
    if v >= P:
        raise DecodeError("scalar: non-canonical (>= p)")
    return v


def domain_generator(k: int) -> int:
    """omega: the generator of the 2^k-th roots of unity of F_P that halo2 uses for 2^k rows."""
    return pow(ROOT_OF_UNITY[P], 1 << (TWO_ADICITY - k), P)


def from_uniform_bytes(b: bytes, modulus: int) -> int:
    """64 bytes little-endian reduced mod the field (ff::FromUniformBytes)."""
    if len(b) != 64:
        raise ValueError("need 64 bytes")
    return int.from_bytes(b, "little") % modulus


def sqrt(a: int, m: int):
    """A square root of a in F_m (Tonelli-Shanks, 2-adicity 32), or None if a is not a square."""
    a %= m
    if a == 0:
        return 0
    t = (m - 1) >> TWO_ADICITY
    w = pow(a, (t - 1) >> 1, m)
    x = a * w % m
    b = x * w % m
    z = ROOT_OF_UNITY[m]
    v = TWO_ADICITY
    while b != 1:
        k, c = 0, b
        while c != 1:
            c = c * c % m
            k += 1
            if k == v:
                return None
        w = pow(z, 1 << (v - k - 1), m)
        z = w * w % m
        x = x * w % m
        b = b * z % m
        v = k
    return x


def batch_inverse(values, m: int):
    """Inverses of nonzero field elements with one modular inversion."""
    n = len(values)
    prefix = [1] * n
    acc = 1
    for i in range(n):
        prefix[i] = acc
        acc = acc * values[i] % m
    if acc == 0:
        raise ZeroDivisionError("batch inverse of zero")
    inv = pow(acc, -1, m)
    out = [0] * n
    for i in range(n - 1, -1, -1):
        out[i] = inv * prefix[i] % m
        inv = inv * values[i] % m
    return out


# --------------------------------------------------------------------------- Vesta, affine
# A point is a tuple (x, y); the point at infinity is None.


def is_on_curve(pt) -> bool:
    if pt is None:
        return True
    x, y = pt
    return 0 <= x < Q and 0 <= y < Q and (y * y - x * x * x - VESTA_B) % Q == 0


def decode_point(b: bytes):
    """32 bytes -> affine Vesta point, or None for the encoding of the point at infinity."""
    if len(b) != 32:
        raise DecodeError("point: need 32 bytes")
    v = int.from_bytes(b, "little")
    sign = v >> 255
    x = v & ((1 << 255) - 1)
    if x >= Q:
        raise DecodeError("point: non-canonical x (>= q)")
    if x == 0 and sign == 0:
        return None
    y = sqrt((x * x * x + VESTA_B) % Q, Q)
    if y is None or y == 0:
        raise DecodeError("point: x is not on the curve")
    if (y & 1) != sign:
        y = Q - y
    return (x, y)


def encode_point(pt) -> bytes:
    if pt is None:
        return bytes(32)
    x, y = pt
    return (x | ((y & 1) << 255)).to_bytes(32, "little")


def neg(pt):
    if pt is None:
        return None
    return (pt[0], (Q - pt[1]) % Q)


def add(p1, p2, a: int = 0):
    """Affine addition on y^2 = x^3 + a x + b over F_Q (Vesta has a = 0)."""
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2:
        if (y1 + y2) % Q == 0:
            return None
        lam = (3 * x1 * x1 + a) * pow(2 * y1, -1, Q) % Q
    else:
        lam = (y2 - y1) * pow(x2 - x1, -1, Q) % Q
    x3 = (lam * lam - x1 - x2) % Q
    return (x3, (lam * (x1 - x3) - y1) % Q)


def mul(k: int, pt):
    """Scalar multiplication (double-and-add); for tests and small uses."""
    k %= P
    acc = None
    for bit in bin(k)[2:] if k else "":
        acc = add(acc, acc)
        if bit == "1":
            acc = add(acc, pt)
    return acc


# --------------------------------------------------------------------------- Vesta, Jacobian
# (X, Y, Z) with x = X/Z^2, y = Y/Z^3; Z = 0 is the point at infinity.

J_IDENTITY = (1, 1, 0)


def j_double(p):
    X, Y, Z = p
    if Z == 0:
        return p
    A = X * X % Q
    B = Y * Y % Q
    C = B * B % Q
    t = X + B
    D = 2 * (t * t - A - C) % Q
    E = 3 * A
    X3 = (E * E - 2 * D) % Q
    return (X3, (E * (D - X3) - 8 * C) % Q, 2 * Y * Z % Q)


def j_add_affine(p, a):
    """Jacobian + affine (a is (x, y), never None)."""
    X1, Y1, Z1 = p
    x2, y2 = a
    if Z1 == 0:
        return (x2, y2, 1)
    ZZ = Z1 * Z1 % Q
    H = (x2 * ZZ - X1) % Q
    r = (y2 * Z1 * ZZ - Y1) % Q
    if H == 0:
        return j_double(p) if r == 0 else J_IDENTITY
    HH = H * H % Q
    HHH = H * HH % Q
    V = X1 * HH % Q
    X3 = (r * r - HHH - 2 * V) % Q
    return (X3, (r * (V - X3) - Y1 * HHH) % Q, Z1 * H % Q)


def j_add(p, s):
    X1, Y1, Z1 = p
    X2, Y2, Z2 = s
    if Z1 == 0:
        return s
    if Z2 == 0:
        return p
    Z1Z1 = Z1 * Z1 % Q
    Z2Z2 = Z2 * Z2 % Q
    U1 = X1 * Z2Z2 % Q
    S1 = Y1 * Z2 * Z2Z2 % Q
    H = (X2 * Z1Z1 - U1) % Q
    r = (Y2 * Z1 * Z1Z1 - S1) % Q
    if H == 0:
        return j_double(p) if r == 0 else J_IDENTITY
    HH = H * H % Q
    HHH = H * HH % Q
    V = U1 * HH % Q
    X3 = (r * r - HHH - 2 * V) % Q
    return (X3, (r * (V - X3) - S1 * HHH) % Q, Z1 * Z2 * H % Q)


def j_to_affine(p):
    X, Y, Z = p
    if Z == 0:
        return None
    zi = pow(Z, -1, Q)
    zi2 = zi * zi % Q
    return (X * zi2 % Q, Y * zi2 * zi % Q)


# --------------------------------------------------------------------------- multi-scalar multiplication

def _sum_groups(groups):
    """Sum of each list of affine points. Additions of all groups are batched: one inversion per
    round of pairwise additions. Returns one affine point (or None) per group."""
    work = groups
    while True:
        x1s, y1s, x2s, y2s, dens = [], [], [], [], []
        slots = []
        nxt = []
        for gi, g in enumerate(work):
            m = len(g)
            if m < 2:
                nxt.append(g)
                continue
            keep = [g[m - 1]] if m & 1 else []
            for i in range(0, m - 1, 2):
                a = g[i]
                b = g[i + 1]
                if a is None:
                    if b is not None:
                        keep.append(b)
                elif b is None:
                    keep.append(a)
                elif a[0] == b[0]:
                    s = add(a, b)
                    if s is not None:
                        keep.append(s)
                else:
                    x1s.append(a[0])
                    y1s.append(a[1])
                    x2s.append(b[0])
                    y2s.append(b[1])
                    dens.append(b[0] - a[0])
                    slots.append(gi)
            nxt.append(keep)
        if not dens:
            if all(len(g) < 2 for g in nxt):
                return [g[0] if g else None for g in nxt]
            work = nxt
            continue
        invs = batch_inverse(dens, Q)
        for gi, x1, y1, x2, y2, iv in zip(slots, x1s, y1s, x2s, y2s, invs):
            lam = (y2 - y1) * iv % Q
            x3 = (lam * lam - x1 - x2) % Q
            nxt[gi].append((x3, (lam * (x1 - x3) - y1) % Q))
        work = nxt


def _window_bits(n: int) -> int:
    if n < 8:
        return 3
    if n < 64:
        return 4
    if n < 400:
        return 6
    return 8


def msm(scalars, points):
    """sum_i scalars[i] * points[i] over Vesta; scalars are reduced mod P; returns an affine point or
    None. Bucket method with signed digits; bucket sums use batched affine additions."""
    terms = [(s % P, pt) for s, pt in zip(scalars, points) if pt is not None]
    terms = [(s, pt) for s, pt in terms if s]
    if not terms:
        return None
    c = _window_bits(len(terms))
    half = 1 << (c - 1)
    full = 1 << c
    mask = full - 1
    windows = (P.bit_length() + c) // c + 1
    groups = [[] for _ in range(windows * half)]
    for s, (x, y) in terms:
        ny = Q - y
        w = 0
        while s:
            d = s & mask
            s >>= c
            if d > half:
                d -= full
                s += 1
            if d > 0:
                groups[w * half + d - 1].append((x, y))
            elif d < 0:
                groups[w * half - d - 1].append((x, ny))
            w += 1
    sums = _sum_groups(groups)
    acc = J_IDENTITY
    for w in range(windows - 1, -1, -1):
        for _ in range(c):
            acc = j_double(acc)
        running = J_IDENTITY
        total = J_IDENTITY
        base = w * half
        for d in range(half - 1, -1, -1):
            b = sums[base + d]
            if b is not None:
                running = j_add_affine(running, b)
            if running[2]:
                total = j_add(total, running)
        acc = j_add(acc, total)
    return j_to_affine(acc)


# --------------------------------------------------------------------------- hash to curve (Vesta)


def _iso_gx(x: int) -> int:
    return ((x * x + ISO_VESTA_A) * x + ISO_VESTA_B) % Q


def _map_to_iso_vesta(u: int):
    """Simplified SWU map of a field element to a point of iso-Vesta."""
    zu2 = SWU_Z * u * u % Q
    ta = (zu2 * zu2 + zu2) % Q
    num = ISO_VESTA_B * (ta + 1) % Q
    div = ISO_VESTA_A * ((Q - ta) if ta else SWU_Z) % Q
    x = num * pow(div, -1, Q) % Q
    y = sqrt(_iso_gx(x), Q)
    if y is None:
        x = zu2 * x % Q
        y = sqrt(_iso_gx(x), Q)
        if y is None:
            raise ArithmeticError("simplified SWU: neither candidate is on the curve")
    if (y & 1) != (u & 1):
        y = Q - y
    return (x, y)


def _isogeny(pt):
    """Degree-3 isogeny iso-Vesta -> Vesta; the kernel maps to the point at infinity."""
    if pt is None:
        return None
    x, y = pt
    c = ISOGENY
    num_x = (((c[0] * x + c[1]) * x + c[2]) * x + c[3]) % Q
    div_x = ((x + c[4]) * x + c[5]) % Q
    num_y = (((c[6] * x + c[7]) * x + c[8]) * x + c[9]) * y % Q
    div_y = (((x + c[10]) * x + c[11]) * x + c[12]) % Q
    if div_x == 0 or div_y == 0:
        return None
    return (num_x * pow(div_x, -1, Q) % Q, num_y * pow(div_y, -1, Q) % Q)


def hash_to_field(domain_prefix: str, message: bytes):
    """Two elements of F_Q from expand_message_xmd with BLAKE2b-512 (curve id "vesta")."""
    curve_id = "vesta"
    dst = domain_prefix.encode() + b"-" + curve_id.encode() + b"_XMD:BLAKE2b_SSWU_RO_"
    dst += bytes([22 + len(curve_id) + len(domain_prefix)])
    b0 = hashlib.blake2b(bytes(128) + message + bytes([0, 128, 0]) + dst, digest_size=64).digest()
    b1 = hashlib.blake2b(b0 + b"\x01" + dst, digest_size=64).digest()
    b2 = hashlib.blake2b(bytes(l ^ r for l, r in zip(b0, b1)) + b"\x02" + dst, digest_size=64).digest()
    return [int.from_bytes(b, "big") % Q for b in (b1, b2)]


def hash_to_curve(domain_prefix: str, message: bytes):
    u0, u1 = hash_to_field(domain_prefix, message)
    r = add(_map_to_iso_vesta(u0), _map_to_iso_vesta(u1), ISO_VESTA_A)
    return _isogeny(r)
