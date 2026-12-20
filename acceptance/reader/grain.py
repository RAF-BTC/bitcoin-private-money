"""Independent regeneration of the Poseidon parameters (spec PBIT-v0 §2.1, open obligation §1.2 / §11.2).

Written from the reference script of the Poseidon authors (generate_params_poseidon.sage, archived in
acceptance/params/ with its SHA256), NOT from the Rust code. Python 3.9 stdlib only.

Contents:
  * GrainLFSR             - the 80-bit Grain self-shrinking generator of the reference script;
  * round_constants       - (R_F + R_P) * t constants, rejection sampling of n-bit MSB-first integers;
  * mds_first_candidate   - the first Cauchy matrix drawn from the LFSR (what ark-crypto-primitives
                            find_poseidon_ark_and_mds(.., skip_matrices=0) returns, per spec §2.1);
  * mds_reference         - the reference procedure: redraw until distinct x/y, x_i + y_j != 0 and
                            algorithms 1-3 (infinitely-long subspace trails) all pass;
  * algorithm_1/2/3       - the three MDS security tests of the reference script, over F_p;
  * round_numbers         - the reference round-number search (with the eprint 2023/537 addition and
                            the security margin), to compare with the R_F/R_P fixed by the spec;
  * p128pow5t3_pallas     - the instance of spec DRAFT 0.12 (Δ12): width 3 over the Pallas base field,
                            the constants of Zcash Orchard and of halo2_poseidon 0.2.1.

Every function takes the field modulus `p`; the default is the BLS12-381 scalar field of the drafts
up to 0.11.
"""
import math

from .field import R
from .pasta import P as PALLAS_P

# --------------------------------------------------------------------------- Grain LFSR


class GrainLFSR:
    def __init__(self, field: int, sbox: int, n: int, t: int, r_f: int, r_p: int):
        bits = (format(field, "02b") + format(sbox, "04b") + format(n, "012b") + format(t, "012b")
                + format(r_f, "010b") + format(r_p, "010b"))
        self.s = [int(c) for c in bits] + [1] * 30
        assert len(self.s) == 80
        self.h = 0  # circular buffer head: logical bit i is s[(h + i) % 80]
        for _ in range(160):
            self._step()

    def _step(self) -> int:
        s, h = self.s, self.h
        nb = s[(h + 62) % 80] ^ s[(h + 51) % 80] ^ s[(h + 38) % 80] ^ s[(h + 23) % 80] ^ s[(h + 13) % 80] ^ s[h]
        s[h] = nb            # pop(0) + append(nb) on a circular buffer
        self.h = (h + 1) % 80
        return nb

    def bit(self) -> int:
        """Self-shrinking: take bit pairs (b1, b2); output b2 iff b1 == 1."""
        b = self._step()
        while b == 0:
            self._step()
            b = self._step()
        return self._step()

    def random_bits(self, num_bits: int) -> int:
        v = 0
        for _ in range(num_bits):  # first generated bit is the most significant one
            v = (v << 1) | self.bit()
        return v


def round_constants(lfsr: GrainLFSR, n: int, t: int, r_f: int, r_p: int, p: int = R):
    out = []
    for _ in range((r_f + r_p) * t):
        x = lfsr.random_bits(n)
        while x >= p:
            x = lfsr.random_bits(n)
        out.append(x)
    return out


def _cauchy(xs, ys, p=R):
    return [[pow((xi + yj) % p, p - 2, p) for yj in ys] for xi in xs]


def mds_first_candidate(lfsr: GrainLFSR, n: int, t: int, p: int = R):
    """First 2t draws reduced mod p, xs = first t, ys = next t, M[i][j] = 1/(x_i + y_j). No checks."""
    vals = [lfsr.random_bits(n) % p for _ in range(2 * t)]
    xs, ys = vals[:t], vals[t:]
    checks = {
        "distinct": len(set(vals)) == len(vals),
        "no_zero_sum": all((xi + yj) % p != 0 for xi in xs for yj in ys),
    }
    if not checks["no_zero_sum"]:
        return None, xs, ys, checks
    return _cauchy(xs, ys, p), xs, ys, checks


def mds_reference(lfsr: GrainLFSR, n: int, t: int, p: int = R, max_tries: int = 50):
    """Reference generate_matrix(): redraw until create_mds_p accepts AND algorithms 1-3 pass.
    Returns (matrix, number_of_candidates_drawn, results_of_the_accepted_one)."""
    tries = 0
    while tries < max_tries:
        # create_mds_p: redraw the whole 2t list while it has duplicates; restart if some x_i + y_j == 0
        while True:
            vals = [lfsr.random_bits(n) % p for _ in range(2 * t)]
            while len(set(vals)) != len(vals):
                vals = [lfsr.random_bits(n) % p for _ in range(2 * t)]
            xs, ys = vals[:t], vals[t:]
            if all((xi + yj) % p != 0 for xi in xs for yj in ys):
                break
        tries += 1
        m = _cauchy(xs, ys, p)
        res = (algorithm_1(m, t, p), algorithm_2(m, t, p), algorithm_3(m, t, p))
        if all(r[0] for r in res):
            return m, tries, res
    raise RuntimeError("no secure MDS matrix found")

# --------------------------------------------------------------------------- linear algebra over F_p


def mat_mul(a, b, p=R):
    n, k, m = len(a), len(b), len(b[0])
    return [[sum(a[i][l] * b[l][j] for l in range(k)) % p for j in range(m)] for i in range(n)]


def mat_vec(a, v, p=R):
    return [sum(a[i][j] * v[j] for j in range(len(v))) % p for i in range(len(a))]


def mat_pow(a, e, p=R):
    n = len(a)
    res = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    base = [row[:] for row in a]
    while e:
        if e & 1:
            res = mat_mul(res, base, p)
        base = mat_mul(base, base, p)
        e >>= 1
    return res


def rref(rows, p=R):
    """Reduced row echelon form; returns (rows, pivot_columns)."""
    m = [list(r) for r in rows if any(x % p for x in r)]
    m = [[x % p for x in r] for r in m]
    if not m:
        return [], []
    ncols = len(m[0])
    piv = []
    r = 0
    for c in range(ncols):
        pr = next((i for i in range(r, len(m)) if m[i][c]), None)
        if pr is None:
            continue
        m[r], m[pr] = m[pr], m[r]
        iv = pow(m[r][c], p - 2, p)
        m[r] = [(x * iv) % p for x in m[r]]
        for i in range(len(m)):
            if i != r and m[i][c]:
                f = m[i][c]
                m[i] = [(x - f * y) % p for x, y in zip(m[i], m[r])]
        piv.append(c)
        r += 1
        if r == len(m):
            break
    return m[:r], piv


def right_kernel(a, ncols, p=R):
    """Basis of {v : a v = 0}."""
    rows, piv = rref(a, p) if a else ([], [])
    free = [c for c in range(ncols) if c not in piv]
    basis = []
    for f in free:
        v = [0] * ncols
        v[f] = 1
        for r, c in zip(rows, piv):
            v[c] = (-r[f]) % p
        basis.append(v)
    return basis


class Subspace:
    """Subspace of F_p^t stored as an RREF basis (rows)."""

    def __init__(self, vectors, t, p=R):
        self.t, self.p = t, p
        self.basis, _ = rref([list(v) for v in vectors], p) if vectors else ([], [])

    @property
    def dim(self):
        return len(self.basis)

    def __eq__(self, other):
        return self.dim == other.dim and Subspace(self.basis + other.basis, self.t, self.p).dim == self.dim

    def intersection(self, other):
        if self.dim == 0 or other.dim == 0:
            return Subspace([], self.t, self.p)
        k1 = self.dim
        # columns: basis vectors of self, then minus basis vectors of other
        cols = self.basis + [[(-x) % self.p for x in v] for v in other.basis]
        mat = [[cols[c][i] for c in range(len(cols))] for i in range(self.t)]
        ker = right_kernel(mat, len(cols), self.p)
        vecs = []
        for kv in ker:
            vecs.append([sum(kv[i] * self.basis[i][j] for i in range(k1)) % self.p for j in range(self.t)])
        return Subspace(vecs, self.t, self.p)

    def times(self, m):
        return Subspace([mat_vec(m, v, self.p) for v in self.basis], self.t, self.p)


def unit(i, t):
    v = [0] * t
    v[i] = 1
    return v

# --------------------------------------------------------------------------- polynomials over F_p (low -> high)


def p_trim(a):
    while a and a[-1] == 0:
        a.pop()
    return a


def p_mod(a, m, p=R):
    a = p_trim([x % p for x in a])
    m = p_trim([x % p for x in m])
    inv_lead = pow(m[-1], p - 2, p)
    while len(a) >= len(m):
        f = (a[-1] * inv_lead) % p
        s = len(a) - len(m)
        for i, c in enumerate(m):
            a[s + i] = (a[s + i] - f * c) % p
        p_trim(a)
    return a


def p_mul(a, b, p=R):
    if not a or not b:
        return []
    out = [0] * (len(a) + len(b) - 1)
    for i, x in enumerate(a):
        for j, y in enumerate(b):
            out[i + j] = (out[i + j] + x * y) % p
    return p_trim(out)


def p_sub(a, b, p=R):
    n = max(len(a), len(b))
    return p_trim([((a[i] if i < len(a) else 0) - (b[i] if i < len(b) else 0)) % p for i in range(n)])


def p_powmod(base, e, m, p=R):
    res = [1]
    base = p_mod(base, m, p)
    while e:
        if e & 1:
            res = p_mod(p_mul(res, base, p), m, p)
        base = p_mod(p_mul(base, base, p), m, p)
        e >>= 1
    return res


def p_gcd(a, b, p=R):
    a, b = p_trim(list(a)), p_trim(list(b))
    while b:
        a, b = b, p_mod(a, b, p)
    if a:
        iv = pow(a[-1], p - 2, p)
        a = [(x * iv) % p for x in a]
    return a


def char_poly(a, p=R):
    """Faddeev-LeVerrier (p > n). Returns monic coefficients low -> high."""
    n = len(a)
    c = [0] * (n + 1)
    c[n] = 1
    mk = [[0] * n for _ in range(n)]
    ident = [[1 if i == j else 0 for j in range(n)] for i in range(n)]
    for k in range(1, n + 1):
        mk = mat_mul(a, mk, p)
        mk = [[(mk[i][j] + c[n - k + 1] * ident[i][j]) % p for j in range(n)] for i in range(n)]
        amk = mat_mul(a, mk, p)
        tr = sum(amk[i][i] for i in range(n)) % p
        c[n - k] = (-tr * pow(k, p - 2, p)) % p
    return c


def roots_in_field(f, p=R):
    """All roots in F_p of a polynomial (distinct roots), via gcd with x^p - x and equal-degree splitting."""
    f = p_trim([x % p for x in f])
    if len(f) <= 1:
        return []
    xp = p_powmod([0, 1], p, f, p)
    g = p_gcd(f, p_sub(xp, [0, 1], p), p)
    out = []

    def split(h, seed):
        if len(h) <= 1:
            return
        if len(h) == 2:
            out.append((-h[0] * pow(h[1], p - 2, p)) % p)
            return
        a = seed
        while True:
            w = p_powmod([a, 1], (p - 1) // 2, h, p)
            d = p_gcd(h, p_sub(w, [1], p), p)
            if 1 < len(d) < len(h):
                split(d, a + 1)
                q = _p_div_exact(h, d, p)
                split(q, a + 1)
                return
            a += 1

    split(g, 1)
    return sorted(set(out))


def _p_div_exact(a, b, p=R):
    a = list(a)
    out = [0] * (len(a) - len(b) + 1)
    iv = pow(b[-1], p - 2, p)
    while len(a) >= len(b) and a:
        f = (a[-1] * iv) % p
        s = len(a) - len(b)
        out[s] = f
        for i, c in enumerate(b):
            a[s + i] = (a[s + i] - f * c) % p
        p_trim(a)
    return p_trim(out)


def is_irreducible(f, p=R):
    """Rabin test for a monic polynomial of small degree."""
    f = p_trim([x % p for x in f])
    d = len(f) - 1
    if d <= 0:
        return False
    xq = [0, 1]
    for _ in range(d):
        xq = p_powmod(xq, p, f, p)
    if p_sub(xq, [0, 1], p):
        return False
    for q in {q for q in range(2, d + 1) if d % q == 0 and all(q % k for k in range(2, q))}:
        h = [0, 1]
        for _ in range(d // q):
            h = p_powmod(h, p, f, p)
        if len(p_gcd(f, p_sub(h, [0, 1], p), p)) > 1:
            return False
    return True

# --------------------------------------------------------------------------- reference algorithms 1-3 (s = 1)


def _generate_vectorspace(round_num, m_round, t, p=R):
    s = 1
    if round_num == 0:
        return Subspace([unit(i, t) for i in range(t)], t, p)
    if round_num == 1:
        return Subspace([unit(i, t) for i in range(s, t)], t, p)
    rows = [m_round[i][0][s:] for i in range(round_num - 1)]
    ker = right_kernel(rows, t - s, p)
    return Subspace([[0] * s + v for v in ker], t, p)


def algorithm_1(m, t, p=R):
    s = 1
    r = (t - s) // s
    m_round = [mat_pow(m, j + 1, p) for j in range(t + 1)]
    full = Subspace([unit(i, t) for i in range(t)], t, p)
    for i in range(1, r + 1):
        mt = mat_pow(m, i, p)
        e = mt[0][0]
        if all(mt[a][b] == (e if a == b else 0) for a in range(t) for b in range(t)):
            return (False, 1)
        S = _generate_vectorspace(i, m_round, t, p)
        vecs = []
        for lam in roots_in_field(char_poly(mt, p), p):
            eig = Subspace(right_kernel([[(mt[a][b] - (lam if a == b else 0)) % p for b in range(t)] for a in range(t)], t, p), t, p)
            vecs += S.intersection(eig).basis
        IS = Subspace(vecs, t, p)
        if IS.dim >= 1 and not IS == full:
            return (False, 2)
        for j in range(1, i + 1):
            if S == S.times(mat_pow(m, j, p)):
                return (False, 3)
    return (True, 0)


def algorithm_2(m, t, p=R):
    # s = 1, I = {0}: the Krylov space of e_0 under M must reach dimension t
    IS = Subspace([unit(0, t)], t, p)
    v = unit(0, t)
    while True:
        delta = IS.dim
        v = mat_vec(m, v, p)
        IS = Subspace(IS.basis + [v], t, p)
        if IS.dim == t:
            return (True, None)
        if IS.dim <= delta:
            return (False, IS.dim)


def algorithm_3(m, t, p=R):
    for r in range(2, 4 * t + 1):
        if not algorithm_2(mat_pow(m, r, p), t, p)[0]:
            return (False, r)
    return (True, None)


def minimal_poly_irreducible_up_to(m, t, l, p=R):
    """Extra check (not in the reference script): char poly of M^i irreducible (hence = minimal poly,
    maximal degree) for i = 1..l. Reported, not used for acceptance."""
    out = []
    for i in range(1, l + 1):
        out.append(is_irreducible(char_poly(mat_pow(m, i, p), p), p))
    return out

# --------------------------------------------------------------------------- reference round numbers


def _sat_inequiv_alpha(p_bits, field_size, t, r_f, r_p, alpha, m_sec):
    log2p = p_bits
    r_f_1 = 6 if m_sec <= (math.floor(log2p - ((alpha - 1) / 2.0))) * (t + 1) else 10
    log_a_2 = math.log(2) / math.log(alpha)
    r_f_2 = 1 + math.ceil(log_a_2 * min(m_sec, field_size)) + math.ceil(math.log(t) / math.log(alpha)) - r_p
    r_f_3 = (log_a_2 * min(m_sec, log2p)) - r_p
    r_f_4 = t - 1 + log_a_2 * min(m_sec / float(t + 1), log2p / float(2)) - r_p
    r_f_5 = (t - 2 + (m_sec / float(2 * math.log2(alpha))) - r_p) / float(t - 1)
    r_f_max = max(math.ceil(r_f_1), math.ceil(r_f_2), math.ceil(r_f_3), math.ceil(r_f_4), math.ceil(r_f_5))
    r_temp = math.floor(t / 3.0)
    over = (r_f - 1) * t + r_p + r_temp + r_temp * (r_f / 2.0) + r_p + alpha
    under = r_temp * (r_f / 2.0) + r_p + alpha
    binom_log = (math.lgamma(over + 1) - math.lgamma(under + 1) - math.lgamma(over - under + 1)) / math.log(2)
    if math.isinf(binom_log):
        binom_log = m_sec + 1
    cost_gb4 = math.ceil(2 * binom_log)
    return (r_f >= r_f_max) and (cost_gb4 >= m_sec)


def round_numbers(t, p=R, field_size=255, alpha=5, m_sec=128, security_margin=True):
    """find_FD_round_numbers with the S-box cost function; replicates the reference loop literally
    (including the in-loop update of R_P_t when the security margin is applied)."""
    p_bits = math.log2(p)
    best_rp, best_rf, min_cost, max_cost_rf = 0, 0, float("inf"), 0
    for r_p_t in range(1, 500):
        for r_f_t in range(4, 100):
            if r_f_t % 2 == 0 and _sat_inequiv_alpha(p_bits, field_size, t, r_f_t, r_p_t, alpha, m_sec):
                if security_margin:
                    r_f_t += 2
                    r_p_t = int(math.ceil(float(r_p_t) * 1.075))
                cost = int(t * r_f_t + r_p_t)
                if cost < min_cost or (cost == min_cost and r_f_t < max_cost_rf):
                    best_rp, best_rf, min_cost, max_cost_rf = math.ceil(r_p_t), math.ceil(r_f_t), cost, r_f_t
    return int(best_rf), int(best_rp)

# --------------------------------------------------------------------------- P128Pow5T3 over the Pallas base field


def p128pow5t3_pallas():
    """Round constants (64 rows of 3) and MDS matrix of P128Pow5T3 on the Pallas base field.

    Grain LFSR seeded with (field = 1, sbox = 0, n = 255, t = 3, R_F = 8, R_P = 56); the constants
    by rejection sampling, then the first Cauchy matrix from six draws reduced mod p."""
    t, r_f, r_p, n = 3, 8, 56, 255
    lfsr = GrainLFSR(field=1, sbox=0, n=n, t=t, r_f=r_f, r_p=r_p)
    flat = round_constants(lfsr, n, t, r_f, r_p, PALLAS_P)
    mds, xs, ys, checks = mds_first_candidate(lfsr, n, t, PALLAS_P)
    if mds is None or not checks["distinct"]:
        raise ArithmeticError("the first MDS candidate is not a Cauchy matrix")
    return [flat[i * t:(i + 1) * t] for i in range(r_f + r_p)], mds
