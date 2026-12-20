"""Halo 2 verifier of the second reader (spec PBIT-v0 §8.2 V1/V7). Python 3.9 stdlib only.

Decides `Halo2.Verify(vk, x, proof)` as `halo2_proofs` 0.4.2 defines it (PLONKish arithmetisation,
inner-product argument over Vesta, Blake2b transcript), from the pinned verifying-key text alone.
No Rust code runs here. Written from the protocol as implemented in that crate's verifier:
transcript, instance commitments, vanishing, permutation and lookup arguments, multi-point
opening, inner-product argument.

Stricter than the reference on one point (spec V1/V7): the proof must be exactly as long as the key
implies, so trailing bytes are rejected. Non-canonical points or scalars and the point at infinity
are rejected, as in the reference.
"""
import hashlib

from . import pasta
from .halo2_vk import ADVICE, FIXED, expr_eval, intermediate_sets
from .pasta import P

N_PUBLIC = 10
PROOF_BYTES = 4224


class _Reject(Exception):
    pass


class _Transcript:
    """Blake2b-512 transcript, personalisation "Halo2-Transcript"; reads the proof as it goes."""

    def __init__(self, proof: bytes):
        self.h = hashlib.blake2b(digest_size=64, person=b"Halo2-Transcript")
        self.proof = proof
        self.pos = 0

    def _take(self) -> bytes:
        b = self.proof[self.pos:self.pos + 32]
        if len(b) != 32:
            raise _Reject("proof too short")
        self.pos += 32
        return b

    def common_scalar(self, v: int):
        self.h.update(b"\x02" + v.to_bytes(32, "little"))

    def common_point(self, pt):
        if pt is None:
            raise _Reject("point at infinity")
        self.h.update(b"\x01" + pt[0].to_bytes(32, "little") + pt[1].to_bytes(32, "little"))

    def read_point(self):
        try:
            pt = pasta.decode_point(self._take())
        except pasta.DecodeError as e:
            raise _Reject(str(e))
        self.common_point(pt)
        return pt

    def read_scalar(self) -> int:
        try:
            v = pasta.decode_scalar(self._take())
        except pasta.DecodeError as e:
            raise _Reject(str(e))
        self.common_scalar(v)
        return v

    def read_scalars(self, n: int):
        return [self.read_scalar() for _ in range(n)]

    def challenge(self) -> int:
        self.h.update(b"\x00")
        return int.from_bytes(self.h.copy().digest(), "little") % P


def _add_term(msm, scalar: int, pt):
    msm[pt] = (msm.get(pt, 0) + scalar) % P


def _column_eval(kind, index, fixed, advice, instance):
    if kind == ADVICE:
        return advice[index]
    if kind == FIXED:
        return fixed[index]
    return instance[index]


def _expressions(vk, x, beta, gamma, theta, l_0, l_last, l_blind, ev):
    """Values at x of every polynomial the quotient argument combines, in halo2's order."""
    fixed, advice, instance = ev["fixed"], ev["advice"], ev["instance"]
    active = (1 - l_last - l_blind) % P
    out = [expr_eval(g, fixed, advice, instance) for g in vk.gates]

    sets = ev["perm_sets"]
    if sets:
        out.append(l_0 * (1 - sets[0][0]) % P)
        last = sets[-1][0]
        out.append((last * last - last) * l_last % P)
        for s in range(1, len(sets)):
            out.append((sets[s][0] - sets[s - 1][2]) * l_0 % P)
        chunk = vk.chunk_len
        delta = pasta.DELTA[P]
        for s, (z, z_next, _) in enumerate(sets):
            cols = vk.permutation_query_index[s * chunk:(s + 1) * chunk]
            sigmas = ev["perm_common"][s * chunk:(s + 1) * chunk]
            left = z_next
            right = z
            cur = beta * x % P * pow(delta, s * chunk, P) % P
            for (kind, qi), sigma in zip(cols, sigmas):
                e = _column_eval(kind, qi, fixed, advice, instance)
                left = left * (e + beta * sigma + gamma) % P
                right = right * (e + cur + gamma) % P
                cur = cur * delta % P
            out.append((left - right) * active % P)

    for (ins, tabs), (z, z_next, a, a_inv, s) in zip(vk.lookups, ev["lookups"]):
        def compress(exprs):
            acc = 0
            for e in exprs:
                acc = (acc * theta + expr_eval(e, fixed, advice, instance)) % P
            return acc
        left = z_next * (a + beta) % P * (s + gamma) % P
        right = z * (compress(ins) + beta) % P * (compress(tabs) + gamma) % P
        out.append(l_0 * (1 - z) % P)
        out.append(l_last * (z * z - z) % P)
        out.append((left - right) * active % P)
        out.append(l_0 * (a - s) % P)
        out.append((a - s) * (a - a_inv) % P * active % P)
    return out


def _opening_eval(point_sets, q_evals, u, x_2, x_3):
    """Evaluation at x_3 of the multi-point quotient, from the claimed openings u."""
    acc = 0
    for points, evals, u_i in zip(point_sets, q_evals, u):
        vanish = 1
        for pt in points:
            vanish = vanish * (x_3 - pt) % P
        if vanish == 0:
            raise _Reject("challenge equals a query point")
        r = 0
        for j, (xj, ev) in enumerate(zip(points, evals)):
            num, den = 1, 1
            for k, xk in enumerate(points):
                if k != j:
                    num = num * (x_3 - xk) % P
                    den = den * (xj - xk) % P
            if den == 0:
                raise _Reject("repeated query point")
            r = (r + ev * num % P * pow(den, -1, P)) % P
        acc = (acc * x_2 + (u_i - r) * pow(vanish, -1, P)) % P
    return acc


def _verify(vk, params, instances, proof: bytes):
    if params.k != vk.k:
        raise ValueError("parameters are for a different k")
    if len(proof) != vk.proof_len:
        raise _Reject("proof length is %d, expected %d" % (len(proof), vk.proof_len))
    if len(instances) != vk.num_instance_columns:
        raise _Reject("wrong number of instance columns")
    for col in instances:
        if len(col) > vk.max_instance_len:
            raise _Reject("too many public inputs")
        if len(col) > len(params.g_lagrange):
            raise ValueError("parameters lack Lagrange generators for these public inputs")
        if any(not isinstance(v, int) or not 0 <= v < P for v in col):
            raise _Reject("public input out of range")
    n, k = vk.n, vk.k

    t = _Transcript(proof)
    t.common_scalar(vk.transcript_repr)
    instance_commitments = []
    for col in instances:
        c = pasta.msm(list(col) + [1], params.g_lagrange[:len(col)] + [params.w])
        t.common_point(c)
        instance_commitments.append(c)

    advice_commitments = [t.read_point() for _ in range(vk.num_advice_columns)]
    theta = t.challenge()
    lookup_permuted = [(t.read_point(), t.read_point()) for _ in vk.lookups]
    beta = t.challenge()
    gamma = t.challenge()
    perm_products = [t.read_point() for _ in range(vk.permutation_sets)]
    lookup_products = [t.read_point() for _ in vk.lookups]
    random_commitment = t.read_point()
    y = t.challenge()
    h_commitments = [t.read_point() for _ in range(vk.quotient_degree)]
    x = t.challenge()

    ev = {"instance": t.read_scalars(len(vk.instance_queries)),
          "advice": t.read_scalars(len(vk.advice_queries)),
          "fixed": t.read_scalars(len(vk.fixed_queries))}
    random_eval = t.read_scalar()
    ev["perm_common"] = t.read_scalars(len(vk.permutation_commitments))
    ev["perm_sets"] = []
    for s in range(vk.permutation_sets):
        z, z_next = t.read_scalar(), t.read_scalar()
        z_last = t.read_scalar() if s < vk.permutation_sets - 1 else None
        ev["perm_sets"].append((z, z_next, z_last))
    ev["lookups"] = [tuple(t.read_scalars(5)) for _ in vk.lookups]

    # Quotient: the gate, permutation and lookup identities hold at x iff h(x) (x^n - 1) equals
    # their random linear combination in y.
    xn = pow(x, n, P)
    if xn == 1:
        raise _Reject("challenge x lies in the evaluation domain")
    bf = vk.blinding_factors
    common = (xn - 1) * pow(n, -1, P) % P
    l_evals = []
    for rot in range(-(bf + 1), 1):
        w = pow(vk.omega_inv, -rot, P)
        l_evals.append(common * w % P * pow(x - w, -1, P) % P)
    l_last, l_blind, l_0 = l_evals[0], sum(l_evals[1:1 + bf]) % P, l_evals[1 + bf]
    h_eval = 0
    for v in _expressions(vk, x, beta, gamma, theta, l_0, l_last, l_blind, ev):
        h_eval = (h_eval * y + v) % P
    h_eval = h_eval * pow(xn - 1, -1, P) % P
    h_msm = {}
    power = 1
    for c in h_commitments:
        _add_term(h_msm, power, c)
        power = power * xn % P

    # Opening queries.
    points = {}

    def point_of(rot):
        if rot not in points:
            points[rot] = x * pow(vk.omega if rot >= 0 else vk.omega_inv, abs(rot), P) % P
        return points[rot]

    evals = {("h",): h_eval, ("random",): random_eval}
    for name in ("instance", "advice", "fixed"):
        for i, v in enumerate(ev[name]):
            evals[(name, i)] = v
    for i, v in enumerate(ev["perm_common"]):
        evals[("permutation", i)] = v
    for s, (z, z_next, z_last) in enumerate(ev["perm_sets"]):
        evals[("perm_product", s)] = z
        evals[("perm_product_next", s)] = z_next
        evals[("perm_product_last", s)] = z_last
    for i, (z, z_next, a, a_inv, s) in enumerate(ev["lookups"]):
        evals[("lookup_product", i)] = z
        evals[("lookup_product_next", i)] = z_next
        evals[("lookup_input", i)] = a
        evals[("lookup_input_inv", i)] = a_inv
        evals[("lookup_table", i)] = s
    commitment_of = {("random",): random_commitment}
    for i, c in enumerate(instance_commitments):
        commitment_of[("instance", i)] = c
    for i, c in enumerate(advice_commitments):
        commitment_of[("advice", i)] = c
    for i, c in enumerate(vk.fixed_commitments):
        commitment_of[("fixed", i)] = c
    for i, c in enumerate(vk.permutation_commitments):
        commitment_of[("permutation", i)] = c
    for i, c in enumerate(perm_products):
        commitment_of[("perm_product", i)] = c
    for i, ((a, s), z) in enumerate(zip(lookup_permuted, lookup_products)):
        commitment_of[("lookup_input", i)] = a
        commitment_of[("lookup_table", i)] = s
        commitment_of[("lookup_product", i)] = z

    # Multi-point opening: one combined commitment and one combined evaluation per point set.
    x_1 = t.challenge()
    x_2 = t.challenge()
    grouped = intermediate_sets(vk.queries(point_of, evals))
    if grouped is None:
        raise _Reject("a commitment is opened twice at the same point")
    commitment_map, point_sets = grouped
    if len(point_sets) != vk.num_point_sets:
        raise _Reject("degenerate query points")
    q_commitments = [{} for _ in point_sets]
    q_powers = [1] * len(point_sets)
    q_evals = [[0] * len(ps) for ps in point_sets]
    for key, set_idx, key_evals in reversed(commitment_map):
        pw = q_powers[set_idx]
        if key == ("h",):
            for pt, s in h_msm.items():
                _add_term(q_commitments[set_idx], s * pw, pt)
        else:
            _add_term(q_commitments[set_idx], pw, commitment_of[key])
        row = q_evals[set_idx]
        for i, e in enumerate(key_evals):
            row[i] = (row[i] + e * pw) % P
        q_powers[set_idx] = pw * x_1 % P

    q_prime = t.read_point()
    x_3 = t.challenge()
    u = t.read_scalars(len(point_sets))
    v = _opening_eval(point_sets, q_evals, u, x_2, x_3)
    x_4 = t.challenge()
    msm = {q_prime: 1}
    for q_commitment, u_i in zip(q_commitments, u):
        for pt in msm:
            msm[pt] = msm[pt] * x_4 % P
        for pt, s in q_commitment.items():
            _add_term(msm, s, pt)
        v = (v * x_4 + u_i) % P

    # Inner-product argument: the combined commitment opens to v at x_3.
    s_commitment = t.read_point()
    xi = t.challenge()
    _add_term(msm, xi, s_commitment)
    z = t.challenge()
    rounds = []
    for _ in range(k):
        left, right = t.read_point(), t.read_point()
        rounds.append((left, right, t.challenge()))
    c = t.read_scalar()
    f = t.read_scalar()
    if t.pos != len(proof):
        raise _Reject("trailing bytes")

    b = 1
    cur = x_3
    for _, _, u_j in reversed(rounds):
        b = b * (1 + u_j * cur) % P
        cur = cur * cur % P
    _add_term(msm, -c * b % P * z, params.u)
    _add_term(msm, -f, params.w)
    for left, right, u_j in rounds:
        _add_term(msm, pow(u_j, -1, P) if u_j else 0, left)
        _add_term(msm, u_j, right)
    g_scalars = [-c % P]
    for _, _, u_j in reversed(rounds):
        g_scalars += [e * u_j % P for e in g_scalars]
    g_scalars[0] = (g_scalars[0] - v) % P

    if pasta.msm(list(msm.values()) + g_scalars, list(msm.keys()) + params.g) is not None:
        raise _Reject("final check failed")


def verify_detail(vk, params, instances, proof: bytes):
    """(accepted, reason). instances: one list of field elements (ints < p) per instance column."""
    try:
        _verify(vk, params, instances, bytes(proof))
    except _Reject as e:
        return False, str(e)
    return True, "ok"


def verify(vk, params, instances, proof: bytes) -> bool:
    return verify_detail(vk, params, instances, proof)[0]


def verify_transfer(vk, params, public_inputs, proof: bytes) -> bool:
    """V7 for R_transfer v0.1: exactly 10 public inputs in one column and a 4,224-byte proof."""
    if len(public_inputs) != N_PUBLIC or len(proof) != PROOF_BYTES or vk.proof_len != PROOF_BYTES:
        return False
    return verify(vk, params, [list(public_inputs)], proof)
