"""Reader of the pinned verifying-key text (spec PBIT-v0 §8.5.4, §9). Python 3.9 stdlib only.

The text is what `halo2_proofs` 0.4.2 renders with `format!("{:?}", vk.pinned())` and hashes into
the transcript. Its SHA256 is the `vk_id` pinned by the manifest. It holds everything the verifier
needs about the circuit: field moduli, evaluation domain, gates as expression trees, column
queries, permutation columns, lookups, and the fixed and permutation commitments.

`load(text, expected_sha256)` checks the hash first, then parses with a strict grammar, renders the
parsed key back and requires the same bytes, and finally checks that the key is self-consistent.
Nothing from the text is ever executed.
"""
import hashlib

from . import pasta
from .pasta import P, Q

ADVICE, FIXED, INSTANCE = "Advice", "Fixed", "Instance"
_COLUMN_TYPES = (ADVICE, FIXED, INSTANCE)
_HEX = frozenset("0123456789abcdef")
_DIGITS = frozenset("0123456789")
_MAX_INT = 1 << 31
MAX_TEXT_BYTES = 4_000_000


class VkError(ValueError):
    """The pinned text is malformed, inconsistent, or has the wrong hash."""


# --------------------------------------------------------------------------- strict parser


class _Parser:
    def __init__(self, text: str):
        self.s = text
        self.i = 0

    def fail(self, what):
        raise VkError("pinned text: %s at offset %d" % (what, self.i))

    def lit(self, token: str):
        if not self.s.startswith(token, self.i):
            self.fail("expected %r" % token)
        self.i += len(token)

    def peek(self, token: str) -> bool:
        return self.s.startswith(token, self.i)

    def uint(self) -> int:
        j = self.i
        while j < len(self.s) and self.s[j] in _DIGITS:
            j += 1
        tok = self.s[self.i:j]
        if not tok or (len(tok) > 1 and tok[0] == "0") or len(tok) > 10:
            self.fail("bad unsigned integer")
        self.i = j
        v = int(tok)
        if v >= _MAX_INT:
            self.fail("integer too large")
        return v

    def sint(self) -> int:
        if self.peek("-"):
            self.i += 1
            v = self.uint()
            if v == 0:
                self.fail("negative zero")
            return -v
        return self.uint()

    def field(self, modulus: int) -> int:
        self.lit("0x")
        tok = self.s[self.i:self.i + 64]
        if len(tok) != 64 or not _HEX.issuperset(tok):
            self.fail("bad field element")
        self.i += 64
        v = int(tok, 16)
        if v >= modulus:
            self.fail("field element not canonical")
        return v

    def seq(self, item):
        """`[a, b, c]` or `[]`."""
        self.lit("[")
        out = []
        if self.peek("]"):
            self.i += 1
            return out
        while True:
            out.append(item())
            if self.peek("]"):
                self.i += 1
                return out
            self.lit(", ")

    def column(self):
        self.lit("Column { index: ")
        idx = self.uint()
        self.lit(", column_type: ")
        for t in _COLUMN_TYPES:
            if self.peek(t + " }"):
                self.i += len(t) + 2
                return (t, idx)
        self.fail("unknown column type")

    def rotation(self) -> int:
        self.lit("Rotation(")
        r = self.sint()
        self.lit(")")
        return r

    def query(self):
        self.lit("(")
        col = self.column()
        self.lit(", ")
        rot = self.rotation()
        self.lit(")")
        return (col[0], col[1], rot)

    def point(self):
        self.lit("(")
        x = self.field(Q)
        self.lit(", ")
        y = self.field(Q)
        self.lit(")")
        return (x, y)

    def expr(self, depth: int = 0):
        if depth > 400:
            self.fail("expression nested too deeply")
        for t in _COLUMN_TYPES:
            if self.peek(t + " { "):
                self.i += len(t)
                self.lit(" { query_index: ")
                qi = self.uint()
                self.lit(", column_index: ")
                ci = self.uint()
                self.lit(", rotation: ")
                rot = self.rotation()
                self.lit(" }")
                return (t, qi, ci, rot)
        if self.peek("Constant("):
            self.i += 9
            v = self.field(P)
            self.lit(")")
            return ("Constant", v)
        if self.peek("Negated("):
            self.i += 8
            a = self.expr(depth + 1)
            self.lit(")")
            return ("Negated", a)
        for t in ("Sum", "Product"):
            if self.peek(t + "("):
                self.i += len(t) + 1
                a = self.expr(depth + 1)
                self.lit(", ")
                b = self.expr(depth + 1)
                self.lit(")")
                return (t, a, b)
        if self.peek("Scaled("):
            self.i += 7
            a = self.expr(depth + 1)
            self.lit(", ")
            v = self.field(P)
            self.lit(")")
            return ("Scaled", a, v)
        self.fail("unknown expression")

    def lookup(self):
        self.lit("Argument { input_expressions: ")
        ins = self.seq(self.expr)
        self.lit(", table_expressions: ")
        tabs = self.seq(self.expr)
        self.lit(" }")
        return (ins, tabs)

    def option_uint(self):
        if self.peek("None"):
            self.i += 4
            return None
        self.lit("Some(")
        v = self.uint()
        self.lit(")")
        return v

    def key(self):
        d = {}
        self.lit("PinnedVerificationKey { base_modulus: \"")
        d["base_modulus"] = self.field(1 << 256)
        self.lit("\", scalar_modulus: \"")
        d["scalar_modulus"] = self.field(1 << 256)
        self.lit("\", domain: PinnedEvaluationDomain { k: ")
        d["k"] = self.uint()
        self.lit(", extended_k: ")
        d["extended_k"] = self.uint()
        self.lit(", omega: ")
        d["omega"] = self.field(P)
        self.lit(" }, cs: PinnedConstraintSystem { num_fixed_columns: ")
        d["num_fixed_columns"] = self.uint()
        self.lit(", num_advice_columns: ")
        d["num_advice_columns"] = self.uint()
        self.lit(", num_instance_columns: ")
        d["num_instance_columns"] = self.uint()
        self.lit(", num_selectors: ")
        d["num_selectors"] = self.uint()
        self.lit(", gates: ")
        d["gates"] = self.seq(self.expr)
        self.lit(", advice_queries: ")
        d["advice_queries"] = self.seq(self.query)
        self.lit(", instance_queries: ")
        d["instance_queries"] = self.seq(self.query)
        self.lit(", fixed_queries: ")
        d["fixed_queries"] = self.seq(self.query)
        self.lit(", permutation: Argument { columns: ")
        d["permutation_columns"] = self.seq(self.column)
        self.lit(" }, lookups: ")
        d["lookups"] = self.seq(self.lookup)
        self.lit(", constants: ")
        d["constants"] = self.seq(self.column)
        self.lit(", minimum_degree: ")
        d["minimum_degree"] = self.option_uint()
        self.lit(" }, fixed_commitments: ")
        d["fixed_commitments"] = self.seq(self.point)
        self.lit(", permutation: VerifyingKey { commitments: ")
        d["permutation_commitments"] = self.seq(self.point)
        self.lit(" } }")
        if self.i != len(self.s):
            self.fail("trailing characters")
        return d


# --------------------------------------------------------------------------- canonical rendering


def _hex(v: int) -> str:
    return "0x%064x" % v


def _r_expr(e, out):
    tag = e[0]
    if tag in _COLUMN_TYPES:
        out.append("%s { query_index: %d, column_index: %d, rotation: Rotation(%d) }" % e)
    elif tag == "Constant":
        out.append("Constant(%s)" % _hex(e[1]))
    elif tag == "Negated":
        out.append("Negated(")
        _r_expr(e[1], out)
        out.append(")")
    elif tag == "Scaled":
        out.append("Scaled(")
        _r_expr(e[1], out)
        out.append(", %s)" % _hex(e[2]))
    else:
        out.append(tag + "(")
        _r_expr(e[1], out)
        out.append(", ")
        _r_expr(e[2], out)
        out.append(")")


def _r_exprs(es) -> str:
    parts = []
    for e in es:
        out = []
        _r_expr(e, out)
        parts.append("".join(out))
    return "[" + ", ".join(parts) + "]"


def _r_column(c) -> str:
    return "Column { index: %d, column_type: %s }" % (c[1], c[0])


def _r_queries(qs) -> str:
    return "[" + ", ".join("(%s, Rotation(%d))" % (_r_column(q), q[2]) for q in qs) + "]"


def _r_points(ps) -> str:
    return "[" + ", ".join("(%s, %s)" % (_hex(x), _hex(y)) for x, y in ps) + "]"


def render(d) -> str:
    """The pinned text of a parsed key, byte for byte as halo2_proofs 0.4.2 prints it."""
    lookups = ", ".join("Argument { input_expressions: %s, table_expressions: %s }" % (_r_exprs(i), _r_exprs(t))
                        for i, t in d["lookups"])
    md = "None" if d["minimum_degree"] is None else "Some(%d)" % d["minimum_degree"]
    return ("PinnedVerificationKey { base_modulus: \"%s\", scalar_modulus: \"%s\", "
            "domain: PinnedEvaluationDomain { k: %d, extended_k: %d, omega: %s }, "
            "cs: PinnedConstraintSystem { num_fixed_columns: %d, num_advice_columns: %d, "
            "num_instance_columns: %d, num_selectors: %d, gates: %s, advice_queries: %s, "
            "instance_queries: %s, fixed_queries: %s, permutation: Argument { columns: [%s] }, "
            "lookups: [%s], constants: [%s], minimum_degree: %s }, fixed_commitments: %s, "
            "permutation: VerifyingKey { commitments: %s } }") % (
        _hex(d["base_modulus"]), _hex(d["scalar_modulus"]), d["k"], d["extended_k"], _hex(d["omega"]),
        d["num_fixed_columns"], d["num_advice_columns"], d["num_instance_columns"], d["num_selectors"],
        _r_exprs(d["gates"]), _r_queries(d["advice_queries"]), _r_queries(d["instance_queries"]),
        _r_queries(d["fixed_queries"]), ", ".join(_r_column(c) for c in d["permutation_columns"]),
        lookups, ", ".join(_r_column(c) for c in d["constants"]), md,
        _r_points(d["fixed_commitments"]), _r_points(d["permutation_commitments"]))


# --------------------------------------------------------------------------- expressions


def expr_degree(e) -> int:
    tag = e[0]
    if tag == "Constant":
        return 0
    if tag in _COLUMN_TYPES:
        return 1
    if tag in ("Negated", "Scaled"):
        return expr_degree(e[1])
    if tag == "Sum":
        return max(expr_degree(e[1]), expr_degree(e[2]))
    return expr_degree(e[1]) + expr_degree(e[2])


def expr_eval(e, fixed, advice, instance) -> int:
    """Value of an expression given the evaluations of the queries (indexed by query_index)."""
    tag = e[0]
    if tag == "Sum":
        return (expr_eval(e[1], fixed, advice, instance) + expr_eval(e[2], fixed, advice, instance)) % P
    if tag == "Product":
        return expr_eval(e[1], fixed, advice, instance) * expr_eval(e[2], fixed, advice, instance) % P
    if tag == ADVICE:
        return advice[e[1]]
    if tag == FIXED:
        return fixed[e[1]]
    if tag == "Scaled":
        return expr_eval(e[1], fixed, advice, instance) * e[2] % P
    if tag == "Negated":
        return (P - expr_eval(e[1], fixed, advice, instance)) % P
    if tag == "Constant":
        return e[1]
    return instance[e[1]]


def _leaves(e, out):
    tag = e[0]
    if tag in _COLUMN_TYPES:
        out.append(e)
    elif tag in ("Negated", "Scaled"):
        _leaves(e[1], out)
    elif tag in ("Sum", "Product"):
        _leaves(e[1], out)
        _leaves(e[2], out)


# --------------------------------------------------------------------------- multi-point opening sets


def intermediate_sets(queries):
    """Groups queries (commitment key, point, eval) as halo2's multiopen does.

    Returns (commitments, point_sets), or None when a commitment is queried twice at one point.
    commitments: list of (key, set_index, evals) in order of first appearance, evals ordered as the
    points of the set. point_sets: list of lists of points, each ordered by first appearance of
    the point among all queries.
    """
    point_index = {}
    order = []
    by_key = {}
    for key, point, _ in queries:
        idx = point_index.setdefault(point, len(point_index))
        if key not in by_key:
            by_key[key] = []
            order.append(key)
        by_key[key].append(idx)
    points = [None] * len(point_index)
    for point, idx in point_index.items():
        points[idx] = point
    set_index = {}
    key_set = {}
    for key in order:
        s = tuple(sorted(set(by_key[key])))
        key_set[key] = s
        set_index.setdefault(s, len(set_index))
    evals = {key: [None] * len(key_set[key]) for key in order}
    for key, point, ev in queries:
        pos = key_set[key].index(point_index[point])
        if evals[key][pos] is not None:
            return None
        evals[key][pos] = ev
    commitments = [(key, set_index[key_set[key]], evals[key]) for key in order]
    point_sets = [None] * len(set_index)
    for s, idx in set_index.items():
        point_sets[idx] = [points[i] for i in s]
    return commitments, point_sets


# --------------------------------------------------------------------------- the key


class VerifyingKey:
    """A parsed and checked pinned verifying key, with the values the verifier derives from it."""

    def __init__(self, text: str):
        if len(text) > MAX_TEXT_BYTES:
            raise VkError("pinned text too long")
        try:
            raw = text.encode("ascii")
        except UnicodeEncodeError:
            raise VkError("pinned text is not ASCII")
        try:
            d = _Parser(text).key()
        except RecursionError:
            raise VkError("pinned text nested too deeply")
        if render(d) != text:
            raise VkError("pinned text is not in canonical form")
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.__dict__.update(d)
        self._check()
        h = hashlib.blake2b(digest_size=64, person=b"Halo2-Verify-Key")
        h.update(len(raw).to_bytes(8, "little"))
        h.update(raw)
        self.transcript_repr = pasta.from_uniform_bytes(h.digest(), P)

    def _check(self):
        if self.base_modulus != Q or self.scalar_modulus != P:
            raise VkError("not a Vesta key: unexpected field moduli")
        k = self.k
        if not 1 <= k <= pasta.TWO_ADICITY:
            raise VkError("k out of range")
        self.n = 1 << k
        if self.omega != pasta.domain_generator(k):
            raise VkError("omega is not the 2^k-th root of unity of the domain")
        self.omega_inv = pow(self.omega, -1, P)
        counts = {ADVICE: self.num_advice_columns, FIXED: self.num_fixed_columns, INSTANCE: self.num_instance_columns}
        queries = {ADVICE: self.advice_queries, FIXED: self.fixed_queries, INSTANCE: self.instance_queries}
        for t, qs in queries.items():
            if len(set(qs)) != len(qs):
                raise VkError("duplicate %s query" % t)
            for ct, ci, _ in qs:
                if ct != t or ci >= counts[t]:
                    raise VkError("bad %s query" % t)
        exprs = list(self.gates)
        for ins, tabs in self.lookups:
            if len(ins) != len(tabs):
                raise VkError("lookup with unequal input and table lengths")
            exprs += ins + tabs
        leaves = []
        for e in exprs:
            _leaves(e, leaves)
        for t, qi, ci, rot in leaves:
            if qi >= len(queries[t]) or queries[t][qi] != (t, ci, rot):
                raise VkError("expression refers to a query that does not match")
        if len(set(self.permutation_columns)) != len(self.permutation_columns):
            raise VkError("duplicate permutation column")
        self.permutation_query_index = []
        for t, ci in self.permutation_columns:
            if ci >= counts[t] or (t, ci, 0) not in queries[t]:
                raise VkError("permutation column without a query at the current row")
            self.permutation_query_index.append((t, queries[t].index((t, ci, 0))))
        for t, ci in self.constants:
            if t != FIXED or ci >= counts[FIXED]:
                raise VkError("bad constants column")
        if len(self.fixed_commitments) != self.num_fixed_columns:
            raise VkError("number of fixed commitments")
        if len(self.permutation_commitments) != len(self.permutation_columns):
            raise VkError("number of permutation commitments")
        for pt in self.fixed_commitments + self.permutation_commitments:
            if not pasta.is_on_curve(pt):
                raise VkError("commitment not on the curve")

        degree = 3
        for ins, tabs in self.lookups:
            din = max([1] + [expr_degree(e) for e in ins])
            dtab = max([1] + [expr_degree(e) for e in tabs])
            degree = max(degree, 4, 2 + din + dtab)
        degree = max([degree] + [expr_degree(e) for e in self.gates])
        degree = max(degree, self.minimum_degree or 1)
        self.degree = degree
        self.quotient_degree = degree - 1
        self.chunk_len = degree - 2
        extended_k = k
        while (1 << extended_k) < self.n * self.quotient_degree:
            extended_k += 1
        if extended_k != self.extended_k or extended_k > pasta.TWO_ADICITY:
            raise VkError("extended_k does not match the degree of the constraint system")
        per_column = [0] * self.num_advice_columns
        for _, ci, _ in self.advice_queries:
            per_column[ci] += 1
        self.blinding_factors = max([3] + per_column) + 2
        if self.n < self.blinding_factors + 3:
            raise VkError("not enough rows")
        self.max_instance_len = self.n - (self.blinding_factors + 1)
        self.permutation_sets = -(-len(self.permutation_columns) // self.chunk_len)
        self._layout()

    def last_rotation(self) -> int:
        """Rotation of the last usable row, used by the permutation argument."""
        return -(self.blinding_factors + 1)

    def queries(self, point_of, evals=None):
        """Opening queries (commitment key, point, eval) in halo2's order, for one proof.

        point_of(rotation) gives the evaluation point; evals is None for the static layout."""
        ev = evals or {}
        out = []
        for i, (_, ci, rot) in enumerate(self.instance_queries):
            out.append((("instance", ci), point_of(rot), ev.get(("instance", i))))
        for i, (_, ci, rot) in enumerate(self.advice_queries):
            out.append((("advice", ci), point_of(rot), ev.get(("advice", i))))
        sets = self.permutation_sets
        for s in range(sets):
            out.append((("perm_product", s), point_of(0), ev.get(("perm_product", s))))
            out.append((("perm_product", s), point_of(1), ev.get(("perm_product_next", s))))
        for s in range(sets - 2, -1, -1):
            out.append((("perm_product", s), point_of(self.last_rotation()), ev.get(("perm_product_last", s))))
        for i in range(len(self.lookups)):
            out.append((("lookup_product", i), point_of(0), ev.get(("lookup_product", i))))
            out.append((("lookup_input", i), point_of(0), ev.get(("lookup_input", i))))
            out.append((("lookup_table", i), point_of(0), ev.get(("lookup_table", i))))
            out.append((("lookup_input", i), point_of(-1), ev.get(("lookup_input_inv", i))))
            out.append((("lookup_product", i), point_of(1), ev.get(("lookup_product_next", i))))
        for i, (_, ci, rot) in enumerate(self.fixed_queries):
            out.append((("fixed", ci), point_of(rot), ev.get(("fixed", i))))
        for i in range(len(self.permutation_commitments)):
            out.append((("permutation", i), point_of(0), ev.get(("permutation", i))))
        out.append((("h",), point_of(0), ev.get(("h",))))
        out.append((("random",), point_of(0), ev.get(("random",))))
        return out

    def _layout(self):
        """Sequence of proof items: "P" for a curve point, "S" for a scalar, 32 bytes each."""
        static = intermediate_sets(self.queries(lambda rot: rot % self.n))
        if static is None:
            raise VkError("a column is queried twice at the same point")
        self.num_point_sets = len(static[1])
        sets = self.permutation_sets
        lookups = len(self.lookups)
        layout = "P" * self.num_advice_columns + "PP" * lookups + "P" * sets + "P" * lookups + "P"
        layout += "P" * self.quotient_degree
        layout += "S" * (len(self.instance_queries) + len(self.advice_queries) + len(self.fixed_queries) + 1)
        layout += "S" * len(self.permutation_commitments)
        layout += "S" * (3 * sets - 1 if sets else 0) + "S" * (5 * lookups)
        layout += "P" + "S" * self.num_point_sets + "P" + "PP" * self.k + "SS"
        self.proof_layout = layout
        self.proof_len = 32 * len(layout)


def load(text, expected_sha256: str) -> VerifyingKey:
    """Checks SHA256(text) against the pin (the `vk_sha256` of the manifest), then parses."""
    raw = text if isinstance(text, bytes) else text.encode("utf-8")
    if hashlib.sha256(raw).hexdigest() != expected_sha256.lower():
        raise VkError("pinned text: SHA256 does not match the expected vk_id")
    try:
        s = raw.decode("ascii")
    except UnicodeDecodeError:
        raise VkError("pinned text is not ASCII")
    return VerifyingKey(s)
