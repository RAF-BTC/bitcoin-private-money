"""Poseidon H_tag of spec PBIT-v0 (§2.1, §8.5.8). Python 3.9 stdlib only.

Permutation P128Pow5T3 on the Pallas base field: width 3, rate 2, S-box x^5, R_F = 8, R_P = 56.
Rounds, in order: 4 full, 56 partial, 4 full. Each round: add the round constants to every state
element; apply x^5 to every element (full round) or to state[0] only (partial round); multiply by
the MDS matrix, new[i] = sum_j mds[i][j] * state[j].

Sponge: initial state (0, 0, tag); the inputs, zero-padded to an even count, are added two at a
time to state[0] and state[1], each time followed by the permutation; the output is state[0].

The constants are regenerated here with the Grain LFSR (grain.p128pow5t3_pallas), not imported.
The pinned parameter file is only compared with them (check_params_file).
"""
import hashlib
import json
import re

from . import grain
from .pasta import P

TAGS = {"AK": 1, "NK": 2, "OWN": 3, "CM": 4, "NF": 5, "RHO": 6, "MT": 7, "ASSET": 8}
ARITY = {"AK": 1, "NK": 1, "OWN": 2, "CM": 5, "NF": 2, "RHO": 3, "MT": 2, "ASSET": 1}
R_F = 8
R_P = 56

_constants = None


def constants():
    global _constants
    if _constants is None:
        _constants = grain.p128pow5t3_pallas()
    return _constants


def permute(state):
    ark, mds = constants()
    s = [x % P for x in state]
    if len(s) != 3:
        raise ValueError("width 3")
    half = R_F // 2
    for rnd in range(R_F + R_P):
        c = ark[rnd]
        s = [(s[i] + c[i]) % P for i in range(3)]
        if rnd < half or rnd >= half + R_P:
            s = [pow(x, 5, P) for x in s]
        else:
            s[0] = pow(s[0], 5, P)
        s = [(m[0] * s[0] + m[1] * s[1] + m[2] * s[2]) % P for m in mds]
    return s


def sponge(capacity: int, inputs):
    xs = [x % P for x in inputs]
    if not xs:
        raise ValueError("empty input")
    if len(xs) & 1:
        xs.append(0)
    state = [0, 0, capacity % P]
    for i in range(0, len(xs), 2):
        state[0] = (state[0] + xs[i]) % P
        state[1] = (state[1] + xs[i + 1]) % P
        state = permute(state)
    return state[0]


def h(tag: str, xs):
    if len(xs) != ARITY[tag]:
        raise ValueError("arity mismatch for H_%s" % tag)
    return sponge(TAGS[tag], xs)


_ELEMENT = re.compile(r"0x[0-9a-fA-F]{64}")


def check_params_file(data: bytes, expected_sha256: str):
    """Start-up pin of spec §9: the parameter file must hash to the manifest pin and must hold the
    instance this reader computes with. Raises ValueError otherwise."""
    if hashlib.sha256(data).hexdigest() != expected_sha256:
        raise ValueError("Poseidon parameter file: SHA256 differs from poseidon_params_sha256")
    try:
        d = json.loads(data)
        shape = (int(d["field_modulus"], 16), d["width"], d["rate"], d["capacity"], d["alpha"],
                 d["full_rounds"], d["partial_rounds"])
        rows = d["round_constants"], d["mds"]
        if any(_ELEMENT.fullmatch(x) is None for part in rows for row in part for x in row):
            raise ValueError("element encoding")
        ark, mds = ([[int(x, 16) for x in row] for row in part] for part in rows)
    except (ValueError, KeyError, TypeError):
        raise ValueError("Poseidon parameter file: not in the format of spec §2.1")
    if shape != (P, 3, 2, 1, 5, R_F, R_P) or d.get("tags") != TAGS:
        raise ValueError("Poseidon parameter file: not the H_tag instance of spec §2.1")
    if (ark, mds) != constants():
        raise ValueError("Poseidon parameter file: constants differ from this reader's regeneration")
