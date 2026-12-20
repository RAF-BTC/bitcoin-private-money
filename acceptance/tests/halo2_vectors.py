"""Loader of the Halo 2 test vectors (acceptance/vectors/halo2, written by tools/f-halo2-vectors)."""
import hashlib
import json
import os

from acceptance.reader import halo2_params, halo2_vk
from acceptance.reader.pasta import P

DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "vectors", "halo2")
VK_ID = "7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd"


def fe(hex32: str) -> int:
    return int.from_bytes(bytes.fromhex(hex32), "little")


def read(name: str) -> bytes:
    with open(os.path.join(DIR, name), "rb") as f:
        return f.read()


def read_json(name: str):
    return json.loads(read(name))


class Vectors:
    """The pinned key of the two-lane circuit, its parameters and the three scenario proofs."""

    def __init__(self):
        self.text = read("vk-pinned.txt")
        self.vk = halo2_vk.load(self.text, VK_ID)
        self.params = halo2_params.load(self.vk.k, 10)
        pj = read_json("proofs.json")
        if pj["vk_id"] != VK_ID:
            raise ValueError("proofs.json was generated for another key")
        self.proofs = [bytes.fromhex(p["proof"]) for p in pj["proofs"]]
        self.publics = [[fe(h) for h in p["public"]] for p in pj["proofs"]]

    def mutant(self, m):
        """(proof bytes, public inputs) of a mutant descriptor of mutants.json."""
        p = bytearray(self.proofs[m["base"]])
        if "splice" in m:
            other, cut = m["splice"]
            p = p[:cut] + self.proofs[other][cut:]
        for off, hx in m.get("patch", []):
            b = bytes.fromhex(hx)
            p[off:off + len(b)] = b
        if "len" in m:
            p = p[:m["len"]]
        p += bytes.fromhex(m.get("tail", ""))
        x = [fe(h) for h in m["pub_full"]] if "pub_full" in m else list(self.publics[m["pub"]])
        if "pub_add" in m:
            x[m["pub_add"]] = (x[m["pub_add"]] + 1) % P
        if "pub_set" in m:
            x[m["pub_set"][0]] = fe(m["pub_set"][1])
        p = bytes(p)
        if hashlib.sha256(p).hexdigest() != m["sha256"]:
            raise ValueError("mutant %d: bytes differ from the ones the Rust tool verified" % m["id"])
        return p, x
