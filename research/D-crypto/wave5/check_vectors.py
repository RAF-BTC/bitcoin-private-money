"""Independent check of vectors/crypto against params/poseidon-pallas-p128pow5t3-v0.json (spec 2.1, 8.5.8)."""
import hashlib, hmac, json, sys
root = sys.argv[1]
P = json.load(open(root + "/params/poseidon-pallas-p128pow5t3-v0.json"))
p = int(P["field_modulus"], 16)
assert p == 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001
RC = [[int(x, 16) for x in row] for row in P["round_constants"]]
MDS = [[int(x, 16) for x in row] for row in P["mds"]]
RF, RP = P["full_rounds"], P["partial_rounds"]
assert (RF, RP, len(RC), P["width"], P["rate"], P["alpha"]) == (8, 56, 64, 3, 2, 5)

def permute(s):
    for r in range(RF + RP):
        s = [(s[i] + RC[r][i]) % p for i in range(3)]
        if r < RF // 2 or r >= RF // 2 + RP:
            s = [pow(x, 5, p) for x in s]
        else:
            s[0] = pow(s[0], 5, p)
        s = [sum(MDS[i][j] * s[j] for j in range(3)) % p for i in range(3)]
    return s

def h(tag, xs):
    xs = list(xs) + [0] * (len(xs) % 2)
    s = [0, 0, tag]
    for i in range(0, len(xs), 2):
        s[0] = (s[0] + xs[i]) % p
        s[1] = (s[1] + xs[i + 1]) % p
        s = permute(s)
    return s[0]

le = lambda d: int.from_bytes(bytes.fromhex(d["le"]), "little")
n = 0
V = json.load(open(root + "/vectors/crypto/poseidon.json"))
assert V["params_sha256"] == hashlib.sha256(open(root + "/params/poseidon-pallas-p128pow5t3-v0.json", "rb").read()).hexdigest()
for c in V["cases"]:
    assert h(c["tag_value"], [int(x["dec"]) for x in c["inputs"]]) == int(c["output"]["dec"]) == le(c["output"]), c["tag"]
    n += 1
T = P["tags"]
K = json.load(open(root + "/vectors/crypto/keys.json"))
for k in K["keys"]:
    seed = bytes.fromhex(k["seed64"])
    kdf = lambda label: hmac.new(b"PBIT/v0/" + label, seed, hashlib.sha512).digest()
    ask = int.from_bytes(kdf(b"ask"), "little") % p
    nsk = int.from_bytes(kdf(b"nsk"), "little") % p
    assert (ask, nsk) == (le(k["ask"]), le(k["nsk"]))
    ak, nk = h(T["AK"], [ask]), h(T["NK"], [nsk])
    assert (ak, nk) == (le(k["ak"]), le(k["nk"]))
    assert h(T["OWN"], [ak, nk]) == le(k["a_pk"])
    n += 1
N = json.load(open(root + "/vectors/crypto/notes.json"))
mid = bytes.fromhex(N["manifest_id"])
aid = int.from_bytes(hashlib.sha256(b"PBIT/v0/asset" + mid).digest(), "little") % p
assert aid == le(N["asset_id"]) and h(T["ASSET"], [aid]) == le(N["asset"])
rcm = int.from_bytes(hashlib.sha512(b"PBIT/v0/rcm" + bytes.fromhex(N["rseed"])).digest(), "little") % p
assert rcm == le(N["rcm"])
note = N["note"]
cm = h(T["CM"], [le(note["owner"]), note["v"], le(note["asset"]), le(note["rho"]), le(note["rcm"])])
assert cm == le(N["cm"]) and h(T["NF"], [le(N["nk"]), cm]) == le(N["nf"])
for j, ro in enumerate(N["rho_out"]):
    assert h(T["RHO"], [le(N["nf_0"]), le(N["nf_1"]), j]) == le(ro)
M = json.load(open(root + "/vectors/crypto/merkle.json"))
zeros = [0]
for k in range(32):
    zeros.append(h(T["MT"], [zeros[k], zeros[k]]))
leaves = [le(x) for x in M["leaves"]]
for case in M["roots"]:
    level = leaves[:case["n"]]
    for k in range(32):
        if len(level) % 2:
            level = level + [zeros[k]]
        level = [h(T["MT"], [level[i], level[i + 1]]) for i in range(0, len(level), 2)]
    assert (level[0] if level else zeros[32]) == le(case["root"]), case["n"]
pth = M["path_pos2_in_5"]
cur = le(pth["leaf"])
for k in range(32):
    s = le(pth["siblings"][k])
    cur = h(T["MT"], [s, cur]) if pth["bits"][k] else h(T["MT"], [cur, s])
assert cur == le(pth["root"])
F = json.load(open(root + "/vectors/crypto/field.json"))
for c in F["decode"]:
    v = int.from_bytes(bytes.fromhex(c["le"]), "little")
    assert (v < p) == (c["result"] == "ok")
    if v < p:
        assert v == int(c["value"]["dec"])
m = F["mod_order_le_64"]
assert int.from_bytes(bytes.fromhex(m["bytes"]), "little") % p == int(m["value"]["dec"])
for c in F["sha256_be_253"]:
    assert int.from_bytes(bytes.fromhex(c["sha256"]), "big") % (1 << 253) == int(c["value"]["dec"])
# the ten public inputs of the stored halo2 vectors decode canonically
H = json.load(open(root + "/vectors/halo2/proofs.json"))
vk = open(root + "/vectors/halo2/vk-pinned.txt", "rb").read()
assert hashlib.sha256(vk).hexdigest() == H["vk_id"] and len(vk) == H["vk_text_len"]
for c in H["cases"]:
    assert all(int.from_bytes(bytes.fromhex(x), "little") < p for x in c["public_le"])
    assert len(bytes.fromhex(c["proof_hex"])) == c["proof_len"]
print("python cross-check ok: %d poseidon/key cases, notes, merkle, field, %d halo2 cases well-formed" % (n, len(H["cases"])))
