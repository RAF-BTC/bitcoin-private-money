# PBIT v0 — Appendix A: byte-level serialization of field elements, curve points, proof, VK and proving key

Status: normative appendix to `spec/PBIT-v0.md`. Author: D, by delegation of the coordinator. Date: 2026-12-17.

Sources and checks:
- **Source code** [CODE]: `ark-bls12-381 0.6.0`, `ark-ec 0.6.0`, `ark-ff 0.6.0`, `ark-serialize 0.6.0`, `ark-groth16 0.6.0`.
  - Point flags and Fq byte order: `ark-bls12-381/src/curves/util.rs`, functions `EncodingFlags`, `serialize_fq` / `deserialize_fq`, `read_g1_compressed`, `read_g2_compressed`.
  - Struct field order: `ark-groth16/src/data_structures.rs`.
  - Sequence length prefix: `ark-serialize/src/impls/collections.rs`.
- **Independent check** [REPL]: `research/D-crypto/bench/appendix-a/decode.py` (Python, standard library only, no arkworks).
  - It decodes the proof and the VK of `vectors/crypto/groth16.json`.
  - It checks every point against the decimal coordinates of the snarkjs export, against the curve equation, and against the sign rule of §2.3.
  - Log: `research/D-crypto/logs/appendix-a-decode.log`.

An implementation that follows this appendix needs no arkworks code.

## 1. Field elements of F = Fr (BLS12-381 scalar field)

- Order: `r = 0x73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001`.
- **Encoding: 32 bytes, little-endian, canonical** (spec §1).
- A decoder MUST reject any integer `≥ r` and MUST NOT reduce it.
- Example: `v_pub_in = 100` in the public inputs of tx0 is `6400000000000000000000000000000000000000000000000000000000000000`.

Fr values never appear inside a proof or a VK. They appear in records (`nf_*`, `cm_*`), in the public inputs, and in the batch-weight preimage (spec §8.2.3).

## 2. Curve points (BLS12-381, compressed)

- Base field: `p = 0x1a0111ea397fe69a4b1ba7b6434bacd764774b84f38512bf6730d2a0f6b0f6241eabfffeb153ffffb9feffffffffaaab` (381 bits).
- Curve G1: `y² = x³ + 4` over Fq.
- Curve G2: `y² = x³ + 4(1 + u)` over Fq2 = Fq[u]/(u² + 1).

### 2.1 Fq element inside a point

48 bytes, **big-endian**, value `< p`. This is the opposite byte order of Fr in §1.

### 2.2 Flags: the three most significant bits of byte 0

| bit of byte 0 | mask | meaning |
|---|---|---|
| 7 | `0x80` | compressed. MUST be 1 in every PBIT encoding |
| 6 | `0x40` | point at infinity |
| 5 | `0x20` | "y is lexicographically largest" (§2.3). MUST be 0 when bit 6 is 1 |

After the flags are cleared (`byte0 & 0x1f`), the 48 bytes are the big-endian x coordinate. For G2, these are the first 48 bytes, i.e. `x.c1`.

### 2.3 Sign rule (bit 5)

- **G1:** set iff `y > p − y`, with y read as an integer in `[0, p)`.
- **G2:** let `y = y.c0 + y.c1·u`. Set iff `(y.c1, y.c0) > ((−y).c1, (−y).c0)` in lexicographic order: compare `c1` first, then `c0` when the `c1` parts are equal.

This is **not** the SEC1 parity byte (`0x02`/`0x03`) used for secp256k1 in `epk` and addresses.

### 2.4 Layouts

| object | bytes | layout |
|---|---|---|
| G1 compressed | 48 | `flags ∣ x` (x big-endian) |
| G2 compressed | 96 | `flags ∣ x.c1` (48, big-endian) ‖ `x.c0` (48, big-endian) |
| G1 at infinity | 48 | `0xc0` followed by 47 zero bytes |
| G2 at infinity | 96 | `0xc0` followed by 95 zero bytes |

**Order of the Fq2 components:** in bytes it is **c1 first**. In the snarkjs JSON, `[c0, c1]` has c0 first (§7).

### 2.5 Decoding rules

A decoder MUST reject the encoding in any of these cases (errors in the reference code: `InvalidData` or `UnexpectedFlags`):
1. Wrong length (48 for G1, 96 for G2).
2. Bit 7 = 0 (uncompressed form, not allowed in PBIT).
3. Bit 6 = 1 with any other non-zero bit: bit 5, the remaining x bits, or for G2 the `x.c0` bytes.
4. Bit 5 = 1 with bit 7 = 0 or bit 6 = 1.
5. Any Fq component `≥ p` (non-canonical).
6. **Not on the curve.** No y exists for x: x³ + 4 (G1), or x³ + 4(1 + u) (G2), is not a square. Otherwise y is the root chosen by bit 5.
7. **Not in the prime-order subgroup of order r.** Required for every proof and VK point (spec §6.2, V2).
8. **Point at infinity** in a proof (A, B or C) or in `alpha_g1`, `beta_g2`, `gamma_g2`, `delta_g2` of a VK (spec 0.4+ V2; `pbit_circuit::proof_from_bytes`, `vk_from_bytes`).

### 2.6 Relation to the "ZCash BLS12-381" encoding, and common mistakes

For **BLS12-381** this encoding is **identical** to the ZCash/zkcrypto encoding: same flag bits, big-endian, G2 with c1 first. arkworks overrides its generic encoding for this curve. Implementers usually go wrong in five places:

1. **The generic arkworks encoding is different.** For other short-Weierstrass curves (BN254, Pallas, …) arkworks writes x **little-endian** and puts the flags in the top bits of the **last** byte (`ark-ff` `Fp::serialize_with_flags`, `bytes[output_byte_size − 1] |= flags`) [CODE]. Code copied from an arkworks BN254 reader does not decode PBIT points.
2. **Fr is little-endian, points are big-endian.** Both use 32/48-byte fixed-width fields, which makes the mismatch easy to miss.
3. **The u64 length prefix of the VK and PK sequences is arkworks-specific.** ZCash has no such prefix (§4, §6).
4. **snarkjs JSON** writes decimal coordinates, with G2 as `[[x.c0, x.c1], [y.c0, y.c1], ["1","0"]]`: c0 first, the opposite of the bytes.
5. **The sign bit is the lexicographic rule of §2.3**, not the parity of y.

## 3. Proof (192 bytes, spec §6.2 offset 471)

```
proof = A (G1, 48) ‖ B (G2, 96) ‖ C (G1, 48)
```

Each point is decoded as in §2 with every check of §2.5, including subgroup membership and infinity.

### Worked example: `vectors/crypto/groth16.json`, `txs[0]`

`txs[0]` is MINT 100. Values are printed by `decode.py`; every check passes.

**A**, bytes 0..48
- Byte 0 is `0xa1` = `1010 0001`:
  - compressed = 1, infinity = 0, y-largest = 1;
  - the masked high bits `0x01` belong to x.
- `x = 0x16ff9d797d4df108595f60f216a7b9120854ef8342a833c38734973ac0292560c0f18f776173686517c0533ab475d21`.
- Equal to `pi_a[0]` (decimal) of the snarkjs export. `pi_a[1]` satisfies `y² = x³ + 4`, and `y > p − y`, consistent with bit 5 = 1.

**B**, bytes 48..144
- Byte 48 is `0x8b`: compressed = 1, infinity = 0, y-largest = 0.
- `x.c1 = 0x0b78707b8cc60846582e648f57c15f8e94f67078d41231b56fe0157f18853e524d5c2da4cec64b8abfe50969b00f9943` (bytes 48..96, flags cleared).
- `x.c0 = 0x08ddff9ee40f2a6d9396b09bdada1b5574ef6735f0d3901b2d3abc6bb0f7e2fbdecae4d25b1344003abefa12a56f985c` (bytes 96..144).
- snarkjs `pi_b[0] = [x.c0, x.c1]`: matches with the order inverted.
- The twist equation holds, and the lexicographic rule (c1 first) gives 0, consistent with bit 5.

**C**, bytes 144..192
- Byte 144 is `0xa1`: y-largest = 1.
- `x = 0x1851fd13f5e8f71625a4d92d345e3d00997856aeb904e7340e9aee0111e7fb0c91ae39b9450ab5f8a1b7e03ca56c840`.
- Matches `pi_c`.

## 4. Verifying key (872 bytes for R_transfer v0.1)

```
vk = alpha_g1 (G1, 48)
   ‖ beta_g2  (G2, 96)
   ‖ gamma_g2 (G2, 96)
   ‖ delta_g2 (G2, 96)
   ‖ n_ic     (u64 little-endian, 8)        -- must be 11 = 10 public inputs + 1
   ‖ ic[0..n_ic] (G1, 48 each)               -- gamma_abc_g1 of Groth16
```

Size: `48 + 3·96 + 8 + 11·48 = 872`.

**Example.** In `vk_hex` of `groth16.json`, bytes 336..344 are `0b00000000000000`, i.e. `n_ic = 11`. The 15 points decode and match the snarkjs VK: `vk_alpha_1`, `vk_beta_2`, `vk_gamma_2`, `vk_delta_2`, `IC[0..10]`.

**Rules** (`pbit_circuit::vk_from_bytes`):
- every point as in §2.5;
- `n_ic = 11`;
- no infinity in alpha, beta, gamma, delta;
- `gamma_g2 ≠ delta_g2`;
- no trailing bytes;
- the re-encoding equals the input (canonical form).

**Identifier:** `vk_id = SHA256(vk bytes)`. Example: `315ce2eda87a989bedf3fa23ae22cd63666c07db1a61df5ea82bb15f5a48208b` (insecure setup, seed `0x2a`×32).

## 5. Public inputs and verification equation (reference)

```
x = (anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash)   (spec §5)
acc = ic[0] + Σ_{j=1..10} x_j · ic[j]
accept iff e(A, B) = e(alpha_g1, beta_g2) · e(acc, gamma_g2) · e(C, delta_g2)
```

Batch form with the weights `r_i` of spec §8.2.3:

```
Π e(r_i·A_i, B_i) · e(−(Σ r_i)·alpha, beta) · e(−acc_r, gamma) · e(−Σ r_i·C_i, delta) = 1
acc_r = (Σ r_i)·ic[0] + Σ_j (Σ_i r_i·x_{i,j})·ic[j]
```

## 6. Proving key (only to define `pk_sha256`)

```
pk = vk (as in §4)
   ‖ beta_g1  (G1, 48)
   ‖ delta_g1 (G1, 48)
   ‖ a_query    (u64 LE count ‖ G1 × count)
   ‖ b_g1_query (u64 LE count ‖ G1 × count)
   ‖ b_g2_query (u64 LE count ‖ G2 × count)
   ‖ h_query    (u64 LE count ‖ G1 × count)
   ‖ l_query    (u64 LE count ‖ G1 × count)
```

All points use the compressed encoding of §2. **`pk_sha256 = SHA256(pk bytes)`** (`pbit_circuit::pk_sha256`).

For the circuit R_transfer v0.1 (19,479 constraints) with the insecure setup seed `0x2a`×32 [REPL `research/D-crypto/logs/pk-layout.log`]:

| quantity | value |
|---|---|
| `a`, `b_g1`, `b_g2` count | 19,556 each (= number of variables) |
| `h` count | 32,767 (= 2^15 − 1) |
| `l` count | 19,545 (= witness variables) |
| total | **6,266,736 bytes** |
| `pk_sha256` | `cb3b5f03d4add4893e33cc638d7b184ac3511b1675324cd52b82220e02f0be95` |

`pk_save` writes exactly these compressed bytes (Δ10, F URGENT 16), so `pk_sha256` is the SHA256 of the distributed file. `pk_load_checked(path, pk_sha256)` checks the hash of the file bytes before deserializing them.
