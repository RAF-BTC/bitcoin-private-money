# PrivateBIT v0 — Protocol specification (DRAFT, not frozen)

Status: **DRAFT 0.15** (R_transfer v0.1), 2026-12-22. Δ15: review of the wallet and the relayer on Halo 2: records of older versions in a wallet, when a published envelope is final, what the rule on unpaid records means (A and C, wave 5). Δ14: review of the ledger, the reader and the circuit on Halo 2: random dummy inputs, final newlines of the pinned files, a source archive that builds, manifest encodings, where T19 is measured (F URGENT 32–38, 42; B U19, U20). Δ13: review of Δ12 by D, A and F: measured sizes and mempool limits, exactly ten public inputs, a single `vks` entry, the source archive pinned in the manifest, the parameter file format (D U14, A U-A6–U-A10, F URGENT 30–31). Δ12: Halo 2 replaces Groth16: Pallas field, Poseidon P128Pow5T3, 4,224-byte proof, record version 0x01, verifying key pinned by its text, no proving-key artifact (`decisions/04-halo2-migration.md`; the last Groth16 draft is 0.11, commit `109bc65`). Δ11: wallets verify their own proofs, budget for unpaid relaying, single-threaded verification per envelope, fixed v0 manifest parameters (F URGENT 24–27). Δ10: at least one chunk per envelope, proving-key pin over the distributed file, manifest points to the parameter and spec inscriptions, unpaid relayer fallback (F URGENT 15–21). Δ9: commit key derived from the payload, retention until the commit is spent, rebroadcast, manifest pin enforced (A review of C, C2/C3/C1). Δ8: anchor depth for batching (C review of A, R-1); exact proof length is already enforced by V1. Δ7: E REVIEW-of-spec (input filter, batch unit = envelope, overflow, halting, Poseidon round order, pk pin). Δ6: ambiguities found by the independent reader (F URGENT 9–14). Δ5: incremental nullifier accumulator in the state digest; manifest pins checked at start-up. Δ4: infinity point, digest byte order, commit-key fallback, carrier fee floor note (D, B). Δ3: envelope reading rule, canonical pushes, commit internal key (A W2–W4). Changes from DRAFT 0.1 follow F `REVIEW-of-D.md`, D `REVIEW-of-F.md`, C and E reviews of `decision.md`; marked **Δ2**. Author: coordinator. Working name "PrivateBIT" (PBIT).
Normative language: MUST, MUST NOT, SHOULD, MAY.
Scope: regtest prototype only. Since Δ12 there is no trusted setup, but the circuit and the code are **unaudited**. It MUST NOT be used with real value.

Sources this draft relies on:
- `decision.md` §6;
- `research/D-crypto/relation-draft.md` (relation R_transfer v0, constraints C1–C12, checks V1–V8);
- `research/A-core/REPORT.md` (transport limits);
- `research/B-ordinals/REPORT.md` (ord and Runes interaction);
- `research/F-adversary/acceptance-plan.md` (tests).

Each change from relation-draft v0 is marked **Δ**.

---

## 1. Conventions

| Item | Rule |
|---|---|
| `F` | **Δ12:** base field of the Pallas curve (the scalar field of Vesta), `p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001` |
| Field element encoding | 32 bytes, little-endian, **canonical**: the integer MUST be `< p`. A decoder MUST reject non-canonical encodings and MUST NOT reduce mod p (relation-draft V2, D U2) |
| `u32`, `u64` | little-endian fixed width |
| `varint` | Bitcoin CompactSize, minimal encoding REQUIRED |
| `bytes(n)` | n raw bytes |
| `varbytes` | `varint(len) ‖ bytes(len)` |
| `‖` | concatenation |
| `SHA256`, `HMAC-SHA512` | as standard |
| secp256k1 points | 33-byte SEC1 compressed |

Network magic for domain separation (4 bytes): regtest `0xfabfb5da`. Others reserved.

## 2. Hash functions

### 2.1 Poseidon instances

**Δ12.** Every in-circuit hash is `H_tag(x_1..x_n)`: a sponge over the Poseidon permutation `P128Pow5T3` on `F`, the instance used by Zcash Orchard:
- width 3, rate 2;
- S-box `x^5`;
- `R_F = 8`, `R_P = 56`.

The sponge works as follows:
- the initial state is `(0, 0, tag)`: the tag is the capacity element;
- the inputs are padded with zeros to an even count. Each tag has a fixed arity, so the padding is unambiguous;
- the inputs are absorbed two at a time: add them to state elements 0 and 1, then apply the permutation;
- the output is state element 0 after the last permutation.

So arity 1 and 2 cost one permutation, arity 3 costs two and arity 5 costs three. The tags are below 2^64, so they never equal the capacity values `L·2^64` of Orchard's fixed-length domains.

Round constants and the MDS matrix are those of `halo2_poseidon 0.2.1` for the Pallas base field. No new constants are generated. They are exported **byte-exactly** to `params/poseidon-pallas-p128pow5t3-v0.json`, whose SHA256 is pinned in the manifest. **Δ13:** the file holds the 64×3 round constants and the 3×3 MDS matrix as `0x`-prefixed big-endian hexadecimal integers of 64 digits, as its `element_encoding` field states. The pin is the SHA256 of the file bytes, final newline included.

**Δ13 — independent regeneration, done.** F regenerated the 192 round constants and the MDS matrix with the Grain LFSR procedure and obtained the same values (`acceptance/results/poseidon-pallas-regen-report.json`).

| tag | name | arity | definition |
|---|---|---|---|
| 1 | AK | 1 | `ak = H_AK(ask)` |
| 2 | NK | 1 | `nk = H_NK(nsk)` |
| 3 | OWN | 2 | `a_pk = H_OWN(ak, nk)` |
| 4 | CM | 5 | `cm = H_CM(owner, v, asset, rho, rcm)` |
| 5 | NF | 2 | `nf = H_NF(nk, cm)` |
| 6 | RHO | 3 | `rho_j = H_RHO(nf_0, nf_1, j)` |
| 7 | MT | 2 | Merkle node |
| 8 | ASSET | 1 | `asset = H_ASSET(asset_id)` |

### 2.2 ext_hash

```
ext_hash = int_BE(SHA256("PBIT/v0/ext" ‖ M)) mod 2^253
```

The result is always `< p`. `M` is defined in §6.3.

## 3. Keys and addresses

### 3.1 Seed

The seed is a BIP-39 mnemonic of 12 or 24 words, with an empty passphrase unless the user sets one. From it the wallet derives `seed64` with the standard BIP-39 PBKDF2.

The backup is **the mnemonic plus the birth height**, nothing else.

### 3.2 Derivation

`KDF(label) = HMAC-SHA512(key = "PBIT/v0/" ‖ label, msg = seed64)`

| Key | Definition |
|---|---|
| `ask` | `int_LE(KDF("ask")) mod p` (512-bit reduction) |
| `nsk` | `int_LE(KDF("nsk")) mod p` |
| `ivk_enc` | `int_BE(KDF("enc")[0..32]) mod n_secp`; if 0, use label "enc1" |
| `commit_key(P)` | **Δ9:** `int_BE(KDF("commit/" ‖ SHA256(P))[0..32]) mod n_secp` for the envelope payload `P`; if 0, use label `"commit1/" ‖ SHA256(P)`. A per-payload key has no counter, so a restored wallet never reuses a key (A REVIEW-of-C-code C2), and every reveal shows a different internal key, so publications are not linkable through the control block. Relayers derive their commit keys the same way from their own seed |

`commit_key_i` is used for the self-publish commit outputs (§7.2). Deriving it from the seed means a commit confirmed without its reveal is recoverable.

**Δ5 correction (C W2-2).** The commit output key is the internal key tweaked by the leaf hash, and the leaf contains the record. Finding and sweeping an unrevealed commit therefore needs the seed **and the record bytes**: the seed alone is not enough. Wallets MUST keep every self-published record **and its raw commit and reveal transactions** in durable storage, not in the rebuildable cache, until the commit output is spent (by the reveal with 6 confirmations, or by a cancellation). Expiry of the record does not release this obligation (Δ9, C3). Wallets SHOULD offer a cancel command that sweeps an unrevealed commit through the key path, and SHOULD rebroadcast pending commit/reveal transactions after a reorg: anti-fee-sniping `nLockTime` makes them non-final after a one-block reorg, and Core drops them from the mempool (A finding). Losing that storage before then can lock the commit amount (a few hundred sat). This partly fixes the loss case documented in A §11.

### 3.3 Public keys

```
ak     = H_AK(ask)
nk     = H_NK(nsk)
a_pk   = H_OWN(ak, nk)
PK_enc = ivk_enc · G        (secp256k1)
```

Capabilities, as in relation-draft §2:
- `(ask, nsk, ivk_enc)`: spend;
- `(ak, nk, ivk_enc)`: full view;
- `(a_pk, ivk_enc)`: incoming view.

### 3.4 Address encoding

The address is bech32m, with:
- HRP `pbrt` on regtest;
- data = `0x00 (address version) ‖ a_pk (32, LE canonical) ‖ PK_enc (33)`.

That is 66 bytes, about 117 characters. The 90-character limit of BIP-173 does not apply, as in BIP-352. Decoders MUST check that `a_pk` is canonical and `PK_enc` is on the curve.

## 4. Notes, commitments, nullifiers, tree

- **Note:** `n = (owner, v, asset, rho, rcm)`, with:
  - `owner = a_pk` of the recipient;
  - `v ∈ [0, 2^64)`;
  - `asset = H_ASSET(asset_id)`, where `asset_id = int_LE(SHA256("PBIT/v0/asset" ‖ manifest_id_bytes)) mod p`. In v0 there is **exactly one asset per deployment**.
- **Randomness:** `rcm = int_LE(SHA512("PBIT/v0/rcm" ‖ rseed)) mod p`, where `rseed` is 32 bytes chosen uniformly by the sender.
- **Commitment:** `cm = H_CM(owner, v, asset, rho, rcm)`.
- **Nullifier:** `nf = H_NF(nk, cm)`.
- **Output rho:** `rho_j = H_RHO(nf_0, nf_1, j)` for `j ∈ {0, 1, 2}`.
- **Tree:**
  - incremental binary Merkle tree of depth 32, with leaves `cm` in ledger order (§8.1);
  - the empty leaf is `0`;
  - an internal node is `H_MT(left, right)`.
- **Roots:** `root(h)` is the root after all valid records of block `h` (active chain) are applied. If a block changes nothing, its root equals that of the previous block.

## 5. Relation R_transfer v0.1 (2 inputs, 3 outputs)

**Δ from relation-draft v0: one more output.** Output index 2 carries the relayer fee note. When no relayer is used it is a zero-value note to the sender. Reason: decision.md §6.13. The internal relayer fee is a private note bound by the proof (C REVIEW-of-A §2.1); paying it as public `v_pub_out` would take value out of the pool.

### Proof system (Δ12)

The relation is proved with Halo 2 (`halo2_proofs` 0.4.2): PLONKish arithmetisation, inner-product-argument commitments over the Vesta curve, Blake2b transcript. There is **no trusted setup** and no proving-key file: prover and verifier derive their keys from the circuit.

| Parameter | Value |
|---|---|
| rows | `2^11` (k = 11) |
| layout | two lanes: 9 advice, 22 fixed and 1 instance column |
| lookups | one, an 8-bit range table; each 64-bit value is 8 lookups |
| degree | 6 |
| proof | exactly **4,224 bytes** |

Only this layout is valid in v0. A one-lane layout (k = 12, 3,232-byte proof) verifies in 10.9–11.4 ms and breaks the spam criterion of §8.2 (12.3 µs/vB).

### Public inputs (10, in this order)

```
x = (anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash)
```

### Witness

```
w = (ask, nsk, asset,
     for i ∈ {0,1}: v_in_i, rho_in_i, rcm_in_i, path_bits_i[32], siblings_i[32],
     for j ∈ {0,1,2}: owner_out_j, v_out_j, rcm_out_j)
```

### Constraints

C1–C12 as in relation-draft §4, with `j` ranging over `{0, 1, 2}` in C6–C8, plus two new constraints. C10 becomes:

```
v_in_0 + v_in_1 + v_pub_in ≡ v_out_0 + v_out_1 + v_out_2 + v_pub_out
```

Both sides are `< 4·2^64 < p`, so there is no modular wrap.

**Δ2 — C13, distinct nullifiers.** `(nf_0 − nf_1) · inv_nf = 1` for a witness `inv_nf`. Without it the same note used as both inputs gives a valid proof that turns 63 into 126; only the validator would stop it (F REVIEW-of-D A1). V4 keeps the check as defence in depth.

**Δ2 — C14, non-vacuity.** `(v_in_0 + v_pub_in) · inv_nv = 1`. The first input is real, or value enters publicly. This forbids pure-dummy zero-value records, which are valid but useless and grow the state (F A2e). Wallets MUST place a real note in input 0.

**Δ12 — binding assumption.** The public inputs are absorbed into the Fiat–Shamir transcript, so a proof does not verify under a different `ext_hash`: measured on a circuit variant that leaves `ext_hash` unconstrained (D2, mutant 11). That a third party cannot derive a *different* valid proof for the same statement is not proved here; it is a declared protocol **assumption**. A record is identified by its nullifiers, never by its proof bytes (F A6, B R3).

**Δ2 — C12 binding.** The circuit only carries `ext_hash`. The prototype of D computed it over `nf‖cm` only (F C12). Implementations MUST compute it from M exactly as in §6.3, and acceptance MUST test that changing any byte of M invalidates the proof (T32).

**Δ14 — dummy inputs (F URGENT 35).** V8 inserts `nf_0` and `nf_1` even when the input is a zero-value dummy, and a MINT has two of them. A wallet MUST draw `rho` and `rcm` of every dummy input from fresh randomness for every record. If they come from the seed and a counter, a wallet restored from its words repeats a nullifier, and the ledger rejects the record at V4.

**Δ14 — anchor of a record without real inputs.** The Merkle check of the relation applies to inputs with a value. When both inputs are dummies, as in the MINT a wallet makes, no constraint depends on `anchor`: the proof still binds it as a public input, and V3 still checks it.

**Pending:** the independent review of this relation (F, REVIEW-of-D) may add or change constraints. This section will be updated before freeze.

## 6. Records

### 6.1 Record kinds

| kind | name | v_pub_in | v_pub_out | asset_pub | extra |
|---|---|---|---|---|---|
| `0x01` | TRANSFER | 0 | 0 | 0 | — |
| `0x02` | MINT | > 0 | 0 | `asset` | issuer signature |
| `0x03` | BURN | 0 | > 0 | `asset` | destination |

### 6.2 Byte layout (record version 0x01)

| offset | size | field |
|---|---|---|
| 0 | 1 | `record_version` = 0x01 (**Δ12**; 0x00 was the Groth16 layout and is ignored) |
| 1 | 1 | `kind` |
| 2 | 1 | `vk_index` (index into the manifest's verifying keys) |
| 3 | 4 | `anchor_height` (u32) |
| 7 | 4 | `expiry_height` (u32; the record is invalid in blocks with height > expiry; 0xFFFFFFFF = none) **Δ2** |
| 11 | 32 | `nf_0` |
| 43 | 32 | `nf_1` |
| 75 | 32 | `cm_0` |
| 107 | 32 | `cm_1` |
| 139 | 32 | `cm_2` |
| 171 | 33 | `epk` (secp256k1) |
| 204 | 89 | `ct_0` |
| 293 | 89 | `ct_1` |
| 382 | 89 | `ct_2` |
| 471 | 4224 | `proof`: the Halo 2 proof transcript, exactly 4,224 bytes (**Δ12**). Its points and scalars are checked by V7 |
| 4695 | var | kind tail: MINT `u64 v_pub_in ‖ bytes(64) issuer_sig`; BURN `u64 v_pub_out ‖ varbytes dest` (dest ≤ 80 bytes); TRANSFER empty |
| … | var | `varbytes memo` (≤ 512 bytes; v0 wallets write length 0) |

Sizes: TRANSFER 4,696 B, MINT 4,768 B.

The anchor root is **not** transmitted. The validator looks it up as `root(anchor_height)` on its active chain.

### 6.3 Message M (input of ext_hash)

```
M = magic(4) ‖ record_version(1) ‖ kind(1) ‖ vk_id(32)
  ‖ u32 anchor_height ‖ anchor_block_hash(32) ‖ u32 expiry_height
  ‖ epk(33) ‖ ct_0 ‖ ct_1 ‖ ct_2
  ‖ [MINT: u64 v_pub_in] ‖ [BURN: u64 v_pub_out ‖ varbytes dest]
  ‖ varbytes memo
```

- `vk_id` = SHA256 of the pinned verifying-key text (§9, **Δ12**).
- `anchor_block_hash` = the hash, in internal byte order, of the active-chain block at `anchor_height`. It binds the record to one branch: a chain split or a reorg past the anchor makes the proof invalid on the other branch (A REVIEW-of-C §2.6).
- The validator **recomputes** M from the record and its own view of the chain. It never reads M from the record.

### 6.4 Note ciphertexts (E1)

The sender picks one ephemeral secret `esk` per record and publishes `epk = esk·G`. For each output `j`:

```
S_j  = esk · PK_enc_j                        (x-only 32 bytes of the shared point)
k_j  = HMAC-SHA512(key="PBIT/v0/note", msg = S_j ‖ epk ‖ u8(j))[0..32]
pt_j = 0x00 (note version) ‖ u64 v ‖ bytes(32) rseed ‖ bytes(32) asset_hint   = 73 B
ct_j = ChaCha20-Poly1305(k_j, nonce = 12 zero bytes, aad = "PBIT/v0", pt_j)   = 73 + 16 = 89 B
```

- `asset_hint` is the 32-byte LE encoding of `asset`. It is redundant in v0 (single asset); it is kept so the format can extend to several assets.
- **Recipient check.** The recipient computes `ECDH(ivk_enc, epk)` once per record and tries `j = 0, 1, 2`. On AEAD success it recomputes `rcm` and `rho_j` and accepts the note **only if** `H_CM(a_pk, v, asset, rho_j, rcm) = cm_j`.
- The ciphertexts are inside M, so no third party can change them (E1). A malicious sender can still publish an unreadable ciphertext: G2 holds only towards honest senders until E2 ships. This is a declared limit.

### 6.5 MINT authorisation

```
issuer_sig = BIP340_sign(issuer_key, SHA256("PBIT/v0/mint" ‖ record[0..4703]))
```

`record[0..4703]` is everything before the signature. The issuer x-only public key is in the manifest.

## 7. Transport

### 7.1 Envelope

A record batch travels in a **generic tapscript envelope** inside a script-path spend (decision.md §6.9):

```
<32-byte x-only key> OP_CHECKSIG
OP_FALSE OP_IF
  <push "PBIT"> <push 0x00 (envelope version)> <push chunk_1> … <push chunk_k>
OP_ENDIF
```

- **Pushes (Δ3, A W3).** Every data push MUST use the *canonical push for its length*, which is **not** BIP62 minimal push: `OP_PUSHBYTES_n` for 1–75 bytes (single bytes too: the envelope version is `OP_PUSHBYTES_1 0x00`, never `OP_0`, and `OP_1`…`OP_16`/`OP_1NEGATE` are never used for data), `OP_PUSHDATA1` for 76–255, `OP_PUSHDATA2` for 256–520. Zero-length pushes are not allowed.
- **Chunk size.** Each chunk MUST be ≤ 520 bytes (consensus).
- **At least one chunk (Δ10, F URGENT 15).** An envelope MUST carry at least one chunk after the version push. A leaf with zero chunks is not a PBIT envelope and is ignored.
- **Encoders** MUST emit only pushes between `OP_IF` and `OP_ENDIF`. A data byte outside a push can be an OP_SUCCESS and make the commit spendable by anyone (A U7, B REVIEW-of-E (a)).
- **Decoders** MUST ignore any envelope that contains a non-push opcode between `OP_IF` and `OP_ENDIF`.
- **Payload.** `payload = chunk_1 ‖ … ‖ chunk_k = varint(n_records) ‖ for each record: varbytes(record)`.
- **Where readers look (Δ3, A W2; Δ7, E).** Readers inspect only inputs that are **taproot script-path spends**: the prevout scriptPubKey is witness v1 with a 32-byte program, the witness has at least 2 elements, no annex (last element not starting with 0x50), and the last element is a control block (length 33 + 32k, k ≤ 128, first byte & 0xfe = 0xc0). The tapscript is then the second-to-last element. Inputs of any other type (P2WSH, P2WPKH, key path) are never read: their witness arguments can be malleated by third parties. The leaf MUST be **exactly** `<32-byte key> OP_CHECKSIG OP_FALSE OP_IF <pushes> OP_ENDIF`, with nothing after `OP_ENDIF`. Any other leaf, including one with two envelopes, is ignored. So there is at most **one envelope per input**. Envelopes are taken in input order; a transaction MAY carry several envelopes, one per input.
- **Record identifier.** `(txid, input_index, record_index)`. Wallets track their own records by nullifier, not by txid (C REVIEW-of-A §2.3).

### 7.2 Publication modes (none is mandatory)

1. **Self-publish.**
   - The wallet funds a commit output `P2TR(internal = commit_key_i, leaf = envelope with key = commit_key_i)` from its own BTC wallet. **Δ3 (A W4):** the internal key is the signing key, not NUMS, so an unrevealed commit can be swept through the key path **without publishing the envelope** (cancellation). A relayer does the same with its own key.
   - It then spends that output in a reveal signed with `commit_key_i`, which can be in the same 1p1c package.
   - Consequence: the funding UTXO identifies the payer (FC-FEE-1), and the wallet MUST warn about it.
2. **Relayer.**
   - The user hands the record bytes to any relayer over any channel. The relayer includes them in its **own** envelope, possibly batched with other users' records, and pays every BTC fee.
   - The user's BTC wallet is not involved.
   - Fee: output 2 of the record pays the relayer's fixed internal fee to the relayer's address (§5).
   - If the relayer refuses or delays, the user re-publishes the same record through another relayer or mode 1. Nullifiers make re-publication idempotent.

**Δ12, Δ13 — sizes, measured on regtest (A, `transport/large_records.csv`).**
- Self-publishing one TRANSFER record costs 1,440 vB: 154 for the commit and 1,286 for the reveal. The commit depends on the coin that funds it: 165 vB was also measured (C).
- Each further record in the same envelope adds 1,181.53 vB.
- A carrier of standard weight (400,000 WU) holds at most 84 TRANSFER records, or 83 MINT. A block holds 842.
- Carriers are version 2 transactions, so the 1,000 vB limit of TRUC children does not apply to a reveal. The limits that do apply are the mempool cluster (101,000 vB, 64 transactions) and the package (404,000 WU, 25 transactions). A publisher MUST keep the commit, the reveal and their unconfirmed ancestors inside both. In practice each large envelope is funded from a confirmed coin.
- `submitpackage` is not atomic: when the node refuses the reveal, the commit is already in the mempool. A publisher SHOULD ask the node first (`testmempoolaccept` on the pair) and broadcast nothing if the reveal would be refused.

**Δ15 — after publication (A, C).** A publisher MUST keep the signed commit and reveal and the payload until the spend of the commit output has 6 confirmations. A reorg can evict both transactions, and the payload is needed to derive `commit_key` and take the bitcoin of the commit back. While the reveal can still be mined, the publisher MUST NOT put the same record in another envelope: absence from its own mempool does not show that the reveal is lost.

**Δ from decision.md §6.12.** The draft listed a mode in which the user signs the reveal with `SINGLE|ANYONECANPAY`. It is dropped from v0:
- integrity of the record comes from the proof (`ext_hash`) and from the taproot commitment of the leaf, not from the user's signature;
- a user signature would add the wallet fingerprint documented by F (P6).

### 7.3 G5 artifacts

These are published as standard **ord inscriptions** (usual content-type in parentheses):
- the manifest (`application/json`);
- the pinned verifying-key text (`text/plain`, 55,992 bytes; **Δ12**);
- the source archive (`application/x-xz`; **Δ13**);
- the Poseidon parameters (`application/json`);
- this spec (`text/markdown`);
- the read-only verifier (`text/html`).

The manifest references the others by SHA256 and inscription id. **Δ14 (F URGENT 33):** the content-type is informative and no client checks it, because the SHA256 fixes the bytes. The wallet of ord 0.29.2 adds `;charset=utf-8` to text files and does not accept the `.xz` extension: the source archive needs either an envelope written by another tool or the `.bin` extension (`application/octet-stream`).

## 8. Ledger

### 8.1 Order

Records are processed in the order (block height, tx position in the block, input index, record index). There is at most one envelope per input (§7.1). The mempool is **never** final state.

### 8.2 Validation (per record, atomic)

A record that fails any check is ignored entirely and changes nothing.

| # | Check |
|---|---|
| V0 | `height ≥ manifest.activation_height`; the record lies in an envelope as in §7.1 |
| V1 | Format. Exact length for the kind. Known `record_version`, `kind` and `vk_index` (unknown values: ignore the record). Memo ≤ 512, dest ≤ 80 |
| V2 | Canonical encoding of every field element (`nf_*`, `cm_*`), valid `epk` point. Done **before** any state lookup. **Δ12:** the proof is opaque until V7; its length is fixed by V1 |
| V3 | `anchor_height ∈ [height − W, height − 1]`, with `W = manifest.anchor_window` (v0: **2016**, Δ2: a 144-block window forced users who follow the randomised delay policy to re-prove online, C review). `anchor = root(anchor_height)`. Also `height ≤ expiry_height` |
| V4 | `nf_0 ≠ nf_1`, and neither is in the nullifier set, which includes earlier records of the same block **and of the same transaction** |
| V5 | Kind rules: <br>• TRANSFER: `v_pub_in = v_pub_out = asset_pub = 0` <br>• MINT: `issuer_sig` valid and `minted + v_pub_in ≤ supply_cap`; `asset_pub = asset` <br>• BURN: `v_pub_out ≤ S` (turnstile); `asset_pub = asset` |
| V6 | Recompute M (with `anchor_block_hash` from the active chain) and `ext_hash` |
| V7 | `Halo2.Verify(vk[vk_index], x, proof) = 1` (**Δ12**). `x` has **exactly 10** elements: the number of public inputs is not part of the verifying key, and a proof also verifies with extra inputs equal to zero (Δ13, F URGENT 31). The verifier MUST reject a proof that contains a non-canonical point or scalar encoding or the point at infinity, and MUST consume all 4,224 bytes. `halo2_proofs` does not check that the input was fully consumed, so the caller does (Δ13, D U14) |
| V8 | Apply: insert `nf_0, nf_1`; append `cm_0, cm_1, cm_2`; update `minted`, `burned`, and the public supply `S = minted − burned` |

At the end of each block the ledger records `root(h)` and `block_hash(h)`.

**Δ2 — carrier-transaction rules (spam defence, D REVIEW-of-F, F REVIEW-of-D).**

1. **V-1, fee floor.** (Δ7, E: `vsize = ceil(weight / 4)` of the carrier transaction alone; fees paid by a CPFP child do **not** count, so relayers MUST put the fee in the carrier itself. Wallets and relayers MUST sign carriers with SIGHASH_DEFAULT or SIGHASH_ALL only, so nobody can add inputs and change the fee rate.) (Δ4, B U10: Core v32.1 relays and mines down to 0.1 sat/vB, so a record paid below the floor is **mined but ignored**; wallets and relayers MUST pay at least `min_carrier_feerate`.) Before decoding any record of a transaction, compute its fee rate `(Σ prevout values − Σ output values) / vsize`. If it is below `manifest.min_carrier_feerate` (v0: 1 sat/vB), every record of that transaction is ignored. The check uses only block data and prevouts (`getblock` verbosity 3), so it is deterministic.
2. **Cheap checks first, per record.** V0–V6 run record by record against a *staged* copy of the state, which already contains the earlier records of the same transaction. A record that fails a cheap check is dropped **individually**. A duplicate or expired record therefore never voids other users' records in the same batch.
3. **Proof check, all or nothing per envelope (Δ7, E; Δ12).** The unit is the **envelope** (one input), not the whole transaction: a third party able to add inputs to a carrier signed with ANYONECANPAY could otherwise inject an invalid record and void honest records of other inputs. Normative semantics: the records of an envelope that passed V0–V6 are accepted only if **every** proof is individually valid. A reader MAY use Halo 2 batch verification as an optimisation, and MUST then fall back to individual verification when the batch fails, so that the verdict never depends on random weights. If any proof is invalid, **all** records of that envelope are void and the staged state is rolled back to the start of that envelope; later envelopes of the same transaction are processed normally. Relayers MUST verify each proof individually before including it. **Δ14 (F URGENT 38):** since the proof is opaque until V7, a malformed proof, random bytes included, voids its envelope like any other invalid proof. With Groth16 it was dropped alone at V2. This is intended: the relayer's own check is the defence.
4. **Commit.** Otherwise the staged state is committed.

The spam criterion is expressed as client CPU per vB of invalid data, independent of fees: target ≤ 10 µs/vB on the reference machine (D). **Δ12, Δ13:** one verification costs 6.5–6.9 ms of CPU on one thread, about 5.5–5.9 µs/vB of record (`benchmarks/results/halo2_spam.csv`, D wave 5). **Δ14 (B U19, F URGENT 36):** T19 is measured on an otherwise idle machine and on two layouts: one record per envelope, and carriers filled with envelopes of 83 records in which only the last proof is invalid. The second is the costlier one per vB. The margin is about 1.5 times, and a loaded machine uses it up.

**Envelope size (Δ13, A).** The limit of 84 records per envelope is relay policy, not consensus: a miner can include a larger envelope, and one with 840 records was mined and read back. Readers MUST NOT assume a bound on the records of an envelope other than the block weight.

### 8.3 Reorgs

- The ledger keeps an undo log per block: nullifiers added, leaf count before the block, supply deltas.
- When a block arrives whose parent is not the ledger's tip, the ledger:
  1. finds the fork point;
  2. undoes blocks back to it;
  3. applies the new branch.
- Two independent implementations fed the same chain MUST produce identical `(root, nullifier set, S)` at every height (§5 of the mandate). Agreement shows determinism, not soundness (F FC-FORGE-4).

### 8.4 State summary

The canonical state digest at height h is:

```
SHA256("PBIT/v0/state" ‖ u32 h ‖ root(h) ‖ u64 leaf_count
       ‖ nf_acc(h) ‖ u64 minted ‖ u64 burned)

nf_acc(h) = SHA256("PBIT/v0/nfacc" ‖ nf_acc(h−1) ‖ sorted nullifiers inserted in block h)
nf_acc(activation_height − 1) = 32 zero bytes
```

- Δ4 (B U11): "sorted nullifiers" is the concatenation of the 32-byte little-endian canonical encodings, sorted in ascending lexicographic **byte** order. `root(h)` is likewise encoded as 32 bytes LE.
- Δ5 (D REVIEW-of-B-code B2): the nullifier part is an **incremental accumulator**, not a hash of the whole set. Hashing the whole set made each block cost O(N) and restore quadratic (measured: 94 ms per block at 10^6 nullifiers). A block with no new nullifiers still chains, so `nf_acc(h)` is defined at every height. On reorg the stored per-height values are reused.

Both readers print it at every block.

### 8.5 Clarifications (Δ6, from the independent reader, F URGENT 9–14)

1. **Anchors before activation.** `root(h)` for every `h < activation_height` is the empty-tree root. A record MAY anchor at `activation_height − 1`, within the V3 window. Wallets MUST accept such anchors; this is the normal case for the first MINT.
2. **Payload framing errors.** If the payload of an envelope does not decode (§7.1 framing: bad varint, length overrun, trailing bytes), **all records of that envelope** are ignored. Other envelopes of the same transaction are processed normally. Records of a framed envelope that fail record-level decoding are dropped individually (V1/V2).
3. **Zero public amounts.** MINT requires `v_pub_in > 0` and BURN requires `v_pub_out > 0` (V5). Records with a zero public amount of those kinds are rejected, even with a valid proof.
4. **Verifying keys (Δ12, Δ13).** A client derives the verifying key from its own circuit code and renders its pinned text. It MUST refuse to start unless the SHA256 of that text equals `vk_sha256` in the manifest (§9). The same text is inscribed, so a reader that does not share the circuit code can verify proofs from the chain alone. The text does **not** show that the key encodes R_transfer: the key of a circuit without the output range check differs from the real one in only 7 of its 38 commitments, and accepts a proof that turns 100 into 200 (F URGENT 30). What the key means is established by regenerating it from the circuit source, which is inscribed and pinned for that purpose (§9, `source_inscription`).
5. **Digest output (non-consensus).** Tools print one line per height: `<height> <lowercase hex of the 32-byte digest>`. This makes the two readers directly diffable.


6. **Arithmetic (Δ7, E).** `minted`, `burned` and every sum in V5 use exact (unbounded or checked 128-bit) integers. A MINT that would make `minted > supply_cap`, or a BURN that would make `burned > minted`, is rejected. `supply_cap` MUST be ≤ 2^63.
7. **Missing data halts (Δ7, E).** A reader that cannot obtain a block, or the prevouts of any of its transactions, MUST stop at the previous height and report it. It MUST NOT skip the block or treat records as invalid. Skipping would silently fork its state.
8. **Poseidon round order (Δ7, E; Δ12).** For each of the `R_F/2 + R_P + R_F/2` rounds, in order: (i) add the round constants to every state element; (ii) apply `x^5` to every element in full rounds, or to `state[0]` only in partial rounds; (iii) multiply by the MDS matrix, `new[i] = Σ_j mds[i][j]·state[j]`. The sponge output is `state[0]` (§2.1).
9. **Ephemeral keys (Δ7, E).** Senders MUST NOT reuse `esk` across records. Wallets derive it from fresh randomness for every record.
10. **Proving key (Δ12).** There is none to distribute: a wallet derives it from the circuit at start-up. The `pk_sha256` pin of earlier drafts is removed.
11. **Verification threads (Δ11, F URGENT 26; Δ12; non-consensus).** Readers SHOULD verify the proofs of one envelope on a single thread and parallelise only across envelopes, on ordinary threads and not from inside a thread-pool job. The spam threshold of 10 µs/vB of CPU (T19) is measured in that configuration: one proof costs 6.5–6.9 ms of CPU on one thread and 12.2–12.5 ms when the verifier itself spreads over 10 threads.

## 9. Manifest (genesis)

A JSON object with sorted keys and no insignificant whitespace (RFC 8785 JCS subset), inscribed as an ord inscription:

```json
{"activation_height":H,"anchor_window":2016,
 "asset":{"decimals":0,"issuer_xonly":"<hex32>","name":"PBIT-TEST","supply_cap":21000000},
 "min_carrier_feerate":1,"network":"regtest",
 "poseidon_params_inscription":"<id>","poseidon_params_sha256":"<hex>","protocol":"PBIT",
 "source_inscription":"<id>","source_sha256":"<hex>",
 "spec_inscription":"<id>","spec_sha256":"<hex>","version":0,
 "vks":[{"index":0,"system":"halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2","vk_inscription":"<id>","vk_sha256":"<hex>"}]}
```

The line breaks are for reading only: the inscribed object has none. The keys are shown in their normative sorted order (Δ13, D U14).

- `manifest_id_bytes` = the 36-byte ord inscription id (`txid` internal order ‖ u32 index). It defines `asset_id`.
- **Encodings (Δ14, F URGENT 37).** Hexadecimal strings are lowercase. `activation_height` is an integer from 0 to 2^32 − 1. Integers are written as plain decimal digits, also above 2^53, where RFC 8785 would switch to floating-point notation. A client MUST reject any other form.
- **Fixed v0 parameters (Δ11, F URGENT 27).** In version 0, `anchor_window` MUST be 2016, `min_carrier_feerate` MUST be 1, `asset.decimals` MUST be 0, `supply_cap` MUST be between 1 and 2^63, and `asset.name` MUST be 1 to 32 printable ASCII characters (0x20–0x7e). A client MUST reject a manifest that breaks any of these rules.
- **Everything reachable from the manifest (Δ10, F URGENT 17; Δ12).** `poseidon_params_inscription`, `spec_inscription`, `source_inscription` and each `vk_inscription` are ord inscription ids (`<txid>i<index>`). Starting from the manifest id alone, a client finds on Bitcoin the pinned verifying-key text, the Poseidon parameters, this specification and the source archive, and checks each one against its `*_sha256` pin. The crates that the source depends on are the only part that stays off-chain (see below).
- **Verifying-key text (Δ12).** `vk_inscription` holds the text that `halo2_proofs` 0.4.2 renders for the pinned verifying key: field moduli, evaluation domain, constraint system, fixed and permutation commitments. `vk_sha256` is the SHA256 of those bytes and equals `vk_id` (§6.3). **Δ14 (B U20):** the 55,992 bytes have **no** final newline, while the Poseidon parameter file ends with one. The text format belongs to that crate version, so the version is part of `system`.
- **Proof system string (Δ12).** A client MUST reject a manifest whose `vks[0].system` it does not implement. In v0 the only value is the one above.
- **One verifying key (Δ13, D U14).** In v0 `vks` has exactly one entry, with `index` 0. A client MUST reject any other shape.
- **Source archive (Δ13, F URGENT 30; Δ14, F URGENT 32).** `source_inscription` holds the source of the reference implementation: `Cargo.toml`, `Cargo.lock` and the directories `crates`, `params` and `vectors`, as a `tar` file compressed with `xz`. It MUST contain every member of the workspace, because `cargo` refuses to build if one is missing. `source_sha256` is the SHA256 of the inscribed bytes. To check the key, unpack the archive and run `cargo run --release -p pbit-circuit --example vk_text`: the SHA256 of the output MUST equal `vk_sha256`. The external crates, `halo2_proofs` included, are **not** in the archive: `Cargo.lock` pins them by checksum and they are downloaded. Clients check the pin when they fetch the archive; they do not need it to run.
- Clients are configured with `manifest_inscription_id` and its SHA256. Δ5 (D B3): at start-up a client MUST check that the SHA256 of the text of its own verifying key equals `vk_sha256`, and that the Poseidon parameters it uses are the pinned ones, and refuse to run otherwise. **Δ14 (F URGENT 34):** the parameter file also holds free descriptive fields, so an independent client cannot regenerate it byte by byte. It checks the SHA256 of the file it received and compares the constants in the file with those it generates or embeds. That pin is the **only** trust root outside the chain, and it is a public value.

**Δ2 — no automatic adoption.** A client MUST NOT switch to a new manifest, VK or rule set unless its user explicitly chooses to (E review of decision.md, point 14). Otherwise whoever publishes manifests could admit a minting verifier. Manifest fields added: `min_carrier_feerate` (sat/vB, v0: 1); `anchor_window` = 2016.

## 10. Wallet behaviour (normative where marked)

- **Scanning.** Full scan of all records from the birth height. The wallet MUST NOT query third parties about specific records.
- **Anchor choice (Δ8).** The wallet SHOULD choose an anchor at depth ≥ 6 confirmations. A relayer MUST NOT batch a record whose anchor is shallower than 6 blocks together with other users' records: a reorg of the anchor block voids the whole envelope (§8.2.3), honest records included (C REVIEW-of-A-code R-1). Such a record waits or travels alone in its own envelope. User-visible effect: a note received less than about an hour ago is spent through a relayer only after it reaches that depth.
- **Privacy prompts** (SHOULD, from F REVIEW-wave1 §4). The wallet shows:
  - a randomised delay suggestion before a BURN;
  - a warning when a BURN amount equals a MINT or receipt amount;
  - a warning that self-publish exposes the payer;
  - an estimate of the current anonymity set: the number of distinct records in the last N blocks.
- **Own proofs (Δ11, F URGENT 24; Δ12).** A wallet MUST verify every proof it builds against the VK pinned in the manifest before it stores, exports or publishes the record, and MUST discard the record if verification fails. Since Δ12 no proving key is downloaded, so the subverted-key attack of F is gone; the check stays as a guard against a faulty build.
- **Relayer fallback (Δ10, F URGENT 19; Δ11, F URGENT 25).** A relayer MAY accept a record whose fee note it cannot decrypt, as unpaid work (an operator policy, off by default). A relayer that does so MUST bound it with a budget set by the operator: a maximum number of unpaid records per block and a maximum of sats per day spent on them. Unpaid records never travel alone in their own envelope; they wait until their anchor is at least 6 blocks deep. **Δ15:** this concerns the envelopes of a single shallow record ("Anchor choice" above). A deep unpaid record may open a shared envelope even when no paid record is waiting, and the budget is then charged for the whole carrier. When the chosen relayer is silent, this is the only fallback that does not expose the payer; the other one is self-publish (§7.2), which does.
- **Records of an older version (Δ15).** A wallet that finds in its own store a waiting record with a `record_version` lower than the current one MUST NOT publish or export it, since every reader ignores it, and frees the notes it reserved. If a commit was already sent for it, the wallet keeps what is needed to take the bitcoin back.
- **Restore.** Mnemonic plus birth height recover:
  - all incoming notes from honest senders;
  - change notes;
  - spent status, through the nullifiers computed with `nk`.

  **Δ12:** spending needs nothing else. The proving key is derived from the circuit in under a second.

## 11. Open items before freeze

1. ~~Independent review of R_transfer~~: done (F REVIEW-of-D); C13, C14 and the binding rule added. Independent review of this spec: to be assigned.
2. ~~Independent regeneration of the Poseidon constants for the Pallas field~~: done (F, Δ13).
3. Independent Halo 2 verifier that reads the pinned verifying-key text: written and tested against the Rust verifier on 2,251 cases (F); to be wired into the Python reader. Mutation suite on the two-lane layout: 12 of 13 mutants killed, the survivor is an equivalent mutant (D).
4. Review status: the circuit is unaudited, and `halo2_proofs` 0.4.1–0.4.2 changes the verifier's MSM and batch code after its last audit (D2 R3).
5. Decision on E2 (verified encryption) for v0.2.
