# vectors/halo2

Vectors of the production circuit: R_transfer v0.1, `halo2_proofs` 0.4.2, IPA over Vesta, k = 11,
two-lane layout (`halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2`).
They are written by `crates/pbit-circuit` (`src/vectors.rs`) and checked by its test suite.
All keys behind them are public test values.

## Files

| File | Content |
|---|---|
| `vk-pinned.txt` | The pinned verifying-key text, exactly as `halo2_proofs` 0.4.2 renders it (`format!("{:?}", vk.pinned())`). 55,992 bytes, ASCII, no final newline. Its SHA256 is `vk_id` = `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd` |
| `proofs.json` | 26 cases: three valid proofs and 23 inputs a verifier must refuse |

`vk-pinned.txt` is deterministic: it is the same on every run and every machine.
`proofs.json` is written once, because proofs are randomized; the test then checks the stored bytes.

## proofs.json

Top-level fields:

| Field | Meaning |
|---|---|
| `system` | the manifest's `vks[0].system` string |
| `k` | 11: the circuit has 2^11 rows |
| `proof_len` | 4224: the only length a valid proof can have |
| `vk_text_file`, `vk_text_len`, `vk_id` | the verifying key these proofs are for |
| `public_input_order` | names of the 10 public inputs, in instance-column order (rows 0 to 9) |
| `scenario` | how the three transactions were built |
| `cases` | the list below |

Each case:

| Field | Meaning |
|---|---|
| `name` | unique name |
| `expect` | `true` if the verifier must accept, `false` if it must refuse |
| `reason` | why |
| `public_le` | the 10 public inputs: 32-byte little-endian canonical encodings of elements of the Pallas base field, as hex |
| `proof_len` | length in bytes of `proof_hex` once decoded |
| `proof_hex` | the bytes handed to the verifier |

The verdict is that of check V7 of `spec/PBIT-v0.md` §8.2: accept only a valid proof of exactly
4,224 bytes in which every point and scalar is canonically encoded and no point is the identity.

## Cases

| Names | Expect | What |
|---|---|---|
| `tx0_valid`, `tx1_valid`, `tx2_valid` | true | MINT 100 → Alice; Alice 100 → Bob 37, Alice 63; Bob 37 → Carla 12, Bob 25 |
| `tx1_altered_<input>` (10 cases) | false | the tx1 proof with one public input increased by 1 |
| `tx0_altered_anchor` | false | as above on tx0, whose two inputs are dummies: no constraint reads the anchor, the transcript still binds it |
| `tx1_proof_tx2_statement` | false | the tx1 proof with the public inputs of tx2 |
| `tx1_bit_flip_byte_0`, `_2112`, `_4223` | false | one bit of the proof flipped |
| `tx1_truncated_1`, `tx1_truncated_32` | false | the proof without its last 1 or 32 bytes |
| `tx1_trailing_1`, `tx1_trailing_32` | false | the valid proof followed by 1 or 32 zero bytes |
| `tx1_empty` | false | no bytes |
| `tx1_first_point_identity` | false | first commitment replaced by 32 zero bytes, the encoding of the point at infinity |
| `tx1_first_point_x_plus_q` | false | first commitment with `x` written as `x + q`, `q` the modulus of the Vesta base field |
| `tx1_last_scalar_plus_p` | false | last scalar `s` written as `s + p`, `p` the modulus of the Pallas base field |

Note on `tx1_trailing_*`: `halo2_proofs` 0.4.2 `verify_proof` returns `Ok` for these bytes, because it
never checks that the reader is at its end. The protocol refuses them through the length rule.

In the three valid cases `ext_hash` is a test value, the SHA256 of a label reduced to 253 bits.
It is not derived from a message M.

## Regenerating

```sh
PBIT_WRITE_VECTORS=1 cargo test --offline --release -p pbit-circuit vectors
```

This rewrites `proofs.json` with new proofs. `vk-pinned.txt` does not change unless the circuit or
the `halo2_proofs` version changes.
