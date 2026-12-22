# pbit-circuit

R_transfer v0.1 (`spec/PBIT-v0.md` §5, constraints C1–C14) proved with Halo 2:
`halo2_proofs` 0.4.2, IPA commitments over Vesta, Blake2b transcript, 2^11 rows, two-lane layout.

There is no trusted setup and no key file. Prover and verifier derive their keys from the circuit code.
The circuit and this crate are unaudited: regtest and synthetic units only.

## Public API

```rust
pub use pbit_core::record::PROOF_LEN;            // 4224
pub const K: u32 = 11;

pub struct InputWitness  { pub v: u64, pub rho: Fr, pub rcm: Fr, pub path: MerklePath }
pub struct OutputWitness { pub owner: Fr, pub v: u64, pub rcm: Fr }
pub struct TransferWitness {
    pub ask: Fr, pub nsk: Fr, pub asset: Fr,
    pub inputs: [InputWitness; 2], pub outputs: [OutputWitness; 3],
}

pub struct VerifierContext { /* commitment parameters + verifying key */ }
impl VerifierContext { pub fn new() -> Self }
impl Default for VerifierContext

pub struct ProverContext { /* VerifierContext + proving key */ }
impl ProverContext {
    pub fn new() -> Self;
    pub fn verifier(&self) -> &VerifierContext;
}
impl Default for ProverContext

pub fn vk_pinned_text(ctx: &VerifierContext) -> &str;
pub fn vk_id(ctx: &VerifierContext) -> [u8; 32];
pub fn prove(ctx: &ProverContext, public: &[Fr; 10], w: &TransferWitness)
    -> anyhow::Result<[u8; PROOF_LEN]>;
pub fn verify(ctx: &VerifierContext, public: &[Fr; 10], proof: &[u8]) -> bool;
```

`Fr` is `pbit_core::Fr`, the Pallas base field. `public` is in the order of spec §5:
`anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash`
(`pbit_core::record::Record::public_inputs` builds it).

## Contexts

- `VerifierContext::new()` is what a reader calls once at start-up. It is deterministic and takes
  about 0.2 s on ten cores, 0.7 s on one. Both contexts are `Send + Sync`: share them by reference.
- `ProverContext::new()` is what a wallet calls. It also derives the proving key: about 0.25 s on ten
  cores, 0.8 s on one. `ctx.verifier()` gives the matching verifier context, so a wallet builds one
  object.
- Build a context on an ordinary thread, before starting worker threads. Do not create it lazily from
  inside a rayon job while another thread may be waiting for the same value: key derivation uses the
  global rayon pool.

## Verifying key

- `vk_pinned_text` returns the text that `halo2_proofs` 0.4.2 renders for the pinned verifying key
  (`format!("{:?}", vk.pinned())`), 55,992 bytes. These are the bytes to inscribe (spec §7.3, §9).
  `cargo run --release -p pbit-circuit --example vk_text` writes them to standard output.
- `vk_id` is the SHA256 of that text. It is the `vk_id` of message M (spec §6.3) and the manifest's
  `vk_sha256`. For this circuit:
  `7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd`.
- Start-up check (spec §8.5.4): `vk_id(&ctx) == manifest.vk_sha256(0)?`, and
  `manifest.vks[0].system == pbit_core::manifest::SYSTEM_V0` (`Manifest::validate` enforces the second).
- A verifying key is never read from bytes: there is no `vk_from_bytes`.

## prove

- Checks the whole relation natively first and returns an error that names the constraint
  (`"C10: value is not conserved"`, …). No proof is produced for a witness outside the relation.
- Verifies the proof it made against `ctx.verifier()` before returning it.
- Uses every core (global rayon pool). Proofs are randomized: two proofs of one statement differ.

## verify

- Returns `false` unless `proof` is exactly 4,224 bytes. This rule is needed: `halo2_proofs` itself
  accepts a valid proof followed by other bytes.
- Rejects non-canonical point and scalar encodings and the point at infinity (spec §8.2 V7).
- Returns `false` without panicking on the malformed inputs of the test suite: random bytes, flipped
  bits, truncations.
- Runs on one thread: the work is done by a one-thread rayon pool owned by the calling thread, which
  blocks meanwhile. A caller that is a rayon worker blocks too and takes no other job of its pool.
  One verification costs one thread of CPU whichever thread calls it. Readers parallelise across
  envelopes by calling `verify` from several threads (spec §8.5.11).
- An envelope is valid only if every proof in it verifies (spec §8.2.3):
  `items.iter().all(|(x, proof)| verify(&ctx, x, proof))`. Batch verification is not offered.

## Removed with Groth16

`Keys`, `setup_insecure_single_party`, `PreparedVk`, `prepare_vk`, `verify_prepared`, `batch_verify`,
`batch_verify_prepared`, `batch_weight`, `vk_to_bytes`, `vk_from_bytes`, `pk_sha256`, `pk_save`,
`pk_load`, `pk_load_checked`, `pk_load_verified`, `pk_check`, `num_constraints`, `snarkjs_vk_json`,
`snarkjs_proof_json`, `snarkjs_public_json`, and the re-exports `ProvingKey`, `VerifyingKey`.

## Tests and tools

```sh
cargo test --offline --release -p pbit-circuit
cargo run --offline --release -p pbit-circuit --example measure 20
cargo run --offline --release -p pbit-circuit --example verify_cpu 500 1
PBIT_WRITE_VECTORS=1 cargo test --offline --release -p pbit-core -p pbit-circuit   # rewrite vectors
```

The test suite runs on the layout of the protocol: the scenario 100 → 37/63 → 12/25 with real proofs,
46 witness cases under `MockProver`, and 13 mutants of the circuit, each of which removes one
constraint. The mutants exist only in the test build.
Vectors: `vectors/crypto/` (primitives) and `vectors/halo2/` (pinned key text and proofs).
