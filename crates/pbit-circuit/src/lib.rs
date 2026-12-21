//! pbit-circuit — R_transfer v0.1 (spec/PBIT-v0.md §5) proved with Halo 2: `halo2_proofs` 0.4.2,
//! inner-product-argument commitments over Vesta, Blake2b transcript, 2^11 rows, two-lane layout.
//! Owner: D.
//!
//! There is no trusted setup and no key file. A reader builds a `VerifierContext` once at start-up, a
//! wallet a `ProverContext`; both derive their keys from the circuit code. The verifying key is
//! identified by the SHA256 of its pinned text (`vk_pinned_text`, `vk_id`; spec §6.3, §9).
//!
//! Proof bytes: the Halo 2 proof transcript, exactly `PROOF_LEN` = 4,224 bytes (spec §6.2).
//!
//! The circuit and this code are unaudited. Regtest and synthetic units only.
mod circuit;

use anyhow::ensure;
use circuit::{mutant, TransferCircuit, Witness, N_PUBLIC};
use ff::PrimeField;
use halo2_proofs::{
    plonk::{
        create_proof, keygen_pk, keygen_vk, verify_proof, ProvingKey, SingleVerifier, VerifyingKey,
    },
    poly::commitment::Params,
    transcript::{Blake2bRead, Blake2bWrite, Challenge255},
};
use pasta_curves::vesta;
use pbit_core::merkle::{root_from_path, MerklePath};
use pbit_core::note::{rho_out, Note};
use pbit_core::poseidon::{hash, Tag};
use pbit_core::Fr;
use rand010::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};

pub use pbit_core::record::PROOF_LEN;

/// log2 of the number of rows of the circuit (spec §5).
pub const K: u32 = circuit::K;

pub struct InputWitness {
    pub v: u64,
    pub rho: Fr,
    pub rcm: Fr,
    pub path: MerklePath,
}
pub struct OutputWitness {
    pub owner: Fr,
    pub v: u64,
    pub rcm: Fr,
}
pub struct TransferWitness {
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 3],
}

/// What a verifier needs: the commitment parameters for 2^K rows and the verifying key, both derived
/// from the circuit code. It holds no proving key. Build it once at start-up and share it by reference
/// between threads.
pub struct VerifierContext {
    params: Params<vesta::Affine>,
    vk: VerifyingKey<vesta::Affine>,
    vk_text: String,
    vk_id: [u8; 32],
}

impl VerifierContext {
    /// Deterministic: every call yields the same parameters, verifying key and `vk_id`.
    pub fn new() -> Self {
        Self::build::<{ mutant::NONE }>(Params::new(K))
    }

    fn build<const MUT: u8>(params: Params<vesta::Affine>) -> Self {
        let vk = keygen_vk(&params, &TransferCircuit::<MUT>::default())
            .expect("R_transfer fits 2^K rows");
        let vk_text = format!("{:?}", vk.pinned());
        let vk_id = Sha256::digest(vk_text.as_bytes()).into();
        VerifierContext {
            params,
            vk,
            vk_text,
            vk_id,
        }
    }
}

impl Default for VerifierContext {
    fn default() -> Self {
        Self::new()
    }
}

/// A `VerifierContext` plus the proving key, derived locally from the circuit code.
pub struct ProverContext {
    verifier: VerifierContext,
    pk: ProvingKey<vesta::Affine>,
}

impl ProverContext {
    pub fn new() -> Self {
        Self::build::<{ mutant::NONE }>(Params::new(K))
    }

    fn build<const MUT: u8>(params: Params<vesta::Affine>) -> Self {
        let verifier = VerifierContext::build::<MUT>(params);
        let pk = keygen_pk(
            &verifier.params,
            verifier.vk.clone(),
            &TransferCircuit::<MUT>::default(),
        )
        .expect("R_transfer fits 2^K rows");
        ProverContext { verifier, pk }
    }

    /// The verifier context for the same circuit, e.g. for a wallet to check its own proofs.
    pub fn verifier(&self) -> &VerifierContext {
        &self.verifier
    }
}

impl Default for ProverContext {
    fn default() -> Self {
        Self::new()
    }
}

/// The pinned verifying-key text: what `halo2_proofs` 0.4.2 renders for the pinned key (field moduli,
/// evaluation domain, constraint system, fixed and permutation commitments). These are the bytes that
/// are inscribed (spec §7.3, §9); they depend on the crate version.
pub fn vk_pinned_text(ctx: &VerifierContext) -> &str {
    &ctx.vk_text
}

/// `vk_id` = SHA256 of the pinned verifying-key text (spec §6.3), the manifest's `vk_sha256`.
pub fn vk_id(ctx: &VerifierContext) -> [u8; 32] {
    ctx.vk_id
}

/// The integer below 2^64 that `x` encodes, if any.
fn as_u64(x: &Fr) -> Option<u64> {
    let repr = x.to_repr();
    repr[8..]
        .iter()
        .all(|b| *b == 0)
        .then(|| u64::from_le_bytes(repr[..8].try_into().expect("8 bytes")))
}

/// Native check of the whole relation (C1–C14) with the pbit-core primitives, the same functions the
/// wallet and the ledger use. Returns a precise error before any proving work.
fn native_check(public: &[Fr; N_PUBLIC], w: &TransferWitness) -> anyhow::Result<()> {
    let [anchor, nf_0, nf_1, _, _, _, v_pub_in, v_pub_out, asset_pub, _] = *public;
    let ak = hash(Tag::Ak, &[w.ask]);
    let nk = hash(Tag::Nk, &[w.nsk]);
    let a_pk = hash(Tag::Own, &[ak, nk]);
    for (i, input) in w.inputs.iter().enumerate() {
        let n = Note {
            owner: a_pk,
            v: input.v,
            asset: w.asset,
            rho: input.rho,
            rcm: input.rcm,
        };
        ensure!(
            input.v == 0 || root_from_path(&n.cm(), &input.path) == anchor,
            "C4: input {i}: the Merkle path does not reach the anchor"
        );
        ensure!(
            n.nullifier(&nk) == public[1 + i],
            "C5: input {i}: nullifier mismatch"
        );
    }
    ensure!(nf_0 != nf_1, "C13: nf_0 == nf_1");
    for (j, o) in w.outputs.iter().enumerate() {
        let n = Note {
            owner: o.owner,
            v: o.v,
            asset: w.asset,
            rho: rho_out(&nf_0, &nf_1, j as u8),
            rcm: o.rcm,
        };
        ensure!(
            n.cm() == public[3 + j],
            "C8: output {j}: commitment mismatch"
        );
    }
    let (Some(v_pub_in), Some(v_pub_out)) = (as_u64(&v_pub_in), as_u64(&v_pub_out)) else {
        anyhow::bail!("C9: a public value is not below 2^64");
    };
    let value_in = w.inputs.iter().map(|i| i.v as u128).sum::<u128>() + v_pub_in as u128;
    let value_out = w.outputs.iter().map(|o| o.v as u128).sum::<u128>() + v_pub_out as u128;
    ensure!(value_in == value_out, "C10: value is not conserved");
    ensure!(
        w.asset == asset_pub || (v_pub_in == 0 && v_pub_out == 0),
        "C11: asset_pub differs from the note asset while a public value is non-zero"
    );
    ensure!(
        w.inputs[0].v != 0 || v_pub_in != 0,
        "C14: input 0 is a dummy and no value enters publicly"
    );
    Ok(())
}

/// Runs the Halo 2 prover on `w` without checking that it satisfies the relation: for a witness that
/// does not, the result is a transcript that does not verify.
fn create<const MUT: u8>(
    ctx: &ProverContext,
    public: &[Fr; N_PUBLIC],
    w: Witness,
) -> anyhow::Result<Vec<u8>> {
    let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
    create_proof(
        &ctx.verifier.params,
        &ctx.pk,
        &[TransferCircuit::<MUT> { w: Some(w) }],
        &[&[&public[..]]],
        UnwrapErr(SysRng),
        &mut transcript,
    )
    .map_err(|e| anyhow::anyhow!("halo2 prover: {e:?}"))?;
    Ok(transcript.finalize())
}

/// Prove. Fails (without returning a proof) if the witness does not satisfy every constraint.
/// The returned proof has been verified against `ctx.verifier()`.
pub fn prove(
    ctx: &ProverContext,
    public: &[Fr; 10],
    w: &TransferWitness,
) -> anyhow::Result<[u8; PROOF_LEN]> {
    native_check(public, w)?;
    let bytes = create::<{ mutant::NONE }>(ctx, public, Witness::from(w))?;
    ensure!(
        verify(&ctx.verifier, public, &bytes),
        "the proof of a witness that passed the native check does not verify"
    );
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("proof length differs from PROOF_LEN"))
}

/// Runs `f` on one dedicated rayon worker owned by the calling thread (created on first use). The
/// halo2 verifier splits its multi-scalar multiplications over the current rayon pool; inside this
/// one-thread pool they run sequentially on that worker, so no other worker wakes up (spec §8.5.11).
/// The calling thread waits on a plain thread, so a caller that is itself a rayon worker does not
/// pick up other jobs of its own pool meanwhile. Readers parallelise across envelopes, not inside one.
fn on_one_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    thread_local! {
        static POOL: rayon::ThreadPool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .thread_name(|_| "pbit-verify".into())
            .build()
            .expect("one-thread verification pool");
    }
    POOL.with(|pool| {
        std::thread::scope(|s| s.spawn(|| pool.install(f)).join()).expect("verification thread")
    })
}

/// Verify one proof on a single thread (spec §8.2 V7). False unless `proof` is exactly `PROOF_LEN`
/// bytes, every point and scalar in it is canonically encoded, no point is the identity, and the
/// verifier has read all of it. The length test matters: `halo2_proofs` itself ignores trailing bytes.
pub fn verify(ctx: &VerifierContext, public: &[Fr; 10], proof: &[u8]) -> bool {
    if proof.len() != PROOF_LEN {
        return false;
    }
    on_one_thread(|| {
        let mut unread = proof;
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(&mut unread);
        let strategy = SingleVerifier::new(&ctx.params);
        verify_proof(
            &ctx.params,
            &ctx.vk,
            strategy,
            &[&[&public[..]]],
            &mut transcript,
        )
        .is_ok()
            && unread.is_empty()
    })
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
