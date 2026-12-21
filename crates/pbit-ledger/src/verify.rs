//! Proof verification used by rule V7 (spec §8.2): Halo 2 through `pbit-circuit` (owner D).
use pbit_circuit::{ProverContext, VerifierContext};
use pbit_core::record::PROOF_LEN;
use pbit_core::Fr;

pub(crate) mod sealed {
    pub trait Sealed {}
}

/// The verifier behind V7, for the single verifying key of a v0 deployment (spec §9).
///
/// Sealed: outside this crate the only implementations are the two contexts of `pbit-circuit`, so
/// a ledger built by another crate always verifies with Halo 2. A reader passes a
/// `VerifierContext`, a wallet the `ProverContext` it already holds. Build the context on an
/// ordinary thread before starting the ledger: key derivation uses the global rayon pool
/// (`crates/pbit-circuit/README.md`).
///
/// `Send + Sync`: the ledger verifies the envelopes of a block on several threads (spec §8.5.11).
pub trait ProofVerifier: sealed::Sealed + Send + Sync {
    /// SHA256 of the pinned verifying-key text derived from the circuit: `vk_id` of spec §6.3.
    fn vk_id(&self) -> [u8; 32];
    /// V7 for one record, on the calling thread. The types fix what spec §8.2 requires of the
    /// caller: exactly 10 public inputs (F URGENT 31) and a proof of exactly 4,224 bytes.
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool;
}

impl sealed::Sealed for VerifierContext {}

impl ProofVerifier for VerifierContext {
    fn vk_id(&self) -> [u8; 32] {
        pbit_circuit::vk_id(self)
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool {
        pbit_circuit::verify(self, public, proof)
    }
}

impl sealed::Sealed for ProverContext {}

impl ProofVerifier for ProverContext {
    fn vk_id(&self) -> [u8; 32] {
        self.verifier().vk_id()
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool {
        self.verifier().verify(public, proof)
    }
}
