//! Proof verification used by rule V7 (spec §8.2): Groth16 over BLS12-381 through `pbit-circuit` (owner D).
use ark_bls12_381::{Bls12_381, Fr};
use pbit_circuit::VerifyingKey;

/// One proof to check: public inputs in circuit order and the 192 proof bytes.
pub type Item = ([Fr; 10], [u8; 192]);

/// `Send + Sync`: the ledger verifies the envelopes of a block on several threads (spec §8.5.11).
pub trait ProofVerifier: Send + Sync {
    /// True iff every item verifies under verifying key `vk_index`. Unknown index → false.
    /// `txid` is the carrier transaction id in internal byte order (it seeds the deterministic batch
    /// weights of `pbit_circuit::batch_verify`).
    fn batch_verify(&self, vk_index: u8, txid: &[u8; 32], items: &[Item]) -> bool;
    fn num_vks(&self) -> usize;
    /// Canonical compressed VK bytes (to save the state); empty if not applicable.
    fn vk_bytes(&self, vk_index: u8) -> Vec<u8>;
}

/// The production verifier: `pbit_circuit::batch_verify` (all or nothing, subgroup checks included,
/// deterministic weights derived from vk_id, txid and the items).
pub struct Groth16Verifier {
    vks: Vec<VerifyingKey<Bls12_381>>,
}

impl Groth16Verifier {
    pub fn new(vks: Vec<VerifyingKey<Bls12_381>>) -> Self {
        Groth16Verifier { vks }
    }
}

impl ProofVerifier for Groth16Verifier {
    fn batch_verify(&self, vk_index: u8, txid: &[u8; 32], items: &[Item]) -> bool {
        match self.vks.get(vk_index as usize) {
            Some(vk) => pbit_circuit::batch_verify(vk, txid, items),
            None => false,
        }
    }
    fn num_vks(&self) -> usize {
        self.vks.len()
    }
    fn vk_bytes(&self, vk_index: u8) -> Vec<u8> {
        self.vks
            .get(vk_index as usize)
            .map(pbit_circuit::vk_to_bytes)
            .unwrap_or_default()
    }
}
