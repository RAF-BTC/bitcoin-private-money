//! pbit-core — shared types and primitives of PrivateBIT v0 (spec/PBIT-v0.md).
//!
//! INTERFACE FROZEN by the coordinator (decisions/02-wave2-plan.md). Each module has one owner;
//! signature changes require the coordinator's approval. Bodies marked `todo!()` are to be
//! implemented by the owner named in the module header.

pub mod address; // owner: C
pub mod encryption; // owner: C
pub mod field; // owner: D
pub mod manifest; // owner: B
pub mod merkle; // owner: D
pub mod note; // owner: D
pub mod poseidon; // owner: D
pub mod record; // owner: B

/// The protocol field `F` of spec §1: the base field of the Pallas curve (the scalar field of Vesta).
/// The name `Fr` dates from the BLS12-381 drafts and is kept so that dependent code does not change.
pub type Fr = pasta_curves::pallas::Base;

/// Regtest network magic used for domain separation (spec §1).
pub const MAGIC_REGTEST: [u8; 4] = [0xfa, 0xbf, 0xb5, 0xda];
/// Domain prefix strings (spec §2–§6).
pub const DOMAIN_EXT: &[u8] = b"PBIT/v0/ext";
pub const DOMAIN_MINT: &[u8] = b"PBIT/v0/mint";
pub const DOMAIN_NOTE_KDF: &[u8] = b"PBIT/v0/note";
pub const DOMAIN_STATE: &[u8] = b"PBIT/v0/state";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CoreError {
    #[error("non-canonical field element encoding")]
    NonCanonical,
    #[error("malformed encoding: {0}")]
    Malformed(&'static str),
    #[error("invalid curve point")]
    InvalidPoint,
    #[error("unsupported version or kind")]
    Unsupported,
}
