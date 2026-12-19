//! Keys, notes, commitments, nullifiers (spec §3–§4). Owner: D.
use crate::field::{fr_from_le_bytes_mod_order, fr_from_u64};
use crate::poseidon::{hash, Tag};
use crate::Fr;
use bitcoin::secp256k1::{constants::CURVE_ORDER, PublicKey, Secp256k1, SecretKey};
use hmac::{Hmac, Mac};
use sha2::{Digest, Sha256, Sha512};

#[derive(Clone)]
pub struct SpendingKey {
    pub ask: Fr,
    pub nsk: Fr,
    pub ivk_enc: SecretKey,
}
#[derive(Clone)]
pub struct FullViewingKey {
    pub ak: Fr,
    pub nk: Fr,
    pub ivk_enc: SecretKey,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Address {
    pub a_pk: Fr,
    pub pk_enc: PublicKey,
}

/// KDF(label) = HMAC-SHA512(key = "PBIT/v0/" || label, msg = seed64)  (spec §3.2)
fn kdf(seed64: &[u8; 64], label: &[u8]) -> [u8; 64] {
    let mut key = b"PBIT/v0/".to_vec();
    key.extend_from_slice(label);
    let mut m = Hmac::<Sha512>::new_from_slice(&key).expect("HMAC accepts any key length");
    m.update(seed64);
    m.finalize().into_bytes().into()
}

/// int_BE(b) mod n_secp as a secret key; None if the result is 0.
/// b < 2^256 < 2n, so one conditional subtraction of n is a full reduction.
fn secp_scalar_mod_n(b: &[u8; 32]) -> Option<SecretKey> {
    if let Ok(k) = SecretKey::from_slice(b) {
        return Some(k);
    }
    // from_slice failed: b == 0 or b >= n. Compute b - n (big-endian) when b >= n.
    if b.iter().all(|x| *x == 0) {
        return None;
    }
    let mut out = [0u8; 32];
    let mut borrow = 0i16;
    for i in (0..32).rev() {
        let d = b[i] as i16 - CURVE_ORDER[i] as i16 - borrow;
        if d < 0 {
            out[i] = (d + 256) as u8;
            borrow = 1;
        } else {
            out[i] = d as u8;
            borrow = 0;
        }
    }
    debug_assert_eq!(borrow, 0, "b >= n here");
    SecretKey::from_slice(&out).ok() // None iff b == n
}

impl SpendingKey {
    /// seed64 = BIP-39 seed (64 bytes). Derivation per spec §3.2.
    pub fn from_seed64(seed64: &[u8; 64]) -> Self {
        let ask = fr_from_le_bytes_mod_order(&kdf(seed64, b"ask"));
        let nsk = fr_from_le_bytes_mod_order(&kdf(seed64, b"nsk"));
        let ivk_enc = secp_key_with_fallback(&kdf(seed64, b"enc"), || kdf(seed64, b"enc1"));
        SpendingKey { ask, nsk, ivk_enc }
    }
    pub fn fvk(&self) -> FullViewingKey {
        FullViewingKey {
            ak: hash(Tag::Ak, &[self.ask]),
            nk: hash(Tag::Nk, &[self.nsk]),
            ivk_enc: self.ivk_enc,
        }
    }
    pub fn address(&self) -> Address {
        let fvk = self.fvk();
        Address {
            a_pk: fvk.a_pk(),
            pk_enc: PublicKey::from_secret_key(&Secp256k1::signing_only(), &self.ivk_enc),
        }
    }
}
impl FullViewingKey {
    pub fn a_pk(&self) -> Fr {
        hash(Tag::Own, &[self.ak, self.nk])
    }
}
/// int_BE(primary[0..32]) mod n; if that is 0, int_BE(fallback()[0..32]) mod n (spec §3.2, rule shared by
/// `ivk_enc` and `commit_key_i`). Panics only if both reduce to 0 (probability ~2^-512; the spec defines
/// no second fallback).
fn secp_key_with_fallback(primary: &[u8; 64], fallback: impl FnOnce() -> [u8; 64]) -> SecretKey {
    secp_scalar_mod_n(primary[..32].try_into().expect("32 bytes")).unwrap_or_else(|| {
        secp_scalar_mod_n(fallback()[..32].try_into().expect("32 bytes"))
            .expect("primary and fallback both reduce to 0")
    })
}

/// Self-publish commit key for envelope payload `P` (spec DRAFT 0.9 §3.2, Δ9):
/// int_BE(KDF("commit/" || SHA256(P))[0..32]) mod n_secp; if that is 0, label "commit1/" || SHA256(P).
/// No counter: a restored wallet never reuses a key, and every reveal shows a different internal key.
pub fn commit_key_for_payload(seed64: &[u8; 64], payload: &[u8]) -> SecretKey {
    let h: [u8; 32] = Sha256::digest(payload).into();
    let label = |prefix: &[u8]| {
        let mut l = prefix.to_vec();
        l.extend_from_slice(&h);
        l
    };
    secp_key_with_fallback(&kdf(seed64, &label(b"commit/")), || {
        kdf(seed64, &label(b"commit1/"))
    })
}

/// Self-publish commit key i (spec §3.2 up to DRAFT 0.8, Δ4): int_BE(KDF("commit/" || u32_le(i))[0..32]) mod n_secp;
/// if that is 0, label "commit1/" || u32_le(i).
#[deprecated(
    note = "spec DRAFT 0.9 §3.2: use commit_key_for_payload (a counter reuses key 0 after a restore and links reveals)"
)]
pub fn commit_key(seed64: &[u8; 64], i: u32) -> SecretKey {
    let label = |prefix: &[u8]| {
        let mut l = prefix.to_vec();
        l.extend_from_slice(&i.to_le_bytes());
        l
    };
    secp_key_with_fallback(&kdf(seed64, &label(b"commit/")), || {
        kdf(seed64, &label(b"commit1/"))
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Note {
    pub owner: Fr,
    pub v: u64,
    pub asset: Fr,
    pub rho: Fr,
    pub rcm: Fr,
}
impl Note {
    pub fn cm(&self) -> Fr {
        hash(
            Tag::Cm,
            &[
                self.owner,
                fr_from_u64(self.v),
                self.asset,
                self.rho,
                self.rcm,
            ],
        )
    }
    pub fn nullifier(&self, nk: &Fr) -> Fr {
        hash(Tag::Nf, &[*nk, self.cm()])
    }
}
/// rcm = int_LE(SHA512("PBIT/v0/rcm" || rseed)) mod r  (spec §4)
pub fn rcm_from_rseed(rseed: &[u8; 32]) -> Fr {
    let mut h = Sha512::new();
    h.update(b"PBIT/v0/rcm");
    h.update(rseed);
    fr_from_le_bytes_mod_order(&h.finalize())
}
/// rho_j = H_RHO(nf_0, nf_1, j)  (spec §4)
pub fn rho_out(nf0: &Fr, nf1: &Fr, j: u8) -> Fr {
    hash(Tag::Rho, &[*nf0, *nf1, fr_from_u64(j as u64)])
}
/// asset = H_ASSET(int_LE(SHA256("PBIT/v0/asset" || manifest_id)) mod r)  (spec §4)
pub fn asset_from_manifest_id(manifest_id: &[u8; 36]) -> Fr {
    let mut h = Sha256::new();
    h.update(b"PBIT/v0/asset");
    h.update(manifest_id);
    hash(Tag::Asset, &[fr_from_le_bytes_mod_order(&h.finalize())])
}

#[cfg(test)]
#[allow(deprecated)] // commit_key is tested until A and C migrate
mod tests {
    use super::*;

    fn seed(b: u8) -> [u8; 64] {
        [b; 64]
    }

    #[test]
    fn keys_deterministic_and_distinct() {
        let a = SpendingKey::from_seed64(&seed(1));
        let a2 = SpendingKey::from_seed64(&seed(1));
        let b = SpendingKey::from_seed64(&seed(2));
        assert_eq!(a.address(), a2.address());
        assert_ne!(a.address(), b.address());
        assert_ne!(a.ask, a.nsk);
        assert_eq!(a.fvk().a_pk(), a.address().a_pk);
        assert_ne!(commit_key(&seed(1), 0), commit_key(&seed(1), 1));
    }

    #[test]
    fn secp_reduction() {
        // n itself reduces to 0 -> None; n + 1 -> 1; 2^256 - 1 -> 2^256 - 1 - n
        assert!(secp_scalar_mod_n(&CURVE_ORDER).is_none());
        let mut np1 = CURVE_ORDER;
        np1[31] += 1;
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(
            secp_scalar_mod_n(&np1).unwrap(),
            SecretKey::from_slice(&one).unwrap()
        );
        assert!(secp_scalar_mod_n(&[0xff; 32]).is_some());
        assert!(secp_scalar_mod_n(&[0u8; 32]).is_none());
    }

    #[test]
    fn zero_reduction_uses_the_fallback_label() {
        // A KDF output whose first 32 bytes equal n reduces to 0: the fallback (label "commit1/" or "enc1")
        // must be used. Real HMAC outputs cannot be forced to this value, so the shared reduction is tested.
        let mut zero = [0u8; 64];
        zero[..32].copy_from_slice(&CURVE_ORDER);
        let fb = kdf(&seed(4), b"commit1/\x00\x00\x00\x00");
        assert_eq!(
            secp_key_with_fallback(&zero, || fb),
            secp_scalar_mod_n(fb[..32].try_into().unwrap()).unwrap()
        );
        // the fallback is not evaluated when the primary is valid
        let ok = kdf(&seed(4), b"x");
        assert_eq!(
            secp_key_with_fallback(&ok, || panic!("fallback must not be called")),
            secp_scalar_mod_n(ok[..32].try_into().unwrap()).unwrap()
        );
        // commit_key uses exactly the labels "commit/" || u32_le(i) and "commit1/" || u32_le(i)
        let mut l = b"commit/".to_vec();
        l.extend_from_slice(&7u32.to_le_bytes());
        assert_eq!(
            commit_key(&seed(4), 7),
            secp_scalar_mod_n(kdf(&seed(4), &l)[..32].try_into().unwrap()).unwrap()
        );
    }

    #[test]
    fn commit_key_for_payload_is_per_payload() {
        let (s, p1, p2) = (
            seed(5),
            b"payload one".as_slice(),
            b"payload two".as_slice(),
        );
        let k1 = commit_key_for_payload(&s, p1);
        assert_eq!(k1, commit_key_for_payload(&s, p1), "deterministic");
        assert_ne!(
            k1,
            commit_key_for_payload(&s, p2),
            "a different payload gives a different key"
        );
        assert_ne!(
            k1,
            commit_key_for_payload(&seed(6), p1),
            "depends on the seed"
        );
        // exact labels: "commit/" || SHA256(P)
        let mut l = b"commit/".to_vec();
        l.extend_from_slice(&Sha256::digest(p1));
        assert_eq!(
            k1,
            secp_scalar_mod_n(kdf(&s, &l)[..32].try_into().unwrap()).unwrap()
        );
        // the fallback label is "commit1/" || SHA256(P) (shared reduction, tested above with a forced zero)
        let mut l1 = b"commit1/".to_vec();
        l1.extend_from_slice(&Sha256::digest(p1));
        let mut zero = [0u8; 64];
        zero[..32].copy_from_slice(&CURVE_ORDER);
        let fb = kdf(&s, &l1);
        assert_eq!(
            secp_key_with_fallback(&zero, || fb),
            secp_scalar_mod_n(fb[..32].try_into().unwrap()).unwrap()
        );
    }

    #[test]
    fn note_nullifier_binds_key_and_note() {
        let k = SpendingKey::from_seed64(&seed(3)).fvk();
        let n = Note {
            owner: k.a_pk(),
            v: 37,
            asset: asset_from_manifest_id(&[9; 36]),
            rho: Fr::from(5u64),
            rcm: rcm_from_rseed(&[7; 32]),
        };
        let mut n2 = n.clone();
        n2.v = 38;
        assert_ne!(n.cm(), n2.cm());
        assert_ne!(n.nullifier(&k.nk), n2.nullifier(&k.nk));
        assert_ne!(n.nullifier(&k.nk), n.nullifier(&k.ak));
        assert_ne!(
            rho_out(&Fr::from(1u64), &Fr::from(2u64), 0),
            rho_out(&Fr::from(1u64), &Fr::from(2u64), 1)
        );
    }
}
