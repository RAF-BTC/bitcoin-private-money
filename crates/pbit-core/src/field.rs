//! Canonical encoding of F = BLS12-381 scalar field (spec §1). Owner: D.
use crate::{CoreError, Fr};
use ark_ff::{BigInteger, BigInteger256, PrimeField};

/// Decode 32 bytes little-endian. MUST reject integers >= r (no reduction).
pub fn fr_from_le_canonical(b: &[u8; 32]) -> Result<Fr, CoreError> {
    let mut limbs = [0u64; 4];
    for (i, limb) in limbs.iter_mut().enumerate() {
        *limb = u64::from_le_bytes(b[8 * i..8 * i + 8].try_into().expect("8-byte slice"));
    }
    // `from_bigint` returns None for integers >= r, i.e. exactly the non-canonical encodings.
    Fr::from_bigint(BigInteger256::new(limbs)).ok_or(CoreError::NonCanonical)
}

/// Encode as 32 bytes little-endian (always canonical).
pub fn fr_to_le(x: &Fr) -> [u8; 32] {
    let v = x.into_bigint().to_bytes_le();
    let mut out = [0u8; 32];
    out.copy_from_slice(&v[..32]);
    out
}

pub fn fr_from_u64(v: u64) -> Fr {
    Fr::from(v)
}

/// int_LE(bytes) mod r, for 64-byte inputs (key derivation, spec §3.2) and 32/64-byte hashes.
pub fn fr_from_le_bytes_mod_order(b: &[u8]) -> Fr {
    Fr::from_le_bytes_mod_order(b)
}

/// ext_hash conversion: int_BE(h) mod 2^253 (spec §2.2). The result is < 2^253 < r, so no reduction mod r occurs.
pub fn fr_from_sha256_be_253(h: &[u8; 32]) -> Fr {
    let mut t = *h;
    t[0] &= 0x1f; // keep the low 253 bits of the big-endian integer
    Fr::from_be_bytes_mod_order(&t)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_ff::{One, Zero};

    fn r_le() -> [u8; 32] {
        let mut o = [0u8; 32];
        o.copy_from_slice(&Fr::MODULUS.to_bytes_le());
        o
    }
    fn add_small_le(mut b: [u8; 32], k: u8) -> [u8; 32] {
        let mut carry = k as u16;
        for x in b.iter_mut() {
            let s = *x as u16 + carry;
            *x = s as u8;
            carry = s >> 8;
        }
        b
    }

    #[test]
    fn canonical_roundtrip_and_rejection() {
        for v in [0u64, 1, 37, u64::MAX] {
            let x = fr_from_u64(v);
            assert_eq!(fr_from_le_canonical(&fr_to_le(&x)).unwrap(), x);
        }
        let minus_one = -Fr::one();
        assert_eq!(
            fr_from_le_canonical(&fr_to_le(&minus_one)).unwrap(),
            minus_one
        );
        // r, r+1 and 2^256-1 are rejected, never reduced
        assert_eq!(fr_from_le_canonical(&r_le()), Err(CoreError::NonCanonical));
        assert_eq!(
            fr_from_le_canonical(&add_small_le(r_le(), 1)),
            Err(CoreError::NonCanonical)
        );
        assert_eq!(
            fr_from_le_canonical(&[0xff; 32]),
            Err(CoreError::NonCanonical)
        );
        // the reducing conversion maps r+5 to 5 (this is why decoders must not use it)
        assert_eq!(
            fr_from_le_bytes_mod_order(&add_small_le(r_le(), 5)),
            fr_from_u64(5)
        );
        assert!(fr_from_le_bytes_mod_order(&r_le()).is_zero());
    }

    #[test]
    fn sha256_253_bits() {
        let x = fr_from_sha256_be_253(&[0xff; 32]);
        // 2^253 - 1
        let mut expect = [0xffu8; 32];
        expect[0] = 0x1f;
        assert_eq!(x, Fr::from_be_bytes_mod_order(&expect));
        assert!(x.into_bigint().num_bits() <= 253);
    }
}
