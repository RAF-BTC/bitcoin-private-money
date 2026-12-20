//! Canonical encoding of F = Pallas base field (spec §1). Owner: D.
use crate::{CoreError, Fr};
use ff::{Field, FromUniformBytes, PrimeField};

/// The modulus p as 32 bytes little-endian: the smallest non-canonical encoding.
pub const FR_MODULUS_LE: [u8; 32] = [
    0x01, 0x00, 0x00, 0x00, 0xed, 0x30, 0x2d, 0x99, 0x1b, 0xf9, 0x4c, 0x09, 0xfc, 0x98, 0x46, 0x22,
    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x40,
];

/// Decode 32 bytes little-endian. MUST reject integers >= p (no reduction).
pub fn fr_from_le_canonical(b: &[u8; 32]) -> Result<Fr, CoreError> {
    // `from_repr` returns None for integers >= p, i.e. exactly the non-canonical encodings.
    Option::from(Fr::from_repr(*b)).ok_or(CoreError::NonCanonical)
}

/// Encode as 32 bytes little-endian (always canonical).
pub fn fr_to_le(x: &Fr) -> [u8; 32] {
    x.to_repr()
}

pub fn fr_from_u64(v: u64) -> Fr {
    Fr::from(v)
}

/// int_LE(bytes) mod p, for 64-byte inputs (key derivation, spec §3.2) and 32/64-byte hashes.
/// Any other length is reduced the same way.
pub fn fr_from_le_bytes_mod_order(b: &[u8]) -> Fr {
    let mut one_at_256 = [0u8; 64];
    one_at_256[32] = 1;
    let two_256 = Fr::from_uniform_bytes(&one_at_256);
    let two_512 = two_256 * two_256;
    b.chunks(64).rev().fold(Fr::ZERO, |acc, chunk| {
        let mut wide = [0u8; 64];
        wide[..chunk.len()].copy_from_slice(chunk);
        acc * two_512 + Fr::from_uniform_bytes(&wide)
    })
}

/// ext_hash conversion: int_BE(h) mod 2^253 (spec §2.2). The result is < 2^253 < p, so no reduction mod p occurs.
pub fn fr_from_sha256_be_253(h: &[u8; 32]) -> Fr {
    let mut le = *h;
    le[0] &= 0x1f; // keep the low 253 bits of the big-endian integer
    le.reverse();
    Option::from(Fr::from_repr(le)).expect("an integer below 2^253 is canonical")
}

#[cfg(test)]
mod tests {
    use super::*;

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
    fn modulus_constant_is_the_pallas_base_modulus() {
        let mut be = hex::decode(&Fr::MODULUS[2..]).unwrap();
        be.reverse();
        assert_eq!(be, FR_MODULUS_LE);
        assert_eq!(
            Fr::MODULUS,
            "0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001",
            "spec §1"
        );
        assert_eq!(add_small_le(fr_to_le(&-Fr::ONE), 1), FR_MODULUS_LE);
    }

    #[test]
    fn canonical_roundtrip_and_rejection() {
        for v in [0u64, 1, 37, u64::MAX] {
            let x = fr_from_u64(v);
            assert_eq!(fr_from_le_canonical(&fr_to_le(&x)).unwrap(), x);
        }
        let minus_one = -Fr::ONE;
        assert_eq!(
            fr_from_le_canonical(&fr_to_le(&minus_one)).unwrap(),
            minus_one
        );
        // p, p+1 and 2^256-1 are rejected, never reduced
        assert_eq!(
            fr_from_le_canonical(&FR_MODULUS_LE),
            Err(CoreError::NonCanonical)
        );
        assert_eq!(
            fr_from_le_canonical(&add_small_le(FR_MODULUS_LE, 1)),
            Err(CoreError::NonCanonical)
        );
        assert_eq!(
            fr_from_le_canonical(&[0xff; 32]),
            Err(CoreError::NonCanonical)
        );
        // the reducing conversion maps p+5 to 5 (this is why decoders must not use it)
        assert_eq!(
            fr_from_le_bytes_mod_order(&add_small_le(FR_MODULUS_LE, 5)),
            fr_from_u64(5)
        );
        assert_eq!(fr_from_le_bytes_mod_order(&FR_MODULUS_LE), Fr::ZERO);
    }

    /// Reference reduction: Horner over the bytes, most significant first.
    fn mod_order_bytewise(b: &[u8]) -> Fr {
        b.iter().rev().fold(Fr::ZERO, |acc, byte| {
            acc * Fr::from(256u64) + Fr::from(*byte as u64)
        })
    }

    #[test]
    fn mod_order_reduction_for_every_length() {
        let bytes: Vec<u8> = (0..200u32).map(|i| (i * 131 + 89) as u8 | 0x80).collect();
        for len in [0, 1, 5, 31, 32, 33, 63, 64, 65, 127, 128, 129, 200] {
            assert_eq!(
                fr_from_le_bytes_mod_order(&bytes[..len]),
                mod_order_bytewise(&bytes[..len]),
                "length {len}"
            );
        }
        assert_eq!(fr_from_le_bytes_mod_order(&[0xff; 64]), {
            // 2^512 - 1
            let two_256 = mod_order_bytewise(&[&[0u8; 32][..], &[1u8]].concat());
            two_256 * two_256 - Fr::ONE
        });
    }

    #[test]
    fn sha256_253_bits() {
        let x = fr_from_sha256_be_253(&[0xff; 32]);
        // 2^253 - 1
        assert_eq!(x, Fr::from(2u64).pow([253u64]) - Fr::ONE);
        let mut one = [0u8; 32];
        one[31] = 1;
        assert_eq!(fr_from_sha256_be_253(&one), Fr::ONE);
        let mut top = [0u8; 32];
        top[0] = 0xe0;
        assert_eq!(
            fr_from_sha256_be_253(&top),
            Fr::ZERO,
            "the three high bits are dropped"
        );
    }
}
