//! bech32m address encoding (spec §3.4): HRP "pbrt" (regtest), data = 0x00 || a_pk || pk_enc. Owner: C.
//!
//! 66 data bytes give a 117-character string. As in BIP-352, the 90-character limit of BIP-173
//! does not apply; bech32m's own code-length limit (1023 characters) does.
//! Decoding is strict, so every address has exactly one valid string:
//! valid bech32m checksum, one case, HRP "pbrt", zero padding bits, exactly 66 bytes,
//! version 0x00, canonical `a_pk` (< r), `pk_enc` a valid compressed secp256k1 point.
use crate::field::{fr_from_le_canonical, fr_to_le};
use crate::{note::Address, CoreError};
use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32m, Hrp};
use bitcoin::secp256k1::PublicKey;

pub const HRP_REGTEST: &str = "pbrt";
/// Address format version (first data byte).
pub const ADDRESS_VERSION: u8 = 0x00;
/// Data bytes: version (1) + a_pk (32) + pk_enc (33).
pub const ADDRESS_DATA_LEN: usize = 66;

/// Panics if `hrp` is not a valid bech32 human-readable part (a programming error, not user input).
pub fn encode_address(addr: &Address, hrp: &str) -> String {
    let hrp = Hrp::parse(hrp).expect("valid bech32 HRP");
    let mut data = [0u8; ADDRESS_DATA_LEN];
    data[0] = ADDRESS_VERSION;
    data[1..33].copy_from_slice(&fr_to_le(&addr.a_pk));
    data[33..66].copy_from_slice(&addr.pk_enc.serialize());
    bech32::encode::<Bech32m>(hrp, &data).expect("66 bytes fit in a bech32m string")
}

pub fn decode_address(s: &str) -> Result<Address, CoreError> {
    let parsed = CheckedHrpstring::new::<Bech32m>(s)
        .map_err(|_| CoreError::Malformed("not a valid bech32m string"))?;
    if parsed.hrp().to_lowercase() != HRP_REGTEST {
        return Err(CoreError::Malformed("wrong network prefix (expected pbrt)"));
    }
    parsed
        .validate_segwit_padding()
        .map_err(|_| CoreError::Malformed("non-zero padding bits"))?;
    let data: Vec<u8> = parsed.byte_iter().collect();
    if data.len() != ADDRESS_DATA_LEN {
        return Err(CoreError::Malformed("wrong address length"));
    }
    if data[0] != ADDRESS_VERSION {
        return Err(CoreError::Unsupported);
    }
    let a_pk = fr_from_le_canonical(data[1..33].try_into().expect("32 bytes"))?;
    let pk_enc = PublicKey::from_slice(&data[33..66]).map_err(|_| CoreError::InvalidPoint)?;
    Ok(Address { a_pk, pk_enc })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::fr_from_le_bytes_mod_order;
    use crate::Fr;
    use ark_ff::{BigInteger, PrimeField};
    use bech32::Bech32;
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    use sha2::{Digest, Sha256};

    fn addr(label: &str) -> Address {
        let sk = SecretKey::from_slice(&Sha256::digest(label.as_bytes())).unwrap();
        Address {
            a_pk: fr_from_le_bytes_mod_order(&Sha256::digest(format!("{label}/a_pk").as_bytes())),
            pk_enc: PublicKey::from_secret_key(&Secp256k1::signing_only(), &sk),
        }
    }
    fn raw(hrp: &str, data: &[u8]) -> String {
        bech32::encode::<Bech32m>(Hrp::parse(hrp).unwrap(), data).unwrap()
    }
    fn data_of(a: &Address) -> Vec<u8> {
        let mut d = vec![ADDRESS_VERSION];
        d.extend_from_slice(&fr_to_le(&a.a_pk));
        d.extend_from_slice(&a.pk_enc.serialize());
        d
    }

    #[test]
    fn roundtrip_and_length() {
        let a = addr("bob");
        let s = encode_address(&a, HRP_REGTEST);
        assert!(s.starts_with("pbrt1"));
        assert_eq!(s.len(), 117);
        assert_eq!(decode_address(&s).unwrap(), a);
        assert_eq!(
            decode_address(&s.to_uppercase()).unwrap(),
            a,
            "single-case uppercase is valid bech32m"
        );
    }

    #[test]
    fn malformed_addresses_are_rejected() {
        let a = addr("bob");
        let s = encode_address(&a, HRP_REGTEST);
        // checksum: change one data character
        let mut chars: Vec<char> = s.chars().collect();
        chars[20] = if chars[20] == 'q' { 'p' } else { 'q' };
        let bad: String = chars.into_iter().collect();
        assert!(matches!(decode_address(&bad), Err(CoreError::Malformed(_))));
        // mixed case
        let mixed = format!("{}{}", &s[..10].to_uppercase(), &s[10..]);
        assert!(matches!(
            decode_address(&mixed),
            Err(CoreError::Malformed(_))
        ));
        // bech32 (not bech32m) checksum over the same data
        let b32 = bech32::encode::<Bech32>(Hrp::parse(HRP_REGTEST).unwrap(), &data_of(&a)).unwrap();
        assert!(matches!(decode_address(&b32), Err(CoreError::Malformed(_))));
        // wrong network prefix
        assert!(matches!(
            decode_address(&raw("pbit", &data_of(&a))),
            Err(CoreError::Malformed(_))
        ));
        // truncated and extended payloads
        assert!(matches!(
            decode_address(&raw(HRP_REGTEST, &data_of(&a)[..65])),
            Err(CoreError::Malformed(_))
        ));
        let mut long = data_of(&a);
        long.push(0);
        assert!(matches!(
            decode_address(&raw(HRP_REGTEST, &long)),
            Err(CoreError::Malformed(_))
        ));
        // unknown version
        let mut v1 = data_of(&a);
        v1[0] = 0x01;
        assert_eq!(
            decode_address(&raw(HRP_REGTEST, &v1)),
            Err(CoreError::Unsupported)
        );
        // non-canonical a_pk (= r)
        let mut nc = data_of(&a);
        nc[1..33].copy_from_slice(&Fr::MODULUS.to_bytes_le());
        assert_eq!(
            decode_address(&raw(HRP_REGTEST, &nc)),
            Err(CoreError::NonCanonical)
        );
        // pk_enc not on the curve (x = 5)
        let mut np = data_of(&a);
        np[33] = 0x02;
        np[34..66].fill(0);
        np[65] = 5;
        assert_eq!(
            decode_address(&raw(HRP_REGTEST, &np)),
            Err(CoreError::InvalidPoint)
        );
        // empty and garbage strings
        assert!(decode_address("").is_err());
        assert!(decode_address("pbrt1").is_err());
    }

    #[test]
    fn non_zero_padding_is_rejected() {
        // 66 bytes = 528 bits -> 106 groups of 5 bits with 2 padding bits. Set them and recompute the checksum.
        let s = encode_address(&addr("carol"), HRP_REGTEST);
        let charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let body = &s[5..s.len() - 6];
        let mut fes: Vec<u8> = body
            .chars()
            .map(|c| charset.find(c).unwrap() as u8)
            .collect();
        let last = fes.len() - 1;
        fes[last] |= 0b01;
        let fe_str: String = fes
            .iter()
            .map(|v| charset.as_bytes()[*v as usize] as char)
            .collect();
        let with_checksum = bech32_m_checksum_string(HRP_REGTEST, &fe_str);
        assert!(
            CheckedHrpstring::new::<Bech32m>(&with_checksum).is_ok(),
            "checksum is valid"
        );
        assert_eq!(
            decode_address(&with_checksum),
            Err(CoreError::Malformed("non-zero padding bits"))
        );
    }

    /// Minimal BIP-350 checksum computation for the padding test (independent of the bech32 crate's encoder).
    fn bech32_m_checksum_string(hrp: &str, data_chars: &str) -> String {
        const GEN: [u32; 5] = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
        let charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
        let mut values: Vec<u8> = hrp.bytes().map(|b| b >> 5).collect();
        values.push(0);
        values.extend(hrp.bytes().map(|b| b & 31));
        values.extend(data_chars.chars().map(|c| charset.find(c).unwrap() as u8));
        values.extend([0u8; 6]);
        let mut chk: u32 = 1;
        for v in values {
            let b = chk >> 25;
            chk = ((chk & 0x1ffffff) << 5) ^ v as u32;
            for (i, g) in GEN.iter().enumerate() {
                if (b >> i) & 1 == 1 {
                    chk ^= g;
                }
            }
        }
        let polymod = chk ^ 0x2bc830a3;
        let tail: String = (0..6)
            .map(|i| charset.as_bytes()[((polymod >> (5 * (5 - i))) & 31) as usize] as char)
            .collect();
        format!("{hrp}1{data_chars}{tail}")
    }

    /// Canonical vectors in vectors/wallet/address.json. Regenerate with PBIT_WRITE_VECTORS=1.
    #[test]
    fn canonical_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/wallet/address.json");
        let valid: Vec<serde_json::Value> = ["alice", "bob", "carla"].iter().map(|l| {
            let a = addr(l);
            let s = encode_address(&a, HRP_REGTEST);
            assert_eq!(decode_address(&s).unwrap(), a);
            serde_json::json!({ "a_pk_le": hex::encode(fr_to_le(&a.a_pk)), "pk_enc": hex::encode(a.pk_enc.serialize()), "address": s })
        }).collect();
        let a = addr("bob");
        let mut v1 = data_of(&a);
        v1[0] = 0x01;
        let mut nc = data_of(&a);
        nc[1..33].copy_from_slice(&Fr::MODULUS.to_bytes_le());
        let mut np = data_of(&a);
        np[33] = 0x02;
        np[34..66].fill(0);
        np[65] = 5;
        let b32 = bech32::encode::<Bech32>(Hrp::parse(HRP_REGTEST).unwrap(), &data_of(&a)).unwrap();
        let invalid = [
            ("bech32 checksum instead of bech32m", b32),
            ("wrong prefix", raw("pbit", &data_of(&a))),
            ("65 data bytes", raw(HRP_REGTEST, &data_of(&a)[..65])),
            ("unknown version 0x01", raw(HRP_REGTEST, &v1)),
            ("a_pk = r (non-canonical)", raw(HRP_REGTEST, &nc)),
            ("pk_enc not on curve", raw(HRP_REGTEST, &np)),
        ];
        let invalid: Vec<serde_json::Value> = invalid
            .iter()
            .map(|(why, s)| {
                assert!(decode_address(s).is_err(), "{why}");
                serde_json::json!({ "address": s, "reason": why })
            })
            .collect();
        let doc = serde_json::json!({
            "spec": "PBIT-v0 DRAFT 0.2, section 3.4",
            "format": "bech32m, hrp 'pbrt', data = 0x00 || a_pk (32, LE canonical) || pk_enc (33, compressed); no 90-char limit",
            "valid": valid, "invalid": invalid,
        });
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        if std::env::var("PBIT_WRITE_VECTORS").is_ok() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path)
            .expect("vectors/wallet/address.json (run with PBIT_WRITE_VECTORS=1)");
        assert_eq!(
            on_disk, text,
            "address vectors differ from the implementation"
        );
    }
}
