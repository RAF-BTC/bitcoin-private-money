//! Seed words and the key bundle derived from them (spec §3.1–§3.3).
use anyhow::{anyhow, bail, Result};
use bip39::{Language, Mnemonic};
use rand::RngCore;

/// New 12- or 24-word English mnemonic from OS randomness.
pub fn new_mnemonic(words: usize) -> Result<Mnemonic> {
    let len = match words {
        12 => 16,
        24 => 32,
        _ => bail!("Use 12 or 24 words."),
    };
    let mut entropy = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut entropy[..len]);
    Ok(Mnemonic::from_entropy_in(
        Language::English,
        &entropy[..len],
    )?)
}

/// Parse user-typed words: case and extra spaces are tolerated, the checksum is not.
pub fn parse_mnemonic(words: &str) -> Result<Mnemonic> {
    let normalized = words
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let n = normalized.split(' ').count();
    if n != 12 && n != 24 {
        bail!("Expected 12 or 24 words, got {n}.");
    }
    Mnemonic::parse_in_normalized(Language::English, &normalized)
        .map_err(|e| anyhow!("These words are not a valid backup ({e})."))
}

/// BIP-39 seed with an empty passphrase (spec §3.1).
pub fn seed64(m: &Mnemonic) -> [u8; 64] {
    m.to_seed("")
}

/// Scanning keys and spending keys from the 64-byte seed (spec §3.2–§3.3; derivation in pbit-core).
pub fn wallet_keys(
    seed64: &[u8; 64],
    asset: pbit_core::Fr,
) -> (crate::scan::ViewKeys, crate::transfer::SpendKeys) {
    let sk = pbit_core::note::SpendingKey::from_seed64(seed64);
    let fvk = sk.fvk();
    let addr = sk.address();
    (
        crate::scan::ViewKeys {
            a_pk: addr.a_pk,
            nk: fvk.nk,
            ivk_enc: sk.ivk_enc,
            asset,
        },
        crate::transfer::SpendKeys {
            ask: sk.ask,
            nsk: sk.nsk,
            nk: fvk.nk,
            a_pk: addr.a_pk,
            pk_enc: addr.pk_enc,
        },
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_and_parse() {
        let m = new_mnemonic(12).unwrap();
        assert_eq!(m.word_count(), 12);
        let again = parse_mnemonic(&format!("  {}  ", m.to_string().to_uppercase())).unwrap();
        assert_eq!(seed64(&again), seed64(&m));
        assert_eq!(new_mnemonic(24).unwrap().word_count(), 24);
        assert!(new_mnemonic(13).is_err());
    }

    #[test]
    fn bad_words_are_rejected() {
        assert!(parse_mnemonic("abandon abandon").is_err());
        // valid words, wrong checksum
        assert!(parse_mnemonic(&["abandon"; 12].join(" ")).is_err());
        // BIP-39 test vector: 11 x abandon + about
        let ok = parse_mnemonic("abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about").unwrap();
        assert_eq!(
            hex_prefix(&seed64(&ok)),
            "5eb00bbddcf069084889a8ab9155568165f5c453"
        );
    }

    fn hex_prefix(b: &[u8; 64]) -> String {
        b[..20].iter().map(|x| format!("{x:02x}")).collect()
    }
}
