//! Note encryption E1 (spec §6.4): one epk per record, ECDH secp256k1, ChaCha20-Poly1305. Owner: C.
//!
//! For each output j of a record:
//!   S_j  = x(esk · PK_enc_j)                                   (32 bytes)
//!   k_j  = HMAC-SHA512(key = "PBIT/v0/note", msg = S_j ‖ epk ‖ u8(j))[0..32]
//!   pt_j = 0x00 ‖ u64_le(v) ‖ rseed(32) ‖ asset_le(32)            (73 bytes)
//!   ct_j = ChaCha20-Poly1305(k_j, nonce = 0^12, aad = "PBIT/v0", pt_j)   (89 bytes)
//! The nonce can be constant because k_j is unique per (esk, recipient, j).
//! The recipient computes S once per record (`shared_secret`) and tries j = 0, 1, 2 (`try_decrypt`).
//! Accepting a note also requires the commitment check of spec §6.4, which needs `note.rs` (owner D)
//! and is done by the wallet, not here.
use crate::field::{fr_from_le_canonical, fr_to_le};
use crate::{Fr, DOMAIN_NOTE_KDF};
use bitcoin::secp256k1::{ecdh, PublicKey, Secp256k1, SecretKey};
use chacha20poly1305::aead::{AeadInPlace, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hmac::{Hmac, Mac};
use sha2::Sha512;

pub const CT_LEN: usize = 89;
pub const PT_LEN: usize = 73;

/// Associated data of every note ciphertext (spec §6.4).
pub const AAD: &[u8] = b"PBIT/v0";
/// Plaintext format version (first byte of pt_j).
pub const NOTE_PT_VERSION: u8 = 0x00;
const TAG_LEN: usize = 16;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotePlaintext {
    pub v: u64,
    pub rseed: [u8; 32],
    pub asset: Fr,
}

/// Returns (epk, [ct_0, ct_1, ct_2]).
pub fn encrypt_outputs(
    esk: &SecretKey,
    recipients: &[PublicKey; 3],
    pts: &[NotePlaintext; 3],
) -> ([u8; 33], [[u8; CT_LEN]; 3]) {
    let secp = Secp256k1::signing_only();
    let epk = PublicKey::from_secret_key(&secp, esk).serialize();
    let mut cts = [[0u8; CT_LEN]; 3];
    for j in 0..3 {
        let shared = x_coordinate(&ecdh::shared_secret_point(&recipients[j], esk));
        let key = note_key(&shared, &epk, j as u8);
        cts[j] = seal(&key, &encode_plaintext(&pts[j]));
    }
    (epk, cts)
}

/// Shared point x-coordinate S = ivk * epk (computed once per record).
/// None if `epk` is not a valid compressed secp256k1 point.
pub fn shared_secret(ivk_enc: &SecretKey, epk: &[u8; 33]) -> Option<[u8; 32]> {
    let point = PublicKey::from_slice(epk).ok()?;
    Some(x_coordinate(&ecdh::shared_secret_point(&point, ivk_enc)))
}

/// Try to open ct_j with a precomputed shared secret. None on AEAD failure.
/// Also None if the plaintext version is unknown or `asset` is not a canonical field element.
pub fn try_decrypt(
    shared: &[u8; 32],
    epk: &[u8; 33],
    ct: &[u8; CT_LEN],
    j: u8,
) -> Option<NotePlaintext> {
    let key = note_key(shared, epk, j);
    let pt = open(&key, ct)?;
    decode_plaintext(&pt)
}

fn x_coordinate(point_xy: &[u8; 64]) -> [u8; 32] {
    let mut x = [0u8; 32];
    x.copy_from_slice(&point_xy[..32]);
    x
}

fn note_key(shared: &[u8; 32], epk: &[u8; 33], j: u8) -> [u8; 32] {
    let mut mac = <Hmac<Sha512> as Mac>::new_from_slice(DOMAIN_NOTE_KDF)
        .expect("HMAC accepts any key length");
    mac.update(shared);
    mac.update(epk);
    mac.update(&[j]);
    let out = mac.finalize().into_bytes();
    let mut k = [0u8; 32];
    k.copy_from_slice(&out[..32]);
    k
}

fn encode_plaintext(pt: &NotePlaintext) -> [u8; PT_LEN] {
    let mut out = [0u8; PT_LEN];
    out[0] = NOTE_PT_VERSION;
    out[1..9].copy_from_slice(&pt.v.to_le_bytes());
    out[9..41].copy_from_slice(&pt.rseed);
    out[41..73].copy_from_slice(&fr_to_le(&pt.asset));
    out
}

fn decode_plaintext(b: &[u8; PT_LEN]) -> Option<NotePlaintext> {
    if b[0] != NOTE_PT_VERSION {
        return None;
    }
    let v = u64::from_le_bytes(b[1..9].try_into().expect("8 bytes"));
    let mut rseed = [0u8; 32];
    rseed.copy_from_slice(&b[9..41]);
    let asset = fr_from_le_canonical(b[41..73].try_into().expect("32 bytes")).ok()?;
    Some(NotePlaintext { v, rseed, asset })
}

fn seal(key: &[u8; 32], pt: &[u8; PT_LEN]) -> [u8; CT_LEN] {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut buf = *pt;
    let tag = cipher
        .encrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), AAD, &mut buf)
        .expect("ChaCha20-Poly1305 encryption of 73 bytes cannot fail");
    let mut out = [0u8; CT_LEN];
    out[..PT_LEN].copy_from_slice(&buf);
    out[PT_LEN..].copy_from_slice(&tag);
    out
}

fn open(key: &[u8; 32], ct: &[u8; CT_LEN]) -> Option<[u8; PT_LEN]> {
    let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
    let mut buf = [0u8; PT_LEN];
    buf.copy_from_slice(&ct[..PT_LEN]);
    let tag = chacha20poly1305::Tag::from_slice(&ct[PT_LEN..]);
    cipher
        .decrypt_in_place_detached(Nonce::from_slice(&[0u8; 12]), AAD, &mut buf, tag)
        .ok()?;
    Some(buf)
}

const _: () = assert!(CT_LEN == PT_LEN + TAG_LEN);

#[cfg(test)]
mod tests {
    use super::*;
    use crate::field::fr_from_le_bytes_mod_order;
    use ark_ff::{BigInteger, PrimeField};
    use sha2::{Digest, Sha256};

    fn sk(label: &str) -> SecretKey {
        SecretKey::from_slice(&Sha256::digest(label.as_bytes())).expect("valid scalar")
    }
    fn pk(s: &SecretKey) -> PublicKey {
        PublicKey::from_secret_key(&Secp256k1::signing_only(), s)
    }
    fn pt(v: u64, label: &str) -> NotePlaintext {
        NotePlaintext {
            v,
            rseed: Sha256::digest(label.as_bytes()).into(),
            asset: fr_from_le_bytes_mod_order(b"asset"),
        }
    }

    struct Sample {
        esk: SecretKey,
        alice: SecretKey,
        bob: SecretKey,
        epk: [u8; 33],
        cts: [[u8; CT_LEN]; 3],
        pts: [NotePlaintext; 3],
    }

    /// Bob receives output 0, Alice gets change (1) and a zero-value self note (2): spec §5 layout.
    fn sample() -> Sample {
        let (esk, alice, bob) = (sk("esk"), sk("alice-ivk"), sk("bob-ivk"));
        let pts = [pt(37, "r0"), pt(63, "r1"), pt(0, "r2")];
        let (epk, cts) = encrypt_outputs(&esk, &[pk(&bob), pk(&alice), pk(&alice)], &pts);
        Sample {
            esk,
            alice,
            bob,
            epk,
            cts,
            pts,
        }
    }

    #[test]
    fn roundtrip_each_recipient_opens_only_its_outputs() {
        let Sample {
            alice,
            bob,
            epk,
            cts,
            pts,
            ..
        } = sample();
        let sb = shared_secret(&bob, &epk).unwrap();
        let sa = shared_secret(&alice, &epk).unwrap();
        assert_eq!(try_decrypt(&sb, &epk, &cts[0], 0), Some(pts[0].clone()));
        assert_eq!(try_decrypt(&sa, &epk, &cts[1], 1), Some(pts[1].clone()));
        assert_eq!(try_decrypt(&sa, &epk, &cts[2], 2), Some(pts[2].clone()));
        // wrong recipient, wrong index
        assert_eq!(try_decrypt(&sa, &epk, &cts[0], 0), None);
        assert_eq!(try_decrypt(&sb, &epk, &cts[1], 1), None);
        assert_eq!(try_decrypt(&sb, &epk, &cts[0], 1), None);
        // same recipient on outputs 1 and 2: the index separates the keys
        assert_ne!(cts[1][..PT_LEN], cts[2][..PT_LEN]);
        assert_eq!(try_decrypt(&sa, &epk, &cts[2], 1), None);
    }

    #[test]
    fn sender_shared_secret_equals_recipient_shared_secret() {
        let Sample { esk, bob, epk, .. } = sample();
        let from_sender = x_coordinate(&ecdh::shared_secret_point(&pk(&bob), &esk));
        assert_eq!(shared_secret(&bob, &epk).unwrap(), from_sender);
    }

    #[test]
    fn any_altered_byte_is_rejected() {
        let Sample { bob, epk, cts, .. } = sample();
        let s = shared_secret(&bob, &epk).unwrap();
        for i in 0..CT_LEN {
            let mut bad = cts[0];
            bad[i] ^= 0x01;
            assert_eq!(try_decrypt(&s, &epk, &bad, 0), None, "ciphertext byte {i}");
        }
        // epk enters the KDF: a different epk with the same shared secret fails
        let mut other_epk = epk;
        other_epk[0] ^= 0x01; // 02 <-> 03, still a valid encoding of the negated point
        assert_eq!(try_decrypt(&s, &other_epk, &cts[0], 0), None);
    }

    #[test]
    fn invalid_epk_is_rejected() {
        let ivk = sk("bob-ivk");
        assert_eq!(shared_secret(&ivk, &[0u8; 33]), None);
        let mut not_on_curve = [0u8; 33];
        not_on_curve[0] = 0x02;
        not_on_curve[32] = 0x05; // x = 5 has no point on secp256k1
        assert_eq!(shared_secret(&ivk, &not_on_curve), None);
        let mut bad_prefix = pk(&ivk).serialize();
        bad_prefix[0] = 0x04;
        assert_eq!(shared_secret(&ivk, &bad_prefix), None);
    }

    #[test]
    fn unknown_version_and_non_canonical_asset_are_rejected() {
        let (shared, epk) = ([7u8; 32], [2u8; 33]);
        let key = note_key(&shared, &epk, 0);
        let mut raw = encode_plaintext(&pt(5, "x"));
        raw[0] = 0x01;
        assert_eq!(try_decrypt(&shared, &epk, &seal(&key, &raw), 0), None);
        let mut raw = encode_plaintext(&pt(5, "x"));
        raw[41..73].copy_from_slice(&Fr::MODULUS.to_bytes_le()); // asset = r
        assert_eq!(try_decrypt(&shared, &epk, &seal(&key, &raw), 0), None);
    }

    #[test]
    fn layout_matches_spec() {
        let raw = encode_plaintext(&NotePlaintext {
            v: 0x0102030405060708,
            rseed: [0xab; 32],
            asset: Fr::from(9u64),
        });
        assert_eq!(raw[0], 0x00);
        assert_eq!(raw[1..9], [8, 7, 6, 5, 4, 3, 2, 1]);
        assert_eq!(raw[9..41], [0xab; 32]);
        assert_eq!(raw[41], 9);
        assert!(raw[42..73].iter().all(|b| *b == 0));
    }

    /// Canonical vectors in vectors/wallet/encryption.json. Regenerate with PBIT_WRITE_VECTORS=1.
    #[test]
    fn canonical_vectors() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../vectors/wallet/encryption.json");
        let mut cases = Vec::new();
        for (n, values) in [
            (0usize, [37u64, 63, 0]),
            (1, [12, 25, 0]),
            (2, [u64::MAX, 1, 0]),
        ] {
            let esk = sk(&format!("vector/{n}/esk"));
            let ivks = [
                sk(&format!("vector/{n}/ivk0")),
                sk(&format!("vector/{n}/ivk1")),
                sk(&format!("vector/{n}/ivk1")),
            ];
            let pts: [NotePlaintext; 3] =
                std::array::from_fn(|j| pt(values[j], &format!("vector/{n}/rseed{j}")));
            let pks = [pk(&ivks[0]), pk(&ivks[1]), pk(&ivks[2])];
            let (epk, cts) = encrypt_outputs(&esk, &pks, &pts);
            let outputs: Vec<serde_json::Value> = (0..3)
                .map(|j| {
                    let shared = shared_secret(&ivks[j], &epk).unwrap();
                    assert_eq!(
                        try_decrypt(&shared, &epk, &cts[j], j as u8),
                        Some(pts[j].clone())
                    );
                    serde_json::json!({
                        "j": j,
                        "ivk_enc": hex::encode(ivks[j].secret_bytes()),
                        "pk_enc": hex::encode(pks[j].serialize()),
                        "v": pts[j].v.to_string(),
                        "rseed": hex::encode(pts[j].rseed),
                        "asset_le": hex::encode(fr_to_le(&pts[j].asset)),
                        "shared_x": hex::encode(shared),
                        "key": hex::encode(note_key(&shared, &epk, j as u8)),
                        "plaintext": hex::encode(encode_plaintext(&pts[j])),
                        "ciphertext": hex::encode(cts[j]),
                    })
                })
                .collect();
            cases.push(serde_json::json!({
                "esk": hex::encode(esk.secret_bytes()), "epk": hex::encode(epk), "outputs": outputs,
            }));
        }
        let doc = serde_json::json!({
            "spec": "PBIT-v0 DRAFT 0.2, section 6.4 (E1)",
            "kdf": "k_j = HMAC-SHA512(key='PBIT/v0/note', msg = shared_x || epk || u8(j))[0..32]",
            "aead": "ChaCha20-Poly1305, nonce = 12 zero bytes, aad = 'PBIT/v0'",
            "plaintext": "0x00 || u64_le(v) || rseed(32) || asset_le(32)",
            "note": "v is a decimal string; secret keys are test-only values derived as SHA256(label)",
            "cases": cases,
        });
        let text = serde_json::to_string_pretty(&doc).unwrap() + "\n";
        if std::env::var("PBIT_WRITE_VECTORS").is_ok() {
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(&path, &text).unwrap();
        }
        let on_disk = std::fs::read_to_string(&path)
            .expect("vectors/wallet/encryption.json (run with PBIT_WRITE_VECTORS=1)");
        assert_eq!(
            on_disk, text,
            "encryption vectors differ from the implementation"
        );
    }
}
