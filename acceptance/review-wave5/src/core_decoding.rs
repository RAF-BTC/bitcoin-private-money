//! Question 8 of the review: the decoders of `pbit-core` against spec §1, §6 and §9.
//!
//! Field elements and records: what must be rejected is rejected, and no two byte strings decode to
//! the same record. Manifest: the rules that DRAFT 0.13 added (Δ13), written from the specification.
use ff::{Field, PrimeField};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::{fr_from_le_canonical, fr_to_le, FR_MODULUS_LE};
use pbit_core::manifest::Manifest;
use pbit_core::record::{
    Kind, Record, EXPIRY_NONE, FIXED_LEN, MAX_DEST, MAX_MEMO, MINT_SIG_OFFSET, PROOF_LEN,
};
use pbit_core::{CoreError, Fr, MAGIC_REGTEST};
use sha2::{Digest, Sha256};

/// splitmix64: a fixed stream, so that a failure can be reproduced.
struct Stream(u64);

impl Stream {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn bytes32(&mut self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

/// Little-endian `a < b` on 32-byte integers, without the field code.
fn below(a: &[u8; 32], b: &[u8; 32]) -> bool {
    a.iter().rev().lt(b.iter().rev())
}

fn add_le(a: &[u8; 32], k: u64) -> [u8; 32] {
    let mut out = *a;
    let mut carry = k as u128;
    for byte in out.iter_mut() {
        let sum = *byte as u128 + (carry & 0xff);
        *byte = sum as u8;
        carry = (carry >> 8) + (sum >> 8);
    }
    out
}

fn sub_le(a: &[u8; 32], k: u64) -> [u8; 32] {
    let mut out = *a;
    let mut borrow = k as i128;
    for byte in out.iter_mut() {
        let diff = *byte as i128 - (borrow & 0xff);
        *byte = diff.rem_euclid(256) as u8;
        borrow = (borrow >> 8) + i128::from(diff < 0);
    }
    out
}

/// Spec §1: a field element is accepted exactly when the integer is below p, and never reduced.
#[test]
fn field_elements_decode_exactly_when_below_p() {
    assert_eq!(
        Fr::MODULUS,
        "0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001"
    );
    for k in 1..=300u64 {
        let under = sub_le(&FR_MODULUS_LE, k);
        assert_eq!(fr_to_le(&fr_from_le_canonical(&under).unwrap()), under);
        assert_eq!(fr_from_le_canonical(&under).unwrap(), -Fr::from(k));
        assert_eq!(
            fr_from_le_canonical(&add_le(&FR_MODULUS_LE, k - 1)),
            Err(CoreError::NonCanonical)
        );
    }
    let mut two_255 = [0u8; 32];
    two_255[31] = 0x80;
    for high in [two_255, [0xff; 32], sub_le(&two_255, 1)] {
        assert_eq!(fr_from_le_canonical(&high), Err(CoreError::NonCanonical));
    }
    let mut stream = Stream(1);
    let (mut accepted, mut rejected) = (0, 0);
    for round in 0..20_000 {
        let mut bytes = stream.bytes32();
        // half of the samples in the top quarter of the 256-bit range, around p
        if round % 2 == 0 {
            bytes[31] = 0x3f + (bytes[31] & 0x01);
        }
        match fr_from_le_canonical(&bytes) {
            Ok(x) => {
                assert!(below(&bytes, &FR_MODULUS_LE));
                assert_eq!(fr_to_le(&x), bytes);
                accepted += 1;
            }
            Err(e) => {
                assert_eq!(e, CoreError::NonCanonical);
                assert!(!below(&bytes, &FR_MODULUS_LE));
                rejected += 1;
            }
        }
    }
    assert!(accepted > 5_000 && rejected > 5_000);
}

/// The secp256k1 generator, compressed.
const EPK: &str = "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798";

fn sample(kind: Kind) -> Record {
    Record {
        record_version: 1,
        kind,
        vk_index: 0,
        anchor_height: 0x0102_0304,
        expiry_height: EXPIRY_NONE,
        nf: [Fr::from(11), Fr::from(12)],
        cm: [Fr::from(21), Fr::from(22), Fr::from(23)],
        epk: hex::decode(EPK).unwrap().try_into().unwrap(),
        ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
        proof: std::array::from_fn(|i| (i % 251) as u8),
        v_pub_in: if kind == Kind::Mint { 100 } else { 0 },
        v_pub_out: if kind == Kind::Burn { 25 } else { 0 },
        issuer_sig: (kind == Kind::Mint).then_some([0x55; 64]),
        dest: if kind == Kind::Burn {
            vec![0x51, 0x20, 0x77]
        } else {
            vec![]
        },
        memo: vec![],
    }
}

const KINDS: [Kind; 3] = [Kind::Transfer, Kind::Mint, Kind::Burn];

/// Offsets of spec §6.2, written out here rather than taken from the code.
const NF_0: usize = 11;
const EPK_AT: usize = 171;
const PROOF_AT: usize = 471;
const TAIL_AT: usize = 4695;

#[test]
fn the_layout_is_that_of_spec_6_2() {
    assert_eq!(
        (CT_LEN, PROOF_LEN, FIXED_LEN, MINT_SIG_OFFSET),
        (89, 4224, TAIL_AT, 4703)
    );
    let lengths: Vec<usize> = KINDS.iter().map(|k| sample(*k).encode().len()).collect();
    assert_eq!(lengths, [4696, 4768, TAIL_AT + 8 + 1 + 3 + 1]);
    let r = sample(Kind::Mint);
    let b = r.encode();
    assert_eq!(&b[..3], &[0x01, 0x02, 0x00]);
    assert_eq!(&b[3..7], &[0x04, 0x03, 0x02, 0x01]);
    assert_eq!(&b[7..11], &[0xff; 4]);
    for (i, x) in r.nf.iter().chain(&r.cm).enumerate() {
        assert_eq!(&b[NF_0 + 32 * i..NF_0 + 32 * (i + 1)], &fr_to_le(x));
    }
    assert_eq!(hex::encode(&b[EPK_AT..EPK_AT + 33]), EPK);
    for j in 0..3 {
        let at = EPK_AT + 33 + j * 89;
        assert_eq!(&b[at..at + 89], &[0xa0 + j as u8; 89]);
    }
    assert_eq!(&b[PROOF_AT..TAIL_AT], &r.proof[..]);
    assert_eq!(&b[TAIL_AT..TAIL_AT + 8], &100u64.to_le_bytes());
    assert_eq!(&b[4703..4767], &[0x55; 64]);
    assert_eq!(b[4767], 0x00);
}

/// V2: each of the five field elements is rejected when it is not canonical, whatever the others.
#[test]
fn each_field_element_of_a_record_must_be_canonical() {
    for kind in KINDS {
        let b = sample(kind).encode();
        for i in 0..5 {
            let at = NF_0 + 32 * i..NF_0 + 32 * (i + 1);
            let x: [u8; 32] = b[at.clone()].try_into().unwrap();
            let mut plus_p = b.clone();
            let mut carry = 0u16;
            for (byte, m) in plus_p[at.clone()].iter_mut().zip(FR_MODULUS_LE) {
                let sum = *byte as u16 + m as u16 + carry;
                *byte = sum as u8;
                carry = sum >> 8;
            }
            assert_eq!(
                Record::decode(&plus_p),
                Err(CoreError::NonCanonical),
                "x + p, element {i}"
            );
            for (bytes, ok) in [
                (FR_MODULUS_LE, false),
                ([0xff; 32], false),
                (sub_le(&FR_MODULUS_LE, 1), true),
                ([0u8; 32], true),
                (x, true),
            ] {
                let mut t = b.clone();
                t[at.clone()].copy_from_slice(&bytes);
                match Record::decode(&t) {
                    Ok(r) => assert!(ok && r.encode() == t, "element {i}"),
                    Err(e) => assert!(!ok && e == CoreError::NonCanonical, "element {i}: {e}"),
                }
            }
        }
    }
}

/// V1: only record version 0x01 and kinds 1, 2, 3 exist; every length but the exact one is refused.
#[test]
fn versions_kinds_and_lengths() {
    for kind in KINDS {
        let b = sample(kind).encode();
        for v in 0..=255u8 {
            let mut t = b.clone();
            t[0] = v;
            assert_eq!(Record::decode(&t).is_ok(), v == 1, "version {v}");
            if v != 1 {
                assert_eq!(Record::decode(&t), Err(CoreError::Unsupported));
            }
            let mut t = b.clone();
            t[1] = v;
            assert_eq!(Record::decode(&t).is_ok(), v == kind as u8, "kind {v}");
            if !(1..=3).contains(&v) {
                assert_eq!(Record::decode(&t), Err(CoreError::Unsupported));
            }
        }
        for len in 0..b.len() {
            assert!(
                Record::decode(&b[..len]).is_err(),
                "{len} of {} bytes",
                b.len()
            );
        }
        let mut longer = b.clone();
        longer.push(0);
        assert!(Record::decode(&longer).is_err());
    }
}

/// No two byte strings decode to the same record: whatever decodes encodes back to the same bytes.
/// Bytes are changed one or two at a time, in every field and in the variable tail.
#[test]
fn decoding_is_injective() {
    let mut stream = Stream(2);
    let mut decoded = 0;
    for kind in KINDS {
        let mut base = sample(kind);
        base.memo = vec![7; 300];
        let b = base.encode();
        assert_eq!(Record::decode(&b).unwrap(), base);
        for round in 0..30_000 {
            let mut t = b.clone();
            let changes = 1 + round % 2;
            for _ in 0..changes {
                // one change in four lands in the tail, where the variable-length fields are
                let at = if stream.next().is_multiple_of(4) {
                    TAIL_AT + (stream.next() as usize) % (b.len() - TAIL_AT)
                } else {
                    (stream.next() as usize) % b.len()
                };
                t[at] = stream.next() as u8;
            }
            if let Ok(r) = Record::decode(&t) {
                assert_eq!(r.encode(), t);
                decoded += 1;
            }
        }
    }
    assert!(decoded > 10_000);
}

/// Memo and destination: every length up to the limit and none above; minimal CompactSize only.
#[test]
fn variable_fields_have_exact_limits_and_minimal_lengths() {
    for len in [0, 1, 252, 253, 254, MAX_MEMO] {
        let mut r = sample(Kind::Transfer);
        r.memo = vec![9; len];
        let b = r.encode();
        assert_eq!(b.len(), TAIL_AT + if len < 253 { 1 } else { 3 } + len);
        assert_eq!(Record::decode(&b).unwrap(), r);
    }
    let mut r = sample(Kind::Transfer);
    r.memo = vec![9; MAX_MEMO + 1];
    assert!(Record::decode(&r.encode()).is_err());
    for len in 0..=MAX_DEST + 1 {
        let mut r = sample(Kind::Burn);
        r.dest = vec![9; len];
        assert_eq!(
            Record::decode(&r.encode()).is_ok(),
            len <= MAX_DEST,
            "dest of {len}"
        );
    }
    // a 5-byte memo with each non-minimal length prefix
    let fixed = &sample(Kind::Transfer).encode()[..TAIL_AT];
    let prefixes: [&[u8]; 4] = [
        &[0x05],
        &[0xfd, 0x05, 0x00],
        &[0xfe, 0x05, 0x00, 0x00, 0x00],
        &[0xff, 0x05, 0, 0, 0, 0, 0, 0, 0],
    ];
    for (i, prefix) in prefixes.iter().enumerate() {
        let t = [fixed, prefix, &[9u8; 5]].concat();
        assert_eq!(Record::decode(&t).is_ok(), i == 0, "prefix {prefix:02x?}");
    }
}

/// V2: `epk` is a compressed secp256k1 point.
#[test]
fn epk_must_be_a_compressed_point() {
    let b = sample(Kind::Transfer).encode();
    let with = |prefix: u8, x: Option<[u8; 32]>| {
        let mut t = b.clone();
        t[EPK_AT] = prefix;
        if let Some(x) = x {
            t[EPK_AT + 1..EPK_AT + 33].copy_from_slice(&x);
        }
        Record::decode(&t)
    };
    assert!(with(0x02, None).is_ok() && with(0x03, None).is_ok());
    for prefix in [0x00, 0x01, 0x04, 0x05, 0x06, 0x07, 0xff] {
        assert_eq!(
            with(prefix, None),
            Err(CoreError::InvalidPoint),
            "prefix {prefix:#04x}"
        );
    }
    // x = 0 is on no point of the curve; x = field modulus is not a coordinate
    let secp_p: [u8; 32] =
        hex::decode("fffffffffffffffffffffffffffffffffffffffffffffffffffffffefffffc2f")
            .unwrap()
            .try_into()
            .unwrap();
    for x in [[0u8; 32], secp_p, [0xff; 32]] {
        assert_eq!(with(0x02, Some(x)), Err(CoreError::InvalidPoint));
    }
}

/// Spec §6.5: the issuer signs `record[0..4703]`, all that precedes the signature: every byte of it,
/// and nothing after it.
#[test]
fn the_mint_signature_covers_exactly_the_first_4703_bytes() {
    let mut r = sample(Kind::Mint);
    r.memo = vec![1, 2, 3];
    let b = r.encode();
    let expected = |bytes: &[u8]| -> [u8; 32] {
        Sha256::new()
            .chain_update(b"PBIT/v0/mint")
            .chain_update(&bytes[..4703])
            .finalize()
            .into()
    };
    assert_eq!(Record::decode(&b).unwrap().mint_sighash(), expected(&b));
    // every byte from the anchor height to v_pub_in that leaves the record decodable
    let mut covered = 0;
    for at in 3..4703 {
        let mut t = b.clone();
        t[at] ^= 0x01;
        if let Ok(changed) = Record::decode(&t) {
            assert_eq!(changed.mint_sighash(), expected(&t));
            assert_ne!(changed.mint_sighash(), expected(&b), "byte {at} is signed");
            covered += 1;
        }
    }
    assert!(covered > 4703 - 3 - 5 * 32 - 33);
    // the signature and the memo bytes; byte 4767 is the length of the memo
    for at in (4703..4767).chain(4768..b.len()) {
        let mut t = b.clone();
        t[at] ^= 0x01;
        assert_eq!(
            Record::decode(&t).unwrap().mint_sighash(),
            expected(&b),
            "byte {at}"
        );
    }
}

/// Spec §2.2 and §6.3: M and ext_hash, rebuilt here from the fields.
#[test]
fn m_and_ext_hash_follow_the_spec() {
    let (vk_id, block) = ([0xab; 32], [0xcd; 32]);
    for kind in KINDS {
        let mut r = sample(kind);
        r.memo = vec![0xee; 260];
        let mut m = Vec::new();
        m.extend_from_slice(&[0xfa, 0xbf, 0xb5, 0xda]);
        m.extend_from_slice(&[0x01, kind as u8]);
        m.extend_from_slice(&vk_id);
        m.extend_from_slice(&r.anchor_height.to_le_bytes());
        m.extend_from_slice(&block);
        m.extend_from_slice(&r.expiry_height.to_le_bytes());
        m.extend_from_slice(&r.epk);
        for ct in &r.ct {
            m.extend_from_slice(ct);
        }
        match kind {
            Kind::Transfer => {}
            Kind::Mint => m.extend_from_slice(&100u64.to_le_bytes()),
            Kind::Burn => {
                m.extend_from_slice(&25u64.to_le_bytes());
                m.push(3);
                m.extend_from_slice(&r.dest);
            }
        }
        m.extend_from_slice(&[0xfd, 0x04, 0x01]);
        m.extend_from_slice(&r.memo);
        assert_eq!(r.message_m(&MAGIC_REGTEST, &vk_id, &block), m);

        let h: [u8; 32] = Sha256::new()
            .chain_update(b"PBIT/v0/ext")
            .chain_update(&m)
            .finalize()
            .into();
        // int_BE(h) mod 2^253, by Horner over the bytes
        let mut expected = Fr::ZERO;
        for (i, byte) in h.iter().enumerate() {
            let byte = if i == 0 { byte & 0x1f } else { *byte };
            expected = expected * Fr::from(256) + Fr::from(byte as u64);
        }
        let ext = r.ext_hash(&MAGIC_REGTEST, &vk_id, &block);
        assert_eq!(ext, expected);
        // public inputs in the order of spec §5
        let (anchor, asset) = (Fr::from(5), Fr::from(6));
        let asset_pub = if kind == Kind::Transfer {
            Fr::ZERO
        } else {
            asset
        };
        assert_eq!(
            r.public_inputs(anchor, asset, ext),
            [
                anchor,
                r.nf[0],
                r.nf[1],
                r.cm[0],
                r.cm[1],
                r.cm[2],
                Fr::from(r.v_pub_in),
                Fr::from(r.v_pub_out),
                asset_pub,
                ext
            ]
        );
    }
}

/// Hostile bytes never make a decoder panic: random strings, and valid encodings with bytes changed,
/// removed or repeated.
#[test]
fn decoders_do_not_panic() {
    use pbit_core::record::{decode_payload, encode_payload};
    let mut stream = Stream(3);
    let records: Vec<Vec<u8>> = KINDS.iter().map(|k| sample(*k).encode()).collect();
    let payload = encode_payload(&records);
    let manifest = manifest_0_13(&vk_entry(0), true);
    let mut seeds: Vec<Vec<u8>> = records.clone();
    seeds.push(payload);
    seeds.push(manifest.into_bytes());
    let outcome = std::panic::catch_unwind(move || {
        for round in 0..60_000u64 {
            let mut bytes = if round % 5 == 0 {
                let len = (stream.next() % 6000) as usize;
                (0..len).map(|_| stream.next() as u8).collect()
            } else {
                seeds[(stream.next() as usize) % seeds.len()].clone()
            };
            for _ in 0..1 + stream.next() % 3 {
                if bytes.is_empty() {
                    break;
                }
                let at = (stream.next() as usize) % bytes.len();
                match stream.next() % 4 {
                    0 => bytes.truncate(at),
                    1 => {
                        let tail = bytes[at..].to_vec();
                        bytes.extend_from_slice(&tail);
                    }
                    _ => bytes[at] = stream.next() as u8,
                }
            }
            let _ = Record::decode(&bytes);
            let _ = decode_payload(&bytes);
            if let Ok(text) = std::str::from_utf8(&bytes) {
                let _ = Manifest::from_canonical_json(text);
                let _ = pbit_core::manifest::parse_inscription_id(text);
            }
        }
    });
    assert!(outcome.is_ok(), "a decoder panicked");
}

fn id(byte: &str, index: u32) -> String {
    format!("{}i{index}", byte.repeat(32))
}

/// The manifest of spec DRAFT 0.13 §9, in canonical form, with `vks` as given.
fn manifest_0_13(vks: &str, with_source: bool) -> String {
    let source = if with_source {
        format!(
            r#""source_inscription":"{}","source_sha256":"{}","#,
            id("88", 0),
            "55".repeat(32)
        )
    } else {
        String::new()
    };
    format!(
        r#"{{"activation_height":200,"anchor_window":2016,"asset":{{"decimals":0,"issuer_xonly":"{}","name":"PBIT-TEST","supply_cap":21000000}},"min_carrier_feerate":1,"network":"regtest","poseidon_params_inscription":"{}","poseidon_params_sha256":"{}","protocol":"PBIT",{source}"spec_inscription":"{}","spec_sha256":"{}","version":0,"vks":[{vks}]}}"#,
        "11".repeat(32),
        id("66", 0),
        "22".repeat(32),
        id("77", 1),
        "33".repeat(32),
    )
}

fn vk_entry(index: u32) -> String {
    format!(
        r#"{{"index":{index},"system":"halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2","vk_inscription":"{}","vk_sha256":"{}"}}"#,
        id("ab", 0),
        "44".repeat(32)
    )
}

/// Spec §9 (Δ13): the manifest carries `source_inscription` and `source_sha256`, and without them
/// it is not a manifest.
#[test]
fn the_manifest_carries_the_source_pins() {
    let m = Manifest::from_canonical_json(&manifest_0_13(&vk_entry(0), true));
    assert!(m.is_ok(), "{m:?}");
    assert!(Manifest::from_canonical_json(&manifest_0_13(&vk_entry(0), false)).is_err());
    let good = manifest_0_13(&vk_entry(0), true);
    for (from, to) in [
        (id("88", 0), "88".repeat(32)),
        (id("88", 0), format!("{}i00", "88".repeat(32))),
        ("55".repeat(32), "55".repeat(31)),
        ("55".repeat(32), "5F".repeat(32)),
    ] {
        assert!(good.contains(&from));
        assert!(
            Manifest::from_canonical_json(&good.replace(&from, &to)).is_err(),
            "{to}"
        );
    }
}

/// Spec §9 (Δ13): "In v0 `vks` has exactly one entry, with `index` 0. A client MUST reject any other
/// shape."
#[test]
fn vks_is_exactly_one_entry_with_index_0() {
    let accepted = |vks: String| Manifest::from_canonical_json(&manifest_0_13(&vks, true)).is_ok();
    assert!(accepted(vk_entry(0)), "the reference shape");
    assert!(
        !accepted(format!("{},{}", vk_entry(0), vk_entry(1))),
        "two entries"
    );
    assert!(
        !accepted(format!("{},{}", vk_entry(0), vk_entry(0))),
        "the same entry twice"
    );
    assert!(!accepted(vk_entry(1)), "one entry with index 1");
    assert!(!accepted(String::new()), "no entry");
}

/// Spec §9: the inscribed bytes are the canonical form, so that the pinned SHA256 and the parsed
/// object describe the same thing. Any other spelling of the same object is refused.
#[test]
fn only_the_canonical_text_of_a_manifest_is_accepted() {
    let good = manifest_0_13(&vk_entry(0), true);
    assert!(Manifest::from_canonical_json(&good).is_ok());
    let spellings = [
        good.replace(r#""version":0"#, r#""version": 0"#),
        format!("{good}\n"),
        format!(" {good}"),
        good.replace(r#""anchor_window":2016"#, r#""anchor_window":2016.0"#),
        good.replace(r#""anchor_window":2016"#, r#""anchor_window":2.016e3"#),
        good.replace(r#""name":"PBIT-TEST""#, r#""name":"PBIT-\u0054EST""#),
        good.replace(r#""version":0,"#, r#""version":0,"version":0,"#),
        good.replace(r#""version":0,"#, r#""unknown":1,"version":0,"#),
        good.replace(r#""network":"regtest","#, "") + r#""network":"regtest""#,
    ];
    for text in spellings {
        assert_ne!(text, good);
        assert!(Manifest::from_canonical_json(&text).is_err(), "{text}");
    }
    // keys out of order: `protocol` moved to the front
    let reordered =
        good.replace(r#""protocol":"PBIT","#, "")
            .replacen('{', r#"{"protocol":"PBIT","#, 1);
    assert_ne!(reordered, good);
    assert!(Manifest::from_canonical_json(&reordered).is_err());
}
