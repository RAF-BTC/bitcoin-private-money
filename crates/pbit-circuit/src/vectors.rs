//! Canonical vectors: the primitives (vectors/crypto/*.json) and the Halo 2 proofs of the circuit of the
//! protocol (vectors/halo2/). Run with PBIT_WRITE_VECTORS=1 to (re)write the files; otherwise the tests
//! compare the files on disk with a fresh computation.
//! Field elements: "le" = 32-byte little-endian canonical hex (spec §1), "dec" = decimal.
//! All seeds and keys below are PUBLIC TEST VALUES: never use them for real value.
use super::tests::{proofs, prover, scenario, VK_ID, VK_TEXT_LEN};
use super::*;
use ff::Field;
use pbit_core::field::{
    fr_from_le_bytes_mod_order, fr_from_le_canonical, fr_from_sha256_be_253, fr_from_u64, fr_to_le,
    FR_MODULUS_LE,
};
use pbit_core::manifest::SYSTEM_V0;
use pbit_core::merkle::Tree;
use pbit_core::note::{
    asset_from_manifest_id, commit_key_for_payload, rcm_from_rseed, SpendingKey,
};
use serde_json::{json, Value};
use sha2::Sha512;
use std::path::PathBuf;

const PARAMS_FILE: &str = "params/poseidon-pallas-p128pow5t3-v0.json";

fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Decimal digits of the canonical integer.
fn dec(x: &Fr) -> String {
    let mut limbs = fr_to_le(x);
    let mut digits = Vec::new();
    while limbs.iter().any(|b| *b != 0) {
        let mut rem = 0u32;
        for b in limbs.iter_mut().rev() {
            let cur = rem * 256 + *b as u32;
            *b = (cur / 10) as u8;
            rem = cur % 10;
        }
        digits.push(b'0' + rem as u8);
    }
    if digits.is_empty() {
        digits.push(b'0');
    }
    digits.reverse();
    String::from_utf8(digits).expect("ASCII digits")
}

fn fe(x: &Fr) -> Value {
    json!({"le": hex::encode(fr_to_le(x)), "dec": dec(x)})
}
fn prf(label: &str, i: u64) -> Fr {
    let mut h = Sha512::new();
    h.update(format!("PBIT/v0/vector/{label}").as_bytes());
    h.update(i.to_le_bytes());
    fr_from_le_bytes_mod_order(&h.finalize())
}
fn seed_a() -> [u8; 64] {
    std::array::from_fn(|i| i as u8)
}
fn seed_b() -> [u8; 64] {
    Sha512::digest(b"PBIT/v0/vector/seed-b").into()
}

fn writing() -> bool {
    std::env::var("PBIT_WRITE_VECTORS").is_ok()
}

fn check_or_write(rel: &str, text: &str) {
    let path = root_dir().join(rel);
    if writing() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, text).unwrap();
    }
    let on_disk = std::fs::read_to_string(&path)
        .unwrap_or_else(|_| panic!("{rel} missing (run with PBIT_WRITE_VECTORS=1)"));
    assert_eq!(on_disk, text, "{rel} differs from the implementation");
}
fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap() + "\n"
}

fn add_le(bytes: &mut [u8], addend: &[u8]) {
    let mut carry = 0u16;
    for (b, a) in bytes.iter_mut().zip(addend) {
        let s = *b as u16 + *a as u16 + carry;
        *b = s as u8;
        carry = s >> 8;
    }
    assert_eq!(carry, 0);
}

#[test]
fn decimal_conversion() {
    assert_eq!(dec(&Fr::ZERO), "0");
    assert_eq!(dec(&Fr::from(u64::MAX)), u64::MAX.to_string());
    assert_eq!(
        dec(&-Fr::ONE),
        "28948022309329048855892746252171976963363056481941560715954676764349967630336"
    );
}

fn field_vectors() -> Value {
    let plus = |k: u8| {
        let mut b = FR_MODULUS_LE;
        add_le(&mut b, &[k]);
        hex::encode(b)
    };
    let minus_one = -Fr::ONE;
    let sha_abc: [u8; 32] = Sha256::digest(b"abc").into();
    json!({
        "_format": "F = Pallas base field, p = 0x40000000000000000000000000000000224698fc094cf91b992d30ed00000001. decode 32-byte LE; result ok (value given) or NonCanonical. mod_order_le_64: int_LE(bytes) mod p. sha256_be_253: int_BE(h) mod 2^253",
        "decode": [
            {"le": hex::encode([0u8; 32]), "result": "ok", "value": fe(&Fr::ZERO)},
            {"le": hex::encode(fr_to_le(&minus_one)), "result": "ok", "value": fe(&minus_one)},
            {"le": hex::encode(FR_MODULUS_LE), "result": "NonCanonical", "note": "p"},
            {"le": plus(1), "result": "NonCanonical", "note": "p + 1"},
            {"le": hex::encode([0xffu8; 32]), "result": "NonCanonical", "note": "2^256 - 1"},
        ],
        "mod_order_le_64": {"bytes": hex::encode(Sha512::digest(b"PBIT/v0/vector/mod64")), "value": fe(&fr_from_le_bytes_mod_order(&Sha512::digest(b"PBIT/v0/vector/mod64")))},
        "sha256_be_253": [
            {"sha256": hex::encode([0xffu8; 32]), "value": fe(&fr_from_sha256_be_253(&[0xff; 32]))},
            {"sha256": hex::encode(sha_abc), "input_ascii": "abc", "value": fe(&fr_from_sha256_be_253(&sha_abc))},
        ],
    })
}

fn poseidon_vectors() -> Value {
    let tags = [
        (Tag::Ak, "AK"),
        (Tag::Nk, "NK"),
        (Tag::Own, "OWN"),
        (Tag::Cm, "CM"),
        (Tag::Nf, "NF"),
        (Tag::Rho, "RHO"),
        (Tag::Mt, "MT"),
        (Tag::Asset, "ASSET"),
    ];
    let mut cases = Vec::new();
    for (tag, name) in tags {
        let n = tag.arity();
        let small: Vec<Fr> = (1..=n as u64).map(Fr::from).collect();
        let big: Vec<Fr> = (0..n as u64)
            .map(|i| prf(&format!("poseidon/{name}"), i))
            .collect();
        for xs in [small, big] {
            cases.push(json!({"tag": name, "tag_value": tag as u64, "inputs": xs.iter().map(fe).collect::<Vec<_>>(), "output": fe(&hash(tag, &xs))}));
        }
    }
    json!({
        "_format": "H_tag(inputs): P128Pow5T3 sponge over the Pallas base field, state = (0, 0, tag), inputs zero-padded to an even count and absorbed two at a time, output state[0] (spec §2.1)",
        "params_file": PARAMS_FILE,
        "params_sha256": hex::encode(Sha256::digest(pbit_core::poseidon::export_params_json())),
        "cases": cases,
    })
}

fn keys_vectors() -> Value {
    let one = |name: &str, seed: [u8; 64]| {
        let sk = SpendingKey::from_seed64(&seed);
        let fvk = sk.fvk();
        let addr = sk.address();
        json!({
            "name": name, "seed64": hex::encode(seed),
            "ask": fe(&sk.ask), "nsk": fe(&sk.nsk), "ak": fe(&fvk.ak), "nk": fe(&fvk.nk), "a_pk": fe(&addr.a_pk),
            "ivk_enc_be": hex::encode(sk.ivk_enc.secret_bytes()), "pk_enc": hex::encode(addr.pk_enc.serialize()),
            "commit_key_for_payload": {
                "payload_hex": hex::encode(b"PBIT test payload"),
                "payload_sha256": hex::encode(Sha256::digest(b"PBIT test payload")),
                "key_be": hex::encode(commit_key_for_payload(&seed, b"PBIT test payload").secret_bytes()),
            },
        })
    };
    json!({
        "_format": "spec §3.2: KDF(label) = HMAC-SHA512(key = 'PBIT/v0/' || label, msg = seed64); ask/nsk = int_LE(KDF) mod p; ivk_enc = int_BE(KDF('enc')[0..32]) mod n; commit_key_for_payload label = 'commit/' || SHA256(P), fallback 'commit1/' || SHA256(P). PUBLIC TEST SEEDS",
        "keys": [one("seed_a = 00..3f", seed_a()), one("seed_b = SHA512('PBIT/v0/vector/seed-b')", seed_b())],
    })
}

fn note_vectors() -> Value {
    let mid: [u8; 36] = std::array::from_fn(|i| i as u8);
    let asset = asset_from_manifest_id(&mid);
    let fvk = SpendingKey::from_seed64(&seed_a()).fvk();
    let rseed: [u8; 32] = std::array::from_fn(|i| 0x40 + i as u8);
    let rcm = rcm_from_rseed(&rseed);
    let (nf0, nf1) = (prf("nf", 0), prf("nf", 1));
    let rhos: Vec<Fr> = (0..3u8).map(|j| rho_out(&nf0, &nf1, j)).collect();
    let note = Note {
        owner: fvk.a_pk(),
        v: 37,
        asset,
        rho: rhos[1],
        rcm,
    };
    let mut h = Sha256::new();
    h.update(b"PBIT/v0/asset");
    h.update(mid);
    json!({
        "_format": "spec §4. asset_id = int_LE(SHA256('PBIT/v0/asset' || manifest_id)) mod p; asset = H_ASSET(asset_id); rcm = int_LE(SHA512('PBIT/v0/rcm' || rseed)) mod p",
        "manifest_id": hex::encode(mid), "asset_id": fe(&fr_from_le_bytes_mod_order(&h.finalize())), "asset": fe(&asset),
        "rseed": hex::encode(rseed), "rcm": fe(&rcm),
        "nf_0": fe(&nf0), "nf_1": fe(&nf1), "rho_out": rhos.iter().map(fe).collect::<Vec<_>>(),
        "note": {"owner": fe(&note.owner), "owner_from": "keys.json seed_a a_pk", "v": 37, "asset": fe(&asset), "rho": fe(&note.rho), "rcm": fe(&rcm)},
        "cm": fe(&note.cm()), "nk": fe(&fvk.nk), "nf": fe(&note.nullifier(&fvk.nk)),
        "v_as_field": fe(&fr_from_u64(37)),
    })
}

fn merkle_vectors() -> Value {
    let leaves: Vec<Fr> = (0..5).map(|i| prf("leaf", i)).collect();
    let mut roots = vec![json!({"n": 0, "root": fe(&Tree::new().root())})];
    let mut t = Tree::new();
    for (i, l) in leaves.iter().enumerate() {
        t.append(*l);
        if [1, 2, 3, 5].contains(&(i + 1)) {
            roots.push(json!({"n": i + 1, "root": fe(&t.root())}));
        }
    }
    let p = t.path(2).unwrap();
    assert_eq!(root_from_path(&leaves[2], &p), t.root());
    json!({
        "_format": "depth 32, empty leaf 0, node H_MT(left, right); bits[k] = true: node at level k is the RIGHT child",
        "leaves": leaves.iter().map(fe).collect::<Vec<_>>(),
        "roots": roots,
        "path_pos2_in_5": {"position": 2, "leaf": fe(&leaves[2]), "siblings": p.siblings.iter().map(fe).collect::<Vec<_>>(), "bits": p.bits.to_vec(), "root": fe(&t.root())},
        "truncate": "truncate(5 -> 3) must give roots[n=3]; truncate(n -> 0) must give roots[n=0]",
    })
}

#[test]
fn primitive_vectors_match_files() {
    check_or_write("vectors/crypto/field.json", &pretty(&field_vectors()));
    check_or_write("vectors/crypto/poseidon.json", &pretty(&poseidon_vectors()));
    check_or_write("vectors/crypto/keys.json", &pretty(&keys_vectors()));
    check_or_write("vectors/crypto/notes.json", &pretty(&note_vectors()));
    check_or_write("vectors/crypto/merkle.json", &pretty(&merkle_vectors()));
    // truncation statement of merkle.json
    let mut t = Tree::new();
    for i in 0..5 {
        t.append(prf("leaf", i));
    }
    let mut u = Tree::new();
    for i in 0..3 {
        u.append(prf("leaf", i));
    }
    t.truncate(3);
    assert_eq!(t.root(), u.root());
}

// ------------------------------------------------------------------ vectors/halo2

const VK_FILE: &str = "vectors/halo2/vk-pinned.txt";
const PROOFS_FILE: &str = "vectors/halo2/proofs.json";
const PUBLIC_NAMES: [&str; 10] = [
    "anchor",
    "nf_0",
    "nf_1",
    "cm_0",
    "cm_1",
    "cm_2",
    "v_pub_in",
    "v_pub_out",
    "asset_pub",
    "ext_hash",
];

/// The pinned verifying-key text, byte for byte and without a final newline: its SHA256 is `vk_id`.
#[test]
fn pinned_vk_text_matches_file() {
    let text = vk_pinned_text(prover().verifier());
    check_or_write(VK_FILE, text);
    let on_disk = std::fs::read(root_dir().join(VK_FILE)).unwrap();
    assert_eq!(on_disk.len(), VK_TEXT_LEN);
    assert_eq!(hex::encode(Sha256::digest(&on_disk)), VK_ID);
}

struct ProofCase {
    name: String,
    expect: bool,
    reason: &'static str,
    public: [Fr; 10],
    proof: Vec<u8>,
}

/// The valid proofs of the scenario and the invalid variants an independent verifier must refuse.
fn proof_cases() -> Vec<ProofCase> {
    let proofs = proofs();
    let mut cases = Vec::new();
    let mut push =
        |name: String, expect: bool, reason: &'static str, public: [Fr; 10], proof: Vec<u8>| {
            cases.push(ProofCase {
                name,
                expect,
                reason,
                public,
                proof,
            })
        };
    for (t, (x, p)) in proofs.iter().enumerate() {
        push(format!("tx{t}_valid"), true, "valid proof", *x, p.to_vec());
    }
    let (x, p) = &proofs[1];
    for (i, name) in PUBLIC_NAMES.iter().enumerate() {
        let mut bad = *x;
        bad[i] += Fr::ONE;
        push(
            format!("tx1_altered_{name}"),
            false,
            "one public input increased by 1",
            bad,
            p.to_vec(),
        );
    }
    let mut bad = proofs[0].0;
    bad[0] += Fr::ONE;
    push(
        "tx0_altered_anchor".into(),
        false,
        "anchor increased by 1 on a record with two dummy inputs: no constraint reads it, the transcript binds it",
        bad,
        proofs[0].1.to_vec(),
    );
    push(
        "tx1_proof_tx2_statement".into(),
        false,
        "proof of tx1 with the public inputs of tx2",
        proofs[2].0,
        p.to_vec(),
    );
    for (pos, bit) in [(0usize, 0x01u8), (2112, 0x80), (PROOF_LEN - 1, 0x01)] {
        let mut flipped = p.to_vec();
        flipped[pos] ^= bit;
        push(
            format!("tx1_bit_flip_byte_{pos}"),
            false,
            "one bit of the proof flipped",
            *x,
            flipped,
        );
    }
    for cut in [1usize, 32] {
        push(
            format!("tx1_truncated_{cut}"),
            false,
            "proof without its last bytes",
            *x,
            p[..PROOF_LEN - cut].to_vec(),
        );
    }
    for extra in [1usize, 32] {
        let mut longer = p.to_vec();
        longer.resize(PROOF_LEN + extra, 0);
        push(
            format!("tx1_trailing_{extra}"),
            false,
            "valid proof followed by zero bytes: halo2_proofs 0.4.2 verify_proof returns Ok, the protocol requires exactly 4,224 bytes (spec §8.2 V1, V7)",
            *x,
            longer,
        );
    }
    push("tx1_empty".into(), false, "empty proof", *x, Vec::new());
    let mut infinity = p.to_vec();
    infinity[..32].fill(0);
    push(
        "tx1_first_point_identity".into(),
        false,
        "first commitment replaced by the encoding of the point at infinity (32 zero bytes)",
        *x,
        infinity,
    );
    let mut alias = p.to_vec();
    let mut q_le = hex::decode(&<vesta::Base as PrimeField>::MODULUS[2..]).unwrap();
    q_le.reverse();
    let sign = alias[31] & 0x80;
    alias[31] &= 0x7f;
    add_le(&mut alias[..32], &q_le);
    alias[31] |= sign;
    push(
        "tx1_first_point_x_plus_q".into(),
        false,
        "first commitment with x encoded as x + q (q = Vesta base field modulus): same point, non-canonical encoding",
        *x,
        alias,
    );
    let mut scalar_alias = p.to_vec();
    add_le(&mut scalar_alias[PROOF_LEN - 32..], &FR_MODULUS_LE);
    push(
        "tx1_last_scalar_plus_p".into(),
        false,
        "last scalar s encoded as s + p: same value, non-canonical encoding",
        *x,
        scalar_alias,
    );
    cases
}

fn proofs_document() -> Value {
    let cases: Vec<Value> = proof_cases()
        .iter()
        .map(|c| {
            json!({
                "name": c.name,
                "expect": c.expect,
                "reason": c.reason,
                "public_le": c.public.iter().map(|x| hex::encode(fr_to_le(x))).collect::<Vec<_>>(),
                "proof_len": c.proof.len(),
                "proof_hex": hex::encode(&c.proof),
            })
        })
        .collect();
    json!({
        "_format": "Each case: public_le = the 10 public inputs in public_input_order, each 32 bytes little-endian canonical; proof_hex = the bytes given to the verifier; expect = the verdict of V7 (true only for a valid proof of exactly proof_len bytes). The verifying key is the text in vk_text_file",
        "system": SYSTEM_V0,
        "k": K,
        "proof_len": PROOF_LEN,
        "vk_text_file": "vk-pinned.txt",
        "vk_text_len": VK_TEXT_LEN,
        "vk_id": VK_ID,
        "public_input_order": PUBLIC_NAMES,
        "scenario": "tx0 MINT 100 -> alice (100, 0, 0); tx1 alice 100 -> bob 37, alice 63, 0; tx2 bob 37 -> carla 12, bob 25, 0. Keys from seed64 = [1;64], [2;64], [3;64]; asset = asset_from_manifest_id([7;36]); ext_hash is a TEST value (SHA256 of a label, reduced to 253 bits), not derived from a message M",
        "cases": cases,
    })
}

/// Proofs are randomized, so vectors/halo2/proofs.json is written once (PBIT_WRITE_VECTORS=1) and then
/// checked: it holds exactly the expected cases, its valid cases carry the public inputs of the
/// scenario, and `verify` gives the stated verdict on every case.
#[test]
fn halo2_proof_vectors_verify() {
    let path = root_dir().join(PROOFS_FILE);
    if writing() {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, pretty(&proofs_document())).unwrap();
    }
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(&path)
            .unwrap_or_else(|_| panic!("{PROOFS_FILE} missing (run with PBIT_WRITE_VECTORS=1)")),
    )
    .unwrap();
    let ctx = VerifierContext::new();
    assert_eq!(v["vk_id"], hex::encode(vk_id(&ctx)));
    assert_eq!(v["system"], SYSTEM_V0);
    assert_eq!(v["proof_len"], PROOF_LEN);
    let expected: Vec<(String, bool)> = proof_cases()
        .into_iter()
        .map(|c| (c.name, c.expect))
        .collect();
    let cases = v["cases"].as_array().unwrap();
    assert_eq!(
        cases
            .iter()
            .map(|c| (
                c["name"].as_str().unwrap().to_string(),
                c["expect"].as_bool().unwrap()
            ))
            .collect::<Vec<_>>(),
        expected
    );
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let x: Vec<Fr> = c["public_le"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let b: [u8; 32] = hex::decode(e.as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                fr_from_le_canonical(&b).unwrap()
            })
            .collect();
        let x: [Fr; 10] = x.try_into().unwrap();
        let proof = hex::decode(c["proof_hex"].as_str().unwrap()).unwrap();
        assert_eq!(c["proof_len"], proof.len(), "{name}");
        assert_eq!(verify(&ctx, &x, &proof), c["expect"], "{name}");
    }
    for (t, tx) in scenario().txs.iter().enumerate() {
        let stored: Vec<String> = tx.public.iter().map(|x| hex::encode(fr_to_le(x))).collect();
        assert_eq!(cases[t]["public_le"], json!(stored), "tx{t}");
    }
}
