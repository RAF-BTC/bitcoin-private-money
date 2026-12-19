//! Canonical vectors (vectors/crypto/*.json) and the exported Poseidon parameters
//! (params/poseidon-bls12-381-v0.json). Run with PBIT_WRITE_VECTORS=1 to (re)write the files;
//! otherwise the tests compare the files on disk with a fresh computation.
//! Field elements: "le" = 32-byte little-endian canonical hex (spec §1), "dec" = decimal.
//! All seeds and keys below are PUBLIC TEST VALUES: never use them for real value.
use super::*;
use pbit_core::field::{fr_from_le_bytes_mod_order, fr_from_sha256_be_253, fr_from_u64, fr_to_le};
use pbit_core::merkle::Tree;
#[allow(deprecated)]
// commit_key_i kept in keys.json until A and C migrate (spec DRAFT 0.9 §3.2)
use pbit_core::note::commit_key;
use pbit_core::note::{
    asset_from_manifest_id, commit_key_for_payload, rcm_from_rseed, SpendingKey,
};
use serde_json::{json, Value};
use sha2::Sha512;
use std::path::PathBuf;

fn root_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..")
}
fn f(x: &Fr) -> Value {
    json!({"le": hex::encode(fr_to_le(x)), "dec": x.to_string()})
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

fn check_or_write(rel: &str, text: &str) {
    let path = root_dir().join(rel);
    if std::env::var("PBIT_WRITE_VECTORS").is_ok() {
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

fn params_text() -> String {
    pbit_core::poseidon::export_params_json() + "\n"
}

fn field_vectors() -> Value {
    let r_le: Vec<u8> = ark_ff::BigInteger::to_bytes_le(&<Fr as ark_ff::PrimeField>::MODULUS);
    let add = |k: u8| {
        let mut b = r_le.clone();
        let mut c = k as u16;
        for x in b.iter_mut() {
            let s = *x as u16 + c;
            *x = s as u8;
            c = s >> 8;
        }
        hex::encode(b)
    };
    let minus_one = -Fr::from(1u64);
    let sha_abc: [u8; 32] = Sha256::digest(b"abc").into();
    json!({
        "_format": "decode 32-byte LE; result ok (value given) or NonCanonical. sha256_be_253: int_BE(h) mod 2^253",
        "decode": [
            {"le": hex::encode([0u8; 32]), "result": "ok", "value": f(&Fr::from(0u64))},
            {"le": hex::encode(fr_to_le(&minus_one)), "result": "ok", "value": f(&minus_one)},
            {"le": hex::encode(&r_le), "result": "NonCanonical", "note": "r"},
            {"le": add(1), "result": "NonCanonical", "note": "r + 1"},
            {"le": hex::encode([0xffu8; 32]), "result": "NonCanonical", "note": "2^256 - 1"},
        ],
        "mod_order_le_64": {"bytes": hex::encode(Sha512::digest(b"PBIT/v0/vector/mod64")), "value": f(&fr_from_le_bytes_mod_order(&Sha512::digest(b"PBIT/v0/vector/mod64")))},
        "sha256_be_253": [
            {"sha256": hex::encode([0xffu8; 32]), "value": f(&fr_from_sha256_be_253(&[0xff; 32]))},
            {"sha256": hex::encode(sha_abc), "input_ascii": "abc", "value": f(&fr_from_sha256_be_253(&sha_abc))},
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
            cases.push(json!({"tag": name, "tag_value": tag as u64, "inputs": xs.iter().map(f).collect::<Vec<_>>(), "output": f(&hash(tag, &xs))}));
        }
    }
    json!({
        "_format": "H_tag(inputs): state = (tag, inputs), one Poseidon permutation, output state[1] (spec §2.1)",
        "params_file": "params/poseidon-bls12-381-v0.json",
        "params_sha256": hex::encode(Sha256::digest(params_text().as_bytes())),
        "cases": cases,
    })
}

#[allow(deprecated)] // commit_key_i (spec <= 0.8) stays in the vectors until A and C migrate
fn keys_vectors() -> Value {
    let one = |name: &str, seed: [u8; 64]| {
        let sk = SpendingKey::from_seed64(&seed);
        let fvk = sk.fvk();
        let addr = sk.address();
        json!({
            "name": name, "seed64": hex::encode(seed),
            "ask": f(&sk.ask), "nsk": f(&sk.nsk), "ak": f(&fvk.ak), "nk": f(&fvk.nk), "a_pk": f(&addr.a_pk),
            "ivk_enc_be": hex::encode(sk.ivk_enc.secret_bytes()), "pk_enc": hex::encode(addr.pk_enc.serialize()),
            "commit_key_0_be": hex::encode(commit_key(&seed, 0).secret_bytes()),
            "commit_key_1_be": hex::encode(commit_key(&seed, 1).secret_bytes()),
            "commit_key_for_payload": {
                "payload_hex": hex::encode(b"PBIT test payload"),
                "payload_sha256": hex::encode(Sha256::digest(b"PBIT test payload")),
                "key_be": hex::encode(commit_key_for_payload(&seed, b"PBIT test payload").secret_bytes()),
            },
        })
    };
    json!({
        "_format": "spec §3.2: KDF(label) = HMAC-SHA512(key = 'PBIT/v0/' || label, msg = seed64); ask/nsk = int_LE(KDF) mod r; ivk_enc = int_BE(KDF('enc')[0..32]) mod n; commit_key_i label = 'commit/' || u32_le(i) (DEPRECATED, spec <= 0.8); commit_key_for_payload label = 'commit/' || SHA256(P), fallback 'commit1/' || SHA256(P) (spec 0.9 §3.2). PUBLIC TEST SEEDS",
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
        "_format": "spec §4. asset_id = int_LE(SHA256('PBIT/v0/asset' || manifest_id)) mod r; asset = H_ASSET(asset_id); rcm = int_LE(SHA512('PBIT/v0/rcm' || rseed)) mod r",
        "manifest_id": hex::encode(mid), "asset_id": f(&fr_from_le_bytes_mod_order(&h.finalize())), "asset": f(&asset),
        "rseed": hex::encode(rseed), "rcm": f(&rcm),
        "nf_0": f(&nf0), "nf_1": f(&nf1), "rho_out": rhos.iter().map(f).collect::<Vec<_>>(),
        "note": {"owner": f(&note.owner), "owner_from": "keys.json seed_a a_pk", "v": 37, "asset": f(&asset), "rho": f(&note.rho), "rcm": f(&rcm)},
        "cm": f(&note.cm()), "nk": f(&fvk.nk), "nf": f(&note.nullifier(&fvk.nk)),
        "v_as_field": f(&fr_from_u64(37)),
    })
}

fn merkle_vectors() -> Value {
    let leaves: Vec<Fr> = (0..5).map(|i| prf("leaf", i)).collect();
    let mut roots = vec![json!({"n": 0, "root": f(&Tree::new().root())})];
    let mut t = Tree::new();
    for (i, l) in leaves.iter().enumerate() {
        t.append(*l);
        if [1, 2, 3, 5].contains(&(i + 1)) {
            roots.push(json!({"n": i + 1, "root": f(&t.root())}));
        }
    }
    let p = t.path(2).unwrap();
    assert_eq!(root_from_path(&leaves[2], &p), t.root());
    json!({
        "_format": "depth 32, empty leaf 0, node H_MT(left, right); bits[k] = true: node at level k is the RIGHT child",
        "leaves": leaves.iter().map(f).collect::<Vec<_>>(),
        "roots": roots,
        "path_pos2_in_5": {"position": 2, "leaf": f(&leaves[2]), "siblings": p.siblings.iter().map(f).collect::<Vec<_>>(), "bits": p.bits.to_vec(), "root": f(&t.root())},
        "truncate": "truncate(5 -> 3) must give roots[n=3]; truncate(n -> 0) must give roots[n=0]",
    })
}

#[test]
fn primitive_vectors_match_files() {
    check_or_write("params/poseidon-bls12-381-v0.json", &params_text());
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

/// Groth16 vectors: proofs are randomized, so the file is written once (PBIT_WRITE_VECTORS=1) and then
/// checked: the VK equals the deterministic insecure setup from the stated seed and every proof verifies.
#[test]
fn groth16_vectors_verify() {
    let rel = "vectors/crypto/groth16.json";
    let path = root_dir().join(rel);
    let keys = super::tests::shared_keys();
    if std::env::var("PBIT_WRITE_VECTORS").is_ok() {
        let txs: Vec<Value> = super::tests::shared_proofs().iter().enumerate().map(|(k, (x, p))| json!({
            "tx": k,
            "public": x.iter().map(f).collect::<Vec<_>>(),
            "proof_hex": hex::encode(p),
            "proof_snarkjs": serde_json::from_str::<Value>(&snarkjs_proof_json(p)).unwrap(),
            "public_snarkjs": serde_json::from_str::<Value>(&snarkjs_public_json(x)).unwrap(),
        })).collect();
        let v = json!({
            "_format": "Groth16 BLS12-381, R_transfer v0.1, public input order (anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash). proof = arkworks compressed A(48) B(96) C(48). INSECURE single-party setup",
            "setup": "setup_insecure_single_party(seed = 0x2a * 32)",
            "scenario": "tx0 MINT 100 -> alice (100, 0, 0); tx1 alice -> bob 37, alice 63, 0; tx2 bob -> carla 12, bob 25, 0. Keys from seed64 = [1;64], [2;64], [3;64]; asset = asset_from_manifest_id([7;36]); ext_hash is a TEST value (SHA256 of a label), not derived from M",
            "num_constraints": num_constraints(),
            "vk_hex": hex::encode(vk_to_bytes(&keys.vk)),
            "vk_id": hex::encode(vk_id(&keys.vk)),
            "vk_snarkjs": serde_json::from_str::<Value>(&snarkjs_vk_json(&keys.vk)).unwrap(),
            "txs": txs,
        });
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, pretty(&v)).unwrap();
    }
    let v: Value = serde_json::from_str(
        &std::fs::read_to_string(&path).unwrap_or_else(|_| panic!("{rel} missing")),
    )
    .unwrap();
    let vk = vk_from_bytes(&hex::decode(v["vk_hex"].as_str().unwrap()).unwrap()).unwrap();
    assert_eq!(hex::encode(vk_id(&vk)), v["vk_id"].as_str().unwrap());
    assert_eq!(
        vk_id(&vk),
        vk_id(&keys.vk),
        "VK must be reproducible from the stated seed"
    );
    for tx in v["txs"].as_array().unwrap() {
        let x: Vec<Fr> = tx["public"]
            .as_array()
            .unwrap()
            .iter()
            .map(|e| {
                let b: [u8; 32] = hex::decode(e["le"].as_str().unwrap())
                    .unwrap()
                    .try_into()
                    .unwrap();
                pbit_core::field::fr_from_le_canonical(&b).unwrap()
            })
            .collect();
        let p: [u8; 192] = hex::decode(tx["proof_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
        assert!(verify(&vk, &x.try_into().unwrap(), &p));
    }
}
