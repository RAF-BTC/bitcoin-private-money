//! Writes the canonical record vectors (vectors/records/*.json, spec §6–§7.1). Deterministic: rerunning
//! produces identical files. All keys here are public test constants.
//! Usage: pbit-record-vectors <out-dir>
use ark_serialize::CanonicalSerialize;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::{fr_from_u64, fr_to_le};
use pbit_core::record::{encode_payload, Kind, Record, EXPIRY_NONE, PROOF_LEN};
use pbit_core::{CoreError, MAGIC_REGTEST};
use serde_json::{json, Value};
use sha2::Digest;

const VK_ID: [u8; 32] = [0xab; 32];
const ANCHOR_HASH: [u8; 32] = [0xcd; 32];
const ISSUER_SK: [u8; 32] = [0x42; 32];
const EPK_SK: [u8; 32] = [0x09; 32];

fn generator_proof() -> [u8; PROOF_LEN] {
    use ark_bls12_381::{g1, g2, G1Affine, G2Affine};
    let a = G1Affine::new_unchecked(g1::G1_GENERATOR_X, g1::G1_GENERATOR_Y);
    let b = G2Affine::new_unchecked(g2::G2_GENERATOR_X, g2::G2_GENERATOR_Y);
    let mut out = Vec::new();
    a.serialize_compressed(&mut out).unwrap();
    b.serialize_compressed(&mut out).unwrap();
    a.serialize_compressed(&mut out).unwrap();
    out.try_into().unwrap()
}

fn base(kind: Kind) -> Record {
    let secp = Secp256k1::new();
    let mut r = Record {
        record_version: 0,
        kind,
        vk_index: 0,
        anchor_height: 1000,
        expiry_height: EXPIRY_NONE,
        nf: [fr_from_u64(11), fr_from_u64(12)],
        cm: [fr_from_u64(21), fr_from_u64(22), fr_from_u64(23)],
        epk: Keypair::from_secret_key(&secp, &SecretKey::from_slice(&EPK_SK).unwrap())
            .public_key()
            .serialize(),
        ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
        proof: generator_proof(),
        v_pub_in: 0,
        v_pub_out: 0,
        issuer_sig: None,
        dest: vec![],
        memo: vec![],
    };
    match kind {
        Kind::Transfer => {}
        Kind::Mint => {
            r.v_pub_in = 100;
            r.issuer_sig = Some([0; 64]);
            let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&ISSUER_SK).unwrap());
            let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &kp);
            r.issuer_sig = Some(*sig.as_ref());
        }
        Kind::Burn => {
            r.v_pub_out = 25;
            r.dest = hex::decode("0014000102030405060708090a0b0c0d0e0f10111213").unwrap();
        }
    }
    r
}

fn valid(name: &str, kind: Kind) -> (String, Value) {
    let r = base(kind);
    let enc = r.encode();
    assert_eq!(Record::decode(&enc).unwrap(), r);
    let m = r.message_m(&MAGIC_REGTEST, &VK_ID, &ANCHOR_HASH);
    let ext = r.ext_hash(&MAGIC_REGTEST, &VK_ID, &ANCHOR_HASH);
    let mut v = json!({
        "description": format!("valid {name} record"),
        "record_hex": hex::encode(&enc),
        "length": enc.len(),
        "expect": "ok",
        "fields": {
            "kind": kind as u8, "vk_index": r.vk_index, "anchor_height": r.anchor_height, "expiry_height": r.expiry_height,
            "nf_le": r.nf.iter().map(|x| hex::encode(fr_to_le(x))).collect::<Vec<_>>(),
            "cm_le": r.cm.iter().map(|x| hex::encode(fr_to_le(x))).collect::<Vec<_>>(),
            "epk": hex::encode(r.epk), "v_pub_in": r.v_pub_in, "v_pub_out": r.v_pub_out,
            "dest": hex::encode(&r.dest), "memo": hex::encode(&r.memo),
        },
        "m_inputs": {"magic": hex::encode(MAGIC_REGTEST), "vk_id": hex::encode(VK_ID), "anchor_block_hash_internal": hex::encode(ANCHOR_HASH)},
        "m_hex": hex::encode(&m),
        "ext_hash_le": hex::encode(fr_to_le(&ext)),
    });
    if kind == Kind::Mint {
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, &SecretKey::from_slice(&ISSUER_SK).unwrap());
        v["mint_sighash"] = json!(hex::encode(r.mint_sighash()));
        v["issuer_xonly"] = json!(hex::encode(kp.x_only_public_key().0.serialize()));
    }
    (format!("{name}.json"), v)
}

fn negative(name: &str, desc: &str, bytes: Vec<u8>, err: CoreError) -> (String, Value) {
    let msg = err.to_string();
    assert_eq!(Record::decode(&bytes), Err(err), "{name}");
    (
        format!("neg_{name}.json"),
        json!({"description": desc, "record_hex": hex::encode(&bytes), "expect": "error", "error": msg}),
    )
}

fn main() -> anyhow::Result<()> {
    let out = std::path::PathBuf::from(
        std::env::args()
            .nth(1)
            .ok_or_else(|| anyhow::anyhow!("usage: pbit-record-vectors <out-dir>"))?,
    );
    std::fs::create_dir_all(&out)?;
    let mut files = vec![
        valid("transfer", Kind::Transfer),
        valid("mint", Kind::Mint),
        valid("burn", Kind::Burn),
    ];

    let t = base(Kind::Transfer).encode();
    files.push(negative(
        "truncated",
        "TRANSFER record missing its last byte (memo length)",
        t[..t.len() - 1].to_vec(),
        CoreError::Malformed("truncated"),
    ));
    let mut nf = t.clone();
    let r = <pbit_core::Fr as ark_ff::PrimeField>::MODULUS;
    let r_le = ark_ff::BigInteger::to_bytes_le(&r);
    let mut carry = 0u16;
    for i in 0..32 {
        let s = nf[11 + i] as u16 + r_le[i] as u16 + carry;
        nf[11 + i] = s as u8;
        carry = s >> 8;
    }
    files.push(negative(
        "nf0_plus_r",
        "nf_0 encoded as 11 + r (same value mod r, non-canonical)",
        nf,
        CoreError::NonCanonical,
    ));
    let mut vi = t[..t.len() - 1].to_vec();
    vi.extend_from_slice(&[0xfd, 0x00, 0x00]);
    files.push(negative(
        "varint_nonminimal",
        "memo length 0 encoded as 0xfd 0x0000",
        vi,
        CoreError::Malformed("non-minimal varint"),
    ));
    let mut uk = t.clone();
    uk[1] = 0x04;
    files.push(negative(
        "unknown_kind",
        "kind = 0x04",
        uk,
        CoreError::Unsupported,
    ));
    let mut uv = t.clone();
    uv[0] = 0x01;
    files.push(negative(
        "unknown_version",
        "record_version = 0x01",
        uv,
        CoreError::Unsupported,
    ));
    let mut tr = t.clone();
    tr.push(0x00);
    files.push(negative(
        "trailing_byte",
        "TRANSFER record with one extra byte",
        tr,
        CoreError::Malformed("trailing bytes"),
    ));
    let mut ep = t.clone();
    ep[171] = 0x04;
    files.push(negative(
        "epk_bad_prefix",
        "epk with prefix 0x04 (not a compressed point)",
        ep,
        CoreError::InvalidPoint,
    ));
    let mut pp = t.clone();
    pp[471 + 47] ^= 0x01; // flip one bit of the A point's x coordinate
    files.push(negative(
        "proof_point_invalid",
        "proof A point altered (not on the curve or not in the subgroup)",
        pp,
        CoreError::InvalidPoint,
    ));
    let mut pi = t.clone();
    let mut inf = Vec::new();
    ark_bls12_381::G1Affine::identity()
        .serialize_compressed(&mut inf)
        .unwrap();
    pi[471..471 + 48].copy_from_slice(&inf);
    files.push(negative(
        "proof_point_infinity",
        "proof A = point at infinity (valid encoding, rejected since spec 0.4 V2)",
        pi,
        CoreError::InvalidPoint,
    ));
    let mut mm = base(Kind::Transfer);
    mm.memo = vec![0; 513];
    files.push(negative(
        "memo_too_long",
        "memo of 513 bytes",
        mm.encode(),
        CoreError::Malformed("varbytes too long"),
    ));

    // manifest canonical JSON (spec 0.7 §9, VkEntry with pk_sha256): sorted keys, no whitespace
    let m = pbit_core::manifest::Manifest {
        activation_height: 1000,
        anchor_window: 2016,
        asset: pbit_core::manifest::AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(
                Keypair::from_secret_key(
                    &Secp256k1::new(),
                    &SecretKey::from_slice(&ISSUER_SK).unwrap(),
                )
                .x_only_public_key()
                .0
                .serialize(),
            ),
            name: "PBIT-TEST".into(),
            supply_cap: 21_000_000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: format!("{}i0", "c1".repeat(32)),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        spec_inscription: format!("{}i0", "c2".repeat(32)),
        spec_sha256: "00".repeat(32),
        version: 0,
        vks: vec![pbit_core::manifest::VkEntry {
            index: 0,
            pk_sha256: "12".repeat(32),
            system: "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into(),
            vk_inscription: format!("{}i0", "ef".repeat(32)),
            vk_sha256: hex::encode(VK_ID),
        }],
    };
    let mj = m.canonical_json();
    files.push(("manifest_example.json".into(), json!({
        "description": "canonical manifest JSON (spec 0.10 §9: Poseidon, spec and VK inscription ids; vks entries carry pk_sha256); sha256 is over the UTF-8 bytes of manifest_canonical; the hex pins and ids other than poseidon_params_sha256 are placeholders",
        "manifest_canonical": mj, "sha256": hex::encode(sha2::Sha256::digest(mj.as_bytes())),
    })));
    let p = encode_payload(&[base(Kind::Transfer).encode(), base(Kind::Mint).encode()]);
    files.push((
        "payload_two_records.json".into(),
        json!({
            "description": "payload framing: varint(2) || varbytes(TRANSFER) || varbytes(MINT)",
            "payload_hex": hex::encode(&p), "records": 2,
        }),
    ));
    for (name, v) in files {
        std::fs::write(out.join(&name), serde_json::to_string_pretty(&v)? + "\n")?;
        println!("{name}");
    }
    Ok(())
}
