//! End-to-end ledger test with real Groth16 proofs (pbit-circuit, insecure single-party setup):
//! MINT 100 to Alice, TRANSFER 37 to Bob / 63 to Alice, an altered record and a replay in the same block.
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{
    absolute, transaction, Amount, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, Witness,
};
use pbit_circuit::{
    prove, setup_insecure_single_party, InputWitness, OutputWitness, TransferWitness,
};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::fr_from_u64;
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry};
use pbit_core::merkle::{MerklePath, DEPTH};
use pbit_core::note::{rcm_from_rseed, rho_out, Note, SpendingKey};
use pbit_core::record::{encode_payload, Kind, Record, EXPIRY_NONE};
use pbit_core::{Fr, MAGIC_REGTEST};
use pbit_ledger::chain::{BlockData, CarrierTx};
use pbit_ledger::{Ledger, Reject};
use sha2::{Digest, Sha256};

fn issuer() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[0x42; 32]).unwrap(),
    )
}
fn bhash(h: u32) -> BlockHash {
    BlockHash::from_byte_array(Sha256::digest(h.to_le_bytes()).into())
}
fn dummy_path() -> MerklePath {
    MerklePath {
        siblings: [fr_from_u64(0); DEPTH],
        bits: [false; DEPTH],
    }
}

fn carrier(index: u32, recs: &[Vec<u8>]) -> CarrierTx {
    let leaf = pbit_btc::envelope_leaf(&issuer().x_only_public_key().0, &encode_payload(recs));
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([index as u8; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0u8; 64], leaf.into_bytes(), vec![0xc0; 33]]),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(330),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let prevouts = vec![TxOut {
        value: Amount::from_sat(10_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &[7u8; 32]].concat()),
    }];
    CarrierTx {
        index_in_block: index,
        tx,
        prevouts,
        fee_sat: 2000,
        vsize: 1000,
    }
}

struct Spend {
    kind: Kind,
    v_pub_in: u64,
    anchor: u32,
    inputs: [(Note, Option<MerklePath>); 2],
    outs: [(Fr, u64, [u8; 32]); 3],
}

/// Build, prove (and for MINT sign) a record anchored at `anchor` of the ledger's chain.
fn make(
    l: &Ledger,
    pk: &pbit_circuit::ProvingKey<ark_bls12_381::Bls12_381>,
    vk_id: &[u8; 32],
    sk: &SpendingKey,
    s: &Spend,
) -> (Record, [Note; 3]) {
    let (kind, v_pub_in, anchor) = (s.kind, s.v_pub_in, s.anchor);
    let fvk = sk.fvk();
    let nf = [
        s.inputs[0].0.nullifier(&fvk.nk),
        s.inputs[1].0.nullifier(&fvk.nk),
    ];
    let asset = l.asset();
    let outs: Vec<Note> = (0..3)
        .map(|j| Note {
            owner: s.outs[j].0,
            v: s.outs[j].1,
            asset,
            rho: rho_out(&nf[0], &nf[1], j as u8),
            rcm: rcm_from_rseed(&s.outs[j].2),
        })
        .collect();
    let mut r = Record {
        record_version: 0,
        kind,
        vk_index: 0,
        anchor_height: anchor,
        expiry_height: EXPIRY_NONE,
        nf,
        cm: [outs[0].cm(), outs[1].cm(), outs[2].cm()],
        epk: issuer().public_key().serialize(),
        ct: [[1; CT_LEN], [2; CT_LEN], [3; CT_LEN]],
        proof: [0; 192],
        v_pub_in,
        v_pub_out: 0,
        issuer_sig: if kind == Kind::Mint {
            Some([0; 64])
        } else {
            None
        },
        dest: vec![],
        memo: vec![],
    };
    let (root, hash) = l.root_at(anchor).unwrap();
    let ext = r.ext_hash(&MAGIC_REGTEST, vk_id, &hash.to_byte_array());
    let public = r.public_inputs(root, asset, ext);
    let w = TransferWitness {
        ask: sk.ask,
        nsk: sk.nsk,
        asset,
        inputs: [0, 1].map(|i| InputWitness {
            v: s.inputs[i].0.v,
            rho: s.inputs[i].0.rho,
            rcm: s.inputs[i].0.rcm,
            path: s.inputs[i].1.clone().unwrap_or_else(dummy_path),
        }),
        outputs: [0, 1, 2].map(|j| OutputWitness {
            owner: s.outs[j].0,
            v: s.outs[j].1,
            rcm: rcm_from_rseed(&s.outs[j].2),
        }),
    };
    r.proof = prove(pk, &public, &w).expect("valid witness");
    if kind == Kind::Mint {
        let sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &issuer());
        r.issuer_sig = Some(*sig.as_ref());
    }
    (r, [outs[0].clone(), outs[1].clone(), outs[2].clone()])
}

#[test]
fn mint_transfer_with_real_proofs() {
    let keys = setup_insecure_single_party([3u8; 32]);
    let vk_id = pbit_circuit::vk_id(&keys.vk);
    let m = Manifest {
        activation_height: 1,
        anchor_window: 2016,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(issuer().x_only_public_key().0.serialize()),
            name: "PBIT-TEST".into(),
            supply_cap: 1000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: format!("{}i0", "01".repeat(32)),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        spec_inscription: format!("{}i0", "02".repeat(32)),
        spec_sha256: "00".repeat(32),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            pk_sha256: hex::encode(pbit_circuit::pk_sha256(&keys.pk)),
            system: "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into(),
            vk_inscription: format!("{}i0", "03".repeat(32)),
            vk_sha256: hex::encode(vk_id),
        }],
    };
    let mut l = Ledger::new(m, [7u8; 36], vec![keys.vk.clone()]);
    l.apply_block(&BlockData {
        height: 0,
        hash: bhash(0),
        prev: BlockHash::all_zeros(),
        txs: vec![],
    });

    let alice = SpendingKey::from_seed64(&[1; 64]);
    let bob = SpendingKey::from_seed64(&[2; 64]);
    let (a_pk, b_pk) = (alice.fvk().a_pk(), bob.fvk().a_pk());
    let asset = l.asset();
    let dummy = |k: u64| Note {
        owner: a_pk,
        v: 0,
        asset,
        rho: fr_from_u64(9000 + k),
        rcm: fr_from_u64(9100 + k),
    };

    // block 1: MINT 100 to Alice (two dummy inputs)
    let (mint, mint_outs) = make(
        &l,
        &keys.pk,
        &vk_id,
        &alice,
        &Spend {
            kind: Kind::Mint,
            v_pub_in: 100,
            anchor: 0,
            inputs: [(dummy(0), None), (dummy(1), None)],
            outs: [
                (a_pk, 100, [10; 32]),
                (a_pk, 0, [11; 32]),
                (a_pk, 0, [12; 32]),
            ],
        },
    );
    let rep = l.apply_block(&BlockData {
        height: 1,
        hash: bhash(1),
        prev: bhash(0),
        txs: vec![carrier(1, &[mint.encode()])],
    });
    assert_eq!(rep.accepted.len(), 1, "{rep:?}");
    assert_eq!(l.minted(), 100);
    let pos = l.records_since(1).next().unwrap().cm_positions[0];

    // block 2: TRANSFER 37 to Bob, 63 to Alice, anchored on block 1
    let path = l.tree().path(pos).unwrap();
    let spend = Spend {
        kind: Kind::Transfer,
        v_pub_in: 0,
        anchor: 1,
        inputs: [(mint_outs[0].clone(), Some(path)), (dummy(2), None)],
        outs: [
            (b_pk, 37, [20; 32]),
            (a_pk, 63, [21; 32]),
            (a_pk, 0, [22; 32]),
        ],
    };
    let (t, t_outs) = make(&l, &keys.pk, &vk_id, &alice, &spend);
    let mut altered = t.clone();
    altered.ct[1][0] ^= 1; // inside M: ext_hash changes, the proof no longer matches
    let rep = l.apply_block(&BlockData {
        height: 2,
        hash: bhash(2),
        prev: bhash(1),
        txs: vec![
            carrier(1, &[altered.encode()]),
            carrier(2, &[t.encode()]),
            carrier(3, &[t.encode()]),
        ],
    });
    let rj: Vec<Reject> = rep.rejected.iter().map(|x| x.1.clone()).collect();
    assert_eq!(rj, vec![Reject::BatchProof, Reject::NullifierSpent]);
    assert_eq!(rep.accepted.len(), 1);
    assert!(l.is_spent(&t.nf[0]));
    assert_eq!(t_outs[0].v + t_outs[1].v + t_outs[2].v, 100);
    assert_eq!(l.tree().len(), 6);

    // block 3: a batch with one valid and one invalid proof is void as a whole
    let pos_b = l.records_since(2).next().unwrap().cm_positions[0];
    let bob_note = t_outs[0].clone();
    let (b_pay, _) = make(
        &l,
        &keys.pk,
        &vk_id,
        &bob,
        &Spend {
            kind: Kind::Transfer,
            v_pub_in: 0,
            anchor: 2,
            inputs: [
                (bob_note, Some(l.tree().path(pos_b).unwrap())),
                (
                    Note {
                        owner: b_pk,
                        ..dummy(3)
                    },
                    None,
                ),
            ],
            outs: [
                (a_pk, 12, [30; 32]),
                (b_pk, 25, [31; 32]),
                (b_pk, 0, [32; 32]),
            ],
        },
    );
    let mut forged = b_pay.clone();
    forged.nf = [fr_from_u64(123456), fr_from_u64(123457)]; // nullifiers the proof does not cover
    let d2 = l.state_digest();
    let rep = l.apply_block(&BlockData {
        height: 3,
        hash: bhash(3),
        prev: bhash(2),
        txs: vec![carrier(1, &[b_pay.encode(), forged.encode()])],
    });
    assert_eq!(rep.accepted.len(), 0);
    assert_eq!(rep.rejected.len(), 2);
    assert!(!l.is_spent(&b_pay.nf[0]));
    assert_eq!(l.tree().len(), 6);
    assert_ne!(d2, l.state_digest()); // height changed, nothing else
                                      // the same valid record alone in block 4 is accepted
    let rep = l.apply_block(&BlockData {
        height: 4,
        hash: bhash(4),
        prev: bhash(3),
        txs: vec![carrier(1, &[b_pay.encode()])],
    });
    assert_eq!(rep.accepted.len(), 1, "{rep:?}");
    assert_eq!(l.tree().len(), 9);

    // spec §9 pin: the saved state reloads only with the SHA256 of its own manifest
    let pin = l.manifest_sha256();
    let dir = std::env::temp_dir().join(format!("pbit-ledger-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("state.json");
    l.save(&p).unwrap();
    let back = Ledger::load_pinned(&p, &pin).unwrap();
    assert_eq!(back.digests(), l.digests());
    let mut other = pin;
    other[0] ^= 1;
    assert!(Ledger::load_pinned(&p, &other).is_err());
    // and a manifest of another issuer is refused at construction
    let mut m2 = l.manifest().clone();
    m2.asset.issuer_xonly = hex::encode(
        Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[0x77; 32]).unwrap(),
        )
        .x_only_public_key()
        .0
        .serialize(),
    );
    assert!(
        Ledger::try_new_pinned(&m2.canonical_json(), &pin, [7u8; 36], vec![keys.vk.clone()])
            .is_err()
    );
    assert!(Ledger::try_new_pinned(
        &l.manifest().canonical_json(),
        &pin,
        [7u8; 36],
        vec![keys.vk.clone()]
    )
    .is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}
