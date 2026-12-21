//! The ledger driven with real Halo 2 proofs (pbit-circuit), on synthetic blocks.
//!
//! Scenario: MINT 100 to Alice, TRANSFER 37 to Bob / 63 to Alice, TRANSFER 12 to Alice / 25 to Bob.
//! The state digest is checked at every height against spec §8.4, computed here without the ledger.
//! Around the three payments the blocks carry the records a ledger must not apply: an altered
//! proof, an altered message, nullifiers the proof does not cover, record version 0x00 and replays.
//!
//! The verifier is the wallet-side `ProverContext`: the same object proves and, inside the ledger,
//! verifies. `Arc<VerifierContext>` is what a reader passes instead.
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{
    absolute, transaction, Amount, BlockHash, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
    TxOut, Txid, Witness,
};
use pbit_circuit::{
    prove, vk_id, vk_pinned_text, InputWitness, OutputWitness, ProverContext, TransferWitness,
    VerifierContext,
};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::{fr_from_u64, fr_to_le};
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry, SYSTEM_V0};
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{rcm_from_rseed, rho_out, Note, SpendingKey};
use pbit_core::record::{encode_payload, Kind, Record, EXPIRY_NONE, PROOF_LEN, RECORD_VERSION};
use pbit_core::{Fr, MAGIC_REGTEST};
use pbit_ledger::chain::{BlockData, CarrierTx};
use pbit_ledger::{Artifact, BlockReport, Ledger, LedgerError, Reject};
use sha2::{Digest, Sha256};
use std::sync::{Arc, OnceLock};

const MANIFEST_ID: [u8; 36] = [7u8; 36];

/// State digests of the scenario at heights 0 to 5. Proofs are randomized, but the digest covers
/// only the tree, the nullifiers and the supply, which the fixed test keys determine.
const DIGESTS: [&str; 6] = [
    "3d17ef485fbdf5c4af93ebb4eebac4dd11aa2e91256072946e8a580fad99fcb6",
    "6f4e7f422d8cf348305c03173c1dfa18043005035021243fc39b496c912fd496",
    "a4373ca410d9d053c4510f7efee6cd793b3f30d8992bce163e5ce6453b3dc871",
    "9ece3e91a02becfd2a69a5549079ffa49d96199a538ff1a0cf895e6996199780",
    "231be22d52d515743712c2d2679cf6c1498c1e7987e478a08afd8af73968dc17",
    "da3212958b0a815e80fb08626a1c56d827c0350473ab2d6daacd204646b5addc",
];

/// One context for the whole test binary, built on a test thread before any ledger exists.
fn ctx() -> Arc<ProverContext> {
    static CTX: OnceLock<Arc<ProverContext>> = OnceLock::new();
    CTX.get_or_init(|| Arc::new(ProverContext::new())).clone()
}

fn issuer() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[0x42; 32]).unwrap(),
    )
}

fn manifest() -> Manifest {
    Manifest {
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
        source_inscription: format!("{}i0", "04".repeat(32)),
        source_sha256: hex::encode(Sha256::digest(b"source archive")),
        spec_inscription: format!("{}i0", "02".repeat(32)),
        spec_sha256: hex::encode(Sha256::digest(b"spec")),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            system: SYSTEM_V0.into(),
            vk_inscription: format!("{}i0", "03".repeat(32)),
            vk_sha256: hex::encode(vk_id(ctx().verifier())),
        }],
    }
}

fn bhash(h: u32) -> BlockHash {
    BlockHash::from_byte_array(Sha256::digest(h.to_le_bytes()).into())
}

fn block(height: u32, txs: Vec<CarrierTx>) -> BlockData {
    BlockData {
        height,
        hash: bhash(height),
        prev: if height == 0 {
            BlockHash::all_zeros()
        } else {
            bhash(height - 1)
        },
        txs,
    }
}

/// Carrier transaction with one envelope per payload (one taproot script-path input each).
fn carrier(index: u32, envelopes: &[Vec<Vec<u8>>]) -> CarrierTx {
    let input = envelopes
        .iter()
        .enumerate()
        .map(|(i, records)| {
            let leaf =
                pbit_btc::envelope_leaf(&issuer().x_only_public_key().0, &encode_payload(records));
            TxIn {
                previous_output: OutPoint {
                    txid: Txid::from_byte_array([index as u8; 32]),
                    vout: i as u32,
                },
                script_sig: ScriptBuf::new(),
                sequence: Sequence::MAX,
                witness: Witness::from_slice(&[vec![0u8; 64], leaf.into_bytes(), vec![0xc0; 33]]),
            }
        })
        .collect();
    let tx = Transaction {
        version: transaction::Version::TWO,
        lock_time: absolute::LockTime::ZERO,
        input,
        output: vec![TxOut {
            value: Amount::from_sat(330),
            script_pubkey: ScriptBuf::new(),
        }],
    };
    let prevouts = tx
        .input
        .iter()
        .map(|_| TxOut {
            value: Amount::from_sat(100_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &[7u8; 32]].concat()),
        })
        .collect();
    let vsize = tx.vsize() as u64;
    CarrierTx {
        index_in_block: index,
        tx,
        prevouts,
        fee_sat: 2 * vsize,
        vsize,
    }
}

fn dummy_path() -> MerklePath {
    MerklePath {
        siblings: [fr_from_u64(0); DEPTH],
        bits: [false; DEPTH],
    }
}

struct Spend {
    kind: Kind,
    v_pub_in: u64,
    anchor: u32,
    inputs: [(Note, Option<MerklePath>); 2],
    outs: [(Fr, u64, [u8; 32]); 3],
}

/// Build and prove (and for MINT sign) a record anchored at `s.anchor` on the ledger's chain.
fn make(l: &Ledger, sk: &SpendingKey, s: &Spend) -> (Record, [Note; 3]) {
    let ctx = ctx();
    let fvk = sk.fvk();
    let nf = [
        s.inputs[0].0.nullifier(&fvk.nk),
        s.inputs[1].0.nullifier(&fvk.nk),
    ];
    let asset = l.asset();
    let outs = [0, 1, 2].map(|j| Note {
        owner: s.outs[j].0,
        v: s.outs[j].1,
        asset,
        rho: rho_out(&nf[0], &nf[1], j as u8),
        rcm: rcm_from_rseed(&s.outs[j].2),
    });
    let mut r = Record {
        record_version: RECORD_VERSION,
        kind: s.kind,
        vk_index: 0,
        anchor_height: s.anchor,
        expiry_height: EXPIRY_NONE,
        nf,
        cm: [outs[0].cm(), outs[1].cm(), outs[2].cm()],
        epk: issuer().public_key().serialize(),
        ct: [[1; CT_LEN], [2; CT_LEN], [3; CT_LEN]],
        proof: [0; PROOF_LEN],
        v_pub_in: s.v_pub_in,
        v_pub_out: 0,
        issuer_sig: (s.kind == Kind::Mint).then_some([0; 64]),
        dest: vec![],
        memo: vec![],
    };
    let (root, hash) = l.root_at(s.anchor).unwrap();
    let ext = r.ext_hash(
        &MAGIC_REGTEST,
        &vk_id(ctx.verifier()),
        &hash.to_byte_array(),
    );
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
    r.proof = prove(&ctx, &public, &w).expect("valid witness");
    if s.kind == Kind::Mint {
        let sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &issuer());
        r.issuer_sig = Some(*sig.as_ref());
    }
    // V0–V6 of the ledger, for the next block, give the public inputs the proof was made for
    assert_eq!(l.precheck(&r, s.anchor + 1).ok(), Some(public));
    (r, outs)
}

/// Spec §8.4 written out without the ledger: the state after each block and its digest.
struct Mirror {
    tree: Tree,
    nf_acc: [u8; 32],
    minted: u64,
}

impl Mirror {
    /// Digest at `height` after applying `applied`, in ledger order. Height 0 is activation − 1.
    fn block(&mut self, height: u32, applied: &[&Record]) -> [u8; 32] {
        let mut nfs: Vec<[u8; 32]> = applied
            .iter()
            .flat_map(|r| r.nf.iter().map(fr_to_le))
            .collect();
        nfs.sort();
        if height > 0 {
            let mut h = Sha256::new();
            h.update(b"PBIT/v0/nfacc");
            h.update(self.nf_acc);
            nfs.iter().for_each(|nf| h.update(nf));
            self.nf_acc = h.finalize().into();
        }
        for r in applied {
            r.cm.iter().for_each(|cm| {
                self.tree.append(*cm);
            });
            self.minted += r.v_pub_in;
        }
        let mut h = Sha256::new();
        h.update(b"PBIT/v0/state");
        h.update(height.to_le_bytes());
        h.update(fr_to_le(&self.tree.root()));
        h.update(self.tree.len().to_le_bytes());
        h.update(self.nf_acc);
        h.update(self.minted.to_le_bytes());
        h.update(0u64.to_le_bytes());
        h.finalize().into()
    }
}

fn rejects(rep: &BlockReport) -> Vec<(u32, u32, Reject)> {
    rep.rejected
        .iter()
        .map(|(id, why)| (id.input, id.index, why.clone()))
        .collect()
}

fn unsupported() -> Reject {
    Reject::Decode("unsupported version or kind".into())
}

#[test]
fn mint_transfer_transfer_with_real_proofs() {
    let mut l = Ledger::new(manifest(), MANIFEST_ID, ctx());
    let mut mirror = Mirror {
        tree: Tree::new(),
        nf_acc: [0; 32],
        minted: 0,
    };
    let mut blocks = Vec::new();
    let mut reports = Vec::new();
    // apply a block, then compare the digest with the mirror fed the records expected to apply
    let mut step = |l: &mut Ledger, txs: Vec<CarrierTx>, applied: &[&Record]| -> BlockReport {
        let b = block(blocks.len() as u32, txs);
        let rep = l.apply_block(&b);
        let digest = mirror.block(b.height, applied);
        assert_eq!(l.digest_at(b.height), Some(digest), "height {}", b.height);
        assert_eq!(l.state_digest(), digest);
        assert_eq!(rep.accepted.len(), applied.len(), "{rep:?}");
        blocks.push(b);
        reports.push(rep.clone());
        rep
    };

    let alice = SpendingKey::from_seed64(&[1; 64]);
    let bob = SpendingKey::from_seed64(&[2; 64]);
    let (a_pk, b_pk) = (alice.fvk().a_pk(), bob.fvk().a_pk());
    let asset = l.asset();
    let dummy = |owner: Fr, k: u64| Note {
        owner,
        v: 0,
        asset,
        rho: fr_from_u64(9000 + k),
        rcm: fr_from_u64(9100 + k),
    };

    // height 0 = activation − 1
    step(&mut l, vec![], &[]);

    // height 1: MINT 100 to Alice (two dummy inputs)
    let (mint, mint_outs) = make(
        &l,
        &alice,
        &Spend {
            kind: Kind::Mint,
            v_pub_in: 100,
            anchor: 0,
            inputs: [(dummy(a_pk, 0), None), (dummy(a_pk, 1), None)],
            outs: [
                (a_pk, 100, [10; 32]),
                (a_pk, 0, [11; 32]),
                (a_pk, 0, [12; 32]),
            ],
        },
    );
    assert_eq!(mint.encode().len(), 4768);
    step(&mut l, vec![carrier(1, &[vec![mint.encode()]])], &[&mint]);
    assert_eq!((l.minted(), l.tree().len()), (100, 3));

    // height 2: TRANSFER 37 to Bob, 63 to Alice, anchored at height 1
    let pos = l.records_since(1).next().unwrap().cm_positions[0];
    let (t, t_outs) = make(
        &l,
        &alice,
        &Spend {
            kind: Kind::Transfer,
            v_pub_in: 0,
            anchor: 1,
            inputs: [
                (mint_outs[0].clone(), l.tree().path(pos)),
                (dummy(a_pk, 2), None),
            ],
            outs: [
                (b_pk, 37, [20; 32]),
                (a_pk, 63, [21; 32]),
                (a_pk, 0, [22; 32]),
            ],
        },
    );
    assert_eq!(t.encode().len(), 4696);
    let mut altered_m = t.clone();
    altered_m.ct[1][0] ^= 1; // inside M: ext_hash changes and the proof no longer matches it
    let mut altered_proof = t.clone();
    altered_proof.proof[PROOF_LEN / 2] ^= 1;
    let mut version_00 = t.encode();
    version_00[0] = 0x00;
    let rep = step(
        &mut l,
        vec![
            carrier(1, &[vec![altered_m.encode()]]),
            // input 0: the altered proof alone; input 1: version 0x00, the record, its replay
            carrier(
                2,
                &[
                    vec![altered_proof.encode()],
                    vec![version_00.clone(), t.encode(), t.encode()],
                ],
            ),
            carrier(3, &[vec![t.encode()]]),
        ],
        &[&t],
    );
    assert_eq!(
        rejects(&rep),
        vec![
            (0, 0, Reject::BatchProof),
            (0, 0, Reject::BatchProof),
            (1, 0, unsupported()),
            (1, 2, Reject::NullifierSpent),
            (0, 0, Reject::NullifierSpent),
        ]
    );
    assert_eq!((rep.accepted[0].input, rep.accepted[0].index), (1, 1));
    assert!(l.is_spent(&t.nf[0]) && l.is_spent(&t.nf[1]));
    assert_eq!(l.tree().len(), 6);

    // height 3: Bob's payment (12 to Alice, 25 to Bob) and a payment of Alice's 63, both valid and
    // anchored at height 2, travel only in envelopes that also hold an invalid record
    let t_pos = l.records_since(2).next().unwrap().cm_positions;
    let (b_pay, b_outs) = make(
        &l,
        &bob,
        &Spend {
            kind: Kind::Transfer,
            v_pub_in: 0,
            anchor: 2,
            inputs: [
                (t_outs[0].clone(), l.tree().path(t_pos[0])),
                (dummy(b_pk, 3), None),
            ],
            outs: [
                (a_pk, 12, [30; 32]),
                (b_pk, 25, [31; 32]),
                (b_pk, 0, [32; 32]),
            ],
        },
    );
    let (a_pay, _) = make(
        &l,
        &alice,
        &Spend {
            kind: Kind::Transfer,
            v_pub_in: 0,
            anchor: 2,
            inputs: [
                (t_outs[1].clone(), l.tree().path(t_pos[1])),
                (dummy(a_pk, 4), None),
            ],
            outs: [
                (b_pk, 60, [40; 32]),
                (a_pk, 3, [41; 32]),
                (a_pk, 0, [42; 32]),
            ],
        },
    );
    let mut a_pay_altered = a_pay.clone();
    a_pay_altered.proof[0] ^= 0x80;
    let mut forged = b_pay.clone();
    forged.nf = [fr_from_u64(123456), fr_from_u64(123457)]; // nullifiers the proof does not cover
    let rep = step(
        &mut l,
        vec![
            // input 0: a valid record, then one with an altered proof: the whole envelope is void
            // input 1: a valid record, then an invalid one: void as well
            carrier(
                1,
                &[
                    vec![b_pay.encode(), a_pay_altered.encode()],
                    vec![a_pay.encode(), forged.encode()],
                ],
            ),
            // the invalid record first, the valid one after it
            carrier(2, &[vec![forged.encode(), b_pay.encode()]]),
        ],
        &[],
    );
    assert_eq!(
        rejects(&rep),
        vec![
            (0, 0, Reject::BatchProof),
            (0, 1, Reject::BatchProof),
            (1, 0, Reject::BatchProof),
            (1, 1, Reject::BatchProof),
            (0, 0, Reject::BatchProof),
            (0, 1, Reject::BatchProof),
        ]
    );
    assert!(!l.is_spent(&b_pay.nf[0]) && !l.is_spent(&a_pay.nf[0]) && !l.is_spent(&forged.nf[0]));
    assert_eq!(l.tree().len(), 6);

    // height 4: the valid record alone is accepted; old records and version 0x00 change nothing
    let mut b_pay_00 = b_pay.encode();
    b_pay_00[0] = 0x00;
    let rep = step(
        &mut l,
        vec![
            carrier(1, &[vec![b_pay_00], vec![b_pay.encode()]]),
            carrier(
                2,
                &[vec![mint.encode(), t.encode(), b_pay.encode(), version_00]],
            ),
        ],
        &[&b_pay],
    );
    assert_eq!(
        rejects(&rep),
        vec![
            (0, 0, unsupported()),
            (0, 0, Reject::NullifierSpent),
            (0, 1, Reject::NullifierSpent),
            (0, 2, Reject::NullifierSpent),
            (0, 3, unsupported()),
        ]
    );
    assert_eq!((rep.accepted[0].input, rep.accepted[0].index), (1, 0));

    // height 5: an empty block still chains the digest
    step(&mut l, vec![], &[]);

    // 100 minted: Alice holds 63 and 12, Bob 25
    assert_eq!((l.minted(), l.burned(), l.supply()), (100, 0, 100));
    assert_eq!((l.tree().len(), l.num_nullifiers()), (9, 6));
    assert_eq!(t_outs[1].v + b_outs[0].v + b_outs[1].v, 100);
    assert_eq!(l.tree().root(), mirror.tree.root());

    let lines: Vec<String> = l
        .digests()
        .iter()
        .map(|(h, _, d)| format!("{h} {}", hex::encode(d)))
        .collect();
    println!("{}", lines.join("\n"));
    let pinned: Vec<String> = DIGESTS
        .iter()
        .enumerate()
        .map(|(h, d)| format!("{h} {d}"))
        .collect();
    assert_eq!(lines, pinned);

    // the same blocks give the same reports and digests whatever the number of threads, and with
    // a reader's context instead of a wallet's
    for threads in [1, 3] {
        let mut other = Ledger::new(manifest(), MANIFEST_ID, Arc::new(VerifierContext::new()));
        other.set_verify_threads(threads);
        let again: Vec<BlockReport> = blocks.iter().map(|b| other.apply_block(b)).collect();
        assert_eq!(again, reports, "{threads}");
        assert_eq!(other.digests(), l.digests(), "{threads}");
    }

    // spec §9 pin: the saved state reloads only with the SHA256 of its own manifest
    let pin = l.manifest_sha256();
    let dir = std::env::temp_dir().join(format!("pbit-ledger-real-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("state.json");
    l.save(&p).unwrap();
    let back = Ledger::load_pinned(&p, &pin, ctx()).unwrap();
    assert_eq!(back.digests(), l.digests());
    assert_eq!(back.records_since(0).count(), 3);
    let mut other = pin;
    other[0] ^= 1;
    assert!(Ledger::load_pinned(&p, &other, ctx()).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// Spec §8.5.4 and §9: the ledger starts only with the manifest that pins the key of its own
/// circuit, and the inscribed artifacts are the texts it derives itself.
#[test]
fn startup_pins_and_artifacts() {
    let ctx = ctx();
    let derived = vk_id(ctx.verifier());
    // the value published in crates/pbit-circuit/README.md
    assert_eq!(
        hex::encode(derived),
        "7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd"
    );
    let refused = |m: Manifest| match Ledger::try_new(m, MANIFEST_ID, ctx.clone()) {
        Err(LedgerError::Manifest(why)) => why,
        _ => panic!("the manifest was accepted"),
    };
    // another verifying key: one bit of the pin differs
    let mut m = manifest();
    let mut other = derived;
    other[31] ^= 1;
    m.vks[0].vk_sha256 = hex::encode(other);
    assert!(refused(m).contains("vk_sha256"));
    let mut m = manifest();
    m.vks[0].system = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into();
    assert!(refused(m).contains("unknown proof system"));

    // a manifest of another issuer is refused by the pin; the pinned one is accepted
    let ours = manifest();
    let pin: [u8; 32] = Sha256::digest(ours.canonical_json().as_bytes()).into();
    let mut theirs = manifest();
    theirs.asset.issuer_xonly = hex::encode(
        Keypair::from_secret_key(
            &Secp256k1::new(),
            &SecretKey::from_slice(&[0x77; 32]).unwrap(),
        )
        .x_only_public_key()
        .0
        .serialize(),
    );
    let new_pinned =
        |m: &Manifest| Ledger::try_new_pinned(&m.canonical_json(), &pin, MANIFEST_ID, ctx.clone());
    assert!(new_pinned(&theirs).is_err());
    let l = new_pinned(&ours).unwrap();

    // the verifying-key inscription holds the pinned text: the file of vectors/halo2 is that
    // text, and equals what this client derives
    let root = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
    let vk_text = std::fs::read(format!("{root}/vectors/halo2/vk-pinned.txt")).unwrap();
    assert_eq!(vk_text, vk_pinned_text(ctx.verifier()).as_bytes());
    assert_eq!(l.artifact_pin(Artifact::VkText).1, derived);
    l.check_artifact(Artifact::VkText, &vk_text).unwrap();
    let mut with_newline = vk_text.clone();
    with_newline.push(b'\n');
    assert!(l.check_artifact(Artifact::VkText, &with_newline).is_err());
    // the Poseidon parameter inscription holds the parameter file, final newline included
    let params =
        std::fs::read(format!("{root}/params/poseidon-pallas-p128pow5t3-v0.json")).unwrap();
    l.check_artifact(Artifact::PoseidonParams, &params).unwrap();
    assert!(l
        .check_artifact(Artifact::PoseidonParams, &params[..params.len() - 1])
        .is_err());
    // the source archive and the spec are checked against their pins when fetched
    l.check_artifact(Artifact::Source, b"source archive")
        .unwrap();
    assert!(l
        .check_artifact(Artifact::Source, b"another archive")
        .is_err());
    l.check_artifact(Artifact::Spec, b"spec").unwrap();
}
