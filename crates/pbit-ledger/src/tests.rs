//! Ledger rule tests on synthetic blocks.
//!
//! Proofs: these tests exercise the ledger rules, not the proof system. `RegistryVerifier` accepts a
//! (public inputs, proof) pair only if the test registered it as valid. `ProofVerifier` is sealed, so
//! this stand-in exists only inside this module: a ledger built by another crate always verifies
//! with Halo 2, and `tests/real_halo2.rs` drives the ledger with real proofs.
//! Tree, Poseidon, asset derivation and field encoding are the real pbit-core implementations.
use super::*;
use bitcoin::secp256k1::{Keypair, SecretKey};
use bitcoin::{
    absolute, transaction, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness,
};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::fr_from_u64;
use pbit_core::manifest::{AssetInfo, VkEntry, SYSTEM_V0};
use pbit_core::record::{encode_payload, EXPIRY_NONE, PROOF_LEN, RECORD_VERSION};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

const W: u32 = 2016; // anchor window fixed by v0 (spec §9)
const CAP: u64 = 1000;
/// `vk_id` of the stand-in verifier, pinned by the test manifest.
const VK_ID: [u8; 32] = [0xab; 32];

#[derive(Clone, Default)]
struct RegistryVerifier {
    valid: Arc<Mutex<HashSet<Vec<u8>>>>,
    calls: Arc<AtomicUsize>,
}

fn key(public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> Vec<u8> {
    let mut k = Vec::new();
    for x in public {
        k.extend_from_slice(&fr_to_le(x));
    }
    k.extend_from_slice(proof);
    k
}

impl verify::sealed::Sealed for RegistryVerifier {}

impl ProofVerifier for RegistryVerifier {
    fn vk_id(&self) -> [u8; 32] {
        VK_ID
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool {
        self.calls.fetch_add(1, Ordering::Relaxed);
        self.valid.lock().unwrap().contains(&key(public, proof))
    }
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
        anchor_window: W,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(issuer().x_only_public_key().0.serialize()),
            name: "PBIT-TEST".into(),
            supply_cap: CAP,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: format!("{}i0", "01".repeat(32)),
        poseidon_params_sha256: hex::encode(poseidon_params_sha256()),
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
            vk_sha256: hex::encode(VK_ID),
        }],
    }
}

fn ledger(manifest: Manifest, reg: &RegistryVerifier) -> Result<Ledger, LedgerError> {
    Ledger::try_new(manifest, [7u8; 36], Arc::new(reg.clone()))
}

fn bhash(chain: u8, h: u32) -> BlockHash {
    let mut x = Sha256::new();
    x.update([chain]);
    x.update(h.to_le_bytes());
    BlockHash::from_byte_array(x.finalize().into())
}

/// In-memory active chain (also the ChainSource for sync tests).
#[derive(Clone, Default)]
struct MemChain {
    blocks: Vec<BlockData>,
}
impl ChainSource for MemChain {
    fn tip_height(&self) -> anyhow::Result<u32> {
        Ok(self.blocks.last().unwrap().height)
    }
    fn hash_at(&self, h: u32) -> anyhow::Result<BlockHash> {
        Ok(self.blocks[h as usize].hash)
    }
    fn block(&self, h: u32) -> anyhow::Result<BlockData> {
        Ok(self.blocks[h as usize].clone())
    }
}

struct Env {
    l: Ledger,
    reg: RegistryVerifier,
    chain: MemChain,
    tag: u8,
    nonce: u32,
}

impl Env {
    fn new() -> Env {
        let reg = RegistryVerifier::default();
        let l = ledger(manifest(), &reg).unwrap();
        let mut e = Env {
            l,
            reg,
            chain: MemChain::default(),
            tag: 0,
            nonce: 0,
        };
        e.mine(vec![]); // height 0 = start height (activation − 1)
        e
    }

    /// Append a block with the given carrier transactions to the chain and to the ledger.
    fn mine(&mut self, txs: Vec<CarrierTx>) -> BlockReport {
        let h = self.chain.blocks.len() as u32;
        let prev = if h == 0 {
            BlockHash::all_zeros()
        } else {
            self.chain.blocks[h as usize - 1].hash
        };
        let b = BlockData {
            height: h,
            hash: bhash(self.tag, h),
            prev,
            txs,
        };
        self.chain.blocks.push(b.clone());
        self.l.try_apply_block(&b).unwrap()
    }

    fn height(&self) -> u32 {
        self.chain.blocks.len() as u32
    }

    /// A record of `kind` for inclusion in the next block, anchored at `anchor`; registered as having
    /// a valid proof if `valid`.
    fn record(&mut self, kind: Kind, nf: [u64; 2], v_pub: u64, anchor: u32, valid: bool) -> Record {
        self.nonce += 1;
        let n = self.nonce as u64 * 1000;
        let mut r = Record {
            record_version: RECORD_VERSION,
            kind,
            vk_index: 0,
            anchor_height: anchor,
            expiry_height: EXPIRY_NONE,
            nf: [fr_from_u64(nf[0]), fr_from_u64(nf[1])],
            cm: [fr_from_u64(n + 1), fr_from_u64(n + 2), fr_from_u64(n + 3)],
            epk: Keypair::from_secret_key(
                &Secp256k1::new(),
                &SecretKey::from_slice(&[9; 32]).unwrap(),
            )
            .public_key()
            .serialize(),
            ct: [[1; CT_LEN], [2; CT_LEN], [3; CT_LEN]],
            // opaque to the ledger until V7 (spec §8.2 V2); the stand-in verifier keys on the bytes
            proof: [self.nonce as u8; PROOF_LEN],
            v_pub_in: if kind == Kind::Mint { v_pub } else { 0 },
            v_pub_out: if kind == Kind::Burn { v_pub } else { 0 },
            issuer_sig: None,
            dest: if kind == Kind::Burn {
                vec![0x51]
            } else {
                vec![]
            },
            memo: vec![],
        };
        if kind == Kind::Mint {
            r.issuer_sig = Some([0u8; 64]);
            let msg = Message::from_digest(r.mint_sighash());
            r.issuer_sig = Some(
                *Secp256k1::new()
                    .sign_schnorr_no_aux_rand(&msg, &issuer())
                    .as_ref(),
            );
        }
        if valid {
            self.register(&r);
        }
        r
    }

    fn register(&self, r: &Record) {
        let (root, hash) = self.l.root_at(r.anchor_height).expect("anchor tracked");
        let ext = r.ext_hash(&MAGIC_REGTEST, &VK_ID, &hash.to_byte_array());
        let p = r.public_inputs(root, self.l.asset(), ext);
        self.reg.valid.lock().unwrap().insert(key(&p, &r.proof));
    }

    fn prev(&self) -> u32 {
        self.height() - 1
    }
}

/// Carrier transaction with one envelope per payload (one input each).
fn carrier(index: u32, payloads: &[Vec<Vec<u8>>], fee_sat: u64, vsize: u64) -> CarrierTx {
    let input = payloads
        .iter()
        .enumerate()
        .map(|(i, recs)| TxIn {
            previous_output: OutPoint {
                txid: Txid::from_byte_array([index as u8; 32]),
                vout: i as u32,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[
                vec![0u8; 64],
                leaf(&encode_payload(recs)),
                vec![0xc0; 33],
            ]),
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
    // one taproot prevout per input (spec 0.7 §7.1 reads only taproot script-path inputs)
    let prevouts = tx
        .input
        .iter()
        .map(|_| TxOut {
            value: Amount::from_sat(10_000),
            script_pubkey: ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &[7u8; 32]].concat()),
        })
        .collect();
    CarrierTx {
        index_in_block: index,
        tx,
        prevouts,
        fee_sat,
        vsize,
    }
}

/// Canonical envelope leaf (pbit-btc, owner A) with an arbitrary key.
fn leaf(payload: &[u8]) -> Vec<u8> {
    pbit_btc::envelope_leaf(&issuer().x_only_public_key().0, payload).into_bytes()
}

fn tx(index: u32, recs: &[&Record]) -> CarrierTx {
    carrier(
        index,
        &[recs.iter().map(|r| r.encode()).collect()],
        1000,
        500,
    )
}

fn rejected(rep: &BlockReport) -> Vec<Reject> {
    rep.rejected.iter().map(|(_, r)| r.clone()).collect()
}

/// Mint 500 so that transfers and burns have something to work with.
fn funded() -> Env {
    let mut e = Env::new();
    let a = e.prev();
    let m = e.record(Kind::Mint, [1, 2], 500, a, true);
    let rep = e.mine(vec![tx(1, &[&m])]);
    assert_eq!(rep.accepted.len(), 1, "{rep:?}");
    e
}

#[test]
fn transfer_accepted_and_tree_updated() {
    let mut e = funded();
    let a = e.prev();
    let t = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let before = e.l.tree().len();
    let rep = e.mine(vec![tx(1, &[&t])]);
    assert_eq!(rep.accepted.len(), 1);
    assert_eq!(e.l.tree().len(), before + 3);
    assert!(e.l.is_spent(&fr_from_u64(10)) && e.l.is_spent(&fr_from_u64(11)));
    // the root equals a fresh D tree over the same leaves in ledger order
    let mut fresh = Tree::new();
    for r in e.l.records_since(0) {
        for cm in &r.record.cm {
            fresh.append(*cm);
        }
    }
    assert_eq!(fresh.root(), e.l.tree().root());
    let last = e.l.records_since(e.prev()).next().unwrap();
    assert_eq!(last.cm_positions, [3, 4, 5]);
}

#[test]
fn a1_same_nullifier_twice_in_one_record() {
    let mut e = funded();
    let a = e.prev();
    let t = e.record(Kind::Transfer, [10, 10], 0, a, true); // proof "valid" as in F's attack A1
    let d0 = e.l.state_digest();
    let rep = e.mine(vec![tx(1, &[&t])]);
    assert_eq!(rejected(&rep), vec![Reject::SameNullifier]);
    assert!(!e.l.is_spent(&fr_from_u64(10)));
    // the state changed only by the block height
    let mut e2 = funded();
    e2.mine(vec![]);
    assert_ne!(d0, e.l.state_digest());
    assert_eq!(e2.l.state_digest(), e.l.state_digest());
}

#[test]
fn a1b_double_spend_same_tx_and_same_block() {
    let mut e = funded();
    let a = e.prev();
    // same transaction (two records of one batch, e.g. a relayer batch)
    let t1 = e.record(Kind::Transfer, [20, 21], 0, a, true);
    let t2 = e.record(Kind::Transfer, [22, 21], 0, a, true);
    // same block, different carrier transactions
    let t3 = e.record(Kind::Transfer, [30, 31], 0, a, true);
    let t4 = e.record(Kind::Transfer, [31, 32], 0, a, true);
    let rep = e.mine(vec![tx(1, &[&t1, &t2]), tx(2, &[&t3]), tx(3, &[&t4])]);
    assert_eq!(rep.accepted.len(), 2);
    assert_eq!(
        rejected(&rep),
        vec![Reject::NullifierSpent, Reject::NullifierSpent]
    );
    assert_eq!(rep.rejected[0].0.index, 1); // t2, only the duplicate is dropped
    assert!(!e.l.is_spent(&fr_from_u64(22)) && !e.l.is_spent(&fr_from_u64(32)));
    // and in a later block
    let a = e.prev();
    let t5 = e.record(Kind::Transfer, [40, 20], 0, a, true);
    assert_eq!(
        rejected(&e.mine(vec![tx(1, &[&t5])])),
        vec![Reject::NullifierSpent]
    );
}

#[test]
fn a2d_mint_without_valid_signature() {
    let mut e = Env::new();
    let a = e.prev();
    let mut m = e.record(Kind::Mint, [1, 2], 100, a, true);
    m.issuer_sig = Some([0x11; 64]);
    e.register(&m); // the proof is valid: only V5 can stop it
    let mut m2 = e.record(Kind::Mint, [3, 4], 100, a, true);
    let mut s = m2.issuer_sig.unwrap();
    s[0] ^= 1;
    m2.issuer_sig = Some(s);
    e.register(&m2);
    // signature over a different amount: the amount is signed
    let mut m3 = e.record(Kind::Mint, [5, 6], 100, a, true);
    m3.v_pub_in = 900;
    e.register(&m3);
    let rep = e.mine(vec![tx(1, &[&m]), tx(2, &[&m2]), tx(3, &[&m3])]);
    assert_eq!(rejected(&rep), vec![Reject::MintSignature; 3]);
    assert_eq!(e.l.minted(), 0);
}

#[test]
fn mint_cap_including_staged_records() {
    let mut e = Env::new();
    let a = e.prev();
    let m1 = e.record(Kind::Mint, [1, 2], 600, a, true);
    let m2 = e.record(Kind::Mint, [3, 4], 600, a, true); // 1200 > CAP within the same transaction
    let m3 = e.record(Kind::Mint, [5, 6], 400, a, true); // exactly reaches CAP
    let rep = e.mine(vec![tx(1, &[&m1, &m2, &m3])]);
    assert_eq!(rejected(&rep), vec![Reject::MintCap]);
    assert_eq!(e.l.minted(), CAP);
    let a = e.prev();
    let m4 = e.record(Kind::Mint, [7, 8], 1, a, true);
    assert_eq!(
        rejected(&e.mine(vec![tx(1, &[&m4])])),
        vec![Reject::MintCap]
    );
    let z = e.record(Kind::Mint, [9, 10], 0, a, true);
    assert_eq!(
        rejected(&e.mine(vec![tx(1, &[&z])])),
        vec![Reject::ZeroPublicValue]
    );
}

#[test]
fn burn_over_supply_turnstile() {
    let mut e = funded(); // S = 500
    let a = e.prev();
    let b1 = e.record(Kind::Burn, [10, 11], 300, a, true);
    let b2 = e.record(Kind::Burn, [12, 13], 300, a, true); // 300 + 300 > 500 within the transaction
    let b3 = e.record(Kind::Burn, [14, 15], 200, a, true);
    let rep = e.mine(vec![tx(1, &[&b1, &b2, &b3])]);
    assert_eq!(rejected(&rep), vec![Reject::BurnExceedsSupply]);
    assert_eq!((e.l.minted(), e.l.burned(), e.l.supply()), (500, 500, 0));
    let a = e.prev();
    let b4 = e.record(Kind::Burn, [16, 17], 1, a, true);
    assert_eq!(
        rejected(&e.mine(vec![tx(1, &[&b4])])),
        vec![Reject::BurnExceedsSupply]
    );
}

#[test]
fn anchor_window_and_expiry() {
    let mut e = funded();
    for _ in 0..W + 2 {
        e.mine(vec![]);
    }
    let h = e.height(); // height of the next block
    let old = e.record(Kind::Transfer, [10, 11], 0, h - W - 1, true);
    let edge = e.record(Kind::Transfer, [12, 13], 0, h - W, true);
    let mut future = e.record(Kind::Transfer, [14, 15], 0, h - 1, true);
    future.anchor_height = h; // anchor = current block
    let mut expired = e.record(Kind::Transfer, [16, 17], 0, h - 1, true);
    expired.expiry_height = h - 1;
    e.register(&expired);
    let mut last_ok = e.record(Kind::Transfer, [18, 19], 0, h - 1, true);
    last_ok.expiry_height = h;
    e.register(&last_ok);
    let rep = e.mine(vec![
        tx(1, &[&old]),
        tx(2, &[&edge]),
        tx(3, &[&future]),
        tx(4, &[&expired]),
        tx(5, &[&last_ok]),
    ]);
    assert_eq!(
        rejected(&rep),
        vec![
            Reject::AnchorOutOfWindow,
            Reject::AnchorOutOfWindow,
            Reject::Expired
        ]
    );
    assert_eq!(rep.accepted.len(), 2);
}

#[test]
fn proof_is_bound_to_the_anchor_branch_and_root() {
    // a record whose proof was made for another anchor (root/hash) fails V7
    let mut e = funded();
    e.mine(vec![]);
    let a = e.prev();
    let mut t = e.record(Kind::Transfer, [10, 11], 0, a - 1, true); // registered for anchor a-1
    t.anchor_height = a; // claims a different anchor
    let rep = e.mine(vec![tx(1, &[&t])]);
    assert_eq!(rejected(&rep), vec![Reject::BatchProof]);
}

#[test]
fn fee_floor_drops_every_record_of_the_carrier() {
    let mut e = funded();
    let a = e.prev();
    let t1 = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let t2 = e.record(Kind::Transfer, [12, 13], 0, a, true);
    let t3 = e.record(Kind::Transfer, [14, 15], 0, a, true);
    let low = carrier(1, &[vec![t1.encode(), t2.encode()]], 499, 500); // 0.998 sat/vB
    let ok = carrier(2, &[vec![t3.encode()]], 500, 500); // exactly 1 sat/vB
    let rep = e.mine(vec![low, ok]);
    assert_eq!(rejected(&rep), vec![Reject::FeeFloor, Reject::FeeFloor]);
    assert_eq!(rep.accepted.len(), 1);
}

#[test]
fn invalid_proof_voids_its_transaction_only() {
    let mut e = funded();
    let a = e.prev();
    let good1 = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let bad = e.record(Kind::Transfer, [12, 13], 0, a, false);
    let other = e.record(Kind::Transfer, [14, 15], 0, a, true);
    let d_before = e.l.state_digest();
    let rep = e.mine(vec![tx(1, &[&good1, &bad]), tx(2, &[&other])]);
    assert_eq!(rejected(&rep), vec![Reject::BatchProof, Reject::BatchProof]);
    assert_eq!(rep.accepted.len(), 1);
    assert_eq!(rep.accepted[0].txid, tx(2, &[&other]).tx.compute_txid());
    assert!(!e.l.is_spent(&fr_from_u64(10)) && e.l.is_spent(&fr_from_u64(14)));
    assert_ne!(d_before, e.l.state_digest());
    // the same good record re-published alone (another relayer) is accepted: re-publication is idempotent
    let a2 = e.prev();
    let _ = a2;
    let rep = e.mine(vec![tx(1, &[&good1])]);
    assert_eq!(rep.accepted.len(), 1);
}

#[test]
fn duplicate_record_in_a_batch_drops_only_itself() {
    let mut e = funded();
    let a = e.prev();
    let t1 = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let t2 = e.record(Kind::Transfer, [12, 13], 0, a, true);
    let rep = e.mine(vec![tx(1, &[&t1, &t1, &t2])]);
    assert_eq!(rejected(&rep), vec![Reject::NullifierSpent]);
    assert_eq!(rep.rejected[0].0.index, 1);
    assert_eq!(
        rep.accepted.iter().map(|id| id.index).collect::<Vec<_>>(),
        vec![0, 2]
    );
}

#[test]
fn malformed_records_and_framing() {
    let mut e = funded();
    let a = e.prev();
    let t = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let mut trunc = t.encode();
    trunc.pop();
    let mut unknown_vk = e.record(Kind::Transfer, [12, 13], 0, a, true);
    unknown_vk.vk_index = 1;
    let good = e.record(Kind::Transfer, [14, 15], 0, a, true);
    let c1 = carrier(
        1,
        &[vec![trunc, unknown_vk.encode(), good.encode()]],
        1000,
        500,
    );
    // an envelope whose payload framing is broken, next to a valid one in another input
    let mut c2 = carrier(2, &[vec![t.encode()]], 1000, 500);
    let mut w: Vec<Vec<u8>> = c2.tx.input[0].witness.iter().map(|x| x.to_vec()).collect();
    w[1] = leaf(&[0x02, 0x01, 0x00]); // claims 2 records, has 1
    c2.tx.input[0].witness = Witness::from_slice(&w);
    let rep = e.mine(vec![c1, c2]);
    let rj = rejected(&rep);
    assert!(matches!(rj[0], Reject::Decode(_)));
    assert_eq!(rj[1], Reject::UnknownVk);
    assert!(matches!(rj[2], Reject::Framing(_)));
    assert_eq!(rep.accepted.len(), 1);
}

#[test]
fn not_active_before_activation() {
    let reg = RegistryVerifier::default();
    let mut m = manifest();
    m.activation_height = 5;
    let mut l = ledger(m, &reg).unwrap();
    assert_eq!(l.start_height(), 4);
    assert!(l
        .try_apply_block(&BlockData {
            height: 3,
            hash: bhash(0, 3),
            prev: bhash(0, 2),
            txs: vec![]
        })
        .is_err());
    l.apply_block(&BlockData {
        height: 4,
        hash: bhash(0, 4),
        prev: bhash(0, 3),
        txs: vec![],
    });
    assert_eq!(l.tip(), Some((4, bhash(0, 4))));
}

#[test]
fn reorg_of_two_blocks_matches_fresh_replay() {
    let mut e = funded(); // blocks 0, 1
    let a = e.prev();
    let t1 = e.record(Kind::Transfer, [10, 11], 0, a, true);
    e.mine(vec![tx(1, &[&t1])]); // 2
    let fork = e.chain.clone(); // blocks 0..=2
    let a = e.prev();
    let t2 = e.record(Kind::Transfer, [20, 21], 0, a, true);
    e.mine(vec![tx(1, &[&t2])]); // 3 (branch A)
    let a = e.prev();
    let t3 = e.record(Kind::Transfer, [30, 31], 0, a, true);
    e.mine(vec![tx(1, &[&t3])]); // 4 (branch A)
    assert!(e.l.is_spent(&fr_from_u64(20)) && e.l.is_spent(&fr_from_u64(30)));

    // branch B from block 2: different blocks 3, 4, 5; t2 is re-mined, t3 is not
    let mut b = Env {
        l: ledger(manifest(), &e.reg).unwrap(),
        reg: e.reg.clone(),
        chain: fork,
        tag: 1,
        nonce: 100,
    };
    b.l.sync_from(&b.chain.clone()).unwrap();
    let a = b.prev();
    let t2b = b.record(Kind::Transfer, [20, 21], 0, a, true); // same nullifiers, anchored on branch B
    b.mine(vec![tx(1, &[&t2b])]);
    b.mine(vec![]);
    let a = b.prev();
    let t4 = b.record(Kind::Transfer, [40, 41], 0, a, true);
    b.mine(vec![tx(1, &[&t4])]);

    let rep = e.l.sync_from(&b.chain).unwrap();
    assert_eq!(rep.rolled_back, 2);
    assert_eq!(rep.blocks.len(), 3);
    assert_eq!(e.l.tip(), b.l.tip());
    assert_eq!(e.l.state_digest(), b.l.state_digest());
    assert_eq!(e.l.digests(), b.l.digests());
    assert!(!e.l.is_spent(&fr_from_u64(30)) && e.l.is_spent(&fr_from_u64(40)));
    // t3 (anchored on branch A) is invalid on branch B: its anchor block hash differs, so V7 fails
    let a = 3; // branch-A anchor height, now holds branch-B block 3
    let mut t3b = t3.clone();
    t3b.anchor_height = a;
    let next = BlockData {
        height: 6,
        hash: bhash(1, 6),
        prev: bhash(1, 5),
        txs: vec![tx(1, &[&t3b])],
    };
    let rep = e.l.apply_block(&next);
    assert_eq!(rejected(&rep), vec![Reject::BatchProof]);
}

#[test]
fn apply_block_handles_a_competing_block_at_the_tip() {
    let mut e = funded();
    let a = e.prev();
    let t = e.record(Kind::Transfer, [10, 11], 0, a, true);
    e.mine(vec![tx(1, &[&t])]); // block 2
    let d1 = e.l.digest_at(1).unwrap();
    // a competing block 2 on top of block 1 (empty): the ledger rolls back block 2 and applies it
    let alt = BlockData {
        height: 2,
        hash: bhash(9, 2),
        prev: e.chain.blocks[1].hash,
        txs: vec![],
    };
    e.l.apply_block(&alt);
    assert!(!e.l.is_spent(&fr_from_u64(10)));
    assert_eq!(e.l.digest_at(1).unwrap(), d1);
    assert_eq!(e.l.tip(), Some((2, bhash(9, 2))));
    // an unrelated block does not connect
    assert!(e
        .l
        .try_apply_block(&BlockData {
            height: 3,
            hash: bhash(8, 3),
            prev: bhash(8, 2),
            txs: vec![]
        })
        .is_err());
}

#[test]
fn save_and_load_roundtrip() {
    let mut e = funded();
    let a = e.prev();
    let t = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let bb = e.record(Kind::Burn, [12, 13], 40, a, true);
    e.mine(vec![tx(1, &[&t, &bb])]);
    let dir = std::env::temp_dir().join(format!("pbit-ledger-test-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("state.json");
    e.l.save(&p).unwrap();
    let l2 = Ledger::load(&p, Arc::new(e.reg.clone())).unwrap();
    assert_eq!(l2.digests(), e.l.digests());
    assert_eq!(l2.tree().root(), e.l.tree().root());
    assert_eq!((l2.minted(), l2.burned()), (500, 40));
    assert_eq!(l2.records_since(0).count(), e.l.records_since(0).count());
    // tampering with the saved state is detected
    let mut s: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    s["blocks"][1]["minted"] = serde_json::json!(5);
    s["blocks"][1]["digest"] = serde_json::json!("00".repeat(32));
    std::fs::write(&p, serde_json::to_vec(&s).unwrap()).unwrap();
    assert!(Ledger::load(&p, Arc::new(e.reg.clone())).is_err());
    // a state file of another format (the Groth16 one was v1) is refused by name
    e.l.save(&p).unwrap();
    let mut s: serde_json::Value = serde_json::from_slice(&std::fs::read(&p).unwrap()).unwrap();
    assert_eq!(s["format"], "pbit-ledger-state-v2");
    assert!(
        s.get("vks").is_none(),
        "a state file holds no verifying key"
    );
    s["format"] = serde_json::json!("pbit-ledger-state-v1");
    std::fs::write(&p, serde_json::to_vec(&s).unwrap()).unwrap();
    let err = Ledger::load(&p, Arc::new(e.reg.clone())).err().unwrap();
    assert!(err.to_string().contains("pbit-ledger-state-v1"), "{err}");
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn digest_definition_spec_0_5_8_4() {
    let mut e = funded(); // block 0 (= activation − 1), block 1 (mint, nf 1 and 2)
    let a = e.prev();
    let t = e.record(Kind::Transfer, [11, 10], 0, a, true);
    e.mine(vec![tx(1, &[&t])]); // block 2: nf 10 and 11
    e.mine(vec![]); // block 3: nothing inserted, the accumulator still chains
    let acc = |prev: [u8; 32], nfs: &[u64]| -> [u8; 32] {
        let mut v: Vec<[u8; 32]> = nfs.iter().map(|x| fr_to_le(&fr_from_u64(*x))).collect();
        v.sort();
        let mut h = Sha256::new();
        h.update(b"PBIT/v0/nfacc");
        h.update(prev);
        for n in &v {
            h.update(n);
        }
        h.finalize().into()
    };
    let acc0 = [0u8; 32]; // nf_acc(activation − 1)
    let acc1 = acc(acc0, &[2, 1]);
    let acc2 = acc(acc1, &[10, 11]);
    let acc3 = acc(acc2, &[]);
    let digest = |h: u32, root: Fr, leaves: u64, acc: [u8; 32], minted: u64| -> [u8; 32] {
        let mut x = Sha256::new();
        x.update(b"PBIT/v0/state");
        x.update(h.to_le_bytes());
        x.update(fr_to_le(&root));
        x.update(leaves.to_le_bytes());
        x.update(acc);
        x.update(minted.to_le_bytes());
        x.update(0u64.to_le_bytes());
        x.finalize().into()
    };
    let empty = Tree::new().root();
    assert_eq!(e.l.digest_at(0).unwrap(), digest(0, empty, 0, acc0, 0));
    assert_eq!(
        e.l.digest_at(3).unwrap(),
        digest(3, e.l.tree().root(), 6, acc3, 500)
    );
    assert_ne!(acc3, acc2);
}

/// Spec §8.5.4 and §9: the ledger starts only if the manifest pins the Poseidon parameters and the
/// verifying key that this client derives from its own code.
#[test]
fn startup_refuses_wrong_pins() {
    let reg = RegistryVerifier::default();
    let refused = |m: Manifest| match ledger(m, &reg) {
        Err(LedgerError::Manifest(why)) => why,
        _ => panic!("the manifest was accepted"),
    };
    assert!(ledger(manifest(), &reg).is_ok());
    let mut m = manifest();
    m.poseidon_params_sha256 = "00".repeat(32);
    assert!(refused(m).contains("poseidon_params_sha256"));
    // the pin of the Groth16 drafts: the export followed by one more newline
    let mut m = manifest();
    m.poseidon_params_sha256 = hex::encode(Sha256::digest(format!(
        "{}\n",
        pbit_core::poseidon::export_params_json()
    )));
    assert!(refused(m).contains("poseidon_params_sha256"));
    // the pinned value is the SHA256 of params/poseidon-pallas-p128pow5t3-v0.json
    let file = std::fs::read(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../params/poseidon-pallas-p128pow5t3-v0.json"
    ))
    .unwrap();
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&file)),
        poseidon_params_sha256()
    );
    assert_eq!(
        hex::encode(poseidon_params_sha256()),
        "72d2375b4815e8871c1dca3e5768d3a84de404a42d7f7493189f9d81770b0112"
    );
    // a verifying key other than the one of this client's verifier
    let mut m = manifest();
    m.vks[0].vk_sha256 = "ac".repeat(32);
    let why = refused(m);
    assert!(why.contains("vk_sha256") && why.contains(&hex::encode(VK_ID)));
    // spec §9 Δ13: exactly one vks entry, with index 0; Δ12: the v0 proof system only
    let mut m = manifest();
    m.vks.push(m.vks[0].clone());
    assert!(refused(m).contains("exactly one entry"));
    let mut m = manifest();
    m.vks[0].index = 1;
    assert!(refused(m).contains("index must be 0"));
    let mut m = manifest();
    m.vks[0].system = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1".into();
    assert!(refused(m).contains("unknown proof system"));
    let mut m = manifest();
    m.network = "signet".into();
    assert!(refused(m).contains("regtest"));
}

/// Spec §9: every artifact reached from the manifest is checked against its pin when it is fetched.
#[test]
fn fetched_artifacts_are_checked_against_their_pins() {
    let e = Env::new();
    let m = manifest();
    assert_eq!(
        e.l.artifact_pin(Artifact::VkText),
        (m.vks[0].vk_inscription.as_str(), VK_ID)
    );
    assert_eq!(
        e.l.artifact_pin(Artifact::PoseidonParams),
        (
            m.poseidon_params_inscription.as_str(),
            poseidon_params_sha256()
        )
    );
    assert_eq!(e.l.artifact_pin(Artifact::Spec).0, m.spec_inscription);
    assert_eq!(e.l.artifact_pin(Artifact::Source).0, m.source_inscription);
    let params = pbit_core::poseidon::export_params_json();
    assert!(e
        .l
        .check_artifact(Artifact::PoseidonParams, params.as_bytes())
        .is_ok());
    assert!(e
        .l
        .check_artifact(Artifact::PoseidonParams, params.trim_end().as_bytes())
        .is_err());
    assert!(e.l.check_artifact(Artifact::Spec, b"spec").is_ok());
    assert!(e.l.check_artifact(Artifact::Spec, b"spec\n").is_err());
    assert!(e
        .l
        .check_artifact(Artifact::Source, b"source archive")
        .is_ok());
    let err = e.l.check_artifact(Artifact::Source, b"spec").unwrap_err();
    assert!(err.to_string().contains(&m.source_inscription), "{err}");
    assert!(e.l.check_artifact(Artifact::VkText, b"other text").is_err());
}

/// Spec §8.2 V1/V2 (Δ12): the proof is opaque until V7, so no proof bytes are dropped by decoding;
/// record_version 0x00 (the Groth16 layout) is unknown, and such a record is ignored alone.
#[test]
fn version_00_is_ignored_and_any_proof_bytes_reach_v7() {
    let mut e = funded();
    let a = e.prev();
    let honest = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let mut v00 = e.record(Kind::Transfer, [12, 13], 0, a, true).encode();
    v00[0] = 0x00;
    // the 664-byte layout of record_version 0x00
    let mut old_layout = v00[..471].to_vec();
    old_layout.extend_from_slice(&[0x77; 192]);
    old_layout.push(0x00);
    let rep = e.mine(vec![carrier(
        1,
        &[vec![v00, honest.encode(), old_layout]],
        1000,
        500,
    )]);
    assert_eq!(
        rejected(&rep),
        vec![Reject::Decode("unsupported version or kind".into()); 2]
    );
    assert_eq!(
        rep.accepted.iter().map(|id| id.index).collect::<Vec<_>>(),
        vec![1]
    );
    assert!(e.l.is_spent(&fr_from_u64(10)) && !e.l.is_spent(&fr_from_u64(12)));
    // all-zero and all-ones proofs decode; V7 decides, and voids the envelope they are in
    let a = e.prev();
    let neighbour = e.record(Kind::Transfer, [20, 21], 0, a, true);
    for fill in [0x00u8, 0xff] {
        let mut junk = e.record(Kind::Transfer, [30, 31], 0, a, false);
        junk.proof = [fill; PROOF_LEN];
        let rep = e.mine(vec![tx(1, &[&neighbour, &junk])]);
        assert_eq!(rejected(&rep), vec![Reject::BatchProof; 2], "{fill:#04x}");
    }
    assert!(!e.l.is_spent(&fr_from_u64(20)));
}

#[test]
fn precheck_uses_the_apply_path() {
    let mut e = funded();
    let a = e.prev();
    let h = e.height();
    let t = e.record(Kind::Transfer, [10, 11], 0, a, true);
    // public inputs equal those the test registered (same anchor root, asset, ext_hash)
    let p = e.l.precheck(&t, h).unwrap();
    assert!(e.reg.valid.lock().unwrap().contains(&key(&p, &t.proof)));
    let spent = e.record(Kind::Transfer, [1, 99], 0, a, true); // nf 1 spent by the mint
    assert_eq!(e.l.precheck(&spent, h), Err(Reject::NullifierSpent));
    let same = e.record(Kind::Transfer, [5, 5], 0, a, true);
    assert_eq!(e.l.precheck(&same, h), Err(Reject::SameNullifier));
    let mut bad_epk = t.clone();
    bad_epk.epk[0] = 0x04;
    assert!(matches!(e.l.precheck(&bad_epk, h), Err(Reject::Decode(_))));
    assert_eq!(e.l.precheck(&t, h + W + 1), Err(Reject::AnchorOutOfWindow));
    assert_eq!(e.l.precheck(&t, 0), Err(Reject::NotActive));
    let mut m = e.record(Kind::Mint, [20, 21], 10, a, true);
    m.issuer_sig = Some([1; 64]);
    assert_eq!(e.l.precheck(&m, h), Err(Reject::MintSignature));
    // precheck does not change the state, and apply_block then agrees on the same record
    let d = e.l.state_digest();
    let _ = e.l.precheck(&t, h);
    assert_eq!(d, e.l.state_digest());
    assert_eq!(e.mine(vec![tx(1, &[&t])]).accepted.len(), 1);
}

/// Spec 0.7 §8.2.3 (E): the all-or-nothing unit is the envelope. A carrier with two envelopes, one
/// holding an invalid proof: only the other envelope's records are applied.
#[test]
fn two_envelopes_one_invalid_only_the_valid_one_passes() {
    let mut e = funded();
    let a = e.prev();
    let honest = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let injected_ok = e.record(Kind::Transfer, [12, 13], 0, a, true);
    let injected_bad = e.record(Kind::Transfer, [14, 15], 0, a, false);
    // input 0: the honest envelope; input 1: an envelope added by a third party
    let c = carrier(
        1,
        &[
            vec![honest.encode()],
            vec![injected_ok.encode(), injected_bad.encode()],
        ],
        1000,
        500,
    );
    let rep = e.mine(vec![c]);
    assert_eq!(rep.accepted.len(), 1);
    assert_eq!((rep.accepted[0].input, rep.accepted[0].index), (0, 0));
    assert_eq!(rejected(&rep), vec![Reject::BatchProof, Reject::BatchProof]);
    assert!(rep.rejected.iter().all(|(id, _)| id.input == 1));
    assert!(e.l.is_spent(&fr_from_u64(10)) && !e.l.is_spent(&fr_from_u64(12)));
    // a later envelope of the same carrier sees the committed records of earlier envelopes
    let a = e.prev();
    let t1 = e.record(Kind::Transfer, [20, 21], 0, a, true);
    let t2 = e.record(Kind::Transfer, [21, 22], 0, a, true);
    let rep = e.mine(vec![carrier(
        1,
        &[vec![t1.encode()], vec![t2.encode()]],
        1000,
        500,
    )]);
    assert_eq!(rejected(&rep), vec![Reject::NullifierSpent]);
    assert_eq!(rep.rejected[0].0.input, 1);
}

/// Spec 0.7 §8.5.6: exact arithmetic near u64::MAX, supply_cap <= 2^63.
#[test]
fn mint_and_burn_near_u64_max() {
    let reg = RegistryVerifier::default();
    let mut m = manifest();
    m.asset.supply_cap = (1u64 << 63) + 1;
    assert!(matches!(
        ledger(m.clone(), &reg),
        Err(LedgerError::Manifest(_))
    ));
    m.asset.supply_cap = 1u64 << 63;
    let l = ledger(m, &reg).unwrap();
    let mut e = Env {
        l,
        reg,
        chain: MemChain::default(),
        tag: 0,
        nonce: 0,
    };
    e.mine(vec![]);
    let a = e.prev();
    let huge = e.record(Kind::Mint, [1, 2], u64::MAX, a, true);
    let cap = e.record(Kind::Mint, [3, 4], 1u64 << 63, a, true);
    let one = e.record(Kind::Mint, [5, 6], 1, a, true);
    let rep = e.mine(vec![tx(1, &[&huge]), tx(2, &[&cap]), tx(3, &[&one])]);
    assert_eq!(rejected(&rep), vec![Reject::MintCap, Reject::MintCap]);
    assert_eq!(e.l.minted(), 1u64 << 63);
    let a = e.prev();
    let burn_max = e.record(Kind::Burn, [7, 8], u64::MAX, a, true);
    let burn_all = e.record(Kind::Burn, [9, 10], 1u64 << 63, a, true);
    let rep = e.mine(vec![tx(1, &[&burn_max, &burn_all])]);
    assert_eq!(rejected(&rep), vec![Reject::BurnExceedsSupply]);
    assert_eq!(
        (e.l.minted(), e.l.burned(), e.l.supply()),
        (1u64 << 63, 1u64 << 63, 0)
    );
}

/// A chain source that cannot deliver one height (pruned or unreachable).
struct HoleChain {
    inner: MemChain,
    hole: u32,
}
impl ChainSource for HoleChain {
    fn tip_height(&self) -> anyhow::Result<u32> {
        self.inner.tip_height()
    }
    fn hash_at(&self, h: u32) -> anyhow::Result<BlockHash> {
        self.inner.hash_at(h)
    }
    fn block(&self, h: u32) -> anyhow::Result<BlockData> {
        if h == self.hole {
            anyhow::bail!("block {h} not available")
        }
        self.inner.block(h)
    }
}

/// Spec 0.7 §8.5.7: missing data halts at the previous height; nothing is skipped.
#[test]
fn unavailable_block_halts_without_skipping() {
    let mut src = funded(); // chain 0, 1
    let a = src.prev();
    let t = src.record(Kind::Transfer, [10, 11], 0, a, true);
    src.mine(vec![tx(1, &[&t])]); // 2
    src.mine(vec![]); // 3
    let mut l = ledger(manifest(), &src.reg).unwrap();
    let rep = l
        .sync_from(&HoleChain {
            inner: src.chain.clone(),
            hole: 2,
        })
        .unwrap();
    assert_eq!(rep.halted.as_ref().map(|x| x.0), Some(2));
    assert_eq!(l.tip().map(|x| x.0), Some(1));
    assert!(!l.is_spent(&fr_from_u64(10)));
    // when the block becomes available the sync resumes and matches the source
    let rep = l.sync_from(&src.chain).unwrap();
    assert!(rep.halted.is_none());
    assert_eq!(l.digests(), src.l.digests());
    // a block whose prevouts are missing is refused before any state change
    let mut b = src.chain.blocks[3].clone();
    b.height = 4;
    b.prev = b.hash;
    b.hash = bhash(5, 4);
    let mut c = tx(1, &[&t]);
    c.prevouts.clear();
    b.txs = vec![c];
    let d = l.state_digest();
    assert!(matches!(
        l.try_apply_block(&b),
        Err(LedgerError::MissingData {
            height: 4,
            index: 1
        })
    ));
    assert_eq!(l.state_digest(), d);
    assert_eq!(l.tip().map(|x| x.0), Some(3));
}

/// Spec 0.7 §7.1 (E, A): only taproot script-path inputs are read. The same envelope witness on a
/// P2WSH or P2WPKH prevout, or with a malformed control block, is never a record.
#[test]
fn envelopes_on_non_taproot_inputs_are_ignored() {
    let mut e = funded();
    let a = e.prev();
    let t_wsh = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let t_wpkh = e.record(Kind::Transfer, [12, 13], 0, a, true);
    let t_cb = e.record(Kind::Transfer, [14, 15], 0, a, true);
    let t_ok = e.record(Kind::Transfer, [16, 17], 0, a, true);
    let mut c = carrier(
        1,
        &[
            vec![t_wsh.encode()],
            vec![t_wpkh.encode()],
            vec![t_cb.encode()],
            vec![t_ok.encode()],
        ],
        2000,
        800,
    );
    c.prevouts[0].script_pubkey = ScriptBuf::from_bytes([&[0x00u8, 0x20][..], &[1u8; 32]].concat()); // P2WSH
    c.prevouts[1].script_pubkey = ScriptBuf::from_bytes([&[0x00u8, 0x14][..], &[2u8; 20]].concat()); // P2WPKH
    let mut w: Vec<Vec<u8>> = c.tx.input[2].witness.iter().map(|x| x.to_vec()).collect();
    w[2] = vec![0xc0; 34]; // control block length not 33 + 32k
    c.tx.input[2].witness = Witness::from_slice(&w);
    let rep = e.mine(vec![c]);
    assert_eq!(
        rep.rejected.len(),
        0,
        "non-taproot inputs are not read at all"
    );
    assert_eq!(rep.accepted.len(), 1);
    assert_eq!(rep.accepted[0].input, 3);
    assert!(
        !e.l.is_spent(&fr_from_u64(10))
            && !e.l.is_spent(&fr_from_u64(12))
            && !e.l.is_spent(&fr_from_u64(14))
    );
    assert!(e.l.is_spent(&fr_from_u64(16)));
}

/// Spec §9 pin (A REVIEW-of-C-code C1): a manifest published by another issuer is refused at start-up,
/// both when building the ledger and when loading a saved state.
#[test]
fn manifest_pin_refuses_another_issuer() {
    let ours = manifest();
    let pin: [u8; 32] = Sha256::digest(ours.canonical_json().as_bytes()).into();
    let mut theirs = manifest();
    let other = Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[0x77; 32]).unwrap(),
    );
    theirs.asset.issuer_xonly = hex::encode(other.x_only_public_key().0.serialize());
    assert!(matches!(
        check_manifest_pin(&theirs.canonical_json(), &pin),
        Err(LedgerError::Manifest(_))
    ));
    assert!(check_manifest_pin(&ours.canonical_json(), &pin).is_ok());
    // a non-canonical rendering of our own manifest has another SHA256: refused too
    assert!(check_manifest_pin(&serde_json::to_string_pretty(&ours).unwrap(), &pin).is_err());
    // the constructor and the loader with the pin refuse the other manifest and another pin
    let reg = RegistryVerifier::default();
    let new_pinned = |json: &str, pin: &[u8; 32]| {
        Ledger::try_new_pinned(json, pin, [7u8; 36], Arc::new(reg.clone()))
    };
    assert!(new_pinned(&theirs.canonical_json(), &pin).is_err());
    let l = new_pinned(&ours.canonical_json(), &pin).unwrap();
    assert_eq!(l.manifest_sha256(), pin);
    let dir = std::env::temp_dir().join(format!("pbit-ledger-pin-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = dir.join("state.json");
    l.save(&p).unwrap();
    assert!(Ledger::load_pinned(&p, &pin, Arc::new(reg.clone())).is_ok());
    let their_pin: [u8; 32] = Sha256::digest(theirs.canonical_json().as_bytes()).into();
    assert!(Ledger::load_pinned(&p, &their_pin, Arc::new(reg.clone())).is_err());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// F URGENT 11, spec §8.5.3: a BURN with `v_pub_out = 0` is rejected in V5 even with a valid proof.
#[test]
fn burn_with_zero_public_value_is_rejected() {
    let mut e = funded();
    let a = e.prev();
    let zero = e.record(Kind::Burn, [10, 11], 0, a, true);
    let rep = e.mine(vec![tx(1, &[&zero])]);
    assert_eq!(rejected(&rep), vec![Reject::ZeroPublicValue]);
    assert_eq!(e.l.burned(), 0);
    assert!(!e.l.is_spent(&fr_from_u64(10)));
}

/// A block whose envelopes depend on each other: an earlier envelope spends a nullifier, so a record
/// of the next envelope fails V4 in the sequential pass only, and a MINT raises the supply for a
/// later BURN, which passes V5 in the sequential pass only.
fn block_with_intra_block_dependencies(e: &mut Env) -> BlockReport {
    let a = e.prev();
    let first = e.record(Kind::Transfer, [10, 11], 0, a, true);
    let conflict = e.record(Kind::Transfer, [10, 12], 0, a, false);
    let honest = e.record(Kind::Transfer, [20, 21], 0, a, true);
    let mint = e.record(Kind::Mint, [30, 31], 100, a, true);
    let burn = e.record(Kind::Burn, [40, 41], 550, a, true);
    e.mine(vec![
        tx(1, &[&first]),
        tx(2, &[&conflict, &honest]),
        tx(3, &[&mint]),
        tx(4, &[&burn]),
    ])
}

/// Spec §8.5.11: verdicts are computed ahead of the sequential pass, per record. The sequential pass
/// verifies only the records that had no verdict, so no proof is verified twice.
#[test]
fn verdicts_computed_ahead_are_per_record() {
    for threads in [1, 4] {
        let mut e = funded(); // supply 500
        e.l.set_verify_threads(threads);
        let calls = |e: &Env| e.reg.calls.load(Ordering::Relaxed);
        let before = calls(&e);
        let rep = block_with_intra_block_dependencies(&mut e);
        // the invalid proof of `conflict` is never the reason `honest` is dropped: in the
        // sequential pass `conflict` fails V4 and leaves the envelope
        assert_eq!(rejected(&rep), vec![Reject::NullifierSpent]);
        assert_eq!(rep.accepted.len(), 4);
        assert_eq!((e.l.minted(), e.l.burned()), (600, 550));
        // ahead: first, conflict (the envelope stops there), mint; the burn exceeds the supply
        // before the block. Sequential pass: honest and burn. Five records, five verifications.
        assert_eq!(calls(&e) - before, 5, "{threads}");

        // an envelope whose staged set shrinks in the sequential pass keeps its verdicts: `dup`
        // spends a nullifier of `one`, which an earlier envelope of the block commits
        let a = e.prev();
        let one = e.record(Kind::Transfer, [50, 51], 0, a, true);
        let dup = e.record(Kind::Transfer, [50, 52], 0, a, true);
        let two = e.record(Kind::Transfer, [60, 61], 0, a, true);
        let three = e.record(Kind::Transfer, [70, 71], 0, a, true);
        let junk = e.record(Kind::Transfer, [80, 81], 0, a, false);
        let before = calls(&e);
        let rep = e.mine(vec![
            tx(1, &[&one]),
            tx(2, &[&dup, &two, &three]),
            tx(3, &[&dup, &two, &junk]),
        ]);
        assert_eq!(rep.accepted.len(), 3);
        assert_eq!(
            rejected(&rep),
            vec![
                Reject::NullifierSpent,
                Reject::NullifierSpent,
                Reject::NullifierSpent,
                Reject::BatchProof
            ]
        );
        // seven records in the block, seven verifications, all ahead
        assert_eq!(calls(&e) - before, 7, "{threads}");
    }
}

/// Spec §8.2 "Envelope size" (Δ13): 84 records per envelope is relay policy. An envelope of 840
/// records, the size A mined, is applied whole, and one invalid proof voids all of it.
#[test]
fn envelope_with_hundreds_of_records() {
    const N: u64 = 840;
    let mut e = funded();
    let a = e.prev();
    let batch = |e: &mut Env, base: u64, invalid: Option<u64>| -> Vec<Vec<u8>> {
        (0..N)
            .map(|i| {
                let nf = [base + 2 * i, base + 2 * i + 1];
                e.record(Kind::Transfer, nf, 0, a, invalid != Some(i))
                    .encode()
            })
            .collect()
    };
    let fee = |records: &[Vec<u8>]| records.iter().map(|r| r.len() as u64).sum::<u64>();
    let good = batch(&mut e, 10_000, None);
    let bad = batch(&mut e, 20_000, Some(N - 1));
    let leaves = e.l.tree().len();
    for threads in [1, 4] {
        let mut l = ledger(manifest(), &e.reg).unwrap();
        l.set_verify_threads(threads);
        l.sync_from(&e.chain).unwrap();
        let block = BlockData {
            height: e.height(),
            hash: bhash(0, e.height()),
            prev: e.chain.blocks.last().unwrap().hash,
            txs: vec![
                carrier(1, std::slice::from_ref(&bad), fee(&bad), fee(&bad)),
                carrier(2, std::slice::from_ref(&good), fee(&good), fee(&good)),
            ],
        };
        let rep = l.apply_block(&block);
        assert_eq!(rep.accepted.len() as u64, N, "{threads}");
        assert!(rep
            .accepted
            .iter()
            .all(|id| id.input == 0 && id.txid == block.txs[1].tx.compute_txid()));
        assert_eq!(
            rep.accepted.iter().map(|id| id.index).collect::<Vec<_>>(),
            (0..N as u32).collect::<Vec<_>>()
        );
        assert_eq!(rejected(&rep), vec![Reject::BatchProof; N as usize]);
        assert_eq!(l.tree().len(), leaves + 3 * N);
        assert_eq!(l.num_nullifiers() as u64, 2 + 2 * N);
        assert!(l.is_spent(&fr_from_u64(10_000)) && !l.is_spent(&fr_from_u64(20_000)));
    }
}

#[test]
fn verification_threads_do_not_change_the_result() {
    let mut e = funded();
    let mut reports = vec![];
    reports.push(block_with_intra_block_dependencies(&mut e));
    let a = e.prev();
    let recs: Vec<Record> = (0..9)
        .map(|i| e.record(Kind::Transfer, [100 + 2 * i, 101 + 2 * i], 0, a, i % 3 != 1))
        .collect();
    let txs = (0..3u32)
        .map(|t| {
            let envs: Vec<Vec<Vec<u8>>> = (0..3)
                .map(|k| vec![recs[(3 * t + k) as usize].encode()])
                .collect();
            carrier(t + 1, &envs, 1000, 500)
        })
        .collect();
    reports.push(e.mine(txs));
    for threads in [1, 2, 8] {
        let mut l = ledger(manifest(), &e.reg).unwrap();
        l.set_verify_threads(threads);
        let sync = l.sync_from(&e.chain).unwrap();
        assert_eq!(
            sync.blocks[sync.blocks.len() - 2..],
            reports[..],
            "{threads}"
        );
        assert_eq!(l.digests(), e.l.digests(), "{threads}");
    }
    assert_eq!(rejected(&reports[1]), vec![Reject::BatchProof; 3]);
}

/// F URGENT 26 (REVIEW-wave4): more than 4 threads by default exceeds the T19 threshold.
#[test]
fn default_verification_threads_are_at_most_four() {
    let available = std::thread::available_parallelism().map_or(1, |n| n.get());
    let expected = available.min(4);
    assert_eq!(default_verify_threads(), expected);
    let mut e = Env::new();
    assert_eq!(e.l.verify_threads(), expected);
    e.l.set_verify_threads(16);
    assert_eq!(e.l.verify_threads(), 16);
    e.l.set_verify_threads(0);
    assert_eq!(e.l.verify_threads(), 1);
}
