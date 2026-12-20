//! Unit tests. `FakeLedger` exists only here: it reproduces the precheck outputs that matter to the
//! relayer (public inputs from M, spent nullifiers) so a REAL Groth16 proof can be produced and
//! verified without a chain. The binary uses `pbit_ledger::Ledger` (see `LedgerView for Ledger`).
use super::*;
use pbit_circuit::{
    prove, setup_insecure_single_party, vk_id, InputWitness, OutputWitness, TransferWitness,
};
use pbit_core::encryption::{encrypt_outputs, NotePlaintext};
use pbit_core::field::fr_from_u64;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::asset_from_manifest_id;
use pbit_core::record::{Kind, EXPIRY_NONE};
use pbit_core::MAGIC_REGTEST;
use std::sync::OnceLock;

const ANCHOR_HASH: [u8; 32] = [0xcd; 32];

struct FakeLedger {
    tip: u32,
    asset: Fr,
    anchor_height: u32,
    anchor: Fr,
    vk_id: [u8; 32],
    spent: Vec<Fr>,
}

impl LedgerView for FakeLedger {
    fn tip_height(&self) -> Option<u32> {
        Some(self.tip)
    }
    fn asset(&self) -> Fr {
        self.asset
    }
    fn precheck(&self, r: &Record, _height: u32) -> Result<[Fr; 10], Reject> {
        if r.anchor_height != self.anchor_height {
            return Err(Reject::AnchorUnknown);
        }
        if r.nf.iter().any(|n| self.spent.contains(n)) {
            return Err(Reject::NullifierSpent);
        }
        let ext = r.ext_hash(&MAGIC_REGTEST, &self.vk_id, &ANCHOR_HASH);
        Ok(r.public_inputs(self.anchor, self.asset, ext))
    }
}

fn sk(b: u8) -> SpendingKey {
    SpendingKey::from_seed64(&[b; 64])
}
fn asset() -> Fr {
    asset_from_manifest_id(&[7u8; 36])
}
fn keys() -> &'static pbit_circuit::Keys {
    static K: OnceLock<pbit_circuit::Keys> = OnceLock::new();
    K.get_or_init(|| setup_insecure_single_party([0x2a; 32]))
}
fn relayer() -> RelayerKeys {
    RelayerKeys::from_seed64([9u8; 64])
}

/// Alice (seed 1) pays bob (seed 2) 37, keeps `100 - 37 - fee`, pays `fee` to `fee_to`.
/// Returns (fake ledger, record bytes) with a real proof.
fn transfer(fee: u64, fee_to: &Address) -> (FakeLedger, Vec<u8>) {
    let alice = sk(1);
    let bob = sk(2);
    let a = asset();
    let fvk = alice.fvk();
    let in0 = Note {
        owner: fvk.a_pk(),
        v: 100,
        asset: a,
        rho: fr_from_u64(11),
        rcm: fr_from_u64(12),
    };
    let in1 = Note {
        owner: fvk.a_pk(),
        v: 0,
        asset: a,
        rho: fr_from_u64(13),
        rcm: fr_from_u64(14),
    };
    let mut tree = Tree::new();
    tree.append(fr_from_u64(5));
    let pos = tree.append(in0.cm());
    let path = tree.path(pos).unwrap();
    let nf = [in0.nullifier(&fvk.nk), in1.nullifier(&fvk.nk)];
    let outs = [
        (bob.address(), 37u64),
        (alice.address(), 100 - 37 - fee),
        (fee_to.clone(), fee),
    ];
    let rseeds = [[21u8; 32], [22u8; 32], [23u8; 32]];
    let cm: [Fr; 3] = std::array::from_fn(|j| {
        Note {
            owner: outs[j].0.a_pk,
            v: outs[j].1,
            asset: a,
            rho: rho_out(&nf[0], &nf[1], j as u8),
            rcm: rcm_from_rseed(&rseeds[j]),
        }
        .cm()
    });
    let pts: [NotePlaintext; 3] = std::array::from_fn(|j| NotePlaintext {
        v: outs[j].1,
        rseed: rseeds[j],
        asset: a,
    });
    let esk = SecretKey::from_slice(&[0x42; 32]).unwrap();
    let (epk, ct) = encrypt_outputs(
        &esk,
        &[outs[0].0.pk_enc, outs[1].0.pk_enc, outs[2].0.pk_enc],
        &pts,
    );
    let mut rec = Record {
        record_version: 0,
        kind: Kind::Transfer,
        vk_index: 0,
        anchor_height: 100,
        expiry_height: EXPIRY_NONE,
        nf,
        cm,
        epk,
        ct,
        proof: [0u8; 192],
        v_pub_in: 0,
        v_pub_out: 0,
        issuer_sig: None,
        dest: vec![],
        memo: vec![],
    };
    let ledger = FakeLedger {
        tip: 120,
        asset: a,
        anchor_height: 100,
        anchor: tree.root(),
        vk_id: vk_id(&keys().vk),
        spent: vec![],
    };
    let public = ledger.precheck(&rec, 121).unwrap();
    let w = TransferWitness {
        ask: alice.ask,
        nsk: alice.nsk,
        asset: a,
        inputs: [
            InputWitness {
                v: 100,
                rho: in0.rho,
                rcm: in0.rcm,
                path,
            },
            InputWitness {
                v: 0,
                rho: in1.rho,
                rcm: in1.rcm,
                path: MerklePath {
                    siblings: [Fr::from(0u64); DEPTH],
                    bits: [false; DEPTH],
                },
            },
        ],
        outputs: std::array::from_fn(|j| OutputWitness {
            owner: outs[j].0.a_pk,
            v: outs[j].1,
            rcm: rcm_from_rseed(&rseeds[j]),
        }),
    };
    rec.proof = prove(&keys().pk, &public, &w).expect("witness satisfies R_transfer");
    (ledger, rec.encode())
}

fn paid(min_fee: u64) -> FeePolicy {
    FeePolicy {
        min_fee,
        accept_unpaid: false,
    }
}

/// No limit on unpaid records (tests that are not about the budget).
const ANY: UnpaidAllowance = UnpaidAllowance {
    records: u32::MAX,
    sat: u64::MAX,
};

/// `base` as an unpaid record with fresh nullifiers.
fn unpaid_copy(base: &Checked, k: u64) -> Checked {
    let mut c = base.clone();
    c.unpaid = true;
    c.fee = 0;
    c.record.nf = [fr_from_u64(5000 + 2 * k), fr_from_u64(5001 + 2 * k)];
    c
}

fn paid_record() -> (FakeLedger, Checked) {
    let r = relayer();
    let (l, b) = transfer(1, &r.address());
    let c = check_record(&l, &verifiers(), &r, paid(1), &b).unwrap();
    (l, c)
}

fn verifiers() -> Vec<ProofCheck> {
    verifiers_from_vk_bytes(&[pbit_circuit::vk_to_bytes(&keys().vk)]).unwrap()
}

#[test]
fn valid_record_with_fee_to_relayer_is_accepted() {
    let r = relayer();
    let (l, bytes) = transfer(1, &r.address());
    let c = check_record(&l, &verifiers(), &r, paid(1), &bytes).expect("accepted");
    assert_eq!(c.fee, 1);
    assert_eq!(c.height, 121);
}

#[test]
fn tampered_proof_is_rejected_individually() {
    let r = relayer();
    let (l, mut bytes) = transfer(1, &r.address());
    // flip one bit of the C point (last proof byte at offset 471 + 191): either undecodable or invalid
    bytes[471 + 191] ^= 1;
    let e = check_record(&l, &verifiers(), &r, paid(1), &bytes).unwrap_err();
    assert!(
        matches!(e, RelayError::BadProof | RelayError::Decode(_)),
        "{e:?}"
    );
    // a valid proof for another record (bytes of M changed: memo) does not verify either
    let (l2, b2) = transfer(1, &r.address());
    let mut rec = Record::decode(&b2).unwrap();
    rec.memo = b"changed".to_vec();
    let e = check_record(&l2, &verifiers(), &r, paid(1), &rec.encode()).unwrap_err();
    assert_eq!(e, RelayError::BadProof);
}

#[test]
fn ledger_rejection_and_unknown_vk() {
    let r = relayer();
    let (mut l, bytes) = transfer(1, &r.address());
    let rec = Record::decode(&bytes).unwrap();
    l.spent.push(rec.nf[0]);
    assert_eq!(
        check_record(&l, &verifiers(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::Ledger(Reject::NullifierSpent)
    );
    l.spent.clear();
    assert_eq!(
        check_record(&l, &[], &r, paid(1), &bytes).unwrap_err(),
        RelayError::UnknownVk(0)
    );
    assert!(matches!(
        check_record(&l, &verifiers(), &r, paid(1), &bytes[..600]).unwrap_err(),
        RelayError::Decode(_)
    ));
}

#[test]
fn fee_note_checks() {
    let r = relayer();
    // fee to someone else: output 2 does not decrypt with the relayer key
    let (l, bytes) = transfer(1, &sk(3).address());
    assert_eq!(
        check_record(&l, &verifiers(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::FeeNoteUnreadable
    );
    // fee below the relayer's minimum
    let (l, bytes) = transfer(1, &r.address());
    assert_eq!(
        check_record(&l, &verifiers(), &r, paid(2), &bytes).unwrap_err(),
        RelayError::FeeTooLow { got: 1, min: 2 }
    );
    // cm_2 not opening to the plaintext (direct check, proof not involved)
    let mut rec = Record::decode(&bytes).unwrap();
    assert_eq!(check_fee_note(&r, &rec, asset()), Ok(1));
    rec.cm[2] = rec.cm[1];
    assert_eq!(
        check_fee_note(&r, &rec, asset()),
        Err(RelayError::FeeNoteMismatch)
    );
    let rec = Record::decode(&bytes).unwrap();
    assert_eq!(
        check_fee_note(&r, &rec, fr_from_u64(1)),
        Err(RelayError::WrongAsset)
    );
}

#[test]
fn envelope_plan_disjoint_nullifiers_max_weight_and_anchor_depth() {
    let r = relayer();
    let (l, b1) = transfer(1, &r.address());
    let c1 = check_record(&l, &verifiers(), &r, paid(1), &b1).unwrap();
    let tip = l.tip;
    assert_eq!(anchor_depth(&c1, tip), 21);
    let mut queue = vec![c1.clone(), c1.clone()]; // same nullifiers twice
    let mut other = c1.clone();
    other.record.nf = [fr_from_u64(1001), fr_from_u64(1002)];
    queue.push(other);
    assert_eq!(
        plan_envelopes(&queue, 10, tip, false, UnpaidAllowance::NONE, 2.0),
        vec![vec![0, 2]]
    );
    assert_eq!(
        plan_envelopes(&queue, 1, tip, false, UnpaidAllowance::NONE, 2.0),
        vec![vec![0]]
    );
    // R-1: anchors shallower than 6 blocks never share an envelope
    let mut shallow = c1.clone();
    shallow.record.nf = [fr_from_u64(2001), fr_from_u64(2002)];
    shallow.record.anchor_height = tip - 4; // 5 confirmations
    let mut deep6 = c1.clone();
    deep6.record.nf = [fr_from_u64(3001), fr_from_u64(3002)];
    deep6.record.anchor_height = tip - 5; // exactly 6 confirmations
    let q2 = vec![shallow.clone(), c1.clone(), deep6];
    assert_eq!(
        plan_envelopes(&q2, 10, tip, false, UnpaidAllowance::NONE, 2.0),
        vec![vec![1, 2]],
        "shallow record waits"
    );
    assert_eq!(
        plan_envelopes(&q2, 10, tip, true, UnpaidAllowance::NONE, 2.0),
        vec![vec![1, 2], vec![0]],
        "shallow record travels alone"
    );
    assert_eq!(
        plan_envelopes(
            &[shallow.clone(), shallow],
            10,
            tip,
            true,
            UnpaidAllowance::NONE,
            2.0
        ),
        vec![vec![0]],
        "same nullifiers once"
    );
    // weight cap: 664-byte records, at most 595 fit under 400,000 WU (transport/README.md §5)
    let big: Vec<Checked> = (0..600u64)
        .map(|i| {
            let mut c = c1.clone();
            c.record.nf = [fr_from_u64(10_000 + 2 * i), fr_from_u64(10_001 + 2 * i)];
            c
        })
        .collect();
    let plan = plan_envelopes(&big, 1000, tip, false, UnpaidAllowance::NONE, 2.0);
    assert_eq!(plan.len(), 1);
    let refs: Vec<&[u8]> = plan[0].iter().map(|&i| big[i].bytes.as_slice()).collect();
    assert!(reveal_weight_for(&refs) <= MAX_STANDARD_TX_WEIGHT);
    println!("records in one standard envelope: {}", plan[0].len());
    assert!(plan[0].len() >= 595);
}

#[test]
fn fee_note_is_checked_before_ledger_and_proof() {
    // R-3: a record not addressed to this relayer is refused on the fee note, before precheck/proof
    let r = relayer();
    let (mut l, bytes) = transfer(1, &sk(3).address());
    l.spent.push(Record::decode(&bytes).unwrap().nf[0]);
    assert_eq!(
        check_record(&l, &[], &r, paid(1), &bytes).unwrap_err(),
        RelayError::FeeNoteUnreadable
    );
}

#[test]
fn unpaid_policy_off_and_on() {
    let r = relayer();
    let unpaid = FeePolicy {
        min_fee: 1,
        accept_unpaid: true,
    };
    // fee note addressed to another relayer (the fallback case of spec §10)
    let (mut l, bytes) = transfer(1, &sk(3).address());
    assert_eq!(
        check_record(&l, &verifiers(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::FeeNoteUnreadable,
        "policy off (default)"
    );
    assert!(!FeePolicy::default().accept_unpaid);
    let c = check_record(&l, &verifiers(), &r, unpaid, &bytes).expect("policy on");
    assert!(c.unpaid);
    assert_eq!(c.fee, 0);
    // the policy waives only the fee: ledger and proof checks still apply
    l.spent.push(c.record.nf[0]);
    assert_eq!(
        check_record(&l, &verifiers(), &r, unpaid, &bytes).unwrap_err(),
        RelayError::Ledger(Reject::NullifierSpent)
    );
    l.spent.clear();
    let mut tampered = c.record.clone();
    tampered.memo = b"changed".to_vec();
    assert_eq!(
        check_record(&l, &verifiers(), &r, unpaid, &tampered.encode()).unwrap_err(),
        RelayError::BadProof
    );
    // a fee note that does decrypt keeps the paid rules: below the minimum, or not opening cm_2
    let (l, own) = transfer(1, &r.address());
    let policy = FeePolicy {
        min_fee: 2,
        accept_unpaid: true,
    };
    assert_eq!(
        check_record(&l, &verifiers(), &r, policy, &own).unwrap_err(),
        RelayError::FeeTooLow { got: 1, min: 2 }
    );
    let mut wrong = Record::decode(&own).unwrap();
    wrong.cm[2] = wrong.cm[1];
    assert_eq!(
        check_record(&l, &verifiers(), &r, unpaid, &wrong.encode()).unwrap_err(),
        RelayError::FeeNoteMismatch
    );
    // paid records are published before unpaid ones
    let paid_rec = check_record(&l, &verifiers(), &r, unpaid, &own).unwrap();
    assert!(!paid_rec.unpaid);
    let mut c = c;
    c.record.nf = [fr_from_u64(4001), fr_from_u64(4002)];
    let queue = vec![c, paid_rec];
    assert_eq!(
        plan_envelopes(&queue, 10, l.tip, false, ANY, 2.0),
        vec![vec![1, 0]]
    );
    assert_eq!(
        plan_envelopes(&queue, 1, l.tip, false, ANY, 2.0),
        vec![vec![1]]
    );
}

#[test]
fn unpaid_budget_per_block() {
    let (l, paid_rec) = paid_record();
    let tip = l.tip;
    let budget = UnpaidBudget {
        max_per_block: 2,
        max_sat_per_day: 1_000_000,
        max_queued: 10,
    };
    let now = 1_000_000;
    let spend = |height, records| UnpaidSpend {
        time: now - 60,
        height,
        records,
        sat: 100,
    };
    let records = |log: &[UnpaidSpend]| unpaid_allowance(&budget, log, tip, now).records;
    assert_eq!(records(&[]), 2);
    assert_eq!(records(&[spend(tip, 1)]), 1);
    assert_eq!(records(&[spend(tip, 1), spend(tip, 3)]), 0);
    assert_eq!(records(&[spend(tip - 1, 2)]), 2, "an earlier block");
    let queue: Vec<Checked> = (0..4).map(|k| unpaid_copy(&paid_rec, k)).collect();
    let one_left = unpaid_allowance(&budget, &[spend(tip, 1)], tip, now);
    assert_eq!(
        plan_envelopes(&queue, 10, tip, false, one_left, 2.0),
        vec![vec![0]]
    );
    let fresh = unpaid_allowance(&budget, &[], tip, now);
    assert_eq!(
        plan_envelopes(&queue, 10, tip, false, fresh, 2.0),
        vec![vec![0, 1]]
    );
    // the cap counts unpaid records only; paid records still come first
    let mut q = queue.clone();
    q.push(paid_rec);
    assert_eq!(
        plan_envelopes(&q, 10, tip, false, one_left, 2.0),
        vec![vec![4, 0]]
    );
    assert_eq!(
        plan_envelopes(&q, 10, tip, false, UnpaidAllowance::NONE, 2.0),
        vec![vec![4]]
    );
}

#[test]
fn unpaid_budget_per_day() {
    let (l, paid_rec) = paid_record();
    let tip = l.tip;
    let budget = UnpaidBudget {
        max_per_block: 100,
        max_sat_per_day: 5_000,
        max_queued: 10,
    };
    let now = 10_000_000u64;
    let at = |time: u64, sat| UnpaidSpend {
        time,
        height: 1,
        records: 1,
        sat,
    };
    let sat = |log: &[UnpaidSpend]| unpaid_allowance(&budget, log, tip, now).sat;
    assert_eq!(sat(&[at(now - 86_399, 1_000), at(now - 10, 1_500)]), 2_500);
    assert_eq!(sat(&[at(now - 86_400, 4_000)]), 5_000, "older than 24 h");
    assert_eq!(sat(&[at(now + 3_600, 4_000)]), 1_000, "dated in the future");
    assert_eq!(sat(&[at(now - 1, 9_000)]), 0);
    // alone, unpaid records pay the reveal and a commit; next to a paid record, only their bytes
    let (u0, u1) = (unpaid_copy(&paid_rec, 0), unpaid_copy(&paid_rec, 1));
    let alone1 = unpaid_cost(&[&u0], 2.0);
    let alone2 = unpaid_cost(&[&u0, &u1], 2.0);
    let riding2 = unpaid_cost(&[&paid_rec, &u0, &u1], 2.0);
    assert_eq!(unpaid_cost(&[&paid_rec], 2.0), 0);
    assert!(alone1 > fee_for(COMMIT_VSIZE_FOR_BUDGET, 2.0) && alone1 < alone2);
    assert!(riding2 < alone1, "{riding2} {alone1}");
    println!("unpaid cost at 2 sat/vB: alone {alone1}, two alone {alone2}, two next to a paid record {riding2}");
    let allow = |sat| UnpaidAllowance { records: 100, sat };
    let queue = vec![u0.clone(), u1.clone()];
    assert!(plan_envelopes(&queue, 10, tip, false, allow(alone1 - 1), 2.0).is_empty());
    assert_eq!(
        plan_envelopes(&queue, 10, tip, false, allow(alone1), 2.0),
        vec![vec![0]]
    );
    assert_eq!(
        plan_envelopes(&queue, 10, tip, false, allow(alone2), 2.0),
        vec![vec![0, 1]]
    );
    let q = vec![u0, u1, paid_rec];
    assert_eq!(
        plan_envelopes(&q, 10, tip, false, allow(riding2), 2.0),
        vec![vec![2, 0, 1]]
    );
}

#[test]
fn unpaid_records_never_travel_alone() {
    let (l, paid_rec) = paid_record();
    let tip = l.tip;
    let mut shallow_paid = paid_rec.clone();
    shallow_paid.record.anchor_height = tip;
    let mut shallow_unpaid = unpaid_copy(&paid_rec, 0);
    shallow_unpaid.record.anchor_height = tip;
    let deep_unpaid = unpaid_copy(&paid_rec, 1);
    let mut deep6_unpaid = unpaid_copy(&paid_rec, 2);
    deep6_unpaid.record.anchor_height = tip - 5;
    let q = vec![shallow_unpaid.clone(), shallow_paid, deep_unpaid];
    assert_eq!(
        plan_envelopes(&q, 10, tip, true, ANY, 2.0),
        vec![vec![2], vec![1]],
        "with --shallow-alone the shallow paid record goes alone, the shallow unpaid one waits"
    );
    assert!(plan_envelopes(&[shallow_unpaid.clone()], 10, tip, true, ANY, 2.0).is_empty());
    assert_eq!(
        plan_envelopes(&[shallow_unpaid, deep6_unpaid], 10, tip, true, ANY, 2.0),
        vec![vec![1]],
        "6 confirmations are enough"
    );
}

#[test]
fn records_spent_by_a_mempool_carrier_are_found() {
    use bitcoin::{
        absolute::LockTime, transaction::Version, Amount, OutPoint, ScriptBuf, Sequence,
        Transaction, TxIn, TxOut, Witness,
    };
    let (_, paid_rec) = paid_record();
    let other = unpaid_copy(&paid_rec, 0);
    // Bob's own carrier of `paid_rec`, read with the pbit-btc rule
    let secp = Secp256k1::new();
    let (x, _) = SecretKey::from_slice(&[3u8; 32])
        .unwrap()
        .x_only_public_key(&secp);
    let carrier_input = |payload: &[u8]| {
        let mut cb = vec![0xc0];
        cb.extend_from_slice(&x.serialize());
        TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[
                vec![0u8; 64],
                pbit_btc::envelope_leaf(&x, payload).into_bytes(),
                cb,
            ]),
        }
    };
    let p2tr = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x51, 0x20][..], &[7u8; 32]].concat()),
    };
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![
            carrier_input(&encode_payload(std::slice::from_ref(&paid_rec.bytes))),
            carrier_input(b"not a payload"),
        ],
        output: vec![],
    };
    let txid = tx.compute_txid();
    let envelopes: Vec<(Txid, u32, Vec<u8>)> =
        pbit_btc::extract_envelopes(&tx, &[p2tr.clone(), p2tr])
            .into_iter()
            .map(|(i, p)| (txid, i, p))
            .collect();
    assert_eq!(envelopes.len(), 2);
    let carried = carried_nullifiers(&envelopes);
    assert_eq!(
        carried.len(),
        2,
        "both nullifiers of the record, nothing from the bad payload"
    );
    assert_eq!(mempool_carrier(&paid_rec.record, &carried), Some(txid));
    assert_eq!(mempool_carrier(&other.record, &carried), None);
    // one shared nullifier is enough
    let mut half = other.record.clone();
    half.nf[1] = paid_rec.record.nf[1];
    assert_eq!(mempool_carrier(&half, &carried), Some(txid));
}

#[test]
fn pending_nullifiers_block_republication() {
    let r = relayer();
    let (_, bytes) = transfer(1, &r.address());
    let rec = Record::decode(&bytes).unwrap();
    let mut pending = HashSet::new();
    assert!(!is_pending(&rec, &pending));
    pending.insert(fr_to_le(&rec.nf[1]));
    assert!(is_pending(&rec, &pending));
}

#[test]
fn feerate_floor_and_record_file_formats() {
    assert!(check_feerate(0.5, 1).is_err());
    assert!(check_feerate(0.999, 1).is_err());
    assert!(check_feerate(1.0, 1).is_ok());
    assert!(check_feerate(2.0, 3).is_err());
    let raw = vec![0u8, 1, 2, 0xff];
    assert_eq!(read_record_file(&raw).unwrap(), raw);
    assert_eq!(read_record_file(b"0001 02ff\n").unwrap(), raw);
}

#[test]
fn mnemonic_derivation_matches_spec_and_wallet() {
    // BIP-39 vector (also in pbit-wallet keys.rs): 11 x "abandon" + "about", empty passphrase
    let m = parse_mnemonic("  Abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon ABOUT ").unwrap();
    let seed = m.to_seed("");
    assert_eq!(
        hex::encode(&seed[..20]),
        "5eb00bbddcf069084889a8ab9155568165f5c453"
    );
    let k = RelayerKeys::from_mnemonic(&m);
    assert_eq!(k.address(), SpendingKey::from_seed64(&seed).address());
    // spec DRAFT 0.9 §3.2, vectors/crypto/keys.json seed_a (00..3f): the relayer key is the payload key of D
    let seed_a: [u8; 64] = std::array::from_fn(|i| i as u8);
    let ka = RelayerKeys::from_seed64(seed_a);
    assert_eq!(
        hex::encode(ka.commit_key(b"PBIT test payload").secret_bytes()),
        "a4f68a57fc450244d98828ca3b4f6d0fe444c53250b02edd3057be927430fe0c"
    );
    assert_eq!(k.commit_key(b"x"), commit_key_for_payload(&seed, b"x"));
    assert_ne!(
        k.commit_key(b"x"),
        k.commit_key(b"y"),
        "one key per payload"
    );
    assert!(
        parse_mnemonic(&["abandon"; 12].join(" ")).is_err(),
        "bad checksum"
    );
    assert!(parse_mnemonic("abandon about").is_err());
    let fresh = new_mnemonic();
    assert_eq!(fresh.word_count(), 12);
    assert_eq!(
        parse_mnemonic(&fresh.to_string()).unwrap().to_seed(""),
        fresh.to_seed("")
    );
}
