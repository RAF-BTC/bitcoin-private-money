//! Unit tests. `FakeLedger` exists only here: it reproduces the precheck outputs that matter to the
//! relayer (public inputs from M, spent nullifiers) so a REAL Halo 2 proof can be produced and
//! verified without a chain. The binary uses `pbit_ledger::Ledger` (see `LedgerView for Ledger`).
use super::*;
use pbit_circuit::{prove, vk_id, InputWitness, OutputWitness, ProverContext, TransferWitness};
use pbit_core::encryption::{encrypt_outputs, NotePlaintext};
use pbit_core::field::fr_from_u64;
use pbit_core::manifest::{AssetInfo, VkEntry};
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::asset_from_manifest_id;
use pbit_core::record::{Kind, EXPIRY_NONE, PROOF_LEN, RECORD_VERSION};
use pbit_core::MAGIC_REGTEST;
use std::sync::{Arc, OnceLock};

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
fn ctx() -> &'static Arc<ProverContext> {
    static CTX: OnceLock<Arc<ProverContext>> = OnceLock::new();
    CTX.get_or_init(|| Arc::new(ProverContext::new()))
}
fn verifier() -> &'static VerifierContext {
    ctx().verifier()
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
        record_version: RECORD_VERSION,
        kind: Kind::Transfer,
        vk_index: 0,
        anchor_height: 100,
        expiry_height: EXPIRY_NONE,
        nf,
        cm,
        epk,
        ct,
        proof: [0u8; PROOF_LEN],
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
        vk_id: vk_id(verifier()),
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
    rec.proof = prove(ctx(), &public, &w).expect("witness satisfies R_transfer");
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
    let c = check_record(&l, verifier(), &r, paid(1), &b).unwrap();
    (l, c)
}

#[test]
fn valid_record_with_fee_to_relayer_is_accepted() {
    let r = relayer();
    let (l, bytes) = transfer(1, &r.address());
    let c = check_record(&l, verifier(), &r, paid(1), &bytes).expect("accepted");
    assert_eq!(c.fee, 1);
    assert_eq!(c.height, 121);
}

#[test]
fn tampered_proof_is_rejected_individually() {
    let r = relayer();
    let (l, mut bytes) = transfer(1, &r.address());
    // flip one bit of the last scalar: the record still decodes, the proof does not verify
    let mut altered = Record::decode(&bytes).unwrap();
    altered.proof[PROOF_LEN - 32] ^= 1;
    bytes = altered.encode();
    let e = check_record(&l, verifier(), &r, paid(1), &bytes).unwrap_err();
    assert_eq!(e, RelayError::BadProof);
    // a valid proof for another record (bytes of M changed: memo) does not verify either
    let (l2, b2) = transfer(1, &r.address());
    let mut rec = Record::decode(&b2).unwrap();
    rec.memo = b"changed".to_vec();
    let e = check_record(&l2, verifier(), &r, paid(1), &rec.encode()).unwrap_err();
    assert_eq!(e, RelayError::BadProof);
}

#[test]
fn ledger_rejection_and_unknown_vk() {
    let r = relayer();
    let (mut l, bytes) = transfer(1, &r.address());
    let rec = Record::decode(&bytes).unwrap();
    l.spent.push(rec.nf[0]);
    assert_eq!(
        check_record(&l, verifier(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::Ledger(Reject::NullifierSpent)
    );
    l.spent.clear();
    // the real ledger, whose precheck the binary uses, refuses a vk_index the manifest does not have
    let real = Ledger::try_new(manifest(), [7u8; 36], ctx().clone()).unwrap();
    let mut other_vk = rec.clone();
    other_vk.vk_index = 1;
    assert_eq!(
        LedgerView::precheck(&real, &other_vk, 121).unwrap_err(),
        Reject::UnknownVk
    );
    assert!(matches!(
        check_record(&l, verifier(), &r, paid(1), &bytes[..600]).unwrap_err(),
        RelayError::Decode(_)
    ));
}

#[test]
fn fee_note_checks() {
    let r = relayer();
    // fee to someone else: output 2 does not decrypt with the relayer key
    let (l, bytes) = transfer(1, &sk(3).address());
    assert_eq!(
        check_record(&l, verifier(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::FeeNoteUnreadable
    );
    // fee below the relayer's minimum
    let (l, bytes) = transfer(1, &r.address());
    assert_eq!(
        check_record(&l, verifier(), &r, paid(2), &bytes).unwrap_err(),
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
    let c1 = check_record(&l, verifier(), &r, paid(1), &b1).unwrap();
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
        vec![vec![0], vec![2]]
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
}

#[test]
fn a_long_queue_fills_several_shared_envelopes() {
    let (l, base) = paid_record();
    let tip = l.tip;
    assert_eq!(base.bytes.len(), 4_696);
    let queue: Vec<Checked> = (0..200u64)
        .map(|i| {
            let mut c = base.clone();
            c.record.nf = [fr_from_u64(10_000 + 2 * i), fr_from_u64(10_001 + 2 * i)];
            c
        })
        .collect();
    let sizes = |queue: &[Checked], max_batch, unpaid| -> Vec<usize> {
        let plan = plan_envelopes(queue, max_batch, tip, false, unpaid, 2.0);
        // queue order is kept across envelopes
        assert!(plan.concat().windows(2).all(|w| w[0] < w[1]), "{plan:?}");
        plan.iter().map(Vec::len).collect()
    };
    // 84 TRANSFER records fill an envelope (transport/README.md §5.1)
    assert_eq!(sizes(&queue, 1_000, UnpaidAllowance::NONE), [84, 84, 32]);
    assert_eq!(sizes(&queue[..84], 1_000, UnpaidAllowance::NONE), [84]);
    assert_eq!(sizes(&queue[..85], 84, UnpaidAllowance::NONE), [84, 1]);
    assert_eq!(sizes(&queue[..85], 30, UnpaidAllowance::NONE), [30, 30, 25]);
    // a MINT record is 72 bytes longer: 83 fill an envelope
    let mints: Vec<Checked> = queue[..90]
        .iter()
        .map(|c| {
            let mut c = c.clone();
            c.bytes.extend([0u8; 72]);
            c
        })
        .collect();
    assert_eq!(sizes(&mints, 1_000, UnpaidAllowance::NONE), [83, 7]);
    // unpaid records join the last envelope; one that opens an envelope is charged for its commit too
    let mut mixed = queue[..83].to_vec();
    mixed.extend((0..3).map(|k| unpaid_copy(&base, k)));
    assert_eq!(sizes(&mixed, 1_000, ANY), [84, 2]);
    let riding = unpaid_cost(&mixed[..84].iter().collect::<Vec<_>>(), 2.0);
    let alone = unpaid_cost(&[&mixed[84]], 2.0);
    let allow = |sat| UnpaidAllowance { records: 100, sat };
    assert_eq!(sizes(&mixed, 1_000, allow(riding + alone)), [84, 1]);
    assert_eq!(sizes(&mixed, 1_000, allow(riding + alone - 1)), [84]);
    assert_eq!(sizes(&mixed, 1_000, allow(riding - 1)), [83]);
}

/// `proof` in place of the record's own.
fn with_proof(record: &[u8], proof: [u8; PROOF_LEN]) -> Vec<u8> {
    let mut r = Record::decode(record).unwrap();
    r.proof = proof;
    r.encode()
}

#[test]
fn records_with_a_bad_proof_never_reach_a_plan() {
    use bitcoin::secp256k1::rand::{rngs::StdRng, RngCore, SeedableRng};
    let r = relayer();
    let mut random = [0u8; PROOF_LEN];
    StdRng::seed_from_u64(1).fill_bytes(&mut random);
    // paid, and unpaid under the operator policy that waives the fee
    for (fee_to, accept_unpaid) in [(r.address(), false), (sk(3).address(), true)] {
        let policy = FeePolicy {
            min_fee: 1,
            accept_unpaid,
        };
        let (l, good) = transfer(1, &fee_to);
        let mut altered = Record::decode(&good).unwrap().proof;
        altered[PROOF_LEN / 2] ^= 1;
        let queue = vec![
            ("random", with_proof(&good, random)),
            ("altered", with_proof(&good, altered)),
            ("good", good),
        ];
        for (name, bytes) in &queue[..2] {
            assert_eq!(
                check_record(&l, verifier(), &r, policy, bytes).unwrap_err(),
                RelayError::BadProof,
                "{name} at submission"
            );
        }
        // the same records read back from the queue directory
        let (passed, refused) = check_queue(&l, verifier(), &r, policy, queue);
        assert_eq!(
            refused,
            [
                ("random", RelayError::BadProof),
                ("altered", RelayError::BadProof)
            ]
        );
        assert_eq!(passed.len(), 1);
        assert_eq!(passed[0].0, "good");
        assert_eq!(passed[0].1.unpaid(), accept_unpaid);
        let checked: Vec<Checked> = passed.into_iter().map(|(_, c)| c).collect();
        let plan = plan_envelopes(&checked, 84, l.tip, true, ANY, 2.0);
        assert_eq!(plan, [[0]]);
    }
}

#[test]
fn a_pending_batch_is_released_only_when_its_reveal_is_settled() {
    let none = PendingState::default();
    // sent or not, absent from the mempool: another node may still bring it into a block
    assert_eq!(release(none), None);
    let in_mempool = PendingState {
        reveal_in_mempool: true,
        commit_confirmations: FINAL_CONFIRMATIONS,
        commit_output_spent: true,
        ..none
    };
    assert_eq!(release(in_mempool), None);
    // the output of a commit that is in no block counts as spent for `gettxout`
    let unconfirmed = PendingState {
        commit_output_spent: true,
        ..none
    };
    assert_eq!(release(unconfirmed), None);
    // commit mined, reveal lost: `recover`, or send the reveal again
    let commit_only = PendingState {
        commit_confirmations: FINAL_CONFIRMATIONS,
        funding_spent: true, // by the commit itself
        ..none
    };
    assert_eq!(release(commit_only), None);
    assert!(!commit_only.on_chain());
    let void = PendingState {
        commit_output_spent: true,
        ..commit_only
    };
    assert_eq!(release(void), Some(Release::Void));
    let applied = PendingState {
        applied_confirmations: FINAL_CONFIRMATIONS,
        ..void
    };
    assert_eq!(release(applied), Some(Release::Applied));
    // one confirmation less: a reorg can still undo it, but there is nothing to send now
    let young_void = PendingState {
        commit_confirmations: FINAL_CONFIRMATIONS - 1,
        ..void
    };
    let young_applied = PendingState {
        applied_confirmations: FINAL_CONFIRMATIONS - 1,
        ..void
    };
    for young in [young_void, young_applied] {
        assert_eq!(release(young), None);
        assert!(young.on_chain());
    }
    let conflicted = PendingState {
        funding_spent: true,
        ..unconfirmed
    };
    assert_eq!(release(conflicted), Some(Release::Conflicted));
}

fn manifest() -> Manifest {
    let id = |b: &str| format!("{}i0", b.repeat(32));
    Manifest {
        activation_height: 1,
        anchor_window: 2016,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(
                SecretKey::from_slice(&[0x42; 32])
                    .unwrap()
                    .x_only_public_key(&Secp256k1::new())
                    .0
                    .serialize(),
            ),
            name: "PBIT-TEST".into(),
            supply_cap: 1_000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: id("01"),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        source_inscription: id("04"),
        source_sha256: "00".repeat(32),
        spec_inscription: id("02"),
        spec_sha256: "00".repeat(32),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            system: SYSTEM_V0.into(),
            vk_inscription: id("03"),
            vk_sha256: hex::encode(vk_id(verifier())),
        }],
    }
}

#[test]
fn a_manifest_of_another_circuit_is_refused_with_its_reason() {
    let m = manifest();
    assert_eq!(parse_manifest(&m.canonical_json(), verifier()).unwrap(), m);
    let refusal = |m: &Manifest| {
        parse_manifest(&m.canonical_json(), verifier())
            .unwrap_err()
            .to_string()
    };
    let mut other = m.clone();
    other.vks[0].vk_sha256 = "ab".repeat(32);
    let e = refusal(&other);
    assert!(
        e.contains(&"ab".repeat(32)) && e.contains(&m.vks[0].vk_sha256),
        "{e}"
    );
    // the manifests of the 664-byte records: another system, and fields this version does not have
    let groth16 = "groth16-bls12-381/arkworks-0.6/R_transfer-v0.1";
    let old = format!(r#"{{"protocol":"PBIT","vks":[{{"index":0,"system":"{groth16}"}}]}}"#);
    let e = parse_manifest(&old, verifier()).unwrap_err().to_string();
    assert!(e.contains(groth16) && e.contains(SYSTEM_V0), "{e}");
}

#[test]
fn fee_note_is_checked_before_ledger_and_proof() {
    // R-3: a record not addressed to this relayer is refused on the fee note, before precheck/proof
    let r = relayer();
    let (mut l, bytes) = transfer(1, &sk(3).address());
    let mut rec = Record::decode(&bytes).unwrap();
    l.spent.push(rec.nf[0]);
    rec.proof = [0u8; PROOF_LEN];
    assert_eq!(
        check_record(&l, verifier(), &r, paid(1), &rec.encode()).unwrap_err(),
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
        check_record(&l, verifier(), &r, paid(1), &bytes).unwrap_err(),
        RelayError::FeeNoteUnreadable,
        "policy off (default)"
    );
    assert!(!FeePolicy::default().accept_unpaid);
    let c = check_record(&l, verifier(), &r, unpaid, &bytes).expect("policy on");
    assert!(c.unpaid);
    assert_eq!(c.fee, 0);
    // the policy waives only the fee: ledger and proof checks still apply
    l.spent.push(c.record.nf[0]);
    assert_eq!(
        check_record(&l, verifier(), &r, unpaid, &bytes).unwrap_err(),
        RelayError::Ledger(Reject::NullifierSpent)
    );
    l.spent.clear();
    let mut tampered = c.record.clone();
    tampered.memo = b"changed".to_vec();
    assert_eq!(
        check_record(&l, verifier(), &r, unpaid, &tampered.encode()).unwrap_err(),
        RelayError::BadProof
    );
    // a fee note that does decrypt keeps the paid rules: below the minimum, or not opening cm_2
    let (l, own) = transfer(1, &r.address());
    let policy = FeePolicy {
        min_fee: 2,
        accept_unpaid: true,
    };
    assert_eq!(
        check_record(&l, verifier(), &r, policy, &own).unwrap_err(),
        RelayError::FeeTooLow { got: 1, min: 2 }
    );
    let mut wrong = Record::decode(&own).unwrap();
    wrong.cm[2] = wrong.cm[1];
    assert_eq!(
        check_record(&l, verifier(), &r, unpaid, &wrong.encode()).unwrap_err(),
        RelayError::FeeNoteMismatch
    );
    // paid records are published before unpaid ones, and an unpaid one never takes their place
    let paid_rec = check_record(&l, verifier(), &r, unpaid, &own).unwrap();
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
        vec![vec![1], vec![0]]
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
    assert!(riding2 < alone2, "{riding2} {alone2}");
    // the figures behind DEFAULT_UNPAID_BUDGET
    let riding1 = unpaid_cost(&[&paid_rec, &u0], 2.0);
    assert_eq!((alone1, riding1), (3_072, 2_362));
    let cap = DEFAULT_UNPAID_BUDGET.max_sat_per_day;
    assert_eq!((cap / alone1, cap / riding1), (6, 8));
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
