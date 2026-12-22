//! Three isolated wallets on a simulated chain, with REAL Halo 2 proofs (pbit-circuit) and the real
//! record codec / ext_hash (pbit-core record.rs).
//!
//! `SimChain` replaces bitcoind + pbit-ledger: it applies the checks of spec §8.2 that matter to the
//! wallet (canonical re-encoding, anchor window, expiry, fresh distinct nullifiers, MINT signature,
//! ext_hash recomputed from M, Halo 2 verify) and keeps tree, nullifiers and roots per block.
//! It does NOT test transport, the carrier-transaction rules (V-1, batching) or reorgs: those belong
//! to pbit-btc / pbit-ledger and to the regtest integration.
use crate::backend::{Anchor, Chain, ChainRecord, Halo2Prover, Prover, TransferWitness};
use crate::{keys, plan, scan, transfer};
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use pbit_circuit::ProverContext;
use pbit_core::field::fr_to_le;
use pbit_core::merkle::{MerklePath, Tree};
use pbit_core::note::{asset_from_manifest_id, Address};
use pbit_core::record::{Kind, Record, PROOF_LEN};
use pbit_core::{Fr, MAGIC_REGTEST};
use std::collections::HashSet;
use std::sync::{Arc, OnceLock};

/// One context for the whole test binary, as the wallet builds one per command.
pub(crate) fn prover_keys() -> Arc<ProverContext> {
    static K: OnceLock<Arc<ProverContext>> = OnceLock::new();
    K.get_or_init(|| Arc::new(ProverContext::new())).clone()
}

fn prover() -> Halo2Prover {
    Halo2Prover(prover_keys())
}

struct SimChain {
    tree: Tree,
    nfs: HashSet<[u8; 32]>,
    blocks: Vec<(Fr, [u8; 32])>,
    records: Vec<ChainRecord>,
    issuer: XOnlyPublicKey,
    asset: Fr,
    minted: u64,
    /// manifest.activation_height: records below it are ignored (V0); roots below it are empty.
    activation: u32,
}

impl SimChain {
    fn new(issuer: &SecretKey, asset: Fr) -> Self {
        Self::with_activation(issuer, asset, 1)
    }
    fn with_activation(issuer: &SecretKey, asset: Fr, activation: u32) -> Self {
        let secp = Secp256k1::new();
        let tree = Tree::new();
        let genesis = (tree.root(), [0u8; 32]);
        SimChain {
            tree,
            nfs: HashSet::new(),
            blocks: vec![genesis],
            records: vec![],
            issuer: issuer.x_only_public_key(&secp).0,
            asset,
            minted: 0,
            activation,
        }
    }
    fn tip_height(&self) -> u32 {
        self.blocks.len() as u32 - 1
    }

    /// Mine one block with `recs`, in order. Returns the verdict per record.
    fn mine(&mut self, recs: Vec<Record>) -> Vec<Result<(), String>> {
        let h = self.blocks.len() as u32;
        let mut out = vec![];
        for (i, r) in recs.into_iter().enumerate() {
            let verdict = self.check(&r, h);
            if verdict.is_ok() {
                self.nfs.insert(fr_to_le(&r.nf[0]));
                self.nfs.insert(fr_to_le(&r.nf[1]));
                let pos = [
                    self.tree.append(r.cm[0]),
                    self.tree.append(r.cm[1]),
                    self.tree.append(r.cm[2]),
                ];
                self.minted += r.v_pub_in;
                self.records.push(ChainRecord {
                    height: h,
                    txid: format!("sim-{h}-{i}"),
                    record: r,
                    cm_positions: pos,
                });
            }
            out.push(verdict);
        }
        let mut hash = [0u8; 32];
        hash[..4].copy_from_slice(&h.to_le_bytes());
        hash[4] = 0xb1;
        self.blocks.push((self.tree.root(), hash));
        out
    }
    fn mine_empty(&mut self, n: u32) {
        for _ in 0..n {
            self.mine(vec![]);
        }
    }

    fn check(&self, r: &Record, h: u32) -> Result<(), String> {
        if h < self.activation {
            return Err("not active".into());
        }
        let decoded = Record::decode(&r.encode()).map_err(|e| format!("decode: {e}"))?;
        if &decoded != r {
            return Err("non-canonical encoding".into());
        }
        if !(r.anchor_height < h && h - r.anchor_height <= 2016) {
            return Err("anchor outside window".into());
        }
        if r.anchor_height + 1 < self.activation {
            return Err("anchor before activation - 1".into());
        }
        if h > r.expiry_height {
            return Err("expired".into());
        }
        let (n0, n1) = (fr_to_le(&r.nf[0]), fr_to_le(&r.nf[1]));
        if n0 == n1 || self.nfs.contains(&n0) || self.nfs.contains(&n1) {
            return Err("nullifier already spent".into());
        }
        if r.kind == Kind::Mint {
            let sig = schnorr::Signature::from_slice(&r.issuer_sig.ok_or("no issuer signature")?)
                .map_err(|_| "bad signature")?;
            Secp256k1::verification_only()
                .verify_schnorr(&sig, &Message::from_digest(r.mint_sighash()), &self.issuer)
                .map_err(|_| "issuer signature invalid")?;
        }
        let (root, bh) = self.blocks[r.anchor_height as usize];
        let ext = r.ext_hash(&MAGIC_REGTEST, &prover().vk_id(), &bh);
        let asset_pub = if r.kind == Kind::Transfer {
            Fr::from(0u64)
        } else {
            self.asset
        };
        let public = r.public_inputs(root, asset_pub, ext);
        if !prover().verify(&public, &r.proof) {
            return Err("proof invalid".into());
        }
        Ok(())
    }
}

impl Chain for SimChain {
    fn sync(&mut self) -> anyhow::Result<u32> {
        Ok(self.tip_height())
    }
    fn tip(&self) -> Option<(u32, [u8; 32])> {
        Some((self.tip_height(), self.blocks.last().unwrap().1))
    }
    fn anchor(&self, height: u32) -> Option<Anchor> {
        self.blocks.get(height as usize).map(|(root, h)| Anchor {
            height,
            root: *root,
            block_hash: *h,
        })
    }
    fn path_at(&self, pos: u64, anchor_height: u32) -> Option<MerklePath> {
        let n = self
            .records
            .iter()
            .take_while(|r| r.height <= anchor_height)
            .map(|r| r.cm_positions[2] + 1)
            .max()
            .unwrap_or(0);
        let mut t = self.tree.clone();
        t.truncate(n);
        (t.root() == self.blocks[anchor_height as usize].0)
            .then(|| t.path(pos))
            .flatten()
    }
    fn records_since(&self, height: u32) -> Vec<ChainRecord> {
        self.records
            .iter()
            .filter(|r| r.height >= height)
            .cloned()
            .collect()
    }
    fn save(&self) -> anyhow::Result<()> {
        Ok(())
    }
}

struct W {
    seed: [u8; 64],
    view: scan::ViewKeys,
    spend: transfer::SpendKeys,
    birth: u32,
}

fn asset() -> Fr {
    asset_from_manifest_id(&[0x11; 36])
}
fn wallet(tag: u8, birth: u32) -> W {
    let seed = [tag; 64];
    let (view, spend) = keys::wallet_keys(&seed, asset());
    W {
        seed,
        view,
        spend,
        birth,
    }
}
fn addr(w: &W) -> Address {
    Address {
        a_pk: w.spend.a_pk,
        pk_enc: w.spend.pk_enc,
    }
}
fn params_for(c: &SimChain) -> transfer::Params {
    transfer::Params {
        asset: asset(),
        activation_height: c.activation,
        vk_index: 0,
        expiry_blocks: 144,
    }
}

fn balance(w: &W, c: &SimChain) -> u64 {
    let cache = scan::rescan(&w.view, c, w.birth);
    let anchor = plan::choose_anchor(c.tip_height(), c.activation).unwrap();
    scan::spendable(&cache, anchor, &[])
        .iter()
        .map(|n| n.v)
        .sum()
}

fn build(c: &SimChain, from: &W, req: transfer::Request) -> anyhow::Result<Record> {
    let cache = scan::rescan(&from.view, c, from.birth);
    let anchor = plan::choose_anchor(c.tip_height(), c.activation).unwrap_or(0);
    let notes = scan::spendable(&cache, anchor, &[]);
    Ok(transfer::build(c, &prover(), &from.spend, &params_for(c), &notes, req)?.record)
}

/// Publish one record and wait until its notes are inside a 6-deep anchor (spec 0.8 §10).
fn confirm(c: &mut SimChain, r: Record) {
    let v = c.mine(vec![r]);
    assert_eq!(v, vec![Ok(())]);
    c.mine_empty(plan::ANCHOR_CONFIRMATIONS - 1);
}

#[test]
fn alice_bob_carla_63_25_12_and_restore() {
    let issuer = SecretKey::from_slice(&[3u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let (alice, bob, carla) = (wallet(1, 0), wallet(2, 0), wallet(3, 0));

    let mint = build(
        &c,
        &alice,
        transfer::Request::Mint {
            to: addr(&alice),
            amount: 100,
            issuer_key: &issuer,
        },
    )
    .unwrap();
    assert_eq!(mint.encode().len(), 4768, "spec §6.2");
    confirm(&mut c, mint);
    assert_eq!(balance(&alice, &c), 100);

    let a_to_b = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&bob),
            amount: 37,
            relayer: None,
        },
    )
    .unwrap();
    assert_eq!(a_to_b.encode().len(), 4696, "spec §6.2");
    // Bob opens only output 0, Carla nothing, Alice outputs 1 (63) and 2 (zero-value)
    assert_eq!(
        scan::own_outputs(&bob.view, &a_to_b)
            .iter()
            .map(|f| (f.output, f.note.v))
            .collect::<Vec<_>>(),
        vec![(0, 37)]
    );
    assert!(scan::own_outputs(&carla.view, &a_to_b).is_empty());
    assert_eq!(
        scan::own_outputs(&alice.view, &a_to_b)
            .iter()
            .map(|f| (f.output, f.note.v))
            .collect::<Vec<_>>(),
        vec![(1, 63), (2, 0)]
    );
    confirm(&mut c, a_to_b);
    assert_eq!((balance(&alice, &c), balance(&bob, &c)), (63, 37));

    let b_to_c = build(
        &c,
        &bob,
        transfer::Request::Transfer {
            to: addr(&carla),
            amount: 12,
            relayer: None,
        },
    )
    .unwrap();
    confirm(&mut c, b_to_c);
    assert_eq!(
        (balance(&alice, &c), balance(&bob, &c), balance(&carla, &c)),
        (63, 25, 12)
    );
    assert_eq!(c.minted, 100);

    // spec 0.7 §8.5.9: every record on chain has its own ephemeral key
    let epks: std::collections::HashSet<[u8; 33]> =
        c.records.iter().map(|r| r.record.epk).collect();
    assert_eq!(epks.len(), c.records.len());

    // history in plain terms
    let kinds = |w: &W| {
        scan::rescan(&w.view, &c, w.birth)
            .events
            .iter()
            .map(|e| (e.kind.clone(), e.amount))
            .collect::<Vec<_>>()
    };
    assert_eq!(
        kinds(&alice),
        vec![
            ("received (mint)".to_string(), 100),
            ("sent".to_string(), 37)
        ]
    );
    assert_eq!(
        kinds(&bob),
        vec![("received".to_string(), 37), ("sent".to_string(), 12)]
    );
    assert_eq!(kinds(&carla), vec![("received".to_string(), 12)]);

    // restore: a wallet rebuilt from Bob's seed alone (no cache) finds the same notes and spent status
    let before = scan::rescan(&bob.view, &c, 0);
    let restored = wallet(2, 0);
    assert_eq!(restored.seed, bob.seed);
    assert_eq!(scan::rescan(&restored.view, &c, 0), before);
    assert_eq!(balance(&restored, &c), 25);
    // a birth height after the payment loses it: the birth height is part of the backup
    assert_eq!(balance(&wallet(2, c.tip_height()), &c), 0);
}

#[test]
fn relayer_fee_two_inputs_and_rejections() {
    let issuer = SecretKey::from_slice(&[4u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let (alice, bob, carla, relayer) = (wallet(11, 0), wallet(12, 0), wallet(13, 0), wallet(14, 0));
    let mint = build(
        &c,
        &alice,
        transfer::Request::Mint {
            to: addr(&alice),
            amount: 50,
            issuer_key: &issuer,
        },
    )
    .unwrap();
    confirm(&mut c, mint);

    // relayer fee: output 2 pays the relayer privately
    let paid = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&bob),
            amount: 10,
            relayer: Some((addr(&relayer), 2)),
        },
    )
    .unwrap();
    assert_eq!(
        scan::own_outputs(&relayer.view, &paid)
            .iter()
            .map(|f| (f.output, f.note.v))
            .collect::<Vec<_>>(),
        vec![(2, 2)]
    );
    confirm(&mut c, paid);
    assert_eq!(
        (
            balance(&alice, &c),
            balance(&bob, &c),
            balance(&relayer, &c)
        ),
        (38, 10, 2)
    );

    // altered records are rejected by the chain: ciphertext (bound by ext_hash) and commitment (public input)
    let good = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&carla),
            amount: 5,
            relayer: None,
        },
    )
    .unwrap();
    let mut bad_ct = good.clone();
    bad_ct.ct[0][10] ^= 1;
    let mut bad_cm = good.clone();
    bad_cm.cm[0] = bad_cm.cm[1];
    let mut late = good.clone();
    late.expiry_height = c.tip_height();
    assert_eq!(
        c.mine(vec![bad_ct, bad_cm, late]),
        vec![
            Err("proof invalid".into()),
            Err("proof invalid".into()),
            Err("expired".into())
        ]
    );

    // double spend: two records from the same note, only the first counts
    let other = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&bob),
            amount: 7,
            relayer: None,
        },
    )
    .unwrap();
    assert_eq!(
        c.mine(vec![good, other]),
        vec![Ok(()), Err("nullifier already spent".into())]
    );
    c.mine_empty(plan::ANCHOR_CONFIRMATIONS - 1);
    assert_eq!(
        (balance(&alice, &c), balance(&carla, &c), balance(&bob, &c)),
        (33, 5, 10)
    );

    // two real inputs: Bob returns 9, then Alice (33 + 9) pays 40, more than any single note
    let back = build(
        &c,
        &bob,
        transfer::Request::Transfer {
            to: addr(&alice),
            amount: 9,
            relayer: None,
        },
    )
    .unwrap();
    confirm(&mut c, back);
    let two = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&carla),
            amount: 40,
            relayer: None,
        },
    )
    .unwrap();
    confirm(&mut c, two);
    assert_eq!(
        (balance(&alice, &c), balance(&carla, &c), balance(&bob, &c)),
        (2, 45, 1)
    );

    // not enough in two notes / not enough at all: clear errors, nothing built
    let e = build(
        &c,
        &alice,
        transfer::Request::Transfer {
            to: addr(&bob),
            amount: 3,
            relayer: None,
        },
    )
    .err()
    .unwrap();
    assert!(e.to_string().starts_with("Not enough funds"), "{e}");
}

/// Spec 0.6 §8.5.1: the first MINT anchors on activation − 1 (empty root), with fewer than 3 confirmations.
#[test]
fn first_mint_anchors_on_the_block_before_activation() {
    let issuer = SecretKey::from_slice(&[5u8; 32]).unwrap();
    let mut c = SimChain::with_activation(&issuer, asset(), 4);
    c.mine_empty(2); // tip 2: block 3 (= activation - 1) does not exist yet
    let alice = wallet(21, 0);
    let e = build(
        &c,
        &alice,
        transfer::Request::Mint {
            to: addr(&alice),
            amount: 10,
            issuer_key: &issuer,
        },
    )
    .err()
    .unwrap();
    assert!(e.to_string().contains("not active yet"), "{e}");
    c.mine_empty(1); // tip 3 = activation - 1
    let mint = build(
        &c,
        &alice,
        transfer::Request::Mint {
            to: addr(&alice),
            amount: 10,
            issuer_key: &issuer,
        },
    )
    .unwrap();
    assert_eq!(mint.anchor_height, 3, "anchor = activation - 1");
    assert_eq!(
        c.mine(vec![mint]),
        vec![Ok(())],
        "included in the activation block"
    );
    c.mine_empty(plan::ANCHOR_CONFIRMATIONS - 2);
    assert_eq!(balance(&alice, &c), 0, "one block short of a 6-deep anchor");
    c.mine_empty(1);
    assert_eq!(balance(&alice, &c), 10);
}

struct NoProver;
impl Prover for NoProver {
    fn vk_id(&self) -> [u8; 32] {
        [0; 32]
    }
    fn prove(&self, _: &[Fr; 10], _: &TransferWitness) -> anyhow::Result<[u8; PROOF_LEN]> {
        panic!("no proof may be built")
    }
    fn verify(&self, _: &[Fr; 10], _: &[u8; PROOF_LEN]) -> bool {
        panic!("no proof may be built")
    }
}

/// Spec 0.6 §8.5.3: zero public amounts are refused before any note selection or proof.
#[test]
fn zero_public_amounts_are_refused_before_proving() {
    let issuer = SecretKey::from_slice(&[6u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let w = wallet(31, 0);
    let p = params_for(&c);
    let cases = [
        (
            transfer::Request::Mint {
                to: addr(&w),
                amount: 0,
                issuer_key: &issuer,
            },
            "mint of 0",
        ),
        (
            transfer::Request::Burn {
                amount: 0,
                dest: b"bcrt1q".to_vec(),
                relayer: None,
            },
            "burn of 0",
        ),
        (
            transfer::Request::Transfer {
                to: addr(&w),
                amount: 0,
                relayer: None,
            },
            "at least 1",
        ),
    ];
    for (req, msg) in cases {
        let e = transfer::build(&c, &NoProver, &w.spend, &p, &[], req)
            .err()
            .unwrap();
        assert!(e.to_string().contains(msg), "{e}");
    }
}

/// Returns a fixed proof and accepts it: this test checks only the ephemeral keys, the record is never
/// published.
struct FixedProofProver;
impl Prover for FixedProofProver {
    fn vk_id(&self) -> [u8; 32] {
        [0; 32]
    }
    fn prove(&self, _: &[Fr; 10], _: &TransferWitness) -> anyhow::Result<[u8; PROOF_LEN]> {
        Ok([0; PROOF_LEN])
    }
    fn verify(&self, _: &[Fr; 10], _: &[u8; PROOF_LEN]) -> bool {
        true
    }
}

/// Spec 0.7 §8.5.9: building the same payment twice from the same notes never reuses `esk`.
#[test]
fn every_record_gets_a_fresh_ephemeral_key() {
    let issuer = SecretKey::from_slice(&[8u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let (alice, bob) = (wallet(41, 0), wallet(42, 0));
    let mint = build(
        &c,
        &alice,
        transfer::Request::Mint {
            to: addr(&alice),
            amount: 9,
            issuer_key: &issuer,
        },
    )
    .unwrap();
    confirm(&mut c, mint);
    let cache = scan::rescan(&alice.view, &c, 0);
    let anchor = plan::choose_anchor(c.tip_height(), c.activation).unwrap();
    let notes = scan::spendable(&cache, anchor, &[]);
    let mut epks = std::collections::HashSet::new();
    for _ in 0..50 {
        let req = transfer::Request::Transfer {
            to: addr(&bob),
            amount: 4,
            relayer: None,
        };
        let r = transfer::build(
            &c,
            &FixedProofProver,
            &alice.spend,
            &params_for(&c),
            &notes,
            req,
        )
        .unwrap()
        .record;
        assert!(epks.insert(r.epk), "esk reused");
    }
}

/// Spec §5 Δ14: dummy nullifiers enter the ledger's set, so they must differ between records even when
/// the seed and the chain state are the same, as after a restore from the backup words.
#[test]
fn dummy_inputs_never_repeat_a_nullifier() {
    let issuer = SecretKey::from_slice(&[10u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let first = wallet(61, 0);
    let mint = |w: &W| {
        let req = transfer::Request::Mint {
            to: addr(w),
            amount: 9,
            issuer_key: &issuer,
        };
        transfer::build(&c, &FixedProofProver, &w.spend, &params_for(&c), &[], req)
            .unwrap()
            .record
    };
    // a MINT has two dummy inputs
    let restored = wallet(61, 0);
    assert_eq!(restored.seed, first.seed);
    let mints = [mint(&first), mint(&restored)];
    let nfs: HashSet<[u8; 32]> = mints
        .iter()
        .flat_map(|r| r.nf.map(|n| fr_to_le(&n)))
        .collect();
    assert_eq!(nfs.len(), 4, "a dummy nullifier repeats between two MINTs");

    let real = build(
        &c,
        &first,
        transfer::Request::Mint {
            to: addr(&first),
            amount: 9,
            issuer_key: &issuer,
        },
    )
    .unwrap();
    confirm(&mut c, real);
    // a TRANSFER of one note has one real input and one dummy
    let pay = |w: &W| {
        let cache = scan::rescan(&w.view, &c, 0);
        let anchor = plan::choose_anchor(c.tip_height(), c.activation).unwrap();
        let notes = scan::spendable(&cache, anchor, &[]);
        let req = transfer::Request::Transfer {
            to: addr(w),
            amount: 4,
            relayer: None,
        };
        transfer::build(
            &c,
            &FixedProofProver,
            &w.spend,
            &params_for(&c),
            &notes,
            req,
        )
        .unwrap()
        .record
    };
    let (a, b) = (pay(&first), pay(&restored));
    assert_eq!(a.nf[0], b.nf[0], "same real note, same nullifier");
    assert_ne!(a.nf[1], b.nf[1], "the dummy nullifier repeats");
}

/// Makes an honest proof and spoils one byte: stands for a faulty build of the prover.
struct SpoilingProver;
impl Prover for SpoilingProver {
    fn vk_id(&self) -> [u8; 32] {
        prover().vk_id()
    }
    fn prove(&self, public: &[Fr; 10], w: &TransferWitness) -> anyhow::Result<[u8; PROOF_LEN]> {
        let mut proof = prover().prove(public, w)?;
        proof[100] ^= 1;
        Ok(proof)
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool {
        prover().verify(public, proof)
    }
}

/// Spec §10, "Own proofs": a record whose proof does not verify never leaves the builder; the same
/// request with the real prover gives a record the chain accepts.
#[test]
fn an_invalid_proof_never_yields_a_record() {
    let issuer = SecretKey::from_slice(&[9u8; 32]).unwrap();
    let mut c = SimChain::new(&issuer, asset());
    c.mine_empty(3);
    let alice = wallet(51, 0);
    let mint = |p: &dyn Prover| {
        let req = transfer::Request::Mint {
            to: addr(&alice),
            amount: 5,
            issuer_key: &issuer,
        };
        transfer::build(&c, p, &alice.spend, &params_for(&c), &[], req)
    };
    let e = mint(&SpoilingProver)
        .err()
        .expect("a record with an invalid proof");
    assert_eq!(e.to_string(), transfer::INVALID_PROOF);
    let ok = mint(&prover()).unwrap().record;
    assert_eq!(c.mine(vec![ok]), vec![Ok(())]);
}
