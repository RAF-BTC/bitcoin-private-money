//! Tests of R_transfer v0.1 on the layout of the protocol (two lanes, k = 11): the scenario
//! 100 -> 37/63 -> 12/25 with real proofs, the witness-level acceptance cases (MockProver), the
//! mutation suite (every mutant of `circuit::mutant`), and the rules of V7 on the proof bytes.
use super::*;
use crate::circuit::{Input, Output};
use ff::Field;
use group::{CurveAffine, GroupEncoding};
use halo2_proofs::dev::MockProver;
use pbit_core::field::{fr_from_le_bytes_mod_order, fr_from_sha256_be_253, FR_MODULUS_LE};
use pbit_core::merkle::{Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, SpendingKey};
use rand::{rngs::StdRng, RngCore, SeedableRng};
use rayon::prelude::*;
use std::sync::OnceLock;

/// `vk_id` of the two-lane circuit, as computed by the coordinator from the D2 prototype
/// (`keygen_l::<0, 2>(11)`, decisions/04-halo2-migration.md).
pub(crate) const VK_ID: &str = "7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd";
pub(crate) const VK_TEXT_LEN: usize = 55_992;

/// The shared values below (`prover`, `scenario`, `proofs`) are built on first use with the global
/// rayon pool. Take them on the test thread, never inside a rayon job: a worker that waits for the
/// first use to finish cannot run the work that the initialising thread is waiting for.
pub(crate) fn prover() -> &'static ProverContext {
    static P: OnceLock<ProverContext> = OnceLock::new();
    P.get_or_init(ProverContext::new)
}
fn verifier() -> &'static VerifierContext {
    prover().verifier()
}

fn sk(b: u8) -> SpendingKey {
    SpendingKey::from_seed64(&[b; 64])
}
fn asset() -> Fr {
    asset_from_manifest_id(&[7u8; 36])
}
fn dummy_path() -> MerklePath {
    MerklePath {
        siblings: [Fr::ZERO; DEPTH],
        bits: [false; DEPTH],
    }
}
fn rnd(rng: &mut StdRng) -> Fr {
    let mut b = [0u8; 64];
    rng.fill_bytes(&mut b);
    fr_from_le_bytes_mod_order(&b)
}
fn f(v: u64) -> Fr {
    Fr::from(v)
}

pub(crate) struct Tx {
    pub public: [Fr; 10],
    pub w: TransferWitness,
    pub out_notes: [Note; 3],
}

/// Build a transfer: inputs = Some((note, leaf position)) or None for a dummy; outputs = (owner, v).
#[allow(clippy::too_many_arguments)]
fn build(
    rng: &mut StdRng,
    tree: &Tree,
    from: &SpendingKey,
    inputs: [Option<(Note, u64)>; 2],
    outs: [(Fr, u64); 3],
    v_pub_in: u64,
    v_pub_out: u64,
    tag: &str,
) -> Tx {
    let fvk = from.fvk();
    let a_pk = fvk.a_pk();
    let mut nf = Vec::new();
    let inputs = inputs.map(|i| {
        let (n, path) = match i {
            Some((n, pos)) => (n, tree.path(pos).expect("leaf exists")),
            None => (
                Note {
                    owner: a_pk,
                    v: 0,
                    asset: asset(),
                    rho: rnd(rng),
                    rcm: rnd(rng),
                },
                dummy_path(),
            ),
        };
        nf.push(n.nullifier(&fvk.nk));
        InputWitness {
            v: n.v,
            rho: n.rho,
            rcm: n.rcm,
            path,
        }
    });
    let out_notes: [Note; 3] = std::array::from_fn(|j| {
        let mut rseed = [0u8; 32];
        rng.fill_bytes(&mut rseed);
        Note {
            owner: outs[j].0,
            v: outs[j].1,
            asset: asset(),
            rho: rho_out(&nf[0], &nf[1], j as u8),
            rcm: rcm_from_rseed(&rseed),
        }
    });
    let asset_pub = if v_pub_in + v_pub_out > 0 {
        asset()
    } else {
        Fr::ZERO
    };
    let ext = fr_from_sha256_be_253(&Sha256::digest(format!("PBIT/v0/ext test-only {tag}")).into());
    let public = [
        tree.root(),
        nf[0],
        nf[1],
        out_notes[0].cm(),
        out_notes[1].cm(),
        out_notes[2].cm(),
        f(v_pub_in),
        f(v_pub_out),
        asset_pub,
        ext,
    ];
    let outputs = std::array::from_fn(|j| OutputWitness {
        owner: out_notes[j].owner,
        v: out_notes[j].v,
        rcm: out_notes[j].rcm,
    });
    Tx {
        public,
        w: TransferWitness {
            ask: from.ask,
            nsk: from.nsk,
            asset: asset(),
            inputs,
            outputs,
        },
        out_notes,
    }
}

/// tx0 MINT 100 -> Alice; tx1 Alice 100 -> Bob 37, Alice 63, fee slot 0; tx2 Bob 37 -> Carla 12,
/// Bob 25, fee slot 0. `trees[t]` is the commitment tree before tx t, `trees[3]` the final one.
pub(crate) struct Scenario {
    pub alice: SpendingKey,
    pub bob: SpendingKey,
    pub txs: Vec<Tx>,
    pub trees: [Tree; 4],
    pub alice100: (Note, u64),
    pub alice63: (Note, u64),
}

pub(crate) fn scenario() -> &'static Scenario {
    static S: OnceLock<Scenario> = OnceLock::new();
    S.get_or_init(|| {
        let mut rng = StdRng::seed_from_u64(20261220);
        let (alice, bob, carla) = (sk(1), sk(2), sk(3));
        let (a, b, c) = (alice.fvk().a_pk(), bob.fvk().a_pk(), carla.fvk().a_pk());
        let mut tree = Tree::new();
        let t0_tree = tree.clone();
        let t0 = build(
            &mut rng,
            &tree,
            &alice,
            [None, None],
            [(a, 100), (a, 0), (a, 0)],
            100,
            0,
            "tx0",
        );
        let p0: Vec<u64> = t0.out_notes.iter().map(|n| tree.append(n.cm())).collect();
        let alice100 = (t0.out_notes[0].clone(), p0[0]);
        let t1_tree = tree.clone();
        let t1 = build(
            &mut rng,
            &tree,
            &alice,
            [Some(alice100.clone()), None],
            [(b, 37), (a, 63), (a, 0)],
            0,
            0,
            "tx1",
        );
        let p1: Vec<u64> = t1.out_notes.iter().map(|n| tree.append(n.cm())).collect();
        let alice63 = (t1.out_notes[1].clone(), p1[1]);
        let t2_tree = tree.clone();
        let t2 = build(
            &mut rng,
            &tree,
            &bob,
            [Some((t1.out_notes[0].clone(), p1[0])), None],
            [(c, 12), (b, 25), (b, 0)],
            0,
            0,
            "tx2",
        );
        for n in &t2.out_notes {
            tree.append(n.cm());
        }
        Scenario {
            alice,
            bob,
            txs: vec![t0, t1, t2],
            trees: [t0_tree, t1_tree, t2_tree, tree],
            alice100,
            alice63,
        }
    })
}

/// Real proofs of the three scenario transactions, made through the public `prove`.
pub(crate) fn proofs() -> &'static Vec<([Fr; 10], [u8; PROOF_LEN])> {
    static P: OnceLock<Vec<([Fr; 10], [u8; PROOF_LEN])>> = OnceLock::new();
    P.get_or_init(|| {
        scenario()
            .txs
            .iter()
            .map(|t| {
                (
                    t.public,
                    prove(prover(), &t.public, &t.w).expect("valid witness"),
                )
            })
            .collect()
    })
}

// ------------------------------------------------------------------ public API, real proofs

#[test]
fn verifying_key_is_the_pinned_one() {
    let ctx = verifier();
    let text = vk_pinned_text(ctx);
    assert_eq!(text.len(), VK_TEXT_LEN);
    assert_eq!(hex::encode(vk_id(ctx)), VK_ID);
    assert_eq!(vk_id(ctx), <[u8; 32]>::from(Sha256::digest(text)));
    assert!(text.starts_with("PinnedVerificationKey {"));
    // spec §5: 2^11 rows, 9 advice, 22 fixed and 1 instance column, one lookup, degree 6
    for part in [
        "k: 11,",
        "num_fixed_columns: 22,",
        "num_advice_columns: 9,",
        "num_instance_columns: 1,",
    ] {
        assert!(text.contains(part), "{part}");
    }
    assert_eq!(text.matches("input_expressions").count(), 1, "lookups");
    let mut cs = halo2_proofs::plonk::ConstraintSystem::<Fr>::default();
    <TransferCircuit<{ mutant::NONE }> as halo2_proofs::plonk::Circuit<Fr>>::configure(&mut cs);
    assert_eq!(cs.degree(), 6);
    // derived again from scratch, by a verifier that never builds a proving key
    let again = VerifierContext::new();
    assert_eq!(vk_pinned_text(&again), text);
    assert_eq!(vk_id(&again), vk_id(ctx));
}

#[test]
fn scenario_proves_and_verifies() {
    let s = scenario();
    assert_eq!(
        s.txs[1].w.outputs.iter().map(|o| o.v).collect::<Vec<_>>(),
        vec![37, 63, 0]
    );
    assert_eq!(
        s.txs[2].w.outputs.iter().map(|o| o.v).collect::<Vec<_>>(),
        vec![12, 25, 0]
    );
    for (x, p) in proofs() {
        assert_eq!(p.len(), 4224);
        assert!(verify(verifier(), x, p));
    }
    // a context built without a proving key reaches the same verdicts
    let reader = VerifierContext::new();
    let (x, p) = &proofs()[1];
    assert!(verify(&reader, x, p));
    let mut bad = *x;
    bad[4] += Fr::ONE;
    assert!(!verify(&reader, &bad, p));
}

#[test]
fn each_tampered_public_input_is_rejected() {
    for (x, p) in proofs() {
        for i in 0..10 {
            let mut bad = *x;
            bad[i] += Fr::ONE;
            assert!(!verify(verifier(), &bad, p), "input {i} accepted after +1");
        }
    }
    // a proof under the statement of another transaction
    assert!(!verify(verifier(), &proofs()[0].0, &proofs()[1].1));
    assert!(!verify(verifier(), &proofs()[2].0, &proofs()[1].1));
}

/// The halo2 verifier, called directly as `verify` calls it but without the length rule.
fn halo2_accepts(public: &[Fr; 10], proof: &[u8]) -> bool {
    let ctx = verifier();
    let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof);
    verify_proof(
        &ctx.params,
        &ctx.vk,
        SingleVerifier::new(&ctx.params),
        &[&[&public[..]]],
        &mut transcript,
    )
    .is_ok()
}

/// Spec §6.2, §8.2 V1/V7 (D2 URGENT 1): only exactly 4,224 bytes can verify. `halo2_proofs` alone
/// accepts a valid proof followed by other bytes, so the rule is enforced by `verify`.
#[test]
fn proof_length_must_be_exact() {
    let (x, p) = &proofs()[1];
    assert_eq!(PROOF_LEN, 4224);
    assert!(verify(verifier(), x, p));
    for extra in [1usize, 7, 32, 4224] {
        let mut longer = p.to_vec();
        longer.resize(PROOF_LEN + extra, 0);
        assert!(
            halo2_accepts(x, &longer),
            "halo2_proofs ignores {extra} trailing bytes"
        );
        assert!(!verify(verifier(), x, &longer), "{extra} trailing bytes");
    }
    let mut doubled = p.to_vec();
    doubled.extend_from_slice(p);
    assert!(!verify(verifier(), x, &doubled));
    for cut in [1usize, 31, 32, 64, 2112, 4223, 4224] {
        assert!(!verify(verifier(), x, &p[..PROOF_LEN - cut]), "cut {cut}");
    }
}

#[test]
fn any_flipped_bit_is_rejected() {
    let (x, p) = &proofs()[1];
    let positions = (0..PROOF_LEN).step_by(61).chain([
        31,
        32,
        63,
        PROOF_LEN - 33,
        PROOF_LEN - 32,
        PROOF_LEN - 1,
    ]);
    let flips: Vec<(usize, u8)> = positions
        .flat_map(|pos| [(pos, 0x01), (pos, 0x80)])
        .collect();
    let ctx = verifier();
    let accepted: Vec<(usize, u8)> = flips
        .into_par_iter()
        .filter(|(pos, bit)| {
            let mut bad = *p;
            bad[*pos] ^= bit;
            verify(ctx, x, &bad)
        })
        .collect();
    assert!(accepted.is_empty(), "accepted after a flip: {accepted:?}");
}

/// Spec §8.2 V7: non-canonical point or scalar encodings and the point at infinity are rejected.
/// The proof starts with a commitment (a Vesta point, 32 bytes) and ends with a scalar of F.
#[test]
fn non_canonical_encodings_and_the_identity_are_rejected() {
    let (x, p) = &proofs()[1];
    let add_le = |bytes: &mut [u8], modulus: &[u8; 32]| {
        let mut carry = 0u16;
        for (b, m) in bytes.iter_mut().zip(modulus) {
            let s = *b as u16 + *m as u16 + carry;
            *b = s as u8;
            carry = s >> 8;
        }
        assert_eq!(carry, 0);
    };

    let first: [u8; 32] = p[..32].try_into().unwrap();
    let point = Option::<vesta::Affine>::from(vesta::Affine::from_bytes(&first)).unwrap();
    assert!(!bool::from(point.is_identity()));
    // the same point with x + q in place of x (q = modulus of the Vesta base field); bit 255 is the
    // sign of y
    let mut q_le = hex::decode(&<vesta::Base as ff::PrimeField>::MODULUS[2..]).unwrap();
    q_le.reverse();
    let mut alias = *p;
    let sign = alias[31] & 0x80;
    alias[31] &= 0x7f;
    add_le(&mut alias[..32], &q_le.try_into().unwrap());
    assert_eq!(alias[31] & 0x80, 0);
    alias[31] |= sign;
    assert!(
        !verify(verifier(), x, &alias),
        "point with a non-canonical x"
    );

    let identity = vesta::Affine::identity().to_bytes();
    assert_eq!(identity, [0u8; 32]);
    let mut infinity = *p;
    infinity[..32].copy_from_slice(&identity);
    assert!(!verify(verifier(), x, &infinity), "point at infinity");
    let mut not_a_point = *p;
    not_a_point[..32].fill(0xff);
    assert!(!verify(verifier(), x, &not_a_point));

    let last: [u8; 32] = p[PROOF_LEN - 32..].try_into().unwrap();
    assert!(pbit_core::field::fr_from_le_canonical(&last).is_ok());
    let mut scalar_alias = *p;
    add_le(&mut scalar_alias[PROOF_LEN - 32..], &FR_MODULUS_LE);
    assert!(
        !verify(verifier(), x, &scalar_alias),
        "scalar s encoded as s + p"
    );
    assert!(
        !halo2_accepts(x, &scalar_alias)
            && !halo2_accepts(x, &alias)
            && !halo2_accepts(x, &infinity),
        "the halo2 transcript reader itself refuses these encodings"
    );
}

#[test]
fn arbitrary_bytes_are_rejected_without_panicking() {
    let (x, p) = &proofs()[1];
    let mut rng = StdRng::seed_from_u64(7);
    for _ in 0..32 {
        let mut junk = [0u8; PROOF_LEN];
        rng.fill_bytes(&mut junk);
        assert!(!verify(verifier(), x, &junk));
        // valid points and scalars up to a random offset, then junk
        let keep = (rng.next_u32() as usize) % PROOF_LEN;
        junk[..keep].copy_from_slice(&p[..keep]);
        assert!(!verify(verifier(), x, &junk));
    }
    assert!(!verify(verifier(), x, &[0u8; PROOF_LEN]));
    assert!(!verify(verifier(), x, &[]));
}

/// Spec §8.5.11: one verification occupies one thread, whichever thread calls it.
#[test]
fn verification_runs_on_one_thread_from_any_caller() {
    assert_eq!(on_one_thread(rayon::current_num_threads), 1);
    let (ctx, proofs) = (verifier(), proofs());
    // from plain threads and from workers of the global rayon pool, concurrently
    let handles: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(move || verify(ctx, &proofs[0].0, &proofs[0].1)))
        .collect();
    assert!(handles.into_iter().all(|h| h.join().unwrap()));
    assert!((0..16)
        .into_par_iter()
        .all(|i| verify(ctx, &proofs[i % 3].0, &proofs[i % 3].1)));
}

#[test]
fn contexts_are_shareable_between_threads() {
    fn shareable<T: Send + Sync>() {}
    shareable::<VerifierContext>();
    shareable::<ProverContext>();
}

fn witness_of(t: &Tx) -> TransferWitness {
    TransferWitness {
        ask: t.w.ask,
        nsk: t.w.nsk,
        asset: t.w.asset,
        inputs: std::array::from_fn(|i| InputWitness {
            v: t.w.inputs[i].v,
            rho: t.w.inputs[i].rho,
            rcm: t.w.inputs[i].rcm,
            path: t.w.inputs[i].path.clone(),
        }),
        outputs: std::array::from_fn(|j| OutputWitness {
            owner: t.w.outputs[j].owner,
            v: t.w.outputs[j].v,
            rcm: t.w.outputs[j].rcm,
        }),
    }
}

/// `prove` names the violated constraint and returns no proof.
#[test]
fn prove_refuses_witnesses_outside_the_relation() {
    let s = scenario();
    let t1 = &s.txs[1];
    let refused = |public: [Fr; 10], w: TransferWitness, constraint: &str| {
        let err = prove(prover(), &public, &w)
            .expect_err(constraint)
            .to_string();
        assert!(err.starts_with(constraint), "{constraint}: {err}");
    };
    let mut rng = StdRng::seed_from_u64(1);
    let a = s.alice.fvk().a_pk();

    let mut w = witness_of(t1);
    w.inputs[0].path.bits[3] ^= true;
    refused(t1.public, w, "C4");

    let mut x = t1.public;
    x[1] += Fr::ONE;
    refused(x, witness_of(t1), "C5");

    let mut x = t1.public;
    x[5] += Fr::ONE;
    refused(x, witness_of(t1), "C8");

    let mut x = t1.public;
    x[7] = Fr::from_u128(1u128 << 64);
    refused(x, witness_of(t1), "C9");

    let t = build(
        &mut rng,
        &s.trees[1],
        &s.alice,
        [Some(s.alice100.clone()), None],
        [(a, 38), (a, 63), (a, 0)],
        0,
        0,
        "c10",
    );
    refused(t.public, t.w, "C10");

    let mut t = build(
        &mut rng,
        &s.trees[0],
        &s.alice,
        [None, None],
        [(a, 100), (a, 0), (a, 0)],
        100,
        0,
        "c11",
    );
    t.public[8] = asset_from_manifest_id(&[8u8; 36]);
    refused(t.public, t.w, "C11");

    // F A1: the 63 note as both inputs, 126 out
    let t = build(
        &mut rng,
        &s.trees[2],
        &s.alice,
        [Some(s.alice63.clone()), Some(s.alice63.clone())],
        [(a, 100), (a, 26), (a, 0)],
        0,
        0,
        "c13",
    );
    assert_eq!(t.public[1], t.public[2]);
    refused(t.public, t.w, "C13");

    let t = build(
        &mut rng,
        &s.trees[3],
        &s.alice,
        [None, None],
        [(a, 0), (a, 0), (a, 0)],
        0,
        0,
        "c14",
    );
    refused(t.public, t.w, "C14");
}

/// C12 at the level of the proof (spec §5 Δ12, T32): the validator recomputes `ext_hash` from M, so a
/// change of any field of M, of `vk_id`, of the anchor block hash or of the network makes the proof
/// of the original record invalid.
#[test]
fn a_change_of_m_invalidates_the_proof() {
    use pbit_core::encryption::CT_LEN;
    use pbit_core::record::{Kind, Record, EXPIRY_NONE};
    let s = scenario();
    let t1 = &s.txs[1];
    // the secp256k1 generator, compressed
    let epk: [u8; 33] =
        hex::decode("0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")
            .unwrap()
            .try_into()
            .unwrap();
    let mut record = Record {
        record_version: pbit_core::record::RECORD_VERSION,
        kind: Kind::Transfer,
        vk_index: 0,
        anchor_height: 101,
        expiry_height: EXPIRY_NONE,
        nf: [t1.public[1], t1.public[2]],
        cm: [t1.public[3], t1.public[4], t1.public[5]],
        epk,
        ct: [[0xa0; CT_LEN], [0xa1; CT_LEN], [0xa2; CT_LEN]],
        proof: [0; PROOF_LEN],
        v_pub_in: 0,
        v_pub_out: 0,
        issuer_sig: None,
        dest: vec![],
        memo: vec![],
    };
    let id = vk_id(verifier());
    let (magic, block) = (pbit_core::MAGIC_REGTEST, [0xcd; 32]);
    let statement = |r: &Record, magic: &[u8; 4], id: &[u8; 32], block: &[u8; 32]| {
        r.public_inputs(t1.public[0], asset(), r.ext_hash(magic, id, block))
    };
    let x = statement(&record, &magic, &id, &block);
    record.proof = prove(prover(), &x, &t1.w).unwrap();
    let decoded = Record::decode(&record.encode()).unwrap();
    assert_eq!(decoded.encode().len(), 4696);
    assert!(verify(
        verifier(),
        &statement(&decoded, &magic, &id, &block),
        &decoded.proof
    ));

    type Change = Box<dyn Fn(&mut Record)>;
    let changes: Vec<(&str, Change)> = vec![
        ("ct_0", Box::new(|r| r.ct[0][10] ^= 1)),
        ("ct_2", Box::new(|r| r.ct[2][88] ^= 1)),
        ("epk", Box::new(|r| r.epk[5] ^= 1)),
        ("expiry_height", Box::new(|r| r.expiry_height = 1000)),
        ("anchor_height", Box::new(|r| r.anchor_height += 1)),
        ("memo", Box::new(|r| r.memo = vec![1])),
        ("kind", Box::new(|r| r.kind = Kind::Mint)),
        ("record_version", Box::new(|r| r.record_version = 0)),
    ];
    for (name, change) in changes {
        let mut r = decoded.clone();
        change(&mut r);
        assert!(
            !verify(verifier(), &statement(&r, &magic, &id, &block), &r.proof),
            "{name}"
        );
    }
    let mut other_id = id;
    other_id[0] ^= 1;
    let mut other_block = block;
    other_block[31] ^= 1;
    for (name, x) in [
        ("vk_id", statement(&decoded, &magic, &other_id, &block)),
        (
            "anchor_block_hash",
            statement(&decoded, &magic, &id, &other_block),
        ),
        ("magic", statement(&decoded, &[0; 4], &id, &block)),
    ] {
        assert!(!verify(verifier(), &x, &decoded.proof), "{name}");
    }
}

// ------------------------------------------------------------------ witness-level cases (MockProver)

/// A note whose value is any field element.
#[derive(Clone)]
struct FNote {
    owner: Fr,
    v: Fr,
    rho: Fr,
    rcm: Fr,
}
impl FNote {
    fn cm(&self) -> Fr {
        hash(Tag::Cm, &[self.owner, self.v, asset(), self.rho, self.rcm])
    }
    fn of(n: &Note) -> Self {
        FNote {
            owner: n.owner,
            v: f(n.v),
            rho: n.rho,
            rcm: n.rcm,
        }
    }
}

enum In {
    Dummy,
    /// a note in the tree at the given position
    Owned(FNote, u64),
    /// a note that is not in the tree (path of zeros)
    Outside(FNote),
}

struct Craft<'a> {
    tree: &'a Tree,
    sender: &'a SpendingKey,
    inputs: [In; 2],
    outputs: [(Fr, Fr); 3],
    v_pub_in: Fr,
    v_pub_out: Fr,
    /// None: the asset if a public value is non-zero, else 0
    asset_pub: Option<Fr>,
}

/// Witness and public inputs for arbitrary, possibly invalid, values. The nullifiers and commitments
/// are computed from the notes as written, with the sender's `nk`; `ext_hash` is a fixed value.
fn craft(c: &Craft) -> (Witness, [Fr; 10]) {
    let fvk = c.sender.fvk();
    let mut nf = [Fr::ZERO; 2];
    let inputs: [Input; 2] = std::array::from_fn(|i| {
        let (note, path) = match &c.inputs[i] {
            In::Dummy => (
                FNote {
                    owner: fvk.a_pk(),
                    v: Fr::ZERO,
                    rho: f(1000 + i as u64),
                    rcm: f(2000 + i as u64),
                },
                dummy_path(),
            ),
            In::Owned(n, pos) => (n.clone(), c.tree.path(*pos).expect("leaf exists")),
            In::Outside(n) => (n.clone(), dummy_path()),
        };
        nf[i] = hash(Tag::Nf, &[fvk.nk, note.cm()]);
        Input {
            v: note.v,
            rho: note.rho,
            rcm: note.rcm,
            path_bits: path.bits,
            siblings: path.siblings,
            owner: Some(note.owner),
        }
    });
    let mut cm = [Fr::ZERO; 3];
    let outputs: [Output; 3] = std::array::from_fn(|j| {
        let (owner, v) = c.outputs[j];
        let rcm = f(3000 + j as u64);
        cm[j] = FNote {
            owner,
            v,
            rho: rho_out(&nf[0], &nf[1], j as u8),
            rcm,
        }
        .cm();
        Output {
            owner,
            v,
            rcm,
            rho: None,
        }
    });
    let asset_pub = c
        .asset_pub
        .unwrap_or(if c.v_pub_in + c.v_pub_out != Fr::ZERO {
            asset()
        } else {
            Fr::ZERO
        });
    let public = [
        c.tree.root(),
        nf[0],
        nf[1],
        cm[0],
        cm[1],
        cm[2],
        c.v_pub_in,
        c.v_pub_out,
        asset_pub,
        f(424242),
    ];
    let w = Witness {
        ask: c.sender.ask,
        nsk: c.sender.nsk,
        asset: asset(),
        inputs,
        outputs,
    };
    (w, public)
}

struct Case {
    id: String,
    what: String,
    /// "" if the honest circuit accepts; otherwise a text that its failure report contains
    fails_at: &'static str,
    w: Witness,
    public: [Fr; 10],
}

const RANGE: &str = "words range check";
const INSTANCE: &str = "column_type: Instance";

/// P: accepted. N: one targeted constraint breaks on the honest circuit. I{t}.{i}: transaction t of the
/// scenario with public input i increased by 1.
fn cases() -> Vec<Case> {
    let s = scenario();
    let (a, b) = (s.alice.fvk().a_pk(), s.bob.fvk().a_pk());
    let two_64 = Fr::from_u128(1u128 << 64);
    let alice100 = || In::Owned(FNote::of(&s.alice100.0), s.alice100.1);
    let alice63 = || In::Owned(FNote::of(&s.alice63.0), s.alice63.1);
    let mut v = Vec::new();
    let mut push =
        |id: &str, what: &str, fails_at: &'static str, (w, public): (Witness, [Fr; 10])| {
            v.push(Case {
                id: id.into(),
                what: what.into(),
                fails_at,
                w,
                public,
            })
        };

    for (t, tx) in s.txs.iter().enumerate() {
        push(
            &format!("P{t}"),
            &format!("honest tx{t} of the scenario"),
            "",
            (Witness::from(&tx.w), tx.public),
        );
    }
    push(
        "P3",
        "MINT 2^64-1 -> output 2^64-1 (the upper bound is accepted)",
        "",
        craft(&Craft {
            tree: &s.trees[0],
            sender: &s.alice,
            inputs: [In::Dummy, In::Dummy],
            outputs: [(a, f(u64::MAX)), (a, f(0)), (a, f(0))],
            v_pub_in: f(u64::MAX),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N1",
        "wrap: 100 -> 200 + (p - 100) [C6]",
        RANGE,
        craft(&Craft {
            tree: &s.trees[1],
            sender: &s.alice,
            inputs: [alice100(), In::Dummy],
            outputs: [(b, f(200)), (a, -f(100)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N2",
        "value 2^64: MINT 2^64 -> 2^64 [C6, C9]",
        RANGE,
        craft(&Craft {
            tree: &s.trees[0],
            sender: &s.alice,
            inputs: [In::Dummy, In::Dummy],
            outputs: [(a, two_64), (a, f(0)), (a, f(0))],
            v_pub_in: two_64,
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    {
        // a note of value 2^64 + 5 forced into the tree, split into 2^64 - 1 and 6
        let big = FNote {
            owner: a,
            v: two_64 + f(5),
            rho: f(77),
            rcm: f(78),
        };
        let mut tree = s.trees[3].clone();
        let pos = tree.append(big.cm());
        push(
            "N3",
            "input note of value 2^64 + 5 present in the tree [C2]",
            RANGE,
            craft(&Craft {
                tree: &tree,
                sender: &s.alice,
                inputs: [In::Owned(big, pos), In::Dummy],
                outputs: [(b, f(u64::MAX)), (a, f(6)), (a, f(0))],
                v_pub_in: f(0),
                v_pub_out: f(0),
                asset_pub: None,
            }),
        );
    }
    push(
        "N4",
        "v_pub_out = p - 37, so that 100 -> 137 [C9]",
        RANGE,
        craft(&Craft {
            tree: &s.trees[1],
            sender: &s.alice,
            inputs: [alice100(), In::Dummy],
            outputs: [(b, f(137)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: -f(37),
            asset_pub: Some(asset()),
        }),
    );
    push(
        "N5",
        "nf_0 = nf_1: Alice's 63 note as both inputs -> 126 [C13]",
        "'C13'",
        craft(&Craft {
            tree: &s.trees[2],
            sender: &s.alice,
            inputs: [alice63(), alice63()],
            outputs: [(a, f(126)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N6",
        "vacuous record: two dummies, no public value [C14]",
        "'C14'",
        craft(&Craft {
            tree: &s.trees[3],
            sender: &s.alice,
            inputs: [In::Dummy, In::Dummy],
            outputs: [(a, f(0)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N7",
        "100 -> 38 + 63 [C10]",
        "'C10'",
        craft(&Craft {
            tree: &s.trees[1],
            sender: &s.alice,
            inputs: [alice100(), In::Dummy],
            outputs: [(b, f(38)), (a, f(63)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N8",
        "MINT 100 of the asset, declared as another asset [C11]",
        "'C11'",
        craft(&Craft {
            tree: &s.trees[0],
            sender: &s.alice,
            inputs: [In::Dummy, In::Dummy],
            outputs: [(a, f(100)), (a, f(0)), (a, f(0))],
            v_pub_in: f(100),
            v_pub_out: f(0),
            asset_pub: Some(asset_from_manifest_id(&[8u8; 36])),
        }),
    );
    push(
        "N9",
        "spend a 50 note that is not in the tree [C4]",
        "'C4'",
        craft(&Craft {
            tree: &s.trees[3],
            sender: &s.alice,
            inputs: [
                In::Outside(FNote {
                    owner: a,
                    v: f(50),
                    rho: f(55),
                    rcm: f(56),
                }),
                In::Dummy,
            ],
            outputs: [(a, f(50)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    push(
        "N10",
        "Bob spends Alice's 63 note with Bob's keys [C1, C3 -> C4]",
        "'C4'",
        craft(&Craft {
            tree: &s.trees[2],
            sender: &s.bob,
            inputs: [alice63(), In::Dummy],
            outputs: [(b, f(63)), (b, f(0)), (b, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        }),
    );
    {
        let mut public = s.txs[2].public;
        public[0] = s.trees[1].root();
        push(
            "N11",
            "tx2 with the anchor of a block before Bob's note [C4]",
            "'C4'",
            (Witness::from(&s.txs[2].w), public),
        );
    }
    {
        // 100 -> 37 + 63 with the second output committed under rho_0 instead of rho_1
        let (mut w, mut public) = craft(&Craft {
            tree: &s.trees[1],
            sender: &s.alice,
            inputs: [alice100(), In::Dummy],
            outputs: [(b, f(37)), (a, f(63)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            asset_pub: None,
        });
        let rho_0 = rho_out(&public[1], &public[2], 0);
        w.outputs[1].rho = Some(rho_0);
        public[4] = FNote {
            owner: a,
            v: f(63),
            rho: rho_0,
            rcm: w.outputs[1].rcm,
        }
        .cm();
        push(
            "N12",
            "output 1 committed with rho_0 instead of rho_1 [C7]",
            INSTANCE,
            (w, public),
        );
    }

    // What the circuit itself binds. asset_pub of a TRANSFER is free (C11 multiplies by
    // v_pub_in + v_pub_out = 0; V5 fixes it), ext_hash is only used (C12), and the anchor is free when
    // both inputs are dummies (C4 exempts v = 0; V3 checks it). The proof still binds all ten: see
    // `each_tampered_public_input_is_rejected`.
    const NAMES: [&str; 10] = [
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
    for (t, tx) in s.txs.iter().enumerate() {
        let mint = t == 0;
        for i in 0..10 {
            let fails_at = match i {
                0 if mint => "",
                0 => "'C4'",
                1..=5 => INSTANCE,
                6 | 7 => "'C10'",
                8 if mint => "'C11'",
                _ => "",
            };
            let mut public = tx.public;
            public[i] += Fr::ONE;
            push(
                &format!("I{t}.{i}"),
                &format!("tx{t}: {} + 1", NAMES[i]),
                fails_at,
                (Witness::from(&tx.w), public),
            );
        }
    }
    v
}

/// Ok(()) if every constraint is satisfied, otherwise the first line of each distinct failure.
fn mock<const MUT: u8>(w: &Witness, public: &[Fr; 10]) -> Result<(), String> {
    let circuit = TransferCircuit::<MUT> { w: Some(w.clone()) };
    let prover = MockProver::run(K, &circuit, vec![public.to_vec()]).expect("synthesis");
    prover.verify().map_err(|failures| {
        let mut kinds: Vec<String> = failures
            .iter()
            .map(|f| f.to_string().lines().next().unwrap_or_default().to_string())
            .collect();
        kinds.sort();
        kinds.dedup();
        kinds.join(" | ")
    })
}

/// Calls the const-generic function `f::<MUT>(args)` for a mutant id known at run time.
macro_rules! with_mutant {
    (@arms $m:expr, [$($n:literal)+], $f:ident $args:tt) => {
        match $m {
            $($n => $f::<$n> $args,)+
            other => panic!("unknown mutant {other}"),
        }
    };
    ($m:expr, $f:ident $args:tt) => {
        with_mutant!(@arms $m, [0 1 2 3 4 5 6 7 8 9 10 11 12 13], $f $args)
    };
}

fn mock_mutant(m: u8, c: &Case) -> Result<(), String> {
    with_mutant!(m, mock(&c.w, &c.public))
}

/// The public-API witness with the same values, when every value is below 2^64.
fn as_transfer_witness(w: &Witness) -> Option<TransferWitness> {
    let v_in = [as_u64(&w.inputs[0].v)?, as_u64(&w.inputs[1].v)?];
    let v_out = [
        as_u64(&w.outputs[0].v)?,
        as_u64(&w.outputs[1].v)?,
        as_u64(&w.outputs[2].v)?,
    ];
    Some(TransferWitness {
        ask: w.ask,
        nsk: w.nsk,
        asset: w.asset,
        inputs: std::array::from_fn(|i| InputWitness {
            v: v_in[i],
            rho: w.inputs[i].rho,
            rcm: w.inputs[i].rcm,
            path: MerklePath {
                siblings: w.inputs[i].siblings,
                bits: w.inputs[i].path_bits,
            },
        }),
        outputs: std::array::from_fn(|j| OutputWitness {
            owner: w.outputs[j].owner,
            v: v_out[j],
            rcm: w.outputs[j].rcm,
        }),
    })
}

/// The 46 cases on the circuit of the protocol: every outcome is the expected one, each negative case
/// fails at its targeted constraint, and the native check of `prove` agrees with the circuit on every
/// witness it can represent.
#[test]
fn witness_cases_on_the_honest_circuit() {
    let cases = cases();
    assert_eq!(cases.len(), 46);
    let outcomes: Vec<Result<(), String>> = cases
        .par_iter()
        .map(|c| mock_mutant(mutant::NONE, c))
        .collect();
    let mut unexpected = 0;
    for (c, got) in cases.iter().zip(&outcomes) {
        let ok = match got {
            Ok(()) => c.fails_at.is_empty(),
            Err(report) => !c.fails_at.is_empty() && report.contains(c.fails_at),
        };
        println!(
            "[{}] {:<5} expect {:<6} got {:<6} | {} | {}",
            if ok { "PASS" } else { "FAIL" },
            c.id,
            if c.fails_at.is_empty() {
                "accept"
            } else {
                "reject"
            },
            if got.is_ok() { "accept" } else { "reject" },
            c.what,
            got.as_ref().err().map_or("", |r| r.as_str()),
        );
        unexpected += usize::from(!ok);
        if let Some(w) = as_transfer_witness(&c.w) {
            assert_eq!(
                native_check(&c.public, &w).is_ok(),
                got.is_ok(),
                "{}: native check and circuit disagree",
                c.id
            );
        }
    }
    assert_eq!(unexpected, 0);
}

/// Real-proof attempts for witnesses outside the relation, on the circuit of the protocol: the prover
/// either refuses or returns 4,224 bytes that do not verify.
#[test]
fn invalid_witnesses_yield_no_valid_proof() {
    let cases = cases();
    for id in ["N1", "N5", "N6", "N7"] {
        let c = cases.iter().find(|c| c.id == id).unwrap();
        match create::<{ mutant::NONE }>(prover(), &c.public, c.w.clone()) {
            Err(e) => println!("real proof {id}: the prover refused: {e}"),
            Ok(proof) => {
                let ok = verify(verifier(), &c.public, &proof);
                println!(
                    "real proof {id}: {} bytes produced, verify = {ok}",
                    proof.len()
                );
                assert!(!ok, "{id}: an invalid witness produced a valid proof");
            }
        }
    }
}

// ------------------------------------------------------------------ mutation suite

/// Mutant id, the constraint it removes, and the cases that must detect it: the cases whose outcome on
/// the mutant differs from the outcome on the honest circuit. Mutant 11 has none: without C12 the
/// circuit accepts and rejects exactly the same witnesses (the instance is bound by the transcript,
/// see `mutant_without_c12_still_binds_ext_hash`).
const MUTANTS: [(u8, &str, &[&str]); 13] = [
    (
        mutant::NO_C6_RANGE_OUT,
        "C6 range on v_out removed",
        &["N1"],
    ),
    (mutant::NO_C2_RANGE_IN, "C2 range on v_in removed", &["N3"]),
    (
        mutant::NO_C9_RANGE_PUB,
        "C9 range on v_pub removed",
        &["N4"],
    ),
    (
        mutant::NO_C13_DISTINCT_NF,
        "C13 nf_0 != nf_1 removed",
        &["N5"],
    ),
    (
        mutant::NO_C14_NONVACUITY,
        "C14 non-vacuity removed",
        &["N6"],
    ),
    (
        mutant::NO_C10_CONSERVATION,
        "C10 conservation removed",
        &["N7", "I0.6", "I0.7"],
    ),
    (
        mutant::NO_C11_ASSET,
        "C11 asset reveal removed",
        &["N8", "I0.8"],
    ),
    (
        mutant::NO_C4_ANCHOR,
        "C4 root == anchor removed",
        &["N9", "N11", "I1.0", "I2.0"],
    ),
    (
        mutant::NO_C5_NF_BINDING,
        "C5 nf not bound to the instance",
        &["I0.1", "I0.2", "I1.1", "I1.2", "I2.1", "I2.2"],
    ),
    (
        mutant::NO_C8_CM_BINDING,
        "C8 cm_out not bound to the instance",
        &[
            "N12", "I0.3", "I0.4", "I0.5", "I1.3", "I1.4", "I1.5", "I2.3", "I2.4", "I2.5",
        ],
    ),
    (mutant::NO_C12_EXT_USE, "C12 ext_hash not used", &[]),
    (
        mutant::NO_C1_KEY_OWNER,
        "C1/C3 input owner free (not a_pk)",
        &["N10"],
    ),
    (
        mutant::NO_C7_RHO,
        "C7 output rho free (not H_RHO)",
        &["N12"],
    ),
];

/// Keys of mutant `m`, over the same commitment parameters as `honest`.
fn mutant_prover(m: u8, honest: &VerifierContext) -> ProverContext {
    fn build<const MUT: u8>(params: Params<vesta::Affine>) -> ProverContext {
        ProverContext::build::<MUT>(params)
    }
    with_mutant!(m, build(honest.params.clone()))
}

fn mutant_create(m: u8, ctx: &ProverContext, c: &Case) -> Vec<u8> {
    fn run<const MUT: u8>(ctx: &ProverContext, c: &Case) -> Vec<u8> {
        create::<MUT>(ctx, &c.public, c.w.clone()).expect("the mutant proves")
    }
    with_mutant!(m, run(ctx, c))
}

/// The full mutation suite on the two-lane layout. For every mutant: the 46 MockProver cases, the set
/// of cases that detect it, and for the first of them a real proof: the witness that the honest circuit
/// rejects is provable under the mutant's key, and that proof is void under the key of the protocol.
#[test]
fn every_mutant_is_detected() {
    let cases = cases();
    let honest: Vec<bool> = cases
        .par_iter()
        .map(|c| mock_mutant(mutant::NONE, c).is_ok())
        .collect();
    let killers: Vec<Vec<&str>> = MUTANTS
        .par_iter()
        .map(|(m, _, _)| {
            cases
                .par_iter()
                .zip(&honest)
                .filter(|(c, honest_ok)| mock_mutant(*m, c).is_ok() != **honest_ok)
                .map(|(c, _)| c.id.as_str())
                .collect()
        })
        .collect();
    for ((m, name, expected), killers) in MUTANTS.iter().zip(&killers) {
        if killers.is_empty() {
            println!("mutant {m:>2} ({name}): SURVIVES the MockProver cases");
        } else {
            println!("mutant {m:>2} ({name}): KILLED by {}", killers.join(","));
        }
        assert_eq!(&killers[..], &expected[..], "mutant {m} ({name})");
    }

    let honest = verifier();
    let real: Vec<String> = MUTANTS
        .par_iter()
        .zip(&killers)
        .filter(|(_, killers)| !killers.is_empty())
        .map(|((m, _, _), killers)| {
            let c = cases.iter().find(|c| c.id == killers[0]).unwrap();
            let ctx = mutant_prover(*m, honest);
            assert_ne!(vk_id(ctx.verifier()), vk_id(honest));
            let proof = mutant_create(*m, &ctx, c);
            assert_eq!(proof.len(), PROOF_LEN);
            let under_mutant = verify(ctx.verifier(), &c.public, &proof);
            let under_protocol = verify(honest, &c.public, &proof);
            assert!(under_mutant, "mutant {m}: {} must be provable", c.id);
            assert!(!under_protocol, "mutant {m}: {} under the real key", c.id);
            format!(
                "mutant {m:>2}, witness {}: real proof verifies under the mutant key = {under_mutant}, under the protocol key = {under_protocol}",
                c.id
            )
        })
        .collect();
    for line in real {
        println!("{line}");
    }
}

/// Mutant 11 (C12 removed) with real proofs: the proof of an honest transaction verifies, and it does
/// not verify with `ext_hash + 1`. The public inputs are bound by the Fiat–Shamir transcript even when
/// no constraint mentions them (spec §5, binding assumption).
#[test]
fn mutant_without_c12_still_binds_ext_hash() {
    let m = mutant::NO_C12_EXT_USE;
    let ctx = mutant_prover(m, verifier());
    let tx = &scenario().txs[1];
    let proof = create::<{ mutant::NO_C12_EXT_USE }>(&ctx, &tx.public, Witness::from(&tx.w))
        .expect("the mutant proves");
    assert!(verify(ctx.verifier(), &tx.public, &proof));
    let mut other = tx.public;
    other[9] += Fr::ONE;
    assert!(mock::<{ mutant::NO_C12_EXT_USE }>(&Witness::from(&tx.w), &other).is_ok());
    assert!(!verify(ctx.verifier(), &other, &proof));
    println!(
        "mutant {m} (ext_hash unused): honest verify = true, verify with ext_hash + 1 = false"
    );
}
