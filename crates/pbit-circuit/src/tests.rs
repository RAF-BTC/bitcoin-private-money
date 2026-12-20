//! Tests of R_transfer v0.1 and of the Groth16 wrapper (decisions/02-wave2-plan.md, D deliverable 2).
use super::*;
use crate::circuit::{Bits, Mutation};
use ark_ec::short_weierstrass::Affine;
use ark_ff::{Field, One, PrimeField, UniformRand};
use ark_r1cs_std::{alloc::AllocVar, fields::fp::FpVar, GR1CSVar};
use pbit_core::field::fr_from_sha256_be_253;
use pbit_core::merkle::{Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, SpendingKey};
use rand::Rng;
use std::sync::OnceLock;

pub(crate) fn shared_keys() -> &'static Keys {
    keys()
}
pub(crate) fn shared_proofs() -> &'static Vec<([Fr; 10], [u8; 192])> {
    proofs()
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| setup_insecure_single_party([42u8; 32]))
}
fn sk(b: u8) -> SpendingKey {
    SpendingKey::from_seed64(&[b; 64])
}
fn asset() -> Fr {
    asset_from_manifest_id(&[7u8; 36])
}
fn dummy_path() -> MerklePath {
    MerklePath {
        siblings: [Fr::zero(); DEPTH],
        bits: [false; DEPTH],
    }
}
fn rnd() -> Fr {
    Fr::rand(&mut rand::thread_rng())
}

struct Tx {
    public: [Fr; 10],
    w: TransferWitness,
    out_notes: [Note; 3],
}

/// Build a transfer: inputs = Some((note, leaf position)) or None for a dummy; outputs = (owner, v).
fn build(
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
    let mut iw = Vec::new();
    let mut nf = Vec::new();
    for i in &inputs {
        let (n, path) = match i {
            Some((n, pos)) => (n.clone(), tree.path(*pos).expect("leaf exists")),
            None => (
                Note {
                    owner: a_pk,
                    v: 0,
                    asset: asset(),
                    rho: rnd(),
                    rcm: rnd(),
                },
                dummy_path(),
            ),
        };
        nf.push(n.nullifier(&fvk.nk));
        iw.push(InputWitness {
            v: n.v,
            rho: n.rho,
            rcm: n.rcm,
            path,
        });
    }
    let mut ow = Vec::new();
    let mut notes = Vec::new();
    for (j, (owner, v)) in outs.iter().enumerate() {
        let rcm = rcm_from_rseed(&rand::thread_rng().gen());
        notes.push(Note {
            owner: *owner,
            v: *v,
            asset: asset(),
            rho: rho_out(&nf[0], &nf[1], j as u8),
            rcm,
        });
        ow.push(OutputWitness {
            owner: *owner,
            v: *v,
            rcm,
        });
    }
    let asset_pub = if v_pub_in + v_pub_out > 0 {
        asset()
    } else {
        Fr::zero()
    };
    let ext = fr_from_sha256_be_253(&Sha256::digest(format!("PBIT/v0/ext test-only {tag}")).into());
    let public = [
        tree.root(),
        nf[0],
        nf[1],
        notes[0].cm(),
        notes[1].cm(),
        notes[2].cm(),
        Fr::from(v_pub_in),
        Fr::from(v_pub_out),
        asset_pub,
        ext,
    ];
    let mut it = iw.into_iter();
    let mut ot = ow.into_iter();
    Tx {
        public,
        w: TransferWitness {
            ask: from.ask,
            nsk: from.nsk,
            asset: asset(),
            inputs: [it.next().unwrap(), it.next().unwrap()],
            outputs: [ot.next().unwrap(), ot.next().unwrap(), ot.next().unwrap()],
        },
        out_notes: [notes[0].clone(), notes[1].clone(), notes[2].clone()],
    }
}

fn satisfied(c: TransferCircuit) -> bool {
    let cs = ConstraintSystem::<Fr>::new_ref();
    c.generate_constraints(cs.clone()).unwrap();
    cs.is_satisfied().unwrap()
}

/// Scenario 100 -> 37/63/0 -> 12/25/0 with three key sets; returns (txs, tree, alice's 63 note + position).
fn scenario() -> (Vec<Tx>, Tree, (Note, u64)) {
    let (alice, bob, carla) = (sk(1), sk(2), sk(3));
    let (a, b, c) = (alice.fvk().a_pk(), bob.fvk().a_pk(), carla.fvk().a_pk());
    let mut tree = Tree::new();
    let t0 = build(
        &tree,
        &alice,
        [None, None],
        [(a, 100), (a, 0), (a, 0)],
        100,
        0,
        "tx0",
    );
    let p0: Vec<u64> = t0.out_notes.iter().map(|n| tree.append(n.cm())).collect();
    let t1 = build(
        &tree,
        &alice,
        [Some((t0.out_notes[0].clone(), p0[0])), None],
        [(b, 37), (a, 63), (a, 0)],
        0,
        0,
        "tx1",
    );
    let p1: Vec<u64> = t1.out_notes.iter().map(|n| tree.append(n.cm())).collect();
    let t2 = build(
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
    let a63 = (t1.out_notes[1].clone(), p1[1]);
    (vec![t0, t1, t2], tree, a63)
}

fn proofs() -> &'static Vec<([Fr; 10], [u8; 192])> {
    static P: OnceLock<Vec<([Fr; 10], [u8; 192])>> = OnceLock::new();
    P.get_or_init(|| {
        scenario()
            .0
            .iter()
            .map(|t| {
                (
                    t.public,
                    prove(&keys().pk, &t.public, &t.w).expect("valid witness"),
                )
            })
            .collect()
    })
}

#[test]
fn gadget_matches_native_poseidon() {
    let cases: [(Tag, usize); 8] = [
        (Tag::Ak, 1),
        (Tag::Nk, 1),
        (Tag::Own, 2),
        (Tag::Cm, 5),
        (Tag::Nf, 2),
        (Tag::Rho, 3),
        (Tag::Mt, 2),
        (Tag::Asset, 1),
    ];
    for (tag, n) in cases {
        let xs: Vec<Fr> = (0..n).map(|_| rnd()).collect();
        let cs = ConstraintSystem::<Fr>::new_ref();
        let vars: Vec<FpVar<Fr>> = xs
            .iter()
            .map(|x| FpVar::new_witness(cs.clone(), || Ok(*x)).unwrap())
            .collect();
        let out = gadget::h(&cs, tag, &vars).unwrap();
        assert_eq!(out.value().unwrap(), hash(tag, &xs), "{tag:?}");
        assert!(cs.is_satisfied().unwrap());
    }
}

#[test]
fn scenario_proves_and_verifies() {
    let (txs, _tree, _) = scenario();
    assert_eq!(
        txs[1].w.outputs.iter().map(|o| o.v).collect::<Vec<_>>(),
        vec![37, 63, 0]
    );
    assert_eq!(
        txs[2].w.outputs.iter().map(|o| o.v).collect::<Vec<_>>(),
        vec![12, 25, 0]
    );
    for (x, p) in proofs() {
        assert!(verify(&keys().vk, x, p));
    }
    assert!(batch_verify(&keys().vk, &[1u8; 32], proofs()));
}

#[test]
fn each_tampered_public_input_is_rejected() {
    for (x, p) in proofs() {
        for i in 0..10 {
            let mut bad = *x;
            bad[i] += Fr::one();
            assert!(!verify(&keys().vk, &bad, p), "input {i} accepted after +1");
        }
    }
    // batch with one tampered statement fails; a proof under another statement fails
    let mut items = proofs().clone();
    items[2].0[3] += Fr::one();
    assert!(!batch_verify(&keys().vk, &[1u8; 32], &items));
    assert!(!verify(&keys().vk, &proofs()[0].0, &proofs()[1].1));
    assert!(batch_verify(&keys().vk, &[1u8; 32], &[]));
}

#[test]
fn same_note_twice_is_unsatisfiable_c13() {
    // F A1: Alice spends her 63 note as both inputs and creates 100 + 26
    let (_, tree, (n63, pos)) = scenario();
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let t = build(
        &tree,
        &alice,
        [Some((n63.clone(), pos)), Some((n63, pos))],
        [(a, 100), (a, 26), (a, 0)],
        0,
        0,
        "a1",
    );
    assert_eq!(t.public[1], t.public[2]);
    assert!(prove(&keys().pk, &t.public, &t.w).is_err());
    assert!(
        !satisfied(TransferCircuit::from_witness(&t.public, &t.w)),
        "C13 must reject nf_0 == nf_1"
    );
}

#[test]
fn zero_value_record_is_unsatisfiable_c14() {
    let tree = Tree::new();
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let t = build(
        &tree,
        &alice,
        [None, None],
        [(a, 0), (a, 0), (a, 0)],
        0,
        0,
        "zero",
    );
    assert!(prove(&keys().pk, &t.public, &t.w).is_err());
    assert!(
        !satisfied(TransferCircuit::from_witness(&t.public, &t.w)),
        "C14 must reject a pure-dummy record"
    );
}

/// Wrap attack: from Alice's 100 note, outputs 200 and r - 100 (sum = 100 mod r).
fn wrap_attack(mutation: Mutation) -> (TransferCircuit, bool) {
    let (txs, mut tree, _) = scenario();
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    // a fresh 100 note for Alice, minted in the scenario tree
    let mint = build(
        &tree,
        &alice,
        [None, None],
        [(a, 100), (a, 0), (a, 0)],
        100,
        0,
        "mint2",
    );
    let pos = mint
        .out_notes
        .iter()
        .map(|n| tree.append(n.cm()))
        .next()
        .unwrap();
    let _ = txs;
    let t = build(
        &tree,
        &alice,
        [Some((mint.out_notes[0].clone(), pos)), None],
        [(a, 200), (a, 0), (a, 0)],
        0,
        0,
        "wrap",
    );
    let minus_100 = -Fr::from(100u64);
    let rho1 = rho_out(&t.public[1], &t.public[2], 1);
    let rcm1 = rnd();
    let mut public = t.public;
    public[4] = hash(Tag::Cm, &[a, minus_100, asset(), rho1, rcm1]); // cm of the "r - 100" output
    let mut c = TransferCircuit::from_witness(&public, &t.w);
    c.outputs[1].rcm = rcm1;
    c.mutation = mutation;
    c.outputs[1].v = if mutation == Mutation::None {
        Bits::low64_of(&minus_100) // an honest bit decomposition cannot represent r - 100
    } else {
        let mut b = Bits::from_u64(0);
        b.0[0] = minus_100; // mutant: "bit" 0 carries the whole value, no booleanity
        b
    };
    let ok = satisfied(c.clone());
    (c, ok)
}

#[test]
fn wrap_to_r_minus_100_is_rejected() {
    assert!(!wrap_attack(Mutation::None).1);
}

#[test]
fn mutation_without_output_range_check_is_detected() {
    // FC-FORGE-6: removing the booleanity of the output bits makes the wrap witness satisfiable, so the
    // assertion of `wrap_to_r_minus_100_is_rejected` fails on the mutant: the suite detects the mutation.
    let (c, ok) = wrap_attack(Mutation::NoRangeCheckOutputs);
    assert!(ok, "the mutant must accept the wrap witness");
    // and the forgery is a real Groth16 proof under the mutant's key, rejected under the real key
    let mut blank = TransferCircuit::blank();
    blank.mutation = Mutation::NoRangeCheckOutputs;
    let (mpk, mvk) =
        Groth16::<Bls12_381>::circuit_specific_setup(blank, &mut StdRng::from_seed([9u8; 32]))
            .unwrap();
    let public = c.public;
    let proof = Groth16::<Bls12_381>::prove(&mpk, c, &mut rand::thread_rng()).unwrap();
    let mut bytes = [0u8; 192];
    proof.serialize_compressed(&mut bytes[..]).unwrap();
    assert!(
        verify(&mvk, &public, &bytes),
        "mutant key accepts the inflation proof"
    );
    assert!(!verify(&keys().vk, &public, &bytes), "real key rejects it");
}

fn off_subgroup_g1() -> G1Affine {
    let mut x = ark_bls12_381::Fq::one();
    loop {
        if let Some(p) = Affine::<ark_bls12_381::g1::Config>::get_point_from_x_unchecked(x, true) {
            if !p.is_in_correct_subgroup_assuming_on_curve() {
                return p;
            }
        }
        x += ark_bls12_381::Fq::one();
    }
}

#[test]
fn malformed_proof_points_are_rejected() {
    let (x, p) = proofs()[1];
    let mut ident = p;
    G1Affine::zero()
        .serialize_compressed(&mut ident[..48])
        .unwrap();
    assert!(!verify(&keys().vk, &x, &ident), "A = infinity");
    let mut off = p;
    off_subgroup_g1()
        .serialize_compressed(&mut off[..48])
        .unwrap();
    assert!(
        !verify(&keys().vk, &x, &off),
        "A outside the prime-order subgroup"
    );
    let mut garbage = p;
    garbage[100] ^= 0x55;
    assert!(!verify(&keys().vk, &x, &garbage), "corrupted B");
    assert!(!batch_verify(&keys().vk, &[1u8; 32], &[(x, off)]));
}

#[test]
fn wrong_relation_or_key_is_rejected() {
    // a different (equally insecure) setup of the same circuit: proofs do not transfer
    let other = setup_insecure_single_party([43u8; 32]);
    let (x, p) = proofs()[1];
    assert!(!verify(&other.vk, &x, &p));
    assert_ne!(vk_id(&other.vk), vk_id(&keys().vk));
}

#[test]
fn vk_encoding_and_id() {
    let b = vk_to_bytes(&keys().vk);
    assert_eq!(b.len(), 344 + 48 * 11);
    let vk = vk_from_bytes(&b).unwrap();
    assert_eq!(vk_id(&vk), vk_id(&keys().vk));
    assert_eq!(
        vk_id(&setup_insecure_single_party([42u8; 32]).vk),
        vk_id(&keys().vk),
        "setup is deterministic in the seed"
    );
    assert!(vk_from_bytes(&b[..b.len() - 1]).is_err());
    let mut trailing = b.clone();
    trailing.push(0);
    assert!(vk_from_bytes(&trailing).is_err());
    let mut weak = keys().vk.clone();
    weak.delta_g2 = weak.gamma_g2;
    assert!(
        vk_from_bytes(&vk_to_bytes(&weak)).is_err(),
        "gamma == delta must be refused"
    );
}

#[test]
fn snarkjs_exports_are_well_formed() {
    let v: serde_json::Value = serde_json::from_str(&snarkjs_vk_json(&keys().vk)).unwrap();
    assert_eq!(v["nPublic"], 10);
    assert_eq!(v["IC"].as_array().unwrap().len(), 11);
    let (x, p) = &proofs()[0];
    let pj: serde_json::Value = serde_json::from_str(&snarkjs_proof_json(p)).unwrap();
    assert_eq!(pj["curve"], "bls12381");
    let xs: Vec<String> = serde_json::from_str(&snarkjs_public_json(x)).unwrap();
    assert_eq!(xs[6], "100");
}

#[test]
fn pk_roundtrip() {
    let path = std::env::temp_dir().join(format!("pbit-pk-{}.pk", std::process::id()));
    pk_save(&keys().pk, &path).unwrap();
    let bytes = std::fs::read(&path).unwrap();
    // the file is the canonical compressed form, so the pin is the hash of exactly these bytes
    assert_eq!(
        <[u8; 32]>::from(Sha256::digest(&bytes)),
        pk_sha256(&keys().pk)
    );
    assert_eq!(
        bytes.len(),
        keys().pk.serialized_size(ark_serialize::Compress::Yes)
    );
    let pin = pk_sha256(&keys().pk);
    let pk = pk_load_checked(&path, &pin).unwrap();
    let t = &scenario().0[1];
    let proof = prove(&pk, &t.public, &t.w).unwrap();
    assert!(verify(&keys().vk, &t.public, &proof));
    // wrong pin: refused before deserialization
    let mut bad_pin = pin;
    bad_pin[0] ^= 1;
    let err = pk_load_checked(&path, &bad_pin).unwrap_err().to_string();
    assert!(err.contains("does not match the pin"), "{err}");
    // a file whose hash matches the pin but is not a proving key fails in deserialization
    std::fs::write(&path, b"not a proving key").unwrap();
    let junk_pin: [u8; 32] = Sha256::digest(b"not a proving key").into();
    assert!(pk_load_checked(&path, &junk_pin).is_err());
    // one flipped byte in a real key changes the hash: refused by the pin
    let mut flipped = bytes.clone();
    flipped[1000] ^= 0x01;
    std::fs::write(&path, &flipped).unwrap();
    assert!(pk_load_checked(&path, &pin).is_err());
    std::fs::remove_file(&path).unwrap();
}

#[test]
fn prepared_vk_matches_and_is_reused() {
    let pvk = prepare_vk(&keys().vk);
    for (x, p) in proofs() {
        assert!(verify_prepared(&pvk, x, p));
        let mut bad = *x;
        bad[9] += Fr::one();
        assert!(!verify_prepared(&pvk, &bad, p));
    }
    assert!(batch_verify_prepared(&pvk, &[1u8; 32], proofs()));
    // the cache returns the same prepared key for the same VK
    assert!(Arc::ptr_eq(&prepared(&keys().vk), &prepared(&keys().vk)));
    let other = setup_insecure_single_party([44u8; 32]);
    assert!(!Arc::ptr_eq(&prepared(&keys().vk), &prepared(&other.vk)));
    assert!(!verify(&other.vk, &proofs()[0].0, &proofs()[0].1));
}

#[test]
fn input_bits_field_helpers() {
    assert_eq!(Bits::from_u64(37).value(), Fr::from(37u64));
    assert_eq!(
        Bits::low64_of(&Fr::from(u64::MAX)).value(),
        Fr::from(u64::MAX)
    );
    let r_minus_100 = -Fr::from(100u64);
    assert_ne!(Bits::low64_of(&r_minus_100).value(), r_minus_100);
    let _ = Fr::from(2u64).pow([3u64]);
    let _ = <Fr as PrimeField>::MODULUS;
}

/// FC-FORGE-6, remaining mutants: for each of C4, C11, C13, C14 an attack witness that the real circuit
/// rejects and the mutant (constraint removed) accepts. Each "real circuit rejects" assertion is the test
/// that detects the corresponding mutation.
fn mutant(mut c: TransferCircuit, m: Mutation) -> (bool, bool) {
    let real = satisfied(c.clone());
    c.mutation = m;
    (real, satisfied(c))
}

#[test]
fn mutation_c4_membership_is_detected() {
    // spend a 1000 note that was never created: arbitrary path, root != anchor
    let (_, tree, _) = scenario();
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let fake = Note {
        owner: a,
        v: 1000,
        asset: asset(),
        rho: rnd(),
        rcm: rnd(),
    };
    let mut t = build(
        &tree,
        &alice,
        [None, None],
        [(a, 1000), (a, 0), (a, 0)],
        0,
        0,
        "c4",
    );
    t.w.inputs[0] = InputWitness {
        v: 1000,
        rho: fake.rho,
        rcm: fake.rcm,
        path: dummy_path(),
    };
    let fvk = alice.fvk();
    let nf0 = fake.nullifier(&fvk.nk);
    let nf1 = t.public[2];
    t.public[1] = nf0;
    for j in 0..3 {
        t.public[3 + j] = Note {
            owner: a,
            v: t.w.outputs[j].v,
            asset: asset(),
            rho: rho_out(&nf0, &nf1, j as u8),
            rcm: t.w.outputs[j].rcm,
        }
        .cm();
    }
    assert_eq!(
        mutant(
            TransferCircuit::from_witness(&t.public, &t.w),
            Mutation::NoMembershipC4
        ),
        (false, true)
    );
}

#[test]
fn mutation_c11_asset_reveal_is_detected() {
    // a MINT of 100 that declares asset_pub = H_ASSET(other) while the notes carry `asset()`
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let mut t = build(
        &Tree::new(),
        &alice,
        [None, None],
        [(a, 100), (a, 0), (a, 0)],
        100,
        0,
        "c11",
    );
    t.public[8] = asset_from_manifest_id(&[8u8; 36]);
    assert_eq!(
        mutant(
            TransferCircuit::from_witness(&t.public, &t.w),
            Mutation::NoAssetRevealC11
        ),
        (false, true)
    );
}

#[test]
fn mutation_c13_distinct_nullifiers_is_detected() {
    let (_, tree, (n63, pos)) = scenario();
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let t = build(
        &tree,
        &alice,
        [Some((n63.clone(), pos)), Some((n63, pos))],
        [(a, 100), (a, 26), (a, 0)],
        0,
        0,
        "c13",
    );
    assert_eq!(
        mutant(
            TransferCircuit::from_witness(&t.public, &t.w),
            Mutation::NoDistinctNfC13
        ),
        (false, true)
    );
}

#[test]
fn mutation_c14_non_vacuity_is_detected() {
    let alice = sk(1);
    let a = alice.fvk().a_pk();
    let t = build(
        &Tree::new(),
        &alice,
        [None, None],
        [(a, 0), (a, 0), (a, 0)],
        0,
        0,
        "c14",
    );
    assert_eq!(
        mutant(
            TransferCircuit::from_witness(&t.public, &t.w),
            Mutation::NoNonVacuityC14
        ),
        (false, true)
    );
}

#[test]
fn batch_weights_are_deterministic_and_nonzero() {
    // mod (2^128 - 1) edge cases
    assert_eq!(super::batch_weight_mod_for_test(&[0u8; 32]), 0);
    assert_eq!(super::batch_weight_mod_for_test(&[0xffu8; 32]), 0); // (2^128-1)*2^128 + (2^128-1) = 0
    let mut d = [0u8; 32];
    d[31] = 5;
    assert_eq!(super::batch_weight_mod_for_test(&d), 5);
    let mut d = [0u8; 32];
    d[15] = 1; // 2^128 = 1
    assert_eq!(super::batch_weight_mod_for_test(&d), 1);
    let mut d = [0xffu8; 32];
    d[31] = 0xfe; // hi = m, lo = m - 1 -> 2m - 1 = m - 1
    assert_eq!(super::batch_weight_mod_for_test(&d), u128::MAX - 1);
    let (x, p) = &proofs()[1];
    let id = vk_id(&keys().vk);
    let w = batch_weight(&id, &[1u8; 32], 0, x, p);
    assert!(w >= 1);
    assert_eq!(w, batch_weight(&id, &[1u8; 32], 0, x, p));
    assert_ne!(
        w,
        batch_weight(&id, &[2u8; 32], 0, x, p),
        "txid enters the weight"
    );
    assert_ne!(
        w,
        batch_weight(&id, &[1u8; 32], 1, x, p),
        "index enters the weight"
    );
}

#[test]
fn batch_verdict_is_reproducible() {
    let good = proofs().clone();
    let mut bad = proofs().clone();
    bad[1].0[0] += Fr::one(); // one invalid item (anchor altered)
    for _ in 0..5 {
        assert!(batch_verify(&keys().vk, &[3u8; 32], &good));
        assert!(!batch_verify(&keys().vk, &[3u8; 32], &bad));
    }
    // the invalid item is rejected whatever its position and whatever the carrier txid
    for t in 0..4u8 {
        let mut b = proofs().clone();
        b.rotate_left(t as usize % 3);
        b[0].1[150] ^= 0x01; // corrupt C of the first item
        assert!(!batch_verify(&keys().vk, &[t; 32], &b));
    }
}

#[test]
fn pk_sha256_is_sha256_of_compressed_bytes() {
    let mut b = Vec::new();
    keys().pk.serialize_compressed(&mut b).unwrap();
    assert_eq!(pk_sha256(&keys().pk), <[u8; 32]>::from(Sha256::digest(&b)));
    // layout (APPENDIX-A §6): vk || beta_g1 || delta_g1 || 5 length-prefixed vectors
    let pk = &keys().pk;
    let expect = vk_to_bytes(&pk.vk).len()
        + 48
        + 48
        + (8 + 48 * pk.a_query.len())
        + (8 + 48 * pk.b_g1_query.len())
        + (8 + 96 * pk.b_g2_query.len())
        + (8 + 48 * pk.h_query.len())
        + (8 + 48 * pk.l_query.len());
    assert_eq!(b.len(), expect);
    println!(
        "pk layout: a {} b_g1 {} b_g2 {} h {} l {} total {} sha256 {}",
        pk.a_query.len(),
        pk.b_g1_query.len(),
        pk.b_g2_query.len(),
        pk.h_query.len(),
        pk.l_query.len(),
        b.len(),
        hex::encode(pk_sha256(pk))
    );
}

#[test]
fn verification_runs_on_one_thread_from_any_caller() {
    assert_eq!(on_one_thread(rayon::current_num_threads), 1);
    let (x, p) = proofs()[0];
    // from plain threads and from workers of the global rayon pool, concurrently
    let handles: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(move || verify(&keys().vk, &x, &p)))
        .collect();
    assert!(handles.into_iter().all(|h| h.join().unwrap()));
    use rayon::prelude::*;
    assert!((0..16)
        .into_par_iter()
        .all(|i| batch_verify(&keys().vk, &[i as u8; 32], proofs())));
}

fn tampered_pk(f: impl FnOnce(&mut ProvingKey<Bls12_381>)) -> ProvingKey<Bls12_381> {
    let mut pk = keys().pk.clone();
    f(&mut pk);
    pk
}

#[test]
fn pk_check_accepts_the_honest_key_and_rejects_subversions() {
    pk_check(&keys().pk, &keys().vk).expect("honest PK");
    let g1 = |s: u64| (G1Affine::generator() * Fr::from(s)).into_affine();
    let cases: Vec<(&str, ProvingKey<Bls12_381>)> = vec![
        // F URGENT 24: delta_g1 = 0 and a_query rewritten so that A = ask·G
        (
            "delta_g1 = 0",
            tampered_pk(|pk| pk.delta_g1 = G1Affine::zero()),
        ),
        (
            "delta_g1 scaled",
            tampered_pk(|pk| pk.delta_g1 = (pk.delta_g1 * Fr::from(2u64)).into_affine()),
        ),
        (
            "embedded VK of another setup",
            tampered_pk(|pk| pk.vk = setup_insecure_single_party([45u8; 32]).vk),
        ),
        (
            "one b_g2_query entry",
            tampered_pk(|pk| {
                pk.b_g2_query[100] = (pk.b_g2_query[100] + G2Affine::generator()).into_affine()
            }),
        ),
        (
            "one a_query entry (witness variable)",
            tampered_pk(|pk| pk.a_query[20] = g1(7)),
        ),
        (
            "all of a_query",
            tampered_pk(|pk| pk.a_query.iter_mut().for_each(|a| *a = g1(3))),
        ),
    ];
    for (name, pk) in cases {
        let r = pk_check(&pk, &keys().vk);
        assert!(r.is_err(), "{name} must be rejected");
        println!("pk_check rejects {name}: {}", r.unwrap_err());
    }
}
