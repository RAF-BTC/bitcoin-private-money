//! Questions 4, 5 and 9 of the review: forged assignments that satisfy every constraint but one.
//!
//! The suite of `pbit-circuit` has no mutant for C3 alone and none for the booleanity of the path
//! bits; it accepts no statement with two real inputs and aims no negative case at the second input.
//! Its cases are witnesses that the circuit code assigns honestly, so a constraint that only matters
//! for an assignment the code would never write (a copy, a boolean check) cannot fail in them.
//! Each forgery below is such an assignment: the constraint system of the protocol rejects it, and
//! the single failing constraint is the one under test.
use std::collections::HashMap;

use ff::Field;
use pbit_core::poseidon::{hash, Tag};
use pbit_core::Fr;

use crate::circuit::Witness;
use crate::kit::{
    a_pk, craft, f, mock, real_proof, summary, world, Cell, FNote, In, Placed, Plan, Trace,
    ALICE_100, ALICE_7, BOB_40,
};

/// The cells of `trace` selected by `pick`, with their values.
fn cells(trace: &Trace, pick: impl Fn(&Placed) -> bool) -> HashMap<Cell, Fr> {
    trace
        .advice
        .iter()
        .filter(|p| pick(p))
        .map(|p| (p.cell, p.value))
        .collect()
}

fn the_cell(trace: &Trace, path: &str, name: &str) -> Placed {
    let found: Vec<&Placed> = trace
        .advice
        .iter()
        .filter(|p| p.path == path && p.name == name)
        .collect();
    assert_eq!(found.len(), 1, "{path} / {name}");
    found[0].clone()
}

fn rejected_by_the_protocol_key(w: &Witness, public: &[Fr; 10], replace: &HashMap<Cell, Fr>) {
    let proof = real_proof(w, public, replace);
    assert_eq!(proof.len(), pbit_circuit::PROOF_LEN);
    let ctx = pbit_circuit::VerifierContext::new();
    assert!(!pbit_circuit::verify(&ctx, public, &proof));
}

/// C4, booleanity of the path bit. Alice invents a note of 50 that is in no tree. At the first level
/// she takes the two children (L, R) of a real node and sets
/// sibling = L + R - cm, bit = (L - cm) / (sibling - cm),
/// so that the swap gate returns exactly (L, R); from there the real path leads to the anchor.
/// The bit is not 0 or 1, and that is the only constraint that fails: without the boolean check of
/// `CondSwapChip` this record would create 50 units.
#[test]
fn a_non_boolean_path_bit_is_the_only_thing_between_a_fake_note_and_the_anchor() {
    let w = world();
    let a = a_pk(&w.alice);
    let In::Note(real, path) = w.at(ALICE_100) else {
        unreachable!()
    };
    let fake = FNote {
        owner: a,
        v: f(50),
        rho: f(91),
        rcm: f(92),
    };
    let plan = |input: FNote| Plan {
        sender: &w.alice,
        inputs: [In::Note(input, path.clone()), In::Dummy],
        outputs: [(a, f(50)), (a, f(0)), (a, f(0))],
        v_pub_in: f(0),
        v_pub_out: f(0),
        anchor: w.tree.root(),
    };
    let (forged, public) = craft(&plan(fake.clone()));
    let (as_computed, verdict) = mock(&forged, &public, &HashMap::new());
    assert!(
        summary(&verdict.expect_err("not in the tree"))
            .iter()
            .all(|l| l.contains("'C4 anchor'")),
        "with boolean bits the fake note fails the anchor check and nothing else"
    );

    // the Merkle path as the circuit computes it from the real leaf
    let (from_real_leaf, _) = mock(&craft(&plan(real.clone())).0, &public, &HashMap::new());
    let mut replace = cells(&from_real_leaf, |p| {
        p.path.starts_with("C4 node 0/")
            || (p.path.starts_with("C4 swap 0/") && p.path != "C4 swap 0/0")
            || (p.region_name == "C4 anchor check 0" && p.name == "root")
    });
    let (l, r, cm) = (real.cm(), path.siblings[0], fake.cm());
    assert!(!path.bits[0]);
    let sibling = l + r - cm;
    let bit = (l - cm) * (sibling - cm).invert().unwrap();
    assert!(bit != Fr::ZERO && bit != Fr::ONE);
    let first = "C4 swap 0/0";
    assert_eq!(the_cell(&as_computed, first, "copy a").value, cm);
    replace.insert(the_cell(&as_computed, first, "witness b").cell, sibling);
    replace.insert(the_cell(&as_computed, first, "swap").cell, bit);
    replace.insert(the_cell(&as_computed, first, "a_swapped").cell, l);
    replace.insert(the_cell(&as_computed, first, "b_swapped").cell, r);

    let failures = summary(
        &mock(&forged, &public, &replace)
            .1
            .expect_err("non-boolean bit"),
    );
    println!("forged membership of a note of 50: {failures:?}");
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("swap is bool"), "{failures:?}");
    assert!(failures[0].contains("('swap') at offset 0"), "{failures:?}");
    rejected_by_the_protocol_key(&forged, &public, &replace);
}

/// C3 alone. Alice spends her note of 7 as if it held 1000: every cell that reads `v_in_0` holds
/// 1000, the commitment hash is computed on 1000, and its output cell is replaced by the commitment
/// that is in the tree. Conservation, membership, nullifier and outputs are then all consistent; the
/// only failing constraint is the last round of the hash that C3 uses to open the commitment.
#[test]
fn the_opening_of_the_commitment_is_the_only_thing_between_7_and_1000() {
    let w = world();
    let a = a_pk(&w.alice);
    let (base, public) = craft(&Plan {
        sender: &w.alice,
        inputs: [w.at(ALICE_7), In::Dummy],
        outputs: [(a, f(600)), (a, f(400)), (a, f(0))],
        v_pub_in: f(0),
        v_pub_out: f(0),
        anchor: w.tree.root(),
    });
    let (as_computed, verdict) = mock(&base, &public, &HashMap::new());
    assert_eq!(
        summary(&verdict.expect_err("7 is not 1000")).len(),
        1,
        "the statement breaks C10 and nothing else"
    );

    let mut inflated = base.clone();
    inflated.inputs[0].v = f(1000);
    let (with_1000, _) = mock(&inflated, &public, &HashMap::new());
    let mut replace = cells(&with_1000, |p| {
        p.path.starts_with("C3 cm_in_0 / ")
            || p.path == "C2 v_in_0"
            || (p.region_name == "values + C10" && p.name == "v_in_0")
            || (p.region_name == "C4 anchor check 0" && p.name == "v_in")
            || p.region_name == "C14"
    });
    let output = as_computed
        .advice
        .iter()
        .filter(|p| p.path.starts_with("C3 cm_in_0 / ") && p.name == "round_64 state_0")
        .max_by_key(|p| p.region)
        .expect("output of the commitment hash");
    assert_eq!(output.value, w.note(ALICE_7).cm());
    replace.insert(output.cell, output.value);

    let failures = summary(&mock(&base, &public, &replace).1.expect_err("wrong opening"));
    println!("a note of 7 spent as 1000: {failures:?}");
    assert_eq!(failures.len(), 1);
    assert!(failures[0].contains("'full round'"), "{failures:?}");
    assert!(
        failures[0].contains("('permute state') at offset 35"),
        "{failures:?}"
    );
    rejected_by_the_protocol_key(&base, &public, &replace);
}

/// Lane 1 carries the second input. Two real notes are accepted, by the constraint system and by
/// `prove` and `verify`.
#[test]
fn two_real_inputs_are_accepted() {
    let w = world();
    let (a, b) = (a_pk(&w.alice), a_pk(&w.bob));
    let (witness, public) = craft(&Plan {
        sender: &w.alice,
        inputs: [w.at(ALICE_7), w.at(ALICE_100)],
        outputs: [(b, f(100)), (a, f(6)), (b, f(1))],
        v_pub_in: f(0),
        v_pub_out: f(0),
        anchor: w.tree.root(),
    });
    let verdict = mock(&witness, &public, &HashMap::new()).1;
    assert!(verdict.is_ok(), "{:?}", verdict.map_err(|e| summary(&e)));

    let input = |leaf: usize, v: u64| {
        let In::Note(note, path) = w.at(leaf) else {
            unreachable!()
        };
        pbit_circuit::InputWitness {
            v,
            rho: note.rho,
            rcm: note.rcm,
            path,
        }
    };
    let output = |j: usize, v: u64| pbit_circuit::OutputWitness {
        owner: witness.outputs[j].owner,
        v,
        rcm: witness.outputs[j].rcm,
    };
    let api_witness = pbit_circuit::TransferWitness {
        ask: w.alice.ask,
        nsk: w.alice.nsk,
        asset: crate::kit::asset(),
        inputs: [input(ALICE_7, 7), input(ALICE_100, 100)],
        outputs: [output(0, 100), output(1, 6), output(2, 1)],
    };
    let ctx = pbit_circuit::ProverContext::new();
    let proof = pbit_circuit::prove(&ctx, &public, &api_witness).expect("in the relation");
    assert!(pbit_circuit::verify(ctx.verifier(), &public, &proof));
}

/// The second input, when its value is not zero, must be in the tree and must be the sender's: each
/// case fails at the anchor gate of input 1 and nowhere else.
#[test]
fn the_second_input_is_checked_like_the_first() {
    let w = world();
    let a = a_pk(&w.alice);
    let In::Note(_, path_of_bob40) = w.at(BOB_40) else {
        unreachable!()
    };
    let outside = FNote {
        owner: a,
        v: f(50),
        rho: f(93),
        rcm: f(94),
    };
    let mut wrong_bit = path_of_alice(ALICE_7);
    wrong_bit.bits[5] ^= true;
    let cases: [(&str, In, u64); 3] = [
        (
            "a note of 50 that is not in the tree",
            In::Note(outside, crate::kit::no_path()),
            50,
        ),
        (
            "Bob's note of 40, opened with Alice's keys",
            In::Note(
                FNote {
                    owner: a,
                    ..w.note(BOB_40).clone()
                },
                path_of_bob40,
            ),
            40,
        ),
        (
            "Alice's note of 7 with one path bit flipped",
            In::Note(w.note(ALICE_7).clone(), wrong_bit),
            7,
        ),
    ];
    for (what, second, v) in cases {
        let (witness, public) = craft(&Plan {
            sender: &w.alice,
            inputs: [w.at(ALICE_100), second],
            outputs: [(a, f(100 + v)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            anchor: w.tree.root(),
        });
        let (trace, verdict) = mock(&witness, &public, &HashMap::new());
        let failures = summary(&verdict.expect_err(what));
        assert_eq!(failures.len(), 1, "{what}: {failures:?}");
        assert!(failures[0].contains("'C4 anchor'"), "{what}: {failures:?}");
        let region = trace
            .advice
            .iter()
            .find(|p| p.region_name == "C4 anchor check 1")
            .expect("region")
            .region;
        assert!(
            failures[0].contains(&format!("Region {} ('C4 anchor check 1')", region - 1)),
            "{what}: {failures:?}"
        );
        rejected_by_the_protocol_key(&witness, &public, &HashMap::new());
        println!("second input, {what}: {failures:?}");
    }
}

/// A value that is not zero cannot skip the membership check. The anchor gate multiplies by a copy
/// of `v_in_i`, and it compares the anchor with a copy of the root: with either copy replaced (the
/// flag by 0, the root by the anchor) a note of 50 outside the tree passes the gate, and the only
/// failures left are those two copy constraints.
#[test]
fn the_dummy_exemption_reads_the_value_and_the_root() {
    let w = world();
    let a = a_pk(&w.alice);
    let outside = FNote {
        owner: a,
        v: f(50),
        rho: f(95),
        rcm: f(96),
    };
    for i in 0..2 {
        let (inputs, total) = match i {
            0 => (
                [In::Note(outside.clone(), crate::kit::no_path()), In::Dummy],
                50,
            ),
            _ => (
                [
                    w.at(ALICE_100),
                    In::Note(outside.clone(), crate::kit::no_path()),
                ],
                150,
            ),
        };
        let (witness, public) = craft(&Plan {
            sender: &w.alice,
            inputs,
            outputs: [(a, f(total)), (a, f(0)), (a, f(0))],
            v_pub_in: f(0),
            v_pub_out: f(0),
            anchor: w.tree.root(),
        });
        let (trace, verdict) = mock(&witness, &public, &HashMap::new());
        let failures = summary(&verdict.expect_err("not in the tree"));
        assert!(
            failures.len() == 1 && failures[0].contains("'C4 anchor'"),
            "{failures:?}"
        );
        let gate = format!("C4 anchor check {i}");
        let cell = |name: &str| {
            let found: Vec<&Placed> = trace
                .advice
                .iter()
                .filter(|p| p.region_name == gate && p.name == name)
                .collect();
            assert_eq!(found.len(), 1);
            found[0].cell
        };
        for (name, value) in [("v_in", Fr::ZERO), ("root", w.tree.root())] {
            let replace = HashMap::from([(cell(name), value)]);
            let failures = summary(&mock(&witness, &public, &replace).1.expect_err(name));
            assert!(
                failures
                    .iter()
                    .all(|l| l.starts_with("Equality constraint not satisfied")),
                "input {i}, {name}: {failures:?}"
            );
            assert!(
                failures.iter().any(|l| l.contains(&format!("('{gate}')"))),
                "input {i}, {name}: {failures:?}"
            );
            rejected_by_the_protocol_key(&witness, &public, &replace);
        }
    }
}

fn path_of_alice(leaf: usize) -> pbit_core::merkle::MerklePath {
    let In::Note(_, path) = world().at(leaf) else {
        unreachable!()
    };
    path
}

/// Spec §5 and D2 URGENT 4: with two dummy inputs the circuit does not constrain the anchor, the
/// proof still binds it. The same witness satisfies the constraint system under any anchor; a real
/// proof made for one anchor does not verify under another.
#[test]
fn with_two_dummies_the_anchor_is_free_in_the_circuit_and_bound_by_the_proof() {
    let w = world();
    let a = a_pk(&w.alice);
    let mint = |anchor: Fr| {
        craft(&Plan {
            sender: &w.alice,
            inputs: [In::Dummy, In::Dummy],
            outputs: [(a, f(100)), (a, f(0)), (a, f(0))],
            v_pub_in: f(100),
            v_pub_out: f(0),
            anchor,
        })
    };
    let ctx = pbit_circuit::VerifierContext::new();
    let (witness, public) = mint(w.tree.root());
    let proof = real_proof(&witness, &public, &HashMap::new());
    assert!(pbit_circuit::verify(&ctx, &public, &proof));
    for other in [Fr::ZERO, f(12345), hash(Tag::Mt, &[f(1), f(2)])] {
        let (witness, elsewhere) = mint(other);
        assert!(mock(&witness, &elsewhere, &HashMap::new()).1.is_ok());
        assert!(!pbit_circuit::verify(&ctx, &elsewhere, &proof));
    }
    // one real input is enough to pin the anchor
    let (witness, mut public) = craft(&Plan {
        sender: &w.alice,
        inputs: [In::Dummy, w.at(ALICE_7)],
        outputs: [(a, f(107)), (a, f(0)), (a, f(0))],
        v_pub_in: f(100),
        v_pub_out: f(0),
        anchor: w.tree.root(),
    });
    assert!(mock(&witness, &public, &HashMap::new()).1.is_ok());
    public[0] += Fr::ONE;
    assert!(mock(&witness, &public, &HashMap::new()).1.is_err());
}
