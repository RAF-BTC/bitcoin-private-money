//! Question 2 of the review: each of the seven values of the conservation equation (C10) is checked
//! to lie in [0, 2^64), one check per value (C2, C6, C9). The suite of `pbit-circuit` has a case for
//! `v_in_0`, `v_out_1` and `v_pub_out` alone; here every value has its own cases.
//!
//! Each negative statement satisfies C10 in the field and breaks nothing but the range of one value,
//! so that it would be accepted if that one check were missing.
use std::collections::{BTreeSet, HashMap};

use ff::{Field, PrimeField};
use pbit_core::Fr;

use crate::circuit::Witness;
use crate::kit::{
    a_pk, craft, f, mock, real_proof, summary, world, Cell, FNote, In, Plan, Trace, ALICE_100,
    ALICE_7,
};

const RANGE_REGION: &str = "8 words range check";

/// Namespace of the range check of each value, as `circuit.rs` names it.
const SLOTS: [&str; 7] = [
    "C2 v_in_0",
    "C2 v_in_1",
    "C6 v_out_0",
    "C6 v_out_1",
    "C6 v_out_2",
    "C9 v_pub_in",
    "C9 v_pub_out",
];

fn max() -> Fr {
    f(u64::MAX)
}

/// 2^64 + 5: the low 64 bits are 5.
fn over() -> Fr {
    Fr::from_u128((1u128 << 64) + 5)
}

/// p - 100.
fn negative() -> Fr {
    -f(100)
}

fn forced(v: Fr, salt: u64) -> FNote {
    FNote {
        owner: a_pk(&world().alice),
        v,
        rho: f(7000 + salt),
        rcm: f(8000 + salt),
    }
}

/// A statement by Alice with value `x` in slot `slot`, balanced in the field by in-range values.
/// `x` is `over()`, `negative()` or `max()`.
fn statement(slot: usize, x: Fr) -> (Witness, [Fr; 10]) {
    let w = world();
    let a = a_pk(&w.alice);
    let (tree, big) = w.forced(&[forced(x, 0), forced(max(), 1)]);
    let (big, other_max) = (big[0].clone(), big[1].clone());
    let alice100 = w.at_in(&tree, ALICE_100);
    let alice7 = w.at_in(&tree, ALICE_7);
    let zero = Fr::ZERO;
    // (inputs, outputs, v_pub_in, v_pub_out)
    let (inputs, outputs, v_pub_in, v_pub_out): ([In; 2], [Fr; 3], Fr, Fr) = match slot {
        0 if x == negative() => ([big, alice100], [zero; 3], zero, zero),
        0 => ([big, In::Dummy], [x - f(6), f(6), zero], zero, zero),
        1 if x == negative() => ([alice100, big], [zero; 3], zero, zero),
        1 => ([alice100, big], [x - f(6), f(106), zero], zero, zero),
        2..=4 => {
            let j = slot - 2;
            let mut outputs = [zero; 3];
            outputs[j] = x;
            if x == negative() {
                // 100 = 200 + (p - 100)
                outputs[(j + 1) % 3] = f(200);
                ([alice100, In::Dummy], outputs, zero, zero)
            } else if x == max() {
                ([In::Dummy, In::Dummy], outputs, max(), zero)
            } else {
                // 7 + (2^64 - 1) = (2^64 + 5) + 1
                outputs[(j + 1) % 3] = f(1);
                ([alice7, In::Dummy], outputs, max(), zero)
            }
        }
        // 7 + 100 + (p - 100) = 7, with input 0 chosen so that C14 holds: 7 + (p - 100) != 0
        5 if x == negative() => ([alice7, alice100], [f(7), zero, zero], x, zero),
        5 => ([In::Dummy, In::Dummy], [x - f(6), f(6), zero], x, zero),
        6 if x == negative() => ([alice100, In::Dummy], [f(200), zero, zero], zero, x),
        6 if x == max() => ([other_max, In::Dummy], [zero; 3], zero, x),
        6 => ([alice7, In::Dummy], [f(1), zero, zero], max(), x),
        _ => unreachable!("seven slots"),
    };
    craft(&Plan {
        sender: &w.alice,
        inputs,
        outputs: [(a, outputs[0]), (a, outputs[1]), (a, outputs[2])],
        v_pub_in,
        v_pub_out,
        anchor: tree.root(),
    })
}

/// Namespaces of the range-check regions that the failures name. A failure anywhere else panics.
fn failing_range_checks(trace: &Trace, failures: &[String]) -> BTreeSet<String> {
    let mut slots = BTreeSet::new();
    for line in failures {
        if line
            .starts_with("Equality constraint not satisfied by cell (Column { column_type: Fixed")
        {
            // the other side of the violated copy: the constant 0 of the last running sum
            continue;
        }
        let index: usize = line
            .split("Region ")
            .nth(1)
            .and_then(|s| s.split(' ').next())
            .and_then(|s| s.parse().ok())
            .unwrap_or_else(|| panic!("failure outside a region: {line}"));
        assert!(
            line.contains(RANGE_REGION),
            "failure outside the range checks: {line}"
        );
        // MockProver counts regions from 0, the tap from 1
        let placed = trace
            .advice
            .iter()
            .find(|p| p.region == index + 1)
            .expect("region");
        assert_eq!(placed.region_name, RANGE_REGION);
        slots.insert(placed.path.clone());
    }
    slots
}

/// 2^64 - 1 is accepted in every slot, and with it in all seven at once both sides of C10 are
/// 3 * (2^64 - 1), far below p.
#[test]
fn the_upper_bound_is_accepted_everywhere() {
    for (slot, name) in SLOTS.iter().enumerate() {
        let (w, public) = statement(slot, max());
        let verdict = mock(&w, &public, &HashMap::new()).1;
        assert!(
            verdict.is_ok(),
            "{}: {:?}",
            name,
            verdict.map_err(|e| summary(&e))
        );
    }
    let world = world();
    let a = a_pk(&world.alice);
    let (tree, notes) = world.forced(&[forced(max(), 2), forced(max(), 3)]);
    let (w, public) = craft(&Plan {
        sender: &world.alice,
        inputs: [notes[0].clone(), notes[1].clone()],
        outputs: [(a, max()); 3],
        v_pub_in: max(),
        v_pub_out: Fr::ZERO,
        anchor: tree.root(),
    });
    assert!(mock(&w, &public, &HashMap::new()).1.is_ok());
}

/// A value just above the range (2^64 + 5) or near the modulus (p - 100), in each slot in turn: the
/// constraint system rejects it, the only constraint that fails is the range check of that value, and
/// the transcript that the real prover writes does not verify under the key of the protocol.
#[test]
fn each_value_has_its_own_range_check() {
    let ctx = pbit_circuit::VerifierContext::new();
    for (kind, x) in [("2^64 + 5", over()), ("p - 100", negative())] {
        for (slot, name) in SLOTS.iter().enumerate() {
            let (w, public) = statement(slot, x);
            let (trace, verdict) = mock(&w, &public, &HashMap::new());
            let failures = summary(&verdict.expect_err("out of range"));
            let slots = failing_range_checks(&trace, &failures);
            assert_eq!(slots, [name.to_string()].into(), "{kind}");
            let proof = real_proof(&w, &public, &HashMap::new());
            assert_eq!(proof.len(), pbit_circuit::PROOF_LEN);
            assert!(
                !pbit_circuit::verify(&ctx, &public, &proof),
                "{kind} in {}",
                name
            );
            println!(
                "{kind} as {}: only its range check fails; real proof rejected",
                name
            );
        }
    }
}

/// The other way to cheat a running sum: keep the last sum at 0, as the strict check requires, and
/// put the excess in a word. Then the only failure is the 8-bit lookup of that word.
#[test]
fn a_word_outside_the_table_fails_the_lookup() {
    for (slot, name) in SLOTS.iter().enumerate() {
        let (w, public) = statement(slot, over());
        let (trace, _) = mock(&w, &public, &HashMap::new());
        // z_1 = ... = z_8 = 0, so the first word is the whole value
        let zeroed: HashMap<Cell, Fr> = trace
            .advice
            .iter()
            .filter(|p| p.path == *name && p.name != "z_0")
            .map(|p| (p.cell, Fr::ZERO))
            .collect();
        assert_eq!(zeroed.len(), 8);
        let (trace, verdict) = mock(&w, &public, &zeroed);
        let failures = summary(&verdict.expect_err("out of range"));
        assert_eq!(failures.len(), 1, "{failures:?}");
        assert!(failures[0].starts_with("Lookup 0"), "{failures:?}");
        assert!(failures[0].ends_with("at offset 0"), "{failures:?}");
        let slots = failing_range_checks(&trace, &failures);
        assert_eq!(slots, [name.to_string()].into());
    }
    // The table ends at 255. The value 256 is in range, with words (0, 1, 0, ...); written as the
    // single word 256 it fails the lookup.
    let world = world();
    let a = a_pk(&world.alice);
    let (w, public) = craft(&Plan {
        sender: &world.alice,
        inputs: [In::Dummy, In::Dummy],
        outputs: [(a, f(256)), (a, f(0)), (a, f(0))],
        v_pub_in: f(256),
        v_pub_out: f(0),
        anchor: world.tree.root(),
    });
    let (trace, verdict) = mock(&w, &public, &HashMap::new());
    assert!(verdict.is_ok());
    let z_1 = trace
        .advice
        .iter()
        .find(|p| p.path == "C6 v_out_0" && p.name == "z_1")
        .expect("second running sum");
    assert_eq!(z_1.value, Fr::ONE);
    let failures = summary(
        &mock(&w, &public, &HashMap::from([(z_1.cell, Fr::ZERO)]))
            .1
            .expect_err("a word of 256"),
    );
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert!(failures[0].starts_with("Lookup 0") && failures[0].ends_with("at offset 0"));
}
