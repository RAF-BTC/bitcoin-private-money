//! Question 7 of the review: `pbit_circuit::verify` on hostile bytes. A panic in a reader is a denial
//! of service, so every call below runs under `catch_unwind` and a panic fails the test.
use std::cell::Cell;
use std::collections::HashMap;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use ff::{Field, PrimeField};
use group::GroupEncoding;
use halo2_proofs::{
    plonk::{verify_proof, SingleVerifier},
    transcript::{Blake2bRead, Challenge255},
};
use pasta_curves::vesta;
use pbit_circuit::{verify, VerifierContext, PROOF_LEN};
use pbit_core::field::FR_MODULUS_LE;
use pbit_core::Fr;
use rayon::prelude::*;

use crate::kit::{honest, keys, real_proof};

struct Fixture {
    ctx: VerifierContext,
    public: [Fr; 10],
    proof: Vec<u8>,
}

fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let (w, public) = honest();
        let proof = real_proof(&w, &public, &HashMap::new());
        let ctx = VerifierContext::new();
        assert_eq!(proof.len(), PROOF_LEN);
        assert!(verify(&ctx, &public, &proof));
        Fixture { ctx, public, proof }
    })
}

/// `verify`, with a panic reported as such.
fn verdict(public: &[Fr; 10], proof: &[u8]) -> Result<bool, String> {
    let ctx = &fixture().ctx;
    catch_unwind(AssertUnwindSafe(|| verify(ctx, public, proof))).map_err(|_| "panic".to_string())
}

/// The proof is 132 elements of 32 bytes, points of Vesta and scalars of F. Each element in turn is
/// replaced by encodings a decoder or the multi-scalar multiplication could mishandle: the identity
/// (zero), all ones, the two field moduli (non-canonical zero), the element with its top bit
/// flipped (for a point: its negation, so the proof holds P and -P of other terms), its neighbour
/// (a repeated point), and the element plus one bit. None verifies and none panics.
///
/// One pair of neighbours is equal in every valid proof: elements 59 and 60, the evaluations of the
/// fixed columns of `q_lookup` and `q_running`, which the circuit enables on the same rows.
#[test]
fn no_substituted_element_verifies_or_panics() {
    let fx = fixture();
    let mut q_le = hex::decode(&<vesta::Base as PrimeField>::MODULUS[2..]).unwrap();
    q_le.reverse();
    let elements = PROOF_LEN / 32;
    assert_eq!(elements * 32, PROOF_LEN);
    let mut tried = 0;
    let mut equal_neighbours = Vec::new();
    for i in 0..elements {
        let at = i * 32..(i + 1) * 32;
        let original: [u8; 32] = fx.proof[at.clone()].try_into().unwrap();
        let neighbour: [u8; 32] = {
            let j = (i + 1) % elements;
            fx.proof[j * 32..(j + 1) * 32].try_into().unwrap()
        };
        let mut negated = original;
        negated[31] ^= 0x80;
        let mut next = original;
        next[0] ^= 0x01;
        let variants: [(&str, [u8; 32]); 7] = [
            ("zero", [0u8; 32]),
            ("ones", [0xff; 32]),
            ("p", FR_MODULUS_LE),
            ("q", q_le.clone().try_into().unwrap()),
            ("top bit flipped", negated),
            ("neighbour", neighbour),
            ("low bit flipped", next),
        ];
        for (name, bytes) in variants {
            if bytes == original {
                equal_neighbours.push(i);
                continue;
            }
            let mut proof = fx.proof.clone();
            proof[at.clone()].copy_from_slice(&bytes);
            assert_eq!(
                verdict(&fx.public, &proof),
                Ok(false),
                "element {i} := {name}"
            );
            tried += 1;
        }
    }
    assert_eq!(equal_neighbours, [59]);
    println!("{tried} substituted proofs: none verifies, none panics");
}

/// The verifier of `halo2_proofs` 0.4.2 merges the terms of its final multi-scalar multiplication by
/// x coordinate and asserts that two points with one x are equal or opposite. The last 25 elements
/// of the proof are the opening argument: one commitment, eleven pairs (L, R), two scalars. Every
/// point of it is replaced in turn by every other one and by its opposite, so that the merge meets
/// repeated and opposite points in a proof that has passed every earlier check.
#[test]
fn repeated_and_opposite_points_in_the_opening_do_not_panic() {
    let fx = fixture();
    let points = PROOF_LEN / 32 - 25..PROOF_LEN / 32 - 2;
    let element = |i: usize| -> [u8; 32] { fx.proof[i * 32..(i + 1) * 32].try_into().unwrap() };
    for i in points.clone() {
        let decoded = Option::<vesta::Affine>::from(vesta::Affine::from_bytes(&element(i)));
        assert!(decoded.is_some(), "element {i} is a point");
    }
    let mut tried = 0;
    for i in points.clone() {
        for k in points.clone().filter(|k| *k != i) {
            let same = element(k);
            let mut opposite = same;
            opposite[31] ^= 0x80;
            for bytes in [same, opposite] {
                let mut proof = fx.proof.clone();
                proof[i * 32..(i + 1) * 32].copy_from_slice(&bytes);
                assert_eq!(
                    verdict(&fx.public, &proof),
                    Ok(false),
                    "element {i} := ±{k}"
                );
                tried += 1;
            }
        }
    }
    println!("{tried} proofs with a repeated or opposite point: none verifies, none panics");
}

/// Public inputs that make the instance commitment degenerate: all zero (the commitment is the
/// point at infinity, which the transcript refuses), all p - 1, and each input alone set to zero.
#[test]
fn degenerate_public_inputs_do_not_panic() {
    let fx = fixture();
    assert_eq!(verdict(&[Fr::ZERO; 10], &fx.proof), Ok(false));
    assert_eq!(verdict(&[-Fr::ONE; 10], &fx.proof), Ok(false));
    for i in 0..10 {
        let mut public = fx.public;
        if public[i] == Fr::ZERO {
            public[i] = Fr::ONE;
        } else {
            public[i] = Fr::ZERO;
        }
        assert_eq!(verdict(&public, &fx.proof), Ok(false), "input {i}");
    }
    assert_eq!(verdict(&fx.public, &fx.proof), Ok(true));
}

/// Lengths around the exact one, and a valid proof inside a longer buffer.
#[test]
fn only_the_exact_length_verifies() {
    let fx = fixture();
    for len in [0, 1, 31, 32, PROOF_LEN - 32, PROOF_LEN - 1] {
        assert_eq!(
            verdict(&fx.public, &fx.proof[..len]),
            Ok(false),
            "{len} bytes"
        );
    }
    for extra in [1usize, 32, PROOF_LEN] {
        let mut longer = fx.proof.clone();
        longer.resize(PROOF_LEN + extra, 0);
        assert_eq!(
            verdict(&fx.public, &longer),
            Ok(false),
            "{extra} more bytes"
        );
    }
}

/// Runs `verify_one` on `n` items from the workers of a rayon pool, as a reader that iterates over
/// records with `par_iter` would. Returns the deepest nesting of calls on one thread, the stack in
/// use at that depth, and the elapsed time.
fn from_rayon_workers(n: usize, verify_one: impl Fn() -> bool + Sync) -> (usize, usize, Duration) {
    thread_local! {
        static DEPTH: Cell<usize> = const { Cell::new(0) };
        static OUTERMOST: Cell<usize> = const { Cell::new(0) };
    }
    let (deepest, stack) = (AtomicUsize::new(0), AtomicUsize::new(0));
    let started = Instant::now();
    let verified = (0..n)
        .into_par_iter()
        .filter(|_| {
            let marker = 0u8;
            let here = &marker as *const u8 as usize;
            let depth = DEPTH.with(|d| {
                d.set(d.get() + 1);
                d.get()
            });
            if depth == 1 {
                OUTERMOST.with(|o| o.set(here));
            }
            deepest.fetch_max(depth, Ordering::Relaxed);
            stack.fetch_max(
                OUTERMOST.with(Cell::get).saturating_sub(here),
                Ordering::Relaxed,
            );
            let ok = verify_one();
            DEPTH.with(|d| d.set(d.get() - 1));
            ok
        })
        .count();
    assert_eq!(verified, n);
    (
        deepest.load(Ordering::Relaxed),
        stack.load(Ordering::Relaxed),
        started.elapsed(),
    )
}

/// A reader may call `verify` from rayon workers: the README says "from several threads" and the
/// suite of `pbit-circuit` does it with 16 proofs. One verification per thread at a time is what
/// spec §8.5.11 asks for, so the calls on one thread must not nest.
///
/// They did at commit `b7c4c69`. While `verify` waited for its one-thread pool with `install`, rayon
/// let the calling worker take the next item, which called `verify` again on the same stack and
/// queued behind the first on the same pool. Measured then with 400 proofs: one worker held most of
/// them, the stack grew by about 1.3 kB per item, and the batch took several times longer than on
/// plain threads; 12,000 items overflowed the 2 MiB stack. `verify` now waits on a plain thread.
#[test]
fn verify_called_from_rayon_workers_does_not_nest() {
    let fx = fixture();
    let (deepest, stack, elapsed) =
        from_rayon_workers(400, || verify(&fx.ctx, &fx.public, &fx.proof));
    println!("pbit_circuit::verify from rayon workers, 400 proofs: deepest nesting {deepest}, {stack} bytes of stack, {elapsed:?}");
    assert_eq!(deepest, 1);
}

/// The same verification with the wait moved off the rayon worker: a scoped plain thread enters the
/// one-thread pool, and the caller blocks in `join`, where rayon gives it nothing else to run.
fn verify_without_nesting(public: &[Fr; 10], proof: &[u8]) -> bool {
    thread_local! {
        static POOL: rayon::ThreadPool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .build()
            .expect("one-thread verification pool");
    }
    let keys = keys();
    let check = || {
        let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof);
        verify_proof(
            &keys.params,
            keys.pk.get_vk(),
            SingleVerifier::new(&keys.params),
            &[&[&public[..]]],
            &mut transcript,
        )
        .is_ok()
    };
    proof.len() == PROOF_LEN
        && POOL.with(|pool| {
            std::thread::scope(|s| s.spawn(|| pool.install(check)).join())
                .expect("verification thread")
        })
}

/// The smallest change that removes the nesting, measured against plain threads on the same batch.
#[test]
fn a_blocking_wait_removes_the_nesting() {
    let fx = fixture();
    let n = 400;
    let (deepest, stack, on_rayon) =
        from_rayon_workers(n, || verify_without_nesting(&fx.public, &fx.proof));
    assert_eq!(deepest, 1);
    let threads = rayon::current_num_threads();
    let next = AtomicUsize::new(0);
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while next.fetch_add(1, Ordering::Relaxed) < n {
                    assert!(verify(&fx.ctx, &fx.public, &fx.proof));
                }
            });
        }
    });
    println!(
        "{n} proofs: blocking wait from rayon workers {on_rayon:?} (nesting {deepest}, {stack} bytes of stack); pbit_circuit::verify from {threads} plain threads {:?}",
        started.elapsed()
    );
}
