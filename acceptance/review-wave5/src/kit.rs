//! Shared tools: a small set of notes in a tree, witnesses with arbitrary field values, and a tap
//! between the floor planner and the proving backend. The tap records every assignment of the
//! protocol circuit and can replace the value of any advice cell, so that a test can present to the
//! constraint system an assignment that the circuit code would never compute.
use std::any::Any as StdAny;
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::Debug;
use std::sync::OnceLock;

use ff::Field;
use halo2_proofs::{
    circuit::{floor_planner::V1, Layouter, Value},
    dev::{MockProver, VerifyFailure},
    plonk::{
        create_proof, keygen_pk, keygen_vk, Advice, Any, Assigned, Assignment, Circuit, Column,
        ConstraintSystem, Error, Fixed, FloorPlanner, Instance, ProvingKey, Selector,
    },
    poly::commitment::Params,
    transcript::{Blake2bWrite, Challenge255},
};
use pasta_curves::vesta;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, SpendingKey};
use pbit_core::poseidon::{hash, Tag};
use pbit_core::Fr;
use rand010::{rand_core::UnwrapErr, rngs::SysRng};
use sha2::{Digest, Sha256};

use crate::circuit::{mutant, Input, Output, TransferCircuit, TransferConfig, Witness, K};

pub fn f(v: u64) -> Fr {
    Fr::from(v)
}

/// Column kind, column index, absolute row.
pub type Cell = (Any, usize, usize);

/// The number that `halo2_proofs` prints first for a column or a selector: its index.
fn index_of(x: &impl Debug) -> usize {
    let text = format!("{x:?}");
    let digits: String = text
        .chars()
        .skip_while(|c| !c.is_ascii_digit())
        .take_while(char::is_ascii_digit)
        .collect();
    digits.parse().expect("an index")
}

fn cell_of<C: halo2_proofs::plonk::ColumnType>(column: &Column<C>, row: usize) -> Cell {
    ((*column.column_type()).into(), index_of(column), row)
}

fn as_fr<F: Field>(x: F) -> Fr {
    *(&x as &dyn StdAny)
        .downcast_ref::<Fr>()
        .expect("the tap runs over the protocol field")
}

fn from_fr<F: Field>(x: Fr) -> F {
    *(&x as &dyn StdAny)
        .downcast_ref::<F>()
        .expect("the tap runs over the protocol field")
}

/// One assigned cell: where it is, what it holds, and how the circuit names it.
#[derive(Clone, Debug)]
pub struct Placed {
    pub cell: Cell,
    pub value: Fr,
    /// Annotation of the assignment, e.g. "v_in_0".
    pub name: String,
    /// Namespaces from the root, joined by " / ", e.g. "C4 node 0/3 / absorb 1 / PoseidonSponge".
    pub path: String,
    /// Name of the region, e.g. "permute state".
    pub region_name: String,
    /// Ordinal of the region in assignment order.
    pub region: usize,
}

#[derive(Default)]
pub struct Trace {
    pub advice: Vec<Placed>,
    pub fixed: Vec<Placed>,
    pub copies: Vec<(Cell, Cell)>,
    /// Selector index, absolute row, ordinal of the region.
    pub selectors: Vec<(usize, usize, usize)>,
}

#[derive(Default)]
struct Tap {
    replace: HashMap<Cell, Fr>,
    trace: Trace,
    path: Vec<String>,
    regions: usize,
    region_name: String,
}

impl Tap {
    fn place(&self, cell: Cell, value: Fr, name: String) -> Placed {
        Placed {
            cell,
            value,
            name,
            path: self.path.join(" / "),
            region_name: self.region_name.clone(),
            region: self.regions,
        }
    }
}

thread_local! {
    static TAP: RefCell<Tap> = RefCell::default();
}

struct Tapped<'a, CS>(&'a mut CS);

impl<F: Field, CS: Assignment<F>> Assignment<F> for Tapped<'_, CS> {
    fn enter_region<NR, N>(&mut self, name_fn: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        let name: String = name_fn().into();
        TAP.with(|t| {
            let mut t = t.borrow_mut();
            t.regions += 1;
            t.region_name = name.clone();
        });
        self.0.enter_region(|| name)
    }

    fn exit_region(&mut self) {
        self.0.exit_region()
    }

    fn enable_selector<A, AR>(
        &mut self,
        annotation: A,
        selector: &Selector,
        row: usize,
    ) -> Result<(), Error>
    where
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        TAP.with(|t| {
            let mut t = t.borrow_mut();
            let region = t.regions;
            t.trace.selectors.push((index_of(selector), row, region));
        });
        self.0.enable_selector(annotation, selector, row)
    }

    fn query_instance(&self, column: Column<Instance>, row: usize) -> Result<Value<F>, Error> {
        self.0.query_instance(column, row)
    }

    fn assign_advice<V, VR, A, AR>(
        &mut self,
        annotation: A,
        column: Column<Advice>,
        row: usize,
        to: V,
    ) -> Result<(), Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let name: String = annotation().into();
        let cell = cell_of(&column, row);
        let mut computed = None;
        let value: Value<Assigned<F>> = to().map(|v| {
            let v: Assigned<F> = v.into();
            computed = Some(as_fr(v.evaluate()));
            v
        });
        let value = TAP.with(|t| {
            let mut t = t.borrow_mut();
            let replaced = t.replace.get(&cell).copied();
            if let Some(v) = replaced.or(computed) {
                let placed = t.place(cell, v, name.clone());
                t.trace.advice.push(placed);
            }
            match replaced {
                Some(v) => Value::known(Assigned::from(from_fr::<F>(v))),
                None => value,
            }
        });
        self.0.assign_advice(|| name, column, row, || value)
    }

    fn assign_fixed<V, VR, A, AR>(
        &mut self,
        annotation: A,
        column: Column<Fixed>,
        row: usize,
        to: V,
    ) -> Result<(), Error>
    where
        V: FnOnce() -> Value<VR>,
        VR: Into<Assigned<F>>,
        A: FnOnce() -> AR,
        AR: Into<String>,
    {
        let name: String = annotation().into();
        let cell = cell_of(&column, row);
        let value: Value<Assigned<F>> = to().map(|v| {
            let v: Assigned<F> = v.into();
            TAP.with(|t| {
                let mut t = t.borrow_mut();
                let placed = t.place(cell, as_fr(v.evaluate()), name.clone());
                t.trace.fixed.push(placed);
            });
            v
        });
        self.0.assign_fixed(|| name, column, row, || value)
    }

    fn copy(
        &mut self,
        left_column: Column<Any>,
        left_row: usize,
        right_column: Column<Any>,
        right_row: usize,
    ) -> Result<(), Error> {
        TAP.with(|t| {
            t.borrow_mut().trace.copies.push((
                cell_of(&left_column, left_row),
                cell_of(&right_column, right_row),
            ))
        });
        self.0.copy(left_column, left_row, right_column, right_row)
    }

    fn fill_from_row(
        &mut self,
        column: Column<Fixed>,
        row: usize,
        to: Value<Assigned<F>>,
    ) -> Result<(), Error> {
        self.0.fill_from_row(column, row, to)
    }

    fn push_namespace<NR, N>(&mut self, name_fn: N)
    where
        NR: Into<String>,
        N: FnOnce() -> NR,
    {
        let name: String = name_fn().into();
        TAP.with(|t| t.borrow_mut().path.push(name.clone()));
        self.0.push_namespace(|| name)
    }

    fn pop_namespace(&mut self, gadget_name: Option<String>) {
        TAP.with(|t| t.borrow_mut().path.pop());
        self.0.pop_namespace(gadget_name)
    }
}

/// The floor planner of the protocol circuit (V1) with the tap in front of the backend.
pub struct TapPlanner;

impl FloorPlanner for TapPlanner {
    fn synthesize<F: Field, CS: Assignment<F>, C: Circuit<F>>(
        cs: &mut CS,
        circuit: &C,
        config: C::Config,
        constants: Vec<Column<Fixed>>,
    ) -> Result<(), Error> {
        V1::synthesize(&mut Tapped(cs), circuit, config, constants)
    }
}

/// The protocol circuit, unchanged except for the tap.
#[derive(Clone, Default)]
pub(crate) struct Protocol(pub TransferCircuit<{ mutant::NONE }>);

impl Circuit<Fr> for Protocol {
    type Config = TransferConfig;
    type FloorPlanner = TapPlanner;

    fn without_witnesses(&self) -> Self {
        Protocol(self.0.without_witnesses())
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> TransferConfig {
        TransferCircuit::<{ mutant::NONE }>::configure(meta)
    }

    fn synthesize(&self, config: TransferConfig, layouter: impl Layouter<Fr>) -> Result<(), Error> {
        self.0.synthesize(config, layouter)
    }
}

fn arm(replace: &HashMap<Cell, Fr>) {
    TAP.with(|t| {
        *t.borrow_mut() = Tap {
            replace: replace.clone(),
            ..Tap::default()
        }
    });
}

fn disarm() -> Trace {
    TAP.with(|t| std::mem::take(&mut *t.borrow_mut()).trace)
}

/// MockProver on the protocol circuit with witness `w`. The advice cells in `replace` hold the given
/// values instead of the ones the circuit computes. Returns what was assigned and the verdict.
pub fn mock(
    w: &Witness,
    public: &[Fr; 10],
    replace: &HashMap<Cell, Fr>,
) -> (Trace, Result<(), Vec<VerifyFailure>>) {
    arm(replace);
    let circuit = Protocol(TransferCircuit { w: Some(w.clone()) });
    let prover = MockProver::run(K, &circuit, vec![public.to_vec()]).expect("synthesis");
    (disarm(), prover.verify())
}

/// First line of each failure, sorted and without repetitions.
pub fn summary(failures: &[VerifyFailure]) -> Vec<String> {
    let mut lines: Vec<String> = failures
        .iter()
        .map(|f| f.to_string().lines().next().unwrap_or_default().to_string())
        .collect();
    lines.sort();
    lines.dedup();
    lines
}

/// Keys of the tapped protocol circuit, derived as `pbit_circuit` derives its own.
pub struct Keys {
    pub params: Params<vesta::Affine>,
    pub pk: ProvingKey<vesta::Affine>,
    pub vk_text: String,
}

/// Build on a test thread, never inside a rayon job (key derivation uses the global pool).
pub fn keys() -> &'static Keys {
    static KEYS: OnceLock<Keys> = OnceLock::new();
    KEYS.get_or_init(|| {
        arm(&HashMap::new());
        let params = Params::new(K);
        let vk = keygen_vk(&params, &Protocol::default()).expect("R_transfer fits 2^K rows");
        let vk_text = format!("{:?}", vk.pinned());
        let pk = keygen_pk(&params, vk, &Protocol::default()).expect("R_transfer fits 2^K rows");
        disarm();
        Keys {
            params,
            pk,
            vk_text,
        }
    })
}

pub fn sha256(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// The transcript that the Halo 2 prover writes for this assignment, valid or not.
pub fn real_proof(w: &Witness, public: &[Fr; 10], replace: &HashMap<Cell, Fr>) -> Vec<u8> {
    let keys = keys();
    arm(replace);
    let mut transcript = Blake2bWrite::<_, vesta::Affine, Challenge255<_>>::init(Vec::new());
    create_proof(
        &keys.params,
        &keys.pk,
        &[Protocol(TransferCircuit { w: Some(w.clone()) })],
        &[&[&public[..]]],
        UnwrapErr(SysRng),
        &mut transcript,
    )
    .expect("the prover runs on any assignment");
    disarm();
    transcript.finalize()
}

/// A note whose value is any field element.
#[derive(Clone, Debug)]
pub struct FNote {
    pub owner: Fr,
    pub v: Fr,
    pub rho: Fr,
    pub rcm: Fr,
}

impl FNote {
    pub fn cm(&self) -> Fr {
        hash(Tag::Cm, &[self.owner, self.v, asset(), self.rho, self.rcm])
    }
}

pub fn asset() -> Fr {
    asset_from_manifest_id(&[7u8; 36])
}

pub fn key(seed: u8) -> SpendingKey {
    SpendingKey::from_seed64(&[seed; 64])
}

pub fn a_pk(sk: &SpendingKey) -> Fr {
    sk.fvk().a_pk()
}

/// A tree with a few notes of two holders. `at(i)` is leaf i with its path.
pub struct World {
    pub alice: SpendingKey,
    pub bob: SpendingKey,
    pub tree: Tree,
    notes: Vec<FNote>,
}

pub const ALICE_100: usize = 0;
pub const BOB_40: usize = 1;
pub const ALICE_7: usize = 2;

impl World {
    pub fn at(&self, leaf: usize) -> In {
        In::Note(
            self.notes[leaf].clone(),
            self.tree.path(leaf as u64).expect("leaf exists"),
        )
    }

    pub fn note(&self, leaf: usize) -> &FNote {
        &self.notes[leaf]
    }

    /// Leaf `leaf` of this world in `tree`, a tree that extends the world's.
    pub fn at_in(&self, tree: &Tree, leaf: usize) -> In {
        In::Note(
            self.notes[leaf].clone(),
            tree.path(leaf as u64).expect("leaf exists"),
        )
    }

    /// The world's tree with `notes` appended, and the inputs that spend them there. For notes that
    /// no honest ledger would hold.
    pub fn forced(&self, notes: &[FNote]) -> (Tree, Vec<In>) {
        let mut tree = self.tree.clone();
        let positions: Vec<u64> = notes.iter().map(|n| tree.append(n.cm())).collect();
        let inputs = notes
            .iter()
            .zip(positions)
            .map(|(n, at)| In::Note(n.clone(), tree.path(at).expect("leaf exists")))
            .collect();
        (tree, inputs)
    }
}

pub fn world() -> &'static World {
    static WORLD: OnceLock<World> = OnceLock::new();
    WORLD.get_or_init(|| {
        let (alice, bob) = (key(1), key(2));
        let held = |owner: &SpendingKey, v: u64, salt: u64| FNote {
            owner: a_pk(owner),
            v: f(v),
            rho: f(500 + salt),
            rcm: f(600 + salt),
        };
        let notes = vec![
            held(&alice, 100, 0),
            held(&bob, 40, 1),
            held(&alice, 7, 2),
            held(&bob, 1, 3),
            held(&alice, 0, 4),
        ];
        let mut tree = Tree::new();
        for n in &notes {
            tree.append(n.cm());
        }
        World {
            alice,
            bob,
            tree,
            notes,
        }
    })
}

#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
pub enum In {
    Dummy,
    Note(FNote, MerklePath),
}

pub struct Plan<'a> {
    pub sender: &'a SpendingKey,
    pub inputs: [In; 2],
    /// (owner, value)
    pub outputs: [(Fr, Fr); 3],
    pub v_pub_in: Fr,
    pub v_pub_out: Fr,
    pub anchor: Fr,
}

pub fn no_path() -> MerklePath {
    MerklePath {
        siblings: [Fr::ZERO; DEPTH],
        bits: [false; DEPTH],
    }
}

/// Witness and statement for the plan as written, valid or not: nullifiers and commitments are
/// computed natively from the notes with the sender's keys, `asset_pub` is the asset when a public
/// value is non-zero and 0 otherwise.
pub fn craft(p: &Plan) -> (Witness, [Fr; 10]) {
    let fvk = p.sender.fvk();
    let mut nf = [Fr::ZERO; 2];
    let inputs: [Input; 2] = std::array::from_fn(|i| {
        let (note, path) = match &p.inputs[i] {
            In::Dummy => (
                FNote {
                    owner: fvk.a_pk(),
                    v: Fr::ZERO,
                    rho: f(1000 + i as u64),
                    rcm: f(2000 + i as u64),
                },
                no_path(),
            ),
            In::Note(note, path) => (note.clone(), path.clone()),
        };
        nf[i] = hash(Tag::Nf, &[fvk.nk, note.cm()]);
        Input {
            v: note.v,
            rho: note.rho,
            rcm: note.rcm,
            path_bits: path.bits,
            siblings: path.siblings,
            owner: None,
        }
    });
    let mut cm = [Fr::ZERO; 3];
    let outputs: [Output; 3] = std::array::from_fn(|j| {
        let (owner, v) = p.outputs[j];
        let rcm = f(3000 + j as u64);
        cm[j] = FNote {
            owner,
            v,
            rho: hash(Tag::Rho, &[nf[0], nf[1], f(j as u64)]),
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
    let asset_pub = if p.v_pub_in + p.v_pub_out != Fr::ZERO {
        asset()
    } else {
        Fr::ZERO
    };
    let public = [
        p.anchor,
        nf[0],
        nf[1],
        cm[0],
        cm[1],
        cm[2],
        p.v_pub_in,
        p.v_pub_out,
        asset_pub,
        f(424242),
    ];
    let w = Witness {
        ask: p.sender.ask,
        nsk: p.sender.nsk,
        asset: asset(),
        inputs,
        outputs,
    };
    (w, public)
}

/// Alice pays 37 of her 100 note to Bob and keeps 63: a statement in the relation.
pub fn honest() -> (Witness, [Fr; 10]) {
    let w = world();
    let (a, b) = (a_pk(&w.alice), a_pk(&w.bob));
    craft(&Plan {
        sender: &w.alice,
        inputs: [w.at(ALICE_100), In::Dummy],
        outputs: [(b, f(37)), (a, f(63)), (a, f(0))],
        v_pub_in: f(0),
        v_pub_out: f(0),
        anchor: w.tree.root(),
    })
}
