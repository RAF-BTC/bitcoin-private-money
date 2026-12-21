//! Where the constraints are (questions 1 and 3 of the review): which selector is enabled on which row
//! of which region, which cells are tied by copy constraints, and whether any assigned advice cell can
//! change alone without a constraint noticing.
//!
//! Selector indices follow the order of `configure` in `circuit.rs`:
//! lane 0: 0 `s_full`, 1 `s_partial`, 2 `s_pad_and_add`, 3 `q_swap`;
//! lane 1: 4 `s_full`, 5 `s_partial`, 6 `s_pad_and_add`, 7 `q_swap`;
//! range check: 8 `q_lookup`, 9 `q_running`, 10 `q_bitshift` (never used);
//! 11 C10, 12 C11, 13 C4 anchor, 14 C13, 15 C14, 16 C12.
//! Advice columns 0..=4 are lane 0 (4 is also the range-check column), 5..=8 are lane 1.
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use ff::Field;
use halo2_proofs::plonk::Any;
use pbit_core::merkle::DEPTH;
use pbit_core::Fr;

use crate::kit::{f, honest, keys, mock, sha256, summary, Cell, Placed, Trace};

/// `vk_id` of R_transfer v0.1 as published in `crates/pbit-circuit/README.md`.
const VK_ID: &str = "7bea8ccc21fe7b59706ea0c83305ee51c45e85234d1a472af62660332f2f37dd";

#[test]
fn the_included_circuit_is_the_protocol_circuit() {
    let ours = sha256(keys().vk_text.as_bytes());
    let ctx = pbit_circuit::VerifierContext::new();
    assert_eq!(ours, pbit_circuit::vk_id(&ctx));
    assert_eq!(hex::encode(ours), VK_ID);
    assert_eq!(keys().vk_text, pbit_circuit::vk_pinned_text(&ctx));
}

struct Region {
    path: String,
    name: String,
    start: usize,
    rows: usize,
    columns: BTreeSet<usize>,
    /// (selector, offset in the region)
    selectors: BTreeSet<(usize, usize)>,
}

fn regions(trace: &Trace) -> BTreeMap<usize, Region> {
    let mut span: BTreeMap<usize, (usize, usize)> = BTreeMap::new();
    for p in &trace.advice {
        let s = span.entry(p.region).or_insert((p.cell.2, p.cell.2));
        *s = (s.0.min(p.cell.2), s.1.max(p.cell.2));
    }
    let mut out: BTreeMap<usize, Region> = BTreeMap::new();
    for p in &trace.advice {
        let (start, end) = span[&p.region];
        out.entry(p.region)
            .or_insert_with(|| Region {
                path: p.path.clone(),
                name: p.region_name.clone(),
                start,
                rows: end - start + 1,
                columns: BTreeSet::new(),
                selectors: BTreeSet::new(),
            })
            .columns
            .insert(p.cell.1);
    }
    for (selector, row, region) in &trace.selectors {
        let r = out
            .get_mut(region)
            .expect("selectors lie in regions with advice cells");
        r.selectors.insert((*selector, row - r.start));
    }
    out
}

/// Lane of a hash or swap, from the first namespace of its path.
fn lane(path: &str) -> usize {
    let first = path.split(" / ").next().unwrap_or_default();
    let last_index = |s: &str| {
        s.chars()
            .last()
            .and_then(|c| c.to_digit(10))
            .expect("index") as usize
    };
    if first.starts_with("C1 ") {
        0
    } else if let Some(rest) = first
        .strip_prefix("C4 node ")
        .or(first.strip_prefix("C4 swap "))
    {
        rest.split('/')
            .next()
            .and_then(|i| i.parse().ok())
            .expect("input index")
    } else if first.starts_with("C3 ") || first.starts_with("C5 ") {
        last_index(first)
    } else if first.starts_with("C7 ") || first.starts_with("C8 ") {
        last_index(first).min(1)
    } else {
        panic!("no lane for {path}")
    }
}

fn set<const N: usize>(items: [usize; N]) -> BTreeSet<usize> {
    items.into_iter().collect()
}

/// Every region has exactly the selectors its gates need, on exactly the rows where they must hold,
/// and lies in the columns of its lane.
#[test]
fn every_gate_is_enabled_on_the_rows_where_it_must_hold() {
    let (w, public) = honest();
    let (trace, verdict) = mock(&w, &public, &HashMap::new());
    assert!(verdict.is_ok());
    let mut seen: BTreeMap<String, usize> = BTreeMap::new();
    for r in regions(&trace).values() {
        let kind = r.name.split(" for domain").next().unwrap().to_string();
        let (selectors, columns, rows): (BTreeSet<(usize, usize)>, BTreeSet<usize>, usize) =
            match kind.as_str() {
                "permute state" => {
                    let base = 4 * lane(&r.path);
                    let full = (0..4).chain(32..36).map(|o| (base, o));
                    let partial = (4..32).map(|o| (base + 1, o));
                    let state = 5 * lane(&r.path);
                    (
                        full.chain(partial).collect(),
                        (state..state + 4).collect(),
                        37,
                    )
                }
                "add input" => {
                    let state = 5 * lane(&r.path);
                    (
                        [(4 * lane(&r.path) + 2, 1)].into(),
                        (state..state + 3).collect(),
                        3,
                    )
                }
                "initial state" => {
                    let state = 5 * lane(&r.path);
                    (BTreeSet::new(), (state..state + 3).collect(), 1)
                }
                "swap" => match lane(&r.path) {
                    0 => ([(3, 0)].into(), set([0, 1, 2, 3, 4]), 1),
                    _ => ([(7, 0)].into(), set([4, 5, 6, 7, 8]), 1),
                },
                "8 words range check" => {
                    ((0..8).flat_map(|o| [(8, o), (9, o)]).collect(), set([4]), 9)
                }
                "values + C10" => ([(11, 0)].into(), set([0, 1, 2, 3, 4]), 2),
                "C11" => ([(12, 0)].into(), set([0, 1, 2, 3]), 1),
                "C4 anchor check 0" | "C4 anchor check 1" => ([(13, 0)].into(), set([0, 1, 2]), 1),
                "C13" => ([(14, 0)].into(), set([0, 1, 2]), 1),
                "C14" => ([(15, 0)].into(), set([0, 1, 2]), 1),
                "C12" => ([(16, 0)].into(), set([0, 1]), 1),
                "private witnesses" => (BTreeSet::new(), set([0, 1, 2, 3, 4]), 3),
                "output indices" => (BTreeSet::new(), set([0, 1, 2]), 1),
                other => panic!("unexpected region {other}"),
            };
        assert_eq!(
            r.selectors, selectors,
            "selectors of {} | {}",
            r.path, r.name
        );
        assert_eq!(r.columns, columns, "columns of {} | {}", r.path, r.name);
        assert_eq!(r.rows, rows, "rows of {} | {}", r.path, r.name);
        *seen.entry(kind).or_default() += 1;
    }
    // Lane 0: 3 key hashes, cm_in_0 (3 permutations), nf_0, 32 nodes, rho_0 (2), cm_out_0 (3): 44.
    // Lane 1: cm_in_1, nf_1, 32 nodes, rho_1, rho_2, cm_out_1, cm_out_2: 46.
    let expected: BTreeMap<String, usize> = [
        ("permute state", 90),
        ("add input", 90),
        ("initial state", 3 + 2 * (2 + DEPTH) + 2 * 3),
        ("swap", 2 * DEPTH),
        ("8 words range check", 7),
        ("values + C10", 1),
        ("private witnesses", 1),
        ("C4 anchor check 0", 1),
        ("C4 anchor check 1", 1),
        ("C13", 1),
        ("output indices", 1),
        ("C11", 1),
        ("C14", 1),
        ("C12", 1),
    ]
    .into_iter()
    .map(|(k, n)| (k.to_string(), n))
    .collect();
    assert_eq!(seen, expected);
    let mut census: BTreeMap<usize, usize> = BTreeMap::new();
    for (selector, _, _) in &trace.selectors {
        *census.entry(*selector).or_default() += 1;
    }
    println!("selector -> rows enabled: {census:?}");
    assert!(
        !census.contains_key(&10),
        "the short range check is never used"
    );
}

struct Wiring {
    trace: Trace,
    parent: HashMap<Cell, Cell>,
    fixed: HashMap<Cell, Fr>,
}

impl Wiring {
    fn new(trace: Trace) -> Self {
        let fixed = trace.fixed.iter().map(|p| (p.cell, p.value)).collect();
        let mut wiring = Wiring {
            trace,
            parent: HashMap::new(),
            fixed,
        };
        for (a, b) in wiring.trace.copies.clone() {
            let (a, b) = (wiring.root(a), wiring.root(b));
            if a != b {
                wiring.parent.insert(a, b);
            }
        }
        wiring
    }

    fn root(&self, mut cell: Cell) -> Cell {
        while let Some(next) = self.parent.get(&cell) {
            cell = *next;
        }
        cell
    }

    fn class(&self, cell: Cell) -> BTreeSet<(String, usize, usize)> {
        let root = self.root(cell);
        let members = self
            .trace
            .copies
            .iter()
            .flat_map(|(a, b)| [*a, *b])
            .chain([cell])
            .filter(|c| self.root(*c) == root);
        members.map(|c| (format!("{:?}", c.0), c.1, c.2)).collect()
    }

    fn find(&self, what: &str, pick: impl Fn(&Placed) -> bool) -> Vec<&Placed> {
        let mut found: Vec<&Placed> = self.trace.advice.iter().filter(|p| pick(p)).collect();
        assert!(!found.is_empty(), "no cell for {what}");
        found.sort_by_key(|p| p.region);
        found
    }

    /// The only cell called `name` in the top-level region `region`.
    fn top(&self, region: &str, name: &str) -> Cell {
        let found = self.find(name, |p| {
            p.path.is_empty() && p.region_name == region && p.name == name
        });
        assert_eq!(found.len(), 1, "{region} / {name}");
        found[0].cell
    }

    /// Message word `index` of the hash under namespace `ns`.
    fn hash_in(&self, ns: &str, index: usize) -> Cell {
        let name = format!("load input_{}", index % 2);
        let prefix = format!("{ns} / ");
        let found = self.find(ns, |p| {
            p.path.starts_with(&prefix) && p.region_name.starts_with("add input") && p.name == name
        });
        found[index / 2].cell
    }

    /// Output of the hash under namespace `ns`: state[0] after its last permutation.
    fn hash_out(&self, ns: &str) -> Cell {
        let prefix = format!("{ns} / ");
        let found = self.find(ns, |p| {
            p.path.starts_with(&prefix)
                && p.region_name == "permute state"
                && p.name == "round_64 state_0"
        });
        found.last().expect("a permutation").cell
    }

    /// Cell `name` of the only region under namespace `ns`.
    fn under(&self, ns: &str, name: &str) -> Cell {
        let found = self.find(ns, |p| p.path == ns && p.name == name);
        assert_eq!(found.len(), 1, "{ns} / {name}");
        found[0].cell
    }

    /// `cells` are one equality class and nothing else is in it.
    fn tied(&self, what: &str, cells: &[Cell]) {
        let expected: BTreeSet<(String, usize, usize)> = cells
            .iter()
            .map(|c| (format!("{:?}", c.0), c.1, c.2))
            .collect();
        assert_eq!(self.class(cells[0]), expected, "equality class of {what}");
    }

    /// The equality class of `cell` has `size` cells, one of which is fixed and holds `value`.
    fn constant(&self, what: &str, cell: Cell, value: Fr, size: usize) {
        let class = self.class(cell);
        assert_eq!(class.len(), size, "{what}: {class:?}");
        let fixed: Vec<Cell> = self
            .fixed
            .keys()
            .filter(|c| self.root(**c) == self.root(cell))
            .copied()
            .collect();
        assert_eq!(fixed.len(), 1, "{what}");
        assert_eq!(self.fixed[&fixed[0]], value, "{what}");
    }
}

fn instance(row: usize) -> Cell {
    (Any::Instance, 0, row)
}

/// The copy constraints are exactly those of the relation: each public input reaches the cells that
/// spec §5 names for it, each hash takes its inputs from the right sources in the right order, and
/// every constant is fixed.
#[test]
fn copy_constraints_wire_the_relation() {
    let (w, public) = honest();
    let (trace, verdict) = mock(&w, &public, &HashMap::new());
    assert!(verdict.is_ok());
    let mut unique = BTreeSet::new();
    for p in &trace.advice {
        assert!(unique.insert(p.cell), "{:?} is assigned twice", p.cell);
    }
    let g = Wiring::new(trace);
    let value = |name: &str| g.top("values + C10", name);
    let private = |i: usize| g.top("private witnesses", &format!("w{i}"));
    let (ask, nsk, asset) = (private(0), private(1), private(2));
    let (rho_in, rcm_in) = ([private(3), private(5)], [private(4), private(6)]);
    let owner_out = [private(7), private(9), private(11)];
    let rcm_out = [private(8), private(10), private(12)];
    let (ak, nk, a_pk) = (
        g.hash_out("C1 ak"),
        g.hash_out("C1 nk"),
        g.hash_out("C1 a_pk"),
    );
    let cm_in = [g.hash_out("C3 cm_in_0"), g.hash_out("C3 cm_in_1")];
    let nf = [g.hash_out("C5 nf_0"), g.hash_out("C5 nf_1")];

    // C1
    g.tied("ask", &[ask, g.hash_in("C1 ak", 0)]);
    g.tied("nsk", &[nsk, g.hash_in("C1 nk", 0)]);
    g.tied("ak", &[ak, g.hash_in("C1 a_pk", 0)]);
    g.tied(
        "nk",
        &[
            nk,
            g.hash_in("C1 a_pk", 1),
            g.hash_in("C5 nf_0", 0),
            g.hash_in("C5 nf_1", 0),
        ],
    );
    // C3: the owner of both inputs is a_pk; C8: one asset for the five notes; C11
    g.tied(
        "a_pk",
        &[a_pk, g.hash_in("C3 cm_in_0", 0), g.hash_in("C3 cm_in_1", 0)],
    );
    g.tied(
        "asset",
        &[
            asset,
            g.hash_in("C3 cm_in_0", 2),
            g.hash_in("C3 cm_in_1", 2),
            g.hash_in("C8 cm_out_0", 2),
            g.hash_in("C8 cm_out_1", 2),
            g.hash_in("C8 cm_out_2", 2),
            g.top("C11", "asset"),
        ],
    );
    for i in 0..2 {
        let cm_ns = format!("C3 cm_in_{i}");
        let v_in = value(&format!("v_in_{i}"));
        let anchor_check = format!("C4 anchor check {i}");
        // C2, C3, C4 exemption, C10, C14 all read the same v_in_i
        let mut v_cells = vec![
            v_in,
            g.hash_in(&cm_ns, 1),
            g.under(&format!("C2 v_in_{i}"), "z_0"),
            g.top(&anchor_check, "v_in"),
        ];
        if i == 0 {
            v_cells.push(g.top("C14", "v_in_0"));
        }
        g.tied("v_in", &v_cells);
        g.tied("rho_in", &[rho_in[i], g.hash_in(&cm_ns, 3)]);
        g.tied("rcm_in", &[rcm_in[i], g.hash_in(&cm_ns, 4)]);
        // C5 and the first Merkle level read cm_in_i
        g.tied(
            "cm_in",
            &[
                cm_in[i],
                g.hash_in(&format!("C5 nf_{i}"), 1),
                g.under(&format!("C4 swap {i}/0"), "copy a"),
            ],
        );
        // C4: each level hashes the swapped pair, and the next level starts from that hash
        for l in 0..DEPTH {
            let (swap, node) = (format!("C4 swap {i}/{l}"), format!("C4 node {i}/{l}"));
            g.tied("left", &[g.under(&swap, "a_swapped"), g.hash_in(&node, 0)]);
            g.tied("right", &[g.under(&swap, "b_swapped"), g.hash_in(&node, 1)]);
            let next = if l + 1 < DEPTH {
                g.under(&format!("C4 swap {i}/{}", l + 1), "copy a")
            } else {
                g.top(&anchor_check, "root")
            };
            g.tied("node", &[g.hash_out(&node), next]);
        }
        // C5, C13, C7: the public nullifier is the hash output
        g.tied(
            "nf",
            &[
                instance(1 + i),
                nf[i],
                g.top("C13", &format!("nf_{i}")),
                g.hash_in("C7 rho_0", i),
                g.hash_in("C7 rho_1", i),
                g.hash_in("C7 rho_2", i),
            ],
        );
    }
    let indices = g.find("j", |p| p.region_name == "output indices");
    assert_eq!(indices.len(), 3);
    for j in 0..3 {
        let (rho_ns, cm_ns) = (format!("C7 rho_{j}"), format!("C8 cm_out_{j}"));
        let index = indices.iter().find(|p| p.cell.1 == j).expect("j").cell;
        let class = g.class(index);
        assert_eq!(class.len(), 3, "j = {j}");
        assert!(class.contains(&(
            "Advice".into(),
            g.hash_in(&rho_ns, 2).1,
            g.hash_in(&rho_ns, 2).2
        )));
        let fixed: Vec<&Cell> = g
            .fixed
            .keys()
            .filter(|c| g.root(**c) == g.root(index))
            .collect();
        assert_eq!(
            g.fixed[fixed[0]],
            f(j as u64),
            "the output index is the constant {j}"
        );
        g.tied("owner_out", &[owner_out[j], g.hash_in(&cm_ns, 0)]);
        g.tied(
            "v_out",
            &[
                value(&format!("v_out_{j}")),
                g.hash_in(&cm_ns, 1),
                g.under(&format!("C6 v_out_{j}"), "z_0"),
            ],
        );
        g.tied("rho_out", &[g.hash_out(&rho_ns), g.hash_in(&cm_ns, 3)]);
        g.tied("rcm_out", &[rcm_out[j], g.hash_in(&cm_ns, 4)]);
        g.tied("cm_out", &[instance(3 + j), g.hash_out(&cm_ns)]);
    }
    // the remaining public inputs, in the order of spec §5
    g.tied(
        "anchor",
        &[
            instance(0),
            g.top("C4 anchor check 0", "anchor"),
            g.top("C4 anchor check 1", "anchor"),
        ],
    );
    g.tied(
        "v_pub_in",
        &[
            instance(6),
            value("v_pub_in"),
            g.under("C9 v_pub_in", "z_0"),
            g.top("C11", "v_pub_in"),
            g.top("C14", "v_pub_in"),
        ],
    );
    g.tied(
        "v_pub_out",
        &[
            instance(7),
            value("v_pub_out"),
            g.under("C9 v_pub_out", "z_0"),
            g.top("C11", "v_pub_out"),
        ],
    );
    g.tied("asset_pub", &[instance(8), g.top("C11", "asset_pub")]);
    g.tied("ext_hash", &[instance(9), g.top("C12", "ext_hash")]);
    let instance_rows: BTreeSet<usize> = g
        .trace
        .copies
        .iter()
        .flat_map(|(a, b)| [*a, *b])
        .filter(|c| c.0 == Any::Instance)
        .map(|c| c.2)
        .collect();
    assert_eq!(instance_rows, (0..10).collect(), "public inputs bound");

    // constants: the last running sum of each range check, the sponge states and the padding
    for ns in [
        "C2 v_in_0",
        "C2 v_in_1",
        "C6 v_out_0",
        "C6 v_out_1",
        "C6 v_out_2",
        "C9 v_pub_in",
        "C9 v_pub_out",
    ] {
        g.constant(ns, g.under(ns, "z_8"), Fr::ZERO, 2);
    }
    // spec §2.1: the state of each sponge starts as (0, 0, tag), with the tag of the table there
    let mut sponges = 0;
    for p in g
        .trace
        .advice
        .iter()
        .filter(|p| p.region_name.starts_with("initial state"))
    {
        let hash = p.path.split(" / ").next().expect("namespace of the hash");
        let (tag, arity) = match hash.split(' ').next().expect("constraint") {
            "C1" if hash.ends_with("ak") => (1, 1),
            "C1" if hash.ends_with("nk") => (2, 1),
            "C1" => (3, 2),
            "C3" | "C8" => (4, 5),
            "C5" => (5, 2),
            "C7" => (6, 3),
            "C4" => (7, 2),
            other => panic!("unexpected hash {other}"),
        };
        assert!(
            p.region_name.ends_with(&format!("tag={tag} len={arity}")),
            "{hash}"
        );
        let expected = if p.name == "state_2" {
            f(tag)
        } else {
            Fr::ZERO
        };
        // the constant, the state word, and its copy into the first absorption
        g.constant(hash, p.cell, expected, 3);
        sponges += 1;
    }
    assert_eq!(sponges, 3 * 77);
    let mut padded = 0;
    for p in g
        .trace
        .fixed
        .iter()
        .filter(|p| p.name.starts_with("load pad_"))
    {
        assert_eq!((p.name.as_str(), p.value), ("load pad_1", Fr::ZERO));
        assert_eq!(g.class(p.cell).len(), 2, "padding tied to one input word");
        padded += 1;
    }
    // odd arities: ak, nk (1); rho_0..2 (3); cm_in_0, cm_in_1, cm_out_0..2 (5)
    assert_eq!(padded, 2 + 3 + 5);
}

/// What a failure line of MockProver is about: a gate, the lookup, or a copy constraint.
fn family(line: &str) -> String {
    if line.starts_with("Equality constraint") {
        "copy".into()
    } else if line.starts_with("Lookup") {
        "lookup".into()
    } else {
        let gate = line.split("in gate ").nth(1).unwrap_or(line);
        gate.split(" is not satisfied")
            .next()
            .unwrap_or(gate)
            .into()
    }
}

/// Every assigned advice cell is constrained: with its value increased by 1 and everything else as
/// the circuit computes it, the constraint system is no longer satisfied. The printed table counts
/// the cells by the constraints that notice the change.
///
/// About 14,000 MockProver runs: four minutes on ten cores.
#[test]
fn no_advice_cell_is_free() {
    let (w, public) = honest();
    let (trace, verdict) = mock(&w, &public, &HashMap::new());
    assert!(verdict.is_ok());
    let cells: Vec<&Placed> = trace.advice.iter().collect();
    let next = AtomicUsize::new(0);
    let free: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let noticed_by: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    let started = std::time::Instant::now();
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some(p) = cells.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let replace = HashMap::from([(p.cell, p.value + Fr::ONE)]);
                    match mock(&w, &public, &replace).1 {
                        Ok(()) => free.lock().unwrap().push(format!(
                            "{:?} | {} | {} | {}",
                            p.cell, p.path, p.region_name, p.name
                        )),
                        Err(failures) => {
                            let families: BTreeSet<String> =
                                summary(&failures).iter().map(|l| family(l)).collect();
                            let key = families.into_iter().collect::<Vec<_>>().join(" + ");
                            *noticed_by.lock().unwrap().entry(key).or_default() += 1;
                        }
                    }
                }
            });
        }
    });
    let free = free.into_inner().unwrap();
    println!(
        "{} advice cells, {} free, {:?} on {threads} threads",
        cells.len(),
        free.len(),
        started.elapsed()
    );
    for (families, count) in noticed_by.into_inner().unwrap() {
        println!("{count:6} cells noticed by: {families}");
    }
    for line in &free {
        println!("free: {line}");
    }
    assert!(free.is_empty());
}

/// No equality class floats: when every cell of a class of advice cells moves together, so that the
/// copy constraints still hold, a gate or the lookup notices. Classes with a public input or a
/// constant in them are pinned by it and are not tried.
#[test]
fn no_equality_class_is_free() {
    let (w, public) = honest();
    let (trace, verdict) = mock(&w, &public, &HashMap::new());
    assert!(verdict.is_ok());
    let values: HashMap<Cell, Fr> = trace.advice.iter().map(|p| (p.cell, p.value)).collect();
    let g = Wiring::new(trace);
    let mut classes: BTreeMap<(String, usize, usize), Vec<Cell>> = BTreeMap::new();
    for cell in g.trace.copies.iter().flat_map(|(a, b)| [*a, *b]) {
        let root = g.root(cell);
        let members = classes
            .entry((format!("{:?}", root.0), root.1, root.2))
            .or_default();
        if !members.contains(&cell) {
            members.push(cell);
        }
    }
    let movable: Vec<&Vec<Cell>> = classes
        .values()
        .filter(|members| members.iter().all(|c| c.0 == Any::Advice))
        .collect();
    let pinned = classes.len() - movable.len();
    let next = AtomicUsize::new(0);
    let unnoticed: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let threads = std::thread::available_parallelism().map_or(4, |n| n.get());
    std::thread::scope(|s| {
        for _ in 0..threads {
            s.spawn(|| {
                while let Some(members) = movable.get(next.fetch_add(1, Ordering::Relaxed)) {
                    let replace: HashMap<Cell, Fr> =
                        members.iter().map(|c| (*c, values[c] + Fr::ONE)).collect();
                    let families: BTreeSet<String> = match mock(&w, &public, &replace).1 {
                        Ok(()) => BTreeSet::new(),
                        Err(failures) => summary(&failures).iter().map(|l| family(l)).collect(),
                    };
                    if families.iter().all(|f| f == "copy") {
                        unnoticed
                            .lock()
                            .unwrap()
                            .push(format!("{members:?}: {families:?}"));
                    }
                }
            });
        }
    });
    let unnoticed = unnoticed.into_inner().unwrap();
    println!(
        "{} equality classes: {pinned} hold a public input or a constant, {} of advice cells only, {} of these move without a gate noticing",
        classes.len(),
        movable.len(),
        unnoticed.len()
    );
    assert!(unnoticed.is_empty(), "{unnoticed:?}");
}
