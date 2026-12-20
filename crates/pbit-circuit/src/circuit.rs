//! R_transfer v0.1 (spec/PBIT-v0.md §5): 2 inputs, 3 outputs, constraints C1–C14, written with
//! halo2_proofs 0.4.2 and halo2_gadgets 0.6.0 over the Pallas base field, in the two-lane layout (k = 11).
//!
//! Gadgets taken from halo2_gadgets:
//! - Poseidon: `Pow5Chip` + `Sponge` with `P128Pow5T3`, in the domain `Tagged` (tag in the capacity);
//! - Merkle left/right selection: `CondSwapChip`, which constrains the path bit to be boolean;
//! - 64-bit range checks: `LookupRangeCheckConfig<Fr, 8>`, 8 words of 8 bits, strict (the last running
//!   sum is constrained to 0), so the decomposition is exact.
//!
//! The custom gates are C4 (anchor), C10, C11, C12, C13 and C14.
//!
//! Layout: lane 0 (advice 0..=4) carries the keys, input 0 and output 0; lane 1 (advice 5..=8, with
//! advice 4 as the fifth CondSwap column) carries input 1 and outputs 1 and 2. The two Merkle paths lie
//! side by side, which is what makes the circuit fit 2^11 rows. The verifying key depends on the order
//! of every column, gate and region below: any change here changes `vk_id`.
//!
//! Public inputs (one instance column, rows 0..=9, spec §5 order):
//! anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash.
use core::iter;

use ff::{Field, PrimeField};
use halo2_gadgets::{
    poseidon::{primitives::Absorbing, PaddedWord, Pow5Chip, Pow5Config, Sponge},
    utilities::{
        cond_swap::{CondSwapChip, CondSwapConfig, CondSwapInstructions},
        lookup_range_check::{LookupRangeCheck, LookupRangeCheckConfig},
    },
};
use halo2_poseidon::{Domain, P128Pow5T3};
use halo2_proofs::{
    circuit::{floor_planner::V1, AssignedCell, Layouter, Value},
    plonk::{
        Advice, Circuit, Column, ConstraintSystem, Constraints, Error, Expression, Instance,
        Selector, TableColumn,
    },
    poly::Rotation,
};
use pbit_core::merkle::DEPTH;
use pbit_core::poseidon::Tag;
use pbit_core::Fr;

use crate::TransferWitness;

/// Rows of the circuit: 2^K.
pub(crate) const K: u32 = 11;
pub(crate) const N_PUBLIC: usize = 10;

/// Range-check word size in bits, and words per value: 8 * 8 = 64.
const RC_K: usize = 8;
const RC_WORDS: usize = 8;

const I_ANCHOR: usize = 0;
const I_NF0: usize = 1;
const I_CM0: usize = 3;
const I_VPUB_IN: usize = 6;
const I_VPUB_OUT: usize = 7;
const I_ASSET_PUB: usize = 8;
const I_EXT: usize = 9;

/// Constraint groups that the test build can drop, one at a time, to check that the suite notices a
/// missing constraint. The id is the const parameter `MUT` of `TransferCircuit`. Outside `cfg(test)`
/// nothing can be dropped: every `MUT` is the honest circuit.
pub(crate) mod mutant {
    pub const NONE: u8 = 0;
    pub const NO_C6_RANGE_OUT: u8 = 1;
    pub const NO_C2_RANGE_IN: u8 = 2;
    pub const NO_C9_RANGE_PUB: u8 = 3;
    pub const NO_C13_DISTINCT_NF: u8 = 4;
    pub const NO_C14_NONVACUITY: u8 = 5;
    pub const NO_C10_CONSERVATION: u8 = 6;
    pub const NO_C11_ASSET: u8 = 7;
    pub const NO_C4_ANCHOR: u8 = 8;
    pub const NO_C5_NF_BINDING: u8 = 9;
    pub const NO_C8_CM_BINDING: u8 = 10;
    pub const NO_C12_EXT_USE: u8 = 11;
    #[cfg(test)]
    pub const NO_C1_KEY_OWNER: u8 = 12;
    #[cfg(test)]
    pub const NO_C7_RHO: u8 = 13;
}

/// Fixed-length Poseidon domain of spec §2.1: the capacity element starts as `TAG`, the message is
/// zero-padded to a multiple of the rate. The native counterpart is `pbit_core::poseidon::hash`.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Tagged<const TAG: u64, const L: usize>;

impl<F: PrimeField, const RATE: usize, const TAG: u64, const L: usize> Domain<F, RATE>
    for Tagged<TAG, L>
{
    type Padding = iter::RepeatN<F>;

    fn name() -> String {
        format!("PBIT-v0 tag={TAG} len={L}")
    }

    fn initial_capacity_element() -> F {
        F::from(TAG)
    }

    fn padding(input_len: usize) -> Self::Padding {
        assert_eq!(input_len, L);
        iter::repeat_n(F::ZERO, L.div_ceil(RATE) * RATE - L)
    }
}

const T_AK: u64 = Tag::Ak as u64;
const T_NK: u64 = Tag::Nk as u64;
const T_OWN: u64 = Tag::Own as u64;
const T_CM: u64 = Tag::Cm as u64;
const T_NF: u64 = Tag::Nf as u64;
const T_RHO: u64 = Tag::Rho as u64;
const T_MT: u64 = Tag::Mt as u64;

/// Witness of one input note. Values are field elements here, so that the test suite can assign
/// out-of-range ones; `From<&TransferWitness>` only produces values below 2^64.
#[derive(Clone)]
pub(crate) struct Input {
    pub v: Fr,
    pub rho: Fr,
    pub rcm: Fr,
    /// bit l = 1 iff the node on the path is the right child at level l.
    pub path_bits: [bool; DEPTH],
    pub siblings: [Fr; DEPTH],
    /// Owner of the input note in the mutant that frees it from `a_pk`. None: `a_pk`.
    #[cfg(test)]
    pub owner: Option<Fr>,
}

#[derive(Clone)]
pub(crate) struct Output {
    pub owner: Fr,
    pub v: Fr,
    pub rcm: Fr,
    /// rho of the output note in the mutant that frees it from H_RHO. None: H_RHO(nf_0, nf_1, j).
    #[cfg(test)]
    pub rho: Option<Fr>,
}

#[derive(Clone)]
pub(crate) struct Witness {
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [Input; 2],
    pub outputs: [Output; 3],
}

impl From<&TransferWitness> for Witness {
    fn from(w: &TransferWitness) -> Self {
        let input = |i: usize| Input {
            v: Fr::from(w.inputs[i].v),
            rho: w.inputs[i].rho,
            rcm: w.inputs[i].rcm,
            path_bits: w.inputs[i].path.bits,
            siblings: w.inputs[i].path.siblings,
            #[cfg(test)]
            owner: None,
        };
        let output = |j: usize| Output {
            owner: w.outputs[j].owner,
            v: Fr::from(w.outputs[j].v),
            rcm: w.outputs[j].rcm,
            #[cfg(test)]
            rho: None,
        };
        Witness {
            ask: w.ask,
            nsk: w.nsk,
            asset: w.asset,
            inputs: [input(0), input(1)],
            outputs: [output(0), output(1), output(2)],
        }
    }
}

/// `MUT` = `mutant::NONE` is the circuit of the protocol.
#[derive(Clone, Default)]
pub(crate) struct TransferCircuit<const MUT: u8> {
    pub w: Option<Witness>,
}

#[derive(Clone, Debug)]
pub(crate) struct TransferConfig {
    advice: [Column<Advice>; 5],
    instance: Column<Instance>,
    poseidon: [Pow5Config<Fr, 3, 2>; 2],
    swap: [CondSwapConfig; 2],
    range: LookupRangeCheckConfig<Fr, RC_K>,
    table: TableColumn,
    q_conserve: Selector,
    q_asset: Selector,
    q_anchor: Selector,
    q_distinct: Selector,
    q_nonvac: Selector,
    q_square: Selector,
}

type Cell = AssignedCell<Fr, Fr>;

fn hash_gadget<const TAG: u64, const L: usize>(
    chip: &Pow5Config<Fr, 3, 2>,
    mut layouter: impl Layouter<Fr>,
    msg: [Cell; L],
) -> Result<Cell, Error> {
    let mut sponge = Sponge::<
        Fr,
        Pow5Chip<Fr, 3, 2>,
        P128Pow5T3,
        Absorbing<PaddedWord<Fr>, 2>,
        Tagged<TAG, L>,
        3,
        2,
    >::new(
        Pow5Chip::construct(chip.clone()),
        layouter.namespace(|| "init"),
    )?;
    for (i, word) in msg
        .into_iter()
        .map(PaddedWord::Message)
        .chain(<Tagged<TAG, L> as Domain<Fr, 2>>::padding(L).map(PaddedWord::Padding))
        .enumerate()
    {
        sponge.absorb(layouter.namespace(|| format!("absorb {i}")), word)?;
    }
    sponge
        .finish_absorbing(layouter.namespace(|| "finish"))?
        .squeeze(layouter.namespace(|| "squeeze"))
}

fn inverse_or_zero(x: Fr) -> Fr {
    Option::from(x.invert()).unwrap_or(Fr::ZERO)
}

impl<const MUT: u8> TransferCircuit<MUT> {
    fn val<T>(&self, f: impl FnOnce(&Witness) -> T) -> Value<T> {
        match &self.w {
            Some(w) => Value::known(f(w)),
            None => Value::unknown(),
        }
    }

    /// Whether the constraint group `group` (a `mutant` id) is part of this circuit.
    fn keeps(group: u8) -> bool {
        !cfg!(test) || MUT != group
    }

    /// `honest`, the cell a constraint derives. Mutant `group` puts an unconstrained cell in its place,
    /// holding the value `forced` picks from the witness, or the honest value if it picks none.
    #[cfg(test)]
    fn free_if(
        &self,
        group: u8,
        mut layouter: impl Layouter<Fr>,
        column: Column<Advice>,
        honest: Cell,
        forced: impl Fn(&Witness) -> Option<Fr>,
    ) -> Result<Cell, Error> {
        if MUT != group {
            return Ok(honest);
        }
        let value = match self.w.as_ref().and_then(&forced) {
            Some(v) => Value::known(v),
            None => honest.value().copied(),
        };
        layouter.assign_region(
            || "unconstrained witness",
            |mut region| region.assign_advice(|| "free", column, 0, || value),
        )
    }
}

impl<const MUT: u8> Circuit<Fr> for TransferCircuit<MUT> {
    type Config = TransferConfig;
    type FloorPlanner = V1;

    fn without_witnesses(&self) -> Self {
        Self { w: None }
    }

    fn configure(meta: &mut ConstraintSystem<Fr>) -> TransferConfig {
        let advice = [(); 5].map(|_| meta.advice_column());
        for c in advice {
            meta.enable_equality(c);
        }
        let instance = meta.instance_column();
        meta.enable_equality(instance);

        let rc_a = [(); 3].map(|_| meta.fixed_column());
        let rc_b = [(); 3].map(|_| meta.fixed_column());
        // Constants share rc_b[0], which Pow5Chip enables for equality anyway (Orchard does the same).
        meta.enable_constant(rc_b[0]);

        let poseidon_0 = Pow5Chip::configure::<P128Pow5T3>(
            meta,
            [advice[0], advice[1], advice[2]],
            advice[3],
            rc_a,
            rc_b,
        );
        let swap_0 = CondSwapChip::configure(meta, advice);

        let lane = [(); 4].map(|_| meta.advice_column());
        for c in lane {
            meta.enable_equality(c);
        }
        let rc_a2 = [(); 3].map(|_| meta.fixed_column());
        let rc_b2 = [(); 3].map(|_| meta.fixed_column());
        let poseidon_1 = Pow5Chip::configure::<P128Pow5T3>(
            meta,
            [lane[0], lane[1], lane[2]],
            lane[3],
            rc_a2,
            rc_b2,
        );
        // The fifth CondSwap column of lane 1 is the range-check column of lane 0.
        let swap_1 = CondSwapChip::configure(meta, [lane[0], lane[1], lane[2], lane[3], advice[4]]);

        let table = meta.lookup_table_column();
        let range = <LookupRangeCheckConfig<Fr, RC_K> as LookupRangeCheck<Fr, RC_K>>::configure(
            meta, advice[4], table,
        );

        let q_conserve = meta.selector();
        let q_asset = meta.selector();
        let q_anchor = meta.selector();
        let q_distinct = meta.selector();
        let q_nonvac = meta.selector();
        let q_square = meta.selector();

        // C10: v_in_0 + v_in_1 + v_pub_in = v_out_0 + v_out_1 + v_out_2 + v_pub_out
        // row r:   [v_in_0, v_in_1, v_pub_in, v_out_0, v_out_1]
        // row r+1: [v_out_2, v_pub_out, -, -, -]
        meta.create_gate("C10 conservation", |meta| {
            let q = meta.query_selector(q_conserve);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            let a2 = meta.query_advice(advice[2], Rotation::cur());
            let a3 = meta.query_advice(advice[3], Rotation::cur());
            let a4 = meta.query_advice(advice[4], Rotation::cur());
            let n0 = meta.query_advice(advice[0], Rotation::next());
            let n1 = meta.query_advice(advice[1], Rotation::next());
            Constraints::with_selector(q, [("C10", (a0 + a1 + a2) - (a3 + a4 + n0 + n1))])
        });
        // C11: (asset - asset_pub) * (v_pub_in + v_pub_out) = 0
        meta.create_gate("C11 asset reveal", |meta| {
            let q = meta.query_selector(q_asset);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            let a2 = meta.query_advice(advice[2], Rotation::cur());
            let a3 = meta.query_advice(advice[3], Rotation::cur());
            Constraints::with_selector(q, [("C11", (a0 - a1) * (a2 + a3))])
        });
        // C4 with the exemption for dummy inputs: (root_i - anchor) * v_in_i = 0.
        // v_in_i is an integer in [0, 2^64) (C2), so the product is 0 iff v = 0 or root = anchor.
        meta.create_gate("C4 anchor", |meta| {
            let q = meta.query_selector(q_anchor);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            let a2 = meta.query_advice(advice[2], Rotation::cur());
            Constraints::with_selector(q, [("C4", (a0 - a1) * a2)])
        });
        // C13: (nf_0 - nf_1) * inv_nf = 1
        meta.create_gate("C13 distinct nullifiers", |meta| {
            let q = meta.query_selector(q_distinct);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            let a2 = meta.query_advice(advice[2], Rotation::cur());
            let one = Expression::Constant(Fr::ONE);
            Constraints::with_selector(q, [("C13", (a0 - a1) * a2 - one)])
        });
        // C14: (v_in_0 + v_pub_in) * inv_nv = 1
        meta.create_gate("C14 non-vacuity", |meta| {
            let q = meta.query_selector(q_nonvac);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            let a2 = meta.query_advice(advice[2], Rotation::cur());
            let one = Expression::Constant(Fr::ONE);
            Constraints::with_selector(q, [("C14", (a0 + a1) * a2 - one)])
        });
        // C12: ext_hash^2 = e, so that the public input appears in a constraint.
        meta.create_gate("C12 ext_hash use", |meta| {
            let q = meta.query_selector(q_square);
            let a0 = meta.query_advice(advice[0], Rotation::cur());
            let a1 = meta.query_advice(advice[1], Rotation::cur());
            Constraints::with_selector(q, [("C12", a0.clone() * a0 - a1)])
        });

        TransferConfig {
            advice,
            instance,
            poseidon: [poseidon_0, poseidon_1],
            swap: [swap_0, swap_1],
            range,
            table,
            q_conserve,
            q_asset,
            q_anchor,
            q_distinct,
            q_nonvac,
            q_square,
        }
    }

    fn synthesize(
        &self,
        cfg: TransferConfig,
        mut layouter: impl Layouter<Fr>,
    ) -> Result<(), Error> {
        use mutant::*;
        let adv = cfg.advice;
        let inst = cfg.instance;

        layouter.assign_table(
            || "range table",
            |mut table| {
                for i in 0..(1usize << RC_K) {
                    table.assign_cell(
                        || "idx",
                        cfg.table,
                        i,
                        || Value::known(Fr::from(i as u64)),
                    )?;
                }
                Ok(())
            },
        )?;

        // Values, and C10 on them.
        let (v_in, v_pub_in, v_out, v_pub_out) = layouter.assign_region(
            || "values + C10",
            |mut region| {
                if Self::keeps(NO_C10_CONSERVATION) {
                    cfg.q_conserve.enable(&mut region, 0)?;
                }
                let v_in0 =
                    region.assign_advice(|| "v_in_0", adv[0], 0, || self.val(|w| w.inputs[0].v))?;
                let v_in1 =
                    region.assign_advice(|| "v_in_1", adv[1], 0, || self.val(|w| w.inputs[1].v))?;
                let v_pub_in = region.assign_advice_from_instance(
                    || "v_pub_in",
                    inst,
                    I_VPUB_IN,
                    adv[2],
                    0,
                )?;
                let v_out0 = region.assign_advice(
                    || "v_out_0",
                    adv[3],
                    0,
                    || self.val(|w| w.outputs[0].v),
                )?;
                let v_out1 = region.assign_advice(
                    || "v_out_1",
                    adv[4],
                    0,
                    || self.val(|w| w.outputs[1].v),
                )?;
                let v_out2 = region.assign_advice(
                    || "v_out_2",
                    adv[0],
                    1,
                    || self.val(|w| w.outputs[2].v),
                )?;
                let v_pub_out = region.assign_advice_from_instance(
                    || "v_pub_out",
                    inst,
                    I_VPUB_OUT,
                    adv[1],
                    1,
                )?;
                Ok((
                    [v_in0, v_in1],
                    v_pub_in,
                    [v_out0, v_out1, v_out2],
                    v_pub_out,
                ))
            },
        )?;

        // The other private witnesses.
        let priv_vals: Vec<Value<Fr>> = vec![
            self.val(|w| w.ask),
            self.val(|w| w.nsk),
            self.val(|w| w.asset),
            self.val(|w| w.inputs[0].rho),
            self.val(|w| w.inputs[0].rcm),
            self.val(|w| w.inputs[1].rho),
            self.val(|w| w.inputs[1].rcm),
            self.val(|w| w.outputs[0].owner),
            self.val(|w| w.outputs[0].rcm),
            self.val(|w| w.outputs[1].owner),
            self.val(|w| w.outputs[1].rcm),
            self.val(|w| w.outputs[2].owner),
            self.val(|w| w.outputs[2].rcm),
        ];
        let p = layouter.assign_region(
            || "private witnesses",
            |mut region| {
                priv_vals
                    .iter()
                    .enumerate()
                    .map(|(i, v)| {
                        region.assign_advice(|| format!("w{i}"), adv[i % 5], i / 5, || *v)
                    })
                    .collect::<Result<Vec<_>, _>>()
            },
        )?;
        let (ask, nsk, asset) = (p[0].clone(), p[1].clone(), p[2].clone());
        let rho_in = [p[3].clone(), p[5].clone()];
        let rcm_in = [p[4].clone(), p[6].clone()];
        let owner_out = [p[7].clone(), p[9].clone(), p[11].clone()];
        let rcm_out = [p[8].clone(), p[10].clone(), p[12].clone()];

        // C1: key derivation.
        let ak = hash_gadget::<T_AK, 1>(&cfg.poseidon[0], layouter.namespace(|| "C1 ak"), [ask])?;
        let nk = hash_gadget::<T_NK, 1>(&cfg.poseidon[0], layouter.namespace(|| "C1 nk"), [nsk])?;
        let apk = hash_gadget::<T_OWN, 2>(
            &cfg.poseidon[0],
            layouter.namespace(|| "C1 a_pk"),
            [ak, nk.clone()],
        )?;

        // Inputs: C3 opening, C5 nullifier, C4 membership. Input i lives in lane i.
        let mut nfs = Vec::with_capacity(2);
        for i in 0..2 {
            let poseidon = &cfg.poseidon[i];
            let swap = CondSwapChip::<Fr>::construct(cfg.swap[i].clone());
            let owner = apk.clone();
            #[cfg(test)]
            let owner = self.free_if(
                NO_C1_KEY_OWNER,
                layouter.namespace(|| format!("owner_in_{i}")),
                adv[0],
                owner,
                |w| w.inputs[i].owner,
            )?;
            let cm_in = hash_gadget::<T_CM, 5>(
                poseidon,
                layouter.namespace(|| format!("C3 cm_in_{i}")),
                [
                    owner,
                    v_in[i].clone(),
                    asset.clone(),
                    rho_in[i].clone(),
                    rcm_in[i].clone(),
                ],
            )?;
            let nf = hash_gadget::<T_NF, 2>(
                poseidon,
                layouter.namespace(|| format!("C5 nf_{i}")),
                [nk.clone(), cm_in.clone()],
            )?;
            if Self::keeps(NO_C5_NF_BINDING) {
                layouter.constrain_instance(nf.cell(), inst, I_NF0 + i)?;
            }
            nfs.push(nf);

            let mut cur = cm_in;
            for l in 0..DEPTH {
                let sib = self.val(|w| w.inputs[i].siblings[l]);
                let bit = self.val(|w| w.inputs[i].path_bits[l]);
                let (left, right) = swap.swap(
                    layouter.namespace(|| format!("C4 swap {i}/{l}")),
                    (cur, sib),
                    bit,
                )?;
                cur = hash_gadget::<T_MT, 2>(
                    poseidon,
                    layouter.namespace(|| format!("C4 node {i}/{l}")),
                    [left, right],
                )?;
            }
            let root = cur;
            let v = v_in[i].clone();
            layouter.assign_region(
                || format!("C4 anchor check {i}"),
                |mut region| {
                    if Self::keeps(NO_C4_ANCHOR) {
                        cfg.q_anchor.enable(&mut region, 0)?;
                    }
                    root.copy_advice(|| "root", &mut region, adv[0], 0)?;
                    region.assign_advice_from_instance(|| "anchor", inst, I_ANCHOR, adv[1], 0)?;
                    v.copy_advice(|| "v_in", &mut region, adv[2], 0)?;
                    Ok(())
                },
            )?;
        }

        // C13: nf_0 != nf_1.
        layouter.assign_region(
            || "C13",
            |mut region| {
                if Self::keeps(NO_C13_DISTINCT_NF) {
                    cfg.q_distinct.enable(&mut region, 0)?;
                }
                let a = nfs[0].copy_advice(|| "nf_0", &mut region, adv[0], 0)?;
                let b = nfs[1].copy_advice(|| "nf_1", &mut region, adv[1], 0)?;
                let inv = a
                    .value()
                    .zip(b.value())
                    .map(|(a, b)| inverse_or_zero(*a - *b));
                region.assign_advice(|| "inv_nf", adv[2], 0, || inv)?;
                Ok(())
            },
        )?;

        // C7 rho, C8 output commitments. Output 0 lives in lane 0, outputs 1 and 2 in lane 1.
        let js = layouter.assign_region(
            || "output indices",
            |mut region| {
                (0..3u64)
                    .map(|j| {
                        region.assign_advice_from_constant(|| "j", adv[j as usize], 0, Fr::from(j))
                    })
                    .collect::<Result<Vec<_>, _>>()
            },
        )?;
        for j in 0..3 {
            let poseidon = &cfg.poseidon[j.min(1)];
            let rho = hash_gadget::<T_RHO, 3>(
                poseidon,
                layouter.namespace(|| format!("C7 rho_{j}")),
                [nfs[0].clone(), nfs[1].clone(), js[j].clone()],
            )?;
            #[cfg(test)]
            let rho = self.free_if(
                NO_C7_RHO,
                layouter.namespace(|| format!("rho_{j}")),
                adv[0],
                rho,
                |w| w.outputs[j].rho,
            )?;
            let cm = hash_gadget::<T_CM, 5>(
                poseidon,
                layouter.namespace(|| format!("C8 cm_out_{j}")),
                [
                    owner_out[j].clone(),
                    v_out[j].clone(),
                    asset.clone(),
                    rho,
                    rcm_out[j].clone(),
                ],
            )?;
            if Self::keeps(NO_C8_CM_BINDING) {
                layouter.constrain_instance(cm.cell(), inst, I_CM0 + j)?;
            }
        }

        // C2, C6, C9: 64-bit range checks.
        let mut ranged: Vec<(&str, &Cell)> = Vec::new();
        if Self::keeps(NO_C2_RANGE_IN) {
            ranged.push(("C2 v_in_0", &v_in[0]));
            ranged.push(("C2 v_in_1", &v_in[1]));
        }
        if Self::keeps(NO_C6_RANGE_OUT) {
            ranged.push(("C6 v_out_0", &v_out[0]));
            ranged.push(("C6 v_out_1", &v_out[1]));
            ranged.push(("C6 v_out_2", &v_out[2]));
        }
        if Self::keeps(NO_C9_RANGE_PUB) {
            ranged.push(("C9 v_pub_in", &v_pub_in));
            ranged.push(("C9 v_pub_out", &v_pub_out));
        }
        for (name, cell) in ranged {
            cfg.range
                .copy_check(layouter.namespace(|| name), cell.clone(), RC_WORDS, true)?;
        }

        // C11: asset reveal.
        layouter.assign_region(
            || "C11",
            |mut region| {
                if Self::keeps(NO_C11_ASSET) {
                    cfg.q_asset.enable(&mut region, 0)?;
                }
                asset.copy_advice(|| "asset", &mut region, adv[0], 0)?;
                region.assign_advice_from_instance(|| "asset_pub", inst, I_ASSET_PUB, adv[1], 0)?;
                v_pub_in.copy_advice(|| "v_pub_in", &mut region, adv[2], 0)?;
                v_pub_out.copy_advice(|| "v_pub_out", &mut region, adv[3], 0)?;
                Ok(())
            },
        )?;

        // C14: non-vacuity.
        layouter.assign_region(
            || "C14",
            |mut region| {
                if Self::keeps(NO_C14_NONVACUITY) {
                    cfg.q_nonvac.enable(&mut region, 0)?;
                }
                let a = v_in[0].copy_advice(|| "v_in_0", &mut region, adv[0], 0)?;
                let b = v_pub_in.copy_advice(|| "v_pub_in", &mut region, adv[1], 0)?;
                let inv = a
                    .value()
                    .zip(b.value())
                    .map(|(a, b)| inverse_or_zero(*a + *b));
                region.assign_advice(|| "inv_nv", adv[2], 0, || inv)?;
                Ok(())
            },
        )?;

        // C12: ext_hash appears in a constraint.
        if Self::keeps(NO_C12_EXT_USE) {
            layouter.assign_region(
                || "C12",
                |mut region| {
                    cfg.q_square.enable(&mut region, 0)?;
                    let e = region.assign_advice_from_instance(
                        || "ext_hash",
                        inst,
                        I_EXT,
                        adv[0],
                        0,
                    )?;
                    region.assign_advice(
                        || "ext^2",
                        adv[1],
                        0,
                        || e.value().map(|x| x.square()),
                    )?;
                    Ok(())
                },
            )?;
        }
        Ok(())
    }
}
