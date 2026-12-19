//! R_transfer v0.1 (spec/PBIT-v0.md §5; constraint numbering of research/D-crypto/relation-draft.md §4
//! plus C13, C14). Public inputs, in order:
//! (anchor, nf_0, nf_1, cm_0, cm_1, cm_2, v_pub_in, v_pub_out, asset_pub, ext_hash).
use crate::gadget::h;
use crate::TransferWitness;
use ark_bls12_381::Fr;
use ark_ff::{AdditiveGroup, Field, One, PrimeField, Zero};
use ark_r1cs_std::{fields::fp::FpVar, prelude::*};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystemRef, SynthesisError};
use pbit_core::merkle::DEPTH;
use pbit_core::poseidon::Tag;

pub(crate) const N_PUBLIC: usize = 10;
const N_BITS: usize = 64;

/// Assignment of a 64-bit range-checked value: its bit decomposition as field elements.
/// Honest provers use `from_u64`; tests can build non-boolean "bits" to exercise mutants.
#[derive(Clone)]
pub(crate) struct Bits(pub [Fr; N_BITS]);
impl Bits {
    pub fn from_u64(v: u64) -> Self {
        Bits(std::array::from_fn(|i| {
            if (v >> i) & 1 == 1 {
                Fr::one()
            } else {
                Fr::zero()
            }
        }))
    }
    /// Low 64 bits of a field element (a value >= 2^64 is therefore NOT represented: the circuit
    /// recomposes < 2^64 and any equality with the full value fails).
    pub fn low64_of(x: &Fr) -> Self {
        Bits::from_u64(x.into_bigint().as_ref()[0])
    }
    pub fn value(&self) -> Fr {
        self.0
            .iter()
            .enumerate()
            .map(|(i, b)| *b * Fr::from(2u64).pow([i as u64]))
            .sum()
    }
}

#[derive(Clone)]
pub(crate) struct InputAssign {
    pub v: Bits,
    pub rho: Fr,
    pub rcm: Fr,
    pub bits: [bool; DEPTH],
    pub siblings: [Fr; DEPTH],
}
#[derive(Clone)]
pub(crate) struct OutputAssign {
    pub owner: Fr,
    pub v: Bits,
    pub rcm: Fr,
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Mutation {
    None,
    NoRangeCheckOutputs,
    NoMembershipC4,
    NoAssetRevealC11,
    NoDistinctNfC13,
    NoNonVacuityC14,
}

#[derive(Clone)]
pub(crate) struct TransferCircuit {
    pub public: [Fr; N_PUBLIC],
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [InputAssign; 2],
    pub outputs: [OutputAssign; 3],
    #[cfg(test)]
    pub mutation: Mutation,
}

impl TransferCircuit {
    pub fn from_witness(public: &[Fr; N_PUBLIC], w: &TransferWitness) -> Self {
        let inp = |i: usize| InputAssign {
            v: Bits::from_u64(w.inputs[i].v),
            rho: w.inputs[i].rho,
            rcm: w.inputs[i].rcm,
            bits: w.inputs[i].path.bits,
            siblings: w.inputs[i].path.siblings,
        };
        let out = |j: usize| OutputAssign {
            owner: w.outputs[j].owner,
            v: Bits::from_u64(w.outputs[j].v),
            rcm: w.outputs[j].rcm,
        };
        TransferCircuit {
            public: *public,
            ask: w.ask,
            nsk: w.nsk,
            asset: w.asset,
            inputs: [inp(0), inp(1)],
            outputs: [out(0), out(1), out(2)],
            #[cfg(test)]
            mutation: Mutation::None,
        }
    }
    /// All-zero assignment with the same shape (setup mode does not read the values).
    pub fn blank() -> Self {
        let inp = InputAssign {
            v: Bits::from_u64(0),
            rho: Fr::zero(),
            rcm: Fr::zero(),
            bits: [false; DEPTH],
            siblings: [Fr::zero(); DEPTH],
        };
        let out = OutputAssign {
            owner: Fr::zero(),
            v: Bits::from_u64(0),
            rcm: Fr::zero(),
        };
        TransferCircuit {
            public: [Fr::zero(); N_PUBLIC],
            ask: Fr::zero(),
            nsk: Fr::zero(),
            asset: Fr::zero(),
            inputs: [inp.clone(), inp],
            outputs: [out.clone(), out.clone(), out],
            #[cfg(test)]
            mutation: Mutation::None,
        }
    }
}

/// Range check: 64 boolean witnesses, value = sum b_i 2^i (64 constraints, no aliasing since 2^64 < r).
fn range64(
    cs: &ConstraintSystemRef<Fr>,
    b: &Bits,
    boolean: bool,
) -> Result<FpVar<Fr>, SynthesisError> {
    let mut acc = FpVar::Constant(Fr::zero());
    let mut c = Fr::one();
    for i in 0..N_BITS {
        let bit: FpVar<Fr> = if boolean {
            FpVar::from(Boolean::new_witness(
                cs.clone(),
                || Ok(b.0[i] == Fr::one()),
            )?)
        } else {
            FpVar::new_witness(cs.clone(), || Ok(b.0[i]))? // mutant: no booleanity constraint
        };
        acc += bit * c;
        c.double_in_place();
    }
    Ok(acc)
}

fn inverse_or_zero(x: Fr) -> Fr {
    x.inverse().unwrap_or(Fr::zero())
}

impl ConstraintSynthesizer<Fr> for TransferCircuit {
    fn generate_constraints(self, cs: ConstraintSystemRef<Fr>) -> Result<(), SynthesisError> {
        #[cfg(test)]
        let (out_boolean, c4, c11, c13, c14) = (
            self.mutation != Mutation::NoRangeCheckOutputs,
            self.mutation != Mutation::NoMembershipC4,
            self.mutation != Mutation::NoAssetRevealC11,
            self.mutation != Mutation::NoDistinctNfC13,
            self.mutation != Mutation::NoNonVacuityC14,
        );
        #[cfg(not(test))]
        let (out_boolean, c4, c11, c13, c14) = (true, true, true, true, true);

        let mut x = Vec::with_capacity(N_PUBLIC);
        for v in self.public.iter() {
            x.push(FpVar::new_input(cs.clone(), || Ok(*v))?);
        }
        let (anchor, nf, cm_pub) = (&x[0], [&x[1], &x[2]], [&x[3], &x[4], &x[5]]);
        let (v_pub_in, v_pub_out, asset_pub, ext_hash) = (&x[6], &x[7], &x[8], &x[9]);

        // C1 keys
        let ask = FpVar::new_witness(cs.clone(), || Ok(self.ask))?;
        let nsk = FpVar::new_witness(cs.clone(), || Ok(self.nsk))?;
        let ak = h(&cs, Tag::Ak, &[ask])?;
        let nk = h(&cs, Tag::Nk, &[nsk])?;
        let apk = h(&cs, Tag::Own, &[ak, nk.clone()])?;
        let asset = FpVar::new_witness(cs.clone(), || Ok(self.asset))?;

        let mut v_in = Vec::with_capacity(2);
        for (i, inp) in self.inputs.iter().enumerate() {
            let v = range64(&cs, &inp.v, true)?; // C2
            let rho = FpVar::new_witness(cs.clone(), || Ok(inp.rho))?;
            let rcm = FpVar::new_witness(cs.clone(), || Ok(inp.rcm))?;
            let cm = h(
                &cs,
                Tag::Cm,
                &[apk.clone(), v.clone(), asset.clone(), rho, rcm],
            )?; // C3
            let mut cur = cm.clone(); // C4
            for k in 0..DEPTH {
                let b = Boolean::new_witness(cs.clone(), || Ok(inp.bits[k]))?;
                let s = FpVar::new_witness(cs.clone(), || Ok(inp.siblings[k]))?;
                let left = FpVar::conditionally_select(&b, &s, &cur)?;
                let right = &cur + &s - &left;
                cur = h(&cs, Tag::Mt, &[left, right])?;
            }
            let is_dummy = v.is_eq(&FpVar::Constant(Fr::zero()))?;
            if c4 {
                cur.conditional_enforce_equal(anchor, &!is_dummy)?;
            }
            h(&cs, Tag::Nf, &[nk.clone(), cm])?.enforce_equal(nf[i])?; // C5
            v_in.push(v);
        }
        // C13 distinct nullifiers: (nf_0 - nf_1) * inv = 1
        let d_nf = nf[0] - nf[1];
        let inv_nf = FpVar::new_witness(cs.clone(), || {
            Ok(inverse_or_zero(self.public[1] - self.public[2]))
        })?;
        if c13 {
            d_nf.mul_equals(&inv_nf, &FpVar::Constant(Fr::one()))?;
        }

        let mut v_out_sum = FpVar::Constant(Fr::zero());
        for (j, o) in self.outputs.iter().enumerate() {
            let v = range64(&cs, &o.v, out_boolean)?; // C6
            let rho = h(
                &cs,
                Tag::Rho,
                &[
                    nf[0].clone(),
                    nf[1].clone(),
                    FpVar::Constant(Fr::from(j as u64)),
                ],
            )?; // C7
            let owner = FpVar::new_witness(cs.clone(), || Ok(o.owner))?;
            let rcm = FpVar::new_witness(cs.clone(), || Ok(o.rcm))?;
            h(&cs, Tag::Cm, &[owner, v.clone(), asset.clone(), rho, rcm])?
                .enforce_equal(cm_pub[j])?; // C8
            v_out_sum += v;
        }
        // C9 range of public values
        range64(&cs, &Bits::low64_of(&self.public[6]), true)?.enforce_equal(v_pub_in)?;
        range64(&cs, &Bits::low64_of(&self.public[7]), true)?.enforce_equal(v_pub_out)?;
        // C10 conservation (both sides < 4 * 2^64 < r)
        (&v_in[0] + &v_in[1] + v_pub_in).enforce_equal(&(v_out_sum + v_pub_out))?;
        // C11 (asset - asset_pub) * (v_pub_in + v_pub_out) = 0
        if c11 {
            (&asset - asset_pub)
                .mul_equals(&(v_pub_in + v_pub_out), &FpVar::Constant(Fr::zero()))?;
        }
        // C12 ext_hash appears in a constraint
        let _ = ext_hash.square()?;
        // C14 non-vacuity: (v_in_0 + v_pub_in) * inv = 1
        let nv = &v_in[0] + v_pub_in;
        let nv_val = self.inputs[0].v.value() + self.public[6];
        let inv_nv = FpVar::new_witness(cs.clone(), || Ok(inverse_or_zero(nv_val)))?;
        if c14 {
            nv.mul_equals(&inv_nv, &FpVar::Constant(Fr::one()))?;
        }
        Ok(())
    }
}
