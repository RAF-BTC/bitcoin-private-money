//! pbit-circuit — R_transfer v0.1 (spec/PBIT-v0.md §5) with Groth16 over BLS12-381. Owner: D.
//!
//! INSECURE BY CONSTRUCTION: `setup_insecure_single_party` derives all toxic waste from a 32-byte seed
//! held by one party. Anyone who knows the seed can forge proofs. Regtest prototype only.
//!
//! Proof bytes: arkworks compressed (A: G1 48, B: G2 96, C: G1 48) = 192 bytes (spec §6.2).
//! VK bytes: arkworks canonical compressed serialization; `vk_id = SHA256(vk_to_bytes(vk))` (spec §6.3).
mod circuit;
mod gadget;

use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    AffineRepr, CurveGroup, VariableBaseMSM,
};
use ark_ff::{UniformRand, Zero};
use ark_groth16::{Groth16, Proof};
use ark_relations::gr1cs::{ConstraintSynthesizer, ConstraintSystem};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, Validate};
use ark_snark::SNARK;
use circuit::{TransferCircuit, N_PUBLIC};
use pbit_core::merkle::{root_from_path, MerklePath};
use pbit_core::note::{rho_out, Note};
use pbit_core::poseidon::{hash, Tag};
use rand::{rngs::StdRng, SeedableRng};
use sha2::{Digest, Sha256};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock};

pub use ark_groth16::{ProvingKey, VerifyingKey};

pub struct InputWitness {
    pub v: u64,
    pub rho: Fr,
    pub rcm: Fr,
    pub path: MerklePath,
}
pub struct OutputWitness {
    pub owner: Fr,
    pub v: u64,
    pub rcm: Fr,
}
pub struct TransferWitness {
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 3],
}
pub struct Keys {
    pub pk: ProvingKey<Bls12_381>,
    pub vk: VerifyingKey<Bls12_381>,
}

/// INSECURE: prototype only. Deterministic in `seed` (ChaCha12 `StdRng::from_seed`).
pub fn setup_insecure_single_party(seed: [u8; 32]) -> Keys {
    let mut rng = StdRng::from_seed(seed);
    let (pk, vk) = Groth16::<Bls12_381>::circuit_specific_setup(TransferCircuit::blank(), &mut rng)
        .expect("setup of a well-formed circuit");
    Keys { pk, vk }
}

/// Number of R1CS constraints of R_transfer v0.1 (for measurements).
pub fn num_constraints() -> usize {
    let cs = ConstraintSystem::<Fr>::new_ref();
    TransferCircuit::blank()
        .generate_constraints(cs.clone())
        .expect("synthesis");
    cs.finalize();
    cs.num_constraints()
}

/// Native check of the relation with the pbit-core primitives (same functions the wallet and the
/// ledger use). Returns a precise error before any proving work.
fn native_check(public: &[Fr; N_PUBLIC], w: &TransferWitness) -> anyhow::Result<()> {
    let ak = hash(Tag::Ak, &[w.ask]);
    let nk = hash(Tag::Nk, &[w.nsk]);
    let a_pk = hash(Tag::Own, &[ak, nk]);
    for i in 0..2 {
        let n = Note {
            owner: a_pk,
            v: w.inputs[i].v,
            asset: w.asset,
            rho: w.inputs[i].rho,
            rcm: w.inputs[i].rcm,
        };
        let cm = n.cm();
        if w.inputs[i].v != 0 {
            anyhow::ensure!(
                root_from_path(&cm, &w.inputs[i].path) == public[0],
                "input {i}: Merkle path does not reach the anchor"
            );
        }
        anyhow::ensure!(
            n.nullifier(&nk) == public[1 + i],
            "input {i}: nullifier mismatch"
        );
    }
    anyhow::ensure!(public[1] != public[2], "C13: nf_0 == nf_1");
    for j in 0..3 {
        let o = &w.outputs[j];
        let n = Note {
            owner: o.owner,
            v: o.v,
            asset: w.asset,
            rho: rho_out(&public[1], &public[2], j as u8),
            rcm: o.rcm,
        };
        anyhow::ensure!(n.cm() == public[3 + j], "output {j}: commitment mismatch");
    }
    Ok(())
}

/// Prove. Fails (without producing a proof) if the witness does not satisfy every constraint.
pub fn prove(
    pk: &ProvingKey<Bls12_381>,
    public: &[Fr; 10],
    w: &TransferWitness,
) -> anyhow::Result<[u8; 192]> {
    native_check(public, w)?;
    let c = TransferCircuit::from_witness(public, w);
    let cs = ConstraintSystem::<Fr>::new_ref();
    c.clone().generate_constraints(cs.clone())?;
    if !cs.is_satisfied()? {
        anyhow::bail!("unsatisfied constraint: {:?}", cs.which_is_unsatisfied()?);
    }
    let proof = Groth16::<Bls12_381>::prove(pk, c, &mut rand::thread_rng())?;
    let mut out = [0u8; 192];
    proof.serialize_compressed(&mut out[..])?;
    Ok(out)
}

/// Strict proof decoding: on-curve and prime-order-subgroup checks (Validate::Yes) and no point at infinity.
fn proof_from_bytes(b: &[u8; 192]) -> Option<Proof<Bls12_381>> {
    let p = Proof::<Bls12_381>::deserialize_with_mode(&b[..], Compress::Yes, Validate::Yes).ok()?;
    if p.a.is_zero() || p.b.is_zero() || p.c.is_zero() {
        return None;
    }
    Some(p)
}

/// Verifying key prepared once: `e(alpha, beta)`, the Miller-loop line coefficients of `beta`, `-gamma`
/// and `-delta`, and `vk_id`. `verify` and `batch_verify` take a cached instance from `prepared`; callers
/// that hold a key for a long time can keep a `PreparedVk` and use `verify_prepared` directly.
pub struct PreparedVk {
    vk: VerifyingKey<Bls12_381>,
    id: [u8; 32],
    alpha_beta: PairingOutput<Bls12_381>,
    beta: G2Prepared,
    neg_gamma: G2Prepared,
    neg_delta: G2Prepared,
}

type G2Prepared = <Bls12_381 as Pairing>::G2Prepared;

pub fn prepare_vk(vk: &VerifyingKey<Bls12_381>) -> PreparedVk {
    PreparedVk {
        vk: vk.clone(),
        id: vk_id(vk),
        alpha_beta: Bls12_381::pairing(vk.alpha_g1, vk.beta_g2),
        beta: vk.beta_g2.into(),
        neg_gamma: (-vk.gamma_g2).into(),
        neg_delta: (-vk.delta_g2).into(),
    }
}

/// Process-wide cache of prepared keys, looked up by `vk_id`.
fn prepared(vk: &VerifyingKey<Bls12_381>) -> Arc<PreparedVk> {
    static CACHE: OnceLock<Mutex<Vec<Arc<PreparedVk>>>> = OnceLock::new();
    let id = vk_id(vk);
    let mut cache = CACHE
        .get_or_init(|| Mutex::new(Vec::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    if let Some(p) = cache.iter().find(|p| p.id == id) {
        return p.clone();
    }
    let p = Arc::new(prepare_vk(vk));
    cache.push(p.clone());
    p
}

/// acc = MSM(IC, (s_0, s_1, .., s_10)).
fn input_acc(pvk: &PreparedVk, scalars: &[Fr]) -> Option<G1Projective> {
    (pvk.vk.gamma_abc_g1.len() == N_PUBLIC + 1)
        .then(|| G1Projective::msm(&pvk.vk.gamma_abc_g1, scalars).expect("lengths match"))
}

/// Groth16 check e(A, B) * e(acc, -gamma) * e(C, -delta) == e(alpha, beta): three Miller loops, two of
/// them with precomputed lines, and one final exponentiation.
fn check_one(pvk: &PreparedVk, x: &[Fr; 10], p: &Proof<Bls12_381>) -> bool {
    let mut s = vec![Fr::from(1u64)];
    s.extend_from_slice(x);
    let Some(acc) = input_acc(pvk, &s) else {
        return false;
    };
    let mlo = Bls12_381::multi_miller_loop(
        [p.a, acc.into_affine(), p.c],
        [p.b.into(), pvk.neg_gamma.clone(), pvk.neg_delta.clone()],
    );
    Bls12_381::final_exponentiation(mlo) == Some(pvk.alpha_beta)
}

/// Random-linear-combination check over n proofs:
/// prod_i e(r_i A_i, B_i) * e(-(sum r_i) alpha, beta) * e(acc, -gamma) * e(sum r_i C_i, -delta) == 1,
/// acc = MSM(IC, (sum r_i, sum_i r_i x_i,1, ..)).
fn check_batch(pvk: &PreparedVk, items: &[(&[Fr; 10], Proof<Bls12_381>)], rs: &[Fr]) -> bool {
    let mut agg = vec![Fr::zero(); N_PUBLIC + 1];
    let mut rsum = Fr::zero();
    for ((x, _), r) in items.iter().zip(rs) {
        rsum += r;
        agg[0] += r;
        for j in 0..N_PUBLIC {
            agg[j + 1] += *r * x[j];
        }
    }
    let Some(acc) = input_acc(pvk, &agg) else {
        return false;
    };
    let cs: Vec<G1Affine> = items.iter().map(|(_, p)| p.c).collect();
    let csum = G1Projective::msm(&cs, rs).expect("lengths match");
    let mut g1: Vec<G1Affine> = items
        .iter()
        .zip(rs)
        .map(|((_, p), r)| (p.a * r).into_affine())
        .collect();
    let mut g2: Vec<G2Prepared> = items.iter().map(|(_, p)| p.b.into()).collect();
    g1.push((-(pvk.vk.alpha_g1 * rsum)).into_affine());
    g2.push(pvk.beta.clone());
    g1.push(acc.into_affine());
    g2.push(pvk.neg_gamma.clone());
    g1.push(csum.into_affine());
    g2.push(pvk.neg_delta.clone());
    Bls12_381::final_exponentiation(Bls12_381::multi_miller_loop(g1, g2))
        .is_some_and(|out| out.is_zero())
}

/// Verify one proof; subgroup checks included (spec §6.2, V2). Uses the cached prepared key.
pub fn verify(vk: &VerifyingKey<Bls12_381>, public: &[Fr; 10], proof: &[u8; 192]) -> bool {
    verify_prepared(&prepared(vk), public, proof)
}

/// Runs `f` on one dedicated rayon worker owned by the calling thread (created on first use). The
/// arkworks MSM and multi-Miller loop are rayon-parallel; inside this one-thread pool they run
/// sequentially on that worker, so no other worker wakes up and spins (F URGENT 26, spec §8.5.11). The
/// calling thread blocks while `f` runs. Readers parallelise across envelopes, not inside one.
fn on_one_thread<R: Send>(f: impl FnOnce() -> R + Send) -> R {
    thread_local! {
        static POOL: rayon::ThreadPool = rayon::ThreadPoolBuilder::new()
            .num_threads(1)
            .thread_name(|_| "pbit-verify".into())
            .build()
            .expect("one-thread verification pool");
    }
    POOL.with(|pool| pool.install(f))
}

/// Verifies one proof on a single thread (`on_one_thread`).
pub fn verify_prepared(pvk: &PreparedVk, public: &[Fr; 10], proof: &[u8; 192]) -> bool {
    on_one_thread(|| proof_from_bytes(proof).is_some_and(|p| check_one(pvk, public, &p)))
}

/// Deterministic batch weight (spec 0.5 §8.2 point 3):
/// r_i = 1 + (int_BE(SHA256("PBIT/v0/batch" || vk_id || txid || u32_le(i) || x_i || proof_i)) mod (2^128 - 1)),
/// x_i = the 10 public inputs as 32-byte LE canonical encodings, proof_i = the 192 proof bytes.
/// r_i is in [1, 2^128 - 1], never 0.
pub fn batch_weight(
    vk_id: &[u8; 32],
    txid: &[u8; 32],
    i: u32,
    x: &[Fr; 10],
    proof: &[u8; 192],
) -> u128 {
    let mut h = Sha256::new();
    h.update(b"PBIT/v0/batch");
    h.update(vk_id);
    h.update(txid);
    h.update(i.to_le_bytes());
    for e in x {
        h.update(pbit_core::field::fr_to_le(e));
    }
    h.update(proof);
    let d: [u8; 32] = h.finalize().into();
    1 + mod_2_128_minus_1(&d)
}

/// int_BE(d) mod (2^128 - 1), using 2^128 = 1 (mod 2^128 - 1): value = hi*2^128 + lo = hi + lo.
fn mod_2_128_minus_1(d: &[u8; 32]) -> u128 {
    let hi = u128::from_be_bytes(d[..16].try_into().expect("16 bytes"));
    let lo = u128::from_be_bytes(d[16..].try_into().expect("16 bytes"));
    let (s, carry) = hi.overflowing_add(lo);
    let s = if carry { s + 1 } else { s }; // s + 2^128 = s + 1; cannot overflow because s <= 2^128 - 2 here
    if s == u128::MAX {
        0
    } else {
        s
    }
}

/// Batch verification with the deterministic weights of `batch_weight`: two readers reach the same verdict
/// on the same bytes; a false batch that passes requires about 2^128 work. `txid` is the carrier
/// transaction id in internal byte order (`Txid::to_byte_array()`), the order used for block hashes in M.
/// True iff every proof decodes strictly and the batch equation holds. An empty batch is true.
pub fn batch_verify(
    vk: &VerifyingKey<Bls12_381>,
    txid: &[u8; 32],
    items: &[([Fr; 10], [u8; 192])],
) -> bool {
    batch_verify_prepared(&prepared(vk), txid, items)
}

/// Verifies the batch of one envelope on a single thread (`on_one_thread`).
pub fn batch_verify_prepared(
    pvk: &PreparedVk,
    txid: &[u8; 32],
    items: &[([Fr; 10], [u8; 192])],
) -> bool {
    on_one_thread(|| batch_verify_inner(pvk, txid, items))
}

fn batch_verify_inner(pvk: &PreparedVk, txid: &[u8; 32], items: &[([Fr; 10], [u8; 192])]) -> bool {
    let mut decoded = Vec::with_capacity(items.len());
    for (x, b) in items {
        match proof_from_bytes(b) {
            Some(p) => decoded.push((x, p)),
            None => return false,
        }
    }
    match decoded.as_slice() {
        [] => return true,
        // one proof: (prod of the n = 1 batch equation)^(1/r_1) is the plain equation, r_1 != 0
        [(x, p)] => return check_one(pvk, x, p),
        _ => {}
    }
    let rs: Vec<Fr> = items
        .iter()
        .enumerate()
        .map(|(i, (x, b))| Fr::from(batch_weight(&pvk.id, txid, i as u32, x, b)))
        .collect();
    check_batch(pvk, &decoded, &rs)
}

pub fn vk_to_bytes(vk: &VerifyingKey<Bls12_381>) -> Vec<u8> {
    let mut v = Vec::new();
    vk.serialize_compressed(&mut v).expect("serialize vk");
    v
}
/// Strict decoding: canonical compressed points in the subgroup, exactly 10 public inputs,
/// no point at infinity, gamma != delta (a VK without a phase-2 style delta is forgeable).
pub fn vk_from_bytes(b: &[u8]) -> anyhow::Result<VerifyingKey<Bls12_381>> {
    let mut rd = b;
    let vk =
        VerifyingKey::<Bls12_381>::deserialize_with_mode(&mut rd, Compress::Yes, Validate::Yes)?;
    anyhow::ensure!(rd.is_empty(), "trailing bytes after VK");
    anyhow::ensure!(
        vk.gamma_abc_g1.len() == N_PUBLIC + 1,
        "VK has {} IC points, expected {}",
        vk.gamma_abc_g1.len(),
        N_PUBLIC + 1
    );
    anyhow::ensure!(
        !vk.alpha_g1.is_zero()
            && !vk.beta_g2.is_zero()
            && !vk.gamma_g2.is_zero()
            && !vk.delta_g2.is_zero(),
        "VK point at infinity"
    );
    anyhow::ensure!(vk.gamma_g2 != vk.delta_g2, "VK with gamma == delta");
    anyhow::ensure!(vk_to_bytes(&vk) == b, "non-canonical VK encoding");
    Ok(vk)
}
pub fn vk_id(vk: &VerifyingKey<Bls12_381>) -> [u8; 32] {
    Sha256::digest(vk_to_bytes(vk)).into()
}

/// SHA256 of the canonical compressed proving-key bytes, i.e. of the file written by `pk_save` (spec
/// APPENDIX-A §6, §8.5.10). Streams the serialization into the hash.
pub fn pk_sha256(pk: &ProvingKey<Bls12_381>) -> [u8; 32] {
    struct HashWriter(Sha256);
    impl std::io::Write for HashWriter {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.update(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut w = HashWriter(Sha256::new());
    pk.serialize_compressed(&mut w)
        .expect("hashing cannot fail");
    w.0.finalize().into()
}

/// Writes the canonical compressed serialization (spec §8.5.10, Δ10): the SHA256 of the file bytes is
/// `pk_sha256(pk)`. The write goes through a temporary file and a rename.
pub fn pk_save(pk: &ProvingKey<Bls12_381>, path: &Path) -> anyhow::Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = std::io::BufWriter::new(std::fs::File::create(&tmp)?);
        pk.serialize_compressed(&mut f)?;
        std::io::Write::flush(&mut f)?;
    }
    std::fs::rename(tmp, path)?;
    Ok(())
}

/// Reads a compressed proving key without checking a pin. Points are decompressed (on-curve) but not
/// subgroup-checked: use `pk_load_checked` for a downloaded file.
pub fn pk_load(path: &Path) -> anyhow::Result<ProvingKey<Bls12_381>> {
    pk_from_bytes(&std::fs::read(path)?)
}

/// Reads a compressed proving key and refuses it, before any deserialization, unless SHA256 of the file
/// bytes equals `expected_sha256` (the manifest `pk_sha256`, spec §8.5.10).
pub fn pk_load_checked(
    path: &Path,
    expected_sha256: &[u8; 32],
) -> anyhow::Result<ProvingKey<Bls12_381>> {
    let bytes = std::fs::read(path)?;
    let got: [u8; 32] = Sha256::digest(&bytes).into();
    anyhow::ensure!(
        &got == expected_sha256,
        "proving key SHA256 {} does not match the pin {}",
        hex::encode(got),
        hex::encode(expected_sha256)
    );
    pk_from_bytes(&bytes)
}

/// `pk_load_checked` followed by `pk_check` against the VK pinned in the manifest.
pub fn pk_load_verified(
    path: &Path,
    expected_sha256: &[u8; 32],
    pinned_vk: &VerifyingKey<Bls12_381>,
) -> anyhow::Result<ProvingKey<Bls12_381>> {
    let pk = pk_load_checked(path, expected_sha256)?;
    pk_check(&pk, pinned_vk)?;
    Ok(pk)
}

/// Consistency of a proving key with the pinned VK (F URGENT 24). The pin on the file only says which
/// bytes were published; this checks that those bytes can produce proofs for the pinned VK:
/// 1. the VK embedded in the PK equals the pinned VK;
/// 2. `beta_g1` and `delta_g1` are not the identity and e(beta_g1, delta_g2) = e(delta_g1, beta_g2)
///    (arkworks draws random generators, so only generator-free relations can be checked);
/// 3. e(sum r_i·b_g1_i, beta_g2) = e(beta_g1, sum r_i·b_g2_i) for random r_i: the G1 and G2 copies of
///    the B query encode the same polynomials;
/// 4. a self-test: a proof of a random transfer (two real inputs with random Merkle paths, three random
///    outputs) made with this PK verifies against the pinned VK.
///
/// It does not establish subversion zero knowledge: `a_query`, `h_query` and `l_query` have no G2
/// counterpart in the PK, so an entry changed only for a witness variable that is 0 in the self-test
/// passes 1-4. Soundness never depends on the PK, only on the VK and the setup.
pub fn pk_check(
    pk: &ProvingKey<Bls12_381>,
    pinned_vk: &VerifyingKey<Bls12_381>,
) -> anyhow::Result<()> {
    anyhow::ensure!(
        vk_to_bytes(&pk.vk) == vk_to_bytes(pinned_vk),
        "the PK embeds a different VK"
    );
    anyhow::ensure!(
        !pk.beta_g1.is_zero() && !pk.delta_g1.is_zero(),
        "beta_g1 or delta_g1 is the identity"
    );
    let ok = Bls12_381::multi_pairing(
        [pk.beta_g1, -pk.delta_g1],
        [pinned_vk.delta_g2, pinned_vk.beta_g2],
    )
    .is_zero();
    anyhow::ensure!(ok, "beta_g1/delta_g1 inconsistent with the VK");
    anyhow::ensure!(
        pk.b_g1_query.len() == pk.b_g2_query.len(),
        "B query lengths differ"
    );
    let mut rng = rand::thread_rng();
    let rs: Vec<Fr> = (0..pk.b_g1_query.len())
        .map(|_| Fr::from(u128::rand(&mut rng)))
        .collect();
    let b1 = G1Projective::msm(&pk.b_g1_query, &rs).expect("lengths match");
    let b2 = G2Projective::msm(&pk.b_g2_query, &rs).expect("lengths match");
    let ok = Bls12_381::multi_pairing(
        [b1.into_affine(), -pk.beta_g1],
        [pinned_vk.beta_g2, b2.into_affine()],
    )
    .is_zero();
    anyhow::ensure!(ok, "b_g1_query and b_g2_query are inconsistent");
    let (public, w) = self_test_witness(&mut rng);
    let proof = prove(pk, &public, &w)?;
    anyhow::ensure!(
        verify_prepared(&prepared(pinned_vk), &public, &proof),
        "self-test proof made with this PK does not verify against the pinned VK"
    );
    Ok(())
}

/// A random, valid transfer: two real input notes of random value at random positions of a tree with
/// random leaves, three outputs with random owners. Almost every witness variable is non-zero.
fn self_test_witness<R: rand::Rng>(rng: &mut R) -> ([Fr; 10], TransferWitness) {
    let (ask, nsk) = (Fr::rand(rng), Fr::rand(rng));
    let nk = hash(Tag::Nk, &[nsk]);
    let a_pk = hash(Tag::Own, &[hash(Tag::Ak, &[ask]), nk]);
    let asset = Fr::rand(rng);
    let mut tree = pbit_core::merkle::Tree::new();
    let mut notes = Vec::new();
    for _ in 0..2 {
        for _ in 0..rng.gen_range(1..6) {
            tree.append(Fr::rand(rng));
        }
        let n = Note {
            owner: a_pk,
            v: rng.gen_range(1..1u64 << 40),
            asset,
            rho: Fr::rand(rng),
            rcm: Fr::rand(rng),
        };
        let pos = tree.append(n.cm());
        notes.push((n, pos));
    }
    let nf = [notes[0].0.nullifier(&nk), notes[1].0.nullifier(&nk)];
    let total = notes[0].0.v + notes[1].0.v;
    let v0 = rng.gen_range(0..=total);
    let v1 = rng.gen_range(0..=total - v0);
    let vals = [v0, v1, total - v0 - v1];
    let outputs: [OutputWitness; 3] = std::array::from_fn(|j| OutputWitness {
        owner: Fr::rand(rng),
        v: vals[j],
        rcm: Fr::rand(rng),
    });
    let cm: Vec<Fr> = (0..3)
        .map(|j| {
            Note {
                owner: outputs[j].owner,
                v: outputs[j].v,
                asset,
                rho: rho_out(&nf[0], &nf[1], j as u8),
                rcm: outputs[j].rcm,
            }
            .cm()
        })
        .collect();
    let public = [
        tree.root(),
        nf[0],
        nf[1],
        cm[0],
        cm[1],
        cm[2],
        Fr::zero(),
        Fr::zero(),
        Fr::zero(),
        Fr::rand(rng),
    ];
    let input = |i: usize| InputWitness {
        v: notes[i].0.v,
        rho: notes[i].0.rho,
        rcm: notes[i].0.rcm,
        path: tree.path(notes[i].1).expect("leaf exists"),
    };
    (
        public,
        TransferWitness {
            ask,
            nsk,
            asset,
            inputs: [input(0), input(1)],
            outputs,
        },
    )
}

fn pk_from_bytes(bytes: &[u8]) -> anyhow::Result<ProvingKey<Bls12_381>> {
    let mut rd = bytes;
    let pk = ProvingKey::<Bls12_381>::deserialize_with_mode(&mut rd, Compress::Yes, Validate::No)?;
    anyhow::ensure!(rd.is_empty(), "trailing bytes after the proving key");
    Ok(pk)
}

fn g1_json(p: &G1Affine) -> serde_json::Value {
    serde_json::json!([p.x.to_string(), p.y.to_string(), "1"])
}
fn g2_json(p: &G2Affine) -> serde_json::Value {
    serde_json::json!([
        [p.x.c0.to_string(), p.x.c1.to_string()],
        [p.y.c0.to_string(), p.y.c1.to_string()],
        ["1", "0"]
    ])
}
/// snarkjs 0.8 `groth16 verify` format, curve "bls12381" (verified against snarkjs 0.8.0 by D, bench log).
pub fn snarkjs_vk_json(vk: &VerifyingKey<Bls12_381>) -> String {
    serde_json::to_string_pretty(&serde_json::json!({
        "protocol": "groth16", "curve": "bls12381", "nPublic": N_PUBLIC,
        "vk_alpha_1": g1_json(&vk.alpha_g1), "vk_beta_2": g2_json(&vk.beta_g2),
        "vk_gamma_2": g2_json(&vk.gamma_g2), "vk_delta_2": g2_json(&vk.delta_g2),
        "IC": vk.gamma_abc_g1.iter().map(g1_json).collect::<Vec<_>>(),
    }))
    .expect("json")
}
/// Panics if `proof` is not a valid encoding (pass only proofs accepted by `verify` or produced by `prove`).
pub fn snarkjs_proof_json(proof: &[u8; 192]) -> String {
    let p = proof_from_bytes(proof).expect("invalid proof encoding");
    serde_json::to_string_pretty(&serde_json::json!({
        "protocol": "groth16", "curve": "bls12381",
        "pi_a": g1_json(&p.a), "pi_b": g2_json(&p.b), "pi_c": g1_json(&p.c),
    }))
    .expect("json")
}
pub fn snarkjs_public_json(public: &[Fr; 10]) -> String {
    serde_json::to_string_pretty(&public.iter().map(|x| x.to_string()).collect::<Vec<_>>())
        .expect("json")
}

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
#[cfg(test)]
pub(crate) fn batch_weight_mod_for_test(d: &[u8; 32]) -> u128 {
    mod_2_128_minus_1(d)
}
