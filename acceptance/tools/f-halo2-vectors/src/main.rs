//! Generates the Halo 2 test vectors of F's acceptance suite from D2's prototype crate.
//!
//! Usage: `f-halo2-vectors <out-dir>`. Writes
//! - `vk-pinned.txt`: `format!("{:?}", vk.pinned())` of the two-lane circuit (k = 11);
//! - `proofs.json`: the scenario 100 -> 37/63 -> 12/25 (three proofs with their public inputs);
//! - `mutants.json`: mutated proofs, as edit descriptors, with the verdict of `verify_proof`.
//!   A descriptor is applied in this order: start from proof `base`; `splice: [b, cut]` keeps the
//!   first `cut` bytes and continues with proof `b`; each `patch: [offset, hex]` overwrites bytes;
//!   `len` truncates; `tail` is appended. The public inputs are those of proof `pub`, or
//!   `pub_full`; then `pub_add: j` adds 1 to input j and `pub_set: [j, hex]` replaces it.
//!   `sha256` is the digest of the resulting proof bytes, `rust` the verdict;
//! - `poseidon.json`: P128Pow5T3 constants of `halo2_poseidon` and hash vectors;
//! - `params-check.json`: a digest and a few points of `Params::new(11)`, compared in a unit
//!   test with the generators the Python side derives on its own. The verifier never reads it;
//! - `alt.json` and two more pinned texts: the one-lane layout (k = 12) and a circuit with one
//!   constraint removed, each with a proof, to check that the reader takes the circuit from the
//!   text alone and that a proof is bound to its key.
use std::{
    fmt::Write as _,
    fs,
    panic::{self, AssertUnwindSafe},
    path::PathBuf,
};

use ff::{FromUniformBytes, PrimeField};
use halo2_poseidon::{P128Pow5T3, Spec};
use halo2_proofs::{
    plonk::{verify_proof, SingleVerifier},
    transcript::{Blake2bRead, Challenge255},
};
use pasta_curves::vesta;
use r_transfer_halo2::{
    checks,
    circuit::{mutant, N_PUBLIC},
    harness::{build_scenario, keygen_l, prove_l, verify_l, Keys2, Scenario},
    hash::{h_ak, h_asset, h_cm, h_mt, h_nf, h_nk, h_own, h_rho, sponge, Fp},
};
use rand::{rngs::StdRng, RngExt, SeedableRng};
use sha2::{Digest, Sha256};

const K: u32 = 11;
const SEED: u64 = 20261220;
const SLOT: usize = 32;

type Keys = Keys2<0, 2>;

const P_LIMBS: [u64; 4] = [
    0x992d30ed00000001,
    0x224698fc094cf91b,
    0x0,
    0x4000000000000000,
];
const Q_LIMBS: [u64; 4] = [
    0x8c46eb2100000001,
    0x224698fc0994a8dd,
    0x0,
    0x4000000000000000,
];

fn hexfp(x: &Fp) -> String {
    hex::encode(x.to_repr())
}

/// 256-bit little-endian addition; `None` on overflow.
fn add_256(slot: &[u8], limbs: &[u64; 4]) -> Option<[u8; 32]> {
    let mut out = [0u8; 32];
    let mut carry = 0u128;
    for i in 0..4 {
        let a = u64::from_le_bytes(slot[8 * i..8 * i + 8].try_into().unwrap()) as u128;
        let s = a + limbs[i] as u128 + carry;
        out[8 * i..8 * i + 8].copy_from_slice(&(s as u64).to_le_bytes());
        carry = s >> 64;
    }
    (carry == 0).then_some(out)
}

#[derive(Default)]
struct Mutant {
    kind: &'static str,
    base: usize,
    public: usize,
    pub_add: Option<usize>,
    pub_set: Option<(usize, Fp)>,
    pub_full: Option<[Fp; N_PUBLIC]>,
    case: &'static str,
    splice: Option<(usize, usize)>,
    patch: Vec<(usize, Vec<u8>)>,
    len: Option<usize>,
    tail: Vec<u8>,
}

struct Ctx<'a> {
    keys: &'a Keys,
    proofs: &'a [Vec<u8>],
    publics: &'a [[Fp; N_PUBLIC]],
    out: String,
    count: usize,
    accepted: usize,
    panicked: usize,
}

impl Ctx<'_> {
    fn apply(&self, m: &Mutant) -> (Vec<u8>, [Fp; N_PUBLIC]) {
        let mut p = self.proofs[m.base].clone();
        if let Some((other, cut)) = m.splice {
            p.truncate(cut);
            p.extend_from_slice(&self.proofs[other][cut..]);
        }
        for (off, bytes) in &m.patch {
            p[*off..*off + bytes.len()].copy_from_slice(bytes);
        }
        if let Some(len) = m.len {
            p.truncate(len);
        }
        p.extend_from_slice(&m.tail);
        let mut x = m.pub_full.unwrap_or(self.publics[m.public]);
        if let Some(j) = m.pub_add {
            x[j] += Fp::from(1u64);
        }
        if let Some((j, v)) = m.pub_set {
            x[j] = v;
        }
        (p, x)
    }

    fn push(&mut self, m: Mutant) {
        let (p, x) = self.apply(&m);
        let verdict =
            match panic::catch_unwind(AssertUnwindSafe(|| verify_l::<0, 2>(self.keys, &p, &x))) {
                Ok(true) => "accept",
                Ok(false) => "reject",
                Err(_) => "panic",
            };
        match verdict {
            "accept" => self.accepted += 1,
            "panic" => self.panicked += 1,
            _ => {}
        }
        let mut s = format!(
            "{{\"id\":{},\"kind\":\"{}\",\"base\":{},\"pub\":{}",
            self.count, m.kind, m.base, m.public
        );
        if let Some(j) = m.pub_add {
            write!(s, ",\"pub_add\":{j}").unwrap();
        }
        if let Some((j, v)) = m.pub_set {
            write!(s, ",\"pub_set\":[{j},\"{}\"]", hexfp(&v)).unwrap();
        }
        if let Some(x) = m.pub_full {
            let items: Vec<String> = x.iter().map(|v| format!("\"{}\"", hexfp(v))).collect();
            write!(
                s,
                ",\"case\":\"{}\",\"pub_full\":[{}]",
                m.case,
                items.join(",")
            )
            .unwrap();
        }
        if let Some((other, cut)) = m.splice {
            write!(s, ",\"splice\":[{other},{cut}]").unwrap();
        }
        if !m.patch.is_empty() {
            let items: Vec<String> = m
                .patch
                .iter()
                .map(|(o, b)| format!("[{o},\"{}\"]", hex::encode(b)))
                .collect();
            write!(s, ",\"patch\":[{}]", items.join(",")).unwrap();
        }
        if let Some(len) = m.len {
            write!(s, ",\"len\":{len}").unwrap();
        }
        if !m.tail.is_empty() {
            write!(s, ",\"tail\":\"{}\"", hex::encode(&m.tail)).unwrap();
        }
        write!(
            s,
            ",\"sha256\":\"{}\",\"rust\":\"{verdict}\"}}",
            hex::encode(Sha256::digest(&p))
        )
        .unwrap();
        if self.count > 0 {
            self.out.push_str(",\n");
        }
        self.out.push_str(&s);
        self.count += 1;
    }
}

fn flip(proof: &[u8], off: usize, bit: u32) -> (usize, Vec<u8>) {
    (off, vec![proof[off] ^ (1u8 << bit)])
}

/// Compressed encodings of G_0, W and U of `Params::new(K)`.
fn generator_encodings(keys: &Keys) -> [Vec<u8>; 3] {
    let mut buf = vec![];
    keys.params.write(&mut buf).expect("write params");
    let n = 1usize << K;
    let at = |o: usize| buf[o..o + SLOT].to_vec();
    [at(4), at(4 + 2 * SLOT * n), at(4 + 2 * SLOT * n + SLOT)]
}

fn mutants(
    keys: &Keys,
    sc: &Scenario,
    proofs: &[Vec<u8>],
    publics: &[[Fp; N_PUBLIC]],
) -> (String, usize, usize, usize) {
    let mut rng = StdRng::seed_from_u64(SEED);
    let mut c = Ctx {
        keys,
        proofs,
        publics,
        out: String::new(),
        count: 0,
        accepted: 0,
        panicked: 0,
    };
    let n = proofs.len();
    let len = proofs[0].len();
    let slots = len / SLOT;

    for i in 0..n {
        c.push(Mutant {
            kind: "valid",
            base: i,
            public: i,
            ..Default::default()
        });
    }
    // Further proofs of the same statements: new prover randomness, so every byte differs.
    for i in 0..n {
        for _ in 0..3 {
            let p = prove_l::<0, 2>(keys, &sc.txs[i].witness, &sc.txs[i].public).expect("prove");
            c.push(Mutant {
                kind: "valid-fresh",
                base: i,
                public: i,
                patch: vec![(0, p)],
                ..Default::default()
            });
        }
    }
    // Other statements proved with the real prover: D2's witness-level cases. The N cases break
    // one constraint each, so the prover outputs a well-formed proof of a false statement.
    for case in checks::cases(sc) {
        if matches!(case.id, "P0" | "P1" | "P2") {
            continue;
        }
        match panic::catch_unwind(AssertUnwindSafe(|| {
            prove_l::<0, 2>(keys, &case.w, &case.public)
        })) {
            Ok(Ok(p)) => c.push(Mutant {
                kind: "statement",
                pub_full: Some(case.public),
                case: case.id,
                patch: vec![(0, p)],
                ..Default::default()
            }),
            _ => println!(
                "statement {}: the prover gives no proof ({})",
                case.id, case.what
            ),
        }
    }
    for i in 0..n {
        for j in 0..N_PUBLIC {
            c.push(Mutant {
                kind: "public+1",
                base: i,
                public: i,
                pub_add: Some(j),
                ..Default::default()
            });
        }
    }
    for i in 0..n {
        for j in 0..n {
            if i != j {
                c.push(Mutant {
                    kind: "other-public",
                    base: i,
                    public: j,
                    ..Default::default()
                });
            }
        }
    }
    for j in 0..N_PUBLIC {
        let i = j % n;
        let other = publics[i][(j + 1) % N_PUBLIC];
        for v in [Fp::from(0u64), -Fp::from(1u64), other] {
            if v != publics[i][j] {
                c.push(Mutant {
                    kind: "public-set",
                    base: i,
                    public: i,
                    pub_set: Some((j, v)),
                    ..Default::default()
                });
            }
        }
    }
    // One bit: the top bit of every 32-byte slot and three random bits per slot.
    for s in 0..slots {
        let i = s % n;
        c.push(Mutant {
            kind: "bit",
            base: i,
            public: i,
            patch: vec![flip(&proofs[i], s * SLOT + 31, 7)],
            ..Default::default()
        });
        for r in 0..3 {
            let i = (s + r) % n;
            let off = s * SLOT + rng.random_range(0..SLOT);
            let bit = rng.random_range(0..8u32);
            c.push(Mutant {
                kind: "bit",
                base: i,
                public: i,
                patch: vec![flip(&proofs[i], off, bit)],
                ..Default::default()
            });
        }
    }
    for r in 0..100 {
        let i = r % n;
        let k = rng.random_range(2..=8usize);
        let mut patch: Vec<(usize, Vec<u8>)> = vec![];
        while patch.len() < k {
            let off = rng.random_range(0..len);
            if patch.iter().all(|(o, _)| *o != off) {
                patch.push(flip(&proofs[i], off, rng.random_range(0..8u32)));
            }
        }
        c.push(Mutant {
            kind: "bits",
            base: i,
            public: i,
            patch,
            ..Default::default()
        });
    }
    for r in 0..300 {
        let i = r % n;
        let off = rng.random_range(0..len);
        let mut v: u8 = rng.random();
        while v == proofs[i][off] {
            v = rng.random();
        }
        c.push(Mutant {
            kind: "byte",
            base: i,
            public: i,
            patch: vec![(off, vec![v])],
            ..Default::default()
        });
    }
    for r in 0..200 {
        let a = r % n;
        let b = (a + 1 + (r / n) % (n - 1)) % n;
        let cut = if r % 2 == 0 {
            SLOT * rng.random_range(1..slots)
        } else {
            rng.random_range(1..len)
        };
        let public = if (r / 2) % 2 == 0 { a } else { b };
        c.push(Mutant {
            kind: "splice",
            base: a,
            public,
            splice: Some((b, cut)),
            ..Default::default()
        });
    }
    // Per slot: value + p, value + q (non-canonical encodings), all zero (the encoding of the
    // point at infinity, or the scalar 0), the content of another slot, the same slot of another proof.
    for s in 0..slots {
        let i = s % n;
        let cur = &proofs[i][s * SLOT..(s + 1) * SLOT];
        for (kind, limbs) in [("slot+p", &P_LIMBS), ("slot+q", &Q_LIMBS)] {
            if let Some(v) = add_256(cur, limbs) {
                c.push(Mutant {
                    kind,
                    base: i,
                    public: i,
                    patch: vec![(s * SLOT, v.to_vec())],
                    ..Default::default()
                });
            }
        }
        c.push(Mutant {
            kind: "slot-zero",
            base: i,
            public: i,
            patch: vec![(s * SLOT, vec![0u8; SLOT])],
            ..Default::default()
        });
        let mut t = rng.random_range(0..slots);
        while t == s {
            t = rng.random_range(0..slots);
        }
        c.push(Mutant {
            kind: "slot-swap",
            base: i,
            public: i,
            patch: vec![(s * SLOT, proofs[i][t * SLOT..(t + 1) * SLOT].to_vec())],
            ..Default::default()
        });
        let j = (i + 1) % n;
        c.push(Mutant {
            kind: "slot-other",
            base: i,
            public: i,
            patch: vec![(s * SLOT, proofs[j][s * SLOT..(s + 1) * SLOT].to_vec())],
            ..Default::default()
        });
    }
    // Boundary encodings in every seventh item: x = 0 with the sign bit, the moduli and their
    // neighbours, the largest 255-bit and 256-bit integers, 1 with either sign.
    let top = 1u64 << 63;
    let max = u64::MAX;
    let edges: [[u64; 4]; 10] = [
        [0, 0, 0, top],
        Q_LIMBS,
        [Q_LIMBS[0], Q_LIMBS[1], Q_LIMBS[2], Q_LIMBS[3] | top],
        P_LIMBS,
        [P_LIMBS[0] - 1, P_LIMBS[1], P_LIMBS[2], P_LIMBS[3]],
        [Q_LIMBS[0] - 1, Q_LIMBS[1], Q_LIMBS[2], Q_LIMBS[3]],
        [max, max, max, top - 1],
        [max, max, max, max],
        [1, 0, 0, 0],
        [1, 0, 0, top],
    ];
    for s in (0..slots).step_by(7) {
        let i = s % n;
        for e in &edges {
            let v: Vec<u8> = e.iter().flat_map(|l| l.to_le_bytes()).collect();
            if v != proofs[i][s * SLOT..(s + 1) * SLOT] {
                c.push(Mutant {
                    kind: "slot-edge",
                    base: i,
                    public: i,
                    patch: vec![(s * SLOT, v)],
                    ..Default::default()
                });
            }
        }
    }
    // A known generator in place of each item, and proofs made of one repeated byte.
    let gens = generator_encodings(keys);
    for s in 0..slots {
        let i = s % n;
        c.push(Mutant {
            kind: "slot-generator",
            base: i,
            public: i,
            patch: vec![(s * SLOT, gens[s % 3].clone())],
            ..Default::default()
        });
    }
    for v in [0x00u8, 0x01, 0xff] {
        c.push(Mutant {
            kind: "fill",
            base: 0,
            public: 0,
            patch: vec![(0, vec![v; len])],
            ..Default::default()
        });
    }
    for i in 0..n {
        for l in [0, 1, 31, 32, 33, len / 2, len - SLOT, len - 1] {
            c.push(Mutant {
                kind: "truncated",
                base: i,
                public: i,
                len: Some(l),
                ..Default::default()
            });
        }
    }
    for i in 0..n {
        for l in [1usize, 7, 32, 33] {
            for zero in [true, false] {
                let tail: Vec<u8> = (0..l)
                    .map(|_| if zero { 0 } else { rng.random() })
                    .collect();
                c.push(Mutant {
                    kind: "trailing",
                    base: i,
                    public: i,
                    tail,
                    ..Default::default()
                });
            }
        }
        let off = rng.random_range(0..len);
        c.push(Mutant {
            kind: "bit+trailing",
            base: i,
            public: i,
            patch: vec![flip(&proofs[i], off, 0)],
            tail: vec![0u8; 32],
            ..Default::default()
        });
    }
    (c.out, c.count, c.accepted, c.panicked)
}

fn poseidon_json() -> String {
    let (rc, mds, _) = <P128Pow5T3 as Spec<Fp, 3, 2>>::constants();
    let mut rng = StdRng::seed_from_u64(SEED);
    let mut rnd = || {
        let mut b = [0u8; 64];
        rng.fill(&mut b[..]);
        Fp::from_uniform_bytes(&b)
    };
    let row = |r: &[Fp]| {
        format!(
            "[{}]",
            r.iter()
                .map(|x| format!("\"{}\"", hexfp(x)))
                .collect::<Vec<_>>()
                .join(",")
        )
    };
    let rc_s: Vec<String> = rc.iter().map(|r| row(r)).collect();
    let mds_s: Vec<String> = mds.iter().map(|r| row(r)).collect();

    let mut perms = vec![];
    for i in 0..6 {
        let st = match i {
            0 => [Fp::from(0u64); 3],
            1 => [Fp::from(0u64), Fp::from(1u64), Fp::from(2u64)],
            2 => [-Fp::from(1u64); 3],
            _ => [rnd(), rnd(), rnd()],
        };
        let out = <P128Pow5T3 as Spec<Fp, 3, 2>>::try_permute(st).expect("precomputed");
        perms.push(format!("{{\"in\":{},\"out\":{}}}", row(&st), row(&out)));
    }

    let mut hashes = vec![];
    let mut add = |tag: u64, name: &str, xs: Vec<Fp>, out: Fp| {
        hashes.push(format!(
            "{{\"tag\":{tag},\"name\":\"{name}\",\"in\":{},\"out\":\"{}\"}}",
            row(&xs),
            hexfp(&out)
        ));
    };
    for round in 0..4 {
        let v = |rnd: &mut dyn FnMut() -> Fp, i: u64| match round {
            0 => Fp::from(0u64),
            1 => Fp::from(i + 1),
            2 => -Fp::from(i + 1),
            _ => rnd(),
        };
        let x: Vec<Fp> = (0..5).map(|i| v(&mut rnd, i)).collect();
        add(1, "AK", vec![x[0]], h_ak(x[0]));
        add(2, "NK", vec![x[0]], h_nk(x[0]));
        add(3, "OWN", vec![x[0], x[1]], h_own(x[0], x[1]));
        add(4, "CM", x.clone(), h_cm(x[0], x[1], x[2], x[3], x[4]));
        add(5, "NF", vec![x[0], x[1]], h_nf(x[0], x[1]));
        let j = round as u64 % 3;
        add(
            6,
            "RHO",
            vec![x[0], x[1], Fp::from(j)],
            h_rho(x[0], x[1], j),
        );
        add(7, "MT", vec![x[0], x[1]], h_mt(x[0], x[1]));
        add(8, "ASSET", vec![x[0]], h_asset(x[0]));
    }
    // The library's own fixed-length domain (capacity L * 2^64), as a cross-check of the sponge.
    let a = rnd();
    let b = rnd();
    let cap = Fp::from_u128(2u128 << 64);
    let lib =
        halo2_poseidon::Hash::<Fp, P128Pow5T3, halo2_poseidon::ConstantLength<2>, 3, 2>::init()
            .hash([a, b]);
    assert_eq!(sponge(cap, &[a, b]), lib);

    let mut wide = vec![];
    for i in 0..4 {
        let mut bytes = [0u8; 64];
        if i == 0 {
            bytes = [0xff; 64];
        } else {
            rng.fill(&mut bytes[..]);
        }
        wide.push(format!(
            "{{\"in\":\"{}\",\"fp\":\"{}\",\"fq\":\"{}\"}}",
            hex::encode(bytes),
            hexfp(&Fp::from_uniform_bytes(&bytes)),
            hex::encode(pasta_curves::Fq::from_uniform_bytes(&bytes).to_repr())
        ));
    }

    format!(
        "{{\"source\":\"halo2_poseidon 0.2.1, P128Pow5T3 over the Pallas base field; values are 32-byte little-endian hex\",\n\"full_rounds\":{},\"partial_rounds\":{},\n\"round_constants\":[\n{}],\n\"mds\":[\n{}],\n\"permutations\":[\n{}],\n\"hashes\":[\n{}],\n\"constant_length_2\":{{\"in\":{},\"capacity\":\"{}\",\"out\":\"{}\"}},\n\"from_uniform_bytes\":[\n{}]}}\n",
        <P128Pow5T3 as Spec<Fp, 3, 2>>::full_rounds(),
        <P128Pow5T3 as Spec<Fp, 3, 2>>::partial_rounds(),
        rc_s.join(",\n"),
        mds_s.join(",\n"),
        perms.join(",\n"),
        hashes.join(",\n"),
        row(&[a, b]),
        hexfp(&cap),
        hexfp(&lib),
        wide.join(",\n"),
    )
}

fn params_json(keys: &Keys) -> String {
    let mut buf = vec![];
    keys.params.write(&mut buf).expect("write params");
    let n = 1usize << K;
    assert_eq!(buf.len(), 4 + SLOT * (2 * n + 2));
    let g = &buf[4..4 + SLOT * n];
    let gl = &buf[4 + SLOT * n..4 + 2 * SLOT * n];
    let w = &buf[4 + 2 * SLOT * n..4 + 2 * SLOT * n + SLOT];
    let u = &buf[4 + 2 * SLOT * n + SLOT..];
    let pts = |b: &[u8], idx: &[usize]| {
        idx.iter()
            .map(|i| format!("[{i},\"{}\"]", hex::encode(&b[i * SLOT..(i + 1) * SLOT])))
            .collect::<Vec<_>>()
            .join(",")
    };
    format!(
        "{{\"note\":\"test vector only: compared with the generators the Python verifier derives by hash-to-curve; never loaded by it\",\n\"k\":{K},\"g_sha256\":\"{}\",\n\"g\":[{}],\n\"g_lagrange\":[{}],\n\"w\":\"{}\",\"u\":\"{}\"}}\n",
        hex::encode(Sha256::digest(g)),
        pts(g, &[0, 1, 2, 1023, n - 1]),
        pts(gl, &(0..N_PUBLIC).collect::<Vec<_>>()),
        hex::encode(w),
        hex::encode(u),
    )
}

fn verdict(ok: bool) -> &'static str {
    if ok {
        "accept"
    } else {
        "reject"
    }
}

/// `verify_proof` with an instance column of any length.
fn verify_instance(keys: &Keys, proof: &[u8], instance: &[Fp]) -> bool {
    let strategy = SingleVerifier::new(&keys.params);
    let mut transcript = Blake2bRead::<_, vesta::Affine, Challenge255<_>>::init(proof);
    verify_proof(
        &keys.params,
        &keys.vk,
        strategy,
        &[&[instance]],
        &mut transcript,
    )
    .is_ok()
}

fn alt_json(out: &PathBuf, keys: &Keys, s: &Scenario, proofs: &[Vec<u8>]) -> String {
    let tx = &s.txs[1];
    let public: Vec<String> = tx
        .public
        .iter()
        .map(|v| format!("\"{}\"", hexfp(v)))
        .collect();
    let public = public.join(",");

    let one: Keys2<0, 1> = keygen_l::<0, 1>(12);
    let one_text = format!("{:?}", one.vk.pinned());
    fs::write(out.join("vk-pinned-k12-lanes1.txt"), one_text.as_bytes()).expect("write");
    let one_proof = prove_l::<0, 1>(&one, &tx.witness, &tx.public).expect("prove");
    assert!(verify_l::<0, 1>(&one, &one_proof, &tx.public));

    const M: u8 = mutant::NO_C6_RANGE_OUT;
    let mu: Keys2<M, 2> = keygen_l::<M, 2>(K);
    let mu_text = format!("{:?}", mu.vk.pinned());
    fs::write(
        out.join("vk-pinned-k11-lanes2-mutant-c6.txt"),
        mu_text.as_bytes(),
    )
    .expect("write");
    let mu_proof = prove_l::<M, 2>(&mu, &tx.witness, &tx.public).expect("prove");
    assert!(verify_l::<M, 2>(&mu, &mu_proof, &tx.public));

    // D2's case N1 (100 -> 200 + (p - 100)) satisfies the circuit without the output range check.
    let n1 = checks::cases(s)
        .into_iter()
        .find(|c| c.id == "N1")
        .expect("case N1");
    let inflation = prove_l::<M, 2>(&mu, &n1.w, &n1.public).expect("prove");
    let n1_public: Vec<String> = n1
        .public
        .iter()
        .map(|v| format!("\"{}\"", hexfp(v)))
        .collect();

    let mut eleven = tx.public.to_vec();
    eleven.push(Fp::from(0u64));
    let extra_zero = verify_instance(keys, &proofs[1], &eleven);
    eleven[N_PUBLIC] = Fp::from(1u64);
    let extra_one = verify_instance(keys, &proofs[1], &eleven);

    format!(
        "{{\"public\":[{public}],\n\"one_lane\":{{\"k\":12,\"text\":\"vk-pinned-k12-lanes1.txt\",\"vk_id\":\"{}\",\"proof\":\"{}\"}},\n\"mutant_c6\":{{\"k\":{K},\"text\":\"vk-pinned-k11-lanes2-mutant-c6.txt\",\"vk_id\":\"{}\",\"proof\":\"{}\",\n\"rust_mutant_proof_under_honest_key\":\"{}\",\"rust_honest_proof_under_mutant_key\":\"{}\",\n\"inflation\":{{\"what\":\"{}\",\"public\":[{}],\"proof\":\"{}\",\"rust_under_mutant_key\":\"{}\",\"rust_under_honest_key\":\"{}\"}}}},\n\"instance_length\":{{\"base\":1,\"rust_eleven_inputs_last_zero\":\"{}\",\"rust_eleven_inputs_last_one\":\"{}\"}}}}\n",
        hex::encode(one.vk_id),
        hex::encode(&one_proof),
        hex::encode(mu.vk_id),
        hex::encode(&mu_proof),
        verdict(verify_l::<0, 2>(keys, &mu_proof, &tx.public)),
        verdict(verify_l::<M, 2>(&mu, &proofs[1], &tx.public)),
        n1.what,
        n1_public.join(","),
        hex::encode(&inflation),
        verdict(verify_l::<M, 2>(&mu, &inflation, &n1.public)),
        verdict(verify_l::<0, 2>(keys, &inflation, &n1.public)),
        verdict(extra_zero),
        verdict(extra_one),
    )
}

fn main() {
    let out = PathBuf::from(
        std::env::args()
            .nth(1)
            .expect("usage: f-halo2-vectors <out-dir>"),
    );
    fs::create_dir_all(&out).expect("create out dir");
    let w = |name: &str, data: &[u8]| fs::write(out.join(name), data).expect("write");

    let keys: Keys = keygen_l::<0, 2>(K);
    let pinned = format!("{:?}", keys.vk.pinned());
    assert_eq!(Sha256::digest(pinned.as_bytes()).as_slice(), &keys.vk_id);
    w("vk-pinned.txt", pinned.as_bytes());
    println!(
        "vk-pinned.txt: {} bytes, vk_id {}",
        pinned.len(),
        hex::encode(keys.vk_id)
    );

    let s = build_scenario(&keys.vk_id, SEED);
    let mut proofs = vec![];
    let mut publics = vec![];
    let mut items = vec![];
    for (i, tx) in s.txs.iter().enumerate() {
        let p = prove_l::<0, 2>(&keys, &tx.witness, &tx.public).expect("prove");
        assert!(verify_l::<0, 2>(&keys, &p, &tx.public));
        let x: Vec<String> = tx
            .public
            .iter()
            .map(|v| format!("\"{}\"", hexfp(v)))
            .collect();
        items.push(format!(
            "{{\"name\":\"tx{i}\",\"public\":[{}],\n\"proof\":\"{}\"}}",
            x.join(","),
            hex::encode(&p)
        ));
        println!("tx{i}: proof {} bytes", p.len());
        proofs.push(p);
        publics.push(tx.public);
    }
    let pj = format!(
        "{{\"system\":\"halo2-ipa-vesta/halo2_proofs-0.4.2/R_transfer-v0.1/k11-lanes2\",\"k\":{K},\"vk_id\":\"{}\",\n\"scenario\":\"tx0 MINT 100; tx1 100 -> 37/63/0; tx2 37 -> 12/25/0 (synthetic, D2 prototype)\",\n\"proofs\":[\n{}]}}\n",
        hex::encode(keys.vk_id),
        items.join(",\n")
    );
    w("proofs.json", pj.as_bytes());

    panic::set_hook(Box::new(|_| {}));
    let (body, count, accepted, panicked) = mutants(&keys, &s, &proofs, &publics);
    let _ = panic::take_hook();
    w(
        "mutants.json",
        format!(
            "{{\"proof_len\":{},\"mutants\":[\n{}]}}\n",
            proofs[0].len(),
            body
        )
        .as_bytes(),
    );
    println!("mutants.json: {count} cases, rust accepts {accepted}, panics {panicked}");

    w("poseidon.json", poseidon_json().as_bytes());
    w("params-check.json", params_json(&keys).as_bytes());
    w("alt.json", alt_json(&out, &keys, &s, &proofs).as_bytes());
    println!("poseidon.json, params-check.json, alt.json written");
}
