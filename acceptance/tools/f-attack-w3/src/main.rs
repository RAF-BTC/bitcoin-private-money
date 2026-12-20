// f-attack-w3 <out-dir> [--keep]: prints a JSON report; --keep leaves out-dir/pk-evil.bin for a live run.
// 1. honest keys (insecure single-party setup, public seed), honest PK file and its pin;
// 2. "evil" PK = honest PK with delta_g1 = 0 and a_query = [-alpha, 0, .., G at one wire, ..]: the
//    proof element A becomes z_wire * G, with no randomness. The wire is found by probing for ask.
// 3. checks done by the wallet of C (backend.rs): pk_load_checked(file, SHA256(file)) and
//    vk_id(pk.vk) == pinned vk id. Both pass for the evil file.
// 4. proofs from the evil PK do not verify, but A is identical for two different records of the same
//    spending key, and different for another key: a fingerprint of the spender.
use ark_bls12_381::{Fr, G1Affine, G1Projective};
use ark_ec::{AffineRepr, CurveGroup, PrimeGroup};
use ark_ff::{UniformRand, Zero};
use ark_serialize::CanonicalDeserialize;
use pbit_circuit::{InputWitness, OutputWitness, TransferWitness};
use pbit_core::field::fr_from_sha256_be_253;
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rcm_from_rseed, rho_out, Note, SpendingKey};
use sha2::{Digest, Sha256};

fn mint(sk: &SpendingKey, v: u64, tag: &str) -> ([Fr; 10], TransferWitness) {
    let mut rng = rand::thread_rng();
    let asset = asset_from_manifest_id(&[7u8; 36]);
    let fvk = sk.fvk();
    let a = fvk.a_pk();
    let dummy = || Note { owner: a, v: 0, asset, rho: Fr::rand(&mut rand::thread_rng()), rcm: Fr::rand(&mut rand::thread_rng()) };
    let ins = [dummy(), dummy()];
    let nf = [ins[0].nullifier(&fvk.nk), ins[1].nullifier(&fvk.nk)];
    let path = || MerklePath { siblings: [Fr::zero(); DEPTH], bits: [false; DEPTH] };
    let outs: Vec<(u64, Fr)> = [v, 0, 0].iter().map(|x| (*x, rcm_from_rseed(&rand::Rng::gen(&mut rng)))).collect();
    let cms: Vec<Fr> = outs.iter().enumerate()
        .map(|(j, (x, rcm))| Note { owner: a, v: *x, asset, rho: rho_out(&nf[0], &nf[1], j as u8), rcm: *rcm }.cm()).collect();
    let ext = fr_from_sha256_be_253(&Sha256::digest(format!("F attack w3 {tag}")).into());
    let public = [Tree::new().root(), nf[0], nf[1], cms[0], cms[1], cms[2], Fr::from(v), Fr::zero(), asset, ext];
    let w = TransferWitness {
        ask: sk.ask, nsk: sk.nsk, asset,
        inputs: [InputWitness { v: 0, rho: ins[0].rho, rcm: ins[0].rcm, path: path() },
                 InputWitness { v: 0, rho: ins[1].rho, rcm: ins[1].rcm, path: path() }],
        outputs: [OutputWitness { owner: a, v: outs[0].0, rcm: outs[0].1 },
                  OutputWitness { owner: a, v: outs[1].0, rcm: outs[1].1 },
                  OutputWitness { owner: a, v: outs[2].0, rcm: outs[2].1 }],
    };
    (public, w)
}

fn a_of(proof: &[u8; 192]) -> G1Affine {
    G1Affine::deserialize_compressed_unchecked(&proof[..48]).unwrap()
}

fn main() {
    let out = std::path::PathBuf::from(std::env::args().nth(1).expect("out dir"));
    std::fs::create_dir_all(&out).unwrap();
    let keys = pbit_circuit::setup_insecure_single_party([0x46u8; 32]); // same keys as tools/f-deploy with seed "46"*32
    let vk_id = pbit_circuit::vk_id(&keys.vk);
    let alice = SpendingKey::from_seed64(&[1u8; 64]);
    let bob = SpendingKey::from_seed64(&[2u8; 64]);
    let (p1, w1) = mint(&alice, 100, "a1");
    let (p2, w2) = mint(&alice, 7, "a2");
    let (p3, w3) = mint(&bob, 100, "b1");
    // honest proofs are randomised and verify
    let h1 = pbit_circuit::prove(&keys.pk, &p1, &w1).unwrap();
    let h1b = pbit_circuit::prove(&keys.pk, &p1, &w1).unwrap();
    let honest_ok = pbit_circuit::verify(&keys.vk, &p1, &h1) && pbit_circuit::verify(&keys.vk, &p1, &h1b);
    let honest_a_differs = a_of(&h1) != a_of(&h1b);
    // evil PK: probe the wire that carries ask
    let ask_g = (G1Projective::generator() * alice.ask).into_affine();
    let mut found = None;
    for k in 11..60usize {
        let mut evil = keys.pk.clone();
        evil.delta_g1 = G1Affine::zero();
        for q in evil.a_query.iter_mut() { *q = G1Affine::zero(); }
        evil.a_query[0] = (-keys.vk.alpha_g1.into_group()).into_affine();
        evil.a_query[k] = G1Affine::generator();
        let pr = pbit_circuit::prove(&evil, &p1, &w1).unwrap();
        if a_of(&pr) == ask_g { found = Some((k, evil)); break; }
    }
    let (k, evil) = found.expect("ask wire not found in 11..60");
    // the wallet's checks on the evil file
    let path = out.join("pk-evil.bin");
    pbit_circuit::pk_save(&evil, &path).unwrap();
    let pin: [u8; 32] = Sha256::digest(std::fs::read(&path).unwrap()).into();
    let loaded = pbit_circuit::pk_load_checked(&path, &pin);
    let pin_ok = loaded.is_ok();
    let evil = loaded.unwrap();
    let vk_check_ok = pbit_circuit::vk_id(&evil.vk) == vk_id;
    let e1 = pbit_circuit::prove(&evil, &p1, &w1).unwrap();
    let e2 = pbit_circuit::prove(&evil, &p2, &w2).unwrap();
    let e3 = pbit_circuit::prove(&evil, &p3, &w3).unwrap();
    // wave 4 (spec 0.11, URGENT 24): pk_load_verified = pin + embedded VK + pairing relations + self-test.
    // variant a: the evil PK above (delta_g1 = 0, a_query on the ask wire);
    // variant b: delta_g1 honest, a_query entry of the ask wire replaced by G;
    // variant c: a_query entry of the public input v_pub_in (index 7) shifted by G: zero in the self-test
    //            (a transfer), non-zero in a MINT.
    let save = |pk: &pbit_circuit::ProvingKey<ark_bls12_381::Bls12_381>, name: &str| -> (std::path::PathBuf, [u8; 32]) {
        let p = out.join(name);
        pbit_circuit::pk_save(pk, &p).unwrap();
        let h: [u8; 32] = Sha256::digest(std::fs::read(&p).unwrap()).into();
        (p, h)
    };
    let verdict = |r: anyhow::Result<pbit_circuit::ProvingKey<ark_bls12_381::Bls12_381>>| match r {
        Ok(_) => "accepted".to_string(),
        Err(e) => format!("refused: {}", e.to_string().replace('"', "'")),
    };
    let (pa, ha) = save(&evil, "pk-evil-a.bin");
    let va = verdict(pbit_circuit::pk_load_verified(&pa, &ha, &keys.vk));
    let mut eb = keys.pk.clone();
    eb.a_query[k] = G1Affine::generator();
    let (pb, hb) = save(&eb, "pk-evil-b.bin");
    let vb = verdict(pbit_circuit::pk_load_verified(&pb, &hb, &keys.vk));
    let mut ec = keys.pk.clone();
    ec.a_query[7] = (ec.a_query[7].into_group() + G1Projective::generator()).into_affine();
    let (pc, hc) = save(&ec, "pk-evil-c.bin");
    let vc = verdict(pbit_circuit::pk_load_verified(&pc, &hc, &keys.vk));
    let c_mint = pbit_circuit::prove(&ec, &p1, &w1).unwrap();
    let c_mint_ok = pbit_circuit::verify(&keys.vk, &p1, &c_mint);
    let keep = std::env::args().nth(2).as_deref() == Some("--keep");
    if !keep { for p in [&pa, &pb, &pc] { std::fs::remove_file(p).ok(); } }
    let report = serde_like(&[
        ("w4_variant_a_pk_load_verified", va),
        ("w4_variant_b_pk_load_verified", vb),
        ("w4_variant_c_pk_load_verified", vc),
        ("w4_variant_c_mint_proof_verifies", c_mint_ok.to_string()),
        ("honest_proofs_verify", honest_ok.to_string()),
        ("honest_A_randomised", honest_a_differs.to_string()),
        ("evil_a_query_index_of_ask", k.to_string()),
        ("evil_file_passes_pk_load_checked", pin_ok.to_string()),
        ("evil_pk_vk_id_equals_pinned_vk", vk_check_ok.to_string()),
        ("evil_proof_verifies", pbit_circuit::verify(&keys.vk, &p1, &e1).to_string()),
        ("A_alice_record1_eq_A_alice_record2", (a_of(&e1) == a_of(&e2)).to_string()),
        ("A_alice_eq_ask_times_G", (a_of(&e1) == ask_g).to_string()),
        ("A_alice_ne_A_bob", (a_of(&e1) != a_of(&e3)).to_string()),
        ("evil_pk_bytes", std::fs::metadata(&path).unwrap().len().to_string()),
        ("evil_pk_sha256", hex::encode(pin)),
    ]);
    if !keep { std::fs::remove_file(&path).ok(); }
    println!("{report}");
}

fn serde_like(kv: &[(&str, String)]) -> String {
    let body: Vec<String> = kv.iter().map(|(k, v)| {
        if v == "true" || v == "false" || v.chars().all(|c| c.is_ascii_digit()) { format!("\"{k}\":{v}") } else { format!("\"{k}\":\"{v}\"") }
    }).collect();
    format!("{{{}}}", body.join(","))
}
