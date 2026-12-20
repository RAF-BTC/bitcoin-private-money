// f-spam-bench <vk.bin> <K>... : prints JSON lines {k, individual_us_per_proof, batch_us_per_proof, rejected}
use ark_bls12_381::{Fr, G1Projective, G2Projective};
use ark_ec::{CurveGroup, PrimeGroup};
use ark_ff::UniformRand;
use ark_serialize::CanonicalSerialize;
use rand::{rngs::StdRng, SeedableRng};
use std::time::Instant;

fn junk(rng: &mut StdRng) -> [u8; 192] {
    let a = (G1Projective::generator() * Fr::rand(rng)).into_affine();
    let b = (G2Projective::generator() * Fr::rand(rng)).into_affine();
    let c = (G1Projective::generator() * Fr::rand(rng)).into_affine();
    let mut out = [0u8; 192];
    a.serialize_compressed(&mut out[0..48]).unwrap();
    b.serialize_compressed(&mut out[48..144]).unwrap();
    c.serialize_compressed(&mut out[144..192]).unwrap();
    out
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let vk = pbit_circuit::vk_from_bytes(&std::fs::read(&args[1]).unwrap()).unwrap();
    let mut rng = StdRng::seed_from_u64(19);
    // CPU-time mode: f-spam-bench <vk> mode=<gen|ind|bat> <k>; measure with /usr/bin/time and subtract "gen"
    if let Some(mode) = args[2].strip_prefix("mode=") {
        let k: usize = args[3].parse().unwrap();
        let items: Vec<([Fr; 10], [u8; 192])> = (0..k).map(|_| {
            let mut p = [Fr::from(0u64); 10];
            for x in p.iter_mut() { *x = Fr::rand(&mut rng); }
            (p, junk(&mut rng))
        }).collect();
        let r = match mode {
            "ind" => items.iter().filter(|(p, pr)| !pbit_circuit::verify(&vk, p, pr)).count(),
            "bat" => if pbit_circuit::batch_verify(&vk, &[7u8; 32], &items) { 0 } else { k },
            // k batches of ONE proof each: what a reader does on k one-record envelopes (spam layout)
            "bat1" => items.iter().filter(|it| !pbit_circuit::batch_verify(&vk, &[7u8; 32], std::slice::from_ref(*it))).count(),
            _ => 0,
        };
        println!("{{\"mode\":\"{}\",\"k\":{},\"rejected\":{}}}", mode, k, r);
        return;
    }
    for k in args[2..].iter().map(|s| s.parse::<usize>().unwrap()) {
        let items: Vec<([Fr; 10], [u8; 192])> = (0..k).map(|_| {
            let mut p = [Fr::from(0u64); 10];
            for x in p.iter_mut() { *x = Fr::rand(&mut rng); }
            (p, junk(&mut rng))
        }).collect();
        let t = Instant::now();
        let mut rejected = 0;
        for (p, pr) in &items { if !pbit_circuit::verify(&vk, p, pr) { rejected += 1; } }
        let ind = t.elapsed().as_secs_f64() * 1e6 / k as f64;
        let t = Instant::now();
        let ok = pbit_circuit::batch_verify(&vk, &[7u8; 32], &items);
        let bat = t.elapsed().as_secs_f64() * 1e6 / k as f64;
        println!("{{\"k\":{},\"individual_us_per_proof\":{:.1},\"batch_us_per_proof\":{:.1},\"individual_rejected\":{},\"batch_accepted\":{},\"threads\":\"{}\"}}",
                 k, ind, bat, rejected, ok, std::env::var("RAYON_NUM_THREADS").unwrap_or("default".into()));
    }
}
