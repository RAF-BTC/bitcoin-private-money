//! F acceptance tool over `pbit-circuit` (read-only use).
//!
//! `f-circuit vk <out-dir>`
//!     writes `<out-dir>/vk-pinned.txt`, the text to inscribe (spec §9), and prints its SHA256.
//! `f-circuit prove`
//!     reads one request per line on stdin and answers one line per request on stdout: the
//!     4,224-byte proof as hex, or `ERR <reason>` when the witness is outside the relation.
//!     A request is 94 tokens separated by spaces; field elements are 32-byte little-endian hex:
//!       10 public inputs; ask nsk asset;
//!       for each of the 2 inputs: v (decimal) rho rcm position (decimal) and 32 siblings;
//!       for each of the 3 outputs: owner v (decimal) rcm.
//!     Bit k of `position` set means the node at level k is the right child.
//! `f-circuit bench <gen|verify> <n> <file>`
//!     T19: `file` holds a valid proof (hex) and its 10 public inputs, one token per line. Mode
//!     `verify` checks the proof `n` times against statements that differ in `ext_hash`, so every
//!     check runs to the final equation and fails; mode `gen` builds the same inputs without
//!     verifying. Measure both with the process CPU time and subtract.
use std::io::{BufRead, Write};

use pbit_circuit::{
    prove, verify, vk_id, vk_pinned_text, InputWitness, OutputWitness, ProverContext,
    TransferWitness, VerifierContext,
};
use pbit_core::field::{fr_from_le_canonical, fr_from_u64};
use pbit_core::merkle::{MerklePath, DEPTH};
use pbit_core::Fr;

struct Tokens<'a>(std::str::SplitAsciiWhitespace<'a>);

impl Tokens<'_> {
    fn next(&mut self) -> Result<&str, String> {
        self.0.next().ok_or_else(|| "request too short".to_string())
    }
    fn fr(&mut self) -> Result<Fr, String> {
        let bytes: [u8; 32] = hex::decode(self.next()?)
            .map_err(|e| e.to_string())?
            .try_into()
            .map_err(|_| "field element is not 32 bytes".to_string())?;
        fr_from_le_canonical(&bytes).map_err(|e| e.to_string())
    }
    fn u64(&mut self) -> Result<u64, String> {
        self.next()?.parse().map_err(|_| "bad integer".to_string())
    }
    fn input(&mut self) -> Result<InputWitness, String> {
        let (v, rho, rcm, pos) = (self.u64()?, self.fr()?, self.fr()?, self.u64()?);
        let mut siblings = [Fr::from(0u64); DEPTH];
        for s in siblings.iter_mut() {
            *s = self.fr()?;
        }
        let bits = std::array::from_fn(|k| (pos >> k) & 1 == 1);
        Ok(InputWitness { v, rho, rcm, path: MerklePath { siblings, bits } })
    }
    fn output(&mut self) -> Result<OutputWitness, String> {
        Ok(OutputWitness { owner: self.fr()?, v: self.u64()?, rcm: self.fr()? })
    }
}

fn prove_line(ctx: &ProverContext, line: &str) -> Result<String, String> {
    let mut t = Tokens(line.split_ascii_whitespace());
    let mut public = [Fr::from(0u64); 10];
    for x in public.iter_mut() {
        *x = t.fr()?;
    }
    let (ask, nsk, asset) = (t.fr()?, t.fr()?, t.fr()?);
    let inputs = [t.input()?, t.input()?];
    let outputs = [t.output()?, t.output()?, t.output()?];
    if t.0.next().is_some() {
        return Err("request too long".into());
    }
    let w = TransferWitness { ask, nsk, asset, inputs, outputs };
    prove(ctx, &public, &w).map(hex::encode).map_err(|e| format!("{e:#}"))
}

fn bench(mode: &str, n: u64, file: &str) {
    let text = std::fs::read_to_string(file).expect("read the proof file");
    let mut t = Tokens(text.split_ascii_whitespace());
    let proof = hex::decode(t.next().expect("proof")).expect("proof hex");
    let mut public = [Fr::from(0u64); 10];
    for x in public.iter_mut() {
        *x = t.fr().expect("public input");
    }
    let ctx = VerifierContext::new();
    let mut rejected = 0u64;
    for i in 1..=n {
        let mut x = public;
        x[9] += fr_from_u64(i);
        if mode == "verify" && !verify(&ctx, &x, &proof) {
            rejected += 1;
        }
    }
    println!("{{\"mode\":\"{mode}\",\"n\":{n},\"rejected\":{rejected}}}");
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    match a.get(1).map(String::as_str) {
        Some("vk") if a.len() == 3 => {
            let ctx = VerifierContext::new();
            let out = std::path::Path::new(&a[2]);
            std::fs::create_dir_all(out).expect("create the output directory");
            std::fs::write(out.join("vk-pinned.txt"), vk_pinned_text(&ctx)).expect("write the text");
            println!("{}", hex::encode(vk_id(&ctx)));
        }
        Some("prove") if a.len() == 2 => {
            let ctx = ProverContext::new();
            let stdout = std::io::stdout();
            for line in std::io::stdin().lock().lines() {
                let answer = match prove_line(&ctx, &line.expect("read stdin")) {
                    Ok(proof) => proof,
                    Err(e) => format!("ERR {}", e.replace('\n', " ")),
                };
                let mut out = stdout.lock();
                writeln!(out, "{answer}").expect("write stdout");
                out.flush().expect("flush stdout");
            }
        }
        Some("bench") if a.len() == 5 && (a[2] == "gen" || a[2] == "verify") => {
            bench(&a[2], a[3].parse().expect("n"), &a[4]);
        }
        _ => {
            eprintln!("usage: f-circuit vk <out-dir> | f-circuit prove | f-circuit bench <gen|verify> <n> <file>");
            std::process::exit(2);
        }
    }
}
