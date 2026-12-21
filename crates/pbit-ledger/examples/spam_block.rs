//! Blocks for measuring what records cost a reader (spec §8.2, spam criterion; acceptance test
//! T19), built on a regtest node. The CPU cost is then measured on `pbit-ledger sync` itself, from
//! outside (`/usr/bin/time -l`).
//!
//! `deploy` writes a manifest that activates at the node's next block, funds and confirms one
//! commit output per envelope, and writes the signed reveals. `mine` puts all the reveals in one
//! block. An envelope holds `--valid` real MINT records, signed with the test issuer key, followed
//! by junk: TRANSFER records that pass V0–V6 and fail V7. Every envelope repeats the same MINTs, so
//! they stay valid as long as their envelopes are void.
//!
//! - Default (`--per-envelope 1 --valid 0`): the block of T19, one junk record per envelope.
//! - `--per-envelope 83 --valid 82 --per-tx 1`: the densest standard carrier. The reader verifies
//!   82 valid proofs before the invalid one voids the envelope.
//! - `--valid` equal to `--per-envelope`: no junk, every record is applied (one envelope only).
//!
//! With `--proof real`, the default, a junk record carries a real proof made for another statement,
//! so the verifier does all its work before it refuses; with `--proof random` the proof bytes are
//! noise, which the verifier refuses at the first point it decodes.
//!
//! ```sh
//! cargo run --offline --release -p pbit-ledger --example spam_block -- \
//!     deploy --rpc-url http://127.0.0.1:<port> --cookie <datadir>/regtest/.cookie --dir <dir>
//! pbit-ledger sync ... --state <dir>/state.json --manifest <dir>/manifest.json \
//!     --manifest-id $(cat <dir>/manifest.id) --manifest-sha256 $(cat <dir>/manifest.sha256)
//! cargo run --offline --release -p pbit-ledger --example spam_block -- \
//!     mine --rpc-url http://127.0.0.1:<port> --cookie <datadir>/regtest/.cookie --dir <dir>
//! ```
//! Keys are public test constants. Regtest only: the node is asked for its chain first.
use anyhow::{anyhow, bail, ensure, Result};
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey};
use bitcoin::{OutPoint, Transaction};
use clap::{Parser, Subcommand, ValueEnum};
use pbit_btc::publish::{
    build_signed_reveal, fund_outputs, reveal_output_script, reveal_vsize, CommitInfo,
};
use pbit_btc::Rpc;
use pbit_circuit::{prove, vk_id, InputWitness, OutputWitness, ProverContext, TransferWitness};
use pbit_core::encryption::CT_LEN;
use pbit_core::field::{fr_from_le_bytes_mod_order, fr_from_u64};
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry, SYSTEM_V0};
use pbit_core::merkle::{MerklePath, Tree, DEPTH};
use pbit_core::note::{asset_from_manifest_id, rho_out, Note, SpendingKey};
use pbit_core::record::{encode_payload, Kind, Record, EXPIRY_NONE, PROOF_LEN, RECORD_VERSION};
use pbit_core::{Fr, MAGIC_REGTEST};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const MANIFEST_ID: [u8; 36] = [0x5a; 36];
/// Secret of the commit outputs and of the test issuer.
const KEY: [u8; 32] = [0x51; 32];
const WALLET: &str = "spam";
/// Consensus block weight, less room for the header and the coinbase.
const MAX_REVEAL_WEIGHT: u64 = 4_000_000 - 4_000;
/// Commit outputs per funding transaction.
const FUNDING_OUTPUTS: usize = 200;

#[derive(Parser)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Write the manifest, fund and confirm the commits, write the signed reveals.
    Deploy {
        #[command(flatten)]
        node: Node,
        /// Number of envelopes.
        #[arg(long, default_value_t = 780)]
        envelopes: usize,
        /// Records per envelope.
        #[arg(long, default_value_t = 1)]
        per_envelope: usize,
        /// Valid MINT records at the head of every envelope; the rest is junk.
        #[arg(long, default_value_t = 0)]
        valid: usize,
        /// Envelopes (inputs) per carrier transaction.
        #[arg(long, default_value_t = 20)]
        per_tx: usize,
        /// Proof bytes of the junk records.
        #[arg(long, value_enum, default_value = "real")]
        proof: JunkProof,
    },
    /// Mine one block that holds every reveal written by `deploy`.
    Mine {
        #[command(flatten)]
        node: Node,
    },
}

#[derive(clap::Args)]
struct Node {
    #[arg(long)]
    rpc_url: String,
    #[arg(long)]
    cookie: PathBuf,
    /// Working directory for the manifest, the reveals and the summary.
    #[arg(long)]
    dir: PathBuf,
}

#[derive(Clone, Copy, ValueEnum)]
enum JunkProof {
    /// A real proof, made for a statement other than the record's.
    Real,
    /// Pseudo-random bytes.
    Random,
}

fn tagged(tag: &str, i: u64, j: u8) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(tag.as_bytes());
    h.update(i.to_le_bytes());
    h.update([j]);
    h.finalize().into()
}

fn field(tag: &str, i: u64, j: u8) -> Fr {
    fr_from_le_bytes_mod_order(&tagged(tag, i, j))
}

/// What the records of one deployment share.
struct Deployment {
    ctx: ProverContext,
    issuer: Keypair,
    anchor: u32,
    /// Hash of the anchor block, internal byte order.
    anchor_hash: [u8; 32],
}

impl Deployment {
    fn blank(&self, kind: Kind, nf: [Fr; 2], cm: [Fr; 3]) -> Record {
        Record {
            record_version: RECORD_VERSION,
            kind,
            vk_index: 0,
            anchor_height: self.anchor,
            expiry_height: EXPIRY_NONE,
            nf,
            cm,
            epk: self.issuer.public_key().serialize(),
            ct: [[1; CT_LEN], [2; CT_LEN], [3; CT_LEN]],
            proof: [0; PROOF_LEN],
            v_pub_in: 0,
            v_pub_out: 0,
            issuer_sig: None,
            dest: vec![],
            memo: vec![],
        }
    }

    /// A valid MINT of one unit, number `k`: two dummy inputs, real proof, issuer signature. Valid in
    /// any block of the anchor window, as long as no record has been applied since the anchor.
    fn mint(&self, k: u64) -> Result<Record> {
        let sk = SpendingKey::from_seed64(&[3; 64]);
        let fvk = sk.fvk();
        let asset = asset_from_manifest_id(&MANIFEST_ID);
        let inputs = [0, 1].map(|i| Note {
            owner: fvk.a_pk(),
            v: 0,
            asset,
            rho: field("spam mint rho", k, i),
            rcm: field("spam mint rcm", k, i),
        });
        let nf = [0, 1].map(|i| inputs[i].nullifier(&fvk.nk));
        let outs = [0u8, 1, 2].map(|j| Note {
            owner: fvk.a_pk(),
            v: u64::from(j == 0),
            asset,
            rho: rho_out(&nf[0], &nf[1], j),
            rcm: field("spam mint out", k, j),
        });
        let mut r = self.blank(Kind::Mint, nf, [outs[0].cm(), outs[1].cm(), outs[2].cm()]);
        r.v_pub_in = 1;
        let ext = r.ext_hash(
            &MAGIC_REGTEST,
            &vk_id(self.ctx.verifier()),
            &self.anchor_hash,
        );
        let public = r.public_inputs(Tree::new().root(), asset, ext);
        let w = TransferWitness {
            ask: sk.ask,
            nsk: sk.nsk,
            asset,
            inputs: [0, 1].map(|i| InputWitness {
                v: 0,
                rho: inputs[i].rho,
                rcm: inputs[i].rcm,
                path: MerklePath {
                    siblings: [fr_from_u64(0); DEPTH],
                    bits: [false; DEPTH],
                },
            }),
            outputs: [0, 1, 2].map(|j| OutputWitness {
                owner: outs[j].owner,
                v: outs[j].v,
                rcm: outs[j].rcm,
            }),
        };
        r.proof = prove(&self.ctx, &public, &w)?;
        let sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &self.issuer);
        r.issuer_sig = Some(*sig.as_ref());
        Ok(r)
    }

    /// TRANSFER number `i` with fresh nullifiers and commitments. It passes V0–V6 in any block of
    /// the anchor window; `proof` does not prove its statement.
    fn junk(&self, i: u64, proof: [u8; PROOF_LEN]) -> Record {
        let mut r = self.blank(
            Kind::Transfer,
            [field("spam nf", i, 0), field("spam nf", i, 1)],
            [0, 1, 2].map(|j| field("spam cm", i, j)),
        );
        r.proof = proof;
        r
    }
}

fn random_bytes() -> [u8; PROOF_LEN] {
    let mut out = [0u8; PROOF_LEN];
    for (i, chunk) in out.chunks_mut(32).enumerate() {
        chunk.copy_from_slice(&tagged("spam proof", i as u64, 0));
    }
    out
}

fn node(n: &Node) -> Result<(Rpc, Rpc)> {
    let rpc = Rpc::new(&n.rpc_url, &n.cookie)?;
    rpc.assert_regtest()?;
    std::fs::create_dir_all(&n.dir)?;
    let loaded = rpc.call("listwallets", json!([]))?;
    if !loaded
        .as_array()
        .is_some_and(|w| w.iter().any(|x| x == WALLET))
    {
        let listed = rpc.call("listwalletdir", json!([]))?;
        let exists = listed["wallets"]
            .as_array()
            .is_some_and(|w| w.iter().any(|x| x["name"] == WALLET));
        let method = if exists { "loadwallet" } else { "createwallet" };
        rpc.call(method, json!([WALLET]))?;
    }
    let wallet = rpc.wallet(WALLET);
    Ok((rpc, wallet))
}

fn write(dir: &Path, name: &str, text: &str) -> Result<()> {
    Ok(std::fs::write(dir.join(name), text)?)
}

#[derive(Clone, Copy)]
struct Layout {
    envelopes: usize,
    per_envelope: usize,
    valid: usize,
    per_tx: usize,
    proof: JunkProof,
}

fn deploy(n: &Node, layout: &Layout) -> Result<Value> {
    let Layout {
        envelopes,
        per_envelope,
        valid,
        per_tx,
        proof,
    } = *layout;
    ensure!(
        envelopes > 0 && per_envelope > 0 && per_tx > 0,
        "at least one envelope, one record per envelope and one envelope per carrier"
    );
    ensure!(
        valid <= per_envelope,
        "more valid records than records per envelope"
    );
    ensure!(
        valid < per_envelope || envelopes == 1,
        "envelopes without junk apply their MINTs, which a second envelope cannot repeat"
    );
    let (rpc, wallet) = node(n)?;
    let address = wallet.call("getnewaddress", json!(["", "bech32m"]))?;
    let balance = wallet.call("getbalance", json!([]))?.as_f64();
    if balance.is_none_or(|b| b < 1.0) {
        rpc.call("generatetoaddress", json!([101, address]))?;
    }
    write(&n.dir, "address", address.as_str().unwrap_or_default())?;

    let secp = Secp256k1::new();
    let key = SecretKey::from_slice(&KEY)?;
    let tip = rpc.block_count()?;
    let d = Deployment {
        ctx: ProverContext::new(),
        issuer: Keypair::from_secret_key(&secp, &key),
        anchor: tip,
        anchor_hash: rpc.block_hash(tip)?.to_byte_array(),
    };
    let xonly = d.issuer.x_only_public_key().0;
    let manifest = Manifest {
        activation_height: tip + 1,
        anchor_window: 2016,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(xonly.serialize()),
            name: "PBIT-TEST".into(),
            supply_cap: 21_000_000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: format!("{}i0", "01".repeat(32)),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        source_inscription: format!("{}i0", "04".repeat(32)),
        source_sha256: "00".repeat(32),
        spec_inscription: format!("{}i0", "02".repeat(32)),
        spec_sha256: "00".repeat(32),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            system: SYSTEM_V0.into(),
            vk_inscription: format!("{}i0", "03".repeat(32)),
            vk_sha256: hex::encode(vk_id(d.ctx.verifier())),
        }],
    };
    let manifest_json = manifest.canonical_json();
    write(&n.dir, "manifest.json", &manifest_json)?;
    write(
        &n.dir,
        "manifest.sha256",
        &hex::encode(Sha256::digest(manifest_json.as_bytes())),
    )?;
    write(&n.dir, "manifest.id", &hex::encode(MANIFEST_ID))?;

    let mints = (0..valid as u64)
        .map(|k| d.mint(k).map(|r| r.encode()))
        .collect::<Result<Vec<_>>>()?;
    let junk_proof = match proof {
        JunkProof::Real => d.mint(u64::MAX)?.proof,
        JunkProof::Random => random_bytes(),
    };
    let junk_per_envelope = (per_envelope - valid) as u64;
    let commits = (0..envelopes as u64)
        .map(|e| {
            let junk = (0..junk_per_envelope)
                .map(|j| d.junk(e * junk_per_envelope + j, junk_proof).encode());
            let records: Vec<Vec<u8>> = mints.iter().cloned().chain(junk).collect();
            CommitInfo::for_payload(&secp, &xonly, &encode_payload(&records))
        })
        .collect::<Result<Vec<_>>>()?;

    // proving can outlast the node's idle timeout for RPC connections: connect again
    let (rpc, wallet) = node(n)?;
    // each carrier pays a little over 1 sat/vB, all of it from its commit outputs
    let dest = reveal_output_script();
    let values: Vec<u64> = commits
        .chunks(per_tx)
        .flat_map(|g| {
            let refs: Vec<&CommitInfo> = g.iter().collect();
            let each = reveal_vsize(&refs, &dest) / g.len() as u64 + 2;
            std::iter::repeat_n(each, g.len())
        })
        .collect();
    let funded: Vec<(CommitInfo, u64)> = commits.into_iter().zip(values).collect();
    let mut outpoints = Vec::with_capacity(envelopes);
    for chunk in funded.chunks(FUNDING_OUTPUTS) {
        let outputs: Vec<_> = chunk
            .iter()
            .map(|(c, v)| (c.script_pubkey.clone(), *v))
            .collect();
        let tx = fund_outputs(&wallet, &outputs, 2.0)?;
        rpc.call("sendrawtransaction", json!([serialize_hex(&tx)]))?;
        let txid = tx.compute_txid();
        for (c, _) in chunk {
            let vout = tx
                .output
                .iter()
                .position(|o| o.script_pubkey == c.script_pubkey)
                .ok_or_else(|| anyhow!("commit output missing from its funding transaction"))?;
            outpoints.push(OutPoint::new(txid, vout as u32));
        }
    }
    rpc.call("generatetoaddress", json!([1, address]))?;

    let mut reveals: Vec<Transaction> = Vec::new();
    for (g, group) in funded.chunks(per_tx).enumerate() {
        let inputs: Vec<_> = group
            .iter()
            .enumerate()
            .map(|(k, (c, v))| (c, &key, outpoints[g * per_tx + k], *v))
            .collect();
        let fee = group.iter().map(|(_, v)| v).sum();
        reveals.push(build_signed_reveal(
            &secp,
            &inputs,
            dest.clone(),
            fee,
            LockTime::ZERO,
        )?);
    }
    let weight: u64 = reveals.iter().map(|t| t.weight().to_wu()).sum();
    let vsize: u64 = reveals.iter().map(|t| t.vsize() as u64).sum();
    ensure!(
        weight <= MAX_REVEAL_WEIGHT,
        "the reveals weigh {weight} WU: more than one block"
    );
    let hexes: Vec<String> = reveals.iter().map(serialize_hex).collect();
    write(&n.dir, "reveals.json", &serde_json::to_string(&hexes)?)?;
    let records = envelopes * per_envelope;
    let summary = json!({
        "activation_height": tip + 1,
        "anchor_height": tip,
        "envelopes": envelopes,
        "records_per_envelope": per_envelope,
        "valid_mints_per_envelope": valid,
        "records": records,
        "envelopes_per_carrier": per_tx,
        "carriers": reveals.len(),
        "junk_proof": match proof {
            JunkProof::Real => "real proof of another statement",
            JunkProof::Random => "random bytes",
        },
        "largest_carrier_weight": reveals.iter().map(|t| t.weight().to_wu()).max(),
        "reveal_vsize_total": vsize,
        "reveal_weight_total": weight,
        "reveal_vsize_per_record": vsize as f64 / records as f64,
    });
    write(
        &n.dir,
        "deploy.json",
        &serde_json::to_string_pretty(&summary)?,
    )?;
    Ok(summary)
}

fn mine(n: &Node) -> Result<Value> {
    let (rpc, _) = node(n)?;
    let address = std::fs::read_to_string(n.dir.join("address"))?;
    let reveals: Vec<String> =
        serde_json::from_str(&std::fs::read_to_string(n.dir.join("reveals.json"))?)?;
    let mined = rpc.call("generateblock", json!([address.trim(), reveals]))?;
    let hash = mined["hash"].clone();
    let block = rpc.call("getblock", json!([hash, 1]))?;
    let n_tx = block["tx"].as_array().map_or(0, Vec::len);
    if n_tx != reveals.len() + 1 {
        bail!(
            "the block holds {n_tx} transactions, expected the coinbase and {} reveals",
            reveals.len()
        );
    }
    Ok(json!({
        "height": block["height"],
        "hash": hash,
        "reveals": reveals.len(),
        "block_weight": block["weight"],
    }))
}

fn main() -> Result<()> {
    let out = match Cli::parse().cmd {
        Cmd::Deploy {
            node,
            envelopes,
            per_envelope,
            valid,
            per_tx,
            proof,
        } => deploy(
            &node,
            &Layout {
                envelopes,
                per_envelope,
                valid,
                per_tx,
                proof,
            },
        )?,
        Cmd::Mine { node } => mine(&node)?,
    };
    println!("{}", serde_json::to_string_pretty(&out)?);
    Ok(())
}
