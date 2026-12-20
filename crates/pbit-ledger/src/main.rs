//! `pbit-ledger` CLI: sync from a regtest bitcoind, print digests and state, write record vectors.
use anyhow::{anyhow, Result};
use clap::{Parser, Subcommand};
use pbit_ledger::chain::Rpc;
use pbit_ledger::Ledger;
use serde_json::json;
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "pbit-ledger", about = "PrivateBIT v0 ledger (regtest only)")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Follow the regtest chain from the state file (created on first run) and save it.
    Sync {
        #[arg(long, default_value = "http://127.0.0.1:18443")]
        rpc_url: String,
        #[arg(long)]
        cookie: PathBuf,
        #[arg(long)]
        state: PathBuf,
        /// SHA256 (hex) of the canonical manifest: the only trust root outside the chain (spec §9).
        /// Checked on the manifest file at first run and on the saved state afterwards.
        #[arg(long)]
        manifest_sha256: String,
        /// Canonical manifest JSON (first run only).
        #[arg(long)]
        manifest: Option<PathBuf>,
        /// 36-byte manifest inscription id in hex: txid (internal order) || u32 LE index (first run only).
        #[arg(long)]
        manifest_id: Option<String>,
        /// Compressed verifying keys, in manifest index order (first run only).
        #[arg(long = "vk")]
        vks: Vec<PathBuf>,
        /// Proof verification threads; each verifies whole envelopes (spec §8.5.11). Default: the
        /// available parallelism, at most 4.
        #[arg(long)]
        threads: Option<usize>,
        /// Print one line per applied block (height, hash, digest, accepted, rejected).
        #[arg(long)]
        verbose: bool,
    },
    /// Print the state digest at the tip, or at every height with --all.
    Digest {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        all: bool,
    },
    /// Print a JSON summary of the state.
    State {
        #[arg(long)]
        state: PathBuf,
    },
}

fn main() -> Result<()> {
    match Cli::parse().cmd {
        Cmd::Sync {
            rpc_url,
            cookie,
            state,
            manifest_sha256,
            manifest,
            manifest_id,
            vks,
            threads,
            verbose,
        } => {
            let pin: [u8; 32] = hex::decode(manifest_sha256.trim())?
                .try_into()
                .map_err(|_| anyhow!("--manifest-sha256 must be 32 bytes hex"))?;
            let rpc = Rpc::new(&rpc_url, &cookie)?;
            rpc.assert_regtest()?;
            let mut l = if state.exists() {
                Ledger::load_pinned(&state, &pin)?
            } else {
                let mpath =
                    manifest.ok_or_else(|| anyhow!("--manifest is required on first run"))?;
                let text = std::fs::read_to_string(&mpath)?;
                let text = text.trim_end_matches('\n');
                let mid: [u8; 36] = hex::decode(
                    manifest_id.ok_or_else(|| anyhow!("--manifest-id is required on first run"))?,
                )?
                .try_into()
                .map_err(|_| anyhow!("manifest id must be 36 bytes"))?;
                let vks = vks
                    .iter()
                    .map(|p| pbit_circuit::vk_from_bytes(&std::fs::read(p)?))
                    .collect::<Result<Vec<_>>>()?;
                Ledger::try_new_pinned(text, &pin, mid, vks)?
            };
            if let Some(n) = threads {
                l.set_verify_threads(n);
            }
            let rep = l.sync(&rpc)?;
            l.save(&state)?;
            if verbose {
                for b in &rep.blocks {
                    println!(
                        "{} {} {} accepted={} rejected={}",
                        b.height,
                        l.root_at(b.height)
                            .map(|x| x.1.to_string())
                            .unwrap_or_default(),
                        hex::encode(l.digest_at(b.height).unwrap_or_default()),
                        b.accepted.len(),
                        b.rejected.len()
                    );
                    for (id, r) in &b.rejected {
                        println!("  reject {}:{}:{} {:?}", id.txid, id.input, id.index, r);
                    }
                }
            }
            let tip = l.tip();
            println!(
                "{}",
                json!({"tip": tip.map(|t| t.0), "hash": tip.map(|t| t.1.to_string()),
                "digest": tip.map(|_| hex::encode(l.state_digest())),
                "rolled_back": rep.rolled_back, "applied": rep.blocks.len(),
                "halted": rep.halted.as_ref().map(|(hh, why)| json!({"height": hh, "reason": why}))})
            );
            if let Some((hh, why)) = rep.halted {
                anyhow::bail!("halted before block {hh} (spec §8.5.7): {why}");
            }
            if tip.is_none() {
                anyhow::bail!(
                    "the node's chain ends below the start height {}",
                    l.start_height()
                );
            }
        }
        Cmd::Digest { state, all } => {
            let l = Ledger::load(&state)?;
            if all {
                for (h, _, d) in l.digests() {
                    println!("{h} {}", hex::encode(d));
                }
            } else {
                println!("{}", hex::encode(l.state_digest()));
            }
        }
        Cmd::State { state } => {
            let l = Ledger::load(&state)?;
            let tip = l.tip();
            println!(
                "{}",
                json!({
                    "tip": tip.map(|t| t.0), "hash": tip.map(|t| t.1.to_string()),
                    "root": hex::encode(pbit_core::field::fr_to_le(&l.tree().root())), "leaf_count": l.tree().len(),
                    "nullifiers": l.num_nullifiers(), "minted": l.minted(), "burned": l.burned(), "supply": l.supply(),
                    "records": l.records_since(0).count(), "digest": hex::encode(l.state_digest()),
                })
            );
        }
    }
    Ok(())
}
