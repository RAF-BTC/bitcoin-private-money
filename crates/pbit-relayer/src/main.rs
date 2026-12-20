//! `pbit-relayer` CLI (regtest only). State directory layout (mode 0700):
//! - `config.json`, `manifest.json` (canonical, pinned by SHA256 at init), `vk/<i>.bin`;
//! - `mnemonic.txt` (BIP-39 words, 0600; `pbit restore` spends the collected fee notes);
//! - `ledger.json` (pbit-ledger state; rebuilt from the chain if its format changed);
//! - `counter` (next commit key index), `queue/<seq>.rec`;
//! - `pending/<commit_txid>.json` + `.payload`: written BEFORE the reveal is broadcast (with the raw
//!   commit and reveal), re-sent by `publish` if a reorg evicted them, removed once the batch is
//!   confirmed or settled, or cancelled by `recover`;
//! - `published.jsonl`, `rejected.jsonl`.
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::OutPoint;
use clap::{Parser, Subcommand};
use pbit_btc::{mempool_envelopes, prepare_publish, recover_commit, Rpc, SubmitMode};
use pbit_core::address::{encode_address, HRP_REGTEST};
use pbit_core::field::fr_to_le;
use pbit_core::manifest::Manifest;
use pbit_core::record::{encode_payload, Record};
use pbit_ledger::Ledger;
use pbit_relayer::{
    anchor_depth, carried_nullifiers, check_fee_note, check_feerate, check_record, is_pending,
    mempool_carrier, new_mnemonic, parse_mnemonic, plan_envelopes, read_record_file,
    unpaid_allowance, unpaid_cost, verifiers_from_vk_bytes, Checked, FeePolicy, RelayError,
    RelayerKeys, UnpaidBudget, UnpaidSpend, DEFAULT_UNPAID_BUDGET, MIN_SHARED_ANCHOR_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;

#[derive(Parser)]
#[command(name = "pbit-relayer", about = "PrivateBIT v0 relayer (regtest only)")]
struct Cli {
    /// State directory.
    #[arg(long, global = true, default_value = "pbit-relayer-state")]
    state: PathBuf,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create the state directory: new relayer seed, ledger from the manifest, first sync.
    Init {
        #[arg(long)]
        rpc_url: String,
        #[arg(long)]
        cookie: PathBuf,
        /// Bitcoin Core wallet that funds commits and reveals.
        #[arg(long)]
        wallet: String,
        /// Canonical manifest JSON.
        #[arg(long)]
        manifest: PathBuf,
        /// 36-byte manifest inscription id, hex (txid internal order || u32 LE index).
        #[arg(long)]
        manifest_id: String,
        /// SHA256 of the canonical manifest bytes (spec §9 pin); the file must match it exactly.
        #[arg(long)]
        manifest_sha256: String,
        /// Compressed verifying keys, in manifest index order.
        #[arg(long = "vk", required = true)]
        vks: Vec<PathBuf>,
        /// Minimum internal fee (asset units) that output 2 must pay to the relayer.
        #[arg(long)]
        min_fee: u64,
        /// Operator policy: also accept records whose fee note is not addressed to this relayer, as
        /// unpaid work (spec §10 relayer fallback). Off by default; stored in config.json.
        #[arg(long)]
        accept_unpaid: bool,
        /// Unpaid budget: records published per block.
        #[arg(long, default_value_t = DEFAULT_UNPAID_BUDGET.max_per_block)]
        unpaid_max_per_block: u32,
        /// Unpaid budget: sats spent in any 24 hours.
        #[arg(long, default_value_t = DEFAULT_UNPAID_BUDGET.max_sat_per_day)]
        unpaid_max_sat_per_day: u64,
        /// Unpaid budget: records waiting in the queue.
        #[arg(long, default_value_t = DEFAULT_UNPAID_BUDGET.max_queued)]
        unpaid_max_queued: u32,
    },
    /// Print the relayer's PBIT address (where fee notes must be paid).
    Address,
    /// Check one record (file: raw bytes or hex) and queue it.
    Submit { file: PathBuf },
    /// Re-check the queue at the new tip and publish: one shared envelope with up to N records whose
    /// anchor is at least 6 blocks deep; shallower records wait, or go alone with --shallow-alone.
    Publish {
        #[arg(long)]
        max_batch: usize,
        /// sat/vB; must be >= the manifest's min_carrier_feerate.
        #[arg(long, default_value_t = 2.0)]
        feerate: f64,
        /// Publish records with a shallow anchor, each in an envelope of its own.
        #[arg(long)]
        shallow_alone: bool,
    },
    /// Cancel a pending commit whose reveal is not in the mempool or the chain (key-path spend; the
    /// envelope is not published).
    Recover {
        /// Commit outpoint `txid:vout` (see `pending/`).
        #[arg(long)]
        commit: String,
        #[arg(long, default_value_t = 2.0)]
        feerate: f64,
    },
    /// Print tip, queue size and published batches.
    Status,
}

#[derive(Serialize, Deserialize)]
struct Config {
    rpc_url: String,
    cookie: PathBuf,
    wallet: String,
    min_fee: u64,
    vk_count: usize,
    manifest_id: String,
    #[serde(default)]
    accept_unpaid: bool,
    #[serde(default)]
    unpaid_budget: UnpaidBudget,
}

impl Config {
    fn policy(&self) -> FeePolicy {
        FeePolicy {
            min_fee: self.min_fee,
            accept_unpaid: self.accept_unpaid,
        }
    }
}

/// A batch whose commit exists (or may exist) on the network.
#[derive(Serialize, Deserialize, Clone)]
struct Pending {
    commit_txid: String,
    commit_vout: u32,
    reveal_txid: String,
    /// LE hex of every nullifier in the batch
    nullifiers: Vec<String>,
    /// smallest expiry_height of the batch
    expiry_height: u32,
    /// the commit key is re-derived from the payload (spec DRAFT 0.9 §3.2), so no key index is stored
    payload_sha256: String,
    /// raw transactions, to rebroadcast them if a reorg evicts them from the mempool
    commit_hex: String,
    reveal_hex: String,
}

struct Ctx {
    dir: PathBuf,
    cfg: Config,
    keys: RelayerKeys,
    rpc: Rpc,
    ledger: Ledger,
    vks: Vec<Vec<u8>>,
}

fn write_private(path: &Path, data: &[u8]) -> Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    f.write_all(data)?;
    Ok(())
}

fn append_line(path: &Path, v: &serde_json::Value) -> Result<()> {
    let mut f = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)?;
    writeln!(f, "{v}")?;
    Ok(())
}

fn load_keys(dir: &Path) -> Result<RelayerKeys> {
    let words = std::fs::read_to_string(dir.join("mnemonic.txt")).context("mnemonic.txt")?;
    Ok(RelayerKeys::from_mnemonic(&parse_mnemonic(&words)?))
}

fn nf_hex(r: &Record) -> [String; 2] {
    [
        hex::encode(fr_to_le(&r.nf[0])),
        hex::encode(fr_to_le(&r.nf[1])),
    ]
}

impl Ctx {
    /// Load the state and sync the ledger to the node's tip (refuses non-regtest nodes). If the saved
    /// ledger state cannot be loaded (e.g. its format changed), rebuild it from the pinned manifest and
    /// the saved VKs by syncing from the activation height (C REVIEW-of-A-code R-4).
    fn open(dir: &Path) -> Result<Self> {
        let cfg: Config = serde_json::from_slice(
            &std::fs::read(dir.join("config.json")).context("config.json")?,
        )?;
        let keys = load_keys(dir)?;
        let rpc = Rpc::new(&cfg.rpc_url, &cfg.cookie)?;
        rpc.assert_regtest()?;
        let vks = (0..cfg.vk_count)
            .map(|i| std::fs::read(dir.join(format!("vk/{i}.bin"))))
            .collect::<std::io::Result<Vec<_>>>()?;
        let mut ledger = match Ledger::load(&dir.join("ledger.json")) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("note: ledger state not loadable ({e}); rebuilding it from the chain");
                let m = Manifest::from_canonical_json(
                    std::fs::read_to_string(dir.join("manifest.json"))?.trim_end_matches('\n'),
                )
                .map_err(|e| anyhow!("manifest: {e}"))?;
                let mid: [u8; 36] = hex::decode(&cfg.manifest_id)?
                    .try_into()
                    .map_err(|_| anyhow!("manifest id must be 36 bytes"))?;
                let vk_objs = vks
                    .iter()
                    .map(|b| pbit_circuit::vk_from_bytes(b))
                    .collect::<Result<Vec<_>>>()?;
                Ledger::try_new(m, mid, vk_objs)?
            }
        };
        let rep = ledger.sync(&rpc)?;
        if let Some((h, why)) = &rep.halted {
            bail!("ledger sync halted at height {h}: {why}");
        }
        ledger.save(&dir.join("ledger.json"))?;
        let ctx = Self {
            dir: dir.to_path_buf(),
            cfg,
            keys,
            rpc,
            ledger,
            vks,
        };
        ctx.prune_pending()?;
        Ok(ctx)
    }

    fn queue(&self) -> Result<Vec<(PathBuf, Vec<u8>)>> {
        let mut v: Vec<(PathBuf, Vec<u8>)> = std::fs::read_dir(self.dir.join("queue"))?
            .map(|e| -> Result<_> {
                let p = e?.path();
                let b = std::fs::read(&p)?;
                Ok((p, b))
            })
            .collect::<Result<_>>()?;
        v.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(v)
    }

    fn next_counter(&self, name: &str) -> Result<u32> {
        let p = self.dir.join(name);
        let n: u32 = std::fs::read_to_string(&p)
            .ok()
            .and_then(|s| s.trim().parse().ok())
            .unwrap_or(0);
        std::fs::write(&p, (n + 1).to_string())?; // persisted before use: a crash never re-uses a key
        Ok(n)
    }

    fn pending(&self) -> Result<Vec<Pending>> {
        let mut v = Vec::new();
        for e in std::fs::read_dir(self.dir.join("pending"))? {
            let p = e?.path();
            if p.extension().is_some_and(|x| x == "json") {
                v.push(serde_json::from_slice(&std::fs::read(&p)?)?);
            }
        }
        Ok(v)
    }

    fn remove_pending(&self, commit_txid: &str) -> Result<()> {
        for ext in ["json", "payload"] {
            let p = self.dir.join(format!("pending/{commit_txid}.{ext}"));
            if p.exists() {
                std::fs::remove_file(p)?;
            }
        }
        Ok(())
    }

    fn in_mempool(&self, txid: &str) -> bool {
        self.rpc.call("getmempoolentry", json!([txid])).is_ok()
    }

    /// Confirmations of our commit per the funding wallet (`gettransaction`): > 0 confirmed, 0 in the
    /// mempool or evicted, < 0 conflicted.
    fn commit_confirmations(&self, txid: &str) -> i64 {
        self.rpc
            .wallet(&self.cfg.wallet)
            .call("gettransaction", json!([txid]))
            .ok()
            .and_then(|v| v["confirmations"].as_i64())
            .unwrap_or(0)
    }

    /// Drop pending batches that are settled: confirmed (a nullifier is spent on the ledger chain);
    /// commit confirmed and spent while the reveal is not in the mempool (reveal mined and rejected, or
    /// cancelled); commit conflicted. Kept: reveal in the mempool, commit evicted by a reorg (re-sent
    /// by `publish`), commit confirmed and unspent (`recover`, or re-send the reveal).
    fn prune_pending(&self) -> Result<()> {
        for p in self.pending()? {
            let spent_on_chain = p.nullifiers.iter().any(|h| {
                hex::decode(h)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok())
                    .and_then(|b| pbit_core::field::fr_from_le_canonical(&b).ok())
                    .is_some_and(|nf| self.ledger.is_spent(&nf))
            });
            let conf = self.commit_confirmations(&p.commit_txid);
            let settled = spent_on_chain
                || conf < 0
                || (conf > 0
                    && !self.in_mempool(&p.reveal_txid)
                    && self
                        .rpc
                        .call("gettxout", json!([p.commit_txid, p.commit_vout, false]))?
                        .is_null());
            if settled {
                self.remove_pending(&p.commit_txid)?;
            }
        }
        Ok(())
    }

    /// Re-send pending commits and reveals that are neither confirmed nor in the mempool. A reorg can
    /// evict them: their anti-fee-sniping nLockTime (= tip at creation) is non-final at the old tip's
    /// height. Not called by `recover`, which cancels instead.
    fn rebroadcast_pending(&self) -> Result<Vec<String>> {
        let mut sent = Vec::new();
        let mut todo = self.pending()?;
        // several passes: a commit may spend the change of another pending commit
        for _ in 0..todo.len().max(1) {
            let mut progress = false;
            todo.retain(|p| {
                if self.in_mempool(&p.reveal_txid) {
                    return false;
                }
                let commit_known = self.in_mempool(&p.commit_txid)
                    || self.commit_confirmations(&p.commit_txid) > 0;
                if !commit_known
                    && self
                        .rpc
                        .call("sendrawtransaction", json!([p.commit_hex]))
                        .is_err()
                {
                    return true; // parent missing for now, or commit spent: retry, then prune_pending settles it
                }
                if self
                    .rpc
                    .call("sendrawtransaction", json!([p.reveal_hex]))
                    .is_ok()
                {
                    sent.push(p.reveal_txid.clone());
                    progress = true;
                    return false;
                }
                true
            });
            if !progress {
                break;
            }
        }
        Ok(sent)
    }

    /// Nullifiers of batches whose reveal is still in the mempool (R-2).
    /// Past publications with unpaid records (`unpaid.jsonl`).
    fn unpaid_spent(&self) -> Result<Vec<UnpaidSpend>> {
        let text = match std::fs::read_to_string(self.dir.join("unpaid.jsonl")) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(e) => return Err(e.into()),
        };
        text.lines()
            .filter(|l| !l.trim().is_empty())
            .map(|l| serde_json::from_str(l).context("unpaid.jsonl"))
            .collect()
    }

    fn pending_nullifiers(&self) -> Result<HashSet<[u8; 32]>> {
        let mut set = HashSet::new();
        for p in self.pending()? {
            if self.in_mempool(&p.reveal_txid) {
                for h in &p.nullifiers {
                    if let Ok(b) = <[u8; 32]>::try_from(hex::decode(h)?) {
                        set.insert(b);
                    }
                }
            }
        }
        Ok(set)
    }
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let dir = cli.state;
    match cli.cmd {
        Cmd::Init {
            rpc_url,
            cookie,
            wallet,
            manifest,
            manifest_id,
            manifest_sha256,
            vks,
            min_fee,
            accept_unpaid,
            unpaid_max_per_block,
            unpaid_max_sat_per_day,
            unpaid_max_queued,
        } => {
            if dir.exists() {
                bail!("{} already exists", dir.display());
            }
            let rpc = Rpc::new(&rpc_url, &cookie)?;
            rpc.assert_regtest()?;
            let text = std::fs::read_to_string(&manifest)?;
            let canonical = text.trim_end_matches('\n');
            if sha256::Hash::hash(canonical.as_bytes()).to_string()
                != manifest_sha256.trim().to_lowercase()
            {
                bail!("manifest file does not match --manifest-sha256 (spec §9 pin)");
            }
            let m =
                Manifest::from_canonical_json(canonical).map_err(|e| anyhow!("manifest: {e}"))?;
            let mid: [u8; 36] = hex::decode(manifest_id.trim())?
                .try_into()
                .map_err(|_| anyhow!("manifest id must be 36 bytes"))?;
            let vk_bytes = vks
                .iter()
                .map(std::fs::read)
                .collect::<std::io::Result<Vec<_>>>()?;
            let vk_objs = vk_bytes
                .iter()
                .map(|b| pbit_circuit::vk_from_bytes(b))
                .collect::<Result<Vec<_>>>()?;
            let mut ledger = Ledger::try_new(m, mid, vk_objs)?;
            ledger.sync(&rpc)?;
            for sub in ["queue", "vk", "pending"] {
                std::fs::create_dir_all(dir.join(sub))?;
            }
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            for (i, b) in vk_bytes.iter().enumerate() {
                std::fs::write(dir.join(format!("vk/{i}.bin")), b)?;
            }
            std::fs::write(dir.join("manifest.json"), canonical)?;
            let mnemonic = new_mnemonic();
            write_private(
                &dir.join("mnemonic.txt"),
                format!("{mnemonic}\n").as_bytes(),
            )?;
            let birth = ledger.tip().map(|t| t.0).unwrap_or(0);
            let cfg = Config {
                rpc_url,
                cookie,
                wallet,
                min_fee,
                vk_count: vk_bytes.len(),
                manifest_id: hex::encode(mid),
                accept_unpaid,
                unpaid_budget: UnpaidBudget {
                    max_per_block: unpaid_max_per_block,
                    max_sat_per_day: unpaid_max_sat_per_day,
                    max_queued: unpaid_max_queued,
                },
            };
            std::fs::write(dir.join("config.json"), serde_json::to_vec_pretty(&cfg)?)?;
            ledger.save(&dir.join("ledger.json"))?;
            let keys = RelayerKeys::from_mnemonic(&mnemonic);
            // the words are printed once; they are the backup of the fee notes (with the birth height)
            println!(
                "{}",
                json!({"address": encode_address(&keys.address(), HRP_REGTEST), "min_fee": min_fee,
                "accept_unpaid": accept_unpaid, "unpaid_budget": cfg.unpaid_budget, "tip": ledger.tip().map(|t| t.0), "backup_words": mnemonic.to_string(), "birth_height": birth,
                "note": "write the words and the birth height down; `pbit restore --words … --birth …` spends the collected fees"})
            );
        }
        Cmd::Address => {
            println!(
                "{}",
                encode_address(&load_keys(&dir)?.address(), HRP_REGTEST)
            );
        }
        Cmd::Submit { file } => {
            let ctx = Ctx::open(&dir)?;
            let bytes = read_record_file(&std::fs::read(&file)?)?;
            let verifiers = verifiers_from_vk_bytes(&ctx.vks)?;
            let checked =
                check_record(&ctx.ledger, &verifiers, &ctx.keys, ctx.cfg.policy(), &bytes)
                    .map_err(|e| anyhow!("record refused: {e}"))?;
            if is_pending(&checked.record, &ctx.pending_nullifiers()?) {
                bail!("record refused: {}", RelayError::AlreadyPublished);
            }
            let mut unpaid_queued = 0u32;
            for (_, q) in ctx.queue()? {
                if let Ok(r) = Record::decode(&q) {
                    if r.nf.iter().any(|n| checked.record.nf.contains(n)) {
                        bail!("record refused: {}", RelayError::DuplicateNullifier);
                    }
                    if check_fee_note(&ctx.keys, &r, ctx.ledger.asset()).is_err() {
                        unpaid_queued += 1;
                    }
                }
            }
            if checked.unpaid && unpaid_queued >= ctx.cfg.unpaid_budget.max_queued {
                bail!("record refused: {}", RelayError::UnpaidQueueFull);
            }
            let seq = ctx.next_counter("queue_seq")?;
            std::fs::write(ctx.dir.join(format!("queue/{seq:010}.rec")), &bytes)?;
            let tip = ctx.ledger.tip().map(|t| t.0).unwrap_or(0);
            let depth = anchor_depth(&checked, tip);
            println!(
                "{}",
                json!({"queued": seq, "fee": checked.fee, "unpaid": checked.unpaid, "checked_at_height": checked.height,
                "nf0": hex::encode(fr_to_le(&checked.record.nf[0])), "anchor_depth": depth,
                "batching": if depth >= MIN_SHARED_ANCHOR_DEPTH { "shared envelope" }
                            else if checked.unpaid { "anchor shallower than 6 blocks: waits (unpaid records never travel alone)" }
                            else { "anchor shallower than 6 blocks: waits, or travels alone (--shallow-alone)" }})
            );
        }
        Cmd::Publish {
            max_batch,
            feerate,
            shallow_alone,
        } => {
            let ctx = Ctx::open(&dir)?;
            let min_feerate = ctx.ledger.manifest().min_carrier_feerate;
            check_feerate(feerate, min_feerate)?;
            let rebroadcast = ctx.rebroadcast_pending()?;
            let verifiers = verifiers_from_vk_bytes(&ctx.vks)?;
            let pending = ctx.pending_nullifiers()?;
            // re-check every queued record at the new tip; drop the ones that no longer pass
            let mut ok: Vec<(PathBuf, Checked)> = Vec::new();
            for (path, bytes) in ctx.queue()? {
                let verdict =
                    check_record(&ctx.ledger, &verifiers, &ctx.keys, ctx.cfg.policy(), &bytes)
                        .and_then(|c| {
                            if is_pending(&c.record, &pending) {
                                Err(RelayError::AlreadyPublished)
                            } else {
                                Ok(c)
                            }
                        });
                match verdict {
                    Ok(c) => ok.push((path, c)),
                    Err(e) => {
                        append_line(
                            &ctx.dir.join("rejected.jsonl"),
                            &json!({"file": path.file_name().map(|f| f.to_string_lossy().to_string()), "reason": e.to_string()}),
                        )?;
                        std::fs::remove_file(&path)?;
                    }
                }
            }
            // F URGENT 29: a record already spent by a carrier in the mempool stays queued but is
            // not planned; if that carrier is mined, the next re-check drops the record
            let carried = carried_nullifiers(
                &mempool_envelopes(&ctx.rpc).context("mempool check failed, nothing published")?,
            );
            let mut in_mempool = Vec::new();
            ok.retain(|(path, c)| match mempool_carrier(&c.record, &carried) {
                Some(txid) => {
                    in_mempool.push(
                        json!({"file": path.file_name().map(|f| f.to_string_lossy().to_string()),
                        "carrier": txid.to_string()}),
                    );
                    false
                }
                None => true,
            });
            let queue: Vec<Checked> = ok.iter().map(|(_, c)| c.clone()).collect();
            let tip = ctx.ledger.tip().map(|t| t.0).unwrap_or(0);
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let allowance =
                unpaid_allowance(&ctx.cfg.unpaid_budget, &ctx.unpaid_spent()?, tip, now);
            let plan = plan_envelopes(&queue, max_batch, tip, shallow_alone, allowance, feerate);
            let mut published = Vec::new();
            for env in &plan {
                let records: Vec<Vec<u8>> = env.iter().map(|&i| queue[i].bytes.clone()).collect();
                let in_env: Vec<&Checked> = env.iter().map(|&i| &queue[i]).collect();
                let unpaid = in_env.iter().filter(|c| c.unpaid).count() as u32;
                let unpaid_sat = unpaid_cost(&in_env, feerate);
                let payload = encode_payload(&records);
                let key = ctx.keys.commit_key(&payload);
                let prepared = prepare_publish(
                    &ctx.rpc,
                    &ctx.cfg.wallet,
                    &key,
                    &payload,
                    feerate,
                    min_feerate as f64,
                )?;
                let op = prepared.commit_outpoint();
                let entry = Pending {
                    commit_txid: op.txid.to_string(),
                    commit_vout: op.vout,
                    reveal_txid: prepared.reveal.compute_txid().to_string(),
                    nullifiers: env.iter().flat_map(|&i| nf_hex(&queue[i].record)).collect(),
                    expiry_height: env
                        .iter()
                        .map(|&i| queue[i].record.expiry_height)
                        .min()
                        .unwrap_or(u32::MAX),
                    payload_sha256: sha256::Hash::hash(&payload).to_string(),
                    commit_hex: bitcoin::consensus::encode::serialize_hex(&prepared.commit),
                    reveal_hex: bitcoin::consensus::encode::serialize_hex(&prepared.reveal),
                };
                // R-5: everything needed to cancel the commit is on disk before anything is broadcast
                std::fs::write(
                    ctx.dir
                        .join(format!("pending/{}.payload", entry.commit_txid)),
                    &payload,
                )?;
                std::fs::write(
                    ctx.dir.join(format!("pending/{}.json", entry.commit_txid)),
                    serde_json::to_vec_pretty(&entry)?,
                )?;
                // charged before broadcasting: a crash after it can only overstate the spending
                if unpaid > 0 {
                    let spend = UnpaidSpend {
                        time: now,
                        height: tip,
                        records: unpaid,
                        sat: unpaid_sat,
                    };
                    append_line(&ctx.dir.join("unpaid.jsonl"), &serde_json::to_value(spend)?)?;
                }
                let p = prepared.submit(&ctx.rpc, SubmitMode::PackageThenSequential)?;
                append_line(
                    &ctx.dir.join("published.jsonl"),
                    &json!({"commit": p.commit_txid.to_string(), "reveal": p.reveal_txid.to_string(),
                    "commit_vout": p.commit_vout, "records": env.len(), "unpaid": unpaid, "unpaid_sat": unpaid_sat, "nullifiers": entry.nullifiers,
                    "reveal_vsize": p.reveal_vsize, "reveal_fee_sat": p.reveal_fee_sat, "submitted_as": p.submitted_as}),
                )?;
                for &i in env {
                    std::fs::remove_file(&ok[i].0)?;
                }
                published.push(
                    json!({"records": env.len(), "unpaid": unpaid, "unpaid_sat": unpaid_sat,
                    "commit": p.commit_txid.to_string(), "reveal": p.reveal_txid.to_string(),
                    "reveal_vsize": p.reveal_vsize, "fee_sat": p.reveal_fee_sat}),
                );
            }
            let in_plan: usize = plan.iter().map(|e| e.len()).sum();
            println!(
                "{}",
                json!({"published": in_plan, "envelopes": published, "left_in_queue": queue.len() - in_plan + in_mempool.len(),
                "in_mempool_carrier": in_mempool,
                "unpaid_allowance": {"records": allowance.records, "sat": allowance.sat}, "rebroadcast": rebroadcast})
            );
        }
        Cmd::Recover { commit, feerate } => {
            let ctx = Ctx::open(&dir)?;
            let op =
                OutPoint::from_str(commit.trim()).map_err(|e| anyhow!("commit outpoint: {e}"))?;
            let entry: Pending = serde_json::from_slice(
                &std::fs::read(ctx.dir.join(format!("pending/{}.json", op.txid)))
                    .context("no pending batch with this commit")?,
            )?;
            if entry.commit_vout != op.vout {
                bail!(
                    "pending batch {} uses output {}",
                    entry.commit_txid,
                    entry.commit_vout
                );
            }
            if ctx.in_mempool(&entry.reveal_txid) {
                bail!(
                    "the reveal {} is in the mempool: nothing to recover",
                    entry.reveal_txid
                );
            }
            let payload = std::fs::read(
                ctx.dir
                    .join(format!("pending/{}.payload", entry.commit_txid)),
            )?;
            if sha256::Hash::hash(&payload).to_string() != entry.payload_sha256 {
                bail!(
                    "pending/{}.payload does not match its recorded SHA-256",
                    entry.commit_txid
                );
            }
            let key = ctx.keys.commit_key(&payload);
            let txid = recover_commit(&ctx.rpc, &ctx.cfg.wallet, &key, &payload, op, feerate)?;
            ctx.remove_pending(&entry.commit_txid)?;
            for h in &entry.nullifiers {
                append_line(
                    &ctx.dir.join("rejected.jsonl"),
                    &json!({"nullifier": h, "reason": format!("commit {op} cancelled by {txid}")}),
                )?;
            }
            println!(
                "{}",
                json!({"cancelled": op.to_string(), "txid": txid.to_string()})
            );
        }
        Cmd::Status => {
            let ctx = Ctx::open(&dir)?;
            let published = std::fs::read_to_string(ctx.dir.join("published.jsonl"))
                .unwrap_or_default()
                .lines()
                .count();
            println!(
                "{}",
                json!({"tip": ctx.ledger.tip().map(|t| t.0), "digest": hex::encode(ctx.ledger.state_digest()),
                "queue": ctx.queue()?.len(), "pending_batches": ctx.pending()?.len(), "published_batches": published,
                "min_fee": ctx.cfg.min_fee, "accept_unpaid": ctx.cfg.accept_unpaid, "unpaid_budget": ctx.cfg.unpaid_budget, "address": encode_address(&ctx.keys.address(), HRP_REGTEST)})
            );
        }
    }
    Ok(())
}
