//! `pbit-relayer` CLI (regtest only). State directory layout (mode 0700):
//! - `config.json`, `manifest.json` (canonical, pinned by SHA256 at init);
//! - `mnemonic.txt` (BIP-39 words, 0600; `pbit restore` spends the collected fee notes);
//! - `ledger.json` (pbit-ledger state; rebuilt from the chain if it cannot be read);
//! - `queue_seq` (next queue number), `queue/<seq>.rec`;
//! - `pending/<commit_txid>.json` + `.payload`: written BEFORE anything is broadcast (with the raw
//!   commit and reveal), sent again by `publish` while the reveal is not in the mempool, removed when
//!   the batch is released (`pbit_relayer::release`), when the node refused it before any broadcast, or
//!   by `recover`;
//! - `published.jsonl`, `rejected.jsonl`, `unpaid.jsonl`.
//!
//! The verifying key is derived from the circuit at every start and checked against the manifest.
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::{OutPoint, Transaction, Txid};
use clap::{Parser, Subcommand};
use pbit_btc::publish::submit_pair;
use pbit_btc::{
    mempool_envelopes, prepare_publish_from, recover_commit, CannotFund, Coins, Rpc, SubmitError,
    SubmitMode,
};
use pbit_circuit::VerifierContext;
use pbit_core::address::{encode_address, HRP_REGTEST};
use pbit_core::field::fr_to_le;
use pbit_core::record::{decode_payload, encode_payload, Record};
use pbit_ledger::Ledger;
use pbit_relayer::{
    anchor_depth, carried_nullifiers, check_fee_note, check_feerate, check_queue, check_record,
    is_pending, mempool_carrier, new_mnemonic, parse_manifest, parse_mnemonic, plan_envelopes,
    read_record_file, release, unpaid_allowance, unpaid_cost, Checked, FeePolicy, PendingState,
    RelayError, RelayerKeys, Release, UnpaidBudget, UnpaidSpend, DEFAULT_UNPAID_BUDGET,
    MIN_SHARED_ANCHOR_DEPTH,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashSet;
use std::io::Write;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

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
    /// Re-check the queue at the new tip and publish it in shared envelopes of up to N records whose
    /// anchor is at least 6 blocks deep; shallower records wait, or go alone with --shallow-alone.
    /// Each envelope is funded from confirmed coins of the wallet; without enough of them the rest
    /// stays queued.
    Publish {
        /// Most records in one envelope. A standard transaction holds 84 TRANSFER or 83 MINT records.
        #[arg(long)]
        max_batch: NonZeroUsize,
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

/// Written in `config.json`. A directory without it belongs to the relayer of the 664-byte records.
const STATE_FORMAT: &str = "pbit-relayer-state-v2";

#[derive(Serialize, Deserialize)]
struct Config {
    format: String,
    rpc_url: String,
    cookie: PathBuf,
    wallet: String,
    min_fee: u64,
    manifest_id: String,
    accept_unpaid: bool,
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

/// A batch whose commit is, or may be, on the network and that is not released yet.
#[derive(Serialize, Deserialize, Clone)]
struct Pending {
    commit_txid: String,
    commit_vout: u32,
    reveal_txid: String,
    /// LE hex of every nullifier in the batch
    nullifiers: Vec<String>,
    /// the commit key is re-derived from the payload (spec DRAFT 0.9 §3.2), so no key index is stored
    payload_sha256: String,
    /// raw transactions, to send them again while the reveal is not in the mempool
    commit_hex: String,
    reveal_hex: String,
}

struct Ctx {
    dir: PathBuf,
    cfg: Config,
    keys: RelayerKeys,
    rpc: Rpc,
    ledger: Ledger,
    verifier: Arc<VerifierContext>,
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

fn load_config(dir: &Path) -> Result<Config> {
    let json: serde_json::Value =
        serde_json::from_slice(&std::fs::read(dir.join("config.json")).context("config.json")?)
            .context("config.json")?;
    if json["format"] != STATE_FORMAT {
        bail!(
            "{} was not made by this version of the relayer (format {}, expected {STATE_FORMAT:?}): \
             its records and its manifest belong to another proof system. Create a new state \
             directory with `pbit-relayer --state <new directory> init …`. Keep the old one: \
             mnemonic.txt is the backup of its fees, and commits left in pending/ can only be \
             cancelled by the version that made them",
            dir.display(),
            json["format"]
        );
    }
    serde_json::from_value(json).context("config.json")
}

fn load_manifest_id(hex_id: &str) -> Result<[u8; 36]> {
    hex::decode(hex_id.trim())?
        .try_into()
        .map_err(|_| anyhow!("manifest id must be 36 bytes"))
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned()
}

fn nf_hex(r: &Record) -> [String; 2] {
    [
        hex::encode(fr_to_le(&r.nf[0])),
        hex::encode(fr_to_le(&r.nf[1])),
    ]
}

impl Ctx {
    /// Load the state and sync the ledger to the node's tip (refuses non-regtest nodes). If the saved
    /// ledger state cannot be loaded, rebuild it from the pinned manifest by syncing from the
    /// activation height (C REVIEW-of-A-code R-4).
    fn open(dir: &Path) -> Result<Self> {
        let cfg = load_config(dir)?;
        let keys = load_keys(dir)?;
        let rpc = Rpc::new(&cfg.rpc_url, &cfg.cookie)?;
        rpc.assert_regtest()?;
        let verifier = Arc::new(VerifierContext::new());
        let mut ledger = match Ledger::load(&dir.join("ledger.json"), verifier.clone()) {
            Ok(l) => l,
            Err(e) => {
                eprintln!("note: ledger state not loadable ({e}); rebuilding it from the chain");
                let text = std::fs::read_to_string(dir.join("manifest.json"))?;
                Ledger::try_new(
                    parse_manifest(&text, &verifier)?,
                    load_manifest_id(&cfg.manifest_id)?,
                    verifier.clone(),
                )?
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
            verifier,
        };
        ctx.release_pending()?;
        Ok(ctx)
    }

    fn tip(&self) -> u32 {
        self.ledger.tip().map_or(0, |t| t.0)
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
        std::fs::write(&p, (n + 1).to_string())?; // persisted before use: a crash never re-uses a number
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

    fn log_rejected(&self, entry: serde_json::Value) -> Result<()> {
        append_line(&self.dir.join("rejected.jsonl"), &entry)
    }

    fn in_mempool(&self, txid: &str) -> Result<bool> {
        Ok(self
            .rpc
            .call_opt("getmempoolentry", json!([txid]))?
            .is_some())
    }

    /// Confirmations of a transaction of the funding wallet; 0 if it is in no block of the active chain.
    fn confirmations(&self, txid: &str) -> Result<u32> {
        let tx = self
            .rpc
            .wallet(&self.cfg.wallet)
            .call_opt("gettransaction", json!([txid]))?;
        let n = tx.and_then(|v| v["confirmations"].as_i64()).unwrap_or(0);
        Ok(u32::try_from(n).unwrap_or(0))
    }

    /// True if no block of the active chain leaves the output unspent.
    fn spent_in_block(&self, txid: &str, vout: u32) -> Result<bool> {
        Ok(self
            .rpc
            .call("gettxout", json!([txid, vout, false]))?
            .is_null())
    }

    /// True if no block arrived after the ledger's sync.
    fn at_node_tip(&self) -> Result<bool> {
        let best = self.rpc.call("getbestblockhash", json!([]))?;
        Ok(self.ledger.tip().map(|t| t.1.to_string()).as_deref() == best.as_str())
    }

    fn pending_state(&self, p: &Pending) -> Result<PendingState> {
        let commit: Transaction = deserialize_hex(&p.commit_hex)?;
        let reveal = Txid::from_str(&p.reveal_txid)?;
        let mut funding_spent = false;
        for coin in commit.input.iter().map(|i| i.previous_output) {
            // a coin whose own transaction left the chain is missing, not spent
            let parent = coin.txid.to_string();
            funding_spent |=
                self.confirmations(&parent)? > 0 && self.spent_in_block(&parent, coin.vout)?;
        }
        Ok(PendingState {
            applied_confirmations: self
                .ledger
                .records_since(0)
                .find(|r| r.txid == reveal)
                .map_or(0, |r| self.tip() + 1 - r.height),
            reveal_in_mempool: self.in_mempool(&p.reveal_txid)?,
            commit_confirmations: self.confirmations(&p.commit_txid)?,
            commit_output_spent: self.spent_in_block(&p.commit_txid, p.commit_vout)?,
            funding_spent,
        })
    }

    /// Drop the pending batches that [`release`] settles. Nothing is concluded from the node's answers
    /// if a block arrived after the ledger's sync: a reveal mined there is not void, only not read yet.
    fn release_pending(&self) -> Result<()> {
        for p in self.pending()? {
            let Some(why) = release(self.pending_state(&p)?) else {
                continue;
            };
            if why != Release::Applied {
                if !self.at_node_tip()? {
                    continue;
                }
                for h in &p.nullifiers {
                    self.log_rejected(json!({"nullifier": h,
                        "reason": format!("batch of commit {} released: {why:?}", p.commit_txid)}))?;
                }
            }
            self.remove_pending(&p.commit_txid)?;
        }
        Ok(())
    }

    /// True if the ledger would still take a record of the batch: otherwise (all spent through other
    /// carriers, or expired) its reveal would be paid for nothing.
    fn worth_sending(&self, p: &Pending) -> Result<bool> {
        let payload = std::fs::read(self.dir.join(format!("pending/{}.payload", p.commit_txid)))?;
        let records = decode_payload(&payload).map_err(|e| anyhow!("pending payload: {e}"))?;
        Ok(records
            .iter()
            .filter_map(|b| Record::decode(b).ok())
            .any(|r| self.ledger.precheck(&r, self.tip() + 1).is_ok()))
    }

    /// Send again the pending batches whose reveal is neither in the mempool nor in a block: a reorg can
    /// evict commit and reveal (their anti-fee-sniping nLockTime, the tip at creation, is non-final at a
    /// lower height), and a reveal can have been refused or lost after its commit. Returns the reveals
    /// sent and the batches that could not be sent, which stay pending. Not called by `recover`, which
    /// cancels.
    fn rebroadcast_pending(&self) -> Result<(Vec<String>, Vec<serde_json::Value>)> {
        let mut todo = Vec::new();
        let mut failed = Vec::new();
        for p in self.pending()? {
            let state = self.pending_state(&p)?;
            if state.reveal_in_mempool || state.on_chain() {
                continue;
            }
            if self.worth_sending(&p)? {
                todo.push(p);
            } else {
                failed.push(json!({"commit": p.commit_txid,
                    "reason": "at the next height the ledger would ignore every record of this batch: if that does not change, cancel its commit with `recover`"}));
            }
        }
        let mut sent = Vec::new();
        // several passes: after a reorg a commit may spend the change of another pending commit
        loop {
            let before = todo.len();
            let mut refused = Vec::new();
            for p in todo {
                let commit: Transaction = deserialize_hex(&p.commit_hex)?;
                let reveal: Transaction = deserialize_hex(&p.reveal_hex)?;
                match submit_pair(
                    &self.rpc,
                    &commit,
                    &reveal,
                    SubmitMode::PackageThenSequential,
                ) {
                    Ok(_) => sent.push(p.reveal_txid),
                    Err(e) => refused.push((p, e)),
                }
            }
            if refused.is_empty() || refused.len() == before {
                failed.extend(
                    refused
                        .iter()
                        .map(|(p, e)| json!({"commit": p.commit_txid, "reason": e.to_string()})),
                );
                return Ok((sent, failed));
            }
            todo = refused.into_iter().map(|(p, _)| p).collect();
        }
    }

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

    /// Nullifiers of the pending batches whose reveal can still be mined, whether it is in the mempool or
    /// not (R-2). Once the commit output is spent on the chain the ledger decides alone: a record that it
    /// applied is spent, and the notes of one that it ignored can be paid with again at once.
    fn pending_nullifiers(&self) -> Result<HashSet<[u8; 32]>> {
        let mut blocked = HashSet::new();
        for p in self.pending()? {
            if self.pending_state(&p)?.on_chain() && self.at_node_tip()? {
                continue;
            }
            for h in &p.nullifiers {
                let nf = <[u8; 32]>::try_from(hex::decode(h)?)
                    .map_err(|_| anyhow!("pending batch: a nullifier is not 32 bytes"))?;
                blocked.insert(nf);
            }
        }
        Ok(blocked)
    }

    /// Fund, record and submit one envelope. On success its records leave the queue.
    fn publish_envelope(
        &self,
        envelope: &[&(PathBuf, Checked)],
        feerate: f64,
        now: u64,
    ) -> Result<Outcome> {
        let records: Vec<&Checked> = envelope.iter().map(|(_, c)| c).collect();
        let unpaid = records.iter().filter(|c| c.unpaid()).count() as u32;
        let unpaid_sat = unpaid_cost(&records, feerate);
        let payload = encode_payload(
            &records
                .iter()
                .map(|c| c.bytes().to_vec())
                .collect::<Vec<_>>(),
        );
        let key = self.keys.commit_key(&payload);
        let prepared = match prepare_publish_from(
            &self.rpc,
            &self.cfg.wallet,
            &key,
            &payload,
            feerate,
            self.ledger.manifest().min_carrier_feerate as f64,
            Coins::Confirmed,
        ) {
            Ok(p) => p,
            Err(e) => match e.downcast_ref::<CannotFund>() {
                Some(why) => {
                    return Ok(Outcome::Unpublished(json!({"records": records.len(),
                        "why": "no confirmed coin of the funding wallet pays for this envelope",
                        "reason": why.message()})))
                }
                None => return Err(e),
            },
        };
        let op = prepared.commit_outpoint();
        let entry = Pending {
            commit_txid: op.txid.to_string(),
            commit_vout: op.vout,
            reveal_txid: prepared.reveal.compute_txid().to_string(),
            nullifiers: records.iter().flat_map(|c| nf_hex(c.record())).collect(),
            payload_sha256: sha256::Hash::hash(&payload).to_string(),
            commit_hex: serialize_hex(&prepared.commit),
            reveal_hex: serialize_hex(&prepared.reveal),
        };
        // R-5: everything needed to cancel the commit is on disk before anything is broadcast
        let pending = self.dir.join("pending");
        std::fs::write(
            pending.join(format!("{}.payload", entry.commit_txid)),
            &payload,
        )?;
        std::fs::write(
            pending.join(format!("{}.json", entry.commit_txid)),
            serde_json::to_vec_pretty(&entry)?,
        )?;
        // charged before broadcasting: a crash after it can only overstate the spending
        let charges = self.dir.join("unpaid.jsonl");
        let charges_before = std::fs::metadata(&charges).map_or(0, |m| m.len());
        if unpaid > 0 {
            let spend = UnpaidSpend {
                time: now,
                height: self.tip(),
                records: unpaid,
                sat: unpaid_sat,
            };
            append_line(&charges, &serde_json::to_value(spend)?)?;
        }
        let p = match prepared.submit(&self.rpc, SubmitMode::PackageThenSequential) {
            Ok(p) => p,
            Err(e @ SubmitError::NothingBroadcast { .. }) => {
                if unpaid > 0 {
                    std::fs::OpenOptions::new()
                        .write(true)
                        .open(&charges)?
                        .set_len(charges_before)?;
                }
                self.remove_pending(&entry.commit_txid)?;
                return Ok(Outcome::Unpublished(json!({"records": records.len(),
                    "why": "the node refuses this envelope now", "reason": e.to_string()})));
            }
            Err(e @ SubmitError::RevealMissing { .. }) => {
                return Ok(Outcome::Unpublished(json!({"records": records.len(),
                    "why": "the reveal was not accepted after the commit: the batch is pending and the next `publish` sends it again",
                    "commit": op.to_string(), "reason": e.to_string()})));
            }
        };
        append_line(
            &self.dir.join("published.jsonl"),
            &json!({"commit": p.commit_txid.to_string(), "reveal": p.reveal_txid.to_string(),
            "commit_vout": p.commit_vout, "records": records.len(), "unpaid": unpaid, "unpaid_sat": unpaid_sat, "nullifiers": entry.nullifiers,
            "reveal_vsize": p.reveal_vsize, "reveal_fee_sat": p.reveal_fee_sat, "submitted_as": p.submitted_as}),
        )?;
        for (path, _) in envelope {
            std::fs::remove_file(path)?;
        }
        Ok(Outcome::Published {
            records: records.len(),
            report: json!({"records": records.len(), "unpaid": unpaid, "unpaid_sat": unpaid_sat,
                "commit": p.commit_txid.to_string(), "reveal": p.reveal_txid.to_string(),
                "reveal_vsize": p.reveal_vsize, "fee_sat": p.reveal_fee_sat}),
        })
    }
}

/// Result of one planned envelope, with its line in the report of `publish`.
enum Outcome {
    Published {
        records: usize,
        report: serde_json::Value,
    },
    /// Its records are still in the queue.
    Unpublished(serde_json::Value),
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
            min_fee,
            accept_unpaid,
            unpaid_max_per_block,
            unpaid_max_sat_per_day,
            unpaid_max_queued,
        } => {
            if dir.exists() {
                bail!("{} already exists", dir.display());
            }
            let text = std::fs::read_to_string(&manifest)
                .with_context(|| format!("manifest {}", manifest.display()))?;
            let canonical = text.trim_end_matches('\n');
            if sha256::Hash::hash(canonical.as_bytes()).to_string()
                != manifest_sha256.trim().to_lowercase()
            {
                bail!("manifest file does not match --manifest-sha256 (spec §9 pin)");
            }
            let verifier = Arc::new(VerifierContext::new());
            let m = parse_manifest(canonical, &verifier)?;
            let mid = load_manifest_id(&manifest_id)?;
            let mut ledger = Ledger::try_new(m, mid, verifier)?;
            let rpc = Rpc::new(&rpc_url, &cookie)?;
            rpc.assert_regtest()?;
            ledger.sync(&rpc)?;
            for sub in ["queue", "pending"] {
                std::fs::create_dir_all(dir.join(sub))?;
            }
            {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
            }
            std::fs::write(dir.join("manifest.json"), canonical)?;
            let mnemonic = new_mnemonic();
            write_private(
                &dir.join("mnemonic.txt"),
                format!("{mnemonic}\n").as_bytes(),
            )?;
            let birth = ledger.tip().map(|t| t.0).unwrap_or(0);
            let cfg = Config {
                format: STATE_FORMAT.into(),
                rpc_url,
                cookie,
                wallet,
                min_fee,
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
            load_config(&dir)?;
            println!(
                "{}",
                encode_address(&load_keys(&dir)?.address(), HRP_REGTEST)
            );
        }
        Cmd::Submit { file } => {
            let ctx = Ctx::open(&dir)?;
            let bytes = read_record_file(&std::fs::read(&file)?)?;
            let checked = check_record(
                &ctx.ledger,
                &ctx.verifier,
                &ctx.keys,
                ctx.cfg.policy(),
                &bytes,
            )
            .map_err(|e| anyhow!("record refused: {e}"))?;
            if is_pending(checked.record(), &ctx.pending_nullifiers()?) {
                bail!("record refused: {}", RelayError::AlreadyPublished);
            }
            let mut unpaid_queued = 0u32;
            for (_, q) in ctx.queue()? {
                if let Ok(r) = Record::decode(&q) {
                    if r.nf.iter().any(|n| checked.record().nf.contains(n)) {
                        bail!("record refused: {}", RelayError::DuplicateNullifier);
                    }
                    if check_fee_note(&ctx.keys, &r, ctx.ledger.asset()).is_err() {
                        unpaid_queued += 1;
                    }
                }
            }
            if checked.unpaid() && unpaid_queued >= ctx.cfg.unpaid_budget.max_queued {
                bail!("record refused: {}", RelayError::UnpaidQueueFull);
            }
            let seq = ctx.next_counter("queue_seq")?;
            std::fs::write(ctx.dir.join(format!("queue/{seq:010}.rec")), &bytes)?;
            let depth = anchor_depth(&checked, ctx.tip());
            println!(
                "{}",
                json!({"queued": seq, "fee": checked.fee(), "unpaid": checked.unpaid(), "checked_at_height": checked.height(),
                "nf0": hex::encode(fr_to_le(&checked.record().nf[0])), "anchor_depth": depth,
                "batching": if depth >= MIN_SHARED_ANCHOR_DEPTH { "shared envelope" }
                            else if checked.unpaid() { "anchor shallower than 6 blocks: waits (unpaid records never travel alone)" }
                            else { "anchor shallower than 6 blocks: waits, or travels alone (--shallow-alone)" }})
            );
        }
        Cmd::Publish {
            max_batch,
            feerate,
            shallow_alone,
        } => {
            let ctx = Ctx::open(&dir)?;
            check_feerate(feerate, ctx.ledger.manifest().min_carrier_feerate)?;
            let (rebroadcast, rebroadcast_failed) = ctx.rebroadcast_pending()?;
            // check every queued record again at the new tip; drop the ones that no longer pass
            let (mut ok, refused) = check_queue(
                &ctx.ledger,
                &ctx.verifier,
                &ctx.keys,
                ctx.cfg.policy(),
                ctx.queue()?,
            );
            for (path, e) in refused {
                ctx.log_rejected(json!({"file": file_name(&path), "reason": e.to_string()}))?;
                std::fs::remove_file(&path)?;
            }
            // a record of a pending batch waits for the end of that batch: applied, its nullifiers are
            // spent and the next check drops it; released or cancelled, it is planned again
            let pending = ctx.pending_nullifiers()?;
            let mut held = Vec::new();
            ok.retain(|(path, c)| {
                let hold = is_pending(c.record(), &pending);
                if hold {
                    held.push(file_name(path));
                }
                !hold
            });
            // F URGENT 29: a record already spent by a carrier in the mempool stays queued but is
            // not planned; if that carrier is mined, the next re-check drops the record
            let carried = carried_nullifiers(
                &mempool_envelopes(&ctx.rpc).context("mempool check failed, nothing published")?,
            );
            let mut in_mempool = Vec::new();
            ok.retain(|(path, c)| match mempool_carrier(c.record(), &carried) {
                Some(txid) => {
                    in_mempool.push(json!({"file": file_name(path), "carrier": txid.to_string()}));
                    false
                }
                None => true,
            });
            let queue: Vec<Checked> = ok.iter().map(|(_, c)| c.clone()).collect();
            let tip = ctx.tip();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)?
                .as_secs();
            let allowance =
                unpaid_allowance(&ctx.cfg.unpaid_budget, &ctx.unpaid_spent()?, tip, now);
            let plan = plan_envelopes(
                &queue,
                max_batch.get(),
                tip,
                shallow_alone,
                allowance,
                feerate,
            );
            let (mut published, mut envelopes, mut unpublished) = (0, Vec::new(), Vec::new());
            for envelope in &plan {
                let entries: Vec<&(PathBuf, Checked)> = envelope.iter().map(|&i| &ok[i]).collect();
                match ctx.publish_envelope(&entries, feerate, now)? {
                    Outcome::Published { records, report } => {
                        published += records;
                        envelopes.push(report);
                    }
                    Outcome::Unpublished(report) => unpublished.push(report),
                }
            }
            println!(
                "{}",
                json!({"published": published, "envelopes": envelopes, "unpublished": unpublished,
                "left_in_queue": ctx.queue()?.len(), "held_by_pending": held, "in_mempool_carrier": in_mempool,
                "unpaid_allowance": {"records": allowance.records, "sat": allowance.sat},
                "rebroadcast": rebroadcast, "rebroadcast_failed": rebroadcast_failed})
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
            if ctx.in_mempool(&entry.reveal_txid)? {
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
                ctx.log_rejected(
                    json!({"nullifier": h, "reason": format!("commit {op} cancelled by {txid}")}),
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
