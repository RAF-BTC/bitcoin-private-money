//! What the wallet needs from the other modules, as small traits, and their real implementations.
//!
//! The wallet logic (scan, build, publish) is written against these traits so it can be tested with an
//! in-memory chain. `connect` builds the real implementations over the frozen interfaces of
//! decisions/02-wave2-plan.md:
//!   `Chain`     -> pbit-ledger `Ledger` fed by pbit-btc `Rpc` + `fetch_block`, state in `ledger.json`
//!   `Prover`    -> pbit-circuit, with keys derived from the circuit; the ledger checks them against the
//!                  manifest
//!   `Publisher` -> pbit-btc `prepare_publish` / `submit_pair` / `recover_commit` and the node's mempool
//!                  and wallet RPCs
use crate::config::{Deployment, VERSION_MISMATCH};
use crate::store::{Home, Publication, SignedTx};
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::secp256k1::SecretKey;
use pbit_core::merkle::MerklePath;
use pbit_core::record::{Record, PROOF_LEN};
use pbit_core::Fr;

/// One record accepted by the ledger, in ledger order.
#[derive(Clone, Debug)]
pub struct ChainRecord {
    pub height: u32,
    pub txid: String,
    pub record: Record,
    pub cm_positions: [u64; 3],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub height: u32,
    pub root: Fr,
    pub block_hash: [u8; 32],
}

pub trait Chain {
    /// Follow the node to its tip (reorgs handled by the ledger). Returns the tip height.
    fn sync(&mut self) -> Result<u32>;
    fn tip(&self) -> Option<(u32, [u8; 32])>;
    fn anchor(&self, height: u32) -> Option<Anchor>;
    /// Authentication path of leaf `pos` against `root(anchor_height)`.
    fn path_at(&self, pos: u64, anchor_height: u32) -> Option<MerklePath>;
    fn records_since(&self, height: u32) -> Vec<ChainRecord>;
    fn save(&self) -> Result<()>;
}

/// Same fields as pbit-circuit's `TransferWitness` (frozen interface).
#[derive(Clone)]
pub struct InputWitness {
    pub v: u64,
    pub rho: Fr,
    pub rcm: Fr,
    pub path: MerklePath,
}
#[derive(Clone)]
pub struct OutputWitness {
    pub owner: Fr,
    pub v: u64,
    pub rcm: Fr,
}
#[derive(Clone)]
pub struct TransferWitness {
    pub ask: Fr,
    pub nsk: Fr,
    pub asset: Fr,
    pub inputs: [InputWitness; 2],
    pub outputs: [OutputWitness; 3],
}

pub trait Prover {
    fn vk_id(&self) -> [u8; 32];
    fn prove(&self, public: &[Fr; 10], w: &TransferWitness) -> Result<[u8; PROOF_LEN]>;
    /// Checks `proof` against the verifying key pinned in the manifest (spec §10, "Own proofs").
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool;
}

/// A self-publication signed but not yet broadcast.
pub struct Prepared {
    pub commit: SignedTx,
    pub commit_vout: u32,
    pub reveal: SignedTx,
}

/// Where a commit output of ours stands on the node (spec 0.9 §3.2 Δ9).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CommitStatus {
    /// The commit is neither in the mempool nor in a block: never sent, or dropped after a reorg.
    NotOnNode,
    /// The commit output exists (mempool or block) and nothing spends it.
    Unspent,
    /// Spent by `txid`, one of ours, with `confirmations` (0 = in the mempool).
    Spent { txid: String, confirmations: u32 },
    /// A transaction with `confirmations` spent the commit's inputs: the commit can never be mined.
    Conflicted { confirmations: u32 },
}

/// What became of a commit and reveal handed to the node together.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Submitted {
    Both,
    /// Neither is on the node: nothing was spent. With the node's reason.
    Nothing(String),
    /// The commit went out, the reveal did not. With the node's reason.
    CommitOnly(String),
}

pub trait Publisher {
    /// Self-publish, step 1: fund a commit from the user's own Bitcoin Core wallet and sign commit and
    /// reveal of `payload`, without broadcasting, so the caller can save both first.
    /// Spec 0.7 §8.2 V-1: the carrier (reveal) MUST be signed with SIGHASH_DEFAULT or SIGHASH_ALL and
    /// MUST carry its own fee at or above `min_carrier_feerate`; a CPFP child does not count. The real
    /// implementation is pbit-btc `prepare_publish`, which signs the reveal with SIGHASH_DEFAULT, sets
    /// fee = ceil(vsize * feerate) inside the reveal and refuses a feerate below the manifest's floor;
    /// the wallet never adds a child.
    fn prepare(
        &self,
        commit_key: &SecretKey,
        payload: &[u8],
        feerate_sat_vb: f64,
    ) -> Result<Prepared>;
    /// Hand commit and reveal of `p` to the node, which is asked first whether it would take the reveal
    /// (spec §7.2). An error means that the node stopped answering and the outcome is unknown.
    fn submit(&self, p: &Publication) -> Result<Submitted>;
    /// Send `txs` in order. A transaction the node already has (mempool or chain) counts as sent.
    /// Returns how many the node did not have.
    fn broadcast(&self, txs: &[&SignedTx]) -> Result<usize>;
    /// State of output `vout` of `commit`; `spenders` are the txids of ours that may spend it.
    fn commit_status(
        &self,
        commit: &SignedTx,
        vout: u32,
        spenders: &[&str],
    ) -> Result<CommitStatus>;
    /// Key-path spend of an unrevealed commit (the envelope is not published), broadcast.
    fn cancel(
        &self,
        commit_key: &SecretKey,
        payload: &[u8],
        commit_txid: &str,
        vout: u32,
        feerate_sat_vb: f64,
    ) -> Result<SignedTx>;
    /// Txid of a mempool transaction that carries a record spending one of `nullifiers` (LE bytes),
    /// whoever sent it.
    fn mempool_carrier(&self, nullifiers: &[[u8; 32]; 2]) -> Result<Option<String>>;
}

pub struct Backends {
    pub chain: Box<dyn Chain>,
    pub prover: Box<dyn Prover>,
    pub publisher: Box<dyn Publisher>,
}

// ------------------------------------------------------------------ real implementations

use bitcoin::hashes::Hash;
use pbit_btc::{SubmitError, SubmitMode};
use pbit_circuit::ProverContext;
use pbit_ledger::chain::{BlockData, CarrierTx, ChainSource};
use pbit_ledger::{Ledger, SyncReport};
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

/// Active-chain blocks from bitcoind through pbit-btc, in the ledger's input type.
struct BtcSource {
    rpc: pbit_btc::Rpc,
}

impl ChainSource for BtcSource {
    fn tip_height(&self) -> Result<u32> {
        self.rpc.block_count()
    }
    fn hash_at(&self, height: u32) -> Result<bitcoin::BlockHash> {
        self.rpc.block_hash(height)
    }
    fn block(&self, height: u32) -> Result<BlockData> {
        let b = pbit_btc::fetch_block(&self.rpc, height)?;
        Ok(BlockData {
            height: b.height,
            hash: b.hash,
            prev: b.prev,
            txs: b
                .txs
                .into_iter()
                .map(|t| CarrierTx {
                    index_in_block: t.index_in_block,
                    tx: t.tx,
                    prevouts: t.prevouts,
                    fee_sat: t.fee_sat,
                    vsize: t.vsize,
                })
                .collect(),
        })
    }
}

struct LedgerChain {
    ledger: Ledger,
    src: BtcSource,
    path: PathBuf,
}

impl LedgerChain {
    /// Leaves in the tree at the end of block `h` (each record appends exactly 3 commitments).
    fn leaf_count_at(&self, h: u32) -> u64 {
        self.ledger
            .records_since(0)
            .take_while(|r| r.height <= h)
            .map(|r| r.cm_positions[2] + 1)
            .max()
            .unwrap_or(0)
    }
}

/// The tip after a ledger sync, or why the wallet cannot follow the chain. A block the node cannot
/// serve (pruned data, missing undo data) is reported with the node's own error (F URGENT 20).
fn sync_outcome(report: &SyncReport, tip: Option<u32>, start: u32) -> Result<u32> {
    if let Some((h, reason)) = &report.halted {
        bail!(
            "The node could not give block {h}: {reason}. The wallet needs every block from height \
             {start} on: use a node that keeps them (not pruned below that height), then run `pbit sync` again."
        );
    }
    tip.with_context(|| {
        format!("The node's chain is below height {start}, where this deployment starts: there is nothing to read yet.")
    })
}

impl Chain for LedgerChain {
    fn sync(&mut self) -> Result<u32> {
        let report = self.ledger.sync_from(&self.src)?;
        if report.rolled_back > 0 {
            eprintln!(
                "Note: the chain reorganised; {} block(s) were replaced.",
                report.rolled_back
            );
        }
        if report.halted.is_some() {
            // keep the blocks read so far: the next sync resumes after them
            self.save()?;
        }
        sync_outcome(&report, self.tip().map(|t| t.0), self.ledger.start_height())
    }
    fn tip(&self) -> Option<(u32, [u8; 32])> {
        self.ledger.tip().map(|(h, b)| (h, b.to_byte_array()))
    }
    fn anchor(&self, height: u32) -> Option<Anchor> {
        self.ledger.root_at(height).map(|(root, hash)| Anchor {
            height,
            root,
            block_hash: hash.to_byte_array(),
        })
    }
    fn path_at(&self, pos: u64, anchor_height: u32) -> Option<MerklePath> {
        let (root, _) = self.ledger.root_at(anchor_height)?;
        let mut tree = self.ledger.tree().clone();
        tree.truncate(self.leaf_count_at(anchor_height));
        if tree.root() != root || pos >= tree.len() {
            return None;
        }
        tree.path(pos)
    }
    fn records_since(&self, height: u32) -> Vec<ChainRecord> {
        self.ledger
            .records_since(height)
            .map(|r| ChainRecord {
                height: r.height,
                txid: r.txid.to_string(),
                record: r.record.clone(),
                cm_positions: r.cm_positions,
            })
            .collect()
    }
    fn save(&self) -> Result<()> {
        self.ledger.save(&self.path)
    }
}

pub(crate) struct Halo2Prover(pub(crate) Arc<ProverContext>);

impl Prover for Halo2Prover {
    fn vk_id(&self) -> [u8; 32] {
        pbit_circuit::vk_id(self.0.verifier())
    }
    fn prove(&self, public: &[Fr; 10], w: &TransferWitness) -> Result<[u8; PROOF_LEN]> {
        pbit_circuit::prove(&self.0, public, &to_circuit_witness(w))
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; PROOF_LEN]) -> bool {
        pbit_circuit::verify(self.0.verifier(), public, proof)
    }
}

/// The circuit's witness type (frozen interface of pbit-circuit), field for field.
pub fn to_circuit_witness(w: &TransferWitness) -> pbit_circuit::TransferWitness {
    let inp = |i: &InputWitness| pbit_circuit::InputWitness {
        v: i.v,
        rho: i.rho,
        rcm: i.rcm,
        path: i.path.clone(),
    };
    let out = |o: &OutputWitness| pbit_circuit::OutputWitness {
        owner: o.owner,
        v: o.v,
        rcm: o.rcm,
    };
    pbit_circuit::TransferWitness {
        ask: w.ask,
        nsk: w.nsk,
        asset: w.asset,
        inputs: [inp(&w.inputs[0]), inp(&w.inputs[1])],
        outputs: [out(&w.outputs[0]), out(&w.outputs[1]), out(&w.outputs[2])],
    }
}

struct BtcPublisher {
    rpc: pbit_btc::Rpc,
    core_wallet: String,
    /// Manifest `min_carrier_feerate` (spec §8.2 V-1).
    min_carrier_feerate: f64,
}

fn signed(tx: &bitcoin::Transaction) -> SignedTx {
    SignedTx {
        txid: tx.compute_txid().to_string(),
        hex: bitcoin::consensus::encode::serialize_hex(tx),
    }
}

/// bitcoind's "not found" answer (RPC_INVALID_ADDRESS_OR_KEY), as opposed to a transport failure.
fn not_found(e: &anyhow::Error) -> bool {
    e.to_string().contains("\"code\":-5")
}

impl BtcPublisher {
    fn in_mempool(&self, txid: &str) -> Result<bool> {
        match self.rpc.call("getmempoolentry", serde_json::json!([txid])) {
            Ok(_) => Ok(true),
            Err(e) if not_found(&e) => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// A transaction in the mempool (or, with -txindex, in a block); `None` if the node has none.
    fn raw_tx(&self, txid: &str) -> Result<Option<bitcoin::Transaction>> {
        match self
            .rpc
            .call("getrawtransaction", serde_json::json!([txid]))
        {
            Ok(v) => Ok(Some(bitcoin::consensus::encode::deserialize_hex(
                v.as_str().context("getrawtransaction: not a string")?,
            )?)),
            Err(e) if not_found(&e) => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// The output spent by a mempool input: from its parent if the parent is in the mempool, else
    /// from the UTXO set as the chain sees it (the spend is only in the mempool).
    fn prevout(&self, op: &bitcoin::OutPoint) -> Result<bitcoin::TxOut> {
        if let Some(parent) = self.raw_tx(&op.txid.to_string())? {
            return parent
                .output
                .get(op.vout as usize)
                .cloned()
                .with_context(|| format!("prevout {op}: no such output"));
        }
        let u = self.rpc.call(
            "gettxout",
            serde_json::json!([op.txid.to_string(), op.vout, false]),
        )?;
        let btc = u["value"]
            .as_f64()
            .with_context(|| format!("prevout {op}: not found"))?;
        Ok(bitcoin::TxOut {
            value: bitcoin::Amount::from_btc(btc).map_err(|e| anyhow!("prevout value: {e}"))?,
            script_pubkey: bitcoin::ScriptBuf::from_hex(
                u["scriptPubKey"]["hex"]
                    .as_str()
                    .context("prevout: no script")?,
            )?,
        })
    }
}

impl Publisher for BtcPublisher {
    fn prepare(
        &self,
        commit_key: &SecretKey,
        payload: &[u8],
        feerate_sat_vb: f64,
    ) -> Result<Prepared> {
        let p = pbit_btc::prepare_publish(
            &self.rpc,
            &self.core_wallet,
            commit_key,
            payload,
            feerate_sat_vb,
            self.min_carrier_feerate,
        )?;
        Ok(Prepared {
            commit: signed(&p.commit),
            commit_vout: p.commit_vout,
            reveal: signed(&p.reveal),
        })
    }

    fn submit(&self, p: &Publication) -> Result<Submitted> {
        let tx = |t: &SignedTx| -> Result<bitcoin::Transaction> {
            bitcoin::consensus::encode::deserialize_hex(&t.hex)
                .context("damaged transaction in wallet.json")
        };
        let sent = pbit_btc::publish::submit_pair(
            &self.rpc,
            &tx(&p.commit)?,
            &tx(&p.reveal)?,
            SubmitMode::PackageThenSequential,
        );
        let reason = match sent {
            Ok(_) => return Ok(Submitted::Both),
            Err(SubmitError::NothingBroadcast { reason }) => return Ok(Submitted::Nothing(reason)),
            Err(SubmitError::RevealMissing { reason }) => reason,
        };
        // the commit may be out or may only have had no answer: the node knows
        match self.commit_status(&p.commit, p.commit_vout, &[&p.reveal.txid]) {
            Ok(CommitStatus::Spent { .. }) => Ok(Submitted::Both),
            Ok(CommitStatus::Unspent) => Ok(Submitted::CommitOnly(reason)),
            _ => bail!(reason),
        }
    }

    fn broadcast(&self, txs: &[&SignedTx]) -> Result<usize> {
        let mut new = 0;
        for t in txs {
            if self.in_mempool(&t.txid)? {
                continue;
            }
            match self
                .rpc
                .call("sendrawtransaction", serde_json::json!([t.hex]))
            {
                Ok(_) => new += 1,
                // RPC_VERIFY_ALREADY_IN_UTXO_SET (-27): already in a block
                Err(e)
                    if e.to_string().contains("\"code\":-27")
                        || e.to_string().contains("txn-already-known") => {}
                Err(e) => {
                    return Err(e)
                        .with_context(|| format!("transaction {} was not accepted", t.txid))
                }
            }
        }
        Ok(new)
    }

    fn commit_status(
        &self,
        commit: &SignedTx,
        vout: u32,
        spenders: &[&str],
    ) -> Result<CommitStatus> {
        // The commit spends coins of the Core wallet, so the wallet knows it once it was broadcast,
        // and reports a mined conflict as negative confirmations.
        let tx = match self
            .rpc
            .wallet(&self.core_wallet)
            .call("gettransaction", serde_json::json!([commit.txid]))
        {
            Ok(v) => v,
            Err(e) if not_found(&e) => return Ok(CommitStatus::NotOnNode),
            Err(e) => return Err(e),
        };
        let confirmations = tx["confirmations"]
            .as_i64()
            .context("gettransaction: no confirmations")?;
        if confirmations < 0 {
            return Ok(CommitStatus::Conflicted {
                confirmations: confirmations.unsigned_abs() as u32,
            });
        }
        if confirmations == 0 && !self.in_mempool(&commit.txid)? {
            return Ok(CommitStatus::NotOnNode);
        }
        if !self
            .rpc
            .call("gettxout", serde_json::json!([commit.txid, vout, true]))?
            .is_null()
        {
            return Ok(CommitStatus::Unspent);
        }
        for s in spenders {
            if self.in_mempool(s)? {
                return Ok(CommitStatus::Spent {
                    txid: s.to_string(),
                    confirmations: 0,
                });
            }
        }
        // Spent in a block at or after the commit's: find which (no txindex needed).
        let from = tx["blockheight"]
            .as_u64()
            .context("gettransaction: no blockheight")? as u32;
        let tip = self.rpc.block_count()?;
        for h in from..=tip {
            let block = self.rpc.call(
                "getblock",
                serde_json::json!([self.rpc.block_hash(h)?.to_string(), 1]),
            )?;
            let txids = block["tx"].as_array().context("getblock: no tx array")?;
            if let Some(s) = spenders
                .iter()
                .find(|s| txids.iter().any(|t| t.as_str() == Some(**s)))
            {
                return Ok(CommitStatus::Spent {
                    txid: s.to_string(),
                    confirmations: tip + 1 - h,
                });
            }
        }
        bail!(
            "the commit output {}:{vout} is spent by a transaction this wallet did not sign",
            commit.txid
        )
    }

    fn cancel(
        &self,
        commit_key: &SecretKey,
        payload: &[u8],
        commit_txid: &str,
        vout: u32,
        feerate_sat_vb: f64,
    ) -> Result<SignedTx> {
        let txid =
            bitcoin::Txid::from_str(commit_txid).map_err(|e| anyhow!("bad commit txid: {e}"))?;
        let cancel = pbit_btc::recover_commit(
            &self.rpc,
            &self.core_wallet,
            commit_key,
            payload,
            bitcoin::OutPoint { txid, vout },
            feerate_sat_vb,
        )?;
        // just accepted, so still in the mempool: keep its bytes to send it again after a reorg
        let hex = self
            .rpc
            .call("getrawtransaction", serde_json::json!([cancel.to_string()]))?;
        Ok(SignedTx {
            txid: cancel.to_string(),
            hex: hex
                .as_str()
                .context("getrawtransaction: not a string")?
                .to_string(),
        })
    }

    fn mempool_carrier(&self, nullifiers: &[[u8; 32]; 2]) -> Result<Option<String>> {
        let txids = self.rpc.call("getrawmempool", serde_json::json!([]))?;
        for txid in txids.as_array().context("getrawmempool: not an array")? {
            let txid = txid.as_str().context("getrawmempool: txid not a string")?;
            let Some(tx) = self.raw_tx(txid)? else {
                continue; // left the mempool meanwhile
            };
            if tx.input.iter().all(|i| i.witness.len() < 2) {
                continue;
            }
            // the prevouts tell a taproot script-path spend from the rest (pbit-btc envelope rule)
            let prevouts = tx
                .input
                .iter()
                .map(|i| self.prevout(&i.previous_output))
                .collect::<Result<Vec<_>>>()?;
            for (_, payload) in pbit_btc::extract_envelopes(&tx, &prevouts) {
                let records = pbit_core::record::decode_payload(&payload).unwrap_or_default();
                let spends = |r: &Record| {
                    r.nf.iter()
                        .any(|nf| nullifiers.contains(&pbit_core::field::fr_to_le(nf)))
                };
                if records
                    .iter()
                    .filter_map(|b| Record::decode(b).ok())
                    .any(|r| spends(&r))
                {
                    return Ok(Some(txid.to_string()));
                }
            }
        }
        Ok(None)
    }
}

/// Said when `ledger.json` cannot be reused: written by an older version, for another deployment, or
/// damaged.
const REBUILD_NOTE: &str =
    "Note: the saved copy of the chain does not fit this wallet version or deployment, so it is read again \
     from the Bitcoin node. Your backup words and waiting payments are not touched.";

/// The saved ledger if it fits `deployment`, else an empty one that the next sync fills from the chain.
/// In that case `cache.json` goes too, because its balance came from the refused ledger. The second value
/// tells whether a saved ledger was refused.
fn open_ledger(
    deployment: &Deployment,
    home: &Home,
    keys: Arc<ProverContext>,
) -> Result<(Ledger, bool)> {
    let manifest = deployment.manifest()?.canonical_json();
    let pin = deployment.manifest_pin()?;
    let manifest_id = deployment.manifest_id_bytes()?;
    let fresh = Ledger::try_new_pinned(&manifest, &pin, manifest_id, keys.clone())
        .map_err(|e| anyhow!("{VERSION_MISMATCH} Nothing was done. Details: {e}"))?;
    let path = home.ledger_path();
    if !path.exists() {
        return Ok((fresh, false));
    }
    match Ledger::load_pinned(&path, &pin, keys) {
        Ok(saved) if saved.asset() == fresh.asset() => Ok((saved, false)),
        _ => {
            home.remove_cache()?;
            Ok((fresh, true))
        }
    }
}

/// Connect to the node of `deployment` (regtest only) and open the wallet's ledger state. Derives the
/// proof keys (under a second), so call it once per command, on an ordinary thread.
pub fn connect(deployment: &Deployment, home: &Home) -> Result<Backends> {
    let rpc = pbit_btc::Rpc::new(&deployment.rpc_url, &deployment.cookie_file)
        .with_context(|| format!("cannot reach the Bitcoin node at {}", deployment.rpc_url))?;
    rpc.assert_regtest()?;
    let min_carrier_feerate = deployment.manifest()?.min_carrier_feerate;
    let keys = Arc::new(ProverContext::new());
    let (ledger, refused) = open_ledger(deployment, home, keys.clone())?;
    if refused {
        eprintln!("{REBUILD_NOTE}");
    }
    Ok(Backends {
        chain: Box::new(LedgerChain {
            ledger,
            src: BtcSource { rpc: rpc.clone() },
            path: home.ledger_path(),
        }),
        prover: Box::new(Halo2Prover(keys)),
        publisher: Box::new(BtcPublisher {
            rpc,
            core_wallet: deployment.core_wallet.clone(),
            min_carrier_feerate: min_carrier_feerate as f64,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F URGENT 20: a block the node cannot serve is reported with the node's error, not as an empty chain.
    #[test]
    fn halted_sync_shows_the_node_error() {
        let pruned =
            r#"rpc getblock error: {"code":-1,"message":"Block not available (pruned data)"}"#;
        let halted = SyncReport {
            rolled_back: 0,
            blocks: vec![],
            halted: Some((115, pruned.to_string())),
        };
        for tip in [None, Some(130)] {
            let e = sync_outcome(&halted, tip, 114).unwrap_err().to_string();
            assert!(
                e.contains("could not give block 115")
                    && e.contains("Block not available (pruned data)"),
                "{e}"
            );
            assert!(!e.contains("no blocks yet"), "{e}");
        }
        let fine = SyncReport {
            rolled_back: 0,
            blocks: vec![],
            halted: None,
        };
        assert_eq!(sync_outcome(&fine, Some(130), 114).unwrap(), 130);
        let e = sync_outcome(&fine, None, 114).unwrap_err().to_string();
        assert!(e.contains("below height 114"), "{e}");
    }

    use crate::scenario_tests::prover_keys;
    use crate::store::{Cache, WalletFile, WALLET_FORMAT};
    use pbit_core::manifest::{AssetInfo, Manifest, VkEntry, SYSTEM_V0};

    /// A deployment in `dir` whose manifest pins the verifying key `vk_sha256`.
    fn deployment(dir: &std::path::Path, vk_sha256: String) -> Deployment {
        let id = |b: &str| format!("{}i0", b.repeat(32));
        let issuer = SecretKey::from_slice(&[3u8; 32]).unwrap();
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let manifest = Manifest {
            activation_height: 115,
            anchor_window: 2016,
            asset: AssetInfo {
                decimals: 0,
                issuer_xonly: issuer.x_only_public_key(&secp).0.to_string(),
                name: "PBIT-TEST".into(),
                supply_cap: 21_000_000,
            },
            min_carrier_feerate: 1,
            network: "regtest".into(),
            poseidon_params_inscription: id("22"),
            poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
            protocol: "PBIT".into(),
            source_inscription: id("33"),
            source_sha256: "44".repeat(32),
            spec_inscription: id("55"),
            spec_sha256: "66".repeat(32),
            version: 0,
            vks: vec![VkEntry {
                index: 0,
                system: SYSTEM_V0.into(),
                vk_inscription: id("77"),
                vk_sha256,
            }],
        }
        .canonical_json();
        std::fs::write(dir.join("manifest.json"), &manifest).unwrap();
        Deployment {
            network: "regtest".into(),
            manifest_path: dir.join("manifest.json"),
            manifest_id: "ab".repeat(36),
            manifest_sha256: bitcoin::hashes::sha256::Hash::hash(manifest.as_bytes()).to_string(),
            rpc_url: String::new(),
            cookie_file: PathBuf::new(),
            core_wallet: String::new(),
            feerate_sat_vb: 1.0,
        }
    }

    /// A wallet directory with one waiting payment and the balance of an earlier sync.
    fn home(name: &str) -> Home {
        let dir =
            std::env::temp_dir().join(format!("pbit-backend-test-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let h = Home::new(dir);
        h.create(&WalletFile {
            format: WALLET_FORMAT.into(),
            network: "regtest".into(),
            mnemonic: "backup words".into(),
            birth_height: 7,
            deployment: None,
            next_record_id: 1,
            outbox: vec![crate::outbox::tests::record(1, 344)],
        })
        .unwrap();
        h.save_cache(&Cache {
            synced_height: Some(99),
            ..Cache::default()
        })
        .unwrap();
        h
    }

    /// A saved ledger that cannot be reused (Groth16 format, damaged, other deployment) is replaced by an
    /// empty one that the next sync fills, and the balance read from it goes too. `wallet.json`, with the
    /// backup words and the outbox, keeps every byte. A ledger that fits is kept.
    #[test]
    fn an_unusable_ledger_is_rebuilt_and_the_wallet_file_is_not_touched() {
        let h = home("rebuild");
        let keys = prover_keys();
        let d = deployment(h.dir(), hex::encode(pbit_circuit::vk_id(keys.verifier())));
        let wallet = std::fs::read(h.wallet_path()).unwrap();
        let has_cache = || h.cache_path().exists();

        let (fresh, refused) = open_ledger(&d, &h, keys.clone()).unwrap();
        assert!(!refused && has_cache(), "no saved ledger, nothing refused");
        fresh.save(&h.ledger_path()).unwrap();
        assert!(!open_ledger(&d, &h, keys.clone()).unwrap().1 && has_cache());

        let v2 = std::fs::read_to_string(h.ledger_path()).unwrap();
        let v1 = v2.replace("pbit-ledger-state-v2", "pbit-ledger-state-v1");
        assert_ne!(v1, v2);
        let other = Deployment {
            manifest_id: "cd".repeat(36),
            ..d.clone()
        };
        for (saved, d) in [(v1.as_str(), &d), ("{", &d), (v2.as_str(), &other)] {
            std::fs::write(h.ledger_path(), saved).unwrap();
            h.save_cache(&Cache::default()).unwrap();
            let (ledger, refused) = open_ledger(d, &h, keys.clone()).unwrap();
            assert!(refused && ledger.tip().is_none() && !has_cache(), "{saved}");
            assert_eq!(std::fs::read(h.wallet_path()).unwrap(), wallet);
        }
        std::fs::remove_dir_all(h.dir()).unwrap();
    }

    /// Spec §9: a manifest that pins another verifying key stops the wallet, with a message that says what
    /// to do, and changes no file.
    #[test]
    fn a_deployment_for_another_circuit_is_refused() {
        let h = home("mismatch");
        let d = deployment(h.dir(), "88".repeat(32));
        std::fs::write(h.ledger_path(), "{").unwrap();
        let e = open_ledger(&d, &h, prover_keys())
            .err()
            .expect("another verifying key")
            .to_string();
        assert!(
            e.starts_with(VERSION_MISMATCH) && e.contains("vk_sha256"),
            "{e}"
        );
        assert_eq!(std::fs::read(h.ledger_path()).unwrap(), b"{");
        assert!(h.cache_path().exists());
        std::fs::remove_dir_all(h.dir()).unwrap();
    }
}
