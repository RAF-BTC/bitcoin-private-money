//! What the wallet needs from the other modules, as small traits, and their real implementations.
//!
//! The wallet logic (scan, build, publish) is written against these traits so it can be tested with an
//! in-memory chain. `connect` builds the real implementations over the frozen interfaces of
//! decisions/02-wave2-plan.md:
//!   `Chain`     -> pbit-ledger `Ledger` fed by pbit-btc `Rpc` + `fetch_block`, state in `ledger.json`
//!   `Prover`    -> pbit-circuit `prove` with the deployment's proving key; VK checked against the manifest
//!   `Publisher` -> pbit-btc `prepare_publish` / `recover_commit` and the node's mempool and wallet RPCs
use crate::config::Deployment;
use crate::store::{Home, SignedTx};
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::secp256k1::SecretKey;
use pbit_core::merkle::MerklePath;
use pbit_core::record::Record;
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
    fn prove(&self, public: &[Fr; 10], w: &TransferWitness) -> Result<[u8; 192]>;
    /// Checks `proof` against the VK pinned in the manifest, never against the VK inside the proving
    /// key (spec §10 Δ11).
    fn verify(&self, public: &[Fr; 10], proof: &[u8; 192]) -> bool;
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
use pbit_ledger::chain::{BlockData, CarrierTx, ChainSource};
use pbit_ledger::{Ledger, SyncReport};
use std::path::PathBuf;
use std::str::FromStr;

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

pub(crate) struct Groth16Prover {
    pk_path: PathBuf,
    vk_id: [u8; 32],
    /// Manifest pin of the proving-key file bytes (spec §8.5.10, Δ10).
    pk_sha256: [u8; 32],
    /// The VK pinned in the manifest: compressed bytes for the PK check, prepared for verification.
    vk_bytes: Vec<u8>,
    pvk: pbit_circuit::PreparedVk,
}

impl Groth16Prover {
    /// `vk_bytes` must be the VK whose SHA256 is the manifest's `vk_sha256`.
    pub(crate) fn new(pk_path: PathBuf, vk_bytes: &[u8], pk_sha256: [u8; 32]) -> Result<Self> {
        let vk = pbit_circuit::vk_from_bytes(vk_bytes)?;
        Ok(Groth16Prover {
            pk_path,
            vk_id: pbit_circuit::vk_id(&vk),
            pk_sha256,
            vk_bytes: vk_bytes.to_vec(),
            pvk: pbit_circuit::prepare_vk(&vk),
        })
    }
}

impl Prover for Groth16Prover {
    fn vk_id(&self) -> [u8; 32] {
        self.vk_id
    }
    fn prove(&self, public: &[Fr; 10], w: &TransferWitness) -> Result<[u8; 192]> {
        println!("Loading and checking the proving key (a few seconds)...");
        let pinned = pbit_circuit::vk_from_bytes(&self.vk_bytes)?;
        // the pin on the file bytes, then the consistency of the key with the pinned VK (F URGENT 24)
        let pk = pbit_circuit::pk_load_verified(&self.pk_path, &self.pk_sha256, &pinned)
            .with_context(|| {
                format!(
                    "The proving key {} was refused: it does not match the manifest (file pin pk_sha256, or \
                     consistency with the pinned verifying key). Get it again from another source; nothing was built",
                    self.pk_path.display()
                )
            })?;
        let cw = to_circuit_witness(w);
        pbit_circuit::prove(&pk, public, &cw)
    }
    fn verify(&self, public: &[Fr; 10], proof: &[u8; 192]) -> bool {
        pbit_circuit::verify_prepared(&self.pvk, public, proof)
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

/// Connect to the node of `deployment` (regtest only) and open the wallet's ledger state.
pub fn connect(deployment: &Deployment, home: &Home) -> Result<Backends> {
    let rpc = pbit_btc::Rpc::new(&deployment.rpc_url, &deployment.cookie_file)
        .with_context(|| format!("cannot reach the Bitcoin node at {}", deployment.rpc_url))?;
    rpc.assert_regtest()?;
    let manifest = deployment.manifest()?;
    let manifest_id = deployment.manifest_id_bytes()?;
    let vk_bytes = std::fs::read(&deployment.vk_path).with_context(|| {
        format!(
            "cannot read the verifying key {}",
            deployment.vk_path.display()
        )
    })?;
    let vk = pbit_circuit::vk_from_bytes(&vk_bytes)?;
    let vk_id = pbit_circuit::vk_id(&vk);
    let pinned = manifest
        .vks
        .first()
        .context("the manifest lists no verifying key")?;
    if hex::encode(vk_id) != pinned.vk_sha256 {
        bail!(
            "The verifying key file does not match the manifest (vk_sha256). Check the deployment."
        );
    }
    let pk_sha256 = manifest
        .pk_sha256(0)
        .map_err(|e| anyhow!("manifest pk_sha256: {e}"))?;
    let min_carrier_feerate = manifest.min_carrier_feerate;
    let asset = pbit_core::note::asset_from_manifest_id(&manifest_id);
    let path = home.ledger_path();
    let ledger = match Ledger::load(&path) {
        Ok(l) if l.asset() == asset && l.manifest() == &manifest => l,
        _ => Ledger::try_new(manifest, manifest_id, vec![vk])?,
    };
    Ok(Backends {
        chain: Box::new(LedgerChain {
            ledger,
            src: BtcSource { rpc: rpc.clone() },
            path,
        }),
        prover: Box::new(Groth16Prover::new(
            deployment.pk_path.clone(),
            &vk_bytes,
            pk_sha256,
        )?),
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

    /// Spec §8.5.10 (Δ10): the pin covers the file bytes. A wrong pin, or one changed byte in the
    /// file, is refused before the key is deserialized; a subverted key with a matching pin is refused
    /// by the consistency check against the pinned VK, before any proof.
    #[test]
    fn proving_key_pin_is_checked_before_proving() {
        let keys = crate::scenario_tests::circuit_keys();
        let path =
            std::env::temp_dir().join(format!("pbit-pk-pin-test-{}.bin", std::process::id()));
        pbit_circuit::pk_save(&keys.pk, &path).unwrap();
        let w = TransferWitness {
            ask: Fr::from(0u64),
            nsk: Fr::from(0u64),
            asset: Fr::from(0u64),
            inputs: std::array::from_fn(|_| InputWitness {
                v: 0,
                rho: Fr::from(0u64),
                rcm: Fr::from(0u64),
                path: MerklePath {
                    siblings: [Fr::from(0u64); pbit_core::merkle::DEPTH],
                    bits: [false; pbit_core::merkle::DEPTH],
                },
            }),
            outputs: std::array::from_fn(|_| OutputWitness {
                owner: Fr::from(0u64),
                v: 0,
                rcm: Fr::from(0u64),
            }),
        };
        let public = [Fr::from(0u64); 10];
        let vk_bytes = pbit_circuit::vk_to_bytes(&keys.vk);
        let prover = |pk_path: &std::path::Path, pin| {
            Groth16Prover::new(pk_path.to_path_buf(), &vk_bytes, pin).unwrap()
        };
        let wrong = prover(&path, [0xab; 32]);
        let e = format!("{:#}", wrong.prove(&public, &w).unwrap_err());
        assert!(
            e.contains("was refused") && e.contains("does not match the pin"),
            "{e}"
        );
        let pin = pbit_circuit::pk_sha256(&keys.pk);
        let file_hash = bitcoin::hashes::sha256::Hash::hash(&std::fs::read(&path).unwrap());
        assert_eq!(
            file_hash.to_byte_array(),
            pin,
            "pk_save writes the pinned bytes"
        );
        let mut bytes = std::fs::read(&path).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        let tampered = path.with_extension("tampered");
        std::fs::write(&tampered, &bytes).unwrap();
        let altered = prover(&tampered, pin);
        let e = format!("{:#}", altered.prove(&public, &w).unwrap_err());
        assert!(e.contains("does not match the pin"), "{e}");
        std::fs::remove_file(&tampered).ok();
        // F URGENT 24 at load time: a subverted key that matches its own pin and embeds the pinned VK
        let evil = path.with_extension("evil");
        crate::scenario_tests::save_subverted_pk(&evil);
        let evil_pin = bitcoin::hashes::sha256::Hash::hash(&std::fs::read(&evil).unwrap());
        let e = format!(
            "{:#}",
            prover(&evil, evil_pin.to_byte_array())
                .prove(&public, &w)
                .unwrap_err()
        );
        assert!(
            e.contains("was refused") && e.contains("delta_g1 is the identity"),
            "{e}"
        );
        std::fs::remove_file(&evil).ok();
        // with the right pin the check passes; the (meaningless) witness then fails inside the prover, not at the pin
        let right = prover(&path, pin);
        if let Err(e) = right.prove(&public, &w) {
            assert!(!e.to_string().contains("pk_sha256"), "{e}");
        }
        std::fs::remove_file(&path).ok();
    }
}
