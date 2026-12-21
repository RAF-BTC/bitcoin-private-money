//! pbit-ledger — deterministic PrivateBIT v0 ledger (spec/PBIT-v0.md §8). Owner: B.
//!
//! Rules: V-1 fee floor of the carrier transaction, then per record V0–V6 against a state staged per
//! envelope (a failing record is dropped alone), then V7 all or nothing per envelope (every proof
//! must verify on its own), then V8 commit. Reorgs roll back to the fork point with a per-block undo
//! log.
//!
//! Proofs (spec §8.5.11): the proofs of a block are verified ahead of the sequential pass, in
//! parallel across envelopes and on one thread per envelope. A verdict belongs to one record and
//! its public inputs, which depend only on the record and on the chain before the block, so the
//! sequential pass reuses it whatever the earlier envelopes of the block changed: no proof is
//! verified twice. Proofs are verified on the thread that applies the block and on plain scoped
//! threads, never on a rayon worker; a caller must not apply blocks from inside a rayon job either,
//! because `pbit_circuit::verify` is not meant to run on a rayon worker.
pub mod chain;
pub mod verify;

use crate::chain::{extract_envelopes, BlockData, CarrierTx, ChainSource, Rpc};
use crate::verify::ProofVerifier;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, VerifyOnly, XOnlyPublicKey};
use bitcoin::{BlockHash, Txid};
use pbit_core::field::{fr_from_le_canonical, fr_to_le};
use pbit_core::manifest::Manifest;
use pbit_core::merkle::Tree;
use pbit_core::record::{decode_payload, Kind, Record};
use pbit_core::{Fr, DOMAIN_STATE, MAGIC_REGTEST};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashSet};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// `(txid, input_index, record_index)` (spec §7.1). `index == u32::MAX` names a whole envelope whose
/// payload framing could not be decoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct RecordId {
    pub txid: Txid,
    pub input: u32,
    pub index: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reject {
    /// V-1: carrier fee rate below manifest.min_carrier_feerate.
    FeeFloor,
    /// V0: block below manifest.activation_height.
    NotActive,
    /// §7.1: payload framing invalid (whole envelope).
    Framing(String),
    /// V1/V2: strict decoding failed.
    Decode(String),
    /// V1: vk_index is not the index of the manifest's verifying key.
    UnknownVk,
    /// V3: anchor_height outside [height − W, height − 1].
    AnchorOutOfWindow,
    /// V3: no root known for anchor_height on the active chain.
    AnchorUnknown,
    /// V3: height > expiry_height.
    Expired,
    /// V4: nf_0 == nf_1.
    SameNullifier,
    /// V4: nullifier already in the set (earlier blocks, earlier transactions, earlier records of this transaction).
    NullifierSpent,
    /// V5: MINT signature missing or invalid.
    MintSignature,
    /// V5: MINT with v_pub_in = 0 or BURN with v_pub_out = 0.
    ZeroPublicValue,
    /// V5: minted + v_pub_in > supply_cap.
    MintCap,
    /// V5: v_pub_out > S = minted − burned.
    BurnExceedsSupply,
    /// V7: a proof of this envelope did not verify, so every record of the envelope that passed
    /// V0–V6 is void (spec §8.2.3).
    BatchProof,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct BlockReport {
    pub height: u32,
    pub accepted: Vec<RecordId>,
    pub rejected: Vec<(RecordId, Reject)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AppliedRecord {
    pub height: u32,
    pub txid: Txid,
    pub input: u32,
    pub index: u32,
    pub record: Record,
    pub cm_positions: [u64; 3],
}

/// `halted = Some((h, reason))`: block `h` (or its prevouts) could not be obtained or did not connect;
/// the ledger stopped at `h − 1` (spec 0.7 §8.5.7) and a later sync resumes from there.
#[derive(Clone, Debug, Serialize)]
pub struct SyncReport {
    pub rolled_back: u32,
    pub blocks: Vec<BlockReport>,
    pub halted: Option<(u32, String)>,
}

#[derive(Debug, thiserror::Error)]
pub enum LedgerError {
    #[error("block {height} does not connect to the ledger chain")]
    NotConnected { height: u32 },
    #[error("block {height}: missing prevouts for transaction {index} (spec 0.7 §8.5.7: halt, do not skip)")]
    MissingData { height: u32, index: u32 },
    #[error("manifest: {0}")]
    Manifest(String),
    #[error("state file: {0}")]
    State(String),
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Undo {
    nfs_added: Vec<String>,
    leaves_before: u64,
    minted_before: u64,
    burned_before: u64,
    records_before: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct BlockMeta {
    height: u32,
    hash: BlockHash,
    prev: BlockHash,
    root: String,
    leaf_count: u64,
    minted: u64,
    burned: u64,
    /// nf_acc(h), spec 0.5 §8.4 (incremental nullifier accumulator).
    nf_acc: String,
    digest: String,
    undo: Undo,
}

/// A record that passed V0–V6, waiting for the proof check of its envelope.
struct Checked {
    id: RecordId,
    record: Record,
    public: [Fr; 10],
}

/// The records of one envelope (one carrier input) after framing, in payload order. Their number
/// is bounded only by the block weight (spec §8.2, "Envelope size").
struct Envelope {
    records: Vec<(RecordId, Vec<u8>)>,
}

/// A carrier transaction after framing, V-1 and V0: rejections in report order, then the envelopes
/// that go on to V1–V8.
#[derive(Default)]
struct TxPlan {
    rejected: Vec<(RecordId, Reject)>,
    envelopes: Vec<Envelope>,
}

/// V7 verdict of one record, computed ahead of the sequential pass.
struct Verdict {
    /// Index of the record in its envelope: with the envelope it names the proof bytes.
    index: u32,
    public: [Fr; 10],
    ok: bool,
}

#[derive(Default)]
struct Staged {
    items: Vec<Checked>,
    nfs: HashSet<[u8; 32]>,
    minted: u128,
    burned: u128,
}

pub struct Ledger {
    manifest: Manifest,
    manifest_id: [u8; 36],
    asset: Fr,
    vk_id: [u8; 32],
    issuer: XOnlyPublicKey,
    verifier: Arc<dyn ProofVerifier>,
    verify_threads: usize,
    secp: Secp256k1<VerifyOnly>,
    tree: Tree,
    nullifiers: BTreeSet<[u8; 32]>,
    minted: u64,
    burned: u64,
    blocks: Vec<BlockMeta>,
    records: Vec<AppliedRecord>,
}

/// Upper bound of the default number of verification threads. With more threads the CPU cost per
/// vB of the worst case (T19, spec §8.5.11) exceeded the 10 µs/vB threshold in F's REVIEW-wave4.
pub const MAX_DEFAULT_VERIFY_THREADS: usize = 4;

/// `vk_index` of the only verifying key of a v0 manifest (spec §9).
const VK_INDEX: u8 = 0;

const STATE_FORMAT: &str = "pbit-ledger-state-v2";

/// Default number of verification threads: `min(4, available parallelism)`.
pub fn default_verify_threads() -> usize {
    std::thread::available_parallelism().map_or(1, |n| n.get().min(MAX_DEFAULT_VERIFY_THREADS))
}

/// Domain of the incremental nullifier accumulator (spec 0.5 §8.4).
pub const DOMAIN_NFACC: &[u8] = b"PBIT/v0/nfacc";

/// SHA256 of this client's Poseidon parameters, the value a manifest must pin (spec §2.1): the
/// bytes of `params/poseidon-pallas-p128pow5t3-v0.json`, which
/// `pbit_core::poseidon::export_params_json()` returns whole, final newline included.
pub fn poseidon_params_sha256() -> [u8; 32] {
    Sha256::digest(pbit_core::poseidon::export_params_json()).into()
}

/// An artifact that the manifest references by ord inscription id and pins by SHA256 (spec §9).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Artifact {
    /// The pinned verifying-key text (`vk_inscription`, `vk_sha256`).
    VkText,
    /// The Poseidon parameter file (`poseidon_params_inscription`, `poseidon_params_sha256`).
    PoseidonParams,
    /// The specification (`spec_inscription`, `spec_sha256`).
    Spec,
    /// The source archive (`source_inscription`, `source_sha256`). A client does not need it to run.
    Source,
}

fn hex_fr(x: &Fr) -> String {
    hex::encode(fr_to_le(x))
}
fn hex32(s: &str) -> [u8; 32] {
    hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .expect("own state: 32-byte hex")
}
fn fr_hex(s: &str) -> Result<Fr, LedgerError> {
    let b: [u8; 32] = hex::decode(s)
        .ok()
        .and_then(|v| v.try_into().ok())
        .ok_or_else(|| LedgerError::State("field hex".into()))?;
    fr_from_le_canonical(&b).map_err(|_| LedgerError::State("non-canonical field element".into()))
}

impl Ledger {
    pub fn new(
        manifest: Manifest,
        manifest_id: [u8; 36],
        verifier: Arc<dyn ProofVerifier>,
    ) -> Self {
        Self::try_new(manifest, manifest_id, verifier).expect("valid manifest for this client")
    }

    /// Start-up checks (spec §8.5.4, §9): the manifest is a valid v0 manifest for regtest, and its
    /// pins are the values this client derives from its own code: `vk_sha256` is the SHA256 of the
    /// pinned text of `verifier`'s key, `poseidon_params_sha256` that of the Poseidon parameters.
    pub fn try_new(
        manifest: Manifest,
        manifest_id: [u8; 36],
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, LedgerError> {
        let m = |s: &str| LedgerError::Manifest(s.into());
        if manifest.network != "regtest" {
            return Err(m("only network = regtest is defined"));
        }
        if manifest.protocol != "PBIT" || manifest.version != 0 {
            return Err(m("protocol PBIT version 0 expected"));
        }
        // §9: formats, the fixed v0 parameters, including supply_cap <= 2^63 (§8.5.6), one
        // verifying key with index 0 and the proof system this client implements
        manifest
            .validate()
            .map_err(|e| LedgerError::Manifest(e.to_string()))?;
        if manifest.poseidon_params_sha256 != hex::encode(poseidon_params_sha256()) {
            return Err(m(
                "poseidon_params_sha256 does not match this client's Poseidon parameters",
            ));
        }
        let vk_id = manifest
            .vk_sha256(VK_INDEX)
            .map_err(|e| LedgerError::Manifest(format!("vk_sha256: {e}")))?;
        if verifier.vk_id() != vk_id {
            return Err(LedgerError::Manifest(format!(
                "vk_sha256 does not match the verifying key of this client's circuit, whose \
                 pinned text has SHA256 {} (spec §8.5.4)",
                hex::encode(verifier.vk_id())
            )));
        }
        let ix = manifest.issuer_xonly().map_err(|_| m("issuer_xonly"))?;
        let issuer = XOnlyPublicKey::from_slice(&ix)
            .map_err(|_| m("issuer_xonly is not a valid x-only key"))?;
        let asset = pbit_core::note::asset_from_manifest_id(&manifest_id);
        Ok(Ledger {
            manifest,
            manifest_id,
            asset,
            vk_id,
            issuer,
            verifier,
            verify_threads: default_verify_threads(),
            secp: Secp256k1::verification_only(),
            tree: Tree::new(),
            nullifiers: BTreeSet::new(),
            minted: 0,
            burned: 0,
            blocks: Vec::new(),
            records: Vec::new(),
        })
    }

    /// Constructor with the manifest pin (spec §9, A REVIEW-of-C-code C1): `manifest_json` must be the
    /// canonical manifest text whose SHA256 equals `expected_sha256`, the value the client was configured
    /// with. Any other manifest (for example one published by another issuer) is refused.
    pub fn try_new_pinned(
        manifest_json: &str,
        expected_sha256: &[u8; 32],
        manifest_id: [u8; 36],
        verifier: Arc<dyn ProofVerifier>,
    ) -> Result<Self, LedgerError> {
        check_manifest_pin(manifest_json, expected_sha256)?;
        let m = Manifest::from_canonical_json(manifest_json)
            .map_err(|e| LedgerError::Manifest(e.to_string()))?;
        Self::try_new(m, manifest_id, verifier)
    }

    /// Load a saved state and require that its manifest matches the configured pin.
    pub fn load_pinned(
        path: &Path,
        expected_sha256: &[u8; 32],
        verifier: Arc<dyn ProofVerifier>,
    ) -> anyhow::Result<Self> {
        let l = Self::load(path, verifier)?;
        if &l.manifest_sha256() != expected_sha256 {
            anyhow::bail!(
                "state file manifest does not match the configured manifest SHA256 (spec §9 pin)"
            );
        }
        Ok(l)
    }

    /// SHA256 of the canonical manifest JSON (the bytes of the manifest inscription, spec §9).
    pub fn manifest_sha256(&self) -> [u8; 32] {
        Sha256::digest(self.manifest.canonical_json().as_bytes()).into()
    }

    /// The ord inscription id that holds `artifact` and the SHA256 its content must have (spec §9).
    pub fn artifact_pin(&self, artifact: Artifact) -> (&str, [u8; 32]) {
        let m = &self.manifest;
        let (id, pin) = match artifact {
            Artifact::VkText => {
                let vk = &m.vks[usize::from(VK_INDEX)];
                (&vk.vk_inscription, &vk.vk_sha256)
            }
            Artifact::PoseidonParams => (&m.poseidon_params_inscription, &m.poseidon_params_sha256),
            Artifact::Spec => (&m.spec_inscription, &m.spec_sha256),
            Artifact::Source => (&m.source_inscription, &m.source_sha256),
        };
        (id, hex32(pin))
    }

    /// Check the content of the inscription fetched for `artifact` against its pin (spec §9). The
    /// pins of the verifying-key text and of the Poseidon parameters were compared at start-up with
    /// what this client derives from its own code, so content that passes is, byte for byte, the
    /// text this client uses. The ledger never needs a fetched artifact to run.
    pub fn check_artifact(&self, artifact: Artifact, content: &[u8]) -> Result<(), LedgerError> {
        let (id, pin) = self.artifact_pin(artifact);
        let got: [u8; 32] = Sha256::digest(content).into();
        if got != pin {
            return Err(LedgerError::Manifest(format!(
                "{artifact:?}: the content given for inscription {id} has SHA256 {}, the manifest pins {}",
                hex::encode(got),
                hex::encode(pin)
            )));
        }
        Ok(())
    }

    /// Number of threads that verify the proofs of a block, one envelope at a time each (spec
    /// §8.5.11). Default: `default_verify_threads()`. The result does not depend on it.
    pub fn set_verify_threads(&mut self, n: usize) {
        self.verify_threads = n.max(1);
    }

    pub fn verify_threads(&self) -> usize {
        self.verify_threads
    }

    /// First height the ledger tracks: activation − 1, so that a record in the activation block can
    /// anchor on the (empty) root of the block before it.
    pub fn start_height(&self) -> u32 {
        self.manifest.activation_height.saturating_sub(1)
    }
    pub fn manifest(&self) -> &Manifest {
        &self.manifest
    }
    pub fn asset(&self) -> Fr {
        self.asset
    }
    pub fn minted(&self) -> u64 {
        self.minted
    }
    pub fn burned(&self) -> u64 {
        self.burned
    }
    pub fn supply(&self) -> u64 {
        self.minted - self.burned
    }
    pub fn num_nullifiers(&self) -> usize {
        self.nullifiers.len()
    }

    fn idx(&self, h: u32) -> Option<usize> {
        let i = h.checked_sub(self.start_height())? as usize;
        (i < self.blocks.len()).then_some(i)
    }

    pub fn tip(&self) -> Option<(u32, BlockHash)> {
        self.blocks.last().map(|b| (b.height, b.hash))
    }

    pub fn root_at(&self, h: u32) -> Option<(Fr, BlockHash)> {
        let b = &self.blocks[self.idx(h)?];
        Some((fr_hex(&b.root).expect("own state"), b.hash))
    }

    pub fn tree(&self) -> &Tree {
        &self.tree
    }

    pub fn is_spent(&self, nf: &Fr) -> bool {
        self.nullifiers.contains(&fr_to_le(nf))
    }

    pub fn records_since(&self, h: u32) -> impl Iterator<Item = &AppliedRecord> {
        let start = self.records.partition_point(|r| r.height < h);
        self.records[start..].iter()
    }

    /// Spec 0.5 §8.4 digest at the tip (all zeros before the first block).
    pub fn state_digest(&self) -> [u8; 32] {
        self.blocks
            .last()
            .map(|b| hex32(&b.digest))
            .unwrap_or([0; 32])
    }

    /// Digest recorded at the end of block h, if h is on the ledger's active chain.
    pub fn digest_at(&self, h: u32) -> Option<[u8; 32]> {
        self.idx(h).map(|i| hex32(&self.blocks[i].digest))
    }

    /// (height, block hash, digest) for every block tracked, for comparison with the second reader.
    pub fn digests(&self) -> Vec<(u32, BlockHash, [u8; 32])> {
        self.blocks
            .iter()
            .map(|b| (b.height, b.hash, hex32(&b.digest)))
            .collect()
    }

    /// nf_acc(h) = SHA256("PBIT/v0/nfacc" ‖ nf_acc(h−1) ‖ nullifiers inserted in block h, as 32-byte LE
    /// encodings sorted by bytes); nf_acc(activation_height − 1) = 32 zero bytes (spec 0.5 §8.4).
    fn next_nf_acc(&self, height: u32, mut inserted: Vec<[u8; 32]>) -> [u8; 32] {
        if height + 1 == self.manifest.activation_height {
            return [0; 32];
        }
        let prev = self
            .blocks
            .last()
            .map(|b| hex32(&b.nf_acc))
            .unwrap_or([0; 32]);
        inserted.sort_unstable();
        let mut h = Sha256::new();
        h.update(DOMAIN_NFACC);
        h.update(prev);
        for nf in &inserted {
            h.update(nf);
        }
        h.finalize().into()
    }

    /// Spec 0.5 §8.4 state digest at `height` with the current root, leaf count and supply.
    fn compute_digest(&self, height: u32, nf_acc: &[u8; 32]) -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(DOMAIN_STATE);
        h.update(height.to_le_bytes());
        h.update(fr_to_le(&self.tree.root()));
        h.update(self.tree.len().to_le_bytes());
        h.update(nf_acc);
        h.update(self.minted.to_le_bytes());
        h.update(self.burned.to_le_bytes());
        h.finalize().into()
    }

    // ------------------------------------------------------------------ block application

    pub fn apply_block(&mut self, b: &BlockData) -> BlockReport {
        self.try_apply_block(b)
            .expect("block connects to the ledger chain")
    }

    /// Applies the next block. A block whose parent is an earlier block of the ledger's chain is a
    /// reorg: the ledger first rolls back to that parent (spec §8.3).
    pub fn try_apply_block(&mut self, b: &BlockData) -> Result<BlockReport, LedgerError> {
        match self.tip() {
            None if b.height == self.start_height() => {}
            None => return Err(LedgerError::NotConnected { height: b.height }),
            Some((h, hash)) if b.height == h + 1 && b.prev == hash => {}
            Some(_) => {
                let parent = b
                    .height
                    .checked_sub(1)
                    .and_then(|p| self.idx(p).map(|i| (p, i)));
                match parent {
                    Some((p, i)) if self.blocks[i].hash == b.prev => self.rollback_to(p),
                    _ => return Err(LedgerError::NotConnected { height: b.height }),
                }
            }
        }
        // §8.5.7: without the prevouts of every transaction the fee floor and the input filter cannot be
        // evaluated; refuse the block before touching any state
        if let Some(t) = b
            .txs
            .iter()
            .find(|t| !t.tx.is_coinbase() && t.prevouts.len() != t.tx.input.len())
        {
            return Err(LedgerError::MissingData {
                height: b.height,
                index: t.index_in_block,
            });
        }
        let mut report = BlockReport {
            height: b.height,
            accepted: vec![],
            rejected: vec![],
        };
        let mut undo = Undo {
            nfs_added: vec![],
            leaves_before: self.tree.len(),
            minted_before: self.minted,
            burned_before: self.burned,
            records_before: self.records.len(),
        };
        let mut txs: Vec<&CarrierTx> = b.txs.iter().collect();
        txs.sort_by_key(|t| t.index_in_block);
        let plans: Vec<TxPlan> = txs.iter().map(|t| self.frame_tx(b.height, t)).collect();
        let mut verdicts = self.preverify(b.height, &plans).into_iter();
        for plan in plans {
            report.rejected.extend(plan.rejected);
            for env in plan.envelopes {
                let ahead = verdicts.next().expect("one verdict list per envelope");
                self.apply_envelope(b.height, env, &ahead, &mut report, &mut undo);
            }
        }
        let inserted = undo.nfs_added.iter().map(|x| hex32(x)).collect();
        let nf_acc = self.next_nf_acc(b.height, inserted);
        let digest = self.compute_digest(b.height, &nf_acc);
        self.blocks.push(BlockMeta {
            height: b.height,
            hash: b.hash,
            prev: b.prev,
            root: hex_fr(&self.tree.root()),
            leaf_count: self.tree.len(),
            minted: self.minted,
            burned: self.burned,
            nf_acc: hex::encode(nf_acc),
            digest: hex::encode(digest),
            undo,
        });
        Ok(report)
    }

    /// §7.1 framing per envelope (a framing error voids only that envelope, §8.5.2), then V-1 and V0
    /// for the whole carrier transaction. Reads no ledger state besides the manifest.
    fn frame_tx(&self, height: u32, ctx: &CarrierTx) -> TxPlan {
        let mut plan = TxPlan::default();
        let txid = ctx.tx.compute_txid();
        // spec 0.7 §7.1: taproot script-path inputs only
        for (input, payload) in extract_envelopes(&ctx.tx, &ctx.prevouts) {
            let id = |index| RecordId { txid, input, index };
            match decode_payload(&payload) {
                Ok(recs) => plan.envelopes.push(Envelope {
                    records: recs
                        .into_iter()
                        .enumerate()
                        .map(|(k, r)| (id(k as u32), r))
                        .collect(),
                }),
                Err(e) => plan
                    .rejected
                    .push((id(u32::MAX), Reject::Framing(e.to_string()))),
            }
        }
        // V-1: fee floor of the carrier, before decoding any record; then V0
        let reject = if (ctx.fee_sat as u128)
            < self.manifest.min_carrier_feerate as u128 * ctx.vsize as u128
        {
            Some(Reject::FeeFloor)
        } else {
            self.check_active(height).err()
        };
        if let Some(r) = reject {
            let ids = plan.envelopes.drain(..).flat_map(|e| e.records);
            plan.rejected.extend(ids.map(|(id, _)| (id, r.clone())));
        }
        plan
    }

    /// V1–V6 for the records of one envelope, each on top of the state plus the records of the same
    /// envelope that passed before it.
    fn stage(
        &self,
        height: u32,
        records: &[(RecordId, Vec<u8>)],
    ) -> (Staged, Vec<(RecordId, Reject)>) {
        let mut staged = Staged::default();
        let mut rejected = Vec::new();
        for (id, bytes) in records {
            match self.check_cheap(height, bytes, &staged) {
                Ok((record, public)) => {
                    staged.nfs.insert(fr_to_le(&record.nf[0]));
                    staged.nfs.insert(fr_to_le(&record.nf[1]));
                    staged.minted += record.v_pub_in as u128;
                    staged.burned += record.v_pub_out as u128;
                    staged.items.push(Checked {
                        id: *id,
                        record,
                        public,
                    });
                }
                Err(rej) => rejected.push((*id, rej)),
            }
        }
        (staged, rejected)
    }

    /// V7 ahead of the sequential pass, against the state before the block: for every envelope, in
    /// order, the verdicts of the records that pass V1–V6 there, up to the first proof that does
    /// not verify. Workers take whole envelopes, so the proofs of one envelope stay on one thread.
    fn preverify(&self, height: u32, plans: &[TxPlan]) -> Vec<Vec<Verdict>> {
        let envs: Vec<&Envelope> = plans.iter().flat_map(|p| &p.envelopes).collect();
        let job = |e: &Envelope| {
            let mut verdicts = Vec::new();
            for c in self.stage(height, &e.records).0.items {
                let ok = self.verifier.verify(&c.public, &c.record.proof);
                verdicts.push(Verdict {
                    index: c.id.index,
                    public: c.public,
                    ok,
                });
                if !ok {
                    break;
                }
            }
            verdicts
        };
        let threads = self.verify_threads.min(envs.len());
        if threads <= 1 {
            return envs.into_iter().map(job).collect();
        }
        let next = AtomicUsize::new(0);
        let mut out: Vec<Vec<Verdict>> = envs.iter().map(|_| Vec::new()).collect();
        std::thread::scope(|s| {
            let workers: Vec<_> = (0..threads)
                .map(|_| {
                    s.spawn(|| {
                        let mut done = Vec::new();
                        loop {
                            let i = next.fetch_add(1, Ordering::Relaxed);
                            let Some(e) = envs.get(i) else { break done };
                            done.push((i, job(e)));
                        }
                    })
                })
                .collect();
            for w in workers {
                for (i, v) in w.join().expect("verification thread panicked") {
                    out[i] = v;
                }
            }
        });
        out
    }

    /// V7 for one staged record: the verdict computed ahead if there is one for the same record and
    /// the same public inputs, a verification on the calling thread otherwise.
    fn proof_verifies(&self, c: &Checked, ahead: &[Verdict]) -> bool {
        let known = ahead
            .binary_search_by_key(&c.id.index, |v| v.index)
            .ok()
            .map(|i| &ahead[i])
            .filter(|v| v.public == c.public);
        match known {
            Some(v) => v.ok,
            None => self.verifier.verify(&c.public, &c.record.proof),
        }
    }

    /// V1–V8 for one envelope against the live state (spec §8.2.3: the all-or-nothing unit is the
    /// envelope; it is staged on top of the envelopes already committed in this block). `ahead`
    /// holds the verdicts of `preverify` for this envelope, in increasing record index.
    fn apply_envelope(
        &mut self,
        height: u32,
        env: Envelope,
        ahead: &[Verdict],
        report: &mut BlockReport,
        undo: &mut Undo,
    ) {
        let (staged, rejected) = self.stage(height, &env.records);
        report.rejected.extend(rejected);
        // V7: every proof must verify on its own, or the whole envelope is void
        if !staged.items.iter().all(|c| self.proof_verifies(c, ahead)) {
            report
                .rejected
                .extend(staged.items.into_iter().map(|c| (c.id, Reject::BatchProof)));
            return;
        }
        // V8: commit this envelope
        for c in staged.items {
            for nf in &c.record.nf {
                let k = fr_to_le(nf);
                self.nullifiers.insert(k);
                undo.nfs_added.push(hex::encode(k));
            }
            let cm_positions = [
                self.tree.append(c.record.cm[0]),
                self.tree.append(c.record.cm[1]),
                self.tree.append(c.record.cm[2]),
            ];
            // bounded by supply_cap <= 2^63 (checked in V5), so no u64 overflow
            self.minted += c.record.v_pub_in;
            self.burned += c.record.v_pub_out;
            report.accepted.push(c.id);
            self.records.push(AppliedRecord {
                height,
                txid: c.id.txid,
                input: c.id.input,
                index: c.id.index,
                record: c.record,
                cm_positions,
            });
        }
    }

    fn check_active(&self, height: u32) -> Result<(), Reject> {
        if height < self.manifest.activation_height {
            Err(Reject::NotActive)
        } else {
            Ok(())
        }
    }

    /// V0–V6 for a candidate record, as if it were the first record of a carrier transaction included
    /// at `height`, against the current state (no proof check). Returns the public inputs to pass to
    /// `pbit_circuit::verify`. For relayers (plan, "Modifiche alle interfacce"): it runs the same code as
    /// `apply_block` — the record is re-encoded and goes through the same strict decoding (V1, V2) and
    /// the same `check_cheap` (V3–V6), so a record accepted here differs from an applied one only by
    /// the proof (V7) and by other records of the same carrier and block. The fee floor (V-1) is a
    /// property of the carrier transaction and is not checked.
    pub fn precheck(&self, record: &Record, height: u32) -> Result<[Fr; 10], Reject> {
        self.check_active(height)?;
        self.check_cheap(height, &record.encode(), &Staged::default())
            .map(|(_, public)| public)
    }

    /// V1–V6 for one record. `staged` holds the records of the same envelope that passed.
    fn check_cheap(
        &self,
        height: u32,
        bytes: &[u8],
        staged: &Staged,
    ) -> Result<(Record, [Fr; 10]), Reject> {
        // V1, V2 (strict decoding before any state lookup; the proof stays opaque until V7)
        let record = Record::decode(bytes).map_err(|e| Reject::Decode(e.to_string()))?;
        if record.vk_index != VK_INDEX {
            return Err(Reject::UnknownVk);
        }
        // V3
        let lower = height.saturating_sub(self.manifest.anchor_window);
        if record.anchor_height >= height || record.anchor_height < lower {
            return Err(Reject::AnchorOutOfWindow);
        }
        let (anchor_root, anchor_hash) = self
            .root_at(record.anchor_height)
            .ok_or(Reject::AnchorUnknown)?;
        if height > record.expiry_height {
            return Err(Reject::Expired);
        }
        // V4
        if record.nf[0] == record.nf[1] {
            return Err(Reject::SameNullifier);
        }
        for nf in &record.nf {
            let k = fr_to_le(nf);
            if self.nullifiers.contains(&k) || staged.nfs.contains(&k) {
                return Err(Reject::NullifierSpent);
            }
        }
        // V5 (TRANSFER: the decoder leaves v_pub_in = v_pub_out = 0 and asset_pub is set to 0 below)
        // exact arithmetic (spec 0.7 §8.5.6)
        let minted = self.minted as u128 + staged.minted;
        let burned = self.burned as u128 + staged.burned;
        match record.kind {
            Kind::Transfer => {}
            Kind::Mint => {
                if record.v_pub_in == 0 {
                    return Err(Reject::ZeroPublicValue);
                }
                let sig = record
                    .issuer_sig
                    .and_then(|s| schnorr::Signature::from_slice(&s).ok())
                    .ok_or(Reject::MintSignature)?;
                let msg = Message::from_digest(record.mint_sighash());
                self.secp
                    .verify_schnorr(&sig, &msg, &self.issuer)
                    .map_err(|_| Reject::MintSignature)?;
                if minted + record.v_pub_in as u128 > self.manifest.asset.supply_cap as u128 {
                    return Err(Reject::MintCap);
                }
            }
            Kind::Burn => {
                if record.v_pub_out == 0 {
                    return Err(Reject::ZeroPublicValue);
                }
                if record.v_pub_out as u128 > minted - burned {
                    return Err(Reject::BurnExceedsSupply);
                }
            }
        }
        // V6: M is recomputed from the record and the ledger's own chain
        let ext = record.ext_hash(&MAGIC_REGTEST, &self.vk_id, &anchor_hash.to_byte_array());
        let public = record.public_inputs(anchor_root, self.asset, ext);
        Ok((record, public))
    }

    // ------------------------------------------------------------------ reorg

    fn pop_block(&mut self) {
        let b = self.blocks.pop().expect("non-empty");
        for nf in &b.undo.nfs_added {
            let k: [u8; 32] = hex::decode(nf)
                .expect("own state")
                .try_into()
                .expect("32 bytes");
            self.nullifiers.remove(&k);
        }
        self.tree.truncate(b.undo.leaves_before);
        self.minted = b.undo.minted_before;
        self.burned = b.undo.burned_before;
        self.records.truncate(b.undo.records_before);
    }

    /// Undo every block above height `h` (spec §8.3).
    pub fn rollback_to(&mut self, h: u32) {
        while self.blocks.last().is_some_and(|b| b.height > h) {
            self.pop_block();
        }
    }

    /// Undo every block, back to the empty state.
    pub fn reset(&mut self) {
        while !self.blocks.is_empty() {
            self.pop_block();
        }
    }

    /// Follow the active chain of a regtest bitcoind (spec §8.3), refusing any other chain.
    pub fn sync(&mut self, rpc: &Rpc) -> anyhow::Result<SyncReport> {
        rpc.assert_regtest()?;
        self.sync_from(rpc)
    }

    /// Follow the active chain of `src`: roll back to the fork point if the chain changed, then apply
    /// every new block.
    pub fn sync_from<S: ChainSource>(&mut self, src: &S) -> anyhow::Result<SyncReport> {
        let tip = src.tip_height()?;
        let mut rolled_back = 0;
        if let Some((top, _)) = self.tip() {
            let mut h = top;
            let common = loop {
                if h <= tip {
                    match src.hash_at(h) {
                        Ok(hash) if hash == self.blocks[self.idx(h).expect("tracked")].hash => {
                            break Some(h)
                        }
                        Ok(_) => {}
                        Err(e) => {
                            return Ok(SyncReport {
                                rolled_back: 0,
                                blocks: vec![],
                                halted: Some((h, e.to_string())),
                            })
                        }
                    }
                }
                if h == self.start_height() {
                    break None;
                }
                h -= 1;
            };
            match common {
                Some(c) if c < top => {
                    rolled_back = top - c;
                    self.rollback_to(c);
                }
                Some(_) => {}
                None => {
                    rolled_back = top - self.start_height() + 1;
                    self.reset();
                }
            }
        }
        let next = self
            .tip()
            .map(|(h, _)| h + 1)
            .unwrap_or(self.start_height());
        let mut blocks = Vec::new();
        for h in next..=tip {
            let applied = src
                .block(h)
                .map_err(|e| e.to_string())
                .and_then(|b| self.try_apply_block(&b).map_err(|e| e.to_string()));
            match applied {
                Ok(rep) => blocks.push(rep),
                Err(reason) => {
                    return Ok(SyncReport {
                        rolled_back,
                        blocks,
                        halted: Some((h, reason)),
                    })
                }
            }
        }
        Ok(SyncReport {
            rolled_back,
            blocks,
            halted: None,
        })
    }

    // ------------------------------------------------------------------ persistence

    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        let saved = Saved {
            format: STATE_FORMAT.into(),
            manifest: self.manifest.clone(),
            manifest_id: hex::encode(self.manifest_id),
            blocks: self.blocks.clone(),
            records: self
                .records
                .iter()
                .map(|r| SavedRecord {
                    height: r.height,
                    txid: r.txid,
                    input: r.input,
                    index: r.index,
                    record: hex::encode(r.record.encode()),
                    cm_positions: r.cm_positions,
                })
                .collect(),
        };
        let tmp = path.with_extension("tmp");
        std::fs::write(&tmp, serde_json::to_vec(&saved)?)?;
        std::fs::rename(tmp, path)?;
        Ok(())
    }

    /// Load a state saved by `save`. The manifest of the state goes through the start-up checks of
    /// `try_new` against `verifier`. A state file holds no verifying key.
    pub fn load(path: &Path, verifier: Arc<dyn ProofVerifier>) -> anyhow::Result<Self> {
        let bytes = std::fs::read(path)?;
        let SavedFormat { format } = serde_json::from_slice(&bytes)?;
        if format != STATE_FORMAT {
            anyhow::bail!(
                "state file format {format:?} is not {STATE_FORMAT:?}: a state written for another \
                 record version cannot be reused; sync again into a new state file"
            );
        }
        let saved: Saved = serde_json::from_slice(&bytes)?;
        let mid = parse_manifest_id(&saved.manifest_id)?;
        let l = Self::try_new(saved.manifest.clone(), mid, verifier)?;
        l.restore(saved)
    }

    /// Rebuild tree, nullifiers and supply from the saved records and check them against the saved
    /// per-block roots, leaf counts and digests.
    fn restore(mut self, saved: Saved) -> anyhow::Result<Self> {
        let mut ri = 0;
        let recs: Vec<AppliedRecord> = saved
            .records
            .into_iter()
            .map(|s| -> anyhow::Result<AppliedRecord> {
                Ok(AppliedRecord {
                    height: s.height,
                    txid: s.txid,
                    input: s.input,
                    index: s.index,
                    record: Record::decode(&hex::decode(&s.record)?)
                        .map_err(|e| anyhow::anyhow!("saved record: {e}"))?,
                    cm_positions: s.cm_positions,
                })
            })
            .collect::<anyhow::Result<_>>()?;
        for b in saved.blocks {
            let mut inserted = Vec::new();
            while ri < recs.len() && recs[ri].height == b.height {
                let r = &recs[ri];
                for (j, cm) in r.record.cm.iter().enumerate() {
                    if self.tree.append(*cm) != r.cm_positions[j] {
                        anyhow::bail!("saved leaf positions inconsistent");
                    }
                }
                for nf in &r.record.nf {
                    self.nullifiers.insert(fr_to_le(nf));
                    inserted.push(fr_to_le(nf));
                }
                self.minted += r.record.v_pub_in;
                self.burned += r.record.v_pub_out;
                self.records.push(r.clone());
                ri += 1;
            }
            let nf_acc = self.next_nf_acc(b.height, inserted);
            let expect = self.compute_digest(b.height, &nf_acc);
            if hex::encode(nf_acc) != b.nf_acc
                || hex::encode(expect) != b.digest
                || hex_fr(&self.tree.root()) != b.root
                || self.tree.len() != b.leaf_count
            {
                anyhow::bail!("saved state inconsistent at height {}", b.height);
            }
            self.blocks.push(b);
        }
        if ri != recs.len() {
            anyhow::bail!("saved records beyond the last block");
        }
        Ok(self)
    }
}

/// Spec §9: the SHA256 of the manifest bytes must equal the configured pin.
pub fn check_manifest_pin(
    manifest_json: &str,
    expected_sha256: &[u8; 32],
) -> Result<(), LedgerError> {
    let got: [u8; 32] = Sha256::digest(manifest_json.as_bytes()).into();
    if &got != expected_sha256 {
        return Err(LedgerError::Manifest(format!(
            "manifest SHA256 {} does not match the configured pin {}",
            hex::encode(got),
            hex::encode(expected_sha256)
        )));
    }
    Ok(())
}

fn parse_manifest_id(s: &str) -> anyhow::Result<[u8; 36]> {
    hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("manifest_id must be 36 bytes"))
}

#[derive(Serialize, Deserialize)]
struct SavedRecord {
    height: u32,
    txid: Txid,
    input: u32,
    index: u32,
    record: String,
    cm_positions: [u64; 3],
}

#[derive(Serialize, Deserialize)]
struct Saved {
    format: String,
    manifest: Manifest,
    manifest_id: String,
    blocks: Vec<BlockMeta>,
    records: Vec<SavedRecord>,
}

/// The `format` field alone, read before the rest of a state file.
#[derive(Deserialize)]
struct SavedFormat {
    format: String,
}

#[cfg(test)]
mod tests;
