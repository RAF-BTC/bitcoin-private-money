//! pbit-relayer — publication mode 2 of spec/PBIT-v0.md §7.2. Owner: A.
//!
//! A user hands record bytes to the relayer. Before queueing (and again before publishing) the
//! relayer checks each record **individually**:
//! 1. strict decoding (`Record::decode`, V1/V2);
//! 2. the fee note: output 2 must decrypt with the relayer's `ivk_enc` and open `cm_2` to the
//!    relayer's own address for at least the advertised fee, in the deployment asset. With the
//!    operator policy `accept_unpaid` (off by default, spec §10) a record whose fee note does not
//!    decrypt is accepted as unpaid work, and is published after the paid ones, within the
//!    operator's `UnpaidBudget`, and only when its anchor is deep enough for a shared envelope;
//! 3. `Ledger::precheck` at the next height: V0–V6 on the same code path as `apply_block`;
//! 4. `pbit_circuit::verify` of this record's proof alone. One proof that does not verify, even
//!    random bytes, voids every record of its envelope (§8.2.3), so nothing skips this step: only
//!    `check_record` makes a `Checked`, and only a `Checked` can be planned.
//!
//! The relayer then publishes envelopes of up to N records (`varint(n) ‖ varbytes(record)*`), with
//! nullifiers disjoint across the plan, under the 400,000 WU standard limit (84 TRANSFER or 83 MINT
//! records) and at a feerate not below the manifest's `min_carrier_feerate` (V-1). Records whose
//! anchor is shallower than `MIN_SHARED_ANCHOR_DEPTH` never share an envelope (spec §10).
//!
//! Do not call `check_record` from inside a rayon job: the verifier waits on a rayon pool of its own.

use anyhow::{anyhow, bail, Result};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::Txid;
use pbit_btc::publish::{
    fee_for, reveal_output_script, reveal_vsize, CommitInfo, MAX_STANDARD_TX_WEIGHT, P2TR_DUST_SAT,
};
use pbit_circuit::VerifierContext;
use pbit_core::encryption::{shared_secret, try_decrypt};
use pbit_core::field::fr_to_le;
use pbit_core::manifest::{Manifest, SYSTEM_V0};
use pbit_core::note::{
    commit_key_for_payload, rcm_from_rseed, rho_out, Address, Note, SpendingKey,
};
use pbit_core::record::{decode_payload, encode_payload, Record};
use pbit_core::Fr;
use pbit_ledger::{Ledger, Reject};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};

/// What the relayer needs from a ledger synced to the chain tip.
pub trait LedgerView {
    /// Height of the last applied block, if any.
    fn tip_height(&self) -> Option<u32>;
    /// The deployment asset (spec §4).
    fn asset(&self) -> Fr;
    /// V0–V6 for `record` as if included at `height` (no proof check); public inputs on success.
    fn precheck(&self, record: &Record, height: u32) -> Result<[Fr; 10], Reject>;
}

impl LedgerView for Ledger {
    fn tip_height(&self) -> Option<u32> {
        self.tip().map(|t| t.0)
    }
    fn asset(&self) -> Fr {
        Ledger::asset(self)
    }
    fn precheck(&self, record: &Record, height: u32) -> Result<[Fr; 10], Reject> {
        Ledger::precheck(self, record, height)
    }
}

/// Parse the canonical manifest of a deployment that this build can serve: its proof system and its
/// verifying key are the ones of this relayer's circuit (spec §8.5.4, §9).
pub fn parse_manifest(canonical: &str, verifier: &VerifierContext) -> Result<Manifest> {
    // read before the strict parser, which refuses a manifest of another system for its shape
    let json: serde_json::Value =
        serde_json::from_str(canonical).map_err(|e| anyhow!("manifest: not JSON ({e})"))?;
    let system = json["vks"][0]["system"].as_str().unwrap_or("");
    if system != SYSTEM_V0 {
        bail!("the manifest asks for the proof system {system:?}; this relayer implements only {SYSTEM_V0:?}");
    }
    let m = Manifest::from_canonical_json(canonical).map_err(|e| anyhow!("manifest: {e}"))?;
    let own = hex::encode(pbit_circuit::vk_id(verifier));
    let pinned = &m.vks[0].vk_sha256;
    if *pinned != own {
        bail!("the manifest pins the verifying key {pinned}, but this relayer's circuit gives {own}: they come from different circuits");
    }
    Ok(m)
}

/// The relayer's PBIT identity: fee notes are paid to `address()`; commit keys are derived per batch.
/// The seed is a BIP-39 mnemonic (spec §3.1), so the collected fee notes can be spent with
/// `pbit restore --words … --birth …` (C's wallet, same derivation).
pub struct RelayerKeys {
    seed64: [u8; 64],
    sk: SpendingKey,
}

/// New 12-word English mnemonic from OS randomness (128 bits of entropy).
pub fn new_mnemonic() -> bip39::Mnemonic {
    use bitcoin::secp256k1::rand::RngCore;
    let mut entropy = [0u8; 16];
    bitcoin::secp256k1::rand::rngs::OsRng.fill_bytes(&mut entropy);
    bip39::Mnemonic::from_entropy_in(bip39::Language::English, &entropy)
        .expect("16 bytes of entropy")
}

/// Parse words as `pbit` does (case and spacing tolerated, checksum enforced, 12 or 24 words).
pub fn parse_mnemonic(words: &str) -> Result<bip39::Mnemonic> {
    let normalized = words
        .split_whitespace()
        .map(str::to_lowercase)
        .collect::<Vec<_>>()
        .join(" ");
    let n = normalized.split(' ').count();
    if n != 12 && n != 24 {
        bail!("expected 12 or 24 words, got {n}");
    }
    bip39::Mnemonic::parse_in_normalized(bip39::Language::English, &normalized)
        .map_err(|e| anyhow!("invalid mnemonic: {e}"))
}

impl RelayerKeys {
    pub fn from_seed64(seed64: [u8; 64]) -> Self {
        Self {
            sk: SpendingKey::from_seed64(&seed64),
            seed64,
        }
    }
    /// seed64 = BIP-39 PBKDF2 with an empty passphrase (spec §3.1).
    pub fn from_mnemonic(m: &bip39::Mnemonic) -> Self {
        Self::from_seed64(m.to_seed(""))
    }
    pub fn address(&self) -> Address {
        self.sk.address()
    }
    /// Commit key of the envelope payload `P` (spec DRAFT 0.9 §3.2: KDF("commit/" || SHA256(P)); internal
    /// key = leaf key, §7.2). No counter: a relayer restored from its words never reuses a key on a different
    /// payload, and `recover` re-derives the key from the payload saved in `pending/`.
    pub fn commit_key(&self, payload: &[u8]) -> SecretKey {
        commit_key_for_payload(&self.seed64, payload)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RelayError {
    Decode(String),
    /// the relayer's ledger has no block yet
    NoTip,
    Ledger(Reject),
    BadProof,
    /// output 2 does not decrypt with the relayer's key (not addressed to this relayer)
    FeeNoteUnreadable,
    /// output 2 decrypts but its plaintext does not open cm_2 to the relayer's address
    FeeNoteMismatch,
    WrongAsset,
    FeeTooLow {
        got: u64,
        min: u64,
    },
    /// a nullifier of this record is already queued in another record
    DuplicateNullifier,
    /// a nullifier of this record is in a batch of this relayer that is still pending
    AlreadyPublished,
    /// unpaid record refused: `UnpaidBudget::max_queued` unpaid records are already waiting
    UnpaidQueueFull,
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A record that passed every individual check, its proof included. Only [`check_record`] makes one.
#[derive(Clone, Debug)]
pub struct Checked {
    bytes: Vec<u8>,
    record: Record,
    fee: u64,
    unpaid: bool,
    height: u32,
}

impl Checked {
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
    pub fn record(&self) -> &Record {
        &self.record
    }
    /// Value of the fee note; 0 for an unpaid record.
    pub fn fee(&self) -> u64 {
        self.fee
    }
    /// Accepted under `FeePolicy::accept_unpaid`: the fee note is not addressed to this relayer.
    pub fn unpaid(&self) -> bool {
        self.unpaid
    }
    /// Block height the record was checked for.
    pub fn height(&self) -> u32 {
        self.height
    }
}

/// Operator fee policy.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FeePolicy {
    /// minimum value of a fee note addressed to this relayer
    pub min_fee: u64,
    /// accept a record whose fee note does not decrypt with this relayer's key, as unpaid work
    /// (spec DRAFT 0.10 §10, F URGENT 19). A fee note that decrypts but is wrong is still refused.
    pub accept_unpaid: bool,
}

/// Operator budget for unpaid records (spec DRAFT 0.11 §10, F URGENT 25). Defaults:
/// `DEFAULT_UNPAID_BUDGET`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpaidBudget {
    /// unpaid records published per block, counted at the tip height of each `publish`
    pub max_per_block: u32,
    /// sats charged to unpaid records (`unpaid_cost`) in any 24-hour window
    pub max_sat_per_day: u64,
    /// unpaid records waiting in the queue; each one is verified again at every `publish`
    pub max_queued: u32,
}

/// One unpaid record per block, 20,000 sat per day, 10 queued. At 2 sat/vB an unpaid TRANSFER costs
/// 3,072 sat in an envelope without paid records (reveal of 1,286 vB, commit counted as 250 vB) and
/// about 2,362 sat next to paid records (1,181 vB), so the daily cap allows 6 to 8 of them.
pub const DEFAULT_UNPAID_BUDGET: UnpaidBudget = UnpaidBudget {
    max_per_block: 1,
    max_sat_per_day: 20_000,
    max_queued: 10,
};

impl Default for UnpaidBudget {
    fn default() -> Self {
        DEFAULT_UNPAID_BUDGET
    }
}

/// Commit size charged to an envelope that carries no paid record: two P2WPKH inputs, the P2TR
/// commit output and a P2TR change output (about 233 vB), rounded up.
pub const COMMIT_VSIZE_FOR_BUDGET: u64 = 250;

/// One publication that carried unpaid records (a line of `unpaid.jsonl`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnpaidSpend {
    /// unix time of the publication
    pub time: u64,
    /// chain tip when it was published
    pub height: u32,
    pub records: u32,
    pub sat: u64,
}

/// What the budget still allows in one `publish`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct UnpaidAllowance {
    pub records: u32,
    pub sat: u64,
}

impl UnpaidAllowance {
    pub const NONE: Self = Self { records: 0, sat: 0 };
}

/// Remaining budget at chain tip `tip` and unix time `now`, given the past publications `spent`.
/// Entries dated after `now` count against the day.
pub fn unpaid_allowance(
    budget: &UnpaidBudget,
    spent: &[UnpaidSpend],
    tip: u32,
    now: u64,
) -> UnpaidAllowance {
    let this_block: u64 = spent
        .iter()
        .filter(|s| s.height == tip)
        .map(|s| u64::from(s.records))
        .sum();
    let today: u64 = spent
        .iter()
        .filter(|s| now.saturating_sub(s.time) < 86_400)
        .map(|s| s.sat)
        .sum();
    UnpaidAllowance {
        records: u64::from(budget.max_per_block)
            .saturating_sub(this_block)
            .try_into()
            .unwrap_or(0),
        sat: budget.max_sat_per_day.saturating_sub(today),
    }
}

/// Sats charged to the unpaid records of one envelope at `feerate`: the reveal fee they add to the
/// paid records' reveal, or, with no paid record, the whole reveal fee plus `COMMIT_VSIZE_FOR_BUDGET`.
pub fn unpaid_cost(records: &[&Checked], feerate: f64) -> u64 {
    let reveal_fee = |rs: &[&[u8]]| fee_for(reveal_weight_for(rs) / 4, feerate).max(P2TR_DUST_SAT);
    let all: Vec<&[u8]> = records.iter().map(|c| c.bytes.as_slice()).collect();
    let paid: Vec<&[u8]> = records
        .iter()
        .filter(|c| !c.unpaid)
        .map(|c| c.bytes.as_slice())
        .collect();
    if paid.len() == all.len() {
        0
    } else if paid.is_empty() {
        reveal_fee(&all) + fee_for(COMMIT_VSIZE_FOR_BUDGET, feerate)
    } else {
        reveal_fee(&all).saturating_sub(reveal_fee(&paid))
    }
}

/// Fee note check (spec §6.4 recipient check, applied by the relayer to output 2). Returns its value.
pub fn check_fee_note(keys: &RelayerKeys, record: &Record, asset: Fr) -> Result<u64, RelayError> {
    let shared =
        shared_secret(&keys.sk.ivk_enc, &record.epk).ok_or(RelayError::FeeNoteUnreadable)?;
    let pt =
        try_decrypt(&shared, &record.epk, &record.ct[2], 2).ok_or(RelayError::FeeNoteUnreadable)?;
    if pt.asset != asset {
        return Err(RelayError::WrongAsset);
    }
    let note = Note {
        owner: keys.address().a_pk,
        v: pt.v,
        asset: pt.asset,
        rho: rho_out(&record.nf[0], &record.nf[1], 2),
        rcm: rcm_from_rseed(&pt.rseed),
    };
    if note.cm() != record.cm[2] {
        return Err(RelayError::FeeNoteMismatch);
    }
    Ok(pt.v)
}

/// The four individual checks of the module docs, at height `tip + 1`, cheapest first
/// (C REVIEW-of-A-code R-3): decode, fee note (~50 µs), precheck, proof (6.5–6.9 ms, spec §8.2).
pub fn check_record<L: LedgerView>(
    ledger: &L,
    verifier: &VerifierContext,
    keys: &RelayerKeys,
    policy: FeePolicy,
    bytes: &[u8],
) -> Result<Checked, RelayError> {
    let record = Record::decode(bytes).map_err(|e| RelayError::Decode(e.to_string()))?;
    let (fee, unpaid) = match check_fee_note(keys, &record, ledger.asset()) {
        Ok(fee) if fee < policy.min_fee => {
            return Err(RelayError::FeeTooLow {
                got: fee,
                min: policy.min_fee,
            })
        }
        Ok(fee) => (fee, false),
        Err(RelayError::FeeNoteUnreadable) if policy.accept_unpaid => (0, true),
        Err(e) => return Err(e),
    };
    let height = ledger.tip_height().ok_or(RelayError::NoTip)? + 1;
    let public = ledger
        .precheck(&record, height)
        .map_err(RelayError::Ledger)?;
    if !pbit_circuit::verify(verifier, &public, &record.proof) {
        return Err(RelayError::BadProof);
    }
    Ok(Checked {
        bytes: bytes.to_vec(),
        record,
        fee,
        unpaid,
        height,
    })
}

/// Entries of a queue that passed [`check_record`], and those that did not.
pub type CheckedQueue<T> = (Vec<(T, Checked)>, Vec<(T, RelayError)>);

/// [`check_record`] on every record read back from the queue; `T` identifies the entry.
pub fn check_queue<T, L: LedgerView>(
    ledger: &L,
    verifier: &VerifierContext,
    keys: &RelayerKeys,
    policy: FeePolicy,
    queue: Vec<(T, Vec<u8>)>,
) -> CheckedQueue<T> {
    let (mut passed, mut refused) = (Vec::new(), Vec::new());
    for (entry, bytes) in queue {
        match check_record(ledger, verifier, keys, policy, &bytes) {
            Ok(c) => passed.push((entry, c)),
            Err(e) => refused.push((entry, e)),
        }
    }
    (passed, refused)
}

/// Minimum depth (confirmations of the anchor block, tip = 1) for a record to share an envelope with
/// other records (spec DRAFT 0.8 §10, C REVIEW-of-A-code R-1): a reorg of a shallower anchor voids
/// the record's proof and, through the all-or-nothing batch check, every record in its envelope.
pub const MIN_SHARED_ANCHOR_DEPTH: u32 = 6;

/// Confirmations of `c`'s anchor block when the chain tip is `tip`.
pub fn anchor_depth(c: &Checked, tip: u32) -> u32 {
    (tip + 1).saturating_sub(c.record.anchor_height)
}

/// Envelopes to publish, as lists of queue indices. No nullifier appears twice in the plan.
/// - First the shared envelopes, with the records whose anchor is at least `MIN_SHARED_ANCHOR_DEPTH`
///   deep: paid ones, then unpaid ones, each in queue order. An envelope is closed at the first
///   record that would exceed `max_batch` (at least 1) or `MAX_STANDARD_TX_WEIGHT`, and that record
///   opens the next one. Unpaid records are added while `unpaid` allows their number and the sum of
///   their `unpaid_cost` at `feerate`.
/// - Then, only if `shallow_alone`, each shallower paid record in an envelope of its own. Other
///   shallow records wait in the queue until they are deep enough (spec §10).
pub fn plan_envelopes(
    queue: &[Checked],
    max_batch: usize,
    tip: u32,
    shallow_alone: bool,
    unpaid: UnpaidAllowance,
    feerate: f64,
) -> Vec<Vec<usize>> {
    let records =
        |envelope: &[usize]| -> Vec<&Checked> { envelope.iter().map(|&i| &queue[i]).collect() };
    let fits = |envelope: &[usize]| {
        let bytes: Vec<&[u8]> = envelope.iter().map(|&i| queue[i].bytes()).collect();
        reveal_weight_for(&bytes) <= MAX_STANDARD_TX_WEIGHT
    };
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut shared: Vec<Vec<usize>> = Vec::new();
    let mut alone: Vec<Vec<usize>> = Vec::new();
    let mut unpaid_in = 0u32;
    // charged to the unpaid records of the envelopes before the last one, and of the last one
    let (mut closed_sat, mut last_sat) = (0u64, 0u64);
    let mut order: Vec<usize> = (0..queue.len()).collect();
    order.sort_by_key(|&i| queue[i].unpaid);
    for i in order {
        let c = &queue[i];
        let nfs = c.record.nf.map(|n| fr_to_le(&n));
        if nfs.iter().any(|n| seen.contains(n)) {
            continue;
        }
        if anchor_depth(c, tip) < MIN_SHARED_ANCHOR_DEPTH {
            if shallow_alone && !c.unpaid {
                alone.push(vec![i]);
                seen.extend(nfs);
            }
            continue;
        }
        if c.unpaid && unpaid_in >= unpaid.records {
            break;
        }
        let joined = shared
            .last()
            .filter(|e| e.len() < max_batch)
            .map(|e| [e.as_slice(), &[i]].concat())
            .filter(|e| fits(e));
        let joins = joined.is_some();
        let envelope = joined.unwrap_or_else(|| vec![i]);
        if c.unpaid {
            let before = closed_sat + if joins { 0 } else { last_sat };
            let sat = unpaid_cost(&records(&envelope), feerate);
            if before + sat > unpaid.sat {
                break;
            }
            (closed_sat, last_sat) = (before, sat);
            unpaid_in += 1;
        }
        if joins {
            shared.pop();
        }
        shared.push(envelope);
        seen.extend(nfs);
    }
    shared.extend(alone);
    shared
}

/// Confirmations after which a pending batch is forgotten. Until then a reorg can take the reveal out
/// of the chain, and the saved entry is what sends it again or cancels its commit.
pub const FINAL_CONFIRMATIONS: u32 = 6;

/// What the node and the ledger know about a pending batch: a (commit, reveal) pair that was, or may
/// have been, broadcast and is not final.
#[derive(Clone, Copy, Debug, Default)]
pub struct PendingState {
    /// confirmations of the reveal, if the ledger applied a record that it carries; 0 otherwise
    pub applied_confirmations: u32,
    pub reveal_in_mempool: bool,
    /// confirmations of the commit; 0 if it is in no block
    pub commit_confirmations: u32,
    /// the commit output is spent in a block
    pub commit_output_spent: bool,
    /// a coin that the commit spends is spent in a block
    pub funding_spent: bool,
}

impl PendingState {
    /// The commit output is spent on the chain, by the reveal or by a cancellation: there is nothing to
    /// send again unless a reorg undoes it.
    pub fn on_chain(&self) -> bool {
        self.applied_confirmations > 0
            || (self.commit_confirmations > 0 && self.commit_output_spent)
    }
}

/// Why a pending batch is released.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// the reveal is in a block and the ledger applied it
    Applied,
    /// the commit output was spent in a block and the ledger applied nothing: the reveal was mined and
    /// ignored, or the commit was cancelled
    Void,
    /// a block spent the commit's coins in another transaction: commit and reveal can never be mined
    Conflicted,
}

/// Whether the saved entry of a pending batch can be deleted: its reveal is final or can no longer be
/// mined. Being absent from the node's mempool is not enough: another node or a later re-send can still
/// bring the reveal into a block, and a second reveal with the same records would be paid and void.
pub fn release(s: PendingState) -> Option<Release> {
    if s.applied_confirmations > 0 {
        (s.applied_confirmations >= FINAL_CONFIRMATIONS).then_some(Release::Applied)
    } else if s.reveal_in_mempool {
        None
    } else if s.commit_confirmations > 0 {
        (s.commit_output_spent && s.commit_confirmations >= FINAL_CONFIRMATIONS)
            .then_some(Release::Void)
    } else {
        s.funding_spent.then_some(Release::Conflicted)
    }
}

/// True if a nullifier of `record` is in `pending`, the nullifiers of the batches of this relayer that
/// are not released: such a record must not be published again (C REVIEW-of-A-code R-2).
pub fn is_pending(record: &Record, pending: &HashSet<[u8; 32]>) -> bool {
    record.nf.iter().any(|n| pending.contains(&fr_to_le(n)))
}

/// Nullifiers (LE) spent by the records of `envelopes` (`pbit_btc::mempool_envelopes`), each with
/// the txid of its carrier. A payload or record that does not decode carries nothing (§7.1, V1).
pub fn carried_nullifiers(envelopes: &[(Txid, u32, Vec<u8>)]) -> HashMap<[u8; 32], Txid> {
    let mut out = HashMap::new();
    for (txid, _, payload) in envelopes {
        for bytes in decode_payload(payload).unwrap_or_default() {
            if let Ok(r) = Record::decode(&bytes) {
                for nf in &r.nf {
                    out.entry(fr_to_le(nf)).or_insert(*txid);
                }
            }
        }
    }
    out
}

/// The mempool carrier that already spends a nullifier of `record`, if any (F URGENT 29): publishing
/// `record` again would pay for a carrier that the ledger discards with `V4_NF_SPENT`.
pub fn mempool_carrier(record: &Record, carried: &HashMap<[u8; 32], Txid>) -> Option<Txid> {
    record
        .nf
        .iter()
        .find_map(|n| carried.get(&fr_to_le(n)).copied())
}

/// Reveal weight (1 commit input, 1 OP_RETURN output) for a batch payload, as the exact vsize × 4;
/// key-independent.
pub fn reveal_weight_for(records: &[&[u8]]) -> u64 {
    let payload = encode_payload(&records.iter().map(|r| r.to_vec()).collect::<Vec<_>>());
    let secp = Secp256k1::new();
    let k = SecretKey::from_slice(&[1u8; 32]).expect("valid key");
    let (x, _) = k.x_only_public_key(&secp);
    let info = CommitInfo::for_payload(&secp, &x, &payload).expect("taproot builder");
    reveal_vsize(&[&info], &reveal_output_script()) * 4
}

/// Refuse feerates below the manifest floor (V-1, spec §8.2): such a carrier is mined but ignored.
pub fn check_feerate(feerate_sat_vb: f64, min_carrier_feerate: u64) -> Result<()> {
    if !(feerate_sat_vb.is_finite() && feerate_sat_vb >= min_carrier_feerate as f64) {
        bail!("feerate {feerate_sat_vb} sat/vB is below the manifest min_carrier_feerate {min_carrier_feerate} sat/vB (V-1)");
    }
    Ok(())
}

/// Parse a record file: raw bytes, or hex text (whitespace ignored).
pub fn read_record_file(content: &[u8]) -> Result<Vec<u8>> {
    let text: Vec<u8> = content
        .iter()
        .copied()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !text.is_empty()
        && text.len().is_multiple_of(2)
        && text.iter().all(|b| b.is_ascii_hexdigit())
    {
        return hex::decode(&text).map_err(|e| anyhow!("hex: {e}"));
    }
    Ok(content.to_vec())
}

#[cfg(test)]
mod tests;
