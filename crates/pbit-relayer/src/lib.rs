//! pbit-relayer — publication mode 2 of spec/PBIT-v0.md §7.2. Owner: A.
//!
//! A user hands record bytes to the relayer. Before queueing (and again before publishing) the
//! relayer checks each record **individually**:
//! 1. strict decoding (`Record::decode`, V1/V2);
//! 2. `Ledger::precheck` at the next height: V0–V6 on the same code path as `apply_block`;
//! 3. `pbit_circuit::verify` of this record's proof alone (§8.2: the ledger verifies a carrier's
//!    records as one all-or-nothing batch, so one bad proof would void the whole batch);
//! 4. the fee note: output 2 must decrypt with the relayer's `ivk_enc` and open `cm_2` to the
//!    relayer's own address for at least the advertised fee, in the deployment asset. With the
//!    operator policy `accept_unpaid` (off by default, spec DRAFT 0.10 §10) a record whose fee note
//!    does not decrypt is accepted as unpaid work, and is published after the paid ones, within the
//!    operator's `UnpaidBudget` (spec DRAFT 0.11 §10), and never alone in its own envelope.
//!
//! The relayer then publishes up to N records in ONE envelope (`varint(n) ‖ varbytes(record)*`),
//! with nullifiers disjoint inside the batch, under the 400,000 WU standard limit and at a feerate
//! not below the manifest's `min_carrier_feerate` (V-1). Records whose anchor is shallower than
//! `MIN_SHARED_ANCHOR_DEPTH` never share an envelope (spec 0.8 §10).

use anyhow::{anyhow, bail, Result};
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::Txid;
use pbit_btc::publish::{
    fee_for, reveal_output_script, reveal_vsize, CommitInfo, MAX_STANDARD_TX_WEIGHT, P2TR_DUST_SAT,
};
use pbit_core::encryption::{shared_secret, try_decrypt};
use pbit_core::field::fr_to_le;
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

/// One proof verifier per manifest VK index: `(public inputs, proof) -> bool`.
pub type ProofCheck = Box<dyn Fn(&[Fr; 10], &[u8; 192]) -> bool>;

/// Verifiers from compressed VK bytes (manifest order).
pub fn verifiers_from_vk_bytes(vks: &[Vec<u8>]) -> Result<Vec<ProofCheck>> {
    vks.iter()
        .map(|b| {
            let vk = pbit_circuit::vk_from_bytes(b)?;
            Ok(
                Box::new(move |p: &[Fr; 10], pr: &[u8; 192]| pbit_circuit::verify(&vk, p, pr))
                    as ProofCheck,
            )
        })
        .collect()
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
    UnknownVk(u8),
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
    /// a nullifier of this record is in a reveal of this relayer that is still in the mempool
    AlreadyPublished,
    /// unpaid record refused: `UnpaidBudget::max_queued` unpaid records are already waiting
    UnpaidQueueFull,
}

impl std::fmt::Display for RelayError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

/// A record that passed every individual check at `height`.
#[derive(Clone, Debug)]
pub struct Checked {
    pub bytes: Vec<u8>,
    pub record: Record,
    pub public: [Fr; 10],
    pub fee: u64,
    /// accepted under `FeePolicy::accept_unpaid`: the fee note is not addressed to this relayer
    pub unpaid: bool,
    pub height: u32,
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

/// One unpaid record per block, 5,000 sat per day, 10 queued. At 2 sat/vB an unpaid TRANSFER costs
/// about 1,050 sat in an envelope of its own and about 340 sat next to paid records, so the daily
/// cap allows roughly 5 to 15 unpaid records.
pub const DEFAULT_UNPAID_BUDGET: UnpaidBudget = UnpaidBudget {
    max_per_block: 1,
    max_sat_per_day: 5_000,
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
/// (C REVIEW-of-A-code R-3): decode, fee note (~50 µs), precheck, proof (~1.4 ms).
pub fn check_record<L: LedgerView>(
    ledger: &L,
    verifiers: &[ProofCheck],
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
    let verify = verifiers
        .get(record.vk_index as usize)
        .ok_or(RelayError::UnknownVk(record.vk_index))?;
    if !verify(&public, &record.proof) {
        return Err(RelayError::BadProof);
    }
    Ok(Checked {
        bytes: bytes.to_vec(),
        record,
        public,
        fee,
        unpaid,
        height,
    })
}

/// Minimum depth (confirmations of the anchor block, tip = 1) for a record to share an envelope with
/// other records (spec DRAFT 0.8 §10, C REVIEW-of-A-code R-1): a reorg of a shallower anchor voids
/// the record's proof and, through the all-or-nothing batch check, every record in its envelope.
pub const MIN_SHARED_ANCHOR_DEPTH: u32 = 6;

/// Confirmations of `c`'s anchor block when the chain tip is `tip`.
pub fn anchor_depth(c: &Checked, tip: u32) -> u32 {
    (tip + 1).saturating_sub(c.record.anchor_height)
}

/// Envelopes to publish, paid records first and then unpaid ones, each in queue order, as lists of
/// queue indices:
/// - first, one shared envelope with up to `max_batch` records whose anchor is at least
///   `MIN_SHARED_ANCHOR_DEPTH` deep, nullifiers disjoint, reveal within `MAX_STANDARD_TX_WEIGHT`.
///   Unpaid records join it only while `unpaid` allows their number and their `unpaid_cost` at
///   `feerate`;
/// - then, only if `shallow_alone`, each shallower paid record in an envelope of its own. Other
///   shallow records wait in the queue until they are deep enough; unpaid records never travel
///   alone (spec DRAFT 0.11 §10).
pub fn plan_envelopes(
    queue: &[Checked],
    max_batch: usize,
    tip: u32,
    shallow_alone: bool,
    unpaid: UnpaidAllowance,
    feerate: f64,
) -> Vec<Vec<usize>> {
    let mut seen: HashSet<[u8; 32]> = HashSet::new();
    let mut shared: Vec<usize> = Vec::new();
    let mut alone: Vec<Vec<usize>> = Vec::new();
    let mut unpaid_in = 0u32;
    let mut order: Vec<usize> = (0..queue.len()).collect();
    order.sort_by_key(|&i| queue[i].unpaid);
    for i in order {
        let c = &queue[i];
        let nfs = [fr_to_le(&c.record.nf[0]), fr_to_le(&c.record.nf[1])];
        if nfs.iter().any(|n| seen.contains(n)) {
            continue;
        }
        if anchor_depth(c, tip) >= MIN_SHARED_ANCHOR_DEPTH {
            if shared.len() >= max_batch || (c.unpaid && unpaid_in >= unpaid.records) {
                continue;
            }
            let mut trial: Vec<&Checked> = shared.iter().map(|&j| &queue[j]).collect();
            trial.push(c);
            let bytes: Vec<&[u8]> = trial.iter().map(|t| t.bytes.as_slice()).collect();
            if reveal_weight_for(&bytes) > MAX_STANDARD_TX_WEIGHT
                || (c.unpaid && unpaid_cost(&trial, feerate) > unpaid.sat)
            {
                continue;
            }
            unpaid_in += u32::from(c.unpaid);
            shared.push(i);
        } else if shallow_alone && !c.unpaid {
            alone.push(vec![i]);
        } else {
            continue;
        }
        seen.extend(nfs);
    }
    let mut out = Vec::new();
    if !shared.is_empty() {
        out.push(shared);
    }
    out.extend(alone);
    out
}

/// True if a nullifier of `record` is in `pending` (published by this relayer, reveal still in the
/// mempool): such a record must not be published again (C REVIEW-of-A-code R-2).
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

/// Exact reveal weight (1 commit input, 1 OP_RETURN output) for a batch payload; key-independent.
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
