//! Commit and reveal (spec §7.2, DRAFT 0.3): commit `P2TR(internal = K, leaf = envelope with key K)`,
//! where K is the signing key (`commit_key_i` or the relayer key). Reveal = script path through the
//! leaf; cancellation = key path with the tweaked K (the envelope is never published).
//!
//! The commit is funded and signed by a Bitcoin Core wallet (`fundrawtransaction` +
//! `signrawtransactionwithwallet`). The reveal is built and signed here with the leaf key.
//! Self-publish: the leaf key is the wallet's per-record `commit_key`; relayer: the relayer key.

use crate::envelope::envelope_leaf;
use crate::rpc::Rpc;
use anyhow::{anyhow, bail, Result};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash;
use bitcoin::key::{Keypair, TapTweak};
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey, Signing, Verification, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{ControlBlock, LeafVersion, TapLeafHash, TaprootBuilder, TaprootSpendInfo};
use bitcoin::{
    absolute::LockTime, transaction::Version, Address, Amount, Network, OutPoint, ScriptBuf,
    Sequence, Transaction, TxIn, TxOut, Txid, Witness,
};
use serde_json::json;
use std::str::FromStr;

/// Single output of a published reveal: `OP_RETURN OP_PUSHBYTES_4 00000000`, value 0. The whole
/// commit value is the reveal fee, so no small UTXO returns to the funding wallet: such outputs were
/// later swept into new commits and chained every publication of a wallet together (A REVIEW-of-C-code
/// C8). The 4-byte push keeps the non-witness size at 66 B >= 65 (Core `tx-size-small`).
pub fn reveal_output_script() -> ScriptBuf {
    ScriptBuf::from_bytes(vec![0x6a, 0x04, 0, 0, 0, 0])
}

/// nLockTime as Core's wallet sets it (anti-fee-sniping): the tip height, or with probability 1/10
/// up to 99 blocks lower. Commit and reveal then look like ordinary wallet transactions on this field.
pub fn anti_fee_sniping_locktime(rpc: &Rpc) -> Result<LockTime> {
    use bitcoin::secp256k1::rand::Rng;
    let tip = rpc.block_count()?;
    let mut rng = bitcoin::secp256k1::rand::thread_rng();
    let h = if rng.gen_range(0..10) == 0 {
        tip.saturating_sub(rng.gen_range(0..100))
    } else {
        tip
    };
    LockTime::from_height(h).map_err(|e| anyhow!("locktime: {e}"))
}
/// `min_carrier_feerate` of the v0 manifest (spec §9) in sat/vB. Core v32.1 relays and mines down
/// to 0.1 sat/vB, but the ledger ignores every record of a carrier below the manifest floor (V-1,
/// spec §8.2): such a reveal would be mined and silently lost. `publish` refuses lower feerates.
pub const V0_MIN_CARRIER_FEERATE: f64 = 1.0;
/// Core v32.1 dust threshold of a P2TR output (`GetDustThreshold` at 3 sat/vB).
pub const P2TR_DUST_SAT: u64 = 330;
/// Policy limit (Core v32.1 `MAX_STANDARD_TX_WEIGHT`).
pub const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;

/// Everything needed to fund and spend one commit output.
#[derive(Clone, Debug)]
pub struct CommitInfo {
    pub leaf: ScriptBuf,
    pub spend_info: TaprootSpendInfo,
    pub control_block: ControlBlock,
    pub script_pubkey: ScriptBuf,
}

impl CommitInfo {
    /// Commit to an arbitrary single leaf under internal key `internal`.
    pub fn for_leaf<C: Verification>(
        secp: &Secp256k1<C>,
        internal: XOnlyPublicKey,
        leaf: ScriptBuf,
    ) -> Result<Self> {
        let spend_info = TaprootBuilder::new()
            .add_leaf(0, leaf.clone())
            .map_err(|e| anyhow!("taproot builder: {e:?}"))?
            .finalize(secp, internal)
            .map_err(|_| anyhow!("taproot finalize failed"))?;
        let control_block = spend_info
            .control_block(&(leaf.clone(), LeafVersion::TapScript))
            .ok_or_else(|| anyhow!("no control block for leaf"))?;
        let script_pubkey = ScriptBuf::new_p2tr_tweaked(spend_info.output_key());
        Ok(Self {
            leaf,
            spend_info,
            control_block,
            script_pubkey,
        })
    }

    /// Canonical PBIT commit for `payload`: internal key and leaf key are both `xonly` (spec §7.2).
    pub fn for_payload<C: Verification>(
        secp: &Secp256k1<C>,
        xonly: &XOnlyPublicKey,
        payload: &[u8],
    ) -> Result<Self> {
        if payload.is_empty() {
            bail!("empty payload: a leaf with zero chunks is not a PBIT envelope (spec §7.1)");
        }
        Self::for_leaf(secp, *xonly, envelope_leaf(xonly, payload))
    }

    pub fn address(&self, network: Network) -> Address {
        Address::p2tr_tweaked(self.spend_info.output_key(), network)
    }

    pub fn leaf_hash(&self) -> TapLeafHash {
        TapLeafHash::from_script(&self.leaf, LeafVersion::TapScript)
    }
}

fn sat_to_btc_string(sat: u64) -> String {
    format!("{}.{:08}", sat / 100_000_000, sat % 100_000_000)
}

/// `ceil(vsize * feerate)`.
pub fn fee_for(vsize: u64, feerate_sat_vb: f64) -> u64 {
    (vsize as f64 * feerate_sat_vb).ceil() as u64
}

/// A fresh bech32m address of `wallet`, as a regtest script.
pub fn wallet_script(wallet: &Rpc) -> Result<ScriptBuf> {
    let a = wallet.call("getnewaddress", json!(["", "bech32m"]))?;
    let s = a
        .as_str()
        .ok_or_else(|| anyhow!("getnewaddress: not a string"))?;
    let addr = Address::from_str(s)?.require_network(Network::Regtest)?;
    Ok(addr.script_pubkey())
}

/// Coins of the Core wallet that may fund a commit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Coins {
    /// The wallet's own rule: confirmed coins and its own unconfirmed change.
    WalletDefault,
    /// Coins with at least one confirmation. A commit that spends unconfirmed change joins the cluster
    /// of the earlier pair, and two large envelopes do not fit in one cluster (`submit_pair`).
    Confirmed,
}

/// The wallet cannot fund the outputs with the coins it may use (`fundrawtransaction` answered
/// RPC_WALLET_ERROR, -4). Nothing was signed or broadcast.
#[derive(Clone, Debug)]
pub struct CannotFund {
    node_error: serde_json::Value,
}

impl CannotFund {
    /// The wallet's reason, for example "Insufficient funds".
    pub fn message(&self) -> &str {
        self.node_error["message"].as_str().unwrap_or("no reason")
    }
}

impl std::fmt::Display for CannotFund {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "rpc fundrawtransaction error: {}", self.node_error)
    }
}

impl std::error::Error for CannotFund {}

/// [`fund_outputs_from`] with [`Coins::WalletDefault`].
pub fn fund_outputs(
    wallet: &Rpc,
    outputs: &[(ScriptBuf, u64)],
    feerate_sat_vb: f64,
) -> Result<Transaction> {
    fund_outputs_from(wallet, outputs, feerate_sat_vb, Coins::WalletDefault)
}

/// Wallet-funded, wallet-signed transaction paying `outputs`, nLockTime = tip (Core-like); not sent.
/// The error is a [`CannotFund`] when the wallet lacks coins of the kind asked for.
pub fn fund_outputs_from(
    wallet: &Rpc,
    outputs: &[(ScriptBuf, u64)],
    feerate_sat_vb: f64,
    coins: Coins,
) -> Result<Transaction> {
    let outs: Vec<serde_json::Value> = outputs
        .iter()
        .map(|(spk, v)| {
            let addr = Address::from_script(spk, Network::Regtest)
                .map_err(|e| anyhow!("output script: {e}"))?;
            Ok(json!({ addr.to_string(): sat_to_btc_string(*v) }))
        })
        .collect::<Result<_>>()?;
    let locktime = anti_fee_sniping_locktime(wallet)?.to_consensus_u32();
    let raw = wallet.call("createrawtransaction", json!([[], outs, locktime, true]))?;
    let mut options = json!({"fee_rate": feerate_sat_vb, "replaceable": true});
    if coins == Coins::Confirmed {
        options["minconf"] = json!(1);
    }
    let funded = match wallet.call_inner("fundrawtransaction", json!([raw, options]))? {
        Ok(v) => v,
        Err(node_error) if node_error["code"] == -4 => return Err(CannotFund { node_error }.into()),
        Err(e) => bail!("rpc fundrawtransaction error: {e}"),
    };
    let signed = wallet.call("signrawtransactionwithwallet", json!([funded["hex"]]))?;
    if signed["complete"].as_bool() != Some(true) {
        bail!("wallet could not sign the commit: {}", signed["errors"]);
    }
    let hexs = signed["hex"]
        .as_str()
        .ok_or_else(|| anyhow!("signrawtransactionwithwallet: no hex"))?;
    Ok(deserialize_hex(hexs)?)
}

/// Reveal spending `commits` (each with its signing key and prevout value) to `dest`.
/// Output value = Σ inputs − fee. Always SIGHASH_DEFAULT (64-byte signatures, spec §8.2 V-1 Δ7: a
/// carrier must commit to all its inputs and outputs so nobody can change its fee rate).
pub fn build_signed_reveal<C: Signing + Verification>(
    secp: &Secp256k1<C>,
    commits: &[(&CommitInfo, &SecretKey, OutPoint, u64)],
    dest: ScriptBuf,
    fee_sat: u64,
    lock_time: LockTime,
) -> Result<Transaction> {
    let total: u64 = commits.iter().map(|c| c.3).sum();
    let out_value = total
        .checked_sub(fee_sat)
        .ok_or_else(|| anyhow!("fee exceeds commit value"))?;
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time,
        input: commits
            .iter()
            .map(|c| TxIn {
                previous_output: c.2,
                script_sig: ScriptBuf::new(),
                sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                witness: Witness::new(),
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::from_sat(out_value),
            script_pubkey: dest,
        }],
    };
    let prevouts: Vec<TxOut> = commits
        .iter()
        .map(|c| TxOut {
            value: Amount::from_sat(c.3),
            script_pubkey: c.0.script_pubkey.clone(),
        })
        .collect();
    let mut sigs = Vec::with_capacity(commits.len());
    {
        let mut cache = SighashCache::new(&tx);
        for (i, c) in commits.iter().enumerate() {
            let h = cache
                .taproot_script_spend_signature_hash(
                    i,
                    &Prevouts::All(&prevouts),
                    c.0.leaf_hash(),
                    TapSighashType::Default,
                )
                .map_err(|e| anyhow!("sighash: {e}"))?;
            let kp = Keypair::from_secret_key(secp, c.1);
            if kp.x_only_public_key().0 != leaf_key(&c.0.leaf)? {
                bail!("signing key does not match the key in leaf {i}");
            }
            sigs.push(secp.sign_schnorr(&Message::from_digest(h.to_byte_array()), &kp));
        }
    }
    for (i, c) in commits.iter().enumerate() {
        let mut w = Witness::new();
        w.push(sigs[i].as_ref());
        w.push(c.0.leaf.as_bytes());
        w.push(c.0.control_block.serialize());
        tx.input[i].witness = w;
    }
    Ok(tx)
}

/// x-only key of a leaf that starts with `<32-byte key> OP_CHECKSIG`.
fn leaf_key(leaf: &ScriptBuf) -> Result<XOnlyPublicKey> {
    let b = leaf.as_bytes();
    if b.len() < 34 || b[0] != 0x20 || b[33] != 0xac {
        bail!("leaf does not start with <32-byte key> OP_CHECKSIG");
    }
    Ok(XOnlyPublicKey::from_slice(&b[1..33])?)
}

/// vsize of the reveal with a dummy 64-byte signature (exact: BIP340 signatures are always 64 bytes).
pub fn reveal_vsize(commits: &[&CommitInfo], dest: &ScriptBuf) -> u64 {
    let tx = Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: commits
            .iter()
            .map(|c| {
                let mut w = Witness::new();
                w.push([0u8; 64]);
                w.push(c.leaf.as_bytes());
                w.push(c.control_block.serialize());
                TxIn {
                    previous_output: OutPoint::null(),
                    script_sig: ScriptBuf::new(),
                    sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
                    witness: w,
                }
            })
            .collect(),
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: dest.clone(),
        }],
    };
    tx.vsize() as u64
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SubmitMode {
    /// `submitpackage([commit, reveal])`; on failure fall back to `Sequential`.
    PackageThenSequential,
    /// `sendrawtransaction(commit)` then `sendrawtransaction(reveal)`.
    Sequential,
}

#[derive(Clone, Debug)]
pub struct Published {
    pub commit_txid: Txid,
    pub reveal_txid: Txid,
    pub commit_vout: u32,
    pub commit_value_sat: u64,
    pub reveal_fee_sat: u64,
    pub reveal_vsize: u64,
    /// "package" or "sequential"
    pub submitted_as: &'static str,
}

/// `sendrawtransaction`: `Ok(Err(reason))` if the node refuses `tx`, `Err` if it does not answer.
/// A transaction that the node already has, in the mempool or in a block, counts as sent.
fn send_raw(rpc: &Rpc, tx: &Transaction) -> Result<std::result::Result<(), String>> {
    /// `RPC_VERIFY_ALREADY_IN_UTXO_SET`: in a block, with an output still unspent
    const ALREADY_IN_UTXO_SET: i64 = -27;
    let answer = rpc.call_inner("sendrawtransaction", json!([serialize_hex(tx)]))?;
    Ok(answer.map(|_| ()).or_else(|e| {
        let message = e["message"].as_str().unwrap_or_default();
        if e["code"] == ALREADY_IN_UTXO_SET
            || message.contains("already in mempool")
            || message.contains("txn-already-known")
        {
            Ok(())
        } else {
            Err(format!("rpc sendrawtransaction error: {e}"))
        }
    }))
}

/// Why [`submit_pair`] failed, by what the network may hold because of the call.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SubmitError {
    /// The call put nothing on the network: the node refused the commit, or said beforehand that it
    /// would refuse the reveal. A pair that was never sent before can be forgotten.
    NothingBroadcast { reason: String },
    /// The commit is on the network, or may be because a send got no answer, and the reveal is not
    /// known to be there. The caller must keep the pair, to send it again or to cancel the commit
    /// ([`recover_commit`]).
    RevealMissing { reason: String },
}

impl std::fmt::Display for SubmitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NothingBroadcast { reason } => write!(f, "{reason}: nothing was broadcast"),
            Self::RevealMissing { reason } => {
                write!(
                    f,
                    "{reason}: the commit may be on the network without its reveal"
                )
            }
        }
    }
}

impl std::error::Error for SubmitError {}

/// The node's reason if it would refuse the reveal of `pair` behind its commit right now, from
/// `testmempoolaccept` on the pair (nothing is broadcast). `None` if it would accept the reveal or
/// gives no verdict on it (the commit is already in the mempool or in a block, or is itself refused).
fn reveal_refusal(rpc: &Rpc, pair: &serde_json::Value) -> Result<Option<String>> {
    let Ok(verdicts) = rpc.call_inner("testmempoolaccept", json!([pair]))? else {
        return Ok(None);
    };
    let reveal = &verdicts[1];
    Ok(reveal["package-error"]
        .as_str()
        .or_else(|| reveal["reject-reason"].as_str())
        .map(str::to_string))
}

/// Submit a (commit, reveal) pair. If the node says beforehand that it would refuse the reveal,
/// nothing is broadcast: `submitpackage` of Core v32.1 keeps the commit in the mempool when the
/// reveal fails, and the commit output (the whole reveal fee) then waits for a resend or a
/// cancellation. The usual reason is the cluster limit of 101,000 vB ("too-large-cluster"): a
/// commit funded by the unconfirmed change of an earlier pair joins that pair's cluster, and two
/// envelopes of 43 records of 4,696 B do not fit together.
///
/// A pair whose commit is already in the mempool or in a block can be submitted again: only the
/// reveal is then missing.
pub fn submit_pair(
    rpc: &Rpc,
    commit: &Transaction,
    reveal: &Transaction,
    mode: SubmitMode,
) -> std::result::Result<&'static str, SubmitError> {
    let nothing = |reason: String| SubmitError::NothingBroadcast { reason };
    let missing = |reason: String| SubmitError::RevealMissing { reason };
    let pair = json!([serialize_hex(commit), serialize_hex(reveal)]);
    if let Some(reason) = reveal_refusal(rpc, &pair).map_err(|e| nothing(format!("{e:#}")))? {
        return Err(nothing(format!(
            "the node would refuse the reveal ({reason})"
        )));
    }
    let mut unanswered = false;
    if mode == SubmitMode::PackageThenSequential {
        match rpc.call_inner("submitpackage", json!([pair])) {
            Ok(Ok(r)) if r["package_msg"] == "success" => return Ok("package"),
            Ok(_) => {}
            Err(_) => unanswered = true,
        }
    }
    match send_raw(rpc, commit) {
        Ok(Ok(())) => {}
        Ok(Err(refused)) if !unanswered => {
            return Err(nothing(format!("commit rejected: {refused}")))
        }
        Ok(Err(e)) => return Err(missing(format!("commit rejected: {e}"))),
        Err(e) => return Err(missing(format!("commit: {e:#}"))),
    }
    match send_raw(rpc, reveal) {
        Ok(Ok(())) => Ok("sequential"),
        Ok(Err(e)) => Err(missing(format!("reveal rejected: {e}"))),
        Err(e) => Err(missing(format!("reveal: {e:#}"))),
    }
}

/// A signed (commit, reveal) pair, not yet broadcast. Callers that must be able to cancel the commit
/// later (relayer, wallet) persist `commit_outpoint()` and the payload before calling `submit_pair`
/// (C REVIEW-of-A-code R-5).
#[derive(Clone, Debug)]
pub struct Prepared {
    pub commit: Transaction,
    pub reveal: Transaction,
    pub commit_vout: u32,
    pub commit_value_sat: u64,
    pub reveal_fee_sat: u64,
}

impl Prepared {
    pub fn commit_outpoint(&self) -> OutPoint {
        OutPoint {
            txid: self.commit.compute_txid(),
            vout: self.commit_vout,
        }
    }
    pub fn submit(
        &self,
        rpc: &Rpc,
        mode: SubmitMode,
    ) -> std::result::Result<Published, SubmitError> {
        let how = submit_pair(rpc, &self.commit, &self.reveal, mode)?;
        Ok(Published {
            commit_txid: self.commit.compute_txid(),
            reveal_txid: self.reveal.compute_txid(),
            commit_vout: self.commit_vout,
            commit_value_sat: self.commit_value_sat,
            reveal_fee_sat: self.reveal_fee_sat,
            reveal_vsize: self.reveal.vsize() as u64,
            submitted_as: how,
        })
    }
}

/// [`prepare_publish_from`] with [`Coins::WalletDefault`].
pub fn prepare_publish(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    feerate_sat_vb: f64,
    min_carrier_feerate: f64,
) -> Result<Prepared> {
    prepare_publish_from(
        rpc,
        wallet,
        signing_key,
        payload,
        feerate_sat_vb,
        min_carrier_feerate,
        Coins::WalletDefault,
    )
}

/// Fund (wallet `wallet`, with its `coins`) and sign a commit + reveal of `payload` with leaf and
/// internal key `signing_key`, without broadcasting. Refuses `feerate_sat_vb < min_carrier_feerate`
/// (V-1) before touching the wallet. The error is a [`CannotFund`] when the wallet lacks such coins.
pub fn prepare_publish_from(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    feerate_sat_vb: f64,
    min_carrier_feerate: f64,
    coins: Coins,
) -> Result<Prepared> {
    if !(feerate_sat_vb.is_finite()
        && feerate_sat_vb >= min_carrier_feerate
        && feerate_sat_vb > 0.0)
    {
        bail!("feerate {feerate_sat_vb} sat/vB is below the carrier floor {min_carrier_feerate} sat/vB (V-1): the records would be mined and ignored");
    }
    let secp = Secp256k1::new();
    let w = rpc.wallet(wallet);
    let (xonly, _) = Keypair::from_secret_key(&secp, signing_key).x_only_public_key();
    let info = CommitInfo::for_payload(&secp, &xonly, payload)?;
    let dest = reveal_output_script();
    let vsize = reveal_vsize(&[&info], &dest);
    if vsize * 4 > MAX_STANDARD_TX_WEIGHT {
        bail!(
            "reveal would weigh about {} WU > {MAX_STANDARD_TX_WEIGHT} (non-standard)",
            vsize * 4
        );
    }
    // the reveal's only output is a 0-value OP_RETURN, so its fee is the whole commit value; the
    // commit output must not be dust (P2TR: 330 sat), which raises tiny reveals above `feerate`
    let reveal_fee = fee_for(vsize, feerate_sat_vb).max(P2TR_DUST_SAT);
    let commit_value = reveal_fee;
    let commit = fund_outputs_from(
        &w,
        &[(info.script_pubkey.clone(), commit_value)],
        feerate_sat_vb,
        coins,
    )?;
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == info.script_pubkey && o.value.to_sat() == commit_value)
        .ok_or_else(|| anyhow!("commit output not found in funded tx"))? as u32;
    let op = OutPoint {
        txid: commit.compute_txid(),
        vout,
    };
    let lock_time = anti_fee_sniping_locktime(rpc)?;
    let reveal = build_signed_reveal(
        &secp,
        &[(&info, signing_key, op, commit_value)],
        dest,
        reveal_fee,
        lock_time,
    )?;
    debug_assert_eq!(reveal.vsize() as u64, vsize);
    if reveal.weight().to_wu() > MAX_STANDARD_TX_WEIGHT {
        bail!(
            "reveal weight {} WU > {MAX_STANDARD_TX_WEIGHT}",
            reveal.weight().to_wu()
        );
    }
    Ok(Prepared {
        commit,
        reveal,
        commit_vout: vout,
        commit_value_sat: commit_value,
        reveal_fee_sat: reveal_fee,
    })
}

/// `prepare_publish` + `submit`.
pub fn publish_with(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    feerate_sat_vb: f64,
    min_carrier_feerate: f64,
    mode: SubmitMode,
) -> Result<Published> {
    let prepared = prepare_publish(
        rpc,
        wallet,
        signing_key,
        payload,
        feerate_sat_vb,
        min_carrier_feerate,
    )?;
    Ok(prepared.submit(rpc, mode)?)
}

/// Plan signature (A-1 approved, spec §8.2 V-1): commit + reveal, package first, sequential fallback;
/// refuses `feerate_sat_vb` below the manifest's `min_carrier_feerate`.
pub fn publish(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    feerate_sat_vb: f64,
    min_carrier_feerate: f64,
) -> Result<(Txid, Txid)> {
    let p = publish_with(
        rpc,
        wallet,
        signing_key,
        payload,
        feerate_sat_vb,
        min_carrier_feerate,
        SubmitMode::PackageThenSequential,
    )?;
    Ok((p.commit_txid, p.reveal_txid))
}

/// Cancel a commit whose reveal was never broadcast: key-path spend with the tweaked signing key
/// (BIP341 `t = H_TapTweak(K || merkle_root)`). The witness is one 64-byte signature, so the envelope
/// is **not** published (spec §7.2 Δ3). Fails if the output is spent, unknown, or not the commit of
/// (`signing_key`, `payload`).
pub fn recover_commit(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    commit: OutPoint,
    feerate_sat_vb: f64,
) -> Result<Txid> {
    let secp = Secp256k1::new();
    let w = rpc.wallet(wallet);
    let keypair = Keypair::from_secret_key(&secp, signing_key);
    let (xonly, _) = keypair.x_only_public_key();
    let info = CommitInfo::for_payload(&secp, &xonly, payload)?;
    let utxo = rpc.call(
        "gettxout",
        json!([commit.txid.to_string(), commit.vout, true]),
    )?;
    if utxo.is_null() {
        bail!("commit output {commit} is spent or unknown");
    }
    let spk = hex::decode(utxo["scriptPubKey"]["hex"].as_str().unwrap_or_default())?;
    if spk != info.script_pubkey.as_bytes() {
        bail!("output {commit} is not the commit of this payload/key");
    }
    let value = crate::block::btc_value_to_sat(&utxo["value"])?;
    // Sweep to the wallet when the remainder is not dust; otherwise the cancellation only has to stop
    // the publication: one 0-value OP_RETURN output, the whole commit value goes to fees.
    let mut tx = Transaction {
        version: Version::TWO,
        lock_time: anti_fee_sniping_locktime(rpc)?,
        input: vec![TxIn {
            previous_output: commit,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: wallet_script(&w)?,
        }],
    };
    let mut dummy = Witness::new();
    dummy.push([0u8; 64]);
    tx.input[0].witness = dummy;
    let fee = fee_for(tx.vsize() as u64, feerate_sat_vb);
    if value >= fee + P2TR_DUST_SAT {
        tx.output[0].value = Amount::from_sat(value - fee);
    } else {
        tx.output[0] = TxOut {
            value: Amount::ZERO,
            script_pubkey: reveal_output_script(),
        };
        let burn_vsize = tx.vsize() as u64;
        if (value as f64) < burn_vsize as f64 * feerate_sat_vb {
            bail!("commit value {value} sat cannot pay {feerate_sat_vb} sat/vB even for an OP_RETURN-only cancellation");
        }
    }
    let prevout = TxOut {
        value: Amount::from_sat(value),
        script_pubkey: info.script_pubkey.clone(),
    };
    let h = SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(0, &Prevouts::All(&[prevout]), TapSighashType::Default)
        .map_err(|e| anyhow!("sighash: {e}"))?;
    let tweaked = keypair.tap_tweak(&secp, info.spend_info.merkle_root());
    let sig = secp.sign_schnorr(
        &Message::from_digest(h.to_byte_array()),
        &tweaked.to_keypair(),
    );
    let mut wit = Witness::new();
    wit.push(sig.as_ref());
    tx.input[0].witness = wit;
    send_raw(rpc, &tx)?.map_err(|refused| anyhow!(refused))?;
    Ok(tx.compute_txid())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An `Rpc` whose node does not answer, for checks that run before any RPC call.
    fn unreachable_rpc(tag: &str) -> Rpc {
        let dir = std::env::temp_dir().join(format!("pbit-btc-{tag}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie = dir.join(".cookie");
        std::fs::write(&cookie, "__cookie__:x").unwrap();
        let rpc = Rpc::new("http://127.0.0.1:9", &cookie).unwrap();
        std::fs::remove_dir_all(&dir).ok();
        rpc
    }

    /// `varint(n) ‖ varbytes(record)*` (spec §7.1) for `n` opaque records of `len` bytes.
    fn batch(n: usize, len: usize) -> Vec<u8> {
        use bitcoin::consensus::encode::{serialize, VarInt};
        let mut p = serialize(&VarInt(n as u64));
        for i in 0..n {
            p.extend(serialize(&VarInt(len as u64)));
            p.extend((0..len).map(|j| (i * 31 + j * 7 + j / 251) as u8));
        }
        p
    }

    /// (weight, vsize) of a signed reveal with one envelope per payload, after checking that
    /// `reveal_vsize` predicts the vsize.
    fn signed_reveal_size(payloads: &[Vec<u8>]) -> (u64, u64) {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        let (xonly, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
        let infos: Vec<CommitInfo> = payloads
            .iter()
            .map(|p| CommitInfo::for_payload(&secp, &xonly, p).unwrap())
            .collect();
        let spends: Vec<(&CommitInfo, &SecretKey, OutPoint, u64)> = infos
            .iter()
            .enumerate()
            .map(|(i, info)| {
                let op = OutPoint {
                    txid: Txid::from_byte_array([9u8; 32]),
                    vout: i as u32,
                };
                (info, &sk, op, 1_000_000)
            })
            .collect();
        let dest = reveal_output_script();
        let reveal = build_signed_reveal(
            &secp,
            &spends,
            dest.clone(),
            1_000_000 * spends.len() as u64,
            LockTime::from_height(200).unwrap(),
        )
        .unwrap();
        let refs: Vec<&CommitInfo> = infos.iter().collect();
        assert_eq!(reveal_vsize(&refs, &dest), reveal.vsize() as u64);
        (reveal.weight().to_wu(), reveal.vsize() as u64)
    }

    /// Record sizes of spec DRAFT 0.12 §6.2.
    const TRANSFER: usize = 4_696;
    const MINT: usize = 4_768;

    #[test]
    fn reveals_of_4696_byte_records_have_the_sizes_measured_on_regtest() {
        // (records, record bytes, weight, vsize) reported by Core v32.1 for the mined reveals
        // (transport/large_records.csv)
        for (n, len, weight, vsize) in [
            (1usize, TRANSFER, 5_141u64, 1_286u64),
            (2, TRANSFER, 9_867, 2_467),
            (8, TRANSFER, 38_224, 9_556),
            (32, TRANSFER, 151_653, 37_914),
            (64, TRANSFER, 302_888, 75_722),
            (83, TRANSFER, 392_684, 98_171),
            (84, TRANSFER, 397_410, 99_353),
            (85, TRANSFER, 402_136, 100_534),
            (1, MINT, 5_214, 1_304),
            (83, MINT, 398_695, 99_674),
            (84, MINT, 403_493, 100_874),
            (1, 664, 1_086, 272),
        ] {
            assert_eq!(
                signed_reveal_size(&[batch(n, len)]),
                (weight, vsize),
                "{n} records of {len} B"
            );
            // 84 TRANSFER or 83 MINT records are the largest standard envelope
            assert_eq!(
                weight <= MAX_STANDARD_TX_WEIGHT,
                n <= if len == MINT { 83 } else { 84 }
            );
        }
    }

    #[test]
    fn reveal_vsize_is_exact_at_encoding_boundaries() {
        // last chunk pushed with 1, 2 and 3 header bytes; leaf length 252/253 and 65,535/65,536
        // (CompactSize of 1, 3 and 5 bytes); payload around 65,535; standard weight limit
        for (len, weight) in [
            (1usize, 413u64),
            (75, 487),
            (76, 489),
            (206, 619),
            (207, 622),
            (255, 670),
            (256, 672),
            (519, 935),
            (520, 936),
            (521, 938),
            (1_040, 1_459),
            (1_041, 1_461),
            (65_114, 65_904),
            (65_115, 65_907),
            (65_535, 66_329),
            (65_536, 66_330),
            (397_292, 400_000),
            (397_293, 400_001),
        ] {
            let p: Vec<u8> = (0..len).map(|i| (i * 13 + 5) as u8).collect();
            assert_eq!(
                signed_reveal_size(&[p]),
                (weight, weight.div_ceil(4)),
                "payload of {len} B"
            );
        }
        // one envelope per input: 79 records fit the standard weight, 80 do not; 252/253 inputs
        // cross the CompactSize of the input count
        for (inputs, len, weight) in [
            (2usize, 4_700usize, 10_180u64),
            (79, 4_700, 398_183),
            (80, 4_700, 403_222),
            (252, 1, 78_474),
            (253, 1, 78_793),
        ] {
            let payloads: Vec<Vec<u8>> = (0..inputs).map(|i| vec![i as u8; len]).collect();
            assert_eq!(
                signed_reveal_size(&payloads),
                (weight, weight.div_ceil(4)),
                "{inputs} envelopes of {len} B"
            );
        }
    }

    #[test]
    fn fee_for_pays_at_least_the_requested_rate() {
        // every vsize up to the standard limit; rates in thousandths of a sat/vB
        for milli in [1_000u64, 1_001, 1_100, 1_500, 2_000, 3_333, 10_000, 99_999] {
            for vsize in 1..=MAX_STANDARD_TX_WEIGHT / 4 {
                let fee = fee_for(vsize, milli as f64 / 1_000.0);
                let exact = (vsize * milli).div_ceil(1_000);
                assert!(
                    fee == exact || fee == exact + 1,
                    "{vsize} vB at {milli}/1000 sat/vB: {fee} sat, exact {exact}"
                );
                assert!(fee >= vsize, "below the 1 sat/vB carrier floor (V-1)");
            }
        }
    }

    #[test]
    fn prepare_publish_refuses_a_reveal_over_the_standard_weight() {
        // no node needed: the check runs before any RPC call
        let rpc = unreachable_rpc("weight");
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        for (n, len, standard) in [
            (84usize, TRANSFER, true),
            (85, TRANSFER, false),
            (83, MINT, true),
            (84, MINT, false),
        ] {
            let e = prepare_publish(&rpc, "w", &sk, &batch(n, len), 1.0, V0_MIN_CARRIER_FEERATE)
                .unwrap_err()
                .to_string();
            assert_eq!(!e.contains("non-standard"), standard, "{n} x {len} B: {e}");
        }
    }

    /// Runs `submit_pair` on a node whose answers to `submitpackage`, to the commit and to the reveal
    /// are given (`None`: the node closes the connection without an answer). Returns the outcome and
    /// the methods called.
    fn submit_to(
        preflight: Option<serde_json::Value>,
        package: Option<&'static str>,
        sends: [Option<Result<(), (i64, &'static str)>>; 2],
    ) -> (Result<&'static str, SubmitError>, Vec<String>) {
        use crate::test_node::{Reply, TestNode};
        let tx = |n: u8| Transaction {
            version: Version::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::new(Txid::from_byte_array([n; 32]), 0),
                ..Default::default()
            }],
            output: vec![TxOut {
                value: Amount::ZERO,
                script_pubkey: reveal_output_script(),
            }],
        };
        let (commit, reveal) = (tx(1), tx(2));
        let commit_hex = serialize_hex(&commit);
        let node = TestNode::start(move |method, params, _| match method {
            "testmempoolaccept" => preflight.clone().map_or(Reply::Close, Reply::Result),
            "submitpackage" => {
                package.map_or(Reply::Close, |m| Reply::Result(json!({"package_msg": m})))
            }
            "sendrawtransaction" => match sends[usize::from(params[0] != commit_hex.as_str())] {
                Some(Ok(())) => Reply::Result(json!("00")),
                Some(Err((code, message))) => Reply::Error(code, message),
                None => Reply::Close,
            },
            other => panic!("unexpected call: {other}"),
        });
        let r = submit_pair(
            &node.rpc,
            &commit,
            &reveal,
            SubmitMode::PackageThenSequential,
        );
        (r, node.seen())
    }

    #[test]
    fn submit_pair_tells_nothing_broadcast_from_a_missing_reveal() {
        const TEST: &str = "testmempoolaccept";
        const PACKAGE: &str = "submitpackage";
        const SEND: &str = "sendrawtransaction";
        let fits = || Some(json!([{"allowed": true}, {"allowed": true}]));
        let refused = Some(Err((-26, "refused")));
        let ok = Some(Ok(()));
        let nothing = |r: &Result<_, _>| matches!(r, Err(SubmitError::NothingBroadcast { .. }));
        let missing = |r: &Result<_, _>| matches!(r, Err(SubmitError::RevealMissing { .. }));

        let (r, seen) = submit_to(fits(), Some("success"), [ok, ok]);
        assert_eq!(
            (r, seen),
            (Ok("package"), vec![TEST.into(), PACKAGE.into()])
        );

        // the node would refuse the reveal, or cannot be asked: no transaction is sent
        let too_large = json!([{}, {"package-error": "too-large-cluster"}]);
        let (r, seen) = submit_to(Some(too_large), Some("success"), [ok, ok]);
        assert!(nothing(&r) && seen == [TEST], "{r:?} {seen:?}");
        let e = anyhow::Error::from(r.unwrap_err());
        assert!(e.to_string().contains("too-large-cluster"), "{e}");
        assert!(e.downcast_ref::<SubmitError>().is_some());
        let (r, seen) = submit_to(None, Some("success"), [ok, ok]);
        assert!(nothing(&r) && !seen.contains(&PACKAGE.into()), "{r:?}");

        // the commit is refused: the reveal is never sent
        let (r, seen) = submit_to(fits(), Some("transaction failed"), [refused, ok]);
        assert!(nothing(&r) && seen == [TEST, PACKAGE, SEND], "{r:?}");

        // the commit is accepted and the reveal is not
        for reveal in [refused, None] {
            let (r, seen) = submit_to(fits(), Some("transaction failed"), [ok, reveal]);
            assert!(missing(&r) && seen == [TEST, PACKAGE, SEND, SEND], "{r:?}");
        }
        // a send without an answer may have reached the network
        for commit in [refused, None] {
            let (r, _) = submit_to(fits(), None, [commit, ok]);
            assert!(missing(&r), "{r:?}");
        }
        let (r, _) = submit_to(fits(), Some("transaction failed"), [None, ok]);
        assert!(missing(&r), "{r:?}");

        // the commit is already in a block: only the reveal is missing, and it is sent
        let mined = Some(Err((-27, "Transaction outputs already in utxo set")));
        let known = json!([{"allowed": false, "reject-reason": "txn-already-known"}, {}]);
        let (r, _) = submit_to(Some(known), Some("transaction failed"), [mined, ok]);
        assert_eq!(r, Ok("sequential"));
    }

    #[test]
    fn publish_refuses_feerate_below_carrier_floor() {
        // no node needed: the check runs before any RPC call
        let rpc = unreachable_rpc("floor");
        let sk = SecretKey::from_slice(&[7u8; 32]).unwrap();
        for f in [0.1, 0.5, 0.999] {
            let e = publish(&rpc, "w", &sk, b"x", f, V0_MIN_CARRIER_FEERATE)
                .unwrap_err()
                .to_string();
            assert!(e.contains("below the carrier floor"), "{e}");
        }
        let e = publish_with(&rpc, "w", &sk, b"x", 1.5, 2.0, SubmitMode::Sequential)
            .unwrap_err()
            .to_string();
        assert!(e.contains("below the carrier floor"), "{e}");
        let e = publish(&rpc, "w", &sk, b"x", 2.5, 3.0)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("below the carrier floor"),
            "a manifest floor above 1 sat/vB is enforced: {e}"
        );
        let e = publish(&rpc, "w", &sk, b"", 2.0, V0_MIN_CARRIER_FEERATE)
            .unwrap_err()
            .to_string();
        assert!(e.contains("zero chunks"), "{e}");
        // at the floor the check passes and the (unreachable) node is contacted
        let e = publish(&rpc, "w", &sk, b"x", 1.0, V0_MIN_CARRIER_FEERATE)
            .unwrap_err()
            .to_string();
        assert!(!e.contains("below the carrier floor"), "{e}");
    }
}
