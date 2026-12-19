//! Commit and reveal (spec §7.2, DRAFT 0.3): commit `P2TR(internal = K, leaf = envelope with key K)`,
//! where K is the signing key (`commit_key_i` or the relayer key). Reveal = script path through the
//! leaf; cancellation = key path with the tweaked K (the envelope is never published).
//!
//! The commit is funded and signed by a Bitcoin Core wallet (`fundrawtransaction` +
//! `signrawtransactionwithwallet`). The reveal is built and signed here with the leaf key.
//! Self-publish: the leaf key is the wallet's per-record `commit_key`; relayer: the relayer key.

use crate::envelope::envelope_leaf;
use crate::rpc::Rpc;
use anyhow::{anyhow, bail, Context, Result};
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

/// Wallet-funded, wallet-signed transaction paying `outputs`, nLockTime = tip (Core-like); not sent.
pub fn fund_outputs(
    wallet: &Rpc,
    outputs: &[(ScriptBuf, u64)],
    feerate_sat_vb: f64,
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
    let funded = wallet.call(
        "fundrawtransaction",
        json!([raw, {"fee_rate": feerate_sat_vb, "replaceable": true}]),
    )?;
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

fn send_raw(rpc: &Rpc, tx: &Transaction) -> Result<Txid> {
    let r = rpc.call("sendrawtransaction", json!([serialize_hex(tx)]));
    match r {
        Ok(v) => {
            Ok(Txid::from_str(v.as_str().ok_or_else(|| {
                anyhow!("sendrawtransaction: not a string")
            })?)?)
        }
        Err(e)
            if e.to_string().contains("already in mempool")
                || e.to_string().contains("txn-already-known") =>
        {
            Ok(tx.compute_txid())
        }
        Err(e) => Err(e),
    }
}

/// Submit a (commit, reveal) pair.
pub fn submit_pair(
    rpc: &Rpc,
    commit: &Transaction,
    reveal: &Transaction,
    mode: SubmitMode,
) -> Result<&'static str> {
    if mode == SubmitMode::PackageThenSequential {
        if let Ok(r) = rpc.call(
            "submitpackage",
            json!([[serialize_hex(commit), serialize_hex(reveal)]]),
        ) {
            if r["package_msg"].as_str() == Some("success") {
                return Ok("package");
            }
        }
    }
    send_raw(rpc, commit).context("commit rejected")?;
    send_raw(rpc, reveal).context("reveal rejected")?;
    Ok("sequential")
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
    pub fn submit(&self, rpc: &Rpc, mode: SubmitMode) -> Result<Published> {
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

/// Fund (wallet `wallet`) and sign a commit + reveal of `payload` with leaf and internal key
/// `signing_key`, without broadcasting. Refuses `feerate_sat_vb < min_carrier_feerate` (V-1) before
/// touching the wallet.
pub fn prepare_publish(
    rpc: &Rpc,
    wallet: &str,
    signing_key: &SecretKey,
    payload: &[u8],
    feerate_sat_vb: f64,
    min_carrier_feerate: f64,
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
    let commit = fund_outputs(
        &w,
        &[(info.script_pubkey.clone(), commit_value)],
        feerate_sat_vb,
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
    prepare_publish(
        rpc,
        wallet,
        signing_key,
        payload,
        feerate_sat_vb,
        min_carrier_feerate,
    )?
    .submit(rpc, mode)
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
    send_raw(rpc, &tx)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn publish_refuses_feerate_below_carrier_floor() {
        // no node needed: the check runs before any RPC call
        let dir = std::env::temp_dir().join(format!("pbit-btc-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let cookie = dir.join(".cookie");
        std::fs::write(&cookie, "__cookie__:x").unwrap();
        let rpc = Rpc::new("http://127.0.0.1:9", &cookie).unwrap();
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
        std::fs::remove_dir_all(&dir).ok();
    }
}
