//! Raw block reading with prevouts (`getblock <hash> 3`), plan "pbit-btc".

use crate::rpc::Rpc;
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::{Amount, BlockHash, ScriptBuf, Transaction, TxOut};
use serde_json::{json, Value};
use std::str::FromStr;

/// One transaction of a block with the data the ledger needs for V-1 (spec §8.2).
#[derive(Clone, Debug)]
pub struct CarrierTx {
    /// position in the block (0 = coinbase)
    pub index_in_block: u32,
    pub tx: Transaction,
    /// spent outputs, one per input; empty for the coinbase
    pub prevouts: Vec<TxOut>,
    /// Σ prevouts − Σ outputs (0 for the coinbase)
    pub fee_sat: u64,
    /// BIP141 virtual size = ceil(weight / 4) (not sigop-adjusted)
    pub vsize: u64,
}

impl CarrierTx {
    /// PBIT envelopes of this transaction (spec §7.1), using its prevouts.
    pub fn envelopes(&self) -> Vec<(u32, Vec<u8>)> {
        crate::envelope::extract_envelopes(&self.tx, &self.prevouts)
    }
}

#[derive(Clone, Debug)]
pub struct BlockData {
    pub height: u32,
    pub hash: BlockHash,
    /// all-zero for the genesis block
    pub prev: BlockHash,
    pub txs: Vec<CarrierTx>,
}

/// BTC amount as printed by bitcoind (decimal with 8 digits) to satoshis.
pub(crate) fn btc_value_to_sat(v: &Value) -> Result<u64> {
    let x = v
        .as_f64()
        .ok_or_else(|| anyhow!("amount is not a number: {v}"))?;
    if !x.is_finite() || x < 0.0 || x > 21_000_000.0 {
        bail!("amount out of range: {x}");
    }
    // |x * 1e8| < 2^53, so rounding recovers the exact integer printed with 8 decimals
    Ok((x * 1e8).round() as u64)
}

/// Fetch block `height` of the active chain with `getblock` verbosity 3 and check internal
/// consistency (txid of every decoded tx, fee = Σprevouts − Σoutputs = reported fee,
/// vsize = ceil(weight/4) = reported vsize). Fails on pruned blocks (no undo data => no prevouts).
pub fn fetch_block(rpc: &Rpc, height: u32) -> Result<BlockData> {
    let hash = rpc.block_hash(height)?;
    let b = rpc.call("getblock", json!([hash.to_string(), 3]))?;
    if b["hash"].as_str() != Some(hash.to_string().as_str()) {
        bail!("getblock returned a different block hash");
    }
    if b["height"].as_u64() != Some(height as u64) {
        bail!(
            "getblock returned height {:?}, expected {height}",
            b["height"]
        );
    }
    let prev = match b["previousblockhash"].as_str() {
        Some(s) => BlockHash::from_str(s).map_err(|e| anyhow!("bad previousblockhash: {e}"))?,
        None => BlockHash::all_zeros(),
    };
    let txs_json = b["tx"]
        .as_array()
        .ok_or_else(|| anyhow!("getblock: no tx array"))?;
    let mut txs = Vec::with_capacity(txs_json.len());
    for (i, t) in txs_json.iter().enumerate() {
        let hexs = t["hex"].as_str().ok_or_else(|| anyhow!("tx {i}: no hex"))?;
        let tx: Transaction =
            deserialize_hex(hexs).with_context(|| format!("tx {i}: undecodable"))?;
        if t["txid"].as_str() != Some(tx.compute_txid().to_string().as_str()) {
            bail!("tx {i}: txid mismatch");
        }
        let vsize = tx.vsize() as u64;
        if t["vsize"].as_u64() != Some(vsize) {
            bail!("tx {i}: vsize mismatch ({:?} vs {vsize})", t["vsize"]);
        }
        let (prevouts, fee_sat) = if tx.is_coinbase() {
            (Vec::new(), 0u64)
        } else {
            let vins = t["vin"]
                .as_array()
                .ok_or_else(|| anyhow!("tx {i}: no vin"))?;
            if vins.len() != tx.input.len() {
                bail!("tx {i}: vin count mismatch");
            }
            let mut prevouts = Vec::with_capacity(vins.len());
            for (k, vin) in vins.iter().enumerate() {
                let po = &vin["prevout"];
                if po.is_null() {
                    bail!("tx {i} input {k}: prevout missing (pruned block or verbosity < 3)");
                }
                let spk_hex = po["scriptPubKey"]["hex"]
                    .as_str()
                    .ok_or_else(|| anyhow!("tx {i} input {k}: no prevout script"))?;
                prevouts.push(TxOut {
                    value: Amount::from_sat(btc_value_to_sat(&po["value"])?),
                    script_pubkey: ScriptBuf::from_bytes(hex::decode(spk_hex)?),
                });
            }
            let total_in: u64 = prevouts.iter().map(|o| o.value.to_sat()).sum();
            let total_out: u64 = tx.output.iter().map(|o| o.value.to_sat()).sum();
            let fee = total_in
                .checked_sub(total_out)
                .ok_or_else(|| anyhow!("tx {i}: outputs exceed inputs"))?;
            if !t["fee"].is_null() && btc_value_to_sat(&t["fee"])? != fee {
                bail!("tx {i}: fee mismatch with node");
            }
            (prevouts, fee)
        };
        txs.push(CarrierTx {
            index_in_block: i as u32,
            tx,
            prevouts,
            fee_sat,
            vsize,
        });
    }
    Ok(BlockData {
        height,
        hash,
        prev,
        txs,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn amounts() {
        assert_eq!(btc_value_to_sat(&json!(0.00000001)).unwrap(), 1);
        assert_eq!(btc_value_to_sat(&json!(0.1)).unwrap(), 10_000_000);
        assert_eq!(
            btc_value_to_sat(&json!(20999999.9769)).unwrap(),
            2_099_999_997_690_000
        );
        assert_eq!(btc_value_to_sat(&json!(50.0)).unwrap(), 5_000_000_000);
        assert!(btc_value_to_sat(&json!(-1)).is_err());
        assert!(btc_value_to_sat(&json!("1")).is_err());
    }
}
