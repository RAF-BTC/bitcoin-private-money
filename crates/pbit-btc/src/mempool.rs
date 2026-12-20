//! Envelopes waiting in the node's mempool (F URGENT 29), read with the rule used for blocks.

use crate::block::btc_value_to_sat;
use crate::envelope::{extract_envelopes, parse_envelope_leaf};
use crate::rpc::Rpc;
use anyhow::{anyhow, Result};
use bitcoin::consensus::encode::deserialize_hex;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use serde_json::json;

/// `(txid, input index, payload)` for every envelope of every mempool transaction, read with
/// [`extract_envelopes`]. A transaction that leaves the mempool during the scan is skipped; any
/// other RPC failure is an error, so a failed scan is never mistaken for an empty mempool.
pub fn mempool_envelopes(rpc: &Rpc) -> Result<Vec<(Txid, u32, Vec<u8>)>> {
    let txids = rpc.call("getrawmempool", json!([]))?;
    let mut out = Vec::new();
    'txs: for t in txids
        .as_array()
        .ok_or_else(|| anyhow!("getrawmempool: not an array"))?
    {
        let txid = t
            .as_str()
            .ok_or_else(|| anyhow!("getrawmempool: txid is not a string"))?;
        let Some(tx) = raw_tx(rpc, txid)? else {
            continue;
        };
        // prevouts cost RPC calls: fetch them only for transactions with a candidate leaf
        if !tx.input.iter().any(has_envelope_leaf) {
            continue;
        }
        let mut prevouts = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            match prevout(rpc, &input.previous_output)? {
                Some(p) => prevouts.push(p),
                None => continue 'txs,
            }
        }
        let id = tx.compute_txid();
        out.extend(
            extract_envelopes(&tx, &prevouts)
                .into_iter()
                .map(|(i, payload)| (id, i, payload)),
        );
    }
    Ok(out)
}

/// Witness shape of a script-path spend whose tapscript is an envelope leaf (prevout not checked).
fn has_envelope_leaf(input: &TxIn) -> bool {
    let w: Vec<&[u8]> = input.witness.iter().collect();
    w.len() >= 2
        && w.last().is_some_and(|l| l.first() != Some(&0x50))
        && parse_envelope_leaf(w[w.len() - 2]).is_some()
}

fn raw_tx(rpc: &Rpc, txid: &str) -> Result<Option<Transaction>> {
    match rpc.call_opt("getrawtransaction", json!([txid]))? {
        Some(v) => {
            Ok(Some(deserialize_hex(v.as_str().ok_or_else(|| {
                anyhow!("getrawtransaction: not a string")
            })?)?))
        }
        None => Ok(None),
    }
}

/// The output spent by a mempool input: from its parent if the node returns it (mempool, or
/// txindex), else from the chain's UTXO set. `None` if neither has it any more.
fn prevout(rpc: &Rpc, op: &OutPoint) -> Result<Option<TxOut>> {
    if let Some(parent) = raw_tx(rpc, &op.txid.to_string())? {
        return parent
            .output
            .get(op.vout as usize)
            .cloned()
            .map(Some)
            .ok_or_else(|| anyhow!("prevout {op}: no such output"));
    }
    let u = rpc.call("gettxout", json!([op.txid.to_string(), op.vout, false]))?;
    if u.is_null() {
        return Ok(None);
    }
    let spk = u["scriptPubKey"]["hex"]
        .as_str()
        .ok_or_else(|| anyhow!("gettxout {op}: no scriptPubKey"))?;
    Ok(Some(TxOut {
        value: Amount::from_sat(btc_value_to_sat(&u["value"])?),
        script_pubkey: ScriptBuf::from_hex(spk)?,
    }))
}
