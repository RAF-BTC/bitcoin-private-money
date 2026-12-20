//! Transport measurements with records of 4,696 B (TRANSFER) and 4,768 B (MINT), spec DRAFT 0.12
//! §7.2 Δ12. Records are opaque byte strings: this crate does not depend on the proof system.
//!
//! Ignored by default. `transport/measure_large_records.sh` starts the nodes, runs these tests and
//! collects the `CSV,` lines. By hand:
//! `PBIT_RPC_URL=http://127.0.0.1:<port> PBIT_COOKIE=<datadir>/regtest/.cookie PBIT_WALLET=funder \
//!  cargo test --release -p pbit-btc --test large_records -- --ignored --test-threads=1 --nocapture`
//!
//! The node must run with `-acceptnonstdtxn=0`: every test checks `chain == regtest` and that the
//! node refuses a non-standard transaction before it measures anything. The wallet must hold at
//! least 70 confirmed coins of 1 BTC or more. `e10` also needs a second node connected to the
//! first (`PBIT_PEER_RPC_URL`, `PBIT_PEER_COOKIE`).

use bitcoin::consensus::encode::{serialize, serialize_hex, VarInt};
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    absolute::LockTime, Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid,
    Witness,
};
use pbit_btc::publish::{
    anti_fee_sniping_locktime, build_signed_reveal, fee_for, fund_outputs, reveal_output_script,
    reveal_vsize, MAX_STANDARD_TX_WEIGHT, P2TR_DUST_SAT,
};
use pbit_btc::{
    envelope_leaf, extract_envelopes, fetch_block, mempool_envelopes, prepare_publish,
    recover_commit, BlockData, CarrierTx, CommitInfo, Prepared, Rpc, SubmitMode,
};
use serde_json::{json, Value};
use std::path::PathBuf;
use std::str::FromStr;
use std::time::{Duration, Instant};

const TRANSFER: usize = 4_696;
const MINT: usize = 4_768;
/// `min_carrier_feerate` of the v0 manifest: the lowest feerate a carrier may pay (spec §8.2 V-1).
const FLOOR: f64 = 1.0;

fn node_from(url_var: &str, cookie_var: &str) -> Rpc {
    let url = std::env::var(url_var).unwrap_or_else(|_| panic!("{url_var} not set"));
    let cookie = PathBuf::from(
        std::env::var_os(cookie_var).unwrap_or_else(|| panic!("{cookie_var} not set")),
    );
    let r = Rpc::new(&url, &cookie).expect("rpc");
    r.assert_regtest().expect("must be regtest");
    assert_eq!(
        reject_reason(&r, &non_standard_probe()),
        "version",
        "the node must enforce standardness (-acceptnonstdtxn=0)"
    );
    r
}

fn node() -> Rpc {
    node_from("PBIT_RPC_URL", "PBIT_COOKIE")
}

fn wallet_name() -> String {
    std::env::var("PBIT_WALLET").unwrap_or_else(|_| "funder".into())
}

/// A version 4 transaction: non-standard ("version"), and refused for that reason before its
/// missing input is looked up.
fn non_standard_probe() -> Transaction {
    Transaction {
        version: Version(4),
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: Txid::from_str(&"11".repeat(32)).unwrap(),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::ZERO,
            script_pubkey: reveal_output_script(),
        }],
    }
}

/// The node's message inside an `Rpc::call` error.
fn rpc_message(e: &anyhow::Error) -> String {
    let text = e.root_cause().to_string();
    text.split_once("error: ")
        .and_then(|(_, body)| serde_json::from_str::<Value>(body).ok())
        .and_then(|v| v["message"].as_str().map(str::to_string))
        .unwrap_or(text)
}

/// `reject-reason` of `testmempoolaccept` for one transaction; empty if it is allowed.
fn reject_reason(r: &Rpc, tx: &Transaction) -> String {
    let v = r
        .call("testmempoolaccept", json!([[serialize_hex(tx)]]))
        .expect("testmempoolaccept");
    if v[0]["allowed"].as_bool() == Some(true) {
        return String::new();
    }
    v[0]["reject-reason"].as_str().unwrap_or("?").to_string()
}

fn send(r: &Rpc, tx: &Transaction) -> Result<(), String> {
    match r.call("sendrawtransaction", json!([serialize_hex(tx)])) {
        Ok(_) => Ok(()),
        Err(e) if e.to_string().contains("txn-already-in-mempool") => Ok(()),
        Err(e) => Err(rpc_message(&e)),
    }
}

/// `submitpackage` answer in one line: the package message and each transaction's error.
fn package_result(r: &Rpc, txs: &[&Transaction]) -> String {
    let hexes: Vec<String> = txs.iter().map(|&t| serialize_hex(t)).collect();
    match r.call("submitpackage", json!([hexes])) {
        Err(e) => rpc_message(&e),
        Ok(v) => {
            let mut errors: Vec<&str> = v["tx-results"]
                .as_object()
                .map(|m| m.values().filter_map(|t| t["error"].as_str()).collect())
                .unwrap_or_default();
            errors.dedup();
            let msg = v["package_msg"].as_str().unwrap_or("?");
            if errors.is_empty() {
                msg.to_string()
            } else {
                format!("{msg}: {}", errors.join("; "))
            }
        }
    }
}

fn in_mempool(r: &Rpc, txid: Txid) -> bool {
    r.call("getmempoolentry", json!([txid.to_string()])).is_ok()
}

fn key() -> SecretKey {
    SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng())
}

/// `len` pseudo-random bytes (xorshift64): every byte value occurs, including the envelope opcodes.
fn record(len: usize, seed: u64) -> Vec<u8> {
    let mut x = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    (0..len)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            (x >> 24) as u8
        })
        .collect()
}

/// `varint(n) ‖ varbytes(record)*` (spec §7.1) for `n` records of `len` bytes.
fn payload(n: usize, len: usize, seed: u64) -> Vec<u8> {
    let mut p = serialize(&VarInt(n as u64));
    for i in 0..n {
        p.extend(serialize(&VarInt(len as u64)));
        p.extend(record(len, seed.wrapping_add(i as u64)));
    }
    p
}

/// Number of records announced by a payload (its leading CompactSize).
fn record_count(p: &[u8]) -> u64 {
    match p[0] {
        0xfd => u64::from(u16::from_le_bytes([p[1], p[2]])),
        n => u64::from(n),
    }
}

fn compact_size_len(n: u64) -> u64 {
    match n {
        0..=252 => 1,
        253..=0xffff => 3,
        _ => 5,
    }
}

/// Bytes of the pushes that carry a payload of `p` bytes in 520-byte chunks.
fn model_chunk_bytes(p: usize) -> u64 {
    let last = match p % 520 {
        0 => 0,
        n @ 1..=75 => 1 + n,
        n @ 76..=255 => 2 + n,
        n => 3 + n,
    };
    (p / 520 * 523 + last) as u64
}

fn model_leaf_len(p: usize) -> u64 {
    34 + 2 + 5 + 2 + model_chunk_bytes(p) + 1
}

/// Reveal weight from BIP141 alone, for one envelope per input and the OP_RETURN output of this
/// crate. It shares no code with `reveal_vsize`.
fn model_reveal_weight(payload_lens: &[usize]) -> u64 {
    let k = payload_lens.len() as u64;
    let non_witness = 4 + compact_size_len(k) + 41 * k + 1 + 15 + 4;
    let witness: u64 = payload_lens
        .iter()
        .map(|&p| 1 + 65 + compact_size_len(model_leaf_len(p)) + model_leaf_len(p) + 34)
        .sum();
    4 * non_witness + 2 + witness
}

/// What this crate (`reveal_vsize`) and the BIP141 model above predict for a reveal with one
/// envelope of payload `p`: (vsize, weight). The key does not change the size.
fn predicted(p: &[u8]) -> (u64, u64) {
    let secp = Secp256k1::new();
    let (x, _) = Keypair::from_secret_key(&secp, &key()).x_only_public_key();
    let info = CommitInfo::for_payload(&secp, &x, p).unwrap();
    (
        reveal_vsize(&[&info], &reveal_output_script()),
        model_reveal_weight(&[p.len()]),
    )
}

fn sat(v: &Value) -> u64 {
    (v.as_f64().expect("amount") * 1e8).round() as u64
}

fn new_address(r: &Rpc, wallet: &str) -> Value {
    r.wallet(wallet)
        .call("getnewaddress", json!(["", "bech32m"]))
        .unwrap()
}

fn mine(r: &Rpc, n: u32) -> u32 {
    r.call(
        "generatetoaddress",
        json!([n, new_address(r, &wallet_name())]),
    )
    .unwrap();
    r.block_count().unwrap()
}

/// Mine exactly `txs` (txids already in the mempool, or raw hex) with `generateblock`: the node
/// checks consensus validity only.
fn mine_exactly(r: &Rpc, txs: &[String]) -> Result<u32, String> {
    r.call(
        "generateblock",
        json!([new_address(r, &wallet_name()), txs]),
    )
    .map_err(|e| rpc_message(&e))?;
    Ok(r.block_count().unwrap())
}

/// Weight, vsize and fee of a mempool transaction, as the node reports them.
#[derive(Clone, Copy)]
struct Entry {
    weight: u64,
    vsize: u64,
    fee: u64,
}

fn entry(r: &Rpc, txid: Txid) -> Entry {
    let e = r
        .call("getmempoolentry", json!([txid.to_string()]))
        .expect("transaction in the mempool");
    Entry {
        weight: e["weight"].as_u64().unwrap(),
        vsize: e["vsize"].as_u64().unwrap(),
        fee: sat(&e["fees"]["base"]),
    }
}

/// Weight of a transaction of block `height`, as the node reports it.
fn confirmed_weight(r: &Rpc, height: u32, tx: &Transaction) -> u64 {
    let block = r.block_hash(height).unwrap().to_string();
    r.call(
        "getrawtransaction",
        json!([tx.compute_txid().to_string(), true, block]),
    )
    .expect("getrawtransaction")["weight"]
        .as_u64()
        .unwrap()
}

/// Envelopes of transaction `txid` in block `height`, read with `fetch_block`.
fn envelopes_in_block(r: &Rpc, height: u32, txid: Txid) -> Vec<(u32, Vec<u8>)> {
    fetch_block(r, height)
        .expect("fetch_block")
        .txs
        .iter()
        .find(|c| c.tx.compute_txid() == txid)
        .expect("tx in block")
        .envelopes()
}

fn assert_read_back(r: &Rpc, height: u32, reveal: &Transaction, payloads: &[Vec<u8>]) {
    let expect: Vec<(u32, Vec<u8>)> = payloads
        .iter()
        .enumerate()
        .map(|(i, p)| (i as u32, p.clone()))
        .collect();
    assert_eq!(envelopes_in_block(r, height, reveal.compute_txid()), expect);
}

/// Commit and reveal built like `prepare_publish`, without its standard-weight check.
fn build_pair(r: &Rpc, wallet: &str, p: &[u8], feerate: f64) -> Prepared {
    let secp = Secp256k1::new();
    let sk = key();
    let (x, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
    let info = CommitInfo::for_payload(&secp, &x, p).unwrap();
    let dest = reveal_output_script();
    let fee = fee_for(reveal_vsize(&[&info], &dest), feerate).max(P2TR_DUST_SAT);
    let commit = fund_outputs(
        &r.wallet(wallet),
        &[(info.script_pubkey.clone(), fee)],
        feerate,
    )
    .expect("fund commit");
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == info.script_pubkey)
        .unwrap() as u32;
    let op = OutPoint {
        txid: commit.compute_txid(),
        vout,
    };
    let reveal = build_signed_reveal(
        &secp,
        &[(&info, &sk, op, fee)],
        dest,
        fee,
        anti_fee_sniping_locktime(r).unwrap(),
    )
    .unwrap();
    Prepared {
        commit,
        reveal,
        commit_vout: vout,
        commit_value_sat: fee,
        reveal_fee_sat: fee,
    }
}

#[derive(Clone, Copy, PartialEq)]
enum How {
    /// `submitpackage([commit, reveal])`, which must answer "success"
    Package,
    /// `sendrawtransaction(commit)`, then `sendrawtransaction(reveal)` with the commit unconfirmed
    Sequential,
}

impl How {
    fn label(self) -> &'static str {
        match self {
            How::Package => "submitpackage",
            How::Sequential => "sequential (commit unconfirmed)",
        }
    }

    /// The crate's own submission mode and the name `Published::submitted_as` gives it.
    fn mode(self) -> SubmitMode {
        match self {
            How::Package => SubmitMode::PackageThenSequential,
            How::Sequential => SubmitMode::Sequential,
        }
    }

    fn mode_name(self) -> &'static str {
        match self {
            How::Package => "package",
            How::Sequential => "sequential",
        }
    }
}

/// Submit an unbroadcast pair and return the node's sizes of (commit, reveal) from its mempool.
fn submit(r: &Rpc, commit: &Transaction, reveal: &Transaction, how: How) -> (Entry, Entry) {
    match how {
        How::Package => assert_eq!(package_result(r, &[commit, reveal]), "success"),
        How::Sequential => {
            send(r, commit).expect("commit accepted");
            assert!(in_mempool(r, commit.compute_txid()));
            send(r, reveal).expect("reveal accepted with the commit unconfirmed");
        }
    }
    (
        entry(r, commit.compute_txid()),
        entry(r, reveal.compute_txid()),
    )
}

const CSV_HEADER: &str = "experiment,record_bytes,records,envelopes,payload_bytes,commit_weight,\
commit_vsize,reveal_weight,reveal_vsize,total_vsize,reveal_vb_per_record,estimated_reveal_vsize,\
model_reveal_weight,submitted_as,node_result,mined_height,read_back,reveal_fee_sat,\
reveal_feerate_sat_vb,kind";

/// One line of the CSV. Sizes are the node's; `estimated` is `reveal_vsize` of this crate and
/// `model_weight` the BIP141 model of this file.
struct Row {
    experiment: String,
    record_bytes: usize,
    records: usize,
    envelopes: usize,
    payload_bytes: usize,
    /// (weight, vsize) of the commit transaction(s)
    commit: Option<(u64, u64)>,
    /// (weight, vsize) of the reveal(s)
    reveal: (u64, u64),
    reveal_fee: u64,
    estimated: u64,
    model_weight: u64,
    submitted_as: String,
    node_result: String,
    /// set only after the envelopes were read back from the block and compared
    mined_height: Option<u32>,
}

fn csv_text(s: &str) -> String {
    if s.contains(',') || s.contains('"') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

fn csv(row: &Row) {
    let opt = |v: Option<u64>| v.map(|x| x.to_string()).unwrap_or_default();
    println!(
        "CSV,{},{},{},{},{},{},{},{},{},{},{:.2},{},{},{},{},{},{},{},{:.4},MEASURED",
        csv_text(&row.experiment),
        row.record_bytes,
        row.records,
        row.envelopes,
        row.payload_bytes,
        opt(row.commit.map(|c| c.0)),
        opt(row.commit.map(|c| c.1)),
        row.reveal.0,
        row.reveal.1,
        opt(row.commit.map(|c| c.1 + row.reveal.1)),
        row.reveal.1 as f64 / row.records as f64,
        row.estimated,
        row.model_weight,
        csv_text(&row.submitted_as),
        csv_text(&row.node_result),
        opt(row.mined_height.map(u64::from)),
        if row.mined_height.is_some() { "ok" } else { "" },
        row.reveal_fee,
        row.reveal_fee as f64 / row.reveal.1 as f64,
    );
}

/// Publish one envelope with `n` records of `len` bytes at the floor feerate, check everything the
/// crate predicts against the node, mine it and read it back. Returns the reveal weight.
fn publish_one_envelope(r: &Rpc, experiment: &str, n: usize, len: usize, how: How) -> u64 {
    let p = payload(n, len, (n * 1_000 + len) as u64);
    let prepared = prepare_publish(r, &wallet_name(), &key(), &p, FLOOR, FLOOR).expect("prepare");
    assert_eq!(prepared.commit.version, Version::TWO);
    assert_eq!(prepared.reveal.version, Version::TWO);
    let (estimated, model) = predicted(&p);
    let published = prepared.submit(r, how.mode()).expect("submit");
    assert_eq!(published.submitted_as, how.mode_name());
    let (c, v) = (
        entry(r, published.commit_txid),
        entry(r, published.reveal_txid),
    );
    assert_eq!(v.weight, model, "node weight = BIP141 model");
    assert_eq!(v.vsize, estimated, "node vsize = reveal_vsize");
    assert_eq!(v.fee, prepared.reveal_fee_sat);
    assert!(v.fee >= v.vsize, "carrier fee floor (V-1)");
    if how == How::Sequential {
        assert!(
            mempool_envelopes(r)
                .unwrap()
                .contains(&(prepared.reveal.compute_txid(), 0, p.clone())),
            "mempool reader"
        );
    }
    let h = mine(r, 1);
    assert_read_back(r, h, &prepared.reveal, std::slice::from_ref(&p));
    assert!(envelopes_in_block(r, h, prepared.commit.compute_txid()).is_empty());
    csv(&Row {
        experiment: experiment.into(),
        record_bytes: len,
        records: n,
        envelopes: 1,
        payload_bytes: p.len(),
        commit: Some((c.weight, c.vsize)),
        reveal: (v.weight, v.vsize),
        reveal_fee: v.fee,
        estimated,
        model_weight: model,
        submitted_as: how.label().into(),
        node_result: "accepted".into(),
        mined_height: Some(h),
    });
    v.weight
}

#[test]
#[ignore]
fn e00_csv_header_and_node_policy() {
    let r = node();
    println!("CSV,{CSV_HEADER}");
    let net = r.call("getnetworkinfo", json!([])).unwrap();
    let pool = r.call("getmempoolinfo", json!([])).unwrap();
    println!(
        "NODE {} mempool policy {}",
        net["subversion"].as_str().unwrap(),
        json!({
            "minrelaytxfee": pool["minrelaytxfee"], "incrementalrelayfee": pool["incrementalrelayfee"],
            "limitclustercount": pool["limitclustercount"], "limitclustersize": pool["limitclustersize"],
            "maxdatacarriersize": pool["maxdatacarriersize"], "permitbaremultisig": pool["permitbaremultisig"],
            "non_standard_probe": reject_reason(&r, &non_standard_probe()),
        })
    );
}

#[test]
#[ignore]
fn e01_self_publish_one_record() {
    let r = node();
    for (name, len) in [("transfer", TRANSFER), ("mint", MINT)] {
        for how in [How::Package, How::Sequential] {
            let experiment = format!("self_publish_1_{name}_{}", how.mode_name());
            publish_one_envelope(&r, &experiment, 1, len, how);
        }
    }
    // the Groth16 record of the earlier cost model, with the reveal this crate builds today
    publish_one_envelope(&r, "control_1_groth16_record_664", 1, 664, How::Package);
}

#[test]
#[ignore]
fn e02_batches_up_to_the_standard_limit() {
    let r = node();
    let one = model_reveal_weight(&[payload(1, TRANSFER, 0).len()]);
    for n in [2usize, 8, 32, 64, 83, 84] {
        let w = publish_one_envelope(&r, &format!("batch_{n}_package"), n, TRANSFER, How::Package);
        println!(
            "MARGINAL n={n}: {:.2} WU = {:.2} vB per added record",
            (w - one) as f64 / (n - 1) as f64,
            (w - one) as f64 / (n - 1) as f64 / 4.0
        );
    }
    publish_one_envelope(&r, "batch_84_sequential", 84, TRANSFER, How::Sequential);
    publish_one_envelope(&r, "batch_83_mint_package", 83, MINT, How::Package);
}

/// A reveal over the standard weight: what `prepare_publish` says, what the node says to the
/// package and to the reveal alone, and that the pair is valid by consensus (mined with
/// `generateblock`, read back).
fn rejected_then_mined_by_hand(r: &Rpc, experiment: &str, n: usize, len: usize, p: &[u8]) {
    let local = prepare_publish(r, &wallet_name(), &key(), p, FLOOR, FLOOR)
        .expect_err("prepare_publish refuses a non-standard reveal")
        .to_string();
    assert!(local.contains("non-standard"), "{local}");
    let pair = build_pair(r, &wallet_name(), p, FLOOR);
    let weight = pair.reveal.weight().to_wu();
    let (estimated, model) = predicted(p);
    assert!(weight > MAX_STANDARD_TX_WEIGHT);
    assert_eq!((pair.reveal.vsize() as u64, weight), (estimated, model));
    let package = package_result(r, &[&pair.commit, &pair.reveal]);
    send(r, &pair.commit).expect("the commit alone is standard");
    let alone = reject_reason(r, &pair.reveal);
    assert_eq!(alone, "tx-size");
    let raw = send(r, &pair.reveal).expect_err("reveal refused");
    println!("{experiment}: prepare_publish: {local}");
    println!("{experiment}: submitpackage: {package}");
    println!("{experiment}: sendrawtransaction: {raw}");
    assert!(!in_mempool(r, pair.reveal.compute_txid()));
    let h = mine_exactly(
        r,
        &[
            pair.commit.compute_txid().to_string(),
            serialize_hex(&pair.reveal),
        ],
    )
    .expect("valid by consensus");
    assert_read_back(r, h, &pair.reveal, &[p.to_vec()]);
    assert_eq!(confirmed_weight(r, h, &pair.reveal), weight);
    csv(&Row {
        experiment: experiment.into(),
        record_bytes: len,
        records: n,
        envelopes: 1,
        payload_bytes: p.len(),
        commit: None,
        reveal: (weight, estimated),
        reveal_fee: pair.reveal_fee_sat,
        estimated,
        model_weight: model,
        submitted_as: How::Sequential.label().into(),
        node_result: format!(
            "rejected: {alone}; submitpackage: {package}; valid by consensus (generateblock)"
        ),
        mined_height: Some(h),
    });
}

#[test]
#[ignore]
fn e03_one_step_over_the_standard_limit() {
    let r = node();
    rejected_then_mined_by_hand(&r, "batch_85", 85, TRANSFER, &payload(85, TRANSFER, 85));
    rejected_then_mined_by_hand(&r, "batch_84_mint", 84, MINT, &payload(84, MINT, 84));

    // the exact boundary: the longest payload whose reveal weighs at most 400,000 WU, then one
    // byte more
    let longest = (390_000..400_000)
        .rev()
        .find(|&p| model_reveal_weight(&[p]) <= MAX_STANDARD_TX_WEIGHT)
        .unwrap();
    let p = record(longest, 7);
    let prepared = prepare_publish(&r, &wallet_name(), &key(), &p, FLOOR, FLOOR).expect("prepare");
    let (c, v) = submit(&r, &prepared.commit, &prepared.reveal, How::Package);
    let (estimated, model) = predicted(&p);
    assert_eq!((v.vsize, v.weight), (estimated, model));
    let h = mine(&r, 1);
    assert_read_back(&r, h, &prepared.reveal, std::slice::from_ref(&p));
    csv(&Row {
        experiment: "longest_standard_payload".into(),
        record_bytes: longest,
        records: 1,
        envelopes: 1,
        payload_bytes: longest,
        commit: Some((c.weight, c.vsize)),
        reveal: (v.weight, v.vsize),
        reveal_fee: v.fee,
        estimated,
        model_weight: model,
        submitted_as: How::Package.label().into(),
        node_result: "accepted".into(),
        mined_height: Some(h),
    });
    rejected_then_mined_by_hand(
        &r,
        "longest_standard_payload_plus_1",
        1,
        longest + 1,
        &record(longest + 1, 8),
    );
}

/// A reveal with one envelope per input, one TRANSFER record per envelope.
struct ManyEnvelopes {
    commits: Vec<Transaction>,
    reveal: Transaction,
    payloads: Vec<Vec<u8>>,
    fee: u64,
    /// `reveal_vsize` for all the envelopes together
    estimated: u64,
}

impl ManyEnvelopes {
    fn row(&self, experiment: String, submitted_as: &str, node_result: String) -> Row {
        let lens: Vec<usize> = self.payloads.iter().map(Vec::len).collect();
        Row {
            experiment,
            record_bytes: TRANSFER,
            records: lens.len(),
            envelopes: lens.len(),
            payload_bytes: lens.iter().sum(),
            commit: Some((
                self.commits.iter().map(|c| c.weight().to_wu()).sum(),
                self.commits.iter().map(|c| c.vsize() as u64).sum(),
            )),
            reveal: (self.reveal.weight().to_wu(), self.reveal.vsize() as u64),
            reveal_fee: self.fee,
            estimated: self.estimated,
            model_weight: model_reveal_weight(&lens),
            submitted_as: submitted_as.into(),
            node_result,
            mined_height: None,
        }
    }

    /// With the reveal in the mempool: compare its size and fee with the node's, mine it, read
    /// the envelopes back in input order and print the row.
    fn mine_and_report(&self, r: &Rpc, mut row: Row) {
        let v = entry(r, self.reveal.compute_txid());
        assert_eq!(
            (v.weight, v.vsize, v.fee),
            (row.reveal.0, row.reveal.1, self.fee)
        );
        let h = mine(r, 1);
        assert_read_back(r, h, &self.reveal, &self.payloads);
        row.mined_height = Some(h);
        csv(&row);
    }
}

/// `k` envelopes of one TRANSFER record each. The commit outputs are funded by one transaction
/// with `k` outputs, or by `k` separate transactions (their inputs are locked while the others are
/// funded, so the wallet does not pick a coin twice). Nothing is broadcast.
fn many_envelopes(r: &Rpc, k: usize, one_commit: bool) -> ManyEnvelopes {
    let secp = Secp256k1::new();
    let w = r.wallet(&wallet_name());
    let items: Vec<(CommitInfo, SecretKey, Vec<u8>)> = (0..k)
        .map(|i| {
            let sk = key();
            let (x, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
            let p = payload(1, TRANSFER, (k * 100_000 + i) as u64);
            (CommitInfo::for_payload(&secp, &x, &p).unwrap(), sk, p)
        })
        .collect();
    let infos: Vec<&CommitInfo> = items.iter().map(|i| &i.0).collect();
    let dest = reveal_output_script();
    let vsize = reveal_vsize(&infos, &dest);
    let each = fee_for(vsize, FLOOR).div_ceil(k as u64).max(P2TR_DUST_SAT);
    let outputs: Vec<(ScriptBuf, u64)> = items
        .iter()
        .map(|i| (i.0.script_pubkey.clone(), each))
        .collect();
    let commits: Vec<Transaction> = if one_commit {
        vec![fund_outputs(&w, &outputs, FLOOR).expect("fund")]
    } else {
        let txs = outputs
            .chunks(1)
            .map(|o| {
                let c = fund_outputs(&w, o, FLOOR).expect("fund");
                let locks: Vec<Value> = c
                    .input
                    .iter()
                    .map(|x| {
                        json!({"txid": x.previous_output.txid.to_string(),
                               "vout": x.previous_output.vout})
                    })
                    .collect();
                w.call("lockunspent", json!([false, locks])).unwrap();
                c
            })
            .collect();
        w.call("lockunspent", json!([true])).unwrap();
        txs
    };
    let spends: Vec<(&CommitInfo, &SecretKey, OutPoint, u64)> = items
        .iter()
        .map(|i| {
            let op = commits
                .iter()
                .find_map(|c| {
                    let vout = c
                        .output
                        .iter()
                        .position(|o| o.script_pubkey == i.0.script_pubkey)?;
                    Some(OutPoint {
                        txid: c.compute_txid(),
                        vout: vout as u32,
                    })
                })
                .expect("commit output");
            (&i.0, &i.1, op, each)
        })
        .collect();
    let fee = each * k as u64;
    let reveal = build_signed_reveal(
        &secp,
        &spends,
        dest,
        fee,
        anti_fee_sniping_locktime(r).unwrap(),
    )
    .unwrap();
    assert_eq!(reveal.vsize() as u64, vsize, "estimate for {k} inputs");
    assert!(fee >= vsize, "carrier fee floor (V-1)");
    let payloads: Vec<Vec<u8>> = items.into_iter().map(|i| i.2).collect();
    assert_eq!(
        reveal.weight().to_wu(),
        model_reveal_weight(&payloads.iter().map(Vec::len).collect::<Vec<_>>())
    );
    ManyEnvelopes {
        commits,
        reveal,
        payloads,
        fee,
        estimated: vsize,
    }
}

#[test]
#[ignore]
fn e04_several_envelopes_from_one_commit() {
    let r = node();
    for k in [2usize, 8, 32, 77] {
        let m = many_envelopes(&r, k, true);
        submit(&r, &m.commits[0], &m.reveal, How::Package);
        let row = m.row(
            format!("envelopes_{k}_one_commit"),
            How::Package.label(),
            "accepted".into(),
        );
        m.mine_and_report(&r, row);
    }
    // 78 and 79 inputs are standard, but commit + reveal exceed both the package weight and the
    // cluster size: the reveal has to wait for the commit to confirm
    for k in [78usize, 79] {
        let m = many_envelopes(&r, k, true);
        let package = package_result(&r, &[&m.commits[0], &m.reveal]);
        send(&r, &m.commits[0]).expect("commit");
        let unconfirmed = send(&r, &m.reveal).expect_err("reveal refused, commit unconfirmed");
        mine(&r, 1);
        send(&r, &m.reveal).expect("reveal accepted, commit confirmed");
        let row = m.row(
            format!("envelopes_{k}_one_commit"),
            "sequential (commit confirmed)",
            format!(
                "accepted; with the commit unconfirmed: submitpackage: {package}; \
                 sendrawtransaction: {unconfirmed}"
            ),
        );
        m.mine_and_report(&r, row);
    }
    // 80 inputs exceed the standard weight
    let m = many_envelopes(&r, 80, true);
    send(&r, &m.commits[0]).expect("commit");
    mine(&r, 1);
    let reason = reject_reason(&r, &m.reveal);
    assert_eq!(reason, "tx-size");
    let h = mine_exactly(&r, &[serialize_hex(&m.reveal)]).expect("valid by consensus");
    assert_read_back(&r, h, &m.reveal, &m.payloads);
    assert_eq!(
        confirmed_weight(&r, h, &m.reveal),
        m.reveal.weight().to_wu()
    );
    let mut row = m.row(
        "envelopes_80_one_commit".into(),
        "sequential (commit confirmed)",
        format!("rejected: {reason}; valid by consensus (generateblock)"),
    );
    row.mined_height = Some(h);
    csv(&row);
}

#[test]
#[ignore]
fn e05_several_envelopes_from_separate_unconfirmed_commits() {
    let r = node();
    // a package holds at most 25 transactions: 24 commits and the reveal
    for k in [24usize, 25] {
        let m = many_envelopes(&r, k, false);
        let mut txs: Vec<&Transaction> = m.commits.iter().collect();
        txs.push(&m.reveal);
        let package = package_result(&r, &txs);
        let submitted_as = if package == "success" {
            "submitpackage"
        } else {
            for c in &m.commits {
                send(&r, c).expect("commit");
            }
            send(&r, &m.reveal).expect("reveal accepted sequentially");
            "sequential (commits unconfirmed)"
        };
        let row = m.row(
            format!("envelopes_{k}_separate_commits"),
            submitted_as,
            format!("accepted; submitpackage: {package}"),
        );
        m.mine_and_report(&r, row);
    }
    // a cluster holds at most 64 transactions: 63 unconfirmed commits and the reveal
    for k in [63usize, 64] {
        let m = many_envelopes(&r, k, false);
        for c in &m.commits {
            send(&r, c).expect("commit");
        }
        let (submitted_as, node_result) = match send(&r, &m.reveal) {
            Ok(()) => ("sequential (commits unconfirmed)", "accepted".to_string()),
            Err(e) => {
                mine(&r, 1);
                send(&r, &m.reveal).expect("reveal accepted, commits confirmed");
                (
                    "sequential (commits confirmed)",
                    format!("accepted; with the commits unconfirmed: sendrawtransaction: {e}"),
                )
            }
        };
        let row = m.row(
            format!("envelopes_{k}_separate_commits"),
            submitted_as,
            node_result,
        );
        m.mine_and_report(&r, row);
    }
}

#[test]
#[ignore]
fn e06_estimators_at_encoding_boundaries() {
    let r = node();
    let w = r.wallet(&wallet_name());
    let secp = Secp256k1::new();
    let dest = reveal_output_script();
    // first payload whose leaf is longer than 65,535 bytes (5-byte CompactSize in the witness)
    let big_leaf = (64_000..66_000)
        .find(|&p| model_leaf_len(p) > 0xffff)
        .unwrap();
    // last chunk pushed with 1, 2 and 3 header bytes; leaf length 252/253 (payload 206/207);
    // whole chunks; leaf length around 65,535; payload around 65,535
    let lens = [
        1,
        75,
        76,
        206,
        207,
        255,
        256,
        519,
        520,
        521,
        1_040,
        1_041,
        big_leaf - 1,
        big_leaf,
        65_535,
        65_536,
    ];
    let feerates = [1.0, 1.001, 1.5, 2.0, 3.333, 10.0];
    let cases: Vec<(Vec<u8>, SecretKey, CommitInfo, f64, u64, u64)> = lens
        .iter()
        .enumerate()
        .map(|(i, &len)| {
            let p = record(len, len as u64);
            let sk = key();
            let (x, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
            let info = CommitInfo::for_payload(&secp, &x, &p).unwrap();
            assert_eq!(
                info.leaf.len() as u64,
                model_leaf_len(len),
                "leaf of {len} B"
            );
            let feerate = feerates[i % feerates.len()];
            let vsize = reveal_vsize(&[&info], &dest);
            let fee = fee_for(vsize, feerate).max(P2TR_DUST_SAT);
            (p, sk, info, feerate, vsize, fee)
        })
        .collect();
    let outputs: Vec<(ScriptBuf, u64)> = cases
        .iter()
        .map(|c| (c.2.script_pubkey.clone(), c.5))
        .collect();
    let commit = fund_outputs(&w, &outputs, FLOOR).expect("fund");
    send(&r, &commit).expect("commit");
    let commit_txid = commit.compute_txid();
    let lock_time = anti_fee_sniping_locktime(&r).unwrap();
    let mut reveals = Vec::new();
    for (p, sk, info, feerate, vsize, fee) in &cases {
        let vout = commit
            .output
            .iter()
            .position(|o| o.script_pubkey == info.script_pubkey)
            .unwrap() as u32;
        let op = OutPoint {
            txid: commit_txid,
            vout,
        };
        let reveal = build_signed_reveal(
            &secp,
            &[(info, sk, op, *fee)],
            dest.clone(),
            *fee,
            lock_time,
        )
        .unwrap();
        send(&r, &reveal).expect("reveal");
        let v = entry(&r, reveal.compute_txid());
        assert_eq!(
            v.vsize,
            *vsize,
            "reveal_vsize for a payload of {} B",
            p.len()
        );
        assert_eq!(v.weight, model_reveal_weight(&[p.len()]));
        assert_eq!(v.fee, *fee);
        assert!(v.fee >= v.vsize, "carrier fee floor (V-1)");
        assert!(
            v.fee * 1_000 >= v.vsize * (feerate * 1_000.0).round() as u64,
            "fee_for pays at least the requested {feerate} sat/vB"
        );
        reveals.push((reveal, v));
    }
    let h = mine(&r, 1);
    for ((p, _, info, feerate, vsize, _), (reveal, v)) in cases.iter().zip(&reveals) {
        assert_read_back(&r, h, reveal, std::slice::from_ref(p));
        csv(&Row {
            experiment: format!(
                "estimator_payload_{}_leaf_{}_at_{feerate}_sat_vb",
                p.len(),
                info.leaf.len()
            ),
            record_bytes: p.len(),
            records: 1,
            envelopes: 1,
            payload_bytes: p.len(),
            commit: None,
            reveal: (v.weight, v.vsize),
            reveal_fee: v.fee,
            estimated: *vsize,
            model_weight: model_reveal_weight(&[p.len()]),
            submitted_as: How::Sequential.label().into(),
            node_result: "accepted".into(),
            mined_height: Some(h),
        });
    }
}

/// A new wallet holding one confirmed coin, so that every commit after the first must spend the
/// change of the previous one.
fn single_coin_wallet(r: &Rpc) -> String {
    let name = format!("chain-{}", r.block_count().unwrap());
    r.call("createwallet", json!([name])).expect("createwallet");
    r.wallet(&wallet_name())
        .call("sendtoaddress", json!([new_address(r, &name), 5.0]))
        .unwrap();
    mine(r, 1);
    name
}

#[test]
#[ignore]
fn e07_cluster_limits_when_commits_chain_through_change() {
    let r = node();
    mine(&r, 1);

    // (a) one record per publication, each commit funded by the change of the previous commit
    let wallet = single_coin_wallet(&r);
    let mut done = 0usize;
    let mut total_vsize = 0u64;
    let stop = loop {
        let p = payload(1, TRANSFER, 7_000 + done as u64);
        let prepared = match prepare_publish(&r, &wallet, &key(), &p, FLOOR, FLOOR) {
            Ok(x) => x,
            Err(e) => break format!("prepare_publish: {}", rpc_message(&e)),
        };
        match prepared.submit(&r, SubmitMode::PackageThenSequential) {
            Ok(_) => {
                done += 1;
                total_vsize += (prepared.commit.vsize() + prepared.reveal.vsize()) as u64;
            }
            Err(e) => {
                assert!(!in_mempool(&r, prepared.reveal.compute_txid()));
                break format!(
                    "submit: {e:#}; commit in the mempool: {}",
                    in_mempool(&r, prepared.commit.compute_txid())
                );
            }
        }
        assert!(done < 100, "no limit met");
    };
    println!(
        "CHAIN single records: {done} publications ({} transactions, {total_vsize} vB) accepted \
         unconfirmed from one coin; the next one: {stop}",
        2 * done
    );
    mine(&r, 1);

    // (b) two envelopes of 64 records in the same block interval, the second commit funded by the
    // change of the first: `submit_pair` refuses the second pair and broadcasts nothing
    let wallet = single_coin_wallet(&r);
    let chained_pair = |seed: u64| {
        let first = prepare_publish(
            &r,
            &wallet,
            &key(),
            &payload(64, TRANSFER, seed),
            FLOOR,
            FLOOR,
        )
        .expect("prepare");
        submit(&r, &first.commit, &first.reveal, How::Package);
        let (p, sk) = (payload(64, TRANSFER, seed + 1), key());
        let second = prepare_publish(&r, &wallet, &sk, &p, FLOOR, FLOOR).expect("prepare");
        assert!(
            second
                .commit
                .input
                .iter()
                .any(|i| i.previous_output.txid == first.commit.compute_txid()),
            "the second commit spends the unconfirmed change of the first"
        );
        (second, p, sk)
    };
    let (second, p, _) = chained_pair(100);
    for mode in [SubmitMode::PackageThenSequential, SubmitMode::Sequential] {
        let err = second
            .submit(&r, mode)
            .expect_err("the second reveal does not fit the cluster")
            .to_string();
        assert!(
            err.contains("too-large-cluster") && err.contains("nothing was broadcast"),
            "{err}"
        );
        println!("CHAIN two envelopes of 64, {mode:?}: {err}");
    }
    assert!(!in_mempool(&r, second.commit.compute_txid()));
    assert!(!in_mempool(&r, second.reveal.compute_txid()));
    mine(&r, 1);
    let how = second
        .submit(&r, SubmitMode::PackageThenSequential)
        .expect("the same pair is accepted once the first pair is mined")
        .submitted_as;
    assert_eq!(how, "package");
    let v = entry(&r, second.reveal.compute_txid());
    let h = mine(&r, 1);
    assert_read_back(&r, h, &second.reveal, std::slice::from_ref(&p));
    csv(&Row {
        experiment: "second_batch_64_funded_by_unconfirmed_change".into(),
        record_bytes: TRANSFER,
        records: 64,
        envelopes: 1,
        payload_bytes: p.len(),
        commit: Some((second.commit.weight().to_wu(), second.commit.vsize() as u64)),
        reveal: (v.weight, v.vsize),
        reveal_fee: v.fee,
        estimated: predicted(&p).0,
        model_weight: model_reveal_weight(&[p.len()]),
        submitted_as: How::Package.label().into(),
        node_result: "accepted one block later; in the same block interval submit_pair \
                      broadcasts nothing: too-large-cluster"
            .into(),
        mined_height: Some(h),
    });

    // (c) what the node does without that check: `submitpackage` fails on the reveal and keeps
    // the commit. Its output holds the whole reveal fee; here it is taken back through the key path
    let (second, p, sk) = chained_pair(200);
    let package = package_result(&r, &[&second.commit, &second.reveal]);
    assert_ne!(package, "success");
    let stranded = in_mempool(&r, second.commit.compute_txid());
    assert!(stranded && !in_mempool(&r, second.reveal.compute_txid()));
    let cancel = recover_commit(&r, &wallet, &sk, &p, second.commit_outpoint(), FLOOR)
        .expect("cancel the commit");
    let cancelled = entry(&r, cancel);
    println!(
        "CHAIN two envelopes of 64, submitpackage alone: {package}; commit in the mempool \
         without its reveal: {stranded}; cancelled through the key path: {} vB, {} of {} sat back",
        cancelled.vsize,
        second.commit_value_sat - cancelled.fee,
        second.commit_value_sat
    );
    let h = mine(&r, 1);
    assert!(envelopes_in_block(&r, h, cancel).is_empty());
    assert_ne!(reject_reason(&r, &second.reveal), "");
}

/// Records and envelopes of a block, with the time `fetch_block` and the envelope reader took.
struct BlockRead {
    records: u64,
    envelopes: usize,
    payload_bytes: usize,
    weight: u64,
    /// length of the node's `getblock` verbosity 3 answer, as compact JSON
    json_bytes: usize,
    fetch: Duration,
    extract: Duration,
    block: BlockData,
}

fn read_block(r: &Rpc, height: u32) -> BlockRead {
    let t = Instant::now();
    let block = fetch_block(r, height).expect("fetch_block");
    let fetch = t.elapsed();
    let t = Instant::now();
    let envelopes: Vec<(u32, Vec<u8>)> = block.txs.iter().flat_map(|c| c.envelopes()).collect();
    let extract = t.elapsed();
    let info = r
        .call("getblock", json!([block.hash.to_string(), 1]))
        .unwrap();
    let json_bytes = r
        .call("getblock", json!([block.hash.to_string(), 3]))
        .unwrap()
        .to_string()
        .len();
    BlockRead {
        records: envelopes.iter().map(|e| record_count(&e.1)).sum(),
        envelopes: envelopes.len(),
        payload_bytes: envelopes.iter().map(|e| e.1.len()).sum(),
        weight: info["weight"].as_u64().unwrap(),
        json_bytes,
        fetch,
        extract,
        block,
    }
}

/// Ten envelopes of 84 TRANSFER records and one of `last` records, at `feerate` and at the floor.
fn fill_mempool(r: &Rpc, last: usize, feerate: f64) -> Vec<Prepared> {
    let mut all = Vec::new();
    for (i, n) in std::iter::repeat_n(84, 10).chain([last]).enumerate() {
        let p = payload(n, TRANSFER, (last * 100 + i) as u64);
        let f = if n == 84 { feerate } else { FLOOR };
        let prepared = prepare_publish(r, &wallet_name(), &key(), &p, f, FLOOR).expect("prepare");
        submit(r, &prepared.commit, &prepared.reveal, How::Package);
        all.push(prepared);
    }
    all
}

fn block_row(
    experiment: &str,
    pairs: &[Prepared],
    b: &BlockRead,
    submitted_as: &str,
    node_result: String,
) {
    // sizes of the pairs' transactions that are in the block (vsize checked against the node by
    // `fetch_block`)
    let mined = |tx: &dyn Fn(&Prepared) -> &Transaction| -> Vec<&CarrierTx> {
        pairs
            .iter()
            .filter_map(|p| {
                let txid = tx(p).compute_txid();
                b.block.txs.iter().find(|c| c.tx.compute_txid() == txid)
            })
            .collect()
    };
    let size = |txs: &[&CarrierTx]| {
        txs.iter().fold((0u64, 0u64), |acc, c| {
            (acc.0 + c.tx.weight().to_wu(), acc.1 + c.vsize)
        })
    };
    let reveals = mined(&|p| &p.reveal);
    let reveal = size(&reveals);
    let (estimated, model) = reveals
        .iter()
        .map(|c| predicted(&c.envelopes()[0].1))
        .fold((0u64, 0u64), |acc, x| (acc.0 + x.0, acc.1 + x.1));
    assert_eq!((reveal.1, reveal.0), (estimated, model));
    csv(&Row {
        experiment: experiment.into(),
        record_bytes: TRANSFER,
        records: b.records as usize,
        envelopes: b.envelopes,
        payload_bytes: b.payload_bytes,
        commit: Some(size(&mined(&|p| &p.commit))),
        reveal,
        reveal_fee: reveals.iter().map(|c| c.fee_sat).sum(),
        estimated,
        model_weight: model,
        submitted_as: submitted_as.into(),
        node_result,
        mined_height: Some(b.block.height),
    });
    println!(
        "TIMING {experiment}: block weight {} WU, {} records in {} envelopes, {} payload bytes: \
         fetch_block {:.1} ms ({} B of JSON), extract_envelopes {:.2} ms",
        b.weight,
        b.records,
        b.envelopes,
        b.payload_bytes,
        b.fetch.as_secs_f64() * 1e3,
        b.json_bytes,
        b.extract.as_secs_f64() * 1e3
    );
}

#[test]
#[ignore]
fn e08_records_per_block() {
    let r = node();
    mine(&r, 1);

    // default block template: 10 x 84 records and one envelope of 2
    let pairs = fill_mempool(&r, 2, 2.0);
    let b = read_block(&r, mine(&r, 1));
    assert_eq!(b.records, 842);
    block_row(
        "block_template_10x84_plus_2",
        &pairs,
        &b,
        How::Package.label(),
        format!(
            "all mined by the default template; block weight {} WU",
            b.weight
        ),
    );

    // default block template: with an envelope of 3 the last reveal is left for the next block
    let pairs = fill_mempool(&r, 3, 2.0);
    let b = read_block(&r, mine(&r, 1));
    let left = in_mempool(&r, pairs[10].reveal.compute_txid());
    assert!(left && b.records == 840);
    block_row(
        "block_template_10x84_plus_3",
        &pairs,
        &b,
        How::Package.label(),
        format!(
            "the default template leaves the reveal of 3 records in the mempool; block weight {} WU",
            b.weight
        ),
    );
    mine(&r, 1);

    // consensus: the same eleven pairs in one block built by hand, then with 4 records in the last
    let txids = |pairs: &[Prepared]| -> Vec<String> {
        pairs
            .iter()
            .flat_map(|p| [p.commit.compute_txid(), p.reveal.compute_txid()])
            .map(|t| t.to_string())
            .collect()
    };
    let pairs = fill_mempool(&r, 3, FLOOR);
    let b = read_block(
        &r,
        mine_exactly(&r, &txids(&pairs)).expect("843 records fit a block"),
    );
    assert_eq!(b.records, 843);
    block_row(
        "block_by_hand_10x84_plus_3",
        &pairs,
        &b,
        How::Package.label(),
        format!("valid block (generateblock); block weight {} WU", b.weight),
    );
    let pairs = fill_mempool(&r, 4, FLOOR);
    let too_big = mine_exactly(&r, &txids(&pairs)).expect_err("844 records do not fit");
    println!("BLOCK 10 x 84 + 4 records by hand: generateblock: {too_big}");
    mine(&r, 2);
}

/// A transaction whose only input reveals `leaf`, and its P2TR prevout.
fn tx_revealing(leaf: &[u8]) -> (Transaction, Vec<TxOut>) {
    let mut witness = Witness::new();
    witness.push([1u8; 64]);
    witness.push(leaf);
    witness.push([0xc0u8; 33]);
    let mut tx = non_standard_probe();
    tx.version = Version::TWO;
    tx.input[0].witness = witness;
    let prevout = TxOut {
        value: Amount::from_sat(1_000),
        script_pubkey: ScriptBuf::from_bytes([&[0x51u8, 0x20][..], &[7u8; 32]].concat()),
    };
    (tx, vec![prevout])
}

/// Best of five runs of `extract_envelopes` on one input revealing `leaf`.
fn time_reader(leaf: &[u8]) -> (Duration, Vec<(u32, Vec<u8>)>) {
    let (tx, prevouts) = tx_revealing(leaf);
    let mut best = Duration::MAX;
    let mut out = Vec::new();
    for _ in 0..5 {
        let t = Instant::now();
        out = extract_envelopes(&tx, &prevouts);
        best = best.min(t.elapsed());
    }
    (best, out)
}

#[test]
#[ignore]
fn e09_reader_time_grows_linearly() {
    let secp = Secp256k1::new();
    let (x, _) = Keypair::from_secret_key(&secp, &key()).x_only_public_key();
    // canonical envelopes from 50 kB to a whole block
    let mut per_byte = Vec::new();
    for n in [10usize, 21, 42, 84, 168, 336, 672, 840] {
        let p = payload(n, TRANSFER, n as u64);
        let t = Instant::now();
        let leaf = envelope_leaf(&x, &p);
        let encode = t.elapsed();
        let (best, out) = time_reader(leaf.as_bytes());
        assert_eq!(out, vec![(0u32, p.clone())]);
        let ns = best.as_nanos() as f64 / leaf.len() as f64;
        per_byte.push(ns);
        println!(
            "TIMING reader: {n} records, leaf {} B: extract_envelopes {:.1} us ({ns:.3} ns/B), \
             envelope_leaf {:.1} us",
            leaf.len(),
            best.as_secs_f64() * 1e6,
            encode.as_secs_f64() * 1e6
        );
    }
    let (lo, hi) = per_byte
        .iter()
        .fold((f64::MAX, 0f64), |a, &x| (a.0.min(x), a.1.max(x)));
    println!("TIMING reader: ns/B between {lo:.3} and {hi:.3} over an 84-fold size range");

    // scripts a miner could put in a block to slow the reader down: a valid header followed by
    // 3.9 MB of one-byte chunks, of OP_NOP, and of empty pushes
    let head = envelope_leaf(&x, &[0u8]).into_bytes();
    let head = &head[..head.len() - 3];
    let tail = |unit: &[u8]| {
        let mut s = head.to_vec();
        while s.len() < 3_900_000 {
            s.extend_from_slice(unit);
        }
        s.push(0x68);
        s
    };
    for (name, unit, envelopes) in [
        ("one-byte chunks", &[0x01u8, 0xaa][..], 1usize),
        ("OP_NOP", &[0x61][..], 0),
        ("empty pushes", &[0x00][..], 0),
    ] {
        let leaf = tail(unit);
        let (best, out) = time_reader(&leaf);
        assert_eq!(out.len(), envelopes);
        println!(
            "TIMING reader, hostile leaf of {} B of {name}: extract_envelopes {:.2} ms \
             ({:.3} ns/B), {} envelope(s)",
            leaf.len(),
            best.as_secs_f64() * 1e3,
            best.as_nanos() as f64 / leaf.len() as f64,
            out.len()
        );
    }

    // on the chain: 840 records in ONE envelope (non-standard, valid by consensus), and the
    // mempool reader on a standard envelope of 84 records
    let r = node();
    mine(&r, 1);
    let p = payload(840, TRANSFER, 840);
    let pair = build_pair(&r, &wallet_name(), &p, FLOOR);
    send(&r, &pair.commit).expect("commit");
    assert_eq!(reject_reason(&r, &pair.reveal), "tx-size");
    let h = mine_exactly(
        &r,
        &[
            pair.commit.compute_txid().to_string(),
            serialize_hex(&pair.reveal),
        ],
    )
    .expect("valid by consensus");
    let b = read_block(&r, h);
    assert_eq!((b.records, b.envelopes, b.payload_bytes), (840, 1, p.len()));
    assert_read_back(&r, h, &pair.reveal, std::slice::from_ref(&p));
    assert_eq!(
        confirmed_weight(&r, h, &pair.reveal),
        pair.reveal.weight().to_wu()
    );
    block_row(
        "one_envelope_of_840_records",
        std::slice::from_ref(&pair),
        &b,
        How::Sequential.label(),
        format!(
            "rejected: tx-size; valid by consensus (generateblock); block weight {} WU",
            b.weight
        ),
    );

    let p = payload(84, TRANSFER, 9);
    let prepared = prepare_publish(&r, &wallet_name(), &key(), &p, FLOOR, FLOOR).expect("prepare");
    submit(&r, &prepared.commit, &prepared.reveal, How::Package);
    let t = Instant::now();
    let found = mempool_envelopes(&r).unwrap();
    println!(
        "TIMING mempool_envelopes with one reveal of 84 records: {:.1} ms",
        t.elapsed().as_secs_f64() * 1e3
    );
    assert_eq!(found, vec![(prepared.reveal.compute_txid(), 0, p)]);
    mine(&r, 1);
}

#[test]
#[ignore]
fn e10_relay_to_a_second_node() {
    let r = node();
    let peer = node_from("PBIT_PEER_RPC_URL", "PBIT_PEER_COOKIE");
    mine(&r, 1);
    let wait = |what: &dyn Fn() -> bool| {
        let t = Instant::now();
        while !what() {
            assert!(t.elapsed() < Duration::from_secs(120), "not relayed");
            std::thread::sleep(Duration::from_millis(100));
        }
        t.elapsed()
    };
    for (n, how) in [
        (1usize, How::Package),
        (1, How::Sequential),
        (84, How::Package),
        (84, How::Sequential),
    ] {
        let p = payload(n, TRANSFER, 10_000 + n as u64);
        let prepared =
            prepare_publish(&r, &wallet_name(), &key(), &p, FLOOR, FLOOR).expect("prepare");
        let published = prepared.submit(&r, how.mode()).expect("submit");
        assert_eq!(published.submitted_as, how.mode_name());
        let (commit, reveal) = (published.commit_txid, published.reveal_txid);
        let (c, v) = (entry(&r, commit), entry(&r, reveal));
        let took = wait(&|| in_mempool(&peer, commit) && in_mempool(&peer, reveal));
        assert_eq!(
            mempool_envelopes(&peer).unwrap(),
            vec![(reveal, 0, p.clone())],
            "the peer's mempool holds the envelope"
        );
        let h = mine(&r, 1);
        wait(&|| peer.block_count().unwrap() == h);
        assert_eq!(peer.block_hash(h).unwrap(), r.block_hash(h).unwrap());
        assert_read_back(&peer, h, &prepared.reveal, std::slice::from_ref(&p));
        csv(&Row {
            experiment: format!("relay_to_peer_{n}_{}", how.mode_name()),
            record_bytes: TRANSFER,
            records: n,
            envelopes: 1,
            payload_bytes: p.len(),
            commit: Some((c.weight, c.vsize)),
            reveal: (v.weight, v.vsize),
            reveal_fee: v.fee,
            estimated: predicted(&p).0,
            model_weight: model_reveal_weight(&[p.len()]),
            submitted_as: how.label().into(),
            node_result: format!(
                "accepted; commit and reveal in the peer's mempool after {:.1} s; read back \
                 from the peer's block",
                took.as_secs_f64()
            ),
            mined_height: Some(h),
        });
    }
    // the peer has also accepted every block mined by hand with a non-standard reveal
    let tip = r.block_count().unwrap();
    assert_eq!(peer.block_hash(tip).unwrap(), r.block_hash(tip).unwrap());
    println!("PEER tip {tip} equals the first node's tip");
}
