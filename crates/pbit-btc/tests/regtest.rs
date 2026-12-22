//! Integration tests against an isolated regtest node. Ignored by default; run with
//! `PBIT_RPC_URL=http://127.0.0.1:18501 PBIT_COOKIE=<datadir>/regtest/.cookie PBIT_WALLET=funder \
//!  cargo test -p pbit-btc --test regtest -- --ignored --test-threads=1`
//! (defaults: port 18501, cookie of `research/A-core/regtest`, wallet `funder`).
//! The wallet must hold mature coins. Every test checks `chain == regtest` first.

use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::{OutPoint, ScriptBuf, Txid};
use pbit_btc::envelope::envelope_bytes;
use pbit_btc::publish::{
    anti_fee_sniping_locktime, build_signed_reveal, fee_for, fund_outputs, fund_outputs_from,
    reveal_output_script, reveal_vsize, submit_pair, wallet_script, SubmitMode,
};
use pbit_btc::{
    fetch_block, mempool_envelopes, prepare_publish, publish, publish_with, recover_commit,
    CannotFund, Coins, CommitInfo, Rpc,
};
use serde_json::json;
use std::path::{Path, PathBuf};

fn rpc() -> Rpc {
    let url = std::env::var("PBIT_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:18501".into());
    let cookie = std::env::var_os("PBIT_COOKIE")
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../research/A-core/regtest/regtest/.cookie")
        });
    let r = Rpc::new(&url, &cookie).expect("rpc");
    r.assert_regtest().expect("must be regtest");
    r
}

fn wallet_name() -> String {
    std::env::var("PBIT_WALLET").unwrap_or_else(|_| "funder".into())
}

fn mine(r: &Rpc, n: u32) -> u32 {
    let w = r.wallet(&wallet_name());
    let addr = w.call("getnewaddress", json!([])).unwrap();
    r.call("generatetoaddress", json!([n, addr])).unwrap();
    r.block_count().unwrap()
}

fn key() -> SecretKey {
    SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng())
}

fn pattern(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

/// Find a tx in the block at the tip; returns the carrier.
fn carrier(r: &Rpc, height: u32, txid: Txid) -> pbit_btc::CarrierTx {
    let b = fetch_block(r, height).expect("fetch_block");
    b.txs
        .into_iter()
        .find(|c| c.tx.compute_txid() == txid)
        .expect("tx in block")
}

#[test]
#[ignore]
fn publish_payload_sizes_and_read_back() {
    let r = rpc();
    for (n, seed) in [(1usize, 1u8), (520, 2), (521, 3), (50_000, 4)] {
        let p = pattern(n, seed);
        let sk = key();
        let pubd = publish_with(
            &r,
            &wallet_name(),
            &sk,
            &p,
            2.0,
            1.0,
            SubmitMode::PackageThenSequential,
        )
        .expect("publish");
        let h = mine(&r, 1);
        let c = carrier(&r, h, pubd.reveal_txid);
        assert_eq!(c.envelopes(), vec![(0u32, p.clone())], "payload {n}");
        assert_eq!(c.fee_sat, pubd.reveal_fee_sat);
        assert_eq!(c.vsize, pubd.reveal_vsize);
        assert!(
            c.fee_sat as f64 / c.vsize as f64 >= 2.0,
            "carrier feerate below request"
        );
        // carrier shape (spec §8.2 V-1 Δ7, review C8): SIGHASH_DEFAULT, fee in the carrier itself,
        // a single 0-value OP_RETURN output, Core-like nLockTime
        assert_eq!(c.tx.input[0].witness.nth(0).unwrap().len(), 64);
        assert_eq!(c.tx.output.len(), 1);
        assert_eq!(c.tx.output[0].script_pubkey, reveal_output_script());
        assert_eq!(c.tx.output[0].value.to_sat(), 0);
        assert!(c.tx.lock_time.to_consensus_u32() > 0 && c.tx.lock_time.to_consensus_u32() <= h);
        let cm = carrier(&r, h, pubd.commit_txid);
        assert!(cm.envelopes().is_empty());
        println!(
            "payload {n} B: commit {} reveal {} vsize {} fee {} sat, submitted as {}, block {h} positions commit {} reveal {}",
            pubd.commit_txid, pubd.reveal_txid, c.vsize, c.fee_sat, pubd.submitted_as, cm.index_in_block, c.index_in_block
        );
    }
}

#[test]
#[ignore]
fn publish_sequential_mode_and_plan_signature() {
    let r = rpc();
    let p = pattern(700, 9);
    let pubd = publish_with(
        &r,
        &wallet_name(),
        &key(),
        &p,
        1.0,
        1.0,
        SubmitMode::Sequential,
    )
    .expect("publish");
    assert_eq!(pubd.submitted_as, "sequential");
    let (c2, r2) = publish(&r, &wallet_name(), &key(), &pattern(10, 10), 1.5, 1.0)
        .expect("publish (plan signature)");
    let h = mine(&r, 1);
    assert_eq!(carrier(&r, h, pubd.reveal_txid).envelopes(), vec![(0, p)]);
    assert_eq!(carrier(&r, h, r2).envelopes(), vec![(0, pattern(10, 10))]);
    assert!(carrier(&r, h, c2).envelopes().is_empty());
}

#[test]
#[ignore]
fn non_push_opcode_envelope_is_ignored_but_mined() {
    let r = rpc();
    let w = r.wallet(&wallet_name());
    let secp = Secp256k1::new();
    let sk = key();
    let (x, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
    // <key> OP_CHECKSIG OP_0 OP_IF "PBIT" 0x00 <30 B> OP_NOP OP_ENDIF  -- OP_NOP (0x61) is not OP_SUCCESS
    let mut leaf = vec![0x20];
    leaf.extend_from_slice(&x.serialize());
    leaf.push(0xac);
    let mut env = envelope_bytes(&pattern(30, 5));
    let endif = env.pop().unwrap();
    env.push(0x61);
    env.push(endif);
    leaf.extend(env);
    let info = CommitInfo::for_leaf(&secp, x, ScriptBuf::from_bytes(leaf)).unwrap();
    let dest = wallet_script(&w).unwrap();
    let fee = fee_for(reveal_vsize(&[&info], &dest), 2.0);
    let commit = fund_outputs(&w, &[(info.script_pubkey.clone(), 546 + fee)], 2.0).unwrap();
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
        &[(&info, &sk, op, 546 + fee)],
        dest,
        fee,
        anti_fee_sniping_locktime(&r).unwrap(),
    )
    .unwrap();
    submit_pair(&r, &commit, &reveal, SubmitMode::PackageThenSequential).expect("Core accepts it");
    let h = mine(&r, 1);
    let c = carrier(&r, h, reveal.compute_txid());
    assert!(
        c.envelopes().is_empty(),
        "envelope with a non-push opcode must be ignored"
    );
}

#[test]
#[ignore]
fn several_envelopes_order_across_inputs() {
    // input 0: canonical leaf (a); input 1: leaf with two envelopes (not canonical => ignored);
    // input 2: canonical leaf (d). Expected: [(0, a), (2, d)].
    let r = rpc();
    let w = r.wallet(&wallet_name());
    let secp = Secp256k1::new();
    let (a, b, c, d) = (
        pattern(40, 1),
        pattern(600, 2),
        pattern(1, 3),
        pattern(300, 4),
    );
    let raw_leaf = |sk: &SecretKey, ps: &[&[u8]]| {
        let (x, _) = Keypair::from_secret_key(&secp, sk).x_only_public_key();
        let mut leaf = vec![0x20];
        leaf.extend_from_slice(&x.serialize());
        leaf.push(0xac);
        for p in ps {
            leaf.extend(envelope_bytes(p));
        }
        CommitInfo::for_leaf(&secp, x, ScriptBuf::from_bytes(leaf)).unwrap()
    };
    let (k0, k1, k2) = (key(), key(), key());
    let (i0, i1, i2) = (
        raw_leaf(&k0, &[&a]),
        raw_leaf(&k1, &[&b, &c]),
        raw_leaf(&k2, &[&d]),
    );
    let dest = wallet_script(&w).unwrap();
    let fee = fee_for(reveal_vsize(&[&i0, &i1, &i2], &dest), 2.0);
    let commit = fund_outputs(
        &w,
        &[
            (i0.script_pubkey.clone(), 1000 + fee),
            (i1.script_pubkey.clone(), 1000),
            (i2.script_pubkey.clone(), 1000),
        ],
        2.0,
    )
    .unwrap();
    let txid = commit.compute_txid();
    let op = |spk: &ScriptBuf| OutPoint {
        txid,
        vout: commit
            .output
            .iter()
            .position(|o| &o.script_pubkey == spk)
            .unwrap() as u32,
    };
    let reveal = build_signed_reveal(
        &secp,
        &[
            (&i0, &k0, op(&i0.script_pubkey), 1000 + fee),
            (&i1, &k1, op(&i1.script_pubkey), 1000),
            (&i2, &k2, op(&i2.script_pubkey), 1000),
        ],
        dest,
        fee,
        anti_fee_sniping_locktime(&r).unwrap(),
    )
    .unwrap();
    submit_pair(&r, &commit, &reveal, SubmitMode::PackageThenSequential).unwrap();
    let h = mine(&r, 1);
    let got = carrier(&r, h, reveal.compute_txid()).envelopes();
    assert_eq!(got, vec![(0, a), (2, d)]);
}

#[test]
#[ignore]
fn recover_commit_without_reveal() {
    // spec 0.3 §7.2: the commit is cancelled through the key path; the envelope never appears on-chain
    let r = rpc();
    let w = r.wallet(&wallet_name());
    let secp = Secp256k1::new();
    let sk = key();
    let p = pattern(200, 7);
    let (x, _) = Keypair::from_secret_key(&secp, &sk).x_only_public_key();
    let info = CommitInfo::for_payload(&secp, &x, &p).unwrap();
    let commit = fund_outputs(&w, &[(info.script_pubkey.clone(), 20_000)], 2.0).unwrap();
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == info.script_pubkey)
        .unwrap() as u32;
    r.call(
        "sendrawtransaction",
        json!([bitcoin::consensus::encode::serialize_hex(&commit)]),
    )
    .unwrap();
    let h0 = mine(&r, 1);
    let op = OutPoint {
        txid: commit.compute_txid(),
        vout,
    };
    // wrong payload or wrong key: refused before broadcasting
    assert!(recover_commit(&r, &wallet_name(), &sk, &pattern(201, 7), op, 2.0).is_err());
    assert!(recover_commit(&r, &wallet_name(), &key(), &p, op, 2.0).is_err());
    let txid = recover_commit(&r, &wallet_name(), &sk, &p, op, 2.0).expect("cancel");
    let h = mine(&r, 1);
    let c = carrier(&r, h, txid);
    assert_eq!(
        c.tx.input[0].witness.len(),
        1,
        "key-path spend: one signature, no leaf"
    );
    assert!(c.tx.output[0].value.to_sat() >= 19_000);
    assert!(r
        .call("gettxout", json!([op.txid.to_string(), op.vout, true]))
        .unwrap()
        .is_null());
    // the envelope bytes appear in no transaction of the commit block or the cancel block
    let leaf_hex = hex_of(info.leaf.as_bytes());
    for height in [h0, h] {
        for ct in fetch_block(&r, height).unwrap().txs {
            assert!(ct.envelopes().is_empty());
            assert!(!hex_of(&bitcoin::consensus::encode::serialize(&ct.tx)).contains(&leaf_hex));
        }
    }
    println!(
        "cancelled commit {op} with key-path tx {txid}, vsize {}",
        c.vsize
    );
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
#[ignore]
fn fetch_block_coinbase_and_fee_consistency() {
    let r = rpc();
    let h = mine(&r, 1);
    let b = fetch_block(&r, h).unwrap();
    assert_eq!(b.height, h);
    assert_eq!(b.hash, r.block_hash(h).unwrap());
    assert_eq!(b.prev, r.block_hash(h - 1).unwrap());
    assert!(b.txs[0].tx.is_coinbase() && b.txs[0].prevouts.is_empty() && b.txs[0].fee_sat == 0);
    assert!(b.txs[0].envelopes().is_empty());
}

#[test]
#[ignore]
fn mempool_envelopes_reads_unconfirmed_carriers() {
    // F URGENT 29: envelopes still in the mempool, read with the block rule
    let r = rpc();
    mine(&r, 1); // start from an empty mempool
    let w = r.wallet(&wallet_name());
    w.call(
        "sendtoaddress",
        json!([w.call("getnewaddress", json!([])).unwrap(), 0.1]),
    )
    .unwrap(); // an ordinary transaction, skipped
               // commit and reveal both unconfirmed: the reveal's prevout comes from the mempool parent
    let p1 = pattern(300, 11);
    let a = publish_with(
        &r,
        &wallet_name(),
        &key(),
        &p1,
        2.0,
        1.0,
        SubmitMode::Sequential,
    )
    .unwrap();
    // commit confirmed, reveal waiting: the prevout comes from the chain
    let p2 = pattern(40, 12);
    let b = prepare_publish(&r, &wallet_name(), &key(), &p2, 2.0, 1.0).unwrap();
    let commit = b.commit.compute_txid();
    r.call(
        "sendrawtransaction",
        json!([bitcoin::consensus::encode::serialize_hex(&b.commit)]),
    )
    .unwrap();
    let addr = w.call("getnewaddress", json!([])).unwrap();
    r.call("generateblock", json!([addr, [commit.to_string()]]))
        .unwrap();
    r.call(
        "sendrawtransaction",
        json!([bitcoin::consensus::encode::serialize_hex(&b.reveal)]),
    )
    .unwrap();
    let found = mempool_envelopes(&r).unwrap();
    assert!(found.contains(&(a.reveal_txid, 0, p1)), "{found:?}");
    assert!(
        found.contains(&(b.reveal.compute_txid(), 0, p2)),
        "{found:?}"
    );
    assert_eq!(found.len(), 2, "only the two reveals carry envelopes");
    mine(&r, 1);
    assert!(mempool_envelopes(&r).unwrap().is_empty());
}

#[test]
#[ignore]
fn confirmed_coins_only_leaves_the_default_unchanged() {
    let r = rpc();
    let name = format!("confirmed-{}", r.block_count().unwrap());
    r.call("createwallet", json!([name])).unwrap();
    let w = r.wallet(&name);
    let to = wallet_script(&w).unwrap();
    let funding = fund_outputs(&r.wallet(&wallet_name()), &[(to.clone(), 1_000_000)], 2.0).unwrap();
    let hex = bitcoin::consensus::encode::serialize_hex(&funding);
    r.call("sendrawtransaction", json!([hex])).unwrap();
    mine(&r, 1);
    let spend = |coins| fund_outputs_from(&w, &[(to.clone(), 100_000)], 2.0, coins);
    // the only coin is confirmed: both rules pick it
    let first = spend(Coins::Confirmed).unwrap();
    assert_eq!(first.input[0].previous_output.txid, funding.compute_txid());
    let hex = bitcoin::consensus::encode::serialize_hex(&first);
    r.call("sendrawtransaction", json!([hex])).unwrap();
    // only unconfirmed change is left: the default spends it, as before
    let e = spend(Coins::Confirmed).unwrap_err();
    let why = e.downcast_ref::<CannotFund>().expect("typed error");
    println!("no confirmed coin: {}", why.message());
    let chained = spend(Coins::WalletDefault).unwrap();
    assert_eq!(chained.input[0].previous_output.txid, first.compute_txid());
    let same = fund_outputs(&w, &[(to.clone(), 100_000)], 2.0).unwrap();
    assert_eq!(same.input[0].previous_output.txid, first.compute_txid());
    mine(&r, 1);
    spend(Coins::Confirmed).expect("the change is confirmed now");
}
