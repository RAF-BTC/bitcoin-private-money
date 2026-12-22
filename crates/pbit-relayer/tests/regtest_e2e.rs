//! End-to-end on an isolated regtest node, real Halo 2 proofs, real `pbit_ledger::Ledger`:
//! MINT 100 → Alice (self-published); TRANSFER Alice → Bob 37 / Alice 62 / relayer fee 1, handed to
//! the relayer; the same record first carried at 0.5 sat/vB (mined, ignored by V-1); then published
//! by the relayer at 2 sat/vB (applied). Ignored by default:
//! `PBIT_RPC_URL=… PBIT_COOKIE=… PBIT_WALLET=funder cargo test -p pbit-relayer --test regtest_e2e -- --ignored`
//! (defaults: port 18501, node datadir `research/A-core/regtest`, wallet `funder`; `PBIT_DATADIR`
//! overrides the datadir used to restart the node).
use bitcoin::hashes::Hash;
use bitcoin::key::Keypair;
use bitcoin::secp256k1::{Message, Secp256k1, SecretKey};
use bitcoin::OutPoint;
use pbit_btc::publish::{
    anti_fee_sniping_locktime, build_signed_reveal, fee_for, fund_outputs, reveal_vsize,
    submit_pair, wallet_script, SubmitMode,
};
use pbit_btc::{publish_with, CommitInfo, Rpc};
use pbit_circuit::{prove, vk_id, InputWitness, OutputWitness, ProverContext, TransferWitness};
use pbit_core::address::decode_address;
use pbit_core::encryption::{encrypt_outputs, NotePlaintext};
use pbit_core::field::fr_from_u64;
use pbit_core::manifest::{AssetInfo, Manifest, VkEntry, SYSTEM_V0};
use pbit_core::merkle::{MerklePath, DEPTH};
use pbit_core::note::{rcm_from_rseed, rho_out, Address, Note, SpendingKey};
use pbit_core::record::{encode_payload, Kind, Record, EXPIRY_NONE, PROOF_LEN, RECORD_VERSION};
use pbit_core::MAGIC_REGTEST;
use pbit_ledger::{Ledger, Reject};
use pbit_relayer::{
    check_feerate, check_record, FeePolicy, RelayError, RelayerKeys, FINAL_CONFIRMATIONS,
};
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex, OnceLock};

/// One proving context for the whole test binary; the test ledgers verify with it.
fn ctx() -> Arc<ProverContext> {
    static CTX: OnceLock<Arc<ProverContext>> = OnceLock::new();
    CTX.get_or_init(|| Arc::new(ProverContext::new())).clone()
}

/// `rel` under the repository root, independent of the working directory.
fn repo_path(rel: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .join(rel)
}
fn rpc_url() -> String {
    std::env::var("PBIT_RPC_URL").unwrap_or_else(|_| "http://127.0.0.1:18501".into())
}
fn cookie() -> String {
    std::env::var("PBIT_COOKIE").unwrap_or_else(|_| {
        repo_path("research/A-core/regtest/regtest/.cookie")
            .to_string_lossy()
            .into_owned()
    })
}
/// Per-run scratch directory under cargo's integration-test tmpdir (inside the target directory).
fn scratch_dir(name: &str) -> PathBuf {
    Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("{name}-{}", std::process::id()))
}

fn rpc() -> Rpc {
    let r = Rpc::new(&rpc_url(), &PathBuf::from(cookie())).unwrap();
    r.assert_regtest().unwrap();
    r
}
fn wallet() -> String {
    std::env::var("PBIT_WALLET").unwrap_or_else(|_| "funder".into())
}
fn mine(r: &Rpc) {
    let a = r
        .wallet(&wallet())
        .call("getnewaddress", json!([]))
        .unwrap();
    r.call("generatetoaddress", json!([1, a])).unwrap();
}
fn issuer() -> Keypair {
    Keypair::from_secret_key(
        &Secp256k1::new(),
        &SecretKey::from_slice(&[0x42; 32]).unwrap(),
    )
}
fn dummy_path() -> MerklePath {
    MerklePath {
        siblings: [fr_from_u64(0); DEPTH],
        bits: [false; DEPTH],
    }
}

/// Run the relayer binary; returns stdout, panics with stderr on failure unless `expect_fail`.
fn cli(state: &Path, args: &[&str], expect_fail: bool) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_pbit-relayer"))
        .arg("--state")
        .arg(state)
        .args(args)
        .output()
        .unwrap();
    let (so, se) = (
        String::from_utf8_lossy(&out.stdout).to_string(),
        String::from_utf8_lossy(&out.stderr).to_string(),
    );
    assert_eq!(
        out.status.success(),
        !expect_fail,
        "pbit-relayer {args:?}\nstdout: {so}\nstderr: {se}"
    );
    if expect_fail {
        se
    } else {
        so
    }
}

struct Out {
    to: Address,
    v: u64,
    rseed: [u8; 32],
}

/// Regtest manifest for this build's circuit, active from `activation_height`.
fn test_manifest(activation_height: u32) -> Manifest {
    Manifest {
        activation_height,
        anchor_window: 2016,
        asset: AssetInfo {
            decimals: 0,
            issuer_xonly: hex::encode(issuer().x_only_public_key().0.serialize()),
            name: "PBIT-TEST".into(),
            supply_cap: 21_000_000,
        },
        min_carrier_feerate: 1,
        network: "regtest".into(),
        poseidon_params_inscription: format!("{}i0", "01".repeat(32)),
        poseidon_params_sha256: hex::encode(pbit_ledger::poseidon_params_sha256()),
        protocol: "PBIT".into(),
        source_inscription: format!("{}i0", "04".repeat(32)),
        source_sha256: "00".repeat(32),
        spec_inscription: format!("{}i0", "02".repeat(32)),
        spec_sha256: "00".repeat(32),
        version: 0,
        vks: vec![VkEntry {
            index: 0,
            system: SYSTEM_V0.into(),
            vk_sha256: hex::encode(vk_id(ctx().verifier())),
            vk_inscription: format!("{}i0", "03".repeat(32)),
        }],
    }
}

/// Build and prove a record anchored at `anchor` on the ledger's active chain, with real E1 ciphertexts.
#[allow(clippy::too_many_arguments)]
fn make(
    l: &Ledger,
    sk: &SpendingKey,
    kind: Kind,
    v_pub_in: u64,
    anchor: u32,
    inputs: [(Note, Option<MerklePath>); 2],
    outs: [Out; 3],
) -> (Record, [Note; 3]) {
    let fvk = sk.fvk();
    let nf = [
        inputs[0].0.nullifier(&fvk.nk),
        inputs[1].0.nullifier(&fvk.nk),
    ];
    let asset = l.asset();
    let notes: [Note; 3] = std::array::from_fn(|j| Note {
        owner: outs[j].to.a_pk,
        v: outs[j].v,
        asset,
        rho: rho_out(&nf[0], &nf[1], j as u8),
        rcm: rcm_from_rseed(&outs[j].rseed),
    });
    let pts: [NotePlaintext; 3] = std::array::from_fn(|j| NotePlaintext {
        v: outs[j].v,
        rseed: outs[j].rseed,
        asset,
    });
    let esk = SecretKey::new(&mut bitcoin::secp256k1::rand::thread_rng());
    let (epk, ct) = encrypt_outputs(
        &esk,
        &[outs[0].to.pk_enc, outs[1].to.pk_enc, outs[2].to.pk_enc],
        &pts,
    );
    let mut r = Record {
        record_version: RECORD_VERSION,
        kind,
        vk_index: 0,
        anchor_height: anchor,
        expiry_height: EXPIRY_NONE,
        nf,
        cm: std::array::from_fn(|j| notes[j].cm()),
        epk,
        ct,
        proof: [0; PROOF_LEN],
        v_pub_in,
        v_pub_out: 0,
        issuer_sig: if kind == Kind::Mint {
            Some([0; 64])
        } else {
            None
        },
        dest: vec![],
        memo: vec![],
    };
    let (root, hash) = l.root_at(anchor).expect("anchor on the ledger chain");
    let public = r.public_inputs(
        root,
        asset,
        r.ext_hash(
            &MAGIC_REGTEST,
            &vk_id(ctx().verifier()),
            &hash.to_byte_array(),
        ),
    );
    let w = TransferWitness {
        ask: sk.ask,
        nsk: sk.nsk,
        asset,
        inputs: [0, 1].map(|i| InputWitness {
            v: inputs[i].0.v,
            rho: inputs[i].0.rho,
            rcm: inputs[i].0.rcm,
            path: inputs[i].1.clone().unwrap_or_else(dummy_path),
        }),
        outputs: std::array::from_fn(|j| OutputWitness {
            owner: outs[j].to.a_pk,
            v: outs[j].v,
            rcm: rcm_from_rseed(&outs[j].rseed),
        }),
    };
    r.proof = prove(&ctx(), &public, &w).expect("valid witness");
    if kind == Kind::Mint {
        let sig = Secp256k1::new()
            .sign_schnorr_no_aux_rand(&Message::from_digest(r.mint_sighash()), &issuer());
        r.issuer_sig = Some(*sig.as_ref());
    }
    (r, notes)
}

#[test]
#[ignore]
fn mint_then_relayed_transfer_with_fee_floor() {
    let r = rpc();
    let tip0 = r.block_count().unwrap();
    let m = test_manifest(tip0 + 1);
    let mut l = Ledger::try_new(m.clone(), [7u8; 36], ctx()).unwrap();
    l.sync(&r).unwrap();
    assert_eq!(l.tip().unwrap().0, tip0);

    let alice = SpendingKey::from_seed64(&[1; 64]);
    let bob = SpendingKey::from_seed64(&[2; 64]);
    let carol = SpendingKey::from_seed64(&[3; 64]);
    let relayer = RelayerKeys::from_seed64([9; 64]);
    let a_pk = alice.fvk().a_pk();
    let asset = l.asset();
    let dummy = |k: u64| Note {
        owner: a_pk,
        v: 0,
        asset,
        rho: fr_from_u64(9000 + k),
        rcm: fr_from_u64(9100 + k),
    };

    // 1. MINT 100 to Alice, self-published with an Alice commit key
    let (mint, mint_notes) = make(
        &l,
        &alice,
        Kind::Mint,
        100,
        tip0,
        [(dummy(0), None), (dummy(1), None)],
        [
            Out {
                to: alice.address(),
                v: 100,
                rseed: [10; 32],
            },
            Out {
                to: alice.address(),
                v: 0,
                rseed: [11; 32],
            },
            Out {
                to: alice.address(),
                v: 0,
                rseed: [12; 32],
            },
        ],
    );
    let mint_payload = encode_payload(&[mint.encode()]);
    let ck = pbit_core::note::commit_key_for_payload(&[1; 64], &mint_payload);
    publish_with(
        &r,
        &wallet(),
        &ck,
        &mint_payload,
        2.0,
        m.min_carrier_feerate as f64,
        SubmitMode::PackageThenSequential,
    )
    .unwrap();
    mine(&r);
    let rep = l.sync(&r).unwrap();
    assert_eq!(
        rep.blocks.last().unwrap().accepted.len(),
        1,
        "{:?}",
        rep.blocks
    );
    assert_eq!(l.minted(), 100);
    let h1 = l.tip().unwrap().0;
    let pos = l.records_since(h1).next().unwrap().cm_positions[0];

    // CLI relayer: init from the manifest (its ledger syncs from activation and sees the MINT)
    let dir = scratch_dir("A-core-relayer-e2e");
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    std::fs::write(dir.join("manifest.json"), m.canonical_json()).unwrap();
    let cookie = cookie();
    let url = rpc_url();
    let msha = {
        use bitcoin::hashes::{sha256, Hash as _};
        sha256::Hash::hash(m.canonical_json().as_bytes()).to_string()
    };
    let init_args = |sha: &str| -> Vec<String> {
        [
            "init",
            "--rpc-url",
            &url,
            "--cookie",
            &cookie,
            "--wallet",
            &wallet(),
            "--manifest",
            dir.join("manifest.json").to_str().unwrap(),
            "--manifest-id",
            &"07".repeat(36),
            "--manifest-sha256",
            sha,
            "--min-fee",
            "1",
        ]
        .iter()
        .map(|s| s.to_string())
        .collect()
    };
    let bad: Vec<String> = init_args(&"00".repeat(32));
    let e = cli(
        &state,
        &bad.iter().map(String::as_str).collect::<Vec<_>>(),
        true,
    );
    assert!(e.contains("does not match --manifest-sha256"), "{e}");
    let good: Vec<String> = init_args(&msha);
    let init = cli(
        &state,
        &good.iter().map(String::as_str).collect::<Vec<_>>(),
        false,
    );
    let init_json: serde_json::Value = serde_json::from_str(init.trim()).unwrap();
    let words = init_json["backup_words"].as_str().unwrap().to_string();
    let birth = init_json["birth_height"].as_u64().unwrap();
    assert_eq!(words.split(' ').count(), 12);
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(state.join("mnemonic.txt"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
        assert_eq!(
            std::fs::metadata(&state).unwrap().permissions().mode() & 0o777,
            0o700
        );
    }
    let cli_addr = decode_address(cli(&state, &["address"], false).trim()).unwrap();
    println!(
        "relayer init: address {} birth {birth} (words not logged)",
        init_json["address"]
    );

    // 2. TRANSFER Alice → Bob 37, Alice 62, relayer 1 (fee note to the CLI relayer), anchored at h1
    let spend = [
        (mint_notes[0].clone(), Some(l.tree().path(pos).unwrap())),
        (dummy(2), None),
    ];
    let (t, t_notes) = make(
        &l,
        &alice,
        Kind::Transfer,
        0,
        h1,
        spend,
        [
            Out {
                to: bob.address(),
                v: 37,
                rseed: [20; 32],
            },
            Out {
                to: alice.address(),
                v: 62,
                rseed: [21; 32],
            },
            Out {
                to: cli_addr.clone(),
                v: 1,
                rseed: [22; 32],
            },
        ],
    );
    let prover = ctx();
    let verifier = prover.verifier();
    // a relayer with another key cannot read the fee note of this record
    let policy = FeePolicy {
        min_fee: 1,
        accept_unpaid: false,
    };
    assert_eq!(
        check_record(&l, verifier, &relayer, policy, &t.encode()).unwrap_err(),
        RelayError::FeeNoteUnreadable
    );
    // with the unpaid fallback on (spec §10) it accepts the record as unpaid work, after the real
    // precheck and proof check
    let fallback = FeePolicy {
        min_fee: 1,
        accept_unpaid: true,
    };
    let c = check_record(&l, verifier, &relayer, fallback, &t.encode()).unwrap();
    assert!(c.unpaid() && c.fee() == 0);
    // the same payment with the fee paid to Carol is refused too (real ledger path)
    let spend2 = [
        (mint_notes[0].clone(), Some(l.tree().path(pos).unwrap())),
        (dummy(2), None),
    ];
    let (t2, _) = make(
        &l,
        &alice,
        Kind::Transfer,
        0,
        h1,
        spend2,
        [
            Out {
                to: bob.address(),
                v: 37,
                rseed: [23; 32],
            },
            Out {
                to: alice.address(),
                v: 62,
                rseed: [24; 32],
            },
            Out {
                to: carol.address(),
                v: 1,
                rseed: [25; 32],
            },
        ],
    );
    assert_eq!(
        check_record(&l, verifier, &relayer, policy, &t2.encode()).unwrap_err(),
        RelayError::FeeNoteUnreadable
    );

    // 3. feerate floor: the relayer refuses 0.5 sat/vB ...
    assert!(check_feerate(0.5, m.min_carrier_feerate).is_err());
    let payload = encode_payload(&[t.encode()]);
    assert!(publish_with(
        &r,
        &wallet(),
        &relayer.commit_key(&payload),
        &payload,
        0.5,
        m.min_carrier_feerate as f64,
        SubmitMode::Sequential
    )
    .is_err());
    // ... because such a carrier is relayed and mined by Core v32.1 but ignored by V-1 (built here by hand)
    let secp = Secp256k1::new();
    let k = relayer.commit_key(&payload);
    let (x, _) = k.x_only_public_key(&secp);
    let info = CommitInfo::for_payload(&secp, &x, &payload).unwrap();
    let w = r.wallet(&wallet());
    let dest = wallet_script(&w).unwrap();
    let fee = fee_for(reveal_vsize(&[&info], &dest), 0.5);
    let commit = fund_outputs(&w, &[(info.script_pubkey.clone(), 546 + fee)], 2.0).unwrap();
    let vout = commit
        .output
        .iter()
        .position(|o| o.script_pubkey == info.script_pubkey)
        .unwrap() as u32;
    let reveal = build_signed_reveal(
        &secp,
        &[(
            &info,
            &k,
            OutPoint {
                txid: commit.compute_txid(),
                vout,
            },
            546 + fee,
        )],
        dest,
        fee,
        anti_fee_sniping_locktime(&r).unwrap(),
    )
    .unwrap();
    submit_pair(&r, &commit, &reveal, SubmitMode::Sequential)
        .expect("Core v32.1 accepts 0.5 sat/vB");
    mine(&r);
    let rep = l.sync(&r).unwrap();
    let last = rep.blocks.last().unwrap();
    assert!(last.accepted.is_empty());
    assert!(
        last.rejected
            .iter()
            .any(|(id, why)| id.txid == reveal.compute_txid() && *why == Reject::FeeFloor),
        "{last:?}"
    );
    assert!(
        !l.is_spent(&t.nf[0]),
        "a record under the fee floor must not change the state"
    );

    // 4. CLI: refuses a feerate under the floor; accepts the record; publishes at 2 sat/vB: applied
    let rec_file = dir.join("t.hex");
    std::fs::write(&rec_file, hex::encode(t.encode())).unwrap();
    let e = cli(
        &state,
        &["publish", "--max-batch", "4", "--feerate", "0.5"],
        true,
    );
    assert!(e.contains("min_carrier_feerate"), "{e}");
    let sub = cli(&state, &["submit", rec_file.to_str().unwrap()], false);
    assert!(sub.contains("\"fee\":1"), "{sub}");
    let e = cli(&state, &["submit", rec_file.to_str().unwrap()], true);
    assert!(e.contains("DuplicateNullifier"), "{e}");
    let e = cli(
        &state,
        &["submit", dir.join("manifest.json").to_str().unwrap()],
        true,
    );
    assert!(e.contains("record refused"), "{e}");
    // the anchor (h1) is 2 blocks deep: the record waits until it reaches 6 (spec 0.8 §10, R-1)
    let out: serde_json::Value = serde_json::from_str(
        cli(
            &state,
            &["publish", "--max-batch", "4", "--feerate", "2"],
            false,
        )
        .trim(),
    )
    .unwrap();
    assert_eq!(out["published"], 0);
    assert_eq!(out["left_in_queue"], 1);
    for _ in 0..4 {
        mine(&r);
    }
    let out: serde_json::Value = serde_json::from_str(
        cli(
            &state,
            &["publish", "--max-batch", "4", "--feerate", "2"],
            false,
        )
        .trim(),
    )
    .unwrap();
    assert_eq!(out["published"], 1);
    let out = out["envelopes"][0].clone();
    // R-2: while the reveal is in the mempool the same record is refused
    let e = cli(&state, &["submit", rec_file.to_str().unwrap()], true);
    assert!(e.contains("AlreadyPublished"), "{e}");
    mine(&r);
    let rep = l.sync(&r).unwrap();
    let last = rep.blocks.last().unwrap();
    assert_eq!(last.accepted.len(), 1, "{last:?}");
    assert_eq!(
        last.accepted[0].txid.to_string(),
        out["reveal"].as_str().unwrap()
    );
    assert!(l.is_spent(&t.nf[0]));
    let applied = l.records_since(l.tip().unwrap().0).next().unwrap();
    assert_eq!(applied.record.cm[2], t_notes[2].cm());
    let status: serde_json::Value =
        serde_json::from_str(cli(&state, &["status"], false).trim()).unwrap();
    assert_eq!(status["queue"], 0);
    assert_eq!(
        status["digest"].as_str().unwrap(),
        hex::encode(l.state_digest()),
        "relayer ledger and test ledger agree"
    );
    let p = out;
    println!("MINT block {h1}; under-floor carrier {} ignored; relayed reveal {} applied (vsize {}, fee {} sat); digest {}",
        reveal.compute_txid(), p["reveal"], p["reveal_vsize"], p["fee_sat"], hex::encode(l.state_digest()));

    // 5. the relayer's collected fee is spendable by C's wallet restored from the relayer's words
    // C's wallet binary from the same target directory and profile as the relayer binary
    let pbit = Path::new(env!("CARGO_BIN_EXE_pbit-relayer")).with_file_name("pbit");
    assert!(
        pbit.exists(),
        "build the wallet first, with the same target directory: cargo build -p pbit-wallet"
    );
    std::fs::write(dir.join("deployment.json"), json!({"network": "regtest", "manifest_path": "manifest.json", "manifest_id": "07".repeat(36),
        "manifest_sha256": msha, "rpc_url": url, "cookie_file": cookie, "core_wallet": wallet(), "feerate_sat_vb": 2.0}).to_string()).unwrap();
    for _ in 0..6 {
        mine(&r); // spendable needs the anchor depth of spec §10 (6 confirmations in DRAFT 0.8)
    }
    let home = dir.join("pbit-home");
    let run = |args: &[&str]| {
        let o = Command::new(&pbit)
            .arg("--home")
            .arg(&home)
            .args(args)
            .output()
            .unwrap();
        assert!(
            o.status.success(),
            "pbit {:?}: {}",
            args.first(),
            String::from_utf8_lossy(&o.stderr)
        );
        String::from_utf8_lossy(&o.stdout).to_string()
    };
    run(&[
        "restore",
        "--words",
        &words,
        "--birth",
        &birth.to_string(),
        "--deployment",
        dir.join("deployment.json").to_str().unwrap(),
    ]);
    let synced = run(&["sync"]);
    assert!(synced.contains("Balance: 1 spendable"), "{synced}");
    assert_eq!(
        run(&["address"]).trim(),
        cli(&state, &["address"], false).trim(),
        "same words, same address"
    );
    println!(
        "pbit restored from the relayer words: {}",
        synced
            .lines()
            .find(|l| l.starts_with("Balance"))
            .unwrap_or("")
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Authentication path of leaf `pos` against `root(h)` (tree truncated to the leaves of block h).
fn path_at(l: &Ledger, pos: u64, h: u32) -> MerklePath {
    let n = l
        .records_since(0)
        .take_while(|a| a.height <= h)
        .map(|a| a.cm_positions[2] + 1)
        .max()
        .unwrap_or(0);
    let mut t = l.tree().clone();
    t.truncate(n);
    assert_eq!(t.root(), l.root_at(h).unwrap().0);
    t.path(pos).unwrap()
}

/// A new wallet with `coins` confirmed coins of 5 BTC.
fn funded_wallet(r: &Rpc, name: &str, coins: usize) -> String {
    let name = format!("{name}_{}", std::process::id());
    r.call("createwallet", json!([name])).unwrap();
    for _ in 0..coins {
        let to = r.wallet(&name).call("getnewaddress", json!([])).unwrap();
        r.wallet(&wallet())
            .call("sendtoaddress", json!([to, 5.0]))
            .unwrap();
    }
    mine(r);
    name
}

/// Restart our regtest node without its saved mempool (simulates a reveal lost after the commit).
fn restart_node_without_mempool() -> Rpc {
    let datadir = std::env::var("PBIT_DATADIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| repo_path("research/A-core/regtest"));
    rpc().call("stop", json!([])).unwrap();
    // `-daemonwait` exits with an error while the stopping node still holds the datadir lock
    let started = (0..60).any(|_| {
        std::thread::sleep(std::time::Duration::from_millis(500));
        Command::new("bitcoind")
            .arg(format!("-datadir={}", datadir.display()))
            .args([
                "-listen=0",
                "-connect=0",
                "-dnsseed=0",
                "-persistmempool=0",
                "-daemonwait",
            ])
            .stderr(std::process::Stdio::null())
            .status()
            .unwrap()
            .success()
    });
    assert!(started, "node did not start again");
    for _ in 0..60 {
        std::thread::sleep(std::time::Duration::from_millis(500));
        if let Ok(r) = std::panic::catch_unwind(rpc) {
            if r.block_count().is_ok() {
                let _ = r.call("loadwallet", json!([wallet()]));
                return r;
            }
        }
    }
    panic!("node did not restart");
}

/// R-1 regression: a record anchored on a shallow block never shares an envelope, so a reorg of
/// its anchor voids only that record. R-2: the same record is not republished while its reveal is
/// in the mempool. R-5: a commit whose reveal was lost is cancelled from the saved pending entry,
/// without publishing the envelope.
#[test]
#[ignore]
fn shallow_anchor_reorg_pending_and_recover() {
    let mut r = rpc();
    // a wallet funded by ordinary (non-coinbase) outputs, confirmed before the scenario: a 1-block
    // reorg would otherwise drop from the mempool the transactions that spend just-matured coinbases.
    // Several coins, because the relayer funds each envelope from a confirmed one
    let tw = funded_wallet(&r, "a_e2e", 4);
    let tip0 = r.block_count().unwrap();
    let m = test_manifest(tip0 + 1);
    let mut l = Ledger::try_new(m.clone(), [8u8; 36], ctx()).unwrap();
    l.sync(&r).unwrap();
    let dir = scratch_dir("A-core-relayer-e2e2");
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    std::fs::write(dir.join("manifest.json"), m.canonical_json()).unwrap();
    let cookie = cookie();
    let url = rpc_url();
    let msha = {
        use bitcoin::hashes::{sha256, Hash as _};
        sha256::Hash::hash(m.canonical_json().as_bytes()).to_string()
    };
    cli(
        &state,
        &[
            "init",
            "--rpc-url",
            &url,
            "--cookie",
            &cookie,
            "--wallet",
            &tw,
            "--manifest",
            dir.join("manifest.json").to_str().unwrap(),
            "--manifest-id",
            &"08".repeat(36),
            "--manifest-sha256",
            &msha,
            "--min-fee",
            "1",
        ],
        false,
    );
    let fee_to = decode_address(cli(&state, &["address"], false).trim()).unwrap();
    let alice = SpendingKey::from_seed64(&[4; 64]);
    let bob = SpendingKey::from_seed64(&[5; 64]);
    let asset = l.asset();
    let dummy = |owner: &SpendingKey, k: u64| Note {
        owner: owner.fvk().a_pk(),
        v: 0,
        asset,
        rho: fr_from_u64(7000 + k),
        rcm: fr_from_u64(7100 + k),
    };
    let self_publish = |r: &Rpc, rec: &Record| {
        let payload = encode_payload(&[rec.encode()]);
        publish_with(
            r,
            &tw,
            &pbit_core::note::commit_key_for_payload(&[4; 64], &payload),
            &payload,
            2.0,
            1.0,
            SubmitMode::PackageThenSequential,
        )
        .unwrap();
    };
    let write = |name: &str, rec: &Record| {
        let p = dir.join(name);
        std::fs::write(&p, hex::encode(rec.encode())).unwrap();
        p
    };

    // MINT A (Alice) and 6 more blocks: deep anchor hA
    let (mint_a, notes_a) = make(
        &l,
        &alice,
        Kind::Mint,
        100,
        tip0,
        [(dummy(&alice, 0), None), (dummy(&alice, 1), None)],
        [
            Out {
                to: alice.address(),
                v: 100,
                rseed: [40; 32],
            },
            Out {
                to: alice.address(),
                v: 0,
                rseed: [41; 32],
            },
            Out {
                to: alice.address(),
                v: 0,
                rseed: [42; 32],
            },
        ],
    );
    self_publish(&r, &mint_a);
    mine(&r);
    l.sync(&r).unwrap();
    let h_a = l.tip().unwrap().0;
    let pos_a = l.records_since(h_a).next().unwrap().cm_positions[0];
    for _ in 0..6 {
        mine(&r);
    }
    // MINT B (Bob) mined at block x; then one more block hB = x + 1, which will be M's (shallow) anchor
    l.sync(&r).unwrap();
    let (mint_b, notes_b) = make(
        &l,
        &alice,
        Kind::Mint,
        100,
        l.tip().unwrap().0,
        [(dummy(&alice, 2), None), (dummy(&alice, 3), None)],
        [
            Out {
                to: bob.address(),
                v: 100,
                rseed: [43; 32],
            },
            Out {
                to: bob.address(),
                v: 0,
                rseed: [44; 32],
            },
            Out {
                to: bob.address(),
                v: 0,
                rseed: [45; 32],
            },
        ],
    );
    self_publish(&r, &mint_b);
    mine(&r);
    l.sync(&r).unwrap();
    let x = l.tip().unwrap().0;
    let pos_b = l.records_since(x).next().unwrap().cm_positions[0];
    mine(&r);
    l.sync(&r).unwrap();
    let h_b = l.tip().unwrap().0;

    // H: Alice → Bob, anchored at hA (deep); M: Bob → Alice, anchored at hB (1 confirmation)
    let (h_rec, _) = make(
        &l,
        &alice,
        Kind::Transfer,
        0,
        h_a,
        [
            (notes_a[0].clone(), Some(path_at(&l, pos_a, h_a))),
            (dummy(&alice, 4), None),
        ],
        [
            Out {
                to: bob.address(),
                v: 37,
                rseed: [50; 32],
            },
            Out {
                to: alice.address(),
                v: 62,
                rseed: [51; 32],
            },
            Out {
                to: fee_to.clone(),
                v: 1,
                rseed: [52; 32],
            },
        ],
    );
    let (m_rec, _) = make(
        &l,
        &bob,
        Kind::Transfer,
        0,
        h_b,
        [
            (notes_b[0].clone(), Some(path_at(&l, pos_b, h_b))),
            (dummy(&bob, 5), None),
        ],
        [
            Out {
                to: alice.address(),
                v: 10,
                rseed: [53; 32],
            },
            Out {
                to: bob.address(),
                v: 89,
                rseed: [54; 32],
            },
            Out {
                to: fee_to.clone(),
                v: 1,
                rseed: [55; 32],
            },
        ],
    );
    let (h_file, m_file) = (write("h.hex", &h_rec), write("m.hex", &m_rec));
    assert!(cli(&state, &["submit", h_file.to_str().unwrap()], false).contains("shared envelope"));
    assert!(cli(&state, &["submit", m_file.to_str().unwrap()], false).contains("waits"));
    let out: serde_json::Value =
        serde_json::from_str(cli(&state, &["publish", "--max-batch", "8"], false).trim()).unwrap();
    assert_eq!(
        (out["published"].as_u64(), out["left_in_queue"].as_u64()),
        (Some(1), Some(1)),
        "{out}"
    );
    let h_reveal = out["envelopes"][0]["reveal"].as_str().unwrap().to_string();
    // R-2
    assert!(cli(&state, &["submit", h_file.to_str().unwrap()], true).contains("AlreadyPublished"));
    let out: serde_json::Value = serde_json::from_str(
        cli(
            &state,
            &["publish", "--max-batch", "8", "--shallow-alone"],
            false,
        )
        .trim(),
    )
    .unwrap();
    assert_eq!(
        out["envelopes"].as_array().unwrap().len(),
        1,
        "only M, alone: {out}"
    );
    let m_reveal = out["envelopes"][0]["reveal"].as_str().unwrap().to_string();
    assert_ne!(h_reveal, m_reveal);

    // reorg of hB (M's anchor) before H and M are mined: replace hB by an empty block
    let hb_hash = r.block_hash(h_b).unwrap();
    r.call("invalidateblock", json!([hb_hash.to_string()]))
        .unwrap();
    let addr = r
        .wallet(&wallet())
        .call("getnewaddress", json!([]))
        .unwrap();
    r.call("generateblock", json!([addr, []])).unwrap();
    // the reorg made the anti-fee-sniping nLockTime of the pending txs non-final, so Core evicted
    // them; `publish` re-sends the pending batches
    let out: serde_json::Value =
        serde_json::from_str(cli(&state, &["publish", "--max-batch", "8"], false).trim()).unwrap();
    println!(
        "after the reorg the relayer re-sent: {}",
        out["rebroadcast"]
    );
    for t in [&h_reveal, &m_reveal] {
        assert!(
            r.call("getmempoolentry", json!([t])).is_ok(),
            "reveal {t} in the mempool again"
        );
    }
    mine(&r);
    let rep = l.sync(&r).unwrap();
    assert!(rep.rolled_back >= 1, "{rep:?}");
    let all: Vec<_> = rep
        .blocks
        .iter()
        .flat_map(|b| b.accepted.iter().map(|id| id.txid.to_string()))
        .collect();
    let rej: Vec<_> = rep
        .blocks
        .iter()
        .flat_map(|b| {
            b.rejected
                .iter()
                .map(|(id, why)| (id.txid.to_string(), why.clone()))
        })
        .collect();
    assert!(
        all.contains(&h_reveal),
        "H survives the reorg of M's anchor: {rep:?}"
    );
    assert!(
        rej.contains(&(m_reveal.clone(), Reject::BatchProof)),
        "M alone is void: {rej:?}"
    );
    assert!(l.is_spent(&h_rec.nf[0]) && !l.is_spent(&m_rec.nf[0]));
    println!("reorg of block {h_b}: H ({h_reveal}) applied, M ({m_reveal}) void alone");

    // R-5: new record M2 (Bob, anchored at x); its commit confirms, its reveal is lost
    let (m2, _) = make(
        &l,
        &bob,
        Kind::Transfer,
        0,
        x,
        [
            (notes_b[0].clone(), Some(path_at(&l, pos_b, x))),
            (dummy(&bob, 6), None),
        ],
        [
            Out {
                to: alice.address(),
                v: 10,
                rseed: [56; 32],
            },
            Out {
                to: bob.address(),
                v: 89,
                rseed: [57; 32],
            },
            Out {
                to: fee_to.clone(),
                v: 1,
                rseed: [58; 32],
            },
        ],
    );
    let m2_file = write("m2.hex", &m2);
    cli(&state, &["submit", m2_file.to_str().unwrap()], false);
    let out: serde_json::Value = serde_json::from_str(
        cli(
            &state,
            &["publish", "--max-batch", "8", "--shallow-alone"],
            false,
        )
        .trim(),
    )
    .unwrap();
    let commit_txid = out["envelopes"][0]["commit"].as_str().unwrap().to_string();
    let pending: serde_json::Value = serde_json::from_slice(
        &std::fs::read(state.join(format!("pending/{commit_txid}.json"))).unwrap(),
    )
    .unwrap();
    let vout = pending["commit_vout"].as_u64().unwrap();
    let e = cli(
        &state,
        &["recover", "--commit", &format!("{commit_txid}:{vout}")],
        true,
    );
    assert!(e.contains("in the mempool"), "{e}");
    r.call("generateblock", json!([addr, [commit_txid.clone()]]))
        .unwrap(); // commit only
    r = restart_node_without_mempool(); // the reveal is gone
    let _ = r.call("loadwallet", json!([tw]));
    let st: serde_json::Value =
        serde_json::from_str(cli(&state, &["status"], false).trim()).unwrap();
    assert_eq!(
        st["pending_batches"], 3,
        "M2, and H and M until they are final"
    );
    let rec: serde_json::Value = serde_json::from_str(
        cli(
            &state,
            &["recover", "--commit", &format!("{commit_txid}:{vout}")],
            false,
        )
        .trim(),
    )
    .unwrap();
    let cancel = rec["txid"].as_str().unwrap().to_string();
    mine(&r);
    let rep = l.sync(&r).unwrap();
    assert!(
        rep.blocks
            .iter()
            .all(|b| b.accepted.is_empty() && b.rejected.is_empty()),
        "no envelope published: {rep:?}"
    );
    assert!(!l.is_spent(&m2.nf[0]));
    assert!(r
        .call("gettxout", json!([commit_txid, vout, true]))
        .unwrap()
        .is_null());
    let ct = r.call("getrawtransaction", json!([cancel, true])).unwrap();
    assert_eq!(
        ct["vin"][0]["txinwitness"].as_array().unwrap().len(),
        1,
        "key-path cancellation"
    );
    let st: serde_json::Value =
        serde_json::from_str(cli(&state, &["status"], false).trim()).unwrap();
    assert_eq!(st["pending_batches"], 2, "M2 is gone: {st}");
    assert_eq!(
        st["digest"].as_str().unwrap(),
        hex::encode(l.state_digest())
    );
    println!("commit {commit_txid}:{vout} cancelled by {cancel} without publishing M2");
    // R-4: an unreadable ledger state (e.g. an older format) is rebuilt from the chain
    std::fs::write(
        state.join("ledger.json"),
        r#"{"format":"pbit-ledger-state-old"}"#,
    )
    .unwrap();
    let st: serde_json::Value =
        serde_json::from_str(cli(&state, &["status"], false).trim()).unwrap();
    assert_eq!(
        st["digest"].as_str().unwrap(),
        hex::encode(l.state_digest()),
        "rebuilt state agrees"
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// Unpaid budget (spec DRAFT 0.11 §10, F URGENT 25) on the CLI relayer with `--accept-unpaid`: one
/// unpaid record per block, a daily sat cap, a queue cap, and a shallow unpaid record that does not
/// travel alone even with `--shallow-alone`. The fee notes go to Carol, so the relayer cannot read
/// them. Then F URGENT 29: a queued record that its owner publishes first is not published again.
#[test]
#[ignore]
fn unpaid_budget_per_block_per_day_and_never_alone() {
    let r = rpc();
    let tip0 = r.block_count().unwrap();
    let m = test_manifest(tip0 + 1);
    let mut l = Ledger::try_new(m.clone(), [9u8; 36], ctx()).unwrap();
    l.sync(&r).unwrap();
    let dir = scratch_dir("A-core-relayer-e2e3");
    std::fs::create_dir_all(&dir).unwrap();
    let state = dir.join("state");
    std::fs::write(dir.join("manifest.json"), m.canonical_json()).unwrap();
    let msha = {
        use bitcoin::hashes::{sha256, Hash as _};
        sha256::Hash::hash(m.canonical_json().as_bytes()).to_string()
    };
    let day_cap = 7_500u64;
    let init = cli(
        &state,
        &[
            "init",
            "--rpc-url",
            &rpc_url(),
            "--cookie",
            &cookie(),
            "--wallet",
            &wallet(),
            "--manifest",
            dir.join("manifest.json").to_str().unwrap(),
            "--manifest-id",
            &"09".repeat(36),
            "--manifest-sha256",
            &msha,
            "--min-fee",
            "1",
            "--accept-unpaid",
            "--unpaid-max-per-block",
            "1",
            "--unpaid-max-sat-per-day",
            &day_cap.to_string(),
            "--unpaid-max-queued",
            "4",
        ],
        false,
    );
    assert!(init.contains("\"max_sat_per_day\":7500"), "{init}");
    let alice = SpendingKey::from_seed64(&[6; 64]);
    let bob = SpendingKey::from_seed64(&[7; 64]);
    let carol = SpendingKey::from_seed64(&[8; 64]);
    let asset = l.asset();
    let dummy = |k: u64| Note {
        owner: alice.fvk().a_pk(),
        v: 0,
        asset,
        rho: fr_from_u64(8000 + k),
        rcm: fr_from_u64(8100 + k),
    };
    // a MINT of three 30-unit notes to Alice, self-published and mined
    let mint = |l: &mut Ledger, k: u64, seed: u8| {
        let (rec, notes) = make(
            l,
            &alice,
            Kind::Mint,
            90,
            l.tip().unwrap().0,
            [(dummy(2 * k), None), (dummy(2 * k + 1), None)],
            std::array::from_fn(|j| Out {
                to: alice.address(),
                v: 30,
                rseed: [seed + j as u8; 32],
            }),
        );
        let payload = encode_payload(&[rec.encode()]);
        publish_with(
            &r,
            &wallet(),
            &pbit_core::note::commit_key_for_payload(&[6; 64], &payload),
            &payload,
            2.0,
            1.0,
            SubmitMode::PackageThenSequential,
        )
        .unwrap();
        mine(&r);
        l.sync(&r).unwrap();
        let h = l.tip().unwrap().0;
        let pos = l.records_since(h).next().unwrap().cm_positions;
        (notes, pos, h)
    };
    let (notes_a, pos_a, h_a) = mint(&mut l, 0, 60);
    for _ in 0..6 {
        mine(&r);
    }
    l.sync(&r).unwrap();
    let (notes_b, pos_b, h_b) = mint(&mut l, 1, 70);
    // Alice → Bob 10, Alice 19, fee 1 to Carol
    let transfer = |note: &Note, pos: u64, anchor: u32, k: u64| {
        make(
            &l,
            &alice,
            Kind::Transfer,
            0,
            anchor,
            [
                (note.clone(), Some(path_at(&l, pos, anchor))),
                (dummy(10 + k), None),
            ],
            [
                Out {
                    to: bob.address(),
                    v: 10,
                    rseed: [80 + k as u8; 32],
                },
                Out {
                    to: alice.address(),
                    v: 19,
                    rseed: [90 + k as u8; 32],
                },
                Out {
                    to: carol.address(),
                    v: 1,
                    rseed: [100 + k as u8; 32],
                },
            ],
        )
        .0
    };
    let u: Vec<Record> = (0..3)
        .map(|j| transfer(&notes_a[j], pos_a[j], h_a, j as u64))
        .collect();
    let shallow = transfer(&notes_b[0], pos_b[0], h_b, 3);
    let extra = transfer(&notes_b[1], pos_b[1], h_b, 4);
    let submit = |name: &str, rec: &Record, fail: bool| {
        let p = dir.join(name);
        std::fs::write(&p, hex::encode(rec.encode())).unwrap();
        cli(&state, &["submit", p.to_str().unwrap()], fail)
    };
    for (j, rec) in u.iter().enumerate() {
        assert!(submit(&format!("u{j}.hex"), rec, false).contains("\"unpaid\":true"));
    }
    assert!(submit("s.hex", &shallow, false).contains("unpaid records never travel alone"));
    assert!(submit("x.hex", &extra, true).contains("UnpaidQueueFull"));

    let publish = || -> serde_json::Value {
        serde_json::from_str(
            cli(
                &state,
                &["publish", "--max-batch", "8", "--shallow-alone"],
                false,
            )
            .trim(),
        )
        .unwrap()
    };
    // block 1: one unpaid record; the shallow one does not go alone
    let out = publish();
    assert_eq!(out["published"], 1, "{out}");
    assert_eq!(out["envelopes"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!(out["envelopes"][0]["unpaid"], 1, "{out}");
    let cost = out["envelopes"][0]["unpaid_sat"].as_u64().unwrap();
    assert!(
        2 * cost <= day_cap && 3 * cost > day_cap,
        "the scenario needs 2 records under the daily cap and 3 over it: {cost}"
    );
    // same block: the per-block budget is spent
    let out = publish();
    assert_eq!(out["published"], 0, "{out}");
    assert_eq!(out["unpaid_allowance"]["records"], 0, "{out}");
    // block 2: the second unpaid record
    mine(&r);
    let out = publish();
    assert_eq!(out["published"], 1, "{out}");
    assert_eq!(out["unpaid_allowance"]["sat"], day_cap - cost, "{out}");
    // block 3: the per-block budget is back, but a third record would exceed the daily cap
    mine(&r);
    let out = publish();
    assert_eq!(out["published"], 0, "{out}");
    assert_eq!(out["unpaid_allowance"]["records"], 1, "{out}");
    assert!(
        out["unpaid_allowance"]["sat"].as_u64().unwrap() < cost,
        "{out}"
    );
    assert_eq!(out["left_in_queue"], 2, "{out}");
    mine(&r);
    l.sync(&r).unwrap();
    assert!(l.is_spent(&u[0].nf[0]) && l.is_spent(&u[1].nf[0]));
    assert!(!l.is_spent(&u[2].nf[0]) && !l.is_spent(&shallow.nf[0]));
    let spent = std::fs::read_to_string(state.join("unpaid.jsonl")).unwrap();
    assert_eq!(spent.lines().count(), 2);
    // F URGENT 29: Alice publishes U3 herself; the relayer finds its nullifiers in the mempool
    // carrier, does not plan it, and drops it once that carrier is mined
    let payload = encode_payload(&[u[2].encode()]);
    let own = publish_with(
        &r,
        &wallet(),
        &pbit_core::note::commit_key_for_payload(&[6; 64], &payload),
        &payload,
        2.0,
        1.0,
        SubmitMode::PackageThenSequential,
    )
    .unwrap();
    let out = publish();
    assert_eq!(
        out["in_mempool_carrier"][0]["carrier"],
        own.reveal_txid.to_string(),
        "{out}"
    );
    assert_eq!(out["published"], 0, "{out}");
    mine(&r);
    l.sync(&r).unwrap();
    assert!(l.is_spent(&u[2].nf[0]));
    let out = publish();
    assert!(
        out["in_mempool_carrier"].as_array().unwrap().is_empty(),
        "{out}"
    );
    assert_eq!(
        out["left_in_queue"], 1,
        "only the shallow record is left: {out}"
    );
    assert_eq!(
        std::fs::read_to_string(state.join("unpaid.jsonl"))
            .unwrap()
            .lines()
            .count(),
        2,
        "nothing paid for U3"
    );
    println!("unpaid budget on regtest: {cost} sat per unpaid record alone; 2 published in 2 blocks, the third held by the daily cap of {day_cap} sat; shallow unpaid record waited");
}

/// State directory of a new CLI relayer in `dir`, for the deployment `(m, [id; 36])`.
fn init_relayer(
    dir: &Path,
    m: &Manifest,
    id: u8,
    url: &str,
    wallet: &str,
    extra: &[&str],
) -> PathBuf {
    use bitcoin::hashes::sha256;
    std::fs::create_dir_all(dir).unwrap();
    let text = m.canonical_json();
    let manifest = dir.join("manifest.json");
    std::fs::write(&manifest, &text).unwrap();
    let (state, cookie) = (dir.join("state"), cookie());
    let (id, sha) = (
        hex::encode([id; 36]),
        sha256::Hash::hash(text.as_bytes()).to_string(),
    );
    let mut args = vec![
        "init",
        "--rpc-url",
        url,
        "--cookie",
        &cookie,
        "--wallet",
        wallet,
        "--manifest",
        manifest.to_str().unwrap(),
        "--manifest-id",
        &id,
        "--manifest-sha256",
        &sha,
        "--min-fee",
        "1",
    ];
    args.extend(extra);
    cli(&state, &args, false);
    state
}

fn payer() -> SpendingKey {
    SpendingKey::from_seed64(&[11; 64])
}
/// A zero-value note for an unused input; `k` gives its nullifier.
fn payer_dummy(l: &Ledger, k: u64) -> Note {
    Note {
        owner: payer().fvk().a_pk(),
        v: 0,
        asset: l.asset(),
        rho: fr_from_u64(20_000 + k),
        rcm: fr_from_u64(30_000 + k),
    }
}

/// `3 * mints` notes of one unit for `payer`, with their leaf positions, minted in one envelope and
/// buried under 5 more blocks. Returns the height of their block too.
fn mint_units(r: &Rpc, l: &mut Ledger, mints: u64) -> (Vec<(Note, u64)>, u32) {
    let tip = l.tip().unwrap().0;
    let mut notes = Vec::new();
    let mut records = Vec::new();
    for k in 0..mints {
        let dummies = [2 * k, 2 * k + 1].map(|n| (payer_dummy(l, 10_000 + n), None));
        let units = std::array::from_fn(|j| Out {
            to: payer().address(),
            v: 1,
            rseed: [110 + j as u8; 32],
        });
        let (rec, minted) = make(l, &payer(), Kind::Mint, 3, tip, dummies, units);
        records.push(rec.encode());
        notes.extend(minted);
    }
    let payload = encode_payload(&records);
    let key = pbit_core::note::commit_key_for_payload(&[11; 64], &payload);
    let mode = SubmitMode::PackageThenSequential;
    publish_with(r, &wallet(), &key, &payload, 2.0, 1.0, mode).unwrap();
    for _ in 0..6 {
        mine(r);
    }
    l.sync(r).unwrap();
    let positions: Vec<u64> = l.records_since(tip).flat_map(|a| a.cm_positions).collect();
    assert_eq!(positions.len(), notes.len(), "every MINT applied");
    (notes.into_iter().zip(positions).collect(), tip + 1)
}

/// `payer` spends one of its units entirely on the fee note of `fee_to`; `k` is unique per record.
fn unit_transfer(l: &Ledger, unit: &(Note, u64), anchor: u32, k: u64, fee_to: &Address) -> Record {
    let to = [payer().address(), payer().address(), fee_to.clone()];
    let inputs = [
        (unit.0.clone(), Some(path_at(l, unit.1, anchor))),
        (payer_dummy(l, k), None),
    ];
    let outs = std::array::from_fn(|j| Out {
        to: to[j].clone(),
        v: u64::from(j == 2),
        rseed: [120 + j as u8; 32],
    });
    make(l, &payer(), Kind::Transfer, 0, anchor, inputs, outs).0
}

fn publish(state: &Path, max_batch: &str) -> Value {
    serde_json::from_str(cli(state, &["publish", "--max-batch", max_batch], false).trim()).unwrap()
}
fn status(state: &Path) -> Value {
    serde_json::from_str(cli(state, &["status"], false).trim()).unwrap()
}

/// More records than one envelope holds: one `publish` sends 84 + 6 in two envelopes, each funded from
/// its own confirmed coin, and the ledger applies all 90. Two queue files with a bad proof, one of them
/// random bytes, are dropped and void nothing. A reorg takes both envelopes out of the chain and the
/// node loses its mempool: the relayer sends them again. Then two envelopes with one confirmed coin:
/// one goes out, the other waits for the next block.
#[test]
#[ignore]
fn a_queue_over_84_records_needs_one_confirmed_coin_per_envelope() {
    let mut r = rpc();
    let tw = funded_wallet(&r, "a_e2e4", 2);
    let tip0 = r.block_count().unwrap();
    let m = test_manifest(tip0 + 1);
    let mut l = Ledger::try_new(m.clone(), [10u8; 36], ctx()).unwrap();
    l.sync(&r).unwrap();
    let started = std::time::Instant::now();
    let (units, anchor) = mint_units(&r, &mut l, 32);
    let dir = scratch_dir("A-core-relayer-e2e4");
    let state = init_relayer(&dir, &m, 10, &rpc_url(), &tw, &[]);
    let fee_to = decode_address(cli(&state, &["address"], false).trim()).unwrap();
    let mut records: Vec<Record> = units
        .iter()
        .zip(0..)
        .map(|(unit, k)| unit_transfer(&l, unit, anchor, k, &fee_to))
        .collect();
    println!(
        "32 MINT and 96 TRANSFER records proved in {:.1?}",
        started.elapsed()
    );

    // two records through `submit`; the others as the files that `submit` leaves in the queue
    for (k, rec) in records[..2].iter().enumerate() {
        let f = dir.join(format!("{k}.hex"));
        std::fs::write(&f, hex::encode(rec.encode())).unwrap();
        cli(&state, &["submit", f.to_str().unwrap()], false);
    }
    let enqueue = |seq: usize, rec: &Record| {
        std::fs::write(state.join(format!("queue/{seq:010}.rec")), rec.encode()).unwrap();
    };
    for (k, rec) in records[..90].iter().enumerate().skip(2) {
        enqueue(1_000 + k, rec);
    }
    let mut random = records.pop().unwrap();
    {
        use bitcoin::secp256k1::rand::{thread_rng, RngCore};
        thread_rng().fill_bytes(&mut random.proof);
    }
    let mut altered = records.pop().unwrap();
    altered.proof[PROOF_LEN / 2] ^= 1;
    enqueue(500, &random);
    enqueue(501, &altered);

    let out = publish(&state, "84");
    let sizes: Vec<_> = out["envelopes"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["records"].as_u64().unwrap())
        .collect();
    assert_eq!(sizes, [84, 6], "{out}");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(90), &json!(0))
    );
    let rejected = std::fs::read_to_string(state.join("rejected.jsonl")).unwrap();
    assert_eq!(rejected.lines().count(), 2, "{rejected}");
    assert!(
        rejected.lines().all(|x| x.contains("BadProof")),
        "{rejected}"
    );
    mine(&r);
    let rep = l.sync(&r).unwrap();
    let last = rep.blocks.last().unwrap();
    assert_eq!((last.accepted.len(), last.rejected.len()), (90, 0));
    let carriers: std::collections::HashSet<_> = last.accepted.iter().map(|id| id.txid).collect();
    assert_eq!(carriers.len(), 2);
    let st = status(&state);
    assert_eq!(
        st["pending_batches"], 2,
        "one confirmation is not final: {st}"
    );
    assert_eq!(st["digest"], hex::encode(l.state_digest()));
    let out = publish(&state, "84");
    assert_eq!(
        (&out["rebroadcast"], &out["rebroadcast_failed"]),
        (&json!([]), &json!([])),
        "nothing to send while the envelopes are in a block"
    );

    let tip = r.call("getbestblockhash", json!([])).unwrap();
    r.call("invalidateblock", json!([tip])).unwrap();
    r = restart_node_without_mempool();
    let _ = r.call("loadwallet", json!([tw]));
    let to = r
        .wallet(&wallet())
        .call("getnewaddress", json!([]))
        .unwrap();
    r.call("generateblock", json!([to, []])).unwrap();
    let out = publish(&state, "84");
    assert_eq!(out["rebroadcast"].as_array().unwrap().len(), 2, "{out}");
    mine(&r);
    let rep = l.sync(&r).unwrap();
    assert_eq!(rep.blocks.last().unwrap().accepted.len(), 90);
    for left in [2, 2, 2, 2, 0] {
        mine(&r);
        assert_eq!(status(&state)["pending_batches"], left);
    }

    // two envelopes, one confirmed coin that may be spent
    let w = r.wallet(&tw);
    let coins = w.call("listunspent", json!([1])).unwrap();
    let locked: Vec<Value> = coins.as_array().unwrap()[1..]
        .iter()
        .map(|c| json!({"txid": c["txid"], "vout": c["vout"]}))
        .collect();
    assert_eq!(locked.len(), 1, "one change coin per published envelope");
    w.call("lockunspent", json!([false, locked])).unwrap();
    for (k, rec) in records.iter().enumerate().skip(90) {
        enqueue(2_000 + k, rec);
    }
    let out = publish(&state, "2");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(2), &json!(2)),
        "{out}"
    );
    let waiting = &out["unpublished"][0];
    assert_eq!(waiting["records"], 2, "{out}");
    assert!(
        waiting["why"]
            .as_str()
            .unwrap()
            .contains("no confirmed coin"),
        "{out}"
    );
    assert_eq!(status(&state)["pending_batches"], 1);
    mine(&r);
    let out = publish(&state, "2");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(2), &json!(0)),
        "{out}"
    );
    mine(&r);
    l.sync(&r).unwrap();
    assert!(records.iter().all(|rec| l.is_spent(&rec.nf[0])));
    assert!(!l.is_spent(&random.nf[0]) && !l.is_spent(&altered.nf[0]));
    println!("90 records applied from 2 envelopes of one publish; with one confirmed coin the second envelope waited a block");
    std::fs::remove_dir_all(&dir).ok();
}

/// What the proxy does with the submission of a pair.
#[derive(Clone, Copy, PartialEq)]
enum Fault {
    None,
    /// `testmempoolaccept` says that the reveal would be refused
    RevealWouldBeRefused,
    /// the commit reaches the node, the reveal is refused
    RevealRefused,
    /// no transaction reaches the node, and the relayer gets no answer
    NoAnswer,
}

/// An HTTP proxy in front of the node that injects one `Fault` at a time.
struct Proxy {
    url: String,
    fault: Arc<Mutex<Fault>>,
}

impl Proxy {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let fault = Arc::new(Mutex::new(Fault::None));
        let shared = fault.clone();
        std::thread::spawn(move || {
            for client in listener.incoming() {
                let (client, shared) = (client.unwrap(), shared.clone());
                std::thread::spawn(move || {
                    let mut from_client = BufReader::new(client.try_clone().unwrap());
                    while let Some((raw, body)) = read_http(&mut from_client) {
                        let fault = *shared.lock().unwrap();
                        let answer = match injected(fault, &serde_json::from_slice(&body).unwrap())
                        {
                            Injected::Forward => forward(&raw),
                            Injected::Answer(v) => {
                                let v = v.to_string();
                                format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{v}", v.len())
                                    .into_bytes()
                            }
                            Injected::Close => return,
                        };
                        (&client).write_all(&answer).unwrap();
                    }
                });
            }
        });
        Self { url, fault }
    }

    fn set(&self, fault: Fault) {
        *self.fault.lock().unwrap() = fault;
    }
}

enum Injected {
    Forward,
    Answer(Value),
    Close,
}

fn injected(fault: Fault, request: &Value) -> Injected {
    let refusal = json!({"result": null, "error": {"code": -26, "message": "injected refusal"}});
    match (fault, request["method"].as_str().unwrap()) {
        (Fault::RevealWouldBeRefused, "testmempoolaccept") => Injected::Answer(
            json!({"result": [{}, {"package-error": "too-large-cluster"}], "error": null}),
        ),
        (Fault::RevealRefused, "submitpackage") => Injected::Answer(refusal),
        (Fault::RevealRefused, "sendrawtransaction") => {
            let tx: bitcoin::Transaction =
                bitcoin::consensus::encode::deserialize_hex(request["params"][0].as_str().unwrap())
                    .unwrap();
            if tx.output[0].script_pubkey.is_op_return() {
                Injected::Answer(refusal)
            } else {
                Injected::Forward
            }
        }
        (Fault::NoAnswer, "submitpackage" | "sendrawtransaction") => Injected::Close,
        _ => Injected::Forward,
    }
}

/// One HTTP message with a `Content-Length` body: all its bytes, and the body.
fn read_http(from: &mut BufReader<TcpStream>) -> Option<(Vec<u8>, Vec<u8>)> {
    let (mut raw, mut length) = (Vec::new(), 0);
    loop {
        let start = raw.len();
        if from.read_until(b'\n', &mut raw).ok()? == 0 {
            return None;
        }
        let line = String::from_utf8_lossy(&raw[start..]).to_ascii_lowercase();
        if let Some(n) = line.strip_prefix("content-length:") {
            length = n.trim().parse().unwrap();
        }
        if line == "\r\n" {
            break;
        }
    }
    let mut body = vec![0; length];
    from.read_exact(&mut body).ok()?;
    raw.extend(&body);
    Some((raw, body))
}

fn forward(raw: &[u8]) -> Vec<u8> {
    let mut node = TcpStream::connect(rpc_url().trim_start_matches("http://")).unwrap();
    node.write_all(raw).unwrap();
    read_http(&mut BufReader::new(node)).unwrap().0
}

/// The three ways a submission fails, for unpaid records:
/// - the node would refuse the reveal: nothing is broadcast, pending or charged;
/// - the commit goes out and the reveal does not: the batch stays pending, its record is not planned
///   again, and the next `publish` sends the same reveal;
/// - nobody knows: the batch stays pending although the node has none of it, until a block spends the
///   commit's coin in another transaction. Only then is the record planned again.
#[test]
#[ignore]
fn failed_submissions_never_lead_to_a_second_reveal() {
    let r = rpc();
    let tw = funded_wallet(&r, "a_e2e5", 2);
    let tip0 = r.block_count().unwrap();
    let m = test_manifest(tip0 + 1);
    let mut l = Ledger::try_new(m.clone(), [12u8; 36], ctx()).unwrap();
    l.sync(&r).unwrap();
    let (units, anchor) = mint_units(&r, &mut l, 1);
    let proxy = Proxy::start();
    let dir = scratch_dir("A-core-relayer-e2e5");
    let state = init_relayer(&dir, &m, 12, &proxy.url, &tw, &["--accept-unpaid"]);
    let carol = SpendingKey::from_seed64(&[8; 64]).address();
    let submit = |k: usize, rec: &Record, fail: bool| {
        let f = dir.join(format!("{k}.hex"));
        std::fs::write(&f, hex::encode(rec.encode())).unwrap();
        cli(&state, &["submit", f.to_str().unwrap()], fail)
    };
    let charges = || {
        std::fs::read_to_string(state.join("unpaid.jsonl"))
            .unwrap_or_default()
            .lines()
            .count()
    };
    let mempool = || {
        r.call("getrawmempool", json!([]))
            .unwrap()
            .as_array()
            .unwrap()
            .len()
    };
    assert_eq!(mempool(), 0);
    let first = unit_transfer(&l, &units[0], anchor, 0, &carol);
    let second = unit_transfer(&l, &units[1], anchor, 1, &carol);
    submit(0, &first, false);
    submit(1, &second, false);

    proxy.set(Fault::RevealWouldBeRefused);
    let out = publish(&state, "1");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(0), &json!(2)),
        "{out}"
    );
    let reason = out["unpublished"][0]["reason"].as_str().unwrap();
    assert!(reason.contains("nothing was broadcast"), "{out}");
    assert_eq!((mempool(), charges()), (0, 0));
    assert_eq!(status(&state)["pending_batches"], 0);

    proxy.set(Fault::RevealRefused);
    let out = publish(&state, "1");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(0), &json!(2)),
        "{out}"
    );
    let commit = out["unpublished"][0]["commit"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!((mempool(), charges()), (1, 1), "the commit alone");
    // the first record is held; the per-block budget is spent, so the second one waits
    let out = publish(&state, "1");
    assert_eq!(out["published"], 0, "{out}");
    assert_eq!(out["held_by_pending"], json!(["0000000000.rec"]), "{out}");
    assert!(
        commit.starts_with(out["rebroadcast_failed"][0]["commit"].as_str().unwrap()),
        "{out}"
    );
    assert_eq!((mempool(), charges()), (1, 1));
    assert!(submit(0, &first, true).contains("AlreadyPublished"));
    proxy.set(Fault::None);
    let out = publish(&state, "1");
    assert_eq!(out["rebroadcast"].as_array().unwrap().len(), 1, "{out}");
    assert_eq!((mempool(), charges()), (2, 1));
    mine(&r);
    l.sync(&r).unwrap();
    assert!(l.is_spent(&first.nf[0]) && !l.is_spent(&second.nf[0]));

    proxy.set(Fault::NoAnswer);
    let out = publish(&state, "1");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(0), &json!(1)),
        "{out}"
    );
    assert_eq!((mempool(), charges()), (0, 2), "the node has nothing of it");
    let entry: Value = {
        let commit = out["unpublished"][0]["commit"].as_str().unwrap();
        let file = format!("pending/{}.json", commit.split(':').next().unwrap());
        serde_json::from_slice(&std::fs::read(state.join(file)).unwrap()).unwrap()
    };
    let tx: bitcoin::Transaction =
        bitcoin::consensus::encode::deserialize_hex(entry["commit_hex"].as_str().unwrap()).unwrap();
    // the operator spends the coin of that commit in another transaction
    let w = r.wallet(&tw);
    let to = w.call("getnewaddress", json!([])).unwrap();
    let coins: Vec<Value> = tx
        .input
        .iter()
        .map(
            |i| json!({"txid": i.previous_output.txid.to_string(), "vout": i.previous_output.vout}),
        )
        .collect();
    w.call(
        "sendall",
        json!([[to], null, "unset", 2, {"inputs": coins}]),
    )
    .unwrap();
    assert_eq!(
        status(&state)["pending_batches"],
        2,
        "the first batch is not final, the second is not released by an unconfirmed conflict"
    );
    let out = publish(&state, "1");
    assert_eq!(out["held_by_pending"].as_array().unwrap().len(), 1, "{out}");
    mine(&r);
    assert_eq!(status(&state)["pending_batches"], 1, "the first batch");
    let rejected = std::fs::read_to_string(state.join("rejected.jsonl")).unwrap();
    assert!(rejected.contains("Conflicted"), "{rejected}");
    proxy.set(Fault::None);
    let out = publish(&state, "1");
    assert_eq!(
        (&out["published"], &out["left_in_queue"]),
        (&json!(1), &json!(0)),
        "{out}"
    );
    mine(&r);
    let rep = l.sync(&r).unwrap();
    assert!(l.is_spent(&second.nf[0]));
    assert!(
        rep.blocks.iter().all(|b| b.rejected.is_empty()),
        "no void reveal was paid: {rep:?}"
    );
    for _ in 1..FINAL_CONFIRMATIONS {
        mine(&r);
    }
    assert_eq!(status(&state)["pending_batches"], 0);
    println!("refused, half-sent and lost submissions: one reveal per record");
    std::fs::remove_dir_all(&dir).ok();
}
