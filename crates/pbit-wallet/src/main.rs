//! `pbit` — PrivateBIT test wallet (regtest only). Owner: C.
mod backend;
mod config;
mod keys;
mod outbox;
mod plan;
mod privacy;
mod scan;
#[cfg(test)]
mod scenario_tests;
mod store;
mod transfer;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use pbit_core::address::{decode_address, encode_address, HRP_REGTEST};
use pbit_core::field::fr_to_le;
use pbit_core::note::{asset_from_manifest_id, Address, SpendingKey};
use pbit_core::record::Record;
use std::path::PathBuf;
use store::{Home, Outgoing, WalletFile, WALLET_FORMAT};

#[derive(Parser)]
#[command(
    name = "pbit",
    version,
    about = "PrivateBIT test wallet. Regtest only: never use with real money."
)]
struct Cli {
    /// Wallet directory (one per user). Default: $PBIT_HOME or ~/.pbit-regtest
    #[arg(long, global = true)]
    home: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Create a new wallet and show its 12 backup words.
    Init {
        /// Deployment file (manifest and node connection).
        #[arg(long)]
        deployment: Option<PathBuf>,
        /// Block height to start scanning from. Default: the node's current height.
        #[arg(long)]
        birth: Option<u32>,
        #[arg(long, default_value_t = 12)]
        words: usize,
    },
    /// Restore a wallet from its backup words and birth height.
    Restore {
        #[arg(long)]
        words: String,
        #[arg(long)]
        birth: u32,
        #[arg(long)]
        deployment: Option<PathBuf>,
    },
    /// Show your receiving address.
    Address,
    /// Read the chain and update your balance.
    Sync,
    /// Show your balance.
    Balance,
    /// Pay someone privately.
    Send {
        amount: u64,
        address: String,
        #[command(flatten)]
        publish: PublishChoice,
    },
    /// Leave the private pool: move an amount to a public destination (visible to everyone).
    Burn {
        amount: u64,
        /// Public destination (up to 80 bytes, e.g. a Bitcoin address string).
        #[arg(long)]
        to: String,
        #[command(flatten)]
        publish: PublishChoice,
    },
    /// Publish a waiting record yourself, paying the Bitcoin fee from your Bitcoin Core wallet.
    Publish {
        /// Record id (see `pbit history`). Default: the oldest waiting record.
        #[arg(long)]
        id: Option<u32>,
        #[arg(long)]
        feerate: Option<f64>,
    },
    /// Cancel your self-publication of a payment whose reveal is not mined: sweeps its commit back to
    /// your Bitcoin Core wallet without publishing the payment.
    Cancel {
        /// Payment id (see `pbit history`).
        id: u32,
        /// Bitcoin fee rate in sat/vB (default: the deployment's).
        #[arg(long)]
        feerate: Option<f64>,
    },
    /// Write a waiting record to a file to hand to a relayer.
    ExportRecord {
        #[arg(long)]
        id: Option<u32>,
        #[arg(long)]
        out: PathBuf,
    },
    /// Show past and waiting payments.
    History,
    /// Create new units (test issuer only).
    Mint {
        amount: u64,
        /// Recipient address. Default: this wallet.
        #[arg(long)]
        to: Option<String>,
        /// Issuer secret key, hex (test scenario only).
        #[arg(long)]
        issuer_key: String,
    },
}

#[derive(Args)]
struct PublishChoice {
    /// Fee paid privately to the relayer, in units.
    #[arg(long, requires = "relayer_address")]
    relayer_fee: Option<u64>,
    /// The relayer's pbrt1... address.
    #[arg(long, requires = "relayer_fee")]
    relayer_address: Option<String>,
    /// Publish it yourself now (your Bitcoin wallet becomes visible as the payer).
    #[arg(long, conflicts_with_all = ["relayer_fee", "relayer_address"])]
    self_publish: bool,
    /// Bitcoin fee rate in sat/vB when publishing yourself (default: the deployment's).
    #[arg(long, requires = "self_publish")]
    feerate: Option<f64>,
    /// The record is valid for this many blocks; after that, its notes are free again.
    #[arg(long, default_value_t = 144)]
    expiry_blocks: u32,
}

fn main() {
    let cli = Cli::parse();
    if let Err(e) = run(cli) {
        eprintln!("Error: {e:#}");
        std::process::exit(1);
    }
}

fn default_home() -> PathBuf {
    if let Ok(h) = std::env::var("PBIT_HOME") {
        return PathBuf::from(h);
    }
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| ".".into())).join(".pbit-regtest")
}

struct Ctx {
    home: Home,
}

fn run(cli: Cli) -> Result<()> {
    let ctx = Ctx {
        home: Home::new(cli.home.unwrap_or_else(default_home)),
    };
    match cli.cmd {
        Cmd::Init {
            deployment,
            birth,
            words,
        } => cmd_init(&ctx, deployment, birth, words),
        Cmd::Restore {
            words,
            birth,
            deployment,
        } => cmd_restore(&ctx, &words, birth, deployment),
        Cmd::Address => cmd_address(&ctx),
        Cmd::Sync => cmd_sync(&ctx, Resend::Yes).map(|_| ()),
        Cmd::Balance => cmd_balance(&ctx),
        Cmd::Send {
            amount,
            address,
            publish,
        } => {
            let to = parse_address(&address, "recipient")?;
            cmd_build(&ctx, Spend::Send { to, amount }, &publish)
        }
        Cmd::Burn {
            amount,
            to,
            publish,
        } => cmd_build(
            &ctx,
            Spend::Burn {
                amount,
                dest: to.into_bytes(),
            },
            &publish,
        ),
        Cmd::Publish { id, feerate } => cmd_publish(&ctx, id, feerate),
        Cmd::Cancel { id, feerate } => cmd_cancel(&ctx, id, feerate),
        Cmd::ExportRecord { id, out } => cmd_export(&ctx, id, &out),
        Cmd::History => cmd_history(&ctx),
        Cmd::Mint {
            amount,
            to,
            issuer_key,
        } => cmd_mint(&ctx, amount, to, &issuer_key),
    }
}

fn parse_address(s: &str, what: &str) -> Result<Address> {
    decode_address(s.trim())
        .map_err(|e| anyhow!("The {what} address is not valid ({e}). It must start with pbrt1."))
}

fn spending_key(w: &WalletFile) -> Result<(SpendingKey, [u8; 64])> {
    let seed = keys::seed64(&keys::parse_mnemonic(&w.mnemonic)?);
    Ok((SpendingKey::from_seed64(&seed), seed))
}

/// Fee rate for self-publishing, checked against the manifest's floor (spec §8.2 V-1).
fn publish_feerate(d: &config::Deployment, requested: Option<f64>) -> Result<f64> {
    let min = d.manifest()?.min_carrier_feerate;
    plan::check_feerate(requested.unwrap_or(d.feerate_sat_vb), min).map_err(|e| anyhow!(e))
}

fn deployment(w: &WalletFile) -> Result<config::Deployment> {
    let p = w
        .deployment
        .as_ref()
        .context("This wallet has no deployment file. Re-run init/restore with --deployment.")?;
    config::Deployment::load(p)
}

// ---------------------------------------------------------------- init / restore / address

fn cmd_init(
    ctx: &Ctx,
    deployment_path: Option<PathBuf>,
    birth: Option<u32>,
    words: usize,
) -> Result<()> {
    if ctx.home.exists() {
        bail!(
            "A wallet already exists in {}. Use another --home.",
            ctx.home.dir().display()
        );
    }
    let birth = match birth {
        Some(b) => b,
        None => {
            let d =
                config::Deployment::load(deployment_path.as_ref().context(
                    "Pass --birth <height>, or --deployment to read it from the node.",
                )?)?;
            let mut b = backend::connect(&d, &ctx.home)?;
            b.chain.sync()?
        }
    };
    let m = keys::new_mnemonic(words)?;
    ctx.home.create(&WalletFile {
        format: WALLET_FORMAT.into(),
        network: "regtest".into(),
        mnemonic: m.to_string(),
        birth_height: birth,
        deployment: deployment_path.map(|p| std::fs::canonicalize(&p).unwrap_or(p)),
        next_record_id: 0,
        outbox: vec![],
    })?;
    println!("New wallet created in {}.\n", ctx.home.dir().display());
    println!("Your backup is these {words} words plus the birth height. Write them down and keep them offline:\n");
    for (i, w) in m.words().enumerate() {
        print!("{:>3}. {:<10}", i + 1, w);
        if i % 4 == 3 {
            println!();
        }
    }
    println!("\nBirth height: {birth}\n");
    println!("Anyone with these words can spend your funds. This test wallet stores them unencrypted in wallet.json.");
    println!("Next: `pbit address` to get your address, `pbit sync` to read the chain.");
    Ok(())
}

fn cmd_restore(ctx: &Ctx, words: &str, birth: u32, deployment_path: Option<PathBuf>) -> Result<()> {
    let m = keys::parse_mnemonic(words)?;
    ctx.home.create(&WalletFile {
        format: WALLET_FORMAT.into(),
        network: "regtest".into(),
        mnemonic: m.to_string(),
        birth_height: birth,
        deployment: deployment_path.map(|p| std::fs::canonicalize(&p).unwrap_or(p)),
        next_record_id: 0,
        outbox: vec![],
    })?;
    println!(
        "Wallet restored in {}. Run `pbit sync` to find your funds (scanning from block {birth}).",
        ctx.home.dir().display()
    );
    Ok(())
}

fn cmd_address(ctx: &Ctx) -> Result<()> {
    let w = ctx.home.load_wallet()?;
    let (sk, _) = spending_key(&w)?;
    println!("{}", encode_address(&sk.address(), HRP_REGTEST));
    Ok(())
}

// ---------------------------------------------------------------- sync / balance / history

fn view_keys(
    w: &WalletFile,
    d: &config::Deployment,
) -> Result<(scan::ViewKeys, transfer::SpendKeys)> {
    let (_, seed) = spending_key(w)?;
    Ok(keys::wallet_keys(
        &seed,
        asset_from_manifest_id(&d.manifest_id_bytes()?),
    ))
}

use outbox::Resend;

/// Sync the ledger, rescan, reconcile the outbox. Returns the backends for further use.
fn cmd_sync(ctx: &Ctx, resend: Resend) -> Result<backend::Backends> {
    let mut w = ctx.home.load_wallet()?;
    let d = deployment(&w)?;
    let mut b = backend::connect(&d, &ctx.home)?;
    let tip = b.chain.sync()?;
    b.chain.save()?;
    let (vk, _) = view_keys(&w, &d)?;
    let cache = scan::rescan(&vk, b.chain.as_ref(), w.birth_height);
    // Our records leave the outbox only when final or expired, so a shallow reorg that puts a payment
    // back in the mempool cannot lead the wallet to spend the same note twice; our self-publications
    // stay until their commit is spent for good, and are sent again if the node lost them (spec 0.9 §3.2).
    let records = b.chain.records_since(w.birth_height);
    let ledger_height = |o: &Outgoing| outbox::ledger_height(&records, o);
    let done = outbox::reconcile(&mut w, tip, &ledger_height, b.publisher.as_ref(), resend);
    ctx.home.save_wallet(&w)?;
    ctx.home.save_cache(&cache)?;
    for m in done {
        println!("{m}");
    }
    println!("Synced to block {tip}.");
    print_balance(&cache, &w);
    Ok(b)
}

fn print_balance(cache: &store::Cache, w: &WalletFile) {
    let Some(tip) = cache.synced_height else {
        println!("Not synced yet. Run `pbit sync`.");
        return;
    };
    let anchor = plan::anchor_height(tip, plan::ANCHOR_CONFIRMATIONS).unwrap_or(0);
    let reserved = outbox::reserved_nfs(w, tip);
    let unspent: Vec<_> = cache
        .notes
        .iter()
        .filter(|n| n.spent_height.is_none())
        .collect();
    let spendable: u64 = scan::spendable(cache, anchor, &reserved)
        .iter()
        .map(|n| n.v)
        .sum();
    let waiting: u64 = unspent
        .iter()
        .filter(|n| n.height > anchor)
        .map(|n| n.v)
        .sum();
    let in_outbox: u64 = unspent
        .iter()
        .filter(|n| reserved.contains(&n.nf))
        .map(|n| n.v)
        .sum();
    println!("Balance: {spendable} spendable");
    if waiting > 0 {
        println!(
            "         {waiting} arriving (needs {} confirmations)",
            plan::ANCHOR_CONFIRMATIONS
        );
    }
    if in_outbox > 0 {
        println!("         {in_outbox} locked in payments not yet confirmed");
    }
    println!(
        "{}",
        privacy::anonymity_hint(cache.recent_record_heights.len(), scan::HINT_WINDOW)
    );
}

fn cmd_balance(ctx: &Ctx) -> Result<()> {
    let w = ctx.home.load_wallet()?;
    print_balance(&ctx.home.load_cache()?, &w);
    Ok(())
}

fn cmd_history(ctx: &Ctx) -> Result<()> {
    let w = ctx.home.load_wallet()?;
    let c = ctx.home.load_cache()?;
    if c.events.is_empty() && w.outbox.is_empty() {
        println!("No payments yet.");
    }
    for e in &c.events {
        println!(
            "block {:>7}  {:<16} {:>12}   tx {}",
            e.height, e.kind, e.amount, e.txid
        );
    }
    for o in &w.outbox {
        println!(
            "waiting #{:<4} {:<16} {:>12}   to {}  [{}; valid until block {}]",
            o.id,
            o.kind,
            o.amount,
            short(&o.to),
            o.status,
            o.expiry_height
        );
    }
    Ok(())
}

fn short(s: &str) -> String {
    if s.len() > 20 {
        format!("{}…{}", &s[..12], &s[s.len() - 6..])
    } else {
        s.to_string()
    }
}

// ---------------------------------------------------------------- send / burn / mint

enum Spend {
    Send { to: Address, amount: u64 },
    Burn { amount: u64, dest: Vec<u8> },
}

fn cmd_build(ctx: &Ctx, spend: Spend, choice: &PublishChoice) -> Result<()> {
    match &spend {
        Spend::Send { amount: 0, .. } => bail!("Amount must be at least 1."),
        Spend::Burn { amount: 0, .. } => {
            bail!("Leaving the pool needs an amount of at least 1; a burn of 0 is invalid.")
        }
        _ => {}
    }
    if choice.relayer_fee.is_none() && !choice.self_publish {
        bail!("Choose how to publish: --relayer-fee N --relayer-address pbrt1... (recommended) or --self-publish.");
    }
    let relayer = match (&choice.relayer_address, choice.relayer_fee) {
        (Some(a), Some(fee)) => Some((parse_address(a, "relayer")?, fee)),
        _ => None,
    };
    let feerate = if choice.self_publish {
        Some(publish_feerate(
            &deployment(&ctx.home.load_wallet()?)?,
            choice.feerate,
        )?)
    } else {
        None
    };
    let b = cmd_sync(ctx, Resend::Yes)?;
    let mut w = ctx.home.load_wallet()?;
    let cache = ctx.home.load_cache()?;
    let d = deployment(&w)?;
    let (_, sk) = view_keys(&w, &d)?;
    let tip = cache.synced_height.context("not synced")?;
    let anchor = plan::choose_anchor(tip, d.manifest()?.activation_height).unwrap_or(0);
    let notes = scan::spendable(&cache, anchor, &outbox::reserved_nfs(&w, tip));
    let params = transfer::Params {
        asset: asset_from_manifest_id(&d.manifest_id_bytes()?),
        activation_height: d.manifest()?.activation_height,
        vk_index: 0,
        expiry_blocks: choice.expiry_blocks,
    };

    let (req, kind, amount, to_text) = match spend {
        Spend::Send { to, amount } => {
            let text = encode_address(&to, HRP_REGTEST);
            (
                transfer::Request::Transfer {
                    to,
                    amount,
                    relayer: relayer.clone(),
                },
                "sent",
                amount,
                text,
            )
        }
        Spend::Burn { amount, dest } => {
            println!("{}", privacy::BURN_WARNING);
            let receipts: Vec<u64> = cache
                .events
                .iter()
                .filter(|e| e.kind.starts_with("received"))
                .map(|e| e.amount)
                .collect();
            if privacy::amount_matches_receipt(amount, &receipts) {
                println!("{}", privacy::MATCHING_AMOUNT_WARNING);
            }
            let delay = privacy::suggested_delay(&mut rand::thread_rng());
            println!("Tip: waiting a random time before leaving makes the exit harder to link. Suggested: {}.", privacy::format_delay(delay));
            let text = String::from_utf8_lossy(&dest).into_owned();
            (
                transfer::Request::Burn {
                    amount,
                    dest,
                    relayer: relayer.clone(),
                },
                "burn",
                amount,
                text,
            )
        }
    };
    // Spec 0.8 §10: anchors are 6 blocks deep, so funds received in the last blocks wait. Say how long,
    // in plain words, instead of building a proof that cannot use them.
    let needed = amount + relayer.as_ref().map_or(0, |r| r.1);
    let cands: Vec<plan::Candidate> = notes
        .iter()
        .enumerate()
        .map(|(i, n)| plan::Candidate { index: i, v: n.v })
        .collect();
    if plan::select_inputs(&cands, needed).is_err() {
        let reserved = outbox::reserved_nfs(&w, tip);
        let unspent: Vec<(u64, u32)> = cache
            .notes
            .iter()
            .filter(|n| n.spent_height.is_none() && !reserved.contains(&n.nf))
            .map(|n| (n.v, n.height))
            .collect();
        if let Some(wait) =
            plan::blocks_until_spendable(&unspent, needed, tip, params.activation_height)
                .filter(|w| *w > 0)
        {
            bail!("Your funds are not spendable yet: try again in about {wait} block(s) (about {} minutes). Nothing was built.", wait * 10);
        }
    }
    println!("Building the payment and its proof...");
    let built = transfer::build(
        b.chain.as_ref(),
        b.prover.as_ref(),
        &sk,
        &params,
        &notes,
        req,
    )?;
    let id = push_outbox(
        &mut w,
        &built.record,
        &built.nullifiers,
        kind,
        amount,
        &to_text,
        relayer.as_ref().map_or(0, |r| r.1),
    );
    ctx.home.save_wallet(&w)?;
    if choice.self_publish {
        println!("{}", privacy::SELF_PUBLISH_WARNING);
        publish_one(ctx, &b, id, feerate.expect("checked above"))
    } else {
        println!("Payment #{id} is ready. Hand it to your relayer:");
        println!("  pbit export-record --id {id} --out payment-{id}.pbit");
        println!(
            "If the relayer has not published it after {} blocks, `pbit sync` tells you what you can do.",
            outbox::RELAYER_PATIENCE
        );
        Ok(())
    }
}

fn push_outbox(
    w: &mut WalletFile,
    r: &Record,
    nfs: &[pbit_core::Fr; 2],
    kind: &str,
    amount: u64,
    to: &str,
    fee: u64,
) -> u32 {
    let id = w.next_record_id;
    w.next_record_id += 1;
    w.outbox.push(Outgoing {
        id,
        kind: kind.into(),
        created_at_height: r.anchor_height,
        expiry_height: r.expiry_height,
        amount,
        to: to.into(),
        relayer_fee: fee,
        nullifiers: [
            hex::encode(fr_to_le(&nfs[0])),
            hex::encode(fr_to_le(&nfs[1])),
        ],
        record_hex: hex::encode(r.encode()),
        status: "ready".into(),
        exported_at_height: None,
        publication: None,
    });
    id
}

fn cmd_mint(ctx: &Ctx, amount: u64, to: Option<String>, issuer_key: &str) -> Result<()> {
    if amount == 0 {
        bail!("A mint must create at least 1 unit; a mint of 0 is invalid.");
    }
    let feerate = publish_feerate(&deployment(&ctx.home.load_wallet()?)?, None)?;
    let key_bytes = hex::decode(issuer_key.trim()).context("issuer key must be hex")?;
    let issuer = bitcoin::secp256k1::SecretKey::from_slice(&key_bytes)
        .context("issuer key must be 32 bytes")?;
    let b = cmd_sync(ctx, Resend::Yes)?;
    let mut w = ctx.home.load_wallet()?;
    let d = deployment(&w)?;
    let (_, sk) = view_keys(&w, &d)?;
    let to = match to {
        Some(s) => parse_address(&s, "recipient")?,
        None => Address {
            a_pk: sk.a_pk,
            pk_enc: sk.pk_enc,
        },
    };
    let to_text = encode_address(&to, HRP_REGTEST);
    let params = transfer::Params {
        asset: asset_from_manifest_id(&d.manifest_id_bytes()?),
        activation_height: d.manifest()?.activation_height,
        vk_index: 0,
        expiry_blocks: 144,
    };
    let built = transfer::build(
        b.chain.as_ref(),
        b.prover.as_ref(),
        &sk,
        &params,
        &[],
        transfer::Request::Mint {
            to,
            amount,
            issuer_key: &issuer,
        },
    )?;
    let id = push_outbox(
        &mut w,
        &built.record,
        &built.nullifiers,
        "mint",
        amount,
        &to_text,
        0,
    );
    ctx.home.save_wallet(&w)?;
    println!("Minting {amount} units (public amount).");
    publish_one(ctx, &b, id, feerate)
}

// ---------------------------------------------------------------- publish / export

fn pick(w: &mut WalletFile, id: Option<u32>) -> Result<&mut Outgoing> {
    match id {
        Some(i) => w
            .outbox
            .iter_mut()
            .find(|o| o.id == i)
            .with_context(|| format!("No waiting payment #{i}. See `pbit history`.")),
        None => w.outbox.first_mut().context("No waiting payments."),
    }
}

fn cmd_publish(ctx: &Ctx, id: Option<u32>, feerate: Option<f64>) -> Result<()> {
    let feerate = publish_feerate(&deployment(&ctx.home.load_wallet()?)?, feerate)?;
    let b = cmd_sync(ctx, Resend::Yes)?;
    println!("{}", privacy::SELF_PUBLISH_WARNING);
    let w = ctx.home.load_wallet()?;
    let id = match id {
        Some(i) => i,
        None => {
            w.outbox
                .iter()
                .find(|o| o.publication.is_none() && !o.status.starts_with("in block"))
                .context("No payment waiting to be published.")?
                .id
        }
    };
    publish_one(ctx, &b, id, feerate)
}

fn publish_one(ctx: &Ctx, b: &backend::Backends, id: u32, feerate: f64) -> Result<()> {
    let mut w = ctx.home.load_wallet()?;
    let (_, seed) = spending_key(&w)?;
    let tip = ctx.home.load_cache()?.synced_height.context("not synced")?;
    let records = b.chain.records_since(w.birth_height);
    let p = outbox::publish(
        &mut w,
        &seed,
        b.publisher.as_ref(),
        id,
        &outbox::ChainView {
            tip,
            ledger_height: &|o: &Outgoing| outbox::ledger_height(&records, o),
        },
        feerate,
        &mut |w| ctx.home.save_wallet(w),
    )?;
    println!(
        "Published payment #{id}. Bitcoin transactions: commit {}, reveal {}.",
        p.commit.txid, p.reveal.txid
    );
    println!("It counts as confirmed after {} blocks; run `pbit sync` to check (it also sends them again if a reorg drops them).", outbox::FINAL_CONFIRMATIONS);
    Ok(())
}

fn cmd_cancel(ctx: &Ctx, id: u32, feerate: Option<f64>) -> Result<()> {
    // no rebroadcast first: sending the reveal again would publish what the user wants to cancel
    let b = cmd_sync(ctx, Resend::No)?;
    let mut w = ctx.home.load_wallet()?;
    let feerate = feerate.unwrap_or(deployment(&w)?.feerate_sat_vb);
    let (_, seed) = spending_key(&w)?;
    let tx = outbox::cancel(&mut w, &seed, b.publisher.as_ref(), id, feerate, &mut |w| {
        ctx.home.save_wallet(w)
    })?;
    let (expiry, obsolete) = w
        .outbox
        .iter()
        .find(|o| o.id == id)
        .map_or((0, false), |o| (o.expiry_height, outbox::obsolete(o)));
    println!(
        "Cancellation of payment #{id} sent (transaction {}). The cancellation itself publishes nothing.",
        tx.txid
    );
    if !obsolete {
        println!("{}", outbox::cancel_limit(expiry));
    }
    Ok(())
}

fn cmd_export(ctx: &Ctx, id: Option<u32>, out: &PathBuf) -> Result<()> {
    let mut w = ctx.home.load_wallet()?;
    let tip = ctx.home.load_cache()?.synced_height;
    let o = pick(&mut w, id)?;
    if outbox::obsolete(o) {
        bail!(
            "{} No file was written. Run `pbit sync` to clear it, then make the payment again.",
            outbox::obsolete_text(o.id)
        );
    }
    let bytes = hex::decode(&o.record_hex)?;
    std::fs::write(out, &bytes).with_context(|| format!("cannot write {}", out.display()))?;
    if o.status == "ready" {
        o.status = "exported".into();
    }
    if o.exported_at_height.is_none() {
        o.exported_at_height = tip;
    }
    let (oid, exp) = (o.id, o.expiry_height);
    ctx.home.save_wallet(&w)?;
    println!(
        "Wrote payment #{oid} ({} bytes) to {}.",
        bytes.len(),
        out.display()
    );
    println!("The file reveals nothing about you; send it to any relayer over any channel. It is valid until block {exp}.");
    Ok(())
}
