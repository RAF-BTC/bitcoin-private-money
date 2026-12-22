//! Outbox: our records until they are final, and our self-publications until their commit is spent
//! (spec DRAFT 0.9 §3.2 Δ9, A REVIEW-of-C-code C2/C3).
//!
//! - The commit key is `commit_key(P)`, derived from the envelope payload: no counter, so a restored
//!   wallet never reuses a key and two reveals never show the same internal key.
//! - Commit and reveal are signed, written to `wallet.json`, and only then broadcast. If the node refuses
//!   the pair before anything is sent, the entry goes back to waiting, as if never published.
//! - An entry stays until its notes are free (record final or expired) **and** the commit output is
//!   spent by a transaction with `FINAL_CONFIRMATIONS`, even after expiry.
//! - Every `sync` sends again what the node no longer has: after a one-block reorg Core drops
//!   transactions whose anti-fee-sniping nLockTime is no longer final.
//! - `pbit cancel` sweeps an unrevealed commit through the key path, without publishing the envelope.
//! - A record of an older version (`obsolete`) is treated as expired, whatever its expiry height.
use crate::backend::{ChainRecord, CommitStatus, Publisher, Submitted};
use crate::privacy;
use crate::store::{Outgoing, Publication, SignedTx, WalletFile};
use anyhow::{anyhow, bail, Context, Result};
use pbit_core::field::fr_to_le;
use pbit_core::note::commit_key_for_payload;
use pbit_core::record::{encode_payload, RECORD_VERSION};

/// Confirmations after which a record of ours, or the spend of our commit, is final.
pub const FINAL_CONFIRMATIONS: u32 = 6;

/// Blocks (about an hour) after the export after which a relayer that has not published the record
/// counts as silent. The anchor is already 6 deep, so a relayer can publish at once (spec §10 Δ8).
pub const RELAYER_PATIENCE: u32 = 6;

const PUBLISHED: &str = "published, waiting for a block";
const HALF_SENT: &str = "half sent: the commit went out, the reveal did not";

/// The envelope payload of a self-published record: one record per envelope.
fn payload_of(o: &Outgoing) -> Result<Vec<u8>> {
    Ok(encode_payload(&[
        hex::decode(&o.record_hex).context("damaged record in wallet.json")?
    ]))
}

fn nullifier_bytes(o: &Outgoing) -> Result<[[u8; 32]; 2]> {
    let nf = |h: &str| -> Result<[u8; 32]> {
        hex::decode(h)
            .ok()
            .and_then(|b| b.try_into().ok())
            .context("damaged nullifier in wallet.json")
    };
    Ok([nf(&o.nullifiers[0])?, nf(&o.nullifiers[1])?])
}

/// Block in which the ledger accepted a record spending one of `o`'s nullifiers, whoever published it.
pub fn ledger_height(records: &[ChainRecord], o: &Outgoing) -> Option<u32> {
    records
        .iter()
        .find(|r| {
            r.record
                .nf
                .iter()
                .any(|nf| o.nullifiers.contains(&hex::encode(fr_to_le(nf))))
        })
        .map(|r| r.height)
}

fn entry(w: &mut WalletFile, id: u32) -> Result<&mut Outgoing> {
    w.outbox
        .iter_mut()
        .find(|o| o.id == id)
        .with_context(|| format!("No waiting payment #{id}. See `pbit history`."))
}

/// The record has a version that every reader now ignores (spec §6.2): it can never be accepted. A
/// version above ours belongs to a newer wallet and is left alone.
pub fn obsolete(o: &Outgoing) -> bool {
    o.record_hex
        .get(..2)
        .and_then(|h| u8::from_str_radix(h, 16).ok())
        .is_some_and(|v| v < RECORD_VERSION)
}

pub fn obsolete_text(id: u32) -> String {
    format!("Payment #{id} was made by an older version of this wallet and the network no longer accepts it.")
}

/// A record can still enter the next block (it is valid in blocks up to `expiry_height`).
fn still_valid(o: &Outgoing, tip: u32) -> bool {
    !obsolete(o) && tip < o.expiry_height
}

/// Nullifiers of records that may still be mined. An expired or obsolete entry kept only for its commit
/// does not lock its notes.
pub fn reserved_nfs(w: &WalletFile, tip: u32) -> Vec<String> {
    w.outbox
        .iter()
        .filter(|o| !obsolete(o) && tip <= o.expiry_height)
        .flat_map(|o| o.nullifiers.clone())
        .collect()
}

/// What the wallet knows of the chain: its synced tip, and the block in which the ledger accepted a
/// record of ours, if it did.
pub struct ChainView<'a> {
    pub tip: u32,
    pub ledger_height: &'a dyn Fn(&Outgoing) -> Option<u32>,
}

/// What to do after the node refused a payment, from the reason it gave.
fn refusal_advice(id: u32, reason: &str) -> String {
    let any = |words: &[&str]| words.iter().any(|w| reason.contains(w));
    if any(&["cluster", "mempool-chain", "mempool-limits"]) {
        format!("Too many of your Bitcoin transactions are waiting for a block. After the next block, run `pbit publish --id {id}`.")
    } else if any(&["min relay fee", "mempool min fee", "insufficient fee"]) {
        format!("The fee rate is too low at the moment. Run `pbit publish --id {id} --feerate <N>` with a higher rate.")
    } else {
        format!("Try again later with `pbit publish --id {id}`.")
    }
}

/// Self-publish record `id`: sign commit + reveal, save them, then broadcast. When the node refuses the
/// pair and nothing was sent, the record goes back to waiting and can be published later.
pub fn publish(
    w: &mut WalletFile,
    seed: &[u8; 64],
    publisher: &dyn Publisher,
    id: u32,
    chain: &ChainView,
    feerate_sat_vb: f64,
    persist: &mut dyn FnMut(&WalletFile) -> Result<()>,
) -> Result<Publication> {
    let tip = chain.tip;
    let o = entry(w, id)?;
    if obsolete(o) {
        bail!(
            "{} Nothing was sent. Make the payment again.",
            obsolete_text(id)
        );
    }
    match &o.publication {
        // same record = same payload = same commit key and address: a second publication would be
        // linkable to the first (spec 0.9 §3.2), so a cancelled record is never self-published again
        Some(p) if p.cancel.is_some() => bail!(
            "Payment #{id} was cancelled. Publishing the same record again would reuse its commit address and link the two \
             publications. Its funds are free after block {}; then make a new payment (a new record).", o.expiry_height),
        Some(p) => bail!("Payment #{id} is already self-published (commit {}). `pbit sync` sends it again if needed; `pbit cancel {id}` cancels it.", p.commit.txid),
        None => {}
    }
    if !still_valid(o, tip) {
        bail!(
            "Payment #{id} expired at block {}: it can no longer be published.",
            o.expiry_height
        );
    }
    // F URGENT 23: a relayer (or anyone holding the file) may have published it already; a second
    // carrier would pay a fee for nothing and show this wallet as the payer
    if let Some(h) = (chain.ledger_height)(o) {
        bail!("Payment #{id} is already in block {h}, published by someone else (your relayer?). Nothing was sent.");
    }
    if let Some(txid) = publisher.mempool_carrier(&nullifier_bytes(o)?)? {
        bail!(
            "Payment #{id} is already waiting for a block in transaction {txid}, published by someone else (your \
             relayer?). Nothing was sent."
        );
    }
    let payload = payload_of(o)?;
    let prepared = publisher
        .prepare(
            &commit_key_for_payload(seed, &payload),
            &payload,
            feerate_sat_vb,
        )
        .with_context(|| {
            format!(
                "Payment #{id} was not published and nothing was sent; it is still waiting. Check that your Bitcoin \
                 Core wallet has enough bitcoin for the fee, then run `pbit publish --id {id}`"
            )
        })?;
    let p = Publication {
        commit: prepared.commit,
        commit_vout: prepared.commit_vout,
        reveal: prepared.reveal,
        cancel: None,
    };
    o.publication = Some(p.clone());
    let waiting = std::mem::replace(&mut o.status, "signed, not yet sent".into());
    persist(w)?;
    let outcome = publisher.submit(&p).with_context(|| {
        format!(
            "The Bitcoin node stopped answering while payment #{id} was being sent. The payment is signed and saved: \
             `pbit sync` finishes sending it, `pbit cancel {id}` cancels it"
        )
    })?;
    let o = entry(w, id)?;
    match outcome {
        Submitted::Both => {
            o.status = PUBLISHED.into();
            persist(w)?;
            Ok(p)
        }
        Submitted::Nothing(reason) => {
            // nobody saw the pair, so publishing the record later links to nothing
            o.publication = None;
            o.status = waiting;
            persist(w)?;
            bail!(
                "Payment #{id} was not published. Nothing was sent and no fee was paid; the payment is still \
                 waiting. {}\nThe node's reason: {reason}",
                refusal_advice(id, &reason)
            )
        }
        Submitted::CommitOnly(reason) => {
            o.status = HALF_SENT.into();
            persist(w)?;
            bail!("{}", half_sent_text(id, &reason))
        }
    }
}

fn half_sent_text(id: u32, reason: &str) -> String {
    format!(
        "Payment #{id} is only half sent: the first Bitcoin transaction (commit) went out, the second (reveal) did \
         not, so nobody has been paid yet. `pbit sync` sends the second one again; `pbit cancel {id}` takes the \
         bitcoin back instead.\nThe node's reason: {reason}"
    )
}

/// What a cancellation cannot do (F URGENT 28): the reveal was broadcast when the payment was
/// published, and whoever saw it can extract the record and publish it in another transaction.
pub fn cancel_limit(expiry_height: u32) -> String {
    format!(
        "A cancel cannot take back a reveal that someone has already seen: anyone who saw it can extract the \
         payment and publish it, and then it goes through normally. Either way the payment's notes stay reserved \
         until block {expiry_height}."
    )
}

/// Cancel the self-publication of record `id`: key-path spend of its commit, no envelope published.
/// The record's notes stay reserved until it expires, because anyone who saw the reveal can still
/// publish the record in another envelope.
pub fn cancel(
    w: &mut WalletFile,
    seed: &[u8; 64],
    publisher: &dyn Publisher,
    id: u32,
    feerate_sat_vb: f64,
    persist: &mut dyn FnMut(&WalletFile) -> Result<()>,
) -> Result<SignedTx> {
    let o = entry(w, id)?;
    let p = o.publication.clone().with_context(|| {
        format!("Payment #{id} was not self-published: there is no commit to cancel.")
    })?;
    if let Some(c) = &p.cancel {
        bail!(
            "Payment #{id} is already cancelled (transaction {}). `pbit sync` follows it.",
            c.txid
        );
    }
    match publisher.commit_status(&p.commit, p.commit_vout, &[&p.reveal.txid])? {
        CommitStatus::Spent { .. } => bail!("Payment #{id} is already revealed (transaction {}): it cannot be cancelled.", p.reveal.txid),
        CommitStatus::Conflicted { .. } => bail!("The commit of payment #{id} can never be mined (its coins were spent by another transaction): nothing to cancel."),
        // the commit must exist before it can be swept; sending it alone publishes nothing
        CommitStatus::NotOnNode => { publisher.broadcast(&[&p.commit]).context("the commit must be on the node before it can be cancelled")?; }
        CommitStatus::Unspent => {}
    }
    let payload = payload_of(o)?;
    let tx = publisher.cancel(
        &commit_key_for_payload(seed, &payload),
        &payload,
        &p.commit.txid,
        p.commit_vout,
        feerate_sat_vb,
    )?;
    let o = entry(w, id)?;
    o.publication.as_mut().expect("checked above").cancel = Some(tx.clone());
    o.status = "cancellation sent, waiting for a block".into();
    persist(w)?;
    Ok(tx)
}

/// Whether `reconcile` sends again what the node lost. `pbit cancel` syncs with `No`: sending the
/// reveal again would publish the payment the user is cancelling.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Resend {
    Yes,
    No,
}

/// Update every entry at `tip`. `ledger_height` gives the block in which the ledger accepted the
/// record, if it did. With `Resend::Yes`, sends again whatever our publications lost from the node.
/// Returns the messages for the user; entries that are done leave the outbox.
pub fn reconcile(
    w: &mut WalletFile,
    tip: u32,
    ledger_height: &dyn Fn(&Outgoing) -> Option<u32>,
    publisher: &dyn Publisher,
    resend_lost: Resend,
) -> Vec<String> {
    let mut msgs = vec![];
    w.outbox.retain_mut(|o| {
        let id = o.id;
        let mined_at = ledger_height(o);
        let final_confs = mined_at.map(|h| tip + 1 - h).filter(|c| *c >= FINAL_CONFIRMATIONS);
        let old = obsolete(o);
        let expired = mined_at.is_none() && (old || tip > o.expiry_height);
        if let Some(h) = mined_at {
            o.status = format!("in block {h}, {} confirmation(s)", tip + 1 - h);
        }
        let Some(p) = o.publication.as_ref() else {
            if let Some(c) = final_confs {
                msgs.push(format!("Payment #{id} is final ({c} confirmations)."));
                return false;
            }
            if old {
                msgs.push(format!("{} It was removed and holds no funds any more. If you still want to pay, make the payment again.", obsolete_text(id)));
                return false;
            }
            if expired {
                msgs.push(format!("Payment #{id} expired without being published; its funds are free again."));
                return false;
            }
            if let Some(e) = o.exported_at_height.filter(|e| mined_at.is_none() && still_valid(o, tip) && tip >= e + RELAYER_PATIENCE) {
                o.status = format!("handed to a relayer at block {e}, not published yet");
                msgs.push(format!(
                    "Payment #{id}: your relayer has not published it in {} blocks.\n{}",
                    tip - e,
                    privacy::silent_relayer_help(id, o.expiry_height)
                ));
            }
            return true;
        };
        let mut spenders = vec![p.reveal.txid.as_str()];
        spenders.extend(p.cancel.as_ref().map(|c| c.txid.as_str()));
        let status = match publisher.commit_status(&p.commit, p.commit_vout, &spenders) {
            Ok(s) => s,
            Err(e) => {
                msgs.push(format!("Payment #{id}: cannot check its Bitcoin transactions ({e:#}); kept for the next sync."));
                return true;
            }
        };
        let commit_spent_final = match &status {
            CommitStatus::Spent { confirmations, .. } | CommitStatus::Conflicted { confirmations } => *confirmations >= FINAL_CONFIRMATIONS,
            CommitStatus::NotOnNode | CommitStatus::Unspent => false,
        };
        if commit_spent_final && (final_confs.is_some() || expired) {
            msgs.push(match (final_confs, &p.cancel) {
                (Some(c), _) => format!("Payment #{id} is final ({c} confirmations)."),
                (None, _) if old => format!("{} Its Bitcoin transactions are settled, so it was removed.", obsolete_text(id)),
                (None, Some(_)) => format!("Payment #{id} was cancelled and has expired; its funds are free again."),
                (None, None) => format!("Payment #{id} expired without being accepted on chain; its funds are free again."),
            });
            return false;
        }
        match status {
            CommitStatus::Spent { txid, confirmations } if p.cancel.as_ref().is_some_and(|c| c.txid == txid) => {
                o.status = if confirmations == 0 { "cancellation sent, waiting for a block".into() } else { format!("cancelled, {confirmations} confirmation(s)") };
            }
            CommitStatus::Spent { confirmations, .. } => {
                if mined_at.is_none() {
                    o.status = if confirmations == 0 { "published, waiting for a block".into() } else { "revealed, but the record was not accepted".into() };
                }
            }
            CommitStatus::Conflicted { confirmations } => {
                o.status = format!("commit replaced by another transaction ({confirmations} confirmation(s)); nothing is locked");
            }
            CommitStatus::NotOnNode | CommitStatus::Unspent => {
                if p.cancel.is_none() && !still_valid(o, tip) {
                    let why = if old { "made by an older wallet version" } else { "expired before its reveal was mined" };
                    o.status = format!("{why}: run `pbit cancel {id}` to release the bitcoin of its commit");
                    msgs.push(format!("Payment #{id}: {}.", o.status));
                    return true;
                }
                if resend_lost == Resend::No {
                    o.status = "published, but the node does not have all its transactions".into();
                    return true;
                }
                // a pair the node has none of goes through the check that sends nothing if the reveal
                // would be refused; otherwise only the missing transaction is sent
                let sent = match &p.cancel {
                    Some(c) => publisher.broadcast(&[&p.commit, c]).map(|n| (n, "cancellation sent, waiting for a block")),
                    None if status == CommitStatus::Unspent => publisher.broadcast(&[&p.reveal]).map(|n| (n, PUBLISHED)),
                    None => match publisher.submit(p) {
                        Ok(Submitted::Both) => Ok((2, PUBLISHED)),
                        Ok(Submitted::CommitOnly(reason)) => {
                            o.status = HALF_SENT.into();
                            msgs.push(half_sent_text(id, &reason));
                            return true;
                        }
                        Ok(Submitted::Nothing(reason)) => Err(anyhow!(reason)),
                        Err(e) => Err(e),
                    },
                };
                match sent {
                    Ok((n, now)) => {
                        if mined_at.is_none() {
                            o.status = now.into();
                        }
                        if n > 0 {
                            msgs.push(format!("Payment #{id}: sent {n} Bitcoin transaction(s) again; the node did not have them."));
                        }
                    }
                    Err(e) => msgs.push(format!("Payment #{id}: the Bitcoin node does not accept its transactions now; the next `pbit sync` tries again.\nThe node's reason: {e:#}")),
                }
            }
        }
        true
    });
    msgs
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::backend::Prepared;
    use crate::store::WALLET_FORMAT;
    use bitcoin::hashes::{sha256, Hash};
    use bitcoin::secp256k1::{Secp256k1, SecretKey, XOnlyPublicKey};
    use std::cell::RefCell;
    use std::collections::HashMap;

    /// In-memory node: mempool, blocks, which transaction spends which commit, and a log of events
    /// shared with `persist` to check the write-before-broadcast order.
    #[derive(Default)]
    struct Node {
        tip: u32,
        mempool: Vec<String>,
        mined: HashMap<String, u32>,
        /// spender txid -> commit txid
        spends: HashMap<String, String>,
        /// commit txid -> (internal key, payload) used to build it
        commits: HashMap<String, (XOnlyPublicKey, Vec<u8>)>,
        /// commit txid -> confirmations of a conflicting transaction
        conflicted: HashMap<String, u32>,
        /// someone else's carrier in the mempool: txid -> nullifier (hex) of a record it carries
        foreign: Vec<(String, String)>,
        fault: Option<Fault>,
        log: Vec<String>,
    }

    /// What goes wrong when a commit and reveal pair is submitted.
    #[derive(Clone, Copy)]
    enum Fault {
        /// The node says beforehand that it would refuse the reveal.
        RevealRefused(&'static str),
        /// The commit is taken, the reveal is not.
        RevealLost,
        NodeDown,
    }

    struct FakeNode(RefCell<Node>);

    impl FakeNode {
        fn new(tip: u32) -> Self {
            FakeNode(RefCell::new(Node {
                tip,
                ..Default::default()
            }))
        }
        fn known(n: &Node, txid: &str) -> bool {
            n.mempool.iter().any(|t| t == txid) || n.mined.contains_key(txid)
        }
        fn mine(&self, blocks: u32) {
            let mut n = self.0.borrow_mut();
            for _ in 0..blocks {
                n.tip += 1;
                let h = n.tip;
                for t in std::mem::take(&mut n.mempool) {
                    n.mined.insert(t, h);
                }
            }
        }
        /// One-block reorg: the top block is replaced by an empty one and Core drops its transactions
        /// (anti-fee-sniping nLockTime = old tip is not final at the new tip), and empties the mempool.
        fn reorg_one_block(&self) {
            let mut n = self.0.borrow_mut();
            let top = n.tip;
            n.mined.retain(|_, h| *h != top);
            n.mempool.clear();
        }
        fn log(&self) -> Vec<String> {
            self.0.borrow().log.clone()
        }
        fn tip(&self) -> u32 {
            self.0.borrow().tip
        }
    }

    fn xonly(k: &SecretKey) -> XOnlyPublicKey {
        k.x_only_public_key(&Secp256k1::new()).0
    }

    impl Publisher for FakeNode {
        fn prepare(
            &self,
            commit_key: &SecretKey,
            payload: &[u8],
            _feerate: f64,
        ) -> Result<Prepared> {
            let mut n = self.0.borrow_mut();
            let tag = hex::encode(&sha256::Hash::hash(payload).to_byte_array()[..6]);
            let (c, r) = (format!("commit-{tag}"), format!("reveal-{tag}"));
            n.commits
                .insert(c.clone(), (xonly(commit_key), payload.to_vec()));
            n.spends.insert(r.clone(), c.clone());
            n.log.push(format!("prepare {c}"));
            Ok(Prepared {
                commit: SignedTx {
                    hex: format!("hex-{c}"),
                    txid: c,
                },
                commit_vout: 0,
                reveal: SignedTx {
                    hex: format!("hex-{r}"),
                    txid: r,
                },
            })
        }
        fn submit(&self, p: &Publication) -> Result<Submitted> {
            let fault = self.0.borrow().fault;
            match fault {
                Some(Fault::RevealRefused(why)) => Ok(Submitted::Nothing(why.into())),
                Some(Fault::RevealLost) => {
                    self.broadcast(&[&p.commit])?;
                    Ok(Submitted::CommitOnly("insufficient fee".into()))
                }
                Some(Fault::NodeDown) => bail!("connection refused"),
                None => {
                    self.broadcast(&[&p.commit, &p.reveal])?;
                    Ok(Submitted::Both)
                }
            }
        }
        fn broadcast(&self, txs: &[&SignedTx]) -> Result<usize> {
            let mut n = self.0.borrow_mut();
            let mut new = 0;
            for t in txs {
                if Self::known(&n, &t.txid) {
                    continue;
                }
                if let Some(c) = n.spends.get(&t.txid).cloned() {
                    if !Self::known(&n, &c) {
                        bail!("missing inputs");
                    }
                    if n.spends
                        .iter()
                        .any(|(s, sc)| *sc == c && s != &t.txid && Self::known(&n, s))
                    {
                        bail!("conflict");
                    }
                }
                n.mempool.push(t.txid.clone());
                n.log.push(format!("broadcast {}", t.txid));
                new += 1;
            }
            Ok(new)
        }
        fn commit_status(
            &self,
            commit: &SignedTx,
            _vout: u32,
            spenders: &[&str],
        ) -> Result<CommitStatus> {
            let n = self.0.borrow();
            if let Some(c) = n.conflicted.get(&commit.txid) {
                return Ok(CommitStatus::Conflicted { confirmations: *c });
            }
            if !Self::known(&n, &commit.txid) {
                return Ok(CommitStatus::NotOnNode);
            }
            let spent_by = n
                .spends
                .iter()
                .find(|(s, c)| **c == commit.txid && Self::known(&n, s))
                .map(|(s, _)| s.clone());
            Ok(match spent_by {
                None => CommitStatus::Unspent,
                Some(s) => {
                    assert!(spenders.contains(&s.as_str()), "spender not passed in");
                    let confirmations = n.mined.get(&s).map_or(0, |h| n.tip + 1 - h);
                    CommitStatus::Spent {
                        txid: s,
                        confirmations,
                    }
                }
            })
        }
        fn mempool_carrier(&self, nullifiers: &[[u8; 32]; 2]) -> Result<Option<String>> {
            let n = self.0.borrow();
            Ok(n.foreign
                .iter()
                .find(|(_, nf)| nullifiers.iter().any(|x| hex::encode(x) == *nf))
                .map(|(t, _)| t.clone()))
        }
        fn cancel(
            &self,
            commit_key: &SecretKey,
            payload: &[u8],
            commit_txid: &str,
            _vout: u32,
            _feerate: f64,
        ) -> Result<SignedTx> {
            let (k, p) = self
                .0
                .borrow()
                .commits
                .get(commit_txid)
                .cloned()
                .context("unknown commit")?;
            assert_eq!(
                (k, p.as_slice()),
                (xonly(commit_key), payload),
                "cancel needs the commit key and the record bytes"
            );
            let x = format!("cancel-{commit_txid}");
            self.0
                .borrow_mut()
                .spends
                .insert(x.clone(), commit_txid.to_string());
            let tx = SignedTx {
                hex: format!("hex-{x}"),
                txid: x,
            };
            self.broadcast(&[&tx])?;
            Ok(tx)
        }
    }

    const SEED: [u8; 64] = [9; 64];

    pub(crate) fn record(tag: u8, expiry_height: u32) -> Outgoing {
        let mut bytes = vec![tag; 4696];
        bytes[0] = RECORD_VERSION;
        Outgoing {
            id: tag as u32,
            kind: "sent".into(),
            created_at_height: 100,
            expiry_height,
            amount: 10,
            to: "pbrt1…".into(),
            relayer_fee: 0,
            nullifiers: [hex::encode([tag; 32]), hex::encode([tag ^ 0xff; 32])],
            record_hex: hex::encode(bytes),
            status: "ready".into(),
            exported_at_height: None,
            publication: None,
        }
    }
    fn wallet(outbox: Vec<Outgoing>) -> WalletFile {
        WalletFile {
            format: WALLET_FORMAT.into(),
            network: "regtest".into(),
            mnemonic: String::new(),
            birth_height: 0,
            deployment: None,
            next_record_id: 10,
            outbox,
        }
    }
    fn no_save() -> impl FnMut(&WalletFile) -> Result<()> {
        |_| Ok(())
    }
    fn at<'a>(tip: u32, ledger_height: &'a dyn Fn(&Outgoing) -> Option<u32>) -> ChainView<'a> {
        ChainView { tip, ledger_height }
    }
    fn never_accepted(_: &Outgoing) -> Option<u32> {
        None
    }

    /// C2 (spec 0.9 §3.2): the commit key is `commit_key(P)`. Different records get different internal
    /// keys, and a restored wallet (no counter, empty outbox) never repeats a key used before the restore.
    #[test]
    fn commit_key_comes_from_the_payload_and_a_restore_reuses_none() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344), record(2, 344)]);
        let p1 = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        let p2 = publish(
            &mut w,
            &SEED,
            &node,
            2,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        let key_of = |p: &Publication| node.0.borrow().commits[&p.commit.txid].0;
        for (p, o) in [(&p1, record(1, 344)), (&p2, record(2, 344))] {
            assert_eq!(
                key_of(p),
                xonly(&commit_key_for_payload(&SEED, &payload_of(&o).unwrap()))
            );
        }
        assert_ne!(key_of(&p1), key_of(&p2));
        let mut restored = wallet(vec![record(3, 344)]);
        let p3 = publish(
            &mut restored,
            &SEED,
            &node,
            3,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        assert!(
            ![key_of(&p1), key_of(&p2)].contains(&key_of(&p3)),
            "no internal key is reused after a restore"
        );
    }

    /// C3: the raw commit and reveal are in wallet.json before anything reaches the node, and a record
    /// is never self-published twice.
    #[test]
    fn raw_transactions_are_saved_before_broadcast() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        let saved = RefCell::new(vec![]);
        let mut persist = |w: &WalletFile| -> Result<()> {
            let p = w.outbox[0]
                .publication
                .clone()
                .expect("saved with its transactions");
            assert!(p.commit.hex.starts_with("hex-") && p.reveal.hex.starts_with("hex-"));
            saved.borrow_mut().push(node.log().len());
            Ok(())
        };
        publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut persist,
        )
        .unwrap();
        let log = node.log();
        assert_eq!(log.len(), 3, "{log:?}");
        assert!(
            log[0].starts_with("prepare")
                && log[1].starts_with("broadcast commit")
                && log[2].starts_with("broadcast reveal")
        );
        assert_eq!(
            saved.borrow()[0],
            1,
            "first save right after signing, before the first broadcast"
        );
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("already self-published"), "{e}");
        let mut late = wallet(vec![record(2, 210)]);
        assert!(publish(
            &mut late,
            &SEED,
            &node,
            2,
            &at(210, &never_accepted),
            1.0,
            &mut no_save()
        )
        .unwrap_err()
        .to_string()
        .contains("expired"));
    }

    /// C3 (A finding): after a one-block reorg Core drops commit and reveal; the next sync sends them
    /// again, and the entry leaves the outbox only when the record is final.
    #[test]
    fn reorg_drops_the_pair_and_sync_sends_it_again() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        let p = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        node.mine(1);
        node.reorg_one_block();
        node.mine(1);
        let accepted = |_: &Outgoing| node.0.borrow().mined.get(&p.reveal.txid).copied();
        let msgs = reconcile(&mut w, node.tip(), &accepted, &node, Resend::Yes);
        assert!(
            msgs.iter()
                .any(|m| m.contains("sent 2 Bitcoin transaction(s) again")),
            "{msgs:?}"
        );
        node.mine(5);
        let msgs = reconcile(&mut w, node.tip(), &accepted, &node, Resend::Yes);
        assert_eq!(w.outbox.len(), 1, "5 confirmations: still kept ({msgs:?})");
        assert_eq!(w.outbox[0].status, "in block 203, 5 confirmation(s)");
        node.mine(1);
        let msgs = reconcile(&mut w, node.tip(), &accepted, &node, Resend::Yes);
        assert!(
            w.outbox.is_empty()
                && msgs == vec!["Payment #1 is final (6 confirmations).".to_string()],
            "{msgs:?}"
        );
    }

    /// C3: a commit mined without its reveal outlives the record's expiry; the reveal is no longer sent
    /// after expiry, the notes are free again, `pbit cancel` sweeps the commit, and the entry leaves
    /// only when the cancellation has 6 confirmations.
    #[test]
    fn unrevealed_commit_is_kept_after_expiry_until_cancelled() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 210)]);
        let p = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        {
            // the commit is mined, the reveal is lost (e.g. evicted)
            let mut n = node.0.borrow_mut();
            n.mempool.retain(|t| *t != p.reveal.txid);
        }
        node.mine(11);
        let tip = node.tip();
        assert!(tip > 210);
        let msgs = reconcile(&mut w, tip, &never_accepted, &node, Resend::Yes);
        assert_eq!(
            w.outbox.len(),
            1,
            "kept after expiry: the commit is unspent"
        );
        assert!(msgs[0].contains("run `pbit cancel 1`"), "{msgs:?}");
        assert_eq!(
            node.0.borrow().mempool.len(),
            0,
            "an expired reveal is not sent again"
        );
        assert!(
            reserved_nfs(&w, tip).is_empty(),
            "the notes of an expired record are free"
        );

        let tx = cancel(&mut w, &SEED, &node, 1, 1.0, &mut no_save()).unwrap();
        assert_eq!(
            w.outbox[0].publication.as_ref().unwrap().cancel.as_ref(),
            Some(&tx)
        );
        assert!(cancel(&mut w, &SEED, &node, 1, 1.0, &mut no_save())
            .unwrap_err()
            .to_string()
            .contains("already cancelled"));
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(100, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("would reuse its commit address"),
            "an identical payload is never published again: {e}"
        );
        node.mine(1);
        node.reorg_one_block();
        node.mine(1);
        let msgs = reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        assert!(
            msgs.iter()
                .any(|m| m.contains("sent 1 Bitcoin transaction(s) again")),
            "cancellation sent again after the reorg: {msgs:?}"
        );
        node.mine(5);
        reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        assert_eq!(w.outbox[0].status, "cancelled, 5 confirmation(s)");
        node.mine(1);
        let msgs = reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        assert!(w.outbox.is_empty(), "{msgs:?}");
        assert_eq!(
            msgs,
            vec!["Payment #1 was cancelled and has expired; its funds are free again.".to_string()]
        );
    }

    /// F URGENT 19 (spec §10 Δ10): a record handed to a relayer and not published after
    /// `RELAYER_PATIENCE` blocks gets the two options, unpaid relayer or self-publish with its warning;
    /// not before, not once it is in a block, not after it can no longer be mined.
    #[test]
    fn silent_relayer_gets_both_options() {
        let node = FakeNode::new(200);
        let mut exported = record(1, 344);
        exported.exported_at_height = Some(200);
        let mut w = wallet(vec![exported, record(2, 344)]);
        assert!(reconcile(&mut w, 205, &never_accepted, &node, Resend::Yes).is_empty());
        let msgs = reconcile(&mut w, 206, &never_accepted, &node, Resend::Yes);
        assert_eq!(msgs.len(), 1, "only the exported record: {msgs:?}");
        let m = &msgs[0];
        assert!(
            m.starts_with("Payment #1: your relayer has not published it in 6 blocks."),
            "{m}"
        );
        assert!(
            m.contains("another relayer that accepts unpaid records"),
            "{m}"
        );
        assert!(
            m.contains("`pbit publish --id 1`") && m.contains(privacy::SELF_PUBLISH_WARNING),
            "{m}"
        );
        assert!(m.contains("locked until block 344"), "{m}");
        assert_eq!(
            w.outbox[0].status,
            "handed to a relayer at block 200, not published yet"
        );
        let in_block = |o: &Outgoing| (o.id == 1).then_some(207);
        assert!(reconcile(&mut w, 208, &in_block, &node, Resend::Yes).is_empty());
        assert!(
            reconcile(&mut w, 344, &never_accepted, &node, Resend::Yes).is_empty(),
            "no longer minable"
        );
    }

    /// F URGENT 23: a record that a relayer already put in the mempool or in a block is never
    /// self-published again, whatever `--id` says, and nothing reaches the node.
    #[test]
    fn a_record_published_by_someone_else_is_not_published_again() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        node.0
            .borrow_mut()
            .foreign
            .push(("relayer-tx".into(), w.outbox[0].nullifiers[1].clone()));
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("already waiting for a block in transaction relayer-tx"),
            "{e}"
        );
        node.0.borrow_mut().foreign.clear();
        let mined = |_: &Outgoing| Some(201);
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(205, &mined),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("already in block 201"), "{e}");
        assert!(
            node.log().is_empty(),
            "nothing prepared or sent: {:?}",
            node.log()
        );
        assert!(w.outbox[0].publication.is_none());
    }

    /// Spec §7.2 Δ13: when the node would refuse the reveal, nothing is sent. The payment goes back to
    /// waiting, a sync sends nothing, its notes stay reserved, and it can be published later.
    #[test]
    fn a_refused_pair_leaves_the_payment_waiting() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        let before = w.clone();
        for (why, advice) in [
            (
                "too-large-cluster",
                "After the next block, run `pbit publish --id 1`",
            ),
            (
                "mempool min fee not met",
                "`pbit publish --id 1 --feerate <N>`",
            ),
            ("datacarrier", "Try again later with `pbit publish --id 1`"),
        ] {
            node.0.borrow_mut().fault = Some(Fault::RevealRefused(why));
            let mut saved = None;
            let e = publish(
                &mut w,
                &SEED,
                &node,
                1,
                &at(200, &never_accepted),
                1.0,
                &mut |w| {
                    saved = Some(w.clone());
                    Ok(())
                },
            )
            .unwrap_err()
            .to_string();
            assert!(
                e.contains("Nothing was sent") && e.contains(advice) && e.contains(why),
                "{e}"
            );
            assert_eq!(w, before, "as if never published");
            assert_eq!(saved.as_ref(), Some(&before), "also on disk");
        }
        assert!(reconcile(&mut w, 200, &never_accepted, &node, Resend::Yes).is_empty());
        assert!(node.0.borrow().mempool.is_empty());
        assert_eq!(reserved_nfs(&w, 200).len(), 2);
        node.0.borrow_mut().fault = None;
        publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        assert_eq!(node.0.borrow().mempool.len(), 2);
    }

    /// The commit went out and the reveal did not: the payment stays published, the user is told that it
    /// is half sent, and the next sync sends only the reveal.
    #[test]
    fn a_half_sent_pair_is_finished_by_the_next_sync() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        node.0.borrow_mut().fault = Some(Fault::RevealLost);
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("only half sent") && e.contains("insufficient fee"),
            "{e}"
        );
        assert!(!e.contains("Nothing was sent"), "{e}");
        let p = w.outbox[0].publication.clone().expect("kept");
        assert_eq!(w.outbox[0].status, HALF_SENT);
        assert_eq!(node.0.borrow().mempool, vec![p.commit.txid.clone()]);
        let msgs = reconcile(&mut w, 200, &never_accepted, &node, Resend::Yes);
        assert!(
            msgs[0].contains("sent 1 Bitcoin transaction(s)"),
            "{msgs:?}"
        );
        assert_eq!(node.0.borrow().mempool, vec![p.commit.txid, p.reveal.txid]);
        assert_eq!(w.outbox[0].status, PUBLISHED);
    }

    /// The node stops answering while the pair is sent: the outcome is unknown, so the signed pair stays
    /// in the wallet. A sync that meets a refusal sends nothing and keeps it too.
    #[test]
    fn an_unknown_outcome_keeps_the_signed_pair() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344)]);
        node.0.borrow_mut().fault = Some(Fault::NodeDown);
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("stopped answering"), "{e}");
        assert!(w.outbox[0].publication.is_some());
        node.0.borrow_mut().fault = Some(Fault::RevealRefused("too-large-cluster"));
        let msgs = reconcile(&mut w, 200, &never_accepted, &node, Resend::Yes);
        assert!(msgs[0].contains("too-large-cluster"), "{msgs:?}");
        assert!(w.outbox[0].publication.is_some() && node.0.borrow().mempool.is_empty());
        node.0.borrow_mut().fault = None;
        let msgs = reconcile(&mut w, 200, &never_accepted, &node, Resend::Yes);
        assert!(
            msgs[0].contains("sent 2 Bitcoin transaction(s)"),
            "{msgs:?}"
        );
    }

    /// A record of the Groth16 version (0x00) can never be accepted: it is not published, its notes are
    /// not reserved, and the next sync removes it. One with a commit on the chain stays until the user
    /// takes the bitcoin back. A record of a newer version is not judged.
    #[test]
    fn records_of_an_older_version_are_dropped_and_release_their_notes() {
        let node = FakeNode::new(200);
        let old = |tag: u8| {
            let mut o = record(tag, 344);
            o.record_hex = hex::encode([&[0u8][..], &vec![tag; 663]].concat());
            o
        };
        let mut exported = old(1);
        exported.exported_at_height = Some(190);
        let mut newer = record(4, 344);
        newer.record_hex.replace_range(..2, "02");
        let mut w = wallet(vec![exported, old(2), record(3, 344), newer]);
        let kept: Vec<String> = [3, 4]
            .iter()
            .flat_map(|t| record(*t, 344).nullifiers)
            .collect();
        assert_eq!(
            reserved_nfs(&w, 200),
            kept,
            "released before the first sync"
        );
        let e = publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap_err()
        .to_string();
        assert!(e.contains("older version of this wallet"), "{e}");
        assert!(node.log().is_empty(), "nothing prepared or sent");

        // payment 2 was self-published by the old wallet: its commit is mined, its reveal is lost
        let payload = payload_of(&w.outbox[1]).unwrap();
        let pre = node
            .prepare(&commit_key_for_payload(&SEED, &payload), &payload, 1.0)
            .unwrap();
        node.broadcast(&[&pre.commit]).unwrap();
        w.outbox[1].publication = Some(Publication {
            commit: pre.commit,
            commit_vout: pre.commit_vout,
            reveal: pre.reveal,
            cancel: None,
        });
        node.mine(1);
        let msgs = reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        let ids = |w: &WalletFile| w.outbox.iter().map(|o| o.id).collect::<Vec<_>>();
        assert_eq!(ids(&w), vec![2, 3, 4], "{msgs:?}");
        assert!(msgs[0].starts_with(&obsolete_text(1)), "{msgs:?}");
        assert!(msgs[1].contains("run `pbit cancel 2`"), "{msgs:?}");
        assert!(node.0.borrow().mempool.is_empty(), "no reveal is sent");
        cancel(&mut w, &SEED, &node, 2, 1.0, &mut no_save()).unwrap();
        node.mine(FINAL_CONFIRMATIONS);
        let msgs = reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        assert_eq!(ids(&w), vec![3, 4], "{msgs:?}");
    }

    /// `pbit cancel` refuses a revealed payment and a record never self-published; a commit that never
    /// reached the node is sent first, then swept.
    #[test]
    fn cancel_cases() {
        let node = FakeNode::new(200);
        let mut w = wallet(vec![record(1, 344), record(2, 344), record(3, 344)]);
        assert!(cancel(&mut w, &SEED, &node, 1, 1.0, &mut no_save())
            .unwrap_err()
            .to_string()
            .contains("not self-published"));
        publish(
            &mut w,
            &SEED,
            &node,
            1,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        assert!(cancel(&mut w, &SEED, &node, 1, 1.0, &mut no_save())
            .unwrap_err()
            .to_string()
            .contains("already revealed"));
        let p2 = publish(
            &mut w,
            &SEED,
            &node,
            2,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        node.0.borrow_mut().mempool.clear(); // both dropped
        reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::No);
        assert!(
            node.0.borrow().mempool.is_empty(),
            "the sync before a cancel sends nothing again"
        );
        let tx = cancel(&mut w, &SEED, &node, 2, 1.0, &mut no_save()).unwrap();
        assert_eq!(
            node.0.borrow().mempool,
            vec![p2.commit.txid.clone(), tx.txid]
        );
        // a commit whose coins went elsewhere can never be mined: released once the conflict is final
        let p3 = publish(
            &mut w,
            &SEED,
            &node,
            3,
            &at(200, &never_accepted),
            1.0,
            &mut no_save(),
        )
        .unwrap();
        node.0
            .borrow_mut()
            .mempool
            .retain(|t| *t != p3.commit.txid && *t != p3.reveal.txid);
        node.0
            .borrow_mut()
            .conflicted
            .insert(p3.commit.txid.clone(), FINAL_CONFIRMATIONS);
        node.mine(145);
        let msgs = reconcile(&mut w, node.tip(), &never_accepted, &node, Resend::Yes);
        assert!(
            msgs.contains(
                &"Payment #3 expired without being accepted on chain; its funds are free again."
                    .to_string()
            ),
            "{msgs:?}"
        );
    }
}
