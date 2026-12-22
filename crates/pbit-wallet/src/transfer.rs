//! Build a record: TRANSFER, MINT or BURN (spec §5, §6). The record is complete and proven here;
//! publishing it (self or relayer) is a separate step, so the user can choose and the outbox can
//! keep it across restarts.
use crate::backend::{Chain, InputWitness, OutputWitness, Prover, TransferWitness};
use crate::plan::{self, Candidate};
use crate::store::OwnedNote;
use anyhow::{anyhow, bail, Context, Result};
use bitcoin::secp256k1::{Keypair, Message, PublicKey, Secp256k1, SecretKey};
use pbit_core::encryption::{encrypt_outputs, NotePlaintext};
use pbit_core::field::{fr_from_le_bytes_mod_order, fr_from_le_canonical};
use pbit_core::merkle::{MerklePath, DEPTH};
use pbit_core::note::{rcm_from_rseed, rho_out, Address, Note};
use pbit_core::record::{Kind, Record, PROOF_LEN, RECORD_VERSION};
use pbit_core::{Fr, MAGIC_REGTEST};
use rand::RngCore;

pub struct SpendKeys {
    pub ask: Fr,
    pub nsk: Fr,
    pub nk: Fr,
    pub a_pk: Fr,
    pub pk_enc: PublicKey,
}

pub enum Request<'a> {
    Transfer {
        to: Address,
        amount: u64,
        relayer: Option<(Address, u64)>,
    },
    Mint {
        to: Address,
        amount: u64,
        issuer_key: &'a SecretKey,
    },
    Burn {
        amount: u64,
        dest: Vec<u8>,
        relayer: Option<(Address, u64)>,
    },
}

pub struct Built {
    pub record: Record,
    pub nullifiers: [Fr; 2],
}

pub struct Params {
    pub asset: Fr,
    /// From the manifest: anchors below `activation_height - 1` do not exist (spec §8.5.1).
    pub activation_height: u32,
    pub vk_index: u8,
    /// Blocks after the current tip in which the record may still be included (user-chosen deadline).
    pub expiry_blocks: u32,
}

fn random_fr() -> Fr {
    let mut b = [0u8; 64];
    rand::rngs::OsRng.fill_bytes(&mut b);
    fr_from_le_bytes_mod_order(&b)
}
fn random_rseed() -> [u8; 32] {
    let mut b = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut b);
    b
}
fn fr_hex(s: &str) -> Result<Fr> {
    let b: [u8; 32] = hex::decode(s)?
        .try_into()
        .map_err(|_| anyhow!("bad field element in cache"))?;
    Ok(fr_from_le_canonical(&b)?)
}

/// A zero-value input: not in the tree. Its nullifier enters the ledger's set like any other, so `rho`
/// and `rcm` are fresh randomness for every record, never derived from the seed or a counter: a restored
/// wallet would repeat them and its record would be refused (spec §5 Δ14).
fn dummy_input(keys: &SpendKeys, asset: Fr) -> (InputWitness, Fr) {
    let note = Note {
        owner: keys.a_pk,
        v: 0,
        asset,
        rho: random_fr(),
        rcm: random_fr(),
    };
    let nf = note.nullifier(&keys.nk);
    let path = MerklePath {
        siblings: [Fr::from(0u64); DEPTH],
        bits: [false; DEPTH],
    };
    (
        InputWitness {
            v: 0,
            rho: note.rho,
            rcm: note.rcm,
            path,
        },
        nf,
    )
}

const INCOMPLETE_CHAIN_DATA: &str =
    "The saved copy of the chain is incomplete. Delete ledger.json in the wallet directory and run `pbit sync`.";

fn real_input(
    chain: &dyn Chain,
    keys: &SpendKeys,
    asset: Fr,
    n: &OwnedNote,
    anchor_height: u32,
) -> Result<(InputWitness, Fr)> {
    let note = Note {
        owner: keys.a_pk,
        v: n.v,
        asset,
        rho: fr_hex(&n.rho)?,
        rcm: fr_hex(&n.rcm)?,
    };
    let nf = note.nullifier(&keys.nk);
    if nf != fr_hex(&n.nf)? {
        bail!(
            "Wallet cache is inconsistent with your keys. Delete cache.json and run `pbit sync`."
        );
    }
    let path = chain
        .path_at(n.position, anchor_height)
        .context(INCOMPLETE_CHAIN_DATA)?;
    Ok((
        InputWitness {
            v: n.v,
            rho: note.rho,
            rcm: note.rcm,
            path,
        },
        nf,
    ))
}

/// Spec §8.5.3: a MINT must create and a BURN must remove a positive public amount; transfers must
/// pay something. Checked before any note is selected or any proof is built.
pub fn check_public_amount(req: &Request) -> Result<()> {
    match req {
        Request::Mint { amount: 0, .. } => {
            bail!("A mint must create at least 1 unit; a mint of 0 is invalid.")
        }
        Request::Burn { amount: 0, .. } => {
            bail!("Leaving the pool needs an amount of at least 1; a burn of 0 is invalid.")
        }
        Request::Transfer { amount: 0, .. } => bail!("Amount must be at least 1."),
        _ => Ok(()),
    }
}

pub const INVALID_PROOF: &str = "The wallet made a proof that does not pass its own check. The payment was \
     discarded; nothing was stored, exported or published. Try again; if it happens again, install the wallet again.";

/// Build and prove one record. `notes` are the spendable notes (see `scan::spendable`).
pub fn build(
    chain: &dyn Chain,
    prover: &dyn Prover,
    keys: &SpendKeys,
    params: &Params,
    notes: &[&OwnedNote],
    req: Request,
) -> Result<Built> {
    let (tip, _) = chain
        .tip()
        .context("The wallet is not synced. Run `pbit sync`.")?;
    check_public_amount(&req)?;
    let anchor_height = plan::choose_anchor(tip, params.activation_height).with_context(|| {
        format!(
            "This network is not active yet: wait until block {} is mined.",
            params.activation_height.saturating_sub(1)
        )
    })?;
    let anchor = chain.anchor(anchor_height).context(INCOMPLETE_CHAIN_DATA)?;
    let asset = params.asset;
    let self_addr = Address {
        a_pk: keys.a_pk,
        pk_enc: keys.pk_enc,
    };

    // public values and what the private inputs must cover
    let (kind, v_pub_in, v_pub_out, dest, needed, recipient, recipient_value, relayer) = match &req
    {
        Request::Transfer {
            to,
            amount,
            relayer,
        } => {
            let fee = relayer.as_ref().map_or(0, |r| r.1);
            (
                Kind::Transfer,
                0,
                0,
                vec![],
                amount.checked_add(fee).context("amount too large")?,
                to.clone(),
                *amount,
                relayer.clone(),
            )
        }
        Request::Mint { to, amount, .. } => {
            (Kind::Mint, *amount, 0, vec![], 0, to.clone(), *amount, None)
        }
        Request::Burn {
            amount,
            dest,
            relayer,
        } => {
            if dest.len() > 80 {
                bail!("Destination too long (max 80 bytes).");
            }
            let fee = relayer.as_ref().map_or(0, |r| r.1);
            (
                Kind::Burn,
                0,
                *amount,
                dest.clone(),
                amount.checked_add(fee).context("amount too large")?,
                self_addr.clone(),
                0,
                relayer.clone(),
            )
        }
    };

    // inputs: input 0 is a real note unless value enters publicly (MINT), C14
    let (in0, in1): (Option<&OwnedNote>, Option<&OwnedNote>) = if needed == 0 {
        (None, None)
    } else {
        let cands: Vec<Candidate> = notes
            .iter()
            .enumerate()
            .map(|(i, n)| Candidate { index: i, v: n.v })
            .collect();
        let (a, b) = plan::select_inputs(&cands, needed).map_err(|e| anyhow!("{e}"))?;
        (Some(notes[a.index]), b.map(|c| notes[c.index]))
    };
    let inputs_total = in0.map_or(0, |n| n.v) + in1.map_or(0, |n| n.v);
    let (w0, nf0) = match in0 {
        Some(n) => real_input(chain, keys, asset, n, anchor_height)?,
        None => dummy_input(keys, asset),
    };
    let (w1, nf1) = match in1 {
        Some(n) => real_input(chain, keys, asset, n, anchor_height)?,
        None => dummy_input(keys, asset),
    };

    // outputs: 0 recipient, 1 change to self, 2 relayer fee or zero-value self note
    let fee = relayer.as_ref().map_or(0, |r| r.1);
    let change = (inputs_total + v_pub_in)
        .checked_sub(recipient_value + v_pub_out + fee)
        .context("inputs do not cover the payment")?;
    let fee_addr = relayer.as_ref().map_or(self_addr.clone(), |r| r.0.clone());
    let owners = [recipient.clone(), self_addr.clone(), fee_addr];
    let values = [recipient_value, change, fee];
    let rseeds = [random_rseed(), random_rseed(), random_rseed()];
    let mut cms = [Fr::from(0u64); 3];
    let mut outs = Vec::with_capacity(3);
    for j in 0..3 {
        let rcm = rcm_from_rseed(&rseeds[j]);
        let note = Note {
            owner: owners[j].a_pk,
            v: values[j],
            asset,
            rho: rho_out(&nf0, &nf1, j as u8),
            rcm,
        };
        cms[j] = note.cm();
        outs.push(OutputWitness {
            owner: owners[j].a_pk,
            v: values[j],
            rcm,
        });
    }
    let pts: [NotePlaintext; 3] = std::array::from_fn(|j| NotePlaintext {
        v: values[j],
        rseed: rseeds[j],
        asset,
    });
    // Spec 0.7 §8.5.9: a fresh ephemeral key for every record, never reused or derived.
    let esk = SecretKey::new(&mut rand::rngs::OsRng);
    let (epk, ct) = encrypt_outputs(
        &esk,
        &[owners[0].pk_enc, owners[1].pk_enc, owners[2].pk_enc],
        &pts,
    );

    let mut record = Record {
        record_version: RECORD_VERSION,
        kind,
        vk_index: params.vk_index,
        anchor_height,
        expiry_height: tip.saturating_add(params.expiry_blocks),
        nf: [nf0, nf1],
        cm: cms,
        epk,
        ct,
        proof: [0u8; PROOF_LEN],
        v_pub_in,
        v_pub_out,
        issuer_sig: if kind == Kind::Mint {
            Some([0u8; 64])
        } else {
            None
        },
        dest,
        memo: vec![],
    };
    let ext_hash = record.ext_hash(&MAGIC_REGTEST, &prover.vk_id(), &anchor.block_hash);
    let asset_pub = if kind == Kind::Transfer {
        Fr::from(0u64)
    } else {
        asset
    };
    let public = record.public_inputs(anchor.root, asset_pub, ext_hash);
    let outputs: [OutputWitness; 3] = outs.try_into().map_err(|_| anyhow!("three outputs"))?;
    let witness = TransferWitness {
        ask: keys.ask,
        nsk: keys.nsk,
        asset,
        inputs: [w0, w1],
        outputs,
    };
    record.proof = prover.prove(&public, &witness)?;
    // Spec §10, "Own proofs": a guard against a faulty build; such a record never leaves this function.
    if !prover.verify(&public, &record.proof) {
        bail!("{INVALID_PROOF}");
    }
    if let Request::Mint { issuer_key, .. } = req {
        let secp = Secp256k1::new();
        let kp = Keypair::from_secret_key(&secp, issuer_key);
        let sig = secp.sign_schnorr_no_aux_rand(&Message::from_digest(record.mint_sighash()), &kp);
        record.issuer_sig = Some(*sig.as_ref());
    }
    Ok(Built {
        record,
        nullifiers: [nf0, nf1],
    })
}
