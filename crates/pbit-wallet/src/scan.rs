//! Full scan (spec §6.4, §10): every record from the birth height, no query about specific records.
//! The cache is rebuilt from scratch on each sync, so it depends only on the seed and the ledger
//! (reorgs are handled by the ledger; the wallet keeps no state of its own about them).
use crate::backend::{Chain, ChainRecord};
use crate::store::{Cache, Event, OwnedNote};
use bitcoin::secp256k1::SecretKey;
use pbit_core::encryption::{shared_secret, try_decrypt};
use pbit_core::field::fr_to_le;
use pbit_core::note::{rcm_from_rseed, rho_out, Note};
use pbit_core::record::Kind;
use pbit_core::Fr;
use std::collections::HashMap;

/// Incoming-view plus nullifier key: what scanning needs (no spending key).
pub struct ViewKeys {
    pub a_pk: Fr,
    pub nk: Fr,
    pub ivk_enc: SecretKey,
    pub asset: Fr,
}

/// Window for the anonymity-set hint.
pub const HINT_WINDOW: u32 = 144;

#[derive(Clone, Debug, PartialEq)]
pub struct Found {
    pub output: u8,
    pub note: Note,
    pub cm: Fr,
    pub nf: Fr,
}

/// Outputs of `rec` that belong to `keys`: AEAD opens AND the recomputed commitment matches cm_j.
pub fn own_outputs(keys: &ViewKeys, rec: &pbit_core::record::Record) -> Vec<Found> {
    let Some(shared) = shared_secret(&keys.ivk_enc, &rec.epk) else {
        return vec![];
    };
    let mut out = Vec::new();
    for j in 0u8..3 {
        let Some(pt) = try_decrypt(&shared, &rec.epk, &rec.ct[j as usize], j) else {
            continue;
        };
        if pt.asset != keys.asset {
            continue;
        }
        let note = Note {
            owner: keys.a_pk,
            v: pt.v,
            asset: pt.asset,
            rho: rho_out(&rec.nf[0], &rec.nf[1], j),
            rcm: rcm_from_rseed(&pt.rseed),
        };
        let cm = note.cm();
        if cm != rec.cm[j as usize] {
            continue; // readable but not the committed note: ignore (spec §6.4 recipient check)
        }
        let nf = note.nullifier(&keys.nk);
        out.push(Found {
            output: j,
            note,
            cm,
            nf,
        });
    }
    out
}

fn hex_fr(x: &Fr) -> String {
    hex::encode(fr_to_le(x))
}

/// Rebuild the cache from the ledger's records since `birth`.
pub fn rescan(keys: &ViewKeys, chain: &dyn Chain, birth: u32) -> Cache {
    let tip = chain.tip();
    let records = chain.records_since(birth);
    let mut notes: Vec<OwnedNote> = Vec::new();
    let mut by_nf: HashMap<String, usize> = HashMap::new();
    let mut events = Vec::new();
    for r in &records {
        apply_record(keys, r, &mut notes, &mut by_nf, &mut events);
    }
    // the hint counts every record in the window, also those before this wallet's birth height
    let hint_from = tip
        .map(|(h, _)| h.saturating_sub(HINT_WINDOW - 1))
        .unwrap_or(0);
    let recent_record_heights = chain
        .records_since(hint_from)
        .iter()
        .map(|r| r.height)
        .collect();
    Cache {
        synced_height: tip.map(|t| t.0),
        synced_hash: tip.map(|t| hex::encode(t.1)),
        notes,
        events,
        recent_record_heights,
    }
}

fn apply_record(
    keys: &ViewKeys,
    r: &ChainRecord,
    notes: &mut Vec<OwnedNote>,
    by_nf: &mut HashMap<String, usize>,
    events: &mut Vec<Event>,
) {
    // 1. spends of my notes
    let mut spent_value: u64 = 0;
    for nf in &r.record.nf {
        if let Some(&i) = by_nf.get(&hex_fr(nf)) {
            notes[i].spent_height = Some(r.height);
            spent_value += notes[i].v;
        }
    }
    // 2. my outputs
    let found = own_outputs(keys, &r.record);
    let received: u64 = found.iter().map(|f| f.note.v).sum();
    for f in found {
        if f.note.v == 0 {
            continue; // zero-value self notes (output 2 without relayer) are never spent as real inputs
        }
        let n = OwnedNote {
            cm: hex_fr(&f.cm),
            position: r.cm_positions[f.output as usize],
            v: f.note.v,
            rho: hex_fr(&f.note.rho),
            rcm: hex_fr(&f.note.rcm),
            nf: hex_fr(&f.nf),
            height: r.height,
            txid: r.txid.clone(),
            output: f.output,
            spent_height: None,
        };
        by_nf.insert(n.nf.clone(), notes.len());
        notes.push(n);
    }
    // 3. history, in plain terms
    let ev = |kind: &str, amount: u64| Event {
        height: r.height,
        txid: r.txid.clone(),
        kind: kind.into(),
        amount,
    };
    if spent_value > 0 {
        let burned = if r.record.kind == Kind::Burn {
            r.record.v_pub_out
        } else {
            0
        };
        if burned > 0 {
            events.push(ev("burned", burned));
        }
        let sent = spent_value.saturating_sub(received).saturating_sub(burned);
        if sent > 0 {
            events.push(ev("sent", sent));
        }
    } else if received > 0 {
        events.push(ev(
            if r.record.kind == Kind::Mint {
                "received (mint)"
            } else {
                "received"
            },
            received,
        ));
    }
}

/// Spendable now: unspent, inside the anchor tree, not reserved by a record waiting in the outbox.
pub fn spendable<'a>(
    cache: &'a Cache,
    anchor_height: u32,
    reserved_nfs: &[String],
) -> Vec<&'a OwnedNote> {
    cache
        .notes
        .iter()
        .filter(|n| {
            n.spent_height.is_none() && n.height <= anchor_height && !reserved_nfs.contains(&n.nf)
        })
        .collect()
}
