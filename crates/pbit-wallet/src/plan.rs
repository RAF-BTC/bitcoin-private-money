//! Pure spending decisions: anchor height, input selection, output layout (spec §5, §10).
//! R_transfer v0.1 has 2 inputs and 3 outputs:
//!   input 0  always a real note (C14);  input 1  a second real note or a zero-value dummy;
//!   output 0 recipient;  output 1 change to self;  output 2 relayer fee, or a zero-value note to self.
//! The output values themselves are computed in `transfer::build` (conservation C10).
use std::fmt;

/// Minimum confirmations of the anchor block (spec 0.8 §10, Δ8: depth >= 6, so that a relayer may
/// batch the record with other users' records; C REVIEW-of-A-code R-1).
pub const ANCHOR_CONFIRMATIONS: u32 = 6;

/// Highest anchor with at least `confirmations` confirmations (the tip has 1).
pub fn anchor_height(tip: u32, confirmations: u32) -> Option<u32> {
    (tip + 1).checked_sub(confirmations)
}

/// Anchor for a record built when the chain tip is `tip` (spec 0.8 §10: depth >= 6 confirmations;
/// spec §8.5.1: `root(h)` is the empty root for every h < activation, and the lowest usable anchor is
/// `activation_height - 1`, the normal case for the first MINT). `None` while that block does not exist.
pub fn choose_anchor(tip: u32, activation_height: u32) -> Option<u32> {
    let floor = activation_height.saturating_sub(1);
    if tip < floor {
        return None;
    }
    Some(anchor_height(tip, ANCHOR_CONFIRMATIONS).map_or(floor, |a| a.max(floor)))
}

/// Blocks to wait until notes inside the anchor tree cover `needed` with at most two notes, or `None`
/// if the unspent notes can never cover it. `notes` = (value, height) of every unspent, unreserved
/// note, also those too recent to spend now. 0 means "spendable now".
pub fn blocks_until_spendable(
    notes: &[(u64, u32)],
    needed: u64,
    tip: u32,
    activation_height: u32,
) -> Option<u32> {
    let newest = notes.iter().map(|n| n.1).max()?;
    let last_wait = (newest + ANCHOR_CONFIRMATIONS).saturating_sub(tip + 1);
    (0..=last_wait).find(|&wait| {
        let Some(anchor) = choose_anchor(tip + wait, activation_height) else {
            return false;
        };
        let cands: Vec<Candidate> = notes
            .iter()
            .enumerate()
            .filter(|(_, n)| n.1 <= anchor)
            .map(|(i, n)| Candidate { index: i, v: n.0 })
            .collect();
        select_inputs(&cands, needed).is_ok()
    })
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub index: usize,
    pub v: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectError {
    /// Spendable total is below what is needed.
    Insufficient { needed: u64, spendable: u64 },
    /// Enough value exists, but not in at most two notes.
    TooFragmented { needed: u64, best_two: u64 },
}

impl fmt::Display for SelectError {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self {
            SelectError::Insufficient { needed, spendable } =>
                write!(f, "Not enough funds: need {needed}, spendable now {spendable}."),
            SelectError::TooFragmented { needed, best_two } => write!(
                f,
                "A payment can use at most two notes; your two largest add up to {best_two}, need {needed}. \
                 Send a smaller amount, or send to yourself first to merge notes."
            ),
        }
    }
}

/// Pick at most two notes covering `needed`. Prefer one note (the smallest that covers it),
/// otherwise the pair with the smallest sum that covers it. `needed` must be > 0.
pub fn select_inputs(
    cands: &[Candidate],
    needed: u64,
) -> Result<(Candidate, Option<Candidate>), SelectError> {
    let spendable: u64 = cands
        .iter()
        .map(|c| c.v as u128)
        .sum::<u128>()
        .min(u64::MAX as u128) as u64;
    if let Some(one) = cands
        .iter()
        .filter(|c| c.v >= needed && c.v > 0)
        .min_by_key(|c| (c.v, c.index))
    {
        return Ok((*one, None));
    }
    let mut best: Option<(u128, Candidate, Candidate)> = None;
    for (i, a) in cands.iter().enumerate() {
        for b in &cands[i + 1..] {
            let sum = a.v as u128 + b.v as u128;
            if sum >= needed as u128 && best.map_or(true, |(s, _, _)| sum < s) {
                let (big, small) = if a.v >= b.v { (*a, *b) } else { (*b, *a) };
                best = Some((sum, big, small));
            }
        }
    }
    match best {
        Some((_, big, small)) => Ok((big, Some(small))),
        None if spendable >= needed => {
            let mut v: Vec<u64> = cands.iter().map(|c| c.v).collect();
            v.sort_unstable_by(|a, b| b.cmp(a));
            Err(SelectError::TooFragmented {
                needed,
                best_two: v.iter().take(2).sum(),
            })
        }
        None => Err(SelectError::Insufficient { needed, spendable }),
    }
}

/// Bitcoin fee rate for publishing. Spec §8.2 V-1 (Δ4): a carrier transaction paying less than the
/// manifest's `min_carrier_feerate` is mined but all its records are ignored, so the user would lose
/// the Bitcoin fee and the payment would not happen.
pub fn check_feerate(feerate_sat_vb: f64, min_carrier_feerate: u64) -> Result<f64, String> {
    let min = min_carrier_feerate as f64;
    if !feerate_sat_vb.is_finite() || feerate_sat_vb < min {
        return Err(format!(
            "Fee rate {feerate_sat_vb} sat/vB is below this network's minimum of {min} sat/vB. \
             Payments published below the minimum are mined but ignored, and the Bitcoin fee is lost. \
             Use --feerate {min} or higher."
        ));
    }
    Ok(feerate_sat_vb)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn c(index: usize, v: u64) -> Candidate {
        Candidate { index, v }
    }

    #[test]
    fn anchor_has_six_confirmations() {
        assert_eq!(anchor_height(200, ANCHOR_CONFIRMATIONS), Some(195));
        assert_eq!(anchor_height(5, ANCHOR_CONFIRMATIONS), Some(0));
        assert_eq!(anchor_height(4, ANCHOR_CONFIRMATIONS), None);
    }

    #[test]
    fn wait_until_spendable() {
        // tip 200: anchor 195. A note of 37 mined at 199 is spendable when the anchor reaches 199, i.e. at tip 204.
        assert_eq!(blocks_until_spendable(&[(37, 199)], 12, 200, 1), Some(4));
        assert_eq!(blocks_until_spendable(&[(37, 190)], 12, 200, 1), Some(0));
        // two notes, the second one recent: the pair is needed, so wait for the recent one
        assert_eq!(
            blocks_until_spendable(&[(10, 150), (10, 200)], 15, 200, 1),
            Some(5)
        );
        // never enough
        assert_eq!(
            blocks_until_spendable(&[(10, 150), (10, 200)], 25, 200, 1),
            None
        );
        assert_eq!(blocks_until_spendable(&[], 1, 200, 1), None);
    }

    #[test]
    fn anchor_floor_is_activation_minus_one() {
        // activation at 115: the ledger's first block is 114 (empty root)
        assert_eq!(choose_anchor(113, 115), None, "block 114 not mined yet");
        assert_eq!(
            choose_anchor(114, 115),
            Some(114),
            "first MINT: anchor on the block before activation"
        );
        assert_eq!(choose_anchor(115, 115), Some(114));
        assert_eq!(choose_anchor(119, 115), Some(114));
        assert_eq!(
            choose_anchor(120, 115),
            Some(115),
            "6 confirmations once the chain is long enough"
        );
        assert_eq!(choose_anchor(200, 115), Some(195));
        assert_eq!(choose_anchor(0, 0), Some(0));
        assert_eq!(choose_anchor(10, 1), Some(5));
    }

    #[test]
    fn single_note_preferred_smallest_that_covers() {
        let cs = [c(0, 100), c(1, 40), c(2, 63)];
        assert_eq!(select_inputs(&cs, 37), Ok((c(1, 40), None)));
        assert_eq!(select_inputs(&cs, 63), Ok((c(2, 63), None)));
    }

    #[test]
    fn pair_when_no_single_note_covers() {
        let cs = [c(0, 30), c(1, 25), c(2, 20)];
        // 45 = 25 + 20 is the smallest covering pair; input 0 is the larger note
        assert_eq!(select_inputs(&cs, 45), Ok((c(1, 25), Some(c(2, 20)))));
        assert_eq!(select_inputs(&cs, 55), Ok((c(0, 30), Some(c(1, 25)))));
    }

    #[test]
    fn errors_are_distinguished() {
        let cs = [c(0, 10), c(1, 10), c(2, 10)];
        assert_eq!(
            select_inputs(&cs, 25),
            Err(SelectError::TooFragmented {
                needed: 25,
                best_two: 20
            })
        );
        assert_eq!(
            select_inputs(&cs, 31),
            Err(SelectError::Insufficient {
                needed: 31,
                spendable: 30
            })
        );
        assert_eq!(
            select_inputs(&[], 1),
            Err(SelectError::Insufficient {
                needed: 1,
                spendable: 0
            })
        );
    }

    #[test]
    fn feerate_floor() {
        assert_eq!(check_feerate(1.0, 1), Ok(1.0));
        assert_eq!(check_feerate(2.5, 1), Ok(2.5));
        assert!(check_feerate(0.99, 1)
            .unwrap_err()
            .contains("minimum of 1 sat/vB"));
        assert!(check_feerate(0.1, 1).is_err());
        assert!(check_feerate(f64::NAN, 1).is_err());
        assert!(check_feerate(f64::INFINITY, 1).is_err());
    }
}
