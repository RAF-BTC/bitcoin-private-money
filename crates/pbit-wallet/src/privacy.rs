//! Privacy prompts (spec §10, from F REVIEW-wave1 §4). Short, plain-language messages.
use rand::Rng;
use std::time::Duration;

pub const SELF_PUBLISH_WARNING: &str =
    "Privacy: publishing yourself pays the Bitcoin fee from your own Bitcoin wallet. \
     Anyone can see that this payment came from that wallet. Use a relayer to avoid this.";

/// What to do when the relayer that received a record stays silent (spec §10 Δ10, F URGENT 19).
/// The record's notes stay reserved until it expires, so it cannot be rebuilt for another relayer.
pub fn silent_relayer_help(id: u32, expiry_height: u32) -> String {
    format!(
        "You have two options:\n\
         \x20 (a) Send the same file to another relayer that accepts unpaid records (an option relayers can \
         turn on). The fee in the record still goes to your first relayer, so the second one works for \
         free. Your privacy is kept.\n\
         \x20 (b) Publish it yourself: `pbit publish --id {id}`. {SELF_PUBLISH_WARNING}\n\
         The funds of this payment stay locked until block {expiry_height}: until then the record can \
         still be published, so the wallet will not spend them again."
    )
}

pub const BURN_WARNING: &str =
    "Privacy: leaving the private pool is public. The amount and the destination will be visible to everyone.";

/// True when a public amount equals an amount that entered this wallet (receipt or mint):
/// an observer can match them (F: likelihood ratio 20-87 for equal amounts).
pub fn amount_matches_receipt(amount: u64, receipts: &[u64]) -> bool {
    receipts.contains(&amount)
}

pub const MATCHING_AMOUNT_WARNING: &str =
    "Privacy: this amount equals an amount you received. Observers can link the two. \
     Consider a different amount or splitting it.";

/// Suggested wait before a public exit: log-uniform between 2 h and 48 h (high variance,
/// no fixed minimum that an observer could exploit; F REVIEW-wave1 R4).
pub fn suggested_delay<R: Rng>(rng: &mut R) -> Duration {
    let (lo, hi) = ((2.0f64 * 3600.0).ln(), (48.0f64 * 3600.0).ln());
    Duration::from_secs(rng.gen_range(lo..hi).exp() as u64)
}

pub fn format_delay(d: Duration) -> String {
    let m = d.as_secs() / 60;
    if m >= 120 {
        format!("about {} hours", (m + 30) / 60)
    } else {
        format!("about {m} minutes")
    }
}

/// Anonymity-set hint: number of valid records in the last `window` blocks (spec §10).
pub fn anonymity_hint(recent_records: usize, window: u32) -> String {
    let level = match recent_records {
        0..=9 => "very weak",
        10..=99 => "weak",
        100..=999 => "moderate",
        _ => "good",
    };
    format!(
        "Privacy level: {level} ({recent_records} private records in the last {window} blocks)."
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::{rngs::StdRng, SeedableRng};

    #[test]
    fn delay_range_and_variance() {
        let mut rng = StdRng::seed_from_u64(1);
        let ds: Vec<u64> = (0..2000)
            .map(|_| suggested_delay(&mut rng).as_secs())
            .collect();
        assert!(ds.iter().all(|d| (7200..=172_800).contains(d)));
        let short = ds.iter().filter(|d| **d < 6 * 3600).count();
        let long = ds.iter().filter(|d| **d > 24 * 3600).count();
        assert!(
            short > 400 && long > 300,
            "log-uniform: both tails populated ({short}, {long})"
        );
    }

    #[test]
    fn matching_amounts_and_hints() {
        assert!(amount_matches_receipt(37, &[100, 37]));
        assert!(!amount_matches_receipt(36, &[100, 37]));
        assert!(anonymity_hint(3, 144).contains("very weak"));
        assert!(anonymity_hint(1500, 144).contains("good"));
        assert_eq!(format_delay(Duration::from_secs(5 * 3600)), "about 5 hours");
    }
}
