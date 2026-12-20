// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The terms a stake shows before the user agrees
//! (`MARKET_STAKE_ENTRY.md` SL-D10).
//!
//! Distinct from `staking_lines`, which prints work already in flight. This
//! is the disclosure that precedes the stake.

use shekyl_units::AtomicUnitsString;
use shekyl_wallet_rpc::stake_request::{StakePosture, StakeQuoteResult};

use super::super::format_amount;

/// How many shards the disclosure names before it counts the rest. The
/// stake's reply names every one.
const SHARDS_NAMED: usize = 16;

/// Days in the calendar year the "about N days" line speaks in. The chain's
/// year is [`shekyl_economics::economic_params`]'s block count; this is the
/// calendar the sentence uses.
const CALENDAR_DAYS_PER_YEAR: u64 = 365;

/// A decimal gigabyte, the unit disks are sold in.
const DECIMAL_GIGABYTE: u64 = 1_000_000_000;

/// A decimal megabyte, so a gigabyte prints with three fractional digits.
const DECIMAL_MEGABYTE: u64 = 1_000_000;

/// What the user is committing to, line by line (SL-D10): the storage, the
/// bond and when it comes back, the fees and the padding, the duty and what
/// breaking it costs, and the expected pay.
pub(super) fn lines(quote: &StakeQuoteResult) -> Vec<String> {
    let money = |amount: &AtomicUnitsString| format_amount(amount.to_atomic_units().to_raw());
    let count = quote.shard.len();
    let named = quote
        .shard
        .iter()
        .take(SHARDS_NAMED)
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(" ");
    let more = match count.saturating_sub(SHARDS_NAMED) {
        0 => String::new(),
        rest => format!(" and {rest} more"),
    };
    let complete_tree = quote.posture == StakePosture::SupportCompleteTree;
    let mut terms = vec![
        if complete_tree {
            format!(
                "Storage: {} today, every shard there is. It grows for as long as you stake.",
                gigabytes(quote.archival_size)
            )
        } else {
            format!(
                "Storage: {} for as long as you stake, {count} shard{}: {named}{more}.",
                gigabytes(quote.archival_size),
                if count == 1 { "" } else { "s" }
            )
        },
        format!(
            "Bond: {} SKL is locked. It returns only after you release the stake and a \
             cooldown of {} blocks (about {} days) has passed, counted from the start of \
             the last epoch you served.",
            money(&quote.bond_total),
            quote.cooldown_blocks,
            days_of(quote.cooldown_blocks)
        ),
        format!(
            "Fees, at today's rate: {} SKL to post the bond, then {} SKL to release it and \
             {} SKL to collect it when you stop. The stake carries all three, because your \
             staking balance pays them.",
            money(&quote.post_fee),
            money(&quote.release_fee),
            money(&quote.collect_fee)
        ),
        format!(
            "Sent: {} SKL once those shards are on this computer, plus a privacy amount \
             between {} and {} SKL. Sending it costs {} SKL at today's rate, or more if it \
             takes several of your coins. The privacy amount is drawn at random. It stays \
             yours, in your staking balance, as does anything the bond and the fees do not use.",
            money(&quote.amount),
            money(&quote.padding_min),
            money(&quote.padding_max),
            money(&quote.funding_fee)
        ),
        format!(
            "Your duty: stay online and serve these shards over Tor. A shard that misses {} of \
             its last {} checked epochs loses its share of the bond.",
            quote.slash_failure_count, quote.slash_epoch_count
        ),
        match &quote.profit.0 {
            _ if complete_tree => "Expected pay: none. This stake never earns.".to_owned(),
            Some(profit) => format!(
                "Expected pay: about {} SKL an epoch (about {} days), if others' service \
                 stays as it is.",
                money(profit),
                days_of(quote.epoch_blocks)
            ),
            None => "Expected pay: not known yet.".to_owned(),
        },
    ];
    if let Some(height) = quote.admissible_height.0 {
        terms.push(format!(
            "One of these shards has no price yet, so no block before {height} can carry the bond."
        ));
    }
    terms
}

/// A block count as whole days, rounded to the nearest day.
fn days_of(blocks: u64) -> u64 {
    let blocks_per_year = shekyl_economics::economic_params().blocks_per_year();
    let half_year = blocks_per_year / 2;
    blocks
        .saturating_mul(CALENDAR_DAYS_PER_YEAR)
        .saturating_add(half_year)
        .checked_div(blocks_per_year)
        .unwrap_or(0)
}

/// Bytes as decimal gigabytes.
fn gigabytes(bytes: u64) -> String {
    format!(
        "{}.{:03} GB",
        bytes / DECIMAL_GIGABYTE,
        bytes % DECIMAL_GIGABYTE / DECIMAL_MEGABYTE
    )
}

#[cfg(test)]
mod tests {
    use super::lines;

    /// Every term SL-D10 requires is on the screen before the user agrees.
    /// Red edit: drop a line from [`lines`].
    #[test]
    fn the_disclosure_names_every_term_of_the_stake() {
        let quote = |posture: &str, pay: serde_json::Value, height: serde_json::Value| {
            serde_json::from_value(serde_json::json!({
                "posture": posture,
                "shard": [3, 8],
                "archival_size": 6_000_000,
                "bond_total": "1500000000",
                "post_fee": "20000000",
                "release_fee": "30000000",
                "collect_fee": "25000000",
                "funding_fee": "15000000",
                "amount": "1600000000",
                "padding_min": "1",
                "padding_max": "749999999",
                "cooldown_blocks": 20_000,
                "epoch_blocks": 10_000,
                "slash_failure_count": 11,
                "slash_epoch_count": 13,
                "profit": pay,
                "admissible_height": height,
            }))
            .expect("a quote")
        };
        let said = lines(&quote("market", "4000000".into(), serde_json::Value::Null)).join("\n");
        for term in [
            "0.006 GB",
            "2 shards: 3 8",
            "1.500000000 SKL is locked",
            "after you release the stake and a cooldown of 20000 blocks (about 28 days)",
            "0.020000000 SKL to post the bond, then 0.030000000 SKL to release it and \
             0.025000000 SKL to collect it",
            "Storage: 0.006 GB for as long as you stake",
            "1.600000000 SKL once those shards are on this computer, plus a privacy amount \
             between 0.000000001 and 0.749999999 SKL",
            "Fees, at today's rate:",
            "Sending it costs 0.015000000 SKL at today's rate",
            "stay online and serve these shards over Tor",
            "misses 11 of its last 13 checked epochs",
            "about 0.004000000 SKL an epoch (about 14 days)",
        ] {
            assert!(said.contains(term), "{term:?} is missing from:\n{said}");
        }
        assert!(!said.contains("no price yet"), "{said}");

        let said = lines(&quote("market", serde_json::Value::Null, 41.into())).join("\n");
        assert!(said.contains("Expected pay: not known yet."), "{said}");
        assert!(
            said.contains("no block before 41 can carry the bond"),
            "{said}"
        );

        // The complete tree earns nothing, and its storage grows with the
        // chain. Red edit: read the profit first.
        let said = lines(&quote(
            "support_complete_tree",
            "4000000".into(),
            serde_json::Value::Null,
        ))
        .join("\n");
        for term in [
            "every shard there is. It grows for as long as you stake.",
            "Expected pay: none. This stake never earns.",
        ] {
            assert!(said.contains(term), "{term:?} is missing from:\n{said}");
        }
    }
}
