// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Hold purchased quantity fixed while varying bond length. A miner
//! instead fills complete bonds across successive periods.
use super::*;
use crate::grouping::Fees;
use crate::market_year::MarketYear;
use shekyl_archival_retention::{reward_share_floor, scarcity_micro};
use shekyl_types::MAX_HOLDINGS_SHARDS;

const PURCHASES: [u64; 3] = [CONTROL, 64, MAX_HOLDINGS_SHARDS as u64];
const REACH_PCT: u64 = 33;

#[derive(Serialize)]
pub(super) struct Size {
    shards_per_bond: u64,
    periods: Vec<Offers>,
    continuous: Vec<Continuous>,
}

#[derive(Serialize)]
struct Offers {
    epoch: u64,
    single_bond_fees: Fees,
    purchases: Vec<Purchase>,
}

#[derive(Serialize)]
struct Purchase {
    shards: u64,
    reachable_33pct_unenforced: bool,
    reachable_33pct_enforced: bool,
    #[serde(flatten)]
    reading: Bond,
}

#[derive(Serialize)]
struct Continuous {
    waiting_for_completion: u64,
    full_but_unpaid_shards: u64,
    #[serde(flatten)]
    campaign: Campaign,
}

pub(super) fn read(
    periods: &[Period],
    rules: &Rules,
    annual: &MarketYear,
    groups: impl Iterator<Item = u64>,
) -> Vec<Size> {
    groups
        .map(|size| {
            let offers = periods
                .iter()
                .map(|p| {
                    let purchases = PURCHASES
                        .into_iter()
                        .filter(|&n| {
                            if n == CONTROL {
                                size == CONTROL
                            } else {
                                size <= n
                            }
                        })
                        .map(|shards| Purchase {
                            shards,
                            reachable_33pct_unenforced: shards <= p.capacity(REACH_PCT, false).0,
                            reachable_33pct_enforced: shards <= p.capacity(REACH_PCT, true).0,
                            reading: Bond::read(p, periods, rules, Grouping { shards, size }),
                        })
                        .collect();
                    // Price one fully served fresh bond at this period's quote,
                    // independent of any miner's ability to fill it. Use the last
                    // closed settlement to size the open tail's hypothetical claim.
                    let g = Grouping { shards: size, size };
                    let unit = scarcity_micro(1, 0, rules.age_weight);
                    let last = periods
                        .iter()
                        .rev()
                        .find(|q| q.epoch <= p.epoch && q.settlement.is_some());
                    let single_bond_fees = g.fees(p.fee_point, unit, |w| {
                        last.map_or(0, |q| {
                            let honest = q.settlement.as_ref().expect("closed").honest_work_milli;
                            reward_share_floor(q.purse_atomic, w, honest + w)
                        })
                    });
                    Offers {
                        epoch: p.epoch,
                        single_bond_fees,
                        purchases,
                    }
                })
                .collect();
            let mut continuous = Vec::new();
            for pct in SHARES_PCT {
                for enforced in [false, true] {
                    let campaign = Campaign::read(periods, rules, annual, pct, enforced, size);
                    let waiting_for_completion = campaign.stuffed_shards % size;
                    let full_but_unpaid_shards = campaign.stuffed_shards
                        - waiting_for_completion
                        - campaign.earning_bonds() * size;
                    continuous.push(Continuous {
                        campaign,
                        waiting_for_completion,
                        full_but_unpaid_shards,
                    });
                }
            }
            Size {
                shards_per_bond: size,
                periods: offers,
                continuous,
            }
        })
        .collect()
}
