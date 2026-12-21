// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Matched SL-D13 lifetime experiment on the EUP-3 purse. Keep the
//! population fixed across claim rules so population selection cannot
//! masquerade as a gain from timing. This is offered load before inclusion.
mod claims;
mod cohort;
pub(crate) mod free_entry;
mod price;
#[cfg(test)]
mod tests;
mod traffic;

use super::{table, Series, Snapshot, CAPITAL, COSTS, DIGEST, SEEDS};
use crate::scenarios::CapitalCarry;
use claims::{Account, Arm, POLICIES};
use serde::Serialize;
use shekyl_archival_retention::{
    archival_params, emission_wire::WorkEpochClaim, HoldingsDescriptor,
};
use shekyl_units::ATOMIC_UNITS_PER_SKL;
use traffic::Demand;

struct Earned {
    index: usize,
    amount: u64,
    work: WorkEpochClaim,
}

struct Persona {
    key: u64,
    holdings: HoldingsDescriptor,
    size: usize,
    cover: u64,
    offline_draws: Vec<f64>,
    earned: Vec<Earned>,
    operating: Vec<f64>,
}

impl Persona {
    fn bond(&self) -> u64 {
        self.size as u64 * archival_params().bond_floor_atomic
    }
}

fn skl(atomic: u64) -> f64 {
    atomic as f64 / ATOMIC_UNITS_PER_SKL as f64
}

/// A release may only spend the bond. The drain can also spend cover
/// and prior net mints. A fully slashed exit skips the release entirely.
enum Exit {
    ReleaseBlocked,
    DrainBlocked,
    Returned(u64),
}

impl Account<'_> {
    fn exit(&self, proceeds: u64, slashed: bool) -> Exit {
        let liquid = self.person.cover + proceeds;
        let (available, drain) = if slashed {
            (liquid, self.slashed_drain)
        } else {
            let bond = self.person.bond();
            if bond <= self.release.fee {
                return Exit::ReleaseBlocked;
            }
            (liquid + (bond - self.release.fee), self.drain)
        };
        if available <= drain.fee {
            Exit::DrainBlocked
        } else {
            Exit::Returned(available - drain.fee)
        }
    }
}

#[derive(Serialize)]
#[serde(untagged)]
enum Recovery {
    Epochs(usize),
    Never(&'static str),
}

#[derive(Serialize)]
struct Balance {
    operating_fraction: f64,
    mean_operating_skl: f64,
    mean_net_skl: f64,
    annual_net_per_skl_locked: f64,
    median_break_even_epochs: Recovery,
    never: usize,
}

#[derive(Serialize)]
struct Size {
    #[serde(flatten)]
    amounts: Amounts,
    native: Balance,
    with_operations: Vec<Balance>,
}

#[derive(Default, Serialize)]
struct Amounts {
    floors: usize,
    sample: usize,
    never_cover_fraction: f64,
    refused_at_batch_cap: usize,
    never_submitted: usize,
    mean_claims: f64,
    mean_slashed_drain_fee_skl: f64,
    mean_net_mint_skl: f64,
    release_blocked: usize,
    drain_blocked: usize,
    slashed_drain_blocked: usize,
    exit_fees_exceed_bond: usize,
    mean_locked_skl: f64,
    mean_earned_skl: f64,
    mean_delayed_skl: f64,
    mean_expired_skl: f64,
    mean_pending_skl: f64,
    mean_claimed_skl: f64,
    mean_post_fee_skl: f64,
    mean_claim_fee_skl: f64,
    mean_release_fee_skl: f64,
    mean_drain_fee_skl: f64,
    quoted_release_skl: f64,
    quoted_drain_skl: f64,
    quoted_slashed_drain_skl: f64,
    claim_fee_over_earned: Option<f64>,
    total_fees_over_earned: Option<f64>,
}

#[derive(Default)]
struct Totals {
    net: f64,
    operating: f64,
    recovered: Vec<usize>,
}

fn measure(
    books: &mut [Account<'_>],
    arm: Arm,
    life: usize,
    demand: &mut Demand,
    carry: CapitalCarry,
) -> Size {
    let n = books.len() as f64;
    let mean = |v| skl(v) / n;
    let first = &books[0];
    let mut result = Amounts {
        floors: first.person.size,
        sample: books.len(),
        quoted_release_skl: skl(first.release.fee),
        quoted_drain_skl: skl(first.drain.fee),
        quoted_slashed_drain_skl: skl(first.slashed_drain.fee),
        ..Amounts::default()
    };
    let mut totals = COSTS.map(|_| Totals::default());
    let mut never_cover = 0;
    for a in books {
        let p = a.person;
        never_cover += usize::from(!a.ever_covered(arm.window, life));
        let ledger = a.simulate(arm, life);
        let proceeds = ledger.claimed - ledger.fees;
        let exit = a.exit(proceeds, false);
        demand.record(a, &ledger, &exit);
        result.never_submitted += usize::from(ledger.submissions.is_empty());
        result.refused_at_batch_cap += usize::from(ledger.refused_at_cap);
        result.mean_claims += ledger.submissions.len() as f64 / n;
        result.mean_net_mint_skl += mean(proceeds);
        match exit {
            Exit::ReleaseBlocked => result.release_blocked += 1,
            Exit::DrainBlocked => result.drain_blocked += 1,
            Exit::Returned(_) => result.mean_drain_fee_skl += mean(a.drain.fee),
        }
        if matches!(a.exit(proceeds, true), Exit::Returned(_)) {
            result.mean_slashed_drain_fee_skl += mean(a.slashed_drain.fee);
        } else {
            result.slashed_drain_blocked += 1;
        }
        result.exit_fees_exceed_bond += usize::from(a.release.fee + a.drain.fee > p.bond());
        let locked = p.bond() + p.cover;
        result.mean_locked_skl += mean(locked);
        result.mean_earned_skl += mean(ledger.earned);
        result.mean_delayed_skl += mean(ledger.delayed);
        result.mean_expired_skl += mean(ledger.expired);
        result.mean_pending_skl += mean(ledger.pending());
        result.mean_claimed_skl += mean(ledger.claimed);
        result.mean_post_fee_skl += mean(a.post.fee);
        result.mean_claim_fee_skl += mean(ledger.fees);
        if !matches!(exit, Exit::ReleaseBlocked) {
            result.mean_release_fee_skl += mean(a.release.fee);
        }
        // What the Principal receives if service stops after each prefix.
        // The last reward settles before the release cooldown ends.
        let mut cost = 0.;
        let mut recovered = [false; COSTS.len()];
        for (i, &proceeds) in ledger.proceeds.iter().enumerate() {
            cost += p.operating[i];
            let elapsed = i + 1 + archival_params().release_cooldown_epochs as usize;
            let cash = match a.exit(proceeds, false) {
                Exit::Returned(amount) => amount,
                Exit::DrainBlocked | Exit::ReleaseBlocked => 0,
            };
            let native =
                skl(cash) - skl(locked + a.post.fee) - skl(locked) * carry.rate() * elapsed as f64;
            for (j, t) in totals.iter_mut().enumerate() {
                let net = native - cost * COSTS[j];
                if net >= 0. && !recovered[j] {
                    t.recovered.push(elapsed);
                    recovered[j] = true;
                }
                if i + 1 == life {
                    t.net += net;
                    t.operating += cost * COSTS[j];
                }
            }
        }
    }
    result.never_cover_fraction = never_cover as f64 / n;
    let earned = result.mean_earned_skl;
    if earned > 0. {
        result.claim_fee_over_earned = Some(result.mean_claim_fee_skl / earned);
        result.total_fees_over_earned = Some(
            (result.mean_post_fee_skl
                + result.mean_claim_fee_skl
                + result.mean_release_fee_skl
                + result.mean_drain_fee_skl)
                / earned,
        );
    }
    let mut balances = totals
        .into_iter()
        .zip(COSTS)
        .map(|(t, f)| t.balance(f, n, result.mean_locked_skl, life));
    Size {
        native: balances.next().unwrap(),
        with_operations: balances.collect(),
        amounts: result,
    }
}

impl Totals {
    fn balance(mut self, fraction: f64, n: f64, locked: f64, life: usize) -> Balance {
        self.recovered.sort_unstable();
        let elapsed = life + archival_params().release_cooldown_epochs as usize;
        let years = elapsed as f64 * table().epoch_blocks as f64 / table().blocks_per_year as f64;
        Balance {
            operating_fraction: fraction,
            mean_operating_skl: self.operating / n,
            mean_net_skl: self.net / n,
            annual_net_per_skl_locked: self.net / n / locked / years,
            median_break_even_epochs: self
                .recovered
                .get(n as usize / 2)
                .copied()
                .map_or(Recovery::Never("never"), Recovery::Epochs),
            never: n as usize - self.recovered.len(),
        }
    }
}

fn epochs(years: u64) -> usize {
    (years * table().blocks_per_year / table().epoch_blocks) as usize
}

fn snapshot(series: &Series, y: &Snapshot, zero: bool, carry: CapitalCarry) {
    let people = cohort::sample(y, epochs(5), carry);
    let base = y.standard_rate_atomic;
    let rates = if zero {
        vec![0]
    } else if y.year == 10 && series.zone == "inherited" {
        vec![base, base / 2, base * 2]
    } else {
        vec![base]
    };
    let w = archival_params().max_claim_age_w as usize;
    for rate in rates {
        let prices = price::Prices::new(y, rate);
        let mut by_size = CAPITAL.map(|size| {
            people
                .iter()
                .filter(|p| p.size == size)
                .map(|p| Account::new(p, prices))
                .collect::<Vec<_>>()
        });
        for policy in POLICIES {
            for window in [w, 2 * w] {
                for offline_pct in [0, 2, 10] {
                    let arm = Arm {
                        policy,
                        window,
                        offline_pct,
                    };
                    for years in [1, 2, 5] {
                        let life = epochs(years);
                        let mut demand = Demand::new(life);
                        let sizes: Vec<_> = by_size
                            .iter_mut()
                            .map(|group| measure(group, arm, life, &mut demand, carry))
                            .collect();
                        let traffic = demand.project(y, series.zone_bytes, people.len());
                        println!(
                            "{}",
                            serde_json::json!({
                                "design":"SL-D13", "economy":series.economy, "zone":series.zone,
                                "zone_bytes":series.zone_bytes, "year":y.year, "emission":series.emission_share_arm,
                                "digest":DIGEST.split_whitespace().next().unwrap(), "purse_skl_per_epoch":y.purse(),
                                "spend_layers":y.spend_layers, "standard_rate_atomic":base, "tested_rate_atomic":rate,
                                "entry":"wallet", "timing":"staggered", "bond_floor_atomic":archival_params().bond_floor_atomic,
                                "carry_per_epoch":carry.rate(), "epoch_blocks":table().epoch_blocks,
                                "cooldown_epochs":archival_params().release_cooldown_epochs,
                                "organic":0, "seeds":SEEDS, "arm":arm, "years":years,"service_epochs":life,
                                "claim_lag":claims::lag(), "max_batch":shekyl_archival_retention::MAX_SETTLEMENT_EPOCHS_PER_EMISSION,
                                "claimed_epoch_bound":shekyl_archival_retention::MAX_CLAIMED_EPOCH_ENTRIES + (window-w) as u64,
                                "retained_epochs":crate::timing_cluster::deepest_retention_epochs() + (window-w) as u64,
                                "sizes":sizes,"traffic":traffic,
                            })
                        );
                    }
                }
            }
        }
    }
}

pub(crate) fn run(args: &[String], carry: CapitalCarry) -> Result<(), String> {
    let zero = match args {
        [] => false,
        [s] if s == "--zero" => true,
        _ => return Err("usage: --persona-fees [--zero] [--capital-carry=off|baseline]".into()),
    };
    for series in table()
        .series
        .iter()
        .filter(|s| s.economy == "A-honest" && s.emission_share_arm == "as-built")
    {
        for y in series
            .snapshots
            .iter()
            .filter(|y| matches!(y.year, 1 | 10 | 30))
        {
            snapshot(series, y, zero, carry);
        }
    }
    Ok(())
}
