// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! ABS §13. Balance new portfolios over the pruned archive. Every
//! candidate pays for itself against the post-entry market.
pub(crate) mod annual;
mod lifetime;
mod market;
mod position;
#[cfg(test)]
mod tests;
mod zone;

use super::{
    claims::{Arm, Policy, KEYED, POLICIES},
    epochs,
    price::{Prices, Shape, Tx},
    skl, table, CapitalCarry, Earned, Persona, Snapshot, WorkEpochClaim, COSTS, DIGEST, SEEDS,
};
use crate::coupled::serving::{market_load, DrawLoad, Prices as Costs};
use lifetime::{Terms, Trace};
use market::{Basket, Book, RefusalReason};
use serde::Serialize;
use serde_json::json;
use shekyl_archival_retention::{archival_params, HoldingsDescriptor};
use shekyl_types::MAX_HOLDINGS_SHARDS;
use std::collections::HashMap;

const SMALL: usize = 10;
// Coverage measure and shortfall-first comparison. The free-entry search
// never uses the goal as a lower bound on the population.
const HOLDER_FLOOR: u64 = 3;

#[derive(Clone, Copy)]
struct Experiment<'a> {
    y: &'a Snapshot,
    shards: u64,
    seed: u64,
    shape: Shape,
    arm: Arm,
    terms: Terms,
    life: usize,
    carry: CapitalCarry,
    reservation: f64,
    exact_minimum: bool,
}

struct Market<'a> {
    experiment: Experiment<'a>,
    basket: Basket,
    points: HashMap<u64, Point>,
}

struct Point {
    load: DrawLoad,
    outcome: Result<Trace, RefusalReason>,
    incumbents: Vec<(u64, Result<Trace, RefusalReason>)>,
}

impl Point {
    fn traffic(&self, count: u64, life: usize, units: impl Fn(&Trace) -> u64) -> Option<f64> {
        let mut remaining = count;
        let mut total = 0;
        for (n, result) in &self.incumbents {
            remaining -= n;
            total += n * units(result.as_ref().ok()?);
        }
        Some((total + remaining * units(self.outcome.as_ref().ok()?)) as f64 / life as f64)
    }

    /// Sum realised receipts across the classes before dividing by held
    /// byte-years. Blocked exits have no complete lifecycle to quote.
    fn after_fees(&self, book: Book, life: usize) -> Option<f64> {
        if book.pairs == 0 || life == 0 {
            return None;
        }
        let net = |r: &Result<Trace, RefusalReason>| {
            let t = r.as_ref().ok()?;
            t.net_before_cost.last().copied().flatten()?;
            Some(skl(t.paid - t.claim_fees) - skl(t.fixed_fees))
        };
        let mut left = book.personas;
        let mut total = 0.;
        for (n, t) in &self.incumbents {
            left -= n;
            total += *n as f64 * net(t)?;
        }
        total += left as f64 * net(&self.outcome)?;
        let held_gb = book.pairs as f64 * shekyl_types::SHARD_LENGTH.to_raw() as f64 / 1e9;
        let years = life as f64 * table().epoch_blocks as f64 / table().blocks_per_year as f64;
        Some(total / held_gb / years)
    }

    fn cost(&self, y: &Snapshot, fraction: f64) -> f64 {
        let prices = Costs::new(y.per_shard() * fraction);
        prices.storage() + self.load.issued_per_pair * prices.read()
    }

    fn margin(&self, exp: Experiment<'_>, size: usize, fraction: f64) -> Option<f64> {
        let mut worst = f64::INFINITY;
        for t in std::iter::once(&self.outcome).chain(self.incumbents.iter().map(|(_, t)| t)) {
            let trace = t.as_ref().ok()?;
            let net = trace.margin(self.cost(exp.y, fraction), size)?;
            worst = worst.min(net - skl(trace.bond) * exp.reservation * exp.life as f64);
        }
        Some(worst)
    }
}

impl Experiment<'_> {
    fn assess(
        self,
        entrant: &Basket,
        book: Book,
        sigma: u64,
        overlap: u64,
    ) -> Result<Trace, RefusalReason> {
        let p = entrant.trace(self.y, book, sigma, overlap, self.seed, self.life)?;
        lifetime::simulate(&p, self.y, self.shape, self.arm, self.terms, self.carry)
            .map_err(RefusalReason::Transaction)
    }
}

impl<'a> Market<'a> {
    fn new(experiment: Experiment<'a>, size: usize) -> Self {
        let basket = Basket::new(experiment.y, experiment.shards, size);
        Self {
            experiment,
            basket,
            points: HashMap::new(),
        }
    }

    fn book(&self, n: u64) -> Book {
        Book::new(self.experiment.shards, self.basket.size(), n)
    }

    fn point(&mut self, n: u64) -> &Point {
        let exp = self.experiment;
        let book = self.book(n);
        self.points.entry(n).or_insert_with(|| {
            let classes = self.basket.classes(exp.shards, book);
            let mut results = classes
                .groups
                .into_iter()
                .filter(|&(count, _)| count > 0)
                .map(|(count, overlap)| {
                    (
                        count,
                        exp.assess(&self.basket, book, classes.sigma, overlap),
                    )
                });
            let (_, outcome) = results.next().unwrap();
            Point {
                load: market_load(book.pairs).expect("bounded by circulating supply"),
                outcome,
                incumbents: results.collect(),
            }
        })
    }

    fn supports(&mut self, n: u64, cost: f64) -> bool {
        let exp = self.experiment;
        let size = self.basket.size();
        self.point(n)
            .margin(exp, size, cost)
            .is_some_and(|net| net > 0.)
    }

    // Find adjacent accepted/refused populations. Discrete batches can
    // cause re-entry. Preserve the observations and flag such brackets.
    fn bracket(&mut self, cost: f64) -> (u64, u64) {
        let cap = self.experiment.y.circulating_atomic
            / (self.basket.size() as u64 * archival_params().bond_floor_atomic);
        let mut lo = 0;
        let mut hi = 1;
        while hi <= cap && self.supports(hi, cost) {
            lo = hi;
            hi = hi.saturating_mul(2);
        }
        hi = hi.min(cap + 1);
        while hi - lo > 1 {
            let mid = lo + (hi - lo) / 2;
            if self.supports(mid, cost) {
                lo = mid
            } else {
                hi = mid
            }
        }
        if lo > 1 {
            self.point(lo - 1);
        }
        if hi < cap {
            self.point(hi + 1);
        }
        (lo, cap)
    }

    fn nonmonotone(&self, count: u64, cost: f64) -> bool {
        let exp = self.experiment;
        let size = self.basket.size();
        self.points.iter().any(|(&n, p)| {
            let accepts = p.margin(exp, size, cost).is_some_and(|m| m > 0.);
            (n <= count) != accepts
        })
    }
    fn report(&mut self, cost: f64, small: &Basket) -> serde_json::Value {
        let exp = self.experiment;
        let size = self.basket.size();
        let (count, cap) = self.bracket(cost);
        let book = self.book(count);
        let next_book = self.book(count + 1);
        let next = (count < cap).then(|| self.point(count + 1));
        let rejection = next.map(|point| {
            json!({
                "reason":point.outcome.as_ref().err().or_else(||point.incumbents.iter().find_map(|(_,t)|t.as_ref().err())),
                "margin_skl":point.margin(exp,size,cost),
                "book":next_book,
                "trace":point.outcome.as_ref().ok()
            })
        });
        let nonmonotone = self.nonmonotone(count, cost);
        let current = (count > 0).then(|| &self.points[&count]);
        let load = current.map_or_else(DrawLoad::default, |p| p.load);
        let seat = current.map(|p| p.cost(exp.y, cost));
        let result = current.and_then(|p| p.outcome.as_ref().ok());
        let classes = (count > 0).then(|| self.basket.classes(exp.shards, book));
        let probe = |basket: &Basket| {
            let sigma = classes.as_ref().unwrap().sigma;
            exp.assess(basket, book, sigma, book.extra.min(basket.size() as u64))
        };
        let access = classes.as_ref().map(|_| probe(small));
        let minimum = seat.and_then(|operating| {
            // No monotonicity assumption about claim schedules. Test
            // each size in order, up to the admitted portfolio itself.
            (1..=size)
                .filter(|&n| exp.exact_minimum || n.is_power_of_two() || n == SMALL || n == size)
                .find_map(|n| {
                    let t = probe(&Basket::new(exp.y, exp.shards, n)).ok()?;
                    let net = t.margin(operating, n)?;
                    (net > 0.).then(|| {
                        json!({"size":n,"bond_skl":skl(t.bond),"net_skl":net,
                        "break_even_epochs":t.break_even(operating,n)})
                    })
                })
        });
        let economics = |t: &Trace, n: usize| {
            let operating = seat.unwrap();
            let net = t.margin(operating, n);
            let life = exp.life as f64;

            let annual = table().blocks_per_year as f64 / table().epoch_blocks as f64 / life;
            json!({"size":n,"net_skl":net,"break_even_epochs":t.break_even(operating,n),
                "annual_net_per_bond_skl":net.map(|v|v*annual/skl(t.bond)),
                "fixed_over_bond":t.fixed_fees as f64/t.bond as f64,
                "claim_fee_per_credited_shard_epoch_skl":skl(t.claim_fees)/life/n as f64,
                "claim_fee_per_paid_shard_epoch_skl":(t.claimed_epochs>0).then(||skl(t.claim_fees)/t.claimed_epochs as f64/n as f64),
                "claim_fee_share_of_paid":(t.paid>0).then(||t.claim_fees as f64/t.paid as f64),
                "net_before_operating_skl":t.margin(0.,n),
                "trace":t})
        };
        json!({
            "marginal_size":size,"book":book,
            "after_fees_skl_per_held_gb_year":current.and_then(|p|p.after_fees(book,exp.life)),"market_holders_per_shard":book.pairs as f64/exp.shards as f64,
            "supply_ceiling":count==cap,"nonmonotone_sample":nonmonotone,
            "issued_service":load,"operating_skl_per_seat_epoch":seat,
            "offered_tx_per_epoch":current.and_then(|p|p.traffic(count,exp.life,|t|t.claims+4)),
            "offered_weight_per_epoch":current.and_then(|p|p.traffic(count,exp.life,|t|t.tx_weight)),
            "min_margin_skl":current.and_then(|p|p.margin(exp,size,cost)),
            "last":result.map(|t|economics(t,size)),"first_refusal":rejection,
            "ten_floor_price_taker":access.map(|r|r.map(|t|economics(&t,SMALL))),
            "smallest_profitable_tested":minimum
        })
    }

    fn floor_probe(&self) -> Book {
        self.book((HOLDER_FLOOR * self.experiment.shards).div_ceil(self.basket.size() as u64))
    }

    fn claim_fit(&self) -> Result<serde_json::Value, RefusalReason> {
        let exp = self.experiment;
        let book = self.floor_probe();
        let classes = self.basket.classes(exp.shards, book);
        let p = self.basket.trace(
            exp.y,
            book,
            classes.sigma,
            book.extra.min(self.basket.size() as u64),
            exp.seed,
            exp.life,
        )?;
        Ok(Prices::new(exp.y, exp.y.standard_rate_atomic).claim_fit(
            exp.shape,
            &p.holdings,
            &p.earned,
        ))
    }

    fn target(&mut self) -> serde_json::Value {
        let exp = self.experiment;
        let size = self.basket.size();
        let book = self.floor_probe();
        let count = book.personas;
        let sigma = self.basket.classes(exp.shards, book).sigma;
        let small = Basket::new(exp.y, exp.shards, SMALL);
        let probe = exp.assess(&small, book, sigma, book.extra.min(SMALL as u64));
        let p = self.point(count);
        let margin = p.margin(exp, size, 0.);
        let ceiling = margin
            .filter(|m| *m > 0.)
            .map(|net| net / exp.life as f64 / size as f64);
        let blocks = table().epoch_blocks as f64;
        // A hypothetical goal cohort may lose money. Do not report
        // complete lifecycle traffic if a class cannot actually exit.
        let traffic = |units: fn(&Trace) -> u64| {
            margin?;
            p.traffic(count, exp.life, units).map(|n| n / blocks)
        };
        json!({
            "holder_floor":HOLDER_FLOOR, "book":book, "issued_service":p.load,
            "marginal_size":size,
            "cost_ceiling_skl_per_seat_epoch":ceiling,
            "ten_floor_net_skl_at_ceiling":ceiling.and_then(|cost|probe.as_ref().ok()?.margin(cost,SMALL)),
            "offered_tx_per_block":traffic(|t|t.claims+4),
            "offered_weight_per_block":traffic(|t|t.tx_weight),
            "zero_cost_margin_skl":margin,"trace":p.outcome.as_ref().ok(),
            "refusal":p.outcome.as_ref().err()
        })
    }
}

fn measure(
    exp: Experiment<'_>,
    zone: &str,
    policy: Policy,
    emit: &mut impl FnMut(serde_json::Value),
) {
    let mut small = Market::new(exp, SMALL);
    let mut large = Market::new(exp, MAX_HOLDINGS_SHARDS);
    let probe = Basket::new(exp.y, exp.shards, SMALL);
    let goals = [small.target(), large.target()];
    let fit = large.claim_fit();
    // Compare funding rules even where nobody would rationally enter.
    let book = small.floor_probe();
    let sigma = small.basket.classes(exp.shards, book).sigma;
    let exits = [1, SMALL].map(|n| {
        let basket = Basket::new(exp.y, exp.shards, n);
        let compare = |terms| {
            Experiment { terms, ..exp }.assess(&basket, book, sigma, book.extra.min(n as u64))
        };
        json!({"size":n,"actual":compare(exp.terms),
            "no_claims":compare(Terms{no_claims:true,..exp.terms}),
            "prefund":compare(Terms{prefund_drain:true,..exp.terms})})
    });
    // Audit each crossing against the same sampled populations, including
    // points visited while searching the other operating prices.
    for cost in COSTS {
        small.bracket(cost);
        large.bracket(cost);
    }
    for cost in COSTS {
        let a = small.report(cost, &probe);
        let b = large.report(cost, &probe);
        let gap = b["market_holders_per_shard"].as_f64().unwrap()
            - a["market_holders_per_shard"].as_f64().unwrap();
        emit(json!({
            "population":"balanced_free_entry","traffic":"baseline_steady_state",
            "economy":"A-honest","share":"as-built","zone":zone,"year":exp.y.year,
            "digest":DIGEST.split_whitespace().next().unwrap(),"purse_skl_per_epoch":exp.y.purse(),
            "eligible_pruned":exp.shards,"pruned_upper":exp.y.closed_at_least_epochs_ago[1],
            "closed":exp.y.closed_shards,"tx_weight_limit":shekyl_wire::transaction::TX_WEIGHT_LIMIT,
            "standard_rate_atomic":exp.y.standard_rate_atomic,"spend_layers":exp.y.spend_layers,
            "shape":exp.shape,"policy":policy,"terms":exp.terms,"seed":exp.seed,
            "exact_minimum":exp.exact_minimum,"service_epochs":exp.life,"carry_per_epoch":exp.carry.rate(),
            "reservation_per_epoch":exp.reservation,"grid_fraction":cost,
            "exit_at_small_floor_probe":exits,"small":a,"large":b,"gap_holders_per_shard":gap,"floor_probes":goals,"large_claim_at_floor_probe":fit
        }));
    }
}

pub fn run(
    args: &[String],
    carry: CapitalCarry,
    mut emit: impl FnMut(serde_json::Value),
) -> Result<(), String> {
    let mut shape = Shape::default();
    let mut terms = Terms::default();
    let mut years = 1;
    let mut reservation = 0.;
    let mut policies: Option<&[Policy]> = None;
    let mut exact_minimum = false;
    for arg in args {
        match arg.as_str() {
            "--shape=sl-d13" => shape = Shape::SlD13,
            "--shape=separate-backing" => shape = Shape::SeparateBacking,
            "--prefund-drain" => terms.prefund_drain = true,
            "--no-claims" => terms.no_claims = true,
            "--split" => terms.split = true,
            "--years=1" => years = 1,
            "--years=2" => years = 2,
            "--years=5" => years = 5,
            "--reservation=baseline" => reservation = crate::coupled::HISTORICAL_RESERVATION,
            "--covered" | "--all-policies" => {
                if policies.is_some() {
                    return Err("choose only one claim policy option".into());
                }
                policies = Some(if arg == "--covered" {
                    &[Policy::Covered]
                } else {
                    &POLICIES
                });
            }
            "--exact-minimum" => exact_minimum = true,
            _ => return Err(format!("unknown free-entry argument {arg}")),
        }
    }
    let policies = policies.unwrap_or(&[KEYED]);
    for series in table()
        .series
        .iter()
        .filter(|s| s.economy == "A-honest" && s.emission_share_arm == "as-built")
    {
        for y in series.snapshots.iter() {
            // At close E the store prunes through E-2. The purse records
            // inclusive boundaries. Use the provably pruned lower bound.
            let shards = y.closed_at_least_epochs_ago[2];
            if shards < MAX_HOLDINGS_SHARDS as u64 {
                return Err("too few pruned shards for the largest persona".into());
            }
            for &policy in policies {
                let arm = Arm {
                    policy,
                    window: archival_params().max_claim_age_w as usize,
                    offline_pct: 0,
                };
                for seed in SEEDS {
                    measure(
                        Experiment {
                            y,
                            shards,
                            seed,
                            shape,
                            arm,
                            terms,
                            life: epochs(years),
                            carry,
                            reservation,
                            exact_minimum,
                        },
                        &series.zone,
                        policy,
                        &mut emit,
                    );
                }
            }
        }
    }
    Ok(())
}
