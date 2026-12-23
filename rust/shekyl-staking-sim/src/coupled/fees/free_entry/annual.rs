// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Price the economics simulator's annual purses with the same free-entry
//! search as the snapshot control. A floor probe never enters this path.
use super::*;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use shekyl_tx_weight::SpendLayers;
use std::io::Read;

#[derive(Deserialize)]
struct Input {
    #[serde(flatten)]
    y: Snapshot,
    blocks_per_year: u64,
    epoch_blocks: u64,
    bond_floor_atomic: u64,
    purse_atomic: u64,
}

#[derive(Deserialize)]
struct Traffic {
    name: String,
    years: Vec<Year>,
}

#[derive(Deserialize)]
struct Year {
    year: u64,
    market: Option<Input>,
}

#[derive(Deserialize)]
struct Stage {
    a4_stuffing: Vec<Attack>,
}

#[derive(Deserialize)]
struct Attack {
    scenario: String,
    response_markets: Vec<Input>,
    candidates: Vec<Candidate>,
    annual_carry_sensitivity: Option<f64>,
}

#[derive(Deserialize)]
struct Candidate {
    asymptote_pct: f64,
    knee_shards: u64,
    worst_at: (u64, u64, u64),
    worst_decomp: Option<Decomposition>,
}

#[derive(Deserialize)]
struct Decomposition {
    response_year: u64,
    response_lag_years: u64,
    roi: f64,
}

impl Input {
    fn validate(&self) -> Result<(), String> {
        let y = &self.y;
        let schedule = archival_params().schedule();
        let end = y
            .year
            .checked_mul(self.blocks_per_year)
            .and_then(|v| v.checked_sub(1))
            .ok_or("bad year")?;
        let history = &y.closed_at_least_epochs_ago;
        // Allow one claim each epoch, four fixed transactions and the
        // double-rate exit stress. Bound the aggregate before pricing.
        let fee_weight =
            (epochs(1) as u64 + 4) * 2 * shekyl_wire::transaction::TX_WEIGHT_LIMIT as u64;
        if self.blocks_per_year != table().blocks_per_year
            || self.epoch_blocks != table().epoch_blocks
            || self.bond_floor_atomic != archival_params().bond_floor_atomic
            || y.reward_close_height
                .checked_sub(end)
                .is_none_or(|d| d >= self.epoch_blocks)
            || schedule
                .close_due_at_height(y.reward_close_height)
                .is_none()
            || history.len() as u64 != y.reward_close_height / self.epoch_blocks + 1
            || history.first() != Some(&y.closed_shards)
            || !history.windows(2).all(|p| p[0] >= p[1])
            || y.closed_shards > u64::MAX / (2 * MAX_HOLDINGS_SHARDS as u64)
            || SpendLayers::at_least_shallowest(y.spend_layers).is_none()
            || y.standard_rate_atomic == 0
            || y.standard_rate_atomic > u64::MAX / fee_weight
            || y.purse() < 0.
            || !y.purse().is_finite()
        {
            return Err(format!(
                "invalid or incompatible annual market at year {}",
                y.year
            ));
        }
        let expected =
            skl(self.purse_atomic) * self.epoch_blocks as f64 / self.blocks_per_year as f64;
        if (y.purse() - expected).abs() > expected * f64::EPSILON * 8. {
            return Err("annual purse mismatch".into());
        }
        Ok(())
    }
}

// The book counts only honest entrants. After the lag, add the attacker's
// own copy to both occupancy classes before averaging the attacker's share.
fn response(book: Book, shards: u64, d: &Decomposition, horizon: u64) -> f64 {
    let lag = d.response_lag_years as f64;
    let horizon = horizon as f64;
    let retained = ((shards - book.extra) as f64 / (book.min + 1) as f64
        + book.extra as f64 / (book.min + 2) as f64)
        / shards as f64;
    d.roi * (lag + (horizon - lag) * retained) / horizon
}

fn locks(book: Book, floor: u64, growth: bool) -> serde_json::Value {
    let bonds = u128::from(book.pairs) * u128::from(floor);
    // The historical entry minima are separate overlays on the supported
    // population. Never feed the overlay back into its admission decision.
    let multiples: &[u64] = if growth { &[10_000] } else { &[1, 100, 10_000] };
    let alternatives: Vec<_> = multiples
        .iter()
        .map(|m| {
            json!({
                "admission_multiple":m,
                // A hypothetical overlay can exceed both supply and the u64 JSON range.
                "total_atomic":(bonds+u128::from(*m)*u128::from(floor)*u128::from(book.personas)).to_string()
            })
        })
        .collect();
    json!({"bond_atomic":bonds,"admission_overlays":alternatives})
}

fn measure_year(
    name: &str,
    input: &Input,
    attack: Option<&Attack>,
    digest: &str,
    emit: &mut impl FnMut(serde_json::Value),
) -> Result<(), String> {
    input.validate()?;
    let y = &input.y;
    let shards = y
        .closed_at_least_epochs_ago
        .get(2)
        .copied()
        .ok_or("missing pruning history")?;
    let candidates: Vec<_> = attack
        .into_iter()
        .flat_map(|a| &a.candidates)
        .filter_map(|c| c.worst_decomp.as_ref().map(|d| (c, d)))
        .filter(|(_, d)| d.response_year == y.year)
        .collect();
    for size in [SMALL, MAX_HOLDINGS_SHARDS] {
        if shards < size as u64 {
            emit(
                json!({"scenario":name,"year":y.year,"size":size,"digest":digest,"unavailable":"fewer eligible shards than portfolio"}),
            );
            continue;
        }
        for seed in SEEDS {
            let exp = Experiment {
                y,
                shards,
                seed,
                shape: Shape::default(),
                arm: Arm {
                    policy: KEYED,
                    window: archival_params().max_claim_age_w as usize,
                    offline_pct: 0,
                },
                terms: Terms::default(),
                life: epochs(1),
                carry: CapitalCarry::Off,
                reservation: 0.,
                exact_minimum: false,
            };
            let mut market = Market::new(exp, size);
            let crossings = COSTS.map(|cost| market.bracket(cost));
            for (cost, (n, cap)) in COSTS.into_iter().zip(crossings) {
                let book = market.book(n);
                let fees = market
                    .points
                    .get(&n)
                    .and_then(|p| p.after_fees(book, exp.life));
                let nonmonotone = market.nonmonotone(n, cost);
                let responses: Vec<_> = candidates.iter().map(|(c,d)| json!({
                    "asymptote_pct":c.asymptote_pct, "knee_shards":c.knee_shards,
                    "worst_at":c.worst_at, "response_lag_years":d.response_lag_years,
                    "sole_holder_roi":d.roi, "response_roi":response(book,shards,d,c.worst_at.2)
                })).collect();
                emit(json!({"scenario":name,"year":y.year,"digest":digest,
                    "annual_purse_atomic":input.purse_atomic,"epoch_purse_skl":y.purse(),
                    "seed":seed,"size":size,"cost_fraction":cost,"eligible_pruned":shards,
                    "book":book,"market_holders_per_shard":book.pairs as f64/shards as f64,
                    "supply_ceiling":n==cap,"nonmonotone_sample":nonmonotone,
                    "after_fees_skl_per_held_gb_year":fees,"circulating_atomic":y.circulating_atomic,
                    "gate7":attack.is_none().then(||locks(book,input.bond_floor_atomic,name=="gate7_growth")),
                    "responses_at_base_purse":responses,
                    "attacker_carry_sensitivity":attack.and_then(|a|a.annual_carry_sensitivity)
                }));
            }
        }
    }
    Ok(())
}

pub(crate) fn run(path: &str, mut emit: impl FnMut(serde_json::Value)) -> Result<(), String> {
    // This is a local simulator export. Bound the read even if the path
    // is a stream or the file grows while being read.
    const MAX_EXPORT_BYTES: u64 = 64 * 1024 * 1024;
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|f| f.take(MAX_EXPORT_BYTES + 1).read_to_end(&mut bytes))
        .map_err(|e| e.to_string())?;
    if bytes.len() as u64 > MAX_EXPORT_BYTES {
        return Err("annual market file exceeds 64 MiB".into());
    }
    let digest = format!("{:x}", Sha256::digest(&bytes));
    if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'[') {
        let series: Vec<Traffic> = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if series.is_empty() {
            return Err("empty market input".into());
        }
        for s in series {
            if s.years.is_empty() {
                return Err("empty history".into());
            }
            for (i, row) in s.years.into_iter().enumerate() {
                let input = row.market.ok_or("no Standard fee quote in this arm")?;
                // ScenarioResult indexes years from zero. MarketYear counts completed years.
                if row.year != i as u64 || input.y.year != i as u64 + 1 {
                    return Err("inconsistent market year".into());
                }
                measure_year(&s.name, &input, None, &digest, &mut emit)?;
            }
        }
    } else {
        let stage: Stage = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
        if stage.a4_stuffing.is_empty() {
            return Err("no attack observations".into());
        }
        for a in stage.a4_stuffing {
            if a.response_markets.is_empty() {
                emit(json!({"scenario":a.scenario,"digest":digest,
                    "attacker_carry_sensitivity":a.annual_carry_sensitivity,
                    "unavailable":"no priced response market or positive increment"}));
                continue;
            }
            for c in &a.candidates {
                if let Some(d) = &c.worst_decomp {
                    if c.worst_at.2 == 0
                        || d.response_lag_years > c.worst_at.2
                        || !a
                            .response_markets
                            .iter()
                            .any(|m| m.y.year == d.response_year)
                    {
                        return Err("inconsistent attack response history".into());
                    }
                }
            }
            for input in &a.response_markets {
                measure_year(&a.scenario, input, Some(&a), &digest, &mut emit)?;
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn market_input_requires_the_same_purse_close_and_archive() {
        let y = &table().series[0].snapshots[0];
        let mut fields = serde_json::to_value(y).unwrap();
        fields["standard_rate_atomic"] = y.standard_rate_atomic.into();
        fields["spend_layers"] = y.spend_layers.into();
        fields["closed_at_least_epochs_ago"] = json!(y.closed_at_least_epochs_ago);
        fields["blocks_per_year"] = table().blocks_per_year.into();
        fields["epoch_blocks"] = table().epoch_blocks.into();
        fields["bond_floor_atomic"] = archival_params().bond_floor_atomic.into();
        let annual = y.purse() * table().blocks_per_year as f64 / table().epoch_blocks as f64;
        fields["purse_atomic"] =
            ((annual * shekyl_units::ATOMIC_UNITS_PER_SKL as f64).round() as u64).into();
        let mut market: Input = serde_json::from_value(fields).unwrap();
        market.validate().unwrap();
        market.purse_atomic /= 2;
        assert!(market.validate().is_err());
        market.purse_atomic *= 2;
        market.y.reward_close_height += 1;
        assert!(market.validate().is_err());
        market.y.reward_close_height -= 1;
        market.validate().unwrap();
        market.y.closed_at_least_epochs_ago.pop();
        assert!(market.validate().is_err());
    }

    #[test]
    fn locks_follow_seats_including_a_partial_round() {
        let book = Book::new(13, 10, 5);
        let values = locks(book, 100, false);
        assert_eq!(values["bond_atomic"], 5000);
        assert_eq!(values["admission_overlays"][1]["total_atomic"], "55000");
        assert_eq!(locks(Book::new(13, 10, 0), 100, true)["bond_atomic"], 0);
        // Growth can price the largest hypothetical admission overlay
        // beyond u64 even when the actual bonds fit the supply.
        let wide = locks(Book::new(10_000_000, 10, 3_000_000), 750_000_000, true);
        assert_eq!(
            wide["admission_overlays"][0]["total_atomic"],
            "22522500000000000000"
        );
    }
    #[test]
    fn response_weights_partial_occupancy_and_preserves_the_lag() {
        let d = Decomposition {
            response_year: 1,
            response_lag_years: 1,
            roi: 1.,
        };
        // Two shards with one honest holder and two with two. One year
        // alone, then a mean share of (1/2 + 1/3)/2.
        let partial = Book::new(4, 3, 2);
        assert!((response(partial, 4, &d, 2) - 17. / 24.).abs() < f64::EPSILON);
        assert_eq!(response(partial, 4, &d, 1), 1.);
        assert_eq!(response(Book::new(4, 4, 1), 4, &d, 2), 0.75);
        assert_eq!(response(Book::new(4, 3, 0), 4, &d, 2), 1.);
    }
}
