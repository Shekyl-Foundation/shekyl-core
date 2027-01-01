// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Price the economics simulator's annual purses with the same free-entry
//! search as the snapshot control. Placement uses a floor probe only
//! to size the scheduled claim. It never sets the population.
mod bond_quote;
mod claim_schedule;
pub use bond_quote::{BondQuote, FeePoint};
pub use claim_schedule::{ClaimBatch, ClaimSchedule};
pub mod placement;
use super::*;
use shekyl_tx_weight::SpendLayers;

/// One completed economic year at its first settlement close.
#[derive(Clone, Debug, Serialize)]
pub struct MarketYear {
    #[serde(flatten, serialize_with = "annual_snapshot")]
    pub snapshot: Snapshot,
    pub blocks_per_year: u64,
    pub epoch_blocks: u64,
    pub bond_floor_atomic: u64,
    pub purse_atomic: u64,
}

// Historical coupled output omits the three pricing inputs. The joint
// annual report includes them by reference, without cloning the archive.
fn annual_snapshot<S: serde::Serializer>(
    snapshot: &Snapshot,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Annual<'a> {
        #[serde(flatten)]
        snapshot: &'a Snapshot,
        standard_rate_atomic: u64,
        spend_layers: u8,
        closed_at_least_epochs_ago: &'a [u64],
    }
    Annual {
        snapshot,
        standard_rate_atomic: snapshot.standard_rate_atomic,
        spend_layers: snapshot.spend_layers,
        closed_at_least_epochs_ago: &snapshot.closed_at_least_epochs_ago,
    }
    .serialize(serializer)
}

impl MarketYear {
    fn validate(&self) -> Result<(), String> {
        let y = &self.snapshot;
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
fn response(book: Book, shards: u64, roi: f64, lag: u64, horizon: u64) -> f64 {
    assert!(horizon > 0 && lag <= horizon);
    let lag = lag as f64;
    let horizon = horizon as f64;
    let retained = ((shards - book.extra) as f64 / (book.min + 1) as f64
        + book.extra as f64 / (book.min + 2) as f64)
        / shards as f64;
    roi * (lag + (horizon - lag) * retained) / horizon
}

#[derive(Clone, Debug, Serialize)]
pub struct Locks {
    bond_atomic: u128,
    admission_overlays: Vec<Overlay>,
}

#[derive(Clone, Debug, Serialize)]
struct Overlay {
    admission_multiple: u64,
    // A hypothetical overlay can exceed both supply and the u64 JSON range.
    total_atomic: String,
}

fn locks(book: Book, floor: u64, growth: bool) -> Locks {
    let bond_atomic = u128::from(book.pairs) * u128::from(floor);
    // Admission overlays never feed back into entry.
    let multiples: &[u64] = if growth { &[10_000] } else { &[1, 100, 10_000] };
    let admission_overlays = multiples
        .iter()
        .map(|&m| Overlay {
            admission_multiple: m,
            total_atomic: (bond_atomic
                + u128::from(m) * u128::from(floor) * u128::from(book.personas))
            .to_string(),
        })
        .collect();
    Locks {
        bond_atomic,
        admission_overlays,
    }
}

/// Support for one portfolio size, with the sampled cost and seed when available.
#[derive(Clone, Debug, Serialize)]
#[serde(untagged)]
pub enum Reading {
    Unavailable {
        size: usize,
        unavailable: &'static str,
    },
    Priced(Price),
}

#[derive(Clone, Debug, Serialize)]
pub struct Price {
    seed: u64,
    size: usize,
    cost_fraction: f64,
    eligible_pruned: u64,
    book: Book,
    market_holders_per_shard: f64,
    supply_ceiling: bool,
    nonmonotone_sample: bool,
    after_fees_skl_per_held_gb_year: Option<f64>,
}

impl Price {
    pub fn locks(&self, floor: u64, growth: bool) -> Locks {
        locks(self.book, floor, growth)
    }
    pub fn response_roi(&self, roi: f64, lag: u64, horizon: u64) -> f64 {
        response(self.book, self.eligible_pruned, roi, lag, horizon)
    }
}

/// Price each portfolio against this year's purse, with no feedback to the economy.
pub fn price_year(input: &MarketYear) -> Result<Vec<Reading>, String> {
    input.validate()?;
    let y = &input.snapshot;
    let shards = *y
        .closed_at_least_epochs_ago
        .get(2)
        .ok_or("missing pruning history")?;
    let mut rows = Vec::new();
    for size in [SMALL, MAX_HOLDINGS_SHARDS] {
        price_size(y, shards, size, &mut rows);
    }
    Ok(rows)
}

fn experiment(y: &Snapshot, shards: u64, seed: u64) -> Experiment<'_> {
    Experiment {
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
    }
}

fn price_size(y: &Snapshot, shards: u64, size: usize, rows: &mut Vec<Reading>) {
    if shards < size as u64 {
        rows.push(Reading::Unavailable {
            size,
            unavailable: "fewer eligible shards than portfolio",
        });
        return;
    }
    for seed in SEEDS {
        let exp = experiment(y, shards, seed);
        let mut market = Market::new(exp, size);
        let crossings = COSTS.map(|cost| market.bracket(cost));
        for (cost, (n, cap)) in COSTS.into_iter().zip(crossings) {
            let book = market.book(n);
            let fees = market
                .points
                .get(&n)
                .and_then(|p| p.after_fees(book, exp.life));
            let nonmonotone = market.nonmonotone(n, cost);
            rows.push(Reading::Priced(Price {
                seed,
                size,
                cost_fraction: cost,
                eligible_pruned: shards,
                book,
                market_holders_per_shard: book.pairs as f64 / shards as f64,
                supply_ceiling: n == cap,
                nonmonotone_sample: nonmonotone,
                after_fees_skl_per_held_gb_year: fees,
            }));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn market_input_requires_the_same_purse_close_and_archive() {
        let y = &table().series[0].snapshots[0];
        let annual = y.purse() * table().blocks_per_year as f64 / table().epoch_blocks as f64;
        let mut market = MarketYear {
            snapshot: y.clone(),
            blocks_per_year: table().blocks_per_year,
            epoch_blocks: table().epoch_blocks,
            bond_floor_atomic: archival_params().bond_floor_atomic,
            purse_atomic: (annual * shekyl_units::ATOMIC_UNITS_PER_SKL as f64).round() as u64,
        };
        market.validate().unwrap();
        market.purse_atomic /= 2;
        assert!(market.validate().is_err());
        market.purse_atomic *= 2;
        market.snapshot.reward_close_height += 1;
        assert!(market.validate().is_err());
        market.snapshot.reward_close_height -= 1;
        market.validate().unwrap();
        market.snapshot.closed_at_least_epochs_ago.pop();
        assert!(market.validate().is_err());
    }

    #[test]
    fn locks_follow_seats_including_a_partial_round() {
        let book = Book::new(13, 10, 5);
        let values = locks(book, 100, false);
        assert_eq!(values.bond_atomic, 5000);
        assert_eq!(values.admission_overlays[1].total_atomic, "55000");
        assert_eq!(locks(Book::new(13, 10, 0), 100, true).bond_atomic, 0);
        // Growth can price the largest hypothetical admission overlay
        // beyond u64 even when the actual bonds fit the supply.
        let wide = locks(Book::new(10_000_000, 10, 3_000_000), 750_000_000, true);
        assert_eq!(
            wide.admission_overlays[0].total_atomic,
            "22522500000000000000"
        );
    }
    #[test]
    fn response_weights_partial_occupancy_and_preserves_the_lag() {
        // Two shards with one honest holder and two with two. One year
        // alone, then a mean share of (1/2 + 1/3)/2.
        let partial = Book::new(4, 3, 2);
        assert!((response(partial, 4, 1., 1, 2) - 17. / 24.).abs() < f64::EPSILON);
        assert_eq!(response(partial, 4, 1., 1, 1), 1.);
        assert_eq!(response(Book::new(4, 4, 1), 4, 1., 1, 2), 0.75);
        assert_eq!(response(Book::new(4, 3, 0), 4, 1., 1, 2), 1.);
    }
}
