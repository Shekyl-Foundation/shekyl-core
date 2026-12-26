// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The economy supplies each annual market. Keep the actual epoch
//! boundaries so a market never seats a holder on a shard still being pruned.
use crate::{
    chain_cursor::PricedBlock,
    engine::SimParams,
    stage2::{BlockSeen, FoldProbe},
};
use serde::Serialize;
use shekyl_archival_retention::SettlementSchedule;

/// The archive freezes at the last block of the year. Its first payout can
/// take place only at a settlement close. A year ending on a close uses it.
pub(crate) fn reward_close(snapshot: u64, schedule: SettlementSchedule) -> u64 {
    let epoch = schedule
        .close_due_at_height(snapshot)
        .unwrap_or_else(|| schedule.epoch_at_height(snapshot));
    schedule
        .close_height(epoch)
        .expect("the simulation horizon fits in a block height")
}

pub(crate) use shekyl_staking_sim::MarketYear;
use shekyl_staking_sim::{price_year, Reading, Snapshot};

/// Price only years selected for the joint report. The narration and
/// calibration folds do not consume prices or feed them back into supply.
#[derive(Debug, Clone, Serialize)]
pub(crate) struct AnnualMarket {
    #[serde(flatten)]
    pub input: MarketYear,
    readings: Vec<Observation>,
}

#[derive(Debug, Clone, Serialize)]
struct Observation {
    #[serde(flatten)]
    reading: Reading,
    #[serde(flatten)]
    details: Option<Details>,
}

#[derive(Debug, Clone, Serialize)]
struct Details {
    epoch_purse_skl: f64,
    gate7: Option<shekyl_staking_sim::Locks>,
    responses_at_base_purse: Vec<Response>,
}

#[derive(Debug, Clone, Serialize)]
struct Response {
    asymptote_pct: Option<f64>,
    knee_shards: Option<u64>,
    worst_at: (u64, u64, u64),
    response_lag_years: u64,
    sole_holder_roi: f64,
    response_roi: f64,
}

pub(crate) enum Purpose<'a> {
    Yearly,
    Population { growth: bool },
    Attack(&'a [crate::stage2::A4CandidateResult]),
}

impl AnnualMarket {
    pub fn new(input: MarketYear) -> Self {
        Self {
            input,
            readings: Vec::new(),
        }
    }

    pub fn price(&mut self, purpose: Purpose<'_>) -> Result<(), String> {
        self.readings = self.observations(purpose)?;
        Ok(())
    }

    /// Each snapshot already contains its own purse and age history.
    /// Keep output and errors in year order even when years finish out of order.
    pub fn price_history(markets: Vec<&mut Self>) -> Result<(), String> {
        let results = crate::parallel::map(&markets, |m| m.observations(Purpose::Yearly));
        for (market, result) in markets.into_iter().zip(results) {
            market.readings = result?;
        }
        Ok(())
    }

    pub fn placement(
        &self,
        selected: impl Fn(shekyl_staking_sim::placement::Role) -> bool,
        observe: impl FnMut(&shekyl_staking_sim::placement::MarketObservation),
    ) -> Result<shekyl_staking_sim::placement::PlacementYear, String> {
        shekyl_staking_sim::placement::place_year(
            &self.input,
            self.readings.iter().map(|o| &o.reading),
            selected,
            observe,
        )
    }

    fn observations(&self, purpose: Purpose<'_>) -> Result<Vec<Observation>, String> {
        let input = &self.input;
        let y = &input.snapshot;
        Ok(price_year(input)?
            .into_iter()
            .map(|reading| {
                let details = match &reading {
                    Reading::Unavailable { .. } => None,
                    Reading::Priced(price) => {
                        let mut responses_at_base_purse = Vec::new();
                        let gate7 = match purpose {
                            Purpose::Yearly => None,
                            Purpose::Population { growth } => {
                                Some(price.locks(input.bond_floor_atomic, growth))
                            }
                            Purpose::Attack(candidates) => {
                                for c in candidates {
                                    let Some(d) = c
                                        .worst_decomp
                                        .as_ref()
                                        .filter(|d| d.response_year == y.year)
                                    else {
                                        continue;
                                    };
                                    responses_at_base_purse.push(Response {
                                        asymptote_pct: c.asymptote_pct,
                                        knee_shards: c.knee_shards,
                                        worst_at: c.worst_at,
                                        response_lag_years: d.response_lag_years,
                                        sole_holder_roi: d.roi,
                                        response_roi: price.response_roi(
                                            d.roi,
                                            d.response_lag_years,
                                            c.worst_at.2,
                                        ),
                                    });
                                }
                                None
                            }
                        };
                        Some(Details {
                            epoch_purse_skl: y.purse(),
                            gate7,
                            responses_at_base_purse,
                        })
                    }
                };
                Observation { reading, details }
            })
            .collect())
    }
}

pub(crate) struct History<'a> {
    params: &'a SimParams,
    closed: Vec<u64>,
    annual: [u128; 3],
    pub years: Vec<MarketYear>,
}

impl<'a> History<'a> {
    pub fn new(params: &'a SimParams) -> Self {
        Self {
            params,
            closed: Vec::new(),
            annual: [0; 3],
            years: Vec::new(),
        }
    }

    pub fn observe(
        &mut self,
        block: u64,
        p: &PricedBlock<'_>,
        closed: u64,
        generated: u128,
        burned: u128,
    ) {
        // A flat fee on ordinary sends gives no Standard-tier quote for a persona.
        if self.params.fee.flat_per_tx_atomic().is_some() {
            return;
        }
        self.annual[0] += u128::from(p.paid.split.staker_emission);
        self.annual[1] += u128::from(p.paid.fee_burn.staker_pool_amount);
        self.annual[2] += u128::from(p.penalty_minted);
        let schedule = self.params.archival().schedule();
        let blocks_per_year = self.params.blocks_per_year();
        let year_end = (block + 1).is_multiple_of(blocks_per_year);
        if year_end {
            let at = &p.fee_point;
            let depth = crate::calibration::tree_depth_for_leaves(at.chain_leaves);
            let close = reward_close(block, schedule);
            let epoch_blocks = schedule.blocks().get();
            let mut counts = vec![closed];
            counts.extend(self.closed.iter().rev());
            assert_eq!(counts.len() as u64, close / epoch_blocks + 1);
            let annual = std::mem::take(&mut self.annual);
            let per_epoch = epoch_blocks as f64 / blocks_per_year as f64;
            let [emission_skl_per_epoch, fee_pool_skl_per_epoch, penalty_skl_per_epoch] =
                annual.map(|v| v as f64 / crate::burden::COIN as f64 * per_epoch);
            let prior = |age: u64| {
                self.years
                    .len()
                    .checked_sub(age as usize)
                    .map_or(0, |i| self.years[i].snapshot.closed_shards)
            };
            let [middle, old] = crate::whole_economy::AGE_BAND_EDGES.map(prior);
            self.years.push(MarketYear {
                blocks_per_year,
                epoch_blocks,
                bond_floor_atomic: self.params.archival().bond_floor_atomic,
                purse_atomic: u64::try_from(annual.iter().sum::<u128>())
                    .expect("annual purse fits the supply"),
                snapshot: Snapshot {
                    year: (block + 1) / blocks_per_year,
                    emission_skl_per_epoch,
                    fee_pool_skl_per_epoch,
                    penalty_skl_per_epoch,
                    closed_shards: closed,
                    closed_shards_by_age: [closed - middle, middle - old, old],
                    closures_per_epoch: (closed - prior(1)) as f64 * per_epoch,
                    circulating_atomic: crate::engine::net_supply(generated, burned).to_raw(),
                    standard_rate_atomic: self.params.fee.standard_rate(at),
                    spend_layers: crate::calibration::spend_layers(depth).as_proof().get(),
                    reward_close_height: close,
                    closed_at_least_epochs_ago: counts,
                },
            });
        }
        if block == 0 || schedule.close_due_at_height(block).is_some() {
            self.closed.push(closed);
        }
    }
}
impl FoldProbe for History<'_> {
    fn seen(&mut self, seen: &BlockSeen<'_, '_>) {
        self.observe(
            seen.block,
            seen.priced,
            seen.closed_shards,
            seen.already_generated,
            seen.burned,
        );
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn tiny_market() -> AnnualMarket {
        let params = SimParams::default();
        let blocks_per_year = params.blocks_per_year();
        let schedule = params.archival().schedule();
        let epoch_blocks = schedule.blocks().get();
        let close = reward_close(blocks_per_year - 1, schedule);
        // Ten eligible shards, no capital. Only the smaller portfolio fits.
        let mut counts = vec![0; (close / epoch_blocks + 1) as usize];
        counts[..3].fill(10);
        AnnualMarket::new(MarketYear {
            blocks_per_year,
            epoch_blocks,
            bond_floor_atomic: params.archival().bond_floor_atomic,
            purse_atomic: 0,
            snapshot: Snapshot {
                year: 1,
                standard_rate_atomic: 1,
                spend_layers: crate::calibration::spend_layers(0).as_proof().get(),
                emission_skl_per_epoch: 0.,
                fee_pool_skl_per_epoch: 0.,
                penalty_skl_per_epoch: 0.,
                circulating_atomic: 0,
                closed_shards: 10,
                closed_shards_by_age: [10, 0, 0],
                reward_close_height: close,
                closed_at_least_epochs_ago: counts,
                closures_per_epoch: 10. * epoch_blocks as f64 / blocks_per_year as f64,
            },
        })
    }

    #[test]
    fn joint_year_keeps_zero_seats_distinct_from_an_unavailable_portfolio() {
        let mut market = tiny_market();
        // Keep the staking-only CI selection on this small pricing test.
        // The 135-year Goal 6 measurement runs only by explicit request.
        let mut yearly = market.clone();
        AnnualMarket::price_history(vec![&mut yearly]).unwrap();
        market.price(Purpose::Population { growth: false }).unwrap();
        let report = serde_json::to_value(&market).unwrap();
        assert_eq!(report["year"], 1);
        assert_eq!(report["standard_rate_atomic"], 1);
        assert_eq!(report["closed_at_least_epochs_ago"][2], 10);
        let rows = report["readings"].as_array().unwrap();
        assert_eq!(rows.len(), 3 * 11 + 1);
        for row in &rows[..rows.len() - 1] {
            assert_eq!(row["book"]["pairs"], 0);
            assert_eq!(row["gate7"]["bond_atomic"], 0);
            assert_eq!(row["eligible_pruned"], 10);
            assert!(row.get("unavailable").is_none());
        }
        let mut expected = report["readings"].clone();
        for row in expected.as_array_mut().unwrap() {
            if let Some(locks) = row.get_mut("gate7") {
                *locks = serde_json::Value::Null;
            }
        }
        let before = serde_json::to_value(&yearly).unwrap();
        let placement = serde_json::to_value(yearly.placement(|_| true, |_| {}).unwrap()).unwrap();
        assert_eq!(placement["cells"].as_array().unwrap().len(), 3 * 11);
        assert_eq!(
            placement["unavailable"],
            serde_json::json!(["wire_maximum_control", "claim_capacity"])
        );
        let cell = &placement["cells"][0];
        assert_eq!(cell["staggered"]["minimum"], 0);
        assert_eq!(cell["staggered"]["backstop_reliance_shards"], 10);
        assert_eq!(cell["book"], expected[0]["book"]);
        assert_eq!(serde_json::to_value(&yearly).unwrap(), before);
        assert_eq!(before["readings"], expected);
        let last = rows.last().unwrap();
        assert!(last["unavailable"].is_string());
        assert!(last.get("book").is_none());
    }
}
