// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
//
//! Long-horizon traffic and staker budget comparisons. No cost of storage is assumed.
use std::fmt;

use serde::Serialize;
use shekyl_economics::{params::SCALE, EmissionSchedule};

use crate::engine::{ScenarioConfig, SimParams};
use crate::escalation::{family, flat_25, EscalationCurve};
use crate::stage2::{year_share_atomic, A1YearAgg, FoldedScenario};

/// Atomic units per SKL ([`crate::burden::COIN`]).
const COIN: f64 = crate::burden::COIN as f64;

pub const REPORT_YEARS: u64 = 60;

/// The decades reported in the per-scenario series.
const DECADES: [u64; 6] = [10, 20, 30, 40, 50, 60];
/// Ordinary-fee years plus year 1, where the lattice step is reported.
const LATTICE_YEARS: [u64; 7] = [1, 10, 20, 30, 40, 50, 60];

/// Non-decaying staker floor percentages priced in A1-L, fixed-point `SCALE`.
/// The last is the **whole** perpetual tail — the absolute ceiling of any
/// lever on emission. The tail is a constant flow; against a bond stock that
/// grows with the corpus it is the fee share's shape with a longer fuse
/// (§12.14 *Ruling*), priced here so that is a number, not an argument.
pub const TAIL_FLOOR_BAND: [u64; 3] = [150_000, 500_000, 1_000_000];

/// Alternative staker-emission decay constants priced in A1-L, fixed-point
/// `SCALE` (`1_000_000` = no decay). The shipped `900_000` retains 90% of
/// the preceding year's share.
pub const DECAY_BAND: [u64; 2] = [950_000, 1_000_000];

/// What the staker's fee leg is a share **of**.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum FeeBase {
    /// The fee burn — the shipped composition (`burn.rs`: `pool = burned ×
    /// share`). The `√V` damper in `calc_burn_pct` sits between fees and
    /// this.
    Burn,
    /// All fees, the miner's income included. Reaching into it is a PoW
    /// security-budget decision, not a parameter.
    AllFees,
}

/// An escalation candidate as the JSON reports it (A1's shape:
/// `asymptote_pct`, `knee_shards`).
#[derive(Debug, Clone, Copy, PartialEq, Serialize)]
pub struct CurveId {
    pub asymptote_pct: f64,
    pub knee_shards: u64,
}

impl From<EscalationCurve> for CurveId {
    fn from(c: EscalationCurve) -> Self {
        CurveId {
            asymptote_pct: c.asymptote as f64 / (SCALE as f64 / 100.0),
            knee_shards: c.knee_shards,
        }
    }
}

/// How the staker's fee share is set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeShare {
    /// An escalation candidate's `share(n)` (the flat baseline included).
    Curve(EscalationCurve),
    /// A fixed share, fixed-point `SCALE`.
    Fixed(u64),
}

impl Serialize for FeeShare {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match *self {
            FeeShare::Curve(c) => CurveId::from(c).serialize(s),
            FeeShare::Fixed(v) => v.serialize(s),
        }
    }
}

/// How the staker's emission leg is formed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum EmissionLeg {
    /// The shipped decaying split (`split_block_emission` per block, summed).
    Shipped,
    /// The shipped share with a re-pinned annual decay, applied to the year's
    /// total emission through the production share function at the year's
    /// midpoint height (within a year the factor moves < 1 %).
    Decay { annual_decay: u64 },
    /// The shipped leg floored at `floor × total emission` — a staker floor
    /// on the perpetual tail that does not decay.
    Floor { floor: u64 },
}

/// One priced lever: a way of forming the year's staker budget.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Lever {
    pub label: &'static str,
    pub fee_base: FeeBase,
    pub fee_share: FeeShare,
    pub emission: EmissionLeg,
}

impl Lever {
    /// The year's budget under this lever, **atomic** (DQ-2G: integer until
    /// the reported ratio).
    #[must_use]
    pub fn budget_atomic(&self, a: &A1YearAgg, params: &SimParams) -> u128 {
        let fee_pool = match self.fee_base {
            FeeBase::Burn => a.whole_burn_atomic,
            FeeBase::AllFees => a.whole_fees_atomic,
        };
        let share_milli = match self.fee_share {
            FeeShare::Curve(c) => c.share(a.n),
            FeeShare::Fixed(s) => s,
        };
        let fee_leg = year_share_atomic(fee_pool, share_milli);
        let emission_leg = match self.emission {
            EmissionLeg::Shipped => a.emission_leg_atomic,
            EmissionLeg::Decay { annual_decay } => emission_leg_at_decay(a, params, annual_decay),
            EmissionLeg::Floor { floor } => a
                .emission_leg_atomic
                .max(year_share_atomic(a.total_emission_atomic, floor)),
        };
        emission_leg + fee_leg
    }
}

/// The year's staker emission leg at an alternative decay: the production
/// share function evaluated at the year's midpoint height, applied to the
/// year's total emission with production's floor (`year_share_atomic`). At
/// the shipped decay this reproduces `emission_leg_atomic` to well under 1 %
/// (pinned below).
#[must_use]
pub fn emission_leg_at_decay(a: &A1YearAgg, params: &SimParams, annual_decay: u64) -> u128 {
    let mid_height = a.start_height + params.blocks_per_year() / 2;
    let share = EmissionSchedule::try_new(
        params.economic().staker_emission_share,
        annual_decay,
        params.blocks_per_year(),
    )
    .expect("a lever's decay is a schedule on the run's year")
    .share_at(mid_height);
    year_share_atomic(a.total_emission_atomic, share)
}

fn lever_set(run: &SimParams) -> Vec<Lever> {
    let flat = flat_25(run);
    vec![
        Lever {
            label: "shipped: burn x flat 25%",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Shipped,
        },
        Lever {
            label: "burn x 100%",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Fixed(SCALE),
            emission: EmissionLeg::Shipped,
        },
        Lever {
            label: "ALL fees x 25%",
            fee_base: FeeBase::AllFees,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Shipped,
        },
        Lever {
            label: "ALL fees x 100% (PoW)",
            fee_base: FeeBase::AllFees,
            fee_share: FeeShare::Fixed(SCALE),
            emission: EmissionLeg::Shipped,
        },
        Lever {
            label: "flat + tail floor 15%",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Floor {
                floor: TAIL_FLOOR_BAND[0],
            },
        },
        Lever {
            label: "flat + tail floor 50%",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Floor {
                floor: TAIL_FLOOR_BAND[1],
            },
        },
        Lever {
            label: "flat + WHOLE tail (100%)",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Floor {
                floor: TAIL_FLOOR_BAND[2],
            },
        },
        Lever {
            label: "flat + decay 0.95/yr",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Decay {
                annual_decay: DECAY_BAND[0],
            },
        },
        Lever {
            label: "flat + NO decay",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(flat),
            emission: EmissionLeg::Decay {
                annual_decay: DECAY_BAND[1],
            },
        },
    ]
}

/// Extend `config` to at least [`REPORT_YEARS`]. A longer scenario
/// keeps its length. The schedule is the scenario's own closure evaluated
/// past its horizon.
pub(crate) fn at_horizon(mut config: ScenarioConfig) -> ScenarioConfig {
    config.sim_years = config.sim_years.max(REPORT_YEARS);
    config
}

/// The years the block-space table samples: dense early, where the
/// production arm's median is held at the zone (§5.6 of the design
/// document), then by decade.
pub(crate) const BLOCK_SPACE_YEARS: [u64; 10] = [1, 4, 8, 10, 12, 15, 20, 30, 40, 60];

/// A1-L row: one lever on one scenario.
#[derive(Debug, Clone, Serialize)]
pub struct LeverResult {
    pub scenario: String,
    pub lever: Lever,
    pub annual_budget_atomic: Vec<(u64, u128)>,
}

pub fn traffic_report(
    out: &mut impl fmt::Write,
    params: &SimParams,
    folded: &[FoldedScenario],
) -> fmt::Result {
    writeln!(
        out,
        "\n{} years. {}",
        REPORT_YEARS,
        params.fee.growth_schedule_caveat()
    )?;
    let mut fee_rows: Vec<(String, String)> = Vec::new();
    let mut lattice_rows: Vec<(String, String)> = Vec::new();
    let mut space_rows: Vec<(String, String)> = Vec::new();
    let mut pool_rows: Vec<(String, String)> = Vec::new();
    for scenario in folded {
        let aggs = &scenario.aggs;
        fee_rows.push((
            scenario.name.clone(),
            aggs.iter()
                .filter(|a| DECADES.contains(&a.year))
                .map(|a| {
                    if a.carried_txs() == 0 {
                        "-".to_string()
                    } else {
                        format!(
                            "{:.4}",
                            a.whole_fees_atomic as f64 / a.carried_txs() as f64 / COIN
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        ));
        lattice_rows.push((
            scenario.name.clone(),
            aggs.iter()
                .filter(|a| LATTICE_YEARS.contains(&a.year))
                .map(|a| {
                    if a.carried_txs() == 0 || a.whole_fees_atomic == 0 {
                        "-".to_string()
                    } else {
                        let mean = a.whole_fees_atomic as f64 / a.carried_txs() as f64;
                        format!(
                            "{:.4}",
                            10_000.0
                                * params
                                    .relay()
                                    .quantization_mask()
                                    .expect("a validated relay policy states its lattice")
                                    as f64
                                / mean
                        )
                    }
                })
                .collect::<Vec<_>>()
                .join(" "),
        ));
        let per_block = |txs: u128| txs as f64 / params.blocks_per_year() as f64;
        space_rows.push((
            scenario.name.clone(),
            aggs.iter()
                .filter(|a| BLOCK_SPACE_YEARS.contains(&a.year))
                .map(|a| {
                    format!(
                        "{:>5.1}/{:<5.1} {:>4.0}K {:>4.1}",
                        per_block(a.carried_txs()),
                        per_block(a.demand_txs()),
                        crate::stage2::kilobytes(a.long_term_median),
                        per_block(a.dropped_txs()),
                    )
                })
                .collect::<Vec<_>>()
                .join(" |"),
        ));
        pool_rows.push((
            scenario.name.clone(),
            aggs.iter()
                .filter(|a| BLOCK_SPACE_YEARS.contains(&a.year))
                .map(|a| {
                    format!(
                        "{:>5.1}/{:>5.1}/{:>5.1} {:>6} {:>2}/{:>2}",
                        per_block(a.expired_txs()),
                        per_block(a.evicted_txs()),
                        per_block(a.refused_txs()),
                        a.waiting_at_year_end,
                        age_quantile(&a.inclusion_ages(), 50),
                        age_quantile(&a.inclusion_ages(), 95),
                    )
                })
                .collect::<Vec<_>>()
                .join(" |"),
        ));
    }

    writeln!(
        out,
        "  -> ORDINARY FEE per transaction, mean over the year (SKL), at y10/20/30/40/50/60.\n\
         The run's fee arm made visible: a year's fees are its traffic times this."
    )?;
    for (name, series) in &fee_rows {
        writeln!(out, "       {:<20} {series}", trunc(name, 20))?;
    }
    writeln!(
        out,
        "  -> LATTICE STEP, basis points of that year's mean ordinary fee \
         (1 000 atomic / fee), at y1/10/20/30/40/50/60."
    )?;
    for (name, series) in &lattice_rows {
        writeln!(out, "       {:<20} {series}", trunc(name, 20))?;
    }
    writeln!(
        out,
        "  -> BLOCK SPACE (ESR-6) at y{}: carried/demanded transactions per block, the long-term\n\
         median at year end (KB), and transactions per block dropped unserved (expired, evicted\n\
         or refused, below). Blocks take what the producer's fill rule admits at the effective median.",
        BLOCK_SPACE_YEARS.map(|y| y.to_string()).join("/"),
    )?;
    for (name, series) in &space_rows {
        writeln!(out, "       {:<20} {series}", trunc(name, 20))?;
    }
    writeln!(
        out,
        "  -> POOL (ESR-17) at y{}: per block, expired (reference out of CEN-I11's window) /\n\
         evicted (CEN-M10, for a richer arrival or the limit) / refused (no room); waiting after\n\
         the year's last block; age at inclusion in blocks, median/p95 ('-' when nothing was listed).",
        BLOCK_SPACE_YEARS.map(|y| y.to_string()).join("/"),
    )?;
    for (name, series) in &pool_rows {
        writeln!(out, "       {:<20} {series}", trunc(name, 20))?;
    }
    if params.fee == crate::fee_model::FeeModel::PRODUCTION_DEFAULT {
        crate::growth_gate::write_report(out, params, folded)?;
    }
    crate::fee_horizon::write_report(out, params)?;
    Ok(())
}

/// The smallest age at or below which `percent` of the bodies in `ages`
/// (index = age in blocks) were listed; `-` when none were.
pub(crate) fn age_quantile(ages: &[u64], percent: u64) -> String {
    let total: u128 = ages.iter().map(|&n| u128::from(n)).sum();
    if total == 0 {
        return "-".to_string();
    }
    let want = (total * u128::from(percent)).div_ceil(100);
    let mut seen: u128 = 0;
    for (age, &n) in ages.iter().enumerate() {
        seen += u128::from(n);
        if seen >= want {
            return age.to_string();
        }
    }
    (ages.len() - 1).to_string()
}

pub fn lever_report(
    out: &mut impl fmt::Write,
    params: &SimParams,
    folded: &[FoldedScenario],
) -> Result<Vec<LeverResult>, fmt::Error> {
    writeln!(
        out,
        "\nWhole tail {:.3} SKL/year. Annual staker budgets by lever, SKL at y10/20/30/40/50/60.",
        tail_skl_per_year(params)
    )?;
    let mut results = Vec::new();
    for scenario in [&folded[0], folded.last().expect("baseline and tail")] {
        writeln!(out, "{}", scenario.name)?;
        let candidates = family(params).into_iter().map(|curve| Lever {
            label: "burn x band candidate",
            fee_base: FeeBase::Burn,
            fee_share: FeeShare::Curve(curve),
            emission: EmissionLeg::Shipped,
        });
        for lever in lever_set(params).into_iter().chain(candidates) {
            let annual_budget_atomic: Vec<_> = scenario
                .aggs
                .iter()
                .map(|a| (a.year, lever.budget_atomic(a, params)))
                .collect();
            write!(out, "  {}", lever.label)?;
            if let FeeShare::Curve(c) = lever.fee_share {
                write!(out, " (asymptote {}, knee {})", c.asymptote, c.knee_shards)?;
            }
            for &(year, value) in &annual_budget_atomic {
                if DECADES.contains(&year) {
                    write!(out, " {:.4}", value as f64 / COIN)?;
                }
            }
            writeln!(out)?;
            results.push(LeverResult {
                scenario: scenario.name.clone(),
                lever,
                annual_budget_atomic,
            });
        }
    }
    Ok(results)
}
/// The perpetual tail per year in SKL: the owner's tail per block
/// (`tail_subsidy_per_block`) times the run's `blocks_per_year`.
fn tail_skl_per_year(params: &SimParams) -> f64 {
    let per_block = shekyl_economics::tail_subsidy_per_block(params.economic())
        .expect("the run's tail subsidy is priced");
    (per_block as f64 / COIN) * params.blocks_per_year() as f64
}

fn trunc(s: &str, n: usize) -> String {
    if s.len() <= n {
        s.to_string()
    } else {
        s.chars().take(n).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scenarios::all_scenarios;
    use crate::stage2::{a1_shipped_budget_atomic, a1_year_aggs};

    #[test]
    fn shipped_lever_reproduces_a1() {
        // The lever machinery at its shipped setting is A1's budget exactly —
        // one home for the ratio, no second derivation.
        let params = SimParams::default();
        for config in all_scenarios(&params) {
            let aggs = a1_year_aggs(&params, &config);
            let flat = flat_25(&SimParams::default());
            let lever = lever_set(&params)[0];
            for a in &aggs {
                assert_eq!(
                    lever.budget_atomic(a, &params),
                    a1_shipped_budget_atomic(a, &flat),
                    "{} y{}",
                    config.name,
                    a.year
                );
            }
        }
    }

    #[test]
    fn decay_leg_at_shipped_decay_matches_the_per_block_split() {
        // The year-level re-pin (production share fn at the midpoint height ×
        // the year's total emission) stands in for the per-block split; at the
        // shipped decay the two must agree to well under 1 %.
        let params = SimParams::default();
        let config = at_horizon(all_scenarios(&params).remove(0));
        let aggs = a1_year_aggs(&params, &config);
        for a in aggs.iter().filter(|a| a.emission_leg_atomic > 0) {
            let alt =
                emission_leg_at_decay(a, &params, shekyl_economics::STAKER_EMISSION_DECAY) as f64;
            let shipped = a.emission_leg_atomic as f64;
            let rel = (alt - shipped).abs() / shipped;
            assert!(rel < 0.01, "y{}: {rel:.4} relative", a.year);
        }
    }

    #[test]
    fn no_decay_is_never_below_shipped_and_floor_is_a_floor() {
        let params = SimParams::default();
        let config = at_horizon(all_scenarios(&params).remove(0));
        let aggs = a1_year_aggs(&params, &config);
        let levers = lever_set(&params);
        let shipped = levers[0];
        let no_decay = levers[8];
        let whole_tail = levers[6];
        for a in &aggs {
            assert!(no_decay.budget_atomic(a, &params) >= shipped.budget_atomic(a, &params));
            assert!(whole_tail.budget_atomic(a, &params) >= shipped.budget_atomic(a, &params));
            // The whole-tail floor is the whole emission plus the fee leg.
            assert!(whole_tail.budget_atomic(a, &params) >= a.total_emission_atomic);
        }
    }
}
