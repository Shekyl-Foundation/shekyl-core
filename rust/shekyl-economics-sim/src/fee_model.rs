// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What an ordinary transaction pays in a run
//! (`docs/design/ECONOMICS_SIM_PRODUCTION_REBASE.md`, ESR-1).
//!
//! The fee is an arm of the run, not a property of a scenario: every
//! scenario reads it from [`crate::engine::SimParams::fee`], so one value at
//! the top of a run decides what every fold charges, and a report cannot mix
//! two fees without saying so.
//!
//! The production arm prices nothing itself. The per-byte rate is
//! [`shekyl_economics::corrected_fee_ladder`] at the block's own reward and
//! correction; the weight it multiplies is the ordinary shape at the chain's
//! depth, and the fee is the wallet's lattice fixed point
//! ([`crate::calibration::Shape::tx_fee_atomic`]). The ordinary shape is
//! 1-in/2-out: the wallet's with-change variant of a one-recipient payment
//! (one output to the recipient, one change). The call itself is the
//! no-change call, seed 0 and `quantized_fee`; a zero seed is at or below
//! the least fixed point, so it meets the with-change seed. What this
//! module adds is the order of the calls and the places the run still
//! departs from the chain, each named below so that none is silent:
//!
//! - the volume, split, burn and median operands are the fold's own, so they
//!   carry whatever that fold carries (the design document's ESR-3, ESR-4
//!   and ESR-6).

use core::fmt;

use shekyl_economics::{
    base_block_reward, corrected_fee_ladder, fee_correction, EconomicParams, FeeLadder,
    RelayPolicy, TxVolume,
};

use crate::burden::{ordinary_tx_fee, ordinary_tx_weight};
use crate::calibration::PerByteRate;
use crate::rung_mix::{FeePriority, PerRung, RungMix};

/// How a run prices an ordinary transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FeeModel {
    /// **Control arm — a declared divergence from production** (§4 of the
    /// design document). One flat fee per transaction at every height, off
    /// the lattice by construction. Its weight-fees, where a shape is priced
    /// at the flat admission rate, stay on the unrounded pricer.
    ///
    /// The chain charges no such fee: its relay floor is
    /// `F = R·C·w_ref/M²`, proportional to the block reward. This arm
    /// exists because the tables in
    /// `ARCHIVAL_WORK_PRECISION_AND_ESCALATION.md` §12.13–§12.14 were
    /// measured on it, and a control that reproduces them is what shows a
    /// later difference is the fee and nothing else.
    FlatControl {
        /// Atomic units per transaction.
        per_tx_atomic: u64,
        /// What admission costs per byte on this arm — the rate a stuffer
        /// pays. Flat as well, and for the same reason.
        admission_rate: PerByteRate,
    },
    /// The production ladder at the block's own state. Ordinary demand pays
    /// its rungs in the proportions of `mix`; the default is all Standard,
    /// four times the relay floor and the wallet's default
    /// (`FEE_LADDER_DERIVATION.md` §5.5).
    Production {
        /// What the Standard rung is scaled by.
        multiplier: StandardMultiplier,
        /// The share of demand on each rung (ESR-10). Not knowable before
        /// launch either: a declared divergence unless all Standard.
        mix: RungMix,
    },
}

/// The flat fee the §12.13–§12.14 tables were measured on: `0.1 SKL`.
pub const SECTION_12_14_FLAT_FEE_ATOMIC: u64 = 100_000_000;

/// The admission rate the §12.13 stuffer was priced at: 300 atomic per
/// byte. Nothing in the chain charges it — the chain's admission rate is
/// the relay floor. Kept as the control arm's value and nowhere else.
pub const SECTION_12_13_ADMISSION_RATE: PerByteRate = PerByteRate::unrounded(300);

/// Thousandths in one: the unit the fee arm's declared inputs are written
/// in, the Standard multiplier ([`StandardMultiplier`]) and a rung mix's
/// shares ([`RungMix`]).
pub(crate) const MILLI: u64 = 1_000;

/// The Standard rung's multiplier, in thousandths: [`Self::UNIT`] is the
/// rung exactly. Anything else is a declared divergence (§4 of the design
/// document) standing in for what users pay above the default, which is not
/// knowable before launch.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct StandardMultiplier {
    milli: u64,
}

impl StandardMultiplier {
    /// The rung as production prices it.
    pub const UNIT: Self = Self::from_milli(MILLI);

    /// `milli` thousandths: `1_250` is ×1.25.
    #[must_use]
    pub const fn from_milli(milli: u64) -> Self {
        Self { milli }
    }

    /// The multiplier in thousandths.
    #[must_use]
    pub const fn milli(self) -> u64 {
        self.milli
    }

    /// `per_byte` scaled by the multiplier, rounded down. Exact in `u128`;
    /// `None` when the result does not fit a per-byte rate.
    fn scale(self, per_byte: u64) -> Option<u64> {
        u64::try_from(u128::from(per_byte) * u128::from(self.milli) / u128::from(MILLI)).ok()
    }
}

impl fmt::Display for StandardMultiplier {
    /// `x1.352`: three places, as every report prints it.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "x{}.{:03}", self.milli / MILLI, self.milli % MILLI)
    }
}

/// The block state a fee is priced at. Every field is a quantity the fold
/// calling this already holds for the same block; nothing here is computed
/// twice.
#[derive(Debug, Clone, Copy)]
pub struct FeePoint<'a> {
    /// Simulation-only floor choice, shared by every rung and admission.
    #[cfg(test)]
    pub(crate) floor: Floor,
    /// `already_generated_coins` entering the block.
    pub already_generated: u64,
    /// The volume operand the fold feeds the burn and the release multiplier.
    pub volume: TxVolume,
    /// The long-term effective median (CEN-G6) the block is judged under —
    /// the `M` every rung divides by, as the daemon's floor ring and fee
    /// estimate read it.
    pub long_term_median: u64,
    /// The staker emission share at this height, `SCALE` units.
    pub sigma_scaled: u64,
    /// The burn fraction at this block, `SCALE` units.
    pub burn_pct_scaled: u64,
    /// Outputs in the curve tree, which sets the proof size and so the
    /// ordinary transaction's weight.
    pub chain_leaves: u64,
    pub params: &'a EconomicParams,
    /// The run's relay policy: the ladder's `w_ref` and rung ratios, and the
    /// lattice a production rate is priced on.
    pub relay: &'a RelayPolicy,
}

/// One ordinary transaction at a block's state: what it pays and what it
/// weighs, the weight at that fee (the fee's varint is in the weight).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OrdinaryTx {
    pub fee_atomic: u64,
    pub weight: u64,
}

impl FeeModel {
    /// The control arm at the §12.13–§12.14 fee.
    pub const SECTION_12_14_CONTROL: Self = Self::FlatControl {
        per_tx_atomic: SECTION_12_14_FLAT_FEE_ATOMIC,
        admission_rate: SECTION_12_13_ADMISSION_RATE,
    };

    /// What the chain's wallets pay by default: the Standard rung, unscaled.
    pub const PRODUCTION_DEFAULT: Self = Self::Production {
        multiplier: StandardMultiplier::UNIT,
        mix: RungMix::ALL_STANDARD,
    };

    /// The flat fee, if this arm charges one. `None` for an arm whose fee
    /// depends on height — which is every arm but the control.
    #[must_use]
    pub const fn flat_per_tx_atomic(self) -> Option<u64> {
        match self {
            Self::FlatControl { per_tx_atomic, .. } => Some(per_tx_atomic),
            Self::Production { .. } => None,
        }
    }

    /// The share of demand on each rung. The control arm charges one fee,
    /// which the run counts as Standard.
    #[must_use]
    pub const fn mix(self) -> RungMix {
        match self {
            Self::FlatControl { .. } => RungMix::ALL_STANDARD,
            Self::Production { mix, .. } => mix,
        }
    }

    /// The ordinary transaction on each rung at `at`, built at that rung's
    /// rate: Economy the ladder's `economy`, Standard its `standard` times
    /// the multiplier, High its `high`, each the wallet's lattice
    /// fixed point (ESR-15). Standard is always priced, because the growth
    /// gate reads it; another rung is priced only when the mix sends it
    /// demand. One ladder call serves every rung.
    #[must_use]
    pub fn rung_txs(self, at: &FeePoint<'_>) -> PerRung<Option<OrdinaryTx>> {
        match self {
            Self::FlatControl { per_tx_atomic, .. } => PerRung::from_fn(|rung| {
                (rung == FeePriority::Standard).then(|| tx_paying(per_tx_atomic, at))
            }),
            Self::Production { multiplier, mix } => {
                let ladder = ladder_at(at);
                PerRung::from_fn(|rung| {
                    let fee = match rung {
                        FeePriority::Standard => standard_fee(ladder, multiplier, at),
                        _ if !mix.uses(rung) => return None,
                        FeePriority::Economy => rung_fee(ladder.economy, at),
                        FeePriority::High => rung_fee(ladder.high, at),
                    };
                    Some(tx_paying(fee, at))
                })
            }
        }
    }

    /// Snapshot the same Standard rate that priced the ordinary transaction.
    #[cfg(test)]
    pub(crate) fn standard_rate(self, at: &FeePoint<'_>) -> u64 {
        let Self::Production { multiplier, .. } = self else {
            panic!("the purse requires the production fee ladder")
        };
        standard_rate(ladder_at(at), multiplier)
    }

    /// The ordinary transaction on `rung` at `at`, whatever the mix sends
    /// it: a producer's own body is priced here (`chain_cursor::OwnFee`).
    /// `None` on the control arm for any rung but Standard: its one flat fee
    /// has no rungs.
    #[must_use]
    pub fn rung_tx(self, rung: FeePriority, at: &FeePoint<'_>) -> Option<OrdinaryTx> {
        match self {
            Self::FlatControl { .. } => self.rung_txs(at)[rung],
            Self::Production { multiplier, .. } => {
                let ladder = ladder_at(at);
                let fee = match rung {
                    FeePriority::Standard => standard_fee(ladder, multiplier, at),
                    FeePriority::Economy => rung_fee(ladder.economy, at),
                    FeePriority::High => rung_fee(ladder.high, at),
                };
                Some(tx_paying(fee, at))
            }
        }
    }

    /// What admission costs per byte at `at`: the Economy rung, which is the
    /// relay floor. A stuffer pays this and no more — it needs its
    /// transactions relayed, not prioritised — so the multiplier that stands
    /// for what ordinary users pay above the default does not apply to it.
    #[must_use]
    pub fn admission_rate(self, at: &FeePoint<'_>) -> PerByteRate {
        match self {
            Self::FlatControl { admission_rate, .. } => admission_rate,
            Self::Production { .. } => PerByteRate::lattice(ladder_at(at).economy, at.relay),
        }
    }

    /// One line naming the arm, for the head of a report.
    #[must_use]
    pub fn label(self) -> String {
        match self {
            Self::FlatControl { per_tx_atomic, .. } => format!(
                "FEE ARM: CONTROL — flat {:.3} SKL per transaction at every height. A declared \
                 divergence: the chain charges no flat fee (ECONOMICS_SIM_PRODUCTION_REBASE.md §4).",
                per_tx_atomic as f64 / crate::burden::COIN as f64
            ),
            Self::Production { multiplier, mix } if mix == RungMix::ALL_STANDARD => format!(
                "FEE ARM: production ladder — Standard rung {multiplier} (corrected_fee_ladder at \
                 each block's R, C and long-term median), ordinary 1in/2out weight at chain depth, \
                 the wallet's lattice fixed point of rate x weight."
            ),
            Self::Production { multiplier, mix } => format!(
                "FEE ARM: production ladder — rung mix Economy/Standard/High {mix}, Standard \
                 {multiplier} (corrected_fee_ladder at each block's R, C and long-term median), \
                 ordinary 1in/2out weight at chain depth, the wallet's lattice fixed point of each \
                 rung's rate x weight."
            ),
        }
    }

    /// How a stuffer-cost header names the rate this arm charges.
    #[must_use]
    pub fn admission_rate_phrase(self, rate: PerByteRate) -> String {
        match self {
            Self::FlatControl { .. } => format!("{} atomic/byte", rate.atomic()),
            Self::Production { .. } => {
                "the production relay floor at each row's point of the baseline chain".to_string()
            }
        }
    }

    /// The stuffer table's rate column. Empty on the control arm, which has
    /// one rate and has already named it.
    #[must_use]
    pub fn admission_rate_column(self) -> &'static str {
        match self {
            Self::FlatControl { .. } => "",
            Self::Production { .. } => "  floor (atomic/B)",
        }
    }

    /// One cell of [`admission_rate_column`](Self::admission_rate_column).
    #[must_use]
    pub fn admission_rate_cell(self, rate: PerByteRate) -> String {
        match self {
            Self::FlatControl { .. } => String::new(),
            Self::Production { .. } => format!("  {:>16}", rate.atomic()),
        }
    }

    /// What the rate does to a stuffer's cost, once depth's few percent are
    /// set aside. One sentence, so the report has one footer.
    #[must_use]
    pub fn stuffer_rate_clause(self) -> &'static str {
        match self {
            Self::FlatControl { .. } => {
                "The rate is constant on this arm, so that ratio is the whole of the movement: \
                 one-shot drifts up about 1%, sustained down about 3%. The leaf era's \
                 'cheapest early' is gone with its unit."
            }
            Self::Production { .. } => {
                "The rate is the relay floor at each row, and it follows the block reward, so a \
                 shard is dear to stuff early and cheap late. Rows are the baseline chain at the \
                 year it reaches that shard count, and past its last year they hold that year's \
                 rate."
            }
        }
    }

    /// The name A3 gives the floor in its header.
    #[must_use]
    pub fn admission_floor_label(self, rate: PerByteRate) -> String {
        match self {
            Self::FlatControl { .. } => format!("{} atomic/byte", rate.atomic()),
            Self::Production { .. } => "production relay".to_string(),
        }
    }

    /// Why the growth schedule's late columns are read for shape. The burn-out
    /// clause was measured on the flat fee and is asserted on no other arm.
    #[must_use]
    pub fn growth_schedule_caveat(self) -> &'static str {
        match self {
            Self::FlatControl { .. } => {
                "sustained_growth's 20%/yr to 60 y is unphysical (block weight caps it, and by ~y38\n\
                 its fee burn has destroyed the circulating supply, so burn_pct -> 0 and the fee\n\
                 leg with it) and is read for shape only."
            }
            Self::Production { .. } => {
                "sustained_growth's 20%/yr to 60 y is unphysical (block weight caps it) and is read\n\
                 for shape only."
            }
        }
    }

    /// A note printed under the arm line when the paragraphs below were
    /// written against the other arm. The control arm's paragraphs are its own.
    #[must_use]
    pub fn report_preamble(self) -> Option<&'static str> {
        match self {
            Self::FlatControl { .. } => None,
            Self::Production { .. } => Some(
                "The paragraphs below were written against the flat control fee. Where one states a\n\
                 result, the table beside it governs.",
            ),
        }
    }
}

/// An ordinary transaction paying `fee_atomic` at `at`'s depth, at the
/// weight that fee writes.
pub(crate) fn tx_paying(fee_atomic: u64, at: &FeePoint<'_>) -> OrdinaryTx {
    OrdinaryTx {
        fee_atomic,
        weight: ordinary_tx_weight(at.chain_leaves, fee_atomic),
    }
}

/// The Standard rung's fee: the multiplier scales the rate, and the fee is
/// the fixed point of that rate. Scaling an already converged fee would
/// price a varint the payer does not write.
/// The pricer is the wallet's lattice, because only the production arm
/// scales a rung; a scaled rate that does not fit is a refusal, not a rate of
/// `u64::MAX`.
fn standard_fee(ladder: FeeLadder, multiplier: StandardMultiplier, at: &FeePoint<'_>) -> u64 {
    rung_fee(standard_rate(ladder, multiplier), at)
}

fn standard_rate(ladder: FeeLadder, multiplier: StandardMultiplier) -> u64 {
    multiplier
        .scale(ladder.standard)
        .expect("a scaled rung fits the per-byte rate")
}

/// A rung's fee at `rate_per_byte`: the fixed point of that rate on the
/// run's lattice.
fn rung_fee(rate_per_byte: u64, at: &FeePoint<'_>) -> u64 {
    ordinary_tx_fee(
        at.chain_leaves,
        PerByteRate::lattice(rate_per_byte, at.relay),
    )
    .expect("a ladder rung does not price an ordinary transaction")
}

/// Alternatives for the fixed-release fee comparison only.
#[cfg(test)]
#[derive(Clone, Copy, Debug, Default)]
pub(crate) enum Floor {
    #[default]
    Current,
    Unity,
    Flat(u64),
}

/// The production ladder at `at`: every rung comes from this one call, so
/// the ordinary fee and the admission rate are priced at the same state by
/// construction.
fn ladder_at(at: &FeePoint<'_>) -> FeeLadder {
    // The ladder prices against the reward with the release multiplier taken
    // out (`fee_floor.rs` reads the same operand); the multiplier re-enters
    // through `C`.
    let base_reward = base_block_reward(at.already_generated, at.params)
        .expect("sim neutral trajectory stays within the arithmetic domain");
    let correction = fee_correction(at.volume, at.sigma_scaled, at.burn_pct_scaled, at.params);
    #[cfg(test)]
    let correction = match at.floor {
        Floor::Current => correction,
        Floor::Unity => shekyl_economics::fee::FeeCorrection::UNITY,
        Floor::Flat(rate) => {
            // Freeze the entire ladder at the zone. Invert its integer
            // floor once, without changing the actual reward or penalty.
            let zone = at.params.full_reward_zone;
            let reference = at.relay.ref_tx_weight;
            let virtual_reward =
                (u128::from(rate) * u128::from(zone).pow(2)).div_ceil(u128::from(reference));
            let ladder = corrected_fee_ladder(
                u64::try_from(virtual_reward).unwrap(),
                zone,
                reference,
                shekyl_economics::fee::FeeCorrection::UNITY,
                at.params,
                at.relay,
            );
            assert_eq!(ladder.economy, rate);
            return ladder;
        }
    };
    corrected_fee_ladder(
        base_reward,
        at.long_term_median,
        at.relay.ref_tx_weight,
        correction,
        at.params,
        at.relay,
    )
}

#[cfg(test)]
mod testnet;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::burden::ordinary_tx_weight;
    use shekyl_economics::{
        emission_share_at, relay_fee_floor, FeeCorrection, FEE_QUANTIZATION_MASK,
        RELAY_FLOOR_REFERENCE_TX_WEIGHT,
    };

    /// What one Standard transaction pays on `arm` at `at`.
    fn standard_fee_of(arm: FeeModel, at: &FeePoint<'_>) -> u64 {
        arm.rung_txs(at)[FeePriority::Standard]
            .expect("every arm prices Standard")
            .fee_atomic
    }

    fn point(already_generated: u64, params: &EconomicParams) -> FeePoint<'_> {
        FeePoint {
            #[cfg(test)]
            floor: crate::fee_model::Floor::Current,
            already_generated,
            volume: TxVolume::per_block(params.tx_volume_baseline),
            long_term_median: params.full_reward_zone,
            sigma_scaled: 0,
            burn_pct_scaled: 0,
            chain_leaves: 1,
            params,
            relay: shekyl_economics::relay_policy(),
        }
    }

    /// The production arm is the wallet's lattice fixed point of four relay
    /// floors times the weight. `σ = 0`, `b = 0` and baseline volume make
    /// `C = 1`, so the rate is `4 × relay_fee_floor` — the Standard rung
    /// (`fee/ladder.rs`), with the floor's owner called on the other side
    /// rather than re-derived here. The lattice leaves the fee within one
    /// step of that product.
    #[test]
    fn the_production_arm_is_four_relay_floors_times_the_predicted_weight() {
        let params = EconomicParams::default();
        let at = point(0, &params);
        let base = base_block_reward(0, &params).expect("genesis reward");
        let floor = relay_fee_floor(
            base,
            params.full_reward_zone,
            RELAY_FLOOR_REFERENCE_TX_WEIGHT,
            FeeCorrection::UNITY,
            &params,
        );
        let paid = standard_fee_of(FeeModel::PRODUCTION_DEFAULT, &at);
        // The weight the arm writes for the transaction it priced.
        let weight = ordinary_tx_weight(at.chain_leaves, paid);
        let product = weight * 4 * floor;
        assert!(paid >= product, "under-pay: {paid} < {product}");
        assert!(paid - product < FEE_QUANTIZATION_MASK);
        assert_eq!(paid % FEE_QUANTIZATION_MASK, 0);
    }

    /// The multiplier scales the per-byte rate, and the fee is the lattice
    /// fixed point of that rate. The fee's own varint is inside the weight,
    /// so the paid fee is that rate's fixed point rather than an integer
    /// multiple of the unscaled fee, and it sits within one lattice step of
    /// the product.
    /// The multiplier prints as every report has printed it: three places.
    #[test]
    fn a_multiplier_prints_three_places() {
        assert_eq!(StandardMultiplier::UNIT.to_string(), "x1.000");
        assert_eq!(StandardMultiplier::from_milli(1_352).to_string(), "x1.352");
        assert_eq!(StandardMultiplier::from_milli(3_050).to_string(), "x3.050");
    }

    #[test]
    fn the_multiplier_scales_the_rate_before_the_fixed_point() {
        let params = EconomicParams::default();
        let at = point(0, &params);
        let arm = |milli| FeeModel::Production {
            multiplier: StandardMultiplier::from_milli(milli),
            mix: RungMix::ALL_STANDARD,
        };
        let base = base_block_reward(0, &params).expect("genesis reward");
        let floor = relay_fee_floor(
            base,
            params.full_reward_zone,
            RELAY_FLOOR_REFERENCE_TX_WEIGHT,
            FeeCorrection::UNITY,
            &params,
        );
        for milli in [MILLI / 2, MILLI, 2 * MILLI] {
            let paid = standard_fee_of(arm(milli), &at);
            let weight = u128::from(ordinary_tx_weight(at.chain_leaves, paid));
            let rate = u128::from(4 * floor) * u128::from(milli) / u128::from(MILLI);
            let product = weight * rate;
            assert!(u128::from(paid) >= product, "under-pay at milli {milli}");
            assert!(u128::from(paid) - product < u128::from(FEE_QUANTIZATION_MASK));
            assert_eq!(paid % FEE_QUANTIZATION_MASK, 0);
        }
    }

    /// The property the whole re-base exists for: the production fee follows
    /// the block reward down, and the control does not. A year-30 state
    /// (σ decayed, supply nearly emitted) must charge far less than genesis.
    #[test]
    fn the_production_fee_falls_with_the_reward_and_the_control_does_not() {
        let params = EconomicParams::default();
        let late_generated = params.emission_curve_asymptote / 100 * 98;
        let late_sigma = emission_share_at(30 * shekyl_economics::BLOCKS_PER_YEAR);
        let early = point(0, &params);
        let late = FeePoint {
            sigma_scaled: late_sigma,
            ..point(late_generated, &params)
        };
        let production = FeeModel::PRODUCTION_DEFAULT;
        let (fee_early, fee_late) = (
            standard_fee_of(production, &early),
            standard_fee_of(production, &late),
        );
        assert!(
            fee_late * 10 < fee_early,
            "production fee must fall with the reward: early {fee_early}, late {fee_late}"
        );
        let control = FeeModel::SECTION_12_14_CONTROL;
        assert_eq!(
            standard_fee_of(control, &early),
            standard_fee_of(control, &late)
        );
        assert_eq!(
            control.flat_per_tx_atomic(),
            Some(SECTION_12_14_FLAT_FEE_ATOMIC)
        );
        assert_eq!(production.flat_per_tx_atomic(), None);
    }
}
