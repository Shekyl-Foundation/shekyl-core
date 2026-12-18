// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The `P` lane's fees (the 2026-07-19 decision "P-lane fees", priced on each
//! transaction's own weight as ruled 2026-11-23).
//!
//! Every leg names its transaction as a [`PLaneShape`]: the leg
//! ([`PLaneLeg`]), its funding input count and its proof's layers. A shape
//! prices once ([`PLaneShape::price`]) into a [`PricedShape`], the floor
//! rate on the weight the shape predicts at that fee. The leg carries the
//! priced shape to its build, builds at its fee, and confirms that the built
//! bytes weigh what was priced ([`PricedShape::confirm`]). The fee and the
//! weight it paid for are one value, so no leg restates the weight model
//! and none can build without checking it. The leg proves once.
//!
//! A [`ValidatedFeeEstimates`] is checked once, at the boundary that fetched
//! it; the pricers cannot be handed a raw snapshot.
//!
//! Two shapes of selection sit on that price:
//!
//! - The input count depends on the fee (an ordinary send, a drain
//!   payment). [`super::fee_convergence::converge_selection`] selects,
//!   prices the count and selects again while the fee rises.
//! - The input count is the eligible set (a bond post, a claim, an exit,
//!   a terminal drain sweep). The caller counts that set, prices it, and
//!   sweeps once at the price. The fee does not choose a subset.

use shekyl_archival_retention::{bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet};
use shekyl_curve_tree::ReferenceBlock;
use shekyl_rpc_client::tx_fee::try_fee_from_weight;
use shekyl_units::AtomicUnits;

use super::bond_assembly::{BondAssemblyError, FundingSelection};
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::tx_fee_model::{InputCount, OutputCount, ProofLayers, Signer, SpendShape};

/// The fee product does not fit in `u64`. The same answer the send path's
/// estimator gives.
fn fee_does_not_fit() -> FeeEstimatorError {
    FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    }
}

/// The floor rate on `weight_at`'s weight, converged on the fee varint.
///
/// `weight_at` is the transaction's weight paying a candidate fee. A `None`
/// from it, or a product that does not fit, is [`fee_does_not_fit`].
fn converge_floor(
    estimates: ValidatedFeeEstimates,
    weight_at: impl Fn(u64) -> Option<u64>,
) -> Result<AtomicUnits, FeeEstimatorError> {
    shekyl_tx_weight::converge_fee_by(weight_at, 0, |weight| {
        let weight = usize::try_from(weight).ok()?;
        p_lane_floor_fee(estimates, weight)
            .ok()
            .map(AtomicUnits::to_raw)
    })
    .map(AtomicUnits::from_raw)
    .ok_or_else(fee_does_not_fit)
}

/// The `P`-lane floor fee for a transaction of `weight`: the validated
/// economy tier's rate on that transaction's own weight (the 2026-07-19
/// decision "P-lane fees", priced on the transaction's own weight as ruled
/// 2026-11-23). **The single fee decision for every `P`-lane spend**: every
/// leg prices through this function, so the lane's fee uniformity is one
/// body, not several derivations that can drift. "Uniform" is one rule for
/// every wallet, not one amount for every shape.
///
/// The whole snapshot was validated when it became a
/// [`ValidatedFeeEstimates`]. A product that does not fit is
/// [`FeeEstimatorError::DaemonResponseInvalid`], not `u64::MAX`.
///
/// # Errors
///
/// [`fee_does_not_fit`] when the product does not fit in `u64`.
pub(crate) fn p_lane_floor_fee(
    estimates: ValidatedFeeEstimates,
    weight: usize,
) -> Result<AtomicUnits, FeeEstimatorError> {
    try_fee_from_weight(&estimates.economy(), weight)
        .map(AtomicUnits::from_raw)
        .ok_or_else(fee_does_not_fit)
}

/// Which `P`-lane transaction a shape is, and the parts of its weight that
/// its kind fixes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PLaneLeg {
    /// The drain: a transfer of `P`'s funds to the principal, a payment and
    /// its change at the fewest outputs a transaction carries, priced as an
    /// ordinary transfer of that shape so it pays what one pays
    /// (`ARCHIVAL_DRAIN_SEND_FD2.md`, T-DS-6/7).
    Drain,
    /// The bond post beside its JoinMarket input of `join_market_len` wire
    /// bytes ([`join_market_input_len`]). Every output is change to `P`.
    BondPost {
        /// The JoinMarket input's wire length.
        join_market_len: usize,
    },
    /// The exit beside its `Release` input of `release_len` wire bytes
    /// ([`release_input_len`](shekyl_wire::transaction::weight::release_input_len)).
    /// Every output is payout to `P`.
    Exit {
        /// The `Release` input's wire length.
        release_len: usize,
    },
    /// The emission claim beside its emission input of `emission_len` wire
    /// bytes ([`emission_input_len`](super::emission_claim::emission_input_len)),
    /// minting `total_reward`: its loud vout pays the mint less the fee,
    /// beside its change (`MARKET_STAKE_ENTRY.md` SL-D13).
    Claim {
        /// The emission input's wire length.
        emission_len: usize,
        /// The mint; the loud vout writes it less the fee as a varint.
        total_reward: u64,
    },
}

impl PLaneLeg {
    /// The bond post over `holdings`.
    ///
    /// # Errors
    ///
    /// [`join_market_input_len`]'s: holdings with no bond floor.
    pub(crate) fn bond_post(holdings: &HoldingsDescriptor) -> Result<Self, BondAssemblyError> {
        join_market_input_len(holdings).map(|join_market_len| Self::BondPost { join_market_len })
    }

    /// The exit of a bond whose `Release` debits `bonded_total` atomic units.
    pub(crate) fn exit(bonded_total: u64) -> Self {
        Self::Exit {
            release_len: shekyl_wire::transaction::weight::release_input_len(bonded_total),
        }
    }

    /// The leg's output count. A bond post and an exit split their value
    /// across the consensus minimum
    /// ([`split_across_minimum_outputs`](super::stake_engine::split_across_minimum_outputs));
    /// a claim issues its loud vout and its change
    /// ([`PERSONA_OUTPUTS`](shekyl_archival_retention::persona_shape::PERSONA_OUTPUTS)).
    pub(crate) fn outputs(self) -> OutputCount {
        OutputCount::clamped(match self {
            Self::Drain => shekyl_tx_weight::NonCoinbaseOutputs::FEWEST.get(),
            Self::BondPost { .. } | Self::Exit { .. } => shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS,
            Self::Claim { .. } => shekyl_archival_retention::persona_shape::PERSONA_OUTPUTS,
        })
    }
}

/// A `P`-lane transaction before it is built: its leg, how many funding
/// inputs it spends and the layers its proof is made at.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PLaneShape {
    leg: PLaneLeg,
    funding: InputCount,
    layers: ProofLayers,
}

impl PLaneShape {
    /// The `leg` spending `funding` inputs at `layers`.
    pub(crate) const fn new(leg: PLaneLeg, funding: InputCount, layers: ProofLayers) -> Self {
        Self {
            leg,
            funding,
            layers,
        }
    }

    /// The transaction's weight paying `fee`: the send path's spend model for
    /// the drain, the extra-input model for a leg beside a non-FCMP++ input,
    /// and for a claim the loud amount's varint where the model counts a
    /// confidential output's zero. `None` when the drain's model refuses the
    /// shape.
    pub(crate) fn weight_paying(self, fee: u64) -> Option<usize> {
        let outputs = self.leg.outputs();
        let beside = |input_len: usize| {
            shekyl_tx_weight::predict_weight_with_extra_input(
                self.funding,
                outputs,
                self.layers,
                fee,
                input_len,
            )
        };
        match self.leg {
            PLaneLeg::Drain => shekyl_tx_weight::predict_spend_weight(
                &SpendShape {
                    n_in: self.funding,
                    n_out: outputs,
                    layers: self.layers,
                    signer: Signer::Solo,
                    group_payees: &[],
                },
                fee,
            ),
            PLaneLeg::BondPost { join_market_len } => Some(beside(join_market_len)),
            PLaneLeg::Exit { release_len } => Some(beside(release_len)),
            // The loud vout writes the mint less the fee. A reward that
            // does not exceed its fee is held by the value gate and never
            // built, so its weight need only exist: it is read at zero.
            PLaneLeg::Claim {
                emission_len,
                total_reward,
            } => Some(
                beside(emission_len)
                    + shekyl_wire::varint::varint_len(total_reward.saturating_sub(fee))
                    - shekyl_wire::varint::varint_len(0),
            ),
        }
    }

    /// The shape's own fee: [`p_lane_floor_fee`] on its weight, converged on
    /// the fee's varint the way the send path converges a fee.
    ///
    /// # Errors
    ///
    /// [`p_lane_floor_fee`]'s, and [`fee_does_not_fit`] for a weight or fee
    /// that does not fit.
    pub(crate) fn price(
        self,
        estimates: ValidatedFeeEstimates,
    ) -> Result<PricedShape, FeeEstimatorError> {
        let fee = converge_floor(estimates, |fee| {
            u64::try_from(self.weight_paying(fee)?).ok()
        })?;
        let weight = self
            .weight_paying(fee.to_raw())
            .ok_or_else(fee_does_not_fit)?;
        Ok(PricedShape { fee, weight })
    }
}

/// A [`PLaneShape`] and the fee it pays: the floor rate on the weight the
/// shape predicts at that fee. The leg builds at [`Self::fee`] and confirms
/// its bytes ([`Self::confirm`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PricedShape {
    fee: AtomicUnits,
    weight: usize,
}

impl PricedShape {
    /// The fee the transaction pays.
    pub(crate) const fn fee(&self) -> AtomicUnits {
        self.fee
    }

    /// `built` weighs what the fee was priced on.
    ///
    /// The fee was the floor rate on the weight the shape predicts at that
    /// fee. A different weight is
    /// not that fee. The leg proves once and refuses here; it does not
    /// rebuild.
    ///
    /// # Errors
    ///
    /// [`BuiltWeightFault::Unreadable`] when `built` does not parse, and
    /// [`BuiltWeightFault::Mispredicted`] when its weight differs.
    pub(crate) fn confirm(&self, built: &[u8]) -> Result<(), BuiltWeightFault> {
        let built = shekyl_wire::Transaction::read(&mut std::io::Cursor::new(built))
            .map(|tx| tx.weight())
            .map_err(|_| BuiltWeightFault::Unreadable)?;
        if built != self.weight {
            return Err(BuiltWeightFault::Mispredicted {
                predicted: self.weight,
                built,
            });
        }
        Ok(())
    }

    /// `shape` paying `fee`, which a test chooses rather than prices: the
    /// weight is the shape's at that fee, so [`Self::confirm`] still holds the
    /// build to the model.
    #[cfg(test)]
    pub(crate) fn at_fee(shape: PLaneShape, fee: AtomicUnits) -> Self {
        Self {
            fee,
            weight: shape
                .weight_paying(fee.to_raw())
                .expect("a test shape has a weight"),
        }
    }
}

/// Why [`PricedShape::confirm`] refused the wallet's own transaction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum BuiltWeightFault {
    /// The bytes the wallet just built do not parse as a transaction.
    Unreadable,
    /// The built weight is not the weight the fee was priced on.
    Mispredicted {
        /// The weight the fee was priced on.
        predicted: usize,
        /// The built transaction's weight.
        built: usize,
    },
}

impl From<BuiltWeightFault> for BondAssemblyError {
    fn from(fault: BuiltWeightFault) -> Self {
        match fault {
            BuiltWeightFault::Unreadable => {
                Self::build("built transaction", "the wallet's own bytes do not parse")
            }
            BuiltWeightFault::Mispredicted { predicted, built } => {
                Self::WeightMispredicted { predicted, built }
            }
        }
    }
}

/// The wire length of the JoinMarket input a bond over `holdings` carries,
/// for the fee to price a bond post before it is built — before the persona
/// is funded, in the stake's bond gate. The vin is `build_join_market_vin`'s
/// over placeholder keys of their canonical lengths (the writer reads only
/// their lengths) and a zero endpoint, bonded at `holdings`'s floor; the
/// floor's varint and the shard ids are the parts that vary.
///
/// # Errors
///
/// [`BondAssemblyError::BondFloorZero`] for holdings with no floor, which no
/// bond post carries.
pub(crate) fn join_market_input_len(
    holdings: &HoldingsDescriptor,
) -> Result<usize, BondAssemblyError> {
    let floor = bond_floor(holdings, shekyl_archival_retention::archival_params());
    if floor == 0 {
        return Err(BondAssemblyError::BondFloorZero);
    }
    let key = || vec![0; shekyl_archival_retention::HYBRID_PUBKEY_CANONICAL_BYTES];
    let vin = shekyl_archival_retention::bond_wire::ArchivalBondPostVin::join_market(
        key(),
        [0; 32],
        key(),
        shekyl_types::archival::ReceiptSignPk::from_bytes(
            [0; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
        ),
        [0; shekyl_archival_retention::ENDPOINT_BYTES],
        holdings.clone(),
        floor,
    );
    shekyl_archival_bond_builder::bond_post_input(&vin)
        .serialized_len()
        .ok_or_else(|| BondAssemblyError::build("bond-post input", "does not encode"))
}

/// The cheapest bond a persona posts: a one-shard market bond, one bond
/// floor (a CompleteTree bond is the tree bond, `MARKET_STAKE_ENTRY.md`
/// ABS-D1). No shard request sizes it — shard assignment is its own
/// unruled round — so its one shard is the widest id there is, and its
/// input weighs at least what any one-shard post's does.
///
/// # Errors
///
/// [`BondAssemblyError`] if one shard is not a shard set (it always is).
pub(crate) fn cheapest_bond() -> Result<HoldingsDescriptor, BondAssemblyError> {
    let shard_ids = ShardSet::new(vec![u64::MAX])
        .map_err(|e| BondAssemblyError::build("cheapest bond", format!("{e:?}")))?;
    Ok(HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids,
    })
}

/// What a stake must carry for its persona to bond at all
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7, ruled 2026-11-27 and 2026-11-28): the
/// cheapest bond, its post's fee and the exit's fee, both at today's rate on
/// their own weight at `layers`.
///
/// - **The cheapest bond** is [`cheapest_bond`]: one bond floor.
/// - **The post** spends the one output the stake's funding creates.
/// - **The exit** is a `Release` of that bond. It sweeps every eligible `P`
///   record, and after the post those are the post's outputs, all change to
///   `P`, so it spends as many funding inputs as the post has outputs.
///
/// Shard assignment is its own unruled round, so no shard request sizes
/// this. A persona is funded once: when assignment exists, the requirement
/// is the whole assigned set's.
///
/// # Errors
///
/// [`BondPostFeeError::Fee`] for the lane's fee functions' snapshot
/// refusals, and `DaemonResponseInvalid` for a sum that does not fit in
/// `u64`, as the fees answer it; [`BondPostFeeError::Holdings`] if the
/// cheapest bond's input does not encode.
pub(crate) fn stake_requirement(
    estimates: ValidatedFeeEstimates,
    layers: ProofLayers,
) -> Result<AtomicUnits, BondPostFeeError> {
    let cheapest = cheapest_bond().map_err(BondPostFeeError::Holdings)?;
    let bond = bond_floor(&cheapest, shekyl_archival_retention::archival_params());
    let post_leg = PLaneLeg::bond_post(&cheapest).map_err(BondPostFeeError::Holdings)?;
    let post = PLaneShape::new(post_leg, InputCount::clamped(1), layers)
        .price(estimates)
        .map_err(BondPostFeeError::Fee)?;
    let exit_funding = InputCount::clamped(post_leg.outputs().get());
    let exit = PLaneShape::new(PLaneLeg::exit(bond), exit_funding, layers)
        .price(estimates)
        .map_err(BondPostFeeError::Fee)?;
    AtomicUnits::from_raw(bond)
        .checked_add(post.fee())
        .and_then(|sum| sum.checked_add(exit.fee()))
        .ok_or_else(|| BondPostFeeError::Fee(fee_does_not_fit()))
}

/// What [`Engine::sweep_bond_funding`](super::Engine::sweep_bond_funding) hands back: the funding it took, the
/// reference it anchored, the seal basis's generation, and the post priced
/// on its own weight over that funding.
pub(crate) struct BondFunding {
    /// The swept funding.
    pub(crate) selection: FundingSelection,
    /// The reference the sweep anchored.
    pub(crate) reference: ReferenceBlock,
    /// The seal basis's generation, for the seal to check it still holds.
    pub(crate) snapshot_generation: u64,
    /// The bond post over `selection` at `reference`'s depth, priced.
    pub(crate) post: PricedShape,
}

/// The fee snapshot a `P`-lane pricer accepts.
///
/// Minted at the boundary that fetched the daemon's answer, under that
/// boundary's own remedy (`-29109` refused answer, `-29102` failed query).
/// The pricers take the result and do not re-check the band.
///
/// # Errors
///
/// [`FeeEstimatorError::DaemonFeeUnreasonable`] when the tier band is
/// non-monotonic or a tier exceeds the absolute cap.
pub(crate) fn p_lane_estimates(
    estimates: super::traits::FeeEstimates,
) -> Result<ValidatedFeeEstimates, FeeEstimatorError> {
    ValidatedFeeEstimates::try_new(estimates)
}

/// Why a bond post could not be priced: its holdings carry no bond, or the
/// fee snapshot was refused or does not fit.
#[derive(Debug, thiserror::Error)]
pub(crate) enum BondPostFeeError {
    /// The holdings price no bond post.
    #[error("{0}")]
    Holdings(BondAssemblyError),
    /// The fee snapshot was refused, or the fee does not fit.
    #[error("{0}")]
    Fee(FeeEstimatorError),
}

#[cfg(test)]
#[path = "p_lane_fee_tests.rs"]
mod tests;
