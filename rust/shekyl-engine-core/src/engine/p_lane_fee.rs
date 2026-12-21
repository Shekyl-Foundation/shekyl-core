// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The `P` lane's fees (the 2026-07-19 decision "P-lane fees", priced on each
//! transaction's own weight as ruled 2026-11-23).
//!
//! Every leg names its transaction as a [`PLaneShape`]: the leg
//! ([`PLaneLeg`]), its funding input count and its proof's layers. A shape
//! prices once ([`PLaneShape::price`]) into a [`PricedShape`], the
//! [`P_LANE_TIER`] rate on the weight the shape predicts at that fee. The leg
//! carries the priced shape to its build, builds at its fee, and confirms that
//! the built bytes weigh what was priced ([`PricedShape::confirm`]). The fee and the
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
//! - The input count is fixed by the leg: a bond post spends its plan's one
//!   output, a claim the persona's two coins. The caller prices that count
//!   once. An exit and a terminal drain sweep price each count they weigh.

use shekyl_archival_retention::{bond_floor, HoldingsDescriptor};
use shekyl_curve_tree::ReferenceBlock;
use shekyl_engine_state::pscan_state::PFundingOutputRecord;
use shekyl_rpc_client::tx_fee::try_fee_from_weight;
use shekyl_units::AtomicUnits;

use super::bond_assembly::BondAssemblyError;
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::pending::FeePriority;
use super::tx_fee_model::{converge_fee, InputCount, OutputCount, ProofLayers, Signer, SpendShape};

/// The fee tier every `P`-lane transaction pays (`MARKET_STAKE_ENTRY.md` §4,
/// ruled 2026-12-16): the bond post, the claim, the exit and the drain.
///
/// The wallet sends them with nobody watching, so a miner must never skip one
/// and they must never back up. It is also the tier an ordinary send pays
/// unless its user says otherwise, so a drain's fee does not tell it from a
/// transfer. One constant for every wallet, never a setting: the fee is
/// cleartext, and a choice here would mark whoever made it.
pub(crate) const P_LANE_TIER: FeePriority = FeePriority::Standard;

/// The fee product does not fit in `u64`. The same answer the send path's
/// estimator gives.
fn fee_does_not_fit() -> FeeEstimatorError {
    FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    }
}

/// The [`p_lane_fee`] of `weight_at`'s weight, converged on the fee varint.
///
/// `weight_at` is the transaction's weight paying a candidate fee. A `None`
/// from it, or a product that does not fit, is [`fee_does_not_fit`].
fn converge(
    estimates: ValidatedFeeEstimates,
    weight_at: impl Fn(u64) -> Option<u64>,
) -> Result<AtomicUnits, FeeEstimatorError> {
    shekyl_tx_weight::converge_fee_by(weight_at, 0, |weight| {
        let weight = usize::try_from(weight).ok()?;
        p_lane_fee(estimates, weight).ok().map(AtomicUnits::to_raw)
    })
    .map(AtomicUnits::from_raw)
    .ok_or_else(fee_does_not_fit)
}

/// The `P`-lane fee for a transaction of `weight`: the [`P_LANE_TIER`] rate
/// on that transaction's own weight (the 2026-07-19 decision "P-lane fees",
/// priced on the transaction's own weight as ruled 2026-11-23).
/// **The single fee decision for every `P`-lane spend**: every leg prices
/// through this function, so the lane's fee uniformity is one body, not
/// several derivations that can drift. "Uniform" is one rule for every
/// wallet, not one amount for every shape.
///
/// The whole snapshot was validated when it became a
/// [`ValidatedFeeEstimates`]. A product that does not fit is
/// [`FeeEstimatorError::DaemonResponseInvalid`], not `u64::MAX`.
///
/// # Errors
///
/// [`fee_does_not_fit`] when the product does not fit in `u64`.
pub(crate) fn p_lane_fee(
    estimates: ValidatedFeeEstimates,
    weight: usize,
) -> Result<AtomicUnits, FeeEstimatorError> {
    try_fee_from_weight(&estimates.rate(P_LANE_TIER), weight)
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
        // The loud vout writes the mint less the fee. A reward that does
        // not exceed its fee is held by the value gate and never built, so
        // its weight need only exist: it is read at zero.
        let loud_width = match self.leg {
            PLaneLeg::Claim { total_reward, .. } => {
                shekyl_wire::varint::varint_len(total_reward.saturating_sub(fee))
            }
            PLaneLeg::Drain | PLaneLeg::BondPost { .. } | PLaneLeg::Exit { .. } => {
                shekyl_wire::varint::varint_len(0)
            }
        };
        self.weight_with_loud_width(fee, loud_width)
    }

    /// [`Self::weight_paying`] with the claim's loud amount written in
    /// `loud_width` bytes. The other legs have no loud amount and do not
    /// read it.
    fn weight_with_loud_width(self, fee: u64, loud_width: usize) -> Option<usize> {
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
            // The model counts a confidential output's zero, where the loud
            // vout writes its amount.
            PLaneLeg::Claim { emission_len, .. } => {
                Some(beside(emission_len) + loud_width - shekyl_wire::varint::varint_len(0))
            }
        }
    }

    /// The shape's own fee: [`p_lane_fee`] on its weight, converged on
    /// the fee's varint the way the send path converges a fee.
    ///
    /// A claim's fee also moves its loud amount, the mint less the fee, and
    /// the other way: a higher fee can write that amount a byte shorter and
    /// so ask for a lower fee. For a mint at such a step no fee is exactly
    /// the rate on its own weight, and a loop on both would swing between
    /// two. So the fee is converged at each width the amount can have, from
    /// the shortest, and the claim pays the first that covers the width the
    /// amount then has ([`Self::claim_fee`]).
    ///
    /// # Errors
    ///
    /// [`p_lane_fee`]'s, and [`fee_does_not_fit`] for a weight or fee
    /// that does not fit.
    pub(crate) fn price(
        self,
        estimates: ValidatedFeeEstimates,
    ) -> Result<PricedShape, FeeEstimatorError> {
        let fee = match self.leg {
            PLaneLeg::Claim { total_reward, .. } => self.claim_fee(estimates, total_reward)?,
            PLaneLeg::Drain | PLaneLeg::BondPost { .. } | PLaneLeg::Exit { .. } => {
                converge(estimates, |fee| {
                    u64::try_from(self.weight_paying(fee)?).ok()
                })?
            }
        };
        let weight = self
            .weight_paying(fee.to_raw())
            .ok_or_else(fee_does_not_fit)?;
        Ok(PricedShape { fee, weight })
    }

    /// The least fee that covers a claim's own weight ([`Self::price`]).
    ///
    /// The fee rises with the width it is converged at, and the amount left
    /// narrows as the fee rises. So the first width that holds its amount is
    /// the exact fee where there is one, and otherwise the fee of the wider
    /// side of the step, which pays for one byte the claim does not have.
    /// The mint's own width always holds, so the search ends.
    fn claim_fee(
        self,
        estimates: ValidatedFeeEstimates,
        total_reward: u64,
    ) -> Result<AtomicUnits, FeeEstimatorError> {
        use shekyl_wire::varint::varint_len;
        for loud_width in varint_len(0)..=varint_len(total_reward) {
            let fee = converge(estimates, |fee| {
                u64::try_from(self.weight_with_loud_width(fee, loud_width)?).ok()
            })?;
            if varint_len(total_reward.saturating_sub(fee.to_raw())) <= loud_width {
                return Ok(fee);
            }
        }
        Err(fee_does_not_fit())
    }
}

/// A [`PLaneShape`] and the fee it pays: [`p_lane_fee`] on the weight the
/// shape predicts at that fee, or the least fee above it for a claim at a
/// step of its loud amount ([`PLaneShape::price`]). The leg builds at [`Self::fee`] and confirms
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
    /// The fee was the lane's rate on the weight the shape predicts at that
    /// fee, so a different weight did not pay its own fee. The leg proves once
    /// and refuses here; it does not rebuild.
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

/// What a stake must carry for its persona to bond at all, by its parts
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7; `MARKET_STAKE_ENTRY.md` SL-D10).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct StakeRequirement {
    /// The bond the holdings post: consensus's own floor for them.
    pub(crate) bond: AtomicUnits,
    /// The bond post's fee.
    pub(crate) post_fee: AtomicUnits,
    /// The exit's fee.
    pub(crate) exit_fee: AtomicUnits,
    /// The fee of collecting the released bond.
    pub(crate) collect_fee: AtomicUnits,
    total: AtomicUnits,
}

impl StakeRequirement {
    /// The bond and the three fees.
    pub(crate) const fn total(&self) -> AtomicUnits {
        self.total
    }
}

/// The [`StakeRequirement`] of `holdings`: the bond it will post, and the fees
/// of its post, its exit and the collect that follows, each at today's rate on
/// its own weight at `layers`.
///
/// The persona pays all three and nothing adds money to it later, so a fee the
/// stake does not carry can strand the bond.
///
/// - **The bond** is `holdings`' own ([`bond_floor()`]), so a bond-sizing change
///   in consensus flows through unchanged: one floor a shard for a market
///   bond, the tree bond for a complete tree (`MARKET_STAKE_ENTRY.md` ABS-D1).
///   Each posture is checked against its own collateral, never another's.
/// - **The post** spends the one output the stake's funding creates, and its
///   input carries every shard id, so its fee grows with the set.
/// - **The exit** is a `Release` of that bond. It spends the persona's two
///   coins, which with no claim made are the post's two outputs (SL-D13).
/// - **The collect** is the drain that empties the persona after the exit. It
///   spends the persona's two coins as well, the exit's outputs.
///
/// No claim is priced: one pays its own fee from its reward, and goes out
/// only when the reward is more than the fee.
///
/// # Errors
///
/// [`BondPostFeeError::Fee`] for the lane's fee functions' snapshot
/// refusals, and `DaemonResponseInvalid` for a sum that does not fit in
/// `u64`, as the fees answer it; [`BondPostFeeError::Holdings`] if the
/// bond's input does not encode.
pub(crate) fn stake_requirement(
    holdings: &HoldingsDescriptor,
    estimates: ValidatedFeeEstimates,
    layers: ProofLayers,
) -> Result<StakeRequirement, BondPostFeeError> {
    let bond = bond_floor(holdings, shekyl_archival_retention::archival_params());
    let post_leg = PLaneLeg::bond_post(holdings).map_err(BondPostFeeError::Holdings)?;
    let post = PLaneShape::new(post_leg, InputCount::clamped(1), layers)
        .price(estimates)
        .map_err(BondPostFeeError::Fee)?;
    let persona_coins =
        InputCount::clamped(shekyl_archival_retention::persona_shape::PERSONA_SPENDS);
    let exit = PLaneShape::new(PLaneLeg::exit(bond), persona_coins, layers)
        .price(estimates)
        .map_err(BondPostFeeError::Fee)?;
    let collect = PLaneShape::new(PLaneLeg::Drain, persona_coins, layers)
        .price(estimates)
        .map_err(BondPostFeeError::Fee)?;
    let bond = AtomicUnits::from_raw(bond);
    let total = bond
        .checked_add(post.fee())
        .and_then(|sum| sum.checked_add(exit.fee()))
        .and_then(|sum| sum.checked_add(collect.fee()))
        .ok_or_else(|| BondPostFeeError::Fee(fee_does_not_fit()))?;
    Ok(StakeRequirement {
        bond,
        post_fee: post.fee(),
        exit_fee: exit.fee(),
        collect_fee: collect.fee(),
        total,
    })
}

/// The least fee of the send that funds a persona: one input, the persona's
/// output and the change, at the standard tier.
///
/// It does not depend on which shards the bond holds, so it is not a field of
/// [`StakeRequirement`]. A caller prices it once for a fee snapshot and pays
/// it on top of [`StakeRequirement::total`].
///
/// # Errors
///
/// [`fee_does_not_fit`] when the converged fee does not fit in `u64`.
pub(crate) fn funding_send_fee(
    estimates: ValidatedFeeEstimates,
    layers: ProofLayers,
) -> Result<AtomicUnits, FeeEstimatorError> {
    converge_fee(
        &estimates.rate(FeePriority::Standard),
        InputCount::clamped(1),
        OutputCount::clamped(2),
        layers,
        &[],
        0,
    )
    .map(AtomicUnits::from_raw)
    .ok_or_else(fee_does_not_fit)
}

/// What [`Engine::bond_funding_at`](super::Engine::bond_funding_at) hands
/// back: the plan's own output, the reference it anchored, the seal basis's
/// generation, and the post priced on its own weight over that one input.
pub(crate) struct BondFunding {
    /// The output the plan's funding send paid.
    pub(crate) record: PFundingOutputRecord,
    /// The reference the post is proved against.
    pub(crate) reference: ReferenceBlock,
    /// The seal basis's generation, for the seal to check it still holds.
    pub(crate) snapshot_generation: u64,
    /// The bond post over `record` at `reference`'s depth, priced.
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
