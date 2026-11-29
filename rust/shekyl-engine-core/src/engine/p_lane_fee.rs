// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The `P` lane's fees (the 2026-07-19 decision "P-lane fees", priced on each
//! transaction's own weight as ruled 2026-11-23): the floor rate on a weight,
//! and each leg's weight from its shape, so the bond post, the claim, the
//! drain, the exit and `stake_in`'s gate price through one body.

use shekyl_archival_retention::{bond_floor, HoldingsDescriptor, HoldingsKind, ShardSet};
use shekyl_curve_tree::ReferenceBlock;
use shekyl_units::AtomicUnits;

use super::bond_assembly::{BondAssemblyError, FundingSelection};
use super::fee_policy::{FeeEstimatorError, ValidatedFeeEstimates};
use super::tx_fee_model::{
    converge_spend_fee_by, InputCount, OutputCount, ProofLayers, Signer, SpendShape,
};

/// The `P`-lane floor fee for a transaction of `weight`: the validated
/// economy tier's rate on that transaction's own weight (the 2026-07-19
/// decision "P-lane fees", priced on the transaction's own weight as ruled
/// 2026-11-23). **The single fee decision for every `P`-lane spend**: every
/// leg prices through this function, so the lane's fee uniformity is one
/// body, not several derivations that can drift. "Uniform" is one rule for
/// every wallet, not one amount for every shape.
///
/// The whole snapshot is validated, not just `economy`: a non-monotonic band
/// is a defect or a lie whichever tier is read. Callers map
/// [`FeeEstimatorError`] onto their own error surface, preserving the
/// `-29109` (refused answer) vs `-29102` (failed query) remedy split.
pub(crate) fn p_lane_floor_fee(
    estimates: super::traits::FeeEstimates,
    weight: usize,
) -> Result<AtomicUnits, FeeEstimatorError> {
    let estimates = ValidatedFeeEstimates::try_new(estimates)?;
    // `tx_fee::fee_from_weight`, not `FeeRate::calculate_fee_from_weight`:
    // the latter multiplies unchecked and documents that it may panic. The
    // validated cap makes overflow unreachable here, but a wallet path
    // should not be one edit away from aborting the process on a
    // daemon-supplied number.
    Ok(AtomicUnits::from_raw(super::tx_fee_model::fee_from_weight(
        &estimates.economy(),
        weight,
    )))
}

/// The `P`-lane fee of a transfer-shaped spend (`n_in` inputs, `n_out`
/// outputs, at `layers`, no group payee): [`p_lane_floor_fee`] on the spend's
/// own predicted weight, converged the way the send path converges a fee
/// (`converge_spend_fee_by`, the weight's fee varint included). It is what
/// an ordinary transfer of that shape pays at the economy rate, which is
/// what a drain must pay to look like one (`ARCHIVAL_DRAIN_SEND_FD2.md`,
/// T-DS-6/7).
///
/// # Errors
///
/// [`p_lane_floor_fee`]'s, and `DaemonResponseInvalid` for a fee that does
/// not fit in `u64`, as the send path's estimator answers it.
pub(crate) fn p_lane_spend_fee(
    estimates: super::traits::FeeEstimates,
    n_in: InputCount,
    n_out: OutputCount,
    layers: ProofLayers,
) -> Result<AtomicUnits, FeeEstimatorError> {
    // Refuse an unreasonable snapshot by name before converging on it.
    ValidatedFeeEstimates::try_new(estimates)?;
    let shape = SpendShape {
        n_in,
        n_out,
        tree_depth: layers.get(),
        signer: Signer::Solo,
        group_payees: &[],
    };
    converge_spend_fee_by(&shape, 0, |weight| {
        let weight = usize::try_from(weight).ok()?;
        p_lane_floor_fee(estimates, weight)
            .ok()
            .map(AtomicUnits::to_raw)
    })
    .map(AtomicUnits::from_raw)
    .ok_or(FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    })
}

/// The `P`-lane fee of a transaction carrying one input that is not an
/// FCMP++ spend — a bond post's or a claim's, `extra_input_len` bytes as the
/// wire writes it — beside `n_in` funding inputs: [`p_lane_floor_fee`] on its
/// own predicted weight (`predict_weight_with_extra_input`), converged on the
/// fee varint the way the send path converges a fee. It prices the
/// transaction before it is built; the build's measured weight then confirms
/// it ([`p_lane_fee_from_build`]).
///
/// # Errors
///
/// [`p_lane_floor_fee`]'s, and `DaemonResponseInvalid` for a fee that does
/// not fit in `u64`, as the send path's estimator answers it.
pub(crate) fn p_lane_extra_input_fee(
    estimates: super::traits::FeeEstimates,
    n_in: InputCount,
    n_out: OutputCount,
    layers: ProofLayers,
    extra_input_len: usize,
) -> Result<AtomicUnits, FeeEstimatorError> {
    // Refuse an unreasonable snapshot by name before converging on it.
    ValidatedFeeEstimates::try_new(estimates)?;
    shekyl_tx_weight::converge_fee_by(
        |fee| {
            u64::try_from(shekyl_tx_weight::predict_weight_with_extra_input(
                n_in,
                n_out,
                layers,
                fee,
                extra_input_len,
            ))
            .ok()
        },
        0,
        |weight| {
            let weight = usize::try_from(weight).ok()?;
            p_lane_floor_fee(estimates, weight)
                .ok()
                .map(AtomicUnits::to_raw)
        },
    )
    .map(AtomicUnits::from_raw)
    .ok_or(FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    })
}

/// The weight of an emission claim with `n_fee_inputs` fee spends at
/// `layers`, paying `fee`, beside its emission input of `emission_input_len`
/// bytes ([`emission_input_len`]) and minting `total_reward` on its loud
/// vout: the extra-input model over the claim's outputs, plus the loud
/// amount's varint where the model counts a confidential output's zero.
/// The stake engine prices the claim on it before proving and checks the
/// built claim against it (`ENGINE_CADENCE_DRIVER.md` §4).
///
/// [`emission_input_len`]: super::emission_claim::emission_input_len
pub(crate) fn claim_weight(
    n_fee_inputs: InputCount,
    layers: ProofLayers,
    fee: u64,
    emission_input_len: usize,
    total_reward: u64,
) -> usize {
    shekyl_tx_weight::predict_weight_with_extra_input(
        n_fee_inputs,
        OutputCount::clamped(super::emission_claim::CLAIM_OUTPUTS),
        layers,
        fee,
        emission_input_len,
    ) + shekyl_wire::varint::varint_len(total_reward)
        - shekyl_wire::varint::varint_len(0)
}

/// The claim's own `P`-lane fee: [`p_lane_floor_fee`] on [`claim_weight`],
/// converged on the fee's varint the way the send path converges a fee.
///
/// # Errors
///
/// [`p_lane_floor_fee`]'s; `DaemonResponseInvalid` for a fee that does not
/// fit in `u64`.
pub(crate) fn p_lane_claim_fee(
    estimates: super::traits::FeeEstimates,
    n_fee_inputs: InputCount,
    layers: ProofLayers,
    emission_input_len: usize,
    total_reward: u64,
) -> Result<AtomicUnits, FeeEstimatorError> {
    ValidatedFeeEstimates::try_new(estimates)?;
    shekyl_tx_weight::converge_fee_by(
        |fee| {
            u64::try_from(claim_weight(
                n_fee_inputs,
                layers,
                fee,
                emission_input_len,
                total_reward,
            ))
            .ok()
        },
        0,
        |weight| {
            let weight = usize::try_from(weight).ok()?;
            p_lane_floor_fee(estimates, weight)
                .ok()
                .map(AtomicUnits::to_raw)
        },
    )
    .map(AtomicUnits::from_raw)
    .ok_or(FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    })
}

/// The wire length of the JoinMarket input a bond over `holdings` carries,
/// for the fee to price a bond post before it is built — before the persona
/// is funded, in the `stake_in` gate. The vin is `build_join_market_vin`'s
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

/// The `P`-lane fee of a bond post over `holdings` swept from `n_in` funding
/// inputs at `layers`: [`p_lane_extra_input_fee`] over its JoinMarket input
/// ([`join_market_input_len`]), paying change across the consensus minimum of
/// outputs as the bond post does.
///
/// # Errors
///
/// [`join_market_input_len`]'s, as a build failure, and
/// [`p_lane_extra_input_fee`]'s.
pub(crate) fn p_lane_bond_post_fee(
    estimates: super::traits::FeeEstimates,
    holdings: &HoldingsDescriptor,
    n_in: InputCount,
    layers: ProofLayers,
) -> Result<AtomicUnits, BondPostFeeError> {
    let extra_input_len = join_market_input_len(holdings).map_err(BondPostFeeError::Holdings)?;
    p_lane_extra_input_fee(
        estimates,
        n_in,
        OutputCount::clamped(shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS),
        layers,
        extra_input_len,
    )
    .map_err(BondPostFeeError::Fee)
}

/// What a `stake_in` must carry for its persona to bond at all
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.7, ruled 2026-11-27 and 2026-11-28): the
/// cheapest bond, its post's fee and the exit's fee, both at today's rate on
/// their own weight at `layers`.
///
/// - **The cheapest bond** is one bond floor: a CompleteTree bond and a
///   one-shard market bond both post it, and the CompleteTree input, which
///   carries no shard ids, is the lighter of the two.
/// - **The post** spends the one output `stake_in` creates.
/// - **The exit** is a `Release` of that bond, swept with one funding input,
///   paying the consensus minimum of outputs.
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
pub(crate) fn stake_in_requirement(
    estimates: super::traits::FeeEstimates,
    layers: ProofLayers,
) -> Result<AtomicUnits, BondPostFeeError> {
    let cheapest = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    let one_input = InputCount::clamped(1);
    let bond = AtomicUnits::from_raw(bond_floor(
        &cheapest,
        shekyl_archival_retention::archival_params(),
    ));
    let post = p_lane_bond_post_fee(estimates, &cheapest, one_input, layers)?;
    let exit = p_lane_extra_input_fee(
        estimates,
        one_input,
        OutputCount::clamped(shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS),
        layers,
        shekyl_wire::transaction::weight::release_input_len(bond.to_raw()),
    )
    .map_err(BondPostFeeError::Fee)?;
    bond.checked_add(post)
        .and_then(|sum| sum.checked_add(exit))
        .ok_or(BondPostFeeError::Fee(
            FeeEstimatorError::DaemonResponseInvalid {
                reason: "the fee does not fit in u64",
            },
        ))
}

/// What [`Engine::sweep_bond_funding`](super::Engine::sweep_bond_funding) hands back: the funding it took, the
/// reference it anchored, the seal basis's generation, and the post's fee on
/// its own weight over that funding.
pub(crate) struct BondFunding {
    /// The swept funding.
    pub(crate) selection: FundingSelection,
    /// The reference the sweep anchored.
    pub(crate) reference: ReferenceBlock,
    /// The seal basis's generation, for the seal to check it still holds.
    pub(crate) snapshot_generation: u64,
    /// The bond post's fee over `selection` at `reference`'s depth.
    pub(crate) fee: AtomicUnits,
}

/// The fee snapshot, refused by name when the `P`-lane cannot price on it:
/// the check every bond-post caller runs under its own remedy before it
/// sweeps, so the sweep's own pricing meets only a usable snapshot.
///
/// # Errors
///
/// [`p_lane_floor_fee`]'s snapshot refusals.
pub(crate) fn p_lane_estimates(
    estimates: super::traits::FeeEstimates,
) -> Result<super::traits::FeeEstimates, FeeEstimatorError> {
    ValidatedFeeEstimates::try_new(estimates)?;
    Ok(estimates)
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

/// How many times a `P`-lane spend priced from a measured build
/// ([`p_lane_fee_from_build`]) may be built. Two settle every shape (the fee
/// moves the weight only through its varint); the third is the bound that
/// keeps a defect from looping, not a pass any spend needs.
pub(crate) const MEASURED_FEE_BUILDS: usize = 3;

/// The `P`-lane fee of a built transaction, read from its bytes: the exit's
/// check of the fee its extra-input model priced (its `Release` vin is not an
/// FCMP++ spend). The claim is priced before it is proved instead
/// ([`claim_weight`]), and the bond post by its sweep. [`p_lane_floor_fee`]
/// on the transaction's own weight,
/// read from `built` (which paid `built_fee`) and converged on the fee varint
/// the way the send path converges a measured build (`converge_fee_by`,
/// `weight_at_fee`). The caller builds again when the answer differs from
/// `built_fee`; the fee moves the weight only through its varint, so the
/// second build settles.
///
/// # Errors
///
/// [`p_lane_floor_fee`]'s; `DaemonResponseInvalid` for a fee that does not
/// fit in `u64`, as the send path's estimator answers it, and for bytes of
/// the wallet's own build that do not parse, named as such.
pub(crate) fn p_lane_fee_from_build(
    estimates: super::traits::FeeEstimates,
    built: &[u8],
    built_fee: AtomicUnits,
) -> Result<AtomicUnits, FeeEstimatorError> {
    ValidatedFeeEstimates::try_new(estimates)?;
    let mut cursor = std::io::Cursor::new(built);
    let weight = shekyl_wire::Transaction::read(&mut cursor)
        .map(|tx| tx.weight())
        .map_err(|_| FeeEstimatorError::DaemonResponseInvalid {
            reason: "the wallet's own built transaction does not parse",
        })?;
    let weight = u64::try_from(weight).map_err(|_| FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    })?;
    shekyl_tx_weight::converge_fee_by(
        |fee| shekyl_tx_weight::weight_at_fee(weight, built_fee.to_raw(), fee),
        0,
        |weight| {
            let weight = usize::try_from(weight).ok()?;
            p_lane_floor_fee(estimates, weight)
                .ok()
                .map(AtomicUnits::to_raw)
        },
    )
    .map(AtomicUnits::from_raw)
    .ok_or(FeeEstimatorError::DaemonResponseInvalid {
        reason: "the fee does not fit in u64",
    })
}

#[cfg(test)]
#[path = "p_lane_fee_tests.rs"]
mod tests;
