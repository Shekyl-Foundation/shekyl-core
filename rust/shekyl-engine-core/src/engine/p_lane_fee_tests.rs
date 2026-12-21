// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Unit tests for the `P` lane's fees (`engine/p_lane_fee.rs`).
//!
//! Wired as a `#[path]` child of `p_lane_fee::tests`, so `use super::*`
//! resolves into the fee module; the sibling file keeps the suite out of
//! the decomposition ratchet's count of the module.

use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind, ShardSet};

/// The reserve pays the heaviest legal `Release` at the headroom rate: the
/// fee the lane quotes for that weight at that rate, through the wallet's fee
/// path, is what the computed reserve holds back. Bites against the reserve
/// and the quoted fee being rounded differently.
#[test]
fn the_reserve_pays_the_quoted_release_fee_at_the_headroom_rate() {
    use super::p_lane_fee;
    use shekyl_standoff::{EXIT_FEE_HEADROOM_RATE, EXIT_FEE_RESERVE_ATOMIC};

    let quoted = p_lane_fee(
        estimates(EXIT_FEE_HEADROOM_RATE),
        shekyl_standoff::EXIT_RESERVE_WEIGHT,
    )
    .expect("the headroom rate is a valid estimate");
    assert_eq!(quoted.to_raw(), EXIT_FEE_RESERVE_ATOMIC);
}

/// A monotone snapshot at `rate` on every tier.
fn estimates(rate: u64) -> crate::engine::fee_policy::ValidatedFeeEstimates {
    use crate::engine::fee_policy::ValidatedFeeEstimates;
    use crate::engine::traits::FeeEstimates;
    use shekyl_rpc_client::FeeRate;
    let rate = FeeRate::new(rate).expect("a non-zero rate");
    ValidatedFeeEstimates::try_new(FeeEstimates {
        economy: rate,
        standard: rate,
        high: rate,
    })
    .expect("a monotone band")
}

/// The JoinMarket input the bond post's fee prices before any key is at hand
/// is the length of the one a persona's real keys build: over a shard set
/// whose ids span one- to four-byte varints, and over the complete tree.
/// Bites against the placeholder vin drifting from `build_join_market_vin`
/// (a key, the receipt key or the endpoint changing length, or a field
/// added).
#[test]
fn the_priced_join_market_input_is_the_built_ones_length() {
    use super::join_market_input_len;
    use crate::engine::bond_assembly::wire_bond_post_input;
    use crate::engine::stake_engine::test_fixtures::derive_bundle;
    use shekyl_archival_bond_builder::build_join_market_vin;

    let keys = derive_bundle(3);
    for holdings in [
        HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![0, 127, 128, 70_000]).expect("a shard set"),
        },
        HoldingsDescriptor {
            kind: HoldingsKind::CompleteTree,
            shard_ids: ShardSet::empty(),
        },
    ] {
        let built = build_join_market_vin(
            keys.bond_post_keys(),
            holdings.clone(),
            keys.onion_keypair().public_key(),
        )
        .expect("a bond over these holdings builds");
        let input = wire_bond_post_input(built.vin()).expect("a JoinMarket maps to the wire");
        assert_eq!(
            join_market_input_len(&holdings).expect("these holdings price a bond"),
            input.serialized_len().expect("a written input"),
            "{holdings:?}"
        );
    }
}

/// What a stake must carry (§3.7) is the bond it will post, its post's fee
/// over one funding input, and the fees of the exit and the collect over the
/// persona's two coins (SL-D13; the collect by Rick, 2026-12-19), each the
/// lane's own-weight fee at that rate and depth. Each posture is priced on its
/// own collateral: a CompleteTree stake carries the tree bond
/// (`MARKET_STAKE_ENTRY.md` ABS-D1), a market stake one floor a shard. Bites
/// against a term being dropped, a posture being priced on another's bond, or
/// the exit or the collect being priced over one funding input (Bugbot,
/// #1570).
#[test]
fn a_stake_must_carry_its_own_bond_and_all_three_fees() {
    use super::{stake_requirement, PLaneLeg, PLaneShape};
    use crate::engine::tx_fee_model::{InputCount, ProofLayers};

    let estimates = estimates(27_306);
    let params = shekyl_archival_retention::archival_params();
    let tree = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    let of = |ids: Vec<u64>| HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(ids).expect("a shard set"),
    };
    let one = InputCount::clamped(1);
    let two = InputCount::clamped(2);
    let fee = |leg: PLaneLeg, funding: InputCount, layers: ProofLayers| {
        PLaneShape::new(leg, funding, layers)
            .price(estimates)
            .expect("a priced shape")
            .fee()
    };
    for (holdings, bond) in [
        (tree, params.tree_bond_atomic),
        (of(vec![70_000]), params.bond_floor_atomic),
        (of(vec![3, 70_000, 9]), 3 * params.bond_floor_atomic),
    ] {
        let mut previous = None;
        for depth in [2u8, 7, 14] {
            let layers = ProofLayers::new(depth).expect("a legal proof depth");
            let post_leg = PLaneLeg::bond_post(&holdings).expect("the bond posts");
            let exit_leg = PLaneLeg::exit(bond);
            let required = stake_requirement(&holdings, estimates, layers).expect("a requirement");
            let at = format!("{:?} at depth {depth}", holdings.kind);
            assert_eq!(required.bond.to_raw(), bond, "{at}");
            assert_eq!(required.post_fee, fee(post_leg, one, layers), "{at}");
            assert_eq!(required.exit_fee, fee(exit_leg, two, layers), "{at}");
            assert_eq!(
                required.collect_fee,
                fee(PLaneLeg::Drain, two, layers),
                "{at}"
            );
            assert_eq!(
                required.total().to_raw(),
                bond + required.post_fee.to_raw()
                    + required.exit_fee.to_raw()
                    + required.collect_fee.to_raw(),
                "{at}"
            );
            assert!(
                required.exit_fee > fee(exit_leg, one, layers)
                    && required.collect_fee > fee(PLaneLeg::Drain, one, layers),
                "two coins cost more than one, {at}"
            );
            if let Some(shallower) = previous {
                assert!(
                    required.total() > shallower,
                    "a deeper tree costs more, {at}"
                );
            }
            previous = Some(required.total());
        }
    }
}

/// A one-shard stake that earns nothing still brings its whole bond home: the
/// post and the exit take their fees, and what is left is the bond and the
/// collect's fee, which the sweep pays (Rick, 2026-12-19). The rate is a young
/// chain's, where the fee is more than the bond, so a stake that left the fee
/// out has its sweep refused. The unstake walk shows the same on a chain. Red
/// edit: leave the collect out of the requirement's total.
#[test]
fn a_stake_with_no_rewards_collects_everything_but_the_fees() {
    use super::stake_requirement;
    use crate::engine::drain_orchestrator::{sweep_payment, DrainError};
    use crate::engine::tx_fee_model::ProofLayers;

    let one_shard = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![0]).expect("a shard set"),
    };
    let layers = ProofLayers::new(2).expect("a legal proof depth");
    let required =
        stake_requirement(&one_shard, estimates(273_060), layers).expect("a requirement");
    let held = required
        .total()
        .checked_sub(required.post_fee)
        .and_then(|left| left.checked_sub(required.exit_fee))
        .expect("the stake carries both");
    assert_eq!(
        sweep_payment(held, required.collect_fee),
        Ok(required.bond),
        "the collect returns the whole bond"
    );
    assert!(
        required.collect_fee > required.bond,
        "the case this test is for: the bond alone cannot pay"
    );
    assert_eq!(
        sweep_payment(required.bond, required.collect_fee),
        Err(DrainError::SweepDustPool),
        "without the fee the sweep is refused"
    );
}

/// Every leg pays the standard rate on its own weight, and the drain pays
/// exactly what an ordinary send of its shape pays at the tier a send takes
/// when its user names none (`MARKET_STAKE_ENTRY.md` §4, ruled 2026-12-16).
/// The three rates differ, so no other rung gives the same fee. Red edit:
/// set `P_LANE_TIER` to another tier.
#[test]
fn every_leg_pays_the_standard_rate_and_the_drain_an_ordinary_sends_fee() {
    use super::{PLaneLeg, PLaneShape, P_LANE_TIER};
    use crate::engine::fee_policy::ValidatedFeeEstimates;
    use crate::engine::pending::FeePriority;
    use crate::engine::traits::FeeEstimates;
    use crate::engine::tx_fee_model::{converge_fee, InputCount, OutputCount, ProofLayers};
    use shekyl_rpc_client::FeeRate;

    assert_eq!(
        P_LANE_TIER,
        FeePriority::default(),
        "an ordinary send's tier"
    );

    let standard = FeeRate::new(1_332).expect("a rate");
    let estimates = ValidatedFeeEstimates::try_new(FeeEstimates {
        economy: FeeRate::new(333).expect("a rate"),
        standard,
        high: FeeRate::new(66_666).expect("a rate"),
    })
    .expect("a monotone band");
    let layers = ProofLayers::new(7).expect("a legal proof depth");
    let funding = InputCount::clamped(2);
    let tree = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    for leg in [
        PLaneLeg::bond_post(&tree).expect("a tree posts"),
        PLaneLeg::Claim {
            emission_len: 4_000,
            total_reward: 1_000_000_000,
        },
        PLaneLeg::exit(1_000_000_000),
        PLaneLeg::Drain,
    ] {
        let priced = PLaneShape::new(leg, funding, layers)
            .price(estimates)
            .expect("a priced shape");
        assert_eq!(
            Some(priced.fee().to_raw()),
            shekyl_economics::quantized_fee(priced.weight as u64, standard.per_weight()),
            "{leg:?}"
        );
    }
    let drain = PLaneShape::new(PLaneLeg::Drain, funding, layers)
        .price(estimates)
        .expect("a priced drain");
    let send = converge_fee(
        &estimates.rate(FeePriority::default()),
        funding,
        OutputCount::clamped(2),
        layers,
        &[],
        0,
    )
    .expect("an ordinary send's fee converges");
    assert_eq!(drain.fee().to_raw(), send);
}

/// A claim prices at every mint, the ones at a step of its loud amount
/// included. There a higher fee writes the public reward a byte shorter and
/// asks for a lower fee, so no fee is exactly the rate on its own weight:
/// the claim pays the wider side's fee, the least that covers its weight.
/// Red edit: price a claim through `converge_fee_by` on `weight_paying`, which
/// swings between the two fees and panics.
#[test]
fn a_claim_prices_at_a_step_of_its_public_reward() {
    use super::{p_lane_fee, PLaneLeg, PLaneShape};
    use crate::engine::tx_fee_model::{InputCount, ProofLayers};

    let estimates = estimates(27_306);
    let layers = ProofLayers::new(7).expect("a legal proof depth");
    let shape = |total_reward: u64| {
        PLaneShape::new(
            PLaneLeg::Claim {
                emission_len: 4_000,
                total_reward,
            },
            InputCount::clamped(shekyl_archival_retention::persona_shape::PERSONA_SPENDS),
            layers,
        )
    };
    let rate_on = |weight: usize| p_lane_fee(estimates, weight).expect("a fee").to_raw();
    let mut steps = 0;
    for bits in [35u32, 42, 49] {
        let step = 1u64 << bits;
        // The mints around the step plus the fee: there the public reward
        // sits within one byte's price of the step, on either side.
        let above = shape(2 * step)
            .price(estimates)
            .expect("a price")
            .fee()
            .to_raw();
        for mint in (step + above - 200_000..=step + above + 200_000).step_by(1_000) {
            let shape = shape(mint);
            let priced = shape.price(estimates).expect("every mint prices");
            let fee = priced.fee().to_raw();
            assert_eq!(Some(priced.weight), shape.weight_paying(fee), "mint {mint}");
            let exact = rate_on(priced.weight);
            if fee == exact {
                continue;
            }
            steps += 1;
            assert_eq!(
                fee,
                rate_on(priced.weight + 1),
                "mint {mint}: one byte over"
            );
            assert!(mint - fee < step, "mint {mint}: the fee crossed the step");
            let lower = shape.weight_paying(exact).expect("a weight");
            assert!(
                rate_on(lower) > exact,
                "mint {mint}: the lower fee does not cover its own weight"
            );
        }
    }
    assert!(steps > 0, "the mints above cross a step with no exact fee");
}

/// A priced shape's weight is the shape's own at the fee it pays, so a fee
/// that grows a varint byte grows the weight with it. Bites against the
/// pricing caching a weight from a different fee than the one returned.
#[test]
fn a_priced_shape_weighs_its_own_fee() {
    use super::{PLaneLeg, PLaneShape, PricedShape};
    use crate::engine::tx_fee_model::{InputCount, ProofLayers};
    let shape = PLaneShape::new(
        PLaneLeg::Drain,
        InputCount::clamped(2),
        ProofLayers::new(7).expect("a legal proof depth"),
    );
    let priced = shape.price(estimates(27_306)).expect("a priced shape");
    assert_eq!(priced, PricedShape::at_fee(shape, priced.fee()));
    let (short_fee, long_fee) = (1u64, 1u64 << 14);
    let short = PricedShape::at_fee(shape, shekyl_units::AtomicUnits::from_raw(short_fee));
    let long = PricedShape::at_fee(shape, shekyl_units::AtomicUnits::from_raw(long_fee));
    assert_eq!(
        long.weight - short.weight,
        shekyl_wire::varint::varint_len(long_fee) - shekyl_wire::varint::varint_len(short_fee)
    );
}

/// A bond post carries at least one funding input at every legal depth, over
/// the lightest holdings and the heaviest the wire admits: otherwise a
/// persona could hold a plan it can never post.
#[test]
fn a_bond_post_carries_a_funding_input_at_every_depth() {
    use crate::engine::p_lane_fee::join_market_input_len;
    let heaviest = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(
            (0..shekyl_types::archival::MAX_HOLDINGS_SHARDS as u64)
                .map(|i| i * 1_000_003)
                .collect(),
        )
        .expect("the most shards a holdings set takes"),
    };
    let lightest = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    for holdings in [&lightest, &heaviest] {
        for depth in shekyl_curve_generators::SpendLayers::SHALLOWEST.get()
            ..=shekyl_curve_generators::MAX_TREE_DEPTH
        {
            let beside = shekyl_tx_weight::BesideSpend::new(
                join_market_input_len(holdings).expect("a bond floor"),
                shekyl_wire::transaction::weight::pqc_auth_weight(),
            )
            .expect("a JoinMarket input is a vin");
            let fit = shekyl_tx_weight::max_spends_beside(
                shekyl_tx_weight::NonCoinbaseOutputs::FEWEST,
                shekyl_tx_weight::SpendLayers::new(depth).expect("a spend depth"),
                beside,
            );
            assert!(fit >= 1, "depth {depth}, {:?} holdings", holdings.kind);
        }
    }
}
