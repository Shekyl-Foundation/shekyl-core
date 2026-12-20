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

/// What a stake must carry (§3.7) is the bond of the holdings it names, its
/// post's fee over one funding input, and the exit's fee over the post's change beside
/// the `Release`, each the lane's own-weight fee at that rate and depth. The
/// post splits its change across the consensus minimum of outputs
/// (`AssembleBond`'s `amounts`), and the exit sweeps every eligible record,
/// so the exit spends that many funding inputs. The collect then sweeps the
/// exit's own outputs (Rick, 2026-12-19). Bites against a term being
/// dropped, any holdings being priced as a complete tree (SL-D10), or the
/// exit being priced over one funding input (Bugbot, #1570).
#[test]
fn a_stake_must_carry_its_own_bond_and_all_three_fees() {
    use super::{stake_requirement, PLaneLeg, PLaneShape};
    use crate::engine::tx_fee_model::{InputCount, ProofLayers};

    let estimates = estimates(27_306);
    let complete_tree = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    let of = |ids: Vec<u64>| HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(ids).expect("a shard set"),
    };
    let one = InputCount::clamped(1);
    let post_change = InputCount::clamped(shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS);
    let exit_change = InputCount::clamped(shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS);
    let fee = |leg: PLaneLeg, funding: InputCount, layers: ProofLayers| {
        PLaneShape::new(leg, funding, layers)
            .price(estimates)
            .expect("a priced shape")
            .fee()
    };
    let params = shekyl_archival_retention::archival_params();
    for holdings in [complete_tree, of(vec![70_000]), of(vec![3, 70_000, 9])] {
        let floor = shekyl_archival_retention::bond_floor(&holdings, params);
        let mut previous = None;
        for depth in [2u8, 7, 14] {
            let layers = ProofLayers::new(depth).expect("a legal proof depth");
            let post_leg = PLaneLeg::bond_post(&holdings).expect("the bond posts");
            let required = stake_requirement(&holdings, estimates, layers).expect("a requirement");
            assert_eq!(required.bond.to_raw(), floor, "depth {depth}");
            assert_eq!(
                required.post_fee,
                fee(post_leg, one, layers),
                "depth {depth}"
            );
            assert_eq!(
                required.exit_fee,
                fee(PLaneLeg::exit(floor), post_change, layers),
                "depth {depth}"
            );
            assert_eq!(
                required.collect_fee,
                fee(PLaneLeg::Drain, exit_change, layers),
                "depth {depth}"
            );
            assert_eq!(
                required.total().to_raw(),
                floor
                    + required.post_fee.to_raw()
                    + required.exit_fee.to_raw()
                    + required.collect_fee.to_raw(),
                "depth {depth}"
            );
            assert!(
                required.exit_fee > fee(PLaneLeg::exit(floor), one, layers),
                "the exit over the post's change costs more than over one input at depth {depth}"
            );
            if let Some(shallower) = previous {
                assert!(
                    required.total() > shallower,
                    "a deeper tree costs more at depth {depth}"
                );
            }
            previous = Some(required.total());
        }
    }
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
/// persona could hold a bond it can never post. Bites against the post's
/// limit being read without its JoinMarket input's own length.
#[test]
fn a_bond_post_carries_a_funding_input_at_every_depth() {
    use crate::engine::bond_assembly::bond_funding_limit;
    use shekyl_wire::transaction::BondInputKind;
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
            let limit = bond_funding_limit(depth, BondInputKind::JoinMarket, holdings)
                .expect("a spend depth");
            assert!(
                limit.get() >= 1,
                "depth {depth}, {:?} holdings",
                holdings.kind
            );
        }
    }
}
