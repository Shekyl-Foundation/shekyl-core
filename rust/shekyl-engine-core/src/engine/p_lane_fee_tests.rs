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
    use super::p_lane_floor_fee;
    use crate::engine::traits::FeeEstimates;
    use shekyl_rpc_client::FeeRate;
    use shekyl_standoff::{EXIT_FEE_HEADROOM_RATE, EXIT_FEE_RESERVE_ATOMIC};

    let rate = FeeRate::new(EXIT_FEE_HEADROOM_RATE).expect("rate");
    let quoted = p_lane_floor_fee(
        FeeEstimates {
            economy: rate,
            standard: rate,
            high: rate,
        },
        shekyl_standoff::EXIT_RESERVE_WEIGHT,
    )
    .expect("the headroom rate is a valid estimate");
    assert_eq!(quoted.to_raw(), EXIT_FEE_RESERVE_ATOMIC);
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

/// What a `stake_in` must carry (§3.7) is the cheapest bond, its post's fee
/// over one funding input and the exit's fee over one funding input and the
/// `Release`, each the lane's own-weight fee at that rate and depth. Bites
/// against a term being dropped, the post being priced over a heavier
/// bond, or the exit being priced on a weight other than its own.
#[test]
fn a_stake_in_must_carry_the_cheapest_bond_and_both_fees() {
    use super::{p_lane_bond_post_fee, p_lane_extra_input_fee, stake_in_requirement};
    use crate::engine::traits::FeeEstimates;
    use crate::engine::tx_fee_model::{InputCount, OutputCount, ProofLayers};
    use shekyl_rpc_client::FeeRate;

    let rate = FeeRate::new(27_306).expect("the genesis floor rate");
    let estimates = FeeEstimates {
        economy: rate,
        standard: rate,
        high: rate,
    };
    let floor = shekyl_archival_retention::archival_params().bond_floor_atomic;
    let cheapest = HoldingsDescriptor {
        kind: HoldingsKind::CompleteTree,
        shard_ids: ShardSet::empty(),
    };
    let one_shard = HoldingsDescriptor {
        kind: HoldingsKind::ShardSetCompact,
        shard_ids: ShardSet::new(vec![70_000]).expect("a shard set"),
    };
    let one = InputCount::clamped(1);
    let mut previous = None;
    for depth in [2u8, 7, 14] {
        let layers = ProofLayers::new(depth).expect("a legal proof depth");
        let post = p_lane_bond_post_fee(estimates, &cheapest, one, layers).expect("post fee");
        let exit = p_lane_extra_input_fee(
            estimates,
            one,
            OutputCount::clamped(shekyl_tx_weight::MIN_NON_COINBASE_OUTPUTS),
            layers,
            shekyl_wire::transaction::weight::release_input_len(floor),
        )
        .expect("exit fee");
        let required = stake_in_requirement(estimates, layers).expect("a requirement");
        assert_eq!(
            required.to_raw(),
            floor + post.to_raw() + exit.to_raw(),
            "depth {depth}"
        );
        assert!(
            post <= p_lane_bond_post_fee(estimates, &one_shard, one, layers).expect("post fee"),
            "the CompleteTree post is the cheapest at depth {depth}"
        );
        if let Some(shallower) = previous {
            assert!(
                required > shallower,
                "a deeper tree costs more at depth {depth}"
            );
        }
        previous = Some(required);
    }
}

/// A bond post carries at least one funding input at every legal depth, over
/// the lightest holdings and the heaviest the wire admits: otherwise a
/// persona could hold a bond it can never post. Bites against the post's
/// limit being read without its JoinMarket input's own length.
#[test]
fn a_bond_post_carries_a_funding_input_at_every_depth() {
    use super::join_market_input_len;
    use shekyl_wire::transaction::weight::{
        max_funding_inputs_with_extra_input, NonCoinbaseOutputs,
    };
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
        let len = join_market_input_len(holdings).expect("these holdings price a bond");
        for depth in shekyl_curve_generators::SpendLayers::SHALLOWEST.get()
            ..=shekyl_curve_generators::MAX_TREE_DEPTH
        {
            let layers = shekyl_curve_generators::SpendLayers::new(depth).expect("a spend depth");
            assert!(
                max_funding_inputs_with_extra_input(NonCoinbaseOutputs::FEWEST, layers, len) >= 1,
                "depth {depth}, {:?} holdings",
                holdings.kind
            );
        }
    }
}
