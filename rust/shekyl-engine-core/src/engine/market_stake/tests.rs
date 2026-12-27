// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What each way of asking for a market stake comes to, over a coverage
//! table the test writes.

use shekyl_archival_retention::{
    archival_params, first_admissible_join, HoldingsDescriptor, SettlementEpochBlocks,
    SettlementSchedule, MAX_HOLDINGS_SHARDS,
};
use shekyl_standoff::draw::GapRng;
use shekyl_types::archival::SHARD_LENGTH;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, ShardId};
use shekyl_units::AtomicUnits;

use super::{
    authorize_stake_funding, choose, AdmissionClock, ChosenStake, InvalidShardChoice,
    NothingToBond, ShardChoice, ShardNotReady, StakeQuote, StakeRequest,
};
use crate::engine::bond_orchestrator::{bond_fee_estimates, price_stake, StakeError};
use crate::engine::error::SendError;
use crate::engine::p_lane_fee::{funding_send_fee, StakeRequirement};
use crate::engine::traits::daemon::UnfinalRow;
use crate::engine::traits::{CoverageRow, FeeEstimates, ShardCoverage};

/// SplitMix64: a seeded stream, so a frequency test is the same run every
/// time.
struct Seeded(u64);

impl GapRng for Seeded {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
}

/// A short schedule, so closes, finality and pricing land on small heights.
fn clock() -> AdmissionClock {
    AdmissionClock {
        schedule: SettlementSchedule::new(SettlementEpochBlocks::new(20).expect("not zero")),
        reorg_cap: BlockCount::from_raw(5),
    }
}

/// The production price, at a fixed rate on a one-layer tree.
fn price(holdings: &HoldingsDescriptor) -> Result<StakeRequirement, StakeError> {
    let rate = shekyl_rpc_client::FeeRate::new(27_306).expect("a non-zero rate");
    let estimates = bond_fee_estimates(FeeEstimates {
        economy: rate,
        standard: rate,
        high: rate,
    })?;
    price_stake(holdings, estimates, shekyl_tx_weight::ProofLayers::ONE)
}

fn priced(shard: u64, scarcity: u64) -> CoverageRow {
    CoverageRow {
        shard: ShardId::from_raw(shard),
        closed_at: BlockHeight::from_raw(shard),
        priced: true,
        scarcity,
        profit: Some(AtomicUnits::from_raw(scarcity)),
    }
}

fn unpriced(shard: u64, closed_at: u64) -> CoverageRow {
    CoverageRow {
        closed_at: BlockHeight::from_raw(closed_at),
        priced: false,
        profit: None,
        ..priced(shard, u64::MAX)
    }
}

fn coverage(shards: Vec<CoverageRow>, unfinal: Vec<UnfinalRow>) -> ShardCoverage {
    ShardCoverage {
        as_of: BlockHeight::from_raw(90),
        shards,
        unfinal,
    }
}

fn unfinal(shard: u64, closed_at: u64) -> UnfinalRow {
    UnfinalRow {
        shard: ShardId::from_raw(shard),
        closed_at: BlockHeight::from_raw(closed_at),
        final_at: BlockHeight::from_raw(closed_at + 5),
    }
}

fn chosen(choice: &ShardChoice, coverage: &ShardCoverage) -> Result<ChosenStake, StakeError> {
    choose(choice, coverage, clock(), price, &mut Seeded(7))
}

fn named(ids: &[u64]) -> ShardChoice {
    ShardChoice::Named {
        shard_ids: ids.to_vec(),
        amount: None,
    }
}

fn ids(stake: &ChosenStake) -> &[u64] {
    stake.holdings.shard_ids.as_slice()
}

/// What `count` shards need. Every set of one size costs the same here: the
/// ids are small enough to take one byte each on the wire.
fn cost_of(count: u64) -> AtomicUnits {
    let shards = coverage((0..count).map(|s| priced(s, 1)).collect(), Vec::new());
    let set = (0..count).collect::<Vec<_>>();
    chosen(&named(&set), &shards)
        .expect("a final set is taken")
        .requirement
        .total()
}

fn plus(amount: AtomicUnits, more: u64) -> AtomicUnits {
    AtomicUnits::from_raw(amount.to_raw() + more)
}

/// **The draw follows scarcity, and an unpriced row is never drawn** (SL-D9,
/// SL-D17). Over a table whose scarcities are 1 : 2 : 5, one-shard draws land
/// in those proportions, and the unpriced row, the scarcest by far, never
/// comes up. Red edits: take the top of the list, and one shard takes every
/// draw; drop the `priced` filter, and shard 9 takes nearly all of them.
#[test]
fn the_draw_follows_scarcity_over_priced_rows() {
    const DRAWS: u32 = 8_000;
    let table = coverage(
        vec![
            priced(1, 100_000),
            unpriced(9, 80),
            priced(2, 200_000),
            priced(3, 500_000),
        ],
        Vec::new(),
    );
    let one_shard = ShardChoice::Storage {
        bytes: SHARD_LENGTH.to_raw(),
    };
    let mut rng = Seeded(11);
    let mut drawn = std::collections::BTreeMap::<u64, u32>::new();
    for _ in 0..DRAWS {
        let stake = choose(&one_shard, &table, clock(), price, &mut rng).expect("a draw");
        let [shard] = ids(&stake) else {
            panic!("storage for one shard draws one: {}", ids(&stake).len());
        };
        *drawn.entry(*shard).or_default() += 1;
    }
    assert_eq!(drawn.keys().copied().collect::<Vec<_>>(), [1, 2, 3]);
    for (shard, share_of_eight) in [(1, 1), (2, 2), (3, 5)] {
        let expected = DRAWS * share_of_eight / 8;
        let got = drawn[&shard];
        // Five standard deviations of the widest row is under 225.
        assert!(
            got.abs_diff(expected) < 225,
            "shard {shard}: {got} draws, {expected} expected"
        );
    }
}

/// The quote's lengths are blocks and its figures are the set's: two shards'
/// storage, a cooldown of whole epochs told in blocks, and the slash rule's
/// two counts. Red edit: answer the cooldown in epochs.
#[test]
fn a_quote_tells_its_lengths_in_blocks() {
    let table = coverage(vec![priced(1, 1), priced(2, 1)], Vec::new());
    let stake = chosen(&named(&[1, 2]), &table).expect("final and priced");
    let quote = StakeQuote::of(&stake, send_fee(), clock());
    let params = archival_params();
    let cover = shekyl_standoff::CoverBounds::of_rung(params.bond_floor_atomic)
        .expect("the bond floor admits a cover");
    assert_eq!(quote.archival_size, 2 * SHARD_LENGTH.to_raw());
    assert_eq!(quote.bond_total, stake.requirement.bond);
    assert_eq!(quote.epoch_blocks, clock().schedule.blocks().get());
    assert_eq!(
        quote.cooldown_blocks,
        params.release_cooldown_epochs * quote.epoch_blocks
    );
    assert!(quote.slash_failure_count <= quote.slash_epoch_count);
    assert_eq!(quote.slash_epoch_count, params.failure_window_n);
    assert_eq!(quote.padding_min.to_raw(), cover.least);
    assert_eq!(quote.padding_max.to_raw(), cover.most);
}

/// The least fee of the funding send, at the same rate the price uses.
fn send_fee() -> AtomicUnits {
    let rate = shekyl_rpc_client::FeeRate::new(27_306).expect("a non-zero rate");
    let estimates = bond_fee_estimates(FeeEstimates {
        economy: rate,
        standard: rate,
        high: rate,
    })
    .expect("the rate validates");
    funding_send_fee(estimates, shekyl_tx_weight::ProofLayers::ONE).expect("the fee fits")
}

/// A balance that covers the stake and not the padding it may draw, or not
/// the fee that sends it, is refused: the padding is drawn after the shards
/// are here, and a stake saved or confirmed on such a balance would gather
/// them all and then end for want of money. An agreed amount below what the
/// set costs is that refusal, not a short balance. Red edits: check the
/// amount alone; leave out the fee; skip the amount check.
#[test]
fn a_balance_must_cover_the_padding_and_the_fee() {
    let table = coverage(vec![priced(1, 1)], Vec::new());
    let stake = chosen(&named(&[1]), &table).expect("final and priced");
    let fee = send_fee();
    assert!(fee > AtomicUnits::ZERO);
    let agreed = stake.amount;
    let required =
        agreed.to_raw() + StakeQuote::of(&stake, fee, clock()).padding_max.to_raw() + fee.to_raw();
    let funds = |raw| {
        authorize_stake_funding(
            agreed,
            stake.requirement.total(),
            fee,
            AtomicUnits::from_raw(raw),
        )
    };
    assert!(funds(required).is_ok());
    for short in [required - 1, required - fee.to_raw(), agreed.to_raw()] {
        match funds(short) {
            Err(StakeError::FundingBuild(SendError::InsufficientFunds {
                needed: told,
                available,
            })) => assert_eq!((told, available), (required, short)),
            other => panic!("a balance of {short} is short: {other:?}"),
        }
    }
    let short_agreed = AtomicUnits::from_raw(agreed.to_raw() - 1);
    assert!(matches!(
        authorize_stake_funding(
            short_agreed,
            stake.requirement.total(),
            fee,
            AtomicUnits::from_raw(required)
        ),
        Err(StakeError::AmountCannotBond { .. })
    ));
}

/// The quote names every fee of the stake's life at today's rate (Rick,
/// 2026-12-19). The bond and the three the staking balance pays are what a
/// bare list sends; the funding send's own fee is paid beside it. Red edit:
/// leave one of the three out of the requirement's total.
#[test]
fn a_quote_names_every_fee_of_the_stake() {
    let table = coverage(vec![priced(1, 1)], Vec::new());
    let stake = chosen(&named(&[1]), &table).expect("final and priced");
    let quote = StakeQuote::of(&stake, send_fee(), clock());
    for fee in [
        quote.post_fee,
        quote.release_fee,
        quote.collect_fee,
        quote.funding_fee,
    ] {
        assert!(fee > AtomicUnits::ZERO);
    }
    assert_eq!(quote.funding_fee, send_fee());
    assert_eq!(
        quote.amount.to_raw(),
        quote.bond_total.to_raw()
            + quote.post_fee.to_raw()
            + quote.release_fee.to_raw()
            + quote.collect_fee.to_raw(),
    );
}

/// A list is taken as given, with no draw: the set is exactly the user's,
/// posted ascending so the order they typed is not on the chain, and funded
/// with exactly what it needs. Red edit: draw for a list too.
#[test]
fn a_named_list_is_taken_as_given() {
    let table = coverage((0..9).map(|s| priced(s, s + 1)).collect(), Vec::new());
    let stake = chosen(&named(&[7, 2, 5]), &table).expect("final and priced");
    assert_eq!(ids(&stake), [2, 5, 7]);
    assert_eq!(stake.amount, stake.requirement.total());
    assert_eq!(stake.admissible_from, None);
    assert_eq!(
        stake.profit,
        Some(AtomicUnits::from_raw(3 + 6 + 8)),
        "the set's pay is its shards' pay"
    );
    // Money beside a list is put on that list.
    let more = plus(stake.amount, 40);
    let funded = chosen(
        &ShardChoice::Named {
            shard_ids: vec![7, 2, 5],
            amount: Some(more),
        },
        &table,
    )
    .expect("more than the list needs");
    assert_eq!(funded.amount, more);
}

/// A named shard that cannot be bonded is refused by name and reason, and a
/// list no bond can hold is refused whatever the chain holds. Red edit: take
/// the final rows of the list and drop the rest.
#[test]
fn a_named_shard_that_is_not_final_is_refused_by_name() {
    let table = coverage(vec![priced(1, 1)], vec![unfinal(4, 88)]);
    match chosen(&named(&[1, 4]), &table) {
        Err(StakeError::ShardNotReady { shard, why }) => {
            assert_eq!(shard, ShardId::from_raw(4));
            assert_eq!(
                why,
                ShardNotReady::NotFinal {
                    closed_at: BlockHeight::from_raw(88),
                    final_at: BlockHeight::from_raw(93),
                    as_of: BlockHeight::from_raw(90),
                }
            );
        }
        other => panic!("{other:?}"),
    }
    assert!(matches!(
        chosen(&named(&[1, 6]), &table),
        Err(StakeError::ShardNotReady { shard, why: ShardNotReady::NotClosed })
            if shard == ShardId::from_raw(6)
    ));
    let refused = |choice: &ShardChoice| match chosen(choice, &table) {
        Err(StakeError::InvalidShardChoice(why)) => why,
        other => panic!("{other:?}"),
    };
    assert_eq!(refused(&named(&[])), InvalidShardChoice::Empty);
    assert_eq!(
        refused(&named(&[1, 1])),
        InvalidShardChoice::Duplicate {
            shard: ShardId::from_raw(1)
        }
    );
    let too_many = (0..=MAX_HOLDINGS_SHARDS as u64).collect::<Vec<_>>();
    assert_eq!(
        refused(&named(&too_many)),
        InvalidShardChoice::TooMany {
            named: MAX_HOLDINGS_SHARDS + 1,
            limit: MAX_HOLDINGS_SHARDS,
        }
    );
}

/// A final shard no pass has priced is taken when named, and the plan waits
/// for the first block a join onto it connects at: the latest of the set's.
#[test]
fn a_named_shard_without_a_price_sets_the_wait() {
    let table = coverage(
        vec![priced(1, 1), unpriced(2, 30), unpriced(3, 70)],
        Vec::new(),
    );
    let at = |closed_at| {
        first_admissible_join(
            clock().schedule,
            clock().reorg_cap,
            BlockHeight::from_raw(closed_at),
        )
    };
    assert!(at(70) > at(30), "the two shards are priced by two passes");
    let stake = chosen(&named(&[3, 1, 2]), &table).expect("all final");
    assert_eq!(
        stake.admissible_from.map(ChainCount::next_height),
        Some(at(70))
    );
    assert_eq!(stake.profit, None, "one row has no estimate");
}

/// Storage is converted at the shard length and filled by the draw; less
/// than one shard is refused with both figures.
#[test]
fn storage_takes_the_shards_it_holds() {
    let table = coverage((0..6).map(|s| priced(s, 5)).collect(), Vec::new());
    let shard_bytes = SHARD_LENGTH.to_raw();
    let drawn = |bytes| chosen(&ShardChoice::Storage { bytes }, &table).expect("a draw");
    assert_eq!(ids(&drawn(4 * shard_bytes - 1)).len(), 3);
    assert_eq!(ids(&drawn(4 * shard_bytes)).len(), 4);
    let all = drawn(u64::MAX);
    assert_eq!(ids(&all), [0, 1, 2, 3, 4, 5], "no shard is drawn twice");
    assert_eq!(all.amount, all.requirement.total());
    match chosen(
        &ShardChoice::Storage {
            bytes: shard_bytes - 1,
        },
        &table,
    ) {
        Err(StakeError::InvalidShardChoice(InvalidShardChoice::StorageBelowOneShard {
            offered,
            shard_bytes: needed,
        })) => assert_eq!((offered, needed), (shard_bytes - 1, shard_bytes)),
        other => panic!("{other:?}"),
    }
}

/// An amount takes the most shards it covers after the bond and its fees.
/// What is left under one more shard's cost stays with the stake; when the
/// shards run out first, only what they need is funded (SL-D10). Red edit:
/// price a complete tree, and an amount for three shards is refused.
#[test]
fn an_amount_takes_the_most_shards_it_covers() {
    let table = coverage((0..6).map(|s| priced(s, 5)).collect(), Vec::new());
    let of = |amount| chosen(&ShardChoice::Amount(amount), &table);
    for count in 1..=5 {
        let exact = of(cost_of(count)).expect("covers the set");
        assert_eq!(ids(&exact).len() as u64, count);
        let almost = AtomicUnits::from_raw(cost_of(count + 1).to_raw() - 1);
        let over = of(almost).expect("covers the set");
        assert_eq!(ids(&over).len() as u64, count, "one unit short of the next");
        assert_eq!(over.amount, almost, "the remainder stays with the stake");
    }
    let all = of(AtomicUnits::from_raw(cost_of(6).to_raw() * 10)).expect("covers every shard");
    assert_eq!(ids(&all).len(), 6);
    assert_eq!(all.amount, cost_of(6), "the rest of the offer is not sent");
}

/// An amount draws no further than its bonds could reach: each draw reads the
/// node's whole table, which grows with the chain. Red edit: draw as many as a
/// bond can hold and cut the list afterwards.
#[test]
fn an_amount_draws_only_as_far_as_it_reaches() {
    struct Counted(Seeded, u64);
    impl GapRng for Counted {
        fn next_u64(&mut self) -> u64 {
            self.1 += 1;
            self.0.next_u64()
        }
    }
    let table = coverage((0..200).map(|s| priced(s, 5)).collect(), Vec::new());
    let mut rng = Counted(Seeded(7), 0);
    let two = choose(
        &ShardChoice::Amount(cost_of(2)),
        &table,
        clock(),
        price,
        &mut rng,
    )
    .expect("covers two");
    assert_eq!(ids(&two).len(), 2);
    assert_eq!(two.amount, cost_of(2));
    assert!(
        rng.1 < 10,
        "two shards are found in a few draws, not {}",
        rng.1
    );
}

/// A shortfall names the amount offered and what the named set needs, not
/// what a complete tree would. Red edit: price a complete tree.
#[test]
fn a_shortfall_names_the_requirement() {
    let table = coverage((0..6).map(|s| priced(s, 5)).collect(), Vec::new());
    let short = AtomicUnits::from_raw(cost_of(2).to_raw() - 1);
    for (choice, needs) in [
        (
            ShardChoice::Named {
                shard_ids: vec![1, 4],
                amount: Some(short),
            },
            cost_of(2),
        ),
        (ShardChoice::Amount(AtomicUnits::from_raw(1)), cost_of(1)),
    ] {
        match chosen(&choice, &table) {
            Err(StakeError::AmountCannotBond { amount, required }) => {
                assert_eq!(required, needs.to_raw());
                assert!(amount < required);
            }
            other => panic!("{other:?}"),
        }
    }
}

/// SL-D16's three replies, each on its own chain state, and each with the
/// height that ends it. Red edit: fold them into one.
#[test]
fn nothing_to_bond_says_which_of_three_things_is_missing() {
    let reply = |table: ShardCoverage| {
        for choice in [
            ShardChoice::Amount(AtomicUnits::from_raw(u64::MAX)),
            ShardChoice::Storage { bytes: u64::MAX },
        ] {
            match chosen(&choice, &table) {
                Err(StakeError::NothingToBond(_)) => {}
                other => panic!("{other:?}"),
            }
        }
        match chosen(&ShardChoice::Storage { bytes: u64::MAX }, &table) {
            Err(StakeError::NothingToBond(why)) => why,
            other => panic!("{other:?}"),
        }
    };
    assert_eq!(
        reply(coverage(Vec::new(), Vec::new())),
        NothingToBond::NoneClosed
    );
    assert_eq!(
        reply(coverage(Vec::new(), vec![unfinal(1, 89), unfinal(0, 87)])),
        NothingToBond::NoneFinal {
            final_at: BlockHeight::from_raw(92)
        }
    );
    assert_eq!(
        reply(coverage(
            vec![unpriced(1, 70), unpriced(0, 30)],
            vec![unfinal(2, 89)]
        )),
        NothingToBond::NonePriced {
            admissible_at: first_admissible_join(
                clock().schedule,
                clock().reorg_cap,
                BlockHeight::from_raw(30)
            )
        }
    );
}

/// No type on the way to a bond prints its shards (SL-D12). Red edit: derive
/// `Debug` on any of them.
#[test]
fn no_type_that_holds_the_set_prints_it() {
    let table = coverage(vec![priced(61_423, 5)], Vec::new());
    let choice = named(&[61_423]);
    let stake = chosen(&choice, &table).expect("final and priced");
    let posture = shekyl_engine_state::PlannedPosture::Market {
        shard_ids: ids(&stake).to_vec(),
    };
    for said in [
        format!("{choice:?}"),
        format!("{:?}", StakeRequest::Market(choice.clone())),
        format!("{stake:?}"),
        format!("{posture:?}"),
    ] {
        assert!(!said.contains("61423"), "{said}");
    }
}

/// A shard list longer than this wallet's scans allow is the node ahead of
/// the wallet, whose remedy is to sync first; any other read failure is the
/// node's. Red edit: drop the `ReplyPastBound` arm, and the long list
/// answers as a node fault.
#[test]
fn a_shard_list_past_the_wallet_s_ceiling_asks_the_wallet_to_sync() {
    use shekyl_rpc_client::{ReplyBound, RpcError};
    let past = ReplyBound::bytes(1).exceeded();
    assert!(matches!(
        super::quote::coverage_unread(&past),
        StakeError::BehindTheNode
    ));
    assert!(matches!(
        super::quote::coverage_unread(&RpcError::ConnectionError("down".into())),
        StakeError::NodeRead { .. }
    ));
}
