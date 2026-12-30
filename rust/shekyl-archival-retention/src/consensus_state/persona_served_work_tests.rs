// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use shekyl_types::archival::{RMarket, SettlementEpochBlocks};
use shekyl_types::{BlockHeight, ShardId};

use super::{persona_served_work, PersonaServedInputs, PersonaShard};
use crate::bond_floor::ARCHIVAL_REWARD_AGE_WEIGHT_MILLI;
use crate::consensus_state::{
    epoch_close_compute, shard_contribution_micro, BadInterval, CreditPair, EpochCloseBond,
    EpochCloseInputs, EpochCloseShard, ShardClose,
};
use crate::reward_arithmetic::work_milli_from_micro;

const CLOSE: u64 = 60_000;
const EPOCH_BLOCKS: u64 = 10_000;

fn blocks() -> SettlementEpochBlocks {
    SettlementEpochBlocks::new(EPOCH_BLOCKS).expect("a schedule")
}

/// A gather over four shards (three closed at different heights, one
/// open) and four bonds: three members and one slashed before the epoch.
/// Every member shares at least one shard, so the counts differ by shard.
fn gather<'a>(
    bonds: &'a [EpochCloseBond<'a>],
    shards: &'a [EpochCloseShard],
    pairs: &'a [CreditPair],
) -> EpochCloseInputs<'a> {
    EpochCloseInputs {
        settlement_epoch: 5,
        close_block_height: CLOSE,
        settlement_epoch_blocks: blocks(),
        age_weight_milli: ARCHIVAL_REWARD_AGE_WEIGHT_MILLI,
        bonds,
        shards,
        credit_pairs: pairs,
    }
}

const SLASHED: [BadInterval; 1] = [BadInterval {
    start_epoch: 3,
    end_exclusive: u64::MAX,
}];

fn the_gather_shards() -> [EpochCloseShard; 4] {
    let closed = |shard_id, at| EpochCloseShard {
        shard_id,
        close: ShardClose::ClosedAt(BlockHeight::from_raw(at)),
    };
    [
        closed(10, 5_000),
        closed(11, 31_337),
        closed(12, 59_999),
        EpochCloseShard {
            shard_id: 13,
            close: ShardClose::Open,
        },
    ]
}

fn pair(bond_idx: usize, shard_idx: usize) -> CreditPair {
    CreditPair {
        bond_idx,
        shard_idx,
    }
}

/// The persona-sized view of bond `bond` in `inputs`: its credited
/// shards, with the counts the gather's own pass computed.
fn view_of(inputs: &EpochCloseInputs<'_>, r_market: &[u64], bond: usize) -> Vec<PersonaShard> {
    inputs
        .credit_pairs
        .iter()
        .filter(|p| p.bond_idx == bond)
        .map(|p| {
            let shard = &inputs.shards[p.shard_idx];
            PersonaShard {
                shard: ShardId::from_raw(shard.shard_id),
                r_market: RMarket::from_raw(r_market[p.shard_idx]),
                close: shard.close,
            }
        })
        .collect()
}

/// One work function for the pass and the claim: over each member's own
/// view, the work is the term the whole-epoch pass computes for it, shard
/// by shard and in sum, and the members' terms sum to the pass's
/// `Σwork(E)`. Red edits: floor each shard's term before the sum; read
/// the age at the shard's close instead of the epoch's.
#[test]
fn a_members_view_gives_the_work_the_whole_epoch_pass_gives_it() {
    let bonds = [
        EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        },
        EpochCloseBond {
            join_settlement_epoch: 1,
            bad_intervals: &[],
        },
        EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &SLASHED,
        },
        EpochCloseBond {
            join_settlement_epoch: 2,
            bad_intervals: &[],
        },
    ];
    let shards = the_gather_shards();
    let pairs = [
        pair(0, 0),
        pair(0, 1),
        pair(0, 3),
        pair(1, 1),
        pair(1, 2),
        pair(2, 0),
        pair(2, 2),
        pair(3, 0),
        pair(3, 1),
        pair(3, 2),
        pair(3, 3),
    ];
    let inputs = gather(&bonds, &shards, &pairs);
    let served = inputs.market().expect("a well-formed gather");
    let member: Vec<_> = served
        .served_by_bond()
        .map(|shards| shards.is_some())
        .collect();
    assert_eq!(member, [true, true, false, true]);
    assert_eq!(served.member_shards(2), None, "slashed bond");
    assert_eq!(served.member_shards(bonds.len()), None, "unknown bond");

    let mut sigma = 0u64;
    for bond in (0..bonds.len()).filter(|&b| member[b]) {
        let view = view_of(&inputs, &served.r_market_by_shard, bond);
        let work = persona_served_work(&PersonaServedInputs {
            close_block_height: BlockHeight::from_raw(CLOSE),
            settlement_epoch_blocks: blocks(),
            age_weight_milli: ARCHIVAL_REWARD_AGE_WEIGHT_MILLI,
            shards: &view,
        });
        let indices: Vec<usize> = pairs
            .iter()
            .filter(|p| p.bond_idx == bond)
            .map(|p| p.shard_idx)
            .collect();
        let expected_terms: Vec<u64> = indices
            .iter()
            .map(|&idx| shard_contribution_micro(&inputs, &served.r_market_by_shard, idx))
            .collect();
        assert_eq!(work.shard_micro, expected_terms, "bond {bond}'s terms");
        assert_eq!(work.work_micro, expected_terms.iter().sum::<u64>());
        assert_eq!(work.work_milli, work_milli_from_micro(work.work_micro));
        sigma += work.work_milli;
    }
    let pass = epoch_close_compute(&inputs).expect("a well-formed gather");
    assert_eq!(
        sigma, pass.sigma_work_milli,
        "the members' work is Σwork(E)"
    );
}

/// The floor to milli-units runs once, over the sum: a persona whose
/// shards each leave a remainder is not short-changed per shard. Red
/// edit: floor each term and sum the floors.
#[test]
fn the_work_floors_once_over_the_summed_terms() {
    let shards: Vec<PersonaShard> = (0..8u64)
        .map(|k| PersonaShard {
            shard: ShardId::from_raw(k),
            r_market: RMarket::from_raw(3),
            close: ShardClose::ClosedAt(BlockHeight::from_raw(7_000 + k * 1_111)),
        })
        .collect();
    let work = persona_served_work(&PersonaServedInputs {
        close_block_height: BlockHeight::from_raw(CLOSE),
        settlement_epoch_blocks: blocks(),
        age_weight_milli: ARCHIVAL_REWARD_AGE_WEIGHT_MILLI,
        shards: &shards,
    });
    let sum: u64 = work.shard_micro.iter().sum();
    assert_eq!(work.work_micro, sum);
    assert_eq!(work.work_milli, work_milli_from_micro(sum));
    let floored_per_shard: u64 = work
        .shard_micro
        .iter()
        .map(|&m| work_milli_from_micro(m))
        .sum();
    assert!(
        floored_per_shard < work.work_milli,
        "the fixture leaves remainders a per-shard floor would drop \
         ({floored_per_shard} vs {})",
        work.work_milli
    );
}

/// A persona Served on nothing has no work; the function does not invent
/// a term.
#[test]
fn no_shards_is_no_work() {
    let work = persona_served_work(&PersonaServedInputs {
        close_block_height: BlockHeight::from_raw(CLOSE),
        settlement_epoch_blocks: blocks(),
        age_weight_milli: ARCHIVAL_REWARD_AGE_WEIGHT_MILLI,
        shards: &[],
    });
    assert_eq!(work.shard_micro, Vec::<u64>::new());
    assert_eq!((work.work_micro, work.work_milli), (0, 0));
}

/// Exhaust all credit graphs for three personas and three shards under two eligibility patterns.
#[test]
fn all_small_credit_graphs_conserve_work_and_budget() {
    const BONDS: usize = 3;
    const SHARDS: usize = 3;
    let shard_rows = the_gather_shards();
    for failures in [&[][..], SLASHED.as_slice()] {
        let bonds = [
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: failures,
            },
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
        ];
        for graph in 0..(1 << (BONDS * SHARDS)) {
            let pairs: Vec<_> = (0..(BONDS * SHARDS))
                .filter(|bit| graph & (1 << bit) != 0)
                .map(|bit| pair(bit / SHARDS, bit % SHARDS))
                .collect();
            let inputs = gather(&bonds, &shard_rows[..SHARDS], &pairs);
            let pass = epoch_close_compute(&inputs).unwrap();
            let eligible = |bond| bond != 1 || failures.is_empty();
            let counts: Vec<_> = (0..SHARDS)
                .map(|shard| {
                    pairs
                        .iter()
                        .filter(|pair| pair.shard_idx == shard && eligible(pair.bond_idx))
                        .count() as u64
                })
                .collect();
            assert_eq!(pass.r_market_by_shard, counts);
            let mut total = 0;
            let mut paid = 0;
            const BUDGET: u64 = 1_000_003;
            for bond in (0..BONDS).filter(|bond| eligible(*bond)) {
                let view = view_of(&inputs, &counts, bond);
                let work = persona_served_work(&inputs.work_inputs(&view)).work_milli;
                total += work;
                paid += crate::reward_share_floor(BUDGET, work, pass.sigma_work_milli);
            }
            assert_eq!(total, pass.sigma_work_milli);
            assert!(paid <= BUDGET);
        }
    }
}
