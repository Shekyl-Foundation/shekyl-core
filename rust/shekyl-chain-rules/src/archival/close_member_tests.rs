// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slash pass's member rows (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D2):
//! [`fold_epoch`] keeps each persona its own membership verdict counted into
//! `R_market`, with its credit pairs as the count, and refuses a count no
//! holdings can name.

use shekyl_archival_retention::{CreditPair, EpochCloseBond, SettlementSchedule, ShardClose};
use shekyl_types::archival::{BadInterval, SettlementEpochBlocks, MAX_HOLDINGS_SHARDS};
use shekyl_types::{PCanonicalId, SettlementEpoch};

use super::{fold_epoch, EpochSnapshot};
use crate::fault::{Corrupt, SettlementCheck};

const EPOCH: u64 = 5;

fn schedule() -> SettlementSchedule {
    SettlementSchedule::new(SettlementEpochBlocks::new(10).expect("non-zero"))
}

fn persona(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

fn open_shards(n: u64) -> Vec<shekyl_types::ShardId> {
    (0..n).map(shekyl_types::ShardId::from_raw).collect()
}

fn fold(
    snapshot: &EpochSnapshot<'_>,
) -> Result<super::EpochGather, crate::ViewRead<core::convert::Infallible>> {
    fold_epoch(
        schedule(),
        SettlementEpoch::from_raw(EPOCH),
        snapshot,
        shekyl_economics::ClosedShardCount::ZERO,
        |_| Ok(ShardClose::Open),
    )
}

/// Three personas with Served rows: `A` on two shards and `C` on one are
/// members; `B`, slashed for the epoch, is not, though its row is in the
/// gather. The rows are `A`'s two and `C`'s one, in persona order, and `B`
/// has none. Red edits: drop the membership filter (`B` gains a row), or
/// count every pair instead of the bond's own (`A` reads three).
#[test]
fn the_pass_keeps_each_member_with_its_served_rows_and_no_one_else() {
    let slashed = [BadInterval {
        start_epoch: EPOCH,
        end_exclusive: u64::MAX,
    }];
    let (a, b, c) = (persona(0xc0), persona(0xb0), persona(0xa0));
    let snapshot = EpochSnapshot {
        bonds: vec![
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &slashed,
            },
            EpochCloseBond {
                join_settlement_epoch: 0,
                bad_intervals: &[],
            },
        ],
        personas: vec![a, b, c],
        shards: open_shards(3),
        pairs: vec![
            CreditPair {
                bond_idx: 0,
                shard_idx: 0,
            },
            CreditPair {
                bond_idx: 0,
                shard_idx: 1,
            },
            CreditPair {
                bond_idx: 1,
                shard_idx: 1,
            },
            CreditPair {
                bond_idx: 2,
                shard_idx: 2,
            },
        ],
    };
    let gather = fold(&snapshot).expect("counts within the holdings maximum");
    let members: Vec<_> = gather
        .members()
        .iter()
        .map(|(member, served)| (*member, served.get()))
        .collect();
    assert_eq!(members, [(c, 1), (a, 2)], "members in persona order");
}

/// A member with more Served rows than a holdings descriptor names is the
/// rows changing under the pass: SI-25's `ServedPastHoldings`, never a
/// clamped row. Red edit: saturate the count at the maximum.
#[test]
fn a_member_served_past_the_holdings_maximum_halts_the_pass() {
    let over = u64::try_from(MAX_HOLDINGS_SHARDS).expect("fits") + 1;
    let member = persona(0x11);
    let snapshot = EpochSnapshot {
        bonds: vec![EpochCloseBond {
            join_settlement_epoch: 0,
            bad_intervals: &[],
        }],
        personas: vec![member],
        shards: open_shards(over),
        pairs: (0..over)
            .map(|shard| CreditPair {
                bond_idx: 0,
                shard_idx: usize::try_from(shard).expect("fits"),
            })
            .collect(),
    };
    assert_eq!(
        fold(&snapshot),
        Err(crate::ViewRead::Corrupt(Corrupt::SettlementIntegrity {
            epoch: SettlementEpoch::from_raw(EPOCH),
            check: SettlementCheck::ServedPastHoldings {
                persona: member,
                served: over,
            },
        }))
    );
}
