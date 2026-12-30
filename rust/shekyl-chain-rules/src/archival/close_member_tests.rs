// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The slash pass's member rows (`CLAIM_VERIFY_PERSONA_VIEW.md` CVP-D2):
//! [`fold_epoch`] keeps each persona its own membership verdict counted into
//! `R_market`, with its credit pairs as the count, and refuses a count no
//! holdings can name.

use super::{fold_epoch, EpochService};
use crate::fault::{Corrupt, SettlementCheck};
use shekyl_archival_retention::{EpochClock, SettlementSchedule, ShardClose, ValidArchivalParams};
use shekyl_economics::ClosedShardCount;
use shekyl_types::{archival::MAX_HOLDINGS_SHARDS, PCanonicalId, SettlementEpoch, ShardId};

fn clock() -> EpochClock {
    EpochClock::new(
        SettlementEpoch::from_raw(5),
        SettlementSchedule::GENESIS,
        ValidArchivalParams::SHIPPED,
    )
    .unwrap()
}

#[test]
fn the_pass_keeps_each_member_with_its_served_rows_and_no_one_else() {
    let [a, b, c] = [3, 2, 1].map(|seed| PCanonicalId::from_bytes([seed; 32]));
    let [s, t, u] = [0, 1, 2].map(ShardId::from_raw);
    let mut service = EpochService::default();
    let joined = SettlementEpoch::ZERO;
    let epoch = clock().epoch();
    let disqualified = [shekyl_archival_retention::BadInterval {
        start_epoch: epoch.to_raw(),
        end_exclusive: u64::MAX,
    }];
    service.record(epoch, a, joined, &[], [s, t].into());
    service.record(epoch, b, joined, &disqualified, [s, u].into());
    service.record(epoch, c, joined, &[], [s].into());
    let mut reads = Vec::new();
    let gather = fold_epoch::<()>(clock(), service, ClosedShardCount::ZERO, |shard| {
        reads.push(shard);
        Ok(ShardClose::Open)
    })
    .unwrap();
    assert_eq!(
        gather
            .members()
            .iter()
            .map(|(id, count)| (*id, count.get()))
            .collect::<Vec<_>>(),
        [(c, 1), (a, 2)]
    );
    assert_eq!(reads, [s, t], "one close read per priced shard");
    assert_eq!(
        gather
            .r_market()
            .iter()
            .map(|(id, price)| (*id, price.to_raw()))
            .collect::<Vec<_>>(),
        [(s, 2), (t, 1), (u, 0)]
    );
    assert_eq!(
        gather.sigma_work().to_raw(),
        2_000,
        "both half shares and one sole share"
    );
}

#[test]
fn a_member_served_past_the_holdings_maximum_halts_the_pass() {
    let over = MAX_HOLDINGS_SHARDS as u64 + 1;
    let persona = PCanonicalId::from_bytes([0x11; 32]);
    let mut service = EpochService::default();
    service.record(
        clock().epoch(),
        persona,
        SettlementEpoch::ZERO,
        &[],
        (0..over).map(ShardId::from_raw).collect(),
    );
    assert_eq!(
        fold_epoch::<()>(clock(), service, ClosedShardCount::ZERO, |_| panic!(
            "before reads"
        )),
        Err(crate::ViewRead::Corrupt(Corrupt::SettlementIntegrity {
            epoch: clock().epoch(),
            check: SettlementCheck::ServedPastHoldings {
                persona,
                served: over
            }
        }))
    );
}

/// The same historical record covers two different postures: a slash taking
/// effect in the next epoch cannot erase the member from the epoch it served.
#[test]
fn a_later_slash_leaves_the_settled_epochs_membership_intact() {
    let clock = clock();
    let epoch = clock.epoch();
    let persona = PCanonicalId::from_bytes([0x42; 32]);
    let future_slash = [shekyl_archival_retention::BadInterval {
        start_epoch: epoch.to_raw() + 1,
        end_exclusive: u64::MAX,
    }];
    let shard = ShardId::from_raw(8);
    let mut service = EpochService::default();
    service.record(
        epoch,
        persona,
        SettlementEpoch::ZERO,
        &future_slash,
        [shard].into(),
    );
    let gather = fold_epoch::<()>(clock, service, ClosedShardCount::ZERO, |_| {
        Ok(ShardClose::Open)
    })
    .unwrap();
    assert_eq!(
        gather
            .members()
            .iter()
            .map(|(p, c)| (*p, c.get()))
            .collect::<Vec<_>>(),
        [(persona, 1)]
    );
}
