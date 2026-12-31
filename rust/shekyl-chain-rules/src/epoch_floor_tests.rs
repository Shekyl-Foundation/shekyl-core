// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The per-epoch floors against the readers they bound. Arithmetic over the
//! schedule and plain heights, no chain (rule 50, exemption 1): each test
//! sweeps every height of a short schedule and states the reader's own
//! expression beside the floor, so a `LAG` one off in either direction
//! fails here — one too high refuses a read the chain makes, one too low
//! keeps a row no block asks for.

use super::*;
use shekyl_archival_retention::{
    claim_window_floor, settlement_retention_floor, MAX_CLAIM_AGE_W, SLASH_GRACE_EPOCHS,
};
use shekyl_types::archival::SettlementEpochBlocks;

const SEB: u64 = 10;
/// Past the claim window by enough epochs that every floor is above zero.
const EPOCHS: u64 = MAX_CLAIM_AGE_W + 8;

fn schedule() -> SettlementSchedule {
    SettlementSchedule::new(SettlementEpochBlocks::new(SEB).expect("non-zero"))
}

fn heights() -> impl Iterator<Item = BlockHeight> {
    (1..EPOCHS * SEB).map(BlockHeight::from_raw)
}

fn kept<F: EpochFamily>(floor: EpochFloor<F>) -> u64 {
    floor.kept_from().map_or(0, SettlementEpoch::to_raw)
}

/// The claim window and the failure window's retention bound are the
/// claimable floor, at every height. Red edit: `LAG = W + 1` — a claim at
/// the window's floor is refused.
#[test]
fn the_claimable_floor_is_the_claim_window_and_the_failure_windows_bound() {
    let schedule = schedule();
    for h in heights() {
        let floor = EpochFloor::<Claimable>::under(h, schedule);
        let epoch = schedule.epoch_at_height(h.to_raw());
        assert_eq!(
            kept(floor),
            claim_window_floor(epoch, shekyl_archival_retention::archival_params()),
            "at {h:?}"
        );
        assert_eq!(
            kept(floor),
            settlement_retention_floor(schedule, h, shekyl_archival_retention::archival_params())
                .to_raw(),
            "at {h:?}"
        );
    }
}

/// The pass of `E` connects at `slash_deadline_height(E)` and reads `E`'s
/// settling rows: exactly the floor there. Red edit: `LAG = k − 1` — the
/// pass is refused its own epoch.
#[test]
fn the_settling_floor_is_the_epoch_its_pass_settles() {
    let schedule = schedule();
    for e in 1..EPOCHS - SLASH_GRACE_EPOCHS - 1 {
        let pass = BlockHeight::from_raw(schedule.slash_deadline_height(e));
        let floor = EpochFloor::<Settling>::under(pass, schedule);
        assert_eq!(kept(floor), e, "the pass of {e}");
    }
}

/// CEN-J15 reads `R_market` at the watermark as of the parent: the latest
/// epoch whose pass is at or below it. `R_market` is a claimable table
/// (CVP-D3), so that epoch must never be below the claimable floor, which
/// holds because `ArchivalParams::validate` requires `W > k`. Red edit:
/// shrink the claimable `LAG` to `k` — the first block of an epoch reads its
/// watermark one below the floor.
#[test]
fn the_join_price_reads_at_or_above_the_claimable_floor() {
    let schedule = schedule();
    let watermark = |parent: u64| {
        (0..EPOCHS)
            .take_while(|&e| schedule.slash_deadline_height(e) <= parent)
            .last()
    };
    let mut retiring = 0;
    for h in heights() {
        let Some(read) = watermark(h.to_raw() - 1) else {
            continue;
        };
        let floor = EpochFloor::<Claimable>::under(h, schedule);
        assert!(floor.retains(SettlementEpoch::from_raw(read)), "at {h:?}");
        if floor.kept_from().is_some() {
            retiring += 1;
        }
    }
    assert!(
        retiring > 0,
        "heights whose claimable floor retires were read"
    );
}

/// The batch of `B` retires below the floor of `(B − 1)·SEB + 1`, the
/// lowest height that can connect after it, and every height from there up
/// has a floor at or above it — so a block a reorg re-connects never asks
/// for a retired row. Red edit: retire at `under(boundary)` — the
/// re-connected first block of `B − 1` then reads below what was retired.
#[test]
fn every_height_that_can_follow_a_batch_reads_at_or_above_what_it_retired() {
    fn holds<F: EpochFamily>(schedule: SettlementSchedule) {
        for b in 2..EPOCHS {
            let retired = EpochFloor::<F>::at_boundary(BlockHeight::from_raw(b * SEB), schedule);
            let lowest = BlockHeight::from_raw((b - 1) * SEB + 1);
            assert_eq!(
                EpochFloor::<F>::under(lowest, schedule),
                retired,
                "{}: the lowest re-connectable height of {b}",
                core::any::type_name::<F>()
            );
            for h in (lowest.to_raw()..EPOCHS * SEB).map(BlockHeight::from_raw) {
                assert!(
                    kept(EpochFloor::<F>::under(h, schedule)) >= kept(retired),
                    "{}: {h:?} after the batch of {b}",
                    core::any::type_name::<F>()
                );
            }
        }
    }
    holds::<Claimable>(schedule());
    holds::<Settling>(schedule());
}

/// A chain younger than a family's reach retires nothing of it, and a
/// floor of nothing retains every epoch.
#[test]
fn a_young_chain_retires_nothing() {
    let schedule = schedule();
    let young = BlockHeight::from_raw(MAX_CLAIM_AGE_W * SEB);
    assert_eq!(
        EpochFloor::<Claimable>::under(young, schedule),
        EpochFloor::NONE
    );
    assert_eq!(
        EpochFloor::<Settling>::at_boundary(BlockHeight::from_raw(SEB), schedule),
        EpochFloor::NONE
    );
    assert!(EpochFloor::<Settling>::NONE.retains(SettlementEpoch::from_raw(0)));
}

/// The Release journal keeps rows strictly above `h_open` of the settling
/// family's oldest kept epoch. At the pass that settles `E` that open is
/// `E`'s, so the walk starts at the first retained height. Red edit: retire
/// at `h_open` itself — the pass's first journal row is gone.
#[test]
fn the_release_journal_starts_one_above_the_oldest_kept_open() {
    let schedule = schedule();
    for h in heights() {
        let settling = EpochFloor::<Settling>::under(h, schedule);
        let journal = ReleaseJournalFloor::of(settling, schedule);
        match settling.kept_from() {
            None => assert_eq!(journal.height(), None, "at {h:?}"),
            Some(epoch) => assert_eq!(
                journal.height().map(BlockHeight::to_raw),
                Some(schedule.open_height(epoch.to_raw()) + 1),
                "at {h:?}"
            ),
        }
    }
    let epoch = 3;
    let pass = BlockHeight::from_raw(schedule.slash_deadline_height(epoch));
    let at_the_pass =
        ReleaseJournalFloor::of(EpochFloor::<Settling>::under(pass, schedule), schedule);
    assert_eq!(
        at_the_pass.height().map(BlockHeight::to_raw),
        Some(schedule.open_height(epoch) + 1),
        "the pass of {epoch} reads from the first retained height"
    );
}

/// The draw rows retire below the undo floor. With a window the first
/// retained height is `(B − 1)·SEB + 1 − W₂`; with none it is
/// `(B − 1)·SEB`. While a boundary block is being validated the floor in
/// force is the previous boundary's. Red edit: retire at `h_open` of the
/// oldest kept epoch, or use the boundary's own prune while judging it.
#[test]
fn the_draw_rows_retire_below_the_undo_floor() {
    let windowless = schedule();
    assert_eq!(windowless.challenge_response_blocks(), None);
    assert_eq!(BlockDrawsFloor::retired_by(0, windowless).height(), None);
    assert_eq!(BlockDrawsFloor::retired_by(1, windowless).height(), None);
    assert_eq!(
        BlockDrawsFloor::retired_by(2, windowless)
            .height()
            .map(BlockHeight::to_raw),
        Some(SEB),
        "(B − 1)·SEB with no window"
    );
    // At the boundary of B = 2 the previous boundary's floor is still in force.
    assert_eq!(
        BlockDrawsFloor::in_force(BlockHeight::from_raw(2 * SEB), windowless).height(),
        None
    );
    assert_eq!(
        BlockDrawsFloor::in_force(BlockHeight::from_raw(2 * SEB + 1), windowless)
            .height()
            .map(BlockHeight::to_raw),
        Some(SEB)
    );

    let windowed = SettlementSchedule::new(SettlementEpochBlocks::new(40).expect("non-zero"));
    let w2 = windowed.challenge_response_blocks().expect("40 / 20").get();
    assert_eq!(w2, 2);
    let boundary = 2u64;
    let kept = BlockDrawsFloor::retired_by(boundary, windowed)
        .height()
        .map(BlockHeight::to_raw);
    let open = (boundary - 1) * 40;
    assert_eq!(kept, Some(open + 1 - w2));
    // The undo floor after boundary H = B·SEB is at least H − (SEB − 1).
    let undo_min = boundary * 40 - (40 - 1);
    assert!(kept.expect("a floor") < undo_min);
}
