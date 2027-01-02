// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A release round that finds the exit not ready answers with what it read
//! and why, and `step` schedules the persona's next release round from it
//! (Rick, 2027-01-01: release has no readiness fact on the tick). Claims
//! first still gates every round.

use shekyl_archival_retention::{archival_params, last_passes_recorded_from, SettlementSchedule};
use shekyl_types::BlockHeight;

use super::event::{HeldCause, ProofResult, ReleaseWait, RoundId, WorldEvent};
use super::tests::{epoch_after, loaded, read_no_claim, release_started, release_tick};
use super::*;

/// The release round a tick started.
fn release_round(effects: &[Effect]) -> Option<RoundId> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what:
                RoundKind::Record {
                    kind: state::Kind::Release,
                    ..
                },
            ..
        } => Some(*round),
        _ => None,
    })
}

/// A stopped persona whose claims are read at `tip` and whose release
/// round, started on the next tick at `tip`, answers not ready for `wait`.
pub(super) fn not_ready_at(tip: u64, wait: ReleaseWait) -> Lifecycle {
    let mut lifecycle = loaded(true);
    read_no_claim(&mut lifecycle, release_tick(tip), epoch_after(tip));
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(release_tick(tip))));
    let round = release_round(&effects).expect("the release round starts");
    assert!(lifecycle
        .handle(WorldEvent::Proved {
            round,
            result: ProofResult::NotReady(wait),
            reading: None,
        })
        .is_empty());
    lifecycle
}

/// Whether a tick at `tip` starts a release round.
pub(super) fn starts_at(lifecycle: &mut Lifecycle, tip: u64) -> bool {
    release_started(&lifecycle.handle(WorldEvent::Tick(Box::new(release_tick(tip)))))
}

/// The first tip whose reading is in the epoch after `tip`'s.
pub(super) fn next_epoch_tip(tip: u64) -> u64 {
    let epoch = epoch_after(tip);
    (tip..)
        .find(|t| epoch_after(*t) != epoch)
        .expect("a later epoch")
}

/// No release round starts before the epoch the cooldown the last answer
/// named ends in; the first tick of that epoch reads the claims again and
/// then releases.
///
/// Red edit: answer `true` for `ReleaseWait::Cooldown` in
/// `rules::release_wait_over`, and the round starts again in the epoch the
/// answer said was too early.
#[test]
fn no_release_round_starts_before_the_epoch_its_cooldown_ends() {
    let tip = 40_000;
    let epoch = epoch_after(tip);
    // The cooldown ends in the next epoch.
    let last_served = (epoch + 1)
        .checked_sub(archival_params().release_cooldown_epochs)
        .expect("the test's epoch is past one cooldown");
    let mut lifecycle = not_ready_at(
        tip,
        ReleaseWait::Cooldown {
            last_served: Some(last_served),
        },
    );
    let next = next_epoch_tip(tip);
    assert!(!starts_at(&mut lifecycle, tip + 1), "the same epoch");
    assert!(!starts_at(&mut lifecycle, next - 1), "its last tip");
    read_no_claim(&mut lifecycle, release_tick(next), epoch + 1);
    assert!(
        starts_at(&mut lifecycle, next),
        "the epoch the cooldown ends in"
    );
}

/// No release round starts before the block by which every pass the
/// persona signed before it stopped is recorded.
///
/// Red edit: answer `true` for `ReleaseWait::LastPasses` in
/// `rules::release_wait_over`, and the round starts again at once.
#[test]
fn no_release_round_starts_before_its_last_passes_are_recorded() {
    let start = next_epoch_tip(40_000) + 10;
    let served_until = BlockHeight::from_raw(start - 1);
    let recorded = last_passes_recorded_from(served_until, SettlementSchedule::effective())
        .expect("the reach fits")
        .to_raw();
    // A tick's tip is a count: the block at `recorded` is in the chain from
    // the count one above it.
    let from = recorded + 1;
    assert_eq!(
        epoch_after(start),
        epoch_after(from),
        "the wait ends inside one epoch, so claims first does not read again"
    );
    let mut lifecycle = not_ready_at(start, ReleaseWait::LastPasses { served_until });
    assert!(!starts_at(&mut lifecycle, from - 1), "one block short");
    assert!(starts_at(&mut lifecycle, from), "every pass recorded");
}

/// A cause no block lifts holds the release until a fresh reading of the
/// record: the next claim round's. Proposed to Rick, not ruled. An
/// unrecorded serving end is held for its record instead
/// (`serving_end_tests.rs`).
///
/// Red edit: answer `true` for `ReleaseWait::Held` in
/// `rules::release_wait_over`, and the round starts again on the next tick.
#[test]
fn a_held_release_waits_for_a_fresh_reading() {
    let tip = 40_000;
    let mut lifecycle = not_ready_at(tip, ReleaseWait::Held(HeldCause::IntervalLogFull));
    let next = next_epoch_tip(tip);
    assert!(!starts_at(&mut lifecycle, tip + 1), "held");
    assert!(!starts_at(&mut lifecycle, next - 1), "held all epoch");
    read_fresh(&mut lifecycle, next);
    assert!(starts_at(&mut lifecycle, next), "a fresh reading lifts it");
}

/// The claim round the tick at `next`, the first of its epoch, starts reads
/// the persona's record: a fresh, non-zero reading.
pub(super) fn read_fresh(lifecycle: &mut Lifecycle, next: u64) {
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(release_tick(next))));
    let round = effects
        .iter()
        .find_map(|e| match e {
            Effect::StartRound {
                round,
                what:
                    RoundKind::Record {
                        kind: state::Kind::Claim,
                        ..
                    },
                ..
            } => Some(*round),
            _ => None,
        })
        .expect("the claim round");
    let reading = super::super::emission_source::BondReading {
        anchor: super::super::daemon::synced_chain_facts::ChainAnchor {
            height: BlockHeight::from_raw(next - 1),
            hash: shekyl_types::BlockHash::from_bytes([1; 32]),
        },
        bonded_total_atomic: 1,
        last_served: super::super::emission_source::ServeAnchor::OutsideWindow,
        settled_epoch: epoch_after(next),
        interval_count: 0,
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([9; 32]),
    };
    lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::NoneOwed {
            read_in: epoch_after(next),
        },
        reading: Some(reading),
    });
}
