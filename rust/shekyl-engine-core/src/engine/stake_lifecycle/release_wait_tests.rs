// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A release round that finds the exit not ready answers with what it read
//! and why, and `step` schedules the persona's next release round from it
//! (Rick, 2027-01-01: release has no readiness fact on the tick). Claims
//! first still gates every round.

use shekyl_archival_retention::{archival_params, last_passes_recorded_from, SettlementSchedule};
use shekyl_types::{BlockHeight, GlobalOutputIndex};

use super::event::{HeldCause, ProofResult, ReleaseWait, RoundId, WorldEvent};
use super::tests::{
    answer_save, claim_round, claim_tick, epoch_after, loaded, persona, read_no_claim,
    release_started, release_tick, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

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

/// A sent claim is not a reading of the persona's claims. A stopped
/// persona whose claim was sealed and has landed, so that the claim holds
/// no coin, starts no release: the tick after the landing reads its claims
/// again with a new claim round, and only a `NoneOwed` reading of the epoch
/// the release would connect in lets the next tick release.
///
/// Red edit: count a stopped persona's landed claim as the epoch's reading
/// (in the `Settled` arm of `records::sealed_record`, for `Kind::Claim` and
/// `Stage::Stopped`, set the persona's `claims_read` to the epoch of the
/// block after `state.wallet.tip`), and the tick after the landing starts
/// the release.
#[test]
fn a_landed_claim_leaves_the_release_waiting_for_a_reading_of_its_epoch() {
    let tip = 40_000;
    let mut lifecycle = loaded(true);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(tip, &[7]))));
    let (round, reserved) = claim_round(&effects).expect("an unread persona reads its claims");
    let sealed = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![5; 3],
            reference_height: BlockHeight::from_raw(tip - 10),
            spent: reserved,
        },
        reading: None,
    });
    answer_save(&mut lifecycle, &sealed, true);

    // The claim spent coin 7 and the persona now holds coin 8: the claim
    // has landed. Its record leaves in a save, and the tick's later stages
    // run once that save is answered.
    let landed = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(tip + 1, &[8]))));
    assert!(
        !lifecycle
            .state
            .records
            .contains_key(&(SLOT, state::Kind::Claim)),
        "the landed claim holds no coin"
    );
    let after = answer_save(&mut lifecycle, &landed, true);
    assert!(!release_started(&after), "a sent claim is no reading");
    let (round, reserved) = claim_round(&after).expect("the claims are read again");
    assert_eq!(reserved, vec![GlobalOutputIndex::from_raw(8)]);

    assert!(lifecycle
        .handle(WorldEvent::Proved {
            round,
            result: ProofResult::NoneOwed {
                read_in: epoch_after(tip + 1),
            },
            reading: None,
        })
        .is_empty());
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(tip + 2, &[8]))));
    assert!(release_started(&effects), "a reading of its epoch releases");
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

/// The tick that first shows a persona's release still starts one claim
/// round for it: the claims stage runs before the releases stage, and the
/// persona holds a coin of its own with no reading of the epoch. That round
/// ends with no record and no alarm (Rick, 2027-01-02): it reads nothing
/// owed, no record stays, and its answer asks for nothing, neither a save
/// nor an alarm. The persona is exited. (The round's side, a released
/// persona's claim read as nothing owed with no fault, is in
/// `claim_orchestrator_tests.rs`.)
///
/// Red edit: keep the claim's record in the `NoneOwed` arm of
/// `records::proved` (leave out its `state.records.remove`), and a record
/// stays after the round.
#[test]
fn the_claim_round_on_the_tick_of_a_release_ends_with_no_record_and_no_alarm() {
    let tip = 40_000;
    let mut lifecycle = loaded(true);
    let mut tick = release_tick(tip);
    tick.scan = scanned_through(tip - 1)
        .own_coin(7, SLOT, 1)
        .released(persona(3))
        .evidence();
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
    let (round, _) = claim_round(&effects).expect("the tick that shows the release reads claims");
    for effect in &effects {
        assert!(
            !matches!(
                effect,
                Effect::Defect { .. } | Effect::HoldRaised | Effect::BeyondFinality { .. }
            ),
            "no alarm on the tick: {effect:?}"
        );
    }
    let answered = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::NoneOwed {
            read_in: epoch_after(tip),
        },
        reading: None,
    });
    assert!(
        answered.is_empty(),
        "the round's end asks for nothing: {answered:?}"
    );
    assert!(
        !lifecycle
            .state
            .records
            .contains_key(&(SLOT, state::Kind::Claim)),
        "no claim record stays"
    );
    assert_eq!(lifecycle.state.personas[&SLOT].stage, state::Stage::Exited);
}
