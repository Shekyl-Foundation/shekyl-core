// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The hosted owner's claim rounds and the operator's two claim alarms
//! (`owner_claims.rs`): when the claims row is raised and what it names,
//! and which epochs the expired-rewards row records. Each test hosts an
//! owner with one bonded persona in a stake engine, over a world whose
//! claim rounds answer what the test sends, gives it the persona scan's
//! ticks, and reads the alarms and what the world was asked.

#![cfg(test)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use shekyl_operator_alarm::{AlarmCondition, Arming, OperatorAlarm, RaisedAlarm};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot};

use super::owner_test_world::{host, Asked, TestSources, TestWorld};
use super::test_fixtures::spawn_over;
use super::{StakeEngineHandle, CLAIM_FAULT_ALARM_THRESHOLD};
use crate::engine::owner_world::claim::{ClaimRound, EpochsRead};
use crate::engine::owner_world::OwnerWorld;
use crate::engine::pscan::end_date::test_scan::{scanned_through, SavedScan};
use crate::engine::stake_lifecycle::{ProofResult, Tick};

/// The slot of the one persona here.
const SLOT: PSlot = PSlot::from_raw(3);

/// The persona's own coins: what its claim rounds reserve.
const COINS: [u64; 2] = [7, 8];

// The threshold's stated bounds: one fault is routine, and an operator
// blind to more than ten has been blind too long. Below two there is no
// fault under the threshold for the tests here to send.
const _: () = assert!(
    CLAIM_FAULT_ALARM_THRESHOLD >= 2,
    "one faulted claim round does not raise the claims row"
);
const _: () = assert!(
    CLAIM_FAULT_ALARM_THRESHOLD <= 10,
    "the claims row is raised within ten faulted rounds"
);

/// How many epochs back a claim reaches.
fn claim_window() -> u64 {
    shekyl_archival_retention::archival_params().max_claim_age_w
}

/// Whether the claim window has dropped `epoch` on a chain in `settled`.
fn dropped(epoch: u64, settled: u64) -> bool {
    shekyl_archival_retention::epoch_is_claim_expired(
        epoch,
        settled,
        shekyl_archival_retention::archival_params(),
    )
}

/// The epoch of the next block on a chain of `tip` blocks.
fn epoch_at(tip: u64) -> u64 {
    shekyl_archival_retention::connecting_epoch(ChainCount::from_raw(tip)).to_raw()
}

/// The first chain count whose next block is in settlement epoch `epoch`.
fn tip_in(epoch: u64) -> u64 {
    let tip = epoch * shekyl_archival_retention::effective_settlement_epoch_blocks();
    assert_eq!(epoch_at(tip), epoch);
    assert_eq!(epoch_at(tip - 1), epoch - 1);
    tip
}

/// The saved scan at `tip`: it holds the persona's bond and its two coins.
fn holding(tip: u64, persona: PCanonicalId) -> SavedScan {
    scanned_through(tip - 1)
        .own_coins(&COINS, SLOT)
        .confirmed(persona)
}

/// The scan's tick at `tip` over [`holding`].
fn tick_at(tip: u64, persona: PCanonicalId) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: holding(tip, persona).evidence(),
        ..Tick::default()
    }
}

/// The scan's tick at `tip` once it has matched the persona's release.
fn released_at(tip: u64, persona: PCanonicalId) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: holding(tip, persona).released(persona).evidence(),
        ..Tick::default()
    }
}

/// A claim round that read the chain in `read_in` and found nothing owed:
/// it holds `held`, each epoch with its reward, below the claim's own fee.
fn nothing_owed(read_in: u64, held: &[(u64, u64)]) -> ClaimRound {
    ClaimRound {
        result: ProofResult::NoneOwed { read_in },
        fault: None,
        reading: None,
        epochs: Some(if held.is_empty() {
            EpochsRead::Nothing
        } else {
            EpochsRead::Held(held.to_vec())
        }),
    }
}

/// A claim round that failed at a fault, and read nothing.
fn faulted() -> ClaimRound {
    ClaimRound::failed("the node did not answer")
}

/// An owner hosted with the persona at [`SLOT`] bonded (`stopped`: and
/// stopped by the user), holding its two coins, at the first tip of
/// `epoch`. The load's tick starts the persona's first claim round.
async fn hosted(
    world: &Arc<TestWorld>,
    epoch: u64,
    stopped: bool,
) -> (StakeEngineHandle, PCanonicalId) {
    let stake = spawn_over(&[3], &[3]);
    let persona = stake
        .persona_canonical_id(SLOT)
        .await
        .expect("the persona is held");
    let sources = TestSources {
        bonded: vec![SLOT],
        stopped: if stopped {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        held: BTreeMap::from([(SLOT, persona)]),
        snapshot: tick_at(tip_in(epoch), persona),
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(world)).await;
    (stake, persona)
}

/// Wait (a minute at most) until `done`, giving the owner `tick` before
/// each further look, as the persona scan's feed gives it one each sweep.
async fn until(stake: &StakeEngineHandle, tick: &Tick, what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if done() {
                return;
            }
            assert!(
                stake.owner_tick(Box::new(tick.clone())).await,
                "the hosted owner takes the tick"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("within a minute: {what}"));
}

/// Wait (a minute at most) until what the world was asked reads `done`,
/// with no further tick.
async fn until_asked(world: &TestWorld, what: &str, done: impl Fn(&Asked) -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            if done(&world.asked.lock().expect("the test world's record")) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("within a minute: {what}"));
}

/// How many claim rounds the world was asked for. A persona has one claim
/// round at a time, so with `n` asked the owner has taken the answers of
/// the `n - 1` before.
fn rounds_asked(world: &TestWorld) -> usize {
    world
        .asked
        .lock()
        .expect("the test world's record")
        .claim_rounds
        .len()
}

/// The claims row's live alarm.
fn claims_row(world: &TestWorld) -> Option<OperatorAlarm> {
    world
        .alarms()
        .board()
        .condition(AlarmCondition::EpochClaim)
        .live()
        .map(RaisedAlarm::alarm)
}

/// The expired-rewards row's alarm: the last epoch recorded, and the
/// session's total.
fn forfeited(world: &TestWorld) -> Option<(u64, u64)> {
    match world
        .alarms()
        .board()
        .condition(AlarmCondition::ClaimForfeiture)
        .live()
        .map(RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::ClaimForfeited {
            epoch,
            forfeited_atomic,
        }) => Some((epoch, forfeited_atomic)),
        Some(other) => panic!("not a forfeit: {other:?}"),
        None => None,
    }
}

/// Whether a round that read the chain has checked the expired-rewards
/// row.
fn forfeits_checked(world: &TestWorld) -> bool {
    world
        .alarms()
        .board()
        .condition(AlarmCondition::ClaimForfeiture)
        .arming()
        == Arming::Armed
}

/// The faulted rounds one short of the threshold, as a count of rounds.
fn below_the_threshold() -> usize {
    usize::try_from(CLAIM_FAULT_ALARM_THRESHOLD - 1).expect("a small count")
}

/// One faulted claim round is routine: the claims row stays quiet until a
/// persona's rounds have faulted [`CLAIM_FAULT_ALARM_THRESHOLD`] times in
/// a row. The fault at the threshold raises it, and the alarm names the
/// epoch the chain is in and one epoch outstanding: how many are owed is
/// not known while the rounds fault, so no more than one is claimed.
///
/// Red edit: raise at the first fault (insert the persona in `behind`
/// whatever its count in `ClaimAlarms::round`), and the row is raised
/// below the threshold.
#[tokio::test(flavor = "multi_thread")]
async fn the_claims_row_is_quiet_below_the_threshold_and_names_what_is_behind() {
    let epoch = claim_window() + 10;
    let below = below_the_threshold();
    let (world, rounds) = TestWorld::claiming();
    for _ in 0..below {
        rounds.send(faulted()).expect("the world takes the round");
    }
    let (stake, persona) = hosted(&world, epoch, false).await;
    let tick = tick_at(tip_in(epoch), persona);

    until(
        &stake,
        &tick,
        "the round after the faults is asked, so the owner counted them",
        || rounds_asked(&world) == below + 1,
    )
    .await;
    assert_eq!(
        claims_row(&world),
        None,
        "below the threshold the claims row is quiet"
    );

    rounds.send(faulted()).expect("the world takes the round");
    until(
        &stake,
        &tick,
        "the fault at the threshold raises the claims row",
        || claims_row(&world).is_some(),
    )
    .await;
    assert_eq!(
        claims_row(&world),
        Some(OperatorAlarm::EpochUnclaimed {
            oldest_epoch: epoch,
            outstanding_epochs: 1,
        })
    );
}

/// The claims row counts a persona's faulted rounds in a row. A round that
/// read the chain ends the run: the faults before it count toward nothing,
/// so as many again leave the row quiet, and only the fault that brings
/// the new run to the threshold raises it.
///
/// Red edit: keep the count through a reading (drop
/// `self.faults.remove(&slot)` from `ClaimAlarms::round`), and the first
/// fault after the reading raises the row.
#[tokio::test(flavor = "multi_thread")]
async fn a_round_that_read_the_chain_starts_the_count_of_faults_again() {
    let epoch = claim_window() + 10;
    let below = below_the_threshold();
    let (world, rounds) = TestWorld::claiming();
    let send = |round| rounds.send(round).expect("the world takes the round");
    for _ in 0..below {
        send(faulted());
    }
    let (stake, persona) = hosted(&world, epoch, false).await;
    let tick = tick_at(tip_in(epoch), persona);
    until(&stake, &tick, "the first run of faults is counted", || {
        rounds_asked(&world) == below + 1
    })
    .await;

    // The round that waits reads the chain. The persona is then read in
    // this epoch, and its next round starts in the next.
    send(nothing_owed(epoch, &[]));
    let tick = tick_at(tip_in(epoch + 1), persona);
    until(&stake, &tick, "the reading is taken", || {
        rounds_asked(&world) == below + 2
    })
    .await;
    for _ in 0..below {
        send(faulted());
    }
    until(&stake, &tick, "the second run of faults is counted", || {
        rounds_asked(&world) == 2 * below + 2
    })
    .await;
    assert_eq!(
        claims_row(&world),
        None,
        "the faults before the reading do not count with those after it"
    );

    send(faulted());
    until(
        &stake,
        &tick,
        "the new run raises the row at the threshold",
        || claims_row(&world).is_some(),
    )
    .await;
}

/// A released persona gets no more claim rounds, so each tick reads what
/// it held against the claim window. Only an epoch the window has dropped
/// is recorded as expired. One still inside the window is kept, and the
/// tick of the epoch that drops it records it, at the reward it was held
/// at.
///
/// Red edit: record every epoch a departed persona held (drop the
/// `claim_expired` test from `ClaimAlarms::tick`), and both epochs are
/// recorded by the first tick after the release.
#[tokio::test(flavor = "multi_thread")]
async fn a_released_persona_keeps_what_it_held_inside_the_claim_window() {
    let read_in = claim_window() + 10;
    let (older, newer) = (read_in - 2, read_in - 1);
    // The first epoch in which `older` is past the window; `newer` is past
    // it one epoch later.
    let older_gone = older + claim_window() + 1;
    assert!(dropped(older, older_gone) && !dropped(newer, older_gone));
    assert!(dropped(newer, older_gone + 1));

    let (world, rounds) = TestWorld::claiming();
    rounds
        .send(nothing_owed(read_in, &[(older, 40), (newer, 2)]))
        .expect("the world takes the round");
    let (stake, persona) = hosted(&world, read_in, true).await;
    let tick = tick_at(tip_in(read_in), persona);
    until(&stake, &tick, "the stopped persona's round is read", || {
        forfeits_checked(&world)
    })
    .await;
    assert_eq!(forfeited(&world), None, "both epochs are in the window");

    // The scan matched the persona's release. No claim round answers
    // again: the ticks are what read the window.
    let released = released_at(tip_in(older_gone), persona);
    until(&stake, &released, "the older epoch is recorded", || {
        forfeited(&world).is_some()
    })
    .await;
    assert_eq!(
        forfeited(&world),
        Some((older, 40)),
        "the newer epoch is still in the window, and is kept"
    );

    let released = released_at(tip_in(older_gone + 1), persona);
    until(&stake, &released, "the newer epoch is recorded", || {
        forfeited(&world).is_some_and(|(epoch, _)| epoch == newer)
    })
    .await;
    assert_eq!(forfeited(&world), Some((newer, 42)), "the session's total");
}

/// A round that read the chain records only what the claim window has
/// dropped. An epoch the persona held that its next round neither claims
/// nor holds, and that the window still holds, is let go with no record: a
/// later round derives it again. The total the alarm shows is of the
/// epochs that expired while held, and of no other.
///
/// Red edit: drop the `claim_expired` test from `ClaimAlarms::sweep`, and
/// the epoch the round no longer holds is recorded while it can still be
/// claimed.
#[tokio::test(flavor = "multi_thread")]
async fn an_epoch_a_round_no_longer_holds_is_not_recorded_inside_the_window() {
    let read_in = claim_window() + 10;
    let (old, recent) = (read_in - 3, read_in - 1);
    // The first epoch in which `old` is past the window. `recent` is
    // inside it there, and in every epoch a round here is read in.
    let old_gone = old + claim_window() + 1;
    assert!(old_gone > read_in + 1);
    assert!(dropped(old, old_gone) && !dropped(old, read_in + 1));
    assert!(!dropped(recent, old_gone));

    let (world, rounds) = TestWorld::claiming();
    let send = |round| rounds.send(round).expect("the world takes the round");
    send(nothing_owed(read_in, &[(old, 2), (recent, 40)]));
    let (stake, persona) = hosted(&world, read_in, false).await;
    let tick = tick_at(tip_in(read_in), persona);
    until(&stake, &tick, "the first round is read", || {
        forfeits_checked(&world)
    })
    .await;

    // The next epoch's round no longer holds `recent`.
    send(nothing_owed(read_in + 1, &[(old, 2)]));
    let tick = tick_at(tip_in(read_in + 1), persona);
    until(&stake, &tick, "the next epoch's round is asked", || {
        rounds_asked(&world) == 2
    })
    .await;

    // The round of the epoch that drops `old` holds nothing: `old` expired
    // while held.
    send(nothing_owed(old_gone, &[]));
    let tick = tick_at(tip_in(old_gone), persona);
    until(&stake, &tick, "the expired epoch is recorded", || {
        forfeited(&world).is_some_and(|(epoch, _)| epoch == old)
    })
    .await;
    assert_eq!(
        forfeited(&world),
        Some((old, 2)),
        "the total holds the expired epoch's reward alone"
    );
}

/// An epoch the persona held that its round now claims was not let expire,
/// whatever the window says by the time the round answers. The round here
/// starts in the last epoch that can claim what the persona held, and the
/// chain moves into the next while it runs. Its claim is sealed and sent,
/// and nothing is recorded as expired.
///
/// Red edit: drop `claimed.contains(&epoch)` from `ClaimAlarms::sweep`,
/// and the epoch the claim carries is recorded as expired.
#[tokio::test(flavor = "multi_thread")]
async fn an_epoch_the_round_claimed_is_not_recorded() {
    let read_in = claim_window() + 10;
    let held = read_in - 1;
    // The first epoch in which `held` is past the window.
    let gone = held + claim_window() + 1;
    assert!(dropped(held, gone) && !dropped(held, gone - 1));
    // The last chain count of the epoch before: the claim is built there.
    let last = tip_in(gone) - 1;
    assert_eq!(epoch_at(last), gone - 1);

    let (world, rounds) = TestWorld::claiming();
    rounds
        .send(nothing_owed(read_in, &[(held, 2)]))
        .expect("the world takes the round");
    let (stake, persona) = hosted(&world, read_in, false).await;
    let tick = tick_at(tip_in(read_in), persona);
    until(&stake, &tick, "the first round is read", || {
        forfeits_checked(&world)
    })
    .await;

    let tick = tick_at(last, persona);
    until(&stake, &tick, "the round that claims is asked", || {
        rounds_asked(&world) == 2
    })
    .await;
    // The chain moves into the next epoch before the round answers.
    assert!(
        stake
            .owner_tick(Box::new(tick_at(tip_in(gone), persona)))
            .await,
        "the hosted owner takes the tick"
    );
    let claim = vec![5; 3];
    rounds
        .send(ClaimRound {
            result: ProofResult::Signed {
                tx_bytes: claim.clone(),
                reference_height: BlockHeight::from_raw(last - 10),
                spent: vec![GlobalOutputIndex::from_raw(COINS[0])],
            },
            fault: None,
            reading: None,
            epochs: Some(EpochsRead::Claimed(vec![held])),
        })
        .expect("the world takes the round");
    until_asked(&world, "the claim is sealed and sent", |asked| {
        !asked.submits.is_empty()
    })
    .await;
    assert_eq!(
        world.asked.lock().expect("the test world's record").submits,
        [(persona, claim)]
    );
    assert_eq!(
        forfeited(&world),
        None,
        "the epoch the round claimed is not recorded as expired"
    );
    assert!(forfeits_checked(&world));
    assert_eq!(claims_row(&world), None);
}
