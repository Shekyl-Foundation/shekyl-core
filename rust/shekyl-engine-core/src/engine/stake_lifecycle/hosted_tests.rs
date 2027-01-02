// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The owner hosted in a stake engine: what the stake engine delivers to
//! it, and what its carry does with the answers. Each test loads an owner
//! from sources and hosts it as the persona scan's feed does
//! ([`owner_test_world`](crate::engine::stake_engine::owner_test_world)).

use std::collections::{BTreeMap, BTreeSet};
use std::time::Duration;

use shekyl_engine_state::pending_post_block::{EntryGap, PlanWait};
use shekyl_engine_state::PendingPostBlock;
use shekyl_operator_alarm::{AlarmCondition, Arming, OperatorAlarm, RaisedAlarm};
use shekyl_types::{ChainCount, PSlot};

use super::tests::{
    claim_tick, empty, funded, persona, plan_scan, plan_tick, saved_record, DUE, SLOT,
};
use super::*;
use crate::engine::owner_world::claim::{ClaimRound, EpochsRead};
use crate::engine::owner_world::OwnerWorld;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_engine::owner_test_world::{host, serving_slot, TestSources, TestWorld};
use crate::engine::stake_engine::test_fixtures::spawn_over;
use crate::engine::stake_engine::{StakeEngineHandle, CLAIM_FAULT_ALARM_THRESHOLD};

/// The persona serving before [`SLOT`]'s plan comes due.
pub(super) const PREDECESSOR: PSlot = PSlot::from_raw(2);

/// The plan at [`SLOT`] as its funding's save wrote it, before its due.
pub(super) fn planned_block() -> PendingPostBlock {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    saved_record(&lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(140)))))
}

/// The entry gap and the wait of the plan the owner last wrote.
fn written_plan(stake: &StakeEngineHandle) -> (Option<EntryGap>, Option<PlanWait>) {
    let written = stake.written().expect("the owner wrote the plan");
    let plan = written
        .plans()
        .iter()
        .find(|plan| plan.p_slot == SLOT)
        .expect("the plan is written");
    (plan.entry_gap, plan.wait)
}

/// The entry gap of the plan the owner last wrote.
fn written_gap(stake: &StakeEngineHandle) -> Option<EntryGap> {
    written_plan(stake).0
}

/// Let the tasks the owner's carry spawned run: on this one-thread runtime
/// each is polled once it is its turn.
pub(super) async fn settle() {
    for _ in 0..16 {
        tokio::task::yield_now().await;
    }
}

/// Host an owner whose plan at [`SLOT`] is due while [`PREDECESSOR`]
/// serves, as the wallet is at open: the predecessor is bonded and serves
/// by the owner's state, and the lane holds no host yet. The load's tick
/// finds the plan due with another persona serving, and the plan waits for
/// the drop.
async fn awaiting_the_drop() -> StakeEngineHandle {
    let stake = spawn_over(&[2, 3], &[2]);
    let sources = TestSources {
        pending: Some(planned_block()),
        bonded: vec![PREDECESSOR],
        held: BTreeMap::from([(PREDECESSOR, persona(2)), (SLOT, persona(3))]),
        snapshot: Tick {
            scan: plan_scan(DUE).confirmed(persona(2)).evidence(),
            ..plan_tick(DUE)
        },
        ..TestSources::default()
    };
    host(&stake, &sources, TestWorld::new(true)).await;
    settle().await;
    assert_eq!(
        written_plan(&stake),
        (
            Some(EntryGap::AwaitingDrop),
            Some(PlanWait::PredecessorServing)
        ),
        "the due plan waits for the predecessor's drop, and says so"
    );
    stake
}

/// The serving lane is down at open, before the persona serving at open
/// has begun its host. With a persona serving by the owner's state, the
/// lane being down starts no gap: a gap given then would be spent before
/// the real drop, and the successor would begin with none
/// (`SINGLE_STAKE_ENTRY.md` SV-Q7; Rick, 2027-01-01). Once the predecessor
/// is stopped, so that none serves, the drop gives the plan its gap from
/// the tip.
///
/// The stake engine says so in the log when the gap is given, with the
/// draw, and not before: the acceptance walk reads that line for the gap
/// its second stake waits (`regtest_e2e_sv_walk.rs`, `GAP_LINE`).
///
/// With its gap the plan stops saying it waits for another stake: the
/// staking read shows that wait's sentence, and the gap can last hundreds
/// of blocks after the other stake has stopped.
///
/// Red edits: remove the serving check from the plan's `ServingDown` step
/// (`persona/bonding.rs`), and the plan takes a gap while the predecessor
/// serves; remove the line from the lane-down handler
/// (`stake_engine/owner_host.rs`), and no gap is said; keep the wait in the
/// `ServingDown` step, and the plan in its gap still says another stake is
/// served.
#[tokio::test]
async fn the_lane_down_at_open_starts_no_gap_while_a_persona_serves() {
    const GAP_LINE: &str = "the persona that served has stopped; a due stake begins after";
    let stake = awaiting_the_drop().await;
    let log = shekyl_test_log::capture(tracing::Level::INFO);
    stake.serving_lane_down();
    settle().await;
    assert_eq!(
        written_gap(&stake),
        Some(EntryGap::AwaitingDrop),
        "a persona still serves"
    );
    assert!(
        !log.text().contains(GAP_LINE),
        "no gap is said while a persona serves: {}",
        log.text()
    );

    let stopped = stake
        .ask_owner(|ask| WorldEvent::Unstake {
            ask,
            slot: PREDECESSOR,
        })
        .await
        .expect("the owner answers the stop");
    assert!(
        matches!(stopped, Reply::Done(_)),
        "the predecessor is stopped: {stopped:?}"
    );
    stake.serving_lane_down();
    settle().await;
    let (Some(EntryGap::Until(end)), wait) = written_plan(&stake) else {
        panic!("the drop gives the plan its gap: {:?}", written_gap(&stake));
    };
    assert_eq!(
        wait, None,
        "in its gap the plan no longer says another stake is served"
    );
    assert!(
        end.to_raw() >= DUE,
        "the gap counts from the tip the drop was seen at: {end:?}"
    );
    let said = log.text();
    let drawn: u64 = said
        .lines()
        .find(|line| line.contains(GAP_LINE))
        .and_then(|line| {
            line.split_whitespace()
                .find_map(|word| word.strip_prefix("gap="))
        })
        .and_then(|count| count.parse().ok())
        .unwrap_or_else(|| panic!("the gap given is said with its draw: {said}"));
    assert_eq!(
        end.to_raw(),
        DUE + drawn,
        "the line carries the draw the plan was given"
    );
}

/// The gap a plan waits after the persona before it has stopped lies in the
/// entry-gap window: drawn once the serving lane is down with no persona
/// serving, it ends no later than the window past the tip the drop was
/// seen at.
///
/// Red edit: give the owner the draw plus the window in the
/// `ServingLaneDown` handler (`BlockCount::from_raw(gap +
/// DEFAULT_ENTRY_GAP.as_blocks() + 1)` in `stake_engine/owner_host.rs`), and
/// the plan's gap ends past the window.
#[tokio::test]
async fn the_gap_drawn_at_the_drop_lies_in_the_entry_gap_window() {
    let stake = awaiting_the_drop().await;
    let stopped = stake
        .ask_owner(|ask| WorldEvent::Unstake {
            ask,
            slot: PREDECESSOR,
        })
        .await
        .expect("the owner answers the stop");
    assert!(
        matches!(stopped, Reply::Done(_)),
        "the predecessor is stopped: {stopped:?}"
    );
    stake.serving_lane_down();
    settle().await;
    let Some(EntryGap::Until(end)) = written_gap(&stake) else {
        panic!("the drop gives the plan its gap: {:?}", written_gap(&stake));
    };
    let window = crate::engine::stake_timing::DEFAULT_ENTRY_GAP.as_blocks();
    assert!(
        (DUE..=DUE + window).contains(&end.to_raw()),
        "the gap ends within the window of {window} blocks past the tip {DUE}: {end:?}"
    );
}

/// The serve-persona row's live alarm.
fn serve_persona_alarm(world: &TestWorld) -> Option<OperatorAlarm> {
    world
        .alarms()
        .board()
        .condition(AlarmCondition::ServingPersona)
        .live()
        .map(RaisedAlarm::alarm)
}

/// Two bonded personas whose bonds the scan holds: two onions from one
/// wallet would link them, so the load has neither serve, and the stake
/// engine raises the serve-persona alarm with the count as it hosts the
/// owner. A load that reads one persona arms the row and raises nothing.
///
/// Red edit: drop the `apply` from the `ReportServing` arm of the stake
/// engine's carry (`owner_carry.rs`), and the row is never reported.
#[tokio::test]
async fn two_live_bonded_personas_serve_neither_and_raise_the_alarm() {
    let stake = spawn_over(&[2, 3], &[2, 3]);
    let world = TestWorld::new(true);
    let sources = TestSources {
        bonded: vec![PREDECESSOR, SLOT],
        held: BTreeMap::from([(PREDECESSOR, persona(2)), (SLOT, persona(3))]),
        snapshot: Tick {
            tip: ChainCount::from_raw(100),
            scan: scanned_through(99)
                .confirmed(persona(2))
                .confirmed(persona(3))
                .evidence(),
            ..Tick::default()
        },
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(&world)).await;
    settle().await;
    assert_eq!(
        serve_persona_alarm(&world),
        Some(OperatorAlarm::ServingPersonaAmbiguous { candidates: 2 })
    );
    assert_eq!(serving_slot(&stake).await, None);

    let world = TestWorld::new(true);
    let _one = hosted_bonded(&world, 1, false).await;
    settle().await;
    assert_eq!(
        arming(&world, AlarmCondition::ServingPersona),
        Arming::Armed
    );
    assert_eq!(serve_persona_alarm(&world), None);
}

/// A chain count whose next block is in settlement epoch `epoch`.
fn tip_in(epoch: u64) -> u64 {
    let tip = epoch * shekyl_archival_retention::effective_settlement_epoch_blocks();
    assert_eq!(
        shekyl_archival_retention::connecting_epoch(ChainCount::from_raw(tip)).to_raw(),
        epoch
    );
    tip
}

/// How many epochs back a claim reaches.
fn claim_window() -> u64 {
    shekyl_archival_retention::archival_params().max_claim_age_w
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

/// An owner hosted with the persona at [`SLOT`] bonded (`stopped`: and
/// stopped by the user), holding two coins, at a tip in `epoch`.
async fn hosted_bonded(world: &Arc<TestWorld>, epoch: u64, stopped: bool) -> StakeEngineHandle {
    let stake = spawn_over(&[3], &[3]);
    let sources = TestSources {
        bonded: vec![SLOT],
        stopped: if stopped {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        held: BTreeMap::from([(SLOT, persona(3))]),
        snapshot: Tick {
            scan: scanned_through(tip_in(epoch) - 1)
                .own_coins(&[7, 8], SLOT)
                .confirmed(persona(3))
                .evidence(),
            ..claim_tick(tip_in(epoch), &[7, 8])
        },
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(world)).await;
    stake
}

/// Wait (a minute at most) until `done`, giving the owner `tick` before
/// each look, as the persona scan's feed gives it one each sweep.
async fn until(stake: &StakeEngineHandle, tick: &Tick, what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(60), async {
        loop {
            settle().await;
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

fn arming(world: &TestWorld, condition: AlarmCondition) -> Arming {
    world.alarms().board().condition(condition).arming()
}

/// A claim whose reward does not exceed its own fee is not made, and its
/// round answers nothing owed with the epochs it holds. An epoch still held
/// when the claim window drops it was let expire: the persona's next round
/// that read the chain records it, at the reward it was held at, and the
/// alarm carries the session's total (`ENGINE_CADENCE_DRIVER.md` §4). An
/// epoch still in the window is kept.
///
/// Red edit: drop the `record_forfeit` call in `ClaimAlarms::forfeit`, and
/// no alarm is raised.
#[tokio::test]
async fn an_epoch_held_below_its_fee_is_recorded_once_the_window_drops_it() {
    let read_in = claim_window() + 10;
    let (older, newer) = (read_in - 2, read_in - 1);
    // The first epoch in which `older` is past the window and `newer` is
    // not.
    let older_gone = older + claim_window() + 1;
    let (world, rounds) = TestWorld::claiming();
    let send = |round| rounds.send(round).expect("the world takes the round");

    send(nothing_owed(read_in, &[(older, 40), (newer, 2)]));
    let stake = hosted_bonded(&world, read_in, false).await;
    let tick = claim_tick(tip_in(read_in), &[7, 8]);
    until(&stake, &tick, "the first round is read", || {
        arming(&world, AlarmCondition::ClaimForfeiture) == Arming::Armed
    })
    .await;
    assert_eq!(forfeited(&world), None, "both epochs are in the window");
    assert_eq!(arming(&world, AlarmCondition::EpochClaim), Arming::Armed);

    send(nothing_owed(older_gone, &[(newer, 2)]));
    let tick = claim_tick(tip_in(older_gone), &[7, 8]);
    until(&stake, &tick, "the older epoch is recorded", || {
        forfeited(&world).is_some()
    })
    .await;
    assert_eq!(forfeited(&world), Some((older, 40)), "the newer is kept");

    send(nothing_owed(older_gone + 1, &[]));
    let tick = claim_tick(tip_in(older_gone + 1), &[7, 8]);
    until(&stake, &tick, "the newer epoch is recorded", || {
        forfeited(&world).is_some_and(|(epoch, _)| epoch == newer)
    })
    .await;
    assert_eq!(forfeited(&world), Some((newer, 42)), "the session's total");
}

/// A released persona gets no more claim rounds: its release followed a
/// reading that found nothing owed, which epochs held below the fee are,
/// and its coins are spent. What it held can never be claimed, so the tick
/// records each epoch once the claim window drops it.
///
/// Red edit: drop the departed sweep from `ClaimAlarms::tick`, and the
/// epoch the released persona held is never recorded.
#[tokio::test]
async fn a_released_persona_forfeits_what_it_held() {
    let read_in = claim_window() + 10;
    let held = read_in - 1;
    let (world, rounds) = TestWorld::claiming();
    rounds
        .send(nothing_owed(read_in, &[(held, 40)]))
        .expect("the world takes the round");
    let stake = hosted_bonded(&world, read_in, true).await;
    let tick = claim_tick(tip_in(read_in), &[7, 8]);
    until(&stake, &tick, "the stopped persona's round is read", || {
        arming(&world, AlarmCondition::ClaimForfeiture) == Arming::Armed
    })
    .await;

    // The scan matched the persona's release, at a tip where the held
    // epoch is past the window. No claim round answers again.
    let tip = tip_in(held + claim_window() + 1);
    let released = Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1)
            .own_coins(&[7, 8], SLOT)
            .released(persona(3))
            .evidence(),
        ..Tick::default()
    };
    until(&stake, &released, "the held epoch is recorded", || {
        forfeited(&world).is_some()
    })
    .await;
    assert_eq!(forfeited(&world), Some((held, 40)));
}

/// The two claim rows read checked only from a round that read the chain.
/// A round that failed at a fault checks nothing: at the threshold the
/// claims row is raised, and the expired-rewards row stays unreported. The
/// round that reads the chain clears the claims row and checks both.
///
/// Red edit: drop the `report_forfeit_evaluated` call in
/// `ClaimAlarms::round`, and the expired-rewards row never reads checked.
#[tokio::test]
async fn only_a_round_that_read_the_chain_checks_the_claim_rows() {
    let read_in = claim_window() + 10;
    let (world, rounds) = TestWorld::claiming();
    for _ in 0..CLAIM_FAULT_ALARM_THRESHOLD {
        rounds
            .send(ClaimRound::failed("the node did not answer"))
            .expect("the world takes the round");
    }
    let stake = hosted_bonded(&world, read_in, false).await;
    let tick = claim_tick(tip_in(read_in), &[7, 8]);
    let behind = || {
        world
            .alarms()
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_some()
    };
    until(
        &stake,
        &tick,
        "the faulted rounds raise the claims row",
        behind,
    )
    .await;
    assert_ne!(
        arming(&world, AlarmCondition::ClaimForfeiture),
        Arming::Armed,
        "a failed round swept nothing"
    );

    rounds
        .send(nothing_owed(read_in, &[]))
        .expect("the world takes the round");
    until(
        &stake,
        &tick,
        "a round that read clears the claims row",
        || !behind(),
    )
    .await;
    assert_eq!(arming(&world, AlarmCondition::EpochClaim), Arming::Armed);
    assert_eq!(
        arming(&world, AlarmCondition::ClaimForfeiture),
        Arming::Armed
    );
    assert_eq!(forfeited(&world), None);
}

/// A claim round whose reference cannot be read makes no claim, and while
/// the node gives no tip none is made: each such round counts toward the
/// claims row as a faulted round does, and at the threshold the row is
/// raised. The first round that reads the chain clears it.
///
/// Red edit: answer a claim round's unread reference with
/// `RoundDone::of(ProofResult::Failed)` in `Owner::start_round`, and the
/// claims row is never raised.
#[tokio::test]
async fn a_claim_round_with_no_reference_counts_toward_the_claims_row() {
    let read_in = claim_window() + 10;
    let (world, rounds) = TestWorld::claiming();
    world.node_has_tip(false);
    let stake = hosted_bonded(&world, read_in, false).await;
    let tick = claim_tick(tip_in(read_in), &[7, 8]);
    let behind = || {
        world
            .alarms()
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_some()
    };
    until(
        &stake,
        &tick,
        "the rounds with no reference raise the claims row",
        behind,
    )
    .await;

    world.node_has_tip(true);
    rounds
        .send(nothing_owed(read_in, &[]))
        .expect("the world takes the round");
    until(
        &stake,
        &tick,
        "a round that read clears the claims row",
        || !behind(),
    )
    .await;
    assert_eq!(arming(&world, AlarmCondition::EpochClaim), Arming::Armed);
}

/// A sleep while serving stands until the epoch the machine woke in has
/// settled, and the owner's tick is what tells the alarm the epoch the
/// chain is in: a tick in the wake's own epoch leaves it standing, and the
/// first tick of the next clears it.
///
/// Red edit: drop the `epoch_reached` call in `ClaimAlarms::tick`, and the
/// alarm stands for the session.
#[tokio::test]
async fn a_tick_past_the_wake_epoch_clears_the_slept_alarm() {
    let woke = claim_window() + 10;
    let world = TestWorld::new(true);
    let stake = hosted_bonded(&world, woke, false).await;
    shekyl_operator_alarm::serving_awake::slept(world.alarms());
    shekyl_operator_alarm::serving_awake::woke_in(world.alarms(), woke);
    let slept = || {
        world
            .alarms()
            .board()
            .condition(AlarmCondition::ServingAwake)
            .live()
            .is_some()
    };

    let same_epoch = claim_tick(tip_in(woke), &[7, 8]);
    assert!(stake.owner_tick(Box::new(same_epoch)).await);
    assert!(slept(), "the epoch it woke in is still open");

    let next_epoch = claim_tick(tip_in(woke + 1), &[7, 8]);
    assert!(stake.owner_tick(Box::new(next_epoch)).await);
    assert!(!slept(), "the epoch it woke in has settled");
}
