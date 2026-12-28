// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Epoch-claim leg tests (`ENGINE_CADENCE_DRIVER.md` §3 leg 3, §4).
//!
//! A `#[path]` child of [`super`]. The scheduler suite does not carry
//! this leg's policy.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tokio::sync::RwLock;

use shekyl_engine_state::pscan_state::PScanState;
use shekyl_operator_alarm::{AlarmCondition, OperatorAlarm};
use shekyl_types::PCanonicalId;

use super::super::super::backing_set::PersonaPairError;
use super::super::release::tests::{bonded, pooled};
use super::super::Engine;
use super::*;

/// Leg 3's refusal taxonomy (`ENGINE_CADENCE_DRIVER.md` §4): yields,
/// idle, and value-deferral are policy outcomes, never faults — and
/// everything else is one.
#[test]
fn claim_classify_maps_the_refusal_taxonomy() {
    use super::super::super::claim_dispatch::{ClaimTickOutcome, EmissionClaimRequestError as E};
    use super::super::super::claim_orchestrator::ClaimOrchestrationError as O;
    use super::super::super::emission_claim::EmissionClaimError as C;
    use super::super::super::stake_engine::StakeEngineError as SE;

    assert!(matches!(
        E::ClaimPending.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::InputRaced.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::Submit(not_taken()).tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    assert!(matches!(
        E::ForegroundHold.tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    // Red edit: drop `RoundEnded` from `tick_outcome`, and a retire while
    // the claim is proved raises the claim alarm.
    assert!(matches!(
        E::Claim(O::Stake(SE::RoundEnded {
            slot: crate::engine::stake_engine::PSlot::from_raw(3),
            why: crate::engine::stake_engine::RoundEnd::Retired,
        }))
        .tick_outcome(),
        ClaimTickOutcome::Yield
    ));
    // Both outcomes carry the epoch of the chain state the claim read.
    assert_eq!(
        E::Claim(O::Stake(SE::EmissionClaim(C::NoClaimableEpochs {
            read_in: 6
        })))
        .tick_outcome(),
        ClaimTickOutcome::Idle { read_in: 6 }
    );
    // The orchestrator sizes the claim before the actor, so the same two
    // outcomes arrive as `Shape` on the production path.
    assert_eq!(
        E::Claim(O::Shape(C::NoClaimableEpochs { read_in: 6 })).tick_outcome(),
        ClaimTickOutcome::Idle { read_in: 6 }
    );
    let deferred_epochs = vec![(7, 100), (8, 200)];
    for deferred in [
        E::Claim(O::Stake(SE::EmissionClaim(C::ValueDeferred {
            value_deferred: deferred_epochs.clone(),
            total_reward: 300,
            fee: 1_000,
            read_in: 9,
        }))),
        E::Claim(O::Shape(C::ValueDeferred {
            value_deferred: deferred_epochs.clone(),
            total_reward: 300,
            fee: 1_000,
            read_in: 9,
        })),
    ] {
        assert_eq!(
            deferred.tick_outcome(),
            ClaimTickOutcome::Deferred {
                held: deferred_epochs.clone(),
                read_in: 9
            },
            "ValueDeferred must classify as Deferred"
        );
    }
    assert!(matches!(
        E::NotStaker.tick_outcome(),
        ClaimTickOutcome::Fault
    ));
}

/// A refusal that names the height it was read at is warned once, not at
/// every advance: the leg retries on each one, and the height moves.
/// Red edit: key `warned` by the rendering itself.
#[test]
fn a_refusal_that_names_its_height_warns_once() {
    let state = std::sync::Mutex::new(ClaimLegState::default());
    let slot = Some(PSlot::from_raw(0));
    let at = |tip| PersonaPairError::NoCoins {
        tip: shekyl_types::BlockHeight::from_raw(tip),
    };
    assert!(log_claim_fault(&state, slot, &at(4_850)), "the first warns");
    assert!(
        !log_claim_fault(&state, slot, &at(4_851)),
        "the next block's does not"
    );
    assert!(
        log_claim_fault(&state, slot, &PersonaPairError::InFlight),
        "a different refusal warns"
    );
}

/// §4 evaluate-and-forfeit: a claimant's completed evaluation forfeits a
/// previously-held epoch only when it is missing from both new sets
/// *and* expired — an unexpired missing epoch is next close's problem,
/// and a still-held epoch is never a forfeit.
#[test]
fn claimant_complete_forfeits_only_expired_missing_epochs() {
    let settled = 1_000;
    let floor = shekyl_archival_retention::claim_window_floor(
        settled,
        shekyl_archival_retention::archival_params(),
    );
    assert!(floor > 1, "test needs room below the claim window");
    let expired = floor - 1;
    let unexpired = settled - 1;
    let slot = PSlot::from_raw(3);

    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState {
        held: [(
            slot,
            vec![(expired, 111), (unexpired, 222), (settled - 2, 333)],
        )]
        .into(),
        consecutive_faults: 2,
        ..ClaimLegState::default()
    });
    // The new evaluation claims one held epoch, re-defers nothing, and
    // drops the other two: one expired (forfeit), one not (no record).
    claimant_complete(&state, &alarms, settled, slot, &[settled - 2], Vec::new());
    evaluation_complete(&state, &alarms, settled, &[slot].into(), &BTreeSet::new());

    let s = state.lock().expect("state");
    assert_eq!(s.forfeited_total, 111, "only the expired epoch's reward");
    assert_eq!(s.evaluated_at_epoch, Some(settled));
    assert_eq!(s.consecutive_faults, 0, "completion clears the streak");
    assert!(s.held.is_empty());
    drop(s);

    let board = alarms.board();
    match board
        .condition(AlarmCondition::ClaimForfeiture)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::ClaimForfeited {
            epoch,
            forfeited_atomic,
        }) => {
            assert_eq!(epoch, expired);
            assert_eq!(forfeited_atomic, 111, "priced at the held reward");
        }
        other => panic!("expected a ClaimForfeited alarm, got {other:?}"),
    }
    // The claim condition itself reads healthy: forfeiture is its own
    // latched condition, not a claim-backlog fault.
    assert!(
        board.condition(AlarmCondition::EpochClaim).live().is_none(),
        "a completed evaluation reads current on the claim board"
    );
}

/// A persona that stopped claiming can no longer claim what it held, so each
/// held epoch is forfeited at the window floor and the rest are kept until
/// they reach it. A claimant's own held set is its own evaluation's to sweep.
/// Red edit: drop the departed sweep from `evaluation_complete`, and slot 5's
/// expired epoch is never recorded.
#[test]
fn a_departed_persona_forfeits_what_it_held_at_the_floor() {
    let settled = 1_000;
    let floor = shekyl_archival_retention::claim_window_floor(
        settled,
        shekyl_archival_retention::archival_params(),
    );
    let (expired, unexpired) = (floor - 1, settled - 1);
    let (serving, departed) = (PSlot::from_raw(3), PSlot::from_raw(5));

    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState {
        held: [
            (serving, vec![(unexpired, 40)]),
            (departed, vec![(expired, 7), (unexpired, 9)]),
        ]
        .into(),
        completed: [(departed, settled - 1)].into(),
        ..ClaimLegState::default()
    });
    evaluation_complete(
        &state,
        &alarms,
        settled,
        &[serving].into(),
        &BTreeSet::new(),
    );

    let s = state.lock().expect("state");
    assert_eq!(s.forfeited_total, 7, "only the departed expired epoch");
    assert_eq!(
        s.held,
        BTreeMap::from([
            (serving, vec![(unexpired, 40)]),
            (departed, vec![(unexpired, 9)]),
        ])
    );
    assert!(s.completed.is_empty(), "a departed claimant's mark goes");
}

/// A refusal that repeats on every advance is warned once per claimant and
/// wording; a new wording, or the same wording for another claimant, warns
/// again. Red edit: warn on every call, and the second call returns true.
#[test]
fn a_repeated_claim_refusal_is_warned_once() {
    let state = std::sync::Mutex::new(ClaimLegState::default());
    let (a, b) = (Some(PSlot::from_raw(3)), Some(PSlot::from_raw(5)));
    assert!(log_claim_fault(&state, a, &"no route"));
    assert!(
        !log_claim_fault(&state, a, &"no route"),
        "the repeat is debug"
    );
    assert!(log_claim_fault(&state, b, &"no route"), "another claimant");
    assert!(log_claim_fault(&state, a, &"refused"), "a new wording");
    assert!(
        log_claim_fault(&state, None, &"refused"),
        "a leg-wide fault"
    );
}

/// Fault accounting: the backlog alarm raises only at the threshold,
/// and one completed evaluation clears both the streak and the board.
#[test]
fn claim_fault_threshold_raises_and_complete_clears() {
    let alarms = OperatorAlarms::new();
    let state = std::sync::Mutex::new(ClaimLegState::default());
    let settled = 50;

    let below = CLAIM_FAULT_ALARM_THRESHOLD - 1;
    for _ in 0..below {
        claim_fault(&state, &alarms, settled, None, &"transport refused");
    }
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_none(),
        "below the threshold the board stays quiet"
    );

    claim_fault(&state, &alarms, settled, None, &"transport refused");
    match alarms
        .board()
        .condition(AlarmCondition::EpochClaim)
        .live()
        .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    {
        Some(OperatorAlarm::EpochUnclaimed {
            oldest_epoch,
            outstanding_epochs,
        }) => {
            // No completed evaluation yet: the leg claims one
            // outstanding epoch — honest, never overstated.
            assert_eq!(oldest_epoch, settled);
            assert_eq!(outstanding_epochs, 1);
        }
        other => panic!("expected EpochUnclaimed at the threshold, got {other:?}"),
    }
    assert_eq!(
        alarms
            .board()
            .condition(AlarmCondition::ClaimForfeiture)
            .arming(),
        shekyl_operator_alarm::Arming::Disarmed(shekyl_operator_alarm::DisarmedReason::Unreported),
        "a fault does not sweep the forfeit floor, so that row stays unreported"
    );

    evaluation_complete(&state, &alarms, settled, &BTreeSet::new(), &BTreeSet::new());
    assert!(
        alarms
            .board()
            .condition(AlarmCondition::EpochClaim)
            .live()
            .is_none(),
        "a completed evaluation clears the backlog alarm"
    );
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        0,
        "and the streak"
    );
    let forfeited = alarms.board().condition(AlarmCondition::ClaimForfeiture);
    assert_eq!(
        forfeited.arming(),
        shekyl_operator_alarm::Arming::Armed,
        "the completed evaluation swept the floor"
    );
    assert!(
        forfeited.live().is_none(),
        "nothing was held, so nothing was forfeited"
    );
}

/// §3's asymmetry, the mirror of the stale-seal test: while a
/// user-initiated pending-post operation is registered on the foreground
/// gauge the leg yields its whole tick — no evaluation, no fault, no
/// alarm. Dropping the registration proves the yield was the gauge's
/// doing: the same fire then proceeds past the skip (and faults on this
/// rig's unreachable daemon, which is the point — the gate opened). The
/// authoritative in-seal half of the rule lives in the dispatch seam
/// (`ForegroundHold`, mapped to a yield by the classify test above).
#[tokio::test(flavor = "multi_thread")]
async fn claim_leg_yields_while_user_work_is_in_flight() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 13).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let pending_gate = engine.pending_gate.clone();
    let arc = Arc::new(RwLock::new(engine));

    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };

    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();

    // User work in flight (a collection/unstake/stake somewhere in its
    // assemble→seal span): the leg must yield without evaluating.
    let user_op = super::super::super::pending_post_gate::ForegroundSession::enter(
        super::super::super::pending_post_gate::UserPendingPost::CollectUnstaked,
        &pending_gate,
    );
    leg.fire(tip).await;
    {
        let s = state.lock().expect("state");
        assert_eq!(
            s.evaluated_at_epoch, None,
            "a yielded tick is not an evaluation"
        );
        assert_eq!(s.consecutive_faults, 0, "a yield is never a fault");
    }
    drop(user_op);

    // Registration dropped: the same fire proceeds past the skip and
    // reaches the daemon (unreachable here → fault), proving the earlier
    // yield was the foreground gauge and nothing else.
    leg.fire(tip).await;
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        1,
        "with the gauge idle the leg proceeds to the daemon round-trip"
    );
}

/// §4 policy determinism (not timing): given the same settled epoch and
/// the same leg state, the inclusion decision is the same — one
/// evaluation per settlement close, and a clean cursor never re-fires
/// within the epoch. A faulted fire does retry on the next advance.
#[tokio::test(flavor = "multi_thread")]
async fn claim_leg_evaluates_once_per_settled_epoch() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 17).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));

    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };

    let blocks = shekyl_archival_retention::effective_settlement_epoch_blocks();
    let tip = 10 * blocks;
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);

    // A completed evaluation for this settled epoch already exists: any
    // tip inside the same epoch is a deterministic no-op.
    state.lock().expect("state").evaluated_at_epoch = Some(settled);
    leg.fire(tip).await;
    leg.fire(tip + 1).await;
    {
        let s = state.lock().expect("state");
        assert_eq!(s.consecutive_faults, 0, "same epoch: gated, no attempt");
        assert_eq!(s.evaluated_at_epoch, Some(settled));
    }

    // A stopped persona that has since retired left the stopped set. That is
    // not a new stop, so it reopens nothing. Red edit: compare the two sets
    // for equality, and the leg looks again on every advance.
    state.lock().expect("state").evaluated_stops = [7].into();
    leg.fire(tip + 2).await;
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        0,
        "a retired slot is not a new stop"
    );

    // The next settlement close opens the gate (observable on this rig
    // as the daemon round-trip faulting).
    leg.fire(tip + blocks).await;
    assert_eq!(
        state.lock().expect("state").consecutive_faults,
        1,
        "a new settled epoch must re-open the evaluation gate"
    );
}

/// **The claim leg clears "slept while serving" once the epoch the machine
/// woke in has settled** (`SINGLE_STAKE_ENTRY.md` §4.4). It does so before
/// its once-per-close return and with no engine, so a leg that has nothing
/// to claim this close still clears it. Red edit: drop `epoch_reached`
/// from `fire` and the alarm stands past its epoch.
#[tokio::test(flavor = "multi_thread")]
async fn the_claim_leg_clears_a_sleep_once_its_epoch_has_settled() {
    use shekyl_operator_alarm::serving_awake;

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 19).await;
    let arc = Arc::new(RwLock::new(engine));
    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };
    let slept = || {
        alarms
            .board()
            .condition(AlarmCondition::ServingAwake)
            .live()
            .map(shekyl_operator_alarm::RaisedAlarm::alarm)
    };
    let blocks = shekyl_archival_retention::effective_settlement_epoch_blocks();
    serving_awake::watching(&alarms);
    serving_awake::slept(&alarms);
    serving_awake::woke_in(&alarms, 10);
    // This close is already evaluated: the fire returns early, after the
    // alarm's own check.
    state.lock().expect("state").evaluated_at_epoch = Some(10);

    leg.fire(10 * blocks + 3).await;
    assert_eq!(
        slept(),
        Some(OperatorAlarm::SleptWhileServing { epoch: Some(10) }),
        "cleared while the epoch the machine woke in was still open"
    );
    state.lock().expect("state").evaluated_at_epoch = Some(11);
    leg.fire(11 * blocks).await;
    assert_eq!(slept(), None, "its epoch settled and the alarm stood");
}

/// Seal `scan` of the persona at `slot`'s id as the engine's P-scan, and
/// return the id.
async fn seal_scan(
    engine: &Engine<crate::engine::SoloSigner>,
    slot: PSlot,
    scan: impl FnOnce(PCanonicalId) -> PScanState,
) -> PCanonicalId {
    let id = engine
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(slot)
        .await
        .expect("persona id");
    let bytes = scan(id).to_postcard_bytes().expect("encode");
    engine
        .persistence()
        .save_pscan_state(engine.state_wrap_key().as_bytes(), &bytes)
        .expect("seal the scan");
    id
}

/// A stopped persona keeps claiming, by its own slot, with no persona serving,
/// for as long as it holds the coins a claim spends: while bonded (SV-Q5), and
/// after its exit until its drain is sent (SL-D13, build condition 1).
/// Observable on this rig as the fire reaching the unreachable daemon. Red
/// edits: take only the serving persona as a claimant, and the first fire does
/// nothing; take only bonded ones, and the second does nothing, so a reward
/// the exit overtook is stranded by the drain.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_persona_claims_until_its_drain_is_sent() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 61).await;
    let slot = PSlot::from_raw(3);
    let id = seal_scan(&engine, slot, |id| bonded(&[id], &[])).await;
    engine.persist_stop(slot).await.expect("save the stop");
    let arc = Arc::new(RwLock::new(engine));
    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();

    let fire = |arc: &Arc<RwLock<Engine<crate::engine::SoloSigner>>>| {
        let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
        let mut leg = EpochClaimLeg {
            engine: Arc::downgrade(arc),
            alarms: Arc::new(OperatorAlarms::new()),
            state: Arc::clone(&state),
        };
        async move {
            leg.fire(tip).await;
            let s = state.lock().expect("state");
            (s.consecutive_faults, s.evaluated_at_epoch)
        }
    };
    assert_eq!(
        fire(&arc).await,
        (1, None),
        "the stopped, still-bonded persona is a claimant"
    );

    seal_scan(&*arc.read().await, slot, |_| pooled(&[], &[id], &[3])).await;
    assert_eq!(
        fire(&arc).await,
        (1, None),
        "exited with its coins still there: what it is owed is claimed first"
    );

    seal_scan(&*arc.read().await, slot, |_| pooled(&[], &[id], &[])).await;
    assert_eq!(
        fire(&arc).await,
        (0, None),
        "drained: it has nothing to claim with"
    );
}

/// A stopped persona's claim leaves it due until the claim has settled: its
/// exit and its drain wait for an evaluation that finds nothing owed, and a
/// claim the node refuses is owed again. Red edit: mark it completed as a
/// serving persona's claim is, and nothing is evaluated again before the next
/// close, by when the exit has gone.
#[test]
fn a_stopped_personas_claim_leaves_it_due() {
    let settled = 1_000;
    let (slot, alarms) = (PSlot::from_raw(3), OperatorAlarms::new());
    let state = std::sync::Mutex::new(ClaimLegState {
        held: [(slot, vec![(settled - 1, 40), (settled - 2, 9)])].into(),
        ..ClaimLegState::default()
    });
    claim_on_its_way(&state, &alarms, settled, slot, &[settled - 1, settled - 2]);
    let s = state.lock().expect("state");
    assert!(s.completed.is_empty(), "still due this close");
    assert!(s.held.is_empty(), "what it claimed is no longer held");
    assert_eq!(s.forfeited_total, 0);
}

/// A claim the node only queued leaves its persona due, serving or stopped:
/// it can end with no verdict, and its epochs are then still owed. An admitted
/// one completes a serving persona's close and not a stopped one's. Red edit:
/// complete on `Queued` as on a broadcast, and a queued claim that dies is not
/// claimed again before the next close.
#[test]
fn a_queued_claim_leaves_its_persona_due() {
    let hash = shekyl_types::TxHash::from_bytes([1; 32]);
    let admitted = SubmitSuccess::Broadcast {
        hash,
        kind: crate::engine::transaction_submitter::BroadcastKind::Accepted,
    };
    let mined = SubmitSuccess::AlreadyInChain { hash, height: 9 };
    let queued = SubmitSuccess::Queued { hash };
    for (submit, stopped, completes) in [
        (&queued, false, false),
        (&queued, true, false),
        (&admitted, false, true),
        (&admitted, true, false),
        (&mined, false, true),
        (&mined, true, false),
    ] {
        assert_eq!(
            claim_completes(submit, stopped),
            completes,
            "{submit:?}, stopped {stopped}"
        );
    }
}

/// What the leg does with each standing. A refusal is not an admission: the
/// persona stays due while the record is held, and so does a stopped one
/// whatever the node said.
#[test]
fn a_standing_decides_whether_the_leg_waits_completes_or_assembles() {
    use crate::engine::pscan::offer::{claim_step, ClaimStep, OfferStanding};
    use shekyl_engine_state::pending_post_block::TerminalCause;

    let admitted = Some(OfferStanding::Admitted);
    let queued = Some(OfferStanding::Unjudged);
    let refused = Some(OfferStanding::Closed {
        cause: Some(TerminalCause::DoubleSpend),
    });
    for (standing, this_close, stopped, step) in [
        (admitted, true, false, ClaimStep::Complete),
        (admitted, true, true, ClaimStep::Wait),
        (admitted, false, false, ClaimStep::Wait),
        (queued, true, false, ClaimStep::Wait),
        (refused, true, false, ClaimStep::Wait),
        (None, true, false, ClaimStep::Assemble),
        (None, false, true, ClaimStep::Assemble),
    ] {
        assert_eq!(
            claim_step(standing, this_close, stopped),
            step,
            "{standing:?}, this close {this_close}, stopped {stopped}"
        );
    }
}

/// A claim the node admits on a later offer completes the close it was sent
/// for, and only that one. Sent for the close before and still unconfirmed, it
/// does not claim the epoch that settled since, so its persona stays due; with
/// its record gone, the persona is evaluated again. That last is seen here as
/// the fire reaching the unreachable daemon. Red edits: ignore the close the
/// claim was sent for, and the second fire completes a close nothing claimed;
/// read an admission as `Wait`, and the first never completes.
#[tokio::test(flavor = "multi_thread")]
async fn a_later_admission_completes_only_the_close_its_claim_was_sent_for() {
    use crate::engine::pscan::offer::OfferStanding;
    use shekyl_engine_state::pending_post_block::{PendingPostBlock, RecordKind};

    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 62).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let slot = PSlot::from_raw(3);
    let id = engine
        .stake_handle()
        .expect("staker")
        .persona_canonical_id(slot)
        .await
        .expect("persona id");
    let gate = engine.pending_gate.clone();
    let arc = Arc::new(RwLock::new(engine));
    let blocks = shekyl_archival_retention::effective_settlement_epoch_blocks();
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::new(OperatorAlarms::new()),
        state: Arc::clone(&state),
    };
    let read = || {
        let s = state.lock().expect("state");
        (s.consecutive_faults, s.evaluated_at_epoch)
    };

    claim_on_its_way(&state, &OperatorAlarms::new(), 10, slot, &[]);
    gate.offers
        .remember(RecordKind::Claim, id, OfferStanding::Unjudged);
    leg.fire(10 * blocks).await;
    assert_eq!(read(), (0, None), "queued: still due");
    gate.offers
        .remember(RecordKind::Claim, id, OfferStanding::Admitted);
    leg.fire(10 * blocks + 1).await;
    assert_eq!(read(), (0, Some(10)), "admitted: this close is done");

    leg.fire(11 * blocks).await;
    assert_eq!(read(), (0, Some(10)), "the next close is not claimed by it");

    gate.offers.keep_held(&PendingPostBlock::empty());
    leg.fire(11 * blocks + 1).await;
    assert_eq!(read(), (1, Some(10)), "its record gone: evaluated again");
}

/// A fire retried because one claimant faulted does not evaluate again a
/// claimant that completed this close; with none left due, the evaluation
/// completes without a daemon read. Red edit: drop the `completed` filter,
/// and the retry reaches the unreachable daemon and faults again.
#[tokio::test(flavor = "multi_thread")]
async fn a_claimant_completed_this_close_is_not_evaluated_again() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 67).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let arc = Arc::new(RwLock::new(engine));
    let tip = 10 * shekyl_archival_retention::effective_settlement_epoch_blocks();
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);

    let state = Arc::new(std::sync::Mutex::new(ClaimLegState {
        completed: [(PSlot::from_raw(3), settled)].into(),
        consecutive_faults: 1,
        ..ClaimLegState::default()
    }));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::new(OperatorAlarms::new()),
        state: Arc::clone(&state),
    };
    leg.fire(tip).await;
    let s = state.lock().expect("state");
    assert_eq!(
        s.consecutive_faults, 0,
        "nothing was due, so nothing faulted"
    );
    assert_eq!(s.evaluated_at_epoch, Some(settled));
}

/// A chain past the reference anchor's age and far inside its first epoch.
const CHAIN_COUNT: u64 = 40;

/// `engine` on a daemon at [`CHAIN_COUNT`] whose chain has settled no epoch,
/// with the curve tree at that daemon's tip: a claim evaluation runs to its
/// end and finds nothing owed.
async fn with_no_settled_epoch(
    engine: Engine<crate::engine::SoloSigner>,
) -> Engine<crate::engine::SoloSigner, crate::engine::test_support::TestDaemon> {
    use crate::engine::emission_claim::test_fixtures::source_at_count;
    use crate::engine::test_support::{
        make_synthetic_block, test_block_hash_at, test_block_link, TestDaemon, DEFAULT_TEST_SEED,
    };

    for height in 0..CHAIN_COUNT {
        engine
            .curve_tree
            .ingest(
                test_block_link(shekyl_types::BlockHeight::from_raw(height)),
                Arc::new(Vec::new()),
            )
            .await
            .expect("ingest an empty block");
    }
    let daemon = TestDaemon::with_seed_and_chain(
        DEFAULT_TEST_SEED,
        (0..CHAIN_COUNT)
            .map(|h| make_synthetic_block(h, test_block_hash_at(h.saturating_sub(1))))
            .collect(),
    );
    daemon.set_claim_source(&source_at_count(CHAIN_COUNT, Vec::new(), Vec::new()));
    engine.replace_daemon(daemon)
}

/// **A finding names the epoch of the chain it read, not the fire's tip**
/// (`STAKE_LIFECYCLE.md` §4, claims first). The wallet's tip has crossed into
/// the next settlement epoch while its node's chain has not, as after a reorg
/// to a shorter chain: the claim source it reads is from before the boundary.
/// The evaluation finds nothing owed on that chain, and its finding stands for
/// the epoch that chain was read in, not for the tip's. An exit that would
/// connect in the tip's epoch then waits for a reading of its own epoch.
///
/// Red edit: record the fire's `settled` in the leg instead of the outcome's
/// `read_in`. The finding then stands for the tip's epoch, which the chain it
/// read had not reached.
#[tokio::test(flavor = "multi_thread")]
async fn a_finding_names_the_epoch_its_chain_was_read_in() {
    let slot = PSlot::from_raw(3);
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 83).await;
    seal_scan(&engine, slot, |id| bonded(&[id], &[])).await;
    let engine = with_no_settled_epoch(engine).await;
    let gate = engine.pending_gate.clone();
    let arc = Arc::new(RwLock::new(engine));
    let read_in = shekyl_archival_retention::settlement_epoch_at_height(CHAIN_COUNT);
    let tip = shekyl_archival_retention::SettlementSchedule::effective().open_height(read_in + 1);
    // The persona whose exit waits for the finding: stopped, still bonded.
    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");

    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::new(OperatorAlarms::new()),
        state: Arc::new(std::sync::Mutex::new(ClaimLegState::default())),
    };
    leg.fire(tip).await;
    assert_eq!(
        gate.no_claim_owed(slot, read_in)
            .map(crate::engine::pending_post_gate::NoClaimOwed::read_in),
        Some(read_in),
        "the evaluation found nothing owed on the chain it read"
    );
    assert_eq!(
        gate.no_claim_owed(slot, read_in + 1),
        None,
        "a finding read in an earlier epoch does not stand for the tip's"
    );
}

/// **The last block of an epoch is read again** (`STAKE_LIFECYCLE.md` §4).
/// The tip's epoch does not change on that block, and the connecting epoch
/// does: it is the epoch a release first connects in, and the block folds
/// the persona's last served epoch. A finding from earlier in the tip epoch
/// was read before the fold. The leg reads the chain again, records the
/// connecting epoch, and a second fire at the same tip does not. The forfeit
/// cursor stays the tip's epoch.
///
/// Red edit: drop the fold-block term from the once-per-close return, or ask
/// the due filter for the tip's epoch. The second fire's finding stays in
/// the tip's epoch, and the release that connects in the next one has
/// nothing read after the fold.
#[tokio::test(flavor = "multi_thread")]
async fn a_stopped_persona_is_read_again_on_the_fold_block() {
    use crate::engine::emission_claim::test_fixtures::source_at_count;

    let slot = PSlot::from_raw(3);
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 89).await;
    seal_scan(&engine, slot, |id| bonded(&[id], &[])).await;
    let engine = with_no_settled_epoch(engine).await;
    let gate = engine.pending_gate.clone();
    let schedule = shekyl_archival_retention::SettlementSchedule::effective();
    let epoch = 3;
    let mid_tip = schedule.open_height(epoch) + 100;
    let fold_tip = schedule.last_block(epoch);
    assert_eq!(
        shekyl_archival_retention::connecting_epoch_at_tip(mid_tip),
        epoch,
        "premise: inside the epoch the next block is in it"
    );
    assert_eq!(
        shekyl_archival_retention::settlement_epoch_at_height(fold_tip),
        epoch,
        "premise: the fold block is still in the tip's epoch"
    );
    assert_eq!(
        shekyl_archival_retention::connecting_epoch_at_tip(fold_tip),
        epoch + 1,
        "premise: the release connects in the next epoch"
    );

    engine
        .daemon()
        .set_claim_source(&source_at_count(mid_tip + 1, Vec::new(), Vec::new()));
    let arc = Arc::new(RwLock::new(engine));
    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::new(OperatorAlarms::new()),
        state: Arc::clone(&state),
    };

    leg.fire(mid_tip).await;
    assert_eq!(
        gate.no_claim_owed(slot, epoch)
            .map(crate::engine::pending_post_gate::NoClaimOwed::read_in),
        Some(epoch),
        "a reading inside the epoch stands for that epoch"
    );

    arc.read().await.daemon().set_claim_source(&source_at_count(
        fold_tip + 1,
        Vec::new(),
        Vec::new(),
    ));
    leg.fire(fold_tip).await;
    assert_eq!(
        gate.no_claim_owed(slot, epoch + 1)
            .map(crate::engine::pending_post_gate::NoClaimOwed::read_in),
        Some(epoch + 1),
        "the fold block is read in the epoch the release connects in"
    );
    assert_eq!(
        state.lock().expect("state").evaluated_at_epoch,
        Some(epoch),
        "forfeit still counts the tip's epoch"
    );
    assert_eq!(state.lock().expect("state").read_through, Some(epoch + 1));

    // The chain the node would answer has gone backwards. A second fire that
    // read it would record the earlier epoch. The cursor says the fold was read.
    arc.read().await.daemon().set_claim_source(&source_at_count(
        mid_tip + 1,
        Vec::new(),
        Vec::new(),
    ));
    leg.fire(fold_tip).await;
    assert_eq!(
        gate.no_claim_owed(slot, epoch + 1)
            .map(crate::engine::pending_post_gate::NoClaimOwed::read_in),
        Some(epoch + 1),
        "the fold was read: the same tip is not read again"
    );
}

/// Claim, stop, confirmation, all inside one settled epoch: the stop reopens
/// the evaluation the claim had completed, and the finding that nothing more
/// is owed is what the persona's exit waits for. Without it an exit whose
/// cooldown had already elapsed waited for the next close. Red edits: drop
/// `evaluated_stops` from the once-per-close return, or the gate's reading
/// from the due filter, and the stopped persona is never evaluated again.
#[tokio::test(flavor = "multi_thread")]
async fn a_stop_after_a_claim_reopens_the_evaluation() {
    let slot = PSlot::from_raw(3);
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 83).await;
    seal_scan(&engine, slot, |id| bonded(&[id], &[])).await;
    let engine = with_no_settled_epoch(engine).await;
    let gate = engine.pending_gate.clone();
    let arc = Arc::new(RwLock::new(engine));
    let tip = CHAIN_COUNT - 1;
    let settled = shekyl_archival_retention::settlement_epoch_at_height(tip);

    // What a claim sent while serving leaves behind.
    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    claimant_complete(&state, &alarms, settled, slot, &[], Vec::new());
    evaluation_complete(&state, &alarms, settled, &[slot].into(), &BTreeSet::new());
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms,
        state: Arc::clone(&state),
    };
    leg.fire(tip).await;
    assert_eq!(
        gate.no_claim_owed(slot, settled),
        None,
        "no stop: evaluated once this close"
    );

    arc.read()
        .await
        .persist_stop(slot)
        .await
        .expect("save the stop");
    leg.fire(tip).await;
    assert!(
        gate.no_claim_owed(slot, settled).is_some(),
        "the exit has its finding inside the same settled epoch"
    );
    let s = state.lock().expect("state");
    assert_eq!(s.consecutive_faults, 0);
    assert_eq!(s.evaluated_stops, [slot.index()].into(), "quiet again");
}

/// **A bond with no settled epoch has nothing to claim, so nothing is
/// behind.** The stake a first bond spends leaves its persona with no output
/// to back a claim until its change is spendable. A fire that asked for the
/// backing first counted that as a fault, and on the third one told a new
/// staker their epochs were unclaimed before any had settled. The tree has
/// ingested the daemon's tip, so nothing but the missing backing stands
/// between the old order and its fault. Red edit: take the epochs after the
/// backing in `anchor_claim`.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_bond_with_no_settled_epoch_is_not_behind() {
    let (_tmp, engine) = crate::engine::test_support::staker_engine(3, 71).await;
    crate::engine::test_support::serve_persona(&engine, 3).await;
    let engine = with_no_settled_epoch(engine).await;
    let arc = Arc::new(RwLock::new(engine));

    let alarms = Arc::new(OperatorAlarms::new());
    let state = Arc::new(std::sync::Mutex::new(ClaimLegState::default()));
    let mut leg = EpochClaimLeg {
        engine: Arc::downgrade(&arc),
        alarms: Arc::clone(&alarms),
        state: Arc::clone(&state),
    };
    for _ in 0..CLAIM_FAULT_ALARM_THRESHOLD {
        leg.fire(CHAIN_COUNT - 1).await;
    }

    let board = alarms.board();
    let row = board.condition(AlarmCondition::EpochClaim);
    assert_eq!(
        row.live().map(shekyl_operator_alarm::RaisedAlarm::alarm),
        None,
        "no epoch has settled, so none is unclaimed"
    );
    assert_eq!(
        row.arming(),
        shekyl_operator_alarm::Arming::Armed,
        "the claims were checked and are current, not merely unreported"
    );
    assert_eq!(state.lock().expect("state").evaluated_at_epoch, Some(0));
}

/// The node had no room to queue what was just sealed (`bound.queued`).
fn not_taken() -> crate::engine::transaction_submitter::BroadcastSubmitError {
    crate::engine::transaction_submitter::SubmitterError::Ambiguous {
        kind: crate::engine::error::AmbiguousErrorKind::NotTaken,
    }
    .into()
}

/// A stopped persona found slashed to zero claims while its two coins are
/// still owed back and no drain is in flight, so every claim owed it is sent
/// before the drain spends those coins (`MARKET_STAKE_ENTRY.md` SL-D13, build
/// condition 1). Once the drain is sealed, or its coins are gone, it claims no
/// more, though the scan still holds its bond post. A bonded persona with no
/// finding claims as it did. Red edit: drop the finding from
/// `stopped_claimant`, and a drained slashed persona is a claimant for good.
#[test]
fn a_persona_found_slashed_claims_until_its_drain_is_sent() {
    let id = PCanonicalId::from_bytes([1; 32]);
    let slot = PSlot::from_raw(5);
    let live: BTreeSet<PCanonicalId> = [id].into();
    let mut found = shekyl_engine_state::PendingPostBlock::empty();
    assert!(found.note_slashed_exit(shekyl_engine_state::SlashedExit {
        p_slot: slot,
        persona: id,
        noted_at: shekyl_types::BlockHeight::from_raw(4_000),
    }));

    let with_coins = pooled(&[id], &[], &[5]);
    assert!(stopped_claimant(
        &live,
        &with_coins,
        Some(&found),
        slot,
        &id
    ));

    let drained = pooled(&[id], &[], &[]);
    assert!(!stopped_claimant(&live, &drained, Some(&found), slot, &id));
    assert!(
        stopped_claimant(&live, &drained, None, slot, &id),
        "with no finding, a bonded persona still claims"
    );
}
