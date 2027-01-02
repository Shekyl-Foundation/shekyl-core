// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Retirement has one decider, the owner (Rick, 2027-01-01). At `P14` the
//! owner judges a persona retirable and orders its retirement: the persona
//! scan records it first, then the ledger retires the slot, whose answer
//! wipes the keys, and the file save drops the pending record. Each step is
//! durable before the next, and the crash table (`STAKE_LIFECYCLE.md`
//! §6.0, "Retirement") says what the next open does between any two.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{ChainCount, PSlot};

use super::hosted_tests::settle;
use super::state::{Drained, Stage};
use super::tests::{answer_save, persona, planned, saved_record, SLOT};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::stake_engine::owner_test_world::{host, TestSources, TestWorld};
use crate::engine::stake_engine::test_fixtures::spawn_over;

/// A released persona at [`SLOT`], loaded from the ledger and the scan: it
/// is bonded, stopped, its release is matched, and the scan at open still
/// holds a coin of its own, so it loads exited, not drained.
fn released() -> Lifecycle {
    load(
        PendingPostBlock::empty(),
        |facts| {
            facts.stopped = BTreeSet::from([SLOT]);
            facts.released = BTreeSet::from([persona(3)]);
        },
        tick(199, true, false),
    )
    .0
}

/// Load `block` with the persona at [`SLOT`] bonded, the facts `more` sets,
/// and the scan's reading at open `snapshot`, which the load applies as one
/// tick. The effects are the load's.
fn load(
    block: PendingPostBlock,
    more: impl FnOnce(&mut LoadFacts),
    snapshot: Tick,
) -> (Lifecycle, Vec<Effect>) {
    let mut facts = LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3))]),
        ..LoadFacts::default()
    };
    more(&mut facts);
    Lifecycle::load(block, &facts, snapshot).expect("load")
}

/// A tick at `tip`: the persona holds a coin of its own when `own`, and the
/// scan holds a retired record for it when `retired`.
fn tick(tip: u64, own: bool, retired: bool) -> Tick {
    let scan = scanned_through(tip - 1);
    let scan = if own { scan.own_coin(7, SLOT, 1) } else { scan };
    Tick {
        tip: ChainCount::from_raw(tip),
        ledger: scan.ledger(),
        scan: scan.evidence(),
        retired: if retired {
            BTreeSet::from([persona(3)])
        } else {
            BTreeSet::new()
        },
        ..Tick::default()
    }
}

fn orders_retirement(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(e, Effect::RecordRetirement { slot, persona: id } if *slot == SLOT && *id == persona(3))
    })
}

fn asks_ledger_retire(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            Effect::Ledger {
                slot,
                ask: LedgerAsk::Retire,
            } if *slot == SLOT
        )
    })
}

fn at(lifecycle: &Lifecycle) -> Option<&Stage> {
    lifecycle.state.personas.get(&SLOT).map(|p| &p.stage)
}

/// A released persona is not retired while any coin of its own is live:
/// not before its last coin is spent, and not after a coin of its own
/// comes back to it at `P14`.
///
/// Red edit: drop the `owed_coins` check from `admit::retirable`, and the
/// tick whose coin came back orders the retirement.
#[test]
fn a_released_persona_is_not_retired_while_a_coin_of_its_own_is_live() {
    let mut lifecycle = released();
    assert!(!orders_retirement(
        &lifecycle.handle(WorldEvent::Tick(Box::new(tick(200, true, false))))
    ));
    assert_eq!(at(&lifecycle), Some(&Stage::Exited));
    lifecycle.handle(WorldEvent::Tick(Box::new(tick(201, false, false))));
    assert_eq!(at(&lifecycle), Some(&Stage::Drained(Drained::Released)));
    assert!(
        !orders_retirement(&lifecycle.handle(WorldEvent::Tick(Box::new(tick(202, true, false))))),
        "a coin of its own came back"
    );
    assert!(orders_retirement(
        &lifecycle.handle(WorldEvent::Tick(Box::new(tick(203, false, false))))
    ));
}

/// The owner retires in order: it orders the scan's record and asks nothing
/// else until the scan answers; then it asks the ledger, and only the
/// ledger's answer drops the persona, in one file save.
///
/// Red edit: have `P14`'s `C7` ask the ledger at once (`retire_in_ledger`)
/// in `persona::ended::drained_persona`, and the ledger is asked before
/// the scan has recorded anything.
#[test]
fn the_owner_retires_through_the_scan_then_the_ledger_then_the_file() {
    let mut lifecycle = released();
    lifecycle.handle(WorldEvent::Tick(Box::new(tick(200, false, false))));
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick(201, false, false))));
    assert!(orders_retirement(&effects), "{effects:?}");
    assert!(!asks_ledger_retire(&effects), "{effects:?}");
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick(202, false, false))));
    assert!(
        !orders_retirement(&effects) && !asks_ledger_retire(&effects),
        "parked: {effects:?}"
    );
    let effects = lifecycle.handle(WorldEvent::ScanRetired {
        slot: SLOT,
        recorded: true,
    });
    assert!(asks_ledger_retire(&effects), "{effects:?}");
    assert!(at(&lifecycle).is_some(), "the ledger has not answered");
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    answer_save(&mut lifecycle, &effects, true);
    assert!(at(&lifecycle).is_none(), "retired");
}

/// Crash table, the first row: the scan did not seal its record (the order
/// was lost, or its seal failed). Nothing durable changed; the persona is
/// where it was, and the next tick orders the retirement again.
///
/// Red edit: keep the park on `ScanRetired { recorded: false }` in
/// `persona::ended::parked`, and the retirement is never ordered again.
#[test]
fn a_retirement_the_scan_did_not_record_is_ordered_again() {
    let mut lifecycle = released();
    lifecycle.handle(WorldEvent::Tick(Box::new(tick(200, false, false))));
    assert!(orders_retirement(
        &lifecycle.handle(WorldEvent::Tick(Box::new(tick(201, false, false))))
    ));
    assert!(lifecycle
        .handle(WorldEvent::ScanRetired {
            slot: SLOT,
            recorded: false,
        })
        .is_empty());
    assert!(orders_retirement(
        &lifecycle.handle(WorldEvent::Tick(Box::new(tick(202, false, false))))
    ));
}

/// Crash table, the rows after the scan's seal: the open reads the scan's
/// retired record before the ledger's stop and the scan's matched release,
/// which its prune removed. A bonded, stopped persona the scan retired
/// loads at `P14`, starts no claim or release round, and the load's own
/// tick asks the ledger to retire it without ordering the scan again.
///
/// Red edit: drop the `facts.retired` check from `record::decode`'s bonded
/// loop, and the persona loads stopped and starts a claim round.
#[test]
fn a_released_persona_whose_retirement_a_crash_interrupted_is_finished() {
    let (lifecycle, effects) = load(
        PendingPostBlock::empty(),
        |facts| {
            facts.stopped = BTreeSet::from([SLOT]);
            facts.retired = BTreeSet::from([persona(3)]);
        },
        tick(200, false, true),
    );
    assert_eq!(at(&lifecycle), Some(&Stage::Drained(Drained::Released)));
    assert!(asks_ledger_retire(&effects), "{effects:?}");
    assert!(!orders_retirement(&effects), "{effects:?}");
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::StartRound { .. })),
        "{effects:?}"
    );
}

/// Crash table, the rows after the scan's seal, for an ended plan: the file
/// still holds the ended plan, which loads at `P14`, and the load's own tick
/// asks the ledger; its answer drops the plan in the file save.
///
/// Red edit: drop the retired loop that moves an ended plan to `P14` in
/// `record::decode`, and the plan loads ended and the load asks nothing.
#[test]
fn an_ended_plan_whose_retirement_a_crash_interrupted_is_finished() {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    let block = saved_record(&effects);
    answer_save(&mut lifecycle, &effects, true);
    let (mut lifecycle, effects) = Lifecycle::load(
        block,
        &LoadFacts {
            retired: BTreeSet::from([persona(3)]),
            ..LoadFacts::default()
        },
        tick(200, false, true),
    )
    .expect("load");
    assert!(
        matches!(at(&lifecycle), Some(Stage::Drained(Drained::Plan(_)))),
        "{:?}",
        at(&lifecycle)
    );
    assert!(asks_ledger_retire(&effects), "{effects:?}");
    assert!(!orders_retirement(&effects), "{effects:?}");
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    let dropped = saved_record(&effects);
    assert!(
        dropped.into_parts().ended_plans.is_empty(),
        "the ended plan leaves the file"
    );
}

/// Crash table, the rows after the ledger's save (before the wipe, and
/// before the file save), through the stake engine. The ledger lists no
/// bond for the slot, so the stake engine holds no keys for it; the file
/// still holds the ended plan. The owner loads it at `P14` and asks the
/// ledger again, and on its answer the file save drops the plan. The scan's
/// record is not ordered again, the wipe of a slot the engine does not
/// hold changes nothing, and the slot held beside it keeps its keys.
///
/// Red edit: drop `C6`'s delivery from `admit::tick_stage`
/// (`TickStage::Retired`), and the ended plan stays in the file.
#[tokio::test]
async fn an_ended_plan_the_ledger_already_retired_leaves_the_file_at_the_next_open() {
    const BESIDE: PSlot = PSlot::from_raw(0);
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    let block = saved_record(&effects);
    assert_eq!(
        block.ended_plans().len(),
        1,
        "the file holds the ended plan"
    );

    let stake = spawn_over(&[BESIDE.index()], &[]);
    let world = TestWorld::new(true);
    let sources = TestSources {
        pending: Some(block),
        retired: BTreeSet::from([persona(3)]),
        snapshot: tick(200, false, true),
        ..TestSources::default()
    };
    host(&stake, &sources, Arc::clone(&world)).await;
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        loop {
            settle().await;
            if stake
                .written()
                .is_some_and(|file| file.ended_plans().is_empty())
            {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the ended plan leaves the file within a minute");

    {
        let asked = world.asked.lock().expect("the test world's record");
        assert_eq!(
            asked.ledger,
            vec![(SLOT, LedgerAsk::Retire)],
            "the ledger is asked once, to retire the slot"
        );
        assert!(
            asked.retirements.is_empty(),
            "the scan's record is not ordered again: {:?}",
            asked.retirements
        );
    }
    assert!(
        stake.persona_canonical_id(BESIDE).await.is_ok(),
        "the slot held beside it keeps its keys"
    );
}
