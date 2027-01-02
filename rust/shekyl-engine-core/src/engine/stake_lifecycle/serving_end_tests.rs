// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `C12`: the owner records a stopped persona's serving end once the
//! serving lane shows its host down and gone, and a release held for that
//! record waits for it, not for a reading of the bond record.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_types::{BlockHeight, PSlot};

use super::event::{HeldCause, ReleaseWait, WorldEvent};
use super::release_wait_tests::{next_epoch_tip, not_ready_at, read_fresh, starts_at};
use super::tests::{loaded, release_started, release_tick, SLOT};
use super::*;

/// A tick at `tip` carrying the serving lane's reading and the ledger's
/// recorded serving ends.
fn serving_tick(tip: u64, down: bool, recorded: Option<u64>) -> Tick {
    Tick {
        serving_down: if down {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        serving_ends: recorded
            .map(|end| BTreeMap::from([(SLOT, BlockHeight::from_raw(end))]))
            .unwrap_or_default(),
        ..release_tick(tip)
    }
}

/// The serving ends a tick's effects record.
fn recorded(effects: &[Effect]) -> Vec<(PSlot, BlockHeight)> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::RecordServingEnd { slot, tip } => Some((*slot, *tip)),
            _ => None,
        })
        .collect()
}

/// A bonded persona is stopped: the stop saves, and the persona stops
/// serving. Its serving end is recorded at the tip of the first tick whose
/// lane shows the host down and gone, and asked for again on each tick the
/// ledger does not yet carry it; once it does, nothing more is asked.
///
/// Red edit: drop the `serving_down` filter of `TickStage::ServingEnds` in
/// `admit.rs`, and the tick whose host is still up records an end.
#[test]
fn a_stopped_persona_s_serving_end_is_recorded_once_its_host_is_down() {
    let mut lifecycle = loaded(false);
    lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(1),
        slot: SLOT,
    });
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert!(
        effects
            .iter()
            .any(|e| matches!(e, Effect::EndServing { slot } if *slot == SLOT)),
        "the stop ends serving: {effects:?}"
    );
    let mut tick = |tip, down, end| {
        recorded(&lifecycle.handle(WorldEvent::Tick(Box::new(serving_tick(tip, down, end)))))
    };
    let seen = vec![
        tick(200, false, None),
        tick(201, true, None),
        tick(202, true, None),
        tick(203, true, Some(200)),
    ];
    assert_eq!(
        seen,
        vec![
            vec![],
            vec![(SLOT, BlockHeight::from_raw(200))],
            vec![(SLOT, BlockHeight::from_raw(201))],
            vec![],
        ],
        "host up: none; down: the tick's tip, again until the ledger carries it; recorded: none"
    );
}

/// A bonded persona serves on: a host seen down records no serving end.
///
/// Red edit: drop the `Stage::Stopped` filter of `TickStage::ServingEnds`
/// in `admit.rs`, and the bonded persona's cell is handed the event it
/// cannot take (the defect the owner raises).
#[test]
fn a_bonded_persona_records_no_serving_end() {
    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(serving_tick(200, true, None))));
    assert!(
        recorded(&effects).is_empty()
            && !effects.iter().any(|e| matches!(e, Effect::Defect { .. })),
        "{effects:?}"
    );
}

/// A release held because the persona's serving end is not recorded waits
/// for that record: a fresh reading of the bond record does not lift it,
/// and the first tick carrying the end does.
///
/// Red edits: answer `false` for `HeldCause::ServingEndNotRecorded` in
/// `rules::release_wait_over`, and the release never starts; clear every
/// held cause in `records::note_reading`, and the reading starts it.
#[test]
fn a_release_held_for_its_serving_end_waits_for_the_record() {
    let tip = 40_000;
    let mut lifecycle = not_ready_at(tip, ReleaseWait::Held(HeldCause::ServingEndNotRecorded));
    let next = next_epoch_tip(tip);
    assert!(!starts_at(&mut lifecycle, tip + 1), "held");
    read_fresh(&mut lifecycle, next);
    assert!(
        !starts_at(&mut lifecycle, next),
        "a reading does not record the serving end"
    );
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(serving_tick(
        next,
        true,
        Some(tip),
    ))));
    assert!(
        release_started(&effects),
        "the recorded end lifts it: {effects:?}"
    );
}
