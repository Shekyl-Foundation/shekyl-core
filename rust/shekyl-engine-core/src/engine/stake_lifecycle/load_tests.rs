// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the owner's load refuses, and what a round's start holds a loaded
//! record's coins from (`STAKE_LIFECYCLE.md` §6.0, "Spawn"). The pending
//! file is data: `PendingPostBlock::from_parts` checks nothing, so the load
//! and each round's start are the only checks a file meets.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    PendingEmissionClaim, PendingPostParts, PendingPostState, PendingRelease,
};
use shekyl_engine_state::{EndedPlan, PendingBondPost, PlanEnding, PlannedPosture};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex};

use super::state::Kind;
use super::tests::{claim_round, claim_tick, persona, plan, SLOT};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

/// The tip the ticks here are read at, and a reference a record sent
/// shortly before it carries: its end date is not reached.
const TIP: u64 = 40_000;
const REFERENCE: BlockHeight = BlockHeight::from_raw(39_990);

fn gindex(raw: u64) -> GlobalOutputIndex {
    GlobalOutputIndex::from_raw(raw)
}

fn sent_once() -> PendingPostState {
    PendingPostState::Dispatched {
        at: ChainCount::from_raw(TIP - 5),
        attempts: 1,
    }
}

fn claim(id: u8, coin: u64) -> PendingEmissionClaim {
    PendingEmissionClaim {
        persona: persona(id),
        tx_bytes: vec![id; 3],
        spent_gindexes: vec![gindex(coin)],
        state: sent_once(),
        reference_height: REFERENCE,
        terminal: None,
    }
}

fn release(id: u8, coin: u64) -> PendingRelease {
    PendingRelease {
        persona: persona(id),
        tx_bytes: vec![id; 3],
        funding_gindexes: vec![gindex(coin)],
        state: sent_once(),
        reference_height: REFERENCE,
        terminal: None,
    }
}

/// The ledger's bond of the persona at [`SLOT`], stopped or serving.
fn bonded(stopped: bool) -> LoadFacts {
    LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3))]),
        stopped: if stopped {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        ..LoadFacts::default()
    }
}

/// Whether the file `parts` make loads beside `facts`.
fn loads(parts: PendingPostParts, facts: &LoadFacts) -> Result<(), LoadError> {
    Lifecycle::load(PendingPostBlock::from_parts(parts), facts, Tick::default()).map(|_| ())
}

/// The reservation of the round of `kind` a tick started, if it started one.
pub(super) fn round_over(effects: &[Effect], kind: Kind) -> Option<Vec<GlobalOutputIndex>> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            what:
                RoundKind::Record {
                    kind: started,
                    reserved,
                },
            ..
        } if *started == kind => Some(reserved.clone()),
        _ => None,
    })
}

/// `L1`: a file holding two stakes on one slot makes no state, and the
/// owner does not load. A persona has one stage; a plan and a signed post
/// of one slot would be two. Red edit: let the later stake replace the
/// earlier in `record::decode`'s `put`.
#[test]
fn a_file_with_two_stakes_on_one_slot_does_not_load() {
    let the_plan = || plan(SLOT, persona(3), &[11]);
    let one = PendingPostParts {
        plans: vec![the_plan()],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(one, &LoadFacts::default()), Ok(()));

    let two = PendingPostParts {
        plans: vec![the_plan()],
        posts: vec![PendingBondPost {
            p_slot: SLOT,
            persona: persona(3),
            tx_bytes: vec![9; 4],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(150),
            funded_through: BlockHeight::from_raw(90),
            funding_gindexes: vec![gindex(12)],
            state: PendingPostState::Pending,
            reference_height: BlockHeight::from_raw(150),
            terminal: None,
            wait: None,
        }],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(two, &LoadFacts::default()), Err(LoadError::SlotTwice));
}

/// `L1`: a record of a persona with no stake in the file and no bond in the
/// ledger has nothing to belong to, and the owner does not load. The same
/// record beside the ledger's bond loads. Red edit: skip a record whose
/// persona `record::decode` does not find.
#[test]
fn a_file_with_a_record_of_no_persona_does_not_load() {
    let a_claim = || PendingPostParts {
        claims: vec![claim(3, 7)],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(a_claim(), &bonded(false)), Ok(()));
    assert_eq!(
        loads(a_claim(), &LoadFacts::default()),
        Err(LoadError::UnknownPersona)
    );
}

/// `L1`: one live record of a kind for a persona. A file holding two claims
/// of one persona makes no state. Red edit: keep the later record in
/// `record::decode` and return no error.
#[test]
fn a_file_with_two_records_of_one_kind_for_a_persona_does_not_load() {
    let one = PendingPostParts {
        claims: vec![claim(3, 7)],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(one, &bonded(false)), Ok(()));

    let two = PendingPostParts {
        claims: vec![claim(3, 7), claim(3, 8)],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(two, &bonded(false)), Err(LoadError::RecordTwice));
}

/// `L1`: an output is reserved once (`Disjoint reservations`). A file in
/// which a persona's claim and its release hold one coin makes no state,
/// and neither does one in which a record holds the funding a plan holds.
/// The legacy block did not check this at its load; the owner's rounds
/// rest on it (Rick, 2027-01-02). Red edit: drop the `ReservedTwice` check
/// from `record::decode`.
#[test]
fn a_file_that_reserves_one_output_twice_does_not_load() {
    let apart = PendingPostParts {
        claims: vec![claim(3, 7)],
        releases: vec![release(3, 8)],
        ..PendingPostParts::default()
    };
    assert_eq!(loads(apart, &bonded(true)), Ok(()));

    let two_records = PendingPostParts {
        claims: vec![claim(3, 7)],
        releases: vec![release(3, 7)],
        ..PendingPostParts::default()
    };
    assert_eq!(
        loads(two_records, &bonded(true)),
        Err(LoadError::ReservedTwice)
    );

    let a_record_and_a_plan = PendingPostParts {
        plans: vec![plan(SLOT, persona(3), &[11])],
        claims: vec![claim(3, 11)],
        ..PendingPostParts::default()
    };
    assert_eq!(
        loads(a_record_and_a_plan, &LoadFacts::default()),
        Err(LoadError::ReservedTwice)
    );
}

/// Disjoint reservations at a claim's start: the round takes the coins no
/// other record holds. The stopped persona's release in the file holds coin
/// 7, so the claim over its coins 7 and 8 reserves 8 alone. Red edit: drop
/// the `taken` filter from `admit`'s `Claims` stage.
#[test]
fn a_claim_reserves_no_coin_a_loaded_record_holds() {
    let parts = PendingPostParts {
        releases: vec![release(3, 7)],
        ..PendingPostParts::default()
    };
    let (mut lifecycle, _) = Lifecycle::load(
        PendingPostBlock::from_parts(parts),
        &bonded(true),
        Tick::default(),
    )
    .expect("the file loads");
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(TIP, &[7, 8]))));
    let (_, reserved) = claim_round(&effects).expect("the claim starts");
    assert_eq!(reserved, vec![gindex(8)], "{effects:?}");
}

/// Disjoint reservations at a drain's start: no round starts over a coin
/// another record holds. An ended plan's funding, coin 11, starts its
/// drain. With a release in the file holding that coin, no drain starts.
/// An ended plan's funding is reserved only once its drain takes it, so
/// the load's check passes this file, and the round's start is the check.
/// Red edit: drop `inputs_free` from `admit`'s `Drains` stage.
#[test]
fn a_drain_starts_over_no_coin_a_loaded_record_holds() {
    let ended = || EndedPlan {
        p_slot: SLOT,
        persona: persona(3),
        ending: PlanEnding::Withdrawn,
        funding_gindexes: vec![gindex(11)],
        funded_through: BlockHeight::from_raw(90),
        awaiting_funding: None,
    };
    let drain_of = |parts: PendingPostParts| {
        let (mut lifecycle, _) = Lifecycle::load(
            PendingPostBlock::from_parts(parts),
            &LoadFacts::default(),
            Tick::default(),
        )
        .expect("the file loads");
        let tick = Tick {
            tip: ChainCount::from_raw(TIP),
            scan: scanned_through(TIP - 1).coin(11, SLOT, 1_000).evidence(),
            ..Tick::default()
        };
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
        round_over(&effects, Kind::Drain)
    };

    assert_eq!(
        drain_of(PendingPostParts {
            ended_plans: vec![ended()],
            ..PendingPostParts::default()
        }),
        Some(vec![gindex(11)])
    );
    assert_eq!(
        drain_of(PendingPostParts {
            ended_plans: vec![ended()],
            releases: vec![release(3, 11)],
            ..PendingPostParts::default()
        }),
        None
    );
}
