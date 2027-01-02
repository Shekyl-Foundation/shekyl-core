// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A plan's funding and an ended stake's coins
//! (`STAKE_LIFECYCLE_TABLES.md` §6.2, `C4`, `C7`, `D1`, `D3`): which
//! outputs a plan adopts, a send that cannot land, when an ended plan and a
//! slashed exit hold no coins, and what a retirement leaves in the file.
//! Each assert reads the owner's effects: its saves, the rounds it starts,
//! and the retirement it orders.

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingPostParts, PlanEnding, RecordKind, SlashedExit,
};
use shekyl_types::{BlockHeight, ChainCount, GlobalOutputIndex, PSlot, TxHash};

use super::ending_tests::tick;
use super::state::Kind;
use super::tests::{
    answer_save, claim_tick, empty, epoch_after, funded, persona, planned, read_no_claim,
    saved_record, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::{final_ledger, scanned_through};

/// The transaction the fixture's plan names as its funding.
const FUNDING_TX: TxHash = TxHash::from_bytes([0x57; 32]);

fn saves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Save { .. }))
}

fn saved_parts(effects: &[Effect]) -> PendingPostParts {
    saved_record(effects).into_parts()
}

fn gindexes(raw: &[u64]) -> Vec<GlobalOutputIndex> {
    raw.iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect()
}

/// The persona at [`SLOT`] with its plan saved and its funding not yet
/// found (`P1`).
fn unresolved() -> Lifecycle {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    lifecycle
}

/// Withdraw the stake at [`SLOT`], saved.
fn withdraw(lifecycle: &mut Lifecycle) {
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(lifecycle, &effects, true);
}

/// The reservation of the drain round `effects` start, if they start one.
fn drain_round(effects: &[Effect]) -> Option<(RoundId, Vec<GlobalOutputIndex>)> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what:
                RoundKind::Record {
                    kind: Kind::Drain,
                    reserved,
                },
            ..
        } => Some((*round, reserved.clone())),
        _ => None,
    })
}

/// Whether the owner orders the retirement of the persona at `slot` within
/// two ticks of `at`: the first finds it holding no coins, the second
/// orders the retirement. The wallet's chain holds the scan's frontier
/// final, so the tick's own evidence is what decides.
fn retires(lifecycle: &mut Lifecycle, slot: PSlot, at: &Tick) -> bool {
    let mut at = at.clone();
    if let Some(frontier) = at.scan.frontier() {
        at.ledger = final_ledger(frontier.to_raw());
    }
    (0..2).any(|_| {
        lifecycle
            .handle(tick(at.clone()))
            .iter()
            .any(|e| matches!(e, Effect::RecordRetirement { slot: s, .. } if *s == slot))
    })
}

/// `C4`: a plan adopts the outputs its own funding transaction paid its
/// persona, and no other coin at the slot. A coin another transaction sent
/// there changes nothing. The funding's outputs are saved on the plan with
/// the highest of their blocks, and a further output of that transaction
/// seen later is not added. An ended plan awaiting its funding adopts it
/// the same way, stops awaiting, and its drain reserves that funding alone.
///
/// Red edits: drop the transaction from `admit::funding_found`'s filter;
/// leave `awaiting_funding` set when an ended plan's funding is found.
#[test]
fn only_the_plans_own_funding_is_adopted() {
    let stray = Tick {
        tip: ChainCount::from_raw(140),
        scan: scanned_through(139).coin(99, SLOT, 5).evidence(),
        ..Tick::default()
    };
    let found = |tip: u64, further: bool| {
        let mut scan = scanned_through(tip - 1)
            .coin(99, SLOT, 5)
            .paid(11, SLOT, FUNDING_TX, 120, 138)
            .paid(13, SLOT, FUNDING_TX, 125, 139);
        if further {
            scan = scan.paid(14, SLOT, FUNDING_TX, 130, 140);
        }
        Tick {
            tip: ChainCount::from_raw(tip),
            scan: scan.evidence(),
            ..Tick::default()
        }
    };

    let mut lifecycle = unresolved();
    let effects = lifecycle.handle(tick(stray.clone()));
    assert!(!saves(&effects), "another transaction's coin: {effects:?}");
    let effects = lifecycle.handle(tick(found(140, false)));
    let parts = saved_parts(&effects);
    assert_eq!(parts.plans[0].funding_gindexes, gindexes(&[11, 13]));
    assert_eq!(parts.plans[0].funded_through, BlockHeight::from_raw(125));
    answer_save(&mut lifecycle, &effects, true);
    let effects = lifecycle.handle(tick(found(141, true)));
    assert!(!saves(&effects), "a further output: {effects:?}");

    // The plan withdrawn before its funding was found.
    let mut lifecycle = unresolved();
    withdraw(&mut lifecycle);
    let effects = lifecycle.handle(tick(stray));
    assert!(!saves(&effects), "another transaction's coin: {effects:?}");
    let effects = lifecycle.handle(tick(found(140, false)));
    let parts = saved_parts(&effects);
    assert_eq!(parts.ended_plans[0].funding_gindexes, gindexes(&[11, 13]));
    assert_eq!(
        parts.ended_plans[0].funded_through,
        BlockHeight::from_raw(125)
    );
    assert_eq!(parts.ended_plans[0].awaiting_funding, None);
    // The tick goes on once the save has answered, and starts the drain.
    let commit = answer_save(&mut lifecycle, &effects, true);
    let (_, reserved) = drain_round(&commit).expect("the found funding is drained");
    assert_eq!(reserved, gindexes(&[11, 13]));
    let effects = lifecycle.handle(tick(found(141, true)));
    assert!(!saves(&effects), "a further output: {effects:?}");
    assert!(drain_round(&effects).is_none(), "one drain: {effects:?}");
}

/// `F3` and `D3` at `P1`: a funding send that was not sent, was not
/// followed, or can no longer land ends the plan as unfunded. The ended
/// plan awaits no funding and holds none, the outcome is written as never
/// sent, the persona's serving ends, and with nothing to drain the persona
/// is retired.
///
/// Red edit: let an unfunded ending await its funding (drop the `Unfunded`
/// test from `persona::end_plan`).
#[test]
fn a_send_that_cannot_land_ends_the_plan_unfunded_with_nothing_to_drain() {
    let settled = |fate| WorldEvent::FundingSettled { slot: SLOT, fate };
    let cases = [
        ("not sent", settled(event::FundingSent::NotSent)),
        ("not followed", settled(event::FundingSent::NotFollowed)),
        (
            "cannot land",
            WorldEvent::Fates(BTreeMap::from([(SLOT, FundingFateSeen::Unfunded)])),
        ),
    ];
    for (name, event) in cases {
        let mut lifecycle = unresolved();
        let effects = lifecycle.handle(event);
        let parts = saved_parts(&effects);
        assert!(parts.plans.is_empty(), "{name}");
        assert_eq!(parts.ended_plans.len(), 1, "{name}");
        let ended = &parts.ended_plans[0];
        assert_eq!(ended.ending, PlanEnding::Unfunded, "{name}");
        assert_eq!(ended.awaiting_funding, None, "{name}");
        assert!(ended.funding_gindexes.is_empty(), "{name}");
        assert_eq!(parts.outcomes.len(), 1, "{name}");
        assert_eq!(parts.outcomes[0].kind, RecordKind::Post, "{name}");
        assert_eq!(parts.outcomes[0].outcome, OutcomeKind::Unfunded, "{name}");
        assert!(!parts.outcomes[0].sent, "{name}");
        assert!(
            effects.contains(&Effect::EndServing { slot: SLOT }),
            "{name}: {effects:?}"
        );
        answer_save(&mut lifecycle, &effects, true);
        assert!(
            retires(&mut lifecycle, SLOT, &claim_tick(200, &[])),
            "{name}: nothing to drain"
        );
    }
}

/// `C7` at `P12`: an ended plan holds no coins, and is retired, only once
/// the scan has covered its funding's block, no drain of it is live and no
/// funding is awaited. The scan short of the funding's block holds it; its
/// funding unspent starts its drain; the drain's round holds it after the
/// coin is gone; the round over, it is retired. A plan withdrawn before
/// its funding was found is held while the funding is awaited, and retired
/// once the send is known not to land.
///
/// Red edits, each in the `Ended` arm of `admit::holds_no_coins`: drop the
/// scan's coverage; drop the drain; drop the awaited funding.
#[test]
fn an_ended_plan_is_retired_only_once_covered_with_no_drain_and_nothing_awaited() {
    // Withdrawn with its funding, output 11 in block 120, found.
    let mut lifecycle = planned();
    withdraw(&mut lifecycle);
    let short = Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(119).evidence(),
        ..Tick::default()
    };
    assert!(
        !retires(&mut lifecycle, SLOT, &short),
        "the scan is short of the funding's block"
    );
    let unspent = Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).coin(11, SLOT, 1_000).evidence(),
        ..Tick::default()
    };
    let effects = lifecycle.handle(tick(unspent));
    let (round, reserved) = drain_round(&effects).expect("the unspent funding is drained");
    assert_eq!(reserved, gindexes(&[11]));
    let gone = claim_tick(201, &[]);
    assert!(
        !retires(&mut lifecycle, SLOT, &gone),
        "the drain's round is live"
    );
    lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Failed,
        reading: None,
    });
    assert!(retires(&mut lifecycle, SLOT, &gone), "nothing holds it");

    // Withdrawn before its funding was found.
    let mut lifecycle = unresolved();
    withdraw(&mut lifecycle);
    let covered = claim_tick(200, &[]);
    assert!(
        !retires(&mut lifecycle, SLOT, &covered),
        "the funding is awaited"
    );
    let effects = lifecycle.handle(WorldEvent::Fates(BTreeMap::from([(
        SLOT,
        FundingFateSeen::Unfunded,
    )])));
    assert_eq!(saved_parts(&effects).ended_plans[0].awaiting_funding, None);
    answer_save(&mut lifecycle, &effects, true);
    assert!(
        retires(&mut lifecycle, SLOT, &covered),
        "nothing is awaited"
    );
}

/// The slot of the second slashed persona.
const OTHER: PSlot = PSlot::from_raw(5);

pub(super) fn slashed_exit(slot: PSlot, id: u8, noted_at: u64) -> SlashedExit {
    SlashedExit {
        p_slot: slot,
        persona: persona(id),
        noted_at: BlockHeight::from_raw(noted_at),
    }
}

pub(super) fn load_slashed(exits: Vec<SlashedExit>) -> Lifecycle {
    Lifecycle::load(
        PendingPostBlock::from_parts(PendingPostParts {
            slashed_exits: exits,
            ..PendingPostParts::default()
        }),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("the file loads")
    .0
}

/// `C7` at `P13`: a slashed exit holds no coins, and is retired, only once
/// the scan has covered the block its finding was noted at, the persona
/// holds no coin of its own and no drain of it is live. The scan short of
/// the finding holds it; a coin of its own is read for claims and then
/// drained; the drain's round holds it after the coin is gone; the round
/// over, the owner orders its retirement.
///
/// Red edits, each in the `Slashed` arm of `admit::holds_no_coins`: drop
/// the scan's coverage; drop the drain.
#[test]
fn a_slashed_exit_is_retired_only_once_covered_with_no_coin_and_no_drain() {
    let noted_at = 40_000;
    let mut lifecycle = load_slashed(vec![slashed_exit(SLOT, 3, noted_at)]);
    assert!(
        !retires(&mut lifecycle, SLOT, &claim_tick(noted_at, &[])),
        "the scan is short of the finding"
    );

    let tip = noted_at + 1;
    let holding = claim_tick(tip, &[7]);
    read_no_claim(&mut lifecycle, holding.clone(), epoch_after(tip));
    let effects = lifecycle.handle(tick(holding));
    let (round, reserved) = drain_round(&effects).expect("its coin is drained");
    assert_eq!(reserved, gindexes(&[7]));
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::RecordRetirement { .. })),
        "it holds a coin: {effects:?}"
    );
    let gone = claim_tick(tip, &[]);
    assert!(
        !retires(&mut lifecycle, SLOT, &gone),
        "the drain's round is live"
    );
    lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Failed,
        reading: None,
    });
    assert!(retires(&mut lifecycle, SLOT, &gone), "nothing holds it");
}

/// `D1` at `P15`: a retirement drops the retired persona's finding from
/// the file in its one save and leaves every other. Two slashed exits: the
/// first is retired through the scan, the ledger and the file, and the
/// save holds the second alone; the second's retirement leaves none.
///
/// Red edit: leave the retired persona in the state (drop the `remove`
/// from the `Retire` arm of `persona::ended::parked`).
#[test]
fn a_retired_slashed_exit_leaves_the_file_and_the_other_stays() {
    let mut lifecycle = load_slashed(vec![
        slashed_exit(SLOT, 3, 100),
        slashed_exit(OTHER, 5, 100),
    ]);
    let at = Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ledger: final_ledger(199),
        ..Tick::default()
    };
    let effects: Vec<Effect> = (0..2)
        .flat_map(|_| lifecycle.handle(tick(at.clone())))
        .collect();
    for (slot, id) in [(SLOT, 3), (OTHER, 5)] {
        assert!(
            effects.contains(&Effect::RecordRetirement {
                slot,
                persona: persona(id),
            }),
            "{effects:?}"
        );
    }

    let mut retire = |slot: PSlot| {
        let effects = lifecycle.handle(WorldEvent::ScanRetired {
            slot,
            recorded: true,
        });
        assert_eq!(
            effects,
            vec![Effect::Ledger {
                slot,
                ask: LedgerAsk::Retire,
            }]
        );
        let effects = lifecycle.handle(WorldEvent::Ledger { slot, ok: true });
        let parts = saved_parts(&effects);
        answer_save(&mut lifecycle, &effects, true);
        parts
    };
    let parts = retire(SLOT);
    assert_eq!(parts.slashed_exits.len(), 1, "the other's finding stays");
    assert_eq!(parts.slashed_exits[0].p_slot, OTHER);
    assert_eq!(parts.slashed_exits[0].persona, persona(5));
    let parts = retire(OTHER);
    assert!(parts.slashed_exits.is_empty());
}
