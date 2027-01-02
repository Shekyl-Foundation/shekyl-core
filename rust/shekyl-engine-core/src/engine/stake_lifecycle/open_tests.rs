// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the open stake refuses and discards (`STAKE_LIFECYCLE_TABLES.md`
//! §6.1): a second stake while one is in flight or an ended one's coins
//! return, a funding built for a stake that ended, and the asks that belong
//! to another stage. Each assert reads the owner's effects.

use shekyl_engine_state::pending_post_block::{PendingPostParts, SlashedExit};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{BlockHeight, ChainCount, PSlot};
use shekyl_units::AtomicUnits;

use super::ending_tests::{proved, tick};
use super::tests::{
    answer_save, answers, empty, funded, gathering, loaded, persona, plan, plan_tick, planned,
    proving_post, save_of, saved_record, sent, signed, stake, DUE, FUNDING, SLOT,
};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

fn refused(ask: u64, refusal: Refusal) -> Vec<Effect> {
    vec![Effect::Answer {
        ask: AskId(ask),
        answer: Answer::Refused(refusal),
    }]
}

/// A stake on another slot than [`SLOT`]'s.
fn another_stake() -> UnfundedStake {
    UnfundedStake {
        p_slot: PSlot::from_raw(4),
        persona: persona(4),
        ..stake(1_000)
    }
}

fn ask_stake(ask: u64) -> WorldEvent {
    WorldEvent::Stake {
        ask: AskId(ask),
        stake: another_stake(),
    }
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

/// The held funds a gather answers with.
pub(super) fn held(opening: OpeningId) -> WorldEvent {
    WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(1_000),
            funds_returning: false,
            claimed: ChainCount::from_raw(140),
        },
    }
}

/// The funding a held gather started.
pub(super) fn funding_of(effects: &[Effect]) -> FundingId {
    effects
        .iter()
        .find_map(|e| match e {
            Effect::StartFunding { funding, .. } => Some(*funding),
            _ => None,
        })
        .expect("the funding starts")
}

pub(super) fn built(funding: FundingId) -> WorldEvent {
    WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Built {
            plan: plan(SLOT, persona(3), &[]),
        },
    }
}

/// `U1` against the personas' stages. A stake is refused as in flight
/// while any persona's stake is between its plan's save and its bond: the
/// plan before and after its funding is found, while its post is proved,
/// signed, signed again, and sent. It is refused as returning while a
/// withdrawn plan or a slashed exit still holds its coins. A bonded or a
/// stopped persona refuses nothing: the stake is saved and gathers. No
/// refusal saves.
///
/// Red edits: move `Stage::Sent` to the arm of `rules::stake_refusal` that
/// refuses nothing; move `Stage::Ended` there.
#[test]
fn a_stake_is_refused_while_one_is_in_flight_or_an_ended_ones_coins_return() {
    let mut resigning = proved(signed(FUNDING));
    let mut dark = plan_tick(DUE + 3);
    dark.onion_up.clear();
    let effects = resigning.handle(tick(dark));
    assert!(
        effects.iter().any(|e| matches!(
            e,
            Effect::StartRound {
                what: RoundKind::Resign { .. },
                ..
            }
        )),
        "the aged post is signed again: {effects:?}"
    );
    let in_flight = [
        ("its funding not found", unresolved()),
        ("planned", planned()),
        ("proving", proving_post().0),
        ("signed", proved(signed(FUNDING))),
        ("signed again", resigning),
        ("sent", sent()),
    ];
    for (name, mut lifecycle) in in_flight {
        assert_eq!(
            lifecycle.handle(ask_stake(9)),
            refused(9, Refusal::BondInFlight),
            "{name}"
        );
    }

    let mut withdrawn = planned();
    let effects = withdrawn.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut withdrawn, &effects, true);
    let slashed = Lifecycle::load(
        PendingPostBlock::from_parts(PendingPostParts {
            slashed_exits: vec![SlashedExit {
                p_slot: SLOT,
                persona: persona(3),
                noted_at: BlockHeight::from_raw(100),
            }],
            ..PendingPostParts::default()
        }),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("the file loads")
    .0;
    for (name, mut lifecycle) in [("withdrawn", withdrawn), ("slashed", slashed)] {
        assert_eq!(
            lifecycle.handle(ask_stake(9)),
            refused(9, Refusal::EndedStakeReturning),
            "{name}"
        );
    }

    for (name, mut lifecycle) in [("bonded", loaded(false)), ("stopped", loaded(true))] {
        let effects = lifecycle.handle(ask_stake(9));
        assert_eq!(
            saved_record(&effects).unfunded(),
            Some(&another_stake()),
            "{name}: the stake is saved"
        );
        let commit = answer_save(&mut lifecycle, &effects, true);
        assert!(
            commit
                .iter()
                .any(|e| matches!(e, Effect::StartGather { .. })),
            "{name}: it gathers on the commit: {commit:?}"
        );
    }
}

/// A funding built for a stake that is no longer the open one is
/// discarded: the owner ends it and does nothing else, with no ledger ask,
/// no save and no persona. So for a stake cancelled while its funding was
/// built, with nothing open, with the next stake gathering, and with the
/// next stake building its own funding, which is still taken.
///
/// Red edits: take any built funding as the building stake's own (drop
/// `built != funding` from `open::building`); answer nothing to a funding
/// built with no stake open.
#[test]
fn a_funding_built_for_a_stake_that_ended_is_discarded() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    lifecycle.handle(tick(Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ..Tick::default()
    }));
    let old = funding_of(&lifecycle.handle(held(opening)));
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(2) });
    assert!(effects.contains(&Effect::EndFunding { funding: old }));
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Cancelled)]);

    let discarded = vec![Effect::EndFunding { funding: old }];
    assert_eq!(lifecycle.handle(built(old)), discarded, "nothing open");
    assert_eq!(
        lifecycle.handle(WorldEvent::Unstake {
            ask: AskId(3),
            slot: SLOT,
        }),
        refused(3, Refusal::Stage),
        "the discarded funding made no persona"
    );

    // The next stake: gathering, then building its own funding.
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(4),
        stake: stake(1_000),
    });
    let commit = answer_save(&mut lifecycle, &effects, true);
    let opening = commit
        .iter()
        .find_map(|e| match e {
            Effect::StartGather { opening, .. } => Some(*opening),
            _ => None,
        })
        .expect("the next stake gathers");
    assert_eq!(lifecycle.handle(built(old)), discarded, "while gathering");
    let new = funding_of(&lifecycle.handle(held(opening)));
    assert_ne!(new, old);
    assert_eq!(lifecycle.handle(built(old)), discarded, "while building");
    assert_eq!(
        lifecycle.handle(built(new)),
        vec![Effect::Ledger {
            slot: SLOT,
            ask: LedgerAsk::RecordBond,
        }],
        "the stake's own funding is taken"
    );
}

/// `U4` at `O1` and `O2`, and `U2`, `U3`, `U4` at `O0`. A withdrawal names
/// a persona: for a stake that has none yet it is refused, while the stake
/// gathers, while its funding is built, and while its bond record is with
/// the ledger, where a cancel is refused too. The stake stays each time.
/// With nothing open, an agreement, a cancel and a withdrawal are refused;
/// so is a cancel once the plan's save has committed, and the plan stays.
///
/// Red edits: answer `BondConfirming` from the gathering stake's `Unstake`
/// arm; answer `Superseded` from `open::none`'s arm for the three asks.
#[test]
fn a_withdrawal_of_an_open_stake_and_a_cancel_with_nothing_open_are_refused() {
    let unstake = |ask: u64| WorldEvent::Unstake {
        ask: AskId(ask),
        slot: SLOT,
    };
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    lifecycle.handle(tick(Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ..Tick::default()
    }));
    assert_eq!(lifecycle.handle(unstake(2)), refused(2, Refusal::Stage));
    assert_eq!(
        lifecycle.handle(WorldEvent::Poke),
        vec![Effect::PokeGather { opening }],
        "the stake still gathers"
    );

    let funding = funding_of(&lifecycle.handle(held(opening)));
    assert_eq!(lifecycle.handle(unstake(3)), refused(3, Refusal::Stage));
    let parked = lifecycle.handle(built(funding));
    assert_eq!(
        parked,
        vec![Effect::Ledger {
            slot: SLOT,
            ask: LedgerAsk::RecordBond,
        }],
        "the stake still builds"
    );
    assert_eq!(lifecycle.handle(unstake(4)), refused(4, Refusal::Stage));
    assert_eq!(
        lifecycle.handle(WorldEvent::Cancel { ask: AskId(5) }),
        refused(5, Refusal::Stage),
        "the bond record is with the ledger"
    );
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert_eq!(
        saved_record(&effects).plans().len(),
        1,
        "the stake went on to its plan"
    );
    let seq = save_of(&effects);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(
        lifecycle.handle(WorldEvent::Cancel { ask: AskId(6) }),
        refused(6, Refusal::Stage),
        "the plan is saved: nothing is open to cancel"
    );
    let effects = lifecycle.handle(tick(plan_tick(140)));
    assert_eq!(
        saved_record(&effects).plans().len(),
        1,
        "the plan stays and takes its funding"
    );

    let mut nothing_open = empty();
    assert_eq!(
        nothing_open.handle(WorldEvent::Confirm {
            ask: AskId(1),
            opening,
            amount: AtomicUnits::from_raw(1_000),
        }),
        refused(1, Refusal::Stage)
    );
    assert_eq!(
        nothing_open.handle(WorldEvent::Cancel { ask: AskId(2) }),
        refused(2, Refusal::Stage)
    );
    assert_eq!(nothing_open.handle(unstake(3)), refused(3, Refusal::Stage));
}
