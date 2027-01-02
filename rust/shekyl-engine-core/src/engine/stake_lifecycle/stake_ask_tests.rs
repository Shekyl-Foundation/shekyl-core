// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Rules of the open stake and of the user's asks that no other file here pins.

use std::collections::BTreeMap;

use shekyl_engine_state::pending_post_block::PendingPostParts;
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{ChainCount, PSlot};
use shekyl_units::AtomicUnits;

use super::ending_tests::gathering_at;
use super::funding_tests::fundings_ended;
use super::open_tests::{built, funding_of, held};
use super::state::{Open, Stage};
use super::tests::{
    acts, answer_save, answers, empty, funded, gathering, persona, saved_record, stake, SLOT,
};
use super::*;

/// A gather's answer for `opening`: every shard is held, at `need`.
fn held_at(opening: OpeningId, need: u64) -> WorldEvent {
    WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(need),
            funds_returning: false,
            claimed: ChainCount::from_raw(140),
        },
    }
}

/// The funding `effects` start, with the opening and the stake it is built
/// for.
fn funding_started(effects: &[Effect]) -> Option<(FundingId, OpeningId, UnfundedStake)> {
    effects.iter().find_map(|e| match e {
        Effect::StartFunding {
            funding,
            opening,
            stake,
            ..
        } => Some((*funding, *opening, stake.clone())),
        _ => None,
    })
}

fn refused(ask: u64, refusal: Refusal) -> Vec<Effect> {
    vec![Effect::Answer {
        ask: AskId(ask),
        answer: Answer::Refused(refusal),
    }]
}

/// The ledger is asked to record the bond of the funding built for
/// [`SLOT`], and nothing else.
fn bond_asked() -> Vec<Effect> {
    vec![Effect::Ledger {
        slot: SLOT,
        ask: LedgerAsk::RecordBond,
    }]
}

/// `L2` and `L3` at `O1`: a close while the stake's shards are gathered
/// ends the gather round and does nothing else. Nothing is saved, so the
/// file keeps the stake as it holds it. Red edit: answer `Step::none()` to
/// `Close` in `open::gathering`.
#[test]
fn a_close_while_shards_are_gathered_ends_the_gather() {
    for (name, close) in [
        ("close", WorldEvent::Close),
        ("shutdown", WorldEvent::Shutdown),
    ] {
        let mut lifecycle = empty();
        let opening = gathering(&mut lifecycle);
        assert_eq!(
            lifecycle.handle(close),
            vec![Effect::EndGather { opening }],
            "{name}"
        );
        assert!(
            matches!(&lifecycle.state.open, Open::Gathering(open) if open.stake == stake(1_000)),
            "{name}: the stake stays"
        );
    }
}

/// `G1` and `G2` of another opening (`SLO-C4`): a gather's answer that
/// names an opening other than the open one changes nothing, whatever it
/// says. So with nothing open, while the stake that took its place
/// gathers, and while that stake's funding is built. Held, it starts no
/// funding and asks for no agreement; unheld, it ends no stake. The open
/// stake's own answer then funds it, still agreed to. Red edit: drop the
/// `*seen == opening` guard from the `Gathered` arm of `open::gathering`.
#[test]
fn a_gather_answer_for_a_replaced_opening_changes_nothing() {
    let (mut lifecycle, replaced) = gathering_at(Some(199));
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(2) });
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Cancelled)]);

    let late = [
        ("held", held_at(replaced, 1_000)),
        ("held at a higher need", held_at(replaced, 2_000)),
        (
            "unheld",
            WorldEvent::Gathered {
                opening: replaced,
                result: GatherResult::Unheld,
            },
        ),
    ];
    for (name, answer) in &late {
        assert_eq!(
            lifecycle.handle(answer.clone()),
            Vec::new(),
            "nothing open: {name}"
        );
    }

    let opening = gathering(&mut lifecycle);
    assert_ne!(opening, replaced);
    for (name, answer) in &late {
        assert_eq!(
            lifecycle.handle(answer.clone()),
            Vec::new(),
            "gathering: {name}"
        );
    }
    let effects = lifecycle.handle(held(opening));
    let (funding, funded, built_for) =
        funding_started(&effects).expect("the open stake's own answer funds it");
    assert_eq!((funded, built_for), (opening, stake(1_000)));

    for (name, answer) in &late {
        assert_eq!(
            lifecycle.handle(answer.clone()),
            Vec::new(),
            "building: {name}"
        );
    }
    assert_eq!(
        lifecycle.handle(built(funding)),
        bond_asked(),
        "the stake still builds its own funding"
    );
}

/// `L1` with an unfunded stake in the file: its gather starts by itself,
/// and the owner's agreement is the session's that gave it (`SL-D19`: it is
/// not saved). So a gather that holds every shard, at a need the saved
/// amount covers, builds nothing and asks for the agreement. Once the owner
/// agrees and that is saved, the next held gather builds the funding. Red
/// edit: decode the file's unfunded stake with `approved: true` in
/// `record::decode_file`.
#[test]
fn a_stake_loaded_from_the_file_is_funded_only_after_its_owner_agrees_again() {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        unfunded: Some(stake(1_000)),
        ..PendingPostParts::default()
    });
    let (mut lifecycle, effects) =
        Lifecycle::load(block, &LoadFacts::default(), Tick::default()).expect("the file loads");
    let opening = effects
        .iter()
        .find_map(|e| match e {
            Effect::StartGather {
                opening,
                stake: gathered,
            } if *gathered == stake(1_000) => Some(*opening),
            _ => None,
        })
        .expect("the loaded stake gathers by itself");

    assert_eq!(
        lifecycle.handle(held(opening)),
        vec![Effect::GatherShows {
            opening,
            shows: GatherShows::NeedsAgreement {
                need: AtomicUnits::from_raw(1_000),
            },
        }],
        "every shard is held and the amount covers the need: only the agreement is missing"
    );

    let effects = lifecycle.handle(WorldEvent::Confirm {
        ask: AskId(2),
        opening,
        amount: AtomicUnits::from_raw(1_000),
    });
    assert_eq!(funding_started(&effects), None, "the agreement saves first");
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(answers(&commit), vec![Answer::Done(Done::Agreed)]);
    let effects = lifecycle.handle(held(opening));
    let (_, funded, built_for) = funding_started(&effects).expect("agreed to, the stake is funded");
    assert_eq!((funded, built_for), (opening, stake(1_000)));
}

/// `U1` at `O1` and `O2`: a second stake is refused as in flight, and the
/// refusal is all it does. The open stake is as it was: it still gathers,
/// its own gather answer builds its funding on its own terms, and the
/// funding built for it is still taken. Red edit: drop the
/// `state.open = Open::Gathering(open)` that puts the stake back in the
/// `Stake` arm of `open::gathering`.
#[test]
fn a_refused_second_stake_leaves_the_open_one_as_it_was() {
    let second = |ask: u64| WorldEvent::Stake {
        ask: AskId(ask),
        stake: UnfundedStake {
            p_slot: PSlot::from_raw(4),
            persona: persona(4),
            ..stake(5_000)
        },
    };
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    assert_eq!(
        lifecycle.handle(second(2)),
        refused(2, Refusal::BondInFlight)
    );
    assert_eq!(
        lifecycle.handle(WorldEvent::Poke),
        vec![Effect::PokeGather { opening }],
        "the first stake still gathers"
    );
    let effects = lifecycle.handle(held(opening));
    let (funding, funded, built_for) =
        funding_started(&effects).expect("the first stake is funded");
    assert_eq!(
        (funded, built_for),
        (opening, stake(1_000)),
        "on its own terms"
    );

    assert_eq!(
        lifecycle.handle(second(3)),
        refused(3, Refusal::BondInFlight)
    );
    assert_eq!(
        lifecycle.handle(built(funding)),
        bond_asked(),
        "the first stake's funding is still taken"
    );
}

/// `U2` at `O2`: an agreement to a new amount while the funding is built
/// ends that funding at once, because it was built for the old terms, and
/// saves the stake at the agreed amount. On the save's commit the gather
/// starts again at that amount and the ask is answered; its next held
/// answer builds a new funding for the agreed amount. A save that fails
/// refuses the ask and gathers again at the amount the stake had. Red
/// edit: drop `Effect::EndFunding` from the step the `Confirm` arm of
/// `open::building` returns.
#[test]
fn a_new_agreement_while_the_funding_is_built_ends_it_and_builds_again() {
    // A stake at 1,000 whose funding is built, then the agreement to 1,500.
    let agreed = || {
        let mut lifecycle = empty();
        let opening = gathering(&mut lifecycle);
        let funding = funding_of(&lifecycle.handle(held(opening)));
        let effects = lifecycle.handle(WorldEvent::Confirm {
            ask: AskId(2),
            opening,
            amount: AtomicUnits::from_raw(1_500),
        });
        (lifecycle, opening, funding, effects)
    };

    let (mut lifecycle, opening, funding, effects) = agreed();
    assert_eq!(
        effects.first(),
        Some(&Effect::EndFunding { funding }),
        "the funding for the old terms ends with the ask: {effects:?}"
    );
    assert_eq!(
        saved_record(&effects).unfunded(),
        Some(&stake(1_500)),
        "the stake is saved at the agreed amount"
    );
    assert_eq!(answers(&effects), Vec::new(), "answered on the commit");
    assert_eq!(
        answer_save(&mut lifecycle, &effects, true),
        vec![
            Effect::StartGather {
                opening,
                stake: stake(1_500),
            },
            Effect::Answer {
                ask: AskId(2),
                answer: Answer::Done(Done::Agreed),
            },
        ]
    );
    let effects = lifecycle.handle(held(opening));
    let (again, funded, built_for) =
        funding_started(&effects).expect("the agreed stake is funded again");
    assert_ne!(again, funding, "a new funding round");
    assert_eq!((funded, built_for), (opening, stake(1_500)));

    let (mut lifecycle, opening, funding, effects) = agreed();
    assert_eq!(fundings_ended(&effects), [funding]);
    let mut undone = vec![Effect::StartGather {
        opening,
        stake: stake(1_000),
    }];
    undone.extend(refused(2, Refusal::Persist));
    assert_eq!(answer_save(&mut lifecycle, &effects, false), undone);
    let effects = lifecycle.handle(held(opening));
    let (_, funded, built_for) =
        funding_started(&effects).expect("the stake is funded at the amount it had");
    assert_eq!((funded, built_for), (opening, stake(1_000)));
}

/// `L2` at `O2`: a close while the funding is built ends the funding
/// round and does nothing else, before the funding is built and while its
/// bond record is with the ledger alike. Nothing is saved, so the file
/// keeps the stake, and what arrives after the close records and sends
/// nothing. Red edit: answer `Step::none()` to `Close` in `open::building`.
#[test]
fn a_close_ends_a_funding_being_built() {
    for parked in [false, true] {
        let mut lifecycle = empty();
        let opening = gathering(&mut lifecycle);
        let funding = funding_of(&lifecycle.handle(held(opening)));
        if parked {
            assert_eq!(lifecycle.handle(built(funding)), bond_asked());
        }
        assert_eq!(
            lifecycle.handle(WorldEvent::Close),
            vec![Effect::EndFunding { funding }],
            "parked = {parked}"
        );
        for (name, late) in [
            ("the built funding", built(funding)),
            (
                "the ledger's answer",
                WorldEvent::Ledger {
                    slot: SLOT,
                    ok: true,
                },
            ),
        ] {
            assert_eq!(
                lifecycle.handle(late),
                Vec::new(),
                "parked = {parked}: {name} after the close"
            );
        }
        assert!(
            matches!(
                &lifecycle.state.open,
                Open::Building { stake: open, .. } if open.stake == stake(1_000)
            ),
            "parked = {parked}: the stake stays"
        );
        assert!(
            !lifecycle.state.personas.contains_key(&SLOT),
            "parked = {parked}: no plan was made"
        );
    }
}

/// The slot of the bonded persona a withdrawal names in place of
/// [`SLOT`]'s.
const OTHER: PSlot = PSlot::from_raw(4);

/// A wallet whose persona at [`OTHER`] is bonded, loaded from the ledger,
/// with nothing open.
fn another_bonded() -> Lifecycle {
    let facts = LoadFacts {
        bonded: BTreeMap::from([(OTHER, persona(4))]),
        ..LoadFacts::default()
    };
    Lifecycle::load(PendingPostBlock::empty(), &facts, Tick::default())
        .expect("load")
        .0
}

/// `U4` goes to the persona it names and to no other. A withdrawal that
/// names another persona, here a bonded one whose stop goes to the ledger,
/// ends no funding: not one that is being built, which is still taken when
/// it arrives, and not one that is being sent, whose plan stays with its
/// submit in flight. Red edit: deliver `PersonaEvent::Unstake` to every
/// persona held in the `Unstake` arm of `admit::admit`.
#[test]
fn a_withdrawal_that_names_another_persona_leaves_the_funding_alone() {
    let withdrawal = WorldEvent::Unstake {
        ask: AskId(7),
        slot: OTHER,
    };
    let stop_asked = vec![Effect::Ledger {
        slot: OTHER,
        ask: LedgerAsk::RecordStop,
    }];

    let mut lifecycle = another_bonded();
    let opening = gathering(&mut lifecycle);
    let funding = funding_of(&lifecycle.handle(held(opening)));
    assert_eq!(
        lifecycle.handle(withdrawal.clone()),
        stop_asked,
        "a funding being built"
    );
    assert_eq!(
        lifecycle.handle(built(funding)),
        bond_asked(),
        "the built funding is still the open stake's"
    );

    let mut lifecycle = another_bonded();
    let (funding, seq) = funded(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert!(
        effects.contains(&Effect::SubmitFunding {
            funding,
            slot: SLOT
        }),
        "{effects:?}"
    );
    assert_eq!(
        lifecycle.handle(withdrawal),
        stop_asked,
        "a funding being sent"
    );
    assert!(
        matches!(
            &lifecycle.state.personas[&SLOT].stage,
            Stage::Unresolved { funding: Some(sending), .. } if *sending == funding
        ),
        "the plan stays, its submit in flight: {:?}",
        lifecycle.state.personas[&SLOT].stage
    );
}

/// `D2` at `O2`: a plan is saved only for a persona whose bond record the
/// ledger saved. When the ledger refuses the record, the built funding is
/// discarded and the stake gathers again: nothing is saved, nothing is
/// sent, and no persona is made, so a withdrawal finds no plan. The next
/// funding, once its bond record is saved, saves the plan. Red edit: drop
/// the `if !ok` return from the `Ledger` arm of `open::building`.
#[test]
fn a_refused_bond_record_saves_no_plan() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let funding = funding_of(&lifecycle.handle(held(opening)));
    assert_eq!(lifecycle.handle(built(funding)), bond_asked());
    assert_eq!(
        lifecycle.handle(WorldEvent::Ledger {
            slot: SLOT,
            ok: false,
        }),
        vec![
            Effect::EndFunding { funding },
            Effect::StartGather {
                opening,
                stake: stake(1_000),
            },
        ],
        "no save and no submit"
    );
    assert_eq!(
        lifecycle.handle(WorldEvent::Unstake {
            ask: AskId(7),
            slot: SLOT,
        }),
        refused(7, Refusal::Stage),
        "no plan was made for the persona"
    );

    let again = funding_of(&lifecycle.handle(held(opening)));
    assert_ne!(again, funding, "the gather prices the stake again");
    assert_eq!(lifecycle.handle(built(again)), bond_asked());
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert_eq!(acts(&effects), 0, "no submit before the plan saves");
    assert_eq!(
        saved_record(&effects).plans().len(),
        1,
        "the bond record is saved: the plan follows it"
    );
}
