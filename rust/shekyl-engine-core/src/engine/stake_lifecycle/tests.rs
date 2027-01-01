// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The table test (`STAKE_LIFECYCLE.md` §9): each delivery against its
//! decided outcome, run through the same admission as the owner's.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{
    OutcomeKind, PendingBondPlan, PendingBondPost, PendingPostBlock, PendingPostParts,
    PendingPostState, PlannedPosture, RecordKind, StakingOutcome,
};
use shekyl_engine_state::UnfundedStake;
use shekyl_types::{
    BlockCount, BlockHeight, ChainCount, GlobalOutputIndex, PCanonicalId, PSlot, TxHash,
};
use shekyl_units::AtomicUnits;

use super::state::{Kind, Open, Record, Stage};
use super::*;
use crate::engine::pscan::end_date::test_scan::scanned_through;

pub(super) const SLOT: PSlot = PSlot::from_raw(3);

pub(super) fn persona(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

pub(super) fn stake(amount: u64) -> UnfundedStake {
    UnfundedStake {
        p_slot: SLOT,
        persona: persona(3),
        posture: PlannedPosture::SupportCompleteTree,
        amount: AtomicUnits::from_raw(amount),
        admissible_from: None,
    }
}

pub(super) fn plan(slot: PSlot, id: PCanonicalId, funding: &[u64]) -> PendingBondPlan {
    PendingBondPlan {
        p_slot: slot,
        persona: id,
        posture: PlannedPosture::SupportCompleteTree,
        draw: BlockCount::from_raw(5),
        planned_at: ChainCount::from_raw(100),
        funding_tx: TxHash::from_bytes([0x57; 32]),
        funding_gindexes: funding
            .iter()
            .copied()
            .map(GlobalOutputIndex::from_raw)
            .collect(),
        funded_through: BlockHeight::from_raw(90),
        wait: None,
        entry_gap: None,
        admission: None,
    }
}

pub(super) fn empty() -> Lifecycle {
    let (lifecycle, effects) = Lifecycle::load(
        PendingPostBlock::empty(),
        &LoadFacts::default(),
        Tick::default(),
    )
    .expect("an empty file loads");
    assert!(effects.is_empty(), "an empty wallet does nothing at open");
    lifecycle
}

/// The sequence of the one save `effects` starts.
pub(super) fn save_of(effects: &[Effect]) -> SaveSeq {
    let saves: Vec<SaveSeq> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::Save { seq, .. } => Some(*seq),
            _ => None,
        })
        .collect();
    assert_eq!(saves.len(), 1, "one save started: {effects:?}");
    saves[0]
}

pub(super) fn saved_record(effects: &[Effect]) -> PendingPostBlock {
    effects
        .iter()
        .find_map(|e| match e {
            Effect::Save { record, .. } => Some((**record).clone()),
            _ => None,
        })
        .expect("a save")
}

pub(super) fn answers(effects: &[Effect]) -> Vec<Answer> {
    effects
        .iter()
        .filter_map(|e| match e {
            Effect::Answer { answer, .. } => Some(answer.clone()),
            _ => None,
        })
        .collect()
}

pub(super) fn acts(effects: &[Effect]) -> usize {
    effects
        .iter()
        .filter(|e| matches!(e, Effect::Submit { .. } | Effect::SubmitFunding { .. }))
        .count()
}

/// `U1` at `O0`, saved: the open stake is gathering.
fn gathering(lifecycle: &mut Lifecycle) -> OpeningId {
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(1),
        stake: stake(1_000),
    });
    let seq = save_of(&effects);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    effects
        .iter()
        .find_map(|e| match e {
            Effect::StartGather { opening, .. } => Some(*opening),
            _ => None,
        })
        .expect("the gather starts on the commit")
}

#[test]
fn a_stake_request_gathers_only_once_its_save_commits() {
    let mut lifecycle = empty();
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(1),
        stake: stake(1_000),
    });
    let seq = save_of(&effects);
    assert!(
        !effects
            .iter()
            .any(|e| matches!(e, Effect::StartGather { .. })),
        "no round before the save commits (SLO-4)"
    );
    assert_eq!(answers(&effects), Vec::new(), "answered on the commit");
    assert!(saved_record(&effects).into_parts().unfunded.is_some());

    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert!(effects
        .iter()
        .any(|e| matches!(e, Effect::StartGather { .. })));
    assert!(matches!(
        answers(&effects)[..],
        [Answer::Done(Done::Saved { .. })]
    ));
}

#[test]
fn a_stake_save_that_fails_refuses_persist_and_leaves_no_open_stake() {
    let mut lifecycle = empty();
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(1),
        stake: stake(1_000),
    });
    let seq = save_of(&effects);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Failed,
    });
    assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::Persist)]);
    assert_eq!(acts(&effects), 0);
    assert_eq!(lifecycle.state.open, Open::None);
}

#[test]
fn a_second_stake_is_refused_while_one_is_open() {
    let mut lifecycle = empty();
    gathering(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Stake {
        ask: AskId(2),
        stake: stake(1_000),
    });
    assert_eq!(
        answers(&effects),
        vec![Answer::Refused(Refusal::BondInFlight)]
    );
}

#[test]
fn a_confirm_of_another_opening_is_superseded_and_one_below_the_need_cannot_bond() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Confirm {
        ask: AskId(2),
        opening: OpeningId(opening.0 + 1),
        amount: AtomicUnits::from_raw(1_000),
    });
    assert_eq!(
        answers(&effects),
        vec![Answer::Refused(Refusal::Superseded)]
    );

    lifecycle.handle(WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(2_000),
            funds_returning: false,
        },
    });
    let effects = lifecycle.handle(WorldEvent::Confirm {
        ask: AskId(3),
        opening,
        amount: AtomicUnits::from_raw(1_500),
    });
    assert_eq!(
        answers(&effects),
        vec![Answer::Refused(Refusal::AmountCannotBond {
            need: AtomicUnits::from_raw(2_000)
        })]
    );
}

#[test]
fn a_cancel_needs_a_synced_height_and_writes_its_ending_in_the_save() {
    let mut lifecycle = empty();
    gathering(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(2) });
    assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::NotSynced)]);

    lifecycle.handle(WorldEvent::Tick(Box::new(Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ..Tick::default()
    })));
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(3) });
    let seq = save_of(&effects);
    let parts = saved_record(&effects).into_parts();
    assert!(parts.unfunded.is_none());
    assert_eq!(parts.outcomes.len(), 1);
    assert_eq!(parts.outcomes[0].outcome, OutcomeKind::Cancelled);
    assert!(effects
        .iter()
        .any(|e| matches!(e, Effect::EndGather { .. })));
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(answers(&effects), vec![Answer::Done(Done::Cancelled)]);
}

#[test]
fn a_held_gather_funds_only_an_approved_stake_that_covers_the_need() {
    let mut lifecycle = empty();
    let opening = gathering(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(2_000),
            funds_returning: false,
        },
    });
    assert!(matches!(
        effects[..],
        [Effect::GatherShows {
            shows: GatherShows::NeedsAgreement { .. },
            ..
        }]
    ));
    let effects = lifecycle.handle(WorldEvent::Confirm {
        ask: AskId(2),
        opening,
        amount: AtomicUnits::from_raw(2_000),
    });
    let seq = save_of(&effects);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = lifecycle.handle(WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(2_000),
            funds_returning: false,
        },
    });
    assert!(effects
        .iter()
        .any(|e| matches!(e, Effect::StartFunding { .. })));
    assert!(matches!(lifecycle.state.open, Open::Building { .. }));
}

/// `O2` to `P1`: the built funding parks the bond record; its commit saves the
/// plan; the plan's commit submits the funding.
pub(super) fn funded(lifecycle: &mut Lifecycle) -> (FundingId, SaveSeq) {
    let opening = gathering(lifecycle);
    let effects = lifecycle.handle(WorldEvent::Gathered {
        opening,
        result: GatherResult::Held {
            need: AtomicUnits::from_raw(1_000),
            funds_returning: false,
        },
    });
    let funding = effects
        .iter()
        .find_map(|e| match e {
            Effect::StartFunding { funding, .. } => Some(*funding),
            _ => None,
        })
        .expect("the funding starts");
    let effects = lifecycle.handle(WorldEvent::FundingBuilt {
        funding,
        result: FundingBuild::Built {
            plan: plan(SLOT, persona(3), &[]),
        },
    });
    assert!(matches!(
        effects[..],
        [Effect::Ledger {
            ask: LedgerAsk::RecordBond,
            ..
        }]
    ));
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert_eq!(acts(&effects), 0, "no submit before the plan saves");
    (funding, save_of(&effects))
}

#[test]
fn the_plan_save_submits_the_funding_on_its_commit_and_undoes_to_gathering() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    assert_eq!(lifecycle.state.open, Open::None);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unresolved { .. }
    ));
    let mut undone = empty();
    let (funding, undo_seq) = funded(&mut undone);

    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(acts(&effects), 1);

    let effects = undone.handle(WorldEvent::Saved {
        seq: undo_seq,
        outcome: SaveOutcome::Failed,
    });
    assert_eq!(acts(&effects), 0);
    assert!(effects.contains(&Effect::EndFunding { funding }));
    assert!(matches!(undone.state.open, Open::Gathering(_)));
    assert!(!undone.state.personas.contains_key(&SLOT));
}

/// §6.0: a delivery that would start a second save while the slot is full
/// is held until the slot is empty, then runs. Red edit: start the held
/// step's save at once in `Lifecycle::run`, and two saves are in flight.
#[test]
fn a_second_save_waits_for_the_first_to_answer() {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        outcomes: vec![StakingOutcome {
            kind: RecordKind::Post,
            persona: persona(9),
            outcome: OutcomeKind::Cancelled,
            at_height: BlockHeight::from_raw(50),
            sent: false,
        }],
        ..PendingPostParts::default()
    });
    let (mut lifecycle, _) =
        Lifecycle::load(block, &LoadFacts::default(), Tick::default()).expect("load");
    let (_, seq) = funded(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Acknowledge {
        ask: AskId(9),
        kind: RecordKind::Post,
        through: BlockHeight::from_raw(100),
    });
    assert!(effects.is_empty(), "the clear's save waits for the plan's");
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(acts(&effects), 1, "the plan's commit submits");
    let next = save_of(&effects);
    assert_ne!(next, seq, "then the clear's own save starts");
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq: next,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(answers(&effects), vec![Answer::Done(Done::Acknowledged(1))]);
}

#[test]
fn a_closed_owner_acts_on_nothing_more() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Close);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(
        acts(&effects),
        0,
        "a commit after the close submits nothing"
    );
    assert!(lifecycle
        .handle(WorldEvent::Stake {
            ask: AskId(2),
            stake: stake(1),
        })
        .is_empty());
}

/// A wallet whose persona at [`SLOT`] is `stage`, loaded from the ledger.
fn loaded(stopped: bool) -> Lifecycle {
    let facts = LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3))]),
        stopped: if stopped {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        ..LoadFacts::default()
    };
    Lifecycle::load(PendingPostBlock::empty(), &facts, Tick::default())
        .expect("load")
        .0
}

#[test]
fn a_stop_parks_on_the_ledger_and_answers_on_its_commit() {
    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(1),
        slot: SLOT,
    });
    assert!(matches!(
        effects[..],
        [Effect::Ledger {
            ask: LedgerAsk::RecordStop,
            ..
        }]
    ));
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(2),
        slot: SLOT,
    });
    assert_eq!(
        answers(&effects),
        vec![Answer::Refused(Refusal::ExitInProgress)]
    );
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert!(effects.contains(&Effect::EndServing { slot: SLOT }));
    assert_eq!(answers(&effects), vec![Answer::Done(Done::Stopped)]);
    assert_eq!(lifecycle.state.personas[&SLOT].stage, Stage::Stopped);
}

/// A tick at `tip` in which the stopped persona's release is ready, with
/// its one coin.
fn release_tick(tip: u64) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coin(7, SLOT, 1).evidence(),
        release_ready: BTreeSet::from([SLOT]),
        ..Tick::default()
    }
}

fn release_started(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(
            e,
            Effect::StartRound {
                what: RoundKind::Record {
                    kind: Kind::Release,
                    ..
                },
                ..
            }
        )
    })
}

/// The epoch a reading taken at `tip` is in: that of the next block.
fn epoch_after(tip: u64) -> u64 {
    shekyl_archival_retention::settlement_epoch_at_height(
        ChainCount::from_raw(tip).next_height().to_raw(),
    )
}

/// Run `tick`, take the claim round it starts, and answer it `NoneOwed`
/// read in `read_in`; returns the tick's effects.
fn read_no_claim(lifecycle: &mut Lifecycle, tick: Tick, read_in: u64) -> Vec<Effect> {
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
    let (round, _) = claim_round(&effects).expect("an unread persona starts a claim round");
    assert!(lifecycle
        .handle(WorldEvent::Proved {
            round,
            result: ProofResult::NoneOwed { read_in },
        })
        .is_empty());
    effects
}

/// Claims first (§6.6): the release waits for a claim reading of the epoch it
/// would connect in that finds nothing owed. With none, the tick starts the
/// claim round that is the reading; a stale one starts it again, and that
/// round's reservation holds the release in the same tick.
#[test]
fn a_release_starts_only_on_a_claim_reading_of_its_own_epoch() {
    let tip = 40_000;
    let epoch = epoch_after(tip);
    for (read_in, starts) in [(epoch - 1, false), (epoch, true)] {
        let mut lifecycle = loaded(true);
        let effects = read_no_claim(&mut lifecycle, release_tick(tip), read_in);
        assert!(!release_started(&effects), "the coin is the claim round's");
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(release_tick(tip))));
        assert_eq!(release_started(&effects), starts, "read in {read_in}");
        assert_eq!(
            claim_round(&effects).is_some(),
            !starts,
            "a stale reading reads again"
        );
    }
}

/// `SLO-C5`: a released persona starts no persona drain; its coins are on
/// the exit keys. The tick that finds the release reads its claims first
/// (`C8` before `C9`); once released it starts no round at all. Red edit:
/// count `P11` in `admit::claims_from`, and the next epoch reads again.
#[test]
fn a_released_persona_starts_no_drain() {
    let mut lifecycle = loaded(true);
    let mut tick = release_tick(40_000);
    tick.released = BTreeSet::from([persona(3)]);
    tick.release_ready.clear();
    let effects = read_no_claim(&mut lifecycle, tick.clone(), epoch_after(40_000));
    assert_eq!(lifecycle.state.personas[&SLOT].stage, Stage::Exited);
    tick.tip = ChainCount::from_raw(40_000 + shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS);
    let later = lifecycle.handle(WorldEvent::Tick(Box::new(tick)));
    for e in &effects {
        assert!(
            !matches!(
                e,
                Effect::StartRound {
                    what: RoundKind::Record {
                        kind: Kind::Drain | Kind::Release,
                        ..
                    },
                    ..
                }
            ),
            "no drain or release for a released persona: {e:?}"
        );
    }
    for e in &later {
        assert!(
            !matches!(e, Effect::StartRound { .. }),
            "no round for an exited persona: {e:?}"
        );
    }
}

/// `SLO-C6`: a first send refused as another persona's, or never sent,
/// removes the record, for all three kinds alike. Red edit: leave the claim
/// in `R3` on `N4`.
#[test]
fn a_record_not_admitted_is_removed_for_every_kind() {
    for kind in [Kind::Claim, Kind::Drain, Kind::Release] {
        for answer in [NodeAnswer::OtherPersona, NodeAnswer::NotSent] {
            let mut lifecycle = loaded(true);
            lifecycle.state.records.insert(
                (SLOT, kind),
                Record::Sealed(super::state::Sealed {
                    persona: persona(3),
                    tx_bytes: vec![1, 2, 3],
                    gindexes: vec![GlobalOutputIndex::from_raw(7)],
                    state: PendingPostState::Dispatched {
                        at: ChainCount::from_raw(1),
                        attempts: 1,
                    },
                    reference_height: BlockHeight::from_raw(1),
                    terminal: None,
                    heard: Some(super::state::Heard::Unjudged),
                }),
            );
            let effects = lifecycle.handle(WorldEvent::Answered {
                slot: SLOT,
                kind: kind.record_kind(),
                answer,
            });
            save_of(&effects);
            assert!(
                !lifecycle.state.records.contains_key(&(SLOT, kind)),
                "{kind:?} {answer:?}"
            );
        }
    }
}

#[test]
fn what_a_save_writes_loads_back_as_the_saved_stages() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let block = record::encode(&lifecycle.state);
    let loaded = record::decode(block, &LoadFacts::default(), &Tick::default()).expect("decode");
    assert!(matches!(
        loaded.personas[&SLOT].stage,
        Stage::Unresolved { funding: None, .. }
    ));
}

/// `L1`: the spawn's snapshot is the owner's first reading of the chain. Red
/// edit: decode the wallet with no synced height, and the cancel right after
/// the load refuses `NotSynced`.
#[test]
fn the_snapshot_tick_is_the_first_reading_of_the_chain() {
    let mut first = empty();
    gathering(&mut first);
    let block = record::encode(&first.state);
    let snapshot = Tick {
        tip: ChainCount::from_raw(200),
        scan: scanned_through(199).evidence(),
        ..Tick::default()
    };
    let (mut lifecycle, _) = Lifecycle::load(block, &LoadFacts::default(), snapshot).expect("load");
    assert_eq!(lifecycle.state.wallet.tip, ChainCount::from_raw(200));
    let effects = lifecycle.handle(WorldEvent::Cancel { ask: AskId(2) });
    save_of(&effects);
}

/// §6.0, "While the slot is full": a withdrawal while the plan's save is in
/// flight is refused `Stage`, not held, and after the commit it withdraws.
/// Red edit: return `None` from `rules::unstake_refusal`, and the ask is held.
#[test]
fn a_withdrawal_during_the_plan_save_is_refused_stage() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::Stage)]);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(acts(&effects), 1);
    assert!(answers(&effects).is_empty(), "nothing was held");
}

/// A wallet whose persona at [`SLOT`] has a sent post, loaded (`P7`).
fn sent() -> Lifecycle {
    let block = PendingPostBlock::from_parts(PendingPostParts {
        posts: vec![PendingBondPost {
            p_slot: SLOT,
            persona: persona(3),
            tx_bytes: vec![9; 4],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(150),
            funded_through: BlockHeight::from_raw(90),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(11)],
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(160),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(150),
            terminal: None,
            wait: None,
        }],
        ..PendingPostParts::default()
    });
    Lifecycle::load(block, &LoadFacts::default(), Tick::default())
        .expect("load")
        .0
}

/// `C1`: serving begins on the commit of the post's removal, and an undo
/// leaves no persona serving. Red edit: drop `change.active` in
/// `persona::confirmed`, and the undone wallet still names the persona.
#[test]
fn a_confirmed_bond_serves_only_once_its_save_commits() {
    let confirm = Tick {
        tip: ChainCount::from_raw(170),
        scan: scanned_through(169).confirmed(persona(3)).evidence(),
        ..Tick::default()
    };
    for ok in [true, false] {
        let mut lifecycle = sent();
        assert!(matches!(
            lifecycle.state.personas[&SLOT].stage,
            Stage::Sent(_)
        ));
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(confirm.clone())));
        assert!(!effects.contains(&Effect::BeginServing { slot: SLOT }));
        let seq = save_of(&effects);
        let effects = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: written(ok),
        });
        assert_eq!(effects.contains(&Effect::BeginServing { slot: SLOT }), ok);
        assert_eq!(
            lifecycle.state.wallet.active,
            ok.then_some(SLOT),
            "ok = {ok}"
        );
    }
}

/// A tick in which the persona at [`SLOT`] holds `coins`.
fn claim_tick(tip: u64, coins: &[u64]) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coins(coins, SLOT).evidence(),
        ..Tick::default()
    }
}

/// The claim round a tick started, with its reservation.
fn claim_round(effects: &[Effect]) -> Option<(RoundId, Vec<GlobalOutputIndex>)> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what:
                RoundKind::Record {
                    kind: Kind::Claim,
                    reserved,
                },
            ..
        } => Some((*round, reserved.clone())),
        _ => None,
    })
}

/// `C8`: an unread persona starts a claim round over its free coins, and the seal
/// keeps the coins the claim spent. Red edit: seal `reserved` in place of
/// `spent` in `records::proving`, and the seal holds the unspent coin.
#[test]
fn a_claim_reserves_the_free_coins_and_seals_the_spent_ones() {
    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(40_000, &[7, 8]))));
    let (round, reserved) = claim_round(&effects).expect("the claim starts");
    assert_eq!(
        reserved,
        vec![
            GlobalOutputIndex::from_raw(7),
            GlobalOutputIndex::from_raw(8)
        ]
    );
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![5; 3],
            reference_height: BlockHeight::from_raw(39_990),
            spent: vec![GlobalOutputIndex::from_raw(8)],
        },
    });
    assert_eq!(acts(&effects), 0, "the claim submits on its seal's commit");
    let seq = save_of(&effects);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    assert_eq!(acts(&effects), 1);
    let Record::Sealed(sealed) = &lifecycle.state.records[&(SLOT, Kind::Claim)] else {
        panic!("the claim is sealed");
    };
    assert_eq!(sealed.gindexes, vec![GlobalOutputIndex::from_raw(8)]);
}

/// A round that spent an output its reservation does not hold seals nothing,
/// sends nothing and frees the reservation.
#[test]
fn a_claim_that_spent_outside_its_reservation_seals_nothing() {
    let mut lifecycle = loaded(false);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(40_000, &[7]))));
    let (round, _) = claim_round(&effects).expect("the claim starts");
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::Signed {
            tx_bytes: vec![5; 3],
            reference_height: BlockHeight::from_raw(39_990),
            spent: vec![GlobalOutputIndex::from_raw(9)],
        },
    });
    assert!(effects.iter().any(|e| matches!(e, Effect::Defect { .. })));
    assert!(!effects.iter().any(|e| matches!(e, Effect::Save { .. })));
    assert!(!lifecycle.state.records.contains_key(&(SLOT, Kind::Claim)));
}

/// `SLO-C3`: a claim is owed only from `P8` on, so a plan in flight starts
/// no claim round; a live claim starts no second one; and a reading of this
/// epoch starts none until the next. Red edit: return `true` for every stage in
/// `admit::claims_from`.
#[test]
fn a_claim_starts_only_from_bonded_and_only_once() {
    let mut planning = empty();
    let (_, seq) = funded(&mut planning);
    planning.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = planning.handle(WorldEvent::Tick(Box::new(claim_tick(40_000, &[7]))));
    assert_eq!(claim_round(&effects), None);

    let mut bonded = loaded(false);
    let effects = bonded.handle(WorldEvent::Tick(Box::new(claim_tick(40_000, &[7]))));
    assert!(claim_round(&effects).is_some());
    let effects = bonded.handle(WorldEvent::Tick(Box::new(claim_tick(40_001, &[7]))));
    assert_eq!(claim_round(&effects), None, "one live record per kind");

    let mut read = loaded(false);
    read_no_claim(&mut read, claim_tick(40_000, &[7]), epoch_after(40_000));
    let effects = read.handle(WorldEvent::Tick(Box::new(claim_tick(40_001, &[7]))));
    assert_eq!(claim_round(&effects), None, "read in this epoch");
    let next = 40_000 + shekyl_archival_retention::SETTLEMENT_EPOCH_BLOCKS;
    let effects = read.handle(WorldEvent::Tick(Box::new(claim_tick(next, &[7]))));
    assert!(claim_round(&effects).is_some(), "a new epoch reads again");
}

/// Claims first holds the release while a claim record is live, even with
/// a current reading (a release also takes every coin, so the claim's
/// reservation holds it as well).
#[test]
fn a_release_waits_for_a_live_claim() {
    let mut lifecycle = loaded(true);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(40_000, &[7]))));
    assert!(claim_round(&effects).is_some());
    lifecycle
        .state
        .personas
        .get_mut(&SLOT)
        .expect("persona")
        .claims_read = Some(epoch_after(40_001));
    let mut ready = claim_tick(40_001, &[7, 8]);
    ready.release_ready = BTreeSet::from([SLOT]);
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(ready)));
    assert!(!release_started(&effects));
}

/// A confirmed write when `ok`, else a failed one.
fn written(ok: bool) -> SaveOutcome {
    if ok {
        SaveOutcome::Confirmed
    } else {
        SaveOutcome::Failed
    }
}

/// Answer the save `effects` started, `ok`, and return the commit's or the
/// undo's effects.
pub(super) fn answer_save(lifecycle: &mut Lifecycle, effects: &[Effect], ok: bool) -> Vec<Effect> {
    let seq = save_of(effects);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: written(ok),
    })
}

/// A tick at `tip` in which the plan's funding output 11 is held, found
/// through height 120, and the plan's time is `time`.
pub(super) fn plan_tick(tip: u64, time: Option<PlanTime>) -> Tick {
    Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coin(11, SLOT, 1_000).evidence(),
        funding_found: BTreeMap::from([(
            SLOT,
            FundingFound {
                gindexes: vec![GlobalOutputIndex::from_raw(11)],
                funded_through: BlockHeight::from_raw(120),
            },
        )]),
        plan_times: time.into_iter().map(|t| (SLOT, t)).collect(),
        ..Tick::default()
    }
}

pub(super) const DUE: PlanTime = PlanTime {
    due_at: ChainCount::from_raw(150),
    due: true,
    gap_reached: true,
    waited_out: false,
    aged: false,
};

/// The post round a tick started.
pub(super) fn post_round(effects: &[Effect]) -> Option<RoundId> {
    effects.iter().find_map(|e| match e {
        Effect::StartRound {
            round,
            what: RoundKind::Post { .. },
            ..
        } => Some(*round),
        _ => None,
    })
}

/// A wallet whose plan at [`SLOT`] is due and proving (`P3`), at tip 150.
/// A persona at [`SLOT`] whose plan's funding is found (`P2`).
pub(super) fn planned() -> Lifecycle {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(140, None))));
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));
    lifecycle
}

pub(super) fn proving_post() -> (Lifecycle, RoundId) {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(150, Some(DUE)))));
    assert!(
        effects.contains(&Effect::BeginServing { slot: SLOT }),
        "serving begins at the due"
    );
    let round = post_round(&effects).expect("the post round starts");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Proving { .. }
    ));
    (lifecycle, round)
}

pub(super) fn signed(spent: u64) -> ProofResult {
    ProofResult::Signed {
        tx_bytes: vec![3; 8],
        reference_height: BlockHeight::from_raw(144),
        spent: vec![GlobalOutputIndex::from_raw(spent)],
    }
}

/// The bond line (`P2` to `P7`): the due starts the round, the signed post
/// replaces the plan on its save's commit (`P4` then `P5`), and the select
/// marks it sent and submits it on that save's commit. Red edit: put the
/// select's `Submit` in the change's `now`, and it is emitted before the save.
#[test]
fn a_due_plan_is_proved_saved_and_then_sent() {
    let (mut lifecycle, round) = proving_post();
    let effects = lifecycle.handle(WorldEvent::Proved {
        round,
        result: signed(11),
    });
    assert_eq!(acts(&effects), 0);
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&effects), 0, "the send waits for a later tick (P5)");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Unsent(_)
    ));
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(151, None))));
    assert_eq!(acts(&effects), 0, "the send is the mark's commit");
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(acts(&effects), 1);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Sent(_)
    ));
}

/// `K1` at a moved tip drops the post and the plan is due again; a post that
/// spent other than its plan's funding is a defect and nothing is saved.
/// Red edit: return `true` from `persona::bonding::same_inputs`.
#[test]
fn a_signed_post_is_kept_only_at_its_tip_and_on_its_funding() {
    let (mut moved, round) = proving_post();
    moved.handle(WorldEvent::Tick(Box::new(plan_tick(151, None))));
    let effects = moved.handle(WorldEvent::Proved {
        round,
        result: signed(11),
    });
    assert!(!effects.iter().any(|e| matches!(e, Effect::Save { .. })));
    assert!(matches!(
        moved.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));

    let (mut other, round) = proving_post();
    let effects = other.handle(WorldEvent::Proved {
        round,
        result: signed(12),
    });
    assert!(effects.iter().any(|e| matches!(e, Effect::Defect { .. })));
    assert!(!effects.iter().any(|e| matches!(e, Effect::Save { .. })));
    assert!(matches!(
        other.state.personas[&SLOT].stage,
        Stage::Planned(_)
    ));
}

/// The rule itself, apart from the tick that reads it: a stopped persona's
/// release or a slashed one's drain goes only on a reading taken in the
/// epoch it would connect in, and an unbonded plan's drain on none. Red
/// edit: drop the `read_in` comparison from `rules::claims_first`.
#[test]
fn claims_first_takes_only_a_reading_of_the_epoch_it_connects_in() {
    let epoch = 9;
    let mut lifecycle = loaded(true);
    for (read, holds) in [(None, false), (Some(epoch - 1), false), (Some(epoch), true)] {
        lifecycle
            .state
            .personas
            .get_mut(&SLOT)
            .expect("persona")
            .claims_read = read;
        assert_eq!(
            super::rules::claims_first(&lifecycle.state, SLOT, epoch),
            holds,
            "read in {read:?}"
        );
    }
}

/// `F3` after `C4`: the funding send's settlement that arrives once the
/// chain has found the funding (`P2`) is a late result and is dropped, for
/// every way the send can settle. The persona stays `P2`, nothing is
/// saved, and no defect is raised. Red edit: deliver `FundingSettled` to a
/// persona at `Stage::Planned` in `admit::admit`, and the planned
/// handler's `cannot_arise` raises a defect.
#[test]
fn a_funding_settlement_after_its_output_was_found_is_dropped() {
    for fate in [
        event::FundingSent::Sent,
        event::FundingSent::InFlight,
        event::FundingSent::NotSent,
        event::FundingSent::NotFollowed,
    ] {
        let mut lifecycle = planned();
        let effects = lifecycle.handle(WorldEvent::FundingSettled { slot: SLOT, fate });
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::Defect { .. })),
            "{fate:?}: {effects:?}"
        );
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
            "{fate:?}: nothing to save"
        );
        assert!(
            matches!(lifecycle.state.personas[&SLOT].stage, Stage::Planned(_)),
            "{fate:?}"
        );
    }
}

/// `D3` after `F3`: while the funding's submit runs, a tick asks nothing;
/// once the send settles sent or in flight, the send journal holds it and
/// the next tick asks its fate. Red edit: leave the round's `funding` in
/// the stage on `F3` sent in `persona::bonding::unresolved`, and no tick of
/// the session ever asks.
#[test]
fn a_settled_funding_send_is_asked_its_fate_on_the_next_tick() {
    for fate in [event::FundingSent::Sent, event::FundingSent::InFlight] {
        let mut lifecycle = empty();
        let (_, seq) = funded(&mut lifecycle);
        lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Confirmed,
        });
        let asks_fates = |effects: &[Effect]| {
            effects
                .iter()
                .any(|e| matches!(e, Effect::AskFates { sends } if sends.iter().any(|(s, _)| *s == SLOT)))
        };
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(100, &[]))));
        assert!(
            !asks_fates(&effects),
            "{fate:?}: submit in flight: {effects:?}"
        );

        lifecycle.handle(WorldEvent::FundingSettled { slot: SLOT, fate });
        let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(101, &[]))));
        assert!(asks_fates(&effects), "{fate:?}: {effects:?}");
    }
}

/// `N1` at `P7`: once the node admitted the post, a later answer is an
/// older offer's, and neither un-admits it nor records a cause, so no tick
/// offers it again. Red edit: drop the admitted guard in
/// `persona::bonding::sent_post`, and the late unjudged answer makes the
/// post offerable again.
#[test]
fn an_admitted_post_stays_admitted_after_a_late_answer() {
    for late in [
        NodeAnswer::Unjudged,
        NodeAnswer::NotSent,
        NodeAnswer::Refused(shekyl_engine_state::pending_post_block::TerminalCause::DoubleSpend),
    ] {
        let mut lifecycle = sent();
        let answered = |answer| WorldEvent::Answered {
            slot: SLOT,
            kind: RecordKind::Post,
            answer,
        };
        lifecycle.handle(answered(NodeAnswer::Admitted));
        let effects = lifecycle.handle(answered(late));
        assert!(
            !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
            "{late:?}: {effects:?}"
        );
        let Stage::Sent(post) = &lifecycle.state.personas[&SLOT].stage else {
            panic!("{late:?}: the post left P7");
        };
        assert_eq!(post.heard, Some(super::state::Heard::Admitted), "{late:?}");
        assert_eq!(post.post.terminal, None, "{late:?}");
    }
}

/// A save after a post's round answered, whose write failed, puts back the
/// plan (`P2`), which the next due proves again; never `P3`, whose round is
/// gone and which no tick restarts. Red edit: drop the predecessor's
/// normalisation at the top of `persona::bonding::proving`, and the undone
/// persona is left proving.
#[test]
fn a_failed_save_after_a_round_answered_puts_back_the_plan() {
    for result in [
        ProofResult::Failed,
        ProofResult::Wait(shekyl_engine_state::pending_post_block::PlanWait::AssemblyFailed),
        ProofResult::Gap(shekyl_types::BlockCount::from_raw(3)),
    ] {
        let (mut lifecycle, round) = proving_post();
        let effects = lifecycle.handle(WorldEvent::Proved {
            round,
            result: result.clone(),
        });
        let seq = save_of(&effects);
        lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: SaveOutcome::Failed,
        });
        assert!(
            matches!(lifecycle.state.personas[&SLOT].stage, Stage::Planned(_)),
            "{result:?}: {:?}",
            lifecycle.state.personas[&SLOT].stage
        );
    }
}

/// `C7` at `P13`: an ended plan holding a coin at its slot other than its
/// funding drains it, rather than being called coinless and left at `P14`,
/// where no drain starts and retirement refuses the coin. Red edit: read
/// only the plan's funding in `admit::holds_no_coins`, and the persona
/// moves on with the coin stranded.
#[test]
fn an_ended_plan_drains_a_coin_beside_its_funding() {
    let mut lifecycle = planned();
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut lifecycle, &effects, true);
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Ended(_)
    ));
    // The funding (11) is gone; another coin (99) is at the slot.
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(200, &[99]))));
    let drained: Vec<_> = effects
        .iter()
        .filter_map(|e| match e {
            Effect::StartRound {
                what:
                    RoundKind::Record {
                        kind: super::state::Kind::Drain,
                        reserved,
                    },
                ..
            } => Some(reserved.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(
        drained,
        vec![vec![GlobalOutputIndex::from_raw(99)]],
        "{effects:?}"
    );
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Ended(_)),
        "{:?}",
        lifecycle.state.personas[&SLOT].stage
    );
}

/// `fates` at `P12`: a plan withdrawn before its funding was found asks the
/// funding's fate each tick, and an unfunded answer clears the wait, so the
/// persona is not held as a stake whose funds are returning for ever. Red
/// edit: drop the `P12` arm from `admit::plans`, and no tick asks.
#[test]
fn an_ended_plan_awaiting_its_funding_asks_its_fate() {
    let mut lifecycle = empty();
    let (_, seq) = funded(&mut lifecycle);
    lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Confirmed,
    });
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    answer_save(&mut lifecycle, &effects, true);
    let Stage::Ended(ended) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("not ended: {:?}", lifecycle.state.personas[&SLOT].stage);
    };
    let tx = ended.awaiting_funding.expect("the funding is awaited");

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(claim_tick(200, &[]))));
    assert!(
        effects.contains(&Effect::AskFates {
            sends: vec![(SLOT, tx)]
        }),
        "{effects:?}"
    );
    let effects = lifecycle.handle(WorldEvent::Fates(BTreeMap::from([(
        SLOT,
        FundingFateSeen::Unfunded,
    )])));
    answer_save(&mut lifecycle, &effects, true);
    let Stage::Ended(ended) = &lifecycle.state.personas[&SLOT].stage else {
        panic!("not ended");
    };
    assert_eq!(ended.awaiting_funding, None);
}

/// `C1` after a load: a sent post the file kept although the ledger holds
/// the persona's stop lands at `P9` when the scan confirms it, with the
/// post removed and no serving begun. Red edit: drop the `after_post` arm
/// from `persona::bonding::confirmed`, and the stopped persona serves again.
#[test]
fn a_kept_post_confirms_into_the_ledgers_stop() {
    let mut lifecycle = sent();
    lifecycle
        .state
        .wallet
        .after_post
        .insert(SLOT, super::state::AfterPost::Stopped);
    let confirm = Tick {
        tip: ChainCount::from_raw(170),
        scan: scanned_through(169).confirmed(persona(3)).evidence(),
        ..Tick::default()
    };
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(confirm)));
    let effects = answer_save(&mut lifecycle, &effects, true);
    assert!(!effects.contains(&Effect::BeginServing { slot: SLOT }));
    assert!(
        matches!(lifecycle.state.personas[&SLOT].stage, Stage::Stopped),
        "{:?}",
        lifecycle.state.personas[&SLOT].stage
    );
    assert_eq!(lifecycle.state.wallet.active, None);
}

/// The load reads the ledger's stop for a slot whose post the file kept,
/// for its confirmation to land on. Red edit: skip the slot before reading
/// its facts in `record::load`, and no stop is kept.
#[test]
fn the_load_keeps_the_ledgers_stop_for_a_kept_post() {
    let mut facts = LoadFacts::default();
    facts.bonded.insert(SLOT, persona(3));
    facts.stopped.insert(SLOT);
    let kept = PendingPostBlock::from_parts(PendingPostParts {
        posts: vec![PendingBondPost {
            p_slot: SLOT,
            persona: persona(3),
            tx_bytes: vec![9; 4],
            posture: PlannedPosture::SupportCompleteTree,
            due: ChainCount::from_raw(150),
            funded_through: BlockHeight::from_raw(90),
            funding_gindexes: vec![GlobalOutputIndex::from_raw(11)],
            state: PendingPostState::Dispatched {
                at: ChainCount::from_raw(160),
                attempts: 1,
            },
            reference_height: BlockHeight::from_raw(150),
            terminal: None,
            wait: None,
        }],
        ..PendingPostParts::default()
    });
    let (lifecycle, _) = Lifecycle::load(kept, &facts, Tick::default()).expect("load");
    assert!(matches!(
        lifecycle.state.personas[&SLOT].stage,
        Stage::Sent(_)
    ));
    assert_eq!(
        lifecycle.state.wallet.after_post.get(&SLOT),
        Some(&super::state::AfterPost::Stopped)
    );
}

/// §6.0: a gather result that arrives while the confirm's save is in flight
/// waits for the save's outcome. Run at once it would start the funding and
/// end the gather, and the confirm's undo would then put back a gathering
/// stake with its funding running and its gather ended. Red edit: drop the
/// undo's `covers` wait in `Lifecycle::run_one`, and the funding starts
/// before the save answers.
#[test]
fn a_delivery_to_a_machine_a_save_may_undo_waits_for_it() {
    for ok in [true, false] {
        let mut lifecycle = empty();
        let opening = gathering(&mut lifecycle);
        let held = || WorldEvent::Gathered {
            opening,
            result: GatherResult::Held {
                need: AtomicUnits::from_raw(1_000),
                funds_returning: false,
            },
        };
        lifecycle.handle(held());
        let effects = lifecycle.handle(WorldEvent::Confirm {
            ask: AskId(2),
            opening,
            amount: AtomicUnits::from_raw(1_000),
        });
        let seq = save_of(&effects);
        let effects = lifecycle.handle(held());
        assert!(
            !effects
                .iter()
                .any(|e| matches!(e, Effect::StartFunding { .. })),
            "ok = {ok}: {effects:?}"
        );
        let effects = lifecycle.handle(WorldEvent::Saved {
            seq,
            outcome: written(ok),
        });
        let funds = effects
            .iter()
            .any(|e| matches!(e, Effect::StartFunding { .. }));
        assert_eq!(funds, ok, "ok = {ok}: {effects:?}");
        assert_eq!(
            matches!(lifecycle.state.open, Open::Building { .. }),
            ok,
            "ok = {ok}"
        );
    }
}

/// A close while a tick waits behind a save drops the tick: when the save
/// answers, the closed owner starts nothing. Red edit: keep the queue on a
/// close in `Lifecycle::handle`, and the waiting tick starts the post's
/// round after the close.
#[test]
fn a_close_drops_the_work_waiting_on_a_save() {
    let mut lifecycle = planned();
    // A withdrawal's save is in flight; the due tick waits behind it.
    let effects = lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(7),
        slot: SLOT,
    });
    let seq = save_of(&effects);
    lifecycle.handle(WorldEvent::Tick(Box::new(plan_tick(150, Some(DUE)))));
    lifecycle.handle(WorldEvent::Close);
    let effects = lifecycle.handle(WorldEvent::Saved {
        seq,
        outcome: SaveOutcome::Failed,
    });
    assert!(
        !effects.iter().any(|e| matches!(
            e,
            Effect::StartRound { .. } | Effect::Save { .. } | Effect::BeginServing { .. }
        )),
        "{effects:?}"
    );
}
