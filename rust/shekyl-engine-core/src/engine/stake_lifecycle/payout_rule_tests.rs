// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Rules of a persona's claims, drains and releases that no other file here
//! pins (`STAKE_LIFECYCLE.md` §4, §6.0; `STAKE_LIFECYCLE_TABLES.md` §6.6):
//! when a claim round starts and which epoch its reading is in, what waits
//! for that reading, which coins a round takes, and where a zero bond
//! reading's wait runs from and is noted. Each assert reads the owner's
//! effects: the rounds it starts, with their reservations, and its saves.

use shekyl_engine_state::pending_post_block::SlashedExit;
use shekyl_engine_state::{ReorgBlocks, MIN_REORG_DEPTH};
use shekyl_types::{BlockHash, BlockHeight, ChainCount, GlobalOutputIndex};

use super::super::emission_source::BondReading;
use super::super::refresh::LedgerSnapshot;
use super::ending_tests::tick;
use super::load_tests::round_over;
use super::returning_tests::{load_slashed, slashed_exit};
use super::state::{Kind, Stage};
use super::tests::{
    answer_save, answers, claim_round, claim_tick, epoch_after, loaded, persona, read_no_claim,
    release_started, release_tick, saved_record, sent, SLOT,
};
use super::zero_step_tests::{anchor, loaded as loaded_at_depth, reading};
use super::*;
use crate::engine::pscan::end_date::test_scan::{final_ledger, scanned_through};

fn gindexes(raw: &[u64]) -> Vec<GlobalOutputIndex> {
    raw.iter()
        .copied()
        .map(GlobalOutputIndex::from_raw)
        .collect()
}

/// Whether `effects` start a proof round of any kind.
fn starts_a_round(effects: &[Effect]) -> bool {
    effects
        .iter()
        .any(|e| matches!(e, Effect::StartRound { .. }))
}

fn saves(effects: &[Effect]) -> bool {
    effects.iter().any(|e| matches!(e, Effect::Save { .. }))
}

/// The wallet's own chain synced to `synced`: its reorg window holds every
/// block from `from` up, each hashed `b`.
fn chain(from: u64, synced: u64, b: u8) -> LedgerSnapshot {
    LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(synced)),
        reorg_blocks: ReorgBlocks {
            blocks: (from..=synced)
                .map(|height| {
                    (
                        BlockHeight::from_raw(height),
                        BlockHash::from_bytes([b; 32]),
                    )
                })
                .collect(),
        },
    }
}

/// Run `at`, take the claim round it starts, and answer it `result` with
/// the bond record `read`; returns the answer's effects.
fn answer_claim(
    lifecycle: &mut Lifecycle,
    at: Tick,
    result: ProofResult,
    read: Option<BondReading>,
) -> Vec<Effect> {
    let effects = lifecycle.handle(tick(at));
    let (round, _) = claim_round(&effects).expect("the tick starts a claim round");
    lifecycle.handle(WorldEvent::Proved {
        round,
        result,
        reading: read,
    })
}

/// A bond just confirmed holds no coin of its own: its stake spent what its
/// persona was paid, and the change is not yet the scan's. With nothing to
/// back a claim the tick starts no claim round, at the confirmation or
/// after it, so no round is there to fail and nothing counts toward the
/// claims alarm. The first tick that finds a coin of the persona's own
/// starts the round over it.
///
/// Red edit: start the round whatever is free (drop the `!free.is_empty()`
/// test from `admit`'s `Claims` stage), and the confirmation's tick starts
/// a claim round over no coin.
#[test]
fn a_new_bond_with_no_coin_of_its_own_starts_no_claim_round() {
    let confirmed = |tip: u64, coins: &[u64]| Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1)
            .own_coins(coins, SLOT)
            .confirmed(persona(3))
            .evidence(),
        ..Tick::default()
    };
    let mut lifecycle = sent();
    let effects = lifecycle.handle(tick(confirmed(40_000, &[])));
    let commit = answer_save(&mut lifecycle, &effects, true);
    assert_eq!(lifecycle.state.personas[&SLOT].stage, Stage::Bonded);
    assert!(
        !starts_a_round(&effects) && !starts_a_round(&commit),
        "the bond's own tick: {effects:?} {commit:?}"
    );

    let effects = lifecycle.handle(tick(confirmed(40_001, &[])));
    assert!(
        !starts_a_round(&effects),
        "still no coin of its own: {effects:?}"
    );
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Defect { .. })),
        "{effects:?}"
    );

    let effects = lifecycle.handle(tick(confirmed(40_002, &[7, 8])));
    assert_eq!(
        claim_round(&effects).map(|(_, reserved)| reserved),
        Some(gindexes(&[7, 8])),
        "{effects:?}"
    );
}

/// A tick's reading is in the epoch of the block that connects next, which
/// is the epoch a release built at that tip connects in. On a chain whose
/// tip is an epoch's last block that is the next epoch: a claim reading
/// taken in the epoch that just ended is stale there, so the tick reads the
/// claims again and starts no release, and a reading of the next epoch
/// releases. One block earlier the ending epoch's reading is still current.
///
/// Red edit: read the tip block's epoch in `admit::read_epoch`
/// (`tick.tip.tip()` for `tick.tip.next_height()`), and a reading taken in
/// the epoch that just ended releases at its last block.
#[test]
fn a_reading_at_an_epochs_last_block_is_in_the_next_epoch() {
    let epoch = 3;
    let last = shekyl_archival_retention::SettlementSchedule::effective().last_block(epoch);
    assert_eq!(
        shekyl_archival_retention::settlement_epoch_at_height(last),
        epoch,
        "premise: the tip is the epoch's last block"
    );
    assert_eq!(
        shekyl_archival_retention::settlement_epoch_at_height(last + 1),
        epoch + 1,
        "premise: the next block opens the next epoch"
    );
    // The chain whose tip is `last`, and the chain one block shorter.
    let at_last = ChainCount::with_tip(BlockHeight::from_raw(last))
        .expect("a count")
        .to_raw();
    let before = at_last - 1;

    let mut lifecycle = loaded(true);
    read_no_claim(&mut lifecycle, release_tick(before), epoch);
    let effects = lifecycle.handle(tick(release_tick(before)));
    assert!(
        release_started(&effects),
        "the next block is the epoch's own"
    );
    assert_eq!(claim_round(&effects), None);

    for (read_in, current) in [(epoch, false), (epoch + 1, true)] {
        let mut lifecycle = loaded(true);
        read_no_claim(&mut lifecycle, release_tick(at_last), read_in);
        let effects = lifecycle.handle(tick(release_tick(at_last)));
        assert_eq!(release_started(&effects), current, "read in {read_in}");
        assert_eq!(
            claim_round(&effects).is_some(),
            !current,
            "read in {read_in}: a stale reading is read again"
        );
    }
}

/// A zero bond reading waits for the reorg depth from the block it was
/// first read at. A claim round that failed between two zero readings read
/// nothing, and says nothing of the slash: the first reading is kept. The
/// finding is saved once the first reading's block is the depth deep, and
/// not one block sooner, though the second reading's block is not yet that
/// deep.
///
/// Red edit: forget the kept reading when a round fails (set the persona's
/// `zero_kept` to `None` in the `Failed` arm of `records::proved`), and
/// the wait starts again from the second reading.
#[test]
fn a_failed_round_between_two_zero_readings_keeps_the_first() {
    let depth = MIN_REORG_DEPTH.to_raw();
    let epoch = 3;
    let last = shekyl_archival_retention::SettlementSchedule::effective().last_block(epoch);
    // The first zero is read two blocks before the epoch ends, the second
    // in the next epoch, three blocks later.
    let first = anchor(last - 2, 1);
    let second = anchor(last + 1, 1);
    // The block that puts the depth on top of the first reading's.
    let deep = first.height.to_raw() + depth;
    assert_eq!(
        shekyl_archival_retention::settlement_epoch_at_height(deep + 1),
        epoch + 1,
        "premise: the wait ends inside the next epoch, so no tick here reads again"
    );
    // A tick on a chain of `count` blocks, the wallet's own chain synced to
    // its tip.
    let at = |count: u64| Tick {
        ledger: chain(last - 10, count - 1, 1),
        ..claim_tick(count, &[7, 8])
    };

    let mut lifecycle = loaded_at_depth(false);
    answer_claim(
        &mut lifecycle,
        at(last - 1),
        ProofResult::NoneOwed { read_in: epoch },
        Some(reading(first, 0)),
    );
    let effects = answer_claim(&mut lifecycle, at(last + 1), ProofResult::Failed, None);
    assert_eq!(effects, Vec::new(), "a failed round changes nothing");
    answer_claim(
        &mut lifecycle,
        at(last + 2),
        ProofResult::NoneOwed { read_in: epoch + 1 },
        Some(reading(second, 0)),
    );

    let effects = lifecycle.handle(tick(at(deep)));
    assert!(
        !saves(&effects),
        "one block short of the first reading's depth: {effects:?}"
    );
    let effects = lifecycle.handle(tick(at(deep + 1)));
    assert!(
        saves(&effects),
        "the wait ran from the first reading: {effects:?}"
    );
    let found = saved_record(&effects).into_parts().slashed_exits;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].p_slot, SLOT);
}

/// A zero reading that has become final is saved as a finding noted at the
/// tip of the tick that found it final: the block that put the reorg depth
/// on top of the reading, not the block the zero was read at. The persona's
/// retirement waits for the scan to cover the height the finding names.
///
/// Red edit: note the finding at the block the zero was read at (hand
/// `ZeroJudged` the kept reading's height for `at` in `admit`'s
/// `FinalZero` stage), and the finding is saved the depth too low.
#[test]
fn a_slash_is_noted_at_the_tip_that_finds_it_final() {
    let depth = MIN_REORG_DEPTH.to_raw();
    let count = 40_000;
    let read_at = anchor(count - 1, 1);
    let at = |count: u64| Tick {
        ledger: chain(count - 20, count - 1, 1),
        ..claim_tick(count, &[7, 8])
    };
    let mut lifecycle = loaded_at_depth(false);
    answer_claim(
        &mut lifecycle,
        at(count),
        ProofResult::NoneOwed {
            read_in: epoch_after(count),
        },
        Some(reading(read_at, 0)),
    );

    // The chain whose tip puts the depth on top of the reading's block.
    let final_tip = read_at.height.to_raw() + depth;
    let effects = lifecycle.handle(tick(at(final_tip + 1)));
    let noted = SlashedExit {
        p_slot: SLOT,
        persona: persona(3),
        noted_at: BlockHeight::from_raw(final_tip),
    };
    assert_eq!(
        saved_record(&effects).into_parts().slashed_exits,
        vec![noted.clone()]
    );
    answer_save(&mut lifecycle, &effects, true);
    assert_eq!(lifecycle.state.personas[&SLOT].stage, Stage::Slashed(noted));
}

/// A stopped persona whose zero reading a reorg voided is released as any
/// stopped persona is. The kept reading held its release. The tick that
/// finds the reading's block replaced in the wallet's chain saves no
/// finding, though the old block would have been final there, and drops
/// the reading; the next tick starts the release over the persona's coin.
///
/// Red edit: keep the reading whatever the judgment kept (drop
/// `p.zero_kept = kept` from `persona::ended::zero_judged`), and the
/// voided zero holds the release for the session.
#[test]
fn a_voided_zero_reading_no_longer_holds_the_release() {
    let depth = MIN_REORG_DEPTH.to_raw();
    let count = 40_000;
    let read_at = anchor(count - 1, 1);
    let at = |ledger: LedgerSnapshot| Tick {
        ledger,
        ..release_tick(count)
    };
    let kept = || at(chain(count - 20, count - 1, 1));
    let mut lifecycle = loaded_at_depth(true);
    answer_claim(
        &mut lifecycle,
        kept(),
        ProofResult::NoneOwed {
            read_in: epoch_after(count),
        },
        Some(reading(read_at, 0)),
    );
    let effects = lifecycle.handle(tick(kept()));
    assert!(
        !release_started(&effects),
        "the kept zero holds the release: {effects:?}"
    );

    // Every block of the window was replaced, and the wallet is the depth
    // past the block the zero was read at.
    let replaced = || at(chain(count - 20, count - 1 + depth, 2));
    let effects = lifecycle.handle(tick(replaced()));
    assert!(
        !saves(&effects),
        "a zero a reorg reverted is not saved: {effects:?}"
    );
    assert_eq!(lifecycle.state.personas[&SLOT].stage, Stage::Stopped);
    let effects = lifecycle.handle(tick(replaced()));
    assert_eq!(
        round_over(&effects, Kind::Release),
        Some(gindexes(&[7])),
        "the release is owed again: {effects:?}"
    );
}

/// A coin somebody else sent to a persona is never spent and never owed
/// back (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3). A stopped persona's
/// claim round and its release, and a slashed persona's claim round and its
/// drain, each reserve the persona's own coin and leave the stranger's
/// beside it. A persona holding nothing but a stranger's coin starts no
/// round over it, and a slashed one is retired with the coin where it is.
///
/// Red edit: read every coin at the slot in `admit::owed_coins` (the
/// scan's `coins()` for `own_coins_of`), and each round reserves the
/// stranger's coin too.
#[test]
fn a_strangers_coin_is_taken_by_no_round_and_owed_by_no_persona() {
    let noted_at = 40_000;
    let tip = noted_at + 1;
    let epoch = epoch_after(tip);
    // The persona's own coin, 7, beside a coin somebody else sent it, 99.
    let both = || Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1)
            .own_coin(7, SLOT, 1)
            .coin(99, SLOT, 5)
            .evidence(),
        ..Tick::default()
    };
    let strangers_alone = || Tick {
        tip: ChainCount::from_raw(tip),
        scan: scanned_through(tip - 1).coin(99, SLOT, 5).evidence(),
        ledger: final_ledger(tip - 1),
        ..Tick::default()
    };
    let none_owed = ProofResult::NoneOwed { read_in: epoch };
    let slashed = || load_slashed(vec![slashed_exit(SLOT, 3, noted_at)]);

    for (name, mut lifecycle, then) in [
        ("stopped", loaded(true), Kind::Release),
        ("slashed", slashed(), Kind::Drain),
    ] {
        let effects = lifecycle.handle(tick(both()));
        assert_eq!(
            round_over(&effects, Kind::Claim),
            Some(gindexes(&[7])),
            "{name}: {effects:?}"
        );
        assert_eq!(round_over(&effects, then), None, "{name}: claims first");
        let (round, _) = claim_round(&effects).expect("the claim round");
        lifecycle.handle(WorldEvent::Proved {
            round,
            result: none_owed.clone(),
            reading: None,
        });
        let effects = lifecycle.handle(tick(both()));
        assert_eq!(
            round_over(&effects, then),
            Some(gindexes(&[7])),
            "{name}: {effects:?}"
        );
    }

    let effects = loaded(true).handle(tick(strangers_alone()));
    assert!(!starts_a_round(&effects), "stopped: {effects:?}");

    let mut lifecycle = slashed();
    let effects: Vec<Effect> = (0..2)
        .flat_map(|_| lifecycle.handle(tick(strangers_alone())))
        .collect();
    assert!(!starts_a_round(&effects), "slashed: {effects:?}");
    assert!(
        effects.contains(&Effect::RecordRetirement {
            slot: SLOT,
            persona: persona(3),
        }),
        "the stranger's coin holds no retirement: {effects:?}"
    );
}

/// The stop is what starts a persona's exit. A bonded persona whose claims
/// are read in this epoch, and whose coin is free, starts no release and no
/// other round while the ledger holds no stop for it. A stop the ledger
/// did not save is refused and leaves it bonded, and starts none either.
/// Once the ledger has saved the stop, the next tick starts the release
/// over the persona's coin.
///
/// Red edit: read every bonded persona as stopped (drop the
/// `tick.stopped` test from `admit`'s `Stops` stage), and the persona the
/// user never stopped leaves the bonded stage at its next tick.
#[test]
fn only_a_saved_stop_starts_the_release() {
    let tip = 40_000;
    let mut lifecycle = loaded(false);
    read_no_claim(&mut lifecycle, release_tick(tip), epoch_after(tip));
    let quiet = |lifecycle: &mut Lifecycle, tip: u64, why: &str| {
        let effects = lifecycle.handle(tick(release_tick(tip)));
        assert!(!starts_a_round(&effects), "{why}, at {tip}: {effects:?}");
        assert_eq!(
            lifecycle.state.personas[&SLOT].stage,
            Stage::Bonded,
            "{why}, at {tip}"
        );
    };
    for tip in tip + 1..=tip + 3 {
        quiet(&mut lifecycle, tip, "no stop was asked");
    }

    lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(1),
        slot: SLOT,
    });
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: false,
    });
    assert_eq!(answers(&effects), vec![Answer::Refused(Refusal::Ledger)]);
    for tip in tip + 4..=tip + 5 {
        quiet(&mut lifecycle, tip, "the stop was not saved");
    }

    lifecycle.handle(WorldEvent::Unstake {
        ask: AskId(2),
        slot: SLOT,
    });
    let effects = lifecycle.handle(WorldEvent::Ledger {
        slot: SLOT,
        ok: true,
    });
    assert_eq!(answers(&effects), vec![Answer::Done(Done::Stopped)]);
    let effects = lifecycle.handle(tick(release_tick(tip + 6)));
    assert_eq!(
        round_over(&effects, Kind::Release),
        Some(gindexes(&[7])),
        "the saved stop starts the release: {effects:?}"
    );
}

/// Claims first, for a slashed persona's drain: the drain spends the coins
/// a claim would, so it starts only once a claim round has read the chain
/// in the epoch the drain would connect in and found nothing owed. The
/// tick that finds the persona's coin starts the claim round and no drain.
/// While that round runs no drain starts, even over a coin of the
/// persona's that the round does not hold: a reorg gave the coin another
/// index. A round that failed, and a reading taken in an earlier epoch, are
/// each read again before any drain. After a reading of this epoch the
/// next tick starts the drain over the coin, and no claim round.
///
/// Red edit: start the drain without asking (drop the `claims_first` test
/// from `admit`'s `Drains` stage), and the drain starts over the persona's
/// free coin while its claim round runs.
#[test]
fn a_slashed_personas_drain_waits_for_its_claims() {
    let noted_at = 40_000;
    let tip = noted_at + 1;
    let epoch = epoch_after(tip + 1);
    assert_eq!(epoch_after(tip), epoch, "premise: one epoch throughout");
    let drain = |effects: &[Effect]| round_over(effects, Kind::Drain);
    // The tick reads the claims: it starts their round, and no drain.
    let reads = |lifecycle: &mut Lifecycle, at: Tick| {
        let effects = lifecycle.handle(tick(at));
        assert_eq!(drain(&effects), None, "claims first: {effects:?}");
        claim_round(&effects).expect("the claims are read first")
    };
    let answered = |lifecycle: &mut Lifecycle, round, result| {
        lifecycle.handle(WorldEvent::Proved {
            round,
            result,
            reading: None,
        })
    };

    let mut lifecycle = load_slashed(vec![slashed_exit(SLOT, 3, noted_at)]);
    let (first, reserved) = reads(&mut lifecycle, claim_tick(tip, &[7]));
    assert_eq!(reserved, gindexes(&[7]));

    // A reorg gives the coin another index while the round runs: the scan
    // holds 9, which the round over 7 does not reserve.
    let moved = || claim_tick(tip + 1, &[9]);
    let effects = lifecycle.handle(tick(moved()));
    assert!(
        !starts_a_round(&effects),
        "the claim round runs: {effects:?}"
    );

    answered(&mut lifecycle, first, ProofResult::Failed);
    let (second, reserved) = reads(&mut lifecycle, moved());
    assert_eq!(reserved, gindexes(&[9]));
    answered(
        &mut lifecycle,
        second,
        ProofResult::NoneOwed { read_in: epoch - 1 },
    );
    let (third, _) = reads(&mut lifecycle, moved());
    answered(
        &mut lifecycle,
        third,
        ProofResult::NoneOwed { read_in: epoch },
    );

    let effects = lifecycle.handle(tick(moved()));
    assert_eq!(drain(&effects), Some(gindexes(&[9])), "{effects:?}");
    assert_eq!(claim_round(&effects), None, "read in this epoch");
}
