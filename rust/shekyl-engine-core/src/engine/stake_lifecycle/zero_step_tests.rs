// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `C11` through step (Rick, 2027-01-01: the tick carries observations, not
//! conclusions). A claim or a release round hands the owner the persona's
//! bond record as read, with its block; the tick carries the wallet ledger's
//! verified height and reorg window. The owner keeps the earliest zero
//! reading and judges it final at the session's reorg depth.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::{ReorgBlocks, MIN_REORG_DEPTH};
use shekyl_types::{BlockHash, BlockHeight};

use super::super::daemon::synced_chain_facts::ChainAnchor;
use super::super::emission_source::{BondReading, ServeAnchor};
use super::super::refresh::LedgerSnapshot;
use super::event::{ProofResult, WorldEvent};
use super::record::LoadFacts;
use super::state::Stage;
use super::tests::{
    answer_save, claim_round, claim_tick, epoch_after, persona, release_started, release_tick, SLOT,
};
use super::*;

/// The daemon's tip in every tick here: one settlement epoch throughout, so
/// the one claim round each persona owes is the one these tests answer.
const TIP: u64 = 40_000;

/// The block the zero is read at.
const READ_AT: u64 = TIP - 1;

fn hash(b: u8) -> BlockHash {
    BlockHash::from_bytes([b; 32])
}

pub(super) fn anchor(height: u64, b: u8) -> ChainAnchor {
    ChainAnchor {
        height: BlockHeight::from_raw(height),
        hash: hash(b),
    }
}

/// A bond record read at `at` holding `bonded`.
pub(super) fn reading(at: ChainAnchor, bonded: u64) -> BondReading {
    BondReading {
        anchor: at,
        bonded_total_atomic: bonded,
        last_served: ServeAnchor::OutsideWindow,
        settled_epoch: epoch_after(TIP),
        interval_count: 0,
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([9; 32]),
    }
}

/// The wallet's ledger synced to `synced`, its window from [`READ_AT`] less
/// ten, every block hashed `b`.
pub(super) fn ledger(synced: u64, b: u8) -> LedgerSnapshot {
    LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(synced)),
        reorg_blocks: ReorgBlocks {
            blocks: (READ_AT - 10..=synced)
                .map(|h| (BlockHeight::from_raw(h), hash(b)))
                .collect(),
        },
    }
}

/// A tick at [`TIP`] over the persona's two coins, the ledger at `ledger`.
pub(super) fn tick(ledger: LedgerSnapshot, stopped: bool) -> Tick {
    let base = if stopped {
        release_tick(TIP)
    } else {
        claim_tick(TIP, &[7, 8])
    };
    Tick { ledger, ..base }
}

/// A persona loaded bonded (or stopped), at the wallet's least reorg depth.
pub(super) fn loaded(stopped: bool) -> Lifecycle {
    let facts = LoadFacts {
        bonded: BTreeMap::from([(SLOT, persona(3))]),
        stopped: if stopped {
            BTreeSet::from([SLOT])
        } else {
            BTreeSet::new()
        },
        reorg_depth: MIN_REORG_DEPTH,
        ..LoadFacts::default()
    };
    Lifecycle::load(
        shekyl_engine_state::PendingPostBlock::empty(),
        &facts,
        Tick::default(),
    )
    .expect("load")
    .0
}

/// The first tick's claim round, answered with nothing owed and `read`.
pub(super) fn claim_read(lifecycle: &mut Lifecycle, first: Tick, read: BondReading) {
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(first)));
    let (round, _) = claim_round(&effects).expect("a loaded persona reads its claims");
    lifecycle.handle(WorldEvent::Proved {
        round,
        result: ProofResult::NoneOwed {
            read_in: epoch_after(TIP),
        },
        reading: Some(read),
    });
}

fn stage(lifecycle: &Lifecycle) -> &Stage {
    &lifecycle.state.personas[&SLOT].stage
}

/// A zero reading ends the persona only once its block has the session's
/// reorg depth on top of it in the wallet's chain: one block short it is
/// still bonded, at the depth it is slashed, and the save of the finding
/// commits it.
///
/// Red edit: judge at a depth of zero in `admit`'s `FinalZero` stage
/// (`BlockCount::ZERO` for `state.wallet.reorg_depth`), and the persona
/// ends on the first tick after its reading.
#[test]
fn a_zero_reading_ends_the_persona_only_at_reorg_depth() {
    let depth = MIN_REORG_DEPTH.to_raw();
    let mut lifecycle = loaded(false);
    claim_read(
        &mut lifecycle,
        tick(ledger(READ_AT, 1), false),
        reading(anchor(READ_AT, 1), 0),
    );
    assert_eq!(
        lifecycle.state.personas[&SLOT].zero_kept,
        Some(anchor(READ_AT, 1))
    );

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick(
        ledger(READ_AT + depth - 1, 1),
        false,
    ))));
    assert_eq!(stage(&lifecycle), &Stage::Bonded, "one block short");
    assert!(
        !effects.iter().any(|e| matches!(e, Effect::Save { .. })),
        "{effects:?}"
    );

    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick(
        ledger(READ_AT + depth, 1),
        false,
    ))));
    answer_save(&mut lifecycle, &effects, true);
    assert!(
        matches!(stage(&lifecycle), Stage::Slashed(_)),
        "at the depth: {:?}",
        stage(&lifecycle)
    );
}

/// A reorg that replaced the block a zero was read at drops the reading: at
/// the depth the persona is still bonded and keeps no zero, so no later
/// tick ends it on the replaced block.
///
/// Red edit: drop the `Replaced` return in `zero::judge_zero`, and the
/// replaced reading is kept.
#[test]
fn a_replaced_anchor_drops_the_zero_reading() {
    let depth = MIN_REORG_DEPTH.to_raw();
    let mut lifecycle = loaded(false);
    claim_read(
        &mut lifecycle,
        tick(ledger(READ_AT, 1), false),
        reading(anchor(READ_AT, 1), 0),
    );
    lifecycle.handle(WorldEvent::Tick(Box::new(tick(
        ledger(READ_AT + depth, 2),
        false,
    ))));
    assert_eq!(stage(&lifecycle), &Stage::Bonded);
    assert_eq!(lifecycle.state.personas[&SLOT].zero_kept, None);
}

/// A stopped persona whose zero reading is kept starts no release: there
/// is nothing to release, and its end is `C11`'s. Red edit: drop the
/// `zero_kept` check in `admit`'s `Releases` stage, and the release round
/// starts.
#[test]
fn a_kept_zero_holds_the_release() {
    let mut lifecycle = loaded(true);
    claim_read(
        &mut lifecycle,
        tick(ledger(READ_AT, 1), true),
        reading(anchor(READ_AT, 1), 0),
    );
    let effects = lifecycle.handle(WorldEvent::Tick(Box::new(tick(ledger(READ_AT, 1), true))));
    assert!(!release_started(&effects), "{effects:?}");
    assert_eq!(stage(&lifecycle), &Stage::Stopped);
}

/// After a load the owner holds no reading: the first tick's claim round
/// reads the record again, and its reading is the persona's.
///
/// Red edit: drop `note_reading` from `records::proving`, and the reading
/// the round took is lost.
#[test]
fn the_first_claim_round_after_a_load_reads_the_record() {
    let mut lifecycle = loaded(false);
    assert_eq!(lifecycle.state.personas[&SLOT].reading, None);
    claim_read(
        &mut lifecycle,
        tick(ledger(READ_AT, 1), false),
        reading(anchor(READ_AT, 1), 0),
    );
    let persona = &lifecycle.state.personas[&SLOT];
    assert_eq!(persona.reading, Some(reading(anchor(READ_AT, 1), 0)));
    assert_eq!(persona.zero_kept, Some(anchor(READ_AT, 1)));
}
