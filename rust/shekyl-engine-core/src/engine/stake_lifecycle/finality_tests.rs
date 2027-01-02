// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Retirement waits for finality, for every kind (Rick, 2027-01-02). The
//! scan's evidence that a drained persona holds nothing stands on the
//! scan's last verified block, and the owner retires only once the wallet's
//! own chain holds that block with the session's reorg depth on top of it
//! (`zero::slash_depth`, the judgment `C11` makes of a zero reading). A
//! block the wallet's chain has not reached, or has not buried, is a wait.
//! Another block at that height retires nothing and raises the
//! beyond-finality alarm.
//!
//! Each test runs every kind of drained persona: an ended plan, a slashed
//! exit, a released persona, and a retirement a crash interrupted (`C6`).

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::{PendingPostParts, SlashedExit};
use shekyl_engine_state::{PendingPostBlock, MIN_REORG_DEPTH};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};

use super::state::{Drained, Stage};
use super::tests::{persona, planned, saved_record, SLOT};
use super::*;
use crate::engine::daemon::synced_chain_facts::ChainAnchor;
use crate::engine::pscan::end_date::test_scan::{ledger_over, scanned_through, SavedScan};
use crate::engine::refresh::LedgerSnapshot;

/// The scan's last verified block in every tick here.
const FRONTIER: u64 = 300;

/// The hash the scan holds for [`FRONTIER`].
const HELD: u8 = 0xA1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    /// A withdrawn plan whose funding is gone (`Drained::Plan`).
    EndedPlan,
    /// A slashed exit holding no coin (`Drained::Slashed`).
    Slashed,
    /// A released persona holding no coin (`Drained::Released`).
    Released,
    /// A released persona whose retirement the scan recorded and a crash
    /// interrupted before the ledger's (`C6`).
    Interrupted,
}

const KINDS: [Kind; 4] = [
    Kind::EndedPlan,
    Kind::Slashed,
    Kind::Released,
    Kind::Interrupted,
];

/// The scan through [`FRONTIER`], its block hashed `hash`, holding no coin.
fn scan(hash: u8) -> SavedScan {
    scanned_through(FRONTIER).hashed(hash)
}

/// A tick of the saved scan `scan` against the wallet's chain `ledger`. The scan's retired record is there for the interrupted
/// retirement alone.
fn tick(kind: Kind, scan: &SavedScan, ledger: LedgerSnapshot) -> Tick {
    Tick {
        tip: ChainCount::from_raw(FRONTIER + 1),
        scan: scan.evidence(),
        ledger,
        retired: if kind == Kind::Interrupted {
            BTreeSet::from([persona(3)])
        } else {
            BTreeSet::new()
        },
        ..Tick::default()
    }
}

/// The wallet's chain holding [`FRONTIER`] as the scan does, `above` blocks
/// on top of it.
fn buried(above: u64) -> LedgerSnapshot {
    ledger_over(FRONTIER, [HELD; 32], above)
}

/// A persona of `kind` at [`SLOT`], drained (`P14`), in a session whose
/// reorg depth is `depth`. Each is loaded from a file and the facts, and
/// `first`, the wallet's chain at the load, is the load's own tick's: an
/// ended plan, a slashed exit and a released persona are found holding no
/// coin there, and an interrupted retirement is judged there. The effects
/// are the load's.
fn drained(kind: Kind, depth: BlockCount, first: LedgerSnapshot) -> (Lifecycle, Vec<Effect>) {
    let mut facts = LoadFacts {
        reorg_depth: depth,
        ..LoadFacts::default()
    };
    let block = match kind {
        Kind::EndedPlan => {
            let mut lifecycle = planned();
            let effects = lifecycle.handle(WorldEvent::Unstake {
                ask: AskId(7),
                slot: SLOT,
            });
            saved_record(&effects)
        }
        Kind::Slashed => PendingPostBlock::from_parts(PendingPostParts {
            slashed_exits: vec![SlashedExit {
                p_slot: SLOT,
                persona: persona(3),
                noted_at: BlockHeight::from_raw(100),
            }],
            ..PendingPostParts::default()
        }),
        Kind::Released | Kind::Interrupted => {
            facts.bonded = BTreeMap::from([(SLOT, persona(3))]);
            facts.stopped = BTreeSet::from([SLOT]);
            if kind == Kind::Interrupted {
                facts.retired = BTreeSet::from([persona(3)]);
            } else {
                facts.released = BTreeSet::from([persona(3)]);
            }
            PendingPostBlock::empty()
        }
    };
    let (lifecycle, effects) =
        Lifecycle::load(block, &facts, tick(kind, &scan(HELD), first)).expect("the file loads");
    let stage = lifecycle.state.personas.get(&SLOT).map(|p| &p.stage);
    assert!(
        matches!(
            (kind, stage),
            (Kind::EndedPlan, Some(Stage::Drained(Drained::Plan(_))))
                | (Kind::Slashed, Some(Stage::Drained(Drained::Slashed(_))))
                | (
                    Kind::Released | Kind::Interrupted,
                    Some(Stage::Drained(Drained::Released))
                )
        ),
        "{kind:?} loads drained: {stage:?}"
    );
    (lifecycle, effects)
}

/// Whether `effects` start the retirement of the persona at [`SLOT`]: the
/// scan's record ordered (`C7`), or, for a retirement the scan already
/// recorded, the ledger asked (`C6`).
fn retires(effects: &[Effect]) -> bool {
    effects.iter().any(|e| {
        matches!(e, Effect::RecordRetirement { slot, .. } if *slot == SLOT)
            || matches!(
                e,
                Effect::Ledger {
                    slot,
                    ask: LedgerAsk::Retire,
                } if *slot == SLOT
            )
    })
}

/// The beyond-finality alarm's changes among `effects`.
fn alarm(effects: &[Effect]) -> Vec<&Effect> {
    effects
        .iter()
        .filter(|e| {
            matches!(
                e,
                Effect::BeyondFinality { .. } | Effect::BeyondFinalityCleared
            )
        })
        .collect()
}

/// Two ticks of the scan at [`FRONTIER`] hashed `hash` against `ledger`.
fn two_ticks(
    lifecycle: &mut Lifecycle,
    kind: Kind,
    hash: u8,
    ledger: &LedgerSnapshot,
) -> Vec<Effect> {
    (0..2)
        .flat_map(|_| {
            lifecycle.handle(WorldEvent::Tick(Box::new(tick(
                kind,
                &scan(hash),
                ledger.clone(),
            ))))
        })
        .collect()
}

/// Final: a drained persona of every kind is retired once the wallet's
/// chain holds the scan's last verified block with the session's reorg
/// depth on top of it, and not one block sooner. The depth is the
/// session's: a depth raised to 25 is not met by the default's 10. A
/// retirement a crash interrupted is finished on the same judgment, at the
/// load's own tick as at a later one.
///
/// Red edits: judge the frontier at `BlockCount::ZERO` in
/// `admit::frontier_depth`, and a block one short of the depth retires;
/// have `C6` (`TickStage::Retired` in `admit::tick_stage`) read
/// `retires_but_for_finality`, and the interrupted retirement is finished
/// one block short.
#[test]
fn a_drained_persona_is_retired_only_once_the_scans_frontier_is_final() {
    for depth in [MIN_REORG_DEPTH, BlockCount::from_raw(25)] {
        for kind in KINDS {
            let short = buried(depth.to_raw() - 1);
            let (mut lifecycle, loaded) = drained(kind, depth, short.clone());
            assert!(
                !retires(&loaded),
                "{kind:?} at {depth:?}: the load's tick is one block short: {loaded:?}"
            );
            let effects = two_ticks(&mut lifecycle, kind, HELD, &short);
            assert!(
                !retires(&effects),
                "{kind:?} at {depth:?}: one block short: {effects:?}"
            );
            assert!(
                alarm(&effects).is_empty(),
                "a wait is no alarm: {effects:?}"
            );
            let effects = two_ticks(&mut lifecycle, kind, HELD, &buried(depth.to_raw()));
            assert!(
                retires(&effects),
                "{kind:?} at {depth:?}: the depth is on top: {effects:?}"
            );
        }
    }
    // The load's own tick finishes an interrupted retirement whose frontier
    // is final, and orders nothing again.
    let (_, loaded) = drained(
        Kind::Interrupted,
        MIN_REORG_DEPTH,
        buried(MIN_REORG_DEPTH.to_raw()),
    );
    assert!(retires(&loaded), "{loaded:?}");
    assert!(
        !loaded
            .iter()
            .any(|e| matches!(e, Effect::RecordRetirement { .. })),
        "{loaded:?}"
    );
}

/// Waiting: while the wallet's own chain does not hold the scan's last
/// verified block, nothing is retired and no alarm is raised. The wallet
/// has ingested no block; it is short of the scan's block; or its window
/// starts above that block with too little on top. Each is a wait, and the
/// same persona is retired once the chain holds the block final.
///
/// Red edit: retire unless the frontier is replaced (`!= Replaced` for
/// `== Final` in `admit::retirable`), and each wait retires.
#[test]
fn a_frontier_the_wallets_chain_has_not_reached_retires_nothing() {
    let depth = MIN_REORG_DEPTH;
    let short_of_it = LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(FRONTIER - 1)),
        reorg_blocks: shekyl_engine_state::ReorgBlocks {
            blocks: vec![(
                BlockHeight::from_raw(FRONTIER - 1),
                BlockHash::from_bytes([HELD; 32]),
            )],
        },
    };
    // The window starts above the frontier, and the tip is not the depth
    // past it: a block the window should hold and does not.
    let not_held = LedgerSnapshot {
        synced_height: Some(BlockHeight::from_raw(FRONTIER + depth.to_raw() - 1)),
        reorg_blocks: shekyl_engine_state::ReorgBlocks {
            blocks: vec![(
                BlockHeight::from_raw(FRONTIER + 1),
                BlockHash::from_bytes([HELD; 32]),
            )],
        },
    };
    for (what, waiting) in [
        ("no block ingested", LedgerSnapshot::default()),
        ("short of the scan's block", short_of_it),
        ("the block not held and not buried", not_held),
    ] {
        for kind in KINDS {
            let (mut lifecycle, loaded) = drained(kind, depth, waiting.clone());
            assert!(!retires(&loaded), "{kind:?}, {what}: {loaded:?}");
            let effects = two_ticks(&mut lifecycle, kind, HELD, &waiting);
            assert!(!retires(&effects), "{kind:?}, {what}: {effects:?}");
            assert!(
                alarm(&effects).is_empty(),
                "{kind:?}, {what}: a wait is no alarm: {effects:?}"
            );
            let effects = two_ticks(&mut lifecycle, kind, HELD, &buried(depth.to_raw()));
            assert!(
                retires(&effects),
                "{kind:?}, {what}, then final: {effects:?}"
            );
        }
    }
}

/// Replaced: the wallet's chain holds another block at the height of the
/// scan's last verified one, buried past the reorg depth. Nothing is
/// retired, and the owner raises the beyond-finality alarm once, naming the
/// scan's block; it raises it again for another block the chain does not
/// hold, and clears it once the two agree, when the persona is retired.
///
/// Red edit: drop the `finality` effect from `Lifecycle::handle`, and the
/// refusal is silent.
#[test]
fn a_frontier_the_wallets_chain_replaced_retires_nothing_and_raises_the_alarm() {
    const OTHER: u8 = 0xB2;
    const AGAIN: u8 = 0xC3;
    let depth = MIN_REORG_DEPTH;
    let frontier = |hash: u8| ChainAnchor {
        height: BlockHeight::from_raw(FRONTIER),
        hash: BlockHash::from_bytes([hash; 32]),
    };
    // The wallet's chain: another block at the frontier's height, the depth
    // and more on top of it.
    let chain = ledger_over(FRONTIER, [OTHER; 32], depth.to_raw() + 5);
    for kind in KINDS {
        let (mut lifecycle, loaded) = drained(kind, depth, chain.clone());
        assert!(!retires(&loaded), "{kind:?}: {loaded:?}");
        let effects = two_ticks(&mut lifecycle, kind, HELD, &chain);
        assert!(!retires(&effects), "{kind:?}: {effects:?}");
        assert_eq!(
            alarm(&effects),
            vec![&Effect::BeyondFinality {
                frontier: frontier(HELD)
            }],
            "{kind:?}: raised once in two ticks"
        );
        let effects = two_ticks(&mut lifecycle, kind, AGAIN, &chain);
        assert!(!retires(&effects), "{kind:?}: {effects:?}");
        assert_eq!(
            alarm(&effects),
            vec![&Effect::BeyondFinality {
                frontier: frontier(AGAIN)
            }],
            "{kind:?}: raised again for another block"
        );
        let effects = two_ticks(&mut lifecycle, kind, OTHER, &chain);
        assert_eq!(
            alarm(&effects),
            vec![&Effect::BeyondFinalityCleared],
            "{kind:?}: cleared once the scan and the chain agree"
        );
        assert!(retires(&effects), "{kind:?}: {effects:?}");
    }
    // A released persona still holding a coin of its own raises nothing
    // over the same chain: the alarm is a refused retirement's.
    let holding = || {
        tick(
            Kind::Released,
            &scan(HELD).own_coin(7, SLOT, 1),
            chain.clone(),
        )
    };
    let (mut lifecycle, loaded) = Lifecycle::load(
        PendingPostBlock::empty(),
        &LoadFacts {
            bonded: BTreeMap::from([(SLOT, persona(3))]),
            stopped: BTreeSet::from([SLOT]),
            released: BTreeSet::from([persona(3)]),
            reorg_depth: depth,
            ..LoadFacts::default()
        },
        holding(),
    )
    .expect("the file loads");
    let effects: Vec<Effect> = (0..2)
        .flat_map(|_| lifecycle.handle(WorldEvent::Tick(Box::new(holding()))))
        .collect();
    assert!(alarm(&loaded).is_empty() && alarm(&effects).is_empty());
    assert!(!retires(&effects), "{effects:?}");
}
