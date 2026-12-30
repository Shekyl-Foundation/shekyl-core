// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The collection walk. Each test names the edit that makes it fail.

use std::collections::BTreeMap;
use std::future::ready;

use shekyl_types::{BlockCount, BlockHeight, PSlot, TxHash};
use shekyl_units::AtomicUnits;

use super::super::super::cadence::ExitDrain;
use super::super::super::error::SendError;
use super::super::super::ledger_spend::ExitHolding;
use super::super::super::pending::{SubmitOutcome, SubmitReceipt};
use super::super::{CollectOutcome, CollectUnstakedError};
use super::{collect_opening, collection_remains, drive, CollectStep};

fn slot(raw: u32) -> PSlot {
    PSlot::from_raw(raw)
}

fn holding(ready: u64, rebuilding: u64, incoming: u64, in_flight: bool) -> ExitHolding {
    ExitHolding {
        ready: AtomicUnits::from_raw(ready),
        rebuilding: AtomicUnits::from_raw(rebuilding),
        incoming: AtomicUnits::from_raw(incoming),
        in_flight,
    }
}

fn holdings(rows: &[(u32, ExitHolding)]) -> BTreeMap<PSlot, ExitHolding> {
    rows.iter()
        .map(|(raw, holding)| (slot(*raw), *holding))
        .collect()
}

fn dust() -> SendError {
    SendError::InsufficientFunds {
        needed: 100,
        available: 1,
    }
}

fn immature() -> SendError {
    SendError::OutputNotYetSpendable {
        eligible_height: BlockHeight::from_raw(10),
        reference_block_height: BlockHeight::from_raw(1),
        wait_blocks: BlockCount::from_raw(9),
    }
}

fn rebuilding(pending_rebuild: u64) -> SendError {
    SendError::SpendUnavailableRebuilding {
        needed: 100,
        spendable_now: 0,
        pending_rebuild,
    }
}

fn not_built(err: SendError) -> ExitDrain {
    ExitDrain::NotBuilt(err)
}

fn fault() -> ExitDrain {
    ExitDrain::NotBuilt(SendError::BuildInvariant {
        reason: "the sweep's recipient amounts overflowed",
    })
}

fn sent(candidates_left: usize) -> ExitDrain {
    ExitDrain::Sent {
        receipt: SubmitReceipt {
            outcome: SubmitOutcome::Accepted {
                hash: TxHash::from_bytes([0x11; 32]),
            },
            verdict_saved: true,
        },
        amount: AtomicUnits::from_raw(50),
        candidates_left,
    }
}

/// Run the walk over prepared drains. A slot the walk asks for and the
/// map does not hold is the test's failure: the step named a slot the
/// scenario did not mean to drain.
async fn decide(
    rows: &BTreeMap<PSlot, ExitHolding>,
    mut answers: BTreeMap<PSlot, ExitDrain>,
) -> Result<CollectOutcome, CollectUnstakedError> {
    drive(rows, |asked| {
        ready(answers.remove(&asked).unwrap_or_else(|| {
            panic!(
                "the walk asked for slot {} and this scenario has no drain for it",
                asked.index()
            )
        }))
    })
    .await
}

fn answers(rows: Vec<(u32, ExitDrain)>) -> BTreeMap<PSlot, ExitDrain> {
    rows.into_iter()
        .map(|(raw, drained)| (slot(raw), drained))
        .collect()
}

/// `collect` drains every slot whose exit keys can spend now, lowest
/// first, before it answers a wait. One slot's immature or in-flight
/// outputs never hold back another slot's spendable ones. With nothing
/// spendable, a drain in flight is named before an output still maturing,
/// and a tree wait is a probe of those slots rather than a drain of a
/// ready one. Red edit: fold a rebuilding slot into the ready list, or
/// answer immature while another slot can spend.
#[test]
fn collect_drains_what_is_spendable_before_it_names_a_wait() {
    let rows = holdings(&[
        (2, holding(0, 0, 1, false)),
        (5, holding(1, 0, 0, false)),
        (3, holding(1, 0, 0, true)),
    ]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::DrainReady(slots) if slots == [slot(3), slot(5)]
    ));

    let rows = holdings(&[(2, holding(0, 0, 1, false)), (3, holding(0, 0, 0, true))]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::Settled(Err(CollectUnstakedError::PassInFlight))
    ));

    let rows = holdings(&[(2, holding(0, 0, 1, false))]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::Settled(Err(CollectUnstakedError::NothingSpendableYet))
    ));

    let rows = holdings(&[(1, holding(0, 1, 0, false)), (4, holding(1, 0, 0, false))]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::DrainReady(slots) if slots == [slot(4)]
    ));

    let rows = holdings(&[(1, holding(0, 1, 0, false))]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::ProbeRebuild(slots) if slots == [slot(1)]
    ));
}

/// A collection whose every spendable slot is dust answers the wait it is
/// still under before the dust. Red edit: answer dust while slot 2's
/// payout is still maturing, or while a drain is in flight.
#[tokio::test]
async fn a_dust_slot_does_not_hide_a_payout_still_maturing() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, holding(0, 0, 1, false))]);
    let err = decide(&rows, answers(vec![(1, not_built(dust()))]))
        .await
        .expect_err("the maturing payout is the answer");
    assert!(
        matches!(err, CollectUnstakedError::NothingSpendableYet),
        "{err:?}"
    );

    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, holding(0, 0, 1, true))]);
    let err = decide(&rows, answers(vec![(1, not_built(dust()))]))
        .await
        .expect_err("the in-flight drain is the answer");
    assert!(matches!(err, CollectUnstakedError::PassInFlight), "{err:?}");

    let rows = holdings(&[(1, holding(1, 0, 0, false))]);
    let err = decide(&rows, answers(vec![(1, not_built(dust()))]))
        .await
        .expect_err("dust alone is the answer");
    assert!(
        matches!(err, CollectUnstakedError::DustRemainder),
        "{err:?}"
    );
}

/// A holdings wait outranks a build refusal of a different class. The
/// ready slot's tree refusal is kept only when no holdings wait is
/// stronger. Red edit: return the rebuild error while another slot's
/// output is still maturing.
#[tokio::test]
async fn a_holdings_wait_outranks_the_build_refusal() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, holding(0, 0, 1, false))]);
    let err = decide(&rows, answers(vec![(1, not_built(rebuilding(40)))]))
        .await
        .expect_err("the maturing output is the answer");
    assert!(
        matches!(err, CollectUnstakedError::NothingSpendableYet),
        "{err:?}"
    );
}

/// When the holdings name no wait, the build's own refusal is the answer,
/// and a tree refusal outranks a maturity wait, which outranks dust. The
/// same class keeps the lower slot. Red edit: keep the later refusal, or
/// rank dust above the tree.
#[tokio::test]
async fn the_build_refusal_keeps_the_stronger_class_and_the_lower_slot() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, holding(1, 0, 0, false))]);

    let err = decide(
        &rows,
        answers(vec![
            (1, not_built(immature())),
            (2, not_built(rebuilding(20))),
        ]),
    )
    .await
    .expect_err("the tree refusal is the answer");
    assert!(
        matches!(
            err,
            CollectUnstakedError::Send(SendError::SpendUnavailableRebuilding {
                pending_rebuild: 20,
                ..
            })
        ),
        "{err:?}"
    );

    let err = decide(
        &rows,
        answers(vec![
            (1, not_built(rebuilding(10))),
            (2, not_built(rebuilding(20))),
        ]),
    )
    .await
    .expect_err("the lower slot's tree refusal is kept");
    assert!(
        matches!(
            err,
            CollectUnstakedError::Send(SendError::SpendUnavailableRebuilding {
                pending_rebuild: 10,
                ..
            })
        ),
        "{err:?}"
    );

    let err = decide(
        &rows,
        answers(vec![(1, not_built(dust())), (2, not_built(immature()))]),
    )
    .await
    .expect_err("maturity outranks dust");
    assert!(
        matches!(err, CollectUnstakedError::NothingSpendableYet),
        "{err:?}"
    );
}

/// A low slot's not-now refusal does not answer the collection while a
/// later slot can send. A real fault stops the walk before that later
/// slot. Red edit: return on the first not-now refusal, or keep walking
/// after a fault.
#[tokio::test]
async fn a_slot_that_cannot_be_swept_now_does_not_hide_a_later_ready_slot() {
    let rows = holdings(&[(1, holding(1, 0, 1, false)), (2, holding(1, 0, 0, false))]);
    let outcome = decide(
        &rows,
        answers(vec![(1, not_built(immature())), (2, sent(0))]),
    )
    .await
    .expect("slot 2 sends");
    let CollectOutcome::Swept(pass) = outcome else {
        panic!("a sent drain is swept, got {outcome:?}");
    };
    assert!(
        pass.another_pool_remains,
        "slot 1 still holds a maturing output"
    );

    let later = decide(
        &rows,
        answers(vec![(1, not_built(rebuilding(7))), (2, sent(0))]),
    )
    .await;
    assert!(matches!(later, Ok(CollectOutcome::Swept(_))));

    let faulted = decide(&rows, answers(vec![(1, fault()), (2, sent(0))]))
        .await
        .expect_err("a fault stops the walk");
    assert!(matches!(
        faulted,
        CollectUnstakedError::Send(SendError::BuildInvariant { .. })
    ));
}

/// A tree wait probes every such slot, lowest first. One slot's refusal
/// does not hide a later slot whose build can send, and it does not hide
/// a stronger refusal. Red edit: probe only the lowest slot.
#[tokio::test]
async fn a_rebuilding_slot_does_not_hide_a_later_one() {
    let rows = holdings(&[(1, holding(0, 1, 0, false)), (2, holding(0, 1, 0, false))]);
    let outcome = decide(&rows, answers(vec![(1, not_built(dust())), (2, sent(0))]))
        .await
        .expect("slot 2 sends once the tree has caught up");
    assert!(matches!(outcome, CollectOutcome::Swept(_)), "{outcome:?}");

    let err = decide(
        &rows,
        answers(vec![(1, not_built(dust())), (2, not_built(rebuilding(8)))]),
    )
    .await
    .expect_err("the tree refusal outranks the dust");
    assert!(
        matches!(
            err,
            CollectUnstakedError::Send(SendError::SpendUnavailableRebuilding {
                pending_rebuild: 8,
                ..
            })
        ),
        "{err:?}"
    );
}

/// A ready slot that already returned the tree's refusal is the answer
/// when that is the holdings wait. The rebuilding slot is not probed.
/// Red edit: ask the rebuilding slot anyway.
#[tokio::test]
async fn a_tree_refusal_from_a_ready_slot_is_not_probed_again() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (4, holding(0, 1, 0, false))]);
    let err = decide(&rows, answers(vec![(1, not_built(rebuilding(3)))]))
        .await
        .expect_err("the ready slot's tree refusal is the answer");
    assert!(
        matches!(
            err,
            CollectUnstakedError::Send(SendError::SpendUnavailableRebuilding {
                pending_rebuild: 3,
                ..
            })
        ),
        "{err:?}"
    );
}

/// Ready slots that are only dust do not hide a rebuilding slot the probe
/// can send. Red edit: answer dust and never ask the rebuilding slot.
#[tokio::test]
async fn dust_on_a_ready_slot_does_not_hide_a_rebuilding_slot() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (4, holding(0, 1, 0, false))]);
    let outcome = decide(&rows, answers(vec![(1, not_built(dust())), (4, sent(0))]))
        .await
        .expect("the rebuilding slot sends");
    assert!(matches!(outcome, CollectOutcome::Swept(_)), "{outcome:?}");
}

/// A wallet whose exit keys were never paid has no exit to collect; one
/// whose paid outputs are all spent has collected everything. Red edit:
/// answer `NothingLeft` for an empty map.
#[test]
fn collect_tells_a_finished_collection_from_no_exit() {
    assert!(matches!(
        collect_opening(&BTreeMap::new()),
        CollectStep::Settled(Err(CollectUnstakedError::NoExitToCollect))
    ));
    let rows = holdings(&[(1, ExitHolding::default()), (4, ExitHolding::default())]);
    assert!(matches!(
        collect_opening(&rows),
        CollectStep::Settled(Ok(CollectOutcome::NothingLeft))
    ));
}

/// Draining one slot must not read as the whole collection finished while
/// another slot's exit keys still hold anything unspent. Red edit: count
/// only spendable outputs.
#[test]
fn draining_one_slot_does_not_forge_a_finished_collection() {
    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, holding(0, 0, 1, false))]);
    assert!(collection_remains(&rows, slot(1), 0));
    assert!(collection_remains(&rows, slot(2), 0));

    let rows = holdings(&[(1, holding(1, 0, 0, false)), (2, ExitHolding::default())]);
    assert!(
        !collection_remains(&rows, slot(1), 0),
        "slot 2 is fully spent: the collection completes with slot 1"
    );
}

/// The drained slot's own outputs that the sweep could not take keep the
/// collection open. Its ready outputs do not, once the sweep took them.
/// Red edit: skip the drained slot, or ignore `candidates_left`.
#[test]
fn the_drained_slot_keeps_the_collection_open_for_what_it_could_not_take() {
    let rows = holdings(&[(1, holding(1, 0, 1, false))]);
    assert!(collection_remains(&rows, slot(1), 0));
    let rows = holdings(&[(1, holding(1, 0, 0, true))]);
    assert!(collection_remains(&rows, slot(1), 0));
    let rows = holdings(&[(1, holding(1, 1, 0, false))]);
    assert!(
        collection_remains(&rows, slot(1), 0),
        "an output the tree has not served stays"
    );
    let rows = holdings(&[(1, holding(1, 0, 0, false))]);
    assert!(
        !collection_remains(&rows, slot(1), 0),
        "the sweep took every candidate: nothing stays"
    );
    assert!(
        collection_remains(&rows, slot(1), 1),
        "a candidate the input limit left keeps the collection open"
    );
}
