// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A dispatched send ends at its end date, on the real host.
//!
//! The helpers and the tests that hang off an unanswered send. Split out
//! of `transfer_pending_tx_tests.rs`. The parent keeps the shared fixtures;
//! this module is its child. `merge_blocks_to` and `the_ruled_end` stay
//! visible to the round-trip test, which parks a submit across the end.

use super::*;

/// Merge blocks through `to` as a refresh does: the production merge body
/// ([`apply_scan_result_to_state`](crate::engine::merge::apply_scan_result_to_state)),
/// then the ledger's post-passes under the session's send end rule
/// (`LedgerState::reconcile_after_scan_merge`, the end step included).
/// `spends` are the key images the scan saw, each in its block.
pub(super) fn merge_blocks_to(
    ledger: &LedgerHandle,
    to: u64,
    spends: Vec<crate::scan::KeyImageObserved>,
) {
    use shekyl_types::BlockHeight;

    ledger.with_state(move |state| {
        let from = state
            .ledger
            .ledger
            .next_scan_height()
            .expect("a test ledger's tip is below the last height")
            .to_raw();
        let parent = from
            .checked_sub(1)
            .and_then(|parent| {
                state
                    .ledger
                    .ledger
                    .block_hash_at(BlockHeight::from_raw(parent))
            })
            .copied();
        let mut result = crate::scan::ScanResult::empty_at(BlockHeight::from_raw(from), parent);
        result.processed_height_range = BlockHeight::from_raw(from)..BlockHeight::from_raw(to + 1);
        result.block_hashes = (from..=to)
            .map(|h| {
                (
                    BlockHeight::from_raw(h),
                    BlockHash::from_bytes([u8::try_from(h & 0xFF).unwrap(); 32]),
                )
            })
            .collect();
        result.spent_key_images = spends;
        crate::engine::merge::apply_scan_result_to_state(
            &mut state.ledger.ledger,
            &mut state.indexes,
            result,
            Vec::new(),
        )
        .expect("the blocks merge");
        state.reconcile_after_scan_merge(None);
    });
}

/// A send whose submit got no answer: built over the funded host, dispatched,
/// and its answer lost, so it is held from its dispatch height with no
/// daemon verdict. Returns its txid and journal row.
async fn an_unanswered_send() -> (
    TestPendingTx,
    Arc<LedgerHandle>,
    TempDir,
    shekyl_types::TxHash,
    shekyl_engine_state::SendRecord,
) {
    let (pending, ledger, tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);
    pending.queue_submit_daemon_outcome(Err(SubmitterError::Ambiguous {
        kind: AmbiguousErrorKind::DaemonUnavailable,
    }));
    pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("the answer was lost");
    let row = ledger
        .state_copy()
        .ledger
        .send_journal
        .rows
        .get(&txid.to_bytes())
        .expect("the dispatch row")
        .clone();
    assert!(row.is_in_flight(), "held from its dispatch height");
    assert_eq!(
        row.dispatched_at_height.to_raw() - row.reference_height.to_raw(),
        shekyl_curve_tree::REF_ANCHOR_AGE.to_raw(),
        "the row records its bytes' reference, anchored at age 6 below the tip it left at"
    );
    (pending, ledger, tree_dir, txid, row)
}

/// The height at which `row`'s send ends under the host's session rule.
fn ends_at(ledger: &LedgerHandle, row: &shekyl_engine_state::SendRecord) -> u64 {
    ledger
        .state_copy()
        .send_end
        .ends_at(row.reference_height)
        .to_raw()
}

/// The height the ruling names for `row`'s end under the default session,
/// computed from the constants rather than read from `SendEndRule`, so an
/// edit to the rule cannot move the expectation with it.
pub(super) fn the_ruled_end(row: &shekyl_engine_state::SendRecord) -> u64 {
    row.reference_height.to_raw()
        + shekyl_curve_tree::REFERENCE_BLOCK_MAX_AGE.to_raw()
        + shekyl_engine_state::WalletSafetyConstants::DEFAULTS
            .max_reorg_depth
            .to_raw()
}

/// Whether `txid`'s send is in flight, and whether any input is locked.
pub(super) fn held_and_locked(ledger: &LedgerHandle, txid: &shekyl_types::TxHash) -> (bool, bool) {
    let guard = ledger.state_copy();
    let row = guard
        .ledger
        .send_journal
        .rows
        .get(&txid.to_bytes())
        .expect("the row stays");
    (
        row.is_in_flight(),
        !guard.ledger.send_journal.spend_locks().is_empty(),
    )
}

/// A daemon's stale refusal ends nothing (Rick, 2026-12-07). A send
/// dispatched at reference age 6, refused stale 51 blocks later (past the
/// proof's dispatched life, well before its end date), keeps its inputs:
/// the refusal only stops the watchdog's resubmits and raises the alarm.
/// Red edit: classify `StaleRoot` as a terminal kernel outcome, and the
/// inputs are freed at block 51.
#[tokio::test]
async fn a_send_refused_stale_51_blocks_after_dispatch_keeps_its_inputs() {
    use crate::engine::submit_lifecycle::{SubmitLifecycleDriver, WatchdogHost};
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::traits::TxSubmitOutcome;

    let (pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    merge_blocks_to(&ledger, row.dispatched_at_height.to_raw() + 51, Vec::new());
    let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
    daemon.queue_submit_verdict(TxSubmitOutcome::Rejected {
        cause: shekyl_rpc_client::Rejection::StaleRoot,
    });
    let mut driver = SubmitLifecycleDriver::new();
    driver.tick(&pending, &daemon).await;

    assert_eq!(
        daemon.submit_calls(),
        1,
        "the watchdog re-offered the bytes"
    );
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (true, true),
        "the stale refusal ended nothing: the send is held and its inputs locked"
    );
    assert!(
        WatchdogHost::resubmits_stopped(&pending, &txid),
        "the refusal stopped the resubmits"
    );

    merge_blocks_to(&ledger, row.dispatched_at_height.to_raw() + 52, Vec::new());
    driver.tick(&pending, &daemon).await;
    assert_eq!(
        daemon.submit_calls(),
        1,
        "the stale bytes are not offered again"
    );
}

/// The same send ends when its end date is final on the wallet's own chain,
/// `end_date(reference_height, max_age) + max_reorg_depth`, and not one block
/// earlier; the stale refusal before it changes nothing about when. Red
/// edits: drop the reorg depth from `SendEndRule::ends_at`, or key the end
/// on the dispatch height, and the send ends a block early or late.
#[tokio::test]
async fn a_send_refused_stale_ends_at_its_end_date_plus_the_reorg_depth() {
    use crate::engine::submit_lifecycle::SubmitLifecycleDriver;
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::traits::TxSubmitOutcome;

    let (pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    let end = ends_at(&ledger, &row);
    assert_eq!(
        end,
        the_ruled_end(&row),
        "the end is the reference's end date, final under the session's reorg depth"
    );
    merge_blocks_to(&ledger, row.dispatched_at_height.to_raw() + 51, Vec::new());
    let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
    daemon.queue_submit_verdict(TxSubmitOutcome::Rejected {
        cause: shekyl_rpc_client::Rejection::StaleRoot,
    });
    SubmitLifecycleDriver::new().tick(&pending, &daemon).await;

    merge_blocks_to(&ledger, end - 1, Vec::new());
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (true, true),
        "one block before the end, the send is held"
    );
    merge_blocks_to(&ledger, end, Vec::new());
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (false, false),
        "at the end, the send has ended and its inputs are free"
    );
    assert_eq!(
        ledger.state_copy().ledger.send_journal.rows[&txid.to_bytes()].state,
        shekyl_engine_state::SendState::PresumedDead
    );
}

/// A send no daemon ever answered ends at the same height,
/// `end_date(reference_height, max_age) + max_reorg_depth`: the end is read
/// from the wallet's own chain and records, never from a verdict. The height
/// is computed from the constants, not read from the rule. Red edits: drop
/// the end step from the merge's post-pass, so only a refusal could end a
/// send, and this one is held for good; drop the reorg depth from
/// `SendEndRule::ends_at`, or key the end on the dispatch height, and it
/// ends early or late.
#[tokio::test]
async fn a_send_no_daemon_answered_ends_at_the_same_height() {
    let (pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    let end = the_ruled_end(&row);

    merge_blocks_to(&ledger, end - 1, Vec::new());
    assert_eq!(held_and_locked(&ledger, &txid), (true, true));
    merge_blocks_to(&ledger, end, Vec::new());
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (false, false),
        "no verdict was needed: the send ended at its end date"
    );
    assert_eq!(
        crate::engine::submit_lifecycle::WatchdogHost::unheld_send(&pending, &txid)
            .await
            .expect("the ledger owner runs"),
        crate::engine::held_sends::UnheldSend::Released,
        "a resend of the ended send reads the record: the funds are free"
    );
}

/// A send whose coins left the wallet's view (a rescan that replays from
/// above their blocks) is no longer watched, and nothing says it ended: the
/// wallet could not have seen it confirm. While the replay is below the
/// dispatch height the send stays held. Past it the journal row is
/// `OutOfView`, nothing is held for it, and a resend is told to ask the
/// recipient. Passing the end date changes none of that, since the end date
/// is evidence only for a send the scan could have seen spent. Red edits:
/// drop the height guard from the out-of-view leg, and the replaying wallet
/// stops watching at once; route the out-of-view
/// leg of the reconciler to `mark_presumed_dead`, and the row reads as
/// released with "build a new payment"; run the end step before the
/// journal's step 3, and a send past its end date reads as ended.
#[tokio::test]
async fn a_send_whose_coins_left_view_is_unwatched_not_ended() {
    use crate::engine::held_sends::UnheldSend;
    use crate::engine::submit_lifecycle::WatchdogHost;
    use shekyl_engine_state::{SendState, WatchOrigin};

    let state_of = |ledger: &LedgerHandle, txid: &shekyl_types::TxHash| {
        ledger.state_copy().ledger.send_journal.rows[&txid.to_bytes()].state
    };
    let (pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    assert_eq!(held_and_locked(&ledger, &txid), (true, true));

    // What a rescan does to the ledger, by the function it does it with.
    // The replay below carries no output of ours: it starts above them.
    ledger.with_state(|state| {
        crate::engine::rescan::reset_scan_derived_state(&mut state.ledger, &mut state.indexes);
    });
    let dispatched = row.dispatched_at_height.to_raw();
    merge_blocks_to(&ledger, dispatched - 1, Vec::new());
    assert_eq!(state_of(&ledger, &txid), SendState::Dispatched);
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (true, true),
        "a ledger still replaying is not one that cannot see the coins"
    );

    merge_blocks_to(&ledger, dispatched, Vec::new());
    assert_eq!(
        state_of(&ledger, &txid),
        SendState::OutOfView {
            origin: WatchOrigin::Dispatched
        }
    );
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (false, false),
        "nothing is held for coins the wallet cannot see"
    );
    assert_eq!(
        WatchdogHost::unheld_send(&pending, &txid)
            .await
            .expect("the ledger owner runs"),
        UnheldSend::OutOfView,
        "a resend is told to ask the recipient, not to pay again"
    );

    merge_blocks_to(&ledger, the_ruled_end(&row) + 1, Vec::new());
    assert_eq!(
        state_of(&ledger, &txid),
        SendState::OutOfView {
            origin: WatchOrigin::Dispatched
        },
        "the end date is not evidence about a send the scan could not see"
    );
    assert_eq!(
        WatchdogHost::unheld_send(&pending, &txid)
            .await
            .expect("the ledger owner runs"),
        UnheldSend::OutOfView
    );
}

/// A send whose key image lands before its end date is spent, not ended,
/// even when the scan that sees the spend also passes the end (a wallet
/// catching up in one batch). The scan is read first: the confirm edge
/// moves the row to `Confirmed` with its baseline, which a reorg below the
/// spend re-locks from. Red edit: run the end step before the journal's
/// confirm edge, and the row confirms with its baseline gone.
#[tokio::test]
async fn a_send_whose_key_image_lands_before_its_end_date_is_spent_not_ended() {
    let (_pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    let end = ends_at(&ledger, &row);
    let spent_at = row.dispatched_at_height.to_raw() + 10;
    let spends: Vec<_> = {
        let guard = ledger.state_copy();
        row.inputs
            .iter()
            .map(|input| {
                let td = guard
                    .ledger
                    .ledger
                    .transfers()
                    .iter()
                    .find(|td| td.global_output_index.to_raw() == input.gindex)
                    .expect("the input is in the ledger");
                crate::scan::KeyImageObserved {
                    block_height: shekyl_types::BlockHeight::from_raw(spent_at),
                    key_image: td.key_image.expect("the input has its key image"),
                    containing_tx_hash: txid,
                }
            })
            .collect()
    };

    merge_blocks_to(&ledger, end, spends);

    let guard = ledger.state_copy();
    let row = &guard.ledger.send_journal.rows[&txid.to_bytes()];
    assert_eq!(
        row.state,
        shekyl_engine_state::SendState::Confirmed {
            height: shekyl_types::BlockHeight::from_raw(spent_at)
        },
        "spent, not ended"
    );
    assert!(
        row.lock_baseline.is_some(),
        "a confirmed send keeps the baseline a reorg below its block re-locks from"
    );
}

/// A session that raised its reorg depth ends sends that much later: the end
/// is final under the session's depth, not the default. Red edit: have the
/// merge's post-pass read `WalletSafetyConstants::DEFAULTS` instead of the
/// session's rule, and the send ends at the default depth.
#[tokio::test]
async fn a_raised_reorg_depth_ends_a_send_later() {
    let (_pending, ledger, _tree_dir, txid, row) = an_unanswered_send().await;
    let default_end = ends_at(&ledger, &row);
    let raised = shekyl_types::BlockCount::from_raw(
        shekyl_engine_state::WalletSafetyConstants::DEFAULTS
            .max_reorg_depth
            .to_raw()
            + 10,
    );
    ledger.with_state(move |state| {
        state.send_end = crate::engine::pscan::end_date::send_end_rule(raised);
    });
    let raised_end = ends_at(&ledger, &row);
    assert_eq!(raised_end, default_end + 10);

    merge_blocks_to(&ledger, default_end, Vec::new());
    assert_eq!(
        held_and_locked(&ledger, &txid),
        (true, true),
        "the default depth's end is not this session's"
    );
    merge_blocks_to(&ledger, raised_end - 1, Vec::new());
    assert_eq!(held_and_locked(&ledger, &txid), (true, true));
    merge_blocks_to(&ledger, raised_end, Vec::new());
    assert_eq!(held_and_locked(&ledger, &txid), (false, false));
}

/// A send the node had no room to queue (`bound.queued`) keeps its coins and
/// is offered again with the same bytes, with no alarm, until the node judges
/// it. The refusal arrives as the node writes it, through the wallet's own
/// daemon client. Red edit: drop the client's `BOUND_QUEUED` arm, and the
/// refusal reads as a node that did not answer.
#[tokio::test]
async fn a_send_the_node_had_no_room_for_is_held_and_offered_again() {
    use crate::engine::submit_lifecycle::{SubmitLifecycleDriver, WatchdogHost};
    use crate::engine::test_support::{TestDaemon, DEFAULT_TEST_SEED};
    use crate::engine::traits::{DaemonEngine, TxSubmitOutcome};
    use crate::engine::transaction_submitter::DaemonTransactionSubmitter;
    use shekyl_rpc_transport::fake_owner::{self, FakeOwner};

    let (pending, ledger, _tree_dir) = funded_pending_tx().await;
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);

    let refusal = shekyl_rpc_types::errors::Diagnostic::new(
        shekyl_rpc_types::wire::tx::codes::BOUND_QUEUED,
        "this client already has as much waiting as the node queues for one",
    );
    let body = serde_json::json!({
        "jsonrpc": "2.0",
        "id": "0",
        "error": {
            "code": shekyl_rpc_types::errors::ErrorClass::OverResourceBound.code(),
            "message": refusal.message,
            "data": refusal,
        },
    })
    .to_string();
    let node = FakeOwner::serve(shekyl_network::Network::Regtest, move |_| {
        fake_owner::ok_json(body.as_bytes())
    });
    let client = crate::engine::daemon::DaemonClient::new(node.transport());
    assert_eq!(
        client
            .submit_transaction(built.tx_bytes.clone())
            .await
            .expect("the refusal says what became of the bytes"),
        TxSubmitOutcome::NotTaken { hash: txid }
    );
    let refused = DaemonTransactionSubmitter::new(Arc::new(client))
        .submit(DurableTxBytes::for_test(built.tx_bytes.clone()))
        .await;

    pending.queue_submit_daemon_outcome(refused);
    let error = pending
        .submit(built.id, built.content_gen)
        .await
        .expect_err("the node did not take it");
    assert!(
        matches!(
            error,
            SubmitError::DaemonAmbiguous {
                kind: AmbiguousErrorKind::NotTaken,
                ..
            }
        ),
        "{error:?}"
    );
    assert_eq!(held_and_locked(&ledger, &txid), (true, true));

    let daemon = TestDaemon::with_seed(DEFAULT_TEST_SEED);
    daemon.queue_submit_verdict(TxSubmitOutcome::NotTaken { hash: txid });
    let mut driver = SubmitLifecycleDriver::new();
    for offered in 1..=2 {
        driver.tick(&pending, &daemon).await;
        assert_eq!(daemon.submit_calls(), offered, "offered on every tick");
        assert_eq!(held_and_locked(&ledger, &txid), (true, true));
        assert!(!WatchdogHost::resubmits_stopped(&pending, &txid));
    }
}
