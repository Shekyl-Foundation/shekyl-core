// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The orders between the pending-tx engine and the ledger owner
//! (`OW-R5` package 1): a wipe between a build's read and its reservation
//! refuses the reservation, a dropped submit with the owner gone keeps its
//! reservation, and a submit dropped while its verdict saves still hands
//! the send over.
//!
//! A child of `transfer_pending_tx_tests.rs`, whose fixtures it uses. A
//! store here runs on the owner's thread, so it never asks the owner
//! anything: that would wait on itself.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::*;
use crate::engine::fee_policy::ValidatedFeeEstimates;
use crate::engine::ledger_owner::{LedgerStore, NoSaveStore, SealedLedger};
use crate::engine::local_ledger::LedgerState;

/// A wipe that started and ended after the build read the owner's outputs
/// refuses the reservation, though no wipe is under way when the build
/// reserves: the outputs it read were wiped. The wipe's mark is taken and
/// dropped before the reservation, so the epoch alone does the refusing.
/// Red edit: drop the epoch comparison from `build_select_sync`.
#[tokio::test]
async fn a_wipe_that_came_and_went_since_the_read_refuses_the_reservation() {
    let (pending, ledger, _tree_dir) = funded_pending_tx().await;
    let gate = TreeSpendGate::Unenforced;
    let fees = ValidatedFeeEstimates::try_new(test_fee_estimates()).expect("well-formed");
    let tip = ledger
        .synced_height()
        .await
        .expect("the owner runs")
        .expect("the fixture is synced");
    let horizon = shekyl_engine_state::SpendHorizon::at_tip(tip);

    let read_at = pending.wait_out_wipe().await.expect("no wipe is under way");
    let view = ledger
        .spend_view(horizon, gate.clone())
        .await
        .expect("the owner runs");
    drop(pending.wipe_mark().expect("no reservation blocks the wipe"));

    let refused = pending.build_select_sync(
        &standard_request(7_000),
        fees,
        &gate,
        &view,
        horizon,
        None,
        None,
        read_at,
    );
    assert!(
        matches!(refused, Err(SendError::NotSynced)),
        "the read is stale: {:?}",
        refused.as_ref().err()
    );

    // The same read at the epoch it now is passes the check: the refusal
    // above is the epoch's, not the fixture's.
    let now = pending.wait_out_wipe().await.expect("no wipe is under way");
    assert_ne!(now, read_at, "the wipe moved the epoch");
    let selected = pending.build_select_sync(
        &standard_request(7_000),
        fees,
        &gate,
        &view,
        horizon,
        None,
        None,
        now,
    );
    assert!(
        !matches!(selected, Err(SendError::NotSynced)),
        "a read at the current epoch is not stale"
    );
}

/// A submit dropped at the round trip after the wallet closed keeps its
/// reservation: the owner cannot lock the send, so the inputs are not let
/// go, and the next open locks the row from the journal. Red edit: hand
/// the reservation over whether or not the owner locked the send.
#[tokio::test]
async fn a_submit_dropped_after_the_owner_stopped_keeps_its_reservation() {
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree(&[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = LocalPendingTx::new(
        Arc::new(LocalSigner::new(test_signer_handle())),
        WalletGreedyOutputSelector,
        DaemonFeeEstimator,
        test_fee_snapshot_source(),
        Arc::new(NeverAnswers),
        (*ledger).clone(),
        &ledger.snapshot_now(),
        Some(tree),
        Arc::new(TracingDiagnosticSink),
        ReservationTTLConfig::default(),
        Network::Mainnet,
    );
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");

    let mut submit = Box::pin(pending.submit(built.id, built.content_gen));
    let parked = tokio::time::timeout(Duration::from_millis(500), submit.as_mut()).await;
    assert!(parked.is_err(), "the submitter never answers");

    ledger.shutdown().await;
    drop(submit);
    // The guard's task asks a stopped owner, which refuses at once.
    ledger.settle_detached().await;
    assert_eq!(
        pending.outstanding(),
        1,
        "the reservation still holds the inputs"
    );
}

/// The owner's store for the test below: once armed, it holds the second
/// whole save (the first is the dispatch's, the second the verdict's)
/// until the test lets it go. Seals pass through.
struct HoldsTheVerdictSave {
    armed: Arc<AtomicBool>,
    saves: AtomicUsize,
    entered: std::sync::mpsc::SyncSender<()>,
    release: std::sync::Mutex<std::sync::mpsc::Receiver<()>>,
}

impl crate::engine::dispatch_durability::LedgerCommit for HoldsTheVerdictSave {
    fn commit(
        &self,
        _: &shekyl_engine_state::WalletLedger,
    ) -> Result<shekyl_engine_file::Durability, crate::engine::error::PersistenceError> {
        if self.armed.load(Ordering::SeqCst) && self.saves.fetch_add(1, Ordering::SeqCst) == 1 {
            self.entered.send(()).expect("the test waits for the save");
            self.release
                .lock()
                .expect("release lock")
                .recv()
                .expect("the test lets the save go");
        }
        Ok(shekyl_engine_file::Durability::Confirmed)
    }
}

impl LedgerStore for HoldsTheVerdictSave {
    fn seal(
        &self,
        ledger: &shekyl_engine_state::WalletLedger,
    ) -> Result<SealedLedger, crate::engine::error::PersistenceError> {
        LedgerStore::seal(&NoSaveStore, ledger)
    }
}

/// A submit dropped while the owner saves its verdict still hands the send
/// over: the guard stays armed until the owner has answered, so its task
/// locks the send and lets the reservation go. Red edit: disarm the guard
/// before the verdict's question, and the reservation stays in flight for
/// the rest of the session.
#[tokio::test]
async fn a_submit_dropped_while_its_verdict_saves_still_hands_the_send_over() {
    let armed = Arc::new(AtomicBool::new(false));
    let (entered_tx, entered) = std::sync::mpsc::sync_channel(1);
    let (release, release_rx) = std::sync::mpsc::sync_channel(1);
    let owner = LedgerHandle::spawn(
        LedgerState::empty_for_test(),
        Box::new(HoldsTheVerdictSave {
            armed: Arc::clone(&armed),
            saves: AtomicUsize::new(0),
            entered: entered_tx,
            release: std::sync::Mutex::new(release_rx),
        }),
    );
    let (ledger, _tree_dir, tree) =
        funded_ledger_and_tree_on(owner, &[(1, 50_000), (2, 30_000)], 1, 20).await;
    let pending = test_pending_tx_with_tree(Arc::clone(&ledger), tree);
    let built = pending
        .build(standard_request(7_000))
        .await
        .expect("build ok");
    let txid = canonical_tx_id(&built.tx_bytes);

    armed.store(true, Ordering::SeqCst);
    let mut submit = Box::pin(pending.submit(built.id, built.content_gen));
    let mut held = false;
    for _ in 0..500 {
        if entered.try_recv().is_ok() {
            held = true;
            break;
        }
        let waiting = tokio::time::timeout(Duration::from_millis(10), submit.as_mut()).await;
        assert!(waiting.is_err(), "the submit waits on its verdict's save");
    }
    assert!(held, "the verdict's save began");

    drop(submit);
    release.send(()).expect("the store waits");
    eventually(
        || pending.outstanding() == 0,
        "the dropped submit's reservation is handed over",
    )
    .await;

    let copy = ledger.state_copy();
    let row = copy
        .ledger
        .send_journal
        .rows
        .get(&txid.to_bytes())
        .expect("the dispatch row");
    let locks = copy.ledger.send_journal.spend_locks();
    for input in &row.inputs {
        assert!(
            locks.contains(shekyl_types::GlobalOutputIndex::from_raw(input.gindex)),
            "the journal holds the inputs the reservation let go"
        );
    }
}
