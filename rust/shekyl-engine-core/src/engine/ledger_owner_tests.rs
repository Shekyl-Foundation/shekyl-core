// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The ledger owner's own contracts (`engine/ledger_owner.rs`): a merge
//! seals whatever it found (`OW-R6`), the inbox holds what its doc says and
//! a sender past it waits (`OW-R4`), a stopped owner lets its store go and
//! answers [`LedgerStopped`], and a change whose save fails is undone in
//! the same step.
//!
//! Wired as a `#[path]` child of `ledger_owner`, so `use super::*` reaches
//! the owner. A store here runs on the owner's thread,
//! so it never asks the owner anything: that would wait on itself.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use shekyl_types::TxHash;

use super::super::local_ledger_ops::SetTxNoteError;
use super::super::merge::DetectionResidue;
use super::messages::SyncedHeight;
use super::*;
use crate::scan::ScanResult;

/// What a [`CountingStore`] saw, shared with the test that reads it.
#[derive(Clone, Default)]
struct Counts {
    seals: Arc<AtomicUsize>,
    commits: Arc<AtomicUsize>,
    dropped: Arc<AtomicBool>,
}

/// A store that counts its seals and whole saves, writes nothing, and
/// marks when it is dropped. `fail` makes every whole save fail before
/// anything is written.
struct CountingStore {
    counts: Counts,
    fail: bool,
}

impl CountingStore {
    fn boxed(counts: &Counts, fail: bool) -> Box<dyn LedgerStore> {
        Box::new(Self {
            counts: counts.clone(),
            fail,
        })
    }
}

impl LedgerCommit for CountingStore {
    fn commit(&self, _: &WalletLedger) -> Result<shekyl_engine_file::Durability, PersistenceError> {
        self.counts.commits.fetch_add(1, Ordering::SeqCst);
        if self.fail {
            return Err(PersistenceError::WalletFile(
                shekyl_engine_file::WalletFileError::Io(std::io::Error::other(
                    "test: the save is refused",
                )),
            ));
        }
        Ok(shekyl_engine_file::Durability::Confirmed)
    }
}

impl LedgerStore for CountingStore {
    fn seal(&self, _: &WalletLedger) -> Result<SealedLedger, PersistenceError> {
        self.counts.seals.fetch_add(1, Ordering::SeqCst);
        Ok(SealedLedger(None))
    }
}

impl Drop for CountingStore {
    fn drop(&mut self) {
        self.counts.dropped.store(true, Ordering::SeqCst);
    }
}

/// A merge that found nothing seals the ledger all the same (`OW-R6`): the
/// file's write times then carry nothing of what the wallet found. The
/// seal is the whole of the owner's part; the write is the caller's.
/// Red edit: return before the seal when the result holds no block.
#[tokio::test]
async fn an_empty_merge_seals_once() {
    let counts = Counts::default();
    let owner = LedgerHandle::spawn(
        LedgerState::empty_for_test(),
        CountingStore::boxed(&counts, false),
    );
    let sealed = owner
        .merge(
            ScanResult::empty_at(BlockHeight::ZERO, None),
            DetectionResidue::new(),
            Vec::new(),
        )
        .await
        .expect("the owner runs")
        .expect("an empty result merges");
    assert!(sealed.is_ok(), "the seal is made: {sealed:?}");
    assert_eq!(counts.seals.load(Ordering::SeqCst), 1, "one seal");
    assert_eq!(
        counts.commits.load(Ordering::SeqCst),
        0,
        "a merge seals and hands the write off; it makes no whole save"
    );
}

/// The inbox holds 64 messages, the number the module's doc states
/// (`OW-R4`). While the owner is busy, 64 more fit; the next finds it full,
/// and a sender that waits for room gets in once the owner moves on,
/// rather than being refused. Red edit: spawn the owner with another
/// mailbox size.
#[tokio::test]
async fn the_inbox_holds_sixty_four_and_the_next_sender_waits() {
    let owner = LedgerHandle::empty_for_test();

    // Hold the owner in one step until the test lets it go.
    let (busy, held) = std::sync::mpsc::sync_channel::<()>(0);
    let (release, released) = std::sync::mpsc::sync_channel::<()>(0);
    let holder = {
        let owner = owner.clone();
        tokio::spawn(async move {
            owner
                .ask(WithState(move |_: &mut LedgerState| {
                    busy.send(()).expect("the test waits for the owner");
                    released.recv().expect("the test lets the owner go");
                }))
                .await
        })
    };
    tokio::task::spawn_blocking(move || held.recv())
        .await
        .expect("the wait runs")
        .expect("the owner took the step");

    for queued in 0..64 {
        owner
            .actor
            .tell(SyncedHeight)
            .try_send()
            .unwrap_or_else(|full| panic!("message {queued} fits: {full:?}"));
    }
    assert!(
        matches!(
            owner.actor.tell(SyncedHeight).try_send(),
            Err(SendError::MailboxFull(_))
        ),
        "the 65th finds the inbox full"
    );

    let waiting = {
        let owner = owner.clone();
        tokio::spawn(async move { owner.ask(SyncedHeight).await })
    };
    tokio::task::yield_now().await;
    assert!(!waiting.is_finished(), "a sender past the bound waits");

    tokio::task::spawn_blocking(move || release.send(()))
        .await
        .expect("the release runs")
        .expect("the owner is waiting");
    holder
        .await
        .expect("the holder ran")
        .expect("the owner answered the held step")
        .expect("the step did not panic");
    assert_eq!(
        waiting.await.expect("the waiting sender ran"),
        Ok(None),
        "the waiting sender got in and was answered"
    );
}

/// A stopped owner lets its store, and with it the wallet file, go before
/// `shutdown` returns, and every later question answers [`LedgerStopped`]:
/// nothing is read or saved after the close. Red edit: keep the store in
/// `on_stop`.
#[tokio::test]
async fn a_stopped_owner_lets_its_store_go_and_answers_ledger_stopped() {
    let counts = Counts::default();
    let owner = LedgerHandle::spawn(
        LedgerState::empty_for_test(),
        CountingStore::boxed(&counts, false),
    );
    assert_eq!(owner.synced_height().await, Ok(None), "the owner answers");

    owner.shutdown().await;
    assert!(
        counts.dropped.load(Ordering::SeqCst),
        "the store is gone by the time shutdown returns"
    );
    assert_eq!(owner.synced_height().await, Err(LedgerStopped));
    assert!(matches!(owner.save().await, Err(LedgerStopped)));
    assert_eq!(
        counts.commits.load(Ordering::SeqCst),
        0,
        "no save reached the store"
    );
}

/// A change that must reach the disk and whose save fails is undone in the
/// same step: the next question sees the ledger as it was, and the caller
/// is told the save failed. Red edit: drop the undo from the note's
/// change.
#[tokio::test]
async fn a_change_whose_save_fails_is_undone_in_the_same_step() {
    let counts = Counts::default();
    let txid = TxHash::from_bytes([0x42; 32]);
    // A note is taken only for a transaction the wallet knows; a send in
    // flight is one.
    let mut state = LedgerState::empty_for_test();
    state
        .ledger
        .sync_state
        .pending_tx_hashes
        .push(txid.to_bytes());
    let owner = LedgerHandle::spawn(state, CountingStore::boxed(&counts, true));
    let refused = owner
        .set_tx_note(txid, "rent".to_owned())
        .await
        .expect("the owner runs");
    assert!(
        matches!(refused, Err(SetTxNoteError::Persistence(_))),
        "the failed save is the answer: {refused:?}"
    );
    assert_eq!(counts.commits.load(Ordering::SeqCst), 1, "one save tried");
    assert_eq!(
        owner.tx_note(txid).await,
        Ok(None),
        "the note the save did not keep is gone"
    );
}

/// A task a `Drop` hands to the owner's runtime, which ends without
/// suspending, has run by the time [`LedgerHandle::settle_detached`]
/// returns: the tests that assert a detached task did nothing rely on it.
#[tokio::test]
async fn settle_detached_waits_for_an_earlier_detached_task() {
    let owner = LedgerHandle::empty_for_test();
    let ran = Arc::new(AtomicBool::new(false));
    {
        let ran = Arc::clone(&ran);
        owner.spawn_detached(async move { ran.store(true, Ordering::SeqCst) });
    }
    owner.settle_detached().await;
    assert!(ran.load(Ordering::SeqCst));
}
