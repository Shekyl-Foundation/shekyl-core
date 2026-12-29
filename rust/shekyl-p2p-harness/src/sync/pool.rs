// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A node's pool, as the daemon's node starts it: a real owner over the
//! node's store, its shown changes waking the tip follower.

use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::Duration;

use shekyl_chain_ingest::ChainRules;
use shekyl_chain_rules::AdmissionPolicy;
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_mempool::owner::{
    spawn, Answer, Capacity, Carriage, Facts, OfferReply, OperatorDoor, OwnerParts, OwnerThread,
    PoolEvent,
};
use shekyl_mempool::{Admission, Pool};
use shekyl_processor_budget::Budget;
use shekyl_types::{TxHash, UnixSeconds};
use shekyl_wire::Transaction;
use tokio::sync::Notify;

/// How long an offer or a read may take before the harness gives up.
const WAIT: Duration = Duration::from_secs(120);

/// The permits the pool's proof workers draw from: the floor device's four.
const POOL_PERMITS: usize = 4;

/// A pool owner over `store`, empty, with its limits read at the store's
/// tip. A change in what it shows notifies `shown`.
///
/// # Panics
///
/// The store does not read, or the owner does not start.
#[must_use]
pub fn start_pool(store: &Arc<ChainStore>, rules: ChainRules, shown: &Arc<Notify>) -> OwnerThread {
    let pool = {
        let snap = store.begin_read().expect("the store reads");
        Pool::empty(&SnapshotView::new(&snap), rules.trust().network_id())
            .expect("the pool's limits read")
    };
    let budget = Budget::new(NonZeroUsize::new(POOL_PERMITS).expect("non-zero"));
    let events: shekyl_mempool::owner::EventSink = Arc::new({
        let shown = Arc::clone(shown);
        move |event| {
            if matches!(event, PoolEvent::ShownChanged) {
                shown.notify_one();
            }
        }
    });
    spawn(OwnerParts {
        pool,
        store: Arc::clone(store),
        rules: Arc::new(move |height| rules.in_force(height)),
        policy: AdmissionPolicy::GENESIS,
        wall: Arc::new(wall_now),
        events,
        source_budget: 1 << 20,
        workers: Capacity::for_budget(&budget),
        budget,
    })
    .expect("the pool owner starts")
}

fn wall_now() -> UnixSeconds {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    UnixSeconds::from_raw(secs)
}

struct Waiting(tokio::sync::oneshot::Sender<Answer>);

impl OfferReply for Waiting {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.0.send(answer);
    }
}

/// Offer `tx` through the operator door on a stem and wait for it to be
/// admitted: held, not shown.
///
/// # Panics
///
/// The owner does not answer in time, or does not admit it.
pub async fn stem(door: &OperatorDoor, tx: Transaction) {
    let (sent, answered) = tokio::sync::oneshot::channel();
    door.offer(tx, Carriage::Stem, Box::new(Waiting(sent)));
    let answer = tokio::time::timeout(WAIT, answered)
        .await
        .expect("the owner answers in time")
        .expect("the owner answers");
    assert!(
        matches!(answer, Answer::Settled(Admission::Admitted { .. })),
        "the pool did not admit the transaction: {answer:?}"
    );
}

/// The pool's record of `txid`: `Some(shown)` while it holds it.
///
/// # Panics
///
/// The owner does not answer in time.
pub async fn record(door: &OperatorDoor, txid: &TxHash) -> Option<bool> {
    let read = door.read_held().expect("the owner runs");
    let rows = tokio::time::timeout(WAIT, read)
        .await
        .expect("the owner answers in time")
        .expect("answered");
    rows.iter().find(|row| row.id == *txid).map(|row| row.shown)
}
