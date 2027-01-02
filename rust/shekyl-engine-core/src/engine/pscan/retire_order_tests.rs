// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona scan's part in a retirement the owner ordered, through the
//! running scan task: the order reaches it through the engine's scan slot,
//! between sweeps, and its answer comes back once the record is sealed.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use shekyl_engine_state::pscan_cursor::{ArchivalFold, PScanCursor};
use shekyl_engine_state::pscan_state::{MintLineageOutput, PScanState};
use shekyl_types::{BlockHeight, PCanonicalId, PSlot, SettlementEpoch};
use tokio_util::sync::CancellationToken;

use super::*;
use crate::engine::pscan::cadence::ScanSchedule;
use crate::engine::pscan::task::{run_pscan_task, PScanConfig, PScanSlot, PScanStore};
use crate::engine::test_support::{funding_record, TestDaemon, DEFAULT_TEST_SEED};

/// The persona ordered retired, at [`SLOT`].
const ID: PCanonicalId = PCanonicalId::from_bytes([0x5A; 32]);
const SLOT: u32 = 4;
/// Another persona, at [`OTHER_SLOT`], clean to retire.
const OTHER: PCanonicalId = PCanonicalId::from_bytes([0x6B; 32]);
const OTHER_SLOT: u32 = 5;

/// A schedule that never ticks: the task only takes orders.
struct NoSweeps;

impl ScanSchedule for NoSweeps {
    async fn next_tick(&mut self) {
        std::future::pending::<()>().await;
    }
}

/// An in-memory store whose first `fail` saves fail.
#[derive(Default)]
struct Store {
    saved: Mutex<Option<PScanState>>,
    fail: AtomicUsize,
}

#[derive(Debug, thiserror::Error)]
#[error("the test store failed the save")]
struct StoreFailed;

impl PScanStore for Store {
    type Error = StoreFailed;

    fn load(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<PScanState>, StoreFailed>> + Send {
        let loaded = self.saved.lock().expect("store lock").clone();
        async move { Ok(loaded) }
    }

    fn save(
        &self,
        state: &PScanState,
    ) -> impl std::future::Future<Output = Result<(), StoreFailed>> + Send {
        let failed = self
            .fail
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_sub(1))
            .is_ok();
        if !failed {
            *self.saved.lock().expect("store lock") = Some(state.clone());
        }
        async move {
            if failed {
                Err(StoreFailed)
            } else {
                Ok(())
            }
        }
    }
}

impl Store {
    fn saved(&self) -> Option<PScanState> {
        self.saved.lock().expect("store lock").clone()
    }
}

/// A scan whose released persona [`ID`] holds a coin somebody else sent it,
/// and, when `own`, a coin of its own too.
fn scan(own: bool) -> PScanState {
    let mut funding = vec![funding_record(
        SLOT,
        7,
        5,
        1_000,
        MintLineageOutput::ExternalTransfer,
    )];
    if own {
        funding.push(funding_record(
            SLOT,
            8,
            5,
            1_000,
            MintLineageOutput::EmissionReward,
        ));
    }
    PScanState::new(
        PScanCursor::at(
            BlockHeight::from_raw(40_000),
            [0u8; 32],
            ArchivalFold::genesis(),
        ),
        BTreeMap::new(),
        BTreeMap::from([(ID, SettlementEpoch::from_raw(2))]),
        Vec::new(),
        funding,
        Vec::new(),
        BTreeMap::new(),
    )
}

/// Run the scan task over `initial` and `store`, holding `slot`.
fn run(
    slot: &PScanSlot,
    store: std::sync::Arc<Store>,
    initial: PScanState,
) -> (CancellationToken, tokio::task::JoinHandle<()>) {
    struct Shared(std::sync::Arc<Store>);
    impl PScanStore for Shared {
        type Error = StoreFailed;
        fn load(
            &self,
        ) -> impl std::future::Future<Output = Result<Option<PScanState>, StoreFailed>> + Send
        {
            self.0.load()
        }
        fn save(
            &self,
            state: &PScanState,
        ) -> impl std::future::Future<Output = Result<(), StoreFailed>> + Send {
            self.0.save(state)
        }
    }
    let guard = slot.try_claim().expect("a fresh slot claims");
    let cancel = CancellationToken::new();
    let stake = crate::engine::stake_engine::StakeEngineHandle::spawn(
        BTreeMap::new(),
        std::collections::BTreeSet::new(),
        crate::engine::stake_engine::test_fixtures::ephemeral_body_store(),
        shekyl_network::ChainNetwork::HARNESS,
        crate::engine::prover_owner::ProverHandle::spawn(),
        &crate::engine::stake_lifecycle::PendingAtOpen::empty(),
    );
    let join = tokio::spawn(run_pscan_task(
        crate::engine::pscan::block_source::DaemonBlockSource::new(
            TestDaemon::with_seed_and_chain(DEFAULT_TEST_SEED, Vec::new()),
        ),
        stake,
        Shared(store),
        NoSweeps,
        PScanConfig::production(),
        Some(initial),
        (),
        cancel.clone(),
        guard,
    ));
    (cancel, join)
}

/// The scan records an ordered retirement, prunes the persona's rows and
/// its pending release, seals it, and only then answers. Once the task
/// stops, an order finds no task and is answered not recorded.
///
/// Red edits: answer before the seal in `record_retirement` (skip the
/// `store.save`), and the store holds no record when the answer comes;
/// keep the sender in `PScanSlotGuard`'s drop, and an order after the
/// task stopped waits on a channel nobody reads.
#[tokio::test]
async fn an_ordered_retirement_is_sealed_before_it_is_answered() {
    let slot = PScanSlot::new();
    let store = std::sync::Arc::new(Store::default());
    let (cancel, join) = run(&slot, std::sync::Arc::clone(&store), scan(false));
    assert!(order_retirement(slot.orders(), PSlot::from_raw(SLOT), ID).await);
    let saved = store.saved().expect("the record is sealed");
    assert!(saved
        .retired_records()
        .iter()
        .any(|r| r.p_canonical_id == ID));
    assert!(!saved.pending_releases().contains_key(&ID));
    assert!(saved
        .funding_outputs()
        .iter()
        .all(|f| f.p_slot != PSlot::from_raw(SLOT)));
    cancel.cancel();
    join.await.expect("the task ends");
    assert!(slot.orders().is_none(), "no task holds the slot");
    assert!(!order_retirement(slot.orders(), PSlot::from_raw(SLOT), ID).await);
}

/// A persona that still holds a coin of its own is not recorded, and the
/// task goes on taking orders.
///
/// Red edit: drop the own-coin refusal in `record_retirement`, and the
/// prune's funded-gate assertion ends the task, so the next order is not
/// answered recorded.
#[tokio::test]
async fn a_persona_with_a_coin_of_its_own_is_not_recorded() {
    let slot = PScanSlot::new();
    let store = std::sync::Arc::new(Store::default());
    let (cancel, join) = run(&slot, std::sync::Arc::clone(&store), scan(true));
    assert!(!order_retirement(slot.orders(), PSlot::from_raw(SLOT), ID).await);
    assert!(store.saved().is_none(), "nothing sealed");
    assert!(
        order_retirement(slot.orders(), PSlot::from_raw(OTHER_SLOT), OTHER).await,
        "the task takes the next order"
    );
    cancel.cancel();
    join.await.expect("the task ends");
}

/// An order whose seal failed is answered not recorded; the owner's next
/// order for the same persona seals the record and is answered recorded.
///
/// Red edit: drop the already-recorded branch of `record_retirement`, and
/// the second order finds the persona retired in memory, records nothing,
/// and is answered not recorded.
#[tokio::test]
async fn an_order_whose_seal_failed_is_finished_by_the_next() {
    let slot = PScanSlot::new();
    let store = std::sync::Arc::new(Store {
        fail: AtomicUsize::new(1),
        ..Store::default()
    });
    let (cancel, join) = run(&slot, std::sync::Arc::clone(&store), scan(false));
    assert!(!order_retirement(slot.orders(), PSlot::from_raw(SLOT), ID).await);
    assert!(store.saved().is_none());
    assert!(order_retirement(slot.orders(), PSlot::from_raw(SLOT), ID).await);
    assert!(store
        .saved()
        .expect("sealed")
        .retired_records()
        .iter()
        .any(|r| r.p_canonical_id == ID));
    cancel.cancel();
    join.await.expect("the task ends");
}
