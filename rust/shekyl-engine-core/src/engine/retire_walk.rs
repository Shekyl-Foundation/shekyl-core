// Copyright (c) 2025-2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! **The retire walk**: a persona's keys are wiped only by the owner's
//! retirement, in its order, and a crash between its steps is finished by
//! the next open (`STAKE_LIFECYCLE.md` §6.0, "Retirement").
//!
//! Each test hosts the stake lifecycle's owner in a stake engine, as the
//! persona scan's feed does, and observes the stake engine through a
//! handler that does not mutate it: [`StakeEngineHandle::persona_canonical_id`]
//! reads the held keys, and answers `LookaheadExhausted` once the slot is
//! gone. The zeroization itself is the key bundle's `ZeroizeOnDrop` at that
//! removal, structurally guaranteed and not observable; what is observable
//! is that the persona is gone from the actor.
//!
//! The crash test runs the real persona scan task over a store that counts
//! its writes, so the scan's seal is read back from what was written, not
//! from the walk's own fixture.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_crypto_pq::archival_p::ArchivalPKeys;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_types::{BlockHeight, ChainCount, PCanonicalId};
use tokio_util::sync::CancellationToken;

use crate::engine::pscan::accrual::PScanAccrual;
use crate::engine::pscan::block_source::{BlockSource, BlockSourceError};
use crate::engine::pscan::cadence::ScanSchedule;
use crate::engine::pscan::end_date::test_scan::scanned_through;
use crate::engine::pscan::task::{run_pscan_task, PScanConfig, PScanSlot, PScanStore};
use crate::engine::stake_engine::owner_test_world::{
    host, retire_through_the_owner, TestSources, TestWorld,
};
use crate::engine::stake_engine::test_fixtures::{derive_bundle, ephemeral_body_store};
use crate::engine::stake_engine::{
    persona_canonical_id, PSlot, StakeEngineError, StakeEngineHandle,
};
use crate::engine::stake_lifecycle::Tick;

/// The slot the walk retires, and a slot held beside it: the retirement
/// wipes the one slot's keys and leaves the other's.
const RETIRE_SLOT: PSlot = PSlot::from_raw(1);
const BESIDE_SLOT: PSlot = PSlot::from_raw(0);

/// A stake engine holding both slots, with [`RETIRE_SLOT`] bonded. The id is read off the bundle the actor is
/// handed, so it names the persona the actor holds by construction.
fn spawn_walk_actor() -> (StakeEngineHandle, PCanonicalId) {
    let beside_bundle = derive_bundle(BESIDE_SLOT.index());
    let retire_bundle = derive_bundle(RETIRE_SLOT.index());
    let id = persona_canonical_id(&retire_bundle).expect("fixture key encodes");
    let bundles: BTreeMap<PSlot, ArchivalPKeys> =
        [(BESIDE_SLOT, beside_bundle), (RETIRE_SLOT, retire_bundle)]
            .into_iter()
            .collect();
    let handle = StakeEngineHandle::spawn(
        bundles,
        BTreeSet::from([RETIRE_SLOT]),
        ephemeral_body_store(),
        shekyl_network::ChainNetwork::HARNESS,
        crate::engine::prover_owner::ProverHandle::spawn(),
        &crate::engine::stake_lifecycle::PendingAtOpen::empty(),
    );
    (handle, id)
}

/// Is the persona's key material still reachable through the actor?
async fn still_held(stake: &StakeEngineHandle, slot: PSlot) -> bool {
    match stake.persona_canonical_id(slot).await {
        Ok(_) => true,
        Err(StakeEngineError::LookaheadExhausted { .. }) => false,
        Err(other) => panic!("unexpected error probing held state: {other:?}"),
    }
}

/// The sources of a released persona at [`RETIRE_SLOT`]: bonded, stopped,
/// its release matched, and the scan at open reading `snapshot`.
fn released(id: PCanonicalId, snapshot: Tick) -> TestSources {
    TestSources {
        bonded: vec![RETIRE_SLOT],
        stopped: BTreeSet::from([RETIRE_SLOT]),
        held: BTreeMap::from([(RETIRE_SLOT, id)]),
        released: BTreeSet::from([id]),
        snapshot,
        ..TestSources::default()
    }
}

/// The scan's reading at `tip`, the persona holding a coin of its own when
/// `own`.
fn reading(tip: u64, own: bool) -> Tick {
    let scan = scanned_through(tip - 1);
    let scan = if own {
        scan.own_coin(7, RETIRE_SLOT, 1)
    } else {
        scan
    };
    Tick {
        tip: ChainCount::from_raw(tip),
        ledger: scan.ledger(),
        scan: scan.evidence(),
        ..Tick::default()
    }
}

/// **The wipe, observed through a different handler than the one that did
/// it.** The owner's retirement wipes the retired slot's keys and nothing
/// else.
///
/// Red edit: drop `wipe_retired` from the stake engine's answer to the
/// ledger's `Retire`, and the persona stays held.
#[tokio::test]
async fn a_retired_persona_is_gone_from_the_actor() {
    let (stake, _) = spawn_walk_actor();
    // Without this the post-condition holds for a persona never held.
    assert!(still_held(&stake, RETIRE_SLOT).await);

    retire_through_the_owner(&stake, RETIRE_SLOT).await;

    assert!(
        !still_held(&stake, RETIRE_SLOT).await,
        "after the retirement the persona's key material is not reachable"
    );
    assert!(
        still_held(&stake, BESIDE_SLOT).await,
        "the slot beside it is untouched"
    );
}

/// **The funded gate, at the actor.** A released persona that still holds
/// a coin of its own is neither ordered retired nor wiped: its keys stay
/// readable, so the coin can still be spent.
///
/// Red edit: drop the `owed_coins` check from `admit::retirable`, and the
/// owner orders the persona's retirement.
#[tokio::test]
async fn a_persona_holding_a_coin_of_its_own_keeps_its_keys() {
    let (stake, id) = spawn_walk_actor();
    let world = TestWorld::new(true);
    host(
        &stake,
        &released(id, reading(200, true)),
        Arc::clone(&world),
    )
    .await;
    // A later tick with the coin still live.
    assert!(stake.owner_tick(Box::new(reading(201, true))).await);
    assert!(
        still_held(&stake, RETIRE_SLOT).await,
        "the keys stay readable"
    );
    let asked = world.asked.lock().expect("the test world's record");
    assert!(
        asked.retirements.is_empty() && asked.ledger.is_empty(),
        "nothing was ordered: {:?} {:?}",
        asked.retirements,
        asked.ledger
    );
}

/// A persona scan store that counts its writes: the state is read back
/// from what the scan wrote, not from the fixture it started with.
#[derive(Clone, Default)]
struct CountingStore {
    state: Arc<Mutex<Option<PScanState>>>,
    saves: Arc<AtomicUsize>,
}

#[derive(Debug, thiserror::Error)]
#[error("walk store error")]
struct WalkStoreErr;

impl PScanStore for CountingStore {
    type Error = WalkStoreErr;

    fn load(
        &self,
    ) -> impl std::future::Future<Output = Result<Option<PScanState>, WalkStoreErr>> + Send {
        let loaded = self.state.lock().expect("walk store").clone();
        async move { Ok(loaded) }
    }

    fn save(
        &self,
        state: &PScanState,
    ) -> impl std::future::Future<Output = Result<(), WalkStoreErr>> + Send {
        *self.state.lock().expect("walk store") = Some(state.clone());
        self.saves.fetch_add(1, Ordering::SeqCst);
        async move { Ok(()) }
    }
}

/// A scan that never sweeps: the walk's scan task only takes orders.
struct NeverSweeps;

impl ScanSchedule for NeverSweeps {
    fn next_tick(&mut self) -> impl std::future::Future<Output = ()> + Send {
        std::future::pending()
    }
}

/// A block source nothing reads: the task never sweeps.
struct NoBlocks;

impl BlockSource for NoBlocks {
    fn tip_height(
        &self,
    ) -> impl std::future::Future<Output = Result<ChainCount, BlockSourceError>> + Send {
        std::future::pending()
    }

    fn block_at(
        &self,
        _height: BlockHeight,
    ) -> impl std::future::Future<
        Output = Result<Option<shekyl_scanner::ScannableBlock>, BlockSourceError>,
    > + Send {
        std::future::pending()
    }
}

/// **A crash after the scan's seal, before the ledger's save, is finished
/// by the next open** (the crash table's second row).
///
/// Run 1 hosts the owner over the real persona scan task: the owner orders
/// the retirement, the scan seals its record, and the ledger never answers
/// (the crash). The keys are not wiped: the wipe comes only on the
/// ledger's answer. Run 2 opens a fresh stake engine over what the scan
/// wrote: the owner loads with the scan's retired record, asks the ledger
/// at once (`C6`), and its answer wipes the keys. This is the row's case
/// where the ledger still lists the bond; where the open's reconcile has
/// dropped it, no keys are derived at all.
///
/// Red edits: have the owner ask the ledger as it orders the scan's record
/// (`retire_in_ledger` in `persona::ended::drained_persona`), and run 1's
/// ledger is asked before the scan wrote anything; drop `C6`'s ledger ask
/// for a persona the scan holds a record of, and run 2 never wipes.
#[tokio::test]
async fn a_crash_after_the_scans_seal_is_finished_by_the_next_open() {
    let (stake, id) = spawn_walk_actor();
    let store = CountingStore::default();
    *store.state.lock().expect("walk store") = Some(PScanAccrual::genesis().to_state());
    let slot = PScanSlot::new();
    let cancel = CancellationToken::new();
    let scan = tokio::spawn(run_pscan_task(
        NoBlocks,
        stake.clone(),
        store.clone(),
        NeverSweeps,
        PScanConfig {
            reorg_depth: shekyl_types::BlockCount::from_raw(1),
            batch_blocks: 1,
        },
        store.load().await.expect("load"),
        (),
        cancel.clone(),
        slot.try_claim().expect("fresh slot claims"),
    ));

    // --- Run 1: the ledger never answers ---
    let (world, _never) = TestWorld::over_scan(slot.clone());
    host(
        &stake,
        &released(id, reading(200, false)),
        Arc::clone(&world),
    )
    .await;
    // The drained persona is retirable at the next tick.
    assert!(stake.owner_tick(Box::new(reading(201, false))).await);
    tokio::time::timeout(std::time::Duration::from_secs(60), async {
        while world.asked.lock().expect("record").ledger.is_empty() {
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the owner asked the ledger once the scan answered");
    assert!(
        store.saves.load(Ordering::SeqCst) > 0,
        "the scan wrote its record before the ledger was asked"
    );
    let sealed = store
        .state
        .lock()
        .expect("walk store")
        .clone()
        .expect("the seal landed");
    assert!(
        PScanAccrual::from_state(&sealed).has_retired(&id),
        "the scan's record is durable"
    );
    assert!(
        still_held(&stake, RETIRE_SLOT).await,
        "crashed before the ledger's save: nothing wiped the keys"
    );
    cancel.cancel();
    scan.await.expect("the scan task ends");
    drop(stake);

    // --- Run 2: the next open, over what the scan wrote ---
    let (stake, id2) = spawn_walk_actor();
    assert_eq!(id2, id, "the persona re-derives from seed");
    let retired: BTreeSet<PCanonicalId> = PScanAccrual::from_state(&sealed)
        .retired_records()
        .iter()
        .map(|record| record.p_canonical_id)
        .collect();
    let snapshot = Tick {
        retired: retired.clone(),
        ..reading(202, false)
    };
    // The ledger still lists the bond (its save never ran), and the
    // scan's seal took the pending release: the persona loads at `P14`.
    let sources = TestSources {
        released: PScanAccrual::from_state(&sealed)
            .pending_releases()
            .keys()
            .copied()
            .collect(),
        retired,
        ..released(id, snapshot)
    };
    let world = TestWorld::new(true);
    host(&stake, &sources, Arc::clone(&world)).await;
    crate::engine::stake_engine::owner_test_world::until_unheld(&stake, RETIRE_SLOT).await;
    assert!(
        world.asked.lock().expect("record").retirements.is_empty(),
        "the scan's record is not ordered again"
    );
}
