// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A pool owner installed for a test, and the transactions it is offered:
//! shared by the handler tests and the channel tests, which both reach
//! `tx_submit` through the node's one installation.

use std::sync::Arc;

#[path = "../tests/submit_fixtures/mod.rs"]
pub(crate) mod submit_fixtures;

/// A pool owner over an empty chain, installed as the node's open installs
/// it, so `tx_submit` reaches the engine through dispatch. Dropped, it
/// clears the installation and stops the owner before its directory goes.
/// The installation is the process's, so one test has it at a time.
pub(crate) struct InstalledPool {
    pub(crate) owner: Option<shekyl_mempool::owner::OwnerThread>,
    _dir: tempfile::TempDir,
    _alone: std::sync::MutexGuard<'static, ()>,
}

impl InstalledPool {
    pub(crate) fn start() -> Self {
        Self::bounding(1 << 20)
    }

    /// Each source's waiting offers held to `source_budget` bytes.
    pub(crate) fn bounding(source_budget: usize) -> Self {
        use shekyl_chain_rules::{AdmissionPolicy, RuleSet, HARNESS_NETWORK_ID};
        use shekyl_chain_store::store::{ChainStore, SnapshotView};
        use shekyl_mempool::owner::{Capacity, OwnerParts};
        static ALONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let alone = ALONE
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let dir = tempfile::tempdir().expect("a directory");
        let epoch = shekyl_types::archival::SettlementEpochBlocks::new(10_000).expect("non-zero");
        let store =
            Arc::new(ChainStore::create(dir.path().join("chain.db"), epoch).expect("a store"));
        let pool = {
            let snap = store.begin_read().expect("a read");
            shekyl_mempool::Pool::empty(&SnapshotView::new(&snap), HARNESS_NETWORK_ID)
                .expect("an empty pool")
        };
        let budget = shekyl_processor_budget::testing::floor_budget();
        let owner = shekyl_mempool::owner::spawn(OwnerParts {
            pool,
            store,
            rules: Arc::new(|_| RuleSet::GENESIS),
            policy: AdmissionPolicy::GENESIS,
            wall: Arc::new(|| shekyl_types::UnixSeconds::from_raw(7_200)),
            events: Arc::new(|_| {}),
            source_budget,
            workers: Capacity::for_budget(&budget),
            budget,
        })
        .expect("the owner starts");
        crate::submit::install_production(
            owner.doors(),
            crate::submit::SubmitEngine::new(HARNESS_NETWORK_ID, None, None),
        );
        Self {
            owner: Some(owner),
            _dir: dir,
            _alone: alone,
        }
    }
}

impl Drop for InstalledPool {
    fn drop(&mut self) {
        crate::submit::clear_production();
        if let Some(owner) = self.owner.take() {
            owner.stop();
        }
    }
}
