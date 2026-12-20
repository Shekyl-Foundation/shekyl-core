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
    budget: shekyl_processor_budget::Budget,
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
            budget: budget.clone(),
        })
        .expect("the owner starts");
        crate::submit::install_production(
            owner.doors(),
            crate::submit::SubmitEngine::new(HARNESS_NETWORK_ID, None, None),
        );
        Self {
            owner: Some(owner),
            budget,
            _dir: dir,
            _alone: alone,
        }
    }
}

impl InstalledPool {
    /// The pool kept busy until the returned [`Busy`] drops: the chain holds
    /// every permit of the node's processor, and a block's carried
    /// transactions take every proof worker, each waiting for a permit. A
    /// submission offered meanwhile waits for its turn at the pool, as one
    /// does on a node busy connecting blocks.
    pub(crate) fn busy(&self) -> Busy {
        use shekyl_processor_budget::testing::{HeldElsewhere, FLOOR_PERMITS};
        let permits = (0..FLOOR_PERMITS.get())
            .map(|_| HeldElsewhere::acquire(&self.budget, shekyl_processor_budget::Class::Chain))
            .collect();
        let workers = shekyl_mempool::owner::Capacity::for_budget(&self.budget).workers();
        let bodies = (1..=workers)
            .map(|nth| submit_fixtures::spend_tx(u64::try_from(nth).expect("fits") * 7_000))
            .collect();
        let carried = self
            .owner
            .as_ref()
            .expect("running")
            .doors()
            .node()
            .carried(bodies)
            .expect("the owner takes the carried bodies");
        Busy {
            _permits: permits,
            _carried: carried,
        }
    }
}

/// The pool kept busy ([`InstalledPool::busy`]). Dropped, the processor is
/// free and the carried transactions' proofs run, then the offers waiting.
pub(crate) struct Busy {
    _permits: Vec<shekyl_processor_budget::testing::HeldElsewhere>,
    _carried: std::sync::mpsc::Receiver<shekyl_mempool::owner::CarriedAnswer>,
}

impl Drop for InstalledPool {
    fn drop(&mut self) {
        crate::submit::clear_production();
        if let Some(owner) = self.owner.take() {
            owner.stop();
        }
    }
}
