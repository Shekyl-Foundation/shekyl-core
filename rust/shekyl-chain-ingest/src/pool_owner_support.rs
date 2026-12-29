// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A pool's owner over a test's chain store, started as the node starts
//! one (`shekyl-node`'s `start_pool_owner`): an empty pool, its limits read
//! at the tip, the scenario's rule schedule and the genesis policy. And an
//! offer through a door, waited for.

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use shekyl_chain_rules::AdmissionPolicy;
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_mempool::owner::{
    proof_workers, spawn, spawn_counting, Answer, Capacity, Carriage, Facts, OfferReply,
    OperatorDoor, OwnerParts, OwnerThread, PoolRead, ProofProbe,
};
use shekyl_mempool::Pool;
use shekyl_processor_budget::testing::{floor_budget, FLOOR_PERMITS};
use shekyl_processor_budget::Budget;
use shekyl_types::UnixSeconds;
use shekyl_wire::Transaction;

use crate::scenario::RULES;
use crate::schedule::ChainRules;

/// How long a test waits for the owner: its proofs are real.
pub(crate) const WAIT: Duration = Duration::from_secs(120);

/// The owner over `store`, its pool empty, its wall clock at `wall`, under
/// the scenario's rules on the harness network.
pub(crate) fn pool_owner(store: &Arc<ChainStore>, wall: UnixSeconds) -> OwnerThread {
    pool_owner_under(store, wall, &Under::harness())
}

/// What a pool's owner judges under: a scenario's rule schedule and
/// network, and the pool's limits when a test sets its own.
pub(crate) struct Under {
    pub(crate) rules: ChainRules,
    pub(crate) network: shekyl_network::ChainNetwork,
    pub(crate) limits: Option<shekyl_mempool::Limits>,
    /// What one source may hold waiting, in bytes.
    pub(crate) source_budget: usize,
    /// The processor budget the owner's workers take their permits from:
    /// the floor device's, unless a test holds permits on its own.
    pub(crate) budget: Budget,
    /// The owner's proof workers, one of them the chain's
    /// ([`proof_workers`] of the permits unless a floor measurement varies
    /// it).
    pub(crate) workers: usize,
}

impl Under {
    /// The scenario's rules on the harness network, the limits the chain
    /// derives.
    pub(crate) fn harness() -> Self {
        Self {
            rules: RULES,
            network: shekyl_network::ChainNetwork::HARNESS,
            limits: None,
            source_budget: 1 << 20,
            budget: floor_budget(),
            workers: proof_workers(FLOOR_PERMITS),
        }
    }
}

/// [`pool_owner`] under `under`.
pub(crate) fn pool_owner_under(
    store: &Arc<ChainStore>,
    wall: UnixSeconds,
    under: &Under,
) -> OwnerThread {
    spawn(owner_parts(store, wall, under)).expect("the owner starts")
}

/// [`pool_owner_under`], with each step-1 run counted on the workers.
pub(crate) fn pool_owner_counted(
    store: &Arc<ChainStore>,
    wall: UnixSeconds,
    under: &Under,
) -> (OwnerThread, ProofProbe) {
    spawn_counting(owner_parts(store, wall, under)).expect("the owner starts")
}

fn owner_parts(store: &Arc<ChainStore>, wall: UnixSeconds, under: &Under) -> OwnerParts {
    let mut pool = {
        let snap = store.begin_read().expect("a snapshot");
        Pool::empty(&SnapshotView::new(&snap), under.network).expect("the limits read")
    };
    if let Some(limits) = under.limits {
        pool.set_limits(limits);
    }
    let rules = under.rules;
    OwnerParts {
        pool,
        store: Arc::clone(store),
        rules: Arc::new(move |height| rules.in_force(height)),
        policy: AdmissionPolicy::GENESIS,
        wall: Arc::new(move || wall),
        events: Arc::new(|_| {}),
        source_budget: under.source_budget,
        workers: Capacity::new(under.workers).expect("at least two workers"),
        budget: under.budget.clone(),
    }
}

/// The answer an offer gets, sent back to the test.
struct Waiting(mpsc::Sender<Answer>);

impl OfferReply for Waiting {
    fn answered(self: Box<Self>, answer: Answer, _facts: Option<Facts<'_, '_, '_>>) {
        let _gone = self.0.send(answer);
    }
}

/// Offer `tx` as the operator, stemmed, and wait for the owner's answer.
pub(crate) fn offer(door: &OperatorDoor, tx: Transaction) -> Answer {
    let (sent, answered) = mpsc::channel();
    door.offer(tx, Carriage::Stem, Box::new(Waiting(sent)));
    answered.recv_timeout(WAIT).expect("the owner answers")
}

/// Offer `tx` through `door` as `carriage`; the answer arrives on the
/// receiver, after the offer has had its turn.
pub(crate) fn offer_through(
    door: &shekyl_mempool::owner::OutsideDoor,
    tx: Transaction,
    carriage: Carriage,
) -> mpsc::Receiver<Answer> {
    let (sent, answered) = mpsc::channel();
    door.offer(tx, carriage, Box::new(Waiting(sent)));
    answered
}

/// [`offer_through`], and wait for the answer.
pub(crate) fn offer_from(
    door: &shekyl_mempool::owner::OutsideDoor,
    tx: Transaction,
    carriage: Carriage,
) -> Answer {
    offer_through(door, tx, carriage)
        .recv_timeout(WAIT)
        .expect("the owner answers")
}

/// Everything the pool holds, waited for.
pub(crate) fn held(door: &OperatorDoor) -> PoolRead {
    door.read_held()
        .expect("the owner runs")
        .recv_timeout(WAIT)
        .expect("answered")
}

/// A pool's owner over a copy of `scenario`'s chain as it stands, and the
/// copy's store, which a producer or a service shares with it. Fields drop
/// in order: the owner stops before the store closes and the copy goes.
pub(crate) struct OnCopy {
    pub(crate) owner: OwnerThread,
    /// The owner's step-1 runs: counted, and holdable.
    pub(crate) probe: ProofProbe,
    pub(crate) store: Arc<ChainStore>,
    _copy: crate::test_support::TestPath,
}

impl OnCopy {
    /// Copy `scenario`'s chain under `name` and start an owner over it.
    pub(crate) async fn of(
        scenario: &mut crate::scenario::Scenario<crate::scenario::FreeHash>,
        name: &str,
    ) -> Self {
        Self::under(scenario, name, Under::harness()).await
    }

    /// [`Self::of`] under `under`.
    pub(crate) async fn under(
        scenario: &mut crate::scenario::Scenario<crate::scenario::FreeHash>,
        name: &str,
        under: Under,
    ) -> Self {
        let copy = crate::test_support::tmp(name);
        scenario
            .reopen(|path| {
                std::fs::copy(path, &copy).expect("a copy of the chain");
            })
            .await;
        let store = Arc::new(crate::test_support::open_store_under(
            &copy,
            &under.rules.in_force(shekyl_types::BlockHeight::ZERO),
            shekyl_chain_store::apply_policy::ApplyPolicy::Full,
        ));
        let (owner, probe) = pool_owner_counted(&store, UnixSeconds::from_raw(1), &under);
        Self {
            owner,
            probe,
            store,
            _copy: copy,
        }
    }

    /// Admit `tx` as the operator's and show it, as the relay's fluff does.
    pub(crate) fn admit_shown(&self, tx: &Transaction) {
        let answer = offer(&self.owner.operator(), tx.clone());
        assert!(
            matches!(
                answer,
                Answer::Settled(shekyl_mempool::Admission::Admitted { .. })
            ),
            "{answer:?}"
        );
        self.owner.node().shown(tx.txid_parts().hash);
    }

    /// Everything the pool holds.
    pub(crate) fn held(&self) -> PoolRead {
        held(&self.owner.operator())
    }

    /// Step-1 runs on the owner's workers so far: an answer comes after
    /// its proofs, so a read after the answer counts them.
    pub(crate) fn proofs_run(&self) -> u64 {
        self.probe.runs()
    }
}
