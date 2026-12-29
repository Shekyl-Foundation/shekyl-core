// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Step 1, as a worker runs it and hands it back.
//!
//! A worker takes a permit from the processor budget at its job's class,
//! reads the chain, runs the door's stateless check, gives the permit back,
//! and sends the result to the owner. It never admits, and a chain it
//! cannot read is [`ViewFault`]: tried again, never a verdict about the
//! transaction.
//!
//! The permit covers the check alone. It is taken on the worker, never on
//! the owner's thread, and given back before the result is sent
//! (`shekyl-processor-budget`, *What a permit covers*).

use std::sync::atomic::AtomicBool;
use std::sync::{Arc, Mutex, PoisonError};

use shekyl_processor_budget::Budget;

use shekyl_chain_rules::{InvalidBlock, RuleSet, StatelessPass};
use shekyl_chain_store::store::{ChainStore, SnapshotView};
use shekyl_network::ChainNetwork;
use shekyl_wire::Transaction;

use super::open::{with_chain, ChainUnreadable};
use super::reading::RulesAt;

/// Step 1 for one body, as a worker runs it. `Err(())` when the check could
/// not read the chain. The door's stateless check in production; a test puts
/// in a check that faults.
pub(super) type Judge = Arc<
    dyn Fn(
            &Transaction,
            &SnapshotView<'_>,
            &RuleSet,
            &ChainNetwork,
        ) -> Result<Result<StatelessPass, InvalidBlock>, ()>
        + Send
        + Sync,
>;

/// A worker could not read the chain for a body.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ViewFault;

/// Step 1 as a worker hands it back.
pub(super) type Proved = Result<Result<StatelessPass, InvalidBlock>, ViewFault>;

/// A body with its step 1, once a worker has run it.
pub(super) type Awaiting = (Arc<Transaction>, Option<Proved>);

/// One body a worker proves, and the lane it was dispatched for.
pub(super) struct Job {
    pub(super) id: u64,
    pub(super) tx: Arc<Transaction>,
    pub(super) lane: super::lanes::WorkClass,
}

/// What a worker needs besides its queue.
pub(super) struct Worker {
    pub(super) done: super::doors::NodeInbox,
    pub(super) store: Arc<ChainStore>,
    pub(super) rules: RulesAt,
    pub(super) network: ChainNetwork,
    pub(super) judge: Judge,
    pub(super) budget: Budget,
    /// Set once the owner has ended: a worker waiting for a permit stops
    /// waiting. The owner's thread sets it and wakes the budget.
    pub(super) stopping: Arc<AtomicBool>,
}

/// A step 1 a worker finished.
#[derive(Clone, Copy)]
pub(super) struct ProofDone {
    pub(super) job: u64,
    pub(super) step1: Proved,
}

/// One proof worker. A worker that cannot read the chain says so, and never
/// reports a refusal. It ends when the owner drops the job queue's sender,
/// or when the owner has ended while it waits for a permit.
pub(super) fn work(queue: &Mutex<std::sync::mpsc::Receiver<Job>>, worker: &Worker) {
    let Worker {
        done,
        store,
        rules,
        network,
        judge,
        budget,
        stopping,
    } = worker;
    loop {
        let job = {
            let queue = queue.lock().unwrap_or_else(PoisonError::into_inner);
            queue.recv()
        };
        let Ok(Job { id, tx, lane }) = job else {
            return;
        };
        let Some(permit) = budget.acquire_unless(lane.permit_class(), stopping) else {
            return;
        };
        let step1 = match with_chain(store, rules, |_, view, _, rule_set| {
            judge(&tx, view, rule_set, network)
        }) {
            Err(ChainUnreadable) => Err(ViewFault),
            Ok(judged) => judged.map_err(|()| ViewFault),
        };
        drop(permit);
        drop(tx);
        if done
            .send(super::doors::NodeMsg::ProofDone(ProofDone {
                job: id,
                step1,
            }))
            .is_err()
        {
            return;
        }
    }
}
