// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A batch of proofs, then what the owner does when the last one returns.
//!
//! Carried bodies and a tip's reconcile are the same wait: each body or
//! entry is a [`ProvedSlot`], and the batch finishes when every slot has
//! answered. The finish is the type parameter, so a carried round cannot
//! be completed as a reconcile. A body the chain could not be read for is
//! parked for the next reconcile and named. Nothing is skipped.

use std::collections::HashMap;
use std::sync::mpsc::Sender;
use std::sync::Arc;

use shekyl_chain_rules::{InvalidBlock, StatelessPass};
use shekyl_types::TxHash;
use shekyl_wire::Transaction;

use super::core::Owner;
use super::open::{with_chain, ChainUnreadable};
use super::proof::{Awaiting, Proved, ViewFault};
use super::reading::{CarriedAnswer, NotReconciled, PoolEvent, TipDone};
use crate::block::Offers;
use crate::departure::Departure;
use crate::pool::{Admission, PoolFault as Fault};

/// Which proof in a batch came back.
#[derive(Clone, Copy, Debug)]
pub(super) enum ProvedSlot {
    /// An entry the pool already holds.
    Entry(TxHash),
    /// A body in the batch, by its index.
    Body(usize),
}

/// What a worker's job belongs to.
pub(super) enum Holder {
    Relayed(super::relayed::InFlight),
    Reconcile(ProvedSlot),
    Carried { round: u64, slot: ProvedSlot },
}

/// Proofs still out, and `finish` when the last one returns.
pub(super) struct ProofBatch<F> {
    remaining: usize,
    bodies: Vec<Awaiting>,
    staged: Vec<(TxHash, Result<StatelessPass, InvalidBlock>)>,
    /// A pool entry's chain could not be read. The judged-at tip does not move.
    entry_unreadable: bool,
    finish: F,
}

impl<F> ProofBatch<F> {
    fn note(&mut self, slot: ProvedSlot, step1: Proved) -> bool {
        match slot {
            ProvedSlot::Entry(txid) => match step1 {
                Ok(proved) => self.staged.push((txid, proved)),
                Err(ViewFault) => self.entry_unreadable = true,
            },
            ProvedSlot::Body(index) => self.bodies[index].1 = Some(step1),
        }
        self.remaining -= 1;
        self.remaining == 0
    }
}

/// Bodies offered to the pool, and those the next reconcile must take.
struct Placed {
    offers: Offers<shekyl_chain_store::store::StoreError>,
    parked: Vec<Arc<Transaction>>,
}

impl Owner {
    /// Bodies a block returned or listed. Their proofs go to the workers on
    /// the chain's lane, and the pool offers them when all are back.
    pub(super) fn start_carried(
        &mut self,
        bodies: Vec<Transaction>,
        reply: futures_channel::oneshot::Sender<CarriedAnswer>,
    ) {
        if bodies.is_empty() {
            let _gone = reply.send(CarriedAnswer {
                offers: Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                },
                parked: Vec::new(),
            });
            return;
        }
        let round = self.next_round;
        self.next_round += 1;
        let bodies: Vec<Awaiting> = bodies.into_iter().map(|tx| (Arc::new(tx), None)).collect();
        for (index, (tx, _)) in bodies.iter().enumerate() {
            self.chain_queue.push_back((
                Holder::Carried {
                    round,
                    slot: ProvedSlot::Body(index),
                },
                Arc::clone(tx),
            ));
        }
        self.carried.insert(
            round,
            ProofBatch {
                remaining: bodies.len(),
                bodies,
                staged: Vec::new(),
                entry_unreadable: false,
                finish: reply,
            },
        );
    }

    pub(super) fn on_carried_proof(&mut self, round: u64, slot: ProvedSlot, step1: Proved) {
        let Some(batch) = self.carried.get_mut(&round) else {
            return;
        };
        if !batch.note(slot, step1) {
            return;
        }
        let batch = self
            .carried
            .remove(&round)
            .expect("the round just finished");
        self.finish_carried(batch);
    }

    /// The round's proofs are back. A body the chain could not be read for
    /// is parked and named. The rest are offered, and a tip that moved
    /// under one parks that one too.
    fn finish_carried(
        &mut self,
        batch: ProofBatch<futures_channel::oneshot::Sender<CarriedAnswer>>,
    ) {
        let ProofBatch { bodies, finish, .. } = batch;
        let mut prepared = Vec::new();
        let mut parked = Vec::new();
        for (tx, step1) in bodies {
            match step1 {
                Some(Ok(proved)) => prepared.push((tx, proved)),
                Some(Err(ViewFault)) | None => {
                    parked.push(tx.txid_parts().hash);
                    self.parked.push(tx);
                }
            }
        }
        let placed = self.place(prepared);
        parked.extend(placed.parked.iter().map(|tx| tx.txid_parts().hash));
        self.parked.extend(placed.parked);
        let _gone = finish.send(CarriedAnswer {
            offers: placed.offers,
            parked,
        });
    }

    /// The tip moved. Kept proof results go, one reconcile round runs, and
    /// the callers' waiting offers are asked their age again
    /// ([`Self::end_aged_offers`]).
    pub(super) fn tip_moved(&mut self, reply: Sender<TipDone>) {
        self.kept.clear();
        self.ages_moved = true;
        if self.reconcile.is_some() {
            self.tip_waiting.push(reply);
            return;
        }
        self.start_reconcile(vec![reply]);
    }

    pub(super) fn start_reconcile(&mut self, replies: Vec<Sender<TipDone>>) {
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let needing = with_chain(&store, &rules, |_, view, tip, rule_set| {
            self.at_tip(view, tip, rule_set)
                .map(|at| self.pool.needing_step1(&at))
        });
        let Ok(Ok(needing)) = needing else {
            tell(replies, &Err(NotReconciled::ChainUnread));
            return;
        };
        let parked: Vec<Awaiting> = std::mem::take(&mut self.parked)
            .into_iter()
            .map(|tx| (tx, None))
            .collect();
        if needing.is_empty() && parked.is_empty() {
            self.finish_reconcile(Vec::new(), Vec::new(), replies);
            return;
        }
        for (index, (tx, _)) in parked.iter().enumerate() {
            self.chain_queue
                .push_back((Holder::Reconcile(ProvedSlot::Body(index)), Arc::clone(tx)));
        }
        for (txid, tx) in &needing {
            self.chain_queue
                .push_back((Holder::Reconcile(ProvedSlot::Entry(*txid)), Arc::clone(tx)));
        }
        self.reconcile = Some(ProofBatch {
            remaining: needing.len() + parked.len(),
            bodies: parked,
            staged: Vec::with_capacity(needing.len()),
            entry_unreadable: false,
            finish: replies,
        });
    }

    pub(super) fn on_reconcile_proof(&mut self, slot: ProvedSlot, step1: Proved) {
        let Some(batch) = self.reconcile.as_mut() else {
            return;
        };
        if !batch.note(slot, step1) {
            return;
        }
        let batch = self.reconcile.take().expect("the round just finished");
        self.finish_reconcile_batch(batch);
        let waiting = std::mem::take(&mut self.tip_waiting);
        if !waiting.is_empty() {
            self.start_reconcile(waiting);
        }
    }

    fn finish_reconcile_batch(&mut self, batch: ProofBatch<Vec<Sender<TipDone>>>) {
        let ProofBatch {
            bodies,
            staged,
            entry_unreadable,
            finish,
            ..
        } = batch;
        let mut ready = Vec::new();
        for (tx, step1) in bodies {
            match step1 {
                Some(Ok(proved)) => ready.push((tx, proved)),
                Some(Err(ViewFault)) | None => self.parked.push(tx),
            }
        }
        if entry_unreadable {
            // An entry no worker could read the chain for stays unjudged,
            // and the pool's judged-at tip does not move. The bodies that
            // did prove wait with it.
            self.parked.extend(ready.into_iter().map(|(tx, _)| tx));
            tell(finish, &Err(NotReconciled::Unjudged));
            return;
        }
        self.finish_reconcile(staged, ready, finish);
    }

    fn finish_reconcile(
        &mut self,
        staged: Vec<(TxHash, Result<StatelessPass, InvalidBlock>)>,
        ready: Vec<(Arc<Transaction>, Result<StatelessPass, InvalidBlock>)>,
        replies: Vec<Sender<TipDone>>,
    ) {
        for (txid, step1) in staged {
            self.pool.stage_step1(txid, step1);
        }
        if !ready.is_empty() {
            let mut by_id: HashMap<TxHash, Arc<Transaction>> = ready
                .iter()
                .map(|(tx, _)| (tx.txid_parts().hash, Arc::clone(tx)))
                .collect();
            let placed = self.place(ready);
            // The tip moved, or the chain could not be opened: the next
            // reconcile takes the body.
            self.parked.extend(placed.parked);
            // A chain fault at admission is the same kind of miss. The
            // carried path names it on its answer; this round has no such
            // field, so the body waits instead of disappearing.
            for (txid, fault) in &placed.offers.faults {
                if matches!(fault, Fault::Chain(_)) {
                    if let Some(body) = by_id.remove(txid) {
                        self.parked.push(body);
                    }
                }
            }
        }
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let done = match with_chain(&store, &rules, |_, view, tip, rule_set| {
            let at = self
                .at_tip(view, tip, rule_set)
                .map_err(|fault| not_reconciled(&Fault::door(fault)))?;
            self.pool
                .reconcile(view, &at, &self.policy)
                .map_err(|fault| not_reconciled(&fault))
        }) {
            Err(ChainUnreadable) => Err(NotReconciled::ChainUnread),
            Ok(done) => done,
        };
        self.touched();
        if let Ok(reconciled) = &done {
            let left: Vec<(TxHash, Departure)> = reconciled
                .removed
                .iter()
                .map(|(id, removed)| (*id, Departure::of_removed(removed)))
                .collect();
            if !left.is_empty() {
                (self.events)(PoolEvent::Departed(left));
            }
        }
        tell(replies, &done);
    }

    /// Offer judged bodies. A body the chain could not be opened for, or
    /// whose tip moved under it, comes back in [`Placed::parked`] and is
    /// not written into the pool here: the caller parks it.
    fn place(
        &mut self,
        prepared: Vec<(Arc<Transaction>, Result<StatelessPass, InvalidBlock>)>,
    ) -> Placed {
        let bodies: HashMap<TxHash, Arc<Transaction>> = prepared
            .iter()
            .map(|(tx, _)| (tx.txid_parts().hash, Arc::clone(tx)))
            .collect();
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let placed = with_chain(&store, &rules, |_, view, tip, rule_set| {
            let Ok(at) = self.at_tip(view, tip, rule_set) else {
                // The tip's facts could not be read: every body waits for
                // the next reconcile, as for a chain that could not be
                // opened.
                return Placed {
                    offers: Offers {
                        admissions: Vec::new(),
                        faults: Vec::new(),
                    },
                    parked: bodies.values().cloned().collect(),
                };
            };
            let offers = self
                .pool
                .offer_prepared(prepared, (self.wall)(), view, &at, &self.policy);
            self.touched();
            let mut left = Vec::new();
            let mut shown_changed = false;
            for (_, admission) in &offers.admissions {
                match admission {
                    Admission::Admitted { evicted } => {
                        left.extend(evicted.iter().map(|id| (*id, Departure::MadeRoom)));
                        shown_changed = true;
                    }
                    Admission::Duplicate(crate::pool::Duplicate::InPool) => shown_changed = true,
                    _ => {}
                }
            }
            if !left.is_empty() {
                (self.events)(PoolEvent::Departed(left));
            }
            if shown_changed {
                (self.events)(PoolEvent::ShownChanged);
            }
            let mut kept = Vec::new();
            let mut parked = Vec::new();
            for (txid, fault) in offers.faults {
                match fault {
                    Fault::TipMoved { .. } => {
                        if let Some(body) = bodies.get(&txid) {
                            parked.push(Arc::clone(body));
                        }
                    }
                    chain @ Fault::Chain(_) => kept.push((txid, chain)),
                }
            }
            Placed {
                offers: Offers {
                    admissions: offers.admissions,
                    faults: kept,
                },
                parked,
            }
        });
        match placed {
            Ok(placed) => placed,
            Err(ChainUnreadable) => Placed {
                offers: Offers {
                    admissions: Vec::new(),
                    faults: Vec::new(),
                },
                parked: bodies.into_values().collect(),
            },
        }
    }
}

/// Why a reconcile did not finish, as its waiters are told: a chain the
/// owner could not read, or a tip that moved under it.
fn not_reconciled<F>(fault: &Fault<F>) -> NotReconciled {
    match fault {
        Fault::Chain(_) => NotReconciled::ChainUnread,
        Fault::TipMoved { .. } => NotReconciled::TipMoved,
    }
}

/// Tell every waiter the same answer.
fn tell(replies: Vec<Sender<TipDone>>, done: &TipDone) {
    for reply in replies {
        let _gone = reply.send(done.clone());
    }
}
