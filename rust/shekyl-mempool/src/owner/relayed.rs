// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One relayed offer: the keyed reading, then the proofs, then the admission.
//!
//! The chain is opened once for the reading and again when the proof comes
//! back. A pass whose claim moved is queued to be proved again. A kept pass
//! is only ever a peer's refused broadcast (RV-8, A3).

use std::sync::Arc;

use shekyl_chain_rules::{
    admissible_references, policy_form, tx_form, RuleSet, StatelessPass, Tip, TxSlot,
};
use shekyl_chain_store::store::{ReadSnapshot, SnapshotView};
use shekyl_types::TxHash;
use shekyl_wire::{Ct, Transaction};

use super::batch::Holder;
use super::core::Owner;
use super::doors::Offer;
use super::lanes::{Source, WorkClass};
use super::open::with_chain;
use super::proof::Proved;
use super::reading::{
    scope_of, Answer, Carriage, Facts, FirstReading, KeyedChain, KeyedPool, OwedReply, PoolEvent,
    ProvedReading,
};
use crate::departure::Departure;
use crate::door::Judged;
use crate::pool::{Admission, Arrival, Step1};

/// How many refused broadcasts' proof results the owner keeps (RV-8).
/// **Provisional:** a bound on memory, not a measured figure. When it is
/// full, new results are not kept.
pub(super) const KEPT_PROOF_RESULTS_MAX: usize = 1024;

/// An offer a worker holds, or that will be proved again.
pub(super) struct InFlight {
    pub(super) tx: Arc<Transaction>,
    pub(super) source: Source,
    pub(super) carriage: Carriage,
    /// Its verdict, and its share of its source's bound.
    pub(super) reply: OwedReply,
}

/// Whether a caller's waiting offer is asked its age on this pass: every
/// one's when the tip `moved`, else only one whose reference has not been
/// asked since it arrived. An arrival costs one lookup, however many its
/// source has waiting.
pub(super) const fn asks_age(moved: bool, reply: &OwedReply) -> bool {
    moved || !reply.age_was_asked()
}

impl Owner {
    /// Steps 1 to 5 for an offer whose turn it is. The offer's charge is
    /// released wherever it ends, as it is answered ([`OwedReply`]).
    pub(super) fn take_offer(&mut self, source: Source, offer: Offer) {
        let Offer {
            tx,
            carriage,
            reply,
            ..
        } = offer;
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let mut reply = Some(reply);
        let mut prove: Option<InFlight> = None;
        let mut kept: Option<StatelessPass> = None;
        let opened = with_chain(&store, &rules, |snap, view, tip, rule_set| {
            let mut reply = reply.take().expect("one reply");
            let scope = scope_of(source);
            let txid = tx.txid_parts().hash;
            {
                let reading = self.keyed(snap, view, rule_set, scope);
                reply.first_reading(&reading);
            }
            // A duplicate the source may know is answered now. An entry held
            // unshown is none to a peer or a foreign caller: it pays for its
            // proofs and walks as a fresh offer does (F41).
            let Ok(duplicate) = self.pool.duplicate(&txid, scope, view) else {
                reply.answered(Answer::Fault, None);
                return;
            };
            if let Some(duplicate) = duplicate {
                let reading = self.keyed(snap, view, rule_set, scope);
                reply.answered(
                    Answer::Settled(Admission::Duplicate(duplicate)),
                    Some(Facts::Keyed(&reading)),
                );
                return;
            }
            // The transaction's form before its fee (Rick, 2026-12-01): one
            // both malformed and underpaying is malformed, so a peer cannot
            // keep its session open by underpaying a malformed transaction.
            // Bytes only, no signatures or proofs, and the first thing the
            // proof step runs, so no rule moves; a worker runs it again there.
            if let Err(refused) = tx_form(&tx, TxSlot::Lone, rule_set) {
                let admission = Admission::Refused(Judged::Stateless(refused));
                self.note_admission(&admission, txid, source, carriage, None);
                let reading = self.keyed(snap, view, rule_set, scope);
                reply.answered(Answer::Settled(admission), Some(Facts::Keyed(&reading)));
                return;
            }
            let Ok(at) = self.at_tip(view, tip, rule_set) else {
                reply.answered(Answer::Fault, None);
                return;
            };
            if let Err(refused) = policy_form(&tx, &self.policy, at.floors()) {
                let reading = self.keyed(snap, view, rule_set, scope);
                reply.answered(
                    Answer::Settled(Admission::Refused(Judged::Policy(refused))),
                    Some(Facts::Keyed(&reading)),
                );
                return;
            }
            let held = InFlight {
                tx: Arc::new(tx),
                source,
                carriage,
                reply,
            };
            // A resent broadcast whose proofs already passed is judged again
            // against the state as it is now, without paying for them (RV-8).
            // A stem never takes this path (A3), and neither does the RPC.
            if matches!(source, Source::Peer(_)) && carriage == Carriage::Broadcast {
                if let Some(pass) = self.kept.get(&txid).copied() {
                    kept = Some(pass);
                    prove = Some(held);
                    return;
                }
            }
            prove = Some(held);
        });
        if opened.is_err() {
            if let Some(reply) = reply.take() {
                reply.answered(Answer::Fault, None);
            }
            return;
        }
        let Some(held) = prove.take() else {
            return;
        };
        if let Some(pass) = kept {
            self.apply(held, Ok(Ok(pass)));
            return;
        }
        self.capacity.take(WorkClass::Relayed);
        let tx = Arc::clone(&held.tx);
        self.dispatch(Holder::Relayed(held), tx);
    }

    /// Keyed lookups at this open, scoped to what `scope` may know.
    fn keyed<'a, 's>(
        &'a self,
        snap: &'a ReadSnapshot<'s>,
        view: &'a SnapshotView<'s>,
        rule_set: &'a RuleSet,
        scope: crate::pool::ReadScope,
    ) -> FirstReading<'a, 's> {
        FirstReading {
            chain: KeyedChain::new(snap, view),
            pool: KeyedPool::new(self.pool.relay_view(), scope),
            rule_set,
        }
    }

    /// End the callers' waiting offers whose reference block is older than
    /// any a transaction may name at this tip (CEN-I11's window, the
    /// validator's own [`admissible_references`]). A queued offer would
    /// otherwise wait, holding its bytes of its source's bound, for a
    /// verdict already decided, for as long as the node stays behind.
    ///
    /// Asked of an offer as it starts to wait, and of every caller's again
    /// once the tip has moved ([`asks_age`]): nothing else ages one. A chain that could
    /// not be read is asked again on the next pass. A reference this chain
    /// does not hold has no age here, and waits. A peer's offers are not
    /// asked: they wait as they always have.
    pub(super) fn end_aged_offers(&mut self) {
        let (moved, arrived) = (self.ages_moved, self.arrived_callers.clone());
        let asked =
            |source: Source| source.answers_queued() && (moved || arrived.contains(&source));
        if !moved && arrived.is_empty() {
            return;
        }
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let opened = with_chain(&store, &rules, |snap, view, tip, rule_set| {
            let connecting = Tip::connecting_height(tip.as_ref());
            // No window: the chain is too young for a reference to be too
            // old. The ask still counts, so the next arrival does not repeat it.
            let oldest = admissible_references(connecting).map(|(oldest, _)| oldest);
            let chain = KeyedChain::new(snap, view);
            let aged = |tx: &Transaction| {
                let Some(oldest) = oldest else {
                    return false;
                };
                match &tx.ct {
                    Ct::Fcmp {
                        reference_block, ..
                    } => matches!(chain.height_of(reference_block), Ok(Some(at)) if at < oldest),
                    Ct::Null(_) => false,
                }
            };
            let mut ended: Vec<(Source, OwedReply)> = self
                .lane
                .take_where(asked, |offer| {
                    asks_age(moved, &offer.reply) && aged(&offer.tx)
                })
                .into_iter()
                .map(|offer| (offer.source, offer.reply))
                .collect();
            for again in std::mem::take(&mut self.rerun) {
                if asked(again.source) && asks_age(moved, &again.reply) && aged(&again.tx) {
                    ended.push((again.source, again.reply));
                } else {
                    self.rerun.push_back(again);
                }
            }
            self.lane.for_each_mut(|source, offer| {
                if asked(source) && asks_age(moved, &offer.reply) {
                    offer.reply.note_age_asked();
                }
            });
            for again in &mut self.rerun {
                if asked(again.source) && asks_age(moved, &again.reply) {
                    again.reply.note_age_asked();
                }
            }
            for (source, reply) in ended {
                let reading = self.keyed(snap, view, rule_set, scope_of(source));
                reply.answered(Answer::AgedOut, Some(Facts::Keyed(&reading)));
            }
        });
        // Unread, every caller's are asked on the next pass.
        self.ages_moved = opened.is_err();
    }

    /// Step 6: read again and apply. A claim that moved goes back to a worker.
    pub(super) fn apply(&mut self, held: InFlight, step1: Proved) {
        let InFlight {
            tx,
            source,
            carriage,
            reply,
        } = held;
        let Ok(step1) = step1 else {
            reply.answered(Answer::Fault, None);
            return;
        };
        let store = Arc::clone(&self.store);
        let rules = Arc::clone(&self.rules);
        let mut reply = Some(reply);
        let opened = with_chain(&store, &rules, |snap, view, tip, rule_set| {
            let reply = reply.take().expect("one reply");
            let Ok(at) = self.at_tip(view, tip, rule_set) else {
                reply.answered(Answer::Fault, None);
                return;
            };
            if let Ok(pass) = &step1 {
                // A reference that left the window still stands, without its
                // proof, and the door refuses it on the view-bound half.
                // A different claim, or a different rule set, does not.
                if pass
                    .standing_under(&tx, at.rule_set(), self.pool.network(), at.claims())
                    .is_none()
                {
                    // The owner never runs a proof: step 1 runs again.
                    self.kept.remove(&tx.txid_parts().hash);
                    self.rerun.push_back(InFlight {
                        tx,
                        source,
                        carriage,
                        reply,
                    });
                    return;
                }
            }
            let txid = tx.txid_parts().hash;
            let kept_candidate = step1.ok();
            // A refill was shown on its sender, which answers from shown
            // entries only: it is admitted shown. Everything else waits for
            // the relay's fluff event.
            let arrival = if carriage == Carriage::Refill {
                Arrival::Refill
            } else {
                Arrival::Relayed
            };
            let admitted = self.pool.admit_from(
                tx,
                Step1::Prepared(step1),
                arrival,
                scope_of(source),
                (self.wall)(),
                view,
                &at,
                &self.policy,
            );
            let Ok(admission) = admitted else {
                reply.answered(Answer::Fault, None);
                return;
            };
            self.note_admission(&admission, txid, source, carriage, kept_candidate);
            let reading = ProvedReading {
                chain: KeyedChain::new(snap, view),
                pool: self.pool.relay_view(),
            };
            reply.answered(Answer::Settled(admission), Some(Facts::Proved(&reading)));
        });
        if opened.is_err() {
            if let Some(reply) = reply.take() {
                reply.answered(Answer::Fault, None);
            }
        }
    }

    /// Tell the node what an admission did, and keep a broadcast's pass
    /// when the pool refused it for state (RV-8, A3).
    fn note_admission(
        &mut self,
        admission: &Admission,
        txid: TxHash,
        source: Source,
        carriage: Carriage,
        kept_candidate: Option<StatelessPass>,
    ) {
        match admission {
            Admission::Admitted { evicted } => {
                self.touched();
                self.kept.remove(&txid);
                (self.events)(PoolEvent::Admitted {
                    txid,
                    source,
                    carriage,
                });
                if !evicted.is_empty() {
                    (self.events)(PoolEvent::Departed(
                        evicted
                            .iter()
                            .map(|id| (*id, Departure::MadeRoom))
                            .collect(),
                    ));
                }
                // A refill is admitted shown: the shown set changed now, not
                // at a fluff event.
                if carriage == Carriage::Refill {
                    (self.events)(PoolEvent::ShownChanged);
                }
            }
            Admission::Refused(Judged::Stateless(_)) => {
                if matches!(source, Source::Peer(_)) {
                    // The relay closes the session on this verdict; its
                    // other offers go now (A5).
                    self.drop_waiting(source);
                }
            }
            Admission::Refused(_) | Admission::PoolFull => {
                if matches!(source, Source::Peer(_))
                    && carriage == Carriage::Broadcast
                    && self.kept.len() < KEPT_PROOF_RESULTS_MAX
                {
                    if let Some(pass) = kept_candidate {
                        self.kept.insert(txid, pass);
                    }
                }
            }
            Admission::Duplicate(_) | Admission::Concealed(_) => {}
        }
    }
}
