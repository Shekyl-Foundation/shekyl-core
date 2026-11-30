// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reconcile against the chain whenever the chain under the pool moves.
//!
//! Reconciling is **one function, and it is the door**: every held transaction is offered to
//! [`door::judge`] again, against the chain as it now stands, in the order
//! the pool first held them (so where two entries spend one key image, the
//! earlier keeps it). What the door admits stays; what the chain holds
//! leaves.
//!
//! An entry the door now refuses leaves, whatever refused it: a
//! transaction a connect made invalid is a double spend already mined or a
//! reference past CEN-I11's window, and neither comes back except through a
//! switch that returns the block's own transaction — which the switch's
//! returns offer again.
//!
//! No other path decides whether a held transaction is still valid, so the
//! pool after a switch and after a connect is the pool the door would build
//! from the same transactions. A restart starts with an empty pool: there
//! is no file to reconcile.

use std::collections::BTreeMap;

use shekyl_chain_rules::{AdmissionPolicy, ChainView, Fault, RuleSet, StatelessPass};
use shekyl_types::TxHash;

use crate::door::{self, Judged};
use crate::pool::{Held, Pool, PoolFault};
use crate::view::KeyImages;

/// Why reconciling removed a transaction.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Removed {
    /// The chain holds it: mined.
    Mined,
    /// The door refused it.
    Refused(Judged),
}

/// What a reconcile did, entry by entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Held and admitted by the door against the current chain.
    pub admitted: Vec<TxHash>,
    /// Removed, with why.
    pub removed: Vec<(TxHash, Removed)>,
}

impl Pool {
    /// Offer every held transaction to the door again against `chain`, in
    /// the order the pool first held them (module docs), and drop what it
    /// refuses. The public bit and the receive hour are the entry's own and
    /// survive; CEN-M8's anchor is the door's latest.
    ///
    /// The judgements are made against a key-image map built beside the
    /// live one, and the index takes the result only once every entry is
    /// judged.
    ///
    /// # Errors
    ///
    /// The chain view's, or a tip that moved under the relay-floor window.
    /// Either way the index did not change, and the next reconcile makes the
    /// same judgements.
    pub fn reconcile<'id, V: ChainView<'id>>(
        &mut self,
        chain: &V,
        rule_set: &RuleSet,
        policy: &AdmissionPolicy,
    ) -> Result<Reconciled, PoolFault<V::Fault>> {
        let tip = chain
            .tip()
            .map_err(|fault| PoolFault::Chain(Fault::View(fault)))?;
        // Taken before the held borrow: step 1 was planted outside this lock.
        let mut planted = self.take_planted();
        let mut order: Vec<(&TxHash, &Held)> = self.held().iter().collect();
        order.sort_by_key(|(txid, held)| (held.record.received, **txid));

        let mut reconciled = Reconciled::default();
        // Every entry's outcome, for the index.
        let mut judged_all: BTreeMap<TxHash, Option<StatelessPass>> = BTreeMap::new();
        let mut key_images = KeyImages::default();
        for (txid, held) in order {
            if chain
                .has_transaction(txid)
                .map_err(|fault| PoolFault::Chain(Fault::View(fault)))?
            {
                judged_all.insert(*txid, None);
                reconciled.removed.push((*txid, Removed::Mined));
                continue;
            }
            // Step 1 planted outside this lock (a file entry's first
            // reconcile), else the pass from the entry's last judgement
            // (S1, CEN-M8). While the claim holds, nothing is verified
            // again — only the view-bound half and the policy run. A
            // planted refusal is the answer and is not verified again.
            let staged = planted.remove(txid);
            let judged = if let Some(Err(refused)) = staged {
                Judged::Stateless(refused)
            } else {
                let prior = match staged {
                    Some(Ok(pass)) => Some(pass),
                    _ => held.pass,
                };
                door::judge(
                    &held.tx,
                    chain,
                    &key_images,
                    rule_set,
                    self.network(),
                    policy,
                    prior.as_ref(),
                )
                .map_err(PoolFault::door)?
            };
            let Judged::Admitted { pass, .. } = judged else {
                judged_all.insert(*txid, None);
                reconciled.removed.push((*txid, Removed::Refused(judged)));
                continue;
            };
            judged_all.insert(*txid, Some(*pass));
            key_images.insert(*txid, held.key_images());
            reconciled.admitted.push(*txid);
        }
        self.install(&judged_all, key_images);
        self.note_reconciled(chain, tip);
        Ok(reconciled)
    }
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod reconcile_tests;
