// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Reconcile against the chain whenever the chain under the pool moves.
//!
//! Reconciling is **one function, and it is the door**: every held
//! transaction is offered to [`door::rejudge`], in the order the pool first
//! held them (so where two entries spend one key image, the earlier keeps
//! it). What the door keeps stays; what it removes leaves.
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
//!
//! When the chain only grew since the last reconcile, and the pool was told
//! every block on the way ([`crate::committed`]), [`door::rejudge`] keeps a
//! spend whose pass stands on that extension, under the policy at the new
//! tip, if no block on the way spent one of its key images. The validator
//! says which passes stand
//! ([`StatelessPass::stands_on_extension`](shekyl_chain_rules::StatelessPass::stands_on_extension)): those whose door verdict, at
//! the new tip, could change only through a key image spent on the way.
//! Every other entry is the door's three steps, so every refusal is the
//! door's.
//!
//! An emission claim goes to the door every time, and its chain reads are
//! read again (CEN-J23, the claimant's record, J25's claim check); its
//! backing proof and auths are not verified again while the fact the door
//! kept for them holds (`RV-Q4`, [`Kept`]). [`Reconciled::claims_kept`]
//! counts the claims judged so.

use std::collections::BTreeMap;

use shekyl_chain_rules::{AdmissionPolicy, ChainView};
use shekyl_types::TxHash;

use crate::door::{self, AtTip, HeldFacts, Judged, Kept, Rejudged};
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

/// How a reconcile re-checked the held entries (module docs).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Recheck {
    /// Every entry went to the door.
    #[default]
    Door,
    /// The chain only grew since the last reconcile and every block on the
    /// way was told: `stood` spends' passes stood on the extension and were
    /// judged by lookup, the policy alone run on them; every other entry
    /// went to the door.
    Lookup {
        /// The spends judged without the door.
        stood: usize,
    },
}

/// What a reconcile did, entry by entry.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Held and admitted against the current chain.
    pub admitted: Vec<TxHash>,
    /// Removed, with why.
    pub removed: Vec<(TxHash, Removed)>,
    /// How the entries were re-checked.
    pub recheck: Recheck,
    /// The emission claims the door admitted on the CEN-J25 proofs kept
    /// from their last judgement, verifying neither again.
    pub claims_kept: usize,
}

impl Pool {
    /// Offer every held transaction to [`door::rejudge`] against `chain` at
    /// `at`, in the order the pool first held them (module docs), and drop
    /// what it removes. The public bit and the receive hour are the entry's
    /// own and survive; CEN-M8's anchor is the door's latest.
    ///
    /// The judgements are made against a key-image map built beside the
    /// live one, and the index takes the result only once every entry is
    /// judged.
    ///
    /// # Errors
    ///
    /// The chain view's, or a chain that does not stand at `at`'s tip.
    /// Either way the index did not change, and the next reconcile makes the
    /// same judgements.
    pub fn reconcile<'id, V: ChainView<'id>>(
        &mut self,
        chain: &V,
        at: &AtTip,
        policy: &AdmissionPolicy,
    ) -> Result<Reconciled, PoolFault<V::Fault>> {
        at.holds_on(chain).map_err(PoolFault::door)?;
        // Taken before the held borrow: step 1 was planted outside this lock.
        let mut planted = self.take_planted();
        let mut order: Vec<(&TxHash, &Held)> = self.held().iter().collect();
        order.sort_by_key(|(txid, held)| (held.record.received, **txid));

        let extension = self.extension_to(at.tip());
        let mut reconciled = Reconciled::default();
        let mut stood = 0;
        // Every entry's outcome, for the index.
        let mut judged_all: BTreeMap<TxHash, Option<Kept>> = BTreeMap::new();
        let mut key_images = KeyImages::default();
        for (txid, held) in order {
            let images = held.key_images();
            // Step 1 planted outside this lock (a file entry's first
            // reconcile), else the pass from the entry's last judgement
            // (S1, CEN-M8).
            let judged = door::rejudge(
                &HeldFacts {
                    tx: &held.tx,
                    images: &images,
                    kept: held.kept,
                    staged: planted.remove(txid),
                },
                chain,
                at,
                &key_images,
                self.network(),
                policy,
                extension.as_ref(),
            )
            .map_err(PoolFault::door)?;
            let outcome = match judged {
                Rejudged::Lookup(result) => {
                    stood += 1;
                    result.map_err(|refused| Removed::Refused(Judged::Policy(refused)))
                }
                Rejudged::Admitted { kept, claim_kept } => {
                    if claim_kept {
                        reconciled.claims_kept += 1;
                    }
                    Ok(kept)
                }
                Rejudged::Mined => Err(Removed::Mined),
                Rejudged::Refused(why) => Err(Removed::Refused(why)),
            };
            match outcome {
                Ok(kept) => {
                    judged_all.insert(*txid, Some(kept));
                    key_images.insert(*txid, images);
                    reconciled.admitted.push(*txid);
                }
                Err(removed) => {
                    judged_all.insert(*txid, None);
                    reconciled.removed.push((*txid, removed));
                }
            }
        }
        if extension.is_some() {
            reconciled.recheck = Recheck::Lookup { stood };
        }
        self.install(&judged_all, key_images);
        self.note_reconciled(chain, at.tip());
        Ok(reconciled)
    }
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod reconcile_tests;
