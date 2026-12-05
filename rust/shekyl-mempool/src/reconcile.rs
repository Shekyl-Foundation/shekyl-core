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
//!
//! When the chain only grew since the last reconcile, and the pool was told
//! every block on the way ([`crate::committed`]), a spend whose pass stands
//! on that extension is looked up instead: kept, under the policy at the new
//! tip, if no block on the way spent one of its key images. The
//! validator says which passes stand
//! ([`StatelessPass::stands_on_extension`]): those whose door verdict, at
//! the new tip, could change only through a key image spent on the way. An
//! entry the lookup cannot keep goes to the door, so every refusal is still
//! the door's.
//!
//! An emission claim goes to the door every time, and its chain reads are
//! read again (CEN-J23, the claimant's record, J25's claim check); its
//! backing proof and auths are not verified again while the fact the door
//! kept for them holds (`RV-Q4`, [`Kept`]). [`Reconciled::claims_kept`]
//! counts the claims judged so.

use std::collections::BTreeMap;

use shekyl_chain_rules::{AdmissionPolicy, ChainView, ClaimProofs, StatelessPass};
use shekyl_types::TxHash;

use crate::committed::Extension;
use crate::door::{self, AtTip, Judged, Kept};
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
    /// Offer every held transaction to the door again against `chain` at
    /// `at`, in the order the pool first held them, or look it up when its
    /// pass stands on the blocks since (module docs), and drop what is
    /// refused. The public bit and the receive hour are the entry's own and
    /// survive; CEN-M8's anchor is the door's latest.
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
            let staged = planted.remove(txid);
            let standing = match (&extension, &staged, &held.kept.pass) {
                (Some(extension), None, Some(pass)) => {
                    standing_on(extension, held, &images, pass, at, self.network())
                }
                _ => None,
            };
            let judged = if let Some(pass) = standing {
                stood += 1;
                match door::policy_at(&held.tx, at, policy) {
                    Ok(_) => Ok(Kept {
                        pass: Some(*pass),
                        ..held.kept
                    }),
                    Err(refused) => Err(Removed::Refused(Judged::Policy(refused))),
                }
            } else if chain
                .has_transaction(txid)
                .map_err(|fault| PoolFault::Chain(shekyl_chain_rules::Fault::View(fault)))?
            {
                Err(Removed::Mined)
            } else {
                // While the claim holds, nothing is verified again — only
                // the view-bound half and the policy run. A planted refusal
                // is the answer and is not verified again.
                let judged = if let Some(Err(refused)) = staged {
                    Judged::Stateless(refused)
                } else {
                    let pass = match staged {
                        Some(Ok(pass)) => Some(pass),
                        _ => held.kept.pass,
                    };
                    door::judge(
                        &held.tx,
                        chain,
                        at,
                        &key_images,
                        self.network(),
                        policy,
                        Kept { pass, ..held.kept },
                    )
                    .map_err(PoolFault::door)?
                };
                match judged {
                    Judged::Admitted { pass, against, .. } => {
                        if matches!(against.claim_proofs(), Some(ClaimProofs::Kept(_))) {
                            reconciled.claims_kept += 1;
                        }
                        Ok(Kept::admitted(&pass, &against))
                    }
                    refused => Err(Removed::Refused(refused)),
                }
            };
            match judged {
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

/// The pass `held` keeps at `at` without the door, when the chain only
/// grew by `extension` since it was judged: when no block on the way spent
/// one of its `images` (one that mined it did), and the validator says its
/// pass stands on an extension. `None` sends it to the door.
fn standing_on<'h>(
    extension: &Extension,
    held: &Held,
    images: &[shekyl_types::KeyImage],
    pass: &'h StatelessPass,
    at: &AtTip,
    network: &shekyl_network::NetworkId,
) -> Option<&'h StatelessPass> {
    (!extension.spent_any(images)
        && pass.stands_on_extension(&held.tx, at.rule_set(), network, at.claims()))
    .then_some(pass)
}

#[cfg(test)]
#[path = "reconcile_tests.rs"]
mod reconcile_tests;
