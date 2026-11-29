// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The work a fresh offer does after its proofs, in one place (F41,
//! `POOL_OWNER_ROUND.md` §5f; `DAEMON_SUBMIT_VERDICT.md` §3.1).
//!
//! A foreign caller resubmitting a transaction this node holds unshown is
//! told what a fresh submission would be told, and must wait as long for
//! it. [`Pool::walk_fresh`] is the path every offer takes after its proofs:
//! the room check, the step-1 refusal, step 2 and the room check again. An
//! admission walks it and then holds the transaction; a concealed duplicate
//! walks it against the pool's key images without its own and holds
//! nothing. One function for both, so the two cannot drift apart.
//!
//! [`FreshWork`] is what the walk leaves behind. Its field is private to
//! this module and the walk is the only code that builds one, so a
//! concealed answer ([`Admission::Concealed`](super::Admission::Concealed))
//! cannot exist unless the walk ran. A fast path that answers a concealed
//! duplicate sooner does not compile.

use shekyl_chain_rules::{AdmissionPolicy, ChainView, RuleSet, StatelessPass};
use shekyl_types::TxHash;
use shekyl_wire::Transaction;

use super::{fee_paid, Pool, PoolFault, Step1};
use crate::door::{self, Judged};
use crate::policy::FeeRate;

/// Proof that a fresh offer's work after the proofs was done: the room
/// check, step 2 and the room check again ([`Pool::walk_fresh`]). The
/// concealed answer carries it (F41). Not `Clone`: one walk, one answer.
#[derive(Debug, PartialEq, Eq)]
pub struct FreshWork {
    /// Private, and present in every build: without it a shipped build's
    /// `FreshWork` would have no fields, and `FreshWork {}` would build
    /// anywhere (`tests/trybuild/a_concealed_answer_needs_the_walk.rs`).
    sealed: (),
    /// Where the walk stopped, for tests to read. A shipped build carries
    /// nothing.
    #[cfg(any(test, feature = "owner-test-seams"))]
    end: WalkEnd,
}

/// Where a fresh walk stopped. Test builds only (`owner-test-seams`).
#[cfg(any(test, feature = "owner-test-seams"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WalkEnd {
    /// A room check refused it.
    PoolFull,
    /// Step 1's refusal.
    StepOne,
    /// Step 2 refused it.
    StepTwo,
    /// The door admitted it, and both room checks passed.
    Room,
}

impl FreshWork {
    /// A token no walk made, for tests that script the pool's answer.
    /// Test builds only (`owner-test-seams`).
    #[cfg(any(test, feature = "owner-test-seams"))]
    #[must_use]
    pub fn for_tests() -> Self {
        Self {
            sealed: (),
            end: WalkEnd::Room,
        }
    }

    /// Where the walk stopped. Test builds only (`owner-test-seams`).
    #[cfg(any(test, feature = "owner-test-seams"))]
    #[must_use]
    pub const fn end(&self) -> WalkEnd {
        self.end
    }
}

/// Where the fresh path stopped.
pub(super) enum Walked {
    /// The pool is full and holds nothing it would give up for this
    /// transaction, at either room check.
    PoolFull,
    /// Step 1's refusal, or step 2's.
    Refused(Judged),
    /// Admitted by the door, with room once `evicted` leave.
    Room {
        /// The step-1 pass the entry is held with.
        pass: StatelessPass,
        /// What would leave to make room, in eviction order.
        evicted: Vec<shekyl_types::TxHash>,
    },
}

impl Pool {
    /// The fresh path for `tx` after its proofs, against `chain` under
    /// `rule_set` and `policy`. It changes nothing in the pool. `own` names
    /// the entry the pool already holds for `tx`, whose key images are then
    /// not the pool's: a held transaction walks exactly as a fresh one does.
    ///
    /// # Errors
    ///
    /// The chain's, through the door ([`PoolFault`]).
    pub(super) fn walk_fresh<'id, V: ChainView<'id>>(
        &self,
        tx: &Transaction,
        own: Option<TxHash>,
        step1: Step1,
        chain: &V,
        rule_set: &RuleSet,
        policy: &AdmissionPolicy,
    ) -> Result<(Walked, FreshWork), PoolFault<V::Fault>> {
        let walked = (|| {
            // CEN-M10's rising minimum, before the door's crypto: a full
            // pool holds nothing it would give up for a candidate paying no
            // more per weight than its cheapest admitted entry.
            let weight = u64::try_from(tx.weight()).unwrap_or(u64::MAX);
            let rate = FeeRate::new(fee_paid(tx), weight);
            if self.room_for(weight, rate).is_none() {
                return Ok(Walked::PoolFull);
            }
            // A step 1 that already refused is the door's answer. It is not
            // run again. One that passed is the prior `judge` reuses while
            // its claim holds.
            let prior = match step1 {
                Step1::Prepared(Err(refused)) => {
                    return Ok(Walked::Refused(Judged::Stateless(refused)));
                }
                Step1::Prepared(Ok(pass)) => Some(pass),
                Step1::Judge(prior) => prior,
            };
            let judged = door::judge_as(
                tx,
                chain,
                &self.key_images,
                own,
                rule_set,
                self.network(),
                policy,
                prior.as_ref(),
            )
            .map_err(PoolFault::door)?;
            let Judged::Admitted { pass, .. } = judged else {
                return Ok(Walked::Refused(judged));
            };
            let Some(evicted) = self.room_for(weight, rate) else {
                return Ok(Walked::PoolFull);
            };
            Ok(Walked::Room {
                pass: *pass,
                evicted,
            })
        })()?;
        let work = FreshWork {
            sealed: (),
            #[cfg(any(test, feature = "owner-test-seams"))]
            end: match &walked {
                Walked::PoolFull => WalkEnd::PoolFull,
                Walked::Refused(Judged::Stateless(_)) => WalkEnd::StepOne,
                Walked::Refused(_) => WalkEnd::StepTwo,
                Walked::Room { .. } => WalkEnd::Room,
            },
        };
        Ok((walked, work))
    }
}
