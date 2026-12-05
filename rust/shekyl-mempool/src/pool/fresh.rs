// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The work an offer does after its proofs, in one place (F41,
//! `POOL_OWNER_ROUND.md` §5f; `DAEMON_SUBMIT_VERDICT.md` §3.1).
//!
//! An offer is judged against what its caller may know ([`ReadScope`]). A
//! peer or a foreign caller does not know what this node holds unshown, so
//! step 2 runs against the chain and the key images of the shown entries
//! only. [`Pool::walk_fresh`] is that path: the room check, the step-1
//! refusal, step 2 and the room check again. Every offer walks it. An offer
//! that is, or conflicts with, an entry held unshown is then answered as
//! the walk would have it admitted, and nothing is held
//! ([`Admission::Concealed`](super::Admission::Concealed)). The answer comes
//! no sooner than an admission's, because it is the same walk.
//!
//! [`FreshWork`] is what a walk that found room leaves behind. Its field is
//! private to this module and the walk is the only code that builds one, so
//! a concealed answer cannot exist unless the walk ran to the end. A fast
//! path that answers sooner does not compile.

use shekyl_chain_rules::{AdmissionPolicy, ChainView};
use shekyl_types::TxHash;
use shekyl_wire::Transaction;

use super::{fee_paid, Pool, PoolFault, ReadScope, Step1};
use crate::door::{self, AtTip, Judged, Kept};
use crate::policy::FeeRate;

/// Proof that an offer's walk after its proofs found it room: step 2 and
/// both room checks passed ([`Pool::walk_fresh`]). The concealed answer
/// carries it (F41). Not `Clone`: one walk, one answer.
#[derive(Debug, PartialEq, Eq)]
pub struct FreshWork {
    /// Private, so only this module builds one
    /// (`tests/trybuild/a_concealed_answer_needs_the_walk.rs`).
    sealed: (),
}

impl FreshWork {
    /// A token no walk made, for tests that script the pool's answer.
    /// Test builds only (`owner-test-seams`).
    #[cfg(any(test, feature = "owner-test-seams"))]
    #[must_use]
    pub const fn for_tests() -> Self {
        Self { sealed: () }
    }
}

/// Where the walk stopped.
pub(super) enum Walked {
    /// The pool is full and holds nothing it would give up for this
    /// transaction, at either room check.
    PoolFull,
    /// Step 1's refusal, or step 2's.
    Refused(Judged),
    /// Admitted by the door, with room once `evicted` leave.
    Room {
        /// What the entry is held with: its step-1 pass, and an emission
        /// claim's proofs. Boxed, as the door's judgement is.
        kept: Box<Kept>,
        /// What would leave to make room, in eviction order.
        evicted: Vec<TxHash>,
        /// The proof that the walk got here.
        work: FreshWork,
    },
}

impl Pool {
    /// The path for `tx` after its proofs, against `chain` at `at` under
    /// `policy`, as a caller who knows `scope` sees the pool: step 2
    /// reads the key images of every entry under [`ReadScope::Held`], and
    /// of the shown entries only under [`ReadScope::Shown`]. Both maps
    /// answer in one lookup, so the walk costs the same whatever this node
    /// holds unshown. It changes nothing in the pool.
    ///
    /// # Errors
    ///
    /// The chain's, through the door ([`PoolFault`]).
    pub(super) fn walk_fresh<'id, V: ChainView<'id>>(
        &self,
        tx: &Transaction,
        scope: ReadScope,
        step1: Step1,
        chain: &V,
        at: &AtTip,
        policy: &AdmissionPolicy,
    ) -> Result<Walked, PoolFault<V::Fault>> {
        // CEN-M10's rising minimum, before the door's crypto: a full pool
        // holds nothing it would give up for a candidate paying no more per
        // weight than its cheapest admitted entry.
        let weight = u64::try_from(tx.weight()).unwrap_or(u64::MAX);
        let rate = FeeRate::new(fee_paid(tx), weight);
        if self.room_for(weight, rate).is_none() {
            return Ok(Walked::PoolFull);
        }
        // A step 1 that already refused is the door's answer. It is not run
        // again. One that passed is the prior `judge` reuses while its claim
        // holds.
        let prior = match step1 {
            Step1::Prepared(Err(refused)) => {
                return Ok(Walked::Refused(Judged::Stateless(refused)));
            }
            Step1::Prepared(Ok(pass)) => Some(pass),
            Step1::Judge(prior) => prior,
        };
        let key_images = match scope {
            ReadScope::Held => &self.key_images,
            ReadScope::Shown => &self.shown_images,
        };
        let judged = door::judge(
            tx,
            chain,
            at,
            key_images,
            self.network(),
            policy,
            Kept {
                pass: prior,
                ..Kept::default()
            },
        )
        .map_err(PoolFault::door)?;
        let Judged::Admitted { pass, against, .. } = judged else {
            return Ok(Walked::Refused(judged));
        };
        let Some(evicted) = self.room_for(weight, rate) else {
            return Ok(Walked::PoolFull);
        };
        Ok(Walked::Room {
            kept: Box::new(Kept::admitted(&pass, &against)),
            evicted,
            work: FreshWork { sealed: () },
        })
    }
}
