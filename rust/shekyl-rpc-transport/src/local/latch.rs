// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One target's refusal, and the order of the dials that look at it.
//!
//! Dials end in no set order. The dial begun later took the newer look, so
//! each dial takes a [`DialTicket`] as it begins and every dial that ends
//! reports through [`Latch::finish`], the one writer. Of the dials that
//! have finished, the one begun last decides:
//!
//! - [`Verdict::Refusal`] stores that fault;
//! - [`Verdict::Pass`] clears the fault, and only the keeper's re-check
//!   says so;
//! - [`Verdict::Spend`] records that this dial ended with nothing to
//!   store. An older refusal cannot land after it, and a refusal that
//!   already stands stays.
//!
//! A call that meets a standing refusal takes no ticket and does not dial
//! ([`Latch::begin_meeting`]). The keeper's re-check always dials
//! ([`Latch::begin_recheck`]).

use std::sync::Arc;

use super::LocalFault;

/// The place of one dial in the order dials began.
///
/// Hand it back to [`Latch::finish`] when the dial ends. A ticket that
/// never finishes took no look, and an older dial may still write.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct DialTicket(u64);

/// What a finished dial does to the latch when it is the newest to finish.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) enum Verdict {
    /// Store this refusal: a failed peer check, or a service at this computer.
    Refusal(LocalFault),
    /// Clear the refusal. Only the keeper's passing re-check produces this.
    Pass,
    /// This dial ended with no refusal to store: a call or a program dial
    /// that got through, or a fault that is not a refusal. The ticket is
    /// spent so an older look cannot write, and a standing refusal stays.
    Spend,
}

/// The latch after [`Latch::finish`] folded one dial in.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Fold {
    /// This dial is the newest to have finished.
    newest: bool,
    /// The refusal standing after the fold.
    refusal: Option<LocalFault>,
}

impl Fold {
    /// The keeper's answer once its dial has been folded in.
    ///
    /// The newest dial reports its own outcome. A newer dial that left a
    /// refusal standing is that refusal: the keeper reports what a later
    /// call will meet. A stale refusal — one this dial met, and a newer
    /// dial has already left the latch clear — is not reported. Any other
    /// look that lost the race reports itself, so "no node there" stays
    /// distinguishable from a pass.
    pub(super) fn keeper_answer(
        self,
        dialled: Result<(), LocalFault>,
        verdict: &Verdict,
    ) -> Result<(), LocalFault> {
        if self.newest {
            return dialled;
        }
        if let Some(refusal) = self.refusal {
            return Err(refusal);
        }
        if matches!(verdict, Verdict::Refusal(_)) {
            return Ok(());
        }
        dialled
    }
}

/// A target's latch. Every clone of a [`super::LocalRpc`] shares one, and
/// so does its [`super::LatchKeeper`].
#[derive(Clone, Debug, Default)]
pub(super) struct Latch(Arc<std::sync::Mutex<State>>);

/// What a [`Latch`] holds.
#[derive(Debug, Default)]
struct State {
    /// The refusal standing.
    refusal: Option<LocalFault>,
    /// The last ticket given: the last dial begun.
    begun: u64,
    /// The ticket of the newest dial to have finished.
    finished: u64,
}

impl Latch {
    /// The latch's state. A poisoned lock still holds the last verdict
    /// written.
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The refusal standing, if one does.
    pub(super) fn refusal(&self) -> Option<LocalFault> {
        self.state().refusal.clone()
    }

    /// Begin a dial that meets the latch. A standing refusal is returned
    /// and no ticket is given, so nothing is dialled. Otherwise this
    /// dial's ticket.
    pub(super) fn begin_meeting(&self) -> Result<DialTicket, LocalFault> {
        let mut state = self.state();
        match &state.refusal {
            Some(refusal) => Err(refusal.clone()),
            None => Ok(state.issue()),
        }
    }

    /// Begin the keeper's re-check, the dial that does not meet the latch.
    /// Its ticket.
    pub(super) fn begin_recheck(&self) -> DialTicket {
        self.state().issue()
    }

    /// Fold in the verdict of the dial `ticket` began.
    ///
    /// The verdict is written only when no dial begun later has already
    /// finished. [`Verdict::Spend`] writes that fact and nothing else: the
    /// ticket is spent, and a refusal already standing stays.
    pub(super) fn finish(&self, ticket: DialTicket, verdict: &Verdict) -> Fold {
        let mut state = self.state();
        let newest = ticket.0 > state.finished;
        if newest {
            match verdict {
                Verdict::Refusal(fault) => state.refusal = Some(fault.clone()),
                Verdict::Pass => state.refusal = None,
                Verdict::Spend => {}
            }
            state.finished = ticket.0;
        }
        Fold {
            newest,
            refusal: state.refusal.clone(),
        }
    }
}

impl State {
    /// The next ticket. One is given per dial that actually looks, and a
    /// dial is a connection. At one a microsecond, issuing `u64::MAX` of
    /// them would take some 580,000 years, so the count does not reach the
    /// saturation of [`u64::saturating_add`], which would stop later
    /// verdicts landing rather than reorder them.
    fn issue(&mut self) -> DialTicket {
        self.begun = self.begun.saturating_add(1);
        DialTicket(self.begun)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer_check() -> LocalFault {
        LocalFault::PeerCheck("not this account's".to_owned())
    }

    fn not_running() -> LocalFault {
        LocalFault::NotRunning {
            node: "regtest".to_owned(),
        }
    }

    fn refused(standing: &Option<LocalFault>) -> bool {
        matches!(standing, Some(LocalFault::PeerCheck(_)))
    }

    /// **The last dial begun decides, and every finished dial spends its
    /// place.** Each interleaving the latch must hold:
    ///
    /// - a refusal that ends after a pass begun later has finished is not
    ///   stored, and the keeper reports the clear latch;
    /// - a pass that ends after a refusal begun later has finished clears
    ///   nothing, and the keeper reports that refusal;
    /// - of two re-checks, the later begun decides, whichever ends last;
    /// - a refusal that ends after a dial begun later has spent its ticket
    ///   is not stored;
    /// - a spend does not clear a refusal that already stands;
    /// - a look that found no node, overtaken by a newer refusal, reports
    ///   that refusal;
    /// - two looks that found no node: the older reports its own fault;
    /// - while a refusal stands, a dial that meets the latch is given no
    ///   ticket.
    ///
    /// Red edits, one assertion each:
    ///
    /// - in [`Latch::finish`], ignore [`Verdict::Spend`] (the spent newer
    ///   dial);
    /// - in [`Fold::keeper_answer`], always return the dial's own outcome
    ///   (the stale refusal).
    #[test]
    fn the_last_dial_begun_decides_the_latch() {
        let latch = Latch::default();
        let older = latch.begin_recheck();
        let newer = latch.begin_recheck();
        assert!(latch.finish(newer, &Verdict::Pass).newest);
        let stale = Verdict::Refusal(peer_check());
        let fold = latch.finish(older, &stale);
        assert!(!fold.newest);
        assert!(latch.refusal().is_none(), "a stale refusal is not stored");
        assert!(
            fold.keeper_answer(Err(peer_check()), &stale).is_ok(),
            "a stale refusal is not reported as standing"
        );

        let latch = Latch::default();
        let older = latch.begin_recheck();
        let newer = latch.begin_meeting().expect("nothing latched");
        assert!(refused(
            &latch.finish(newer, &Verdict::Refusal(peer_check())).refusal
        ));
        let fold = latch.finish(older, &Verdict::Pass);
        assert!(
            refused(&latch.refusal()),
            "a pass overtaken by a later refusal clears nothing"
        );
        assert!(
            refused(&fold.keeper_answer(Ok(()), &Verdict::Pass).err()),
            "the keeper reports the refusal the later dial stored"
        );

        let latch = Latch::default();
        let first = latch.begin_recheck();
        let second = latch.begin_recheck();
        assert!(refused(
            &latch
                .finish(second, &Verdict::Refusal(peer_check()))
                .refusal
        ));
        assert!(
            refused(&latch.finish(first, &Verdict::Pass).refusal),
            "the earlier re-check's pass does not undo the later's refusal"
        );

        let latch = Latch::default();
        let first = latch.begin_recheck();
        let second = latch.begin_recheck();
        assert!(latch.finish(second, &Verdict::Pass).refusal.is_none());
        assert!(
            latch
                .finish(first, &Verdict::Refusal(peer_check()))
                .refusal
                .is_none(),
            "the earlier re-check's refusal does not undo the later's pass"
        );

        let latch = Latch::default();
        let older = latch.begin_recheck();
        let newer = latch.begin_meeting().expect("nothing latched");
        assert!(latch.finish(newer, &Verdict::Spend).newest);
        let stale = Verdict::Refusal(peer_check());
        let fold = latch.finish(older, &stale);
        assert!(
            latch.refusal().is_none(),
            "a newer dial that spent its ticket keeps the older refusal from landing"
        );
        assert!(fold.keeper_answer(Err(peer_check()), &stale).is_ok());

        let latch = Latch::default();
        let older = latch.begin_meeting().expect("nothing latched");
        let newer = latch.begin_recheck();
        assert!(refused(
            &latch.finish(newer, &Verdict::Refusal(peer_check())).refusal
        ));
        let fold = latch.finish(older, &Verdict::Spend);
        assert!(
            refused(&latch.refusal()),
            "a spent ticket does not clear a refusal that already stands"
        );
        assert!(refused(
            &fold
                .keeper_answer(Err(not_running()), &Verdict::Spend)
                .err()
        ));

        let latch = Latch::default();
        let older = latch.begin_recheck();
        let newer = latch.begin_recheck();
        assert!(latch.finish(newer, &Verdict::Spend).newest);
        let fold = latch.finish(older, &Verdict::Spend);
        assert_eq!(
            fold.keeper_answer(Err(not_running()), &Verdict::Spend)
                .expect_err("no pass was established"),
            not_running()
        );

        let latch = Latch::default();
        let issued = latch.begin_meeting().expect("nothing latched");
        latch.finish(issued, &Verdict::Refusal(peer_check()));
        assert!(
            matches!(latch.begin_meeting(), Err(LocalFault::PeerCheck(_))),
            "a latched refusal is given no ticket"
        );
        let recheck = latch.begin_recheck();
        assert_eq!(
            recheck.0,
            issued.0.saturating_add(1),
            "the refused meeting took no ticket"
        );
    }
}
