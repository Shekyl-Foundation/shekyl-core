// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The foreground gauge of a wallet's staking work: one object per wallet
//! (`ENGINE_CADENCE_DRIVER.md` §3, "user work always wins").
//!
//! User-initiated staking operations, the closed set [`UserPendingPost`],
//! register for their whole span through [`ForegroundSession::enter`]. The
//! cadence's exit-drain leg reads the gauge and yields its fire while one is
//! in flight ([`PendingPostGate::foreground_in_flight`]), so a background
//! drain never takes a coin a user's operation is selecting.
//!
//! The stake lifecycle's owner does not read the gauge. It is the one
//! writer of the pending file and takes one ask at a time, so a user's
//! request and the owner's own sends are already in one order
//! (`STAKE_LIFECYCLE.md`). A bond post's send is never moved by it either:
//! that schedule is decorrelation-pinned (privacy over convenience,
//! `00-mission.mdc` priority 2), and a send that dodged a foreground
//! operation would let wallet activity modulate the decorrelation offset.
//! Ordinary transfers (`build_pending_tx`) are outside the gauge's domain:
//! they select from the wallet ledger under `output_locks`, while staking
//! sends spend persona coins, a disjoint pool.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

/// Closed set of user-initiated pending-post operations. The yield rule
/// is this set: a background claim yields while any of these is in flight.
///
/// Adding a fourth user pending-post facade is adding a variant here **and**
/// calling [`ForegroundSession::enter`] at that facade. A variant with no
/// call site fails `dead_code`; a facade that skips `enter` never raises
/// the gauge — and `enter` is the only constructor that does.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UserPendingPost {
    Unstake,
    CollectUnstaked,
    /// The `stake` entry (`StakeFacade::stake`).
    Stake,
}

/// The wallet's foreground-operation gauge. See the module docs.
pub(crate) struct PendingPostGate {
    /// Count of user-initiated staking operations currently in flight. Read
    /// by the exit-drain leg's yield rule.
    foreground_ops: AtomicUsize,
}

impl PendingPostGate {
    /// A fresh gate: gauge zero. One per wallet, minted at engine
    /// construction and cloned (as an `Arc`) into every facade.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            foreground_ops: AtomicUsize::new(0),
        })
    }

    /// Whether any user-initiated staking operation is in flight. A reading
    /// is advisory: an operation may begin right after it.
    pub(crate) fn foreground_in_flight(&self) -> bool {
        self.foreground_ops.load(Ordering::Acquire) > 0
    }
}

/// RAII registration of one [`UserPendingPost`] on the foreground gauge.
/// Dropping it (any exit path, including error returns and panics)
/// deregisters the operation.
#[must_use = "dropping this ends the foreground yield-rule registration"]
pub(crate) struct ForegroundSession {
    gate: Arc<PendingPostGate>,
    kind: UserPendingPost,
}

impl ForegroundSession {
    /// Register `kind` on `gate` for the lifetime of the returned session.
    /// Callers hold the session across their whole span, selection and
    /// assembly included, so the exit-drain leg's yield rule sees all of it.
    ///
    /// This is the only constructor that raises the gauge.
    pub(crate) fn enter(kind: UserPendingPost, gate: &Arc<PendingPostGate>) -> Self {
        tracing::trace!(?kind, "foreground pending-post registered");
        gate.foreground_ops.fetch_add(1, Ordering::AcqRel);
        Self {
            gate: Arc::clone(gate),
            kind,
        }
    }
}

impl Drop for ForegroundSession {
    fn drop(&mut self) {
        tracing::trace!(kind = ?self.kind, "foreground pending-post released");
        self.gate.foreground_ops.fetch_sub(1, Ordering::AcqRel);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gauge_tracks_session_lifetimes_including_nesting() {
        let gate = PendingPostGate::new();
        assert!(!gate.foreground_in_flight(), "fresh gate reads idle");

        let outer = ForegroundSession::enter(UserPendingPost::CollectUnstaked, &gate);
        assert!(gate.foreground_in_flight());

        // A second concurrent user operation nests; the gauge stays raised
        // until BOTH end (a count, not a flag).
        let inner = ForegroundSession::enter(UserPendingPost::Unstake, &gate);
        drop(outer);
        assert!(
            gate.foreground_in_flight(),
            "one live operation must keep the gauge raised"
        );
        drop(inner);
        assert!(
            !gate.foreground_in_flight(),
            "all guards dropped reads idle"
        );
    }

    #[test]
    fn session_deregisters_on_unwind() {
        let gate = PendingPostGate::new();
        let gate_for_panic = Arc::clone(&gate);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(move || {
            let _fg = ForegroundSession::enter(UserPendingPost::Stake, &gate_for_panic);
            panic!("assembly failed mid-flight");
        }));
        assert!(result.is_err());
        assert!(
            !gate.foreground_in_flight(),
            "a panicking foreground op must not wedge the exit-drain leg forever"
        );
    }

    /// Exhaustiveness: every [`UserPendingPost`] variant has an
    /// [`ForegroundSession::enter`] site in its facade. Adding a variant
    /// without updating this match is a compile error; a match arm whose
    /// needle is missing from the named file is the yield-rule hole
    /// (a facade that never registers).
    #[test]
    fn each_variant_has_an_enter_site() {
        let pins = [
            (
                UserPendingPost::Unstake,
                "unstake_facade.rs",
                include_str!("unstake_facade.rs"),
            ),
            (
                UserPendingPost::CollectUnstaked,
                "collect.rs",
                include_str!("collect.rs"),
            ),
            (
                UserPendingPost::Stake,
                "stake_services.rs",
                include_str!("stake_services.rs"),
            ),
        ];
        for (kind, file, source) in pins {
            let token = match kind {
                UserPendingPost::Unstake => "UserPendingPost::Unstake",
                UserPendingPost::CollectUnstaked => "UserPendingPost::CollectUnstaked",
                UserPendingPost::Stake => "UserPendingPost::Stake",
            };
            // ONE needle binding the variant to the call, not two unbound
            // ones. `contains(token) && contains("ForegroundSession::enter")`
            // asserts that both strings appear SOMEWHERE in a thousand-line
            // file, never that they are the same site — so a file could hold
            // the variant in an unrelated match arm and an `enter` call for a
            // DIFFERENT variant and satisfy the pin with no registration for
            // this one. A file pinned for two variants is where that bites:
            // under the two-needle form, one surviving `enter` site would
            // cover both rows.
            //
            // It held only because the variant path happens to appear nowhere
            // in these files except inside its own `enter(` call — a property
            // of today's code, not of the gate. The original comment reasoned
            // about DOC mentions ("docs use the type name, not the variant");
            // a match arm is not a doc, and that is the gap this closes.
            let enter_site = format!("ForegroundSession::enter({token}");
            assert!(
                source.contains(&enter_site),
                "{file}: `{token}` has no ForegroundSession::enter site — \
                 the exit-drain leg will race this user operation \
                 (ENGINE_CADENCE_DRIVER.md §3)"
            );
        }
    }
}
