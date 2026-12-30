// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`LedgerState`]: the wallet's confirmed-chain state, which the ledger
//! owner holds ([`super::ledger_owner`], `OWNERSHIP_ROUND.md` `OW-R5`
//! package 1).
//!
//! # Aggregation rationale (`STAGE_1_PR_2_LEDGER_ENGINE.md` §3.3)
//!
//! [`WalletLedger`] (the persisted scanner-derived slice) and
//! [`LedgerIndexes`] (the runtime-only index projection rebuilt at every
//! open) are changed together by the merge body in
//! `apply_scan_result_to_state`. The 2026-04-25 `RuntimeWalletState audit`
//! Decision Log entry establishes that the indexes shadow `WalletLedger`'s
//! outputs and must not drift from them; one owner holding both is the
//! structural guarantee of that invariant.

use shekyl_engine_state::{LedgerIndexes, WalletLedger};

/// The wallet's confirmed-chain state, paired with the runtime-only
/// [`LedgerIndexes`] derived from it.
///
/// The ledger owner's state ([`LedgerActor`](super::ledger_owner::LedgerActor)).
/// Both fields are changed together by the merge body in
/// [`super::merge::apply_scan_result_to_state`]; the matured-output index in
/// [`LedgerIndexes`] is the index projection of [`WalletLedger`]'s outputs
/// and must not drift from it. One owner holds both, so no reader sees one
/// without the other.
pub(crate) struct LedgerState {
    /// The persisted wallet-state slice the merge body writes and
    /// the projection methods (`balance`, `snapshot`) read.
    pub(crate) ledger: WalletLedger,
    /// Runtime indexes derived from `ledger`. Changed together with
    /// `ledger`; rebuilt on every `Engine::open*`.
    pub(crate) indexes: LedgerIndexes,
    /// Slots the bond watch adopted into `bonded_slots` **this session**
    /// (SA-R-6). Session-scoped, never persisted: Model D drops the seed
    /// after `assemble`, so a mid-session adoption cannot derive its
    /// persona or reach the StakeEngine actor's spawn-time held set — the
    /// recovered bond becomes operational only at the next open, and this
    /// set is what lets the staking status surface say so (rule 82)
    /// instead of leaving the wallet claiming staker-hood while every
    /// staking op fails. Empties naturally at reopen (fresh state).
    pub(crate) slots_adopted_this_session: std::collections::BTreeSet<u32>,
    /// When a dispatched send ends in this session
    /// ([`SendEndRule`](shekyl_engine_state::SendEndRule)): the consensus age
    /// limit and the session's reorg depth, which a session override can
    /// raise. Fixed at open, since the overrides are; read by the merge's
    /// end step and by the watchdog's answer to a refusal, so both apply one
    /// rule.
    pub(crate) send_end: shekyl_engine_state::SendEndRule,
    /// The hash of the release outputs each watched slot's join must
    /// register, derived from the seed at open and never stored
    /// ([`ExpectedExitOutputs`](super::bond_watch::ExpectedExitOutputs)).
    /// The merge compares each sighting with it, and the release reads it.
    pub(crate) expected_exit_outputs: super::bond_watch::ExpectedExitOutputs,
}

impl LedgerState {
    /// The opened wallet's state, with the session's send end rule
    /// ([`Self::send_end`]) and the hashes its seed gives its watched slots
    /// ([`Self::expected_exit_outputs`]). Nothing adopted yet this session.
    pub(crate) fn new(
        ledger: WalletLedger,
        indexes: LedgerIndexes,
        send_end: shekyl_engine_state::SendEndRule,
        expected_exit_outputs: super::bond_watch::ExpectedExitOutputs,
    ) -> Self {
        Self {
            ledger,
            indexes,
            slots_adopted_this_session: std::collections::BTreeSet::new(),
            send_end,
            expected_exit_outputs,
        }
    }

    /// An empty wallet's state under the default reorg depth, for tests.
    #[cfg(any(test, feature = "test-helpers"))]
    pub(crate) fn empty_for_test() -> Self {
        Self::new(
            WalletLedger::empty(),
            LedgerIndexes::empty(),
            super::pscan::end_date::send_end_rule(
                shekyl_engine_state::WalletSafetyConstants::DEFAULTS.max_reorg_depth,
            ),
            super::bond_watch::ExpectedExitOutputs::default(),
        )
    }

    /// Whether bond-watch adopted a slot this session.
    ///
    /// The only definition of `recovery_pending_reopen`: a non-empty
    /// [`Self::slots_adopted_this_session`].
    pub(crate) fn recovery_pending_reopen(&self) -> bool {
        !self.slots_adopted_this_session.is_empty()
    }

    /// The merge's ledger post-passes, under this session's send end rule
    /// ([`WalletLedger::reconcile_after_scan_merge`]): retention, the
    /// send-journal edges, then the end step. The one call the merge makes,
    /// so the rule a merge applies is the one the session opened with.
    pub(crate) fn reconcile_after_scan_merge(
        &mut self,
        reorg_fork_height: Option<shekyl_types::BlockHeight>,
    ) {
        self.ledger
            .reconcile_after_scan_merge(reorg_fork_height, self.send_end);
    }
}
