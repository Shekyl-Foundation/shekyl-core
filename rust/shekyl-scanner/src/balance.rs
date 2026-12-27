// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The balance and its legs (A17; Rick, 2026-11-15).
//!
//! **balance = spendable + syncing + incoming**:
//!
//! - **spendable** — what a send could use at the wallet's synced tip:
//!   the classifier's `Spendable` ([`TransferDetails::state`]), whose
//!   membership path the wallet's curve tree can serve.
//! - **syncing** — spendable by that rule, but not yet: the wallet's curve
//!   tree has not registered the output yet (after open, before the first
//!   refresh registers what the wallet holds, or while it catches up). A
//!   send leaves it out (`CA-7`), so the balance shows it as not spendable
//!   yet, still syncing, and the spendable leg never shrinks silently
//!   (Rick, 2026-12-05; rule 82).
//! - **incoming** — received outputs not yet spendable by that rule, plus
//!   the change of each in-flight send of this wallet, from dispatch until
//!   the change output is scanned; from then it is a received output,
//!   counted by the rule. [`BalanceSummary::incoming_wait`] is the blocks
//!   until the soonest on-chain incoming output becomes spendable, absent
//!   (not zero) when no incoming output is on chain.
//!
//! Beside the balance, never in it: **outgoing**, Σ (recipients + fee) of
//! the in-flight sends, and **unspendable**, outputs that are this wallet's
//! but whose leaf does not open to its keys. An in-flight send's inputs
//! are in no leg: their value is that send's outgoing plus its change.
//!
//! Whether the tree serves an output is the engine's to say, not the
//! ledger's: [`BalanceSummary::compute`] takes it as a predicate, and
//! [`BalanceSummary::compute_all_served`] is the ledger-only reading that
//! counts every spendable output as served.

use std::collections::BTreeSet;

use shekyl_engine_state::{
    InFlightSpendLocks, OutputState, Readiness, SendJournalBlock, SpendHorizon, SpendReadiness,
};
use shekyl_types::{BlockCount, BlockHeight};
use shekyl_units::AtomicUnits;

use crate::transfer::TransferDetails;

/// The balance's legs at one synced tip. Each holds one quantity, and no
/// field is a sum of others: [`Self::balance`] is computed from them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BalanceSummary {
    /// What a send could use now.
    pub spendable: AtomicUnits,
    /// Spendable by the rule, and not yet: the wallet's curve tree cannot
    /// serve its membership path yet. In the balance.
    pub syncing: AtomicUnits,
    /// Received and not yet spendable, plus in-flight sends' change.
    pub incoming: AtomicUnits,
    /// Blocks until the soonest on-chain incoming output is spendable;
    /// `None` when no incoming output is on chain (only change in flight,
    /// or nothing incoming).
    pub incoming_wait: Option<BlockCount>,
    /// Σ (recipients + fee) of the in-flight sends. Beside the balance.
    pub outgoing: AtomicUnits,
    /// This wallet's but never spendable by it. Beside the balance.
    pub unspendable: AtomicUnits,
}

/// Accumulate a balance bucket. A wallet's unspent total is bounded by the
/// money supply (`< u64::MAX` atomic units), so overflow here is not a
/// reachable condition for valid state — it is corrupted-state evidence and
/// must surface loudly (per ATOMIC_UNITS_NEWTYPE.md §7.2: `None` is a bug,
/// never `unwrap_or(ZERO)`).
fn accumulate(bucket: AtomicUnits, amount: AtomicUnits) -> AtomicUnits {
    bucket
        .checked_add(amount)
        .expect("balance overflow: unspent output total exceeds u64 atomic units (corrupted state)")
}

impl BalanceSummary {
    /// The balance: spendable + syncing + incoming.
    #[must_use]
    pub fn balance(&self) -> AtomicUnits {
        accumulate(accumulate(self.spendable, self.syncing), self.incoming)
    }

    /// [`Self::compute`] with every spendable output served: the ledger's
    /// reading, for a caller with no curve tree to ask.
    #[must_use]
    pub fn compute_all_served(
        transfers: &[TransferDetails],
        horizon: SpendHorizon,
        journal: &SendJournalBlock,
    ) -> Self {
        Self::compute(transfers, horizon, journal, |_, _| true)
    }

    /// The legs of `transfers` at `horizon`, with `journal`'s in-flight
    /// sends. Every unspent row is classified once
    /// ([`TransferDetails::state`]); an in-flight send ([`shekyl_engine_state::SendRecord::is_in_flight`])
    /// adds its outgoing and its change until one of its inputs is spent in
    /// `transfers` — the scan that marks an input spent is the scan that
    /// receives the change, so from then the change is a row like any
    /// other.
    #[must_use]
    ///
    /// `served` says whether the wallet's curve tree can serve an output's
    /// membership path for a spend at `horizon`; a spendable output it
    /// cannot is `syncing`.
    pub fn compute(
        transfers: &[TransferDetails],
        horizon: SpendHorizon,
        journal: &SendJournalBlock,
        served: impl Fn(SpendHorizon, &TransferDetails) -> bool,
    ) -> Self {
        let locks = journal.spend_locks();
        // The in-flight sends' inputs (the lock set's keys) that a scan has
        // already spent. Walked only when a send is in flight, which the
        // common read has none of.
        let scanned: BTreeSet<u64> = if locks.is_empty() {
            BTreeSet::new()
        } else {
            transfers
                .iter()
                .filter(|td| td.spent && locks.contains(td.global_output_index))
                .map(|td| td.global_output_index.to_raw())
                .collect()
        };

        // The rule is resolved once; each arm runs the one walk, built per
        // rule, so no row tests it (`hot_path_bench_balance_compute`).
        let mut summary = match horizon.readiness() {
            SpendReadiness::TreeOnly(r) => Self::walk(transfers, r, &locks, &served),
            SpendReadiness::TreeAndDepth(r) => Self::walk(transfers, r, &locks, &served),
        };
        summary.add_in_flight(journal, &scanned);
        summary
    }

    /// The on-chain legs of `transfers` under one resolved rule: every row
    /// classified once, the soonest incoming output measured once after
    /// the walk.
    ///
    /// Not inlined: each rule's walk is a function of its own, so its loop
    /// keeps the legs and the soonest height in registers. Inlined, the two
    /// walks share [`Self::compute`]'s registers and the loop spills them,
    /// 168,532 instructions at 10,000 rows against 151,057
    /// (`hot_path_bench_balance_compute`).
    #[inline(never)]
    fn walk<R: Readiness>(
        transfers: &[TransferDetails],
        readiness: R,
        locks: &InFlightSpendLocks,
        served: &impl Fn(SpendHorizon, &TransferDetails) -> bool,
    ) -> Self {
        let horizon = readiness.horizon();
        // The legs are summed in locals and written once, so the loop keeps
        // them in registers (`hot_path_bench_balance_compute`).
        let (mut spendable, mut syncing, mut incoming, mut unspendable) = (
            AtomicUnits::ZERO,
            AtomicUnits::ZERO,
            AtomicUnits::ZERO,
            AtomicUnits::ZERO,
        );
        // The soonest incoming output, as the rule keeps it
        // ([`Readiness::sooner`]).
        let mut soonest: Option<BlockHeight> = None;
        for td in transfers {
            let amount = td.amount();
            match td.state(readiness, locks) {
                OutputState::Spent | OutputState::InFlight => {}
                OutputState::Unspendable => unspendable = accumulate(unspendable, amount),
                OutputState::Incoming => {
                    incoming = accumulate(incoming, amount);
                    soonest = Some(readiness.sooner(soonest, td.block_height, td.eligible_height));
                }
                OutputState::Spendable if served(horizon, td) => {
                    spendable = accumulate(spendable, amount);
                }
                OutputState::Spendable => syncing = accumulate(syncing, amount),
            }
        }
        Self {
            spendable,
            syncing,
            incoming,
            incoming_wait: soonest.map(|least| readiness.incoming_wait(least)),
            outgoing: AtomicUnits::ZERO,
            unspendable,
        }
    }

    /// The balance of a wallet that has scanned nothing. It holds no
    /// outputs, so only `journal`'s in-flight sends count, and there is no
    /// tip to classify against.
    #[must_use]
    pub fn unscanned(journal: &SendJournalBlock) -> Self {
        let mut summary = Self::default();
        summary.add_in_flight(journal, &BTreeSet::new());
        summary
    }

    /// Add each in-flight send's outgoing and change, unless a scan has
    /// spent one of its inputs (`scanned`), from which point its change is
    /// an ordinary row.
    fn add_in_flight(&mut self, journal: &SendJournalBlock, scanned: &BTreeSet<u64>) {
        for (_, row) in journal.in_flight() {
            if row
                .inputs
                .iter()
                .any(|input| scanned.contains(&input.gindex))
            {
                continue;
            }
            let outgoing = row
                .outgoing_amount()
                .expect("a recorded send's recipients and fee fit u64 (corrupted state)");
            self.outgoing = accumulate(self.outgoing, AtomicUnits::from_raw(outgoing));
            self.incoming = accumulate(self.incoming, AtomicUnits::from_raw(row.change_amount));
        }
    }
}

#[cfg(test)]
#[path = "balance_tests.rs"]
mod tests;
