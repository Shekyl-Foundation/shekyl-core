// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Coordination gate for the pending-post family (bond posts, emission
//! claims, drains, releases) — one object per wallet carrying the family's
//! cross-writer disciplines:
//!
//! 1. **The write lock** (WI-3 §3.3): every load→modify→seal cycle over the
//!    `.wallet.pending` sibling seal serializes on the one async mutex held
//!    here, exactly as the bare `Arc<Mutex<()>>` it replaces did. The
//!    [`PendingPostStore`](super::pscan::dispatch::PendingPostStore) is the
//!    sole consumer of the lock; nothing else takes it. The lock guards the
//!    store's [`Coverage`] too: whether the seal's current contents are
//!    covered by a save confirmed in this process (Rick, 2026-11-19), and the
//!    release counter the last save carried, which the file takes with it
//!    when it goes ([`SealState`]). The stores are rebuilt per call, so both
//!    live here, once per wallet, and only a holder of the lock reads or
//!    writes them.
//! 2. **The foreground session** (`ENGINE_CADENCE_DRIVER.md` §3, "user work
//!    always wins"): user-initiated pending-post operations — the closed
//!    set [`UserPendingPost`] — register themselves for their whole
//!    assemble→seal span via [`ForegroundSession::enter`]. The cadence
//!    driver's epoch-claim leg reads the gauge twice: a cheap pre-assembly
//!    skip, and the authoritative check **inside** its seal's critical
//!    section. Because snapshot reads and seals all serialize on the write
//!    lock above, that in-seal check gives the ruling exactly: a foreground
//!    operation that has begun before the leg seals forces the leg to yield;
//!    one that begins after the leg's seal reads the post-seal reservation
//!    set and selects around it. Neither direction can surface `InputRaced`
//!    to the user from a background claim.
//! 3. **The claims-first order** (`MARKET_STAKE_ENTRY.md` SL-D13, build
//!    condition 1): a persona's claim, its exit and its exit drain spend the
//!    same two coins, so the claims it is owed go first. The epoch-claim leg
//!    records each evaluation that found none owed, with the settlement
//!    epoch of the chain state it read
//!    ([`PendingPostGate::record_no_claim_owed`]), and the exit and the drain
//!    each take that record as evidence ([`NoClaimOwed`]).
//! 4. **The offer book** ([`OfferBook`]): what the node last answered to each
//!    sealed record this session sent. The seams that send one first and the
//!    dispatch tick that offers it again share it, so a record has one owner
//!    of its next offer (`pscan/offer.rs`).
//!
//! The gauge is deliberately **not** consulted by the WI-3 bond dispatch
//! driver: its send schedule is decorrelation-pinned (privacy over
//! convenience, `00-mission.mdc` priority 2), and moving a send to dodge a
//! foreground assembly would let wallet activity modulate the decorrelation
//! offset. Ordinary transfers (`build_pending_tx`) are structurally outside
//! this gate's domain: they select from the wallet ledger under
//! `output_locks`, while the pending-post family reserves persona funding
//! gindexes — disjoint pools, no race to arbitrate.

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_types::PSlot;

use super::pscan::offer::OfferBook;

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

/// Whether the pending seal's current contents are covered by a save
/// confirmed in this process (Rick, 2026-11-19).
///
/// Any confirmed save of the file covers every record in it; a save whose
/// durability is not confirmed uncovers it. A gate starts
/// [`Coverage::Uncovered`]: what a process loads from disk is covered only
/// once a save of it confirms here, which the open's one save
/// (`PendingPostStore::cover_at_open`) attempts before any driver sends.
/// Records read back from an uncovered seal are never sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Coverage {
    /// The last save of the seal in this process was confirmed.
    Covered,
    /// No save of the seal's current contents has been confirmed in this
    /// process.
    Uncovered,
}

/// What this process knows of the pending seal beyond its bytes. Read and
/// written only under the gate's lock.
#[derive(Debug)]
pub(crate) struct SealState {
    coverage: Coverage,
    /// The release counter of the last save
    /// (`PendingPostBlock::generation`). The seal is removed when nothing in
    /// it is live, and an assembly that read its snapshot before that must
    /// still find the counter moved, so the count outlives the file here.
    generation: u64,
}

impl SealState {
    fn new(coverage: Coverage) -> Self {
        Self {
            coverage,
            generation: 0,
        }
    }

    pub(crate) fn coverage(&self) -> Coverage {
        self.coverage
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// Record a save of the seal, which carried release counter `generation`.
    pub(crate) fn saved(&mut self, coverage: Coverage, generation: u64) {
        self.coverage = coverage;
        self.generation = self.generation.max(generation);
    }
}

/// Per-wallet coordination for the pending-post family: the seal write lock
/// plus the foreground-operation gauge. See the module docs for both roles.
pub(crate) struct PendingPostGate {
    /// The WI-3 §3.3 writer mutex over the `.wallet.pending` seal, and the
    /// [`SealState`] it guards.
    write_lock: tokio::sync::Mutex<SealState>,
    /// Count of user-initiated pending-post operations currently in flight
    /// (assemble→seal span). Read by the epoch-claim leg's yield rule.
    foreground_ops: AtomicUsize,
    /// Per persona, the settled epoch at which the epoch-claim leg last
    /// evaluated it and found no claim owed. Session-scoped: a reopened
    /// wallet evaluates again before it exits or drains anything.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    no_claim_owed: Mutex<BTreeMap<PSlot, u64>>,
    /// What the node answered to this session's offers of the sealed
    /// records, written by every seam that sends one and read by the
    /// dispatch tick, which offers the unjudged ones again.
    pub(crate) offers: OfferBook,
}

/// Evidence that a stopped persona is owed no claim: the epoch-claim leg
/// evaluated it at the settled epoch it was asked about, and found nothing
/// claimable or a reward that does not exceed its own fee.
///
/// The exit and the exit drain take it, so neither can be built while a claim
/// is owed (`MARKET_STAKE_ENTRY.md` SL-D13, build condition 1): an exit first
/// would spend the coins the claim needs, and a drain first would leave it no
/// coins at all. A claim already sent is not evidence: it holds the coins
/// until it confirms, and the leg evaluates the persona again.
///
/// The evidence carries the settlement epoch of the chain state the claim
/// leg read: the epoch of the block after the tip it read, the basis the
/// claim source and the release's cooldown both use. A persona that has
/// stopped earns no new epoch, and its release is first legal in the block
/// right after the fold that makes its last served epoch claimable (the
/// cooldown is the slash grace plus one). So evidence read in the epoch the
/// release connects in, or later, was read after that fold and counted that
/// epoch; evidence read in an earlier epoch may not have, and the exit
/// refuses it (`ReleaseNotReady::ClaimsReadInAnEarlierEpoch`;
/// `STAKE_LIFECYCLE.md` §4, claims first).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(
    not(test),
    expect(dead_code, reason = "legacy staking: the owner replaced it")
)]
pub(crate) struct NoClaimOwed {
    p_slot: PSlot,
    read_in: u64,
}

impl NoClaimOwed {
    /// The persona the evidence is of.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn p_slot(self) -> PSlot {
        self.p_slot
    }

    /// The settlement epoch of the chain state the evaluation read.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn read_in(self) -> u64 {
        self.read_in
    }

    /// Evidence no evaluation stands behind, read in `read_in`, for a test of
    /// a seam below the order.
    #[cfg(test)]
    pub(crate) fn for_test(p_slot: PSlot, read_in: u64) -> Self {
        Self { p_slot, read_in }
    }
}

impl PendingPostGate {
    /// A fresh gate: lock free, seal uncovered, gauge zero. One per wallet,
    /// minted at engine construction and cloned (as an `Arc`) into every
    /// store and facade.
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            write_lock: tokio::sync::Mutex::new(SealState::new(Coverage::Uncovered)),
            foreground_ops: AtomicUsize::new(0),
            no_claim_owed: Mutex::default(),
            offers: OfferBook::default(),
        })
    }

    /// A gate whose seal the open's one save covered: what a driver test
    /// seeds stands for records a confirmed save covers. Never a production
    /// constructor; production gates start [`Coverage::Uncovered`].
    #[cfg(test)]
    pub(crate) fn covered_for_test() -> Arc<Self> {
        Arc::new(Self {
            write_lock: tokio::sync::Mutex::new(SealState::new(Coverage::Covered)),
            foreground_ops: AtomicUsize::new(0),
            no_claim_owed: Mutex::default(),
            offers: OfferBook::default(),
        })
    }

    /// Take the pending-seal write lock (load→modify→seal critical section),
    /// which holds the seal's [`SealState`].
    pub(crate) async fn lock(&self) -> tokio::sync::MutexGuard<'_, SealState> {
        self.write_lock.lock().await
    }

    /// Whether any user-initiated pending-post operation is in flight.
    /// Advisory outside the write lock; authoritative inside it (seals
    /// serialize on the lock, so a check within a seal's critical section
    /// totally orders against every foreground registration).
    pub(crate) fn foreground_in_flight(&self) -> bool {
        self.foreground_ops.load(Ordering::Acquire) > 0
    }

    /// Record that the epoch-claim leg evaluated `p_slot` on a chain state in
    /// settlement epoch `read_in` (the claim source's own epoch) and found no
    /// claim owed.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn record_no_claim_owed(&self, p_slot: PSlot, read_in: u64) {
        self.no_claim_owed
            .lock()
            .expect("no-claim-owed lock")
            .insert(p_slot, read_in);
    }

    /// The evidence that `p_slot` is owed no claim, read in `settled` or a
    /// later epoch, or `None` while the leg has not found so: not evaluated
    /// since that close, or a claim on its way. The evidence carries the
    /// epoch it was read in, which the exit checks against its own.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) fn no_claim_owed(&self, p_slot: PSlot, settled: u64) -> Option<NoClaimOwed> {
        self.no_claim_owed
            .lock()
            .expect("no-claim-owed lock")
            .get(&p_slot)
            .copied()
            .filter(|read_in| *read_in >= settled)
            .map(|read_in| NoClaimOwed { p_slot, read_in })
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
    /// Callers hold the session across their whole assemble→seal span, not
    /// just the seal — the point is to make the assembly (which does not
    /// hold the write lock) visible to the epoch-claim leg's yield rule.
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

    /// The evidence is the persona's own and the close's own. Red edit: drop
    /// the epoch comparison, and an evaluation from before the last close
    /// stands for the epoch that close made claimable.
    #[test]
    fn no_claim_owed_is_per_persona_and_per_close() {
        let gate = PendingPostGate::new();
        let (a, b) = (PSlot::from_raw(3), PSlot::from_raw(4));
        assert_eq!(gate.no_claim_owed(a, 7), None, "never evaluated");
        gate.record_no_claim_owed(a, 7);
        assert_eq!(
            gate.no_claim_owed(a, 7),
            Some(NoClaimOwed {
                p_slot: a,
                read_in: 7
            })
        );
        assert_eq!(gate.no_claim_owed(a, 8), None, "a close since");
        // An evaluation read in a later epoch stands for an earlier close, and
        // says which epoch it was read in.
        gate.record_no_claim_owed(a, 9);
        assert_eq!(gate.no_claim_owed(a, 8).map(NoClaimOwed::read_in), Some(9));
        assert_eq!(gate.no_claim_owed(b, 7), None, "another persona");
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
            "a panicking foreground op must not wedge the claim leg forever"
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
                 the cadence claim leg will race this user operation \
                 (ENGINE_CADENCE_DRIVER.md §3)"
            );
        }
    }
}
