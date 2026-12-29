// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The rules themselves, one type per census row, bound to their row by the
//! type system (S-CHAIN-W SCW-18; `CHAIN_RULES_SLICE_1.md` §5).
//!
//! # Why a type per row and not a function per row
//!
//! The registry's `implemented(path)` pin (`census.rs`, G9) proves the path
//! *exists*: `use path as _` refuses a rule that moved or was deleted. It
//! does not prove the path is *this row's* rule — `implemented(rules::
//! header::B2)` under the `B1` entry compiles, and the gate then counts B2's
//! function toward B1's row. A function's signature cannot carry the row;
//! a type can. Every rule is a unit struct implementing [`Rule`] with
//! `const ROW: CenRow`, the registry entry names the **type**, and
//! `census_rows!` emits a `const` assertion that `<T as Rule>::ROW` is the
//! entry's own variant. Row binding is structural, not nominal, and it was
//! decided before the first rule so the migration is one call site rather
//! than one per census row (SCW-18).
//!
//! # One signature per rule class — and the class is view-dependence
//!
//! Two block-level shapes, one per stage (`CHAIN_RULES_SLICE_2.md` §4.2,
//! Q1/Q9 as ruled). [`FormRule::check`] is the **stateless** shape: the
//! candidate, the rule set and the clock reading through a
//! [`FormContext`], nothing else — B1, B2 read only those, so they
//! belong here whatever slice added them. [`BlockRule::check`] is the
//! **view-bound** shape: a [`BlockContext`] (the candidate, the rule set, and
//! what `form` established) with the view beside it. A rule that needs a
//! chain fact (the tip, for A2 and B5; the seed block, for D3) reads it from
//! the view, so a new fact is a new `ChainView` method and no rule's
//! signature moves. Stage membership is a *property* — does the rule read
//! the view — not a record of which slice landed it; a stage whose
//! membership was "whatever slice 2 happened to add" would be the accretion
//! pattern with a trait name on it.
//!
//! The view-bound shape is itself partitioned by **which** view a rule
//! reads (DRS-E5 `E5-Q3`, ruled 2026-10-10). [`HeaderRule::check`] is bound
//! to [`HeaderView`] — the tip and the header record by height, which a
//! chain of headers answers before any block is executed — and so runs at
//! the alt path's cheap tier as well as at promotion. [`BlockRule::check`]
//! is bound to the full [`ChainView`]. Every `HeaderRule` is a `BlockRule`
//! by the blanket impl below, so `validate`'s list and [`run`] see one
//! class; the narrower bound is what the alt path *can* run, held by the
//! type and not by a list. Which trait a rule implements is measured, not
//! chosen: a rule that reads only header facts is a `HeaderRule`, and one
//! that reads an executed fact (a root, a key image, an accumulator) is a
//! `BlockRule` — `E5-14` measured the partition at five rule files, with
//! `header.rs` (form rows and B5) on the executed side.
//!
//! `form` and `validate` each run their landed **predicate** rows from a
//! list, and [`run_form`] / [`run`] record `R::ROW` themselves: a rule cannot
//! record another row's coverage, and a rule that was not run is not in
//! coverage (G6, G9's runtime half). A **definition** row — one whose
//! "check" is a derivation the verdict carries (CEN-B6; CEN-D4's target,
//! CEN-D2's longhash) — is not in either list: it records its own `ROW` at
//! the derivation site ([`header::B6::identity_of`]), so a gate that could
//! never fail is never run as one (slice 1 Q5). Those are the writers of
//! coverage, and `RuleCoverage::insert` names them.
//!
//! The **per-transaction** classes have the same two shapes one level down.
//! A [`TxRule`] judges one transaction from its bytes alone — census 4.H,
//! and the 4.I rows that read no view (I1, I4, I5, I6, I8, I9, I14, I16;
//! slice 6 commit 2, `rules::tx_inputs`); the partition is
//! view-dependence, not the census chapter —
//! a [`TxContext`]: the transaction, which position it occupies
//! ([`TxKind`], derived from the transaction and never declared by the
//! caller), and the rule set — and runs in `tx_form`, which the pool
//! (DRS-E5) shares with `validate`. Each rule states its [`TxScope`]: a
//! row the C++ applies to non-coinbase transactions only is recorded
//! **vacuous** on the coinbase rather than skipped (slice 5 Q2 — CEN-E1's
//! precedent at an unanchored height), so coverage says the row was
//! evaluated at every slot and the pool cannot mis-declare a kind. The
//! **view-bound** 4.I rows (`tx_against`: the spent set, the reference
//! block, the tree) arrive with slice 6's later commits.
//!
//! # Where a refusal is written
//!
//! At the site that judged, as [`refused`](crate::refused)`(Self::ROW,
//! locus)`. The row is therefore named twice — structurally by `ROW`, and at
//! the arm — and the pin holds the two together: a rule that refuses under
//! another row's id still records its own coverage, and the fixture for the
//! other row fails. `?` inside a rule propagates that rule's error and only
//! that error (`view.rs`, "Three answers, three positions"). A [`BlockRule`]'s
//! error is a [`ViewRead`]: the view's own fault, or a store invariant the
//! read observed. A transaction rule's error stays the view's own fault; a
//! hole there is a [`ViewRead`] at the function that walked the heights.

pub(crate) mod alt;
pub(crate) mod block_weight;
pub(crate) mod body;
pub(crate) mod bundle_admission;
pub(crate) mod difficulty;
pub(crate) mod genesis;
pub(crate) mod header;
pub(crate) mod miner;
pub(crate) mod pow;
pub(crate) mod range_proof;
pub use pow::seed_height;
pub(crate) mod proofs;
pub(crate) mod reward;
pub(crate) mod timestamps;
pub(crate) mod topology;
pub(crate) mod tx;
pub(crate) mod tx_against;
pub(crate) mod tx_bond;
pub(crate) mod tx_emission;
pub(crate) mod tx_emission_against;
pub(crate) mod tx_extra;
pub(crate) mod tx_inputs;

use crate::block::{Candidate, StructurallyValid};
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::fault::{Corrupt, PerHeightRecord, ViewRead};
use crate::header_facts::{HeaderFacts, Proven};
use crate::rule_set::RuleSet;
use crate::rules::difficulty::Target;
use crate::rules::timestamps::MtpWindow;
use crate::rules::tx::TxClass;
use crate::trust::Trust;
use crate::verdict::{Locus, TxSlot, Verdict};
use crate::view::{AtHeight, ChainView, HeaderRecord, HeaderView, RecordedBlock, Tip};
use shekyl_network::{ChainNetwork, NetworkId};
use shekyl_types::BlockHeight;
use shekyl_wire::Transaction;

/// A consensus rule, bound to the census row it implements.
///
/// Implemented by unit structs; `ROW` is what the registry pin checks
/// (`census.rs`, SCW-18) and what [`run`] records in coverage.
pub(crate) trait Rule {
    /// The census row this type implements.
    const ROW: CenRow;
}

/// The row a rule type is bound to, generic over the registry it belongs
/// to. The `census_rows!` pin reads `<T as Bound<Name>>::ROW`, so the one
/// macro serves both registries: every [`Rule`] is `Bound<CenRow>`; a
/// policy rule (DRS-E5) will be `Bound<PolicyRow>` through its own trait.
pub(crate) trait Bound<R> {
    /// The row.
    const ROW: R;
}

impl<T: Rule> Bound<CenRow> for T {
    const ROW: CenRow = T::ROW;
}

/// What a **stateless** block-level rule may read: the candidate and the
/// rule set. No view, by construction — a rule that needs one is a
/// [`BlockRule`]. The clock `form` reads is not here either: its one
/// consumer (CEN-C1) also reads the connecting height for the genesis
/// exemption, so the comparison is view-bound and the reading travels on
/// the `StructurallyValid` instead.
///
/// A struct rather than positional arguments so the set can grow without
/// moving any rule's signature (rule 126 A1: freeze the signature, replace
/// the body).
pub(crate) struct FormContext<'a> {
    /// The untrusted candidate, exactly as received.
    pub(crate) candidate: &'a Candidate,
    /// The rules the caller claims are in force; `validate` checks the
    /// claim against the committing view.
    pub(crate) rule_set: &'a RuleSet,
}

impl<'a> FormContext<'a> {
    pub(crate) const fn new(candidate: &'a Candidate, rule_set: &'a RuleSet) -> Self {
        Self {
            candidate,
            rule_set,
        }
    }
}

/// A stateless block-level rule: judges the candidate with no view. Runs in
/// `form`, outside the write transaction, in parallel with other blocks.
///
/// No fault position: everything a form rule reads was read before it ran
/// (`form` takes the clock once, up front). `Ok(())` passed;
/// `Err(refused)` refused on `Self::ROW`.
pub(crate) trait FormRule: Rule {
    fn check(cx: &FormContext<'_>) -> Verdict<()>;
}

/// Run one form rule and, if it passed, record its row.
pub(crate) fn run_form<R: FormRule>(
    cx: &FormContext<'_>,
    coverage: &mut RuleCoverage,
) -> Verdict<()> {
    let verdict = R::check(cx);
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    verdict
}

/// What a **view-bound** block-level rule may read besides the view: the
/// connect's derived facts, computed once in `validate` before the
/// predicates run.
///
/// The connecting height is the operand almost every view-bound rule
/// needs (genesis exemption, seed height, MTP window, DAA window, B5's
/// root key). Production takes it from
/// [`derive`](crate::header_ladder::derive)'s
/// [`Derived`](crate::header_ladder::Derived), so the height has one
/// source. `Self::new` recomputes it from the tip for a test that has
/// no `Derived`. A rule does not re-read `view.tip()`, and C1 does not
/// infer genesis from `mtp_window.is_none()`. The view stays beside the
/// context for per-rule lookups that are not shared (`root_at`, further
/// `block_at`).
pub(crate) struct BlockContext<'a> {
    /// What `form` established — the candidate, the clock reading (C1),
    /// the seed claim, the longhash.
    pub(crate) formed: &'a StructurallyValid,
    /// Height this candidate will occupy. `ZERO` is genesis admission.
    pub(crate) connecting: BlockHeight,
    /// The recorded tip this candidate connects onto; `None` at genesis.
    pub(crate) tip: Option<Tip>,
    /// C3's window. `None` at genesis — the same fact as
    /// `connecting.is_zero()`, not a second genesis signal. C1 reads the
    /// height; C2 reads the window.
    pub(crate) mtp_window: Option<MtpWindow>,
    /// D4's target, derived here. `form` already judged CEN-D1 against the
    /// caller's claim of it; a mismatch with this derivation is
    /// `Stale::Target`, not a second proof check.
    pub(crate) target: Target,
    /// The genesis pin this node holds a height-0 candidate to (CEN-E1).
    /// Nothing above genesis is pinned, and there is no posture arm
    /// (S1, design review 2026-11-03).
    pub(crate) trust: &'a Trust,
}

impl<'a> BlockContext<'a> {
    /// A context for a test that has no [`crate::header_ladder::Derived`].
    /// `connecting` is the tip's successor, the same derivation `derive`
    /// records into `Derived`. Production uses [`Self::from_derived`].
    #[cfg(test)]
    pub(crate) fn new(
        formed: &'a StructurallyValid,
        tip: Option<Tip>,
        mtp_window: Option<MtpWindow>,
        target: Target,
        trust: &'a Trust,
    ) -> Self {
        Self {
            formed,
            connecting: Tip::connecting_height(tip.as_ref()),
            tip,
            mtp_window,
            target,
            trust,
        }
    }

    /// The context `validate` and `alt_against` build. `connecting` is
    /// `derived`'s, not a second reading of the tip.
    pub(crate) fn from_derived(
        formed: &'a StructurallyValid,
        derived: crate::header_ladder::Derived,
        trust: &'a Trust,
    ) -> Self {
        Self {
            formed,
            connecting: derived.connecting,
            tip: derived.tip,
            mtp_window: derived.mtp_window,
            target: derived.target,
            trust,
        }
    }

    /// The header facts this block projects. A [`HeaderRule`] reads this;
    /// it does not take a [`BlockContext`], so a header path and a block
    /// path judge A2, C1, C2 and E1 through one type.
    pub(crate) fn as_header(&self) -> HeaderContext<'_, Proven> {
        HeaderContext {
            facts: self.formed.facts(),
            connecting: self.connecting,
            tip: self.tip,
            mtp_window: self.mtp_window.as_ref(),
            trust: self.trust,
        }
    }

    /// The untrusted candidate, exactly as received.
    pub(crate) const fn candidate(&self) -> &Candidate {
        self.formed.candidate()
    }

    /// The network `form` bound the candidate under, which `validate` has
    /// held equal to the trust's: the name persona ids are framed under.
    pub(crate) const fn network(&self) -> ChainNetwork {
        self.formed.network()
    }

    /// Isolated-rule tests that read neither the target nor the genesis pin.
    /// Production `validate` always passes D4's target and the driver's
    /// `Trust`.
    #[cfg(test)]
    pub(crate) fn for_tests(
        formed: &'a StructurallyValid,
        tip: Option<Tip>,
        mtp_window: Option<MtpWindow>,
    ) -> Self {
        Self::new(
            formed,
            tip,
            mtp_window,
            Target::GENESIS_BLOCK,
            &Trust::UNPINNED,
        )
    }
}

/// A view-bound block-level rule (census 4.A–4.G): judges the candidate
/// against the recorded chain. Runs in `validate`, inside the write
/// transaction that will apply the block.
pub(crate) trait BlockRule: Rule {
    /// `Ok(Ok(()))` passed; `Ok(Err(refused))` refused on `Self::ROW`;
    /// `Err(ViewRead::View)` the view could not answer;
    /// `Err(ViewRead::Corrupt)` the view answered with a hole or with bytes
    /// no conforming store holds. Shared connect facts (tip, connecting
    /// height, window, target) live on [`BlockContext`]. A rule that needs
    /// a further recorded fact reads `view` itself — a root, a parent — so
    /// a new shared fact is a new context field, and a new per-rule lookup
    /// is a new `ChainView` method. `?` on a view method lifts `V::Fault`
    /// into [`ViewRead::View`]; a parent-side hole goes through [`recorded`].
    ///
    /// The type says every block rule can halt the writer; none can. That
    /// gap is held by `scripts/ci/check_block_rule_corrupt_sites.py`, which
    /// reads each rule impl — `impl BlockRule for X` and `impl HeaderRule
    /// for X` alike, the trait set derived from the blanket impl below
    /// rather than listed — for a way `Corrupt` can enter its error and
    /// refuses when the set is not exactly its `CORRUPT_CAPABLE`. A rule
    /// that gains a `Corrupt` path is added there, with the reason, on a
    /// reviewed day — not inferred from this signature.
    fn check<'id, V: ChainView<'id>>(
        cx: &BlockContext<'_>,
        view: &V,
    ) -> Result<Verdict<()>, ViewRead<V::Fault>>;
}

/// What A2, C1, C2 and E1 read. A [`BlockContext`] projects into one
/// ([`BlockContext::as_header`]); the header path builds one from
/// [`derive`](crate::header_ladder::derive). It borrows [`HeaderFacts`]
/// and holds no block, so a [`CoinbaseRule`] — whose `check` takes a
/// [`BlockContext`] — cannot be named against it.
pub(crate) struct HeaderContext<'a, P> {
    /// Header, identity, clock, seed, target, attempt, proof.
    pub(crate) facts: &'a HeaderFacts<P>,
    /// The height [`derive`](crate::header_ladder::derive) computed.
    pub(crate) connecting: BlockHeight,
    /// The recorded tip, `None` at genesis.
    pub(crate) tip: Option<Tip>,
    /// C3's window. `None` at genesis.
    pub(crate) mtp_window: Option<&'a MtpWindow>,
    /// The genesis pin E1 reads.
    pub(crate) trust: &'a Trust,
}

impl<'a, P> HeaderContext<'a, P> {
    /// The context the header path builds. Borrows `derived` for the
    /// window, so the caller drops this before moving `derived`.
    pub(crate) fn from_derived(
        facts: &'a HeaderFacts<P>,
        derived: &'a crate::header_ladder::Derived,
        trust: &'a Trust,
    ) -> Self {
        Self {
            facts,
            connecting: derived.connecting,
            tip: derived.tip,
            mtp_window: derived.mtp_window.as_ref(),
            trust,
        }
    }
}

/// A block-level rule that reads **header facts only** — the tip and
/// [`HeaderView::header_at`] — and so can be judged against a chain of
/// headers that has not been executed: the alt path's cheap tier and the
/// header path (DRS-E5 `E5-Q3` ruled 2026-10-10; `E5-14` measured the
/// membership). The context is a [`HeaderContext`].
///
/// A rule is a `HeaderRule` because its reads are header facts, not
/// because a tier wants it: a rule that reads the coinbase, `root_at`,
/// `has_key_image` or an accumulator cannot implement this trait, and the
/// bound — not a list — is what keeps the header path honest about what
/// it checked.
pub(crate) trait HeaderRule: Rule {
    /// As [`BlockRule::check`], over a [`HeaderView`] and a [`HeaderContext`].
    /// A parent-side hole goes through [`recorded_header`]. `P` is the
    /// proof state; these four rows do not read it.
    fn check<'id, P, H: HeaderView<'id>>(
        cx: &HeaderContext<'_, P>,
        view: &H,
    ) -> Result<Verdict<()>, ViewRead<H::Fault>>;
}

/// F4, F5 and F6. They read the coinbase, so the context is a
/// [`BlockContext`] and the header path, which has only a [`HeaderContext`],
/// cannot call them. The view bound stays [`HeaderView`]: the alt tier
/// judges them over a stitched chain of headers, and the body is the
/// candidate's.
pub(crate) trait CoinbaseRule: Rule {
    /// The coinbase predicate. A [`Verdict`], not a [`ViewRead`]: F4, F5
    /// and F6 never lift a view fault, and a `check` that returns
    /// `ViewRead` is a block rule to `check_block_rule_corrupt_sites.py`.
    /// The [`BlockRule`] impls wrap this in `Ok`.
    fn check<'id, H: HeaderView<'id>>(cx: &BlockContext<'_>, view: &H) -> Verdict<()>;
}

/// Every header rule is a block rule: a [`ChainView`] is a [`HeaderView`],
/// so `validate`'s list and [`run`] run both classes through one bound,
/// and the promotion tier re-judges a header rule against the executed
/// chain with no second impl.
impl<R: HeaderRule> BlockRule for R {
    fn check<'id, V: ChainView<'id>>(
        cx: &BlockContext<'_>,
        view: &V,
    ) -> Result<Verdict<()>, ViewRead<V::Fault>> {
        <R as HeaderRule>::check(&cx.as_header(), view)
    }
}

/// Run one block rule and, if it passed, record its row.
///
/// Records a **predicate** row that ran and passed.
///
/// Definition rows (CEN-B6) are not [`BlockRule`]s — nothing about a
/// candidate can fail them — and record at their derivation site
/// ([`crate::rules::header::B6::identity_of`]), when the identity is
/// derived. Predicate rows go through this function; a definition row
/// named `implemented(...)` is the function that produces the value.
pub(crate) fn run<'id, R: BlockRule, V: ChainView<'id>>(
    cx: &BlockContext<'_>,
    view: &V,
    coverage: &mut RuleCoverage,
) -> Result<Verdict<()>, ViewRead<V::Fault>> {
    let verdict = R::check(cx, view)?;
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    Ok(verdict)
}

/// [`run`] for a [`HeaderRule`] over a [`HeaderView`] and a
/// [`HeaderContext`]: the alt tier's runner and the header path's. A
/// [`CoinbaseRule`] cannot be named here — its `check` takes a
/// [`BlockContext`], and a header context is not one.
pub(crate) fn run_header<'id, R: HeaderRule, P, H: HeaderView<'id>>(
    cx: &HeaderContext<'_, P>,
    view: &H,
    coverage: &mut RuleCoverage,
) -> Result<Verdict<()>, ViewRead<H::Fault>> {
    let verdict = <R as HeaderRule>::check(cx, view)?;
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    Ok(verdict)
}

/// [`run`] for a [`CoinbaseRule`] over a [`HeaderView`]. The context is a
/// [`BlockContext`]: the header path has no way to build one.
pub(crate) fn run_coinbase<'id, R: CoinbaseRule, H: HeaderView<'id>>(
    cx: &BlockContext<'_>,
    view: &H,
    coverage: &mut RuleCoverage,
) -> Verdict<()> {
    let verdict = <R as CoinbaseRule>::check(cx, view);
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    verdict
}

/// Which position a transaction occupies, for the rules whose statement
/// names one. **Derived from the slot**, never declared: `TxSlot::Miner` is
/// the coinbase position and every other slot is not. Not derived from the
/// bytes — a sole-`gen` transaction listed in a block, or submitted to the
/// pool on its own, is coinbase-*shaped* and must be refused (CEN-H5) by
/// the rules that are stated for non-coinbase transactions, which a
/// bytes-derived kind would exempt (slice 5 Q2 as amended). The pool holds
/// one slot, [`TxSlot::Lone`], so it cannot
/// mis-declare; only `validate` names the miner, for the block's own miner
/// field.
///
/// The principle, since it will recur (slice 5 Q2, ruled 2026-09-23): **a
/// classification that selects which rules apply must come from outside
/// the thing being classified.** Position in a block is a fact about the
/// block; position in the pool is a fact about the pool; `is_coinbase()` is
/// a fact the submitter controls, and an input that selects the rule set it
/// is judged under is a self-exempting input. Same family as `ChainValid`
/// being unforgeable and `held_by_store` needing its holder's rejection
/// test rather than a grep: authority sits with something the adversary
/// does not author. The C++ has no such gap only because
/// `ver_non_input_consensus` never sees a coinbase — an accident of call
/// site, not a property of the rule.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxKind {
    /// The block's miner transaction — whatever its bytes; CEN-F1 judges
    /// that they are a sole `Input::Gen`.
    Coinbase,
    /// Everything else — a listed transaction, or a lone one at the pool.
    Listed,
}

impl TxKind {
    /// The kind a slot implies.
    pub(crate) const fn of(slot: TxSlot) -> Self {
        match slot {
            TxSlot::Miner => Self::Coinbase,
            TxSlot::Listed(_) | TxSlot::Lone => Self::Listed,
        }
    }
}

/// Which transactions a [`TxRule`] judges. The C++ runs
/// `ver_non_input_consensus` over the pool supplement only and reaches the
/// coinbase through three block-side calls, so most 4.H rows are stated for
/// non-coinbase transactions and a few for all; the scope is the rule's to
/// state, and [`run_tx`] records an out-of-scope row as **vacuous** rather
/// than skipping it (slice 5 Q2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TxScope {
    /// Every transaction, the coinbase included.
    All,
    /// Non-coinbase transactions; vacuous on the coinbase.
    NonCoinbase,
    /// The coinbase only; vacuous on every listed transaction.
    ///
    /// **`Coinbase` means *runs at [`TxSlot::Miner`]*, never *runs when the
    /// bytes look like a coinbase*** (slice 6 Q6, RULED 2026-09-24). The kind
    /// is derived from the slot (slice 5 Q2) precisely so a coinbase-shaped
    /// body cannot exempt itself from the rows that refuse it by declaring
    /// what it is; a coinbase-only scope is exactly where that would
    /// re-enter through the back door. So a coinbase-shaped body at `Lone`
    /// is **not** judged under a `Coinbase` rule — it is refused by the
    /// non-coinbase rows — and a non-coinbase body at `Miner` **is**.
    /// `the_kind_is_derived_from_the_slot_not_the_bytes` holds both.
    Coinbase,
}

impl TxScope {
    /// Whether a rule with this scope judges a transaction of `kind`.
    pub(crate) const fn applies_to(self, kind: TxKind) -> bool {
        match self {
            Self::All => true,
            Self::NonCoinbase => matches!(kind, TxKind::Listed),
            Self::Coinbase => matches!(kind, TxKind::Coinbase),
        }
    }
}

/// The network binding a [`TxContext`] does not carry yet. Shape rules
/// (`tx_form`) judge this form: they read the transaction, never a network.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Unbound;

/// What a **stateless per-transaction** rule may read: the transaction and
/// its kind. No view, by construction — a rule that needs one is a
/// `tx_against` rule (the view-bound half of 4.I, slice 6), whatever chapter
/// the census files it under. No rule set either, yet: every stateless
/// limit (4.H's in `rules::tx`, 4.I's in `rules::tx_inputs`) is a frozen
/// constant beside its rule, the F21 arrangement — a
/// limit joins `RuleSet` when a schedule step can name a different one, and
/// the first such row adds the field. A struct so the set can grow without
/// moving any rule's signature, as [`FormContext`] is.
///
/// `N` is whether this judgement has named its network. [`Unbound`] is the
/// shape context. [`ChainNetwork`] is the signature, proof, emission-auth
/// and persona-id context, bound by [`TxContext::on_network`] from the
/// value the caller took once — the trust's, or the pool's for its
/// lifetime. A function that hashes the network's id or name asks for
/// `TxContext<'_, ChainNetwork>`, so an unbound context cannot sign or
/// recompute a persona's id.
pub(crate) struct TxContext<'a, N = Unbound> {
    /// The transaction, exactly as parsed.
    pub(crate) tx: &'a Transaction,
    /// The slot the transaction occupies — where a refusal points.
    pub(crate) slot: TxSlot,
    /// Derived from `slot`, never declared.
    pub(crate) kind: TxKind,
    /// What kind of transaction the inputs make this — derived once
    /// ([`TxClass::derive`]), judging CEN-H5 and CEN-H6 as it goes, and read
    /// by every rule whose shape depends on it (H14, H20–H22).
    pub(crate) class: TxClass,
    network: N,
}

impl<'a, N> TxContext<'a, N> {
    /// Where this transaction's refusals point.
    pub(crate) const fn locus(&self) -> Locus {
        Locus::Tx { slot: self.slot }
    }
}

impl<'a> TxContext<'a, Unbound> {
    /// Build the shape context, deriving the class. A refusal here is H5's
    /// or H6's, at `slot`; both rows are recorded in `coverage` when they
    /// pass — at their derivation site, the CEN-B6 arrangement. The network
    /// is not named yet: [`on_network`](Self::on_network) binds it for the
    /// signature and proof judgement.
    pub(crate) fn derive(
        tx: &'a Transaction,
        slot: TxSlot,
        coverage: &mut RuleCoverage,
    ) -> Verdict<Self> {
        let kind = TxKind::of(slot);
        let class = TxClass::derive(tx, slot, kind, coverage)?;
        Ok(Self {
            tx,
            slot,
            kind,
            class,
            network: Unbound,
        })
    }

    /// Name the network this judgement's signatures, proofs, emission auths
    /// and persona ids bind. The value is the caller's, taken once.
    #[must_use]
    pub(crate) const fn on_network(self, network: ChainNetwork) -> TxContext<'a, ChainNetwork> {
        TxContext {
            tx: self.tx,
            slot: self.slot,
            kind: self.kind,
            class: self.class,
            network,
        }
    }
}

impl TxContext<'_, ChainNetwork> {
    /// The network this judgement binds: its name and its id.
    pub(crate) const fn network(&self) -> &ChainNetwork {
        &self.network
    }

    /// The id the signatures and proofs of this judgement bind.
    pub(crate) const fn network_id(&self) -> &NetworkId {
        self.network.id()
    }
}

/// A stateless per-transaction rule: judges one transaction from its bytes
/// alone. Census 4.H, and the 4.I rows that read no view (`rules::tx_inputs`)
/// — the class is view-dependence, not the census chapter. Runs in
/// `tx_form`, at block connect for every slot and at pool admission for a
/// lone transaction — one function, two sites, which is the C++'s
/// `ver_non_input_consensus` + input-side `check_tx_inputs` arrangement
/// kept, in the caller's order (`validate.rs`).
///
/// No fault position: nothing a stateless rule reads can fail to answer.
/// `Ok(())` passed; `Err(refused)` refused on `Self::ROW` at the context's
/// [`locus`](TxContext::locus) — the slot the caller judged.
pub(crate) trait TxRule: Rule {
    /// Which transactions this rule judges.
    const SCOPE: TxScope;
    fn check(cx: &TxContext<'_>) -> Verdict<()>;
}

/// A stateless per-transaction rule that reads the network: judges one
/// transaction from its bytes and the network's name or id, nothing the
/// chain recorded. Runs in `judge_slot_stateless` after the context is
/// bound, so at block connect for every slot and at pool admission for a
/// lone transaction, as a [`TxRule`] does. CEN-J11 and J20 are these: each
/// recomputes a persona's id, which is framed under the network's name.
pub(crate) trait TxNetworkRule: Rule {
    /// Which transactions this rule judges.
    const SCOPE: TxScope;
    fn check(cx: &TxContext<'_, ChainNetwork>) -> Verdict<()>;
}

/// [`run_tx`] for a [`TxNetworkRule`]: run it and record its row, as
/// vacuous when its scope excludes the transaction's kind.
pub(crate) fn run_tx_on_network<R: TxNetworkRule>(
    cx: &TxContext<'_, ChainNetwork>,
    coverage: &mut RuleCoverage,
) -> Verdict<()> {
    if !R::SCOPE.applies_to(cx.kind) {
        coverage.insert(R::ROW);
        return Ok(());
    }
    let verdict = R::check(cx);
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    verdict
}

/// Run one per-transaction rule and record its row: as passed if it ran and
/// passed, as **vacuous** if the rule's scope excludes this transaction's
/// kind. Both are "the row was evaluated at this slot"; a rule that was not
/// run at all is not in coverage.
pub(crate) fn run_tx<R: TxRule>(cx: &TxContext<'_>, coverage: &mut RuleCoverage) -> Verdict<()> {
    if !R::SCOPE.applies_to(cx.kind) {
        coverage.insert(R::ROW);
        return Ok(());
    }
    let verdict = R::check(cx);
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    verdict
}

/// A **view-bound** per-transaction rule — the other half of census 4.I:
/// what a transaction's inputs claim against what the chain has recorded
/// (the spent set, the reference block, the tree). Runs in `tx_against`, at
/// block connect for every listed slot and at pool admission through the
/// pool's view decorator (DRS-E5) — the C++'s `check_tx_inputs` arrangement
/// after its stateless arms, with the DB lookups the arms make.
///
/// Three positions: `Ok(Ok(()))` passed; `Ok(Err(refused))` refused on
/// `Self::ROW` at the context's locus; `Err(fault)` the view could not
/// answer, which is never a verdict. A parent-side hole is not this error.
/// The walk that reads one (`judge_reference`) returns [`ViewRead`] at its
/// own boundary, the same position a [`BlockRule`] returns. A rule that
/// needs a recorded fact reads `view` itself, so a new per-rule lookup is
/// a new [`ChainView`] method (slice 6 commit 5 adds `height_of` that way).
pub(crate) trait TxAgainstRule: Rule {
    /// Which transactions this rule judges.
    const SCOPE: TxScope;

    /// Judge `cx.tx` against `view`. The network binding is the caller's:
    /// this rule reads the chain, not the id.
    fn check<'id, N, V: ChainView<'id>>(
        cx: &TxContext<'_, N>,
        view: &V,
    ) -> Result<Verdict<()>, V::Fault>;
}

/// Run one view-bound per-transaction rule and, if it passed, record its
/// row. An out-of-scope kind is recorded **vacuous** — as [`run_tx`] does —
/// so coverage says the row was evaluated at every slot.
pub(crate) fn run_tx_against<'id, R: TxAgainstRule, V: ChainView<'id>, N>(
    cx: &TxContext<'_, N>,
    view: &V,
    coverage: &mut RuleCoverage,
) -> Result<Verdict<()>, V::Fault> {
    if !R::SCOPE.applies_to(cx.kind) {
        coverage.insert(R::ROW);
        return Ok(Ok(()));
    }
    let verdict = R::check(cx, view)?;
    if verdict.is_ok() {
        coverage.insert(R::ROW);
    }
    Ok(verdict)
}

/// Run one per-transaction rule whose census row is not yet `implemented`.
///
/// Scope applies, as in [`run_tx`]: an out-of-scope kind is not judged.
/// A pass is not coverage. Recording a half-landed row would claim it.
/// The caller switches to [`run_tx`] in the commit that flips the row.
pub(crate) fn run_tx_unrecorded<R: TxRule>(cx: &TxContext<'_>) -> Verdict<()> {
    if !R::SCOPE.applies_to(cx.kind) {
        return Ok(());
    }
    R::check(cx)
}

/// The recorded block at `height`, which is below the connecting height
/// and therefore present on a conforming view. Shared by every rule that
/// reads a parent-side fact (D4's window and work, F13's accumulator,
/// F20's prefix sums).
///
/// A hole here is the store's SI-7, which a conforming store reports as
/// its own fault before this arm; a view that answers `AboveTip` anyway
/// is [`Corrupt::HoleBelowTip`] — the fault class that halts the writer,
/// not a panic defended by the invariant it would be observing broken
/// (`fault.rs`, the variant's docs).
pub fn recorded<'id, V: ChainView<'id>>(
    view: &V,
    height: BlockHeight,
) -> Result<RecordedBlock, ViewRead<V::Fault>> {
    match view.block_at(height).map_err(ViewRead::View)? {
        AtHeight::Recorded(block) => Ok(block),
        AtHeight::AboveTip => Err(ViewRead::Corrupt(Corrupt::HoleBelowTip {
            at: height,
            record: PerHeightRecord::Block,
        })),
    }
}

/// [`recorded`]'s header-facts half: the [`HeaderRecord`] at `height`,
/// which is below the connecting height and therefore present on a
/// conforming view — the read every [`HeaderRule`] makes for a parent-side
/// fact (C3's window, D3's seed, D4's window and work, E1's pin).
/// The hole is the same SI-7 under
/// [`PerHeightRecord::Header`], so the store halts against `block_info`.
pub fn recorded_header<'id, H: HeaderView<'id>>(
    view: &H,
    height: BlockHeight,
) -> Result<HeaderRecord, ViewRead<H::Fault>> {
    match view.header_at(height).map_err(ViewRead::View)? {
        AtHeight::Recorded(record) => Ok(record),
        AtHeight::AboveTip => Err(ViewRead::Corrupt(Corrupt::HoleBelowTip {
            at: height,
            record: PerHeightRecord::Header,
        })),
    }
}
