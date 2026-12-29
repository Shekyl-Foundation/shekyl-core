// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Consensus validation (`shekyl-chain-rules`, DRS-E6).
//!
//! One crate, one home for every consensus rule.
//! Two stages: [`form`] takes a candidate block, a `RuleSet` and a
//! [`Substrate`] (clock, longhash — the world, not the chain) and yields a
//! [`StructurallyValid`], stateless and outside any transaction;
//! [`fn@validate`] takes that, a `ChainView<'id>` (narrow, read-only trait over
//! **recorded** chain facts), the rule set in force and the node's [`Trust`]
//! (the genesis pin it carries), and yields
//! `ChainValid<'id, V>` or `InvalidBlock { rule: CenRow, .. }` — or a
//! [`Fault`], which is neither. Ruled in
//! [`CONSENSUS_C2_R8_STORE_PLACEMENT.md`](../../docs/completed/CONSENSUS_C2_R8_STORE_PLACEMENT.md)
//! §9; designed in
//! [`CHAIN_RULES_CRATE.md`](../../docs/design/CHAIN_RULES_CRATE.md).
//!
//! # No store handle
//!
//! This crate reaches neither `shekyl-chain-store` nor `redb`, directly or
//! transitively, in any dependency section. Every rule is unit-testable
//! against a mock view with no database — the capability the C++ never had
//! and the reason CEN-L11-class defects survived. The property is held three
//! ways: the two doctests below refuse a direct `use`; the coverage gate
//! refuses either token in `Cargo.toml`; `check_chain_rules_no_store.sh`
//! (`rust-audit-test.yml`) refuses either package anywhere in the resolved
//! `cargo tree` closure (the only one of the three that sees *transitive*
//! arrival).
//!
//! ```compile_fail
//! use redb::Database; // shekyl-chain-rules has no store engine
//! ```
//!
//! ```compile_fail
//! use shekyl_chain_store::store::ChainStore; // and no store crate
//! ```
//!
//! # Where the port stands
//!
//! Increment 1 landed the scaffold: the census registry ([`CenRow`],
//! [`PolicyRow`]), the gate that holds it to the census, and zero rules
//! (DRS-D12). Its consumer, **S-CHAIN-W**, landed next (`DAEMON_REDB_STORE.md`
//! §3.6.2): the store projects a `ChainView<'id>` from its `WriteBatch<'_,
//! 'id>` and takes a `ChainValid<'id, V>` — `V` its own view type — into
//! `connect`. Increments 2+ port the 141 surface-free rules one census
//! subsystem at a time (`DAEMON_REDB_STORE.md` §7.5.2 table 3), flipping
//! entries to `implemented(<rule type>)` as they land: slice 1
//! (`CHAIN_RULES_SLICE_1.md`) landed 4.A/4.B's six predicate rows; slice 2
//! (`CHAIN_RULES_SLICE_2.md`) landed 4.C and 4.D — the two-stage split,
//! [`Substrate`], and ten rows (C1–C3, D1, D1b, D2, D3, D4, D6, D7; D5 is
//! the alt window, recorded by the cheap tier beside D4 — slice 9); slice 3
//! (`CHAIN_RULES_SLICE_3.md`) housed `PDM-Q5`'s anchor model — the
//! release-carried [`GenesisPin`], the [`Trust`] input to `validate`,
//! CEN-E1 per block and CEN-E5 at writer open (the first `enforced_at` row;
//! CEN-E2 is rejected: no coded checkpoints, and `D_max` stays the switch's
//! local limit); slice 4 (`CHAIN_RULES_SLICE_4.md`)
//! landed 4.F's sixteen operand-complete rows — the coinbase's shape and
//! height claims as predicates at [`TxSlot::Miner`], the emission
//! definitions derived and recorded in coverage (the priced value stays
//! off the verdict until F14b's paid reward), four rows `by_construction`
//! (the first of that status), every public network's genesis pinned in
//! [`GenesisPin`] — verified by equality, in no trust band — and
//! `RuleSet::mined_money_unlock_window` (the split epoch is
//! `shekyl_economics::EMISSION_SPLIT_EPOCH`, read by the split itself); F14/F14b/F16/F18 wait on CEN-G6's
//! median (slice 7) and F17 on the curve tree's writer (DRS-E3); slice 5
//! (`CHAIN_RULES_SLICE_5.md`) landed 4.H — the transaction on its own —
//! as the third rule class, `TxRule` over a `TxContext` (crate-private,
//! `rules/mod.rs`) whose kind is derived from the **slot**
//! (a classification that selects the rules comes from outside the thing
//! classified), seventeen rows `implemented`, five `by_construction`,
//! H19's layout half running ahead of its verification, and the wallet's
//! wire twin (`shekyl_wire::Transaction::validate`) demoted to a
//! pre-check held to [`tx_form`] by a conformance test over every one of
//! its refusal arms. Only complete coverage is parity evidence, so no
//! verdict minted before the last slice can be read as one.
//!
//! # Consumers
//!
//! * **Block connect** (S-CHAIN-W): [`form`] outside the write transaction
//!   — the ingest driver supplies the [`Substrate`] and its seed, target and
//!   rule-set claims — then [`fn@validate`] inside it, over the store's
//!   projected `ChainView<'id>`; the `ChainValid<'id, V>` it mints is the
//!   only thing `connect` accepts, branded with both the batch `'id` and
//!   the view type `V` so an unbranded impl cannot satisfy `connect`. A
//!   [`Fault::Stale`] from `validate` means redo `form` (bounded by
//!   [`FormAttempt`]); a [`Fault::Corrupt`] is an invariant violation
//!   `connect` treats as its own.
//! * **Pool admission** (DRS-E5): the *same* [`tx_form`] / [`tx_against`]
//!   over a `PoolView` the pool defines by decorating a `ChainView` with its
//!   unconfirmed set. There is no second validator
//!   (`CONSENSUS_C2_R8_STORE_PLACEMENT.md` §9.1). The one block-scoped row
//!   a transaction must also pass is CEN-H19's range proof, which
//!   [`fn@validate`] folds over the block; the pool verifies it as a batch of
//!   one through the same body (`shekyl_bulletproofs::verify_batch`), as the
//!   submit engine does.
//! * **Replay** (DRS-E2): every block of a captured chain through
//!   [`fn@validate`], held to the chain's Rust baseline (`shekyl-chain-ingest`'s
//!   `rebaseline`): a refusal, or a derived value that differs from the
//!   baseline, is a change in what this crate decides.
//!
//! # Faults are not verdicts
//!
//! A view's substrate can fail to answer. That is
//! [`ChainView::Fault`](HeaderView::Fault), an associated type the crate
//! never inspects, returned as the *outer* `Err` of [`tx_against`] and —
//! wrapped in [`Fault::View`] — of [`fn@validate`]. [`fn@validate`] has two
//! more outer arms of its own ([`Fault::Stale`],
//! [`Fault::Corrupt`]; `fault.rs`): a claim the stateless stage was given
//! that the committing view refutes, and view data no conforming store
//! holds. [`form`]'s outer position is the [`Substrate`]'s fault; [`tx_form`]
//! has no view and no outer fault. A refusal is the inner `Err`, an
//! [`InvalidBlock`] naming its [`CenRow`]. None of the faults ever meets a
//! refusal — a store error or a stale claim cannot become a refusal by `?`,
//! by `From`, or by a hand-written arm (`check_store_error_conversion_ban.py`
//! holds the last of those for every fault token) — and a height above the
//! tip is an [`AtHeight::AboveTip`] the rule must match, not an `Option` it
//! can propagate away.

#![deny(unsafe_code)]

mod alt;
mod archival;
mod archival_reads;
mod block;
mod census;
mod coverage;
mod drain;
mod epoch_floor;
mod fault;
mod genesis_pin;
mod header_facts;
mod header_ladder;
mod header_path;
mod lone;
mod policy;
mod reorg;
mod rule_set;
mod rules;
mod substrate;
mod tree_growth;
mod trust;
mod validate;
mod verdict;
mod view;

/// The negative-fixture harness (§8.2): an in-memory `ChainView`
/// (`MockChain`), an environment (`MockSubstrate`), fixtures, and the
/// `assert_refused` / `boundary_pair` idiom every rule test uses.
///
/// Test-only inside this crate. Behind the `harness` feature it is also a
/// library surface for exactly one consumer — the store's mock-vs-`BatchView`
/// conformance test (slice 2 F11): the mock's fidelity to the real view is
/// a **gated property** there, not an assumption here. G1 puts that test on
/// the store side (this crate cannot name the store), so the mock travels
/// to it rather than the store to the mock. Not a production API; a normal
/// dependency enabling the feature is a review finding.
#[cfg(any(test, feature = "harness"))]
pub mod harness;
pub mod relay_floor;

pub use alt::{alt_against, AltChainView, AltValid, Fork, InvertedFork};
pub use archival::{
    admission_plan, branch_span_section_sizes, closed_and_final, drawable_epoch_walked_back,
    final_from, remember_window_epochs, shard_close, shard_close_height, span_section_sizes,
    tip_covers_section, tip_section_sizes, Accrual, AdmissionPlan, AdmissionPlanFault,
    ArchivalDelta, BranchSizesFault, ClaimRefused, ClaimedJoins, ClosedUniverse,
    DrawableDigestWrite, DrawableMemo, EpochClose, EpochGather, EpochIssues, IncludingBlocks,
    RecordWrite, RecordWriteKind, ReleasePreImage, SectionOf, Settlement, Slash, SupportIssue,
    SupportSettlement, WALK_BACK_EPOCHS,
};
pub use genesis_pin::GenesisPin;
// The support stream's schedule on the connect path (`SO-D12` S1): the
// transition writes a block's seats with it, and the store's bundle view
// requires the stored row to equal it (SI-43).
pub use archival::scheduled_seats;
// The serve-credit bundle rule (`archival/bundle.rs`): STAGED on the
// connect path. The verifier and its view trait are exported for the
// lanes that wire them (`SO-D12`'s cutover); the bundle queue runs the
// verifier against the tip, a block's producer derives its draws with
// the verifier's own selection, and the template fills its section at
// the switch. `form` and `validate` do not call them.
pub use archival::{
    check_section, check_section_stateless, draw_targets, fill_section, judge_bundles, open_body,
    open_reference, seats_with_carry, support_step, verify_bundle, AdmissionFault, Admitted,
    BundleInvalid, BundleRefused, BundleUnanswered, BundleView, DerivedDraw, DrawOrigin,
    DrawTargets, Drawn, SectionCharge, SectionCheckFailed, SectionRefused, SectionStanding,
    SupportCarry, SupportSeat, SupportStepFault, WindowClosed,
};
pub use block::{
    Candidate, ProvenPow, ReferenceClaim, ReferenceClaims, StructurallyValid, TxIdentity,
    ValidatedBlock, VerifiedReference,
};
pub use census::{CenRow, Flag, PolicyRow, Row, RowStatus};
pub use coverage::{Coverage, PolicyCoverage, RuleCoverage};
pub use drain::{tree_after, Drain, DrainedOutput};
pub use epoch_floor::{
    BlockDrawsFloor, Claimable, EpochFamily, EpochFloor, Pricing, ReleaseJournalFloor, Settling,
};
pub use fault::{
    Corrupt, DrawCountFault, DrawableEpochFault, Fault, FormAttempt, PerHeightRecord,
    RecordInvariant, ReferenceMismatch, Retry, SettlementCheck, Stale, ViewRead, MAX_FORM_ATTEMPTS,
};
pub use header_facts::{FormedHeader, OpenHeader};
pub use header_path::{
    bind_announced, bind_body, bind_supplied, form_header, judge_header, judge_header_cheap,
    HeaderJudged, HeaderProspect, ProspectFault,
};
pub use lone::{judge_lone_against, judge_lone_stateless, AgainstPass, StatelessPass};
pub use policy::{policy_form, PolicyRefused};
pub use relay_floor::{
    fee_ladder_at, fee_operands_at, relay_floor_at, relay_floor_under, relay_floor_window,
    relay_floor_window_under,
};
pub use reorg::{journal_horizon, journal_horizon_under, SlashLogFloor, D_MAX};
pub use rule_set::{
    AdmissionPolicy, AdmissionPolicyId, CappedEpoch, CappedEpochRefused, DifficultyRule,
    ReorgCapNotInsideEpoch, ReorgCapOutrunsSeedEpoch, ResponseWindowOutrunsAnchor, RuleSchedule,
    RuleSet, RuleSetId, SettlementEpochBlocks, SettlementSchedule,
};
pub use rules::block_weight::{
    block_weight_limit_at, effective_median_at, effective_median_at_windows, even_pair_median,
    median, medians_from, medians_over, medians_over_window, EffectiveMedian, Weights,
};
pub use rules::body::{ArchivalKey, BlockArchivalKeys};
pub use rules::difficulty::{cumulative_difficulty_after, target_claim, Target};
pub use rules::genesis::GenesisConflict;
pub use rules::miner::{
    closed_shards_before, closed_shards_through, tx_volume_span, tx_volume_span_of,
    tx_volume_window, TxVolumeSpan,
};
#[cfg(any(test, feature = "harness"))]
pub use rules::proofs::probes;
pub use rules::range_proof::{BatchOutcome, ListedProofs};
pub use rules::reward::{quote_emission, PaidEmission};
pub use rules::seed_height;
pub use rules::timestamps::mtp_median_at;
pub use rules::tx_against::{
    admissible_references, newest_admissible_reference, REFERENCE_BLOCK_MAX_AGE,
    REFERENCE_BLOCK_MIN_AGE,
};
pub use rules::tx_bond::{bond_post_vin, release_last_served};
pub use rules::tx_emission_against::{
    emission_epoch_facts, ClaimProofs, EmissionEpochFacts, EmissionEpochSnapshot,
    EmissionEpochStanding, EmissionProofs, EpochCloseBondFacts,
};
pub use rules::{recorded, recorded_header};
pub use shekyl_archival_retention::{CarriedBodies, DrawableEpoch, DrawableEpochError};
pub use shekyl_fcmp::LeafInput;
pub use substrate::Substrate;
pub use tree_growth::{
    grow, rebuild_right_edge, ChunkHash, FrontierFault, GrowFault, LayerWrite, RightEdgeSpan,
    TreeFrontier, TreeGrowth,
};
pub use trust::Trust;
#[cfg(any(test, feature = "harness"))]
pub use trust::{HARNESS_NETWORK, HARNESS_NETWORK_ID};
pub use validate::{
    form, form_judged, judge_slot_stateless, tx_against, tx_form, validate, validate_with_memo,
    FormClaims,
};
pub use verdict::{refused, ChainValid, InvalidBlock, Locus, TxSlot, Verdict};
pub use view::{
    AtHeight, BlockOutputs, ChainView, HeaderRecord, HeaderView, LeafSource, RecordedBlock,
    RecordedWeights, Tip,
};
