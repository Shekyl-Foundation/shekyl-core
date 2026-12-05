// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The entry points: [`form`] then [`validate`] for a block — two stages —
//! and [`tx_form`] / [`tx_against`] for one transaction.
//!
//! # Two stages, one property
//!
//! [`form`] is **stateless**: the candidate, [`FormClaims`] (the rule set,
//! the seed, the target, the reference claims, and the network id), and a
//! [`Substrate`] (clock, longhash) in; a [`StructurallyValid`] out. It runs
//! outside the exclusive write
//! transaction, in parallel with other blocks, and it is where every
//! stateless judgement lives: the header rows, the longhash, CEN-D1 against
//! the claimed target, every transaction's `tx_form` and CEN-H19's batch.
//! [`validate`] is **view-bound**: a `StructurallyValid`, a
//! `ChainView<'id>` and the rule set in force in; a `ChainValid<'id, V>` out.
//! It runs inside the transaction C2-R8 Q3 projects the view from, and it
//! verifies the claims `form` was given — the seed, the target, and the
//! rule set against that view, and the network id against the trust
//! `validate` holds — before judging anything
//! (`CHAIN_RULES_SLICE_2.md` §4.2, Q1/Q8). The partition is view-dependence
//! and nothing else (Q9). Since #1081's review (item 1) the transactions
//! sit on the stateless side of it too: nothing that reads no chain state
//! runs on the single writer.
//!
//! Both are generic over their substrate (`S: Substrate`, `V: ChainView<'id>`,
//! never `&dyn`), so DRS-E5's pool decorator and the daemon's verifier
//! implement the traits without this crate naming them. Each returns a
//! fault in the outer position and a verdict in the inner one; `validate`'s
//! outer position is a [`Fault<V::Fault>`] — the view's, or one of the two
//! kinds this crate defines (`fault.rs`). Inside a block rule, `?`
//! propagates a [`ViewRead`] — the view's fault, or a corrupt observation —
//! and `validate` maps that into [`Fault`]. A refusal is always written out as
//! [`refused`](crate::refused) at the site that judged, so the row is named
//! where the decision is made.
//!
//! # The pipeline
//!
//! `form` runs the stateless block rules in census order through
//! [`rules::run_form`], the longhash, CEN-D1 against the claimed target, then
//! [`tx_form`] at the miner slot and every listed slot, then CEN-H19's batch;
//! `validate` checks the three claims, then runs the view-bound block rules
//! through [`rules::run`], then judges each transaction against the view
//! ([`tx_against`]), unions the coverages (the stateless stage's included),
//! and mints the `ChainValid` only after the last rule passed. Coverage is never complete for any rule set until
//! every row has landed, so no verdict minted before then can be mistaken
//! for parity evidence.

use shekyl_network::NetworkId;
use shekyl_types::BlockHash;
use shekyl_wire::Transaction;

use crate::archival;
use crate::block::{
    Candidate, Derived, ProvenPow, ReferenceClaims, StructurallyValid, ValidatedBlock,
    VerifiedReference,
};
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::drain;
use crate::fault::{Fault, FormAttempt, Stale, ViewRead};
use crate::header_facts::{prove_header, HeaderProof};
use crate::header_ladder;
use crate::header_path::HeaderJudged;
use crate::rule_set::RuleSet;
use crate::rules::block_weight::{Medians, Weights};
use crate::rules::body::{G1, G10, G2, G9};
use crate::rules::difficulty::Target;
use crate::rules::header::{B1, B2, B5};
use crate::rules::miner::{Emission, F1, F10, F3, F7, F9};
use crate::rules::proofs::judge_proofs;
use crate::rules::reward;
use crate::rules::tx::{H1, H10, H11, H14, H15, H16, H17, H18, H19, H21, H22, H3, H4, H7, H9};
use crate::rules::tx_against::{judge_reference, judge_signatures, I7, L1};
use crate::rules::tx_bond::judge_bond_post;
use crate::rules::tx_emission::{J19, J20, J22, J24};
use crate::rules::tx_emission_against::{judge_emission_claim, ClaimProofs, EmissionProofs};
use crate::rules::tx_extra::{I19, I20};
use crate::rules::tx_inputs::{I1, I14, I16, I4, I5, I6, I8, I9, J11, J12, J28};
use crate::rules::{self, FormContext};
use crate::substrate::Substrate;
use crate::trust::Trust;
use crate::verdict::{ChainValid, InvalidBlock, Locus, TxSlot, Verdict};
use crate::view::ChainView;

/// Run the listed stateless rules in order; the first refusal is the verdict.
///
/// A macro rather than a loop because each rule is a distinct *type*
/// (SCW-18): the list is the slice's declaration of which rows the stage
/// evaluates, and a rule missing from it is a row missing from coverage —
/// which `ChainValid::mint` refuses if the row is `implemented` (G9).
macro_rules! judge_form {
    ($cx:expr, $coverage:expr; $($rule:ty),+ $(,)?) => {
        $(
            if let Err(refused) = rules::run_form::<$rule>(&$cx, &mut $coverage) {
                return Ok(Err(refused));
            }
        )+
    };
}

/// Run the listed view-bound rules in order; the first refusal is the
/// verdict. A [`ViewRead`] becomes [`Fault`] through [`From`]: the view's
/// own fault stays [`Fault::View`], and a corrupt observation stays
/// [`Fault::Corrupt`].
macro_rules! judge_block {
    ($cx:expr, $view:expr, $coverage:expr; $($rule:ty),+ $(,)?) => {
        $(
            if let Err(refused) =
                rules::run::<$rule, V>(&$cx, $view, &mut $coverage).map_err(Fault::from)?
            {
                return Ok(Err(refused));
            }
        )+
    };
}

/// The stateless stage: judge a candidate on every rule decidable without
/// the chain, and establish what the view-bound stage will read.
///
/// `claims` is what the caller says about the chain this block is joining
/// and the network its signatures bind: the rules in force, the block id at
/// the seed height (CEN-D3), the target CEN-D4 derives from the headers
/// below that height ([`target_claim`](crate::target_claim), the one
/// derivation), each listed body's reference, and the network id read from
/// the caller's [`Trust`] (`trust.network_id()`, NI-Q4).
/// `validate` checks each of them and returns a [`Stale`] fault, not a
/// refusal, if one moved (a reorg between the stages, a rule-set boundary,
/// or two stages that named different networks).
/// `attempt` is which try this is: a driver starts at
/// [`FormAttempt::FIRST`] and may only try again with the attempt a `Stale`
/// hands back (`fault.rs`: the bound is the type).
///
/// Order: B1, B2, then G2 and the coinbase shape (F1, F3, F7, F9, F10),
/// then the identity, the longhash and CEN-D1 against the claimed target,
/// then `tx_form` at every slot and CEN-H19's batch. A block that fails
/// one of those body rows does not pay for a longhash.
///
/// Returns `Err(fault)` if the substrate could not answer — the clock, the
/// verifier — which is not a judgement about the block; `Ok(Err(refused))`
/// if a stateless rule refused; `Ok(Ok(formed))` otherwise.
pub fn form<S: Substrate + ?Sized>(
    candidate: Candidate,
    claims: &FormClaims<'_>,
    substrate: &S,
    attempt: FormAttempt,
) -> Result<Verdict<StructurallyValid>, S::Fault> {
    // Read the clock once, before any rule: every stateless judgement is
    // against one instant, and the instant travels on the token.
    let clock = substrate.local_clock()?;
    let mut coverage = RuleCoverage::EMPTY;

    // Stateless block-level predicates, in census order: the header rows,
    // then the body's pairing (4.G — G2: the declared list is the carried
    // list, judged before anything reads a body *as* its declared hash),
    // then the coinbase's shape (4.F — one field of the block, judged here
    // because the coinbase never passes the per-transaction path).
    let cx = FormContext::new(&candidate, claims.rule_set);
    judge_form!(cx, coverage; B1, B2);
    // The body's pairing and the coinbase's shape, before the proof: a
    // block that fails one of these does not pay for a longhash.
    if let Err(refused) = block_rows(&candidate, claims.rule_set, &mut coverage) {
        return Ok(Err(refused));
    }

    // The proof tail `form_header` shares: identity (B6), longhash (D2),
    // CEN-D1 against the claimed target. Before the per-transaction rows,
    // so a block short of its proof-of-work costs RandomX and nothing of
    // them. The seed and the target are claims; `validate` and
    // `alt_against` verify them.
    let pow_blob = candidate.block.pow_blob();
    let facts = match prove_header(
        HeaderProof {
            header: candidate.block.header.clone(),
            pow_blob: &pow_blob,
            substrate,
            seed: claims.seed,
            target: claims.target,
            attempt,
            judged_at: clock,
        },
        &mut coverage,
    )? {
        Ok(facts) => facts,
        Err(refused) => return Ok(Err(refused)),
    };
    let verified = match slot_rows(
        &candidate,
        claims.rule_set,
        &claims.network,
        claims.references,
        &mut coverage,
    ) {
        Ok(verified) => verified,
        Err(refused) => return Ok(Err(refused)),
    };

    Ok(Ok(StructurallyValid::new(
        candidate,
        *claims.rule_set,
        claims.network,
        coverage,
        facts,
        verified,
    )))
}

/// What the caller claims about the chain a block is joining, and the
/// network its signatures bind. `form` does not derive these. `validate`
/// and `alt_against` check them.
///
/// One value, so [`form`] takes the candidate, these claims, the substrate
/// and the attempt: the four things the stateless stage is a function of.
pub struct FormClaims<'a> {
    /// The rules the caller claims are in force.
    pub rule_set: &'a RuleSet,
    /// The block id the caller claims sits at the seed height (CEN-D3).
    pub seed: BlockHash,
    /// The target the caller claims CEN-D4 derives (CEN-D1 judges against it).
    pub target: Target,
    /// Each listed body's reference, as the caller claims it.
    pub references: &'a ReferenceClaims,
    /// The network id signatures, proofs and emission auths bind (NI-Q4).
    pub network: NetworkId,
}

/// [`form`] from a header [`crate::judge_header`] has already proved.
///
/// The candidate's identity has to be the token's (CEN-B6). The token's
/// proven facts and its proof coverage (B1, B2, B6, D2, D1) stand in for
/// [`prove_header`]. [`block_rows`] and [`slot_rows`] are the functions
/// [`form`] calls, so the two entries cannot drift. There is no substrate:
/// the longhash inside the token is the proof, and this function cannot
/// ask for another.
pub fn form_judged(
    candidate: Candidate,
    judged: &HeaderJudged,
    references: &ReferenceClaims,
    network: &NetworkId,
) -> Verdict<StructurallyValid> {
    if shekyl_wire::identity_of_pow_blob(&candidate.block.pow_blob()) != judged.hash() {
        return Err(InvalidBlock::new(CenRow::B6, Locus::Block));
    }
    let mut coverage = *judged.proof_coverage();
    block_rows(&candidate, &judged.rule_set(), &mut coverage)?;
    let verified = slot_rows(
        &candidate,
        &judged.rule_set(),
        network,
        references,
        &mut coverage,
    )?;
    Ok(StructurallyValid::new(
        candidate,
        judged.rule_set(),
        *network,
        coverage,
        judged.facts().clone(),
        verified,
    ))
}

/// G2 and the coinbase shape (F1, F3, F7, F9, F10). Both `form` entries
/// run these before any per-transaction row; `form` runs them before the
/// proof.
fn block_rows(
    candidate: &Candidate,
    rule_set: &RuleSet,
    coverage: &mut RuleCoverage,
) -> Verdict<()> {
    let cx = FormContext::new(candidate, rule_set);
    rules::run_form::<G2>(&cx, coverage)?;
    rules::run_form::<F1>(&cx, coverage)?;
    rules::run_form::<F3>(&cx, coverage)?;
    rules::run_form::<F7>(&cx, coverage)?;
    rules::run_form::<F9>(&cx, coverage)?;
    rules::run_form::<F10>(&cx, coverage)?;
    Ok(())
}

/// Each transaction's stateless judgement, then CEN-H19's batch.
fn slot_rows(
    candidate: &Candidate,
    rule_set: &RuleSet,
    network: &NetworkId,
    references: &ReferenceClaims,
    coverage: &mut RuleCoverage,
) -> Verdict<Vec<Option<VerifiedReference>>> {
    let miner = (TxSlot::Miner, &candidate.block.miner_transaction);
    let listed = candidate
        .transactions
        .iter()
        .enumerate()
        .map(|(n, tx)| (TxSlot::Listed(n), tx));
    let mut verified = Vec::with_capacity(candidate.transactions.len());
    for (slot, tx) in core::iter::once(miner).chain(listed) {
        match judge_slot_stateless(tx, slot, rule_set, network, references, coverage) {
            Ok(reference) => {
                if slot != TxSlot::Miner {
                    verified.push(reference);
                }
            }
            Err(refused) => return Err(refused),
        }
    }
    rules::run_form::<H19>(&FormContext::new(candidate, rule_set), coverage)?;
    Ok(verified)
}

/// One slot's whole stateless judgement — the function `form` runs at every
/// slot and the pool door runs at [`TxSlot::Lone`] (DRS-E5 PR-b,
/// `DRS_E5_POOL_ALT_PRUNE.md` §2.2), so the pool admits on exactly what a
/// block is judged on. In order: [`tx_form`] (4.H and the stateless 4.I/4.J
/// rows), then the signatures (CEN-I17/I18 — a definition and the cheapest
/// verification), then the proofs over the caller's claims (CEN-I15, J26,
/// J27's verify half — the expensive verification). Every one reads the
/// transaction alone, and none runs inside the write transaction. A
/// transaction wrong in two of these rows is named by the earlier one — a
/// bad signature over a bad proof is CEN-I18's.
///
/// At `Lone`, and only there, CEN-H19's verification half follows: the
/// transaction's range proof verified as a batch of one
/// (`rules::range_proof`). At a block's slots `form` verifies every listed
/// proof in one batch after the slot loop, so the proof is verified once
/// either way, and a transaction wrong on a proof and on its range proof is
/// named by the proof row in both.
///
/// `references` is the caller's claims: the ingest driver's header ledger
/// for a block, the pool's view of the chain for a transaction
/// ([`ReferenceClaims::for_transaction`]). A reference with no claim is not
/// verified here, and `tx_against` refuses or faults it.
///
/// Yields what the slot's proof was verified against, for `tx_against`'s
/// comparison; `coverage` gains every row that passed.
///
/// # Errors
///
/// The refusal, at `slot`.
pub fn judge_slot_stateless(
    tx: &Transaction,
    slot: TxSlot,
    rule_set: &RuleSet,
    network: &NetworkId,
    references: &ReferenceClaims,
    coverage: &mut RuleCoverage,
) -> Verdict<Option<VerifiedReference>> {
    coverage.union(&tx_form(tx, slot, rule_set)?);
    // The class again, cheaply (`tx_form` derived it into its own
    // coverage; H5/H6 were recorded there).
    let mut scratch = RuleCoverage::EMPTY;
    let cx = rules::TxContext::derive(tx, slot, &mut scratch)?.on_network(*network);
    judge_signatures(&cx, coverage)?;
    let verified = judge_proofs(&cx, references, coverage)?;
    if slot == TxSlot::Lone {
        H19::verify_lone(tx)?;
        coverage.insert(<H19 as rules::Rule>::ROW);
    }
    Ok(verified)
}

/// What a transaction's whole stateless judgement at [`TxSlot::Lone`]
/// established — the pool's (DRS-E5 PR-b; the review of #1102, S1), and
/// CEN-M8's cache. Only [`judge_lone_stateless`] constructs one.
///
/// The judgement is a function of the transaction's bytes, the rule set,
/// the network the signatures bound, and the claim the chain made for its
/// reference: the transaction's hash commits to every byte (the prunable
/// hash and the PQC-auth component included), so a pass for one hash, under
/// one rule set, on one network, against one claim stays the answer for as
/// long as all four do. The pool keeps it beside
/// each held transaction and judges again only the view-bound half
/// (`tx_against`, and the policy) while the chain moves under it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StatelessPass {
    txid: shekyl_types::TxHash,
    rule_set: RuleSet,
    network: NetworkId,
    proven: Option<VerifiedReference>,
    coverage: RuleCoverage,
}

impl StatelessPass {
    /// What the proof was verified against, for `tx_against`'s comparison;
    /// `None` when the judgement verified no reference (its reference had
    /// no claim, or the class carries no proof).
    #[must_use]
    pub const fn proven(&self) -> Option<VerifiedReference> {
        self.proven
    }

    /// The rows the judgement recorded.
    #[must_use]
    pub const fn coverage(&self) -> RuleCoverage {
        self.coverage
    }

    /// Whether this pass is still `tx`'s judgement under `rule_set` on
    /// `network` against `claims`: the same transaction, the same rule set,
    /// the same network, and the claim its reference has now is the one the
    /// proof was verified against — or it had none then and has none now.
    #[must_use]
    pub fn holds_under(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &NetworkId,
        claims: &ReferenceClaims,
    ) -> bool {
        self.proven == claimed(tx, claims) && self.judged(tx, rule_set, network)
    }

    /// The pass step 1 would yield for `tx` under `rule_set` on `network`
    /// against `claims`, read off this one with nothing verified again:
    /// this pass while it [holds](Self::holds_under); this pass without its
    /// verified reference when that reference has no claim now; `None` when
    /// step 1 must run.
    ///
    /// The second case is a reference that left CEN-I11's window or the
    /// chain. Step 1 verifies a proof only against a claim
    /// ([`judge_proofs`]); every other row it ran read the transaction
    /// alone, which the same hash, rule set and network leave as they were.
    /// So with no claim step 1's verdict is this one's, with no reference
    /// and without the proof's row. The view-bound half then refuses the
    /// transaction, CEN-I7 if a key image is spent and else I10 or I11, as
    /// it would after step 1, and the signatures and range proof were not
    /// verified again on the way to that refusal (`POOL_OWNER_ROUND.md`
    /// §5i, *Aged out*).
    #[must_use]
    pub fn standing_under(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &NetworkId,
        claims: &ReferenceClaims,
    ) -> Option<Self> {
        let now = claimed(tx, claims);
        let standing = if self.proven == now {
            *self
        } else if self.proven.is_some() && now.is_none() {
            self.unproven(tx)?
        } else {
            return None;
        };
        self.judged(tx, rule_set, network).then_some(standing)
    }

    /// Whether this pass judged `tx` under `rule_set` on `network`: the
    /// same rule set, network and hash.
    fn judged(&self, tx: &Transaction, rule_set: &RuleSet, network: &NetworkId) -> bool {
        self.rule_set == *rule_set && self.network == *network && self.txid == tx.txid_parts().hash
    }

    /// This pass as step 1 records it with no claim for its reference: no
    /// verified reference, and the class's proof row
    /// ([`proof_row`](rules::proofs::proof_row)) dropped, since
    /// [`judge_proofs`] records it only on a verify. `None` for a
    /// transaction with no class, which no pass judged.
    fn unproven(&self, tx: &Transaction) -> Option<Self> {
        let verify_row = rules::proofs::proof_row(&lone_class(tx)?);
        let mut coverage = RuleCoverage::EMPTY;
        for row in self.coverage.iter().filter(|row| Some(*row) != verify_row) {
            coverage.insert(row);
        }
        Some(Self {
            proven: None,
            coverage,
            ..*self
        })
    }

    /// Whether `tx`, admitted at a tip with this pass, is admitted by the
    /// view-bound half again at a descendant of that tip whose CEN-I11
    /// window `claims` is, under `rule_set` on `network` — unless a block
    /// between the two spent one of its key images (CEN-I7), which the
    /// caller looks up in the blocks it was told of.
    ///
    /// True only for the ordinary spend whose pass [holds](Self::holds_under)
    /// with a verified reference. Its [`tx_against`] reads the chain through
    /// CEN-I7's key images and the reference rows alone: CEN-I10's lookup,
    /// CEN-I12's anchor and CEN-I13's depth read the reference block, which
    /// a descendant holds unchanged; CEN-I11's window is `claims`, and the
    /// pass holds only while its reference is in it. A bond post reads its
    /// record (CEN-J13 to J18) and an emission the close records and the
    /// claimant's (CEN-J23, J25), which blocks on the way can change: those
    /// are judged again (`POOL_OWNER_ROUND.md` §5i).
    #[must_use]
    pub fn stands_on_extension(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &NetworkId,
        claims: &ReferenceClaims,
    ) -> bool {
        self.proven.is_some()
            && matches!(lone_class(tx), Some(rules::tx::TxClass::Spend { .. }))
            && self.holds_under(tx, rule_set, network, claims)
    }
}

/// What `tx`'s reference is claimed as in `claims`, as a [`StatelessPass`]
/// records it: `None` when it names no reference or the reference has no
/// claim.
fn claimed(tx: &Transaction, claims: &ReferenceClaims) -> Option<VerifiedReference> {
    rules::tx_against::proof_reference(tx).and_then(|reference| {
        claims
            .get(&reference)
            .map(|claim| VerifiedReference { reference, claim })
    })
}

/// `tx`'s class at [`TxSlot::Lone`], or `None` when it has none. The
/// class's own rows are recorded by the judgement; this reads only the
/// class.
fn lone_class(tx: &Transaction) -> Option<rules::tx::TxClass> {
    let mut unrecorded = RuleCoverage::EMPTY;
    rules::tx::TxClass::derive(
        tx,
        TxSlot::Lone,
        rules::TxKind::of(TxSlot::Lone),
        &mut unrecorded,
    )
    .ok()
}

/// [`judge_slot_stateless`] at [`TxSlot::Lone`], as a [`StatelessPass`] —
/// or what `prior` [still stands as](StatelessPass::standing_under), and
/// nothing is verified again: no signature, no range proof, no FCMP++
/// proof. `form` never passes a prior: a block's proofs are verified in
/// its own judgement (`E5-Q8`).
///
/// # Errors
///
/// The refusal, at `Lone`.
pub fn judge_lone_stateless(
    tx: &Transaction,
    rule_set: &RuleSet,
    network: &NetworkId,
    claims: &ReferenceClaims,
    prior: Option<&StatelessPass>,
) -> Verdict<StatelessPass> {
    if let Some(pass) = prior.and_then(|pass| pass.standing_under(tx, rule_set, network, claims)) {
        return Ok(pass);
    }
    let mut coverage = RuleCoverage::EMPTY;
    let proven = judge_slot_stateless(tx, TxSlot::Lone, rule_set, network, claims, &mut coverage)?;
    Ok(StatelessPass {
        txid: tx.txid_parts().hash,
        rule_set: *rule_set,
        network: *network,
        proven,
        coverage,
    })
}

/// The view-bound stage: judge a [`StructurallyValid`] against the chain it
/// will connect onto, under `rule_set`, with what this node takes on the
/// release's word (`trust`: the genesis pin CEN-E1 reads — `PDM-Q5`,
/// `trust.rs`). `rule_set` and `trust`
/// are orthogonal inputs: the first is consensus, the second is node
/// state, and `connect` compares only the first against what is in force.
///
/// Returns, in order of what happened:
///
/// * `Err(Fault::Stale(_))` — a claim `form` was given does not hold: the
///   seed (CEN-D3), the target (CEN-D4) or the rule set against this view,
///   or the network id against `trust`. Not a judgement about the block;
///   the payload says whether the driver may redo `form`.
/// * `Err(Fault::View(fault))` — the view's substrate failed before a
///   verdict was reached. Not a judgement about the block; the caller halts.
/// * `Err(Fault::Corrupt(_))` — the view answered with data no conforming
///   store holds. The writer halt.
/// * `Ok(Err(refused))` — a rule refused. `refused.rule` is the census row,
///   `refused.locus` where in the candidate it pointed.
/// * `Ok(Ok(valid))` — every rule the set enforces passed.
///   `valid.coverage()` records which rows were actually evaluated, the
///   stateless stage's included.
///
/// The miner transaction and each listed transaction are judged by
/// [`tx_against`] at their slot; `form` already judged each by [`tx_form`].
/// Every refusal is written at the slot the transaction occupies.
///
/// The verdict inherits the view's brand *and* its type. Judged against one
/// view, it cannot be connected under another — the store's `connect` takes
/// a `ChainValid<'id, StoreView<'_, 'id>>`, and a verdict from a different
/// transaction, or from an unbranded view that merely borrowed the `'id`,
/// does not unify with it.
///
/// That is a property of the types, with no runtime behaviour to test; the
/// test is the program that must not compile, and it lives in
/// `tests/trybuild/` (`verdict_does_not_escape_its_view.rs`: a verdict
/// judged against an inner brand cannot be connected under an outer one,
/// `E0521`; `unbranded_view_does_not_connect.rs`: a view implementing
/// `ChainView` for every `'id` mints `ChainValid<'id, Evil>`, which is not
/// `ChainValid<'id, View<'id>>`, `E0308`; and
/// `verdict_connects_under_its_own_view.rs`, the positive control). They
/// were two `compile_fail` doctests here until 2026-10-10. A doctest's
/// `compile_fail` cannot say *why* the program failed, and from 2026-09-29
/// — when `ChainView` grew the archival reads and the doctests' stub views
/// did not — both passed because the stubs no longer implemented the trait,
/// not because `connect` refused the verdict. `trybuild` snapshots the
/// stderr, so the cause is the thing asserted.
pub fn validate<'id, V: ChainView<'id>>(
    formed: StructurallyValid,
    view: &V,
    rule_set: &RuleSet,
    trust: &Trust,
) -> Result<Verdict<ChainValid<'id, V>>, Fault<V::Fault>> {
    validate_with_memo(formed, view, rule_set, trust, None)
}

/// [`validate`], with the connect loop's drawable memo.
///
/// `memo` is the set the count has already built, keyed by the epoch and
/// the opening block's hash (`SO-D12b`). [`None`] rebuilds on every miss
/// through the same function a hit returns. The memo is not chain state:
/// a harness with none and a node with one write the same rows.
pub fn validate_with_memo<'id, V: ChainView<'id>>(
    formed: StructurallyValid,
    view: &V,
    rule_set: &RuleSet,
    trust: &Trust,
    memo: Option<&mut archival::DrawableMemo>,
) -> Result<Verdict<ChainValid<'id, V>>, Fault<V::Fault>> {
    // The stateless stage's rule-set claim, checked before any rule reads
    // the wrong parameters. A mismatch is the world having moved, not a
    // verdict — and the retry is bounded by the attempt the token carries.
    if formed.rule_set() != *rule_set {
        return Err(Fault::Stale(Stale::RuleSet {
            formed_under: Box::new(formed.rule_set()),
            in_force: Box::new(*rule_set),
            retry: formed.attempt().next(),
        }));
    }
    // The network the signatures were judged under, checked before any
    // emission auth reads it. A mismatch is two stages naming different
    // networks, not a verdict — the same class as the rule set above.
    let network = formed.network_id();
    if network != trust.network_id() {
        return Err(Fault::Stale(Stale::Network {
            formed_under: network,
            in_force: trust.network_id(),
            retry: formed.attempt().next(),
        }));
    }

    let mut coverage = *formed.coverage();

    // Definitions the predicates read, derived once — the same function the
    // alt tier calls — and recorded where they are derived: the connecting
    // height, the seed (D3), the MTP window (C3), the target (D4, minted
    // through D6) and the work it implies, the comparison (D1b). B6 was
    // recorded by `form` and rides on the token. CEN-D6 is held by the
    // target's type (rules::difficulty module docs). This tier does not
    // record D5: the window is the recorded chain.
    let derived = header_ladder::derive(
        formed.seed(),
        formed.target(),
        formed.attempt(),
        view,
        rule_set,
        &mut coverage,
    )?;
    let connecting = derived.connecting;
    let cumulative_difficulty = derived.cumulative_difficulty;
    let cx = crate::rules::BlockContext::from_derived(&formed, derived, trust);
    let header = cx.as_header();
    let target = cx.target;

    // View-bound block-level predicates (4.A–4.G). The header rules are the
    // ladder's three segments, written once and shared with the alt tier.
    // Between them: B5 after the parent link; the bundle section (CEN-J29
    // through J37) after the clock and before the coinbase rows, the slot
    // the deleted CEN-B4 held; G1 before the slot loop, the only place it
    // has a witness on a spend (slice 7 Q8).
    //
    // The section files the epochs its window names into `memo` first,
    // then admits through `&`, so the count below reads a memo admission
    // has already filled (`archival::memo`'s contract). `memo` is reborrowed
    // here and handed whole to the count after.
    if let Err(refused) = header_ladder::parent_link(&header, view, &mut coverage)? {
        return Ok(Err(refused));
    }
    judge_block!(cx, view, coverage; B5);
    if let Err(refused) = header_ladder::clock(&header, view, &mut coverage)? {
        return Ok(Err(refused));
    }
    let mut memo = memo;
    let admitted = match rules::bundle_admission::admit(
        cx.candidate(),
        connecting,
        view,
        rule_set,
        &network,
        formed.attempt(),
        memo.as_deref_mut(),
        &mut coverage,
    )? {
        Ok(admitted) => admitted,
        Err(refused) => return Ok(Err(refused)),
    };
    if let Err(refused) = header_ladder::anchor(&header, view, &mut coverage)? {
        return Ok(Err(refused));
    }
    if let Err(refused) = header_ladder::coinbase_height(&cx, view, &mut coverage)? {
        return Ok(Err(refused));
    }
    judge_block!(cx, view, coverage; G1);

    // The 4.F definitions (F11, F13, F15, F20): the emission this height is
    // priced at, F14b's operand once the block's weight is known (below).
    // Nothing here refuses; a fault is the view's.
    let emission = Emission::derive(view, connecting, &mut coverage)?;
    // CEN-G6: the two medians in force for this height, one window read
    // (slice 7 Q2 (b)). Before the slot loop with the other definitions —
    // it reads only the view; the block's own weight joins it after the
    // loop (G6b), once every transaction has been judged.
    let medians = Medians::derive(view, connecting, &mut coverage)?;

    let candidate = cx.candidate();
    let miner = (TxSlot::Miner, &candidate.block.miner_transaction);
    let listed = candidate
        .transactions
        .iter()
        .enumerate()
        .map(|(n, tx)| (TxSlot::Listed(n), tx));
    // The emission auths (CEN-J25) bind the network id the token recorded
    // (NI-F11). The check above has made it the trust's.
    for (slot, tx) in core::iter::once(miner).chain(listed) {
        // `form` judged each transaction on its own (`tx_form`); what is
        // left is what reads the chain. The slot is the transaction's
        // position, so the locus arrives named and nothing is re-homed.
        match tx_against(
            tx,
            slot,
            view,
            rule_set,
            &network,
            formed.verified_reference(slot),
            formed.attempt(),
        )? {
            Ok(tx_coverage) => coverage.union(&tx_coverage),
            Err(refused) => return Ok(Err(refused)),
        }
    }
    // CEN-L1 spans the slots — a key image twice among the block's inputs —
    // and runs once every slot has passed: each slot's view is the chain
    // before the block, so this is the only place the repeat is visible to
    // the validator. Last, as the C++'s `add_spent_key` refusal is. Beside
    // it, the two archival cross-transaction passes (G9, G10; slice 7): the
    // same shape — a key twice among the block's inputs — over the emission
    // and bond-post keys.
    judge_block!(cx, view, coverage; L1, G9, G10);

    // CEN-G6b: the block's weight and the long-term weight `connect`
    // records for it, under the medians derived above. After the loop so
    // every body's weight is a judged body's (H1 bounded it); the
    // definition the 4.F consumers (F14, F14b — commit 5) read next.
    let weights = Weights::derive(medians, cx.candidate(), &mut coverage);

    // The reward chain (slice 7 commits 5 and 9): F14 refuses a block over
    // twice the median, F14b prices the penalised reward, F16 splits it,
    // F17 splits the listed fees, G11/G13 state the accrual and the burn,
    // F18 holds the coinbase to the two miner legs, G12 advances the
    // supply — one sequence after the medians, in the C++'s order
    // (`validate_miner_transaction` runs after every body is judged). The
    // verdict carries what it yields.
    let paid = match reward::judge_emission(
        connecting,
        &emission,
        &weights,
        cx.candidate(),
        &mut coverage,
    ) {
        Ok(paid) => paid,
        Err(refused) => return Ok(Err(refused)),
    };

    // The drain (DRS-E3 §3.2): what matured at this height and the root
    // the tree has once it is appended. Not a rule — the last rule has
    // passed — but the derivation the verdict carries because the root
    // determines future validity (`CTW-Q1`). Runs after every refusal
    // could have fired so a refused block never grows anything.
    let (root_after, drained) = drain::tree_after(view, connecting, rule_set)?;

    // The archival transition (DRS-E4 §3.1, `ARW-Q1`): what this block
    // does to the bond records, the serve credits, the slash log and the
    // epoch state, derived here and carried to the store, which holds no
    // archival arithmetic. A rule (CEN-L7) — a post the folds cannot apply
    // refuses the block at its input — so it runs before the assembly.
    // The count keys its memo by this block's hash. Taken before the
    // transition borrows `cx`, which borrows `formed`: the hash is `Copy`
    // and the borrow ends with the statement.
    let hash = formed.hash();
    let mut count_memo = archival::CountMemo {
        open_hash: hash,
        memo,
    };
    let archival = match archival::transition(
        view,
        connecting,
        rule_set,
        cx.candidate(),
        paid.accrual,
        &mut count_memo,
        &mut coverage,
    )? {
        Ok(delta) => delta,
        Err(refused) => return Ok(Err(refused)),
    };

    // `cx` borrows `formed`. The derived scalars above are `Copy`.
    drop(cx);
    let pow = ProvenPow::computed(formed.seed(), formed.pow());
    let (candidate, _stateless) = formed.into_parts();
    let block = ValidatedBlock::derive(
        candidate,
        hash,
        Derived {
            target,
            cumulative_difficulty,
            root_after,
            drain: drained,
            weights,
            emission: paid,
            archival,
            admitted,
            pow,
        },
    );
    Ok(Ok(ChainValid::mint(block, rule_set, coverage)))
}

/// Run the listed per-transaction rules in order; the first refusal is the
/// verdict (`tx_form` returns a `Verdict` directly, so `?` is that return).
/// Out-of-scope rows are recorded vacuous by [`rules::run_tx`].
macro_rules! judge_tx {
    ($cx:expr, $coverage:expr; $($rule:ty),+ $(,)?) => {
        $(
            rules::run_tx::<$rule>(&$cx, &mut $coverage)?;
        )+
    };
}

/// Stateless per-transaction rules (census 4.H): everything decidable from
/// the transaction's bytes alone. Shared verbatim by block connect and pool
/// admission — the C++ `ver_non_input_consensus`'s two sites, one function.
///
/// `slot` is where the transaction sits — the pool passes [`TxSlot::Lone`],
/// `validate` the block's own `Miner` / `Listed(n)` — and is where a refusal
/// points. The transaction's kind (coinbase position or not) is derived from
/// the slot, never from its bytes (slice 5 Q2 as amended: a sole-`gen`
/// transaction outside the miner slot is judged as a non-coinbase
/// transaction); rules scoped to non-coinbase transactions are recorded
/// vacuous at the miner slot.
///
/// `_rule_set` is the contract's parameter (`CHAIN_RULES_CRATE.md` §4.6) and
/// the pool's call site; no 4.H row reads it today — every 4.H limit is a
/// frozen constant beside its rule (`rules::tx`, the F21 arrangement) — and
/// the first row that varies by schedule step is its first reader.
///
/// **CEN-H23 holds by construction here** (`by_construction(shekyl_wire::Transaction,
/// "doctest:tx_form")`): a transaction must deserialize before any rule
/// judges it, and this function takes a [`Transaction`], not bytes — an
/// unparseable blob is `Transaction::from_bytes`'s `Err`, at the caller,
/// and never reaches a rule.
///
/// **What that does and does not hold.** It holds that *bytes* cannot reach
/// the rules unparsed. It does **not** hold that the value *was* parsed:
/// [`Transaction`] is a public struct with public fields, so a caller can
/// hand-build one the parser would refuse — a `BondPostKind::Other` carrying
/// the JoinMarket tag, a PQC blob over the wire's cap — and every production
/// caller today (the ingest driver, the pool) parses bytes, so none does.
/// On such a value the wire's `serialize()` / `serialized_len()` `.expect`
/// the writer's refusal and **panic**, which H1 reaches first (#839 review).
/// The structural close is the wire's: a parsed-witness constructor
/// (`Transaction::full` / `pruned`, FOLLOWUPS) so nothing constructs an
/// unparseable value without naming it — not a second copy of the writer's
/// invariant here. The falsifier is the program that must not compile —
/// the bytes handed straight to the rules:
///
/// ```compile_fail
/// use shekyl_chain_rules::{tx_form, RuleSet, TxSlot};
/// let blob: &[u8] = &[0x03, 0x00];
/// let _ = tx_form(blob, TxSlot::Lone, &RuleSet::GENESIS);
/// ```
pub fn tx_form(tx: &Transaction, slot: TxSlot, _rule_set: &RuleSet) -> Verdict<RuleCoverage> {
    let mut coverage = RuleCoverage::EMPTY;
    // H5 (the `gen` half) and H6 are judged as the class is derived — the
    // C++ single-sources them in `classify_archival_tx` too. Order against
    // the C++: it runs H1–H3 before `check_tx_semantic`; a transaction that
    // is both oversized and mixed is refused on H6 here and on H1 there —
    // one refusal either way, the row differs.
    let cx = rules::TxContext::derive(tx, slot, &mut coverage)?;
    // Three bands, and the first refusal is the verdict.
    //
    // 1. The 4.H line every transaction is held to. H1 (serialized size) is
    //    the byte bound and runs first; the rest of the line is slice 5's
    //    order — with I19 and I20 (the `tx_extra` rows, slice 6 commit 3)
    //    where `check_tx_semantic` runs the shape adapter: after
    //    `check_outs_valid` (H7) and before `check_money_overflow` (H9).
    //    I20 is `TxScope::Coinbase` and records as vacuous on every listed
    //    slot.
    //    I4 (the input cap) sits immediately before H3 (`ICD-R11`), so a
    //    transaction over the cap is named by the cap. It hides nothing: the
    //    cap is the weight limit's own maximum, so every transaction I4
    //    refuses is also over H3, and H3 already runs ahead of the shape rows.
    //    The cheaper check runs first.
    // 2. Class shape (H20–H22), then H19's BP+ layout. A transaction that
    //    fails its shape and an input-path row is named by the shape: a
    //    proof-less bond post is H21, not "fewer than two outputs". That is
    //    also where the C++ caller ran these arms. I1 stays in band 3 for
    //    this reason: a transaction under two outputs is not implied by any
    //    band-1 row, so pulling I1 ahead of H21 would hide the class failure.
    //    H19's verification half is `form`'s block fold
    //    (`rules::range_proof`), which records the row once the batch has
    //    decided, so this call stays unrecorded: a pass here is the layout
    //    alone.
    // 3. The stateless input-path rows, and 4.J's stateless rows: J2 (the
    //    serve credit's pass records against its vins, after H20 has
    //    required the region), J11 and J12 (the bond post's key, hint and
    //    JoinMarket coupling, after H21 has required the shape — the first
    //    two arms of the C++ `check_archival_bond_post_input`), J28 (the
    //    JoinMarket's receipt key is a key — after J12, so a post wrong in
    //    both keys is named by the older row), and the
    //    emission statics J19, J20, J22, J24 (the vin's parse, the slot's
    //    key, the signable hash and the reward commit set, after H22 has
    //    required the shape — the C++ emission arm's byte-only checks, in
    //    its order; `rules::tx_emission`).
    judge_tx!(cx, coverage; H1, I4, H3, H4, H7, I19, I20, H9, H10, H11, H14, H15, H16, H17, H18);
    judge_tx!(cx, coverage; H21, H22);
    rules::run_tx_unrecorded::<H19>(&cx)?;
    judge_tx!(
        cx, coverage; I1, I5, I6, I8, I9, I14, I16, J11, J12, J28, J19, J20, J22, J24
    );
    Ok(coverage)
}

/// Stateful per-transaction rules (census 4.I, the view-bound half):
/// everything that needs the recorded chain — spent key images, and with
/// the later commits the reference block and the tree. The pool passes its
/// view decorator here.
///
/// Runs after [`tx_form`] has admitted the bytes, as the C++'s
/// `check_tx_inputs` runs its DB lookups after its stateless arms; the
/// class is derived again here (cheaply) so a caller that skipped
/// `tx_form` still gets H5/H6's refusal rather than a rule judging an
/// unclassified transaction.
///
/// Takes the **slot**, as [`tx_form`] does, for the same reason: the kind a
/// rule's scope reads is the slot's, never the bytes' (slice 5 Q2), and a
/// view-bound rule scoped `NonCoinbase` must know it is looking at the
/// miner transaction without asking the transaction. The pool passes
/// [`TxSlot::Lone`]; `validate` passes the position. A refusal names the
/// slot it was given.
///
/// The fault is a [`ViewRead`]: the view's own, or a store invariant a
/// per-height read observed broken (CEN-I12's root at a height I10 just
/// found recorded answering `AboveTip` — [`crate::Corrupt::HoleBelowTip`]). A
/// caller treats the second as `validate` does: the writer halt, never a
/// verdict.
///
/// `network` is the caller's network id, from its trust as `form` takes it:
/// an emission's two auths sign it (CEN-J25, `NETWORK_IDENTITY.md` NI-F11).
///
/// # Errors
///
/// The view's fault, or [`ViewRead::Corrupt`] as above.
pub fn tx_against<'id, V: ChainView<'id>>(
    tx: &Transaction,
    slot: TxSlot,
    view: &V,
    rule_set: &RuleSet,
    network: &NetworkId,
    verified: Option<VerifiedReference>,
    attempt: FormAttempt,
) -> Result<Verdict<RuleCoverage>, Fault<V::Fault>> {
    Ok(
        judge_against(tx, slot, view, rule_set, network, verified, attempt, None)?
            .map(|pass| pass.coverage),
    )
}

/// What [`judge_lone_against`] established for a transaction at
/// [`TxSlot::Lone`]: the rows it recorded, and for an emission claim how
/// CEN-J25 stood on its two proofs, whose fact the pool keeps beside the
/// claim (`RV-Q4`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AgainstPass {
    coverage: RuleCoverage,
    claim_proofs: Option<ClaimProofs>,
}

impl AgainstPass {
    /// The rows the judgement recorded.
    #[must_use]
    pub const fn coverage(&self) -> RuleCoverage {
        self.coverage
    }

    /// How J25 stood on an emission claim's two proofs; `None` off the
    /// class.
    #[must_use]
    pub const fn claim_proofs(&self) -> Option<ClaimProofs> {
        self.claim_proofs
    }
}

/// [`tx_against`] at [`TxSlot::Lone`] for a transaction the pool holds,
/// handed what it kept from its last judgement: an emission claim's
/// [`EmissionProofs`] (`RV-Q4`). J25 verifies the claim's backing proof and
/// auths again only when `kept` is not the fact this judgement would mint;
/// every row that reads the chain reads it, and a refusal is the row
/// [`tx_against`] names. `validate` never passes a kept fact: a block's
/// claims are verified in its own judgement.
///
/// # Errors
///
/// As [`tx_against`].
pub fn judge_lone_against<'id, V: ChainView<'id>>(
    tx: &Transaction,
    view: &V,
    rule_set: &RuleSet,
    network: &NetworkId,
    verified: Option<VerifiedReference>,
    kept: Option<&EmissionProofs>,
) -> Result<Verdict<AgainstPass>, Fault<V::Fault>> {
    judge_against(
        tx,
        TxSlot::Lone,
        view,
        rule_set,
        network,
        verified,
        FormAttempt::FIRST,
        kept,
    )
}

/// [`tx_against`]'s body, with the kept proofs [`judge_lone_against`]
/// hands J25.
#[allow(
    clippy::too_many_arguments,
    reason = "tx_against's seven and the kept proofs"
)]
fn judge_against<'id, V: ChainView<'id>>(
    tx: &Transaction,
    slot: TxSlot,
    view: &V,
    rule_set: &RuleSet,
    network: &NetworkId,
    verified: Option<VerifiedReference>,
    attempt: FormAttempt,
    kept: Option<&EmissionProofs>,
) -> Result<Verdict<AgainstPass>, Fault<V::Fault>> {
    // The rule set reaches the archival rows here: J15's reorg cap and
    // settlement schedule, J16's current epoch at the connecting height
    // (`judge_bond_post`), J23's close heights and J25's schedule
    // (`judge_emission_claim`). No 4.I row reads it yet; the first that
    // does (a schedule step varying a reference-window constant, Q5) takes
    // it from the same argument.
    let mut coverage = RuleCoverage::EMPTY;
    let cx = match rules::TxContext::derive(tx, slot, &mut coverage) {
        Ok(cx) => cx.on_network(*network),
        Err(refused) => return Ok(Err(refused)),
    };
    // Order: the C++'s `check_tx_inputs` looks up each key image as it
    // walks the inputs (I7, `blockchain.cpp:3414–3467`), then runs the
    // class's arm (`:3516`, `:3606`, `:3734`): the serve credit's and the
    // bond post's record reads, then the reference sequence (I10 yields
    // the height, I11 measures it, I12 reads the anchor; on an emission
    // the whole context is J21's and is yielded for the emission's proof
    // rows; on a bond post it is J27's, after the post has been judged
    // against its record — `check_archival_bond_post_input` at `:3616`,
    // the funding half at `:3654`). I13 and I15 join the spend's sequence
    // in `judge_reference`, not here.
    match rules::run_tx_against::<I7, _, _>(&cx, view, &mut coverage).map_err(ViewRead::View)? {
        Ok(()) => {}
        Err(refused) => return Ok(Err(refused)),
    }
    // The bond-post arms of `check_tx_inputs`, in the C++'s per-kind order:
    // a JoinMarket's statics against the record's absence (J14) then its
    // identity key (J13); a Release's slot against the record's committed
    // `bond_spend_pk` (J13, `cold_authority_pin`) then its full exit,
    // cooldown and settlement (J16, the one row reading the rule set); a
    // Reinstate's open interval and unchanged holdings (J18) then its
    // identity key (J13). Before the signatures, as the C++ pins the key
    // before `verify_transaction_pqc_auth` verifies it — I18 asks whether
    // the slot's key signed; J13 asks whether it is the right key. A
    // JoinMarket's held shards are admissible at the parent (J15) between
    // its statics and its key, as the C++ gathers between the two. J15 is
    // the first 4.J row to read a per-height record, so the sequence's
    // fault is a `ViewRead` from here on. Before the funding half (J27, in
    // `judge_reference`), as the C++ judges the post before its funding
    // spends' reference and proof: a post refused against its record is
    // these rows' whatever its proof says. *Records-was:* the reference
    // sequence ran ahead of this arm until 2026-10-08, when the bond post
    // was a vacuous class there and the order between them was moot.
    match judge_bond_post(&cx, view, rule_set, &mut coverage)? {
        Ok(()) => {}
        Err(refused) => return Ok(Err(refused)),
    }
    let reference = match judge_reference(&cx, view, verified, attempt, &mut coverage)? {
        Ok(reference) => reference,
        Err(refused) => return Ok(Err(refused)),
    };
    // The emission arm of `check_tx_inputs`: CEN-J25's window, then every
    // claimed epoch's frozen close gathered (J23), then the verify over
    // the gathers, the claimant's record before the block, J21's reference
    // context and the statics' operands (J25), then the fee inputs' FCMP++
    // proof as I15's over the `ToKey` subset (J26). Before the signatures,
    // as the C++ verifies the claim before `verify_transaction_pqc_auth`.
    let claim_proofs =
        match judge_emission_claim(&cx, view, rule_set, reference.as_ref(), kept, &mut coverage)? {
            Ok(claim_proofs) => claim_proofs,
            Err(refused) => return Ok(Err(refused)),
        };
    // The signature sequence (CEN-I17/I18) and the proofs (I15, J26, J27's
    // verify) ran in `form` — nothing they read is the chain's
    // (2026-10-16). What this stage holds for them is above: the context
    // the chain yields, compared with the claim the proof was verified
    // under.
    Ok(Ok(AgainstPass {
        coverage,
        claim_proofs,
    }))
}

#[cfg(test)]
#[path = "validate_tests.rs"]
mod validate_tests;
