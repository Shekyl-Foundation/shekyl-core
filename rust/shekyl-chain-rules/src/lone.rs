// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One transaction at [`TxSlot::Lone`]: the pool's stateless pass and the
//! view-bound judgement that keeps an emission claim's proofs.
//!
//! A block is [`crate::validate()`]. What the pool holds is judged here, at
//! one slot, and the pass it keeps is this module's. The block path calls
//! [`crate::tx_against`] and passes no kept fact.

use shekyl_network::ChainNetwork;
use shekyl_wire::Transaction;

use crate::block::{ReferenceClaims, VerifiedReference};
use crate::coverage::RuleCoverage;
use crate::fault::{Fault, FormAttempt};
use crate::rule_set::RuleSet;
use crate::rules::tx_emission_against::{ClaimProofs, EmissionProofs};
use crate::rules::{self};
use crate::validate::{judge_against, judge_slot_stateless};
use crate::verdict::{TxSlot, Verdict};
use crate::view::ChainView;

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
    network: ChainNetwork,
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

    /// Whether [`Self::standing_under`] returns this pass: the claim its
    /// reference has now is the one the proof was verified against, or it
    /// had none then and has none now, and the transaction, rule set and
    /// network are the ones this pass judged. A reference that has left
    /// the claims is the other arm of that function, and this one is false
    /// there.
    #[must_use]
    pub fn holds_under(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &ChainNetwork,
        claims: &ReferenceClaims,
    ) -> bool {
        self.standing_under(tx, rule_set, network, claims)
            .is_some_and(|standing| standing.proven == self.proven)
    }

    /// The pass step 1 would yield for `tx` under `rule_set` on `network`
    /// against `claims`, read off this one with nothing verified again:
    /// this pass when the claim is the one it was verified against; this
    /// pass without its verified reference when that reference has no claim
    /// now; `None` when step 1 must run.
    ///
    /// The second case is a reference that left CEN-I11's window or the
    /// chain. Step 1 verifies a proof only against a claim
    /// ([`crate::rules::proofs::judge_proofs`]); every other row it ran read
    /// the transaction alone, which the same hash, rule set and network
    /// leave as they were. So with no claim step 1's verdict is this one's,
    /// with no reference and with the proof rows
    /// [`crate::rules::proofs::record_proof_rows`] writes when nothing was
    /// verified. The view-bound half then refuses the transaction, CEN-I7
    /// if a key image is spent and else I10 or I11, as it would after step
    /// 1, and the signatures and range proof were not verified again on the
    /// way to that refusal (`POOL_OWNER_ROUND.md` §5i, *Aged out*).
    #[must_use]
    pub fn standing_under(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &ChainNetwork,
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
    fn judged(&self, tx: &Transaction, rule_set: &RuleSet, network: &ChainNetwork) -> bool {
        self.rule_set == *rule_set && self.network == *network && self.txid == tx.txid_parts().hash
    }

    /// This pass as step 1 records it with no claim for its reference.
    ///
    /// No verified reference, and the proof rows rewritten by
    /// [`crate::rules::proofs::coverage_without_verified_proof`]: the same
    /// function [`judge_proofs`](crate::rules::proofs::judge_proofs) uses,
    /// with nothing verified. `None` for a transaction with no class, which
    /// no pass judged.
    fn unproven(&self, tx: &Transaction) -> Option<Self> {
        let class = lone_class(tx)?;
        Some(Self {
            proven: None,
            coverage: rules::proofs::coverage_without_verified_proof(&class, self.coverage),
            ..*self
        })
    }

    /// Whether `tx`, admitted at a tip with this pass, is admitted by the
    /// view-bound half again at a descendant of that tip whose CEN-I11
    /// window `claims` is, under `rule_set` on `network` — unless a block
    /// between the two spent one of its key images (CEN-I7), which the
    /// caller looks up in the blocks it was told of.
    ///
    /// True only for an ordinary spend whose [standing pass](Self::standing_under)
    /// still carries the reference it was verified against. That pass is
    /// this one ([`holds_under`](Self::holds_under)): the other arm clears
    /// the reference, and those spends are judged at the door. Its
    /// [`crate::tx_against`] reads the chain through CEN-I7's key images
    /// and the reference rows alone: CEN-I10's lookup, CEN-I12's anchor
    /// and CEN-I13's depth read the reference block, which a descendant
    /// holds unchanged; CEN-I11's window is `claims`, and the pass stands
    /// only while its reference is in it. A bond post reads its record
    /// (CEN-J13 to J18) and an emission the close records and the
    /// claimant's (CEN-J23, J25), which blocks on the way can change:
    /// those are judged again (`POOL_OWNER_ROUND.md` §5i).
    #[must_use]
    pub fn stands_on_extension(
        &self,
        tx: &Transaction,
        rule_set: &RuleSet,
        network: &ChainNetwork,
        claims: &ReferenceClaims,
    ) -> bool {
        matches!(lone_class(tx), Some(rules::tx::TxClass::Spend { .. }))
            && self
                .standing_under(tx, rule_set, network, claims)
                .is_some_and(|standing| standing.proven.is_some())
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
    network: &ChainNetwork,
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
    /// The rows and the claim-proof outcome one view-bound judgement produced.
    pub(crate) const fn from_judgement(
        coverage: RuleCoverage,
        claim_proofs: Option<ClaimProofs>,
    ) -> Self {
        Self {
            coverage,
            claim_proofs,
        }
    }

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

/// [`crate::tx_against`] at [`TxSlot::Lone`] for a transaction the pool
/// holds, handed what it kept from its last judgement: an emission claim's
/// [`EmissionProofs`] (`RV-Q4`). J25 verifies the claim's backing proof and
/// auths again only when `kept` is not the fact this judgement would mint;
/// every row that reads the chain reads it, and a refusal is the row
/// [`crate::tx_against`] names. `validate` never passes a kept fact: a
/// block's claims are verified in its own judgement.
///
/// # Errors
///
/// As [`crate::tx_against`].
pub fn judge_lone_against<'id, V: ChainView<'id>>(
    tx: &Transaction,
    view: &V,
    rule_set: &RuleSet,
    network: &ChainNetwork,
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

#[cfg(test)]
#[path = "lone_tests.rs"]
mod lone_tests;
