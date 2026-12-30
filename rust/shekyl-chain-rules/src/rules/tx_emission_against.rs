// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CEN-J23 and J25 verify an emission from the claimant's stored member view.
//! Auth-P precedes archival reads. The record gates current holdings and
//! double claims. Each member row gates the number of settlement point reads.
//! The epoch denominator is frozen. Its equality to the sum of member work
//! is checked at settlement (CVP-D6). The backing proof and Auth-B run last.

use shekyl_archival_retention::{
    emission_vin_verify, emission_vin_verify_backing, p_canonical_id_from_hybrid_pubkey,
    verify_claim_window, verify_persona_auth, ClaimantBondRecord,
};
use shekyl_network::ChainNetwork;
use shekyl_types::{CurveTreeRoot, TxHash};

use crate::archival::claimed_epoch_view;
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::fault::ViewRead;
use crate::rule_set::RuleSet;
use crate::rules::tx_against::ReferenceContext;
use crate::rules::tx_emission::{the_emission, J19, J22, J24};
use crate::rules::{Rule, TxContext};
use crate::verdict::{InvalidBlock, Verdict};
use crate::view::{ChainView, Tip};
use crate::{Claimable, EpochFloor};

/// A cited epoch has a budget, frozen total and claimant membership. Its
/// entries identify exactly the settlements that credited this member.
pub(crate) struct J23;

impl Rule for J23 {
    const ROW: CenRow = CenRow::J23;
}

/// The claimant's authenticated work, reward, mint and backing checks.
pub(crate) struct J25;

/// J25's two verifications of one emission claim, its membership-only
/// backing proof and its two hybrid auths, kept as a fact (`RV-Q4`,
/// `POOL_OWNER_ROUND.md` §5i). Minted by J25 alone, once both have
/// verified; a judgement handed one equal to the fact it would mint
/// verifies neither again ([`ClaimProofs::Kept`]).
///
/// The key is everything the two read. The backing proof reads the
/// transaction's bytes, the reference's anchor and depth, and the network
/// its signable hash is framed under; the auths read the bytes, the reward
/// commitments the bytes carry, and the network. The hash commits to every
/// byte, the anchor is the chain's root at the reference (CEN-I12's
/// record), and the depth is the declared one CEN-I13 admitted against
/// it, so no block that leaves the reference standing changes the fact. A
/// rule set is in the key as it is in [`crate::StatelessPass`]'s: a
/// schedule step voids it. What the claim reads from the chain (CEN-J23,
/// the record and J25's claim check) is not in it and is read again every
/// judgement.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmissionProofs {
    txid: TxHash,
    rule_set: RuleSet,
    network: ChainNetwork,
    anchor: CurveTreeRoot,
    tree_depth: u8,
}

/// How one judgement of an emission claim stood on J25's two proofs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimProofs {
    /// Verified at this judgement: no fact was kept, or the kept one was
    /// for another key.
    Verified(EmissionProofs),
    /// The kept fact is this judgement's: neither was verified again.
    Kept(EmissionProofs),
}

impl EmissionProofs {
    /// The fact this judgement mints, once the claim check has passed.
    ///
    /// The key is what the two proofs read, named on [`EmissionProofs`].
    /// The claim check's witness is not in it: that check reads the chain
    /// and runs on every judgement, ahead of this call, and a claim it
    /// refuses is refused with its proofs still kept. A kept fact is
    /// compared only for a claim the chain still admits.
    fn minted(
        cx: &TxContext<'_, ChainNetwork>,
        rule_set: &RuleSet,
        reference: &ReferenceContext,
    ) -> Self {
        Self {
            txid: cx.tx.txid_parts().hash,
            rule_set: *rule_set,
            network: *cx.network(),
            anchor: reference.anchor,
            tree_depth: reference.tree_depth,
        }
    }
}

impl ClaimProofs {
    /// The fact, to keep beside the claim.
    #[must_use]
    pub const fn proofs(&self) -> EmissionProofs {
        match self {
            Self::Verified(proofs) | Self::Kept(proofs) => *proofs,
        }
    }
}

impl Rule for J25 {
    const ROW: CenRow = CenRow::J25;
}

/// CEN-J26: the claim's spend FCMP++ proof verifies over the
/// `txin_to_key` subset **exactly as CEN-I15** (`blockchain.cpp:4046–4105`, "§7.1 step 7 …
/// identical to bond-post funding inputs"). The body is [`I15::verify`](crate::rules::tx_against::I15::verify)
/// over [`to_key_slots`](crate::rules::tx_against::to_key_slots) — the one derivation of which inputs are `ToKey`,
/// shared with the spend's and the bond post's attributions — against
/// J21's context. The claim always spends
/// (SL-D13: exactly two, H22's shape in `tx_form`), so the proof is always
/// present; the row's absent arm — no spends, no proof — is a shape H22
/// refuses first, and I15's body refuses an empty subset carrying a proof
/// rather than assume H22 ran. Refuses at the transaction, as the C++ does
/// (`reject_form`).
///
/// The one row of the emission's sequence the backing proof does not
/// cover: J25's membership-only proof is over the vin's backing output
/// and J22's signable hash, this one over the claim's spends and the full
/// prefix hash. A claim whose fee proof is corrupt passes J21, J23 and
/// J25 and is refused here — the driver's second refusal for the row.
pub(crate) struct J26;

impl Rule for J26 {
    const ROW: CenRow = CenRow::J26;
}

/// The rows this sequence records, in order. J26 left it on 2026-10-16:
/// the spend proof reads no chain and runs in `form`
/// ([`crate::rules::proofs::judge_proofs`]), which records it, vacuous or judged.
const CLAIM_ROWS: [CenRow; 2] = [CenRow::J23, CenRow::J25];

/// Parse the emission and check its window before authenticating the persona.
/// J23 reads the live record and the frozen facts for the claimed shards.
/// J25 prices the claim before checking its backing proof and Auth-B.
/// A matching proof cache entry covers only authentication and the backing proof.
/// Both view-bound rows are vacuous off the emission class, and J26 runs in form.
///
/// # Errors
///
/// Propagates storage faults and inconsistent frozen rows.
pub(crate) fn judge_emission_claim<'id, V: ChainView<'id>>(
    cx: &TxContext<'_, ChainNetwork>,
    view: &V,
    rule_set: &RuleSet,
    reference: Option<&ReferenceContext>,
    kept: Option<&EmissionProofs>,
    coverage: &mut RuleCoverage,
) -> Result<Verdict<Option<ClaimProofs>>, ViewRead<V::Fault>> {
    let Some((_, bytes)) = the_emission(cx) else {
        for row in CLAIM_ROWS {
            coverage.insert(row);
        }
        return Ok(Ok(None));
    };
    let invalid = |row| InvalidBlock::new(row, cx.locus());
    let Some(vin) = J19::parse(bytes) else {
        return Ok(Err(invalid(J19::ROW)));
    };
    let connecting = Tip::connecting_height(view.tip().map_err(ViewRead::View)?.as_ref());
    let schedule = rule_set.settlement_schedule();
    let Ok(window) = verify_claim_window(schedule, &vin, connecting.to_raw()) else {
        return Ok(Err(invalid(J25::ROW)));
    };
    let Some(reference) = reference else {
        return Ok(Err(invalid(J25::ROW)));
    };
    let Some(layers) = reference.tree_depth.checked_add(1) else {
        return Ok(Err(invalid(J25::ROW)));
    };
    let (commits, vout_reward_sum) = match J24::reward_commits(cx) {
        Ok(Some(set)) => set,
        Ok(None) => return Ok(Err(invalid(J24::ROW))),
        Err(refused) => return Ok(Err(refused)),
    };
    if J22::signable_hash(cx).is_none() {
        return Ok(Err(invalid(J22::ROW)));
    }
    let signable = cx.tx.tx_signable(cx.network_id());
    let proofs = EmissionProofs::minted(cx, rule_set, reference);
    let pending = if kept == Some(&proofs) {
        None
    } else {
        let Ok(auth) = verify_persona_auth(&vin, &commits, &signable, cx.network()) else {
            return Ok(Err(invalid(J25::ROW)));
        };
        Some(auth)
    };
    let persona = p_canonical_id_from_hybrid_pubkey(cx.network().name(), &vin.p_pubkey);
    let Some(record) = view.bond_record(&persona).map_err(ViewRead::View)? else {
        return Ok(Err(invalid(J23::ROW)));
    };
    let holdings = record.holdings.descriptor();
    let claimed: Vec<_> = record
        .claimed_settlement_epochs
        .iter()
        .map(|epoch| epoch.to_raw())
        .collect();
    let bond = ClaimantBondRecord {
        holdings: &holdings,
        claimed_settlement_epochs: &claimed,
    };
    let Ok(recorded) = window.verify_record(Some(&bond)) else {
        return Ok(Err(invalid(J23::ROW)));
    };
    let floor = EpochFloor::<Claimable>::under(connecting, schedule);
    let mut epochs = Vec::with_capacity(vin.work_claim.len());
    for claim in &vin.work_claim {
        let Some(epoch) = claimed_epoch_view(view, rule_set, &persona, claim, floor)? else {
            return Ok(Err(invalid(J23::ROW)));
        };
        epochs.push(epoch);
    }
    coverage.insert(J23::ROW);
    let Some(fee) = cx.tx.fee() else {
        return Ok(Err(invalid(J25::ROW)));
    };
    let Ok(claims) = recorded.verify_amounts(vout_reward_sum, fee, epochs.iter()) else {
        return Ok(Err(invalid(J25::ROW)));
    };
    let verdict = if let Some(persona_auth) = pending {
        let Ok(backing) = emission_vin_verify_backing(&vin, &reference.anchor, layers, &signable)
        else {
            return Ok(Err(invalid(J25::ROW)));
        };
        let Ok(auth) = persona_auth.verify_backing_auth() else {
            return Ok(Err(invalid(J25::ROW)));
        };
        let _verified = emission_vin_verify(claims, backing, auth);
        ClaimProofs::Verified(proofs)
    } else {
        ClaimProofs::Kept(proofs)
    };
    coverage.insert(J25::ROW);
    Ok(Ok(Some(verdict)))
}

#[cfg(test)]
#[path = "tx_emission_against_tests.rs"]
mod tests;
