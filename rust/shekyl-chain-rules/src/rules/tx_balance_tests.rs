// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CEN-H7, H11, H17, H18, H21 and H22. The balance fixtures live here so
//! `tx_tests` stays the classification, the limits, and the rows whose
//! subject is not a curve.

use super::{emission, refused_listed, refused_lone, with_inputs, KI};
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::harness::assert_refused;
use crate::harness::fixture::{
    balanced_emission, claiming_fee, coinbase, emission_vin, join_market, listed, mask_committing,
    multiple_of_g, persona, point, pqc_auth_filler, range_proof_over, sibling_key_image, G, TWO_G,
};
use crate::rule_set::RuleSet;
use crate::rules::tx::{TxContext, H17, H21, H22, H7};
use crate::rules::TxRule;
use crate::validate::tx_form;
use crate::verdict::{Locus, TxSlot};
use shekyl_archival_retention::{ArchivalRewardEmissionVin, BondPostKind as RetentionKind};
use shekyl_types::KeyImage;
use shekyl_wire::{BondPost, BondPostKind, Holdings, Output};
use shekyl_wire::{Ct, Input, Transaction};

// ---- the adopted crypto rows: H7, H17, H18, H21, H22 --------------------

/// A **balanced bond post** — the harness's [`join_market`] on `KI`
/// (slice 7 commit 7 moved the shape into the harness so the ingest's
/// mutation family can build the pair CEN-G10 refuses; DRS-E4 commit 4
/// made it the join, the one post that connects with no record to fold
/// over — CEN-L7 refuses a release or reinstate for a persona it does not
/// know). Its credit is the bond floor.
fn bond_post_tx() -> Transaction {
    join_market(KI, [0xB0; 32])
}

/// A **balanced emission** paying `reward` — the harness's
/// [`balanced_emission`] with the spends at point 13 and its sibling and a parseable
/// vin claiming epoch 1 as the persona tagged `0x13` (slice 8 row 8: the
/// emission statics J19 and J20 read the vin and the slot's key, so the
/// positive control carries a vin they admit).
fn emission_tx(reward: u64) -> Transaction {
    let Input::ArchivalRewardEmission { canonical_bytes } = emission_vin(0x13, &[1]) else {
        unreachable!("emission_vin builds an emission input");
    };
    balanced_emission(point(13), canonical_bytes, reward)
}

/// The balanced archival fixtures pass every landed row at both sites —
/// the positive controls for H21 and H22, and a check that `mask_committing`
/// is doing what it claims (a balance that holds is the only witness a
/// test can have for it). **`h14_loud_amounts_are_refused_except_on_an_emission`
/// depends on this test** for the evidence that H14 is reached through
/// `tx_form` on an emission: it asserts its loud case on `H14::check`
/// alone because the whole form needs the balance fixtured here. Narrowing
/// this test narrows that one.
///
/// Neither connect is judged here. The emission's needs the claimant's
/// record and a **settled** epoch (CEN-L7 re-runs claimability at the
/// connect), which no chain short enough for a unit test carries; the
/// join's is funded by a fixture spend, which CEN-I13 refuses on any view
/// (slice 6 row 6). Both connected forms are the scenario driver's
/// (`shekyl-chain-ingest`'s `scenario_join_tests`;
/// `DRS_E4_ARCHIVAL_WRITER.md` §5.2, commit 5).
#[test]
fn balanced_bond_post_and_emission_fixtures_pass() {
    for tx in [bond_post_tx(), emission_tx(5)] {
        let form = tx_form(&tx, TxSlot::Lone, &RuleSet::GENESIS)
            .unwrap_or_else(|r| panic!("the balanced fixture passes: {r}"));
        assert!(form.contains(CenRow::H21) && form.contains(CenRow::H22));
    }
}

// ---- CEN-H7 -------------------------------------------------------------

/// An output key that is not a point is refused on H7 — listed at both
/// sites, and at the miner slot too (the C++ runs `check_outs_valid` on
/// the coinbase; F9 judges the same key under its own row in `form`, so
/// the miner case is asserted on the rule alone).
#[test]
fn h7_a_non_point_output_key_is_refused_everywhere() {
    let mut tx = listed(KI);
    tx.prefix.outputs[0].key = [0x80; 32];
    refused_lone(&tx, CenRow::H7);
    refused_listed(&tx, CenRow::H7);
    let mut miner = coinbase(1);
    miner.prefix.outputs[0].key = [0x80; 32];
    let mut coverage = RuleCoverage::EMPTY;
    let cx = TxContext::derive(&miner, TxSlot::Miner, &mut coverage).expect("the coinbase");
    assert_refused(
        H7::check(&cx),
        CenRow::H7,
        Locus::Tx {
            slot: TxSlot::Miner,
        },
    );
}

// ---- CEN-H11 ------------------------------------------------------------

/// A key image that is not a point, the identity, and a small-order point
/// are each refused on H11 (at both sites for the first); a table point
/// passes.
#[test]
fn h11_a_non_point_identity_or_torsion_key_image_is_refused() {
    let with_image = |image: [u8; 32]| {
        with_inputs(vec![Input::fcmp_spend(shekyl_types::KeyImage::from_bytes(
            image,
        ))])
    };
    refused_lone(&with_image([0xC1; 32]), CenRow::H11);
    refused_listed(&with_image([0xC1; 32]), CenRow::H11);
    // The identity: `y = 1`, `x = 0`.
    let mut identity = [0u8; 32];
    identity[0] = 1;
    refused_lone(&with_image(identity), CenRow::H11);
    // The order-2 point `(0, −1)`: `y = p − 1`, a valid canonical encoding
    // that is not in the prime-order subgroup — `order·ki ≠ identity`.
    let mut order_two = [0xFFu8; 32];
    order_two[0] = 0xEC;
    order_two[31] = 0x7F;
    refused_lone(&with_image(order_two), CenRow::H11);
    assert!(tx_form(&listed(KI), TxSlot::Lone, &RuleSet::GENESIS)
        .expect("a table point is a valid image")
        .contains(CenRow::H11));
}

// ---- CEN-H17 ------------------------------------------------------------

/// A mask that is `G` (the trivial mask), a non-point mask, and a mask
/// count that differs from the output count are each refused on H17 for a
/// spend; and on the coinbase, `zeroCommit(amount)` — `G` for a zero
/// amount — is refused where F10 refuses it too (asserted on the rule).
#[test]
fn h17_trivial_or_invalid_or_miscounted_masks_are_refused() {
    let with_mask = |mask: [u8; 32]| {
        let mut tx = listed(KI);
        if let Ct::Fcmp { base, .. } = &mut tx.ct {
            base.commitments = vec![mask];
        }
        tx
    };
    refused_lone(&with_mask(G), CenRow::H17);
    refused_listed(&with_mask(G), CenRow::H17);
    refused_lone(&with_mask([0xa0; 32]), CenRow::H17);
    let mut two_masks = listed(KI);
    if let Ct::Fcmp { base, .. } = &mut two_masks.ct {
        base.commitments.push(TWO_G);
    }
    refused_lone(&two_masks, CenRow::H17);
    let mut miner = coinbase(1);
    if let Ct::Null(base) = &mut miner.ct {
        base.commitments = vec![G];
    }
    let mut coverage = RuleCoverage::EMPTY;
    let cx = TxContext::derive(&miner, TxSlot::Miner, &mut coverage).expect("the coinbase");
    assert_refused(
        H17::check(&cx),
        CenRow::H17,
        Locus::Tx {
            slot: TxSlot::Miner,
        },
    );
}

// ---- CEN-H18 ------------------------------------------------------------

/// A spend whose pseudo-out does not equal its mask plus the fee is refused
/// on H18: a non-zero fee against an otherwise balanced pair, and a
/// pseudo-out of `G` against a mask of `2·G`.
#[test]
fn h18_an_unbalanced_spend_is_refused() {
    let mut fee = listed(KI);
    if let Ct::Fcmp { fee: f, .. } = &mut fee.ct {
        *f = 1;
    }
    refused_lone(&fee, CenRow::H18);
    refused_listed(&fee, CenRow::H18);
    let mut short = listed(KI);
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut short.ct
    {
        p.pseudo_outs = vec![G];
    }
    refused_lone(&short, CenRow::H18);
}

/// The balance is over the **amounts**, not only the blindings. Every other
/// H18 fixture has pure `k·G` masks — zero hidden amounts — so an
/// implementation that summed only the `G` components of the commitments
/// and dropped each `amount·H` would balance them exactly and pass. Here
/// two masks commit to distinct non-zero hidden amounts (`3` and `4`) under
/// blindings `2·G` and `3·G`, and the one pseudo-out must carry `5·G + 7·H`;
/// with a fee of `2` it must carry `5·G + 9·H`. A pseudo-out carrying the
/// blindings alone (`5·G`) is refused, as is one off by one amount.
#[test]
fn h18_the_balance_is_over_the_hidden_amounts_not_only_the_blindings() {
    let with_pseudo_out = |fee: u64, pseudo_out: [u8; 32]| {
        // `listed` already carries two outputs (I1); only the masks and the
        // pseudo-out change.
        let mut tx = listed(KI);
        if let Ct::Fcmp {
            fee: f,
            base,
            prunable: Some(p),
            ..
        } = &mut tx.ct
        {
            *f = fee;
            base.commitments = vec![mask_committing(2, 3), mask_committing(3, 4)];
            p.pseudo_outs = vec![pseudo_out];
        }
        tx
    };
    let balanced = with_pseudo_out(0, mask_committing(5, 7));
    assert!(tx_form(&balanced, TxSlot::Lone, &RuleSet::GENESIS)
        .expect("the amounts sum")
        .contains(CenRow::H18));
    let with_fee = with_pseudo_out(2, mask_committing(5, 9));
    assert!(tx_form(&with_fee, TxSlot::Lone, &RuleSet::GENESIS)
        .expect("the amounts and the fee sum")
        .contains(CenRow::H18));
    // Blindings alone: what a G-only sum would accept.
    refused_lone(&with_pseudo_out(0, mask_committing(5, 0)), CenRow::H18);
    // The amounts summed wrong by one.
    refused_lone(&with_pseudo_out(0, mask_committing(5, 8)), CenRow::H18);
}

// ---- CEN-H21 ------------------------------------------------------------

/// Each departure from the bond-post shape, and an unbalanced credit, is
/// refused on H21: an auth count off by one, no funding spend, a pseudo-out
/// count off, an empty proof, both credit and debit set, a credit the
/// pseudo-out does not cover.
#[test]
fn h21_every_departure_from_the_bond_post_shape_or_balance_is_refused() {
    let base = bond_post_tx;
    let mut one_auth = base();
    if let Ct::Fcmp { pqc_auths, .. } = &mut one_auth.ct {
        pqc_auths.pop();
    }
    refused_lone(&one_auth, CenRow::H21);
    refused_listed(&one_auth, CenRow::H21);
    // No funding spend: a bond post alone — the class is BondPost{spends: 0}.
    let mut alone = base();
    alone.prefix.inputs.remove(0);
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(p),
        ..
    } = &mut alone.ct
    {
        pqc_auths.pop();
        p.pseudo_outs.clear();
    }
    refused_lone(&alone, CenRow::H21);
    let mut two_pseudo = base();
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut two_pseudo.ct
    {
        p.pseudo_outs.push(TWO_G);
    }
    refused_lone(&two_pseudo, CenRow::H21);
    let mut no_proof = base();
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut no_proof.ct
    {
        p.fcmp_proof.clear();
    }
    refused_lone(&no_proof, CenRow::H21);
    let mut both_terms = base();
    if let Input::BondPost(bond) = &mut both_terms.prefix.inputs[1] {
        bond.bond_debit = 1;
    }
    refused_lone(&both_terms, CenRow::H21);
    let mut wrong_credit = base();
    if let Input::BondPost(bond) = &mut wrong_credit.prefix.inputs[1] {
        bond.bond_credit = 999;
    }
    refused_lone(&wrong_credit, CenRow::H21);
}

/// A **balanced release** of `debit` (SL-D13's release shape, amended
/// 2026-12-18): the persona's two coins spent — of `KI` and its sibling,
/// pseudo-outs `1·G` and `4·G` — and the bond returned in two outputs,
/// `2·G + debit·H` and `3·G`, at zero fee, so
/// `Σ pseudoOuts + debit·H = Σ masks`. The post is the persona tagged
/// `0xB0`'s, kind `Other(Release)`, debiting the complete-tree bond.
fn release_tx(debit: u64) -> Transaction {
    let who = persona([0xB0; 32]);
    let mut tx = listed(KI);
    tx.prefix
        .inputs
        .push(Input::fcmp_spend(KeyImage::from_bytes(sibling_key_image(
            KI,
        ))));
    tx.prefix.inputs.push(Input::BondPost(Box::new(BondPost {
        hybrid_public_key: who.identity,
        p_canonical_id: who.id,
        kind: BondPostKind::Other(RetentionKind::Release as u8),
        holdings: Holdings::CompleteTree,
        bonded_total_atomic: debit,
        bond_credit: 0,
        bond_debit: debit,
    })));
    if let Ct::Fcmp {
        pqc_auths,
        base,
        prunable: Some(p),
        ..
    } = &mut tx.ct
    {
        pqc_auths.push(pqc_auth_filler());
        pqc_auths.push(pqc_auth_filler());
        base.commitments = vec![mask_committing(2, debit), multiple_of_g(3)];
        p.bulletproofs = vec![range_proof_over(&[(2, debit), (3, 0)])];
        p.pseudo_outs = vec![multiple_of_g(1), multiple_of_g(4)];
    }
    tx
}

/// `tx` with a third output appended to the prefix only: the per-output
/// arrays are left as they were, so the whole form refuses it earlier (H17,
/// I19), and the fixed-shape clause is asked on the row alone.
fn with_third_output(mut tx: Transaction) -> Transaction {
    tx.prefix.outputs.push(Output {
        amount: 0,
        key: point(6),
        view_tag: 4,
    });
    tx
}

/// Ask `R` alone of `tx` at the lone slot.
fn refused_by_row_alone<R: crate::rules::TxRule>(tx: &Transaction, row: CenRow) {
    let mut coverage = RuleCoverage::EMPTY;
    let cx = TxContext::derive(tx, TxSlot::Lone, &mut coverage).expect("a non-coinbase body");
    assert_refused(R::check(&cx), row, Locus::Tx { slot: TxSlot::Lone });
}

/// SL-D13's fixed shapes on H21. A release is the persona's two coins in
/// and the bond back in two outputs: the balanced release passes; one spend
/// (re-balanced, so only the count is wrong), three spends (likewise) and
/// three outputs are each refused. A join issues exactly two outputs:
/// three is refused, whatever it spends.
#[test]
fn h21_a_post_has_its_fixed_shape() {
    let release = release_tx(7);
    let form = tx_form(&release, TxSlot::Lone, &RuleSet::GENESIS)
        .unwrap_or_else(|r| panic!("the balanced release passes: {r}"));
    assert!(form.contains(CenRow::H21));

    let mut one_spend = release_tx(7);
    one_spend.prefix.inputs.remove(1);
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(p),
        ..
    } = &mut one_spend.ct
    {
        pqc_auths.pop();
        p.pseudo_outs = vec![multiple_of_g(5)];
    }
    refused_lone(&one_spend, CenRow::H21);

    let mut three_spends = release_tx(7);
    three_spends.prefix.inputs.insert(
        2,
        Input::fcmp_spend(KeyImage::from_bytes(sibling_key_image(sibling_key_image(
            KI,
        )))),
    );
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(p),
        ..
    } = &mut three_spends.ct
    {
        pqc_auths.push(pqc_auth_filler());
        p.pseudo_outs = vec![multiple_of_g(1), multiple_of_g(2), multiple_of_g(2)];
    }
    refused_lone(&three_spends, CenRow::H21);

    let three_outputs = with_third_output(release_tx(7));
    refused_by_row_alone::<H21>(&three_outputs, CenRow::H21);
    let join_three_outputs = with_third_output(bond_post_tx());
    refused_by_row_alone::<H21>(&join_three_outputs, CenRow::H21);
    let mut coverage = RuleCoverage::EMPTY;
    let join = bond_post_tx();
    let cx = TxContext::derive(&join, TxSlot::Lone, &mut coverage).expect("the join");
    assert!(H21::check(&cx).is_ok(), "the two-output join passes H21");
}

// ---- CEN-H22 ------------------------------------------------------------

/// Each departure from the emission shape, and an unbalanced reward, is
/// refused on H22: a zero reward, an auth count off, a pseudo-out count
/// off, a proof present with no spend (and absent with spends), and a
/// reward the mask does not commit to. An overflowing reward is H9's first.
#[test]
fn h22_every_departure_from_the_emission_shape_or_balance_is_refused() {
    let base = || emission_tx(5);
    let mut zero = base();
    zero.prefix.outputs[0].amount = 0;
    if let Ct::Fcmp { base: b, .. } = &mut zero.ct {
        b.commitments = vec![TWO_G, multiple_of_g(3)];
    }
    refused_lone(&zero, CenRow::H22);
    refused_listed(&zero, CenRow::H22);
    let mut one_auth = base();
    if let Ct::Fcmp { pqc_auths, .. } = &mut one_auth.ct {
        pqc_auths.pop();
    }
    refused_lone(&one_auth, CenRow::H22);
    let mut two_pseudo = base();
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut two_pseudo.ct
    {
        p.pseudo_outs.push(TWO_G);
    }
    refused_lone(&two_pseudo, CenRow::H22);
    // No spend, but a proof present: the class is Emission{spends: 0}.
    let mut no_spend_with_proof = with_inputs(vec![emission()]);
    no_spend_with_proof.prefix.outputs[0].amount = 5;
    if let Ct::Fcmp {
        base: b,
        prunable: Some(p),
        ..
    } = &mut no_spend_with_proof.ct
    {
        b.commitments = vec![mask_committing(2, 5), multiple_of_g(3)];
        p.pseudo_outs.clear();
    }
    refused_lone(&no_spend_with_proof, CenRow::H22);
    let mut spend_without_proof = base();
    if let Ct::Fcmp {
        prunable: Some(p), ..
    } = &mut spend_without_proof.ct
    {
        p.fcmp_proof.clear();
    }
    refused_lone(&spend_without_proof, CenRow::H22);
    let mut wrong_reward = base();
    wrong_reward.prefix.outputs[0].amount = 6;
    refused_lone(&wrong_reward, CenRow::H22);
}

/// SL-D13's claim shape on H22: two spends, two outputs, exactly one loud.
/// One spend and three spends (each re-balanced, so only the count is
/// wrong) are refused; a third output is refused on the row alone (the
/// form refuses the unfitted arrays earlier). Two loud outputs are
/// `tx_emission_tests`' (CEN-J24's set, asked alone).
#[test]
fn h22_a_claim_has_its_fixed_shape() {
    let mut one_spend = emission_tx(5);
    one_spend.prefix.inputs.remove(1);
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(p),
        ..
    } = &mut one_spend.ct
    {
        pqc_auths.remove(1);
        p.pseudo_outs = vec![multiple_of_g(5)];
    }
    refused_lone(&one_spend, CenRow::H22);

    let mut three_spends = emission_tx(5);
    three_spends.prefix.inputs.insert(
        2,
        Input::fcmp_spend(KeyImage::from_bytes(sibling_key_image(sibling_key_image(
            point(13),
        )))),
    );
    if let Ct::Fcmp {
        pqc_auths,
        prunable: Some(p),
        ..
    } = &mut three_spends.ct
    {
        pqc_auths.insert(2, pqc_auth_filler());
        p.pseudo_outs = vec![multiple_of_g(1), multiple_of_g(2), multiple_of_g(2)];
    }
    refused_lone(&three_spends, CenRow::H22);

    refused_by_row_alone::<H22>(&with_third_output(emission_tx(5)), CenRow::H22);
}

/// `tx`, its claim's backing proof carrying `pseudo_out`.
fn with_backing_pseudo_out(mut tx: Transaction, pseudo_out: [u8; 32]) -> Transaction {
    let canonical = tx
        .prefix
        .inputs
        .iter_mut()
        .find_map(|input| match input {
            Input::ArchivalRewardEmission { canonical_bytes } => Some(canonical_bytes),
            _ => None,
        })
        .expect("a claim carries its emission input");
    let mut vin = ArchivalRewardEmissionVin::read(&mut canonical.as_slice())
        .expect("the fixture's vin parses");
    assert_ne!(vin.backing.pseudo_out, pseudo_out, "the vin changes");
    vin.backing.pseudo_out = pseudo_out;
    *canonical = vin.serialize().expect("the vin serializes");
    tx
}

/// The backing's pseudo-out is not in the claim's balance (Q11): the
/// balance reads the two spends' pseudo-outs and nothing of the emission
/// input's bytes. A balanced claim passes whatever its backing commits to,
/// and a claim one atomic unit short is refused even when the backing
/// commits to exactly the missing unit.
#[test]
fn h22_the_backing_is_not_in_the_claims_balance() {
    for pseudo_out in [G, TWO_G, mask_committing(0, 5)] {
        let tx = with_backing_pseudo_out(emission_tx(5), pseudo_out);
        tx_form(&tx, TxSlot::Lone, &RuleSet::GENESIS)
            .unwrap_or_else(|r| panic!("the backing does not move the balance: {r}"));
    }
    let mut short = emission_tx(5);
    short.prefix.outputs[0].amount = 4;
    refused_lone(
        &with_backing_pseudo_out(short, mask_committing(0, 1)),
        CenRow::H22,
    );
}

/// The claim pays its fee from the mint (SL-D13): the loud output lowered
/// by the fee still balances, since the fee cancels out of
/// `Σ pseudoOuts + (loud + fee)·H = Σ masks + fee·H`. What bounds the fee
/// is §7.1 step 5 (`emission_verify_kat`'s
/// `step_5_counts_the_fee_in_the_mint`), not this row: a fee the loud
/// output was not lowered by passes here. A mint that
/// overflows — the loud amount plus a fee past `u64::MAX` — is refused.
#[test]
fn h22_the_claim_pays_its_fee_from_the_mint() {
    let paying = claiming_fee(emission_tx(5), 2);
    assert_eq!(paying.prefix.outputs[0].amount, 3);
    let form = tx_form(&paying, TxSlot::Lone, &RuleSet::GENESIS)
        .unwrap_or_else(|r| panic!("a claim paying its fee from the mint passes: {r}"));
    assert!(form.contains(CenRow::H22));

    // The fee set without lowering the loud output: a mint of 7 against a
    // loud 5. The fee cancels, so H22 admits it — the row does not bound the
    // fee; step 5 refuses the mint against the recomputed reward.
    let mut unbounded = emission_tx(5);
    if let Ct::Fcmp { fee, .. } = &mut unbounded.ct {
        *fee = 2;
    }
    assert!(tx_form(&unbounded, TxSlot::Lone, &RuleSet::GENESIS)
        .expect("H22 does not bound the fee")
        .contains(CenRow::H22));

    let mut overflow = emission_tx(5);
    if let Ct::Fcmp { fee, .. } = &mut overflow.ct {
        *fee = u64::MAX;
    }
    refused_by_row_alone::<H22>(&overflow, CenRow::H22);
}
