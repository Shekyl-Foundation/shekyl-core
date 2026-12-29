// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::StatelessPass;
use crate::block::{ReferenceClaims, VerifiedReference};
use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::harness::fixture::spendable_chain;
use crate::harness::MockChain;
use crate::rule_set::RuleSet;
use crate::rules;
use shekyl_wire::Transaction;

/// A pass for `tx` as [`judge_lone_stateless`] would record it on `chain`:
/// its reference's claim there, if the window holds one. Built here, beside
/// the type, so the predicate is pinned without a proof to verify.
fn pass_on(chain: &MockChain, tx: &Transaction) -> StatelessPass {
    let claims = in_window_of(chain);
    let proven = rules::tx_against::proof_reference(tx).and_then(|reference| {
        claims
            .get(&reference)
            .map(|claim| VerifiedReference { reference, claim })
    });
    StatelessPass {
        txid: tx.txid_parts().hash,
        rule_set: RuleSet::GENESIS,
        network: shekyl_network::ChainNetwork::HARNESS,
        proven,
        coverage: RuleCoverage::EMPTY,
    }
}

/// CEN-I11's window of claims at the height `chain`'s next block connects at.
fn in_window_of(chain: &MockChain) -> ReferenceClaims {
    chain.with_view(|view| {
        let tip = crate::view::HeaderView::tip(&view).expect("a mock view");
        let connecting = crate::Tip::connecting_height(tip.as_ref());
        ReferenceClaims::in_window(&view, connecting).expect("a mock view")
    })
}

#[test]
fn only_a_spend_with_its_reference_in_the_window_stands_on_an_extension() {
    use crate::harness::fixture::{anchored_on, chain_of, listed_on};
    use crate::rules::tx::{bond_post, emission, spend, with_inputs};
    let network = crate::HARNESS_NETWORK;
    let base = spendable_chain();
    let stands = |tx: &Transaction, pass: &StatelessPass, at: &MockChain| {
        pass.stands_on_extension(tx, &RuleSet::GENESIS, &network, &in_window_of(at))
    };

    // A spend admitted at the base stands at a descendant while its
    // reference (genesis) is in the window: one block on.
    let spent = listed_on(&base, [0x51; 32]);
    let pass = pass_on(&base, &spent);
    assert!(
        pass.proven().is_some(),
        "the fixture's reference is in the window"
    );
    let one_on = chain_of(crate::REFERENCE_BLOCK_MIN_AGE.to_raw() + 1);
    assert!(stands(&spent, &pass, &one_on));
    // CEN-I11: once genesis is below the window it does not, however few
    // key images moved.
    let aged = chain_of(crate::REFERENCE_BLOCK_MAX_AGE.to_raw() + 2);
    assert!(in_window_of(&aged)
        .get(&rules::tx_against::proof_reference(&spent).expect("an Fcmp spend"))
        .is_none());
    assert!(!stands(&spent, &pass, &aged));
    // Another rule set: the pass is not the judgement there.
    assert!(!pass.stands_on_extension(
        &spent,
        &RuleSet::GENESIS.with_levers(
            core::num::NonZeroU128::new(7),
            crate::CappedEpoch::PRODUCTION
        ),
        &network,
        &in_window_of(&one_on),
    ));

    // A pass that verified no reference never stands: the comparison it
    // would meet at CEN-I12 needs one.
    let unproven = StatelessPass {
        proven: None,
        ..pass
    };
    assert!(!stands(&spent, &unproven, &one_on));
    // Nor where none is claimed now, as none was then: the reference
    // aged out and the pass would otherwise hold.
    assert!(unproven.holds_under(&spent, &RuleSet::GENESIS, &network, &in_window_of(&aged)));
    assert!(!stands(&spent, &unproven, &aged));

    // A bond post and an emission read records blocks can change, however
    // their passes hold.
    for class in [bond_post(), emission()] {
        let tx = anchored_on(&base, with_inputs(vec![class, spend(1)]));
        let pass = pass_on(&base, &tx);
        assert!(pass.holds_under(&tx, &RuleSet::GENESIS, &network, &in_window_of(&one_on)));
        assert!(!stands(&tx, &pass, &one_on));
    }
}

/// A pass is kept under the whole network value, its name and its id: a
/// pass kept under one name is refused under another with the same id,
/// since J11 and J20 recompute a persona's id under the name. Under the
/// same value it stands.
#[test]
fn a_pass_kept_under_one_name_is_refused_under_another() {
    let base = spendable_chain();
    let tx = crate::harness::fixture::listed_on(&base, [0x53; 32]);
    let pass = pass_on(&base, &tx);
    let claims = in_window_of(&base);
    assert_eq!(
        pass.standing_under(&tx, &RuleSet::GENESIS, &crate::HARNESS_NETWORK, &claims),
        Some(pass),
        "the pass stands under the network it was kept under"
    );
    let renamed = shekyl_network::ChainNetwork::for_tests(
        shekyl_network::Network::Testnet.name_id(),
        *crate::HARNESS_NETWORK.id(),
    );
    assert_eq!(
        pass.standing_under(&tx, &RuleSet::GENESIS, &renamed, &claims),
        None,
        "a pass kept under one name stands under another"
    );
    let other_id =
        shekyl_network::ChainNetwork::for_tests(*crate::HARNESS_NETWORK.name(), [0x4f; 16]);
    assert_eq!(
        pass.standing_under(&tx, &RuleSet::GENESIS, &other_id, &claims),
        None,
        "a pass kept under one id stands under another"
    );
}

/// A pass whose reference has no claim now stands as step 1 would record it
/// with no claim: no reference, and its class's proof row dropped (step 1
/// records it only on a verify). One whose claim holds stands as it is; one
/// under another rule set, or whose reference is claimed differently now,
/// does not, and step 1 runs again.
#[test]
fn a_pass_whose_reference_left_the_claims_stands_without_it() {
    use crate::harness::fixture::{anchored_on, chain_of, listed_on};
    use crate::rules::tx::{bond_post, emission, spend, with_inputs};
    let network = crate::HARNESS_NETWORK;
    let base = spendable_chain();
    let one_on = chain_of(crate::REFERENCE_BLOCK_MIN_AGE.to_raw() + 1);
    let aged = chain_of(crate::REFERENCE_BLOCK_MAX_AGE.to_raw() + 2);
    let standing = |tx: &Transaction, pass: &StatelessPass, at: &MockChain| {
        pass.standing_under(tx, &RuleSet::GENESIS, &network, &in_window_of(at))
    };
    // Each proof-bearing class, its pass recording every proof row as
    // step 1 does on a verify.
    let classes = [
        (listed_on(&base, [0x52; 32]), CenRow::I15),
        (
            anchored_on(&base, with_inputs(vec![bond_post(), spend(1)])),
            CenRow::J27,
        ),
        (
            anchored_on(&base, with_inputs(vec![emission(), spend(1)])),
            CenRow::J26,
        ),
    ];
    for (tx, verify_row) in &classes {
        let mut pass = pass_on(&base, tx);
        for row in [CenRow::I15, CenRow::J26, CenRow::J27, CenRow::H19] {
            pass.coverage.insert(row);
        }
        assert!(pass.proven().is_some(), "{verify_row}: a proven fixture");
        // Its claim holds one block on: the pass itself.
        assert_eq!(standing(tx, &pass, &one_on), Some(pass));
        // Its reference aged out: the pass without its reference or its
        // class's proof row, every other row kept.
        let without = standing(tx, &pass, &aged).expect("it stands without its reference");
        assert_eq!(without.proven(), None);
        assert!(!without.coverage().contains(*verify_row), "{verify_row}");
        for row in pass.coverage().iter().filter(|row| row != verify_row) {
            assert!(without.coverage().contains(row), "{verify_row}: {row} kept");
        }
        // Read again at the aged tip, it holds as it is.
        assert_eq!(standing(tx, &without, &aged), Some(without));
        // Another rule set: not the judgement there, claim or no claim.
        let levered = RuleSet::GENESIS.with_levers(
            core::num::NonZeroU128::new(7),
            crate::CappedEpoch::PRODUCTION,
        );
        for at in [&one_on, &aged] {
            assert_eq!(
                pass.standing_under(tx, &levered, &network, &in_window_of(at)),
                None
            );
        }
    }

    // A reference claimed differently now than when the proof verified:
    // step 1 must verify it against the new claim.
    let (spent, _) = &classes[0];
    let pass = pass_on(&base, spent);
    let verified = pass.proven().expect("a proven fixture");
    let moved = StatelessPass {
        proven: Some(VerifiedReference {
            claim: crate::block::ReferenceClaim {
                root: shekyl_types::CurveTreeRoot::from_bytes([0xee; 32]),
                ..verified.claim
            },
            ..verified
        }),
        ..pass
    };
    assert_eq!(standing(spent, &moved, &one_on), None);
    // A pass for another transaction is not this one's.
    let (other, _) = &classes[1];
    assert_eq!(standing(other, &pass, &aged), None);
}
