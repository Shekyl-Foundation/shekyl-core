// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

use super::*;
use crate::census::CenRow;
use crate::fault::{Fault, FormAttempt, Retry, Stale};
use crate::harness::fixture::{candidate, candidate_on, coinbase, spendable_chain};
use crate::harness::{
    expected_target, formed, formed_on, formed_under, judged, Faulted, MockChain, MockSubstrate,
};
use crate::rule_set::RuleSetId;
use crate::substrate::Substrate;
use crate::trust::Trust;
use crate::TxIdentity;

#[test]
fn a_well_formed_candidate_passes_and_covers_only_the_landed_rows() {
    // On the youngest chain that can list a spend (CEN-I11), a coinbase-only
    // block: the one well-formed block a `MockChain` can hold, since a
    // fixture spend is refused at CEN-I13 on any view (slice 6 row 6 — until
    // which this candidate listed two of them; a genesis block listing
    // spends is a shape consensus refuses, and until slice 6 commit 5 it
    // was one of those). The coverage a block with real spends records is
    // `shekyl-chain-ingest`'s `scenario_spend_tests` (`Mined::judged_by`).
    let chain = spendable_chain();
    chain.with_view(|view| {
        let input = candidate_on(&chain, Vec::new());
        let valid = judged(validate(
            formed_on(&chain, input),
            &view,
            &RuleSet::GENESIS,
            &Trust::UNPINNED,
        ))
        .expect("the fixture satisfies every landed rule");
        assert_eq!(valid.rule_set_id(), RuleSetId::GENESIS);
        // Slice 1's block rows — B1, B2 from the stateless stage, A2,
        // B5 from the view-bound one, B6 from the derivation — slice 2's
        // 4.C rows (C1, C2 predicates; C3 definition) and 4.D rows (D2 in
        // form; D3's verification, D4 the target, D6 at its mint, D1b the
        // comparison, D1 the predicate), the switch's J29–J37 (the bundle
        // section, after the clock), slice 3's E1, and slice 4's 4.F
        // rows (F1, F3, F7, F9, F10 in form; F4, F5, F6 view-bound; F11,
        // F13, F15, F20 the emission definitions), slice 7's G2 (the
        // body's pairing, in form), its two
        // block-weight definitions (G6 before the slot loop, G6b after
        // it) and its reward chain after them (F14 the bound, F14b the
        // paid reward, F16 the split, F17 the fee split, G11/G13 the
        // accrual and its genesis arm, F18 the exact payout, G12 the
        // supply), and nothing else (the per-tx entry points are still
        // empty; F2/F8/F19/F21 and G3/G4/G5 hold by construction and are
        // never in a coverage).
        assert_eq!(
            valid.coverage().iter().collect::<Vec<_>>(),
            [
                CenRow::A2,
                CenRow::B1,
                CenRow::B2,
                CenRow::B5,
                CenRow::B6,
                CenRow::C1,
                CenRow::C2,
                CenRow::C3,
                CenRow::D1,
                CenRow::D1b,
                CenRow::D2,
                CenRow::D3,
                CenRow::D4,
                CenRow::D6,
                CenRow::D7,
                CenRow::E1,
                CenRow::F1,
                CenRow::F3,
                CenRow::F4,
                CenRow::F5,
                CenRow::F6,
                CenRow::F7,
                CenRow::F9,
                CenRow::F10,
                CenRow::F11,
                CenRow::F13,
                CenRow::F14,
                CenRow::F14b,
                CenRow::F15,
                CenRow::F16,
                CenRow::F17,
                CenRow::F18,
                CenRow::F20,
                CenRow::G1,
                CenRow::G2,
                CenRow::G6,
                CenRow::G6b,
                CenRow::G9,
                CenRow::G10,
                CenRow::G11,
                CenRow::G12,
                CenRow::G13,
                CenRow::H1,
                CenRow::H3,
                CenRow::H4,
                CenRow::H5,
                CenRow::H6,
                CenRow::H7,
                CenRow::H9,
                CenRow::H10,
                CenRow::H11,
                CenRow::H14,
                CenRow::H15,
                CenRow::H16,
                CenRow::H17,
                CenRow::H18,
                // H19's block fold: nothing listed, so the batch is empty and
                // the row records vacuously (`rules::range_proof`).
                CenRow::H19,
                CenRow::H21,
                CenRow::H22,
                // Slice 6 commit 2: the stateless 4.I rows, every one
                // recorded on the coinbase as vacuous (`NonCoinbase`).
                CenRow::I1,
                CenRow::I4,
                CenRow::I5,
                CenRow::I6,
                // Slice 6 commit 4: the first view-bound row (I7, vacuous
                // on the coinbase, a lookup on each spend) and the
                // block-level L1, which passes with no image repeated.
                CenRow::I7,
                CenRow::I8,
                CenRow::I9,
                // Slice 6 commit 5: the regular-spend reference rows — the
                // reference recorded (I10), in the window (I11), the anchor
                // read at its height (I12, a definition). Slice 6 row 6
                // (2026-10-08): the declared depth against the tree at the
                // reference (I13) and the proof over that context (I15).
                CenRow::I10,
                CenRow::I11,
                CenRow::I12,
                CenRow::I13,
                CenRow::I14,
                CenRow::I15,
                CenRow::I16,
                // Slice 6 commit 7: the signing preimage, a definition
                // recorded where the hashes are derived.
                CenRow::I17,
                CenRow::I18,
                CenRow::I19,
                CenRow::I20,
                // Slice 8 row 4: the bond post's statics and key selection,
                // vacuous on the coinbase (no post).
                CenRow::J11,
                CenRow::J12,
                CenRow::J28,
                CenRow::J13,
                // Slice 8 rows 5 and 6: the post against its record and the
                // join's admission, vacuous likewise.
                CenRow::J14,
                CenRow::J15,
                CenRow::J16,
                CenRow::J18,
                // Slice 6 row 6: the bond post's funding half, vacuous on
                // the coinbase likewise.
                CenRow::J27,
                // Slice 8 row 8: the emission statics, vacuous on the
                // coinbase (no emission vin).
                CenRow::J19,
                CenRow::J20,
                // Slice 8 row 9: the emission's reference context, gathers
                // and verify, vacuous on the coinbase likewise.
                CenRow::J21,
                CenRow::J22,
                CenRow::J23,
                CenRow::J24,
                CenRow::J25,
                CenRow::J26,
                // The switch's C3: the bundle section, always in coverage —
                // `None` is the empty section against the header's root.
                CenRow::J29,
                CenRow::J30,
                CenRow::J31,
                CenRow::J32,
                CenRow::J33,
                CenRow::J34,
                CenRow::J35,
                CenRow::J36,
                CenRow::J37,
                CenRow::L1,
                // DRS-E4 commit 4: the archival transition, which passes
                // with nothing archival to fold and records the row.
                CenRow::L7,
                // SO-D12 increment 3: the count runs on every passing block.
                CenRow::L17,
            ]
        );
        assert!(valid.coverage().covers_landed(&RuleSet::GENESIS));
        // Not parity evidence until every row has landed.
        assert!(!valid.coverage().is_complete_for(&RuleSet::GENESIS));
    });
}

/// The block is coinbase-only (the one a `MockChain` can hold; slice 6 row
/// 6), so the identity derived here is the miner's. A listed spend's
/// 4-part identity, derived once by the verdict and recorded by the store
/// as the verdict handed it, is `shekyl-chain-store`'s `tx_read_tests`
/// (the record against `txid_parts()`, `pqc_auth_hash` included).
#[test]
fn the_validated_block_is_the_candidate_with_identities_derived_once() {
    let chain = spendable_chain();
    let input = candidate_on(&chain, Vec::new());
    let expected_hash = input.block.hash();
    let identity = |tx: &Transaction| {
        let parts = tx.txid_parts();
        TxIdentity {
            hash: parts.hash,
            pqc_auth_hash: parts.pqc_auth_hash,
            prunable_hash: parts.prunable_hash,
        }
    };
    let expected_miner = identity(&input.block.miner_transaction);
    let expected_listed: Vec<(TxIdentity, Transaction)> = input
        .transactions
        .iter()
        .map(|tx| (identity(tx), tx.clone()))
        .collect();
    let expected_block = input.block.clone();
    // A coinbase-shaped body has an empty prunable region: its digest is
    // keccak256("") (the value the store records), never the txid's null
    // substitute — the two identities are derived by different rules and
    // must not be conflated (SCW-10).
    const KECCAK256_OF_EMPTY: [u8; 32] = [
        0xc5, 0xd2, 0x46, 0x01, 0x86, 0xf7, 0x23, 0x3c, 0x92, 0x7e, 0x7d, 0xb2, 0xdc, 0xc7, 0x03,
        0xc0, 0xe5, 0x00, 0xb6, 0x53, 0xca, 0x82, 0x27, 0x3b, 0x7b, 0xfa, 0xd8, 0x04, 0x5d, 0x85,
        0xa4, 0x70,
    ];
    assert_eq!(expected_miner.prunable_hash.as_bytes(), &KECCAK256_OF_EMPTY);
    assert_ne!(expected_miner.prunable_hash.as_bytes(), &[0u8; 32]);
    // A coinbase txid is 3-part: there is no third component to record
    // (PDM-Q-F26) — `None` is the identity's arity, not a discarded value.
    // (A spend carries one `pqc_auth` per input, so its txid is 4-part and
    // the component `Some`: the store's `tx_read_tests`, above.)
    assert_eq!(expected_miner.pqc_auth_hash, None);
    assert!(expected_listed.is_empty());

    chain.with_view(|view| {
        let valid = judged(validate(
            formed_on(&chain, input),
            &view,
            &RuleSet::GENESIS,
            &Trust::UNPINNED,
        ))
        .expect("the fixture satisfies every landed rule");
        let block = valid.block();
        assert_eq!(block.hash(), expected_hash);
        assert_eq!(block.block(), &expected_block);
        assert_eq!(block.header(), &expected_block.header);
        assert_eq!(
            block.miner_tx(),
            (expected_miner, &expected_block.miner_transaction)
        );
        assert_eq!(block.transactions(), expected_listed.as_slice());
    });
}

#[test]
fn a_block_with_no_listed_transactions_passes() {
    MockChain::default().with_view(|view| {
        let valid = judged(validate(
            formed(candidate(Vec::new())),
            &view,
            &RuleSet::GENESIS,
            &Trust::UNPINNED,
        ))
        .expect("the fixture satisfies every landed rule");
        assert!(valid.block().transactions().is_empty());
    });
}

/// `tx_form` judges the landed stateless rows at the slot it is given
/// (slice 5, slice 6 commits 2–3); `tx_against` the landed view-bound ones
/// (slice 6 commit 4). At the miner slot a well-formed coinbase records
/// the non-coinbase rows vacuous and the rest passed — every landed row was
/// evaluated.
#[test]
fn tx_entry_points_record_the_landed_rows() {
    let tx = coinbase(1);
    let form = tx_form(&tx, TxSlot::Miner, &RuleSet::GENESIS).expect("a coinbase passes");
    assert_eq!(
        form.iter().collect::<Vec<_>>(),
        [
            CenRow::H1,
            CenRow::H3,
            CenRow::H4,
            CenRow::H5,
            CenRow::H6,
            CenRow::H7,
            CenRow::H9,
            CenRow::H10,
            CenRow::H11,
            CenRow::H14,
            CenRow::H15,
            CenRow::H16,
            CenRow::H17,
            CenRow::H18,
            CenRow::H21,
            CenRow::H22,
            CenRow::I1,
            CenRow::I4,
            CenRow::I5,
            CenRow::I6,
            CenRow::I8,
            CenRow::I9,
            CenRow::I14,
            CenRow::I16,
            CenRow::I19,
            CenRow::I20,
            CenRow::J11,
            CenRow::J12,
            CenRow::J28,
            CenRow::J19,
            CenRow::J20,
            CenRow::J22,
            CenRow::J24
        ]
    );
    // `tx_against` at the miner slot: the class derivation records H5/H6
    // here too (it derives its own context, so it evaluated them), and the
    // view-bound rows landed so far — I7 (`NonCoinbase`), I10–I13 (the
    // regular-spend reference rows), J4–J6 (the bond state behind a
    // serve-credit vin, of which a coinbase has none), J13–J16 and J18
    // (the bond post against its record and the join's admission, of
    // which a coinbase has none), J27 (the post's funding half's reads,
    // likewise), J21, J23 and J25 (the emission's reference context,
    // gathers and verify, of which a coinbase has none) — are recorded
    // vacuous on a coinbase. The verify rows I15, J26 and J27's verify
    // half, and the signature sequence I17/I18, are `form`'s since
    // 2026-10-16 (`CHAIN_RULES_CRATE.md` §4.6): `tx_against` records none
    // of them.
    MockChain::default().with_view(|view| {
        let against = judged(tx_against(
            &tx,
            TxSlot::Miner,
            &view,
            &RuleSet::GENESIS,
            &shekyl_network::HARNESS_NETWORK_ID,
            None,
            FormAttempt::FIRST,
        ))
        .expect("the coinbase reads nothing from the view");
        assert_eq!(
            against.iter().collect::<Vec<_>>(),
            vec![
                CenRow::H5,
                CenRow::H6,
                CenRow::I7,
                CenRow::I10,
                CenRow::I11,
                CenRow::I12,
                CenRow::I13,
                CenRow::J13,
                CenRow::J14,
                CenRow::J15,
                CenRow::J16,
                CenRow::J18,
                CenRow::J27,
                CenRow::J21,
                CenRow::J23,
                CenRow::J25
            ]
        );
    });
}

// --- the two stages ---------------------------------------------------------

#[test]
fn form_carries_the_clock_the_seed_the_target_and_the_attempt_it_was_given() {
    let seed = shekyl_types::BlockHash::from_bytes([0x5e; 32]);
    let substrate = MockSubstrate {
        clock: shekyl_types::Timestamp::from_raw(1_700_000_777),
        ..MockSubstrate::default()
    };
    let formed = form(
        candidate(Vec::new()),
        &FormClaims {
            rule_set: &RuleSet::GENESIS,
            seed,
            target: expected_target(&MockChain::default(), &RuleSet::GENESIS),
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK_ID,
        },
        &substrate,
        FormAttempt::FIRST,
    )
    .expect("the mock substrate answers")
    .expect("a well-formed candidate passes the stateless stage");
    assert_eq!(formed.judged_at(), substrate.clock);
    assert_eq!(formed.seed(), seed);
    assert_eq!(
        formed.target(),
        expected_target(&MockChain::default(), &RuleSet::GENESIS)
    );
    assert_eq!(formed.attempt(), FormAttempt::FIRST);
    assert_eq!(formed.rule_set_id(), RuleSetId::GENESIS);
    // The identity is derived here, once, and is the block's (slice 3 F8).
    assert_eq!(formed.hash(), formed.candidate().block.hash());
    // The stateless rows, and only those, are recorded before the view
    // stage runs: the three version rows, the two definitions B6 (the
    // identity) and D2 (the longhash), D1 (the proof against the claimed
    // target), the coinbase's stateless shape (F1, F3, F7, F9, F10), the
    // body's pairing (G2, slice 7), every row `tx_form` records at the
    // miner slot, the signature sequence (I17, I18) and the verify rows
    // (I15, J26, J27) — all five vacuous on a coinbase, and `form`'s
    // since 2026-10-16 (`CHAIN_RULES_CRATE.md` §4.6) — and CEN-H19's
    // batch (vacuous: nothing is listed). The transaction stage moved here
    // from `validate` (#1081's review, item 1), so `tx_form`'s own
    // coverage is the reference rather than a list.
    let mut expected = crate::coverage::RuleCoverage::EMPTY;
    for row in [
        CenRow::B1,
        CenRow::B2,
        CenRow::B6,
        CenRow::D1,
        CenRow::D2,
        CenRow::F1,
        CenRow::F3,
        CenRow::F7,
        CenRow::F9,
        CenRow::F10,
        CenRow::G2,
        CenRow::H19,
        CenRow::I15,
        CenRow::I17,
        CenRow::I18,
        CenRow::J26,
        CenRow::J27,
    ] {
        expected.insert(row);
    }
    let miner = crate::validate::tx_form(
        &formed.candidate().block.miner_transaction,
        crate::verdict::TxSlot::Miner,
        &RuleSet::GENESIS,
    )
    .expect("the coinbase passes");
    expected.union(&miner);
    assert_eq!(
        formed.coverage().iter().collect::<Vec<_>>(),
        expected.iter().collect::<Vec<_>>()
    );
    assert!(!formed.coverage().contains(CenRow::B5), "no view-bound row");
}

#[test]
fn a_substrate_that_cannot_read_the_clock_is_a_fault_not_a_verdict() {
    struct NoClock;
    impl Substrate for NoClock {
        type Fault = Faulted;
        fn local_clock(&self) -> Result<shekyl_types::Timestamp, Faulted> {
            Err(Faulted)
        }
        fn longhash(
            &self,
            _: &[u8],
            _: &shekyl_types::BlockHash,
        ) -> Result<shekyl_types::PowHash, Faulted> {
            unreachable!("the clock faults first")
        }
    }
    let result = form(
        candidate(Vec::new()),
        &FormClaims {
            rule_set: &RuleSet::GENESIS,
            seed: shekyl_types::BlockHash::NULL,
            target: expected_target(&MockChain::default(), &RuleSet::GENESIS),
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK_ID,
        },
        &NoClock,
        FormAttempt::FIRST,
    );
    assert!(matches!(result, Err(Faulted)));
}

#[test]
fn a_rule_set_claim_the_view_stage_refutes_is_stale_with_a_bounded_retry() {
    let admits_two = RuleSet::admitting_for_tests(2);
    let mut input = candidate(Vec::new());
    input.block.header.major_version = 2;
    // Formed under the rule set that admits 2; validated under GENESIS.
    let formed = form(
        input,
        &FormClaims {
            rule_set: &admits_two,
            seed: shekyl_types::BlockHash::NULL,
            target: expected_target(&MockChain::default(), &admits_two),
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK_ID,
        },
        &MockSubstrate::default(),
        FormAttempt::FIRST,
    )
    .expect("no fault")
    .expect("major 2 passes B1 under a set that admits 2");
    MockChain::default().with_view(|view| {
        let fault = validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED)
            .expect_err("a stale rule-set claim is a fault, not a verdict");
        let Fault::Stale(Stale::RuleSet {
            formed_under,
            in_force,
            retry,
        }) = fault
        else {
            panic!("expected Stale::RuleSet, got {fault:?}");
        };
        assert_eq!(*formed_under, admits_two);
        assert_eq!(*in_force, RuleSet::GENESIS);
        // The first attempt may be retried; the payload says with what.
        assert_eq!(retry, Retry::Again(FormAttempt::FIRST.next_for_tests()));
    });
}

/// A target claim the view's headers do not derive is `Stale::Target` at
/// `validate` — a fault with the bounded retry, never a verdict. `form`
/// judged CEN-D1 against the claim (the zero longhash satisfies any
/// target), so only the view-bound check can catch it.
#[test]
fn a_target_claim_the_view_does_not_derive_is_stale_with_a_bounded_retry() {
    let chain = spendable_chain();
    let seven = RuleSet::GENESIS.with_levers(
        core::num::NonZeroU128::new(7),
        crate::CappedEpoch::PRODUCTION,
    );
    let wrong = expected_target(&chain, &seven);
    let right = expected_target(&chain, &RuleSet::GENESIS);
    assert_ne!(wrong, right, "the fixture's claim must be wrong");
    let formed = form(
        candidate_on(&chain, Vec::new()),
        &FormClaims {
            rule_set: &RuleSet::GENESIS,
            seed: crate::harness::expected_seed(&chain),
            target: wrong,
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK_ID,
        },
        &MockSubstrate::default(),
        FormAttempt::FIRST,
    )
    .expect("no fault")
    .expect("the zero longhash satisfies the claimed target");
    assert_eq!(formed.target(), wrong);
    chain.with_view(
        |view| match validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED) {
            Err(Fault::Stale(Stale::Target {
                claimed,
                expected,
                retry,
            })) => {
                assert_eq!(claimed, wrong);
                assert_eq!(expected, right);
                assert_eq!(retry, Retry::Again(FormAttempt::FIRST.next_for_tests()));
            }
            other => panic!("expected Stale::Target, got {other:?}"),
        },
    );
}

#[test]
fn the_last_attempt_is_terminal() {
    let admits_two = RuleSet::admitting_for_tests(2);
    let mut input = candidate(Vec::new());
    input.block.header.major_version = 2;
    let last = FormAttempt::last_for_tests();
    let formed = form(
        input,
        &FormClaims {
            rule_set: &admits_two,
            seed: shekyl_types::BlockHash::NULL,
            target: expected_target(&MockChain::default(), &admits_two),
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK_ID,
        },
        &MockSubstrate::default(),
        last,
    )
    .expect("no fault")
    .expect("passes the stateless stage");
    MockChain::default().with_view(|view| {
        match validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED) {
            Err(Fault::Stale(Stale::RuleSet { retry, .. })) => {
                assert_eq!(retry, Retry::Exhausted);
            }
            other => panic!("expected an exhausted stale fault, got {other:?}"),
        }
    });
}

#[test]
fn a_fakechain_rule_set_mints_at_genesis_with_d6_in_coverage() {
    // The Fixed arm used to return a Target without recording D6;
    // `covers_landed` then panicked at mint. Genesis and the set's id
    // coinciding with GENESIS is the shape that hid it.
    let seven = RuleSet::GENESIS.with_levers(
        core::num::NonZeroU128::new(7),
        crate::CappedEpoch::PRODUCTION,
    );
    MockChain::default().with_view(|view| {
        let formed = formed_under(
            candidate(Vec::new()),
            &seven,
            shekyl_types::BlockHash::NULL,
            expected_target(&MockChain::default(), &seven),
            &crate::block::ReferenceClaims::EMPTY,
        );
        let valid = judged(validate(formed, &view, &seven, &Trust::UNPINNED))
            .expect("fakechain genesis mints");
        assert!(valid.coverage().covers_landed(&seven));
        assert!(valid.coverage().contains(CenRow::D6));
        assert_eq!(
            valid.block().target().difficulty(),
            shekyl_difficulty::Difficulty::ONE,
            "height 0 is 1 under a fixed target"
        );
    });
}

#[test]
fn a_fakechain_set_is_stale_against_genesis_even_at_the_same_id() {
    let seven = RuleSet::GENESIS.with_levers(
        core::num::NonZeroU128::new(7),
        crate::CappedEpoch::PRODUCTION,
    );
    assert_eq!(seven.id(), RuleSet::GENESIS.id());
    let formed = formed_under(
        candidate(Vec::new()),
        &seven,
        shekyl_types::BlockHash::NULL,
        expected_target(&MockChain::default(), &seven),
        &crate::block::ReferenceClaims::EMPTY,
    );
    MockChain::default().with_view(|view| {
        let fault = validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED)
            .expect_err("the set moved, even though the id did not");
        match fault {
            Fault::Stale(Stale::RuleSet {
                formed_under,
                in_force,
                ..
            }) => {
                assert_eq!(*formed_under, seven);
                assert_eq!(*in_force, RuleSet::GENESIS);
            }
            other => panic!("expected Stale::RuleSet, got {other:?}"),
        }
    });
}

#[test]
fn two_fakechain_targets_are_distinct_sets() {
    let three = RuleSet::GENESIS.with_levers(
        core::num::NonZeroU128::new(3),
        crate::CappedEpoch::PRODUCTION,
    );
    let seven = RuleSet::GENESIS.with_levers(
        core::num::NonZeroU128::new(7),
        crate::CappedEpoch::PRODUCTION,
    );
    let formed = formed_under(
        candidate(Vec::new()),
        &three,
        shekyl_types::BlockHash::NULL,
        expected_target(&MockChain::default(), &three),
        &crate::block::ReferenceClaims::EMPTY,
    );
    MockChain::default().with_view(|view| {
        let fault =
            validate(formed, &view, &seven, &Trust::UNPINNED).expect_err("different Fixed targets");
        assert!(matches!(fault, Fault::Stale(Stale::RuleSet { .. })));
    });
}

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
        network: shekyl_network::HARNESS_NETWORK_ID,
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
    let network = shekyl_network::HARNESS_NETWORK_ID;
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

/// A pass whose reference has no claim now stands as step 1 would record it
/// with no claim: no reference, and its class's proof row dropped (step 1
/// records it only on a verify). One whose claim holds stands as it is; one
/// under another rule set, or whose reference is claimed differently now,
/// does not, and step 1 runs again.
#[test]
fn a_pass_whose_reference_left_the_claims_stands_without_it() {
    use crate::harness::fixture::{anchored_on, chain_of, listed_on};
    use crate::rules::tx::{bond_post, emission, spend, with_inputs};
    let network = shekyl_network::HARNESS_NETWORK_ID;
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
