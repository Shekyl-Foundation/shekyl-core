// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Census 4.G's body rows, held at their loci.
//!
//! CEN-G2 — the declared list and the carried bodies: both arms, the
//! *first* mismatch and only it, the agreeing block recorded, the rule's
//! place in `form`. CEN-G1 — a re-listed and a doubled transaction, both at
//! the slot; and **the ordering pin**: a re-listed *spend* is refused on G1,
//! not I7 — the assertion is the row, so a G1 moved after the slot loop
//! goes red here rather than passing on the wrong refusal. CEN-G9/G10 —
//! the second occurrence named, the admitted pair (G9) and the mixed kinds
//! (G10) as controls.

use super::*;
use crate::block::Candidate;
use crate::fault::FormAttempt;
use crate::harness::fixture::signed;
use crate::harness::fixture::{
    self, anchored_on, candidate, candidate_on, listed, listed_on, point, point_at, spend,
    spendable_chain,
};
use crate::harness::{
    assert_refused, defined, expected_target, formed_on, judged, Faulted, MockChain, MockSubstrate,
};
use crate::rule_set::RuleSet;
use crate::trust::Trust;
use crate::validate::{form, validate, FormClaims};
use shekyl_archival_retention::{HoldingsDescriptor, HoldingsKind, ShardSet};
use shekyl_crypto_pq::multisig::{SINGLE_KEY_CANONICAL_LEN, SINGLE_SIG_CANONICAL_LEN};
use shekyl_types::{BlockHash, KeyImage};
use shekyl_wire::{BondPost, BondPostKind, Holdings};

/// Three distinct listed bodies, the header declaring exactly them. Their
/// key images are points (CEN-H11), so `form`'s transaction stage admits
/// them and the stage's verdict is G2's to give.
/// Three signed bodies: `form` runs the signature sequence (CEN-I17/I18)
/// at every listed slot since 2026-10-16, so a body it admits is a signed
/// one. Unanchored — the reference rows are `validate`'s.
fn three_bodies() -> Candidate {
    candidate(vec![
        signed(listed(point(1))),
        signed(listed(point(2))),
        signed(listed(point(3))),
    ])
}

fn check(candidate: &Candidate) -> Verdict<()> {
    G2::check(&FormContext::new(candidate, &RuleSet::GENESIS))
}

/// The stage, so the rule's position in it is under test too.
fn form_judges(candidate: Candidate) -> Verdict<RuleCoverage> {
    match form(
        candidate,
        &FormClaims {
            rule_set: &RuleSet::GENESIS,
            seed: BlockHash::NULL,
            target: expected_target(&MockChain::default(), &RuleSet::GENESIS),
            references: &crate::block::ReferenceClaims::EMPTY,
            network: crate::HARNESS_NETWORK,
        },
        &MockSubstrate::default(),
        FormAttempt::FIRST,
    ) {
        Ok(Ok(formed)) => Ok(*formed.coverage()),
        Ok(Err(refused)) => Err(refused),
        Err(Faulted) => unreachable!("the default MockSubstrate never faults"),
    }
}

use crate::coverage::RuleCoverage;

#[test]
fn cen_g2_an_agreeing_block_passes_and_is_recorded() {
    check(&three_bodies()).expect("declared == carried");
    let coverage = form_judges(three_bodies()).expect("form admits it");
    assert!(coverage.contains(CenRow::G2), "G2 recorded as evaluated");
    // And the empty body: no hashes, no bodies, agreeing vacuously.
    check(&candidate(Vec::new())).expect("an empty list agrees with itself");
}

#[test]
fn cen_g2_a_length_mismatch_is_refused_at_the_block() {
    // One body dropped, its hash still declared (`MissingBody`).
    let mut missing = three_bodies();
    missing.transactions.pop();
    assert_refused(check(&missing), CenRow::G2, Locus::Block);
    // One body more than declared — the other direction of the same arm.
    let mut extra = three_bodies();
    extra.transactions.push(listed([4; 32]));
    assert_refused(check(&extra), CenRow::G2, Locus::Block);
    // A declared hash with no body at all.
    let mut none = candidate(Vec::new());
    none.block.transaction_hashes.push(listed([9; 32]).hash());
    assert_refused(check(&none), CenRow::G2, Locus::Block);
}

#[test]
fn cen_g2_the_first_mismatching_index_is_the_locus_and_only_it() {
    // Swap the first two (`ReorderedBodies`): index 0 disagrees first.
    let mut reordered = three_bodies();
    reordered.transactions.swap(0, 1);
    assert_refused(
        check(&reordered),
        CenRow::G2,
        Locus::Tx {
            slot: TxSlot::Listed(0),
        },
    );
    // Substitute the body at index 1 with one the header never lists
    // (`SubstitutedBody`): index 0 agrees, so the locus is 1 — the rule
    // computed the first mismatch, not "a mismatch exists".
    let mut substituted = three_bodies();
    substituted.transactions[1] = listed([7; 32]);
    assert_refused(
        check(&substituted),
        CenRow::G2,
        Locus::Tx {
            slot: TxSlot::Listed(1),
        },
    );
    // Two disagreeing slots: still the first.
    let mut two = three_bodies();
    two.transactions[1] = listed([7; 32]);
    two.transactions[2] = listed([8; 32]);
    assert_refused(
        check(&two),
        CenRow::G2,
        Locus::Tx {
            slot: TxSlot::Listed(1),
        },
    );
}

#[test]
fn cen_g2_length_is_judged_before_any_index() {
    // Shorter *and* disagreeing at index 0: the length arm speaks, so the
    // index arm never reads past the shorter list.
    let mut both = three_bodies();
    both.transactions.pop();
    both.transactions.swap(0, 1);
    assert_refused(check(&both), CenRow::G2, Locus::Block);
}

// --- CEN-G1 ---------------------------------------------------------------

/// Judge through both stages on `chain`; a refusal is the verdict.
fn judge_on(chain: &crate::harness::MockChain, candidate: Candidate) -> Verdict<()> {
    chain.with_view(|view| {
        judged(validate(
            formed_on(chain, candidate),
            &view,
            &RuleSet::GENESIS,
            &Trust::UNPINNED,
        ))
        .map(|_valid| ())
    })
}

/// Run one view-bound rule on its own against `chain`.
fn check_alone_on<R: BlockRule>(
    chain: &crate::harness::MockChain,
    candidate: &Candidate,
) -> Verdict<()> {
    let formed = crate::harness::token_for_one_rule(chain, candidate.clone());
    chain.with_view(|view| {
        defined(R::check(
            &BlockContext::for_tests(&formed, chain.tip(), None),
            &view,
        ))
    })
}

#[test]
fn cen_g1_a_transaction_already_on_the_chain_is_refused_at_its_slot() {
    let base = spendable_chain();
    let recorded = listed_on(&base, point_at(20));
    let chain = base.with_transaction(recorded.hash());
    // At slot 1, behind a fresh body at slot 0: the slot named is the one
    // whose hash the rule looked up.
    let block = candidate_on(
        &chain,
        vec![listed_on(&chain, point_at(21)), recorded.clone()],
    );
    assert_refused(
        check_alone_on::<G1>(&chain, &block),
        CenRow::G1,
        Locus::Tx {
            slot: TxSlot::Listed(1),
        },
    );
    // The same body against a chain that never recorded it passes.
    let fresh = spendable_chain();
    let block = candidate_on(&fresh, vec![listed_on(&fresh, point_at(21)), recorded]);
    check_alone_on::<G1>(&fresh, &block).expect("an unrecorded identity passes G1");
}

#[test]
fn cen_g1_the_same_transaction_listed_twice_is_refused_at_the_second_listing() {
    let chain = spendable_chain();
    let body = listed_on(&chain, point_at(30));
    let mut block = candidate_on(&chain, vec![listed_on(&chain, point_at(31)), body.clone()]);
    // The header lists it twice and the block carries it twice (G2 agrees):
    // the intra-block arm, refused at the second occurrence.
    block.transactions.push(body.clone());
    block.block.transaction_hashes.push(body.hash());
    assert_refused(
        check_alone_on::<G1>(&chain, &block),
        CenRow::G1,
        Locus::Tx {
            slot: TxSlot::Listed(2),
        },
    );
}

/// **The ordering pin (slice 7 Q8).** A re-listed spend trips G1's chain
/// arm *and* I7 (its key image is spent): if G1 ran after the slot loop, I7
/// would refuse first at `Locus::Input` and G1 would have no witness on any
/// spend. Through the whole pipeline, the row must be G1 at the slot. The
/// control is the shape that separates the two rows: a *different* body
/// spending the same image is I7's alone.
#[test]
fn cen_g1_refuses_a_relisted_spend_before_i7_can() {
    let base = spendable_chain();
    let recorded = listed_on(&base, point_at(40));
    let chain = base
        .with_key_image(KeyImage::from_bytes(point_at(40)))
        .with_transaction(recorded.hash());
    // Re-listed: the recorded body itself, its image spent — G1 at the slot.
    let relisted = candidate_on(&chain, vec![listed_on(&chain, point_at(41)), recorded]);
    assert_refused(
        judge_on(&chain, relisted),
        CenRow::G1,
        Locus::Tx {
            slot: TxSlot::Listed(1),
        },
    );
    // Control: a *different* body spending the spent image (three outputs
    // where the recorded one has two, so a different identity) is not on
    // the chain — G1 passes it — and I7 refuses at the input, as before G1
    // existed. The two rows share a trigger and are told apart by this.
    // Listed alone: I7 is the first view-bound row in the slot's sequence,
    // and a fixture listed ahead of it would be refused at CEN-I13 (slice 6
    // row 6) before this slot was reached.
    let respent = candidate_on(&chain, vec![anchored_on(&chain, spend(point_at(40), 3))]);
    assert_refused(
        judge_on(&chain, respent),
        CenRow::I7,
        Locus::Input {
            slot: TxSlot::Listed(0),
            input: 0,
        },
    );
}

/// The intra-block arm's ordering twin: a spend listed twice is G1's at the
/// second slot, not L1's at the input — L1 runs after the loop.
#[test]
fn cen_g1_refuses_a_doubled_spend_before_l1_can() {
    let chain = spendable_chain();
    let body = listed_on(&chain, point_at(50));
    let mut block = candidate_on(&chain, vec![body.clone()]);
    block.transactions.push(body.clone());
    block.block.transaction_hashes.push(body.hash());
    assert_refused(
        judge_on(&chain, block),
        CenRow::G1,
        Locus::Tx {
            slot: TxSlot::Listed(1),
        },
    );
}

// --- CEN-G9 / G10 --------------------------------------------------------

/// A parseable emission vin for `p_pubkey` claiming `epochs` — the
/// `emission_wire` round-trip shape, one work claim and one amount per
/// epoch. `P_canonical_id` is derived from the pubkey by the rule, as the
/// C++ extractor does.
fn emission_vin(p_pubkey_fill: u8, epochs: &[u64]) -> Input {
    use shekyl_archival_retention::{
        ArchivalRewardEmissionVin, MembershipOnlyBacking, ShardWorkEntry, WorkEpochClaim,
    };
    let vin = ArchivalRewardEmissionVin {
        p_pubkey: vec![p_pubkey_fill; SINGLE_KEY_CANONICAL_LEN],
        holdings: HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(vec![7]).expect("one shard"),
        },
        settlement_epochs: epochs.to_vec(),
        work_claim: epochs
            .iter()
            .map(|&epoch| WorkEpochClaim {
                epoch,
                shard_entries: vec![ShardWorkEntry {
                    shard_id: 7,
                    serve_credit_bit: true,
                    scarcity_micro: 1_000,
                }],
            })
            .collect(),
        backing: MembershipOnlyBacking {
            proof: vec![0xee; 64],
            pseudo_out: [0x22; 32],
            backing_pubkey: vec![0xb2; SINGLE_KEY_CANONICAL_LEN],
            tree_depth: 3,
        },
        reward_amount_plain: epochs.iter().map(|_| 1_000_000).collect(),
        auth_backing: vec![0xc3; SINGLE_SIG_CANONICAL_LEN],
        auth_claim: vec![0xd4; SINGLE_SIG_CANONICAL_LEN],
    };
    Input::ArchivalRewardEmission {
        canonical_bytes: vin.serialize().expect("an emission vin serializes"),
    }
}

/// A bond post for the persona tagged `p`, of `kind` — the persona's key
/// and its recompute (CEN-J11's pair), so what G10 counts is a post the
/// form rows admit.
fn bond_post_vin(p: [u8; 32], kind: BondPostKind) -> Input {
    let who = fixture::persona(p);
    Input::BondPost(Box::new(BondPost {
        hybrid_public_key: who.identity,
        p_canonical_id: who.id,
        kind,
        holdings: Holdings::CompleteTree,
        bonded_total_atomic: 0,
        bond_credit: 0,
        bond_debit: 0,
    }))
}

/// A body carrying exactly `inputs`, distinct from every other by its
/// inputs alone — the archival rows read inputs and nothing else.
fn body_with(inputs: Vec<Input>) -> Transaction {
    let mut tx = listed([0x77; 32]);
    tx.prefix.inputs = inputs;
    tx
}

const P1: [u8; 32] = [0xa1; 32];
const P2: [u8; 32] = [0xa2; 32];

#[test]
fn cen_g9_a_repeated_claim_pair_is_refused_and_the_admitted_pair_passes() {
    let chain = spendable_chain();
    // Two claims by one P for one epoch, from two bodies: refused at the
    // second body's vin.
    let block = candidate_on(
        &chain,
        vec![
            body_with(vec![emission_vin(0xa1, &[11, 12])]),
            body_with(vec![emission_vin(0xa1, &[12])]),
        ],
    );
    assert_refused(
        check_alone_on::<G9>(&chain, &block),
        CenRow::G9,
        Locus::Input {
            slot: TxSlot::Listed(1),
            input: 0,
        },
    );
    // **The admitted pair**: one P, two claims for *different* epochs — and
    // two Ps for one epoch — pass. Without this control the rule could be
    // satisfied by refusing every second claim.
    let block = candidate_on(
        &chain,
        vec![
            body_with(vec![emission_vin(0xa1, &[11])]),
            body_with(vec![emission_vin(0xa1, &[12])]),
            body_with(vec![emission_vin(0xa2, &[11])]),
        ],
    );
    check_alone_on::<G9>(&chain, &block).expect("distinct (P, E) pairs pass G9");
}

#[test]
fn cen_g10_two_bond_posts_for_one_p_are_refused_whatever_their_kinds() {
    let chain = spendable_chain();
    let join = || BondPostKind::JoinMarket {
        bond_spend_pk: vec![0xb3; SINGLE_KEY_CANONICAL_LEN],
        receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
            [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
        ),
        endpoint: [0xe0; shekyl_wire::transaction::BOND_POST_ENDPOINT_LEN],
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    };
    // Mixed kinds — a JoinMarket and a Release for one P — still two posts.
    let block = candidate_on(
        &chain,
        vec![
            body_with(vec![bond_post_vin(P1, join())]),
            body_with(vec![
                bond_post_vin(P2, join()),
                bond_post_vin(P1, BondPostKind::Other(2)),
            ]),
        ],
    );
    assert_refused(
        check_alone_on::<G10>(&chain, &block),
        CenRow::G10,
        Locus::Input {
            slot: TxSlot::Listed(1),
            input: 1,
        },
    );
    // One post per P passes.
    let block = candidate_on(
        &chain,
        vec![
            body_with(vec![bond_post_vin(P1, join())]),
            body_with(vec![bond_post_vin(P2, BondPostKind::Other(2))]),
        ],
    );
    check_alone_on::<G10>(&chain, &block).expect("one bond post per P passes G10");
}

/// The first body [`BlockArchivalKeys`] refuses when `bodies` are added in
/// order, with its row.
fn first_refused_added(bodies: &[Transaction]) -> Option<(usize, CenRow)> {
    let mut keys = BlockArchivalKeys::new(&crate::HARNESS_NETWORK);
    bodies
        .iter()
        .enumerate()
        .find_map(|(n, tx)| keys.add(tx).err().map(|row| (n, row)))
}

/// The accumulator a block filler asks is the two rows asked one body at
/// a time: on the G9 and G10 blocks above it refuses the body the row
/// refuses, on the row's name, and admits each control block whole. A
/// refused body adds nothing, so a body after it that collides only with
/// the refused one is admitted.
#[test]
fn the_block_archival_keys_refuse_the_body_the_block_rows_refuse() {
    let join = || BondPostKind::JoinMarket {
        bond_spend_pk: vec![0xb3; SINGLE_KEY_CANONICAL_LEN],
        receipt_sign_pk: shekyl_types::archival::ReceiptSignPk::from_bytes(
            [0x5c; shekyl_types::archival::RECEIPT_SIGN_PK_LEN],
        ),
        endpoint: [0xe0; shekyl_wire::transaction::BOND_POST_ENDPOINT_LEN],
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
    };
    let refused = [
        (
            vec![
                body_with(vec![emission_vin(0xa1, &[11, 12])]),
                body_with(vec![emission_vin(0xa1, &[12])]),
            ],
            CenRow::G9,
        ),
        (
            vec![
                body_with(vec![bond_post_vin(P1, join())]),
                body_with(vec![
                    bond_post_vin(P2, join()),
                    bond_post_vin(P1, BondPostKind::Other(2)),
                ]),
            ],
            CenRow::G10,
        ),
    ];
    let chain = spendable_chain();
    for (bodies, row) in refused {
        let block = candidate_on(&chain, bodies.clone());
        let by_row = match row {
            CenRow::G9 => check_alone_on::<G9>(&chain, &block),
            _ => check_alone_on::<G10>(&chain, &block),
        };
        let refusal = by_row.expect_err("the block row refuses the block");
        assert_eq!(refusal.rule, row);
        assert!(matches!(
            refusal.locus,
            Locus::Input {
                slot: TxSlot::Listed(1),
                ..
            }
        ));
        assert_eq!(first_refused_added(&bodies), Some((1, row)), "{row:?}");
    }
    let admitted = [
        vec![
            body_with(vec![emission_vin(0xa1, &[11])]),
            body_with(vec![emission_vin(0xa1, &[12])]),
            body_with(vec![emission_vin(0xa2, &[11])]),
        ],
        vec![
            body_with(vec![bond_post_vin(P1, join())]),
            body_with(vec![bond_post_vin(P2, BondPostKind::Other(2))]),
        ],
        vec![listed_on(&chain, point_at(60))],
    ];
    for bodies in admitted {
        assert_eq!(first_refused_added(&bodies), None);
    }
    // The refused body's P2 post was not added: P2's own post is admitted.
    let mut keys = BlockArchivalKeys::new(&crate::HARNESS_NETWORK);
    keys.add(&body_with(vec![bond_post_vin(P1, join())]))
        .expect("the first post");
    assert_eq!(
        keys.add(&body_with(vec![
            bond_post_vin(P2, join()),
            bond_post_vin(P1, BondPostKind::Other(2)),
        ])),
        Err(CenRow::G10)
    );
    keys.add(&body_with(vec![bond_post_vin(P2, join())]))
        .expect("a refused body adds nothing");
}

#[test]
fn the_archival_rows_are_vacuous_on_a_block_of_spends() {
    // The corpus's common case: no archival vin, two rows record and pass.
    let chain = spendable_chain();
    let block = candidate_on(&chain, vec![listed_on(&chain, point_at(60))]);
    for verdict in [
        check_alone_on::<G9>(&chain, &block),
        check_alone_on::<G10>(&chain, &block),
    ] {
        verdict.expect("no archival vins: nothing to collide");
    }
}

#[test]
fn cen_g2_refuses_in_form_before_the_identity_is_derived() {
    // Through the stage: the refusal is the stage's verdict, and it is
    // G2's — B1/B2 pass this header, and the coinbase rows pass its
    // coinbase, so nothing earlier in `judge_form!` claims it.
    let mut reordered = three_bodies();
    reordered.transactions.swap(0, 1);
    assert_refused(
        form_judges(reordered),
        CenRow::G2,
        Locus::Tx {
            slot: TxSlot::Listed(0),
        },
    );
}

fn hashes(bytes: &[u8]) -> Vec<shekyl_types::TxHash> {
    bytes
        .iter()
        .map(|byte| shekyl_types::TxHash::from_bytes([*byte; 32]))
        .collect()
}

/// An announce carries a prefix of what its block lists: none, some or
/// all of it, each at its listed index. A carried transaction at another
/// index, or more than the block lists, is CEN-G2.
///
/// Red edit: in `listed_prefix`, compare the carried hashes against the
/// declared list as a set. `[2]` binds as though index 0 held it.
#[test]
fn an_announce_binds_a_prefix_of_its_list_and_nothing_else() {
    let declared = hashes(&[1, 2, 3]);
    for carried in [&[][..], &[1], &[1, 2], &[1, 2, 3]] {
        assert_eq!(G2::listed_prefix(&declared, &hashes(carried)), Ok(()));
    }
    let moved = G2::listed_prefix(&declared, &hashes(&[2])).expect_err("not at index 0");
    assert_eq!(moved.rule, CenRow::G2);
    let over = G2::listed_prefix(&declared, &hashes(&[1, 2, 3, 4])).expect_err("more than listed");
    assert_eq!(over.rule, CenRow::G2);
}

/// A 2009's reply binds one transaction for each index asked, each the
/// one listed there; a short reply, a transaction from another index or
/// an index past the list is CEN-G2.
///
/// Red edit: in `listed_at`, drop the length check. A reply one short of
/// what was asked binds.
#[test]
fn a_reply_binds_each_transaction_at_the_index_it_was_asked_for() {
    let declared = hashes(&[1, 2, 3]);
    assert_eq!(G2::listed_at(&declared, &[0, 2], &hashes(&[1, 3])), Ok(()));
    for (indices, supplied) in [
        (&[0u64, 2][..], &[1u8][..]),
        (&[0, 2], &[1, 2]),
        (&[3], &[4]),
        (&[u64::MAX], &[1]),
    ] {
        let refused =
            G2::listed_at(&declared, indices, &hashes(supplied)).expect_err("does not bind");
        assert_eq!(refused.rule, CenRow::G2);
    }
}
