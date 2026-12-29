// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fixtures for the bond-post rows, CEN-J13/J14/J15/J16/J18 — the arms a
//! view with **no bonds** can witness. `MockChain` holds no records by
//! policy (`harness.rs`, `archival_reads!(empty, r_market from …)`; DRS-E4
//! §5.2, *No `Mock*` archival state*). The one planted archival read is
//! J15's market price, for the reason `MockChain::with_r_market` gives.

use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::fault::FormAttempt;
use crate::harness::fixture::{
    anchored_on, candidate_on, coinbase, join_market, join_market_holding, listed, persona, point,
    signed_as, spendable_chain, TREE_BOND,
};
use crate::harness::{assert_refused, defined, formed_on, judge_on, judged, MockChain, MockView};
use crate::rule_set::RuleSet;
use crate::rules::tx_bond::judge_bond_post;
use crate::rules::TxContext;
use crate::trust::Trust;
use crate::validate::{tx_against, validate};
use crate::verdict::{InvalidBlock, Locus, TxSlot, Verdict};
use shekyl_archival_retention::BondPostKind as RetentionKind;
use shekyl_crypto_pq::exit_outputs::exit_outputs_hash;
use shekyl_types::archival::RMarket;
use shekyl_types::ExitOutputsHash;
use shekyl_types::{SettlementEpoch, ShardId};
use shekyl_wire::exit_outputs::release_exit_outputs;
use shekyl_wire::transaction::CtBase;
use shekyl_wire::transaction::{BondPost, Holdings};
use shekyl_wire::tx_extra::{parse, serialize, TxExtraField};
use shekyl_wire::{BondPostKind, Ct, Input, Transaction};

use core::cell::Cell;
use core::convert::Infallible;

use crate::tree_growth::TreeFrontier;
use crate::view::{
    AtHeight, BlockOutputs, ChainView, HeaderRecord, HeaderView, RecordedBlock, RecordedWeights,
    Tip,
};
use crate::{EpochFloor, Settling};
use shekyl_types::archival::{BadInterval, BondRecord, Holdings as RecordHoldings, IndexedDraw};
use shekyl_types::{
    BlockCount, BlockHash, BlockHeight, CurveTreeRoot, KeyImage, LongTermWeight, PCanonicalId,
    TxHash,
};
use shekyl_units::AtomicUnits;

const POST_ROWS: [CenRow; 5] = [
    CenRow::J13,
    CenRow::J14,
    CenRow::J15,
    CenRow::J16,
    CenRow::J18,
];

// ---- CEN-J13, J14, J16, J18: the bond post against its record ----------
// ---- (slice 8 rows 4 and 5) ---------------------------------------------
//
// The arms a view with **no bonds** can witness: J14 whole (a join reads
// only the record's absence — its statics are the post's own); J13's join
// arm (a slot carrying a key other than the post's identity key); and the
// two `RecordMissing` refusals — a Release is J16's, a Reinstate J18's.
// Every arm that reads a record — J13's Release pin over the committed
// `bond_spend_pk`, J14's `RecordExists`, J16's full exit and cooldown,
// J18's open interval and holdings, J13's Reinstate arm (J18
// runs first and refuses the missing record) — is the ingest driver's,
// over a chain that posted the bond (`archival_slash_tests.rs`,
// `scenario_archival_tests.rs`).

const BOND_KI: [u8; 32] = point(11);
const WHO: [u8; 32] = [0x6a; 32];

/// The post's vin at the pool's slot — every bond-post fixture spends at
/// input 0 and posts at input 1.
const POST_VIN: Locus = Locus::Input {
    slot: TxSlot::Lone,
    input: 1,
};

/// [`join_market`] with its post edited by `edit` before [`anchored_on`]
/// signs it — the statics J14 reads are the post's own, so the signature
/// is over the edited post and only the row under test is in question.
fn join_edited(chain: &MockChain, edit: impl FnOnce(&mut BondPost)) -> Transaction {
    let mut tx = join_market(BOND_KI, WHO);
    let post = tx
        .prefix
        .inputs
        .iter_mut()
        .find_map(|item| match item {
            Input::BondPost(post) => Some(post),
            _ => None,
        })
        .expect("a bond post");
    edit(post);
    anchored_on(chain, tx)
}

/// `judge_bond_post` over `tx` at the pool's slot, with the coverage it
/// recorded.
fn judged_post<'id, V: ChainView<'id, Fault = Infallible>>(
    tx: &Transaction,
    view: &V,
) -> (Verdict<()>, RuleCoverage) {
    judged_post_on(tx, view, crate::HARNESS_NETWORK)
}

/// [`judged_post`] on `network`.
fn judged_post_on<'id, V: ChainView<'id, Fault = Infallible>>(
    tx: &Transaction,
    view: &V,
    network: shekyl_network::ChainNetwork,
) -> (Verdict<()>, RuleCoverage) {
    let mut coverage = RuleCoverage::EMPTY;
    let cx = TxContext::derive(tx, TxSlot::Lone, &mut coverage)
        .unwrap_or_else(|r| panic!("the post classifies: {r}"))
        .on_network(network);
    let verdict = defined(judge_bond_post(&cx, view, &RuleSet::GENESIS, &mut coverage));
    (verdict, coverage)
}

/// `tx`'s bond slot carrying `key` — edited **after** [`anchored_on`] has
/// signed, so the slot's signature is the persona's and only the key the
/// verifier reads has moved. Through the view-bound sequence J13 runs
/// before I18's row was read here, so the row that fires is the key's,
/// not the signature's; through the two stages whole, I18 is `form`'s
/// since 2026-10-16 and fires first (`j13_refuses_the_same_mis_keyed_join_listed`).
fn slot_carrying(mut tx: Transaction, key: Vec<u8>) -> Transaction {
    let slot = tx
        .prefix
        .inputs
        .iter()
        .position(|item| matches!(item, Input::BondPost(_)))
        .expect("a bond post");
    if let Ct::Fcmp { pqc_auths, .. } = &mut tx.ct {
        pqc_auths[slot].hybrid_public_key = key;
    }
    tx
}

/// CEN-J13's join arm at the pool's slot: a JoinMarket whose slot carries
/// another persona's identity key — or the poster's own bond-spend key —
/// is refused on J13 at the post's **vin**, through `tx_against`; the same
/// join with its identity key in the slot passes the row and records all
/// five on the sequence. Through `tx_against` whole that join reaches the
/// funding half and is refused there (CEN-J27, at the transaction): the
/// fixture's funding spend carries no proof over a tree the mock never
/// planted. The refusal row being J27 and not J13 is the order's witness
/// — the post rows ran, and passed, first. The accept whole is the
/// driver's (`scenario_join_tests`, slice 6 row 6). The Reinstate arm's
/// mis-key is the driver's too: with no record, J18 refuses the post
/// before J13 reads its key (the C++'s order, verify then pin), so the
/// arm is reachable here only through a record.
#[test]
fn j13_a_join_signs_with_the_identity_key() {
    let chain = spendable_chain();
    let who = persona(WHO);
    let stranger = persona([0x6b; 32]);
    chain.with_view(|view| {
        let join = anchored_on(&chain, join_market(BOND_KI, WHO));
        for (name, tx) in [
            (
                "a stranger's key on a join",
                slot_carrying(join.clone(), stranger.identity.clone()),
            ),
            (
                "the bond-spend key on a join",
                slot_carrying(join.clone(), who.bond_spend.clone()),
            ),
        ] {
            let (verdict, coverage) = judged_post(&tx, &view);
            assert_refused(verdict, CenRow::J13, POST_VIN);
            assert!(
                !coverage.contains(CenRow::J13),
                "{name}: a refusal records nothing"
            );
            assert_refused(
                judged(tx_against(
                    &tx,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J13,
                POST_VIN,
            );
        }
        let (verdict, coverage) = judged_post(&join, &view);
        verdict.expect("the fixture join signs with its identity key at the floor");
        for row in POST_ROWS {
            assert!(coverage.contains(row), "{row} recorded on the fixture join");
        }
        assert_refused(
            judged(tx_against(
                &join,
                TxSlot::Lone,
                &view,
                &RuleSet::GENESIS,
                &shekyl_network::ChainNetwork::HARNESS,
                None,
                FormAttempt::FIRST,
            )),
            CenRow::J27,
            Locus::Tx { slot: TxSlot::Lone },
        );
    });
}

/// CEN-J14 at the pool's slot, the statics `verify_join_market_bond_post`
/// reads off the post with **no record** behind it: a two-shard compact
/// join bonded at **one** floor (the multiplier — slice 8 §2's corpus gap;
/// the two-shard join at two floors is the driver's accept), an empty
/// compact set, a zero endpoint, a credit post carrying a debit, and a
/// post whose `bonded_total` and `bond_credit` disagree. Each is refused
/// on J14 at the post's vin, before J13 reads the slot's key — so a
/// mis-keyed under-bonded join refuses on J14, the C++'s order.
#[test]
fn j14_refuses_a_join_whose_statics_fail_the_verify() {
    let chain = spendable_chain();
    let stranger = persona([0x6b; 32]);
    chain.with_view(|view| {
        let cases: [(&str, Transaction); 6] = [
            (
                "two shards at one floor",
                join_edited(&chain, |post| {
                    post.holdings = Holdings::ShardSetCompact(vec![3, 4]);
                }),
            ),
            (
                "two shards at one floor, mis-keyed — J14 before J13",
                slot_carrying(
                    join_edited(&chain, |post| {
                        post.holdings = Holdings::ShardSetCompact(vec![3, 4]);
                    }),
                    stranger.identity.clone(),
                ),
            ),
            (
                "an empty compact set",
                join_edited(&chain, |post| {
                    post.holdings = Holdings::ShardSetCompact(Vec::new());
                }),
            ),
            (
                "a zero endpoint",
                join_edited(&chain, |post| {
                    if let BondPostKind::JoinMarket { endpoint, .. } = &mut post.kind {
                        *endpoint = [0; 32];
                    }
                }),
            ),
            (
                "a credit post carrying a debit",
                join_edited(&chain, |post| post.bond_debit = 1),
            ),
            (
                "a total the credit does not match",
                join_edited(&chain, |post| post.bonded_total_atomic += 1),
            ),
        ];
        for (name, tx) in cases {
            let (verdict, coverage) = judged_post(&tx, &view);
            assert_refused(verdict, CenRow::J14, POST_VIN);
            assert!(
                !coverage.contains(CenRow::J14),
                "{name}: a refusal records nothing"
            );
            assert_refused(
                judged(tx_against(
                    &tx,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J14,
                POST_VIN,
            );
        }
    });
}

/// The under-bonded two-shard join listed first in a block is refused by
/// `validate` on J14 at `Listed(0)`'s vin — before the fold writes a
/// record it would have written at one floor for two shards. Until this
/// row that block connected in this crate and never in the C++.
#[test]
fn j14_refuses_the_same_under_bonded_join_listed() {
    let chain = spendable_chain();
    chain.with_view(|view| {
        let join = join_edited(&chain, |post| {
            post.holdings = Holdings::ShardSetCompact(vec![3, 4]);
        });
        let formed = formed_on(&chain, candidate_on(&chain, vec![join]));
        assert_refused(
            judged(validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED)),
            CenRow::J14,
            Locus::Input {
                slot: TxSlot::Listed(0),
                input: 1,
            },
        );
    });
}

/// The mis-keyed join listed first in a block, through both stages. A
/// join the stranger keyed **and signed** ([`signed_as`]) passes `form`
/// — I18 verifies under the key the slot carries — and `validate` refuses
/// it on J13 at `Listed(0)`'s vin, before the fold writes the record. The
/// join whose key was swapped after the poster signed is doubly invalid,
/// and since the signature sequence moved into `form` (2026-10-16,
/// `CHAIN_RULES_CRATE.md` §4.6) the row that fires is I18's at the input,
/// ahead of every view-bound row — *was* J13's, when `validate` ran I18
/// after the post rows (the C++'s order within `check_tx_inputs`).
#[test]
fn j13_refuses_the_same_mis_keyed_join_listed() {
    let chain = spendable_chain();
    let stranger = persona([0x6b; 32]);
    chain.with_view(|view| {
        let join = signed_as(anchored_on(&chain, join_market(BOND_KI, WHO)), &stranger);
        let formed = formed_on(&chain, candidate_on(&chain, vec![join]));
        assert_refused(
            judged(validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED)),
            CenRow::J13,
            Locus::Input {
                slot: TxSlot::Listed(0),
                input: 1,
            },
        );
    });
    // At input 0, not the post's slot: the signing preimage binds every
    // input's key (CEN-I17), so the swap at slot 1 breaks the funding
    // spend's signature first, in input order.
    let swapped = slot_carrying(
        anchored_on(&chain, join_market(BOND_KI, WHO)),
        stranger.identity,
    );
    assert_refused(
        judge_on(&chain, candidate_on(&chain, vec![swapped])),
        CenRow::I18,
        Locus::Input {
            slot: TxSlot::Listed(0),
            input: 0,
        },
    );
}

// ---- CEN-J15: a compact join's held shards at the parent --------------
//
// The fold is synthesized and the price planted (`MockChain::with_r_market`,
// which says why): a shard closes when the fold reaches `(shard + 1) · W`,
// `W` being 3 MB of real proof bytes, which no driven chain in the tree
// produces. So the accept and the refusals are both this file's, over the
// genesis rule set's cap (720) and schedule (epoch 0 through every height
// here, so the last settled epoch as of the parent is 0).

/// The height shard 0 closes at: the youngest a spend can anchor on, so
/// the chain is about the fold and not about the reference.
const CLOSE: u64 = crate::rules::tx_against::REFERENCE_BLOCK_MIN_AGE.to_raw();

/// A chain of `len` blocks whose archival fold reaches `W` at [`CLOSE`] and
/// stays there: shard 0 closes at `CLOSE`, shard 1 never does. The next
/// block connects at `len`, reading parent `len − 1`.
fn chain_closing_shard_zero(len: u64) -> MockChain {
    use crate::harness::fixture::{recorded_with_work, root};
    use shekyl_difficulty::{CumulativeDifficulty, GENESIS_DIFFICULTY};
    use shekyl_types::{ArchivalLength, SHARD_LENGTH};
    (0..len).fold(MockChain::default(), |chain, h| {
        let fold = if h >= CLOSE { SHARD_LENGTH.to_raw() } else { 0 };
        chain.push(
            crate::view::RecordedBlock {
                cumulative_archival_len: ArchivalLength::from_raw(fold),
                ..recorded_with_work(
                    1_000 + h * 120,
                    CumulativeDifficulty::from_raw(u128::from(h + 1) * GENESIS_DIFFICULTY),
                )
            },
            root(u8::try_from(h % 250).expect("fits") + 1),
        )
    })
}

/// A one-shard compact join of `shard` bonded at one floor, anchored on
/// `chain`: J14's statics hold, so the row in question is J15's.
fn compact_join(chain: &MockChain, shard: u64) -> Transaction {
    // One shard bonds one market floor, apart from the fixture's tree bond
    // (ABS-D1).
    anchored_on(
        chain,
        join_market_holding(
            BOND_KI,
            WHO,
            Holdings::ShardSetCompact(vec![shard]),
            shekyl_archival_retention::archival_params().bond_floor_atomic,
        ),
    )
}

/// The chain on which shard 0 is closed, final by exactly the cap (its
/// parent is `CLOSE + cap`), and priced: the accept, and the chain every
/// refusal below perturbs one operand of.
fn admissible_chain() -> MockChain {
    chain_closing_shard_zero(CLOSE + RuleSet::GENESIS.reorg_cap().to_raw() + 1).with_r_market(
        ShardId::from_raw(0),
        SettlementEpoch::from_raw(0),
        RMarket::from_raw(0),
    )
}

/// CEN-J15's accept at the pool's slot: a compact join of a shard that is
/// closed, final (`close + cap ≤ parent`, at the boundary: equal) and
/// priced at the last settled epoch passes the row and records all five
/// on the sequence. The complete-tree fixture join passes on the same
/// chain with no price planted — a complete tree gathers nothing. Through
/// `tx_against` whole each is refused on CEN-J27 at the transaction — the
/// funding half, after the post rows: the fixture's funding spend has no
/// proof and the mock no tree. J27 and not J15 is the admission's witness
/// through the pipeline; the accept whole is the driver's
/// (`scenario_join_tests`).
#[test]
fn j15_admits_a_compact_join_of_a_closed_final_priced_shard() {
    let chain = admissible_chain();
    chain.with_view(|view| {
        for (name, tx) in [
            ("a priced closed-and-final shard", compact_join(&chain, 0)),
            (
                "a complete tree",
                anchored_on(&chain, join_market(BOND_KI, WHO)),
            ),
        ] {
            let (verdict, coverage) = judged_post(&tx, &view);
            verdict.unwrap_or_else(|refused| panic!("{name}: {refused}"));
            for row in POST_ROWS {
                assert!(coverage.contains(row), "{name}: {row} recorded");
            }
            assert_refused(
                judged(tx_against(
                    &tx,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J27,
                Locus::Tx { slot: TxSlot::Lone },
            );
        }
    });
}

/// CEN-J15's refusals at the pool's slot, each one operand away from the
/// accept, each refused on J15 at the post's **vin** — not at the fold,
/// not on J13 (the key is read after admission, the C++'s order), and
/// with nothing recorded: a ghost shard past the frontier; the open
/// frontier shard; shard 0 on a chain one block too short for its close
/// to be final; shard 0 at `at = c`, the close itself; shard 0 closed and
/// final but unpriced — the Q4 arm, where the C++ scores the missing row
/// as `0` and admits; shard 0 priced beyond viability. A mis-keyed
/// inadmissible join refuses on J15, not J13.
#[test]
fn j15_refuses_a_compact_join_one_operand_from_admissible() {
    let cap = RuleSet::GENESIS.reorg_cap().to_raw();
    let priced = |chain: MockChain, shard: u64, price: u64| {
        chain.with_r_market(
            ShardId::from_raw(shard),
            SettlementEpoch::from_raw(0),
            RMarket::from_raw(price),
        )
    };
    let stranger = persona([0x6b; 32]);
    let cases: [(&str, MockChain, u64); 8] = [
        (
            "a ghost shard past the frontier",
            priced(admissible_chain(), 7, 0),
            7,
        ),
        (
            "the open frontier shard",
            priced(admissible_chain(), 1, 0),
            1,
        ),
        (
            "closed, one block short of final",
            priced(chain_closing_shard_zero(CLOSE + cap), 0, 0),
            0,
        ),
        (
            "the close itself, at = c",
            priced(chain_closing_shard_zero(CLOSE + 1), 0, 0),
            0,
        ),
        (
            "closed and final, no epoch settled yet (Q4)",
            chain_closing_shard_zero(CLOSE + cap + 1),
            0,
        ),
        (
            "closed and final, an epoch settled, the shard not in its gather (Q4)",
            chain_closing_shard_zero(CLOSE + cap + 1).settled_through(SettlementEpoch::from_raw(0)),
            0,
        ),
        (
            "priced at an epoch that is not the watermark",
            priced(admissible_chain(), 0, 0).settled_through(SettlementEpoch::from_raw(1)),
            0,
        ),
        (
            "priced beyond viability",
            priced(chain_closing_shard_zero(CLOSE + cap + 1), 0, 1_000_000),
            0,
        ),
    ];
    for (name, chain, shard) in cases {
        chain.with_view(|view| {
            let join = compact_join(&chain, shard);
            let (verdict, coverage) = judged_post(&join, &view);
            assert_refused(verdict, CenRow::J15, POST_VIN);
            assert!(
                !coverage.contains(CenRow::J15),
                "{name}: a refusal records nothing"
            );
            assert_refused(
                judged(tx_against(
                    &join,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J15,
                POST_VIN,
            );
            assert_refused(
                judged_post(&slot_carrying(join, stranger.identity.clone()), &view).0,
                CenRow::J15,
                POST_VIN,
            );
        });
    }
}

/// The unpriced compact join listed first in a block is refused by
/// `validate` on J15 at `Listed(0)`'s vin — before the fold writes a
/// record for a shard no epoch has priced. This is the pin slice 8 §5.1
/// row 6 names: a join onto an unclosed or unpriced shard connected in
/// this crate until this row.
#[test]
fn j15_refuses_the_same_unpriced_join_listed() {
    let chain = chain_closing_shard_zero(CLOSE + RuleSet::GENESIS.reorg_cap().to_raw() + 1);
    chain.with_view(|view| {
        let join = compact_join(&chain, 0);
        let formed = formed_on(&chain, candidate_on(&chain, vec![join]));
        assert_refused(
            judged(validate(formed, &view, &RuleSet::GENESIS, &Trust::UNPINNED)),
            CenRow::J15,
            Locus::Input {
                slot: TxSlot::Listed(0),
                input: 1,
            },
        );
    });
}

/// The fixture join's post re-kinded to a unit kind (its credit zeroed, as
/// a Release's is) and signed, at the pool's slot.
fn unit_kind_post(chain: &MockChain, kind: u8, debit: u64) -> Transaction {
    join_edited(chain, |post| {
        post.kind = BondPostKind::Other(kind);
        post.bond_credit = 0;
        post.bond_debit = debit;
    })
}

/// A Release for a persona the view has **no record** for is CEN-J16's
/// `RecordMissing`, under either key: the C++ gates `cold_authority_pin`
/// on `have_record` (so J13 passes, as it did at row 4) and the semantic
/// verify refuses the missing record — the row that stands ahead of the
/// fold's L7 since row 5. (Row 4 recorded this body as *"the fold's L7"*;
/// true until J16 landed — records-was.) With a record, the terms the
/// verify reads — the full exit and the cooldown — are the driver's.
#[test]
fn j16_a_release_with_no_record_is_refused_on_the_missing_record() {
    let chain = spendable_chain();
    let who = persona(WHO);
    chain.with_view(|view| {
        let release = unit_kind_post(&chain, RetentionKind::Release as u8, TREE_BOND);
        for (name, tx) in [
            ("a release under the bond-spend key", release.clone()),
            (
                "a release under the identity key",
                slot_carrying(release.clone(), who.identity.clone()),
            ),
        ] {
            let (verdict, coverage) = judged_post(&tx, &view);
            assert_refused(verdict, CenRow::J16, POST_VIN);
            assert!(
                !coverage.contains(CenRow::J16),
                "{name}: a refusal records nothing"
            );
            assert_refused(
                judged(tx_against(
                    &tx,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J16,
                POST_VIN,
            );
        }
    });
}

/// A Reinstate for a persona the view has **no record** for is CEN-J18's
/// `RecordMissing` — and it is J18's **whatever key the slot carries**: the
/// C++ verifies the Reinstate before it pins the identity key, so a
/// mis-keyed Reinstate of a missing record refuses on the record, not the
/// key (row 4 judged this body on J13; the order moved it at row 5).
#[test]
fn j18_a_reinstate_with_no_record_is_refused_on_the_missing_record() {
    let chain = spendable_chain();
    let stranger = persona([0x6b; 32]);
    chain.with_view(|view| {
        let reinstate = join_edited(&chain, |post| {
            post.kind = BondPostKind::Other(RetentionKind::Reinstate as u8);
        });
        for (name, tx) in [
            ("a reinstate under the identity key", reinstate.clone()),
            (
                "a reinstate under a stranger's key — J18 before J13",
                slot_carrying(reinstate.clone(), stranger.identity.clone()),
            ),
        ] {
            let (verdict, coverage) = judged_post(&tx, &view);
            assert_refused(verdict, CenRow::J18, POST_VIN);
            assert!(
                !coverage.contains(CenRow::J18),
                "{name}: a refusal records nothing"
            );
            assert_refused(
                judged(tx_against(
                    &tx,
                    TxSlot::Lone,
                    &view,
                    &RuleSet::GENESIS,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                    FormAttempt::FIRST,
                )),
                CenRow::J18,
                POST_VIN,
            );
        }
    });
}

/// A kind no arm names is CEN-L7 at the post's vin, inside `judge_bond_post`
/// and through `tx_against`. The four post rows are not recorded: the post
/// was not judged. The fold's L7 arm stays the belt beneath
/// (`scenario_archival_tests`, the unknown-kind pin, the same row and locus).
#[test]
fn an_unnamed_kind_is_l7_in_the_sequence() {
    let chain = spendable_chain();
    chain.with_view(|view| {
        let tx = unit_kind_post(&chain, 9, 0);
        let (verdict, coverage) = judged_post(&tx, &view);
        assert_refused(verdict, CenRow::L7, POST_VIN);
        for row in POST_ROWS {
            assert!(
                !coverage.contains(row),
                "{row} not recorded for an unnamed kind"
            );
        }
        assert_refused(
            judged(tx_against(
                &tx,
                TxSlot::Lone,
                &view,
                &RuleSet::GENESIS,
                &shekyl_network::ChainNetwork::HARNESS,
                None,
                FormAttempt::FIRST,
            )),
            CenRow::L7,
            POST_VIN,
        );
    });
}

/// `tx` with the bond post's auth slot removed, after [`anchored_on`] signed
/// it. `tx_form`'s H21 would refuse the short list; these pins call
/// `judge_bond_post` directly, which is the caller a pool migration must
/// stay safe under if it ever reaches the sequence without that check.
fn without_the_post_slot(mut tx: Transaction) -> Transaction {
    let slot = tx
        .prefix
        .inputs
        .iter()
        .position(|item| matches!(item, Input::BondPost(_)))
        .expect("a bond post");
    if let Ct::Fcmp { pqc_auths, .. } = &mut tx.ct {
        pqc_auths.remove(slot);
    }
    tx
}

/// A missing auth slot refuses at the point that arm reads the slot, and
/// records none of the post rows. The C++ order still holds: a JoinMarket
/// whose statics fail is J14's before the slot is read; a Release or a
/// Reinstate with no record never reaches the slot (J16, J18).
#[test]
fn a_missing_slot_refuses_at_the_arm_that_reads_it() {
    let chain = spendable_chain();
    chain.with_view(|view| {
        let cases = [
            (
                "a join with no slot",
                without_the_post_slot(anchored_on(&chain, join_market(BOND_KI, WHO))),
                CenRow::J13,
            ),
            (
                "an under-bonded join with no slot — J14 before the slot",
                without_the_post_slot(join_edited(&chain, |post| {
                    post.holdings = Holdings::ShardSetCompact(vec![3, 4]);
                })),
                CenRow::J14,
            ),
            (
                "a release with no record and no slot — J16, the pin is gated",
                without_the_post_slot(unit_kind_post(
                    &chain,
                    RetentionKind::Release as u8,
                    TREE_BOND,
                )),
                CenRow::J16,
            ),
            (
                "a reinstate with no record and no slot — J18 before the slot",
                without_the_post_slot(unit_kind_post(&chain, RetentionKind::Reinstate as u8, 0)),
                CenRow::J18,
            ),
        ];
        for (name, tx, row) in cases {
            let (verdict, coverage) = judged_post(&tx, &view);
            assert_refused(verdict, row, POST_VIN);
            for recorded in POST_ROWS {
                assert!(
                    !coverage.contains(recorded),
                    "{name}: {recorded} not recorded"
                );
            }
        }
    });
}

/// On every class that is not a bond post the four rows are recorded
/// **vacuous, not absent** (slice 5 Q2).
#[test]
fn the_post_rows_are_vacuous_off_the_bond_post_class() {
    let chain = MockChain::default();
    chain.with_view(|view| {
        for (name, tx, slot) in [
            ("spend", listed(point(9)), TxSlot::Lone),
            ("coinbase", coinbase(0), TxSlot::Miner),
        ] {
            let mut coverage = RuleCoverage::EMPTY;
            let cx = TxContext::derive(&tx, slot, &mut coverage)
                .unwrap_or_else(|refused| panic!("{name} classifies: {refused}"))
                .on_network(crate::HARNESS_NETWORK);
            defined(judge_bond_post(
                &cx,
                &view,
                &RuleSet::GENESIS,
                &mut coverage,
            ))
            .unwrap_or_else(|refused| panic!("{name}: nothing to judge, but {refused}"));
            for row in POST_ROWS {
                assert!(coverage.contains(row), "{name}: {row} recorded vacuous");
            }
        }
    });
}

/// The fixture chain with one planted bond record for [`WHO`], and a count
/// of the last-served scan's reads: a complete tree's scan asks
/// [`ChainView::support_issued`] once per epoch of the cooldown.
struct PlantedRecord<'a, 'id> {
    inner: MockView<'a, 'id>,
    record: BondRecord,
    scanned: Cell<usize>,
}

impl<'id> HeaderView<'id> for PlantedRecord<'_, 'id> {
    type Fault = Infallible;

    fn tip(&self) -> Result<Option<Tip>, Infallible> {
        self.inner.tip()
    }

    fn header_at(&self, height: BlockHeight) -> Result<AtHeight<HeaderRecord>, Infallible> {
        self.inner.header_at(height)
    }
}

impl<'id> ChainView<'id> for PlantedRecord<'_, 'id> {
    type Bundles<'m>
        = crate::harness::NoBundleRows<Infallible>
    where
        Self: 'm;

    fn bundles<'m>(
        &'m self,
        _: &'m crate::DrawableMemo,
        _: BlockHeight,
        _: shekyl_archival_retention::SettlementSchedule,
    ) -> Self::Bundles<'m> {
        crate::harness::NoBundleRows::new()
    }

    fn has_key_image(&self, key_image: &KeyImage) -> Result<bool, Infallible> {
        self.inner.has_key_image(key_image)
    }

    fn total_burned(&self) -> Result<AtomicUnits, Infallible> {
        self.inner.total_burned()
    }

    fn long_term_effective_median_at(
        &self,
        height: BlockHeight,
    ) -> Result<AtHeight<LongTermWeight>, Infallible> {
        self.inner.long_term_effective_median_at(height)
    }

    fn burned_through(&self, height: BlockHeight) -> Result<AtHeight<AtomicUnits>, Infallible> {
        self.inner.burned_through(height)
    }

    fn block_at(&self, height: BlockHeight) -> Result<AtHeight<RecordedBlock>, Infallible> {
        self.inner.block_at(height)
    }

    fn height_of(&self, hash: &BlockHash) -> Result<Option<BlockHeight>, Infallible> {
        self.inner.height_of(hash)
    }

    fn root_at(&self, height: BlockHeight) -> Result<AtHeight<CurveTreeRoot>, Infallible> {
        self.inner.root_at(height)
    }

    fn weights_window(
        &self,
        end: BlockHeight,
        at_most: BlockCount,
    ) -> Result<AtHeight<Vec<RecordedWeights>>, Infallible> {
        self.inner.weights_window(end, at_most)
    }

    fn has_transaction(&self, hash: &TxHash) -> Result<bool, Infallible> {
        self.inner.has_transaction(hash)
    }

    fn tree_frontier(&self) -> Result<TreeFrontier, Infallible> {
        self.inner.tree_frontier()
    }

    fn leaf_count_at(&self, height: BlockHeight) -> Result<AtHeight<u64>, Infallible> {
        self.inner.leaf_count_at(height)
    }

    fn outputs_at(&self, height: BlockHeight) -> Result<AtHeight<BlockOutputs>, Infallible> {
        self.inner.outputs_at(height)
    }

    crate::archival_reads!(delegate inner, bond_record from planted, support_issued from counted);
}

impl PlantedRecord<'_, '_> {
    fn planted(&self, who: &PCanonicalId) -> Option<BondRecord> {
        (*who == persona(WHO).id).then(|| self.record.clone())
    }

    fn counted(&self, _epoch: SettlementEpoch, _floor: EpochFloor<Settling>) -> Vec<IndexedDraw> {
        self.scanned.set(self.scanned.get() + 1);
        Vec::new()
    }
}

/// [`WHO`]'s complete-tree record, committing the fixture's bond-spend key
/// so a Release under it passes J13, holding `bonded` with `intervals`
/// clean-close markers in its log.
fn tree_record(bonded: u64, intervals: usize) -> BondRecord {
    let who = persona(WHO);
    BondRecord {
        hybrid_pubkey: who.identity.clone(),
        bond_spend_pk: who.bond_spend.clone(),
        receipt_sign_pk: who.receipt,
        endpoint: [4; 32],
        exit_outputs: shekyl_types::ExitOutputsHash::from_bytes([0u8; 32]),
        join_settlement_epoch: SettlementEpoch::from_raw(0),
        bonded_total: AtomicUnits::from_raw(bonded),
        holdings: RecordHoldings::CompleteTree,
        bad_intervals: vec![
            BadInterval {
                start_epoch: 0,
                end_exclusive: 0,
            };
            intervals
        ],
        claimed_settlement_epochs: Vec::new(),
        first_paying_emission_height: None,
    }
}

/// How many last-served reads judging `tx` against `record` made.
fn scans(chain: &MockChain, tx: &Transaction, record: BondRecord) -> (Verdict<()>, usize) {
    chain.with_view(|view| {
        let view = PlantedRecord {
            inner: view,
            record,
            scanned: Cell::new(0),
        };
        let (verdict, _) = judged_post(tx, &view);
        (verdict, view.scanned.get())
    })
}

/// CEN-J16's work order (`DAEMON_SUBMIT_VERDICT.md` §8.7.1.1): a Release
/// its record's guards refuse buys no last-served scan. Signed by the
/// record's own bond-spend key it passes J13, as a broadcast Release
/// replayed after its record exited, or after its balance moved, does;
/// J16 refuses it as the verify would, and the scan never ran. A Release
/// the guards pass does scan, so the count reads the scan. Red edit: drop
/// the guard call ahead of `release_last_served`: each refused case scans.
#[test]
fn j16_a_release_its_record_already_refuses_buys_no_scan() {
    let chain = spendable_chain();
    // A whole exit's vin: empty holdings, nothing left bonded.
    let release = |debit| {
        join_edited(&chain, |post| {
            post.kind = BondPostKind::Other(RetentionKind::Release as u8);
            post.holdings = Holdings::ShardSetCompact(Vec::new());
            post.bonded_total_atomic = 0;
            post.bond_credit = 0;
            post.bond_debit = debit;
        })
    };
    let full_log = shekyl_archival_retention::MAX_BOND_BAD_INTERVALS;
    for (name, record, debit) in [
        ("an exited record", tree_record(0, 0), 0),
        (
            "a balance that moved",
            tree_record(TREE_BOND, 0),
            TREE_BOND - 1,
        ),
        (
            "a full interval log",
            tree_record(TREE_BOND, full_log),
            TREE_BOND,
        ),
    ] {
        let (verdict, scanned) = scans(&chain, &release(debit), record);
        assert_refused(verdict, CenRow::J16, POST_VIN);
        assert_eq!(scanned, 0, "{name}: refused before the scan");
    }
    let (_, scanned) = scans(&chain, &release(TREE_BOND), tree_record(TREE_BOND, 0));
    assert!(
        scanned > 0,
        "a Release its record's guards pass reaches the scan"
    );
}

/// A whole exit of [`WHO`]'s tree bond: the post a Release carries, riding
/// the fixture's two-output spend.
fn whole_release(chain: &MockChain) -> Transaction {
    join_edited(chain, |post| {
        post.kind = BondPostKind::Other(RetentionKind::Release as u8);
        post.holdings = Holdings::ShardSetCompact(Vec::new());
        post.bonded_total_atomic = 0;
        post.bond_credit = 0;
        post.bond_debit = TREE_BOND;
    })
}

/// The hash `tx`'s two outputs register on the harness network.
fn registered_by(tx: &Transaction) -> ExitOutputsHash {
    let outputs = release_exit_outputs(tx).expect("the fixture's spend carries a release's fields");
    exit_outputs_hash(&crate::HARNESS_NETWORK_ID, &outputs)
}

/// [`tree_record`] registering `exit_outputs`.
fn registering(exit_outputs: ExitOutputsHash) -> BondRecord {
    BondRecord {
        exit_outputs,
        ..tree_record(TREE_BOND, 0)
    }
}

/// `tx` with `edit` applied to its `extra`'s field of tag `0x06` (KEM
/// ciphertexts) or `0x07` (leaf entries).
fn extra_edited(tx: &Transaction, kem: bool, edit: impl FnOnce(&mut Vec<u8>)) -> Transaction {
    let mut tx = tx.clone();
    let mut fields = parse(&tx.prefix.extra).expect("the fixture's extra parses");
    let blob = fields
        .iter_mut()
        .find_map(|field| match field {
            TxExtraField::PqcKemCiphertext(blob) if kem => Some(blob),
            TxExtraField::PqcLeafEntries(blob) if !kem => Some(blob),
            _ => None,
        })
        .expect("the field is there");
    edit(blob);
    tx.prefix.extra = serialize(&fields).expect("the extra writes");
    tx
}

/// `tx` with `edit` applied to its committed base.
fn base_edited(tx: &Transaction, edit: impl FnOnce(&mut CtBase)) -> Transaction {
    let mut tx = tx.clone();
    let Ct::Fcmp { base, .. } = &mut tx.ct else {
        panic!("the fixture's spend is FCMP++");
    };
    edit(base);
    tx
}

/// `tx` with a second copy of its KEM field (`kem`) or its leaf field right
/// after the first, differing from it in its first byte, so the first copy
/// is still the registered one.
fn with_a_second_field(tx: &Transaction, kem: bool) -> Transaction {
    let mut fields = parse(&tx.prefix.extra).expect("the fixture's extra parses");
    let at = fields
        .iter()
        .position(|field| match field {
            TxExtraField::PqcKemCiphertext(_) => kem,
            TxExtraField::PqcLeafEntries(_) => !kem,
            _ => false,
        })
        .expect("the field is there");
    let mut second = fields[at].clone();
    match &mut second {
        TxExtraField::PqcKemCiphertext(blob) | TxExtraField::PqcLeafEntries(blob) => blob[0] ^= 1,
        _ => unreachable!("picked by its tag"),
    }
    fields.insert(at + 1, second);
    let mut tx = tx.clone();
    tx.prefix.extra = serialize(&fields).expect("the extra writes");
    tx
}

/// CEN-J38 (`REGISTERED_EXIT_OUTPUTS.md` REO-D3): a Release passes when
/// its two outputs hash to the record's registered hash, and refuses on
/// J38 when any covered field of either output differs: the output key,
/// the view tag, the amount's tag byte, the encrypted label, either half
/// of the KEM ciphertext, the leaf point. Red edit: drop
/// `pays_registered_outputs` from `judge_release`: every edited release
/// passes.
#[test]
fn j38_a_release_pays_only_the_outputs_its_join_registered() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let (verdict, coverage) = chain.with_view(|view| {
        let view = PlantedRecord {
            inner: view,
            record: record.clone(),
            scanned: Cell::new(0),
        };
        judged_post(&release, &view)
    });
    assert_eq!(verdict, Ok(()), "the registered release passes");
    assert!(coverage.contains(CenRow::J38));

    // One byte of one covered field of output `at`, for each output.
    let kem_len = shekyl_crypto_pq::kem::X25519_KEM_CT_LEN;
    let kem_entry = shekyl_crypto_pq::kem::HYBRID_KEM_CT_LEN;
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    let mut edited: Vec<(String, Transaction)> = Vec::new();
    for at in 0..2usize {
        let mut key = release.clone();
        key.prefix.outputs[at].key[0] ^= 1;
        edited.push((format!("output {at}'s key"), key));
        let mut tag = release.clone();
        tag.prefix.outputs[at].view_tag ^= 1;
        edited.push((format!("output {at}'s view tag"), tag));
        edited.push((
            format!("output {at}'s amount tag byte"),
            base_edited(&release, |base| base.enc_amounts[at][8] ^= 1),
        ));
        edited.push((
            format!("output {at}'s encrypted label"),
            base_edited(&release, |base| base.enc_labels[at][3] ^= 1),
        ));
        edited.push((
            format!("output {at}'s X25519 ciphertext"),
            extra_edited(&release, true, |blob| blob[at * kem_entry] ^= 1),
        ));
        edited.push((
            format!("output {at}'s ML-KEM ciphertext"),
            extra_edited(&release, true, |blob| blob[at * kem_entry + kem_len] ^= 1),
        ));
        edited.push((
            format!("output {at}'s leaf point"),
            extra_edited(&release, false, |blob| blob[at * leaf_entry] ^= 1),
        ));
    }
    let mut swapped = release.clone();
    swapped.prefix.outputs.swap(0, 1);
    edited.push(("the outputs' keys swapped".to_owned(), swapped));
    for (name, tx) in edited {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}

/// The amount is free (REO-Q1, REO-Q3): a Release that pays the registered
/// outputs with other commitments, other encrypted amount bytes or another
/// leaf record passes J38. Red edit: cover the commitments or the record
/// in `AmountFreeOutput`.
#[test]
fn j38_the_amount_fields_are_not_registered() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    for (name, tx) in [
        (
            "another commitment",
            base_edited(&release, |base| base.commitments[0][5] ^= 1),
        ),
        (
            "other encrypted amount bytes",
            base_edited(&release, |base| base.enc_amounts[1][0] ^= 1),
        ),
        (
            "another leaf record",
            extra_edited(&release, false, |blob| blob[leaf_entry + 40] ^= 1),
        ),
    ] {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(verdict, Ok(()), "{name}");
    }
}

/// The hash binds the chain: the release that pays the registered outputs
/// on one network refuses on J38 judged under another. Red edit: hash
/// under a fixed id in `pays_registered_outputs`.
#[test]
fn j38_the_registered_hash_binds_the_network() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let mut other_id = crate::HARNESS_NETWORK_ID;
    other_id[0] ^= 1;
    let other = shekyl_network::ChainNetwork::for_tests(*crate::HARNESS_NETWORK.name(), other_id);
    let verdict = chain.with_view(|view| {
        let view = PlantedRecord {
            inner: view,
            record,
            scanned: Cell::new(0),
        };
        judged_post_on(&release, &view, other).0
    });
    assert_refused(verdict, CenRow::J38, POST_VIN);
}

/// A release missing a field J38 reads refuses on J38 and does not panic
/// (rule 44): one output, three, no `0x06` or `0x07` field, a short field,
/// an `extra` that does not parse. Red edit: index the outputs in
/// `release_exit_outputs` instead of `get`.
#[test]
fn j38_a_release_missing_a_field_refuses_without_a_panic() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    let mut one = release.clone();
    one.prefix.outputs.pop();
    let mut three = release.clone();
    let extra_output = three.prefix.outputs[0].clone();
    three.prefix.outputs.push(extra_output);
    let mut garbled = release.clone();
    garbled.prefix.extra = vec![0xff];
    let no_kem = {
        let mut tx = release.clone();
        let fields: Vec<TxExtraField> = parse(&tx.prefix.extra)
            .expect("the fixture's extra parses")
            .into_iter()
            .filter(|field| !matches!(field, TxExtraField::PqcKemCiphertext(_)))
            .collect();
        tx.prefix.extra = serialize(&fields).expect("the extra writes");
        tx
    };
    let leaf_entry = shekyl_wire::tx_extra::PQC_LEAF_ENTRY_LEN;
    for (name, tx) in [
        ("one output", one),
        ("three outputs", three),
        ("an extra that does not parse", garbled),
        ("no KEM field", no_kem),
        (
            "one leaf entry",
            extra_edited(&release, false, |blob| blob.truncate(leaf_entry)),
        ),
        (
            "one encrypted label",
            base_edited(&release, |base| {
                base.enc_labels.pop();
            }),
        ),
    ] {
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&tx, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}

/// CEN-J38's reader refuses a duplicate itself (Rick, 2026-12-26): a release
/// whose first leaf field is the registered one and whose second differs is
/// refused under J38, and so is the same with a second KEM field. The
/// fixture judges the post through `judge_bond_post` alone, so CEN-I19,
/// which refuses a second `0x06` or `0x07` field on the form path, is not
/// run: J38 does not rely on it. Red edit: make `shekyl-wire`'s
/// `release_exit_outputs` take the first field and ignore the rest (its
/// `the_one` returning the first match): both releases then pass.
#[test]
fn j38_a_release_with_a_second_leaf_or_kem_field_refuses_without_i19() {
    let chain = spendable_chain();
    let release = whole_release(&chain);
    let record = registering(registered_by(&release));
    for (name, kem) in [("a second leaf field", false), ("a second KEM field", true)] {
        let doubled = with_a_second_field(&release, kem);
        let verdict = chain.with_view(|view| {
            let view = PlantedRecord {
                inner: view,
                record: record.clone(),
                scanned: Cell::new(0),
            };
            judged_post(&doubled, &view).0
        });
        assert_eq!(
            verdict,
            Err(InvalidBlock::new(CenRow::J38, POST_VIN)),
            "{name}"
        );
    }
}
