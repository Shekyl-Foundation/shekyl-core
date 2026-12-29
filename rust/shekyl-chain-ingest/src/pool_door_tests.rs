// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The pool door against the validator, over real spends (DRS-E5 PR-b b2;
//! `DRS_E5_POOL_ALT_PRUNE.md` §2.2).
//!
//! The door is the validator's own judgement at `TxSlot::Lone`, so a
//! transaction it admits on consensus is one a block listing it alone
//! connects with, and one it refuses is refused by that block on the same
//! row — at the block's slot instead of `Lone`. Each spend here is judged
//! both ways on the same chain: by the door over the committed snapshot,
//! and by `form` + `validate` + `connect` in a block of its own (rewound
//! after, when it lands). The refusals are the ones only a real spend can
//! reach: a moved body (CEN-I18), a range proof one bit off (CEN-H19's
//! verification half, which the door verifies as a batch of one), a respend
//! of an image the chain holds (CEN-I7, the M6 leg).
//!
//! Then the pool's own rows over the same chain: CEN-M1 (a transaction
//! held or mined is a duplicate), CEN-M7 (a second spender of a key image
//! the pool holds is refused by the decorator, and the first is untouched)
//! and CEN-M3 (below the floor is refused on policy).

use shekyl_chain_rules::{AdmissionPolicy, CenRow, InvalidBlock, Locus, PolicyRow, TxSlot};
use shekyl_harness_spender::Spender;
use shekyl_mempool::{judge, Admission, Duplicate, Judged, KeyImages, Pool, ReadScope};
use shekyl_types::{BlockHeight, UnixSeconds};
use shekyl_wire::Transaction;

use crate::priced::{assert_priced, fee_at, SIZING_FEE};
use crate::scenario::{FreeHash, Mined, PoolPassage, Scenario, StepOutcome};
use crate::test_support::{h, Family, FIRST_SPEND_HEIGHT};

/// The spending height: block 0's, 1's and 2's coinbases have matured.
pub(crate) const AT: u64 = FIRST_SPEND_HEIGHT + 2;

/// What one judgement said, reduced to what the door and a block must
/// agree on: admitted on consensus, or the row and the locus at `Lone`.
#[derive(Clone, Debug, PartialEq, Eq)]
enum Verdict {
    Admitted,
    Refused { rule: CenRow, locus: Locus },
}

/// A block's locus at its one listed slot, written at `Lone`.
fn at_lone(locus: Locus) -> Locus {
    match locus {
        Locus::Tx {
            slot: TxSlot::Listed(0),
        } => Locus::Tx { slot: TxSlot::Lone },
        Locus::Input {
            slot: TxSlot::Listed(0),
            input,
        } => Locus::Input {
            slot: TxSlot::Lone,
            input,
        },
        other => other,
    }
}

fn refused(r: &InvalidBlock) -> Verdict {
    Verdict::Refused {
        rule: r.rule,
        locus: r.locus,
    }
}

/// The door's verdict on `tx` over the chain the scenario holds now. A
/// policy refusal is consensus-admitted: the policy is not the validator's.
async fn door(scenario: &mut Scenario<FreeHash>, tx: &Transaction) -> (Verdict, Judged) {
    let judged = scenario
        .read_chain(|view, rule_set| {
            judge(
                tx,
                view,
                &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                &KeyImages::default(),
                &shekyl_network::ChainNetwork::HARNESS,
                &AdmissionPolicy::GENESIS,
                shekyl_mempool::Kept::default(),
            )
            .unwrap_or_else(|fault| panic!("the door faulted: {fault:?}"))
        })
        .await;
    let verdict = match &judged {
        Judged::Admitted { .. } | Judged::Policy(_) => Verdict::Admitted,
        Judged::Stateless(r) | Judged::Chain(r) => refused(r),
    };
    (verdict, judged)
}

/// The validator's verdict on a block listing `tx` alone, and the chain
/// put back where it was.
async fn block(scenario: &mut Scenario<FreeHash>, tx: Transaction) -> Verdict {
    let connecting = scenario.facts().await.expect("facts").connecting;
    let tip = BlockHeight::from_raw(connecting.to_raw() - 1);
    match scenario.mine_listing(vec![tx]).await {
        Ok(_) => {
            scenario.rewind_to(tip).await.expect("the block rewinds");
            Verdict::Admitted
        }
        Err(StepOutcome::Refused(r)) => Verdict::Refused {
            rule: r.rule,
            locus: at_lone(r.locus),
        },
        Err(other) => panic!("the block did not reach a verdict: {other}"),
    }
}

/// Block `coinbase`'s output spent at `AT`, paying exactly the relay
/// requirement the chain prices now: the lattice price of its weight at
/// the floor window's least member (CEN-M3), the fee's varint included
/// ([`fee_at`]).
pub(crate) async fn paying_the_floor(
    scenario: &mut Scenario<FreeHash>,
    mined: &[Mined],
    coinbase: u64,
) -> Transaction {
    paying_the_floor_at(scenario, mined, coinbase, h(AT)).await
}

/// [`paying_the_floor`] listed in the block connecting at `connecting`, so
/// its reference is the newest one admissible there.
pub(crate) async fn paying_the_floor_at(
    scenario: &mut Scenario<FreeHash>,
    mined: &[Mined],
    coinbase: u64,
    connecting: BlockHeight,
) -> Transaction {
    let floor = scenario.connecting_relay_floor().await;
    let spender = Spender::on(scenario.network_id(), mined);
    let wallet = scenario.wallet();
    let sized = spender.spend_coinbase(wallet, h(coinbase), connecting, SIZING_FEE);
    let fee = fee_at(&sized, floor);
    let tx = spender.spend_coinbase(wallet, h(coinbase), connecting, fee);
    assert_priced(&tx, &sized, floor);
    tx
}

pub(crate) async fn matured(name: &str) -> (Scenario<FreeHash>, Vec<Mined>) {
    let mut scenario = Scenario::open(name);
    let mined = scenario.mine(AT).await;
    (scenario, mined)
}

/// Door == validator, the same row both ways, over every spend shape a
/// real chain can carry to this door: one that connects, a moved body, a
/// range proof one bit off, and — after the first spend connects — a
/// respend of its image. The subject exists: four judgements, one admitted
/// and three refused on three different rows.
#[tokio::test]
async fn the_door_and_a_block_of_one_agree_on_every_spend() {
    let (mut scenario, mut mined) = matured("pool-door-agree").await;
    let (good, flipped) = {
        let spender = Spender::on(scenario.network_id(), &mined);
        let wallet = scenario.wallet();
        (
            spender.spend_coinbase(wallet, h(0), h(AT), Family::Main.fee()),
            spender.spend_coinbase_breaking_range_proof(wallet, h(1), h(AT), Family::Main.fee()),
        )
    };
    let mut moved = good.clone();
    moved.prefix.unlock_time += 1;

    let mut seen = Vec::new();
    for tx in [good.clone(), moved, flipped] {
        let (by_door, _) = door(&mut scenario, &tx).await;
        let by_block = block(&mut scenario, tx).await;
        assert_eq!(by_door, by_block, "the door and the block disagree");
        seen.push(by_door);
    }

    // The respend: `good` connects, and a new body over its image is
    // refused on I7 — the chain half of CEN-M6, through the decorator.
    mined.push(
        scenario
            .mine_listing(vec![good])
            .await
            .unwrap_or_else(|outcome| panic!("the spend connects: {outcome}")),
    );
    let respend = Spender::on(scenario.network_id(), &mined).spend_coinbase(
        scenario.wallet(),
        h(0),
        h(AT + 1),
        Family::Main.fee() + 1,
    );
    let (by_door, _) = door(&mut scenario, &respend).await;
    let by_block = block(&mut scenario, respend).await;
    assert_eq!(
        by_door, by_block,
        "the door and the block disagree on a respend"
    );
    seen.push(by_door);

    assert_eq!(
        seen,
        vec![
            Verdict::Admitted,
            Verdict::Refused {
                rule: CenRow::I18,
                locus: Locus::Input {
                    slot: TxSlot::Lone,
                    input: 0
                },
            },
            Verdict::Refused {
                rule: CenRow::H19,
                locus: Locus::Tx { slot: TxSlot::Lone },
            },
            Verdict::Refused {
                rule: CenRow::I7,
                locus: Locus::Input {
                    slot: TxSlot::Lone,
                    input: 0
                },
            },
        ],
        "the four judgements, each on its own row"
    );
    scenario.close().await;
}

/// The admitted spend's judgement carries what its proof verified against
/// — CEN-M8's anchor — and the rows both halves recorded, H19 among the
/// stateless ones (the batch of one).
#[tokio::test]
async fn an_admitted_spend_carries_its_anchor_and_the_range_proof_row() {
    let (mut scenario, mined) = matured("pool-door-anchor").await;
    let good = paying_the_floor(&mut scenario, &mined, 0).await;
    let (_, judged) = door(&mut scenario, &good).await;
    let Judged::Admitted { pass, .. } = judged else {
        panic!("a well-formed spend paying the floor is admitted: {judged:?}");
    };
    let proven = pass
        .proven()
        .expect("a spend's proof verified against its reference");
    let stateless = pass.coverage();
    assert_eq!(Some(proven.reference), reference_of(&good));
    assert!(stateless.contains(CenRow::H19), "the batch of one decided");
    assert!(stateless.contains(CenRow::I15), "the proof verified");
    scenario.close().await;
}

fn reference_of(tx: &Transaction) -> Option<shekyl_types::BlockHash> {
    match &tx.ct {
        shekyl_wire::transaction::Ct::Fcmp {
            reference_block, ..
        } => Some(*reference_block),
        shekyl_wire::transaction::Ct::Null(_) => None,
    }
}

/// The pool over the same chain: CEN-M1, CEN-M7 and CEN-M3.
#[tokio::test]
async fn the_pool_holds_one_spender_per_image_refuses_duplicates_and_the_floor() {
    let (mut scenario, mined) = matured("pool-door-rows").await;
    let good = paying_the_floor(&mut scenario, &mined, 0).await;
    let (twin, cheap) = {
        let spender = Spender::on(scenario.network_id(), &mined);
        let wallet = scenario.wallet();
        let fee = good.fee().expect("a spend carries a fee");
        (
            // Another body over the same image, paying more.
            spender.spend_coinbase(wallet, h(0), h(AT), fee + 1_000),
            spender.spend_coinbase(wallet, h(1), h(AT), 1),
        )
    };
    let txid = good.txid_parts().hash;
    let mut kept = None;
    let admissions = scenario
        .read_chain(|view, rule_set| {
            let policy = AdmissionPolicy::GENESIS;
            let mut pool =
                Pool::empty(view, shekyl_network::ChainNetwork::HARNESS).expect("the limits read");
            let admit = |pool: &mut Pool, tx: &Transaction, scope| {
                pool.admit(
                    tx.clone(),
                    scope,
                    UnixSeconds::from_raw(1),
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("no fault")
            };
            let first = admit(&mut pool, &good, ReadScope::Shown);
            let again = admit(&mut pool, &good, ReadScope::Shown);
            let hidden_spender = admit(&mut pool, &twin, ReadScope::Shown);
            let second_spender = admit(&mut pool, &twin, ReadScope::Held);
            let below_floor = admit(&mut pool, &cheap, ReadScope::Shown);
            let held = pool.relay_view().record(&txid);
            let len = pool.relay_view().len();
            assert!(pool.fluffed(&txid));
            let public_spender = admit(&mut pool, &twin, ReadScope::Shown);
            kept = Some(pool);
            (
                [first, again, hidden_spender, below_floor],
                [second_spender, public_spender],
                held,
                len,
            )
        })
        .await;
    let mut pool = kept.expect("built");
    let ([first, again, hidden_spender, below_floor], spenders, held, len) = admissions;
    assert_eq!(
        first,
        Admission::Admitted {
            evicted: Vec::new()
        }
    );
    // CEN-M1 and CEN-M7 by what the caller may know (F41): held in its stem
    // phase, the repeat and a second spender of its image are judged
    // against the shown entries only. Each finds room and is concealed;
    // nothing new is held. Red edit: judge a shown-scope walk against the
    // whole key-image map: I7 refuses both.
    for (what, admission) in [
        ("the repeat", &again),
        ("a second spender", &hidden_spender),
    ] {
        assert!(
            matches!(admission, Admission::Concealed(_)),
            "{what} of a stem entry is concealed: {admission:?}"
        );
    }
    // The operator knows the stem phase, and a shown entry is public: each
    // is told the second spender (CEN-M7, judged by I7 through the
    // decorator).
    for second_spender in spenders {
        match second_spender {
            Admission::Refused(Judged::Chain(r)) => {
                assert_eq!(
                    r.rule,
                    CenRow::I7,
                    "CEN-M7, judged by I7 through the decorator"
                );
            }
            other => panic!("a second spender of a held image is refused: {other:?}"),
        }
    }
    match below_floor {
        Admission::Refused(Judged::Policy(r)) => assert_eq!(r.rule, PolicyRow::M3),
        other => panic!("a fee of one is below the floor: {other:?}"),
    }
    let held = held.expect("the first spender is held");
    assert!(
        !held.public,
        "a relayed transaction is not public until fluffed"
    );
    assert_eq!(len, 1, "only the first spender is held");

    // Mined, it is a duplicate on the chain's side (CEN-M1).
    let _connected = scenario
        .mine_listing(vec![good.clone()])
        .await
        .unwrap_or_else(|outcome| panic!("the spend connects: {outcome}"));
    let mined_dup = scenario
        .read_chain(|view, rule_set| {
            let policy = AdmissionPolicy::GENESIS;
            let reconciled = pool
                .reconcile(
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("reconciled");
            assert_eq!(
                reconciled.removed.len(),
                1,
                "the reconcile at the new tip removes the mined entry"
            );
            pool.admit(
                good,
                ReadScope::Shown,
                UnixSeconds::from_raw(2),
                view,
                &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                &policy,
            )
            .expect("no fault")
        })
        .await;
    assert_eq!(mined_dup, Admission::Duplicate(Duplicate::OnChain));
    scenario.close().await;
}

/// D++ acceptance criterion 2: a transaction the relay has not fluffed is
/// in nothing the node shows — the pool listing, peer pool sync, the block
/// template — and is in all three once the relay's fluff event sets the
/// bit. What the pool holds unpublished, the relay's to hold back, is the
/// complement.
#[tokio::test]
async fn an_unfluffed_transaction_is_shown_nowhere_until_the_relay_fluffs_it() {
    let (mut scenario, mined) = matured("pool-criterion-2").await;
    let good = paying_the_floor(&mut scenario, &mined, 0).await;
    let txid = good.txid_parts().hash;
    let (before, after) = scenario
        .read_chain(|view, rule_set| {
            let policy = AdmissionPolicy::GENESIS;
            let mut pool =
                Pool::empty(view, shekyl_network::ChainNetwork::HARNESS).expect("the limits read");
            let admitted = pool
                .admit(
                    good,
                    ReadScope::Shown,
                    UnixSeconds::from_raw(1),
                    view,
                    &shekyl_mempool::AtTip::read(view, *rule_set).expect("the tip's facts"),
                    &policy,
                )
                .expect("no fault");
            assert_eq!(
                admitted,
                Admission::Admitted {
                    evicted: Vec::new()
                },
                "fixture: the spend is held"
            );
            let seen = |pool: &Pool| {
                let template = shekyl_mempool::select(pool, view, rule_set, u64::MAX)
                    .expect("the template reads the chain");
                (
                    pool.listing().any(|(id, _)| id == txid),
                    pool.peer_sync().any(|(id, _)| id == txid),
                    template.transactions.iter().any(|body| body.id == txid),
                    pool.relay_view()
                        .record(&txid)
                        .is_some_and(|record| !record.public),
                )
            };
            let before = seen(&pool);
            assert!(pool.fluffed(&txid), "the pool holds it");
            (before, seen(&pool))
        })
        .await;
    assert_eq!(
        before,
        (false, false, false, true),
        "unfluffed: shown nowhere"
    );
    assert_eq!(
        after,
        (true, true, true, false),
        "fluffed: in the listing, peer sync and the template"
    );
    scenario.close().await;
}

/// The chain forge's price and its pool (`CHAIN_FORGE.md` §11.4): a spend
/// priced by [`crate::priced`] at the default tier's rung for its block is
/// admitted, and the block that lists it records
/// [`PoolPassage::Admitted`]; the same spend one lattice step under what
/// the shipped policy admits is refused on CEN-M3, by name; a second spend
/// of one coinbase in the same listing is refused, the earlier one held;
/// and a listing the pool was not offered does not agree with
/// [`PoolPassage::NotOffered`].
#[tokio::test]
async fn a_spend_at_its_price_is_admitted_and_one_lattice_step_under_the_floor_is_not() {
    let (mut scenario, mined) = matured("pool-door-priced").await;
    let spender = Spender::on(scenario.network_id(), &mined);
    let wallet = scenario.wallet();
    let rate = scenario.connecting_default_rate().await;
    let ladder = scenario
        .read_chain(|view, _| {
            let connecting = shekyl_chain_rules::Tip::connecting_height(
                shekyl_chain_rules::HeaderView::tip(view)
                    .expect("a tip")
                    .as_ref(),
            );
            match shekyl_chain_rules::fee_ladder_at(view, connecting).expect("the ladder") {
                shekyl_chain_rules::AtHeight::Recorded(ladder) => ladder,
                shekyl_chain_rules::AtHeight::AboveTip => unreachable!("recorded"),
            }
        })
        .await;
    assert_eq!(
        rate, ladder.standard,
        "a forged spend pays the standard rung (CF-R29)"
    );
    assert!(ladder.standard > ladder.economy, "above the relay floor");
    let sized = spender.spend_coinbase(wallet, h(0), h(AT), SIZING_FEE);
    let fee = fee_at(&sized, rate);
    let priced = spender.spend_coinbase(wallet, h(0), h(AT), fee);
    assert_priced(&priced, &sized, rate);

    // Down the lattice from the price to the first fee the shipped policy
    // does not admit over the window the door reads.
    let floors = scenario
        .read_chain(|view, _| {
            match shekyl_chain_rules::relay_floor_window(view, h(AT)).expect("floors") {
                shekyl_chain_rules::AtHeight::Recorded(floors) => floors,
                shekyl_chain_rules::AtHeight::AboveTip => unreachable!("recorded"),
            }
        })
        .await;
    let measured = u64::try_from(sized.weight()).expect("a weight fits");
    let mut under = fee;
    loop {
        under = under
            .checked_sub(shekyl_economics::FEE_QUANTIZATION_MASK)
            .expect("a floor above zero");
        let weight = shekyl_tx_weight::weight_at_fee(measured, SIZING_FEE, under).expect("fits");
        if !shekyl_economics::relay_floor_admits(under, weight, &floors) {
            break;
        }
    }
    let cheap = spender.spend_coinbase(wallet, h(0), h(AT), under);
    let refused = scenario
        .admit(std::slice::from_ref(&cheap))
        .await
        .expect_err("one lattice step under the floor");
    assert_eq!(refused.txid, cheap.txid_parts().hash);
    assert!(
        matches!(
            refused.answer,
            Admission::Refused(Judged::Policy(shekyl_chain_rules::PolicyRefused {
                rule: PolicyRow::M3
            }))
        ),
        "refused on CEN-M3: {:?}",
        refused.answer
    );

    // At its price: the pool takes it. The judgement is not stored on the
    // scenario; the block that lists the spend records the passage.
    scenario
        .admit(std::slice::from_ref(&priced))
        .await
        .expect("the priced spend is admitted");

    // One listing spending one coinbase twice: the second is judged with
    // the first held.
    let respend = spender.spend_coinbase(wallet, h(0), h(AT), fee);
    let refused = scenario
        .admit(&[priced.clone(), respend.clone()])
        .await
        .expect_err("a second spend of one coinbase");
    assert_eq!(refused.txid, respend.txid_parts().hash);

    let block = scenario
        .mine_admitted(vec![priced])
        .await
        .expect("the priced spend connects");
    assert_eq!(block.pool_passage, PoolPassage::Admitted);
    assert!(block.pool_passage_agrees());
    let mut unoffered = block.clone();
    unoffered.pool_passage = PoolPassage::NotOffered;
    assert!(
        !unoffered.pool_passage_agrees(),
        "a listed body the pool was not offered does not agree"
    );

    let empty = scenario.mine(1).await;
    assert_eq!(empty[0].pool_passage, PoolPassage::NotOffered);
    assert!(empty[0].pool_passage_agrees());
}

/// A spend its form refuses verifies no signature and no proof: step 1 runs
/// `tx_form`'s rows before either. A real spend with its extra padded past
/// `MAX_TX_SIZE`, so over the size and the weight limits, is refused on its
/// form with nothing verified; the same spend unpadded verifies both, so
/// the probes read the work. Red edit: run the signatures ahead of the
/// form in `judge_slot_stateless`; the first count is not zero.
#[tokio::test]
async fn an_over_weight_spend_is_refused_on_its_form_and_verifies_nothing() {
    use shekyl_chain_rules::probes;

    let (mut scenario, mined) = matured("form-before-proofs").await;
    let good = paying_the_floor(&mut scenario, &mined, 0).await;
    let mut heavy = good.clone();
    heavy.prefix.extra.extend(std::iter::repeat_n(
        0u8,
        shekyl_wire::transaction::MAX_TX_SIZE,
    ));
    let (refused, control, refused_counts, control_counts) = scenario
        .read_chain(|view, rule_set| {
            let count = || (probes::signature_verifies(), probes::fcmp_verifies());
            let judge = |tx: &Transaction| {
                shekyl_mempool::stateless(
                    tx,
                    view,
                    rule_set,
                    &shekyl_network::ChainNetwork::HARNESS,
                    None,
                )
                .expect("judged")
            };
            let before = count();
            let refused = judge(&heavy);
            let mid = count();
            let control = judge(&good);
            let after = count();
            (
                refused,
                control,
                (mid.0 - before.0, mid.1 - before.1),
                (after.0 - mid.0, after.1 - mid.1),
            )
        })
        .await;
    scenario.close().await;
    let rule = refused.expect_err("the padded spend is refused").rule;
    assert!(
        matches!(rule, CenRow::H1 | CenRow::H3),
        "refused on its size or weight: {rule:?}"
    );
    assert_eq!(
        refused_counts,
        (0, 0),
        "nothing verified for a form refusal"
    );
    assert!(control.is_ok(), "the unpadded spend passes step 1");
    assert!(
        control_counts.0 > 0 && control_counts.1 > 0,
        "the unpadded spend verifies its signatures and proof: {control_counts:?}"
    );
}
