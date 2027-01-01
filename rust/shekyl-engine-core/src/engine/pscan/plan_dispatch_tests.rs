// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The plan half of the dispatch driver's tests (BD-Q2, BD-Q3).
//!
//! A child of the driver's suite so the due, the endings and the drain
//! stay next to each other. The scripted signer and the post fixtures
//! stay with the driver.

use std::collections::{BTreeMap, BTreeSet};

use shekyl_engine_state::pending_post_block::OutcomeKind;
use shekyl_engine_state::{PendingPostBlock, PendingPostState, UnsentEnding};
use shekyl_types::{BlockCount, ChainCount, PCanonicalId, PSlot};
use tokio_util::sync::CancellationToken;

use super::{
    accepted, ambiguous, driver_with_posts, persona, post, test_config, test_lock, tick,
    DispatchDriver, DispatchTick, MemStore, PlanAttempt, PlanEnding, PlanWait, ScriptedBroadcast,
    ScriptedSigner, TestDriver, TickEvidence, TickOutcome, Verdict,
};
use crate::engine::bond_plan::FundingPlace;
use crate::engine::pscan::end_date::REFERENCE_MAX_AGE;
use crate::engine::transaction_submitter::{BroadcastSubmitError, SubmitterError};

// -- gate 1: due-check boundaries ----------------------------------------

/// The plan's due is boundary-exact on the count clock (BD-Q2: `a + 1 + s`
/// with `a` the funding's anchor): nothing is signed at `due − 1`, it is
/// signed and sent at `due`, and a late first tick (`due + k`) still signs
/// and sends it, with no re-draw (elapsed time counts).
#[tokio::test]
async fn due_check_boundaries() {
    let due = 1_721 + 10;
    let (mut driver, _store, broadcast, _signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 10)], vec![accepted()]);
    tick_funded(&mut driver, due - 1, &one_output(), &BTreeSet::new()).await;
    assert!(broadcast.sent().is_empty(), "tip = due − 1 must not fire");
    tick_funded(&mut driver, due, &one_output(), &BTreeSet::new()).await;
    assert_eq!(broadcast.sent().len(), 1, "tip = due fires");

    let (mut late_driver, _s, late_broadcast, _late_signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 10)], vec![accepted()]);
    tick_funded(&mut late_driver, due + 160, &one_output(), &BTreeSet::new()).await;
    assert_eq!(
        late_broadcast.sent().len(),
        1,
        "tip = due + k fires (lateness only adds delay, never a re-draw)"
    );
}

// -- gate 2: one-per-tick + deterministic ordering ------------------------

/// A catch-up backlog (every plan overdue on one tick) signs and sends
/// exactly one post per tick, lowest due first; ties break by persona id.
#[tokio::test]
async fn one_per_tick_and_deterministic_ordering() {
    // due: A=1751 (draw 30), B=C=D=1741 (draw 20).
    let plans = vec![
        a_plan(0xAA, 1, 30),
        a_plan(0xBB, 2, 20),
        a_plan(0xCC, 3, 20),
        a_plan(0xDD, 4, 20),
    ];
    let (mut driver, _store, broadcast, _signer) =
        driver_with_plans(plans, (0..4).map(|_| accepted()).collect());
    let funding: BTreeMap<_, _> = [(1, 0xAA), (2, 0xBB), (3, 0xCC), (4, 0xDD)]
        .into_iter()
        .map(|(g, slot)| {
            (
                shekyl_types::GlobalOutputIndex::from_raw(g),
                place(slot, 1_000),
            )
        })
        .collect();

    // Every plan overdue at once: the downtime catch-up shape (§3.2).
    for _ in 0..4 {
        tick_funded(&mut driver, 1_800, &funding, &BTreeSet::new()).await;
    }
    let sent: Vec<PCanonicalId> = broadcast.sent().iter().map(|(p, _)| *p).collect();
    assert_eq!(
        sent,
        vec![persona(0xBB), persona(0xCC), persona(0xDD), persona(0xAA)],
        "order: lowest due first (B/C/D at 1741 before A at 1751); the tie breaks by \
         persona id"
    );
    assert_eq!(broadcast.sent().len(), 4, "strictly one per tick");
}

// -- BD-Q3: signing at due, and how a plan ends (ruled 2026-11-26) -------------

/// The funding place of one output at `height` for `slot`: ordinary
/// maturity, spendable ten blocks on, paid by that slot's own funding send.
fn place(slot: u8, height: u64) -> FundingPlace {
    FundingPlace {
        p_slot: PSlot::from_raw(u32::from(slot)),
        tx_hash: send_of(slot),
        height: shekyl_types::BlockHeight::from_raw(height),
        spendable_height: shekyl_types::BlockHeight::from_raw(height + 10),
    }
}

fn a_plan(persona_byte: u8, gindex: u64, draw: u64) -> shekyl_engine_state::PendingBondPlan {
    shekyl_engine_state::PendingBondPlan {
        p_slot: PSlot::from_raw(u32::from(persona_byte)),
        persona: persona(persona_byte),
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        draw: BlockCount::from_raw(draw),
        planned_at: ChainCount::from_raw(1_000),
        funding_tx: shekyl_types::TxHash::from_bytes([persona_byte ^ 0xFF; 32]),
        funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(gindex)],
        funded_through: shekyl_types::BlockHeight::from_raw(1_000),
        wait: None,
        entry_gap: None,
        admission: None,
    }
}

/// A driver over a block holding `plans`, with a scripted signer.
fn driver_with_plans(
    plans: Vec<shekyl_engine_state::PendingBondPlan>,
    outcomes: Vec<Verdict>,
) -> (
    TestDriver,
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
    std::sync::Arc<ScriptedSigner>,
) {
    let store = std::sync::Arc::new(MemStore::default());
    let mut block = PendingPostBlock::empty();
    for plan in plans {
        assert!(crate::engine::test_support::plan_stake(&mut block, plan));
    }
    *store.block.lock().expect("mem store") = Some(block);
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(outcomes));
    let signer = std::sync::Arc::new(ScriptedSigner::over(store.clone()));
    let driver = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        signer.clone(),
        test_config(),
        test_lock(),
    );
    (driver, store, broadcast, signer)
}

/// A tick with the funding places the scan holds (their outputs are the live
/// set) and the personas it has retired.
async fn tick_funded(
    driver: &mut TestDriver,
    tip: u64,
    funding: &BTreeMap<shekyl_types::GlobalOutputIndex, FundingPlace>,
    retired: &BTreeSet<PCanonicalId>,
) -> TickOutcome {
    let live: BTreeSet<shekyl_types::GlobalOutputIndex> = funding.keys().copied().collect();
    driver
        .on_tick(
            ChainCount::from_raw(tip),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    tip - 1,
                    &live,
                    &BTreeSet::new(),
                ),
                funding,
                retired,
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick")
}

fn block_of(store: &MemStore) -> PendingPostBlock {
    store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("a seeded block")
}

/// One funding output at height 1 000 for slot 0xA1, gindex 1. Its anchor is
/// the scan horizon, `1 000 + 720` (BD-Q2), so a plan drawing `s` is due at
/// count `1 721 + s`.
fn one_output() -> BTreeMap<shekyl_types::GlobalOutputIndex, FundingPlace> {
    BTreeMap::from([(
        shekyl_types::GlobalOutputIndex::from_raw(1),
        place(0xA1, 1_000),
    )])
}

/// The FOLLOWUPS falsifier, on the driver: a plan is not signed before its
/// due block, and at its due block it is signed and sent in the same tick,
/// at reference age 6 from the claimed tip.
#[tokio::test]
async fn a_plan_signed_at_its_due_block_is_sent_at_reference_age_six() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 37)], vec![]);
    let funding = one_output();
    let due = 1_721 + 37;

    tick_funded(&mut driver, due - 1, &funding, &BTreeSet::new()).await;
    assert!(
        signer.signed().is_empty(),
        "not signed before its due block"
    );
    assert!(broadcast.sent().is_empty());

    tick_funded(&mut driver, due, &funding, &BTreeSet::new()).await;
    assert_eq!(signer.signed(), vec![persona(0xA1)]);
    assert_eq!(
        broadcast.sent().len(),
        1,
        "sent in the tick it was signed in"
    );
    let block = block_of(&store);
    let post = &block.posts()[0];
    let claimed_tip = due - 1;
    assert_eq!(
        post.reference_height.to_raw(),
        claimed_tip - 6,
        "reference age 6"
    );
    assert!(matches!(post.state, PendingPostState::Dispatched { .. }));
}

/// A plan blocked past the draw window by a fee above its funding signs and
/// is sent when the fee falls; the window bounds when a post comes due, not
/// when it lands. Its reason is kept while it waits.
///
/// **Scripted, not live:** the signer's answers are scripted
/// (`ScriptedSigner`). A regtest chain cannot hold a fee above a plan's
/// funding without a fee lever in production, which is ruled out, so this
/// runs the real driver against scripted waits. The mapping from a real
/// funding shortfall to [`PlanWait::FeeAboveFunding`] is
/// `bond_due_tests.rs`.
#[tokio::test]
async fn a_plan_blocked_past_the_window_by_the_fee_signs_when_the_fee_falls() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 600)], vec![]);
    let funding = one_output();
    let due = 1_721 + 600;
    signer.script.lock().expect("script").extend([
        PlanAttempt::Wait(PlanWait::FeeAboveFunding),
        PlanAttempt::Wait(PlanWait::FeeAboveFunding),
    ]);
    tick_funded(&mut driver, due, &funding, &BTreeSet::new()).await;
    tick_funded(&mut driver, due + 200, &funding, &BTreeSet::new()).await;
    assert_eq!(
        block_of(&store).plans()[0].wait,
        Some(PlanWait::FeeAboveFunding),
        "the reason is shown while it waits"
    );
    assert!(broadcast.sent().is_empty());

    let late = due + 400;
    assert!(late > 1_720 + crate::engine::stake_timing::DEFAULT_ENTRY_GAP.as_blocks());
    tick_funded(&mut driver, late, &funding, &BTreeSet::new()).await;
    assert_eq!(
        broadcast.sent().len(),
        1,
        "signed and sent once the fee fell"
    );
    assert!(block_of(&store).plans().is_empty());
}

/// A plan still blocked for a limited reason when its maximum wait passes
/// ends with its own outcome; a temporary reason never ends it.
///
/// **Scripted, not live:** the signer's answers are scripted
/// (`ScriptedSigner`). A regtest chain cannot hold a fee above a plan's
/// funding without a fee lever in production, which is ruled out, so this
/// runs the real driver against scripted waits. The mapping from a real
/// funding shortfall to [`PlanWait::FeeAboveFunding`] is
/// `bond_due_tests.rs`.
#[tokio::test]
async fn a_plan_at_its_maximum_ends_waited_out_and_a_temporary_wait_never_does() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 0)], vec![]);
    let funding = one_output();
    let due = 1_721;
    let at_max = due + crate::engine::bond_plan::PLAN_MAX_WAIT.to_raw();
    signer.script.lock().expect("script").extend([
        PlanAttempt::Wait(PlanWait::NodeUnreachable),
        PlanAttempt::Wait(PlanWait::FeeAboveFunding),
    ]);
    tick_funded(&mut driver, at_max, &funding, &BTreeSet::new()).await;
    assert_eq!(
        block_of(&store).plans().len(),
        1,
        "a temporary wait has no limit"
    );

    tick_funded(&mut driver, at_max + 1, &funding, &BTreeSet::new()).await;
    let block = block_of(&store);
    assert!(block.plans().is_empty());
    assert_eq!(block.ended_plans()[0].ending, PlanEnding::WaitedOut);
    assert_eq!(
        signer.ended(),
        vec![PSlot::from_raw(0xA1)],
        "deactivated at once"
    );
    assert_eq!(
        block.outcomes().last().map(|o| o.outcome),
        Some(OutcomeKind::WaitedOut)
    );
    assert!(broadcast.sent().is_empty(), "nothing was sent");
}

/// A withdrawn plan: its reservation is released, one drain to the
/// principal is sent, and once the persona holds nothing its slot is handed
/// to the scan task to retire; the record goes once the retirement is
/// durable.
#[tokio::test]
async fn a_withdrawn_plan_is_drained_once_and_its_persona_retired() {
    let (mut driver, store, _broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 37)], vec![]);
    {
        let mut guard = store.block.lock().expect("mem store");
        let block = guard.as_mut().expect("seeded");
        assert!(matches!(
            block.withdraw_plan(&persona(0xA1), shekyl_types::BlockHeight::from_raw(1_100)),
            shekyl_engine_state::Withdrawal::Withdrawn(_)
        ));
        assert!(
            block.reserved_gindexes().is_empty(),
            "the reservation is released"
        );
    }
    let funding = one_output();
    let out = tick_funded(&mut driver, 1_200, &funding, &BTreeSet::new()).await;
    assert_eq!(
        signer.drains(),
        vec![(PSlot::from_raw(0xA1), persona(0xA1))]
    );
    assert_eq!(
        signer.ended(),
        vec![PSlot::from_raw(0xA1)],
        "deactivated from the ended row"
    );
    assert!(out.retire.is_empty(), "still funded");
    assert!(
        signer.signed().is_empty(),
        "a withdrawn plan is never signed"
    );

    // The drain confirmed: the persona holds nothing, so it is retired.
    let out = tick_funded(&mut driver, 1_300, &BTreeMap::new(), &BTreeSet::new()).await;
    assert_eq!(
        signer.ended(),
        vec![PSlot::from_raw(0xA1), PSlot::from_raw(0xA1)],
        "an ended plan is deactivated again on the next tick"
    );
    assert_eq!(signer.drains().len(), 1, "one drain");
    assert_eq!(out.retire.len(), 1);
    assert_eq!(out.retire[0].persona(), persona(0xA1));

    let retired = BTreeSet::from([persona(0xA1)]);
    tick_funded(&mut driver, 1_301, &BTreeMap::new(), &retired).await;
    assert!(block_of(&store).ended_plans().is_empty());
    assert_eq!(
        signer.retired(),
        vec![PSlot::from_raw(0xA1)],
        "its slot leaves the live staking record"
    );
}

/// A sent post that never lands has its coin back with the principal: at the
/// end date the post ends, and the same tick sends the drain of its funding
/// with nobody asking. Once the drain confirms the persona is retired. Run
/// for a post every daemon took and none mined, and for one a daemon refused.
/// Red edit: release the post without its ended plan.
#[tokio::test]
async fn a_sent_post_that_never_lands_is_drained_once_and_its_persona_retired() {
    use shekyl_engine_state::pending_post_block::TerminalCause;
    for (verdict, outcome) in [
        (ambiguous(), OutcomeKind::Expired),
        (
            Err(BroadcastSubmitError::Submit(
                SubmitterError::RejectedTerminal {
                    kind: crate::engine::error::TerminalErrorKind::DoubleSpend,
                },
            )),
            OutcomeKind::Rejected(TerminalCause::DoubleSpend),
        ),
    ] {
        let (mut driver, store, broadcast, signer) =
            driver_with_plans(vec![a_plan(0xA1, 1, 0)], vec![verdict]);
        let funding = one_output();
        tick_funded(&mut driver, 1_721, &funding, &BTreeSet::new()).await;
        assert_eq!(broadcast.sent().len(), 1, "signed and sent at its due");
        let end = shekyl_engine_state::pending_post_block::end_date(
            block_of(&store).posts()[0].reference_height,
            REFERENCE_MAX_AGE,
        )
        .to_raw();

        // `tick_funded` scans through one below the tip it is given.
        tick_funded(&mut driver, end, &funding, &BTreeSet::new()).await;
        assert_eq!(block_of(&store).posts().len(), 1, "it can still land");
        assert!(signer.drains().is_empty(), "so nothing is returned yet");

        let out = tick_funded(&mut driver, end + 1, &funding, &BTreeSet::new()).await;
        let block = block_of(&store);
        assert!(block.posts().is_empty());
        assert_eq!(block.outcomes()[0].outcome, outcome);
        assert!(block.outcomes()[0].sent);
        assert_eq!(block.ended_plans()[0].ending, PlanEnding::NeverLanded);
        assert_eq!(
            signer.drains(),
            vec![(PSlot::from_raw(0xA1), persona(0xA1))],
            "its coin goes back in the tick that ended it"
        );
        assert_eq!(signer.ended(), vec![PSlot::from_raw(0xA1)]);
        assert!(out.retire.is_empty(), "still funded");

        // The drain confirmed.
        let out = tick_funded(&mut driver, end + 100, &BTreeMap::new(), &BTreeSet::new()).await;
        assert_eq!(signer.drains().len(), 1, "one drain");
        assert_eq!(out.retire.len(), 1);
        let retired = BTreeSet::from([persona(0xA1)]);
        tick_funded(&mut driver, end + 101, &BTreeMap::new(), &retired).await;
        assert!(block_of(&store).ended_plans().is_empty());
        assert_eq!(signer.retired(), vec![PSlot::from_raw(0xA1)]);
    }
}

/// A coin somebody else sent to a withdrawn plan's persona, before its
/// funding arrived and left there for good: the drain is owed only for the
/// plan's own funding, and once that is spent the persona is retired
/// (`MARKET_STAKE_ENTRY.md` SL-D13, condition 3). Red edit: judge the slot
/// drained by any output on it.
#[tokio::test]
async fn a_strangers_coin_neither_drains_nor_holds_an_ended_persona() {
    let (mut driver, store, _broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 1_000)], vec![]);
    let stranger = (
        shekyl_types::GlobalOutputIndex::from_raw(40),
        FundingPlace {
            tx_hash: shekyl_types::TxHash::from_bytes([0x57; 32]),
            ..place(0xA1, 900)
        },
    );
    {
        let mut guard = store.block.lock().expect("mem store");
        assert!(matches!(
            guard
                .as_mut()
                .expect("seeded")
                .withdraw_plan(&persona(0xA1), shekyl_types::BlockHeight::from_raw(1_100)),
            shekyl_engine_state::Withdrawal::Withdrawn(_)
        ));
    }
    let mut funding = one_output();
    funding.extend([stranger]);
    let out = tick_funded(&mut driver, 1_200, &funding, &BTreeSet::new()).await;
    assert_eq!(signer.drains().len(), 1, "its own funding is owed back");
    assert!(out.retire.is_empty());

    let left = BTreeMap::from([stranger]);
    let out = tick_funded(&mut driver, 1_300, &left, &BTreeSet::new()).await;
    assert_eq!(signer.drains().len(), 1, "nothing more is owed");
    assert_eq!(out.retire.len(), 1, "the stranger's coin holds nothing");
}

/// A crash between the ending's save and the drain's send: the next open's
/// driver reads the ended plan and sends the drain.
#[tokio::test]
async fn a_crash_after_the_ending_sends_the_drain_on_the_next_open() {
    let (_first, store, _broadcast, _signer) = driver_with_plans(vec![a_plan(0xA1, 1, 0)], vec![]);
    {
        let mut guard = store.block.lock().expect("mem store");
        let block = guard.as_mut().expect("seeded");
        assert!(block
            .end_plan(
                &persona(0xA1),
                UnsentEnding::WaitedOut,
                shekyl_types::BlockHeight::from_raw(2_400),
            )
            .is_some());
    }
    // Reopen: a fresh driver over the same seal.
    let signer = std::sync::Arc::new(ScriptedSigner::over(store.clone()));
    let mut reopened = DispatchDriver::new(
        store.clone(),
        std::sync::Arc::new(ScriptedBroadcast::scripted(vec![])),
        signer.clone(),
        test_config(),
        test_lock(),
    );
    tick_funded(&mut reopened, 2_401, &one_output(), &BTreeSet::new()).await;
    assert_eq!(
        signer.drains(),
        vec![(PSlot::from_raw(0xA1), persona(0xA1))]
    );
}

/// A plan whose reserved funding left the live set was spent by another
/// transaction: it ends at once, unsigned.
#[tokio::test]
async fn a_plan_whose_funding_was_spent_elsewhere_ends_at_once() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 0)], vec![]);
    let other = BTreeMap::from([(
        shekyl_types::GlobalOutputIndex::from_raw(9),
        place(0xA1, 1_000),
    )]);
    tick_funded(&mut driver, 5_000, &other, &BTreeSet::new()).await;
    let block = block_of(&store);
    assert!(block.plans().is_empty());
    assert_eq!(block.ended_plans()[0].ending, PlanEnding::SpentElsewhere);
    assert_eq!(
        signer.ended(),
        vec![PSlot::from_raw(0xA1)],
        "deactivated at once"
    );
    assert!(signer.signed().is_empty() && broadcast.sent().is_empty());
}

/// One transaction per tick: an owed drain waits for a tick that sends no
/// post, so two personas never leave together.
#[tokio::test]
async fn an_owed_drain_never_leaves_in_the_same_tick_as_a_post() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 0), a_plan(0xB2, 2, 0)], vec![]);
    let mut funding = one_output();
    funding.insert(
        shekyl_types::GlobalOutputIndex::from_raw(2),
        place(0xB2, 1_000),
    );
    {
        let mut guard = store.block.lock().expect("mem store");
        assert!(matches!(
            guard
                .as_mut()
                .expect("seeded")
                .withdraw_plan(&persona(0xB2), shekyl_types::BlockHeight::from_raw(1_100)),
            shekyl_engine_state::Withdrawal::Withdrawn(_)
        ));
    }
    tick_funded(&mut driver, 1_721, &funding, &BTreeSet::new()).await;
    assert_eq!(broadcast.sent().len(), 1, "the due post went");
    assert!(signer.drains().is_empty(), "the drain waited");
    tick_funded(&mut driver, 1_722, &funding, &BTreeSet::new()).await;
    assert_eq!(
        signer.drains().len(),
        1,
        "the drain went on a tick with no post"
    );
}

/// BD-Q3 Rule 1: a post signed but never sent (its send did not happen
/// before the wallet closed) is signed again at the canonical reference
/// before its first send, never sent at an older age.
#[tokio::test]
async fn a_post_never_sent_is_re_signed_before_its_first_send() {
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(0xA1, 1_000, 0, &[1])], vec![]);
    // Ten blocks after it was signed (below REBUILD_AT).
    tick(&mut driver, 1_010).await;
    assert_eq!(broadcast.sent().len(), 1);
    let block = block_of(&store);
    assert_eq!(block.posts()[0].reference_height.to_raw(), 1_009 - 6);
}

/// A reorg that takes the chain below a never-sent post's due signs and
/// sends nothing until the chain is back at the due (BD-Q2): the delay the
/// plan drew is never cut short. Below the due the post's reference is not
/// the canonical one, so without the gate the tick would re-sign it at the
/// lower tip and send it there. Red edit: drop `is_due` from
/// `resign_candidate`, and the tick below the due re-signs and sends.
#[tokio::test]
async fn a_reorg_below_the_due_signs_and_sends_nothing_until_the_due() {
    // Signed at its due, 1 000, at that count's canonical reference.
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(0xA1, 1_000, 0, &[1])], vec![]);
    let signed_at = block_of(&store).posts()[0].reference_height;

    for below in [995, 999] {
        tick(&mut driver, below).await;
        assert!(broadcast.sent().is_empty(), "nothing sent at {below}");
        assert_eq!(
            block_of(&store).posts()[0].reference_height,
            signed_at,
            "nothing re-signed at {below}"
        );
    }

    tick(&mut driver, 1_000).await;
    assert_eq!(broadcast.sent().len(), 1, "sent at its due");
    assert_eq!(
        block_of(&store).posts()[0].reference_height,
        signed_at,
        "with the reference it was signed at"
    );
}

/// Absence from a scan that has not covered the funding's block is not a
/// spend: after a rescan the live set is empty until the scan reaches it, and
/// a plan must neither end nor its persona retire on that.
#[tokio::test]
async fn absence_before_the_scan_covers_the_funding_is_not_a_spend() {
    let (mut driver, store, _broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 0)], vec![]);
    let live = BTreeSet::new();
    let funding = BTreeMap::new();
    let retired = BTreeSet::new();
    let out = driver
        .on_tick(
            ChainCount::from_raw(5_000),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    400,
                    &live,
                    &BTreeSet::new(),
                ),
                funding: &funding,
                retired: &retired,
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");
    assert_eq!(block_of(&store).plans().len(), 1, "the plan stands");
    assert!(out.retire.is_empty() && signer.ended().is_empty());
}

// -- SV-Q2: the funding send's windows (SINGLE_STAKE_ENTRY.md) ---------------

/// A plan sealed before its funding send's answer: nothing reserved yet,
/// waiting on the send `a_plan`'s fixture names for `persona_byte`.
fn a_plan_awaiting_its_send(persona_byte: u8, draw: u64) -> shekyl_engine_state::PendingBondPlan {
    shekyl_engine_state::PendingBondPlan {
        funding_gindexes: Vec::new(),
        ..a_plan(persona_byte, 0, draw)
    }
}

fn send_of(persona_byte: u8) -> shekyl_types::TxHash {
    a_plan(persona_byte, 0, 0).funding_tx
}

/// W3: while the send may still land and the scan has not found it, the
/// plan waits. It is not signed, not ended, and nothing is drained or
/// retired, however late the tip. Red edit: end a plan whose send is
/// `Pending` in `resolve_funding`.
#[tokio::test]
async fn a_plan_waits_while_its_funding_send_may_land() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan_awaiting_its_send(0xA1, 10)], vec![]);
    for tip in [1_200, 5_000, 50_000] {
        let out = tick_funded(&mut driver, tip, &BTreeMap::new(), &BTreeSet::new()).await;
        assert!(out.retire.is_empty(), "tip {tip}: nothing to retire");
    }
    let block = block_of(&store);
    assert_eq!(block.plans().len(), 1, "the plan stands");
    assert!(block.ended_plans().is_empty());
    assert!(signer.signed().is_empty() && broadcast.sent().is_empty());
    assert!(signer.drains().is_empty() && signer.ended().is_empty());
}

/// The new ending: a send that can no longer land ends the plan
/// `Unfunded`. Nothing reached the persona, so nothing is drained, the
/// persona stops being active, and its slot is handed to the scan task to
/// retire. Red edit: drop the `FundingFate::Unfunded` test from
/// `resolve_funding`'s endings.
#[tokio::test]
async fn a_funding_send_that_cannot_land_ends_the_plan_with_nothing_to_drain() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan_awaiting_its_send(0xA1, 10)], vec![]);
    signer.set_fate(send_of(0xA1), shekyl_engine_state::FundingFate::Unfunded);
    let out = tick_funded(&mut driver, 2_000, &BTreeMap::new(), &BTreeSet::new()).await;
    let block = block_of(&store);
    assert!(block.plans().is_empty());
    assert_eq!(block.ended_plans()[0].ending, PlanEnding::Unfunded);
    assert_eq!(block.ended_plans()[0].awaiting_funding, None);
    assert_eq!(
        block.outcomes().last().map(|o| o.outcome),
        Some(OutcomeKind::Unfunded)
    );
    assert!(signer.drains().is_empty(), "nothing to drain");
    assert_eq!(signer.ended(), vec![PSlot::from_raw(0xA1)]);
    assert_eq!(out.retire.len(), 1, "its slot retires");
    assert_eq!(out.retire[0].persona(), persona(0xA1));
    assert!(signer.signed().is_empty() && broadcast.sent().is_empty());
}

/// W2: a send saved before the daemon's answer is offered again, from its
/// saved bytes, once in each session that finds it still awaited; never
/// on every tick. Red edit: drop the `resent_this_session` check.
#[tokio::test]
async fn a_saved_funding_send_is_offered_again_once_a_session() {
    let (mut driver, store, _broadcast, signer) =
        driver_with_plans(vec![a_plan_awaiting_its_send(0xA1, 10)], vec![]);
    for tip in [1_200, 1_201, 1_202] {
        tick_funded(&mut driver, tip, &BTreeMap::new(), &BTreeSet::new()).await;
    }
    assert_eq!(signer.resent(), vec![send_of(0xA1)], "once this session");

    let mut reopened = DispatchDriver::new(
        store.clone(),
        std::sync::Arc::new(ScriptedBroadcast::scripted(vec![])),
        signer.clone(),
        test_config(),
        test_lock(),
    );
    tick_funded(&mut reopened, 1_300, &BTreeMap::new(), &BTreeSet::new()).await;
    tick_funded(&mut reopened, 1_301, &BTreeMap::new(), &BTreeSet::new()).await;
    assert_eq!(
        signer.resent(),
        vec![send_of(0xA1), send_of(0xA1)],
        "once more in the next session"
    );
}

/// A send the scan has found is not offered again: the plan reserved its
/// output and awaits nothing, and its due runs from that output (BD-Q2).
/// Red edits: skip the reservation in `resolve_funding`; resend every
/// awaited send whatever its fate.
#[tokio::test]
async fn a_plan_takes_up_the_funding_the_scan_finds_and_runs_its_due_from_it() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan_awaiting_its_send(0xA1, 10)], vec![]);
    signer.set_fate(
        send_of(0xA1),
        shekyl_engine_state::FundingFate::Landed {
            height: shekyl_types::BlockHeight::from_raw(1_000),
        },
    );
    let funding = one_output();
    let due = 1_721 + 10;
    tick_funded(&mut driver, due - 1, &funding, &BTreeSet::new()).await;
    assert_eq!(
        block_of(&store).plans()[0].funding_gindexes,
        vec![shekyl_types::GlobalOutputIndex::from_raw(1)]
    );
    assert!(
        signer.resent().is_empty(),
        "a found send is not offered again"
    );
    assert!(signer.signed().is_empty(), "not before its due");
    tick_funded(&mut driver, due, &funding, &BTreeSet::new()).await;
    assert_eq!(signer.signed(), vec![persona(0xA1)]);
    assert_eq!(broadcast.sent().len(), 1);
}

/// A plan that comes due while another persona serves waits for that one's
/// stop, then takes the gap drawn at the first tick that sees it stopped,
/// and is signed at the gap's end, not at the stop (SV-Q7).
///
/// **Scripted, not live:** the signer's answers are scripted
/// (`ScriptedSigner`); the actor's refusal while another serves, and the
/// draw once it has stopped, are `bond_due.rs` and the stake engine's.
#[tokio::test]
async fn a_plan_due_while_another_serves_signs_after_the_gap_from_its_stop() {
    let (mut driver, store, broadcast, signer) =
        driver_with_plans(vec![a_plan(0xA1, 1, 37)], vec![]);
    let funding = one_output();
    let due = 1_721 + 37;
    signer.script.lock().expect("script").extend([
        PlanAttempt::Wait(PlanWait::PredecessorServing),
        PlanAttempt::StopGap(BlockCount::from_raw(100)),
    ]);

    tick_funded(&mut driver, due, &funding, &BTreeSet::new()).await;
    let plan = block_of(&store).plans()[0].clone();
    assert_eq!(plan.wait, Some(PlanWait::PredecessorServing));
    assert_eq!(
        plan.entry_gap,
        Some(shekyl_engine_state::EntryGap::AwaitingDrop)
    );

    let stopped_seen = due + 5;
    tick_funded(&mut driver, stopped_seen, &funding, &BTreeSet::new()).await;
    let plan = block_of(&store).plans()[0].clone();
    let gap_end = stopped_seen + 100;
    assert_eq!(
        plan.entry_gap,
        Some(shekyl_engine_state::EntryGap::Until(ChainCount::from_raw(
            gap_end
        )))
    );
    assert_eq!(plan.wait, None, "it waits on its own due now");
    assert!(broadcast.sent().is_empty());

    let attempts = signer.signed().len();
    tick_funded(&mut driver, gap_end - 1, &funding, &BTreeSet::new()).await;
    assert_eq!(
        signer.signed().len(),
        attempts,
        "not attempted before the gap ends"
    );
    tick_funded(&mut driver, gap_end, &funding, &BTreeSet::new()).await;
    assert_eq!(signer.signed().len(), attempts + 1);
    assert_eq!(
        broadcast.sent().len(),
        1,
        "signed and sent at the gap's end"
    );
}

/// A stopped persona found slashed to zero is handed to the scan task to
/// retire once the scan has covered the block the finding was saved at and
/// its slot holds none of its own coins; the record goes once the retired set
/// shows it (`MARKET_STAKE_ENTRY.md` SL-D13, "A fully slashed persona exits
/// with no release"). Red edit: drop the `noted_at` comparison from
/// `drained_slashed_exits`, and a scan that has not reached the persona's
/// coins retires it before its drain.
#[tokio::test]
async fn a_slashed_exit_is_retired_once_its_coins_are_drained() {
    let (mut driver, store, _broadcast, _signer) = driver_with_plans(vec![], vec![]);
    let slot = PSlot::from_raw(0xA1);
    {
        let mut guard = store.block.lock().expect("mem store");
        let block = guard.as_mut().expect("a seeded block");
        assert!(block.note_slashed_exit(shekyl_engine_state::SlashedExit {
            p_slot: slot,
            persona: persona(0xA1),
            noted_at: shekyl_types::BlockHeight::from_raw(1_500),
        }));
    }
    let none = BTreeSet::new();
    let holding: BTreeSet<PSlot> = [slot].into();
    let out = tick_scanned(&mut driver, 1_499, &none, &BTreeSet::new()).await;
    assert!(
        out.retire_slashed.is_empty(),
        "the scan is short of the finding"
    );
    let out = tick_scanned(&mut driver, 1_500, &holding, &BTreeSet::new()).await;
    assert!(
        out.retire_slashed.is_empty(),
        "its two coins are still there"
    );
    let out = tick_scanned(&mut driver, 1_500, &none, &BTreeSet::new()).await;
    assert_eq!(out.retire_slashed.len(), 1);
    assert_eq!(out.retire_slashed[0].persona(), persona(0xA1));
    assert_eq!(
        block_of(&store).slashed_exits().len(),
        1,
        "kept until retired"
    );

    let _ = tick_scanned(&mut driver, 1_500, &none, &[persona(0xA1)].into()).await;
    assert!(block_of(&store).slashed_exits().is_empty());
}

/// A tick with nothing funded, the scan covered through `scanned`, `coins`
/// the slots holding their persona's own coins, and `retired` retired.
async fn tick_scanned(
    driver: &mut TestDriver,
    scanned: u64,
    coins: &BTreeSet<PSlot>,
    retired: &BTreeSet<PCanonicalId>,
) -> TickOutcome {
    driver
        .on_tick(
            ChainCount::from_raw(2_000),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    scanned,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired,
                own_coin_slots: coins,
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick")
}
