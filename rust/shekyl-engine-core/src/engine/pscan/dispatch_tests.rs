// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Tests for the block-timed dispatch driver ([`super::dispatch`]).
//!
//! Extracted to a sibling rather than left inline: `dispatch.rs` reached its
//! `engine_decomposition_ratchet` ceiling when the reservation-settlement suite
//! landed, and the ratchet's remedy for a test-heavy file is the one the rest of
//! this crate already uses (`pscan/accrual_tests.rs`, `pscan/task_tests.rs`) —
//! move the suite out and EXCLUDE it, rather than raise a production ceiling to
//! make room for tests.

//! Driver gates from `ARCHIVAL_BOND_WI3_DISPATCH.md` §5: due-check
//! boundaries (gate 1), one-per-tick + deterministic ordering (gate 2),
//! seal-before-send (gate 3), byte-identical resubmit (gate 4),
//! confirmation retire + reservation release in one seal / state-agnostic
//! confirmation (gate 5), a terminal verdict held to the end date (gate 6,
//! BD-Q3 Rule 2), the
//! alarm-horizon resubmit bound (§3.4), and gate 5b — reservation
//! settlement for the claim/drain kinds.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;

use shekyl_types::{BlockCount, ChainCount, PSlot, TxHash};

use super::*;
use crate::engine::bond_plan::{canonical_reference, PlanAttempt};
use crate::engine::transaction_submitter::{
    BroadcastKind, BroadcastSubmitError, SubmitSuccess, SubmitterError,
};
use shekyl_engine_state::pending_post_block::{OutcomeKind, PlanEnding, PlanWait, TerminalCause};
use shekyl_engine_state::{PendingBondPost, PendingPostBlock};

/// One scripted submit verdict (the `SealedBroadcast` return shape).
type Verdict = Result<SubmitSuccess, BroadcastSubmitError>;
/// The driver under test: in-memory seal store + scripted broadcast +
/// scripted signer.
type TestDriver = DispatchDriver<
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
    std::sync::Arc<ScriptedSigner>,
>;

// -- test doubles --------------------------------------------------------

/// In-memory [`PendingSealStore`] with a save kill-switch (for the
/// seal-failure half of gate 3) and scripted saves: each save takes the
/// next answer (a durability, or a failure that writes nothing), and an
/// empty script is confirmed.
#[derive(Default)]
struct MemStore {
    block: Mutex<Option<PendingPostBlock>>,
    fail_saves: AtomicBool,
    saves: Mutex<u64>,
    script: Mutex<VecDeque<Result<shekyl_engine_file::Durability, InjectedSealFailure>>>,
}

#[derive(Debug, thiserror::Error)]
#[error("injected seal failure")]
struct InjectedSealFailure;

impl PendingSealStore for std::sync::Arc<MemStore> {
    type Error = InjectedSealFailure;

    async fn load(&self) -> Result<Option<PendingPostBlock>, Self::Error> {
        Ok(self.block.lock().expect("mem store").clone())
    }

    async fn save(
        &self,
        block: &PendingPostBlock,
    ) -> Result<shekyl_engine_file::Durability, Self::Error> {
        if self.fail_saves.load(Ordering::Relaxed) {
            return Err(InjectedSealFailure);
        }
        let answer = self
            .script
            .lock()
            .expect("mem store")
            .pop_front()
            .unwrap_or(Ok(shekyl_engine_file::Durability::Confirmed))?;
        *self.saves.lock().expect("mem store") += 1;
        *self.block.lock().expect("mem store") = Some(block.clone());
        // The memory store is the store. The assignment is the write.
        Ok(answer)
    }

    // The injected failure stands for a store fault, not a save cause.
    fn save_cause(
        error: Self::Error,
    ) -> Result<crate::engine::error::PersistenceError, Self::Error> {
        Err(error)
    }
}

/// Scripted [`SealedBroadcast`]: pops the next verdict per call and records
/// every `(persona, bytes)` it was handed.
#[derive(Default)]
struct ScriptedBroadcast {
    script: Mutex<VecDeque<Verdict>>,
    sent: Mutex<Vec<(PCanonicalId, Vec<u8>)>>,
}

impl ScriptedBroadcast {
    fn scripted(outcomes: Vec<Verdict>) -> Self {
        Self {
            script: Mutex::new(outcomes.into()),
            sent: Mutex::new(Vec::new()),
        }
    }

    fn sent(&self) -> Vec<(PCanonicalId, Vec<u8>)> {
        self.sent.lock().expect("sent").clone()
    }
}

impl SealedBroadcast for std::sync::Arc<ScriptedBroadcast> {
    async fn submit_bound(
        &self,
        handoff: crate::engine::transaction_submitter::BoundForSend,
    ) -> Result<SubmitSuccess, BroadcastSubmitError> {
        self.sent
            .lock()
            .expect("sent")
            .push((*handoff.persona(), handoff.bytes().to_vec()));
        self.script
            .lock()
            .expect("script")
            .pop_front()
            .unwrap_or(Ok(SubmitSuccess::Broadcast {
                hash: TxHash::from_bytes([0u8; 32]),
                kind: BroadcastKind::Accepted,
            }))
    }
}

/// Scripted [`BondPlanSigner`]: each `sign_at_due` takes the next scripted
/// attempt (an empty script signs). Signing replaces the plan (or re-signs
/// the post never sent) in the in-memory store at the canonical reference for
/// the tick's tip, through the same checked block methods the engine seals
/// with, so the driver sees what production's engine would leave behind.
#[derive(Default)]
struct ScriptedSigner {
    store: std::sync::Arc<MemStore>,
    script: Mutex<VecDeque<PlanAttempt>>,
    signed: Mutex<Vec<PCanonicalId>>,
    drains: Mutex<Vec<(PSlot, PCanonicalId)>>,
    ended: Mutex<Vec<PSlot>>,
    serving: Mutex<Vec<PSlot>>,
    retired: Mutex<Vec<PSlot>>,
    /// What the journal says about each funding send; a send not named is
    /// still pending.
    fates: Mutex<BTreeMap<TxHash, shekyl_engine_state::FundingFate>>,
    /// Funding sends offered to the daemon again, in order.
    resent: Mutex<Vec<TxHash>>,
    /// Every attempt answers this, as production's signer answers for a
    /// post it cannot fund (the gf7 sealing run's synthetic posts).
    cannot_sign: Option<PlanAttempt>,
    /// Personas whose onion is not confirmed; every other onion is.
    dark: Mutex<BTreeSet<PSlot>>,
    /// A persona whose onion goes dark once it has been asked this many
    /// times: the confirmation lost between the selection and the send.
    dark_after: Mutex<Option<(PSlot, u32)>>,
}

impl ScriptedSigner {
    fn over(store: std::sync::Arc<MemStore>) -> Self {
        Self {
            store,
            ..Self::default()
        }
    }

    fn signed(&self) -> Vec<PCanonicalId> {
        self.signed.lock().expect("signed").clone()
    }

    fn drains(&self) -> Vec<(PSlot, PCanonicalId)> {
        self.drains.lock().expect("drains").clone()
    }

    fn ended(&self) -> Vec<PSlot> {
        self.ended.lock().expect("ended").clone()
    }

    fn retired(&self) -> Vec<PSlot> {
        self.retired.lock().expect("retired").clone()
    }

    fn serving(&self) -> Vec<PSlot> {
        self.serving.lock().expect("serving").clone()
    }

    fn set_fate(&self, tx: TxHash, fate: shekyl_engine_state::FundingFate) {
        self.fates.lock().expect("fates").insert(tx, fate);
    }

    fn resent(&self) -> Vec<TxHash> {
        self.resent.lock().expect("resent").clone()
    }

    fn set_onion(&self, p_slot: PSlot, up: bool) {
        let mut dark = self.dark.lock().expect("dark");
        if up {
            dark.remove(&p_slot);
        } else {
            dark.insert(p_slot);
        }
    }
}

impl BondPlanSigner for std::sync::Arc<ScriptedSigner> {
    async fn sign_at_due(&self, persona: PCanonicalId, tip: ChainCount) -> PlanAttempt {
        self.signed.lock().expect("signed").push(persona);
        if let Some(refused) = self.cannot_sign {
            return refused;
        }
        if let Some(scripted) = self.script.lock().expect("script").pop_front() {
            if scripted != PlanAttempt::Signed {
                return scripted;
            }
        }
        let reference = canonical_reference(tip).expect("a tip past the first reference");
        let mut guard = self.store.block.lock().expect("mem store");
        let block = guard.as_mut().expect("a seeded block");
        let generation = block.generation();
        // Copy the row out first: the stage borrow cannot overlap the seal.
        // A sent post is Rule 1 and builds nothing.
        enum Row {
            Plan {
                p_slot: PSlot,
                funding: Vec<shekyl_types::GlobalOutputIndex>,
            },
            Unsent(PendingBondPost),
        }
        let row = match block.stake_stage(&persona) {
            Some(shekyl_engine_state::StakeStage::Plan(plan)) => Some(Row::Plan {
                p_slot: plan.p_slot,
                funding: plan.funding_gindexes.clone(),
            }),
            Some(shekyl_engine_state::StakeStage::Unsent(post)) => Some(Row::Unsent(post.clone())),
            Some(
                shekyl_engine_state::StakeStage::Unfunded(_)
                | shekyl_engine_state::StakeStage::Sent(_)
                | shekyl_engine_state::StakeStage::Ended(_),
            )
            | None => None,
        };
        let Some(row) = row else {
            return PlanAttempt::Raced;
        };
        let admission = match row {
            Row::Plan { p_slot, funding } => block.sign_plan(
                signed_post(p_slot, persona, funding, reference, tip),
                generation,
            ),
            Row::Unsent(held) => block.resign_post(
                PendingBondPost {
                    wait: None,
                    reference_height: reference,
                    ..held
                },
                generation,
            ),
        };
        match admission {
            shekyl_engine_state::SignAdmission::Signed => PlanAttempt::Signed,
            _ => PlanAttempt::Raced,
        }
    }

    async fn drain_ended(&self, p_slot: PSlot, persona: PCanonicalId) {
        self.drains.lock().expect("drains").push((p_slot, persona));
    }

    async fn persona_ended(&self, p_slot: PSlot) {
        self.ended.lock().expect("ended").push(p_slot);
    }

    async fn persona_serving(&self, p_slot: PSlot) {
        self.serving.lock().expect("serving").push(p_slot);
    }

    fn onion_confirmed(&self, p_slot: PSlot) -> bool {
        if let Some((slot, asks)) = self.dark_after.lock().expect("dark_after").as_mut() {
            if *slot == p_slot {
                if *asks == 0 {
                    return false;
                }
                *asks -= 1;
            }
        }
        !self.dark.lock().expect("dark").contains(&p_slot)
    }

    async fn slot_retired(&self, p_slot: PSlot) {
        self.retired.lock().expect("retired").push(p_slot);
    }

    async fn funding_fates(
        &self,
        txs: BTreeSet<TxHash>,
    ) -> Result<
        BTreeMap<TxHash, shekyl_engine_state::FundingFate>,
        crate::engine::ledger_owner::LedgerStopped,
    > {
        let fates = self.fates.lock().expect("fates");
        Ok(txs
            .into_iter()
            .map(|tx| {
                let fate = fates
                    .get(&tx)
                    .copied()
                    .unwrap_or(shekyl_engine_state::FundingFate::Pending);
                (tx, fate)
            })
            .collect())
    }

    async fn resend_funding(&self, tx: TxHash) {
        self.resent.lock().expect("resent").push(tx);
    }
}

fn persona(byte: u8) -> PCanonicalId {
    PCanonicalId::from_bytes([byte; 32])
}

fn signed_post(
    p_slot: PSlot,
    persona: PCanonicalId,
    funding_gindexes: Vec<shekyl_types::GlobalOutputIndex>,
    reference_height: BlockHeight,
    due: ChainCount,
) -> PendingBondPost {
    let byte = persona.as_bytes()[0];
    PendingBondPost {
        wait: None,
        p_slot,
        persona,
        tx_bytes: vec![byte, 0xBE, 0xEF],
        posture: shekyl_engine_state::PlannedPosture::SupportCompleteTree,
        due,
        funded_through: BlockHeight::from_raw(1_000),
        funding_gindexes,
        state: PendingPostState::Pending,
        reference_height,
        terminal: None,
    }
}

/// A post signed at its due count `anchor + offset`: its reference is the
/// canonical one for that count, so it is first sent at a tick of exactly
/// that count (a later tick re-signs it first, BD-Q3 Rule 1).
fn post(persona_byte: u8, anchor: u64, offset: u64, gindexes: &[u64]) -> PendingBondPost {
    let due = ChainCount::from_raw(anchor + offset);
    signed_post(
        PSlot::from_raw(u32::from(persona_byte)),
        persona(persona_byte),
        gindexes
            .iter()
            .copied()
            .map(shekyl_types::GlobalOutputIndex::from_raw)
            .collect(),
        canonical_reference(due).expect("a due past the first reference"),
        due,
    )
}

fn test_config() -> DispatchConfig {
    DispatchConfig {
        alarm_horizon_blocks: BlockCount::from_raw(100),
        // No dispersal sleep in tests: the draw's decorrelation is a
        // WI-4-graded behavior, not a unit-testable invariant.
        dispersal_bound: Duration::ZERO,
        reorg_depth: BlockCount::from_raw(720),
    }
}

/// A fresh per-test pending-post gate (in production the `Engine` owns one
/// per wallet and shares it with the WI-2 assemble path), whose seal the
/// open's one save covered: the seeded records are sendable, as they are
/// in production once that save confirms.
fn test_lock() -> Arc<crate::engine::pending_post_gate::PendingPostGate> {
    crate::engine::pending_post_gate::PendingPostGate::covered_for_test()
}

fn driver_with_posts(
    posts: Vec<PendingBondPost>,
    outcomes: Vec<Verdict>,
) -> (
    TestDriver,
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
) {
    driver_signing(posts, outcomes, None)
}

/// [`driver_with_posts`], with a signer whose every attempt answers
/// `cannot_sign` when it is `Some`.
fn driver_signing(
    posts: Vec<PendingBondPost>,
    outcomes: Vec<Verdict>,
    cannot_sign: Option<PlanAttempt>,
) -> (
    TestDriver,
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
) {
    let (driver, store, broadcast, _) = driver_and_signer(posts, outcomes, cannot_sign);
    (driver, store, broadcast)
}

/// [`driver_signing`], also returning the signer, so a test can change what
/// it answers between ticks.
fn driver_and_signer(
    posts: Vec<PendingBondPost>,
    outcomes: Vec<Verdict>,
    cannot_sign: Option<PlanAttempt>,
) -> (
    TestDriver,
    std::sync::Arc<MemStore>,
    std::sync::Arc<ScriptedBroadcast>,
    std::sync::Arc<ScriptedSigner>,
) {
    let store = std::sync::Arc::new(MemStore::default());
    // Seeded through the shared admission, like production — a fixture that
    // could insert past it would be able to stage states production cannot.
    let mut block = PendingPostBlock::empty();
    for post in posts {
        let g = block.generation();
        assert_eq!(
            block.seal_post(post, g),
            shekyl_engine_state::pending_post_block::SealAdmission::Admit,
            "fixture posts must be admissible"
        );
    }
    *store.block.lock().expect("mem store") = Some(block);
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(outcomes));
    let signer = std::sync::Arc::new(ScriptedSigner {
        cannot_sign,
        ..ScriptedSigner::over(store.clone())
    });
    let driver = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        signer.clone(),
        test_config(),
        test_lock(),
    );
    (driver, store, broadcast, signer)
}

fn sealed_state(store: &MemStore, persona: &PCanonicalId) -> Option<PendingPostState> {
    store
        .block
        .lock()
        .expect("mem store")
        .as_ref()
        .and_then(|b| b.posts().iter().find(|p| &p.persona == persona))
        .map(|p| p.state)
}

// The helpers return the script's slot type on purpose (a `Verdict`, not a
// bare success): the scripted queue mixes Ok and Err entries.
#[allow(clippy::unnecessary_wraps)]
fn accepted() -> Verdict {
    Ok(SubmitSuccess::Broadcast {
        hash: TxHash::from_bytes([1u8; 32]),
        kind: BroadcastKind::Accepted,
    })
}

#[allow(clippy::unnecessary_wraps)]
fn queued() -> Verdict {
    Ok(SubmitSuccess::Queued {
        hash: TxHash::from_bytes([1u8; 32]),
    })
}

fn ambiguous() -> Verdict {
    Err(BroadcastSubmitError::Submit(SubmitterError::Ambiguous {
        kind: crate::engine::error::AmbiguousErrorKind::DaemonTimeout,
    }))
}

async fn tick(driver: &mut TestDriver, tip: u64) {
    // Nothing spent: every reserved output is still live, as it is in
    // production until a record's own transaction spends it.
    let live = driver
        .store()
        .read(PendingPostBlock::reserved_gindexes)
        .await
        .expect("read the seal");
    driver
        .on_tick(
            ChainCount::from_raw(tip),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &live,
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");
}

/// A tick with scan evidence: the confirmed personas, the live funding, and
/// the highest height the sealed scan has covered.
async fn tick_with(
    driver: &mut TestDriver,
    tip: u64,
    confirmed: &[u8],
    live: &[u64],
    scanned_through: u64,
) {
    let confirmed: BTreeSet<PCanonicalId> = confirmed.iter().map(|b| persona(*b)).collect();
    let live: BTreeSet<shekyl_types::GlobalOutputIndex> = live
        .iter()
        .copied()
        .map(shekyl_types::GlobalOutputIndex::from_raw)
        .collect();
    driver
        .on_tick(
            ChainCount::from_raw(tip),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    scanned_through,
                    &live,
                    &confirmed,
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");
}

fn sealed_block(store: &MemStore) -> PendingPostBlock {
    store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed")
}

// -- gate 3: seal-before-send ---------------------------------------------

/// The sealed state already says `Dispatched` when the send fails: a
/// crash/failure after the seal resumes as "maybe sent", which is the
/// recoverable direction (§3.3 step 2).
#[tokio::test]
async fn seal_precedes_send_failed_send_leaves_dispatched() {
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(1, 100, 0, &[7])], vec![ambiguous()]);

    tick(&mut driver, 100).await;

    assert_eq!(broadcast.sent().len(), 1, "the send was attempted");
    match sealed_state(&store, &persona(1)) {
        Some(PendingPostState::Dispatched { at, attempts }) => {
            assert_eq!(at.to_raw(), 100, "`at` records the due-check tip");
            assert_eq!(attempts, 1);
        }
        other => panic!("sealed state must be Dispatched after a failed send, got {other:?}"),
    }
}

/// The reverse half: when the SEAL fails, **no send happens** (§4 row 2 —
/// "error logged; no send happens; retried next tick").
#[tokio::test]
async fn failed_seal_sends_nothing() {
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(1, 100, 0, &[7])], vec![accepted()]);
    store.fail_saves.store(true, Ordering::Relaxed);

    let result = driver
        .on_tick(
            ChainCount::from_raw(100),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await;

    assert!(result.is_err(), "the seal failure surfaces as a tick error");
    assert!(
        broadcast.sent().is_empty(),
        "nothing may reach a wire when the Dispatched transition did not seal"
    );

    // Recovery: the next tick (seal healthy again) dispatches normally.
    store.fail_saves.store(false, Ordering::Relaxed);
    tick(&mut driver, 101).await;
    assert_eq!(broadcast.sent().len(), 1, "retried next tick");
}

/// SV-Q4's post gate: a post is sent only while its persona's onion is
/// confirmed reachable, the first send and each resubmit alike, and it
/// waits, still `Pending`, until then.
///
/// Red edit: drop the onion arm of `choose_send` and the first tick sends a
/// post naming an onion nobody can reach.
#[tokio::test]
async fn a_post_goes_out_only_while_its_onion_is_published() {
    let (mut driver, store, broadcast, signer) = driver_and_signer(
        vec![post(1, 100, 0, &[7])],
        vec![ambiguous(), ambiguous()],
        None,
    );
    let slot = PSlot::from_raw(1);
    signer.set_onion(slot, false);

    tick(&mut driver, 100).await;
    assert!(broadcast.sent().is_empty(), "the onion is not up");
    assert_eq!(
        sealed_state(&store, &persona(1)),
        Some(PendingPostState::Pending),
        "the post waits unsent"
    );

    signer.set_onion(slot, true);
    tick(&mut driver, 100).await;
    assert_eq!(broadcast.sent().len(), 1, "sent once the onion is up");

    signer.set_onion(slot, false);
    tick(&mut driver, 101).await;
    assert_eq!(
        broadcast.sent().len(),
        1,
        "no resubmit while the onion is down"
    );

    signer.set_onion(slot, true);
    tick(&mut driver, 102).await;
    assert_eq!(
        broadcast.sent().len(),
        2,
        "the resubmit follows the onion back"
    );
}

/// SV-Q4's gate is asked again at the send: an onion confirmed at the
/// selection and not at the send sends nothing. The post stays
/// `Dispatched`, maybe sent, and goes out from a later tick that finds it
/// confirmed.
///
/// Red edit: drop the `may_leave` check before the send in `on_tick` and
/// the first tick sends a post whose onion is no longer confirmed.
#[tokio::test]
async fn a_post_whose_onion_is_lost_before_the_send_is_not_sent() {
    let (mut driver, store, broadcast, signer) =
        driver_and_signer(vec![post(1, 100, 0, &[7])], vec![ambiguous()], None);
    let slot = PSlot::from_raw(1);
    *signer.dark_after.lock().expect("dark_after") = Some((slot, 1));

    tick(&mut driver, 100).await;
    assert!(
        broadcast.sent().is_empty(),
        "the onion was lost after the selection"
    );
    assert!(
        matches!(
            sealed_state(&store, &persona(1)),
            Some(PendingPostState::Dispatched { .. })
        ),
        "the post is marked before any send, and stays marked"
    );

    *signer.dark_after.lock().expect("dark_after") = None;
    tick(&mut driver, 101).await;
    assert_eq!(broadcast.sent().len(), 1, "sent once confirmed again");
}

// -- gate 4 (driver half): byte-identical resubmit -------------------------

/// An unknown-outcome dispatch resubmits on the next tick with exactly
/// the sealed bytes (pin P-2 extended to the retry path), bumping the
/// attempt counter; `at` stays the first-dispatch tip.
#[tokio::test]
async fn resubmit_sends_identical_bytes_and_bumps_attempts() {
    let (mut driver, store, broadcast) = driver_with_posts(
        vec![post(1, 100, 0, &[7])],
        vec![ambiguous(), ambiguous(), accepted()],
    );

    tick(&mut driver, 100).await;
    tick(&mut driver, 101).await;
    tick(&mut driver, 102).await;

    let sent = broadcast.sent();
    assert_eq!(sent.len(), 3, "two unknown outcomes ⇒ two resubmits");
    assert_eq!(sent[0].1, sent[1].1, "attempt 2 sends the stored bytes");
    assert_eq!(sent[1].1, sent[2].1, "attempt 3 sends the stored bytes");

    match sealed_state(&store, &persona(1)) {
        Some(PendingPostState::Dispatched { at, attempts }) => {
            assert_eq!(attempts, 3);
            assert_eq!(
                at.to_raw(),
                100,
                "`at` records the FIRST due-check tip, never a resubmit's"
            );
        }
        other => panic!("expected Dispatched, got {other:?}"),
    }

    // The accepted verdict on attempt 3 holds further resubmits: the
    // record awaits pscan confirmation, resending adds nothing (F31).
    tick(&mut driver, 103).await;
    assert_eq!(
        broadcast.sent().len(),
        3,
        "a success-equivalent verdict stops the per-tick resubmit"
    );
}

/// A queued post is not held: this driver is its only sender, and the
/// daemon drops a queued offer with its connection or its stop. The next
/// tick offers the same bytes, and the verdict that answers it is handled as
/// a first answer is: an accept holds the post, a refusal records its cause.
/// Red edit: hold the post on `Queued`, as on a broadcast.
#[tokio::test]
async fn a_queued_post_is_offered_again_until_it_is_judged() {
    let refused = || {
        Err(BroadcastSubmitError::Submit(
            SubmitterError::RejectedTerminal {
                kind: crate::engine::error::TerminalErrorKind::DoubleSpend,
            },
        ))
    };
    for (judged, cause) in [
        (accepted(), None),
        (refused(), Some(TerminalCause::DoubleSpend)),
    ] {
        let (mut driver, store, broadcast) =
            driver_with_posts(vec![post(1, 100, 0, &[7])], vec![queued(), judged]);

        tick(&mut driver, 100).await;
        tick(&mut driver, 101).await;
        let sent = broadcast.sent();
        assert_eq!(sent.len(), 2, "a queued post is offered again");
        assert_eq!(sent[0], sent[1], "with the same bytes");
        assert_eq!(sealed_block(&store).posts()[0].terminal, cause);

        tick(&mut driver, 102).await;
        assert_eq!(broadcast.sent().len(), 2, "and not once it is judged");
    }
}

/// A success-equivalent hold is session-scoped by design: a restarted
/// driver re-probes once with the same bytes (safe by P-2), then holds
/// again — the watchdog's probe discipline.
#[tokio::test]
async fn restart_reprobes_a_dispatched_post_once() {
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(1, 100, 0, &[7])], vec![accepted()]);
    tick(&mut driver, 100).await;
    assert_eq!(broadcast.sent().len(), 1);

    // "Restart": a fresh driver over the same sealed store (held set empty).
    let broadcast2 = std::sync::Arc::new(ScriptedBroadcast::scripted(vec![accepted()]));
    let mut driver2 = DispatchDriver::new(
        store.clone(),
        broadcast2.clone(),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        test_lock(),
    );
    tick(&mut driver2, 101).await;
    tick(&mut driver2, 102).await;

    let sent = broadcast2.sent();
    assert_eq!(sent.len(), 1, "one re-probe, then held again");
    assert_eq!(
        sent[0].1,
        vec![1, 0xBE, 0xEF],
        "the re-probe sends the sealed bytes"
    );
}

// -- gate 5: confirmation retire ------------------------------------------

/// A pscan confirmation removes the record — bytes and derived
/// reservation in one seal — and is state-agnostic: a `Pending` record
/// whose persona shows a confirmed post (the seal-before-send crash
/// case) retires identically.
#[tokio::test]
async fn confirmation_retires_bytes_and_reservation_in_one_seal() {
    let (mut driver, store, broadcast) = driver_with_posts(
        vec![post(1, 100, 0, &[7, 8]), post(2, 100, 500, &[9])],
        vec![accepted()],
    );
    tick(&mut driver, 100).await; // dispatch persona 1
    assert_eq!(broadcast.sent().len(), 1);

    // Confirmation for the Dispatched persona 1 AND the still-Pending
    // persona 2 (state-agnostic: prior instance sent and died pre-seal).
    let confirmed: BTreeSet<PCanonicalId> = [persona(1), persona(2)].into();
    driver
        .on_tick(
            ChainCount::from_raw(101),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &BTreeSet::new(),
                    &confirmed,
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");

    let block = store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed");
    assert!(block.posts().is_empty(), "both records retired");
    assert!(
        block.reserved_gindexes().is_empty(),
        "the derived reservation released with the records — same seal, no second write"
    );
}

// -- gate 5b: reservation settlement (claims + drains) ---------------------

/// Seed a driver whose block also carries a live claim and a live drain,
/// each reserving one funding output.
fn driver_with_reservations() -> (TestDriver, std::sync::Arc<MemStore>) {
    use shekyl_engine_state::pending_post_block::{
        PendingDrain, PendingEmissionClaim, PendingRelease, SealAdmission,
    };
    let mut block = PendingPostBlock::empty();
    let g = block.generation();
    let at = ChainCount::from_raw(1);
    assert_eq!(
        block.seal_claim(
            PendingEmissionClaim {
                persona: persona(1),
                tx_bytes: vec![0xCD; 8],
                spent_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(11)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_drain(
            PendingDrain {
                persona: persona(2),
                tx_bytes: vec![0xEF; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(22)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: persona(3),
                tx_bytes: vec![0xEB; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(33)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    let store = std::sync::Arc::new(MemStore::default());
    *store.block.lock().expect("mem store") = Some(block);
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(vec![]));
    let signer = std::sync::Arc::new(ScriptedSigner::over(store.clone()));
    let driver = DispatchDriver::new(store.clone(), broadcast, signer, test_config(), test_lock());
    (driver, store)
}

/// **The negative control, and it goes first.** A JoinMarket bond-post
/// confirmation must not retire a live claim or a live drain.
///
/// `confirmed_join_market_personas` reads like a general "these personas
/// confirmed" set and is filtered to `BOND_POST_KIND_JOINMARKET` by
/// construction. Handing it to the reservation-observed kinds would retire a
/// drain because that persona's *bond post* confirmed — a different
/// transaction, releasing the gate that stops a second drain racing the
/// first's inputs. Both records here name a persona in `confirmed_posts`, so
/// a driver that crossed the two evidence sources retires them and this test
/// goes red.
#[tokio::test]
async fn a_bond_post_confirmation_never_retires_a_reservation_observed_record() {
    let (mut driver, store) = driver_with_reservations();

    // All three personas confirmed a bond post; all reservations still live.
    let confirmed: BTreeSet<PCanonicalId> = [persona(1), persona(2), persona(3)].into();
    let live: BTreeSet<shekyl_types::GlobalOutputIndex> = [11, 22, 33]
        .map(shekyl_types::GlobalOutputIndex::from_raw)
        .into();
    driver
        .on_tick(
            ChainCount::from_raw(100),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(0, &live, &confirmed),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");

    let block = store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed");
    assert!(
        block.has_live_claim_for(&persona(1)),
        "a bond-post confirmation is not this claim's settlement"
    );
    assert!(
        block.has_live_drain_for(&persona(2)),
        "a bond-post confirmation is not this drain's settlement"
    );
    assert!(
        block.has_live_release_for(&persona(3)),
        "a bond-post confirmation is not this exit's settlement"
    );
}

/// The seal releases when the reservation settles — the defect this driver
/// closes, for both kinds.
///
/// Before it, a confirmed drain left `has_live_drain_for` true forever (the
/// persona's lane refused as in flight across sessions) and a confirmed claim
/// left `has_live_claim_for` true forever — the worse of the two, because
/// claims are engine-automated: the persona simply stopped claiming, with no
/// user action to correlate the silence against.
#[tokio::test]
async fn a_settled_reservation_retires_the_claim_the_drain_and_the_release() {
    let (mut driver, store) = driver_with_reservations();

    // Neither reservation remains in the accrual's live funding set: both
    // transactions spent their inputs and confirmed.
    driver
        .on_tick(
            ChainCount::from_raw(100),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &BTreeSet::new(),
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");

    let block = store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed");
    assert!(
        !block.has_live_claim_for(&persona(1)),
        "claim gate reopened"
    );
    assert!(
        !block.has_live_drain_for(&persona(2)),
        "drain lane reopened"
    );
    assert!(
        !block.has_live_release_for(&persona(3)),
        "one-live-exit lane reopened"
    );
    assert!(
        block.reserved_gindexes().is_empty(),
        "records and their reservations released in the same seal (R2-4)"
    );
}

/// A dispatched claim and drain that never settle both alarm — and the
/// **same persona gets both**.
///
/// That is the whole reason alarms are keyed by `(kind, persona)`. Keying on
/// persona alone would let the claim's alarm mark the persona as alarmed and
/// silence the drain's, turning alarm-once into alarm-never for the second
/// kind — on exactly the persona that has two things stuck at once, which is
/// the case an operator most needs to see. Collapsing the key makes this
/// test red.
#[tokio::test]
async fn a_stalled_claim_drain_and_release_on_one_persona_all_alarm() {
    use shekyl_engine_state::pending_post_block::{
        PendingDrain, PendingEmissionClaim, PendingRelease, SealAdmission,
    };
    let p = persona(1);
    let mut block = PendingPostBlock::empty();
    let at = ChainCount::from_raw(100);
    let g = block.generation();
    // `seal_*` stamps `Dispatched { at, attempts: 1 }` as it inserts, which is
    // the state production reaches — the old push-then-mark pair reached the
    // same place in two steps.
    assert_eq!(
        block.seal_claim(
            PendingEmissionClaim {
                persona: p,
                tx_bytes: vec![0xCD; 8],
                spent_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(11)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_drain(
            PendingDrain {
                persona: p,
                tx_bytes: vec![0xEF; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(22)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: p,
                tx_bytes: vec![0xEB; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(33)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );

    let store = std::sync::Arc::new(MemStore::default());
    *store.block.lock().expect("mem store") = Some(block);
    let mut driver = DispatchDriver::new(
        store.clone(),
        std::sync::Arc::new(ScriptedBroadcast::scripted(vec![])),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        test_lock(),
    );

    // Well past the horizon, with all three reservations still on chain.
    let live: BTreeSet<shekyl_types::GlobalOutputIndex> = [11, 22, 33]
        .map(shekyl_types::GlobalOutputIndex::from_raw)
        .into();
    driver
        .on_tick(
            ChainCount::from_raw(100 + test_config().alarm_horizon_blocks.to_raw()),
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &live,
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");

    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Claim, p)),
        "the stalled claim must alarm"
    );
    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Drain, p)),
        "the stalled drain must alarm too — one persona, several stuck records"
    );
    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Release, p)),
        "the stalled exit must alarm too — the kind-keyed marker covers the fourth kind"
    );

    // All records are HELD: the alarm names the stall, it does not resolve it.
    let block = store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed");
    assert!(
        block.has_live_claim_for(&p)
            && block.has_live_drain_for(&p)
            && block.has_live_release_for(&p)
    );
}

/// **Settling one kind must not un-alarm the others.**
///
/// The companion to `a_stalled_claim_and_drain_on_one_persona_both_alarm`, and
/// the half that test did NOT cover: it pinned the key's shape on the *insert*
/// side and said nothing about the clear. The first version of this driver
/// cleared both keys for any settled persona, so a persona whose claim settled
/// while its drain stayed stuck lost the drain's marker and re-alarmed it on
/// every subsequent sweep — alarm-once silently becoming alarm-always, on the
/// one record still in trouble.
///
/// Restoring the both-keys clear turns this red.
#[tokio::test]
async fn settling_a_claim_leaves_still_stuck_drain_and_release_alarms_marked() {
    use shekyl_engine_state::pending_post_block::{
        PendingDrain, PendingEmissionClaim, PendingRelease, SealAdmission,
    };
    let p = persona(1);
    let mut block = PendingPostBlock::empty();
    let at = ChainCount::from_raw(100);
    let g = block.generation();
    // `seal_*` stamps `Dispatched { at, attempts: 1 }` as it inserts, which is
    // the state production reaches — the old push-then-mark pair reached the
    // same place in two steps.
    assert_eq!(
        block.seal_claim(
            PendingEmissionClaim {
                persona: p,
                tx_bytes: vec![0xCD; 8],
                spent_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(11)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_drain(
            PendingDrain {
                persona: p,
                tx_bytes: vec![0xEF; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(22)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );
    assert_eq!(
        block.seal_release(
            PendingRelease {
                persona: p,
                tx_bytes: vec![0xEB; 8],
                funding_gindexes: vec![shekyl_types::GlobalOutputIndex::from_raw(33)],
                state: PendingPostState::Pending,
                reference_height: shekyl_types::BlockHeight::from_raw(1_000_000),
                terminal: None,
            },
            at,
            g,
        ),
        SealAdmission::Admit
    );

    let store = std::sync::Arc::new(MemStore::default());
    *store.block.lock().expect("mem store") = Some(block);
    let mut driver = DispatchDriver::new(
        store.clone(),
        std::sync::Arc::new(ScriptedBroadcast::scripted(vec![])),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        test_lock(),
    );
    let stalled_tip = ChainCount::from_raw(100 + test_config().alarm_horizon_blocks.to_raw());
    let all_live: BTreeSet<shekyl_types::GlobalOutputIndex> = [11, 22, 33]
        .map(shekyl_types::GlobalOutputIndex::from_raw)
        .into();

    // Tick 1: all three stall, all three alarm.
    driver
        .on_tick(
            stalled_tip,
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &all_live,
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");
    for kind in [
        ReservationKind::Claim,
        ReservationKind::Drain,
        ReservationKind::Release,
    ] {
        assert!(driver.alarmed_reservations.contains(&(kind, p)));
    }

    // Tick 2: the CLAIM settles (gindex 11 gone); the drain and the exit
    // are still stuck.
    let claim_gone: BTreeSet<shekyl_types::GlobalOutputIndex> = [22, 33]
        .map(shekyl_types::GlobalOutputIndex::from_raw)
        .into();
    driver
        .on_tick(
            stalled_tip,
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &claim_gone,
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");

    let block = store
        .block
        .lock()
        .expect("mem store")
        .clone()
        .expect("sealed");
    assert!(!block.has_live_claim_for(&p), "the claim settled");
    assert!(block.has_live_drain_for(&p), "the drain is still stuck");
    assert!(block.has_live_release_for(&p), "the exit is still stuck");

    assert!(
        !driver
            .alarmed_reservations
            .contains(&(ReservationKind::Claim, p)),
        "the settled claim's marker is cleared — it can alarm again if it ever \
         returns"
    );
    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Drain, p)),
        "the still-stuck drain stays marked, so it does NOT re-alarm every tick"
    );
    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Release, p)),
        "the still-stuck exit stays marked too — the clear is per (kind, persona)"
    );

    // Tick 3: the EXIT settles (gindex 33 gone); its marker clears while
    // the drain's survives — the per-kind clear covers the fourth kind in
    // both directions.
    let drain_only: BTreeSet<shekyl_types::GlobalOutputIndex> =
        [22].map(shekyl_types::GlobalOutputIndex::from_raw).into();
    driver
        .on_tick(
            stalled_tip,
            TickEvidence {
                scan: &crate::engine::pscan::end_date::test_scan::scan_of(
                    0,
                    &drain_only,
                    &BTreeSet::new(),
                ),
                funding: &BTreeMap::new(),
                retired: &BTreeSet::new(),
                own_coin_slots: &std::collections::BTreeSet::new(),
            },
            &CancellationToken::new(),
        )
        .await
        .expect("tick");
    assert!(
        !driver
            .alarmed_reservations
            .contains(&(ReservationKind::Release, p)),
        "the settled exit's marker is cleared"
    );
    assert!(
        driver
            .alarmed_reservations
            .contains(&(ReservationKind::Drain, p)),
        "the drain's marker survives the exit's settlement"
    );
}

/// **The retire's premise, pinned at every writer that could falsify it.**
///
/// `remove_settled` reads "every gindex this record reserved has left the live
/// funding set" as proof that THIS record's transaction confirmed. That
/// inference holds only while a given gindex can be reserved by one record at a
/// time. If two records share an input, either one confirming spends it and
/// retires BOTH — reopening a gate whose transaction never landed, which is the
/// one outcome the seal exists to prevent.
///
/// Persona dedup does not give that: it refuses a second record *for the same
/// persona and kind*, and sees nothing about a cross-kind gindex collision. The pre-assembly `reserved_gindexes`
/// snapshot does not give it either — it is stale by the time the seal runs.
/// Only a re-check inside the same locked mutate does.
///
/// The drain seam had an overlap check but ran it BEFORE persona dedup; the
/// claim and bond-post seams had none. Review #572 replaced all three (the
/// writer count at the time) with one shared decision,
/// `PendingPostBlock::classify_seal`, reached only through the `seal_*`
/// methods that also perform the insert — `seal_post` / `seal_claim` /
/// `seal_drain`, joined by `seal_release` when PR #601 added the fourth
/// writer — so the ordering and the overlap rule exist once and cannot
/// drift, and a seam cannot classify without sealing or seal without
/// classifying. This list below is the writer roster: a fifth seam
/// registers here or the union it relies on is unenforced for it.
///
/// This pin is deliberately only the structural half: it asserts every writer
/// routes through those seal methods. What the decision *does* — persona dedup
/// outranking overlap, cross-kind collisions classified as raced, one-live being
/// per kind — is covered behaviourally beside `classify_seal` itself, where a
/// wrong answer can be observed rather than merely a missing call. Splitting it
/// that way is what makes the pin honest: a grep can only ever prove the call
/// site exists, which is why the seal it names is the one that cannot be
/// performed wrongly.
#[test]
fn every_reservation_writer_rechecks_the_union_under_the_seal_lock() {
    // Production halves only — a doc-comment mention must not satisfy the pin.
    //
    // The needles below are PLAIN literals, not `concat!`-split, so this gate
    // is only sound while the searched text genuinely excludes each file's own
    // tests module: `drain_dispatch.rs` and `release_dispatch.rs` both contain
    // their own seal literal inside `mod tests` (their seam gates name it), so
    // over-inclusion would let a file's test module satisfy the positive pin
    // while production had stopped sealing entirely.
    //
    // Hence `split_once` + `expect` rather than `split().next().unwrap_or(src)`:
    // the latter always yields a first piece, so a drifted marker silently made
    // the "production half" the whole file and the gate went green on exactly
    // the regression it exists to catch. Marker drift must be red.
    //
    // `inline_tests` is the fourth column because the files are NOT alike:
    // `bond_due.rs` and `release_dispatch.rs` keep their tests out-of-line
    // (`#[cfg(test)] mod tests;`), so they have no marker to split on and are
    // scanned whole. That was
    // previously safe only by accident of where its tests happen to live — an
    // accident a refactor moving them inline would revoke in silence. The
    // `false` arm now ASSERTS the absence, so acquiring an inline tests module
    // fails loudly with instructions instead of quietly widening the scan.
    //
    // The fifth column is how the seam takes its seal basis: directly
    // through `load_seal_basis`, or through `bond_funding_at`, the post's
    // funding read, which takes it there. The stake's one writer of a
    // reservation is the due block, which replaces the plan with its signed
    // post (`sign_plan`, which rechecks the generation and every other
    // record's reservation itself): a plan is recorded with no input
    // reserved.
    const TESTS_MARKER: &str = "\n#[cfg(test)]\nmod tests {";
    for (name, src, seal, inline_tests, basis) in [
        (
            "drain_dispatch.rs",
            include_str!("../drain_dispatch.rs"),
            ".seal_drain(",
            true,
            "load_seal_basis(",
        ),
        (
            "claim_dispatch.rs",
            include_str!("../claim_dispatch.rs"),
            ".seal_claim(",
            true,
            "load_seal_basis(",
        ),
        (
            "bond_due.rs",
            include_str!("../bond_due.rs"),
            ".sign_plan(",
            false,
            "bond_funding_at(",
        ),
        (
            "release_dispatch.rs",
            include_str!("../release_dispatch.rs"),
            ".seal_release(",
            false,
            "load_seal_basis(",
        ),
    ] {
        let production = if inline_tests {
            src.split_once(TESTS_MARKER)
                .unwrap_or_else(|| {
                    panic!(
                        "{name} no longer carries the tests-module marker this split relies on; \
                         the scan would silently widen to the whole file and let its own test \
                         module satisfy the `{seal}` pin"
                    )
                })
                .0
        } else {
            assert!(
                !src.contains(TESTS_MARKER),
                "{name} acquired an inline tests module; it is scanned whole, so its own test \
                 text can now satisfy the `{seal}` pin — give it the `true` arm"
            );
            src
        };
        let code: String = production
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(
            code.contains(seal),
            "{name} seals a reservation without routing through `{seal}` — \
             `remove_settled` then cannot tell which of two records sharing a \
             gindex actually confirmed, and the persona-vs-overlap ordering is \
             free to drift in this seam"
        );
        // The insert primitives bypass the classifier; only the seal methods
        // may insert.
        // They are `#[cfg(test)]` in `shekyl-engine-state`, so a seam cannot
        // reach them today and the compiler is the primary guard. This assert
        // is not therefore decorative: the edit it catches is someone widening
        // their visibility again and calling one here, which compiles cleanly
        // and would silently drop the overlap and generation checks.
        for bare in [
            ".push_post(",
            ".push_claim(",
            ".push_drain(",
            // No `push_release` insert primitive exists even under
            // `cfg(test)`; the needle stands so that MINTING one and
            // reaching for it here is caught by the same gate that guards
            // the other three, not discovered at the next review.
            ".push_release(",
        ] {
            assert!(
                !code.contains(bare),
                "{name} inserts a pending record with `{bare}`, which skips the \
                 shared seal decision"
            );
        }
        // The generation the seal compares is only sound if the pending block
        // was read BEFORE the pscan seal — otherwise stale funding pairs with a
        // current generation and the seal admits an already-spent input.
        // `load_seal_basis` owns that ordering; a seam that took the two reads
        // itself would be free to concurrently join them again, which is
        // exactly the regression review #572 round 6 found.
        assert!(
            code.contains(basis),
            "{name} builds its seal basis without `{basis}`, so nothing \
             holds the pending read ahead of the pscan load"
        );
    }
    // `bond_due.rs` reaches the basis through the sweep, so the sweep must
    // take it there. `bond_orchestrator.rs` keeps its tests out of line, so
    // the whole file is production.
    assert!(
        include_str!("../bond_orchestrator.rs")
            .lines()
            .any(|l| !l.trim_start().starts_with("//") && l.contains("load_seal_basis(")),
        "the stake's sweep builds its seal basis without `load_seal_basis(`"
    );
}

// -- gate 6: terminal rejection --------------------------------------------

/// A terminal verify rejection removes the record (releasing bytes +
/// reservation, R2-4) and never resends.
#[tokio::test]
async fn a_terminal_verdict_holds_the_post_and_never_resends() {
    let terminal = Err(BroadcastSubmitError::Submit(
        SubmitterError::RejectedTerminal {
            kind: crate::engine::error::TerminalErrorKind::DoubleSpend,
        },
    ));
    let (mut driver, store, broadcast) =
        driver_with_posts(vec![post(1, 100, 0, &[7, 8])], vec![terminal]);

    tick(&mut driver, 100).await;
    assert_eq!(broadcast.sent().len(), 1);

    // BD-Q3 Rule 2: the verdict never removes a submitted record.
    let block = sealed_block(&store);
    assert_eq!(block.posts().len(), 1, "the record is held");
    assert_eq!(block.posts()[0].terminal, Some(TerminalCause::DoubleSpend));
    assert_eq!(
        block.reserved_gindexes(),
        [7, 8].map(shekyl_types::GlobalOutputIndex::from_raw).into(),
        "and so is its reservation"
    );
    assert!(block.outcomes().is_empty(), "no outcome until the end date");

    tick(&mut driver, 101).await;
    assert_eq!(broadcast.sent().len(), 1, "never resent after a verdict");

    // The cause is durable: a restarted driver over the same seal does not
    // resend either.
    let mut restarted = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        test_lock(),
    );
    tick(&mut restarted, 102).await;
    assert_eq!(broadcast.sent().len(), 1, "a restart does not resend it");

    // At the end date (reference 93 + 100), with the post unmatched and its
    // inputs live, the chain has decided: it did not land.
    tick_with(&mut restarted, 900, &[], &[7, 8], 192).await;
    assert_eq!(
        sealed_block(&store).posts().len(),
        1,
        "a block short of the end date: held"
    );
    tick_with(&mut restarted, 900, &[], &[7, 8], 193).await;
    let block = sealed_block(&store);
    assert!(block.posts().is_empty(), "released at the end date");
    assert!(
        block.reserved_gindexes().is_empty(),
        "its reservation with it"
    );
    assert_eq!(
        block.outcomes()[0].outcome,
        OutcomeKind::Rejected(TerminalCause::DoubleSpend),
        "the outcome carries the daemon's reason"
    );
}

/// Every tick begins serving the persona of each post with no terminal
/// verdict (`SINGLE_STAKE_ENTRY.md` SV-Q4), so a reopen, which starts with
/// none serving, brings a posted persona back before its post lands. A post
/// the daemon refused for good is not served again.
#[tokio::test]
async fn every_tick_serves_each_post_without_a_terminal_verdict() {
    let terminal = Err(BroadcastSubmitError::Submit(
        SubmitterError::RejectedTerminal {
            kind: crate::engine::error::TerminalErrorKind::DoubleSpend,
        },
    ));
    let store = std::sync::Arc::new(MemStore::default());
    let mut block = PendingPostBlock::empty();
    for post in [post(1, 100, 0, &[7]), post(2, 200, 0, &[8])] {
        let g = block.generation();
        assert_eq!(
            block.seal_post(post, g),
            shekyl_engine_state::pending_post_block::SealAdmission::Admit
        );
    }
    *store.block.lock().expect("mem store") = Some(block);
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(vec![terminal]));
    let signer = std::sync::Arc::new(ScriptedSigner::over(store.clone()));
    let mut driver = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        signer.clone(),
        test_config(),
        test_lock(),
    );
    let count = |slot: u32| {
        signer
            .serving()
            .iter()
            .filter(|s| **s == PSlot::from_raw(slot))
            .count()
    };

    tick(&mut driver, 100).await; // post 1 is sent and refused for good
    assert_eq!(broadcast.sent().len(), 1);
    assert_eq!((count(1), count(2)), (1, 1), "both posted personas serve");

    tick(&mut driver, 101).await;
    assert_eq!(
        (count(1), count(2)),
        (1, 2),
        "the refused post's persona is not served again; the other still is"
    );
}

// -- §3.4 resubmit bound: the alarm horizon ---------------------------------

/// Resends stop at the post's end date, not at an alarm horizon (WR-Q3): the
/// next block's height is the earliest a send can land at, and past the end
/// date every daemon refuses the reference. The record stays until the scan
/// covers the end date.
#[tokio::test]
async fn resends_stop_at_the_end_date_and_the_record_waits_for_the_scan() {
    let (mut driver, store, broadcast) = driver_with_posts(
        vec![post(1, 100, 0, &[7])],
        vec![ambiguous(), ambiguous(), ambiguous()],
    );

    tick(&mut driver, 100).await; // dispatch, at = 100; reference 93
    tick(&mut driver, 193).await; // ambiguous: the last height it can land at
    assert_eq!(broadcast.sent().len(), 2);

    tick(&mut driver, 194).await;
    tick(&mut driver, 195).await;
    assert_eq!(
        broadcast.sent().len(),
        2,
        "nothing is sent past the end date"
    );

    let block = sealed_block(&store);
    assert_eq!(block.posts().len(), 1, "the record waits for the scan");
    assert_eq!(
        block.reserved_gindexes(),
        [shekyl_types::GlobalOutputIndex::from_raw(7)].into(),
        "with its reservation"
    );

    tick_with(&mut driver, 1_000, &[], &[7], 193).await;
    let block = sealed_block(&store);
    assert!(block.posts().is_empty());
    assert_eq!(block.outcomes()[0].outcome, OutcomeKind::Expired);
}

/// Both retires run before the end-date release in the same pass, so a
/// record that landed leaves as landed, never as an ending: a post the scan
/// matched is retired as confirmed, a drain whose inputs are all gone as
/// settled. A drain with part of its inputs gone ends `SpentElsewhere`.
#[tokio::test]
async fn a_record_that_landed_is_retired_before_the_end_date_release() {
    use shekyl_engine_state::pending_post_block::{PendingDrain, SealAdmission};
    let (mut driver, store, _broadcast) = driver_with_posts(
        vec![post(1, 100, 0, &[7]), post(2, 100, 0, &[8])],
        Vec::new(),
    );
    store
        .block
        .lock()
        .expect("mem store")
        .as_mut()
        .map(|block| {
            for (who, inputs) in [(3u8, vec![20u64, 21]), (4u8, vec![30u64, 31])] {
                let g = block.generation();
                let drain = PendingDrain {
                    persona: persona(who),
                    tx_bytes: vec![who],
                    funding_gindexes: inputs
                        .into_iter()
                        .map(shekyl_types::GlobalOutputIndex::from_raw)
                        .collect(),
                    state: PendingPostState::Pending,
                    reference_height: shekyl_types::BlockHeight::from_raw(94),
                    terminal: None,
                };
                assert_eq!(
                    block.seal_drain(drain, ChainCount::from_raw(100), g),
                    SealAdmission::Admit
                );
            }
        })
        .expect("seeded");

    // Post 1 confirmed; post 2 not, inputs live. Drain 3 settled (both
    // inputs gone); drain 4 has one of two gone.
    tick_with(&mut driver, 1_000, &[1], &[8, 30], 194).await;
    let block = sealed_block(&store);
    assert!(block.posts().is_empty() && block.drains().is_empty());
    let outcomes: Vec<_> = block
        .outcomes()
        .iter()
        .map(|o| (o.kind, o.persona, o.outcome))
        .collect();
    assert_eq!(
        outcomes.len(),
        2,
        "only the two that did not land: {outcomes:?}"
    );
    assert!(outcomes.contains(&(RecordKind::Post, persona(2), OutcomeKind::Expired)));
    assert!(outcomes.contains(&(RecordKind::Drain, persona(4), OutcomeKind::SpentElsewhere)));
}

// -- selection unit coverage -------------------------------------------------

/// The pure selector: a held persona's resubmit is skipped, a post with a
/// terminal verdict recorded is never selected (BD-Q3 Rule 2), and a post
/// whose transaction can no longer land is never selected, first send
/// included (WR-Q3). `Pending` posts ignore the held set.
#[test]
fn selector_skips_held_resubmits_recorded_verdicts_and_dead_posts() {
    let posts = vec![post(1, 100, 0, &[1]), post(2, 100, 0, &[2])];
    let tip = ChainCount::from_raw(100);
    fn pick<'a>(
        posts: &'a [PendingBondPost],
        tip: ChainCount,
        held: &BTreeSet<PCanonicalId>,
    ) -> Option<&'a PendingBondPost> {
        choose_send(posts, tip, held, &OnionUp::every(posts)).candidate
    }

    let held: BTreeSet<PCanonicalId> = [persona(1)].into();
    let picked = pick(&posts, tip, &held).expect("a candidate exists");
    assert_eq!(picked.persona, persona(1), "Pending ignores held");

    let mut verdict = posts.clone();
    verdict[0].terminal = Some(TerminalCause::FeeTooLow);
    let picked = pick(&verdict, tip, &BTreeSet::new()).expect("one left");
    assert_eq!(
        picked.persona,
        persona(2),
        "a recorded verdict is never resent"
    );

    // Reference 93 (the canonical reference for count 100): the end date is
    // 193. A post already sent is resent at tip count 193, landing at height
    // 193 at the soonest: still in. At 194 it cannot land anywhere.
    let sent: Vec<PendingBondPost> = posts
        .iter()
        .cloned()
        .map(|mut p| {
            p.state = PendingPostState::Dispatched {
                at: ChainCount::from_raw(100),
                attempts: 1,
            };
            p
        })
        .collect();
    let last = ChainCount::from_raw(193);
    assert!(pick(&sent, last, &BTreeSet::new()).is_some());
    let dead = ChainCount::from_raw(194);
    assert!(
        pick(&sent, dead, &BTreeSet::new()).is_none(),
        "nothing is sent past the end date"
    );
    assert!(
        pick(&posts, last, &BTreeSet::new()).is_none(),
        "a post never sent goes out only at its canonical reference (BD-Q3 Rule 1)"
    );
}

/// One lane reading, one partition. The candidate is the sendable post whose
/// onion is up. A sendable post whose onion is down waits. A live post that
/// is not sendable this tick stays in the hold and does not start one.
///
/// Red edit: give `choose_send` a fresh lane reading, or split the partition
/// back into separate walks. The up post and the waiting post then judge
/// different answers.
#[test]
fn one_reading_partitions_the_send_and_the_hold() {
    let mut not_due = post(3, 100, 0, &[3]);
    not_due.due = ChainCount::from_raw(101);
    let posts = vec![post(2, 100, 0, &[2]), post(1, 100, 0, &[1]), not_due];
    let tip = ChainCount::from_raw(100);
    let up = OnionUp::read(&posts, |slot| slot == PSlot::from_raw(1));
    let choice = choose_send(&posts, tip, &BTreeSet::new(), &up);

    assert_eq!(choice.candidate.expect("the up post").persona, persona(1));
    assert_eq!(choice.onion.waiting, [PSlot::from_raw(2)].into());
    assert_eq!(
        choice.onion.still_down,
        [PSlot::from_raw(2), PSlot::from_raw(3)].into()
    );
}

/// GF-7 emission-completeness, driver edition (§3.7 / gate 8, the
/// stake-engine emission test's shape): every submit call site emits
/// exactly one `BondPostDispatched` — the first send and each
/// byte-identical resubmit (the timeline records every network
/// exposure, which is what WI-4's correlator grades) — with the opaque
/// slot ordinal and the due-check tip as the payload (no wall-clock,
/// no txid, no identity). Ticks that send nothing emit nothing.
#[cfg(feature = "gf7-hooks")]
#[tokio::test]
async fn gf7_emits_bond_post_dispatched_per_submit() {
    use std::sync::Arc;

    #[derive(Default)]
    struct Recorder(Arc<Mutex<Vec<TimelineEvent>>>);
    impl BroadcastTimelineObserver for Recorder {
        fn record(&mut self, event: TimelineEvent) {
            self.0.lock().expect("recorder").push(event);
        }
    }

    let events = Arc::new(Mutex::new(Vec::new()));
    // First send lands ambiguous ⇒ the next due tick resubmits.
    let (mut driver, _store, broadcast) =
        driver_with_posts(vec![post(5, 100, 0, &[7])], vec![ambiguous(), accepted()]);
    driver.set_observer(Box::new(Recorder(events.clone())));

    // Not yet due: no send, no emission (emission is the submit call
    // site, nothing else on the tick emits).
    tick(&mut driver, 99).await;
    assert!(
        events.lock().expect("recorder").is_empty(),
        "a no-send tick must not emit"
    );

    tick(&mut driver, 100).await; // first send (ambiguous outcome)
    tick(&mut driver, 150).await; // byte-identical resubmit (accepted)
    assert_eq!(broadcast.sent().len(), 2, "two network exposures");

    let recorded = events.lock().expect("recorder").clone();
    assert_eq!(
        recorded,
        vec![
            TimelineEvent::BondPostDispatched {
                persona: 5,
                at: 100
            },
            TimelineEvent::BondPostDispatched {
                persona: 5,
                at: 150
            },
        ],
        "one emission per submit — slot ordinal + the tick's tip, and nothing besides \
         the submit call site emits"
    );
}

/// The sealing run seeds its synthetic posts inside each dispatch tick, at
/// the tip that tick reads (Rick, 2026-12-08), so no block can land between
/// a seed and the tick that sends it. A synthetic post cannot be re-signed:
/// sealed against a count the tick no longer reads, it is never selected.
/// The run's own seams ([`crate::engine::gf7_sealing_run::one_wallet_seams`])
/// drive the driver here, and its signer cannot sign, as production's cannot
/// fund a synthetic post; every tick reads a tip two blocks past the last.
/// The first send is ambiguous, so the second tick resends it, and the
/// second slot's post is sealed only on the tick after, once every live post
/// has a terminal verdict. Red edits: seal at the count one block below the
/// tick's tip (a block between the seed and the tick, the loop before), and
/// the first tick sends nothing; seal beside a post still selectable, and
/// the second slot's post loses the second tick to the resend and is never
/// sent. Then the slot's next round: its terminal record holds the slot to
/// its end date (BD-Q3 Rule 2), so nothing is sealed while the scan is one
/// block short of it, and the tick whose scan covers it releases the record
/// and seals and sends round 1, for a persona of its own (the release ended
/// round 0's stake, and a persona stakes once). Red edits: release a terminal
/// record before its end date (round 1 goes out a tick early), or only past
/// it (round 1 never goes out at the end); seal while the slot's record is
/// held (round 1 goes out before slot 1's round 0); seal round 1 for round
/// 0's persona (the block refuses it).
#[cfg(feature = "gf7-hooks")]
#[tokio::test]
async fn a_sealing_run_post_is_sealed_at_the_tip_its_tick_reads() {
    let terminal = || {
        Err(BroadcastSubmitError::Submit(
            SubmitterError::RejectedTerminal {
                kind: crate::engine::error::TerminalErrorKind::Malformed,
            },
        ))
    };
    let (mut driver, _store, broadcast) = driver_signing(
        Vec::new(),
        vec![ambiguous(), terminal(), terminal(), terminal()],
        Some(PlanAttempt::Wait(PlanWait::AssemblyFailed)),
    );
    let (observer, seeder) = crate::engine::gf7_sealing_run::one_wallet_seams();
    driver.set_observer(observer);
    driver.set_seeder(seeder);
    let sent = |broadcast: &std::sync::Arc<ScriptedBroadcast>| -> Vec<String> {
        broadcast
            .sent()
            .into_iter()
            .map(|(_, bytes)| String::from_utf8(bytes).expect("synthetic bytes are text"))
            .collect()
    };
    let first = "gf7-sealing-run synthetic post slot=0 round=0";
    let second = "gf7-sealing-run synthetic post slot=1 round=0";

    tick(&mut driver, 1_001).await;
    assert_eq!(
        sent(&broadcast),
        vec![first],
        "the post sealed at this tick's tip goes out in this tick"
    );

    tick(&mut driver, 1_003).await;
    assert_eq!(
        sent(&broadcast),
        vec![first, first],
        "the ambiguous send is resent; nothing is sealed beside it"
    );

    tick(&mut driver, 1_005).await;
    assert_eq!(
        sent(&broadcast),
        vec![first, first, second],
        "with every live post terminal, the next slot is sealed and sent at this tip"
    );

    // Slot 0's end date, from its sealed reference and the consensus limit.
    let reference = driver
        .store()
        .read(|block| {
            block
                .posts()
                .iter()
                .find(|post| post.tx_bytes == first.as_bytes())
                .map(|post| post.reference_height)
        })
        .await
        .expect("read the seal")
        .expect("slot 0's round-0 record is held");
    let end = reference.to_raw() + crate::consensus_constants::FCMP_REFERENCE_BLOCK_MAX_AGE;

    tick_with(&mut driver, end, &[], &[], end - 1).await;
    assert_eq!(
        sent(&broadcast),
        vec![first, first, second],
        "one block short of its end date, the terminal record still holds the slot"
    );

    tick_with(&mut driver, end + 2, &[], &[], end).await;
    assert_eq!(
        sent(&broadcast),
        vec![
            first,
            first,
            second,
            "gf7-sealing-run synthetic post slot=0 round=1"
        ],
        "the scan covers the end date: the record is released and round 1 goes out"
    );
}

// -- Coverage: a loaded record is sent only under a confirmed save ----------

/// A volume where Windows cannot confirm a save survives a power loss.
fn on_fat() -> shekyl_engine_file::Durability {
    shekyl_engine_file::Durability::Unconfirmed(shekyl_engine_file::Unconfirmed::FileSystem(
        "FAT32".to_owned(),
    ))
}

/// A bond post whose seal was not confirmed is not sent on the next tick,
/// even when its removal failed and it is still on disk; a later confirmed
/// save of the file covers it, and it goes out (Rick, 2026-11-19). The
/// driver runs over a production gate, which starts uncovered. Red edit:
/// select from an uncovered seal and send without the store's witness (the
/// driver before coverage), and the post goes out on the first tick.
#[tokio::test]
async fn a_bond_post_whose_seal_was_unconfirmed_is_not_sent_on_the_next_tick() {
    let store = std::sync::Arc::new(MemStore::default());
    let broadcast = std::sync::Arc::new(ScriptedBroadcast::scripted(Vec::new()));
    let mut driver = DispatchDriver::new(
        store.clone(),
        broadcast.clone(),
        std::sync::Arc::new(ScriptedSigner::over(store.clone())),
        test_config(),
        crate::engine::pending_post_gate::PendingPostGate::new(),
    );
    // The seal's save is applied and unconfirmed, and its removal fails, so
    // the post stays on disk: the case a power loss can also bring back.
    store
        .script
        .lock()
        .expect("mem store")
        .extend([Ok(on_fat()), Err(InjectedSealFailure)]);
    let sealed = post(1, 10, 5, &[7]);
    let (admission, durability) = driver
        .store()
        .seal_reporting(
            |block| {
                let g = block.generation();
                let admission = block.seal_post(sealed, g);
                (
                    admission == shekyl_engine_state::pending_post_block::SealAdmission::Admit,
                    admission,
                )
            },
            |block| block.remove_post(&persona(1)).is_some(),
        )
        .await
        .expect("the seal's own save was applied");
    assert_eq!(
        admission,
        shekyl_engine_state::pending_post_block::SealAdmission::Admit
    );
    assert!(
        matches!(durability, shekyl_engine_file::Durability::Unconfirmed(_)),
        "{durability:?}"
    );
    assert_eq!(
        sealed_state(&store, &persona(1)),
        Some(PendingPostState::Pending),
        "fixture: the failed removal leaves the post on disk"
    );
    let saves = *store.saves.lock().expect("mem store");

    tick(&mut driver, 15).await;
    assert!(broadcast.sent().is_empty(), "an uncovered post is not sent");
    assert_eq!(
        sealed_state(&store, &persona(1)),
        Some(PendingPostState::Pending),
        "an uncovered post is not marked dispatched either"
    );
    assert_eq!(
        *store.saves.lock().expect("mem store"),
        saves,
        "an uncovered tick spends no save"
    );

    // A later confirmed save of the file covers every record in it.
    driver
        .store()
        .mutate(|_| (true, ()))
        .await
        .expect("a confirmed save");
    tick(&mut driver, 15).await;
    assert_eq!(
        broadcast.sent(),
        vec![(persona(1), vec![1, 0xBE, 0xEF])],
        "once covered, the post goes out with its stored bytes"
    );
}

/// The mark's own save uncovers the seal: a covered post whose `Dispatched`
/// mark is not confirmed is not sent on that tick (Rick, 2026-11-19). Red
/// edit: send when the mark's save is unconfirmed (the driver before
/// coverage, which accepted any applied save), and it goes out.
#[tokio::test]
async fn a_post_whose_mark_is_unconfirmed_is_not_sent() {
    let (mut driver, store, broadcast) = driver_with_posts(vec![post(1, 10, 5, &[7])], Vec::new());
    store
        .script
        .lock()
        .expect("mem store")
        .push_back(Ok(on_fat()));
    tick(&mut driver, 15).await;
    assert!(
        broadcast.sent().is_empty(),
        "an unconfirmed mark sends nothing"
    );
}

#[path = "plan_dispatch_tests.rs"]
mod plan_dispatch;

#[path = "offer_tests.rs"]
mod offer_tests;

/// The alpha.13 drain, replayed through the tick (Rick, 2026-12-31): a
/// drain mined at 10,927 with end date 11,011, the wallet ledger past the
/// end date, the staking scan about 720 blocks behind. It reads
/// `confirming`, stays sealed with its reservation while the scan is behind
/// the block that mined it, and goes, with no outcome, once the scan passes
/// that block. The same for a claim and an exit.
///
/// Red edit: judge by the ledger (`project` reads an open record past the
/// ledger's end date as `expired`) and the first read fails; release by the
/// ledger and the record ends before the scan reaches 10,927.
#[tokio::test]
async fn the_alpha_13_drain_reads_confirming_until_the_scan_passes_the_block_that_mined_it() {
    use crate::engine::pscan::end_date::test_scan::scan_of;
    use crate::engine::pscan::end_date::REFERENCE_MAX_AGE;
    use crate::engine::staking_outcomes::{in_flight, InFlightState};
    use shekyl_engine_state::pending_post_block::{
        PendingDrain, PendingEmissionClaim, PendingRelease, SealAdmission,
    };
    use shekyl_types::{BlockHeight, GlobalOutputIndex};

    const MINED: u64 = 10_927;
    const END_DATE: u64 = 11_011;
    const LEDGER: u64 = 11_020;
    let reference = BlockHeight::from_raw(END_DATE - REFERENCE_MAX_AGE.to_raw());
    let coin = GlobalOutputIndex::from_raw(500);
    for kind in [RecordKind::Drain, RecordKind::Claim, RecordKind::Release] {
        let (mut driver, store, _broadcast) = driver_with_posts(Vec::new(), Vec::new());
        store
            .block
            .lock()
            .expect("mem store")
            .as_mut()
            .map(|block| {
                let g = block.generation();
                let sent = ChainCount::from_raw(10_920);
                let who = persona(9);
                let admitted = match kind {
                    RecordKind::Drain => block.seal_drain(
                        PendingDrain {
                            persona: who,
                            tx_bytes: vec![9],
                            funding_gindexes: vec![coin],
                            state: PendingPostState::Pending,
                            reference_height: reference,
                            terminal: None,
                        },
                        sent,
                        g,
                    ),
                    RecordKind::Claim => block.seal_claim(
                        PendingEmissionClaim {
                            persona: who,
                            tx_bytes: vec![9],
                            spent_gindexes: vec![coin],
                            state: PendingPostState::Pending,
                            reference_height: reference,
                            terminal: None,
                        },
                        sent,
                        g,
                    ),
                    RecordKind::Release | RecordKind::Post => block.seal_release(
                        PendingRelease {
                            persona: who,
                            tx_bytes: vec![9],
                            funding_gindexes: vec![coin],
                            state: PendingPostState::Pending,
                            reference_height: reference,
                            terminal: None,
                        },
                        sent,
                        g,
                    ),
                };
                assert_eq!(admitted, SealAdmission::Admit);
            })
            .expect("seeded");
        let read = |through: u64, live: &[u64]| {
            let scan = scan_of(
                through,
                &live
                    .iter()
                    .copied()
                    .map(GlobalOutputIndex::from_raw)
                    .collect(),
                &BTreeSet::new(),
            );
            in_flight(
                &sealed_block(&store),
                Some(BlockHeight::from_raw(LEDGER)),
                &scan,
                None,
                None,
                |_| true,
            )
            .expect("amounts fit")
        };

        // The scan about 720 blocks behind the ledger, then one block short
        // of the block that mined it: the coin is still live there.
        for through in [LEDGER - 720, MINED - 1] {
            tick_with(&mut driver, LEDGER + 1, &[], &[500], through).await;
            let listed = read(through, &[500]);
            assert_eq!(listed.len(), 1, "{kind:?} through {through}");
            assert_eq!(
                listed[0].state,
                InFlightState::Confirming {
                    funds_return_at: BlockHeight::from_raw(END_DATE),
                    cause: None,
                },
                "{kind:?} through {through}"
            );
            assert_eq!(
                sealed_block(&store).reserved_gindexes(),
                [coin].into(),
                "{kind:?}: the reservation stays"
            );
        }

        // The scan passes 10,927: the coin is spent, and the record landed.
        tick_with(&mut driver, LEDGER + 1, &[], &[], MINED).await;
        assert!(read(MINED, &[]).is_empty(), "{kind:?} is gone");
        let block = sealed_block(&store);
        assert!(block.outcomes().is_empty(), "{kind:?} landed: no outcome");
        assert!(block.reserved_gindexes().is_empty());
    }
}
