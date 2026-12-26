// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake, from its request to its funding, driven through the real
//! stake actor over a scripted wallet ([`Wallet`]).
//!
//! Time is paused: the gather's retry runs as soon as everything else waits.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pending_post_block::{OutcomeKind, UnsentEnding};
use shekyl_engine_state::pscan_cursor::PScanCursor;
use shekyl_engine_state::pscan_state::{MintLineageOutput, PScanState};
use shekyl_engine_state::PendingPostBlock;
use shekyl_types::{BlockCount, BlockHash, TxHash};
use tokio_util::sync::CancellationToken;

use super::super::test_fixtures::spawn_over;
use super::super::StakeEngineHandle;
use super::*;
use crate::engine::error::PersistenceError;
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::pending::{ReservationId, SnapshotId};
use crate::engine::pending_post_gate::{ForegroundSession, PendingPostGate, UserPendingPost};
use crate::engine::pscan::block_source::{BlockSource, BlockSourceError};
use crate::engine::pscan::cadence::ScanSchedule;
use crate::engine::pscan::task::{run_pscan_task, PScanConfig, PScanSlot, PScanStore};
use crate::engine::stake_persist::PersistedBondTicket;
use crate::engine::stake_services::Boxed;
use crate::engine::stake_stage::{StageNow, StageVerb};
use crate::engine::test_support::{funding_record, wire_tx_bytes};

const SLOT: PSlot = PSlot::from_raw(0);
const AMOUNT: u64 = 1_000;
const TIP: u64 = 500;

/// How one scripted gather pass ends, when it does not hold every shard.
enum Pass {
    Fails(DueBlock),
    /// Never: a node that does not answer.
    Hangs,
}

/// A wallet in memory. Every step that matters to the order of a funding is
/// written to `steps`.
struct Wallet {
    block: Mutex<PendingPostBlock>,
    steps: Mutex<Vec<&'static str>>,
    /// The passes to come; held once they run out.
    passes: Mutex<VecDeque<Pass>>,
    needed: AtomicU64,
    balance_short: AtomicBool,
    plan_save_fails: AtomicBool,
    not_sent: AtomicBool,
    /// When set, the build waits for this before it returns.
    build_held: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    stopped: Mutex<Option<(u32, PScanState)>>,
    gate: Arc<PendingPostGate>,
}

impl Wallet {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            block: Mutex::new(PendingPostBlock::empty()),
            steps: Mutex::default(),
            passes: Mutex::default(),
            needed: AtomicU64::new(AMOUNT),
            balance_short: AtomicBool::new(false),
            plan_save_fails: AtomicBool::new(false),
            not_sent: AtomicBool::new(false),
            build_held: Mutex::default(),
            stopped: Mutex::default(),
            gate: PendingPostGate::new(),
        })
    }

    fn with_passes(passes: impl IntoIterator<Item = Pass>) -> Arc<Self> {
        let wallet = Self::new();
        wallet.passes.lock().expect("passes").extend(passes);
        wallet
    }

    fn step(&self, step: &'static str) {
        self.steps.lock().expect("steps").push(step);
    }

    fn steps(&self) -> Vec<&'static str> {
        self.steps.lock().expect("steps").clone()
    }

    fn read<T>(&self, f: impl FnOnce(&PendingPostBlock) -> T) -> T {
        f(&self.block.lock().expect("block"))
    }

    fn write<T>(&self, f: impl FnOnce(&mut PendingPostBlock) -> T) -> T {
        f(&mut self.block.lock().expect("block"))
    }

    fn outcome(&self) -> Option<OutcomeKind> {
        self.read(|block| block.outcomes().first().map(|o| o.outcome))
    }

    fn services(self: &Arc<Self>) -> Arc<dyn StakeServices> {
        Arc::clone(self) as Arc<dyn StakeServices>
    }
}

impl StakeServices for Wallet {
    fn synced_height(&self) -> Boxed<'_, Result<Option<BlockHeight>, LedgerStopped>> {
        Box::pin(async move { Ok(Some(BlockHeight::from_raw(TIP))) })
    }

    fn foreground(&self) -> ForegroundSession {
        ForegroundSession::enter(UserPendingPost::Stake, &self.gate)
    }

    fn saved_stake(&self) -> Boxed<'_, Result<SavedStake, StakeError>> {
        Box::pin(async move { Ok(self.read(SavedStake::of)) })
    }

    fn save_unfunded(&self, stake: UnfundedStake) -> Boxed<'_, Result<(), StakeError>> {
        Box::pin(async move {
            self.write(|block| block.save_unfunded(stake))
                .then_some(())
                .ok_or(StakeError::BondInFlight)
        })
    }

    fn approve(
        &self,
        persona: PCanonicalId,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<(), StakeError>> {
        Box::pin(async move {
            let _changed = self.write(|block| block.approve_amount(&persona, amount));
            Ok(())
        })
    }

    fn end_unfunded(
        &self,
        persona: PCanonicalId,
        ending: UnfundedEnding,
        at: BlockHeight,
    ) -> Boxed<'_, Result<UnfundedEnd, StakeError>> {
        Box::pin(async move {
            Ok(self.write(|block| {
                if block.end_unfunded(&persona, ending, at).is_some() {
                    UnfundedEnd::Ended
                } else {
                    UnfundedEnd::Other(StageMismatch::of(block, None))
                }
            }))
        })
    }

    fn gather<'a>(
        &'a self,
        _posture: &'a PlannedPosture,
        progress: &'a (dyn Fn(ShardProgress) + Send + Sync),
    ) -> Boxed<'a, Result<(), DueBlock>> {
        Box::pin(async move {
            self.step("gather");
            progress(ShardProgress { held: 1, owed: 2 });
            let pass = self.passes.lock().expect("passes").pop_front();
            match pass {
                None => {
                    progress(ShardProgress { held: 2, owed: 2 });
                    Ok(())
                }
                Some(Pass::Fails(block)) => Err(block),
                Some(Pass::Hangs) => std::future::pending().await,
            }
        })
    }

    fn terms<'a>(
        &'a self,
        _posture: &'a PlannedPosture,
    ) -> Boxed<'a, Result<FundingTerms, StakeError>> {
        Box::pin(async move {
            Ok(FundingTerms {
                needed: AtomicUnits::from_raw(self.needed.load(Ordering::SeqCst)),
                funding_fee: AtomicUnits::ZERO,
                claimed: ChainCount::from_raw(TIP + 1),
            })
        })
    }

    fn stopped_records(&self) -> Boxed<'_, Result<Option<StoppedRecords>, StakeError>> {
        Box::pin(async move {
            Ok(self
                .stopped
                .lock()
                .expect("stopped")
                .clone()
                .map(|(slot, pscan)| StoppedRecords {
                    slots: BTreeSet::from([slot]),
                    pscan,
                    pending: PendingPostBlock::empty(),
                }))
        })
    }

    fn build_funding(
        &self,
        _destination: PersonaDestination,
        amount: AtomicUnits,
    ) -> Boxed<'_, Result<PendingTx, StakeError>> {
        Box::pin(async move {
            self.step("build");
            let held = self.build_held.lock().expect("build held").take();
            if let Some(held) = held {
                held.await.expect("the test lets the build go");
            }
            assert!(
                self.gate.foreground_in_flight(),
                "a funding is user work from its build on"
            );
            if self.balance_short.load(Ordering::SeqCst) {
                return Err(StakeError::FundingBuild(SendError::InsufficientFunds {
                    needed: amount.to_raw(),
                    available: 1,
                }));
            }
            Ok(PendingTx {
                id: ReservationId::new(7),
                built_at_height: BlockHeight::from_raw(TIP),
                built_at_tip_hash: BlockHash::from_bytes([1; 32]),
                fee_atomic_units: AtomicUnits::from_raw(1),
                snapshot_id: SnapshotId([2; 16]),
                tx_bytes: wire_tx_bytes(),
                recipients: Vec::new(),
                content_gen: 0,
                reference_height: BlockHeight::from_raw(TIP - 6),
            })
        })
    }

    fn discard(&self, _id: ReservationId) {
        self.step("discard");
    }

    fn record_bond(&self, slot: PSlot) -> Boxed<'_, Result<PersistedBondTicket, StakeError>> {
        Box::pin(async move {
            self.step("record bond");
            Ok(PersistedBondTicket::__test_only_forge(slot))
        })
    }

    fn record_funding(&self, plan: PendingBondPlan) -> Boxed<'_, Result<bool, StakeError>> {
        Box::pin(async move {
            self.step("record plan");
            if self.plan_save_fails.load(Ordering::SeqCst) {
                return Err(StakeError::State("the pending file was not saved".into()));
            }
            Ok(self.write(|block| block.fund(plan)).is_some())
        })
    }

    fn send_funding<'a>(
        &'a self,
        persona: PCanonicalId,
        _funding: &'a PendingTx,
        funding_tx: TxHash,
    ) -> Boxed<'a, FundingSent> {
        Box::pin(async move {
            self.step("send");
            assert_eq!(
                self.read(|b| b.plans().first().map(|p| (p.persona, p.funding_tx))),
                Some((persona, funding_tx)),
                "the plan names the funding before it is sent"
            );
            if self.not_sent.load(Ordering::SeqCst) {
                FundingSent::NotFollowed("the plan could not follow".into())
            } else {
                FundingSent::Sent
            }
        })
    }

    fn end_unpaid(&self, persona: PCanonicalId) -> Boxed<'_, ()> {
        Box::pin(async move {
            let at = BlockHeight::from_raw(TIP);
            let _ended = self.write(|b| b.end_plan(&persona, UnsentEnding::Unfunded, at));
        })
    }

    fn withdraw_plan(
        &self,
        persona: PCanonicalId,
        at: BlockHeight,
    ) -> Boxed<'_, Result<Withdrawal, WithdrawFailed>> {
        Box::pin(async move { Ok(self.write(|block| block.withdraw_plan(&persona, at))) })
    }

    fn record_stop(&self, _slot: PSlot) -> Boxed<'_, Result<(), PersistenceError>> {
        Box::pin(async move { Ok(()) })
    }
}

/// The whole funding, in its crash order.
const FUNDED: [&str; 5] = ["gather", "build", "record bond", "record plan", "send"];

async fn request(stake: &StakeEngineHandle, wallet: &Arc<Wallet>) -> Result<(), StakeError> {
    stake
        .request_stake(RequestStake {
            services: wallet.services(),
            slot: SLOT,
            posture: PlannedPosture::Market {
                shard_ids: vec![3, 9],
            },
            amount: AtomicUnits::from_raw(AMOUNT),
            admissible_from: None,
        })
        .await
}

async fn confirm(
    stake: &StakeEngineHandle,
    wallet: &Arc<Wallet>,
    amount: u64,
) -> Result<(), OpenStakeError> {
    stake
        .confirm_stake(ConfirmStake {
            services: wallet.services(),
            amount: AtomicUnits::from_raw(amount),
            needed: AtomicUnits::from_raw(wallet.needed.load(Ordering::SeqCst)),
            opening: stake.stake_progress().map(|progress| progress.opening),
        })
        .await
}

/// Wait until the published progress satisfies `seen`.
async fn until(
    stake: &StakeEngineHandle,
    what: &str,
    seen: impl Fn(Option<StakeProgress>) -> bool,
) -> Option<StakeProgress> {
    let mut progress = stake.progress.clone();
    let reached = tokio::time::timeout(
        std::time::Duration::from_secs(3_600),
        progress.wait_for(|p| seen(*p)),
    )
    .await;
    match reached {
        Ok(Ok(p)) => *p,
        other => panic!("{what}: {other:?}, last {:?}", stake.stake_progress()),
    }
}

async fn until_closed(stake: &StakeEngineHandle) {
    until(stake, "the stake is funded or ends", |p| p.is_none()).await;
}

/// The request answers once it is saved, with a shard still to come. Once
/// every shard is held the funding is built, recorded and sent, in that
/// order, and the plan stands.
///
/// Red edit: fund in `RequestStake`'s handler, or send before
/// `record_funding`.
#[tokio::test(start_paused = true)]
async fn a_stake_is_saved_at_once_and_funded_when_its_shards_are_held() {
    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::ShardUnavailable))]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    assert!(wallet.read(|b| b.unfunded().is_some()), "saved unfunded");
    assert!(!wallet.steps().contains(&"build"));

    let waiting = until(&stake, "the failed pass shows", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Gathering { wait: Some(_) }))
    })
    .await
    .expect("open");
    assert_eq!(
        match waiting.phase {
            OpenStakePhase::Gathering { wait } => wait,
            OpenStakePhase::Ready { .. } => None,
        },
        Some(GatherWait::Blocked(PlanWait::ShardUnavailable))
    );
    assert_eq!(waiting.shards, Some(ShardProgress { held: 1, owed: 2 }));

    until_closed(&stake).await;
    assert_eq!(wallet.steps(), [&["gather"], &FUNDED[..]].concat());
    let plan = wallet.read(|b| b.plans().first().cloned()).expect("a plan");
    assert_eq!(plan.p_slot, SLOT);
    assert_eq!(plan.planned_at, ChainCount::from_raw(TIP + 1));
    assert_eq!(plan.funded_through, BlockHeight::from_raw(TIP));
    assert!(!wallet.gate.foreground_in_flight());
    stake.shutdown().await;
}

/// Once a pass holds every shard the stake waits on nothing, so the last
/// pass's wait is not shown while the funding is built: a reader that acts
/// while the stake waits (a walk that mines blocks) would act under the
/// funding's proof.
///
/// Red edit: drop the `note_held` update from the gather.
#[tokio::test(start_paused = true)]
async fn a_held_pass_shows_no_wait_while_the_funding_is_built() {
    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::ShardUnavailable))]);
    let (release, held) = tokio::sync::oneshot::channel();
    *wallet.build_held.lock().expect("build held") = Some(held);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until(&stake, "the failed pass shows", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Gathering { wait: Some(_) }))
    })
    .await;
    while !wallet.steps().contains(&"build") {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert_eq!(
        stake.stake_progress().map(|p| p.phase),
        Some(OpenStakePhase::Gathering { wait: None })
    );

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), [&["gather"], &FUNDED[..]].concat());
    stake.shutdown().await;
}

/// The funding step says how long it took, part by part, and how many inputs
/// it spent: the stake engine's longest step (`OW-R2`) is read off a staker's
/// own log, on whatever device it runs.
///
/// Red edit: drop the `tracing::info!` from [`run_funding`](super::run_funding).
#[tokio::test(start_paused = true)]
async fn the_funding_step_logs_its_time_and_inputs() {
    #[derive(Clone, Default)]
    struct Log(Arc<Mutex<Vec<u8>>>);
    impl std::io::Write for Log {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("log").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    // This test's runtime has one thread, so the funding task runs on the
    // thread the subscriber is set on.
    let _subscriber = tracing::subscriber::set_default(subscriber);
    tracing::callsite::rebuild_interest_cache();

    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;

    let said = String::from_utf8(log.0.lock().expect("log").clone()).expect("text");
    let line = said
        .lines()
        .find(|line| line.contains("the stake's funding step is done"))
        .unwrap_or_else(|| panic!("the funding step is logged: {said}"));
    for field in ["build_ms=", "saves_ms=", "submit_ms=", "total_ms="] {
        assert!(line.contains(field), "{field} in {line}");
    }
    // The fake build's bytes are one coinbase: one input.
    assert!(line.contains("inputs=1"), "{line}");
}

/// A node whose chain has no block past the reorg depth: a sweep finishes
/// with nothing to scan.
struct NothingFinal;

impl BlockSource for NothingFinal {
    async fn tip_height(&self) -> Result<ChainCount, BlockSourceError> {
        Ok(ChainCount::from_raw(1))
    }

    async fn block_at(
        &self,
        height: BlockHeight,
    ) -> Result<Option<shekyl_scanner::ScannableBlock>, BlockSourceError> {
        panic!("no block is final, and {height:?} was asked for")
    }
}

/// A scan file nothing is written to.
struct NoScanFile;

impl PScanStore for NoScanFile {
    type Error = std::convert::Infallible;

    async fn load(&self) -> Result<Option<PScanState>, Self::Error> {
        Ok(None)
    }

    async fn save(&self, _state: &PScanState) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// One sweep at once, and no other.
struct OneSweep(bool);

impl ScanSchedule for OneSweep {
    async fn next_tick(&mut self) {
        if std::mem::replace(&mut self.0, true) {
            std::future::pending().await
        }
    }
}

/// A gather that found the staking scan behind looks again as soon as the
/// scan finishes a sweep, not at its own next look. On two timers of their
/// own a complete tree's gather can read the scan one block behind every
/// time.
///
/// Red edit: drop `stake.scan_swept()` from the scan loop, or the
/// `notify_one` from [`ScanSwept`]'s handler.
#[tokio::test(start_paused = true)]
async fn a_finished_scan_sweep_wakes_the_gather() {
    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::WalletBehind))]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until(&stake, "the scan is behind", |p| {
        p.is_some_and(|p| {
            p.phase
                == OpenStakePhase::Gathering {
                    wait: Some(GatherWait::Blocked(PlanWait::WalletBehind)),
                }
        })
    })
    .await;

    let behind = tokio::time::Instant::now();
    let cancel = CancellationToken::new();
    let scan = tokio::spawn(run_pscan_task(
        NothingFinal,
        stake.clone(),
        NoScanFile,
        OneSweep(false),
        PScanConfig {
            reorg_depth: BlockCount::from_raw(10),
            batch_blocks: 1,
        },
        None,
        (),
        cancel.clone(),
        PScanSlot::new().try_claim().expect("a fresh slot"),
    ));
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), [&["gather"], &FUNDED[..]].concat());
    assert!(
        behind.elapsed() < DEFAULT_PSCAN_CADENCE,
        "funded {:?} after the sweep, on the gather's own timer",
        behind.elapsed()
    );
    cancel.cancel();
    scan.await.expect("the scan ends");
    stake.shutdown().await;
}

/// SL-D19: a stake taken up from an earlier session gathers by itself and is
/// funded only after its owner agrees again.
/// Red edit: open a resumed stake approved.
#[tokio::test(start_paused = true)]
async fn a_resumed_stake_is_not_funded_until_its_owner_agrees_again() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let first = spawn_over(&[0, 1], &[], None);
    request(&first, &wallet).await.expect("saved");
    first.shutdown().await;

    let stake = spawn_over(&[0, 1], &[], None);
    stake
        .resume_stake(wallet.services())
        .await
        .expect("taken up");
    let ready = until(&stake, "every shard is held", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Ready { .. }))
    })
    .await
    .expect("open");
    assert_eq!(
        ready.phase,
        OpenStakePhase::Ready {
            amount: AtomicUnits::from_raw(AMOUNT)
        }
    );
    assert!(!wallet.steps().contains(&"build"), "{:?}", wallet.steps());

    confirm(&stake, &wallet, AMOUNT).await.expect("agreed");
    until_closed(&stake).await;
    assert!(wallet.read(|b| b.plans().len() == 1));
    stake.shutdown().await;
}

/// Once the owner has agreed, the stake no longer reads as waiting for them,
/// even while the pass that funds it is still running.
/// Red edit: leave the progress as it was in `ConfirmStake`'s handler.
#[tokio::test(start_paused = true)]
async fn an_agreed_stake_no_longer_asks_its_owner() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let first = spawn_over(&[0, 1], &[], None);
    request(&first, &wallet).await.expect("saved");
    first.shutdown().await;

    let stake = spawn_over(&[0, 1], &[], None);
    stake
        .resume_stake(wallet.services())
        .await
        .expect("taken up");
    until(&stake, "every shard is held", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Ready { .. }))
    })
    .await;

    wallet.passes.lock().expect("passes").push_back(Pass::Hangs);
    confirm(&stake, &wallet, AMOUNT).await.expect("agreed");
    let shown = stake.stake_progress().expect("not funded yet");
    assert_eq!(shown.phase, OpenStakePhase::Gathering { wait: None });
    assert!(!wallet.steps().contains(&"build"), "{:?}", wallet.steps());
    stake.shutdown().await;
}

/// A fee that rose while the shards were fetched withdraws the approval:
/// nothing is sent until the owner agrees to the new amount, and agreeing to
/// the old one refuses, naming what is needed.
/// Red edit: drop the `terms.needed > stake.amount` branch of `fund`.
#[tokio::test(start_paused = true)]
async fn a_stake_that_came_to_need_more_asks_again() {
    let wallet = Wallet::new();
    wallet.needed.store(AMOUNT + 500, Ordering::SeqCst);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    let ready = until(&stake, "it asks again", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Ready { .. }))
    })
    .await
    .expect("open");
    assert_eq!(
        ready.phase,
        OpenStakePhase::Ready {
            amount: AtomicUnits::from_raw(AMOUNT + 500)
        }
    );
    assert!(!wallet.steps().contains(&"build"));

    let refused = confirm(&stake, &wallet, AMOUNT)
        .await
        .expect_err("too little");
    assert!(
        matches!(
            refused,
            OpenStakeError::Stake(StakeError::AmountCannotBond { amount, required })
                if amount == AMOUNT && required == AMOUNT + 500
        ),
        "{refused:?}"
    );
    confirm(&stake, &wallet, AMOUNT + 500)
        .await
        .expect("agreed");
    until_closed(&stake).await;
    assert!(wallet.read(|b| b.plans().len() == 1));
    stake.shutdown().await;
}

/// `cancel` ends a stake whose gather never answers, without waiting for it,
/// and nothing was set aside. Afterwards there is none to cancel, and a
/// funded one names `unstake`.
/// Red edit: await the gather without aborting it.
#[tokio::test(start_paused = true)]
async fn cancel_ends_an_unfunded_stake_and_refuses_a_funded_one() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    tokio::time::timeout(
        std::time::Duration::from_secs(3_600),
        stake.cancel_stake(wallet.services()),
    )
    .await
    .expect("a cancel does not wait for the gather")
    .expect("cancelled");
    assert_eq!(wallet.outcome(), Some(OutcomeKind::Cancelled));
    assert_eq!(stake.stake_progress(), None);
    let idle = StageMismatch {
        stage: StageNow::Idle,
        verb: Some(StageVerb::Stake),
    };
    assert!(matches!(
        stake.cancel_stake(wallet.services()).await,
        Err(OpenStakeError::Stage(at)) if at == idle
    ));

    request(&stake, &wallet)
        .await
        .expect("the slot is free again");
    until_closed(&stake).await;
    let funded = StageMismatch {
        stage: StageNow::Pending,
        verb: Some(StageVerb::Unstake),
    };
    for refused in [
        stake.cancel_stake(wallet.services()).await,
        confirm(&stake, &wallet, AMOUNT).await,
    ] {
        assert!(
            matches!(refused, Err(OpenStakeError::Stage(at)) if at == funded),
            "{refused:?}"
        );
    }
    stake.shutdown().await;
}

/// A shard nobody holds, and a balance that no longer covers the stake, each
/// end it with its own outcome and nothing recorded for its persona.
/// Red edit: end both as `Cancelled`.
#[tokio::test(start_paused = true)]
async fn a_stake_that_cannot_be_funded_ends_with_its_cause() {
    let unheld = Wallet::with_passes([Pass::Fails(DueBlock::Unbondable)]);
    let short = Wallet::new();
    short.balance_short.store(true, Ordering::SeqCst);
    for (wallet, outcome) in [
        (unheld, OutcomeKind::Unheld),
        (short, OutcomeKind::BalanceShort),
    ] {
        let stake = spawn_over(&[0, 1], &[], None);
        request(&stake, &wallet).await.expect("saved");
        until_closed(&stake).await;
        assert_eq!(wallet.outcome(), Some(outcome));
        assert!(wallet.read(|b| b.unfunded().is_none() && b.plans().is_empty()));
        assert!(!wallet.steps().contains(&"record bond"));
        stake.shutdown().await;
    }
}

/// A plan that cannot be saved releases the built funding and leaves the
/// stake to be funded again, for the same persona: the bond record saved
/// before it is the crash between the two (SV-Q2).
/// Red edit: drop the discard on `record_funding`'s error.
#[tokio::test(start_paused = true)]
async fn a_funding_that_cannot_be_recorded_is_released_and_tried_again() {
    let wallet = Wallet::new();
    wallet.plan_save_fails.store(true, Ordering::SeqCst);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until(&stake, "the failed save shows", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Gathering { wait: Some(_) }))
    })
    .await;
    assert_eq!(
        wallet.steps(),
        ["gather", "build", "record bond", "record plan", "discard"]
    );
    assert!(wallet.read(|b| b.unfunded().is_some()));

    wallet.plan_save_fails.store(false, Ordering::SeqCst);
    until_closed(&stake).await;
    assert_eq!(&wallet.steps()[5..], FUNDED);
    assert_eq!(
        wallet.read(|b| b.plans().first().map(|p| p.p_slot)),
        Some(SLOT)
    );
    stake.shutdown().await;
}

/// A funding that was not sent ends its plan unfunded (SV-Q2).
/// Red edit: keep the plan on `NotFollowed`.
#[tokio::test(start_paused = true)]
async fn a_funding_that_was_not_sent_ends_the_plan() {
    let wallet = Wallet::new();
    wallet.not_sent.store(true, Ordering::SeqCst);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until_closed(&stake).await;
    assert_eq!(wallet.outcome(), Some(OutcomeKind::Unfunded));
    assert!(wallet.read(|b| b.plans().is_empty()));
    stake.shutdown().await;
}

/// A wallet that tried to close and stayed open goes on with the stake and
/// the approval it had: after the pause nothing gathers, and the resume funds
/// without asking again.
/// Red edit: drop the approval in `PauseGather`.
#[tokio::test(start_paused = true)]
async fn a_pause_stops_the_gather_and_keeps_the_approval() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until(&stake, "the gather runs", |p| {
        p.is_some_and(|p| p.shards.is_some())
    })
    .await;
    stake.pause_gather().await;
    tokio::time::sleep(DEFAULT_PSCAN_CADENCE * 3).await;
    assert_eq!(wallet.steps(), ["gather"], "nothing gathers while paused");

    stake
        .resume_stake(wallet.services())
        .await
        .expect("taken up");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), [&["gather"], &FUNDED[..]].concat());
    stake.shutdown().await;
}

/// A gather's result that was queued behind the pause funds nothing, so the
/// close that follows the pause meets no funding.
/// Red edit: drop `open.gather.is_some()` from `StakeEngine::gathered`.
#[tokio::test(start_paused = true)]
async fn a_result_queued_behind_a_pause_funds_nothing() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    stake.pause_gather().await;
    let persona = stake.stake_progress().expect("still open").persona;
    let next = stake
        .actor
        .ask(StakeGathered {
            persona,
            opening: stake.stake_progress().expect("still open").opening,
            result: GatherResult::Held(FundingTerms {
                needed: AtomicUnits::from_raw(AMOUNT),
                funding_fee: AtomicUnits::ZERO,
                claimed: ChainCount::from_raw(TIP + 1),
            }),
        })
        .await;
    assert!(matches!(next, Ok(GatherNext::Done)));
    assert!(!wallet.steps().contains(&"build"), "{:?}", wallet.steps());
    assert!(stake.stake_progress().is_some(), "the stake stays open");
    stake.shutdown().await;
}

/// The actor's stop waits for the gather to be gone, so the wallet's file and
/// stores are free once it has stopped.
/// Red edit: drop `forget_open_stake` from `on_stop`.
#[tokio::test(start_paused = true)]
async fn a_stopped_stake_engine_leaves_no_gather_behind() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    until(&stake, "the gather runs", |p| {
        p.is_some_and(|p| p.shards.is_some())
    })
    .await;
    stake.shutdown().await;
    assert_eq!(
        Arc::strong_count(&wallet),
        1,
        "the gather still holds the wallet"
    );
}

/// No funding overlaps the drain of a stopped persona's funds
/// (`ARCHIVAL_BOND_POST_DELAY.md` §3.6): with its shards held the stake waits
/// for them, says so, and is funded once they are gone.
/// Red edit: take `Ok(true)` as `Ok(false)` in `order_funding`.
#[tokio::test(start_paused = true)]
async fn a_funding_waits_for_an_earlier_stakes_funds() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let stopped = stake
        .persona_canonical_id(PSlot::from_raw(1))
        .await
        .expect("held");
    let exited = PScanState::new(
        PScanCursor::genesis(),
        BTreeMap::new(),
        BTreeMap::from([(stopped, shekyl_types::SettlementEpoch::from_raw(1))]),
        Vec::new(),
        vec![funding_record(
            1,
            9,
            10,
            500,
            MintLineageOutput::BondPostChange,
        )],
        Vec::new(),
        BTreeMap::new(),
    );
    *wallet.stopped.lock().expect("stopped") = Some((1, exited));
    request(&stake, &wallet).await.expect("saved");
    let waiting = until(&stake, "it waits for the funds", |p| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Gathering { wait: Some(_) }))
    })
    .await
    .expect("open");
    assert_eq!(
        waiting.phase,
        OpenStakePhase::Gathering {
            wait: Some(GatherWait::FundsReturning)
        }
    );
    assert!(!wallet.steps().contains(&"build"));

    *wallet.stopped.lock().expect("stopped") = None;
    until_closed(&stake).await;
    assert!(wallet.read(|b| b.plans().len() == 1));
    stake.shutdown().await;
}

/// A second stake refuses while one is open, and the open one is untouched.
/// Red edit: `forget_open_stake` before the save.
#[tokio::test(start_paused = true)]
async fn a_second_stake_refuses_and_leaves_the_first_gathering() {
    let wallet = Wallet::with_passes([Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    let refused = request(&stake, &wallet).await.expect_err("one at a time");
    assert!(matches!(refused, StakeError::BondInFlight), "{refused:?}");
    assert!(stake.stake_progress().is_some());
    stake.shutdown().await;
}

/// A gather result from an opening a cancel replaced does not fund or end
/// the stake that took its persona. Red edit: match the result on the
/// persona alone.
#[tokio::test(start_paused = true)]
async fn a_replaced_opening_ignores_the_gather_it_replaced() {
    let wallet = Wallet::with_passes([Pass::Hangs, Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("saved");
    let first = stake.stake_progress().expect("open").opening;
    stake
        .cancel_stake(wallet.services())
        .await
        .expect("cancelled");
    request(&stake, &wallet).await.expect("saved again");
    let second = stake.stake_progress().expect("open").opening;
    assert_ne!(first, second);
    let persona = stake.stake_progress().expect("open").persona;

    let stale = |result| async {
        stake
            .actor
            .ask(StakeGathered {
                persona,
                opening: first,
                result,
            })
            .await
    };
    let held = stale(GatherResult::Held(FundingTerms {
        needed: AtomicUnits::from_raw(AMOUNT),
        funding_fee: AtomicUnits::ZERO,
        claimed: ChainCount::from_raw(TIP + 1),
    }))
    .await;
    assert!(matches!(held, Ok(GatherNext::Done)));
    assert!(!wallet.steps().contains(&"build"), "{:?}", wallet.steps());
    assert!(wallet.read(|block| block.unfunded().is_some()));

    let unheld = stale(GatherResult::Unheld).await;
    assert!(matches!(unheld, Ok(GatherNext::Done)));
    assert!(
        wallet.read(|block| block.unfunded().is_some()),
        "an old unheld result does not end the replacement"
    );
    stake.shutdown().await;
}

/// A confirm that read an opening the stake has since left does not write
/// its amount onto the replacement. Red edit: approve on the persona alone.
#[tokio::test(start_paused = true)]
async fn a_confirm_for_an_opening_that_ended_does_not_approve_the_next() {
    let wallet = Wallet::with_passes([Pass::Hangs, Pass::Hangs]);
    let stake = spawn_over(&[0, 1], &[], None);
    request(&stake, &wallet).await.expect("first");
    let first = stake.stake_progress().expect("open").opening;
    stake
        .cancel_stake(wallet.services())
        .await
        .expect("cancelled");
    request(&stake, &wallet).await.expect("second");
    let saved = wallet.read(|block| block.unfunded().expect("the replacement").amount);
    let refused = stake
        .confirm_stake(ConfirmStake {
            services: wallet.services(),
            amount: AtomicUnits::from_raw(1),
            needed: AtomicUnits::from_raw(1),
            opening: Some(first),
        })
        .await;
    assert!(matches!(refused, Err(OpenStakeError::Superseded)));
    assert_eq!(
        wallet.read(|block| block.unfunded().expect("untouched").amount),
        saved
    );
    stake.shutdown().await;
}

/// Hold the next funding's build until the returned sender is used or
/// dropped, and wait until the build has started.
async fn hold_the_build(
    wallet: &Arc<Wallet>,
    stake: &StakeEngineHandle,
) -> tokio::sync::oneshot::Sender<()> {
    let (release, held) = tokio::sync::oneshot::channel();
    *wallet.build_held.lock().expect("build held") = Some(held);
    request(stake, wallet).await.expect("saved");
    while !wallet.steps().contains(&"build") {
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    release
}

/// The stake engine answers while a funding is built: the funding's proof
/// runs in a task of its own, never in a handler (`OWNERSHIP_ROUND.md`
/// `OW-R5`, package 3), so nothing in the mailbox waits behind it.
/// Red edit: await `run_funding` in `start_funding` instead of spawning it.
#[tokio::test(start_paused = true)]
async fn the_stake_engine_answers_while_a_funding_is_built() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.resume_stake(wallet.services()),
    )
    .await
    .expect("answered while the funding is built")
    .expect("the open stake goes on");

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// A pause that comes while a funding is built answers once the funding is
/// sent, so the close that follows meets no funding half made.
/// Red edit: answer the pause at once in `PauseGather`'s handler.
#[tokio::test(start_paused = true)]
async fn a_pause_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let pause = stake.pause_gather();
    tokio::pin!(pause);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut pause)
            .await
            .is_err(),
        "the pause answered with the funding half made"
    );

    release.send(()).expect("the build waits");
    pause.await;
    assert_eq!(wallet.steps(), FUNDED);
    assert_eq!(stake.stake_progress(), None);
    stake.shutdown().await;
}

/// A cancel while the funding is built ends the stake at once, and the
/// funding is released when it is built: never recorded, never sent.
/// Red edit: drop the release from `record_built`'s opening check.
#[tokio::test(start_paused = true)]
async fn a_stake_cancelled_while_its_funding_is_built_releases_it() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.cancel_stake(wallet.services()),
    )
    .await
    .expect("a cancel does not wait for the build")
    .expect("cancelled");
    assert_eq!(wallet.outcome(), Some(OutcomeKind::Cancelled));

    release.send(()).expect("the build waits");
    // The pause answers once the funding is settled.
    stake.pause_gather().await;
    assert_eq!(wallet.steps(), ["gather", "build", "discard"]);
    assert!(wallet.read(|b| b.plans().is_empty()));
    stake.shutdown().await;
}

/// The actor's stop leaves no funding behind, so the wallet's file and
/// stores are free once it has stopped.
/// Red edit: drop `stop_funding` from `on_stop`.
#[tokio::test(start_paused = true)]
async fn a_stopped_stake_engine_leaves_no_funding_behind() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    stake.shutdown().await;
    assert_eq!(
        Arc::strong_count(&wallet),
        1,
        "the funding still holds the wallet"
    );
    drop(release);
}

/// A withdrawal that comes while a funding is made waits for it, so it never
/// lands between the funding's record and its send: it then withdraws the
/// plan the funding made.
/// Red edit: withdraw at once in `WithdrawPlan`'s handler.
#[tokio::test(start_paused = true)]
async fn a_withdrawal_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let persona = stake.stake_progress().expect("open").persona;
    let withdraw = stake.withdraw_plan(WithdrawPlan {
        services: wallet.services(),
        persona,
        at: BlockHeight::from_raw(TIP),
    });
    tokio::pin!(withdraw);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut withdraw)
            .await
            .is_err(),
        "the withdrawal met a funding half made"
    );

    release.send(()).expect("the build waits");
    let withdrawn = withdraw.await.expect("saved");
    assert!(
        matches!(withdrawn, Withdrawal::Withdrawn(_)),
        "{withdrawn:?}"
    );
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}

/// A funding task that panics stops the stake engine, as a panic in its own
/// handler would, and what waited behind the funding is let go rather than
/// left waiting.
/// Red edit: tell `FundingSettled` with `panicked: false` in `start_funding`.
#[tokio::test(start_paused = true)]
async fn a_funding_that_panics_stops_the_stake_engine() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let pause = stake.pause_gather();
    tokio::pin!(pause);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut pause)
            .await
            .is_err(),
        "the pause waits for the funding"
    );
    // The held build panics on its dropped release.
    drop(release);
    tokio::time::timeout(std::time::Duration::from_secs(60), pause)
        .await
        .expect("the pause is let go");
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        stake.actor.wait_for_shutdown(),
    )
    .await
    .expect("the stake engine stopped");
    assert!(!wallet.steps().contains(&"record plan"));
}

/// An agreement to a new amount while the funding is built releases that
/// funding and funds the stake again for what the owner agreed to.
/// Red edit: take any unfunded stake of the persona as unchanged in
/// `record_built`.
#[tokio::test(start_paused = true)]
async fn a_new_agreement_while_the_funding_is_built_funds_it_again() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    tokio::time::timeout(
        std::time::Duration::from_secs(60),
        confirm(&stake, &wallet, AMOUNT + 500),
    )
    .await
    .expect("a confirm does not wait for the build")
    .expect("agreed");

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    assert_eq!(
        wallet.steps(),
        [&["gather", "build", "discard"], &FUNDED[..]].concat()
    );
    stake.shutdown().await;
}

/// A stake opened while an ended one's funding is still built waits for it,
/// and shows why: one funding at a time, so no input is spent twice.
/// Red edit: drop the in-flight check from `StakeEngine::gathered`.
#[tokio::test(start_paused = true)]
async fn a_stake_opened_while_another_funding_is_built_waits_for_it() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    stake
        .cancel_stake(wallet.services())
        .await
        .expect("cancelled");
    request(&stake, &wallet).await.expect("saved again");
    until(&stake, "the new stake shows its wait", |p| {
        p.is_some_and(|p| {
            p.phase
                == OpenStakePhase::Gathering {
                    wait: Some(GatherWait::BalanceNotReady),
                }
        })
    })
    .await;
    let builds = |steps: &[&str]| steps.iter().filter(|step| **step == "build").count();
    assert_eq!(builds(&wallet.steps()), 1, "{:?}", wallet.steps());

    release.send(()).expect("the build waits");
    until_closed(&stake).await;
    let steps = wallet.steps();
    assert_eq!(builds(&steps), 2, "{steps:?}");
    assert_eq!(steps.iter().filter(|step| **step == "discard").count(), 1);
    assert!(steps.ends_with(&FUNDED[1..]), "{steps:?}");
    stake.shutdown().await;
}

/// A persona's stop that comes while a funding is made waits for it, so it
/// never lands between the funding's record and its send.
/// Red edit: stop at once in `StopPersona`'s handler.
#[tokio::test(start_paused = true)]
async fn a_stop_waits_for_the_funding_being_made() {
    let wallet = Wallet::new();
    let stake = spawn_over(&[0, 1], &[], None);
    let release = hold_the_build(&wallet, &stake).await;
    let stop = stake.stop_persona(wallet.services(), PSlot::from_raw(1));
    tokio::pin!(stop);
    assert!(
        tokio::time::timeout(std::time::Duration::from_secs(60), &mut stop)
            .await
            .is_err(),
        "the stop met a funding half made"
    );

    release.send(()).expect("the build waits");
    stop.await.expect("running").expect("saved");
    assert_eq!(wallet.steps(), FUNDED);
    stake.shutdown().await;
}
