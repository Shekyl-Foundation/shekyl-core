// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The open stake, from its request to its funding, driven through the real
//! stake actor over a scripted wallet ([`Wallet`]).
//!
//! Time is paused: the gather's retry runs as soon as everything else waits.

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use shekyl_crypto_pq::archival_p::PersonaDestination;
use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_engine_state::{PlanWait, PlannedPosture, UnfundedStake};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, ChainCount};
use shekyl_units::AtomicUnits;
use tokio_util::sync::CancellationToken;

use super::super::test_fixtures::spawn_over;
use super::super::StakeEngineHandle;
use super::*;
use crate::engine::bond_due::DueBlock;
use crate::engine::ledger_owner::LedgerStopped;
use crate::engine::pending::{PendingTx, ReservationId, SnapshotId};
use crate::engine::pending_post_gate::{ForegroundSession, PendingPostGate, UserPendingPost};
use crate::engine::pscan::block_source::{BlockSource, BlockSourceError};
use crate::engine::pscan::cadence::ScanSchedule;
use crate::engine::pscan::start::DEFAULT_PSCAN_CADENCE;
use crate::engine::pscan::task::{run_pscan_task, PScanConfig, PScanSlot, PScanStore};
use crate::engine::stake_services::{Boxed, FundingTerms, StakeServices, StoppedRecords};
use crate::engine::test_support::wire_tx_bytes;

const SLOT: PSlot = PSlot::from_raw(0);
const AMOUNT: u64 = 1_000;
const TIP: u64 = 500;

/// How one scripted gather pass ends, when it does not hold every shard.
enum Pass {
    Fails(DueBlock),
}

/// A wallet in memory. Every step that matters to the order of a funding is
/// written to `steps`.
struct Wallet {
    steps: Mutex<Vec<&'static str>>,
    /// The passes to come; held once they run out.
    passes: Mutex<VecDeque<Pass>>,
    needed: AtomicU64,
    balance_short: AtomicBool,
    /// When set, the build waits for this before it returns.
    build_held: Mutex<Option<tokio::sync::oneshot::Receiver<()>>>,
    stopped: Mutex<Option<(u32, PScanState, PendingPostBlock)>>,
    gate: Arc<PendingPostGate>,
}

impl Wallet {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            steps: Mutex::default(),
            passes: Mutex::default(),
            needed: AtomicU64::new(AMOUNT),
            balance_short: AtomicBool::new(false),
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
                .map(|(slot, pscan, pending)| StoppedRecords {
                    slots: BTreeSet::from([slot]),
                    pscan,
                    pending,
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
            // A build dropped before it returns releases what it reserved,
            // as the wallet's own does.
            let unfinished = Unfinished(self, "build dropped");
            let held = self.build_held.lock().expect("build held").take();
            if let Some(held) = held {
                held.await.expect("the test lets the build go");
            }
            std::mem::forget(unfinished);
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
}

/// A step dropped before it returned writes `self.1`.
struct Unfinished<'a>(&'a Wallet, &'static str);

impl Drop for Unfinished<'_> {
    fn drop(&mut self) {
        self.0.step(self.1);
    }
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
/// time. The gather is the owner's round, hosted in the stake engine: the
/// sweep's end pokes the owner, and the owner its round.
///
/// Red edit: drop `stake.scan_swept()` from the scan loop, or the
/// `notify_one` from `Owner::poke_gather`.
#[tokio::test(start_paused = true)]
async fn a_finished_scan_sweep_wakes_the_gather() {
    use crate::engine::stake_engine::owner_test_world::{host, TestSources, TestWorld};
    use crate::engine::stake_lifecycle::{Done, Reply, Tick, WorldEvent};

    let wallet = Wallet::with_passes([Pass::Fails(DueBlock::Wait(PlanWait::WalletBehind))]);
    let stake = spawn_over(&[0, 1], &[], None);
    let sources = TestSources {
        snapshot: Tick {
            tip: ChainCount::from_raw(TIP),
            ..Tick::default()
        },
        ..TestSources::default()
    };
    host(&stake, &sources, TestWorld::gathering(wallet.services())).await;
    let unfunded = UnfundedStake {
        p_slot: SLOT,
        persona: stake.persona_canonical_id(SLOT).await.expect("held"),
        posture: PlannedPosture::Market {
            shard_ids: vec![3, 9],
        },
        amount: AtomicUnits::from_raw(AMOUNT),
        admissible_from: None,
    };
    let saved = stake
        .ask_owner(move |ask| WorldEvent::Stake {
            ask,
            stake: unfunded,
        })
        .await
        .expect("the owner is hosted");
    assert!(
        matches!(saved, Reply::Done(Done::Saved { .. })),
        "{saved:?}"
    );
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
    // The second pass holds every shard: the round shows it at once.
    until(&stake, "the gather looked again", |p| {
        p.is_some_and(|p| {
            !matches!(
                p.phase,
                OpenStakePhase::Gathering {
                    wait: Some(GatherWait::Blocked(PlanWait::WalletBehind)),
                }
            )
        })
    })
    .await;
    assert_eq!(
        wallet
            .steps()
            .iter()
            .filter(|step| **step == "gather")
            .count(),
        2,
        "one pass behind, one after the sweep: {:?}",
        wallet.steps()
    );
    assert!(
        behind.elapsed() < DEFAULT_PSCAN_CADENCE,
        "looked again {:?} after the sweep, on the gather's own timer",
        behind.elapsed()
    );
    cancel.cancel();
    scan.await.expect("the scan ends");
    stake.shutdown().await;
}

/// Once the owner has agreed to the amount, the staking read no longer
/// says the stake is ready for their agreement, through the funding's
/// build: it reads as gathering until the plan is saved. A stake still
/// shown as ready asks the owner to agree again, and a second agreement
/// ends the funding being built and starts it over.
///
/// Red edit: drop the `GatherShows::Agreed` from the agreement's commit
/// (`stake_lifecycle/open.rs`, `gathering`), and the stake reads ready
/// while its funding builds.
#[tokio::test(start_paused = true)]
async fn an_agreed_stake_no_longer_asks_for_the_agreement() {
    use crate::engine::stake_engine::owner_test_world::{host, TestSources, TestWorld};
    use crate::engine::stake_lifecycle::{Done, OpeningId, Reply, Tick, WorldEvent};

    let ready = |p: Option<StakeProgress>| {
        p.is_some_and(|p| matches!(p.phase, OpenStakePhase::Ready { .. }))
    };
    // The stake costs more than the amount asked for, so its first held
    // pass asks the owner to agree to the need. A stake whose amount covers
    // its need is agreed from the start and asks nothing.
    const NEED: u64 = AMOUNT + 1;
    let wallet = Wallet::new();
    wallet.needed.store(NEED, Ordering::SeqCst);
    // The build waits, so the stake stays unfunded while the test reads it.
    let (_let_go, held) = tokio::sync::oneshot::channel();
    *wallet.build_held.lock().expect("build held") = Some(held);
    let stake = spawn_over(&[0, 1], &[], None);
    let sources = TestSources {
        snapshot: Tick {
            tip: ChainCount::from_raw(TIP),
            ..Tick::default()
        },
        ..TestSources::default()
    };
    host(&stake, &sources, TestWorld::gathering(wallet.services())).await;
    let unfunded = UnfundedStake {
        p_slot: SLOT,
        persona: stake.persona_canonical_id(SLOT).await.expect("held"),
        posture: PlannedPosture::Market {
            shard_ids: vec![3, 9],
        },
        amount: AtomicUnits::from_raw(AMOUNT),
        admissible_from: None,
    };
    let saved = stake
        .ask_owner(move |ask| WorldEvent::Stake {
            ask,
            stake: unfunded,
        })
        .await
        .expect("the owner is hosted");
    assert!(
        matches!(saved, Reply::Done(Done::Saved { .. })),
        "{saved:?}"
    );
    let asked = until(&stake, "the stake asks for the agreement", ready)
        .await
        .expect("a stake shows its progress");
    assert_eq!(
        asked.phase,
        OpenStakePhase::Ready {
            amount: AtomicUnits::from_raw(NEED)
        },
        "the agreement asked for is the need"
    );

    let agreed = stake
        .ask_owner(move |ask| WorldEvent::Confirm {
            ask,
            opening: OpeningId(asked.opening),
            amount: AtomicUnits::from_raw(NEED),
        })
        .await
        .expect("the owner is hosted");
    assert!(matches!(agreed, Reply::Done(Done::Agreed)), "{agreed:?}");
    until(&stake, "the agreed stake asks for no agreement", |p| {
        !ready(p)
    })
    .await;

    tokio::time::timeout(std::time::Duration::from_secs(3_600), async {
        while !wallet.steps().contains(&"build") {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("the funding builds: {:?}", wallet.steps()));
    assert!(
        !ready(stake.stake_progress()),
        "while its funding builds: {:?}",
        stake.stake_progress()
    );
    stake.shutdown().await;
}
