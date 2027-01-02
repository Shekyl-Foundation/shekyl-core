// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The persona scan feeds the stake lifecycle's owner (`STAKE_LIFECYCLE.md`
//! §5.4 `T1`, §6.0 "Spawn").
//!
//! At the end of each sweep the scan hands this feed its tip and the saved
//! scan's evidence. The feed adds what the other owners hold (the ledger's
//! verified height and reorg window, its serving ends, the serving lane's
//! reading of each persona's onion and host) and the tick's dispersal
//! draw, and gives the owner the tick.
//!
//! The scan's start loads the owner, before any sweep and before a user's
//! ask can reach it (§6.0 "Spawn"). Its one tick is the wallet as it was
//! saved: the saved scan's evidence, at the count of blocks the wallet has
//! verified itself, the later of the ledger's and the saved scan's. It asks
//! the node nothing, so a wallet whose node cannot be reached still answers
//! its asks: a plan is withdrawn with no dial. A wallet that has verified
//! no block has no height to write an ending at, and is not loaded here:
//! its asks are refused as not synced until its first sweep loads it, at
//! that sweep's tip. The feed reads every load source here, and the stake
//! engine hosts the loaded owner in one message
//! (`stake_engine/owner_host.rs`). An owner that is closed, or whose load
//! failed, is loaded again at the next sweep, with that sweep's tick.
//!
//! The pending records are not read from the file here: the wallet's open
//! read it once (`stake_lifecycle/opened.rs`), and the feed loads from
//! what the stake engine publishes, the open's records and then each
//! record the owner wrote. A load that fails is told to the stake engine
//! with its cause, and staking asks are refused with that cause until a
//! load holds.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::Duration;

use shekyl_engine_state::pscan_state::PScanState;
use shekyl_engine_state::PendingPostBlock;
use shekyl_standoff::draw::bounded_uniform;
use shekyl_types::{BlockCount, ChainCount, PCanonicalId, PSlot};
use tokio_util::sync::CancellationToken;

use super::super::ledger_owner::LedgerHandle;
use super::super::owner_world::OwnerWorld;
use super::super::stake_engine::owner_host::HostOwner;
use super::super::stake_engine::serving::lane::ServingLane;
use super::super::stake_engine::StakeEngineHandle;
use super::super::stake_lifecycle::{spawn, LoadSources, SpawnError, Tick};
use super::super::stake_timing::OsRngGapAdapter;
use super::dispatch::{DispatchError, DispatchTick, TickEvidence};
use super::end_date::StakeScan;
use super::start::{load_pscan_state, SealedFiles};

/// Builds the owner's world once the feed has loaded its host: the world
/// holds the engine weakly, so only the engine's own start can make it.
pub(crate) type MakeWorld = Box<dyn Fn() -> Arc<dyn OwnerWorld> + Send + Sync>;

/// The persona scan's feed of the owner: the production [`DispatchTick`].
pub(crate) struct OwnerFeed {
    stake: StakeEngineHandle,
    ledger: LedgerHandle,
    serving: ServingLane,
    files: SealedFiles,
    world: MakeWorld,
    /// The session's reorg depth, the one the owner's rounds read.
    reorg_depth: BlockCount,
    /// The tick interval: a tick's one send is dispersed below it.
    dispersal_bound: Duration,
    /// Why the last load failed, logged once until it changes.
    failed: Option<String>,
}

impl OwnerFeed {
    /// The feed over the wallet's stake engine, ledger, serving lane and
    /// staking files.
    pub(crate) fn new(
        stake: StakeEngineHandle,
        ledger: LedgerHandle,
        serving: ServingLane,
        files: SealedFiles,
        world: MakeWorld,
        reorg_depth: BlockCount,
        dispersal_bound: Duration,
    ) -> Self {
        Self {
            stake,
            ledger,
            serving,
            files,
            world,
            reorg_depth,
            dispersal_bound,
            failed: None,
        }
    }

    /// Load the owner at the scan's start from the saved scan `saved`
    /// (module docs). A wallet that has verified no block is not loaded. A
    /// load that fails is kept by the stake engine, and the first sweep
    /// loads again.
    pub(crate) async fn load_at_start(&mut self, saved: Option<&PScanState>) {
        let scan = StakeScan::from_saved(saved);
        let retired: BTreeSet<PCanonicalId> = saved
            .map(|state| {
                state
                    .retired_records()
                    .iter()
                    .map(|record| record.p_canonical_id)
                    .collect()
            })
            .unwrap_or_default();
        let loaded = match self.verified_count(saved).await {
            Ok(None) => {
                tracing::debug!(
                    "staking: the wallet has verified no block; the first sweep loads the \
                     stake lifecycle's owner"
                );
                return;
            }
            Ok(Some(tip)) => match self.tick(tip, &scan, &retired).await {
                Ok(mut snapshot) => {
                    // This tip is the wallet's own count, and no node was
                    // asked. A stopped persona's serving end is the tip a
                    // synchronized node gave once its host was down (Rick,
                    // 2026-12-23), so this tick shows no host as down: the
                    // first sweep, at the node's tip, records the end.
                    snapshot.serving_down.clear();
                    self.load(snapshot).await
                }
                Err(error) => Err(error),
            },
            Err(error) => Err(error),
        };
        if let Err(error) = loaded {
            tracing::warn!(
                %error,
                "staking: the stake lifecycle's owner did not load at the scan's start; the \
                 first sweep loads it"
            );
        }
    }

    /// The count of blocks the wallet has verified itself: the later of
    /// the ledger's and the saved scan's, whose saved frontier is
    /// exclusive. `None` when neither has verified a block.
    async fn verified_count(
        &self,
        saved: Option<&PScanState>,
    ) -> Result<Option<ChainCount>, DispatchError> {
        let ledger = self
            .ledger
            .snapshot()
            .await?
            .synced_height
            .and_then(ChainCount::with_tip);
        let scan = saved.map(|state| ChainCount::from_next_height(state.synced_height()));
        Ok(ledger.max(scan).filter(|count| count.tip().is_some()))
    }

    /// The tick at `tip`: the scan's evidence and the other owners'
    /// readings, one reading of each.
    async fn tick(
        &self,
        tip: ChainCount,
        scan: &StakeScan,
        retired: &BTreeSet<PCanonicalId>,
    ) -> Result<Tick, DispatchError> {
        let ledger = self.ledger.snapshot().await?;
        let serving_ends: BTreeMap<PSlot, _> = self
            .ledger
            .serving_ends()
            .await?
            .into_iter()
            .filter_map(|(slot, end)| end.map(|end| (PSlot::from_raw(slot), end)))
            .collect();
        let stopped: BTreeSet<PSlot> = self
            .ledger
            .stopped_slots()
            .await?
            .into_iter()
            .map(PSlot::from_raw)
            .collect();
        let mut serving_down = BTreeSet::new();
        for slot in &stopped {
            if self.serving.wait_down(*slot, Duration::ZERO).await {
                serving_down.insert(*slot);
            }
        }
        // The lane holds one persona's host at most; only its onion can be
        // confirmed.
        let onion_up = self
            .serving
            .held_slot()
            .filter(|slot| self.serving.onion_confirmed(*slot))
            .into_iter()
            .collect();
        Ok(Tick {
            tip,
            scan: scan.clone(),
            retired: retired.clone(),
            ledger,
            onion_up,
            serving_down,
            serving_ends,
            stopped,
            dispersal: self.dispersal(),
        })
    }

    /// `ARCHIVAL_BOND_WI3_DISPATCH.md` §3.2: a uniform delay below the tick
    /// interval, fresh from the OS for each tick.
    fn dispersal(&self) -> Duration {
        let bound_ms = u64::try_from(self.dispersal_bound.as_millis()).unwrap_or(u64::MAX);
        if bound_ms == 0 {
            return Duration::ZERO;
        }
        Duration::from_millis(bounded_uniform(&mut OsRngGapAdapter, bound_ms - 1))
    }

    /// Load the owner with `snapshot` as its one tick, and host it.
    async fn load(&mut self, snapshot: Tick) -> Result<(), DispatchError> {
        let sources = match Sources::read(self, snapshot).await {
            Ok(sources) => sources,
            Err(error) => {
                self.load_failed(&error).await;
                return Ok(());
            }
        };
        let (host, effects) = match spawn(&sources).await {
            Ok(loaded) => loaded,
            Err(error) => {
                self.load_failed(&error).await;
                return Ok(());
            }
        };
        self.failed = None;
        let world = (self.world)();
        if self
            .stake
            .host_owner(HostOwner {
                host,
                effects,
                world,
            })
            .await
        {
            tracing::info!("staking: the stake lifecycle's owner is loaded");
        }
        Ok(())
    }

    /// A load failed: the stake engine keeps its cause, which staking asks
    /// are refused with until a load holds, and it is logged once until it
    /// changes. The next sweep loads again.
    async fn load_failed(&mut self, error: &SpawnError) {
        let cause = error.to_string();
        if self.failed.as_ref() == Some(&cause) {
            return;
        }
        if let Some(fault) = error.fault() {
            self.stake.owner_load_failed(fault).await;
        }
        tracing::error!(
            %error,
            "staking: the stake lifecycle's owner did not load; staking asks are refused \
             with this cause until it does, and the next sweep loads it again"
        );
        self.failed = Some(cause);
    }
}

impl DispatchTick for OwnerFeed {
    async fn on_tick(
        &mut self,
        tip: ChainCount,
        evidence: TickEvidence<'_>,
        _cancel: &CancellationToken,
    ) -> Result<(), DispatchError> {
        let tick = self.tick(tip, evidence.scan, evidence.retired).await?;
        if !self.stake.owner_tick(Box::new(tick.clone())).await {
            self.load(tick).await?;
        }
        // `E1`: while the lane is down, each tick says so; only a plan that
        // waited for the drop takes the gap drawn for it, once.
        if self.serving.is_down() {
            self.stake.serving_lane_down();
        }
        Ok(())
    }
}

/// Every load source, read before the owner's first event (§6.0).
struct Sources {
    pending: Arc<PendingPostBlock>,
    bonded: Vec<PSlot>,
    stopped: BTreeSet<PSlot>,
    ids: BTreeMap<PSlot, PCanonicalId>,
    released: BTreeSet<PCanonicalId>,
    retired: BTreeSet<PCanonicalId>,
    snapshot: Tick,
    reorg_depth: BlockCount,
}

impl Sources {
    /// Read each source once: the pending records the stake engine
    /// publishes (the open's read of the file, then each save; never the
    /// file), the ledger's bonded and stopped slots, the personas the stake
    /// engine holds at them, and the saved scan's matched releases and
    /// retired records. Who serves is the owner's to read from them
    /// (`stake_lifecycle/serving.rs`).
    async fn read(feed: &OwnerFeed, snapshot: Tick) -> Result<Self, SpawnError> {
        let pending = feed.stake.records().map_err(SpawnError::Pending)?;
        let bonded: Vec<PSlot> = feed
            .ledger
            .bonded_slots()
            .await
            .map_err(|_| SpawnError::LedgerStopped)?
            .into_iter()
            .map(PSlot::from_raw)
            .collect();
        let stopped = feed
            .ledger
            .stopped_slots()
            .await
            .map_err(|_| SpawnError::LedgerStopped)?
            .into_iter()
            .map(PSlot::from_raw)
            .collect();
        let slots = bonded.iter().map(|slot| slot.index()).collect();
        let read = feed.stake.read_canonical_ids(&slots).await;
        if let Some((slot, error)) = read.unread.first() {
            tracing::warn!(%error, p_slot = slot.index(), "staking: a bonded persona's id could not be read");
        }
        let scanned = load_pscan_state(feed.files.clone())
            .await
            .map_err(|e| SpawnError::Scan(e.to_string()))?;
        let (released, retired) = scanned.as_ref().map_or_else(Default::default, |state| {
            (
                state.pending_releases().keys().copied().collect(),
                state
                    .retired_records()
                    .iter()
                    .map(|record| record.p_canonical_id)
                    .collect(),
            )
        });
        Ok(Self {
            pending,
            bonded,
            stopped,
            ids: read.ids,
            released,
            retired,
            snapshot,
            reorg_depth: feed.reorg_depth,
        })
    }
}

impl LoadSources for Sources {
    async fn pending(&self) -> Result<Arc<PendingPostBlock>, SpawnError> {
        Ok(Arc::clone(&self.pending))
    }

    async fn bonded_slots(&self) -> Result<Vec<PSlot>, SpawnError> {
        Ok(self.bonded.clone())
    }

    async fn stopped_slots(&self) -> Result<BTreeSet<PSlot>, SpawnError> {
        Ok(self.stopped.clone())
    }

    fn persona_of(&self, slot: PSlot) -> Option<PCanonicalId> {
        self.ids.get(&slot).copied()
    }

    async fn pending_releases(&self) -> Result<BTreeSet<PCanonicalId>, SpawnError> {
        Ok(self.released.clone())
    }

    async fn retired_personas(&self) -> Result<BTreeSet<PCanonicalId>, SpawnError> {
        Ok(self.retired.clone())
    }

    async fn snapshot(&self) -> Result<Tick, SpawnError> {
        Ok(self.snapshot.clone())
    }

    fn reorg_depth(&self) -> BlockCount {
        self.reorg_depth
    }
}
