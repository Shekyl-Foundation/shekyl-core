// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The wallet follows the chain, and answers from chain state only at the
//! node's tip (`ENGINE_CADENCE_DRIVER.md` §3 leg 7).
//!
//! The cadence driver's sync leg is the only thing that scans. This module
//! is everything else's way to it:
//!
//! - [`Engine::refresh_to_tip`]: a client's refresh, a request to the leg
//!   that returns once the wallet reaches the node's tip as it stood when
//!   the request arrived;
//! - [`Engine::rescan_from_floor`]: a rescan, which the leg runs at its next
//!   chunk boundary;
//! - [`Engine::answer_at_tip`]: the gate in front of every call that answers
//!   from chain state.
//!
//! All three read the node's tip one way, through [`SyncedChainFacts`]: a
//! node that says it is still synchronizing has no tip the wallet acts on,
//! and the call refuses as [`TipRefusal::NodeSyncing`] rather than wait for
//! one it cannot name.
//!
//! [`SyncPort`] is the shared state between the requests and the leg's
//! runner (`engine/cadence/sync.rs`). A request is a sequence number; the
//! runner takes every request issued before a pass starts, and the pass's
//! report covers them. A pass that reports covers its requests whether it
//! reached their tip or not: a node whose chain got shorter under the pass
//! has no tip to wait for, and the caller answers at what the wallet holds.
//!
//! [`SyncedChainFacts`]: crate::engine::daemon::synced_chain_facts::SyncedChainFacts

pub(crate) mod bound;

use std::sync::{Arc, Mutex};

use shekyl_types::{BlockCount, BlockHeight, ChainCount};
use tokio::sync::{watch, Notify, RwLock};

use crate::engine::daemon::synced_chain_facts::fetch_synced_chain_facts;
use crate::engine::error::{IoError, RefreshError};
use crate::engine::refresh::{RefreshSlot, RefreshSummary};
use crate::engine::scan_floor::ScanStartFloorProvider;
use crate::engine::signer::EngineSignerKind;
use crate::engine::traits::{
    DaemonEngine, EconomicsEngine, PendingTxEngine, PersistenceEngine, RefreshEngine,
};
use crate::engine::{Engine, LedgerHandle, LedgerStopped};

pub use self::bound::wait_bound;

/// The most blocks one chunk of a pass scans before the pass merges and
/// saves it (`ENGINE_CADENCE_DRIVER.md` §3 leg 7, "Chunks").
///
/// **Rationale.** A chunk is the unit a stopped pass keeps and the step
/// the wallet's height moves by, so it trades the merge and save each
/// chunk costs against the scan a stop throws away and the stretch a
/// progress read goes without moving. Checked on the floor device (rule
/// 176): `docs/benchmarks/wallet_sync_chunk_pi4_rust_20261216T212725Z.txt`.
/// A full chunk takes 2.0 to 3.3 s there, and the save is 2.4 % of the pass
/// for a wallet of 3 000 transfers, so a block count serves and no time
/// budget is needed.
///
/// **Bounds.** Small enough that a stop on the Pi 4 floor throws away
/// seconds of scanning, not minutes; large enough that the merge and save
/// stay a small share of a pass. The save rewrites the whole state file, so
/// its share grows with the wallet's transfers: the capture's limits say
/// where that would reopen this.
pub(crate) const SCAN_CHUNK_BLOCKS: BlockCount = BlockCount::from_raw(100);

/// Why a call that answers from chain state did not answer, or why a
/// refresh or rescan could not run to the tip.
///
/// One member per remedy (rule 82): each reaches the caller through its own
/// wire code, and folding any two would send someone to the wrong fix.
#[derive(Debug, Clone)]
pub enum TipRefusal {
    /// The node could not be read. The fault is the node read's own, so an
    /// unreachable node and one this wallet refuses keep their codes.
    Node(Arc<IoError>),
    /// The node says it is still synchronizing, so the wallet cannot name
    /// the tip. Its height is not carried: it is not a value the wallet
    /// acts on.
    NodeSyncing,
    /// The wallet is further behind the node's tip than the bound
    /// ([`wait_bound`]), and gaining: the leg is catching up. The caller can
    /// poll the wallet's height and ask again.
    Behind {
        /// The chain count the wallet has scanned through.
        wallet_height: ChainCount,
        /// The node's chain count.
        node_height: ChainCount,
        /// How many blocks the wallet has still to scan.
        blocks_behind: BlockCount,
    },
    /// The pass the call waited on failed, or the wallet is past the bound
    /// and its scans are failing: it is not gaining on the node, so "behind"
    /// would promise that waiting helps.
    Pass(Arc<RefreshError>),
    /// The leg stopped before the pass the call waited on ended: the wallet
    /// is closing, or its host is stopping.
    Stopped,
    /// The wallet's ledger owner stopped before it answered: the session
    /// ended, and the wallet must be opened again.
    LedgerStopped,
    /// Nothing follows the chain for this engine: it was shared without the
    /// cadence driver ([`Engine::into_shared`] is the one wrap that starts
    /// it). An embedder's defect, not a state a client can remedy.
    NotFollowing,
}

/// How a rescan request ended, when it did not finish.
///
/// The split is the durability claim (`-29201`, `-29202` leave the wallet
/// untouched; a failure after the reset leaves it emptied), so the two
/// halves stay apart all the way to the wire.
#[derive(Debug, Clone)]
pub enum RescanFailure {
    /// Refused before anything was reset: the node could not name its tip,
    /// or the wallet holds work a replay cannot rebuild.
    Refused(TipRefusal),
    /// Refused before the reset by the reset's own checks.
    RefusedAtReset(Arc<RefreshError>),
    /// The reset is durable and the scan after it failed.
    AfterReset(Arc<RefreshError>),
}

/// Where the wallet stands against the node's tip, read without waiting
/// on the leg ([`Engine::tip_position`]): the gate's own arithmetic.
#[derive(Debug, Clone)]
pub struct TipPosition {
    /// The wallet's place on the chain as the gate counts it: what it has
    /// scanned, or its birthday floor while that is higher
    /// ([`Engine::wallet_position`]).
    pub wallet_height: ChainCount,
    /// The node's tip, from a node that says it is synchronized.
    pub node_height: ChainCount,
    /// How many blocks the wallet has still to scan.
    pub blocks_behind: BlockCount,
    /// The leg's newest pass failed, and no pass is running now: the wallet
    /// is not gaining on the node until one succeeds. `None` while a pass
    /// runs, and after a pass that succeeded.
    pub leg_failure: Option<Arc<RefreshError>>,
}

/// A passed gate ([`Engine::answer_at_tip`]): the tip the wallet answered
/// at, held by the call until it has read what it answers from.
///
/// A rescan can start after the gate passed and before the call reads the
/// ledger, and its reset empties what the call reads. The call checks the
/// pass again under the engine guard it reads with
/// ([`TipPass::check`]); a reset takes the engine's write guard, so
/// none can land between that check and the read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[must_use = "a passed gate is checked again where the call reads"]
pub struct TipPass {
    /// The node's tip the wallet was at, or was brought to.
    tip: ChainCount,
    /// Rescan resets before the gate looked.
    resets: u64,
}

impl TipPass {
    /// The node's tip the wallet answered at.
    pub fn tip(&self) -> ChainCount {
        self.tip
    }

    /// Check this pass again under the guard of the engine it was taken on,
    /// the guard the call reads with. A rescan reset since the gate passed empties the ledger, and
    /// until the rescan has scanned back to the tip the gate passed at, the
    /// call refuses as [`TipRefusal::Behind`] rather than answer from it.
    /// With no reset since, the gate holds as it passed.
    ///
    /// # Errors
    ///
    /// [`TipRefusal::Behind`] when a reset landed after the gate looked and
    /// the rescan has not reached the gate's tip;
    /// [`TipRefusal::LedgerStopped`] when the wallet closed before its ledger
    /// owner answered.
    // `private_bounds`: the engine traits are `pub(crate)` behind the `pub`
    // `Engine`, as on every engine impl in this module.
    #[allow(private_bounds)]
    pub async fn check<S, D, E, R, P, F>(
        &self,
        engine: &Engine<S, D, LedgerHandle, E, R, P, F>,
    ) -> Result<(), TipRefusal>
    where
        S: EngineSignerKind,
        D: DaemonEngine,
        E: EconomicsEngine,
        R: RefreshEngine + ScanStartFloorProvider,
        P: PendingTxEngine,
        F: PersistenceEngine,
    {
        if engine.scanner.port().resets() == self.resets {
            return Ok(());
        }
        let synced = engine
            .ledger
            .synced_height()
            .await
            .map_err(|LedgerStopped| TipRefusal::LedgerStopped)?;
        let wallet_height = wallet_position(synced, engine.refresh.scan_start_floor());
        if wallet_height >= self.tip {
            return Ok(());
        }
        Err(TipRefusal::Behind {
            wallet_height,
            node_height: self.tip,
            blocks_behind: self.tip.saturating_sub(wallet_height),
        })
    }
}

/// One pass's report, as its waiters read it.
#[derive(Debug, Clone)]
pub(crate) struct PassReport {
    /// The newest request this pass took.
    pub(crate) covers: u64,
    pub(crate) outcome: Result<RefreshSummary, Arc<RefreshError>>,
}

/// One rescan's report.
#[derive(Debug, Clone)]
pub(crate) struct RescanReport {
    /// The newest rescan request this rescan took.
    pub(crate) covers: u64,
    pub(crate) outcome: Result<RefreshSummary, RescanFailure>,
}

/// A pass's report as it is published: the pass's own outcome, and the
/// pass before it for the requests that waited through that one too.
#[derive(Debug, Clone)]
struct PublishedPass {
    report: PassReport,
    /// The pass before this one, and the newest request issued while it
    /// ran. A request numbered up to that waited through both passes; one
    /// issued after it waited through this pass alone.
    earlier: Option<(u64, RefreshSummary)>,
}

impl PublishedPass {
    /// What the request numbered `seq` waited through.
    fn outcome_for(&self, seq: u64) -> Result<RefreshSummary, Arc<RefreshError>> {
        let own = self.report.outcome.clone()?;
        Ok(match &self.earlier {
            Some((issued_during, earlier)) if seq <= *issued_during => {
                let mut both = earlier.clone();
                both.absorb(own);
                both
            }
            _ => own,
        })
    }
}

/// What the runner has published.
#[derive(Debug, Clone, Default)]
struct Reports {
    pass: Option<PublishedPass>,
    rescan: Option<RescanReport>,
    /// The runner has stopped. A waiter whose pass has not reported ends.
    stopped: bool,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
enum Runner {
    /// No runner has attached: the engine is not followed.
    #[default]
    Absent,
    Running,
    /// A runner attached and has stopped.
    Stopped,
}

#[derive(Debug, Default)]
struct PortState {
    /// Requests issued so far; the newest one's number.
    issued: u64,
    /// The newest chain count the driver handed the leg. A later count
    /// replaces an earlier one, a shorter one included: a synchronized
    /// shrink is the chain's length, and a pass aimed at the old peak
    /// would be waiting for blocks the chain no longer has.
    advanced_to: Option<ChainCount>,
    /// The highest tip a request is waiting for.
    wanted: Option<ChainCount>,
    /// The newest rescan request not yet taken.
    rescan: Option<u64>,
    runner: Runner,
    /// A pass is running: from its start to its report, or to the runner's
    /// stop.
    pass_running: bool,
    /// The newest reported pass failed, and no chunk has merged since: the
    /// wallet has gained nothing on the node since the failure. A pass that
    /// starts does not clear it, so a retry that meets the same fault reads
    /// the same throughout.
    failing: Option<Arc<RefreshError>>,
    /// What the newest pass did, and the newest request issued while it
    /// ran, kept while such a request still waits: the next pass answers
    /// it, and folds this in for it alone.
    overlapped: Option<(u64, RefreshSummary)>,
    /// Rescan resets so far. A gate that passed before one no longer holds
    /// ([`TipPass`]).
    resets: u64,
}

impl PortState {
    /// The wallet is gaining again: the failure before this is over.
    fn recovered(&mut self) {
        if self.failing.take().is_some() {
            tracing::info!("the wallet's sync leg is catching up again");
        }
    }
}

/// The shared state between requests and the sync leg's runner.
#[derive(Clone)]
pub(crate) struct SyncPort {
    state: Arc<Mutex<PortState>>,
    /// Wakes the runner between passes.
    wake: Arc<Notify>,
    reports: Arc<watch::Sender<Reports>>,
}

impl Default for SyncPort {
    fn default() -> Self {
        Self {
            state: Arc::default(),
            wake: Arc::default(),
            reports: Arc::new(watch::Sender::new(Reports::default())),
        }
    }
}

/// Why the leg is not gaining on the node.
///
/// One value, so a reader cannot pick up the error and forget whether a
/// pass is in flight. The two readings are [`LegFault::error`] kept or
/// dropped on [`LegFault::pass_in_flight`].
#[derive(Debug, Clone)]
pub(crate) struct LegFault {
    /// The newest pass's failure. A chunk that moved the wallet clears it.
    pub(crate) error: Arc<RefreshError>,
    /// A pass is in flight. The gate still reports [`Self::error`]. A status
    /// read does not, until the pass ends.
    pub(crate) pass_in_flight: bool,
}

/// The wallet's one scanner: the slot a scan holds while it runs, and the
/// port the sync leg's runner serves.
#[derive(Clone)]
pub(crate) struct Scanner {
    slot: RefreshSlot,
    port: SyncPort,
}

impl Scanner {
    pub(crate) fn new() -> Self {
        Self {
            slot: RefreshSlot::new(),
            port: SyncPort::default(),
        }
    }

    /// The single-flight slot, for a scan to claim.
    pub(crate) fn slot(&self) -> RefreshSlot {
        self.slot.clone()
    }

    /// Whether a scan holds the slot now.
    pub(crate) fn is_claimed(&self) -> bool {
        self.slot.is_claimed()
    }

    /// The port the sync leg serves.
    pub(crate) fn port(&self) -> &SyncPort {
        &self.port
    }
}

/// The work the runner takes when it wakes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Work {
    /// The newest request taken; the report covers every request up to it.
    pub(crate) covers: u64,
    /// The chain count the pass scans to, at least.
    pub(crate) target: Option<ChainCount>,
    /// A rescan was asked for.
    pub(crate) rescan: bool,
}

impl SyncPort {
    fn lock(&self) -> std::sync::MutexGuard<'_, PortState> {
        // A poisoned port means a runner or requester panicked while holding
        // a brief, await-free section; the state it guards is counters and
        // flags, all still meaningful, so take it as it stands.
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Ask the leg for a pass that reaches `target`, and wait for the report
    /// of the first pass that took the request.
    pub(crate) async fn request_pass(
        &self,
        target: ChainCount,
    ) -> Result<RefreshSummary, TipRefusal> {
        let mut reports = self.reports.subscribe();
        let seq = {
            let mut state = self.lock();
            match state.runner {
                Runner::Absent => return Err(TipRefusal::NotFollowing),
                Runner::Stopped => return Err(TipRefusal::Stopped),
                Runner::Running => {}
            }
            state.issued = state.issued.saturating_add(1);
            state.wanted = Some(state.wanted.map_or(target, |w| w.max(target)));
            state.issued
        };
        self.wake.notify_one();
        loop {
            {
                let seen = reports.borrow_and_update();
                if let Some(pass) = seen.pass.as_ref().filter(|p| p.report.covers >= seq) {
                    return pass.outcome_for(seq).map_err(TipRefusal::Pass);
                }
                if seen.stopped {
                    return Err(TipRefusal::Stopped);
                }
            }
            if reports.changed().await.is_err() {
                return Err(TipRefusal::Stopped);
            }
        }
    }

    /// Ask the leg for a rescan, and wait for the report of the rescan that
    /// took the request.
    /// The rescan's pass scans to `target` at least: the node's tip when the
    /// rescan was asked for.
    pub(crate) async fn request_rescan(
        &self,
        target: ChainCount,
    ) -> Result<RefreshSummary, RescanFailure> {
        let mut reports = self.reports.subscribe();
        let seq = {
            let mut state = self.lock();
            match state.runner {
                Runner::Absent => {
                    return Err(RescanFailure::Refused(TipRefusal::NotFollowing));
                }
                Runner::Stopped => return Err(RescanFailure::Refused(TipRefusal::Stopped)),
                Runner::Running => {}
            }
            state.issued = state.issued.saturating_add(1);
            state.rescan = Some(state.issued);
            state.wanted = Some(state.wanted.map_or(target, |w| w.max(target)));
            state.issued
        };
        self.wake.notify_one();
        loop {
            {
                let seen = reports.borrow_and_update();
                if let Some(rescan) = seen.rescan.as_ref().filter(|r| r.covers >= seq) {
                    return rescan.outcome.clone();
                }
                if seen.stopped {
                    return Err(RescanFailure::Refused(TipRefusal::Stopped));
                }
            }
            if reports.changed().await.is_err() {
                return Err(RescanFailure::Refused(TipRefusal::Stopped));
            }
        }
    }

    // ── The runner's side ───────────────────────────────────────────

    /// A runner starts following. A re-armed driver (a close that could not
    /// complete) attaches again.
    pub(crate) fn attach(&self) {
        self.lock().runner = Runner::Running;
        self.reports.send_modify(|r| r.stopped = false);
    }

    /// The runner has stopped: every waiter whose pass has not reported ends
    /// with [`TipRefusal::Stopped`].
    pub(crate) fn detach(&self) {
        {
            let mut state = self.lock();
            state.runner = Runner::Stopped;
            state.pass_running = false;
        }
        self.reports.send_modify(|r| r.stopped = true);
    }

    /// The driver handed the leg `count` as the chain's length.
    ///
    /// The newest count replaces whatever was stored, shorter included.
    /// A request waiting for its own tip is not lowered: [`Self::take_work`]
    /// takes the higher of this count and the requests'.
    pub(crate) fn advance(&self, count: ChainCount) {
        self.lock().advanced_to = Some(count);
        self.wake.notify_one();
    }

    /// Wait until there is work.
    pub(crate) async fn woken(&self) {
        self.wake.notified().await;
    }

    /// Have the runner look for work again without a new request: a pass
    /// it ran left work waiting.
    pub(crate) fn wake_runner(&self) {
        self.wake.notify_one();
    }

    /// Take the work waiting: every request issued so far, the tip the pass
    /// scans to, and whether a rescan was asked for.
    pub(crate) fn take_work(&self) -> Work {
        let mut state = self.lock();
        let target = match (state.advanced_to, state.wanted.take()) {
            (Some(a), Some(w)) => Some(a.max(w)),
            (a, w) => a.or(w),
        };
        let rescan = state.rescan.take().is_some();
        Work {
            covers: state.issued,
            target,
            rescan,
        }
    }

    /// A rescan is waiting: a pass stops at its next chunk boundary.
    pub(crate) fn rescan_asked(&self) -> bool {
        self.lock().rescan.is_some()
    }

    /// A pass starts: until its report, the leg is working, whatever the
    /// pass before it reported.
    pub(crate) fn pass_started(&self) {
        self.lock().pass_running = true;
    }

    /// Publish a pass's report to its waiters, and keep whether it failed
    /// for the reads that do not wait ([`Self::fault`]). The operator's
    /// log hears when the leg starts failing and when it recovers, once
    /// each, not once a poll.
    ///
    /// A request issued while this pass ran is answered by the next one,
    /// which may find nothing left to scan. What the request waited through
    /// is both, so the next report folds this pass's summary into its own:
    /// the counts a refresh reports are the blocks scanned while it waited,
    /// and a reorg this pass found is not lost.
    pub(crate) fn publish_pass(&self, report: PassReport) {
        let earlier = {
            let mut state = self.lock();
            state.pass_running = false;
            let earlier = state.overlapped.take();
            state.overlapped = match &report.outcome {
                Ok(own) if state.issued > report.covers => Some((state.issued, own.clone())),
                _ => None,
            };
            match &report.outcome {
                Err(error) => {
                    if state.failing.is_none() {
                        tracing::warn!(
                            %error,
                            "the wallet's sync pass failed; the wallet is not catching up \
                             until a scan succeeds"
                        );
                    }
                    state.failing = Some(Arc::clone(error));
                }
                Ok(_) => state.recovered(),
            }
            earlier
        };
        self.reports
            .send_modify(|r| r.pass = Some(PublishedPass { report, earlier }));
    }

    /// A pass merged a chunk that moved the wallet on. A long catch-up is one
    /// pass of many chunks, so the failure before it ends here and not at the
    /// pass's end, which can be hours away: the wallet is gaining again.
    pub(crate) fn chunk_merged(&self) {
        self.lock().recovered();
    }

    /// Why the wallet is not gaining on the node, and whether a pass is in
    /// flight. The gate reports the error either way. A status read reports
    /// it only while no pass is in flight: a retry hides it until the pass
    /// ends, and a merged chunk clears it.
    pub(crate) fn fault(&self) -> Option<LegFault> {
        let state = self.lock();
        state.failing.as_ref().map(|error| LegFault {
            error: Arc::clone(error),
            pass_in_flight: state.pass_running,
        })
    }

    pub(crate) fn publish_rescan(&self, report: RescanReport) {
        // Past the reset, the rescan's pass scans again what an earlier
        // pass did: folding the two would count those blocks twice.
        if matches!(report.outcome, Ok(_) | Err(RescanFailure::AfterReset(_))) {
            self.lock().overlapped = None;
        }
        self.reports.send_modify(|r| r.rescan = Some(report));
    }

    /// The scan-derived ledger was just emptied for a rescan.
    pub(crate) fn reset_done(&self) {
        let mut state = self.lock();
        state.resets = state.resets.saturating_add(1);
    }

    fn resets(&self) -> u64 {
        self.lock().resets
    }
}

/// The wallet's scanned chain count, the unit the node's tip is in.
///
/// A tip at the last representable height cannot be counted; no chain
/// reaches it, so it reads as the largest count.
pub(crate) fn scanned_count(synced: Option<BlockHeight>) -> ChainCount {
    synced.map_or(ChainCount::ZERO, |tip| {
        ChainCount::with_tip(tip).unwrap_or(ChainCount::from_raw(u64::MAX))
    })
}

/// The wallet's place on the chain as the gate counts it: the blocks it
/// has scanned, or its birthday floor while that is higher. The blocks
/// below the floor hold nothing the wallet owns, so they count as accounted
/// for without a scan; the leg's first pass anchors the tip at
/// `floor - 1` (`scan_floor.rs`). A wallet restored with a birthday at the
/// node's tip is at the tip the moment it opens, not a whole chain behind.
pub(crate) fn wallet_position(synced: Option<BlockHeight>, floor: BlockHeight) -> ChainCount {
    scanned_count(synced).max(ChainCount::from_next_height(floor))
}

/// The node's tip, read as every request here reads it: only from a node
/// that says it is synchronized.
async fn node_tip<D: DaemonEngine>(daemon: &D) -> Result<ChainCount, TipRefusal> {
    match fetch_synced_chain_facts(daemon).await {
        Ok(Some(facts)) => Ok(facts.chain_height()),
        Ok(None) => Err(TipRefusal::NodeSyncing),
        Err(error) => Err(TipRefusal::Node(Arc::new(IoError::from(error)))),
    }
}

// `private_bounds`: the engine traits are deliberately `pub(crate)` behind the
// `pub` `Engine`; every engine impl that restates them carries the same allow.
#[allow(private_bounds)]
impl<S, D, E, R, P, F> Engine<S, D, LedgerHandle, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    /// Bring the wallet to the node's tip as it stands now, through the sync
    /// leg, and report the pass that did it.
    ///
    /// # Errors
    ///
    /// [`TipRefusal::Node`] or [`TipRefusal::NodeSyncing`] at once when the
    /// node cannot name its tip; [`TipRefusal::Pass`] when the pass failed;
    /// [`TipRefusal::Stopped`] when the leg stopped first.
    pub async fn refresh_to_tip(
        self_arc: &Arc<RwLock<Self>>,
    ) -> Result<RefreshSummary, TipRefusal> {
        let (daemon, port) = {
            let engine = self_arc.read().await;
            (engine.daemon.clone(), engine.scanner.port().clone())
        };
        let tip = node_tip(&daemon).await?;
        port.request_pass(tip).await
    }

    /// Empty the scan-derived ledger and scan again from the wallet's
    /// floor, through the sync leg. The leg stops its pass at the next chunk
    /// boundary to run it.
    ///
    /// # Errors
    ///
    /// See [`RescanFailure`]: which half failed is the durability claim.
    pub async fn rescan_from_floor(
        self_arc: &Arc<RwLock<Self>>,
    ) -> Result<RefreshSummary, RescanFailure> {
        let (daemon, port) = {
            let engine = self_arc.read().await;
            (engine.daemon.clone(), engine.scanner.port().clone())
        };
        let tip = node_tip(&daemon).await.map_err(RescanFailure::Refused)?;
        port.request_rescan(tip).await
    }
}

// `private_bounds`: as above.
#[allow(private_bounds)]
impl<S, D, E, R, P, F> Engine<S, D, LedgerHandle, E, R, P, F>
where
    S: EngineSignerKind,
    D: DaemonEngine,
    E: EconomicsEngine,
    R: RefreshEngine + ScanStartFloorProvider,
    P: PendingTxEngine,
    F: PersistenceEngine,
{
    /// The wallet's place on the chain as the gate counts it
    /// ([`wallet_position`]): the blocks it has scanned, or the wallet's
    /// birthday floor while that is higher. Every height this wallet reports
    /// (the RPC's `wallet_height` and `synced_height`, and the gate's
    /// refusal) is this one number. A reply that also reads the balance
    /// takes [`super::balance_view::BalanceSnapshot::position`] instead, so
    /// both come from one question to the ledger.
    ///
    /// # Errors
    ///
    /// [`LedgerStopped`] when the wallet is closing.
    pub async fn wallet_position(&self) -> Result<ChainCount, LedgerStopped> {
        Ok(self.wallet_position_at(self.ledger.synced_height().await?))
    }

    /// [`Self::wallet_position`] for a ledger whose synced height is `synced`.
    pub(crate) fn wallet_position_at(&self, synced: Option<BlockHeight>) -> ChainCount {
        wallet_position(synced, self.refresh.scan_start_floor())
    }

    /// Where the wallet stands against the node's tip, without waiting on
    /// the leg: the gate's arithmetic for a status line that polls.
    ///
    /// # Errors
    ///
    /// [`TipRefusal::Node`] or [`TipRefusal::NodeSyncing`] when the node
    /// cannot name its tip; no other member.
    pub async fn tip_position(self_arc: &Arc<RwLock<Self>>) -> Result<TipPosition, TipRefusal> {
        let (daemon, port) = {
            let engine = self_arc.read().await;
            (engine.daemon.clone(), engine.scanner.port().clone())
        };
        let node_height = node_tip(&daemon).await?;
        let (ledger, floor) = {
            let engine = self_arc.read().await;
            (engine.ledger.clone(), engine.refresh.scan_start_floor())
        };
        let synced = ledger
            .synced_height()
            .await
            .map_err(|LedgerStopped| TipRefusal::LedgerStopped)?;
        let wallet_height = wallet_position(synced, floor);
        Ok(TipPosition {
            wallet_height,
            node_height,
            blocks_behind: node_height.saturating_sub(wallet_height),
            leg_failure: port
                .fault()
                .filter(|fault| !fault.pass_in_flight)
                .map(|fault| fault.error),
        })
    }

    /// The gate in front of every call that answers from chain state.
    ///
    /// The wallet's place is [`wallet_position`]. A wallet at the
    /// node's tip passes. One behind by no more than [`wait_bound`] waits on
    /// the leg to reach the tip, then passes, so whatever the call counts,
    /// it counts from the caught-up height. One further behind refuses as
    /// [`TipRefusal::Behind`] while the leg is gaining on the node, and with
    /// the leg's own failure ([`TipRefusal::Pass`]) while it is not.
    ///
    /// # Errors
    ///
    /// [`TipRefusal::Behind`] or [`TipRefusal::Pass`] past the bound, the
    /// node's refusals at once, and the leg's when a wait within the bound
    /// did not end at the tip.
    pub async fn answer_at_tip(self_arc: &Arc<RwLock<Self>>) -> Result<TipPass, TipRefusal> {
        let port = self_arc.read().await.scanner.port().clone();
        // Counted before the wallet's place is read: a reset after this,
        // during a wait or after it, is one the call's own check sees.
        let resets = port.resets();
        let TipPosition {
            wallet_height,
            node_height,
            blocks_behind,
            ..
        } = Self::tip_position(self_arc).await?;
        let pass = TipPass {
            tip: node_height,
            resets,
        };
        if blocks_behind == BlockCount::ZERO {
            return Ok(pass);
        }
        if blocks_behind > wait_bound() {
            if let Some(fault) = port.fault() {
                return Err(TipRefusal::Pass(fault.error));
            }
            return Err(TipRefusal::Behind {
                wallet_height,
                node_height,
                blocks_behind,
            });
        }
        port.request_pass(node_height).await.map(|_| pass)
    }
}

#[cfg(test)]
#[path = "sync_port_tests.rs"]
mod tests;
