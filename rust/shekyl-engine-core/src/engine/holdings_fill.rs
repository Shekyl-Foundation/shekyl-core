// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fill first, then post — as a type (`WSS-Q4`, `WSS-Q15`;
//! `docs/design/WALLET_SIDE_STORE.md` §6.5.3, §6.5.9).
//!
//! A bond post obligates its persona to serve the shards it owes, and
//! consensus checks no bond for possession at admission: challenges test it
//! afterwards. So the wallet refuses to post a bond whose shards its body
//! store does not hold. [`FilledHoldings`] is how that refusal is
//! structural: [`Engine::sign_bond_at_due`] and the stake engine's two
//! vin-building messages take it instead of a bare holdings descriptor, and
//! the only production mints are the two fills here, each of which returns
//! it after every owed shard is held. The pattern is
//! [`DurableTxBytes`](super::dispatch_durability::DurableTxBytes)': a private
//! field, no `Clone`, one hand-off per completed fill.
//!
//! **What is owed, and when it is final.** A shard is final once its close
//! sits at least the reorg cap below the tip the daemon claims — consensus's
//! `ClosedUniverse::final_before` for the next block
//! (`shekyl-chain-rules/src/archival/close.rs`), computed from the persona
//! scan's checked fold, with the cap the process's schedule latch holds (the
//! genesis pin, or a regtest harness's armed lever). A `CompleteTree` bond
//! owes every final shard, so its fill needs the scan to have verified the
//! chain up to that horizon; a market bond owes the shards it names, each of
//! which must be final.
//!
//! **Where the bytes come from.** The wallet's own node, through the
//! wallet's connection re-bounded for the fill
//! ([`DaemonEngine::bounded`]): this computer, or an enrolled channel. A
//! shard the node has already discarded answers `archived` (`SB-Q2`), and
//! its frame then comes through the node's handoff, `shard_show` (§6.5.4,
//! `WSS-Q9`, `SL-D18`): the node fetches it from a holder. That read is
//! bounded by the node's whole fetch budget and the reply's way back
//! ([`HANDOFF_WITHIN`]), not by the fill's per-read bound, and the frame is
//! checked against the persona scan's seal like a built one. A refusal of
//! the handoff is the node's typed answer ([`FillFailure::Handoff`]).
//!
//! A shard the store already holds is not re-fetched: its body is the
//! reconcile's to check (`WSS-Q17`).

use std::time::Duration;

use shekyl_archival_retention::{
    effective_archival_reorg_depth_blocks, HoldingsDescriptor, HoldingsKind,
};
use shekyl_engine_file::WalletFile;
use shekyl_engine_state::pscan_cursor::ArchivalFold;
use shekyl_rpc_client::Refusal;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, ShardId};
use tokio::sync::RwLock;

use std::sync::Arc;

use super::prpc::WalletChainReader;
use super::pscan::block_source::daemon_claimed_tip;
use super::pscan::start::{load_pscan_state, SealedFiles};
use super::signer::EngineSignerKind;
use super::stake_engine::body_store_actor::BodyStoreHandle;
use super::stake_engine::fill::{fill_shard, ShardFillError};
use super::traits::{DaemonEngine, EconomicsEngine, LedgerEngine, PendingTxEngine, RefreshEngine};
use super::Engine;

/// The bound on each of the fill's reads, on the wallet's connection
/// re-bounded for it ([`DaemonEngine::bounded`]): a `tx_list` of a hundred
/// whole bodies from the wallet's own node.
const FILL_RPC_TIMEOUT: Duration = Duration::from_secs(60);

/// The bound on a handoff: `shard_show`'s own limit, read from the method
/// table, which is
/// [`SHARD_SHOW_WAIT`](shekyl_rpc_types::shard_refusal::SHARD_SHOW_WAIT) (`RPC_CHANNEL.md` `RT-O39`).
const HANDOFF_WITHIN: Duration =
    <shekyl_rpc_types::wire::ShardShow as shekyl_rpc_types::method::RpcMethod>::WITHIN;

/// Holdings whose every owed shard the persona body store holds: the only
/// holdings a bond post is assembled from.
///
/// Minted only by [`Engine::fill_complete_tree`] and
/// [`Engine::fill_market`] after their fill completes. Deliberately **not** `Clone`: one completed
/// fill authorizes one assembly; a retry fills again (held shards are
/// skipped, so a second fill costs a held check per shard).
pub(crate) struct FilledHoldings(HoldingsDescriptor);

impl std::fmt::Debug for FilledHoldings {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("FilledHoldings").field(&self.0.kind).finish()
    }
}

impl FilledHoldings {
    /// The holdings, for the reads that size or describe the post (the bond
    /// floor, the vin).
    pub(crate) fn descriptor(&self) -> &HoldingsDescriptor {
        &self.0
    }

    /// Mint filled holdings without a fill, for a test of the assembly
    /// that consumes them.
    ///
    /// **Must not be used in production paths.** The name is intentionally
    /// awkward: a legitimate caller always goes through a fill.
    #[cfg(test)]
    pub(crate) fn __test_only_forge(holdings: HoldingsDescriptor) -> Self {
        Self(holdings)
    }
}

/// A fill failure shared by both postures. Nothing was posted; any shard
/// that completed before the failure stays held, whole (each shard is one
/// store write).
#[derive(Debug, thiserror::Error)]
pub(crate) enum FillFailure {
    /// The node could not be read. `fault` is the remedy; `detail` is the
    /// log line. A channel fault, a peer check, and a service at this
    /// computer keep their own sentences ([`shekyl_rpc_client::DaemonFault::has_own_remedy`]).
    /// A plain miss stays "could not be read".
    #[error("{}", read_sentence(*fault, detail))]
    Daemon {
        /// What the operator does about this read.
        fault: shekyl_rpc_client::DaemonFault,
        /// The failure's own rendering, including a channel's leg.
        detail: String,
    },
    /// The node reports that it is still synchronizing, so it has no tip to
    /// judge finality against.
    #[error("the node is still synchronizing; retry once it has caught up")]
    DaemonSyncing,
    /// The persona scan's sealed state would not load.
    #[error("the persona scan's state could not be read: {detail}")]
    ScanStateUnreadable {
        /// The load's reason.
        detail: String,
    },
    /// The node has discarded the shard's bodies, and its handoff
    /// (`shard_show`) did not hand them over. `refusal` is the node's typed
    /// answer, read with `ShardRefusal`: not final, held by nobody, no
    /// holder served it, no Tor, or its one bounded fetch was out
    /// (`MARKET_STAKE_ENTRY.md` `SL-D11` says what each means for a plan).
    #[error("the node could not fetch shard {shard}: {}", refusal.diagnostic.message)]
    Handoff {
        /// The discarded shard.
        shard: ShardId,
        /// The node's refusal, as the wire carried it.
        refusal: Refusal,
    },
    /// The node's reply does not match the chain the persona scan verified.
    #[error("the node's reply for shard {shard} does not match the verified chain: {detail}")]
    DaemonMismatch {
        /// The shard being filled.
        shard: ShardId,
        /// What disagreed.
        detail: String,
    },
    /// The persona body store could not write the shard.
    #[error("the persona body store could not write shard {shard}: {detail}")]
    StoreFailed {
        /// The shard being written.
        shard: ShardId,
        /// The store's reason.
        detail: String,
    },
}

/// Why a `CompleteTree` fill did not complete.
#[derive(Debug, thiserror::Error)]
pub(crate) enum CompleteTreeFillError {
    /// The persona scan has not yet verified the chain up to the finality
    /// horizon, so the set of final shards is not known yet.
    #[error(
        "the persona scan has verified the chain to block {scanned} and must reach block \
         {needed} before the shards this bond owes are known; retry once it has"
    )]
    ScanBehind {
        /// The scan's frontier (the first height it has not verified).
        scanned: BlockHeight,
        /// The frontier the fill needs.
        needed: BlockHeight,
    },
    /// A failure both postures share.
    #[error(transparent)]
    Fill(#[from] FillFailure),
}

/// Why a market fill did not complete. Only the market path reaches these;
/// a `CompleteTree` fill never names a shard.
///
/// Reached through `Engine::fill_market`, which signing a market plan at its
/// due block calls (`ARCHIVAL_BOND_POST_DELAY.md` BD-Q3), and which the
/// request calls on the shards it chose (`MARKET_STAKE_ENTRY.md` SL-D9).
#[derive(Debug, thiserror::Error)]
pub(crate) enum MarketFillError {
    /// The scan has not reached a named shard's close, and it is behind the
    /// finality horizon, so whether the shard is final is not known yet.
    #[error("the persona scan has not reached shard {shard}'s close yet")]
    ScanBehind {
        /// The shard named.
        shard: ShardId,
        /// The scan's frontier (the first height it has not verified).
        scanned: BlockHeight,
        /// The frontier that settles whether the shard is final.
        needed: BlockHeight,
    },
    /// A named shard is open, or closed within the reorg cap of the tip.
    #[error("shard {shard} is not final; a bond names only final shards")]
    NotFinal {
        /// The shard named.
        shard: ShardId,
    },
    /// A failure both postures share.
    #[error(transparent)]
    Fill(#[from] FillFailure),
}

/// What a fill reads before it fills: the loopback transport, the store, the
/// scan's fold and frontier, and the finality horizon. The reconcile
/// (`body_reconcile`) reads the same, so the two cannot disagree about what
/// is final or where a shard's blocks are.
pub(crate) struct FillContext<R> {
    rpc: R,
    /// The same node, bounded for a whole handoff ([`HANDOFF_WITHIN`]).
    handoff: R,
    pub(crate) bodies: BodyStoreHandle,
    pub(crate) fold: ArchivalFold,
    pub(crate) scanned: BlockHeight,
    /// Exclusive: a shard whose close is below this is final.
    pub(crate) final_horizon: BlockHeight,
}

impl<R: WalletChainReader> FillContext<R> {
    /// The daemon this fill reads.
    pub(crate) fn rpc(&self) -> &R {
        &self.rpc
    }

    /// Whether `shard` is closed and final, by the scan's fold.
    pub(crate) fn is_final(&self, shard: ShardId) -> bool {
        self.fold
            .close(shard)
            .is_some_and(|close| close.height < self.final_horizon)
    }

    /// Every final shard, ascending: what a `CompleteTree` bond owes.
    pub(crate) fn final_shards(&self) -> Vec<ShardId> {
        (0..self.fold.closed_count())
            .map(ShardId::from_raw)
            .take_while(|shard| self.is_final(*shard))
            .collect()
    }

    /// What a `CompleteTree` bond owes now: every final shard, once the scan
    /// has verified the chain up to the finality horizon.
    ///
    /// # Errors
    ///
    /// [`CompleteTreeFillError::ScanBehind`] before that.
    pub(crate) fn complete_tree_shards(&self) -> Result<Vec<ShardId>, CompleteTreeFillError> {
        if self.scanned < self.final_horizon {
            return Err(CompleteTreeFillError::ScanBehind {
                scanned: self.scanned,
                needed: self.final_horizon,
            });
        }
        Ok(self.final_shards())
    }

    /// What a market bond owes: the shards `holdings` names, each of them
    /// final.
    ///
    /// # Errors
    ///
    /// [`MarketFillError::ScanBehind`] or [`MarketFillError::NotFinal`] for
    /// the first named shard the scan cannot call final.
    pub(crate) fn named_shards(
        &self,
        holdings: &HoldingsDescriptor,
    ) -> Result<Vec<ShardId>, MarketFillError> {
        holdings
            .shard_ids
            .as_slice()
            .iter()
            .copied()
            .map(ShardId::from_raw)
            .map(|shard| {
                if self.is_final(shard) {
                    Ok(shard)
                } else if self.fold.close(shard).is_none() && self.scanned < self.final_horizon {
                    Err(MarketFillError::ScanBehind {
                        shard,
                        scanned: self.scanned,
                        needed: self.final_horizon,
                    })
                } else {
                    Err(MarketFillError::NotFinal { shard })
                }
            })
            .collect()
    }

    /// Whether the store holds `shard`.
    pub(crate) async fn holds(&self, shard: ShardId) -> Result<bool, FillFailure> {
        self.bodies
            .holds(shard)
            .await
            .map_err(|detail| FillFailure::StoreFailed { shard, detail })
    }

    /// Fill each of `shards` the store does not already hold.
    async fn fill(&self, shards: &[ShardId]) -> Result<(), FillFailure> {
        for &shard in shards {
            if !self.holds(shard).await? {
                self.fill_one(shard).await?;
            }
        }
        Ok(())
    }

    /// Fill `shard` from the node, whether or not the store holds it: a
    /// held row is replaced whole (`put_shard` is one transaction). The
    /// reconcile's refill; [`Self::fill`] skips held shards before it.
    pub(crate) async fn fill_one(&self, shard: ShardId) -> Result<(), FillFailure> {
        let span = self.fold.span(shard).ok_or(FillFailure::DaemonMismatch {
            shard,
            detail: "the scan's fold has no record of this shard's close".to_owned(),
        })?;
        fill_shard(&self.rpc, &self.handoff, &self.bodies, shard, span)
            .await
            .map_err(failure_of)
    }
}

/// The sentence [`FillFailure::Daemon`] shows. A fault with its own remedy
/// is that sentence. A plain miss keeps the "could not be read" frame, and
/// `detail` stays the transport line the wallet's unreachable code carries.
fn read_sentence(fault: shekyl_rpc_client::DaemonFault, detail: &str) -> String {
    if fault.has_own_remedy() {
        fault.to_string()
    } else {
        format!("the node could not be read: {detail}")
    }
}

/// One reading of an [`shekyl_rpc_client::RpcError`] for a fill. The fault is the remedy.
pub(crate) fn read_of_rpc(error: &shekyl_rpc_client::RpcError) -> FillFailure {
    let (fault, detail) = node_fault(error);
    FillFailure::Daemon { fault, detail }
}

/// A failed read of the node: the remedy, and the line a log or an unreachable
/// node's refusal carries. A fault with its own remedy is logged here.
pub(crate) fn node_fault(
    error: &shekyl_rpc_client::RpcError,
) -> (shekyl_rpc_client::DaemonFault, String) {
    let fault = error.fault();
    if fault.has_own_remedy() {
        tracing::warn!(detail = error.detail(), %fault, "staking could not read the node");
    }
    (fault, error.log_line())
}

/// One reading of the tip clock for a fill.
fn read_of_source(error: super::pscan::block_source::BlockSourceError) -> FillFailure {
    use super::pscan::block_source::BlockSourceError;
    match error {
        BlockSourceError::DaemonSyncing => FillFailure::DaemonSyncing,
        BlockSourceError::Failed { fault, detail } => {
            if fault.has_own_remedy() {
                tracing::warn!(%detail, %fault, "the fill could not read the node");
            }
            FillFailure::Daemon { fault, detail }
        }
    }
}

fn failure_of(e: ShardFillError) -> FillFailure {
    match e {
        ShardFillError::Daemon { source, .. } => read_of_rpc(&source),
        ShardFillError::Handoff { shard, refusal } => FillFailure::Handoff { shard, refusal },
        ShardFillError::Mismatch { shard, kind } => FillFailure::DaemonMismatch {
            shard,
            detail: kind.to_string(),
        },
        ShardFillError::Store { shard, detail } => FillFailure::StoreFailed { shard, detail },
    }
}

/// Read what a fill needs: `daemon` re-bounded for the fill, the body store,
/// the scan's sealed fold, and the finality horizon at the daemon's claimed
/// tip. It takes its inputs apart from the engine, so the stake engine's
/// gather reads them without the engine's lock.
pub(crate) async fn fill_context<D: DaemonEngine>(
    daemon: &D,
    bodies: BodyStoreHandle,
    files: SealedFiles,
) -> Result<FillContext<D>, FillFailure> {
    let claimed = daemon_claimed_tip(&daemon.bounded(FILL_RPC_TIMEOUT))
        .await
        .map_err(read_of_source)?;
    fill_context_at(daemon, bodies, files, claimed).await
}

/// [`fill_context`] at `claimed`, the tip its caller already rides, read
/// again nowhere. A stake signed at its due block is signed at the tick's
/// tip, the one the sweep that sealed the scan read: the shards it owes are
/// those final at that block (`WSS-Q4`). A tip read again here is a block
/// later whenever one was mined since the sweep, and its horizon is then a
/// block past the sealed scan, so the sign would wait on a scan that is not
/// behind. A shard final one block later is filled by the body reconcile,
/// which reads the tip afresh.
pub(crate) async fn fill_context_at<D: DaemonEngine>(
    daemon: &D,
    bodies: BodyStoreHandle,
    files: SealedFiles,
    claimed: ChainCount,
) -> Result<FillContext<D>, FillFailure> {
    let rpc = daemon.bounded(FILL_RPC_TIMEOUT);
    let handoff = daemon.bounded(HANDOFF_WITHIN);
    let sealed = load_pscan_state(files)
        .await
        .map_err(|e| FillFailure::ScanStateUnreadable {
            detail: e.to_string(),
        })?;
    let (fold, scanned) = match sealed {
        Some(state) => (state.cursor().archival().clone(), state.synced_height()),
        None => (ArchivalFold::genesis(), BlockHeight::ZERO),
    };
    // The P-scan's own horizon expression, with consensus's cap: a close
    // below it sits at least the cap under the claimed tip.
    let final_horizon = claimed
        .saturating_sub_count(BlockCount::from_raw(effective_archival_reorg_depth_blocks()))
        .next_height();
    Ok(FillContext {
        rpc,
        handoff,
        bodies,
        fold,
        scanned,
        final_horizon,
    })
}

/// [`Engine::fill_complete_tree`] over a context already read: the stake
/// lifecycle's post round fills through it.
///
/// # Panics
///
/// If `holdings` is not `CompleteTree` holdings, as
/// [`Engine::fill_complete_tree`].
pub(crate) async fn fill_complete_tree_over<D: DaemonEngine>(
    ctx: &FillContext<D>,
    holdings: HoldingsDescriptor,
) -> Result<FilledHoldings, CompleteTreeFillError> {
    assert_eq!(
        holdings.kind,
        HoldingsKind::CompleteTree,
        "fill_complete_tree takes CompleteTree holdings"
    );
    ctx.fill(&ctx.complete_tree_shards()?).await?;
    Ok(FilledHoldings(holdings))
}

/// [`Engine::fill_market`] over a context already read.
///
/// # Panics
///
/// If `holdings` is not a shard set, as [`Engine::fill_market`].
pub(crate) async fn fill_market_over<D: DaemonEngine>(
    ctx: &FillContext<D>,
    holdings: HoldingsDescriptor,
) -> Result<FilledHoldings, MarketFillError> {
    assert_eq!(
        holdings.kind,
        HoldingsKind::ShardSetCompact,
        "fill_market takes shard-set holdings"
    );
    ctx.fill(&ctx.named_shards(&holdings)?).await?;
    Ok(FilledHoldings(holdings))
}

#[allow(private_bounds)] // same Engine-trait privacy posture as start_pscan_with
impl<S, D, L, E, R, P> Engine<S, D, L, E, R, P, WalletFile>
where
    S: EngineSignerKind + Send + Sync + 'static,
    D: DaemonEngine,
    L: LedgerEngine,
    E: EconomicsEngine,
    R: RefreshEngine,
    P: PendingTxEngine,
    Self: Send + Sync,
{
    /// [`fill_context`] over this engine's daemon, stores and scan.
    pub(crate) async fn fill_context(
        self_arc: Arc<RwLock<Self>>,
    ) -> Result<FillContext<D>, FillFailure> {
        let (daemon, bodies, files) = Self::fill_parts(&self_arc).await?;
        fill_context(&daemon, bodies, files).await
    }

    /// [`fill_context_at`] over this engine's daemon, stores and scan, at
    /// `claimed`, the tip the caller rides.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn fill_context_at(
        self_arc: Arc<RwLock<Self>>,
        claimed: ChainCount,
    ) -> Result<FillContext<D>, FillFailure> {
        let (daemon, bodies, files) = Self::fill_parts(&self_arc).await?;
        fill_context_at(&daemon, bodies, files, claimed).await
    }

    /// The daemon, the body store and the sealed files a fill reads.
    async fn fill_parts(
        self_arc: &Arc<RwLock<Self>>,
    ) -> Result<(D, BodyStoreHandle, SealedFiles), FillFailure> {
        let g = self_arc.read().await;
        let bodies = g
            .stake_handle()
            .map(|stake| stake.bodies.clone())
            .ok_or_else(|| FillFailure::ScanStateUnreadable {
                detail: "no stake engine is running".to_owned(),
            })?;
        Ok((g.daemon().clone(), bodies, g.sealed_files()))
    }

    /// Fill every final shard a `CompleteTree` bond owes (`WSS-Q15`) and
    /// return `holdings` as the holdings to post.
    ///
    /// # Panics
    ///
    /// If `holdings` is not `CompleteTree` holdings: the caller converts a
    /// posture once ([`planned_holdings`](super::bond_orchestrator::planned_holdings)) and
    /// hands that conversion here, so another kind is this crate's bug.
    ///
    /// # Errors
    ///
    /// [`CompleteTreeFillError`]; nothing is posted on any of them.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn fill_complete_tree(
        self_arc: Arc<RwLock<Self>>,
        holdings: HoldingsDescriptor,
        tip: ChainCount,
    ) -> Result<FilledHoldings, CompleteTreeFillError> {
        assert_eq!(
            holdings.kind,
            HoldingsKind::CompleteTree,
            "fill_complete_tree takes CompleteTree holdings"
        );
        let ctx = Self::fill_context_at(self_arc, tip).await?;
        fill_complete_tree_over(&ctx, holdings).await
    }

    /// Fill the shards a market bond names and return `holdings` as the
    /// holdings to post. Every named shard must be final.
    ///
    /// # Panics
    ///
    /// If `holdings` is not a shard set, for the reason
    /// [`Self::fill_complete_tree`] gives.
    ///
    /// # Errors
    ///
    /// [`MarketFillError`]; nothing is posted on any of them.
    #[cfg_attr(
        not(test),
        expect(dead_code, reason = "legacy staking: the owner replaced it")
    )]
    pub(crate) async fn fill_market(
        self_arc: Arc<RwLock<Self>>,
        holdings: HoldingsDescriptor,
        tip: ChainCount,
    ) -> Result<FilledHoldings, MarketFillError> {
        assert_eq!(
            holdings.kind,
            HoldingsKind::ShardSetCompact,
            "fill_market takes shard-set holdings"
        );
        let ctx = Self::fill_context_at(self_arc, tip).await?;
        fill_market_over(&ctx, holdings).await
    }
}
