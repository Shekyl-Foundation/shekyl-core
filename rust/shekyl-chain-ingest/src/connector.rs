// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The Validate+Connect actor — the pipeline's single writer
//! (`DRS_E2_REPLAY_DRIVER.md` §1.1, RD-Q11).
//!
//! **What it owns is the [`ChainStore`], not a `WriteBatch`.** A batch
//! exists only inside `ChainStore::write`'s branded closure and cannot be
//! held across mailbox messages — the brand doing its job. So the
//! transaction boundary is **one `write` closure per handler**: an
//! [`Apply`] is a bounded run of consecutive `Extend`s in one closure (the
//! write-transaction granularity), a [`Rewind`] is one closure of pops.
//! Between messages the actor holds the store, the rule set in force, and
//! the drawable memo. The memo is rules-side state the count reads
//! (`SO-D12b`): not chain state, not persisted, and not undone. (A facts
//! provider sat beside them until E6 slice 7
//! wave B — the E2 trace's `borrow` door or production composition from
//! the owners — handing `connect` what the validator did not yet derive;
//! every such value is the verdict's now, and `connect` takes the verdict
//! alone.)
//!
//! # The supervision table, as code
//!
//! Every non-verdict outcome the contracts can return maps to a lifecycle;
//! none inherits the framework's default. The [`Apply`] handler is the
//! table (§1.1). **Store-terminal faults end the actor; everything else is
//! a reply the driver owns.** A replay driver may treat a stale seed as
//! run-ending; the live daemon (DRS-X) re-forms on the same actor. A refusal is never `Over`.
//!
//! | outcome | here |
//! | --- | --- |
//! | `form` refused (`Err(InvalidBlock)` in the formed verdict) or `validate` refused | **a verdict, not a fault**: recorded in [`Applied::refused`]; this run of `Extend`s stops there (its child cannot connect) and what connected before it lands; **the writer stays up** |
//! | `Fault::View(store error)` | **halt**: the batch aborts, the error is the reply, the actor is over |
//! | `Fault::Corrupt` | `WriteBatch::refuse_corrupt` arms the halt (SI-10) and its `InvariantViolated` — carrying the validator's value — is the reply; the batch aborts; **terminal** |
//! | `Fault::Stale(Seed { .. })` | a **driver defect** in replay (RD-Q5): the reply carries the claim, the expectation, and the validator's `Retry`; the writer stays up so a later caller can re-`form` |
//! | `Fault::Stale(Target { .. })` | a **driver defect** in replay (the target ledger and the store described different chains, `target` module docs): surfaced with the claim, the expectation and the `Retry`; the writer stays up |
//! | `Fault::Stale(RuleSet { .. })` | a **driver defect** (the schedule handed the two stages different sets): surfaced; the writer stays up |
//! | the source's height for an `Extend` is not `tip + 1` on the batch's view | a **driver defect** ([`RunFault::HeightClaim`]): surfaced before the rule set is chosen under the wrong height; the writer stays up |
//! | a parent-side read observes a hole ([`shekyl_chain_rules::Corrupt::HoleBelowTip`]) | `refuse_corrupt` arms SI-7 and the writer **halts**, the same class a rule raises |
//! | the tip has no successor height | surfaced ([`RunFault::NoNextHeight`]); the writer stays up |
//!
//! **No restart.** `on_panic` breaks; nothing supervises this actor into
//! coming back (RD-Q11, RULED): a halt laundered into a retry loop is the
//! `InvalidBlock`-mapping failure in another shape. Once a **store-terminal**
//! fault has been replied, every later `Apply` / `Rewind` is refused with
//! [`RunFault::Over`] until the driver stops the actor — the test written
//! first in this commit holds that the actor does not come back. The latch
//! is structural, not a convention each handler remembers: the store sits
//! behind a [`Writer`] whose `write` is the only write path and refuses
//! after the first terminal fault; its reads stay open, so [`Digest`] and
//! [`HashAt`] are diagnosis reads on a halted store.
//!
//! **No fault becomes a verdict, no verdict becomes a fault.** A refusal is
//! data on the reply; a fault is the reply's error; the two never meet.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::ops::ControlFlow;
use std::sync::Arc;

use kameo::actor::{Actor, ActorRef, PreparedActor, WeakActorRef};
use kameo::error::{ActorStopReason, PanicError};
use kameo::message::{Context, Message};
use shekyl_chain_rules::{
    ArchivalDelta, AtHeight, DrawableMemo, Fault, HeaderRecord, HeaderView, InvalidBlock,
    PaidEmission, StructurallyValid, Verdict, ViewRead, Weights,
};
use shekyl_chain_store::archival_snapshot::ArchivalSnapshot;
use shekyl_chain_store::codec::{FollowingDegraded, FollowingDegradedCell};
use shekyl_chain_store::store::{ChainStore, ReadSnapshot, StoreError, WriteBatch};
use shekyl_types::archival::BondRecord;
use shekyl_types::{
    BlockCount, BlockHash, BlockHeight, CurveTreeRoot, PCanonicalId, SettlementEpoch,
};
use shekyl_units::AtomicUnits;

use shekyl_mempool::owner::NodeDoor;
use shekyl_mempool::TipChange;

use crate::schedule::ChainRules;

#[path = "connector_bundles.rs"]
mod bundles;
#[path = "connector_connect.rs"]
mod connect_step;
#[path = "connector_reads.rs"]
mod reads;
#[path = "run_fault.rs"]
mod run_fault;
#[path = "switch.rs"]
mod switch;
#[cfg(any(test, feature = "forge"))]
pub(crate) use bundles::ApplyAdmitting;
pub use bundles::{
    file_bundle, BundleOffered, FiledBundle, LearnDraws, Learned, OfferBundle, OfferFault,
    FILED_FEED_CAPACITY,
};
pub(crate) use run_fault::{fault_reply, halt_on_corrupt};
pub use run_fault::{PlanMismatchReason, RunEnd, RunFault};
pub use switch::{
    AltBlocksHeld, DeepReorg, OfferAlt, Offered, PlannedBlock, PlannedDemotion, PlannedPromotion,
    PopBeyondReorgCap, RefusePromotion, Reorganize, SwitchDone, SwitchPlan, Switched, TableRows,
};

/// What an [`Apply`] did: the blocks that landed, and the refusal that
/// stopped the run of `Extend`s if one did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Applied {
    /// Connected blocks, in order.
    pub connected: Vec<(BlockHeight, BlockHash)>,
    /// The curve-tree root **after** each connected block's drain — the
    /// verdict's derivation (`ValidatedBlock::root_after`, DRS-E3), one per
    /// entry of `connected`, in the same order. The replay compares each
    /// against the baseline's `root_after` at that height (CTW-5).
    pub roots: Vec<(BlockHeight, CurveTreeRoot)>,
    /// Each connected block's weight, long-term weight and the long-term
    /// effective median it was judged under — the verdict's derivation
    /// (`ValidatedBlock::weights`, CEN-G6/G6b, slice 7), one per entry of
    /// `connected`, in the same order. The replay compares each against
    /// the baseline's three weight facts at that height.
    pub weights: Vec<(BlockHeight, Weights)>,
    /// Each connected block's paid emission — the reward F14b priced, its
    /// split, the accumulator G12 advanced (`ValidatedBlock::emission`,
    /// slice 7 commit 5) — one per entry of `connected`. The replay
    /// compares the accumulator and the burn against the baseline's
    /// `coins_generated` and `burned` at that height.
    pub emission: Vec<(BlockHeight, PaidEmission)>,
    /// Each connected block's archival transition — what the verdict says
    /// the block does to the bond records, the slash log
    /// and the epoch state (`ValidatedBlock::archival`, DRS-E4 commit 4) —
    /// one per entry of `connected`. The scenario driver reads it for the
    /// blocks it mines and compares it with what the store wrote from it
    /// (E4 commit 5: `BondRecordOf`, `BudgetAccruingOf`).
    pub archival: Vec<(BlockHeight, ArchivalDelta)>,
    /// The census rows the connected blocks' verdicts exercised — the
    /// union of each `ChainValid`'s coverage.
    pub exercised: BTreeSet<&'static str>,
    /// A refusal — `form`'s or `validate`'s verdict — and where.
    pub refused: Option<(BlockHeight, InvalidBlock)>,
}

/// How an [`Apply`] settled against the blocks that were submitted.
///
/// A verdict, not a buffer: every field is [`Copy`], and a caller matches
/// it by value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Settlement {
    /// Every submitted block connected.
    Landed {
        /// How many connected.
        landed: usize,
    },
    /// A strict prefix connected, and the next block was refused.
    Refused {
        /// How many connected before the refusal.
        landed: usize,
        /// The refusal of the next block.
        refused: InvalidBlock,
    },
    /// A strict prefix connected and nothing was refused. Those blocks
    /// are placed again.
    Short {
        /// How many connected.
        landed: usize,
    },
    /// The reply does not describe the submission: more blocks connected
    /// than were submitted, or a refusal at or past the submission. The
    /// caller halts rather than inventing an arrival.
    Broken,
}

impl Applied {
    /// How this apply settled against a submission of `submitted` blocks.
    ///
    /// The connector connects a strict prefix and, when it refuses, the
    /// refusal is the next block (`connected.len() < submitted`). A
    /// refusal at or past the submission, or more connected blocks than
    /// were submitted, is [`Settlement::Broken`]. A short prefix with no
    /// refusal is [`Settlement::Short`].
    #[must_use]
    pub fn take_settlement(&mut self, submitted: usize) -> Settlement {
        let landed = self.connected.len();
        if landed > submitted {
            return Settlement::Broken;
        }
        match self.refused.take() {
            Some((_, refused)) if landed < submitted => Settlement::Refused { landed, refused },
            Some(_) => Settlement::Broken,
            None if landed < submitted => Settlement::Short { landed },
            None => Settlement::Landed { landed },
        }
    }
}

/// What a [`Rewind`] or a [`PopBlocks`] did.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Rewound {
    /// The blocks above `tip` were popped.
    Popped {
        /// How many.
        popped: u64,
        /// The tip afterwards.
        tip: BlockHeight,
        /// Their listed bodies, read before the pop, lowest block first and
        /// each block's in its list order: the pool's to judge again.
        bodies: Vec<shekyl_wire::Transaction>,
    },
    /// Refused before any pop: the lowest block it would pop is below
    /// `floor`, the lowest poppable height (genesis is never popped, nor
    /// anything the undo journal has retired). The writer is unchanged.
    Refused {
        /// The tip, unchanged.
        tip: BlockHeight,
        /// The lowest poppable height.
        floor: BlockHeight,
    },
}

impl Rewound {
    /// Blocks popped; zero when refused.
    #[must_use]
    pub const fn popped(&self) -> u64 {
        match self {
            Self::Popped { popped, .. } => *popped,
            Self::Refused { .. } => 0,
        }
    }
}

/// Connect a run of consecutive formed blocks in one write closure.
#[derive(Debug)]
pub struct Apply(pub Vec<(BlockHeight, Verdict<StructurallyValid>)>);

/// Pop until the tip is `to`, in one write closure.
#[derive(Clone, Copy, Debug)]
pub struct Rewind {
    /// The height that is the tip afterwards.
    pub to: BlockHeight,
}

/// Pop `count` blocks from the tip, in one write closure: `dev_chain_pop`
/// (`DRS_X_STORE_FLIP.md` DX-Q3, Q7). The target is the tip the writer
/// holds less `count`, read when the message runs.
#[derive(Clone, Copy, Debug)]
pub struct PopBlocks {
    /// How many.
    pub count: u64,
}

/// The redb-side logical state now (commit 2), for the digest sink.
#[derive(Clone, Copy, Debug)]
pub struct Digest;

/// The store's tables digest now ([`shekyl_chain_store::tables_digest`]):
/// one commitment to every table it holds, row for row. What a replay
/// takes at each of a forged chain's indexed events, and what the trace
/// carries there (`CHAIN_FORGE.md` §8).
#[derive(Clone, Copy, Debug)]
pub struct TablesDigest;

/// The redb-side archival state now, as `DRS_E4_ARCHIVAL_WRITER.md`
/// §3.8.1's rows (`ReadSnapshot::archival_snapshot`): the checkpoint's
/// other encoding, diffed against the trace's `0x04` record rather than
/// hashed (`ARW-25`). The scenario driver's read for holding the writer to
/// its archival rows after one step; the pipeline's checkpoint takes both
/// encodings together through [`CheckpointState`].
#[derive(Clone, Copy, Debug)]
pub struct ArchivalState;

/// The redb side's covered-tip checkpoint, read in **one** snapshot: the
/// recorded tip, the logical-state digest and the archival rows. The
/// baseline's two checkpoint records came from one read of the store that
/// wrote them, after that run's last write; this is the redb side's one
/// read after the replay's, so the two encodings describe the same state
/// and the tip says which. A tip other than the trace's covered tip is the
/// pipeline's signal not to compare.
#[derive(Clone, Copy, Debug)]
pub struct CheckpointState;

/// [`CheckpointState`]'s reply: the state at the recorded tip, both
/// encodings from the same read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TipEncodings {
    /// The recorded tip the digest and rows describe; `None` on an empty
    /// chain.
    pub tip: Option<BlockHeight>,
    /// The logical-state digest (commit 2).
    pub digest: crate::trace::Digest,
    /// §3.8.1's rows (`ARW-25`).
    pub archival: ArchivalSnapshot,
}

/// The hash of the block recorded at a height, for the driver's seed claim
/// when its ledger's window has moved past that height (`seed` module
/// docs). `None` above the tip.
#[derive(Clone, Copy, Debug)]
pub struct HashAt {
    /// The height asked for.
    pub height: BlockHeight,
}

/// The header record at a height — identity, header, cumulative difficulty
/// — for the driver's target claim when its ledger lacks a height the
/// LWMA-1 window reads (`target` module docs). `None` above the tip.
#[derive(Clone, Copy, Debug)]
pub struct HeaderAt {
    /// The height asked for.
    pub height: BlockHeight,
}

/// Re-derive CEN-D4's target for `height`, and the work it adds, over the
/// writer's own view, when the driver's target ledger observed a corrupt
/// window — a hole, a work decrease or an overflowing sum — in records the
/// store supplied (`target` module docs). The writer acts on its own
/// observation, never on the driver's: a corrupt chain halts it through
/// `refuse_corrupt`, as `validate`'s derivation would; a consistent one
/// replies `Ok`, and the ledger was the defect.
///
/// `height` must be the height the store connects at next. Above it the
/// derivation would read past the tip, and a height the writer cannot see
/// is not a hole; the reply is then `HeightClaim`, a driver defect, and
/// nothing is halted.
#[derive(Clone, Copy, Debug)]
pub struct ObserveTarget {
    /// The connecting height whose window is re-read.
    pub height: BlockHeight,
}

/// The curve-tree root going into `height` — `curve_tree_roots[height]`,
/// the state the header at `height` commits to (SCW-19; `EMPTY` at `0`).
/// `None` above `tip + 1`. The read the scenario driver holds the
/// wallet-side tree to (DRS-E3 §2.5).
#[derive(Clone, Copy, Debug)]
pub struct RootAt {
    /// The height asked for.
    pub height: BlockHeight,
}

/// `persona`'s bond record as the store holds it — `archival_bond[persona]`
/// (DRS-E1 A1), the row CEN-L7 reads a persona's standing from. `None` is
/// no record. The read the archival scenarios hold the writer to: a join
/// the validator admitted is `Some` here in the same block, with the
/// fields the verdict's delta carried (`DRS_E4_ARCHIVAL_WRITER.md` §6 row
/// 5).
#[derive(Clone, Copy, Debug)]
pub struct BondRecordOf {
    /// The persona asked for.
    pub persona: PCanonicalId,
}

/// The open epoch's accrued staker inflow as the store holds it —
/// `archival_budget_accruing[epoch]` (DRS-E1 A13). `None` before the
/// epoch's first accrual and after its close (SI-23), so a scenario can
/// derive what a block's accrual post-image must be from the row the
/// writer folds it onto, and hold the writer to the row's removal at the
/// close.
#[derive(Clone, Copy, Debug)]
pub struct BudgetAccruingOf {
    /// The epoch asked for.
    pub epoch: SettlementEpoch,
}

/// What a block producer needs from the chain to build the next
/// candidate, read on the view the validator will judge it against and
/// through the definitions the validator uses (`tx_volume_window`,
/// `mtp_median_at`) — so the template is priced at the operands it will be
/// judged by, never at a second copy of them: `chain_facts_on`, asked of
/// the connector. The scenario driver reads the chain this way; the tip
/// follower's producer calls `chain_facts_on` on the snapshot it reads
/// its claims and the pool on.
#[derive(Clone, Copy, Debug)]
pub struct TemplateFacts;

pub use crate::chain_facts::ChainFacts;
pub(crate) use crate::chain_facts::{chain_facts_on, FactsStop};

/// The recorded tip, as the dialer's handshake carries it (`SyncPayload`'s
/// fields): the block count, the tip's cumulative difficulty and its
/// identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ChainTip {
    /// Blocks recorded: the tip's height plus one, the count the
    /// handshake's `current_height` reports.
    pub count: shekyl_types::ChainCount,
    /// The tip's cumulative difficulty.
    pub cumulative_difficulty: shekyl_difficulty::CumulativeDifficulty,
    /// The tip's identity.
    pub top_id: BlockHash,
}

/// `TipChanged` (`DRS_X_STORE_FLIP.md` DX-Q2 item 5): the one source of the
/// tip. The connector publishes it on a `watch` after every committed
/// connect, pop and switch — after the write returns, never before the
/// commit — and once at start. `seq` rises with each publication, so a
/// consumer can tell two publications of one tip apart (a pop and the
/// connect back) and say which it last acted on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TipChanged {
    /// The publication's number: 0 at start, one more each time.
    pub seq: u64,
    /// The tip; `None` on an empty chain.
    pub tip: Option<ChainTip>,
}

/// A receiver of [`TipChanged`], for a consumer (the dialer's handshake,
/// new-block relay, the sync owner, the RPC, the pool, the miner's
/// template producer).
#[derive(Clone, Copy, Debug)]
pub struct WatchTip;

/// The recorded tip on `store` now.
fn chain_tip(store: &ChainStore) -> Result<Option<ChainTip>, StoreError> {
    let read = store.begin_read()?;
    let Some(tip) = read.tip()?.recorded else {
        return Ok(None);
    };
    let AtHeight::Recorded(info) = read.block_info(tip.height)? else {
        unreachable!("the recorded tip has its row");
    };
    Ok(Some(ChainTip {
        count: shekyl_types::ChainCount::with_tip(tip.height)
            .expect("a recorded tip has a successor count"),
        cumulative_difficulty: info.cumulative_difficulty,
        top_id: tip.hash,
    }))
}

/// What [`Connector::launch`] opens the actor from.
pub struct ConnectorArgs {
    /// The store this actor alone writes. Shared, so the readers that place
    /// arrivals and answer the RPC take their snapshots off the same file
    /// (the ingest service's router, `StoreFacts`); none of them writes.
    pub store: Arc<ChainStore>,
    /// Which rules are in force at each height (RD-Q10's driver half).
    pub rules: ChainRules,
    /// The tip follower's wake ([`crate::service::Follow::shown`]): fired
    /// when the bundle queue admits a bundle at the tip, so the posted job
    /// is rebuilt with the section that names it (module docs of
    /// `connector_bundles`). `None` where no follower builds jobs.
    pub bundle_queued: Option<Arc<tokio::sync::Notify>>,
    /// The ranker's wake (`service` module docs, *The ranked list*): fired
    /// after every write that can change which seeds the node needs: a
    /// tip move, and an alternative stored, promoted, refused or retired.
    /// `None` where nothing ranks.
    pub ranked: Option<Arc<tokio::sync::Notify>>,
    /// The pool owner's door, told what each committed write did to the
    /// tip before the tip is published (`POOL_OWNER_ROUND.md` §5i,
    /// `RV-Q3`): the reconcile the new tip asks for looks its spends up in
    /// the blocks it was told of. `None` where no pool is wired.
    pub pool: Option<NodeDoor>,
}

/// The store behind its latch: the only way to a write closure, refusing
/// every write after the first store-terminal fault (module docs). Reads
/// stay open.
struct Writer {
    store: Arc<ChainStore>,
    over: Option<RunEnd>,
}

impl Writer {
    const fn live(store: Arc<ChainStore>) -> Self {
        Self { store, over: None }
    }

    /// One write closure, or [`RunFault::Over`] once a terminal fault has
    /// been replied. A terminal fault out of `f` arms the latch; the first
    /// stands.
    fn write<R, F>(&mut self, f: F) -> Result<R, RunFault>
    where
        F: for<'id> FnOnce(&mut WriteBatch<'_, 'id>) -> Result<R, RunFault>,
    {
        if let Some(end) = self.over {
            return Err(RunFault::Over(end));
        }
        let result = self.store.write(f);
        self.latch(result)
    }

    /// The store for one operation that reads a snapshot and then writes —
    /// the switch, which judges on a snapshot before its write closure and
    /// keeps the verdicts alive through it (`switch.rs`). The same latch as
    /// [`Self::write`]: refused once over, armed by a terminal fault.
    fn with_store<R, F>(&mut self, f: F) -> Result<R, RunFault>
    where
        F: FnOnce(&ChainStore) -> Result<R, RunFault>,
    {
        if let Some(end) = self.over {
            return Err(RunFault::Over(end));
        }
        let result = f(&self.store);
        self.latch(result)
    }

    /// Arm the latch on a terminal fault; the first stands.
    fn latch<R>(&mut self, result: Result<R, RunFault>) -> Result<R, RunFault> {
        if let Some(end) = result.as_ref().err().and_then(RunEnd::of) {
            self.over.get_or_insert(end);
        }
        result
    }

    /// A read snapshot — open on a halted store, so the driver can still
    /// name the store's state (or meet the same hole the validator did).
    fn read(&self) -> Result<ReadSnapshot<'_>, StoreError> {
        self.store.begin_read()
    }
}

/// The single writer (module docs).
pub struct Connector {
    writer: Writer,
    /// [`TipChanged`]'s one publisher.
    tip: tokio::sync::watch::Sender<TipChanged>,
    /// The `following_degraded` latch as the store holds it, published after
    /// every write that sets it (`DRS_X_STORE_FLIP.md` DX-Q2 item 8). `None`
    /// is clear.
    degraded: tokio::sync::watch::Sender<Option<FollowingDegraded>>,
    /// The most recent switch deeper than the lock window
    /// ([`DeepReorg`]): an event, overwritten by
    /// the next, never read by anything that decides whether this node is
    /// following. Not persisted: the warning line is the durable record.
    deep_reorg: tokio::sync::watch::Sender<Option<DeepReorg>>,
    rules: ChainRules,
    /// [`ConnectorArgs::bundle_queued`].
    bundle_queued: Option<Arc<tokio::sync::Notify>>,
    /// [`ConnectorArgs::ranked`].
    ranked: Option<Arc<tokio::sync::Notify>>,
    /// [`ConnectorArgs::pool`].
    pool: Option<NodeDoor>,
    /// Drawable sets the count has already built, keyed by the epoch and
    /// the opening block's hash. Not chain state (`SO-D12b`).
    memo: DrawableMemo,
}

/// The connector actor's task. It ends when the actor has stopped, and its
/// output holds the stopped [`Connector`], which still owns its handle on
/// the [`ChainStore`]. redb's lock is held until the last handle on the
/// store drops, so a caller that reopens the file first joins this task and
/// drops its output (as `JoinedConnector::join` does), and drops its own
/// handles on the store.
pub type ConnectorTask = tokio::task::JoinHandle<Result<(Connector, ActorStopReason), PanicError>>;

/// A connector [`Connector::launch`] started: its address and its task.
pub struct Launched {
    /// The actor's address.
    pub actor: ActorRef<Connector>,
    /// The actor's task ([`ConnectorTask`]).
    pub task: ConnectorTask,
}

impl Actor for Connector {
    /// The connector [`Connector::launch`] built, the only way to one.
    type Args = Self;
    /// A start cannot fail: kameo 0.20 logs every error a start returns as
    /// `ActorStopReason::Panicked` at ERROR, so start work that can fail
    /// belongs in [`Connector::launch`], never in `on_start`.
    type Error = Infallible;

    async fn on_start(connector: Self, _actor_ref: ActorRef<Self>) -> Result<Self, Infallible> {
        Ok(connector)
    }

    /// No restart (RD-Q11): a panic stops the actor and it stays stopped.
    /// The kameo default, pinned here so a framework change cannot turn a
    /// halt into a retry loop.
    async fn on_panic(
        &mut self,
        _actor_ref: WeakActorRef<Self>,
        err: PanicError,
    ) -> Result<ControlFlow<ActorStopReason>, Infallible> {
        Ok(ControlFlow::Break(ActorStopReason::Panicked(err)))
    }
}

impl Connector {
    /// Open the connector over `args.store` and spawn it on the current
    /// Tokio runtime.
    ///
    /// Every step of the start that can fail runs here, before the actor
    /// exists: the tip and the `following_degraded` latch are read, and the
    /// bundle queue is reconciled with the body store (SI-41: what has no
    /// holder is dropped and logged). A fault comes back to the caller as
    /// the store's error. In the actor's start kameo would have logged it as
    /// a panic.
    ///
    /// # Errors
    ///
    /// The store's fault reading the tip or the latch, or writing the
    /// reconcile: a store opened read-only refuses that write.
    ///
    /// # Panics
    ///
    /// Outside a Tokio runtime, where the actor's task cannot be spawned.
    pub fn launch(args: ConnectorArgs) -> Result<Launched, StoreError> {
        let tip = chain_tip(&args.store)?;
        let degraded = args
            .store
            .begin_read()?
            .get_property::<FollowingDegradedCell>()?;
        Self::reconcile_queue(&args.store)?;
        let connector = Self {
            tip: tokio::sync::watch::Sender::new(TipChanged { seq: 0, tip }),
            degraded: tokio::sync::watch::Sender::new(degraded),
            deep_reorg: tokio::sync::watch::Sender::new(None),
            writer: Writer::live(args.store),
            rules: args.rules,
            bundle_queued: args.bundle_queued,
            ranked: args.ranked,
            pool: args.pool,
            memo: DrawableMemo::new(),
        };
        let prepared = PreparedActor::<Self>::new(kameo::mailbox::unbounded());
        let actor = prepared.actor_ref().clone();
        let task = prepared.spawn(connector);
        Ok(Launched { actor, task })
    }

    /// Write the `following_degraded` latch if it is clear, and publish
    /// the evidence on the watch. `true` when this call set it. One
    /// writer: the connector's own transaction (DX-Q2 item 8).
    pub(crate) fn note_degraded(&mut self, evidence: FollowingDegraded) -> Result<bool, RunFault> {
        let set = self.writer.write(|batch| {
            batch
                .raise_following_degraded(&evidence)
                .map_err(RunFault::Store)
        })?;
        if set {
            self.degraded.send_replace(Some(evidence));
        }
        Ok(set)
    }

    /// Report a switch deeper than the lock window: a warning, and the most
    /// recent record replaced. Refuses nothing and sets no latch.
    pub(crate) fn note_deep_reorg(&mut self, reorg: DeepReorg) {
        tracing::warn!(
            depth = reorg.depth.to_raw(),
            fork_at = reorg.fork_at.to_raw(),
            old_tip = %reorg.old_tip,
            new_tip = %reorg.new_tip,
            "a reorganization popped more blocks than the lock window; outputs a wallet \
             treated as spendable may have been un-confirmed"
        );
        self.deep_reorg.send_replace(Some(reorg));
    }

    /// Publish the tip after a committed write (module docs: `TipChanged`).
    /// A read that fails here leaves the last publication standing: the
    /// next write meets the same store.
    pub(crate) fn publish_tip(&self) {
        if let Ok(tip) = chain_tip(&self.writer.store) {
            self.tip.send_modify(|now| {
                now.seq += 1;
                now.tip = tip;
            });
        }
        self.seeds_may_have_moved();
    }

    /// Wake the ranker: a write may have changed the seeds the node needs
    /// ([`ConnectorArgs::ranked`]). The ranker reads a fresh snapshot, so
    /// a wake for a write that changed nothing costs one read.
    pub(crate) fn seeds_may_have_moved(&self) {
        if let Some(ranked) = &self.ranked {
            ranked.notify_one();
        }
    }
}

/// Chain sync's evidence of a heavier chain past the cap
/// (`P2P_3_CHAIN_SYNC_BRIEF.md` §A item 7): write the `following_degraded`
/// latch in the connector's own transaction. One latch, one writer. The
/// reply is whether this message set it; a latch already set keeps its
/// first evidence.
#[derive(Clone, Copy, Debug)]
pub struct RaiseAlarm(pub FollowingDegraded);

/// A receiver of the `following_degraded` latch: `None` is clear.
#[derive(Clone, Copy, Debug)]
pub struct WatchLatch;

/// A receiver of the most recent deep reorganization: `None` until one.
#[derive(Clone, Copy, Debug)]
pub struct WatchDeepReorg;

impl Message<WatchDeepReorg> for Connector {
    type Reply = tokio::sync::watch::Receiver<Option<DeepReorg>>;

    async fn handle(
        &mut self,
        _: WatchDeepReorg,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.deep_reorg.subscribe()
    }
}

impl Message<RaiseAlarm> for Connector {
    type Reply = Result<bool, RunFault>;

    async fn handle(
        &mut self,
        msg: RaiseAlarm,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let evidence = msg.0;
        self.note_degraded(evidence)
    }
}

impl Message<WatchLatch> for Connector {
    type Reply = tokio::sync::watch::Receiver<Option<FollowingDegraded>>;

    async fn handle(
        &mut self,
        _: WatchLatch,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.degraded.subscribe()
    }
}

impl Message<WatchTip> for Connector {
    type Reply = tokio::sync::watch::Receiver<TipChanged>;

    async fn handle(&mut self, _: WatchTip, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        self.tip.subscribe()
    }
}

impl Message<Apply> for Connector {
    type Reply = Result<Applied, RunFault>;

    async fn handle(&mut self, msg: Apply, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let rules = self.rules;
        let trust = self.rules.trust();
        let memo = &mut self.memo;
        let (applied, committed) = self.writer.write(|batch| {
            let mut applied = Applied::default();
            let mut committed = Vec::new();
            for (claimed, formed) in msg.0 {
                let Some(judged) = connect_step::judge_connecting(
                    &mut applied,
                    batch,
                    rules,
                    &trust,
                    memo,
                    claimed,
                    formed,
                )?
                else {
                    break;
                };
                let height = judged.height;
                applied.exercised.extend(judged.exercised());
                committed.push(judged.committed());
                batch.connect(judged.valid, judged.rule_set)?;
                connect_step::record_connected(&mut applied, height, judged.facts);
            }
            Ok((applied, committed))
        })?;
        if !committed.is_empty() {
            self.tip_moved(TipChange::Extended(committed));
        }
        Ok(applied)
    }
}

impl Message<Rewind> for Connector {
    type Reply = Result<Rewound, RunFault>;

    async fn handle(&mut self, msg: Rewind, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        let to = msg.to;
        self.rewind(|tip| match tip {
            Some(tip) if tip >= to => Ok(Some(to)),
            other => Err(RunFault::RewindTarget { to, tip: other }),
        })
    }
}

impl Message<PopBlocks> for Connector {
    type Reply = Result<Rewound, RunFault>;

    /// A count past the tip would pop genesis: the floor refuses it like
    /// any other pop below the lowest poppable height.
    async fn handle(
        &mut self,
        msg: PopBlocks,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        self.rewind(|tip| match tip {
            Some(tip) => Ok(tip.checked_sub_count(BlockCount::from_raw(msg.count))),
            None => Err(RunFault::RewindTarget {
                to: BlockHeight::ZERO,
                tip: None,
            }),
        })
    }
}

impl Connector {
    /// Pop until the tip is the height `target` names for the tip the
    /// writer holds; `None` is a target below genesis. Refused, before any
    /// pop, when the lowest block it would pop is below the lowest poppable
    /// height; otherwise the popped blocks' bodies are read first and
    /// returned.
    ///
    /// The tip, the floor and the bodies are read on one snapshot, then the
    /// pop is one write closure. This actor is the store's only writer, so
    /// the batch's tip is the snapshot's.
    fn rewind(
        &mut self,
        target: impl FnOnce(Option<BlockHeight>) -> Result<Option<BlockHeight>, RunFault>,
    ) -> Result<Rewound, RunFault> {
        if let Some(end) = self.writer.over {
            return Err(RunFault::Over(end));
        }
        let (tip, to, bodies) = {
            let snap = self.writer.read()?;
            let tip = snap.tip()?.recorded.map(|t| t.height);
            let to = target(tip)?;
            let Some(tip) = tip else {
                return Err(RunFault::RewindTarget {
                    to: to.unwrap_or(BlockHeight::ZERO),
                    tip: None,
                });
            };
            let floor = snap.undo_floor()?;
            let Some(to) = to.filter(|to| pop_stays_above_floor(*to, tip, floor)) else {
                return Ok(Rewound::Refused { tip, floor });
            };
            if to == tip {
                return Ok(Rewound::Popped {
                    popped: BlockCount::ZERO.to_raw(),
                    tip,
                    bodies: Vec::new(),
                });
            }
            let mut bodies = Vec::new();
            for height in heights_popped(to, tip) {
                match snap.candidate_at(height)? {
                    AtHeight::Recorded(candidate) => bodies.extend(candidate.transactions),
                    AtHeight::AboveTip => unreachable!("every height to the tip is recorded"),
                }
            }
            (tip, to, bodies)
        };
        let popped = tip
            .checked_sub(to)
            .ok_or(RunFault::RewindTarget { to, tip: Some(tip) })?;
        self.writer.write(|batch| {
            if batch.chain_view().tip()?.map(|t| t.height) != Some(tip) {
                return Err(RunFault::RewindTarget { to, tip: Some(tip) });
            }
            // The popped blocks' identities, read before they go: an alt
            // branch built on one no longer reaches the main chain, and
            // leaves with them (`store/alt.rs`, the invariant). A switch's
            // pops demote what they pop instead, so this is the rewind's.
            let view = batch.chain_view();
            let mut gone = Vec::new();
            for height in heights_popped(to, tip) {
                match view.header_at(height)? {
                    AtHeight::Recorded(record) => gone.push(record.hash),
                    AtHeight::AboveTip => unreachable!("every height to the tip is recorded"),
                }
            }
            drop(view);
            // One run of pops, then SI-5 over the tree they left
            // (`pop_many`): the belt is the run's, not each pop's.
            batch.pop_many(popped.to_raw())?;
            batch.retire_alt_blocks_on(&gone)?;
            Ok(())
        })?;
        self.tip_moved(TipChange::Rewound);
        Ok(Rewound::Popped {
            popped: popped.to_raw(),
            tip: to,
            bodies,
        })
    }
}

/// The first height a pop of everything above `to` would remove is at or
/// above `floor`, or the pop removes nothing.
fn pop_stays_above_floor(to: BlockHeight, tip: BlockHeight, floor: BlockHeight) -> bool {
    to == tip
        || to
            .checked_add(BlockCount::ONE)
            .is_some_and(|first| first >= floor)
}

/// Heights strictly above `after`, through `tip`.
///
/// The successor of the last height is not named, so a tip at the top of
/// the axis still walks.
fn heights_popped(after: BlockHeight, tip: BlockHeight) -> impl Iterator<Item = BlockHeight> {
    let mut next = after.checked_add(BlockCount::ONE);
    std::iter::from_fn(move || {
        let height = next?;
        if height > tip {
            return None;
        }
        next = height.checked_add(BlockCount::ONE);
        Some(height)
    })
}

impl Message<Digest> for Connector {
    type Reply = Result<crate::trace::Digest, RunFault>;

    async fn handle(&mut self, _: Digest, _ctx: &mut Context<Self, Self::Reply>) -> Self::Reply {
        Ok(self.writer.read()?.logical_state_digest_v0()?)
    }
}

impl Message<TablesDigest> for Connector {
    type Reply = Result<crate::trace::Digest, RunFault>;

    async fn handle(
        &mut self,
        _: TablesDigest,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.writer.read()?.tables_digest_v1()?)
    }
}

impl Message<ArchivalState> for Connector {
    type Reply = Result<ArchivalSnapshot, RunFault>;

    async fn handle(
        &mut self,
        _: ArchivalState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        Ok(self.writer.read()?.archival_snapshot()?)
    }
}

impl Message<CheckpointState> for Connector {
    type Reply = Result<TipEncodings, RunFault>;

    async fn handle(
        &mut self,
        _: CheckpointState,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        let read = self.writer.read()?;
        Ok(TipEncodings {
            tip: read.tip()?.recorded.map(|t| t.height),
            digest: read.logical_state_digest_v0()?,
            archival: read.archival_snapshot()?,
        })
    }
}

impl Message<TemplateFacts> for Connector {
    type Reply = Result<ChainFacts, RunFault>;

    /// `chain_facts_on` over one committed snapshot. A writer that is
    /// over answers so, as a write would. A row missing below the tip is
    /// the store's own error: a snapshot arms nothing (`SnapshotView`'s
    /// fault policy), and the writer halts when a write meets it. A
    /// definition that finds the chain corrupt halts the writer here,
    /// through a batch that commits nothing.
    async fn handle(
        &mut self,
        _: TemplateFacts,
        _ctx: &mut Context<Self, Self::Reply>,
    ) -> Self::Reply {
        if let Some(end) = self.writer.over {
            return Err(RunFault::Over(end));
        }
        let read = chain_facts_on(&self.writer.read()?);
        match read {
            Ok(facts) => Ok(facts),
            Err(FactsStop::NoNextHeight { tip }) => Err(RunFault::NoNextHeight { tip }),
            Err(FactsStop::Read(ViewRead::View(fault))) => Err(RunFault::Store(fault)),
            Err(FactsStop::Read(ViewRead::Corrupt(corrupt))) => self
                .writer
                .write(|batch| Err::<(), _>(RunFault::Store(batch.refuse_corrupt(corrupt))))
                .map(|()| unreachable!("the batch was refused")),
        }
    }
}

/// A `validate` fault on the connect batch, as the connector's reply — one
/// mapping for `Apply` and the switch's promotion. The corrupt arm arms the
/// halt on this batch (SI-10); [`fault_reply`] maps the rest.
fn validate_fault(
    batch: &WriteBatch<'_, '_>,
    height: BlockHeight,
    fault: Fault<StoreError>,
) -> RunFault {
    fault_reply(height, fault, |observed| {
        RunFault::Store(batch.refuse_corrupt(observed))
    })
}

/// The height the next block connects at and the hash it must name as its
/// parent, from the recorded tip: `(0, NULL)` on an empty chain, else
/// `(tip + 1, tip.hash)`. The one derivation both handlers use — the
/// producer to price a template, `Apply` to hold a source's claimed height
/// to it — so the two cannot drift. A tip with no successor is
/// [`RunFault::NoNextHeight`], not a saturated height.
fn connecting(tip: Option<shekyl_chain_rules::Tip>) -> Result<(BlockHeight, BlockHash), RunFault> {
    match tip {
        None => Ok((BlockHeight::ZERO, BlockHash::NULL)),
        Some(t) => Ok((
            t.height
                .checked_add(BlockCount::ONE)
                .ok_or(RunFault::NoNextHeight { tip: t.height })?,
            t.hash,
        )),
    }
}

#[cfg(test)]
mod settlement_tests {
    use shekyl_chain_rules::{CenRow, InvalidBlock, Locus};
    use shekyl_types::{BlockHash, BlockHeight};

    use super::{Applied, Settlement};

    fn refusal() -> InvalidBlock {
        InvalidBlock::new(CenRow::A2, Locus::Block)
    }

    fn connected(n: u64) -> Vec<(BlockHeight, BlockHash)> {
        (0..n)
            .map(|height| (BlockHeight::from_raw(height), BlockHash::NULL))
            .collect()
    }

    #[test]
    fn a_complete_run_landed() {
        let mut applied = Applied {
            connected: connected(2),
            ..Applied::default()
        };
        assert_eq!(applied.take_settlement(2), Settlement::Landed { landed: 2 });
    }

    #[test]
    fn a_short_prefix_is_placed_again() {
        let mut applied = Applied {
            connected: connected(1),
            ..Applied::default()
        };
        assert_eq!(applied.take_settlement(3), Settlement::Short { landed: 1 });
    }

    #[test]
    fn a_refusal_of_the_next_block_names_that_block() {
        let refused = refusal();
        let mut applied = Applied {
            connected: connected(1),
            refused: Some((BlockHeight::from_raw(1), refused)),
            ..Applied::default()
        };
        assert_eq!(
            applied.take_settlement(2),
            Settlement::Refused { landed: 1, refused }
        );
        assert!(applied.refused.is_none());
    }

    #[test]
    fn a_refusal_past_the_submission_or_an_overlong_prefix_is_broken() {
        let mut over = Applied {
            connected: connected(3),
            ..Applied::default()
        };
        assert_eq!(over.take_settlement(2), Settlement::Broken);
        let mut past = Applied {
            connected: connected(2),
            refused: Some((BlockHeight::from_raw(2), refusal())),
            ..Applied::default()
        };
        assert_eq!(past.take_settlement(2), Settlement::Broken);
    }
}
