// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The driver: `Source → form (N workers) → Sequencer → Connector → sinks`
//! (`DRS_E2_REPLAY_DRIVER.md` §1.1, RD-Q11, RD-Q13).
//!
//! One [`Drive`] owns the loop. It reads events from the [`Source`],
//! asserting their numbering as it goes; claims each block's seed from the
//! [`SeedLedger`] (asking the store, through the connector, for a seed
//! height the ledger's window has moved past — `seed` module docs); hands
//! the block to a blocking `form` worker (`shekyl-chain-rules::form` — this
//! crate does not wrap it); restores order through the [`Sequencer`]; and
//! sends runs of consecutive `Extend`s to the [`Connector`] in one message
//! each — one write closure per message. A `Rewind` is a **barrier**: no
//! block after it is formed until the pops have committed, because its seed
//! context is the post-rewind chain. The rewind occupies a sequence number;
//! [`Sequencer::advance`] moves past it without a formed payload.
//!
//! # Two bounds, two knobs
//!
//! [`PipelineConfig::window`] bounds what is formed **ahead of the writer**
//! — blocks in flight plus blocks formed and waiting in the sequencer — so
//! memory is a window's worth of formed candidates, and one [`Apply`] run
//! is at most a window. [`PipelineConfig::hashers`] bounds how many `form`
//! workers run **at once** — RandomX light mode is memory-bound, and more
//! hashers than cores thrash the 64 MiB scratchpad set rather than hash
//! (RD-F11: the per-hash wall grows with concurrency). The two are
//! independent: a wide window with few hashers keeps the writer fed while
//! the hashers stay honest.
//!
//! Stateless stages are plain tasks; the one stateful stage is the actor
//! (RD-Q11). The only state this loop holds between events is the ledger,
//! the sequencer's cursor and the report.
//!
//! # Sinks
//!
//! The trace carries at most one checkpoint, at its covered tip (RD-F18).
//! When the run is over and its committed tip is that height, the loop
//! asks the connector once for the redb side's state — the
//! [`crate::trace::Digest`] and the archival rows (DRS-E4 §3.8.1, version
//! `0x01`), one read — and records the digest beside the trace's
//! expectation and the rows' diff against the trace's `0x04` record. At the
//! end, after the run's last committed event. A refusal is a **recorded verdict**: the writer stays up;
//! this driver ends the run (an honest chain that refuses is a
//! disagreement; the live daemon (DRS-X) and the mutation family keep the same actor and decide
//! for themselves). A store halt is a fault.

use std::collections::{BTreeMap, BTreeSet};
use std::num::NonZeroUsize;
use std::sync::Arc;

use kameo::actor::PreparedActor;
use kameo::error::SendError;
use shekyl_chain_rules::{
    form, Candidate, Corrupt, FormAttempt, FormClaims, InvalidBlock, PaidEmission, ReferenceClaims,
    StructurallyValid, Verdict, Weights,
};
use shekyl_chain_store::archival_snapshot::SnapshotDiff;
use shekyl_chain_store::store::{AltCannot, ChainStore, StoreCannot, StoreError};
use shekyl_hasher::{Class, Ranked};
use shekyl_pow_randomx::Seedhash;
use shekyl_types::{
    BlockCount, BlockHash, BlockHeight, BlockWeight, CurveTreeRoot, LongTermWeight,
};
use shekyl_units::AtomicUnits;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::task::JoinSet;

use crate::connector::{
    Apply, CheckpointState, Connector, ConnectorArgs, Digest, HashAt, HeaderAt, ObserveTarget,
    OfferAlt, Offered, PopBeyondReorgCap, RefusePromotion, Reorganize, Rewind, Rewound, RunFault,
    SwitchDone, SwitchPlan, Switched, TablesDigest,
};
use crate::metrics::{Concurrency, Metrics, MetricsArtifact};
use crate::plan_form::{form_plan, FormedPlan, PlanStop};
use crate::pow::Pow;
use crate::router::{claim_alt, ClaimStop, ClaimedAlt};
use crate::schedule::ChainRules;
use crate::seed::{SeedClaim, SeedLedger};
use crate::sequencer::{SequenceError, Sequencer};
use crate::source::{IngestEvent, SequenceNo, Sequenced, Source};
use crate::target::TargetLedger;
use crate::trace::Trace;

/// Knobs with a rationale each (rule 175; module docs).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PipelineConfig {
    /// Blocks formed ahead of the writer at once — in flight plus waiting
    /// in the sequencer — and so the maximum run length one [`Apply`]
    /// carries.
    pub window: NonZeroUsize,
    /// `form` workers hashing at once.
    pub hashers: NonZeroUsize,
    /// Record [`crate::trace::Digest`] at every committed height. Legal
    /// only when each [`Apply`] connects one block: a wider commit writes
    /// the batch in one transaction, and a digest read after it names only
    /// the batch tip. The baseline that asks for a row per height sets this
    /// and a window of one. A normal run leaves it off and pays no scan.
    pub digest_each_commit: bool,
}

impl PipelineConfig {
    /// The default window: half of `SEEDHASH_EPOCH_LAG` (64) — a few dozen
    /// formed candidates in memory, and one `Apply` run of the same size,
    /// which amortises the two-fsync commit over a run without holding a
    /// write transaction open long.
    pub const DEFAULT_WINDOW: NonZeroUsize =
        match NonZeroUsize::new((shekyl_difficulty::SEEDHASH_EPOCH_LAG / 2) as usize) {
            Some(n) => n,
            None => unreachable!(),
        };

    /// The default hasher count: the host's parallelism, one when the
    /// platform will not say. Read at run time, never provisioned as a
    /// constant (rule 176: the floor is a stated device, and a knob that
    /// silently assumed it would mis-size every other host).
    #[must_use]
    pub fn default_hashers() -> NonZeroUsize {
        std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN)
    }
}

impl Default for PipelineConfig {
    fn default() -> Self {
        Self {
            window: Self::DEFAULT_WINDOW,
            hashers: Self::default_hashers(),
            digest_each_commit: false,
        }
    }
}

/// What a run produced.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RunReport {
    /// Blocks connected, in order.
    pub connected: Vec<(BlockHeight, BlockHash)>,
    /// `logical_state_digest_v0` at every height committed one block at a
    /// time, and at each rewind's `to`. Empty unless
    /// [`PipelineConfig::digest_each_commit`]: the scan is the store's own
    /// read, and a run that did not ask for the table does not take it.
    /// Keyed by height so a rewind drops the branch it popped and a
    /// re-extension replaces those rows.
    pub digests: BTreeMap<BlockHeight, crate::trace::Digest>,
    /// The census rows the connected blocks' verdicts exercised — the union
    /// of every `ChainValid`'s coverage.
    pub exercised: BTreeSet<&'static str>,
    /// The refusal that ended the run, if a verdict did.
    pub refused: Option<(BlockHeight, InvalidBlock)>,
    /// The redb-side digest at the trace's covered-tip checkpoint, beside
    /// the trace's expectation — read after the run's last committed event,
    /// when the committed tip is that height. `None` when the run ended
    /// elsewhere: **not compared**, never identical.
    pub checkpoint: Option<Checkpoint>,
    /// The checkpoint's other encoding (DRS-E4 §3.8.1, `ARW-25`): the
    /// redb-side archival rows at the covered tip diffed against the
    /// trace's `0x04` record, family by family, from the same read as
    /// `checkpoint` and `None` exactly when it is.
    pub archival: Option<ArchivalCheckpoint>,
    /// The derived-vs-baseline root comparison, per connected height the
    /// trace has facts for (DRS-E3 CTW-5, `DRS_E3_CURVE_WRITER.md` §3.8):
    /// how many heights were compared, and every one that disagreed.
    /// **Every** covered height of the **canonical** chain, never a sample.
    /// The trace is the Rust baseline [`crate::rebaseline`] wrote, indexed
    /// by height and describing the chain that run ended on, so a height an
    /// abandoned branch connected is not a comparison against anything: a
    /// `Rewind { to }` retracts every result above `to`, and the
    /// re-extension compares afresh. Zero compared on a trace with facts is
    /// a run that connected nothing, which the connected count already
    /// says; a gate over this field asserts the count first (rule 47). An
    /// empty trace ([`crate::trace::Trace::empty`]) compares nothing.
    pub roots: RootComparisons,
    /// The derived-vs-baseline **weights** comparison (CEN-G6/G6b, slice 7
    /// commit 4), the same shape and the same canonical-heights-only
    /// discipline as `roots`: at every connected height the trace has
    /// facts for, the verdict's `weight`, `long_term_weight` and
    /// `long_term_effective_median` against the baseline's three weight
    /// facts. A divergence is a change in what the Rust derives, recorded
    /// and never patched.
    pub weights: WeightComparisons,
    /// The derived-vs-baseline **emission** comparison (CEN-F14b / G12,
    /// slice 7 commit 5; CEN-F17 / G11, wave B), the same shape: at every
    /// connected height the trace has facts for, the verdict's
    /// `coins_generated` and burn against the baseline's. Consecutive
    /// accumulator rows differ by the paid reward, so this holds the
    /// penalty wherever a captured block is over the median (`median-full`'s
    /// block 211 is the one on record); the burn holds the fee split — the
    /// burn ratio over the FL-R16c supply and the escalation operand —
    /// wherever a captured block carries a fee.
    pub emission: EmissionComparisons,
    /// The RandomX measurement (RD-F11), as of the run's end.
    pub metrics: MetricsArtifact,
    /// One entry per committed `Rewind`: the digest **after the pop**, at
    /// `to` — the reorg family's "digest after each switch" (§3.8), and the
    /// pop-symmetry check through the actor (the state at `to` must be the
    /// state the chain had when `to` was first the tip).
    pub rewinds: Vec<Pop>,
    /// One entry per switch the fork choice made on an `Offer`: where the
    /// chain forked, how deep, the record that tipped it and the state it
    /// left. Derived on replay, never read from the source: a corpus says
    /// which blocks arrived, not whether the chain switched
    /// (`CHAIN_FORGE.md` §7.1). A forged chain's manifest names the
    /// switches its forge expects, and the replay test holds the two equal.
    pub switches: Vec<Switch>,
    /// The store's tables digest right after each record the trace names
    /// (`Trace::event_records`), beside the trace's expectation where it
    /// carries one (`CHAIN_FORGE.md` §8). A baseline writes these into the
    /// trace it writes; a replay holds each to the trace's.
    pub events: Vec<EventDigest>,
    /// The records the trace names whose digest the run never took, in
    /// record order: the source ended before them, or a refusal ended the
    /// run before or at them (a refused block's record has no state after
    /// it to digest).
    pub events_unreached: Vec<SequenceNo>,
}

/// The store's tables digest right after one indexed event's record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EventDigest {
    /// The event's corpus record.
    pub record: SequenceNo,
    /// This run's tables digest after it.
    pub ours: crate::trace::Digest,
    /// The trace's, where it carries one.
    pub theirs: Option<crate::trace::Digest>,
}

impl EventDigest {
    /// Whether the trace carried a digest here and this run's differed.
    #[must_use]
    pub fn diverged(&self) -> bool {
        self.theirs.is_some_and(|theirs| theirs != self.ours)
    }
}

/// The per-height root oracle's results (`RunReport::roots`), one per
/// canonical height compared: `None` where the derived root was the
/// recorded one, the divergence where it was not. Keyed by height so a
/// rewind can retract the abandoned branch's results and a re-extension
/// can replace them — a `Vec` of divergences would keep a popped height's
/// verdict forever.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RootComparisons {
    results: BTreeMap<BlockHeight, Option<RootDivergence>>,
}

impl RootComparisons {
    /// Connected canonical heights whose trace facts carried a root to
    /// compare.
    #[must_use]
    pub fn compared(&self) -> u64 {
        u64::try_from(self.results.len()).expect("a height count fits u64")
    }

    /// Every canonical height where the derived root was not the recorded
    /// one, ascending.
    pub fn diverged(&self) -> impl Iterator<Item = &RootDivergence> + '_ {
        self.results.values().flatten()
    }

    /// Whether any compared height diverged.
    #[must_use]
    pub fn any_diverged(&self) -> bool {
        self.diverged().next().is_some()
    }

    /// Record one height's comparison, replacing an earlier result at the
    /// same height (a re-extension after a rewind).
    fn record(&mut self, at: BlockHeight, ours: CurveTreeRoot, theirs: CurveTreeRoot) {
        let result = (ours != theirs).then_some(RootDivergence { at, ours, theirs });
        self.results.insert(at, result);
    }

    /// Retract every result above `to`: the heights a rewind popped were
    /// connected on a branch the chain abandoned, and the trace's row at
    /// those heights describes the branch it kept.
    fn retract_above(&mut self, to: BlockHeight) {
        self.results.retain(|height, _| *height <= to);
    }
}

/// One height where the store's derived root differed from the trace's.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RootDivergence {
    /// The connected height whose drain produced the root.
    pub at: BlockHeight,
    /// The verdict's derivation, recorded at `curve_tree_roots[at + 1]`.
    pub ours: CurveTreeRoot,
    /// The baseline's `root_after` — the root the store recorded after this
    /// block's drain.
    pub theirs: CurveTreeRoot,
}

/// The per-height weights oracle's results (`RunReport::weights`), keyed
/// by height for the same reason [`RootComparisons`] is: a rewind retracts
/// the abandoned branch's results and a re-extension replaces them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct WeightComparisons {
    results: BTreeMap<BlockHeight, Option<WeightDivergence>>,
}

impl WeightComparisons {
    /// Connected canonical heights whose trace facts carried weights to
    /// compare.
    #[must_use]
    pub fn compared(&self) -> u64 {
        u64::try_from(self.results.len()).expect("a height count fits u64")
    }

    /// Every canonical height where a derived weight value was not the
    /// recorded one, ascending.
    pub fn diverged(&self) -> impl Iterator<Item = &WeightDivergence> + '_ {
        self.results.values().flatten()
    }

    /// Whether any compared height diverged.
    #[must_use]
    pub fn any_diverged(&self) -> bool {
        self.diverged().next().is_some()
    }

    /// Record one height's comparison — the three values the trace holds
    /// and the verdict derives — replacing an earlier result at the same
    /// height.
    fn record(&mut self, at: BlockHeight, ours: Weights, theirs: RecordedWeightFacts) {
        let same = ours.weight == theirs.weight
            && ours.long_term_weight == theirs.long_term_weight
            && ours.medians.long_term_effective_median == theirs.long_term_effective_median;
        let result = (!same).then_some(WeightDivergence { at, ours, theirs });
        self.results.insert(at, result);
    }

    fn retract_above(&mut self, to: BlockHeight) {
        self.results.retain(|height, _| *height <= to);
    }
}

/// The baseline's three weight facts for one height: the block weight, the
/// long-term weight, and the long-term effective median the store recorded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedWeightFacts {
    /// The block's weight.
    pub weight: BlockWeight,
    /// The block's long-term weight.
    pub long_term_weight: LongTermWeight,
    /// The long-term effective median in force for the block.
    pub long_term_effective_median: LongTermWeight,
}

impl From<&crate::trace::Facts> for RecordedWeightFacts {
    fn from(facts: &crate::trace::Facts) -> Self {
        Self {
            weight: facts.weight,
            long_term_weight: facts.long_term_weight,
            long_term_effective_median: facts.long_term_effective_median,
        }
    }
}

/// One height where a derived weight value differed from the trace's.
/// Carries all three on each side: which one moved is the finding, and
/// the other two are its context (a wrong median moves the long-term
/// weight with it; a wrong weight alone does not).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WeightDivergence {
    /// The connected height.
    pub at: BlockHeight,
    /// The verdict's derivation.
    pub ours: Weights,
    /// The trace's record.
    pub theirs: RecordedWeightFacts,
}

/// The per-height emission oracle's results (`RunReport::emission`), keyed
/// by height for the same reason the other two are.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct EmissionComparisons {
    results: BTreeMap<BlockHeight, Option<EmissionDivergence>>,
}

impl EmissionComparisons {
    /// Connected canonical heights whose trace facts carried an
    /// accumulator to compare.
    #[must_use]
    pub fn compared(&self) -> u64 {
        u64::try_from(self.results.len()).expect("a height count fits u64")
    }

    /// Every canonical height where the derived accumulator was not the
    /// recorded one, ascending.
    pub fn diverged(&self) -> impl Iterator<Item = &EmissionDivergence> + '_ {
        self.results.values().flatten()
    }

    /// Whether any compared height diverged.
    #[must_use]
    pub fn any_diverged(&self) -> bool {
        self.diverged().next().is_some()
    }

    fn record(&mut self, at: BlockHeight, ours: PaidEmission, theirs: RecordedEmissionFacts) {
        let same = ours.coins_generated == theirs.coins_generated && ours.burned() == theirs.burned;
        let result = (!same).then_some(EmissionDivergence { at, ours, theirs });
        self.results.insert(at, result);
    }

    fn retract_above(&mut self, to: BlockHeight) {
        self.results.retain(|height, _| *height <= to);
    }
}

/// The two emission values the baseline records per height: the
/// accumulator (`coins_generated`, CEN-G12) and the destroyed amount
/// (`burned`, CEN-F17 / G11 — the fee split over the same parent-state
/// operands, so a match here is the burn ratio, the supply definition and
/// the escalation operand agreeing, not the accumulator alone).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecordedEmissionFacts {
    /// The baseline's `coins_generated`.
    pub coins_generated: AtomicUnits,
    /// The baseline's `burned`.
    pub burned: AtomicUnits,
}

impl From<&crate::trace::Facts> for RecordedEmissionFacts {
    fn from(facts: &crate::trace::Facts) -> Self {
        Self {
            coins_generated: facts.coins_generated,
            burned: facts.burned,
        }
    }
}

/// One height where the derived accumulator or burn differed from the
/// trace's. Carries the whole `PaidEmission`: the paid reward, its split
/// and the fee split are the context that says whether the penalty, the
/// emission curve, the burn ratio or the fold moved it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmissionDivergence {
    /// The connected height.
    pub at: BlockHeight,
    /// The verdict's derivation.
    pub ours: PaidEmission,
    /// The trace's record.
    pub theirs: RecordedEmissionFacts,
}

/// The covered-tip checkpoint, compared.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Checkpoint {
    /// The height after which both digests were taken.
    pub at: BlockHeight,
    /// The redb-side logical state.
    pub ours: crate::trace::Digest,
    /// The baseline's expectation: the digest the trace recorded at this
    /// height.
    pub theirs: crate::trace::Digest,
}

impl Checkpoint {
    /// Whether the two sides agree.
    #[must_use]
    pub fn identical(&self) -> bool {
        self.ours == self.theirs
    }
}

/// The covered-tip archival snapshot, compared row by row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ArchivalCheckpoint {
    /// The height after which both sides' rows were taken.
    pub at: BlockHeight,
    /// The redb rows against the baseline's, per family: `ours` is this
    /// run's redb side, `theirs` the trace's.
    pub diff: SnapshotDiff,
}

impl ArchivalCheckpoint {
    /// Whether every family agreed.
    #[must_use]
    pub fn identical(&self) -> bool {
        self.diff.is_identical()
    }
}

/// A committed rewind and the state it left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pop {
    /// The tip after the pop.
    pub to: BlockHeight,
    /// How many blocks the pop removed.
    pub popped: u64,
    /// The store's logical state at `to`, after the pop.
    pub digest: crate::trace::Digest,
}

/// A switch the fork choice made on an `Offer`, and the state it left.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    /// The offer whose arrival made its branch the heavier one: its place
    /// in the source's stream, which for a corpus is its record.
    pub record: SequenceNo,
    /// The fork point: the highest block the two branches share.
    pub fork: BlockHeight,
    /// How many blocks the switch demoted.
    pub depth: u64,
    /// The tip after the switch.
    pub tip: BlockHeight,
    /// The store's logical state at `tip`, after the switch.
    pub digest: crate::trace::Digest,
}

/// A way the run disagreed with the chain it replayed — what a caller with
/// no register to grade against must still not read as a pass (§1.3: the
/// success condition is *no unadjudicated disagreement*, and with no
/// register nothing is adjudicated).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disagreement {
    /// Rust refused a block the chain holds.
    Refused {
        /// Where.
        height: BlockHeight,
        /// The verdict.
        verdict: InvalidBlock,
    },
    /// The store's tables digest right after an indexed event's record
    /// differed from the trace's there (`CHAIN_FORGE.md` §8).
    EventDiverged {
        /// The event's corpus record.
        record: SequenceNo,
    },
    /// The trace names an indexed event whose digest the run never took
    /// ([`RunReport::events_unreached`]).
    EventUnreached {
        /// The event's corpus record.
        record: SequenceNo,
    },
    /// The redb digest differed from the trace's checkpoint.
    Diverged {
        /// The checkpoint height.
        at: BlockHeight,
    },
    /// The redb archival rows differed from the trace's `0x04` record at
    /// the checkpoint (DRS-E4 §3.8.1); the report's
    /// [`ArchivalCheckpoint`] names the family and the key.
    ArchivalDiverged {
        /// The checkpoint height.
        at: BlockHeight,
    },
    /// The derived curve-tree root after a block differed from the root
    /// the baseline recorded for it (DRS-E3 CTW-5). Adjudicated against the
    /// spec, never patched around: the fixtures are chains a previous run
    /// connected and the root is this run's derivation.
    RootDiverged {
        /// The connected height.
        at: BlockHeight,
    },
    /// A derived weight value — the block's weight, its long-term weight
    /// or the long-term effective median it was judged under — differed
    /// from what the trace recorded for that height (CEN-G6/G6b). The
    /// same discipline as `RootDiverged`: adjudicated, never patched.
    WeightsDiverged {
        /// The connected height.
        at: BlockHeight,
    },
    /// The derived accumulator — the parent's plus the paid reward
    /// (CEN-F14b / G12) — differed from the trace's `coins_generated`, or
    /// the derived burn (CEN-F17 / G11) from its `burned`.
    EmissionDiverged {
        /// The connected height.
        at: BlockHeight,
    },
}

impl RunReport {
    /// Blocks popped over every committed rewind and every switch.
    #[must_use]
    pub fn popped(&self) -> u64 {
        let rewound: u64 = self.rewinds.iter().map(|r| r.popped).sum();
        let switched: u64 = self.switches.iter().map(|s| s.depth).sum();
        rewound + switched
    }

    /// Every way the run disagreed with the chain, in the order they can
    /// occur: a root that diverged at a height, a checkpoint that diverged
    /// (digest, then archival rows), a refusal that ended the run.
    pub fn disagreements(&self) -> impl Iterator<Item = Disagreement> + '_ {
        let roots = self
            .roots
            .diverged()
            .map(|d| Disagreement::RootDiverged { at: d.at });
        let weights = self
            .weights
            .diverged()
            .map(|d| Disagreement::WeightsDiverged { at: d.at });
        let emission = self
            .emission
            .diverged()
            .map(|d| Disagreement::EmissionDiverged { at: d.at });
        let diverged = self
            .checkpoint
            .as_ref()
            .filter(|c| !c.identical())
            .map(|c| Disagreement::Diverged { at: c.at });
        let archival = self
            .archival
            .as_ref()
            .filter(|a| !a.identical())
            .map(|a| Disagreement::ArchivalDiverged { at: a.at });
        let refused = self
            .refused
            .as_ref()
            .map(|(height, verdict)| Disagreement::Refused {
                height: *height,
                verdict: *verdict,
            });
        let events = self
            .events
            .iter()
            .filter(|event| event.diverged())
            .map(|event| Disagreement::EventDiverged {
                record: event.record,
            });
        let unreached = self
            .events_unreached
            .iter()
            .map(|record| Disagreement::EventUnreached { record: *record });
        roots
            .chain(weights)
            .chain(emission)
            .chain(diverged)
            .chain(archival)
            .chain(refused)
            .chain(events)
            .chain(unreached)
    }
}

/// Why a run ended in an error.
#[derive(Debug, thiserror::Error)]
pub enum PipelineFault<SrcF, SubF> {
    /// The source failed.
    #[error("source: {0:?}")]
    Source(SrcF),
    /// The source's first `Extend` is not the store's next height: formed
    /// as is, it would be judged at the wrong height and its refusal read
    /// as a verdict (`Source::first_height`).
    #[error("the source starts at height {source_first}, the store's next height is {store_next}")]
    Misaligned {
        /// Where the source's first block belongs.
        source_first: BlockHeight,
        /// The height the store would connect next.
        store_next: BlockHeight,
    },
    /// The verifier could not compute (§1.1: terminal for the run).
    #[error("substrate: {0:?}")]
    Substrate(SubF),
    /// The hasher stopped under the run: a form's job was never granted.
    /// The caller stopped it while the run still formed.
    #[error("the hasher stopped before a form's job was granted")]
    HasherStopped,
    /// A `form` worker was cancelled or panicked.
    #[error("form worker: {0}")]
    Worker(#[from] tokio::task::JoinError),
    /// The sequencer refused a position, or the source's numbering has a
    /// hole (a driver or source defect).
    #[error(transparent)]
    Sequence(#[from] SequenceError),
    /// No seed could be claimed for `height`: neither the ledger nor the
    /// store has the block at its seed height.
    #[error("no seed for height {height}: the block at seed height {seed_height} is neither read nor recorded")]
    SeedUnknown {
        /// The connecting height.
        height: BlockHeight,
        /// The height whose hash was needed.
        seed_height: BlockHeight,
    },
    /// No target could be claimed for `height`: the block at a height the
    /// LWMA-1 window reads is neither read nor recorded.
    #[error(
        "no target for height {height}: the header at {header_height} is neither read nor recorded"
    )]
    HeaderUnknown {
        /// The connecting height.
        height: BlockHeight,
        /// The height whose header was needed.
        header_height: BlockHeight,
    },
    /// The target ledger observed a corrupt window the store's own view does
    /// not hold: a defect in the ledger, never a property of the chain.
    #[error("target ledger defect at height {height}: {corrupt}")]
    TargetLedger {
        /// The connecting height.
        height: BlockHeight,
        /// What the ledger's derivation observed.
        corrupt: shekyl_chain_rules::Corrupt,
    },
    /// A store read outside the actor failed.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// The connector replied with a fault.
    #[error(transparent)]
    Connector(#[from] RunFault),
    /// The connector could not be reached: not running, stopped, or its
    /// mailbox full.
    #[error("connector unreachable")]
    Mailbox,
    /// The source's `Rewind { to }` would pop a block below the lowest
    /// poppable height. The writer refused it before any pop; a source
    /// that asks for it is defective.
    #[error("rewind to {to} would pop below the lowest poppable height {floor} (tip {tip})")]
    RewindBelowFloor {
        /// The rewind's target.
        to: BlockHeight,
        /// The tip, unchanged.
        tip: BlockHeight,
        /// The lowest poppable height.
        floor: BlockHeight,
    },
    /// An `Offer` the run could not carry to the fork choice, or whose
    /// switch it could not follow. Each is a corpus that asked for what
    /// this chain cannot do, never a verdict on the block: a verdict is a
    /// [`RunReport::refused`].
    #[error("the offer at {record:?}: {stop}")]
    Offer {
        /// The offer's place in the stream.
        record: SequenceNo,
        /// Why.
        stop: OfferStop,
    },
    /// [`PipelineConfig::digest_each_commit`] needs one block per commit.
    /// A wider window can put several blocks in one transaction, and a
    /// digest read after that transaction names only the batch tip. The
    /// run refuses that window before it connects anything, and refuses
    /// again if an apply, or a switch, still covers more than one block.
    #[error(
        "a digest at every height needs one block per commit; {connected} blocks would share one"
    )]
    DigestWindow {
        /// How many blocks one commit would cover.
        connected: usize,
    },
}

/// Why an `Offer` stopped the run ([`PipelineFault::Offer`]).
#[derive(Debug, thiserror::Error)]
pub enum OfferStop {
    /// Its parent chain reaches no block the store holds (CEN-K2's
    /// orphan): the corpus offered a block before its parent.
    #[error("its parent chain reaches no held block (first unheld: {at:?})")]
    Unlinked {
        /// The first hash neither table holds.
        at: BlockHash,
    },
    /// The store already holds it: the corpus offered a block twice, or one
    /// of the chain.
    #[error("the store already holds it")]
    AlreadyHeld,
    /// The early gate refused to hash it: its fork or its seed is outside
    /// what this node hashes for an alternative (`cache_window`).
    #[error("the early gate did not hash it: {why}")]
    NotHashed {
        /// The gate's answer.
        why: String,
    },
    /// The headers its target window reads are corrupt.
    #[error("its target window at height {height} is corrupt: {corrupt}")]
    Corrupt {
        /// The height whose window it was.
        height: BlockHeight,
        /// What was observed.
        corrupt: Corrupt,
    },
    /// The fork choice switches to it, but the fork is deeper than the
    /// reorg cap (`E5-Q6`): a local outcome.
    #[error("its fork is past the reorg cap: {beyond:?}")]
    BeyondCap {
        /// The cap the fork exceeded.
        beyond: PopBeyondReorgCap,
    },
    /// The switch's pop met the undo floor: this node cannot follow the
    /// heavier chain (F-1, local).
    #[error("the switch's pop met the undo floor {floor} at tip {tip}")]
    BelowFloor {
        /// The tip the pop met.
        tip: u64,
        /// The persisted undo floor.
        floor: u64,
    },
    /// A block the switch demotes, which this run connected, did not form
    /// again: an invariant, not a verdict.
    #[error("a demoted block {hash:?} did not form again: {refused}")]
    DemotionRefused {
        /// The demoted block.
        hash: BlockHash,
        /// What `form` said.
        refused: InvalidBlock,
    },
}

/// What a `form` worker hands the sequencer: the formed height, or the
/// substrate's inability to compute.
type Formed<F> = Result<(BlockHeight, Verdict<StructurallyValid>), Unformed<F>>;

/// Why a form produced no verdict.
enum Unformed<F> {
    /// The substrate faulted.
    Substrate(F),
    /// The job was never granted ([`PipelineFault::HasherStopped`]).
    HasherStopped,
}

impl<F> Unformed<F> {
    fn fault<SrcF>(self) -> PipelineFault<SrcF, F> {
        match self {
            Self::Substrate(fault) => PipelineFault::Substrate(fault),
            Self::HasherStopped => PipelineFault::HasherStopped,
        }
    }
}

/// The replay run has no stop of its own: its jobs wait for the hasher.
static NEVER_STOPS: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// A handler's own error is the connector's fault; every other way an
/// `ask` can fail is the mailbox.
fn collapse<M, SrcF, SubF>(err: SendError<M, RunFault>) -> PipelineFault<SrcF, SubF> {
    match err {
        SendError::HandlerError(e) => PipelineFault::Connector(e),
        SendError::ActorNotRunning(_)
        | SendError::ActorStopped
        | SendError::MailboxFull(_)
        | SendError::Timeout(_) => PipelineFault::Mailbox,
    }
}

/// The height after `tip`, or the first height on an empty store. A chain
/// does not reach `u64::MAX` blocks; the store itself refuses to record a
/// tip there, so no honest source can ask for its successor.
fn next_height(tip: Option<BlockHeight>) -> BlockHeight {
    tip.map_or(BlockHeight::ZERO, |t| {
        t.checked_add(BlockCount::ONE)
            .expect("the height space is not exhausted by a recorded chain")
    })
}

/// Run a source to exhaustion against `store`.
///
/// `metrics` must be the sink `pow` records into (`pow` module docs): the
/// pipeline times each block's `form` into it and snapshots it for the
/// report, with `pow`'s derives.
///
/// Each block is formed as one job on its seed ([`Pow::run`]). The run
/// ranks the seed it forms under first and the one before it second, so
/// a seed epoch's cache stays warm between forms and the previous epoch's
/// serves the forms still in flight under it.
///
/// # Errors
///
/// Any [`PipelineFault`]; the report up to the fault is not returned (the
/// store carries what landed; `metrics` carries the measurement).
pub async fn run<Src, P>(
    source: &mut Src,
    pow: Arc<P>,
    metrics: Arc<Metrics>,
    rules: ChainRules,
    store: ChainStore,
    trace: Arc<Trace>,
    cfg: PipelineConfig,
) -> Result<RunReport, PipelineFault<Src::Fault, P::Fault>>
where
    Src: Source,
    P: Pow,
{
    // A per-height digest is the digest after that height's own commit.
    // Refusing a wider window here leaves the store untouched: the check
    // inside the apply is the backstop if a one-block window still batches.
    if cfg.digest_each_commit && cfg.window != NonZeroUsize::MIN {
        return Err(PipelineFault::DigestWindow {
            connected: cfg.window.get(),
        });
    }
    let form_at = next_height(store.begin_read()?.tip()?.recorded.map(|t| t.height));
    if source.first_height() != form_at {
        return Err(PipelineFault::Misaligned {
            source_first: source.first_height(),
            store_next: form_at,
        });
    }
    metrics.configured(Concurrency {
        hashers: cfg.hashers.get(),
        window: cfg.window.get(),
    });

    // Prepared rather than `Connector::spawn`, so the task handle is ours:
    // the actor owns the store, and `run` must not return before the task
    // has dropped it (a caller reopening the file would otherwise race the
    // engine's lock).
    let prepared = PreparedActor::<Connector>::new(kameo::mailbox::unbounded());
    let connector = prepared.actor_ref().clone();
    // The run reads the store beside the actor for an offer's claims, as
    // the node's router does (`router::claim_alt`); the actor is its one
    // writer. The run's handle is dropped before the actor is waited for.
    let store = Arc::new(store);
    let actor_task = prepared.spawn(ConnectorArgs {
        store: Arc::clone(&store),
        rules,
        bundle_queued: None,
        ranked: None,
        pool: None,
    });

    let mut drive = Drive {
        source,
        pow,
        metrics: &metrics,
        rules,
        connector: &connector,
        store,
        trace: &trace,
        cfg,
        ledger: SeedLedger::new(),
        targets: TargetLedger::new(),
        form_at,
        next_seq: SequenceNo::FIRST,
        checkpoint_at: trace.checkpoint().map(|(h, _)| h),
        report: RunReport::default(),
        sequencer: Sequencer::new(SequenceNo::FIRST),
        ranked: None,
        hashers: Arc::new(Semaphore::new(cfg.hashers.get())),
        in_flight: JoinSet::new(),
        pending: None,
        capture: trace.event_records().collect(),
        pending_digest: None,
        exhausted: false,
        unclaimable: None,
    };
    let outcome = drive.run_loop().await;
    drop(drive);

    // On every path — a finished run or a fault — stop the actor and wait
    // for its task to end, which is when the store it owns is dropped. A
    // stop refused because the actor already stopped on its own is the same
    // outcome.
    let _already_stopped = connector.stop_gracefully().await.is_err();
    connector.wait_for_shutdown().await;
    let _actor_and_reason = actor_task.await;
    outcome
}

/// The loop's state, named. Fill, collect, apply, barrier are the four
/// steps; a `Drive` is what holds them together.
struct Drive<'a, Src, P>
where
    Src: Source,
    P: Pow,
{
    source: &'a mut Src,
    pow: Arc<P>,
    metrics: &'a Arc<Metrics>,
    rules: ChainRules,
    connector: &'a kameo::actor::ActorRef<Connector>,
    /// The store the actor writes, read here for an offer's claims.
    store: Arc<ChainStore>,
    trace: &'a Arc<Trace>,
    cfg: PipelineConfig,
    ledger: SeedLedger,
    /// The headers the next target claim reads (`target` module docs).
    targets: TargetLedger,
    /// The height the next `Extend` connects at.
    form_at: BlockHeight,
    /// The sequence number the next event must carry.
    next_seq: SequenceNo,
    checkpoint_at: Option<BlockHeight>,
    report: RunReport,
    sequencer: Sequencer<Formed<P::Fault>>,
    /// The seed the forms hash under now, which the last list sent ranks
    /// first.
    ranked: Option<BlockHash>,
    /// One permit per hasher; a worker holds its permit for the life of
    /// its `form`.
    hashers: Arc<Semaphore>,
    in_flight: JoinSet<Sequenced<Formed<P::Fault>>>,
    /// The `Rewind` or `Offer` read but not yet carried out, if any: a
    /// barrier, so `fill` reads nothing past it and it is carried out once
    /// nothing is in flight ahead of it.
    pending: Option<Sequenced<Barrier>>,
    /// The records to take the tables digest after, ascending, not yet
    /// reached (`Trace::event_records`).
    capture: std::collections::VecDeque<SequenceNo>,
    /// A capture record read but not yet digested: a barrier, so `fill`
    /// reads nothing past it and the digest is taken once the record has
    /// committed with nothing in flight ahead of it.
    pending_digest: Option<SequenceNo>,
    /// No further event is read: the source ended, or a block was refused
    /// or found unclaimable before it was formed. A refusal ends the run,
    /// and nothing past an unformed block has a target to claim.
    exhausted: bool,
    /// The connecting height whose target claim observed a corrupt window,
    /// and what it observed. Asked of the writer once the blocks in flight
    /// have drained (`target` module docs).
    unclaimable: Option<(BlockHeight, shekyl_chain_rules::Corrupt)>,
}

impl<Src, P> Drive<'_, Src, P>
where
    Src: Source,
    P: Pow,
{
    async fn run_loop(&mut self) -> Result<RunReport, PipelineFault<Src::Fault, P::Fault>> {
        loop {
            self.fill().await?;
            self.collect().await?;
            self.apply_ready().await?;
            if self.report.refused.is_some() {
                break;
            }
            self.try_barrier().await?;
            if self.report.refused.is_some() {
                break;
            }
            self.try_event_digest().await?;
            if self.exhausted
                && self.in_flight.is_empty()
                && self.pending.is_none()
                && self.pending_digest.is_none()
            {
                // Every block ahead of an unclaimable one has been judged,
                // so the writer's tip is its parent: the writer re-derives
                // the window over its own view and halts on what it sees.
                if let Some((height, corrupt)) = self.unclaimable.take() {
                    return Err(self.observe_target(height, corrupt).await);
                }
                // Nothing left to read, form or pop. Every numbered event
                // was formed or advanced over, so nothing can be waiting;
                // if something is, it is a defect to surface, not a queue
                // to spin on.
                if self.sequencer.pending() != 0 {
                    return Err(SequenceError::Stranded {
                        next: self.sequencer.next_expected(),
                        pending: self.sequencer.pending(),
                    }
                    .into());
                }
                break;
            }
        }
        // A record whose digest the run never took: the source ended, or a
        // refusal ended the run, before it or at it. A record read and not
        // yet digested is one of them: it left `capture` when it was read,
        // and `fill` read nothing past it, so a refusal that ended the run
        // was of its block or of one ahead of it. It precedes every record
        // still in `capture`.
        self.report.events_unreached = self
            .pending_digest
            .take()
            .into_iter()
            .chain(self.capture.drain(..))
            .collect();
        self.compare_checkpoint().await?;
        self.report.metrics = self.metrics.snapshot(self.pow.hasher_reading());
        Ok(std::mem::take(&mut self.report))
    }

    /// Read events and start forming them, while the window has room and a
    /// hasher is free. Stops at a `Rewind` or an `Offer` (a barrier) and at
    /// exhaustion.
    async fn fill(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        while !self.exhausted
            && self.pending.is_none()
            && self.pending_digest.is_none()
            && self.in_flight.len() + self.sequencer.pending() < self.cfg.window.get()
        {
            // The permit is taken before the event is read, so no event is
            // pulled from the source and then held with nowhere to go.
            let Ok(permit) = Arc::clone(&self.hashers).try_acquire_owned() else {
                break;
            };
            let Some(event) = self.source.next().map_err(PipelineFault::Source)? else {
                self.exhausted = true;
                break;
            };
            self.take_sequence(event.seq)?;
            if self.capture.front() == Some(&event.seq) {
                self.pending_digest = self.capture.pop_front();
            }
            match event.event {
                IngestEvent::Rewind { to } => {
                    self.pending = Some(Sequenced {
                        seq: event.seq,
                        event: Barrier::Rewind(to),
                    });
                }
                IngestEvent::Offer(candidate) => {
                    self.pending = Some(Sequenced {
                        seq: event.seq,
                        event: Barrier::Offer(candidate),
                    });
                }
                IngestEvent::Extend(candidate) => {
                    self.spawn_form(event.seq, candidate, permit).await?;
                }
            }
        }
        Ok(())
    }

    /// The numbering contract, asserted at the event: consecutive from
    /// `FIRST`, or the source is defective and the run says so here rather
    /// than parking items behind a number nothing will fill.
    fn take_sequence(&mut self, seq: SequenceNo) -> Result<(), SequenceError> {
        if seq != self.next_seq {
            return Err(SequenceError::NotNext {
                expected: self.next_seq,
                found: seq,
            });
        }
        self.next_seq = seq.next();
        Ok(())
    }

    /// Assign the next height, claim its seed, rank the epoch if it changed,
    /// and start the worker. The permit rides with the worker and is
    /// released when `form` returns.
    async fn spawn_form(
        &mut self,
        seq: SequenceNo,
        candidate: Box<shekyl_chain_rules::Candidate>,
        permit: OwnedSemaphorePermit,
    ) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let height = self.form_at;
        self.form_at = next_height(Some(height));
        self.ledger.record(height, candidate.block.hash());
        let seed = self.claim_seed(height).await?;
        let in_force = self.rules.in_force(height);
        let target = match self.claim_target(height, &in_force).await? {
            Ok(target) => target,
            Err(corrupt) => {
                self.unclaimable(height, corrupt);
                return Ok(());
            }
        };
        // The third claim: the height and root of every reference a listed
        // body names, off the same ledger (`CHAIN_RULES_CRATE.md` §4.6).
        // Read before this block's own header joins the ledger — a block
        // cannot reference itself (CEN-I11) — and before the window moves.
        let references = match ReferenceClaims::from_headers(&self.targets, height, &candidate) {
            Ok(references) => references,
            Err(never) => match never {},
        };
        if let Err(corrupt) = self.targets.extend(height, &candidate.block, target) {
            self.unclaimable(height, corrupt);
            return Ok(());
        }
        self.targets.forget_below_window_of(height);
        // The seed this run forms under now is ranked first and the one
        // before it second: a ranked seed stays warm between forms, where
        // an unranked one is freed whenever no form holds it. The null
        // seed is genesis's cache, a real 256 MiB fill, and is ranked like
        // any other here: this run has no store-backed ranker.
        if self.ranked != Some(seed) {
            let as_seed = |seed: &BlockHash| Seedhash::from_bytes(*seed.as_bytes());
            let list = Ranked::new(as_seed(&seed), self.ranked.as_ref().map(as_seed), None)
                .expect("the seed changed, so the two differ");
            self.pow.rank(list);
            self.ranked = Some(seed);
        }
        let pow = Arc::clone(&self.pow);
        let metrics = Arc::clone(self.metrics);
        let network = self.rules.trust().network_id();
        self.in_flight.spawn_blocking(move || {
            let formed = pow.run(Class::Chain, seed, &NEVER_STOPS, |job| {
                let started = std::time::Instant::now();
                let verdict = form(
                    *candidate,
                    &FormClaims {
                        rule_set: &in_force,
                        seed,
                        target,
                        references: &references,
                        network,
                    },
                    job,
                    FormAttempt::FIRST,
                );
                metrics.block_formed(started.elapsed());
                verdict
            });
            drop(permit);
            let event = match formed {
                Some(Ok(verdict)) => Ok((height, verdict)),
                Some(Err(fault)) => Err(Unformed::Substrate(fault)),
                None => Err(Unformed::HasherStopped),
            };
            Sequenced { seq, event }
        });
        Ok(())
    }

    /// The seed for a block connecting at `connecting`: the ledger's, or
    /// the store's for a seed height the ledger's window has moved past
    /// (`seed` module docs), recorded so the next claim at that seed
    /// height is the ledger's. Between rewinds seed heights never decrease,
    /// so what lies below this one is forgotten.
    async fn claim_seed(
        &mut self,
        connecting: BlockHeight,
    ) -> Result<BlockHash, PipelineFault<Src::Fault, P::Fault>> {
        let seed = match self.ledger.claim(connecting) {
            SeedClaim::Known(seed) => seed,
            SeedClaim::Unread { seed_height } => {
                let recorded = self
                    .connector
                    .ask(HashAt {
                        height: seed_height,
                    })
                    .await
                    .map_err(collapse)?;
                let Some(seed) = recorded else {
                    return Err(PipelineFault::SeedUnknown {
                        height: connecting,
                        seed_height,
                    });
                };
                self.ledger.record(seed_height, seed);
                seed
            }
        };
        if let Some(seed_height) = shekyl_chain_rules::seed_height(connecting) {
            self.ledger.forget_below(seed_height);
        }
        Ok(seed)
    }

    /// The target for a block connecting at `connecting` under `rule_set`:
    /// the ledger's derivation, after the store has answered every height
    /// the ledger's window lacks (`target` module docs). The inner `Err` is
    /// a corrupt window, the writer's to judge.
    async fn claim_target(
        &mut self,
        connecting: BlockHeight,
        rule_set: &shekyl_chain_rules::RuleSet,
    ) -> Result<
        Result<shekyl_chain_rules::Target, shekyl_chain_rules::Corrupt>,
        PipelineFault<Src::Fault, P::Fault>,
    > {
        for height in self.targets.missing_for(connecting) {
            let recorded = self
                .connector
                .ask(HeaderAt { height })
                .await
                .map_err(collapse)?;
            let Some(record) = recorded else {
                return Err(PipelineFault::HeaderUnknown {
                    height: connecting,
                    header_height: height,
                });
            };
            self.targets.record(height, record);
        }
        Ok(self.targets.claim(connecting, rule_set))
    }

    /// A block whose target cannot be claimed: it is not formed, nothing
    /// more is read, and once the blocks in flight drain the writer is asked
    /// to judge the window (`run_loop`).
    fn unclaimable(&mut self, height: BlockHeight, corrupt: shekyl_chain_rules::Corrupt) {
        self.exhausted = true;
        self.unclaimable = Some((height, corrupt));
    }

    /// The writer re-derives the target and its work for `height` over its
    /// own view. Its halt, if it observes the corruption itself, is the
    /// run's fault; if its view is consistent, the ledger was wrong.
    async fn observe_target(
        &mut self,
        height: BlockHeight,
        corrupt: shekyl_chain_rules::Corrupt,
    ) -> PipelineFault<Src::Fault, P::Fault> {
        match self.connector.ask(ObserveTarget { height }).await {
            Err(fault) => collapse(fault),
            Ok(()) => PipelineFault::TargetLedger { height, corrupt },
        }
    }

    /// Wait for one worker, then take every other one already finished, so
    /// a run covers everything formed by the time the writer is asked.
    async fn collect(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let Some(done) = self.in_flight.join_next().await else {
            return Ok(());
        };
        self.sequencer.push(done?)?;
        while let Some(done) = self.in_flight.try_join_next() {
            self.sequencer.push(done?)?;
        }
        Ok(())
    }

    /// Send the releasable run — at most a window, by the fill bound — to
    /// the writer, and record what it did.
    async fn apply_ready(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let mut run: Vec<(BlockHeight, Verdict<StructurallyValid>)> = Vec::new();
        while let Some(item) = self.sequencer.pop_ready() {
            run.push(item.event.map_err(Unformed::fault)?);
        }
        if run.is_empty() {
            return Ok(());
        }
        let applied = self.connector.ask(Apply(run)).await.map_err(collapse)?;
        self.report
            .exercised
            .extend(applied.exercised.iter().copied());
        self.report
            .connected
            .extend(applied.connected.iter().copied());
        self.compare(&applied.roots, &applied.weights, &applied.emission);
        if let Some(refused) = applied.refused {
            self.report.refused = Some(refused);
        }
        if self.cfg.digest_each_commit {
            self.record_commit_digest(&applied.connected).await?;
        }
        Ok(())
    }

    /// Hold what the verdicts derived for connected (or promoted) heights
    /// against the trace's facts at those heights.
    fn compare(
        &mut self,
        roots: &[(BlockHeight, CurveTreeRoot)],
        weights: &[(BlockHeight, Weights)],
        emission: &[(BlockHeight, PaidEmission)],
    ) {
        // CTW-5: the derived root against the trace's, at every connected
        // height the trace covers. The trace's root is the comparison
        // input, not a fact the store was handed (it left `ConnectFacts`
        // with DRS-E3); a disagreement is recorded, never patched.
        for (at, ours) in roots {
            if let Some(facts) = self.trace.borrow(*at) {
                self.report
                    .roots
                    .record(*at, *ours, facts.value().root_after);
            }
        }
        // CEN-G6/G6b: the verdict's weights against the trace's three
        // recorded values, the same way.
        for (at, ours) in weights {
            if let Some(facts) = self.trace.borrow(*at) {
                self.report
                    .weights
                    .record(*at, *ours, RecordedWeightFacts::from(facts.value()));
            }
        }
        // CEN-F14b / G12 and F17 / G11: the verdict's accumulator and burn
        // against the trace's.
        for (at, ours) in emission {
            if let Some(facts) = self.trace.borrow(*at) {
                self.report
                    .emission
                    .record(*at, *ours, RecordedEmissionFacts::from(facts.value()));
            }
        }
    }

    /// The digest at the one height `connected` names. An empty connect
    /// committed nothing (a refusal) and records nothing. More than one
    /// block in the commit is [`PipelineFault::DigestWindow`]: those
    /// heights were not committed on their own.
    async fn record_commit_digest(
        &mut self,
        connected: &[(BlockHeight, BlockHash)],
    ) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let height = match connected {
            [(height, _)] => *height,
            [] => return Ok(()),
            several => {
                return Err(PipelineFault::DigestWindow {
                    connected: several.len(),
                });
            }
        };
        let digest = self.connector.ask(Digest).await.map_err(collapse)?;
        self.report.digests.insert(height, digest);
        Ok(())
    }

    /// The covered-tip checkpoint (RD-F18; DRS-E4 §3.8.1), both encodings
    /// in one read, taken **after the run's last committed event**. The
    /// baseline's two checkpoint records came from one read of the store
    /// that wrote them, and this run's redb side is read the same way:
    /// once, at the end, through [`CheckpointState`].
    ///
    /// Compared only when the committed tip *is* the covered tip; a run
    /// that ended elsewhere leaves both fields `None` — not compared, never
    /// identical. A trace carries both encodings or neither
    /// (`TraceFault::MissingSnapshot`), so a checkpoint height without a
    /// snapshot is unreachable here.
    async fn compare_checkpoint(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let Some(at) = self.checkpoint_at else {
            return Ok(());
        };
        let ours = self
            .connector
            .ask(CheckpointState)
            .await
            .map_err(collapse)?;
        if ours.tip != Some(at) {
            return Ok(());
        }
        let theirs = *self
            .trace
            .expect(at)
            .expect("checkpoint_at comes from the trace")
            .value();
        self.report.checkpoint = Some(Checkpoint {
            at,
            ours: ours.digest,
            theirs,
        });
        let (_, theirs) = self
            .trace
            .archival_snapshot()
            .expect("a trace with a checkpoint carries its archival snapshot");
        self.report.archival = Some(ArchivalCheckpoint {
            at,
            diff: ours.archival.diff(theirs.value()),
        });
        Ok(())
    }

    /// Take the tables digest after the pending capture record, once it has
    /// committed and nothing is in flight ahead of it (`CHAIN_FORGE.md`
    /// §8), beside the trace's expectation there.
    async fn try_event_digest(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let Some(record) = self.pending_digest else {
            return Ok(());
        };
        if !(self.in_flight.is_empty() && self.sequencer.pending() == 0 && self.pending.is_none()) {
            return Ok(());
        }
        let ours = self.connector.ask(TablesDigest).await.map_err(collapse)?;
        let theirs = self
            .trace
            .event_digest(record)
            .map(|expected| *expected.value());
        self.report.events.push(EventDigest {
            record,
            ours,
            theirs,
        });
        self.pending_digest = None;
        Ok(())
    }

    /// Carry out the pending barrier once nothing is in flight ahead of
    /// it. A `Rewind` records the digest after the pop; an `Offer` goes to
    /// the alternative door and, when the fork choice switches, through the
    /// switch. Either moves the ledgers and the next height to the chain
    /// it left.
    async fn try_barrier(&mut self) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let Some(barrier) = self.pending.take() else {
            return Ok(());
        };
        if !(self.in_flight.is_empty() && self.sequencer.pending() == 0) {
            self.pending = Some(barrier);
            return Ok(());
        }
        self.sequencer.advance(barrier.seq)?;
        match barrier.event {
            Barrier::Rewind(to) => self.rewind(to).await,
            Barrier::Offer(candidate) => self.offer(barrier.seq, *candidate).await,
        }
    }

    /// Pop to `to`.
    async fn rewind(&mut self, to: BlockHeight) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let rewound = self.connector.ask(Rewind { to }).await.map_err(collapse)?;
        if let Rewound::Refused { tip, floor } = rewound {
            return Err(PipelineFault::RewindBelowFloor { to, tip, floor });
        }
        let digest = self.connector.ask(Digest).await.map_err(collapse)?;
        self.report.rewinds.push(Pop {
            to,
            popped: rewound.popped(),
            digest,
        });
        if self.cfg.digest_each_commit {
            self.report.digests.retain(|height, _| *height <= to);
            self.report.digests.insert(to, digest);
        }
        // The popped heights' root comparisons were against the trace's
        // rows for a branch the chain has now left; the re-extension will
        // compare the canonical blocks at those heights.
        self.report.roots.retract_above(to);
        self.report.weights.retract_above(to);
        self.report.emission.retract_above(to);
        self.ledger.rewind_to(to);
        self.targets.rewind_to(to);
        self.form_at = next_height(Some(to));
        Ok(())
    }

    /// Offer `candidate` at the alternative door, the way the node's
    /// router does (`span::offer_alt`): the claims off the store
    /// ([`claim_alt`]: the seed and target on the chain the block is on),
    /// one form on the claims' seed, then [`OfferAlt`]. When the fork
    /// choice switches, the switch follows ([`Self::switch`]). A verdict
    /// on the block is [`RunReport::refused`]; an offer this chain cannot
    /// carry or follow is [`PipelineFault::Offer`].
    async fn offer(
        &mut self,
        record: SequenceNo,
        candidate: Candidate,
    ) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let stop = |stop| PipelineFault::Offer { record, stop };
        let store = Arc::clone(&self.store);
        let rules = self.rules;
        let for_claims = candidate.clone();
        let claimed =
            tokio::task::spawn_blocking(move || claim_alt(&store, rules, &for_claims)).await?;
        let claims = match claimed {
            Ok(ClaimedAlt::Ready { claims }) => claims,
            Ok(ClaimedAlt::Spend(spend)) => {
                return Err(stop(OfferStop::NotHashed {
                    why: format!("{spend:?}"),
                }));
            }
            Err(ClaimStop::Store(StoreError::Cannot(StoreCannot::Alt(AltCannot::Unlinked {
                at,
            })))) => return Err(stop(OfferStop::Unlinked { at })),
            Err(ClaimStop::Store(e)) => return Err(PipelineFault::Store(e)),
            Err(ClaimStop::Corrupt { height, corrupt }) => {
                return Err(stop(OfferStop::Corrupt { height, corrupt }));
            }
            Err(ClaimStop::Moved) => {
                unreachable!("the run is the store's one writer, and nothing is in flight")
            }
        };
        let height = claims.height;
        let pow = Arc::clone(&self.pow);
        let formed = tokio::task::spawn_blocking(move || {
            pow.run(Class::Chain, claims.seed, &NEVER_STOPS, |job| {
                form(
                    candidate,
                    &FormClaims {
                        rule_set: &claims.rule_set,
                        seed: claims.seed,
                        target: claims.target,
                        references: &claims.references,
                        network: claims.network,
                    },
                    job,
                    FormAttempt::FIRST,
                )
            })
        })
        .await?;
        let formed = match formed {
            Some(Ok(Ok(formed))) => formed,
            Some(Ok(Err(refused))) => {
                self.report.refused = Some((height, refused));
                return Ok(());
            }
            Some(Err(fault)) => return Err(PipelineFault::Substrate(fault)),
            None => return Err(PipelineFault::HasherStopped),
        };
        match self
            .connector
            .ask(OfferAlt(formed))
            .await
            .map_err(collapse)?
        {
            Offered::Refused(refused) => self.report.refused = Some((height, refused)),
            Offered::Unlinked { at } => return Err(stop(OfferStop::Unlinked { at })),
            Offered::AlreadyHeld => return Err(stop(OfferStop::AlreadyHeld)),
            // Stored; the incumbent stays. An earlier block of a branch
            // that is not yet the heavier one is held this way.
            Offered::Held { .. } => {}
            Offered::BeyondCap { beyond, .. } => {
                return Err(stop(OfferStop::BeyondCap { beyond }));
            }
            Offered::SwitchDue(plan) => self.switch(record, plan).await?,
        }
        Ok(())
    }

    /// Carry out `plan`, the way the node's router does (`span::carry_out`):
    /// form what it names ([`form_plan`]), then [`Reorganize`], or
    /// [`RefusePromotion`] for a promoted block `form` refused.
    async fn switch(
        &mut self,
        record: SequenceNo,
        plan: SwitchPlan,
    ) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let stop = |stop| PipelineFault::Offer { record, stop };
        let pow = Arc::clone(&self.pow);
        let rules = self.rules;
        let to_form = plan.clone();
        let formed =
            tokio::task::spawn_blocking(move || form_plan(&to_form, rules, &*pow, &NEVER_STOPS))
                .await?;
        let switched = match formed {
            Ok(FormedPlan { demoted, promoted }) => self
                .connector
                .ask(Reorganize {
                    tip: plan.tip,
                    alt_tip: plan.alt_tip,
                    demoted,
                    promoted,
                })
                .await
                .map_err(collapse)?,
            Err(PlanStop::Refused(refusal)) if refusal.demoted => {
                return Err(stop(OfferStop::DemotionRefused {
                    hash: refusal.hash,
                    refused: refusal.refused,
                }));
            }
            Err(PlanStop::Refused(refusal)) => self
                .connector
                .ask(RefusePromotion {
                    tip: plan.tip,
                    alt_tip: plan.alt_tip,
                    hash: refusal.hash,
                    refused: refusal.refused,
                })
                .await
                .map_err(collapse)?,
            Err(PlanStop::Substrate(fault)) => return Err(PipelineFault::Substrate(fault)),
            Err(PlanStop::Stopped) => unreachable!("the run's forms have no stop"),
        };
        match switched {
            Switched::Done(done) => self.switched(record, &plan, done).await,
            Switched::Refused { at, refused, .. } => {
                self.report.refused = Some((at, refused));
                Ok(())
            }
            Switched::BeyondCap { beyond, .. } => Err(stop(OfferStop::BeyondCap { beyond })),
            Switched::BelowFloor { tip, floor, .. } => {
                Err(stop(OfferStop::BelowFloor { tip, floor }))
            }
        }
    }

    /// Record a switch that landed: the promoted blocks as connected and
    /// compared, the demoted heights' comparisons retracted, the ledgers
    /// and the next height moved to the branch the chain is on now, and
    /// the digest after it.
    async fn switched(
        &mut self,
        record: SequenceNo,
        plan: &SwitchPlan,
        done: SwitchDone,
    ) -> Result<(), PipelineFault<Src::Fault, P::Fault>> {
        let fork = plan.root.height;
        let tip = done.promoted.last().map_or(fork, |(height, _)| *height);
        self.report.exercised.extend(done.exercised.iter().copied());
        self.report.connected.extend(done.promoted.iter().copied());
        // The demoted heights' comparisons were against the branch the
        // chain has left; the promoted blocks are compared afresh.
        self.report.roots.retract_above(fork);
        self.report.weights.retract_above(fork);
        self.report.emission.retract_above(fork);
        self.compare(&done.roots, &done.weights, &done.emission);
        // The ledgers drop the branch the chain left. The next claims read
        // the promoted headers (and the fork's, if the window had moved
        // past it, or the ledgers never held it) from the store, as a claim
        // past a rewind does (`claim_seed`, `claim_target`).
        self.ledger.rewind_to(fork);
        self.targets.rewind_to(fork);
        self.form_at = next_height(Some(tip));
        // A digest at every height is the digest after that height's own
        // commit. A switch promotes its blocks in one commit, so a switch
        // of more than one block leaves heights with no digest of their
        // own, as a batch commit would.
        if self.cfg.digest_each_commit && done.promoted.len() > 1 {
            return Err(PipelineFault::DigestWindow {
                connected: done.promoted.len(),
            });
        }
        let digest = self.connector.ask(Digest).await.map_err(collapse)?;
        if self.cfg.digest_each_commit {
            self.report.digests.retain(|height, _| *height <= fork);
            self.report.digests.insert(tip, digest);
        }
        self.report.switches.push(Switch {
            record,
            fork,
            depth: u64::try_from(done.demoted.len()).expect("a demoted count fits u64"),
            tip,
            digest,
        });
        Ok(())
    }
}

/// An event the pipeline carries out alone, once nothing is in flight
/// ahead of it.
enum Barrier {
    /// Pop to this height.
    Rewind(BlockHeight),
    /// Offer this block at the alternative door.
    Offer(Box<Candidate>),
}
