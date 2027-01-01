// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A forge plan: the chain's name, its seed, its network and schedule, and
//! its steps in order (`CHAIN_FORGE.md` §11.2).
//!
//! Each step is a call the executor has a production path for. A lane that
//! needs a new kind of block adds a step kind here and to the executor, not
//! a harness of its own. A step may name an event; the manifest indexes the
//! event at the block that completed the step, and a consumer asks for the
//! chain up to that name, never for a height.
//!
//! Values the plan does not write are derived, and stay derived: `"settled"`
//! is the settled schedule's epoch length, computed when the chain is
//! forged, and the manifest records the number it produced.

use serde::{Deserialize, Serialize};

use crate::seed::{PlanSeed, SeedFault};

/// A plan as written.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    /// The chain's name.
    pub chain: String,
    /// The seed, 64 hex digits.
    pub seed: String,
    /// The network. Only `regtest` is accepted (`CHAIN_FORGE.md` §6).
    pub network: String,
    /// The fixed difficulty. Only 1 is accepted until the LWMA chain
    /// (`CF-6`) adds live difficulty.
    pub fixed_difficulty: u64,
    /// The settlement schedule.
    pub schedule: Schedule,
    /// Seconds between consecutive blocks' timestamps, from regtest's
    /// genesis. A fixed-difficulty chain's rules read heights, not times, so
    /// the spacing moves no verdict; it is written because it moves every
    /// block's bytes. A short spacing keeps a chain's timestamps behind any
    /// real clock: a trace is replayed under the node's own clock, which
    /// refuses a block stamped past it (CEN-C1), so a chain stamped ahead of
    /// the wall clock would replay or not depending on when it was forged.
    pub block_seconds: u64,
    /// The first of the miner's coinbases the plan's own spends and posts
    /// take. Those below it stay unspent, for a consumer of the chain's
    /// snapshots to spend. `None` is coinbase 1, the miner's first.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub first_kept_coinbase: Option<u64>,
    /// The steps, in order.
    #[serde(rename = "step")]
    pub steps: Vec<Step>,
}

/// The settlement schedule a plan asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Schedule {
    /// Blocks per settlement epoch.
    pub settlement_epoch_blocks: EpochBlocks,
    /// The reorg cap, strictly inside the epoch.
    pub reorg_cap_blocks: u64,
}

/// A settlement epoch's length: derived, or written.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EpochBlocks {
    /// The settled schedule's derived length (`settled_epoch_blocks()`): the
    /// shortest epoch in which every drawable pair is guaranteed its counted
    /// draws.
    Settled,
    /// A length the plan writes.
    #[serde(untagged)]
    Blocks(u64),
}

/// One step: an optional event name and what to do.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Step {
    /// The event this step completes, indexed in the manifest.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub event: Option<String>,
    /// What the step does.
    #[serde(flatten)]
    pub action: Action,
}

/// What a step does. Every randomness source of `CHAIN_FORGE.md` §5.2 that
/// the step reaches draws from the plan's seed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "do", rename_all = "kebab-case", deny_unknown_fields)]
pub enum Action {
    /// Mine `blocks` blocks that list nothing.
    Mine {
        /// How many.
        blocks: u64,
    },
    /// The miner spends `inputs` of its matured coinbases, oldest unspent
    /// first, in one transaction to itself (S1, S2 when `inputs` > 1, S3,
    /// S5, S6), and the next block lists it.
    Spend {
        /// Inputs, 1 to the wire's limit.
        inputs: u32,
        /// Outputs when not the two every spend pays: a one-input spend
        /// up to the wire's limit, all to the miner.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        outputs: Option<u32>,
    },
    /// Mine blocks that list nothing to `offset` blocks into epoch `epoch`:
    /// a height the schedule derives, not one the plan writes.
    MineTo {
        /// The settlement epoch.
        epoch: u64,
        /// Blocks past its first.
        #[serde(default)]
        offset: u64,
    },
    /// Mine blocks that list nothing to the block before the first height
    /// a compact join of `shards` is admissible.
    MineBeforeJoin {
        /// The closed shards the join would hold.
        shards: Vec<u64>,
    },
    /// A kept coinbase's spend pays the harness seed's persona at slot 0,
    /// the persona a wallet restored from that seed derives, so a walk that
    /// starts from a snapshot can post its bond. Once per plan: one output,
    /// and the post spends it.
    FundHarness,
    /// A kept coinbase's spend pays persona `persona` the one output its
    /// join will spend: the bond of `shards`, its fees and a cover, as a
    /// wallet funds a stake.
    Fund {
        /// The persona's slot in the plan.
        persona: u32,
        /// The shards the join will hold; absent, it joins as a complete
        /// tree.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shards: Option<Vec<u64>>,
    },
    /// One block of real spends of kept coinbases, as many as reach `to`.
    FillBlock {
        /// The weight it reaches.
        to: FillTo,
    },
    /// Real spends of the miner's coinbases, built across threads, until
    /// `count` shards are closed (S9, and S1–S6 in every spend).
    FillShards {
        /// Shards closed when the step ends.
        count: u64,
    },
    /// Persona `persona`'s compact join of `shards`, spending the one
    /// output its fund step paid, at the first height the join is
    /// admissible (S5 for its bond slot).
    Join {
        /// The persona's slot in the plan.
        persona: u32,
        /// The closed shards it holds.
        shards: Vec<u64>,
    },
    /// Mine through the end of the first epoch persona `persona` is drawn
    /// in (the epoch after its join's), each block's draws committed (S7),
    /// each drawing block's bundle filed with every draw passing, receipts
    /// signed by the holder (S8), and admitted by the next block.
    Serve {
        /// The persona's slot in the plan.
        persona: u32,
    },
    /// Persona `persona` claims its reward for the epoch it served, in the
    /// first block after that epoch's slash pass (S4, and S1–S6 on its fee
    /// side). The chain's only bond, shard and served pair are the
    /// persona's: the claim's terms are the close's arithmetic over them.
    Claim {
        /// The persona's slot in the plan.
        persona: u32,
    },
    /// Persona `persona` serves its shard on the production serve loop
    /// over loopback, the bundle producer's own task reads it and files
    /// the bundles, and the chain mines through the slash pass of the first
    /// epoch the persona is drawn in: a producer plan (`CHAIN_FORGE.md`
    /// §4, the producer audit). Every input the audit classes as drawn
    /// comes from the plan's seed; a run in which any read stalled is
    /// refused.
    Produce {
        /// The persona's slot in the plan.
        persona: u32,
        /// The spread each read's start delay is drawn below, in
        /// milliseconds. An input to the chain's bytes: the producer draws
        /// its start delays from the stream its read plans come from, and
        /// how much of the stream a draw below the spread takes depends on
        /// the spread, so another spread moves a later read plan.
        start_spread_ms: u64,
    },
    /// A competing branch of `depth + 1` blocks from `depth` below the tip,
    /// the first listing a spend the branch it competes with did not: a
    /// shallow reorg, written as `offer` records the replay's fork choice
    /// switches to (`CHAIN_FORGE.md` §7.1).
    Reorg {
        /// Blocks popped; at most the schedule's reorg cap.
        depth: u64,
    },
    /// A competing branch of `blocks` blocks built on the tip and popped
    /// again: the main chain goes on from the tip, and a later
    /// [`Action::OfferFork`] writes the branch. Its blocks list nothing;
    /// their template counter is past the main chain's, so the branch's
    /// first block is not the main chain's at that height.
    ForkAtTip {
        /// The branch's blocks, one to the schedule's reorg cap.
        blocks: u64,
    },
    /// Personas `first..first + count`, each paid by a kept coinbase's
    /// spend the one output its complete-tree join will spend, one block
    /// each: the slash wave's fundings (CF-E38).
    FundTrees {
        /// The first persona's slot.
        first: u32,
        /// How many.
        count: u32,
    },
    /// Personas `first..first + count` join as complete trees, one block
    /// each, every join inside one epoch, from the first height all their
    /// fundings are spendable: a wave whose trees are drawn from the same
    /// epoch (CF-E38).
    JoinTrees {
        /// The first persona's slot.
        first: u32,
        /// How many.
        count: u32,
    },
    /// Keep serving, personas `first..first + count` withholding every
    /// support draw, through the slash pass that demotes them. A tree's
    /// support draws are its own schedule's, so how many trees are drawn
    /// moves none of its observations: every tree is demoted by the same
    /// pass, whose block is the step's event (CF-E38). Any other split is
    /// refused, with each pass's count. Names one more block itself,
    /// [`SLASH_WAVE_EVE`]: the previous epoch's deadline.
    SlashWave {
        /// The first persona's slot.
        first: u32,
        /// How many.
        count: u32,
    },
    /// The branch the last [`Action::ForkAtTip`] built, written as `offer`
    /// records and offered to the forging's own node, which holds each
    /// block. The main chain is longer than the branch, so the fork choice
    /// keeps the main chain, and the branch's root is inside the reorg cap,
    /// so a node holds it (CF-E37). The step's event is the main tip with
    /// the branch held, at the branch's last offer's record.
    OfferFork,
    /// Persona `persona` joins as a complete tree, its join spending the
    /// output its fund step paid (S5 for its bond slot). It holds no shard,
    /// so it adds no pair to the drawable set.
    JoinTree {
        /// The persona's slot in the plan.
        persona: u32,
    },
    /// Mine through the slash pass of the `epochs`-th epoch after persona
    /// `persona`'s join, each block's draws committed and filed. Every
    /// joined persona passes its draws, except `persona`'s on the shard
    /// `withhold` names, which are filed as misses. The pass's block is
    /// mined plain, so a claim of that epoch can follow it.
    ServeEpochs {
        /// The persona whose join the epochs count from.
        persona: u32,
        /// Epochs after the join.
        epochs: u64,
        /// A held shard whose draws the persona withholds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withhold: Option<u64>,
    },
    /// Keep serving, persona `persona` withholding its draws on `shard`,
    /// through the slash pass of that pair's last counted miss. The height
    /// is read off the chain: an epoch that leaves the pair short of its
    /// counted draws is no observation and moves the slash an epoch later.
    Slash {
        /// The persona.
        persona: u32,
        /// The held shard it never serves.
        shard: u64,
    },
    /// Persona `persona` closes its open bad interval in the next block,
    /// its post spending the persona's two coins and paying it two.
    Reinstate {
        /// The persona.
        persona: u32,
    },
    /// Persona `persona` releases its whole bond at the first epoch the
    /// cooldown from its last served epoch allows, the release spending the
    /// persona's two coins and paying it two.
    Release {
        /// The persona.
        persona: u32,
    },
    /// Persona `persona` spends the two outputs its release paid it to the
    /// principal, once they are spendable: the wallet's exit drain.
    ExitDrain {
        /// The persona.
        persona: u32,
    },
    /// Keep serving, every joined persona passing its draws except
    /// `persona`'s on `withhold`, to `offset` blocks into epoch `epoch`.
    ServeTo {
        /// The persona `withhold` is a shard of.
        persona: u32,
        /// The settlement epoch.
        epoch: u64,
        /// Blocks past its first.
        #[serde(default)]
        offset: u64,
        /// A held shard whose draws the persona withholds.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        withhold: Option<u64>,
    },
    /// Mine nothing, and hold the chain to what the event says. A named
    /// check indexes its event at the block the check finds: the tip, or
    /// for a first-of check the earlier block it names.
    Check {
        /// What is checked.
        what: Check,
        /// The persona, for a check that reads one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        persona: Option<u32>,
        /// The shard, for a check that reads one.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        shard: Option<u64>,
    },
    /// The miner spends an output paid inside closed shard `shard`, after
    /// the boundary that discarded that shard's bodies. Consensus reads no
    /// discarded body to admit it.
    SpendDiscarded {
        /// The discarded shard.
        shard: u64,
    },
    /// The ballast's first blocks, one coinbase maturity of them: spends
    /// of kept coinbases, each paying the miner `outputs` equal outputs,
    /// every one watched, as few a block as feed twice a block of the
    /// design load once they mature. From then on every block carries
    /// ballast of that shape at the design load, each spend of a watched
    /// output keeping its value in one change output, the one watched
    /// (`CHAIN_FORGE.md` `CF-7`).
    FanOut {
        /// Outputs each fan-out and ballast spend pays, up to the wire's
        /// limit.
        outputs: u32,
    },
    /// Blocks of ballast until `shards` shards are closed: each block lists
    /// spends of watched outputs weighing the design load, or the limit in
    /// force while that is lower (`CHAIN_FORGE.md` §4). Names its closes
    /// itself, `shard-<k>-closed`, as a fill does.
    Ballast {
        /// Shards closed when the step ends.
        shards: u64,
    },
    /// Personas `0..personas` join `shards`, each funded by a kept
    /// coinbase's spend carrying its compact join, from the first height
    /// every held shard is admissible, packed into as few blocks as the
    /// limit in force holds, inside one epoch. Ballast fills each block to
    /// the design load.
    JoinAll {
        /// The personas joined.
        personas: u32,
        /// The closed shards each holds.
        shards: Vec<u64>,
    },
    /// Ballast blocks until the block before the drawn epoch opens: the
    /// epoch after the personas' joins, whose blocks draw. Its event is a
    /// resumed forging's checkpoint (`CHAIN_FORGE.md` `CF-7`): the drawn
    /// epoch's attempts start from its snapshot.
    BallastToDrawnEpoch,
    /// Chain M's measured blocks (`CF-E35`): serve the drawn epoch, every
    /// draw passing, ballast in every block, until `sections` blocks have
    /// each admitted a section of `budget` draws. Which bundles a block
    /// admits is the forge's admission controller's to choose, on the
    /// chain as it stands (`executor/admission.rs`); the plan states the
    /// target and nothing about how it is reached. A measured block lists
    /// the measured shape filled to the design-load limit; beside each,
    /// the same block without its section is offered as a control. Names
    /// its blocks itself, `max-bundle-<k>`, and each one's parent,
    /// `max-bundle-<k>-eve`.
    MaxBundle {
        /// Measured blocks.
        sections: u32,
        /// The draws each section admits: the section budget at the plan's
        /// `D`, which the forge derives and holds this to.
        budget: u64,
        /// The measured blocks' spends.
        measured: MeasuredShape,
    },
}

/// The shape a measured block's spends take: the costliest to verify per
/// unit of weight at the tree's layers, read from a floor-device sweep
/// (`CHAIN_FORGE.md` `CF-7`). The layers are read off the chain when the
/// block is built.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredShape {
    /// The sweep the inputs are read from, a path in the repository.
    pub source: String,
    /// Outputs each spend pays.
    pub outputs: u32,
    /// The inputs at each layer count the sweep measured.
    pub by_layers: Vec<LayersInputs>,
}

/// One row of a [`MeasuredShape`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LayersInputs {
    /// The spend's layers.
    pub layers: u8,
    /// The inputs the sweep found costliest per unit of weight there.
    pub inputs: u32,
}

impl MeasuredShape {
    /// The inputs at `layers`, `None` when the sweep has no row for them.
    #[must_use]
    pub fn inputs_at(&self, layers: u8) -> Option<u32> {
        self.by_layers
            .iter()
            .find(|row| row.layers == layers)
            .map(|row| row.inputs)
    }
}

/// The weight a [`Action::FillBlock`] reaches.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FillTo {
    /// One body past the effective median (CEN-G6b): the least block the
    /// penalty applies to.
    Median,
    /// The most bodies under the block-weight limit: one more crosses it.
    Bound,
}

/// What a [`Action::Check`] holds the chain to (`CHAIN_FORGE.md` §3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Check {
    /// CF-E6: the tip's spend proves over a tree of three layers.
    TreeDepthThree,
    /// CF-E7: the tip is the first block on the second RandomX seed, and
    /// lists a spend.
    SeedBoundary,
    /// CF-E8: names the first block whose fees burned and fed the pool.
    BurnPositive,
    /// CF-E12: names the first block that admitted a filed bundle.
    ServeCredit,
    /// CF-E13: the tip is the slash pass of the persona's first drawn
    /// epoch: non-zero market, work and budget, the watermark written, and
    /// no slash row on the chain.
    SettledEpoch,
    /// CF-E19: names the boundary that discarded `shard`'s bodies.
    Discarded,
    /// CF-E20: the tip's pass settled `Served` a pair on the discarded
    /// `shard`.
    SettledOnDiscarded,
    /// CF-E21: the tip ran a pruning boundary's batch.
    PruneBoundary,
    /// CF-E18: the tip lists the persona's Release.
    Unstake,
    /// CF-E24: the last reorg's fork and popped tip straddle an epoch's
    /// first block.
    ReorgCrossesEpoch,
    /// CF-E25: they straddle a pruning boundary.
    ReorgCrossesPrune,
    /// CF-E26: they straddle a curve-tree leaf chunk, and the rewind
    /// restored the tree.
    ReorgCrossesChunk,
    /// The tip is a cut the CompleteTree body-fill walk can start from.
    BodyFillCompleteTree,
    /// The tip is a cut the Market body-fill walk can start from.
    BodyFillMarket,
}

/// Why a plan was refused.
#[derive(Debug, thiserror::Error)]
pub enum PlanFault {
    /// Not a plan's TOML.
    #[error("plan: {0}")]
    Toml(#[from] toml::de::Error),
    /// The seed did not parse.
    #[error("plan: {0}")]
    Seed(#[from] SeedFault),
    /// A network other than regtest.
    #[error("plan: a forged chain is regtest's, not {0:?}'s")]
    Network(String),
    /// A block spacing of zero.
    #[error("plan: block_seconds is at least 1")]
    BlockSeconds,
    /// A difficulty this increment does not forge.
    #[error("plan: fixed difficulty {0}; only 1 is forged until the LWMA chain")]
    Difficulty(u64),
    /// Two steps name one event.
    #[error("plan: the event {0:?} is named twice")]
    DuplicateEvent(String),
    /// A `fill-shards`, `ballast` or `max-bundle` step that names an event:
    /// each names its own, one `shard-<k>-closed` per shard it closes or
    /// one `max-bundle-<k>` per measured block.
    #[error("plan: a fill-shards, ballast or max-bundle step names its events itself, so it takes no `event`")]
    FillNamesItsEvents,
    /// A step that names an event of the fill's form.
    #[error("plan: the event {0:?} has the form a fill names its closes with (shard-<k>-closed)")]
    FillEventName(String),
    /// A step that names an event of the measured blocks' form.
    #[error("plan: the event {0:?} has the form a max-bundle step names its blocks with (max-bundle-<k>, max-bundle-<k>-eve)")]
    MaxBundleEventName(String),
    /// A step that names the event a slash-wave step names itself.
    #[error("plan: the event {SLASH_WAVE_EVE:?} is the one a slash-wave step names itself")]
    SlashWaveEveName,
    /// A second slash-wave step: each names [`SLASH_WAVE_EVE`], and a
    /// chain names an event once.
    #[error("plan: more than one slash-wave step")]
    SecondSlashWave,
    /// A plan with nothing to do.
    #[error("plan: no steps")]
    Empty,
}

impl Plan {
    /// Parse and check a plan's text.
    ///
    /// # Errors
    ///
    /// [`PlanFault`].
    pub fn parse(text: &str) -> Result<Self, PlanFault> {
        let plan: Self = toml::from_str(text)?;
        plan.seed()?;
        if plan.network != "regtest" {
            return Err(PlanFault::Network(plan.network));
        }
        if plan.fixed_difficulty != 1 {
            return Err(PlanFault::Difficulty(plan.fixed_difficulty));
        }
        if plan.block_seconds == 0 {
            return Err(PlanFault::BlockSeconds);
        }
        if plan.steps.is_empty() {
            return Err(PlanFault::Empty);
        }
        for step in &plan.steps {
            match (&step.action, &step.event) {
                (
                    Action::FillShards { .. } | Action::Ballast { .. } | Action::MaxBundle { .. },
                    Some(_),
                ) => return Err(PlanFault::FillNamesItsEvents),
                (_, Some(name)) if is_close_event(name) => {
                    return Err(PlanFault::FillEventName(name.clone()))
                }
                (_, Some(name)) if is_max_bundle_event(name) => {
                    return Err(PlanFault::MaxBundleEventName(name.clone()))
                }
                (_, Some(name)) if name == SLASH_WAVE_EVE => {
                    return Err(PlanFault::SlashWaveEveName)
                }
                _ => {}
            }
        }
        let waves = plan
            .steps
            .iter()
            .filter(|step| matches!(step.action, Action::SlashWave { .. }))
            .count();
        if waves > 1 {
            return Err(PlanFault::SecondSlashWave);
        }
        let mut events = std::collections::BTreeSet::new();
        for name in plan.steps.iter().filter_map(|step| step.event.as_ref()) {
            if !events.insert(name) {
                return Err(PlanFault::DuplicateEvent(name.clone()));
            }
        }
        Ok(plan)
    }

    /// The plan's seed.
    ///
    /// # Errors
    ///
    /// [`SeedFault`] when it is not 64 hex digits.
    pub fn seed(&self) -> Result<PlanSeed, SeedFault> {
        PlanSeed::from_hex(&self.seed)
    }
}

/// The event a fill records when shard `shard` closes: the block whose fold
/// first counted it closed (`CHAIN_FORGE.md` §11.2). A reader takes a
/// shard's close height from the manifest's event of this name.
#[must_use]
pub fn close_event(shard: u64) -> String {
    format!("shard-{shard}-closed")
}

/// The shard a close event names. `Some(k)` when `name` is the spelling
/// [`close_event`] writes for `k`: `shard-<k>-closed`, `k` in decimal with
/// no extra digits. A padded spelling (`shard-01-closed`) and a digit
/// string that does not fit in a `u64` are not close events.
#[must_use]
pub fn close_shard(name: &str) -> Option<u64> {
    let k = name.strip_prefix("shard-")?.strip_suffix("-closed")?;
    if k.is_empty() || !k.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let shard = k.parse::<u64>().ok()?;
    (k == shard.to_string()).then_some(shard)
}

/// The event a slash-wave step records beside its own (CF-E38): the
/// previous epoch's deadline block, the store an epoch of ordinary connects
/// and then the pass that slashes the wave connect onto. The slash-scan
/// bench resumes there.
pub const SLASH_WAVE_EVE: &str = "slash-wave-eve";

/// The event a max-bundle step records for its `k`-th measured block,
/// counted from 1.
#[must_use]
pub fn max_bundle_event(k: u32) -> String {
    format!("max-bundle-{k}")
}

/// The event a max-bundle step records for its `k`-th measured block's
/// parent: the store the measured block, and its control, connect onto.
#[must_use]
pub fn max_bundle_eve_event(k: u32) -> String {
    format!("max-bundle-{k}-eve")
}

/// Whether `name` has a form a max-bundle step reserves,
/// `max-bundle-<digits>` or `max-bundle-<digits>-eve`, in any spelling of
/// the digits.
#[must_use]
pub fn is_max_bundle_event(name: &str) -> bool {
    name.strip_prefix("max-bundle-")
        .map(|rest| rest.strip_suffix("-eve").unwrap_or(rest))
        .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
}

/// Whether `name` has the form a fill reserves, `shard-<digits>-closed`,
/// in any spelling of the digits. A plan step may not take it
/// (`PlanFault::FillEventName`), so a name a person reads as a close is
/// never an ordinary event. [`close_shard`] parses only the spelling
/// [`close_event`] writes; a padded or overlong one is reserved here and
/// still names no shard there.
#[must_use]
pub fn is_close_event(name: &str) -> bool {
    name.strip_prefix("shard-")
        .and_then(|rest| rest.strip_suffix("-closed"))
        .is_some_and(|k| !k.is_empty() && k.bytes().all(|b| b.is_ascii_digit()))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PLAN: &str = r#"
chain = "small"
seed = "0000000000000000000000000000000000000000000000000000000000000001"
network = "regtest"
fixed_difficulty = 1
block_seconds = 1
schedule = { settlement_epoch_blocks = "settled", reorg_cap_blocks = 10 }

[[step]]
do = "mine"
blocks = 3

[[step]]
event = "first-two-in-spend"
do = "spend"
inputs = 2

[[step]]
do = "fund"
persona = 0
shards = [0]

[[step]]
do = "fill-shards"
count = 1

[[step]]
event = "first-join"
do = "join"
persona = 0
shards = [0]

[[step]]
do = "serve"
persona = 0

[[step]]
event = "first-claim"
do = "claim"
persona = 0

[[step]]
event = "reorg-shallow"
do = "reorg"
depth = 2

[[step]]
do = "produce"
persona = 0
start_spread_ms = 50
"#;

    /// A key the plan's schema does not declare is the parser's refusal,
    /// naming the key: at the top level and inside a step.
    #[test]
    fn an_unknown_key_in_a_plan_is_refused_by_name() {
        let top = PLAN.replacen(
            "fixed_difficulty = 1",
            "fixed_difficulty = 1\nnetwork_id = 7",
            1,
        );
        let step = PLAN.replacen("blocks = 3", "blocks = 3\nsplit = 2", 1);
        for (text, key) in [(top, "network_id"), (step, "split")] {
            match Plan::parse(&text) {
                Err(PlanFault::Toml(e)) => assert!(
                    e.message().contains(&format!("unknown field `{key}`")),
                    "{key}: {e}"
                ),
                Err(other) => panic!("{key}: refused for another reason: {other}"),
                Ok(_) => panic!("{key}: an unknown key was accepted"),
            }
        }
    }

    #[test]
    fn a_plan_parses_every_step_kind() {
        let plan = Plan::parse(PLAN).expect("parses");
        assert_eq!(plan.schedule.settlement_epoch_blocks, EpochBlocks::Settled);
        assert_eq!(plan.steps.len(), 9);
        assert_eq!(
            plan.steps[8].action,
            Action::Produce {
                persona: 0,
                start_spread_ms: 50
            }
        );
        assert_eq!(
            plan.steps[1].action,
            Action::Spend {
                inputs: 2,
                outputs: None
            }
        );
        assert_eq!(plan.steps[1].event.as_deref(), Some("first-two-in-spend"));
        assert_eq!(
            plan.steps[2].action,
            Action::Fund {
                persona: 0,
                shards: Some(vec![0])
            }
        );
        assert_eq!(plan.steps[7].action, Action::Reorg { depth: 2 });
        let written = PLAN.replace("\"settled\"", "20");
        let plan = Plan::parse(&written).expect("a written length parses");
        assert_eq!(
            plan.schedule.settlement_epoch_blocks,
            EpochBlocks::Blocks(20)
        );
    }

    #[test]
    fn a_plan_off_regtest_or_with_a_bad_seed_is_refused() {
        assert!(matches!(
            Plan::parse(&PLAN.replace("\"regtest\"", "\"mainnet\"")),
            Err(PlanFault::Network(_))
        ));
        assert!(matches!(
            Plan::parse(&PLAN.replace("fixed_difficulty = 1", "fixed_difficulty = 2")),
            Err(PlanFault::Difficulty(2))
        ));
        assert!(matches!(
            Plan::parse(&PLAN.replace("0001\"", "01\"")),
            Err(PlanFault::Seed(_))
        ));
        assert!(matches!(
            Plan::parse(&PLAN.replace("first-claim", "first-join")),
            Err(PlanFault::DuplicateEvent(_))
        ));
        assert!(Plan::parse(&PLAN.replace("blocks = 3", "blocks = 3\nextra = 1")).is_err());
        assert!(Plan::parse(&PLAN.replace("do = \"mine\"", "do = \"smelt\"")).is_err());
        assert!(matches!(
            Plan::parse(&PLAN.replace("block_seconds = 1", "block_seconds = 0")),
            Err(PlanFault::BlockSeconds)
        ));
    }

    #[test]
    fn a_fill_names_its_closes_and_no_step_takes_that_form() {
        assert!(matches!(
            Plan::parse(&PLAN.replace(
                "do = \"fill-shards\"",
                "event = \"filled\"\ndo = \"fill-shards\""
            )),
            Err(PlanFault::FillNamesItsEvents)
        ));
        assert!(matches!(
            Plan::parse(&PLAN.replace("first-join", "shard-3-closed")),
            Err(PlanFault::FillEventName(name)) if name == "shard-3-closed"
        ));
        // A spelling the fill would never write is still its form: a plan
        // step named so would read as a close to a person.
        assert!(matches!(
            Plan::parse(&PLAN.replace("first-join", "shard-03-closed")),
            Err(PlanFault::FillEventName(name)) if name == "shard-03-closed"
        ));
        assert_eq!(close_event(2), "shard-2-closed");
        assert_eq!(close_shard("shard-12-closed"), Some(12));
        assert_eq!(close_shard("shard-0-closed"), Some(0));
        assert_eq!(close_shard(&close_event(2)), Some(2));
        assert!(is_close_event("shard-12-closed"));
        for not in [
            "shard--closed",
            "shard-x-closed",
            "shard-1-open",
            "shard-1-closed-2",
        ] {
            assert!(!is_close_event(not), "{not}");
            assert_eq!(close_shard(not), None, "{not}");
        }
        // Reserved for the fill, so a plan refuses them, yet no shard: a
        // padded or overlong spelling is not the one `close_event` writes.
        for reserved in ["shard-00-closed", "shard-99999999999999999999-closed"] {
            assert!(is_close_event(reserved), "{reserved}");
            assert_eq!(close_shard(reserved), None, "{reserved}");
        }
    }

    /// A max-bundle step names each measured block and its parent; no
    /// plan step takes either form.
    #[test]
    fn a_max_bundle_step_names_its_blocks_and_their_eves() {
        assert_eq!(max_bundle_event(3), "max-bundle-3");
        assert_eq!(max_bundle_eve_event(3), "max-bundle-3-eve");
        for reserved in [
            "max-bundle-3",
            "max-bundle-3-eve",
            "max-bundle-03",
            "max-bundle-03-eve",
        ] {
            assert!(is_max_bundle_event(reserved), "{reserved}");
            assert!(matches!(
                Plan::parse(&PLAN.replace("first-join", reserved)),
                Err(PlanFault::MaxBundleEventName(name)) if name == reserved
            ));
        }
        for not in [
            "max-bundle-",
            "max-bundle--eve",
            "max-bundle-x",
            "max-bundle-3-eves",
        ] {
            assert!(!is_max_bundle_event(not), "{not}");
        }
    }

    /// A slash-wave step names its eve; no plan step takes that name, and
    /// a plan has one wave, so the name is the manifest's once.
    #[test]
    fn a_slash_wave_names_its_eve_and_a_plan_has_one() {
        assert!(matches!(
            Plan::parse(&PLAN.replace("first-join", SLASH_WAVE_EVE)),
            Err(PlanFault::SlashWaveEveName)
        ));
        let wave = "\n[[step]]\ndo = \"slash-wave\"\nfirst = 2\ncount = 4\n";
        assert!(Plan::parse(&format!("{PLAN}{wave}")).is_ok());
        assert!(matches!(
            Plan::parse(&format!("{PLAN}{wave}{wave}")),
            Err(PlanFault::SecondSlashWave)
        ));
    }
}
