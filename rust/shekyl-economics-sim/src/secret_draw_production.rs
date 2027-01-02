// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The secret per-block draw on production's count and selection (ESR-13).
//!
//! ESR-11 ([`crate::secret_draw`]) ran the same one-epoch experiment with
//! a reveal lag only; its loop is deleted (§5.22), and `Timing::esr11()`
//! is that experiment on this loop. The owners in
//! `shekyl-archival-retention` are called for everything the chain
//! computes: `draw_count` and `draw_horizon` for the count and its 32-bit
//! carry, `select_draw` for every draw. The rule's two callers,
//! [`count_at`] and [`capped_at`], live in ESR-11's module and are shared,
//! with the evidence set's shape and the `(m, n)` figures.
//!
//! The model, its cells, its bar and its predictions were fixed before this
//! file existed (`docs/design/ECONOMICS_SIM_PRODUCTION_REBASE.md` §5.17).
//!
//! What this arm adds is the **bundle**. A block's reveal and all of its
//! pass records travel as one object, and the block's draws are issued only
//! when that object is admitted in a block `h_incl` with
//! `h < h_incl ≤ h + W₂`. A bundle that is never filed, filed too late, or
//! lost to a reorg issues nothing.
//!
//! There is no partial state, and the code has none to hold: a draw has no
//! outcome field here, issuance is one step that takes a whole block's
//! draws ([`Visible::issue`]), and only a block whose [`Fate`] is
//! [`Fate::Admitted`] is ever handed to it. So a lost bundle cannot leave a
//! draw issued, and with no draw issued there is nothing to settle as a
//! miss. As in ESR-11 the read itself is not modelled; pass and miss enter
//! only through the `(m, n)` figures, which are ESR-11's own functions.
//!
//! Dropout, the filing lag, the inclusion latency, the reorg loss and each
//! block's seed and hash have no production owner: a declared divergence
//! (§4 of the same document).
//!
//! Three limits of the model, stated where the numbers are made (§5.19):
//!
//! - **The reorg term is independent per bundle.** Each bundle included in
//!   the last `R` blocks of its window is lost with probability `p_reorg`,
//!   on its own roll. A real reorg removes a run of consecutive blocks and
//!   loses every bundle in that run together. That correlated loss is not
//!   modelled. And `p_reorg` having no effect at `M = 30` follows from the
//!   parameters: with `R = 3` and a latency of `1..=3`, the latest honest
//!   inclusion is `h + 473` and the zone starts at `h + 498`. A deeper
//!   reorg or a longer latency reaches it.
//! - **The historical grid omits the section budget.** The separate
//!   `--draw-capacity` run packs arrivals before updating visible counts.
//! - **Common random numbers.** The same seeds drive dropout, lag, latency
//!   and the loss roll in every cell. That makes differences between cells
//!   sharp. The cells are therefore not independent samples, and they all
//!   share one realised dropout.

use core::convert::Infallible;

use serde::Serialize;

use shekyl_archival_retention::{
    select_draw, CHALLENGE_RESPONSE_BLOCKS, DRAW_ATTEMPTS, SETTLEMENT_EPOCH_BLOCKS,
};
use shekyl_bundle_producer::plan::ReadPlan;
use shekyl_bundle_producer::FILING_MARGIN;
use shekyl_types::{BlockCount, BlockHash, BlockHeight};

use crate::rng::{RandStream, SplitMix64};
use crate::secret_draw::{
    self, capped_at, count_at, BAR_DROPOUT_PERMILLE, COUNTED_DRAWS, EVIDENCE_DROPOUT_PERMILLE,
    EVIDENCE_PAIRS, SEEDS, SHORT_BAR_PERMILLE,
};

/// The challenger's margin `M`: an honest producer files by
/// `h + W₂ − M`. PROVISIONAL, and policy, not consensus.
pub const HONEST_MARGIN_BLOCKS: u64 = 30;

/// The smallest margin at which a lazy bundle is always in time under
/// [`DEFAULT_LATENCY`]: its upper end.
pub const MINIMAL_MARGIN_BLOCKS: u64 = 3;

/// Blocks from filing to inclusion, uniform on this closed range.
pub const DEFAULT_LATENCY: (u64, u64) = (1, 3);

/// A bundle included in one of the last `R` blocks of its window is exposed
/// to loss by reorg.
pub const DEFAULT_REORG_DEPTH: u64 = 3;

/// The reorg-loss probabilities the evidence set runs at, in per-mille.
pub const EVIDENCE_REORG_PERMILLE: [u32; 3] = [0, 10, 100];

/// When a producer that files does so.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Lag {
    /// Uniform on `0..=(W₂ − M)` blocks after its block.
    Honest,
    /// At `W₂ − M` exactly: the last block its policy allows.
    Lazy,
    /// Production's schedule (`shekyl-bundle-producer`, §5.55): the block
    /// files once every one of its draws, economy and support, has
    /// settled ([`settled_lag`]).
    Settled {
        reads: Reads,
        /// Blocks one read takes, its start delay included.
        read_blocks: u64,
    },
}

/// Which heights of its plan a draw reads at in [`Lag::Settled`]. No
/// reliable stall rate exists, so the arm brackets it (§5.55).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Reads {
    /// No read stalls: the first read completes and ends the draw.
    First,
    /// Every read but the last stalls: the draw reads at every height of
    /// its plan. Timing only: the last read completes.
    Every,
}

/// `READ_CEILING_BLOCKS` of `shekyl-bundle-producer`'s `read` module: the
/// longest one challenge read takes once started, in blocks at the target
/// interval. That module is behind the producer's `fetch` feature, which
/// brings the fetch client; the simulator takes the value and a test
/// holds it to the producer's own (§5.55).
pub const READ_CEILING_BLOCKS: u64 = 19;

/// The seed of the read-plan stream, xored into the run's seed. Plans
/// come from a stream of their own, so the arm leaves every other roll
/// of a run where it was.
const PLAN_STREAM: u64 = u64::from_le_bytes(*b"readplan");

/// The filing lag of a block of `h` with `draws` draws under production's
/// schedule: the tip at which its last draw settles, less `h`.
///
/// Each draw plans its reads with `ReadPlan::draw` from `plans`. With
/// [`Reads::First`] it reads once, at its plan's first height; with
/// [`Reads::Every`] at every height of its plan. An attempt starts at its
/// height or when the one before it ends, whichever is later. One that
/// would start after the filing deadline `h + W₂ − M` is abandoned, and
/// the draw settles at that deadline (`Producer::ready`). The block files
/// at its last draw's settling, and at `h + W₂ − 1` whatever is in flight
/// (`Window::last_chance`). The producer is taken to have a read slot for
/// every read: none waits for one.
///
/// # Panics
///
/// If the window is shorter than the filing margin.
#[must_use]
pub fn settled_lag(
    plans: &mut impl rand::Rng,
    h: u64,
    draws: u64,
    reads: Reads,
    read_blocks: u64,
) -> u64 {
    let w2 = CHALLENGE_RESPONSE_BLOCKS;
    let deadline = h + w2 - FILING_MARGIN.to_raw();
    let last_chance = h + w2 - 1;
    let mut settled = h;
    for _ in 0..draws {
        let plan = ReadPlan::draw(plans, BlockHeight::from_raw(h), BlockCount::from_raw(w2));
        let attempts = match reads {
            Reads::First => &plan.heights()[..1],
            Reads::Every => plan.heights(),
        };
        let mut end = h;
        for at in attempts {
            let start = at.to_raw().max(end);
            if start > deadline {
                end = end.max(deadline);
                break;
            }
            end = start + read_blocks;
        }
        settled = settled.max(end);
    }
    settled.min(last_chance) - h
}

/// How a block's bundle travels from its producer to the chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Timing {
    /// `M`, in blocks.
    pub margin: u64,
    pub lag: Lag,
    /// Inclusion latency, uniform on `latency.0..=latency.1`.
    pub latency: (u64, u64),
    /// `R`, in blocks.
    pub reorg_depth: u64,
    /// `p_reorg`, in per-mille.
    pub reorg_permille: u32,
}

impl Timing {
    /// The bundle's timing at the default latency and reorg depth.
    #[must_use]
    pub const fn bundle(margin: u64, lag: Lag, reorg_permille: u32) -> Self {
        Self {
            margin,
            lag,
            latency: DEFAULT_LATENCY,
            reorg_depth: DEFAULT_REORG_DEPTH,
            reorg_permille,
        }
    }

    /// Production's schedule at the default latency, the producer's filing
    /// margin, and no reorg loss (§5.55).
    #[must_use]
    pub const fn settled(reads: Reads, read_blocks: u64) -> Self {
        Self {
            margin: FILING_MARGIN.to_raw(),
            lag: Lag::Settled { reads, read_blocks },
            latency: DEFAULT_LATENCY,
            reorg_depth: DEFAULT_REORG_DEPTH,
            reorg_permille: 0,
        }
    }

    /// ESR-11's reveal lag: uniform on `0..=W₂`, no latency, no loss. The
    /// one difference is that a lag of 0 lands in the next block, since a
    /// bundle is never included in its own.
    #[must_use]
    pub const fn esr11() -> Self {
        Self {
            margin: 0,
            lag: Lag::Honest,
            latency: (0, 0),
            reorg_depth: DEFAULT_REORG_DEPTH,
            reorg_permille: 0,
        }
    }

    fn label(&self) -> &'static str {
        if *self == Self::esr11() {
            "ESR-11 timing"
        } else {
            match self.lag {
                Lag::Honest => "bundle, honest lag",
                Lag::Lazy => "bundle, lazy",
                Lag::Settled { .. } => "bundle, settled",
            }
        }
    }
}

/// What became of one block's bundle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fate {
    /// Admitted in block `at`, with `h < at ≤ h + W₂`. Its draws are
    /// visible to every block above `at`.
    Admitted { at: u64 },
    /// The producer dropped out, or had no targets in the capacity run.
    NeverFiled,
    /// Included after `h + W₂`: refused.
    Late,
    /// Included in the last `R` blocks of the window and reorganised away.
    Lost,
}

impl Fate {
    /// Index into the per-fate tallies.
    const fn slot(self) -> usize {
        match self {
            Self::Admitted { .. } => 0,
            Self::NeverFiled => 1,
            Self::Late => 2,
            Self::Lost => 3,
        }
    }

    /// Whether the bundle is in the chain below `h`.
    const fn admitted_below(self, h: u64) -> bool {
        matches!(self, Self::Admitted { at } if at < h)
    }
}

/// One block's rolls. All four are taken for every block, used or not, so
/// every cell runs on common random numbers: two cells that differ in one
/// parameter read the same rolls, and differ by that parameter alone. The
/// price is that cells are not independent samples.
#[derive(Debug, Clone, Copy)]
pub struct Rolls {
    /// Uniform on `0..1000`. The producer drops out below the dropout.
    pub dropout: u32,
    /// Uniform on `0..=(W₂ − M)`. Unused by a lazy producer. In the
    /// settled arm the run puts [`settled_lag`] here in place of the roll,
    /// which it still takes.
    pub lag: u64,
    /// Uniform on the latency range.
    pub latency: u64,
    /// Uniform on `0..1000`. An exposed bundle is lost below `p_reorg`.
    pub loss: u32,
}

/// The fate of block `h`'s bundle.
///
/// `h_incl = h + max(lag + latency, 1)`. Late if that is past `h + W₂`;
/// exposed to loss if it is one of the last `R` blocks at or below it.
#[must_use]
pub fn fate(h: u64, dropout_permille: u32, timing: &Timing, rolls: Rolls) -> Fate {
    if rolls.dropout < dropout_permille {
        return Fate::NeverFiled;
    }
    let deadline = h + CHALLENGE_RESPONSE_BLOCKS;
    let at = h + (filing_lag(timing, rolls) + rolls.latency).max(1);
    if at > deadline {
        return Fate::Late;
    }
    if at + timing.reorg_depth > deadline && rolls.loss < timing.reorg_permille {
        return Fate::Lost;
    }
    Fate::Admitted { at }
}

/// Blocks from a block to its producer's filing.
const fn filing_lag(timing: &Timing, rolls: Rolls) -> u64 {
    match timing.lag {
        Lag::Honest | Lag::Settled { .. } => rolls.lag,
        Lag::Lazy => CHALLENGE_RESPONSE_BLOCKS - timing.margin,
    }
}

/// The issued counts every block can see.
struct Visible {
    count: Vec<u16>,
    /// Each pair's latest issued draw, by its source block's height in the
    /// epoch; [`NO_DRAW`] for a pair with none. For [`Waits`] alone.
    last_source: Vec<u16>,
    /// `Σ max(0, COUNTED_DRAWS − count)`.
    shortfall: u64,
    /// Draws issued so far.
    issued: u64,
}

/// [`Visible::last_source`] of a pair with no issued draw.
const NO_DRAW: u16 = u16::MAX;

impl Visible {
    fn new(pairs: u32) -> Self {
        assert!(
            SETTLEMENT_EPOCH_BLOCKS < u64::from(NO_DRAW),
            "a block's height in its epoch fits below the no-draw mark"
        );
        Self {
            count: vec![0; pairs as usize],
            last_source: vec![NO_DRAW; pairs as usize],
            shortfall: u64::from(pairs) * u64::from(COUNTED_DRAWS),
            issued: 0,
        }
    }

    /// Whether pair `index` is visibly short.
    fn short(&self, index: u64) -> bool {
        self.count[index as usize] < u16::from(COUNTED_DRAWS)
    }

    /// Issue an admitted bundle: every draw of its block, at once. This is
    /// the only way a draw becomes visible, and it takes the block whole.
    /// `source` is the block's height in its epoch.
    fn issue(&mut self, block_draws: &[u32], source: u16) {
        for &pair in block_draws {
            let last = &mut self.last_source[pair as usize];
            *last = if *last == NO_DRAW {
                source
            } else {
                (*last).max(source)
            };
            let seen = &mut self.count[pair as usize];
            if *seen < u16::from(COUNTED_DRAWS) {
                self.shortfall -= 1;
            }
            *seen = seen
                .checked_add(1)
                .expect("a pair is not drawn 65,536 times in an epoch");
        }
        self.issued += block_draws.len() as u64;
    }
}

/// What one block did, as the run saw it. For tests that recompute the
/// run from outside.
// CLIPPY: the run fills every field and only the tests read them; the
// non-test binary hands each block to an observer that ignores it, so
// rustc reports the fields as never read. They are read by
// `the_run_is_production_s_count_and_selection_block_by_block`.
#[cfg_attr(not(test), allow(dead_code))]
pub struct BlockTrace<'a> {
    pub h: u64,
    pub seed: &'a [u8; 32],
    pub block_hash: &'a BlockHash,
    /// The visible issued counts at `h`, before this block's draws.
    pub visible: &'a [u16],
    pub shortfall: u64,
    pub in_flight: u64,
    pub carry_in: u32,
    pub carry_out: u32,
    /// The pairs drawn, in draw order; its length is `count(h)`.
    pub draws: &'a [u32],
    pub fate: Fate,
}

/// One simulated epoch.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ProductionRun {
    pub pairs: u32,
    pub dropout_permille: u32,
    pub timing: Timing,
    pub seed: u64,
    /// Draws made by every block, whatever became of its bundle.
    pub drawn: u64,
    /// Draws of blocks whose bundle was admitted: the issued draws.
    pub issued: u64,
    /// Pairs by final issued count: `[0, 1, 2, ≥ 3]`.
    pub issued_hist: [u32; 4],
    /// Largest per-block draw count in the epoch.
    pub max_per_block: u64,
    /// Blocks where the cap bound, by production's
    /// [`draw_target`](shekyl_archival_retention::draw_target).
    pub blocks_at_cap: u64,
    /// Issued draws answered by pairs that ended short.
    pub unpaid_reads: u64,
    /// Blocks by fate: `[admitted, never filed, late, lost]`.
    pub blocks_by_fate: [u64; 4],
    /// Draws by their block's fate, same order.
    pub drawn_by_fate: [u64; 4],
    /// `select_draw` attempts, summed over every draw.
    pub attempts: u64,
    /// The most attempts any one draw took.
    pub max_attempts: u32,
    /// Draws that reached the last attempt, which selects whatever its
    /// weight.
    pub last_attempt_draws: u64,
}

impl ProductionRun {
    /// Pairs that end short of [`COUNTED_DRAWS`] issued draws.
    #[must_use]
    pub fn short_pairs(&self) -> u32 {
        self.issued_hist[0] + self.issued_hist[1] + self.issued_hist[2]
    }

    /// Share of pairs that end short, in per-mille.
    #[must_use]
    pub fn short_permille(&self) -> f64 {
        f64::from(self.short_pairs()) * 1000.0 / f64::from(self.pairs)
    }

    /// Mean draws per block over the epoch.
    #[must_use]
    pub fn mean_per_block(&self) -> f64 {
        self.drawn as f64 / SETTLEMENT_EPOCH_BLOCKS as f64
    }

    /// Draws made per pair.
    #[must_use]
    pub fn drawn_per_pair(&self) -> f64 {
        self.drawn as f64 / f64::from(self.pairs)
    }

    /// Issued draws per pair.
    #[must_use]
    pub fn issued_per_pair(&self) -> f64 {
        self.issued as f64 / f64::from(self.pairs)
    }
}

/// Simulate one epoch.
///
/// # Panics
///
/// If `pairs` is zero, a share exceeds 1000 per-mille, the margin exceeds
/// `W₂`, or the latency range is empty.
#[must_use]
pub fn run_epoch(pairs: u32, dropout_permille: u32, timing: Timing, seed: u64) -> ProductionRun {
    run_epoch_observed(pairs, dropout_permille, timing, seed, &mut |_| {})
}

/// [`run_epoch`], handing each block to `observe` as it is made.
///
/// # Panics
///
/// As [`run_epoch`].
#[must_use]
pub fn run_epoch_observed(
    pairs: u32,
    dropout_permille: u32,
    timing: Timing,
    seed: u64,
    observe: &mut dyn FnMut(&BlockTrace<'_>),
) -> ProductionRun {
    run_epochs_observed(1, pairs, dropout_permille, timing, seed, None, observe)
}

/// One packed epoch at `timing`, with its bundles' waits (§5.55).
pub(crate) fn run_packed_epoch_timed(
    pairs: u32,
    seed: u64,
    sections: &mut crate::draw_capacity::Sections,
    timing: Timing,
) -> (ProductionRun, Waits) {
    run_epochs_traced(1, pairs, 0, timing, seed, Some(sections), &mut |_| {})
}

/// [`run_epoch_observed`] across `epochs` settlement epochs.
///
/// At each later epoch's opening block the carry is zero, the visible
/// shortfall is `COUNTED_DRAWS · |D|` again, and nothing from the epoch
/// before is in flight. One epoch is [`run_epoch_observed`] unchanged.
fn run_epochs_observed(
    epochs: u64,
    pairs: u32,
    dropout_permille: u32,
    timing: Timing,
    seed: u64,
    sections: Option<&mut crate::draw_capacity::Sections>,
    observe: &mut dyn FnMut(&BlockTrace<'_>),
) -> ProductionRun {
    run_epochs_traced(
        epochs,
        pairs,
        dropout_permille,
        timing,
        seed,
        sections,
        observe,
    )
    .0
}

/// [`run_epochs_observed`], with the bundles' [`Waits`]. The waits read
/// the last epoch's pairs.
fn run_epochs_traced(
    epochs: u64,
    pairs: u32,
    dropout_permille: u32,
    timing: Timing,
    seed: u64,
    mut sections: Option<&mut crate::draw_capacity::Sections>,
    observe: &mut dyn FnMut(&BlockTrace<'_>),
) -> (ProductionRun, Waits) {
    assert!(epochs >= 1, "a run covers at least one epoch");
    let seb = SETTLEMENT_EPOCH_BLOCKS;
    let w2 = CHALLENGE_RESPONSE_BLOCKS;
    assert!(
        pairs > 0 || sections.is_some(),
        "a settlement epoch needs at least one pair"
    );
    assert!(dropout_permille <= 1000, "dropout is a share of blocks");
    assert!(
        timing.reorg_permille <= 1000,
        "reorg loss is a share of bundles"
    );
    assert!(timing.margin <= w2, "the margin is inside the window");
    assert!(
        timing.latency.0 <= timing.latency.1,
        "the latency range is not empty"
    );

    let span = epochs * seb;
    let mut rng = SplitMix64::seeded(seed);
    let mut plans = RandStream::seeded(seed ^ PLAN_STREAM);
    // Each block's filing lag, for every block that files.
    let mut filed: Vec<Option<u64>> = Vec::with_capacity(span as usize);
    let mut visible = Visible::new(pairs);
    let mut draws: Vec<Vec<u32>> = Vec::with_capacity(span as usize);
    let mut fates: Vec<Fate> = Vec::with_capacity(span as usize);
    // Blocks whose bundle is admitted in block `i`.
    let mut landing: Vec<Vec<u32>> = vec![Vec::new(); (span + w2 + 1) as usize];

    let mut in_flight: u64 = 0;
    let mut carry: u32 = 0;
    let mut run = ProductionRun {
        pairs,
        dropout_permille,
        timing,
        seed,
        drawn: 0,
        issued: 0,
        issued_hist: [0; 4],
        max_per_block: 0,
        blocks_at_cap: 0,
        unpaid_reads: 0,
        blocks_by_fate: [0; 4],
        drawn_by_fate: [0; 4],
        attempts: 0,
        max_attempts: 0,
        last_attempt_draws: 0,
    };

    for h in 0..=span + w2 {
        // The opening of the epoch `h` belongs to. The tail after the last
        // epoch still ages that epoch's window, whose open is one epoch back.
        let epoch_open = if h >= span {
            span - seb
        } else {
            (h / seb) * seb
        };
        // Bundles admitted in block `h − 1` are visible from `h`.
        if h > 0 {
            let mut arriving = std::mem::take(&mut landing[(h - 1) as usize]);
            if let Some(packer) = &mut sections {
                arriving.sort_unstable();
                packer.begin_block();
                arriving.retain(|&block| {
                    let i = block as usize;
                    let count = draws[i].len() as u32;
                    if packer.try_add(block, count) {
                        return true;
                    }
                    // At h we see the section from h - 1. A deferred bundle
                    // still counts in flight until admission or window expiry.
                    if h <= u64::from(block) + w2 {
                        landing[h as usize].push(block);
                        fates[i] = Fate::Admitted { at: h };
                    } else {
                        let old = fates[i].slot();
                        fates[i] = Fate::Late;
                        run.blocks_by_fate[old] -= 1;
                        run.blocks_by_fate[Fate::Late.slot()] += 1;
                        run.drawn_by_fate[old] -= u64::from(count);
                        run.drawn_by_fate[Fate::Late.slot()] += u64::from(count);
                    }
                    false
                });
            }
            for block in arriving {
                let block_draws = &draws[block as usize];
                if (block as u64) >= epoch_open {
                    let source = u16::try_from(u64::from(block) - epoch_open)
                        .expect("a block's height in its epoch fits 16 bits");
                    visible.issue(block_draws, source);
                    // A bundle is admitted at most `W₂` above its block, so
                    // one drawn in this epoch is still in this epoch's flight.
                    in_flight -= block_draws.len() as u64;
                } else {
                    // Drawn against the epoch before and admitted after this
                    // one opened. It does not reduce this epoch's shortfall,
                    // and it was never in this epoch's flight. It was issued.
                    run.issued += block_draws.len() as u64;
                }
            }
        }
        // The block `W₂ + 1` back leaves the range. If no bundle of it is
        // in the chain, its draws stop counting as in flight. A block of
        // the epoch before is not in this epoch's flight: the window is
        // clipped at the epoch's open.
        if h > w2 {
            let old = (h - w2 - 1) as usize;
            if old < draws.len() && (old as u64) >= epoch_open && !fates[old].admitted_below(h) {
                in_flight -= draws[old].len() as u64;
            }
        }
        // A later epoch starts from a full shortfall, an empty flight and
        // no carry. The epoch before's admissions have already been folded
        // into `run.issued`.
        if h > 0 && h < span && h % seb == 0 {
            run.issued += visible.issued;
            visible = Visible::new(pairs);
            in_flight = 0;
            carry = 0;
        }
        if h >= span {
            continue;
        }

        let rel = h % seb;
        let shortfall = visible.shortfall;
        let (count, carry_out) = count_at(pairs, shortfall, in_flight, rel, carry);
        run.blocks_at_cap += u64::from(capped_at(pairs, shortfall, in_flight, rel));

        let block_seed = rng.bytes32();
        let block_hash = BlockHash::from_bytes(rng.bytes32());
        let rolls = Rolls {
            dropout: rng.below(1000) as u32,
            lag: rng.below(w2 - timing.margin + 1),
            latency: timing.latency.0 + rng.below(timing.latency.1 - timing.latency.0 + 1),
            loss: rng.below(1000) as u32,
        };

        let mut block_draws: Vec<u32> = Vec::with_capacity(count as usize);
        for j in 0..count {
            let j = u32::try_from(j).expect("a block's draw count fits the record's index");
            // The short read is this process's own count and cannot fail;
            // `Infallible` says so, and the `let` is irrefutable.
            let Ok(selected) = select_draw(&block_seed, &block_hash, j, u64::from(pairs), |i| {
                Ok::<_, Infallible>(visible.short(i))
            });
            let selected = selected.expect("the set is not empty");
            block_draws.push(selected.index as u32);
            run.attempts += u64::from(selected.attempts);
            run.max_attempts = run.max_attempts.max(selected.attempts);
            run.last_attempt_draws += u64::from(selected.attempts == DRAW_ATTEMPTS);
        }

        // SCS-P33: the producer files nothing without either kind of draw.
        let support = sections.as_mut().map(|packer| {
            let closed = h.checked_sub(w2 + 1).map(|old| {
                let i = old as usize;
                (i, fates[i].admitted_below(h))
            });
            packer.seat_support(h, closed)
        });
        // Support draws are read and hold up the bundle as economy draws
        // do (§5.55).
        let rolls = match timing.lag {
            Lag::Settled { reads, read_blocks } => Rolls {
                lag: settled_lag(
                    &mut plans,
                    h,
                    count + support.unwrap_or(0),
                    reads,
                    read_blocks,
                ),
                ..rolls
            },
            Lag::Honest | Lag::Lazy => rolls,
        };
        let block_fate = if count == 0 && support == Some(0) {
            Fate::NeverFiled
        } else {
            fate(h, dropout_permille, &timing, rolls)
        };
        filed.push((block_fate != Fate::NeverFiled).then(|| filing_lag(&timing, rolls)));
        if let Fate::Admitted { at } = block_fate {
            assert!(
                h < at && at <= h + w2,
                "a bundle is admitted above its block and inside the window"
            );
            landing[at as usize].push(h as u32);
        }
        run.blocks_by_fate[block_fate.slot()] += 1;
        run.drawn_by_fate[block_fate.slot()] += count;
        run.drawn += count;
        run.max_per_block = run.max_per_block.max(count);
        in_flight += count;

        observe(&BlockTrace {
            h,
            seed: &block_seed,
            block_hash: &block_hash,
            visible: &visible.count,
            shortfall,
            in_flight: in_flight - count,
            carry_in: carry,
            carry_out,
            draws: &block_draws,
            fate: block_fate,
        });

        carry = carry_out;
        draws.push(block_draws);
        fates.push(block_fate);
    }

    if epochs == 1 {
        run.issued = visible.issued;
    } else {
        run.issued += visible.issued;
    }
    // The bundle is whole: what is issued is exactly the draws of the
    // admitted blocks, and every issued draw is on some pair's count.
    assert_eq!(
        run.issued,
        run.drawn_by_fate[Fate::Admitted { at: 0 }.slot()],
        "issued draws are the admitted blocks' draws and no others"
    );
    assert_eq!(
        in_flight, 0,
        "nothing is in flight once the last window ends"
    );
    // One epoch's visible set is the whole run. A later epoch replaces it,
    // so the per-pair totals are that epoch's, not the run's.
    if epochs == 1 {
        assert_eq!(
            visible.count.iter().map(|c| u64::from(*c)).sum::<u64>(),
            run.issued,
            "every issued draw is counted on its pair"
        );
        for &seen in &visible.count {
            run.issued_hist[usize::from(seen.min(u16::from(COUNTED_DRAWS)))] += 1;
            if seen < u16::from(COUNTED_DRAWS) {
                run.unpaid_reads += u64::from(seen);
            }
        }
    }
    let waits = Waits::read(span, &fates, &filed, &draws, &visible);
    (run, waits)
}

/// How long one run's bundles waited (§5.55), read from the fates the run
/// ended with, after every deferral for space. Heights are blocks.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Waits {
    /// Bundles admitted.
    pub admitted: u64,
    /// Inclusion height less the block, over the admitted bundles.
    pub mean: f64,
    pub median: u64,
    pub min: u64,
    pub max: u64,
    /// Bundles filed, and of them those whose producer filed at the filing
    /// deadline `h + W₂ − M`, after it, and at the last chance `h + W₂ − 1`.
    pub filed: u64,
    pub filed_at_deadline: u64,
    pub filed_past_deadline: u64,
    pub filed_at_last_chance: u64,
    /// The producer's filing lag, over the bundles filed.
    pub mean_filing_lag: f64,
    /// The last epoch's final `W₂` source blocks: their admitted bundles,
    /// where those land against the epoch's last block (mean, largest),
    /// how many land after it, and their share of the issued draws.
    pub tail_admitted: u64,
    pub tail_landing_mean: f64,
    pub tail_landing_max: i64,
    pub tail_landing_after_epoch: u64,
    pub tail_issued_share: f64,
    /// Pairs short of [`COUNTED_DRAWS`] by the source block of their
    /// latest issued draw, in tenths of the epoch, and those with none.
    pub short_by_last_draw_tenth: [u32; 10],
    pub short_without_draw: u32,
    /// Short pairs whose latest issued draw came from the epoch's final
    /// `W₂` source blocks.
    pub short_last_draw_in_tail: u32,
}

impl Waits {
    fn read(
        span: u64,
        fates: &[Fate],
        filed: &[Option<u64>],
        draws: &[Vec<u32>],
        visible: &Visible,
    ) -> Self {
        let seb = SETTLEMENT_EPOCH_BLOCKS;
        let w2 = CHALLENGE_RESPONSE_BLOCKS;
        let deadline = w2 - FILING_MARGIN.to_raw();
        let tail_from = span - w2;
        let epoch_last = i64::try_from(span - 1).expect("a run's span fits i64");
        let mut hist = vec![0u64; (w2 + 1) as usize];
        let (mut admitted, mut total, mut issued, mut tail_issued) = (0u64, 0u64, 0u64, 0u64);
        let (mut tail_admitted, mut tail_landing, mut tail_after) = (0u64, 0i64, 0u64);
        let mut tail_landing_max = i64::MIN;
        for (h, fate) in fates.iter().enumerate() {
            let Fate::Admitted { at } = *fate else {
                continue;
            };
            let h = h as u64;
            let wait = at - h;
            assert!(
                (1..=w2).contains(&wait),
                "every wait lies in 1..=W₂ (§5.55, check 4)"
            );
            hist[wait as usize] += 1;
            admitted += 1;
            total += wait;
            let n = draws[h as usize].len() as u64;
            issued += n;
            if h >= tail_from {
                let landing = i64::try_from(at).expect("a height fits i64") - epoch_last;
                tail_admitted += 1;
                tail_issued += n;
                tail_landing += landing;
                tail_landing_max = tail_landing_max.max(landing);
                tail_after += u64::from(landing > 0);
            }
        }
        let median = {
            let half = admitted.div_ceil(2);
            let mut seen = 0;
            hist.iter()
                .position(|&n| {
                    seen += n;
                    admitted > 0 && seen >= half
                })
                .unwrap_or(0) as u64
        };
        let lags: Vec<u64> = filed.iter().flatten().copied().collect();
        let mut short_by_last_draw_tenth = [0u32; 10];
        let (mut short_without_draw, mut short_last_draw_in_tail) = (0u32, 0u32);
        let tail_in_epoch = seb - w2;
        for (&seen, &last) in visible.count.iter().zip(&visible.last_source) {
            if seen >= u16::from(COUNTED_DRAWS) {
                continue;
            }
            if last == NO_DRAW {
                short_without_draw += 1;
                continue;
            }
            let last = u64::from(last);
            short_by_last_draw_tenth[(last * 10 / seb) as usize] += 1;
            short_last_draw_in_tail += u32::from(last >= tail_in_epoch);
        }
        Self {
            admitted,
            mean: ratio(total, admitted),
            median,
            min: hist.iter().position(|&n| n > 0).unwrap_or(0) as u64,
            max: hist.iter().rposition(|&n| n > 0).unwrap_or(0) as u64,
            filed: lags.len() as u64,
            filed_at_deadline: lags.iter().filter(|&&lag| lag == deadline).count() as u64,
            filed_past_deadline: lags.iter().filter(|&&lag| lag > deadline).count() as u64,
            filed_at_last_chance: lags.iter().filter(|&&lag| lag == w2 - 1).count() as u64,
            mean_filing_lag: ratio(lags.iter().sum(), lags.len() as u64),
            tail_admitted,
            tail_landing_mean: if tail_admitted == 0 {
                0.0
            } else {
                tail_landing as f64 / tail_admitted as f64
            },
            tail_landing_max: if tail_admitted == 0 {
                0
            } else {
                tail_landing_max
            },
            tail_landing_after_epoch: tail_after,
            tail_issued_share: ratio(tail_issued, issued),
            short_by_last_draw_tenth,
            short_without_draw,
            short_last_draw_in_tail,
        }
    }
}

/// `a / b`, or zero when nothing was counted.
fn ratio(a: u64, b: u64) -> f64 {
    if b == 0 {
        0.0
    } else {
        a as f64 / b as f64
    }
}

/// Which part of the evidence set a cell belongs to (§5.17).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Group {
    /// ESR-11's timing: isolates the two production functions.
    Esr11Timing,
    /// Dropout × `M` × `p_reorg`, honest lag.
    Grid,
    /// Every producer files at the last block its margin allows.
    Lazy,
}

/// One cell's parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct CellSpec {
    pub group: Group,
    pub pairs: u32,
    pub dropout_permille: u32,
    pub timing: Timing,
}

/// One cell of the evidence table, over seeds.
#[derive(Debug, Clone, Serialize)]
pub struct Cell {
    pub spec: CellSpec,
    pub seeds: u32,
    /// Pairs short of [`COUNTED_DRAWS`], per-mille: mean, min, max.
    pub short_permille: [f64; 3],
    /// Seeds whose short share exceeds [`SHORT_BAR_PERMILLE`].
    pub seeds_over_bar: u32,
    /// Draws per pair, made and issued: means over seeds.
    pub drawn_per_pair: f64,
    pub issued_per_pair: f64,
    /// Draws per block: mean over seeds, and the largest single block.
    pub mean_per_block: f64,
    pub max_per_block: u64,
    /// Blocks where the cap bound, summed over seeds.
    pub blocks_at_cap: u64,
    /// Share of blocks by fate, per-mille, over all seeds:
    /// `[admitted, never filed, late, lost]`.
    pub fate_permille: [f64; 4],
    /// `select_draw` attempts per draw, over all seeds, and the most any
    /// draw took.
    pub attempts_per_draw: f64,
    pub max_attempts: u32,
    /// Draws that reached the last attempt, summed over seeds.
    pub last_attempt_draws: u64,
    /// The per-seed runs the cell summarises.
    pub runs: Vec<ProductionRun>,
}

/// Run one cell: [`SEEDS`] epochs, one thread each. A run is a function of
/// its seed alone, so the threads change nothing but the wall time.
#[must_use]
pub fn cell(spec: CellSpec) -> Cell {
    let runs: Vec<ProductionRun> = std::thread::scope(|scope| {
        let handles: Vec<_> = (1..=SEEDS)
            .map(|seed| {
                scope.spawn(move || run_epoch(spec.pairs, spec.dropout_permille, spec.timing, seed))
            })
            .collect();
        handles
            .into_iter()
            .map(|handle| handle.join().expect("an epoch run does not panic"))
            .collect()
    });
    let n = runs.len() as f64;
    let shorts: Vec<f64> = runs.iter().map(ProductionRun::short_permille).collect();
    let mean = |f: &dyn Fn(&ProductionRun) -> f64| runs.iter().map(f).sum::<f64>() / n;
    let blocks = n * SETTLEMENT_EPOCH_BLOCKS as f64;
    let mut fate_permille = [0.0; 4];
    for (slot, share) in fate_permille.iter_mut().enumerate() {
        let total: u64 = runs.iter().map(|r| r.blocks_by_fate[slot]).sum();
        *share = total as f64 * 1000.0 / blocks;
    }
    let drawn: u64 = runs.iter().map(|r| r.drawn).sum();
    let attempts: u64 = runs.iter().map(|r| r.attempts).sum();
    Cell {
        spec,
        seeds: runs.len() as u32,
        short_permille: [
            shorts.iter().sum::<f64>() / n,
            shorts.iter().copied().fold(f64::INFINITY, f64::min),
            shorts.iter().copied().fold(f64::NEG_INFINITY, f64::max),
        ],
        seeds_over_bar: shorts.iter().filter(|s| **s > SHORT_BAR_PERMILLE).count() as u32,
        drawn_per_pair: mean(&ProductionRun::drawn_per_pair),
        issued_per_pair: mean(&ProductionRun::issued_per_pair),
        mean_per_block: mean(&ProductionRun::mean_per_block),
        max_per_block: runs.iter().map(|r| r.max_per_block).max().unwrap_or(0),
        blocks_at_cap: runs.iter().map(|r| r.blocks_at_cap).sum(),
        fate_permille,
        attempts_per_draw: if drawn == 0 {
            0.0
        } else {
            attempts as f64 / drawn as f64
        },
        max_attempts: runs.iter().map(|r| r.max_attempts).max().unwrap_or(0),
        last_attempt_draws: runs.iter().map(|r| r.last_attempt_draws).sum(),
        runs,
    }
}

/// ESR-11's experiment on this loop: every `(D, dropout)` of the evidence
/// set at `Timing::esr11()`, the cells `--secret-draw` runs.
#[must_use]
pub fn esr11_timing_specs() -> Vec<CellSpec> {
    EVIDENCE_PAIRS
        .into_iter()
        .flat_map(|pairs| {
            EVIDENCE_DROPOUT_PERMILLE
                .into_iter()
                .map(move |dropout_permille| CellSpec {
                    group: Group::Esr11Timing,
                    pairs,
                    dropout_permille,
                    timing: Timing::esr11(),
                })
        })
        .collect()
}

/// The cells of the evidence set at one pair count, in table order (§5.17).
#[must_use]
pub fn evidence_specs(pairs: u32) -> Vec<CellSpec> {
    let mut specs = Vec::new();
    for dropout_permille in EVIDENCE_DROPOUT_PERMILLE {
        specs.push(CellSpec {
            group: Group::Esr11Timing,
            pairs,
            dropout_permille,
            timing: Timing::esr11(),
        });
    }
    for dropout_permille in EVIDENCE_DROPOUT_PERMILLE {
        for margin in [0, HONEST_MARGIN_BLOCKS] {
            for reorg_permille in EVIDENCE_REORG_PERMILLE {
                specs.push(CellSpec {
                    group: Group::Grid,
                    pairs,
                    dropout_permille,
                    timing: Timing::bundle(margin, Lag::Honest, reorg_permille),
                });
            }
        }
    }
    for margin in [0, MINIMAL_MARGIN_BLOCKS, HONEST_MARGIN_BLOCKS] {
        for reorg_permille in EVIDENCE_REORG_PERMILLE {
            specs.push(CellSpec {
                group: Group::Lazy,
                pairs,
                dropout_permille: BAR_DROPOUT_PERMILLE,
                timing: Timing::bundle(margin, Lag::Lazy, reorg_permille),
            });
        }
    }
    specs
}

/// The evidence set: this arm's cells.
#[derive(Debug, Clone, Serialize)]
pub struct Report {
    pub cells: Vec<Cell>,
}

/// The timing the bar is graded at.
#[must_use]
pub const fn bar_timing() -> Timing {
    Timing::bundle(HONEST_MARGIN_BLOCKS, Lag::Honest, 0)
}

/// Whether the bar holds at `timing`: the largest short share over seeds,
/// at maturity and the bar's dropout, is at most [`SHORT_BAR_PERMILLE`].
/// `None` if that cell is not in `cells`. The bar is graded at
/// [`bar_timing`]; `--secret-draw` runs ESR-11's experiment and grades it
/// at `Timing::esr11()`.
#[must_use]
pub fn bar_holds(cells: &[Cell], timing: Timing) -> Option<bool> {
    let maturity = EVIDENCE_PAIRS[EVIDENCE_PAIRS.len() - 1];
    cells
        .iter()
        .find(|c| {
            c.spec.pairs == maturity
                && c.spec.dropout_permille == BAR_DROPOUT_PERMILLE
                && c.spec.timing == timing
        })
        .map(|c| c.short_permille[2] <= SHORT_BAR_PERMILLE)
}

/// The timings a report grades the bar at, in the order printed.
fn bar_timings() -> [Timing; 2] {
    [bar_timing(), Timing::esr11()]
}

/// A bar timing as the bar line names it.
fn bar_timing_phrase(timing: Timing) -> String {
    if timing == Timing::esr11() {
        "ESR-11 timing".to_owned()
    } else {
        format!(
            "M = {}, p_reorg = {}, {}",
            timing.margin,
            f64::from(timing.reorg_permille) / 1000.0,
            match timing.lag {
                Lag::Honest => "honest lag",
                Lag::Lazy => "lazy lag",
                Lag::Settled { .. } => "settled",
            }
        )
    }
}

/// The `(m, n)` figures, as ESR-11 prints them.
///
/// These are ESR-11's own lines: its renderer takes no run, so nothing a
/// cell measures can reach them.
#[must_use]
pub fn window_lines() -> String {
    let mut lines = String::new();
    secret_draw::render_window_figures(&mut lines).expect("String sink is infallible");
    lines
}

fn render_header(out: &mut impl std::fmt::Write) -> std::fmt::Result {
    writeln!(
        out,
        "secret draw on production's count and selection (ESR-13): \
         SEB={SETTLEMENT_EPOCH_BLOCKS} W2={CHALLENGE_RESPONSE_BLOCKS} counted={COUNTED_DRAWS} \
         attempts<={DRAW_ATTEMPTS} seeds={SEEDS}; each row carries its own M, latency, R and \
         p_reorg"
    )?;
    writeln!(
        out,
        "{:>7} {:<19} {:>4} {:>3} {:>6} {:>2} {:>5} | {:>22} {:>4} | {:>6} {:>6} {:>9} {:>5} {:>7} | {:>6} {:>6} | \
         {:>6} {:>6} {:>5} {:>5} | {:>6} {:>4} {:>5}",
        "D",
        "arm",
        "drop",
        "M",
        "lat",
        "R",
        "p_re",
        "short % mean/min/max",
        ">bar",
        "drn/pr",
        "iss/pr",
        "draws/blk",
        "max",
        "cap sum",
        "obs",
        "epochs",
        "adm %",
        "never%",
        "late%",
        "lost%",
        "att/dr",
        "max",
        "last"
    )
}

fn render_row(out: &mut impl std::fmt::Write, c: &Cell) -> std::fmt::Result {
    let w = secret_draw::window_check(c.short_permille[0]);
    writeln!(
        out,
        "{:>7} {:<19} {:>3}% {:>3} {:>6} {:>2} {:>5.2} | {:>6.2} {:>6.2} {:>6.2}    {:>4} | {:>6.3} {:>6.3} {:>9.2} {:>5} {:>7} | {:>6.4} {:>6.2} | \
         {:>6.2} {:>6.2} {:>5.2} {:>5.2} | {:>6.2} {:>4} {:>5}",
        c.spec.pairs,
        c.spec.timing.label(),
        c.spec.dropout_permille / 10,
        c.spec.timing.margin,
        format!("{}..={}", c.spec.timing.latency.0, c.spec.timing.latency.1),
        c.spec.timing.reorg_depth,
        f64::from(c.spec.timing.reorg_permille) / 1000.0,
        c.short_permille[0] / 10.0,
        c.short_permille[1] / 10.0,
        c.short_permille[2] / 10.0,
        c.seeds_over_bar,
        c.drawn_per_pair,
        c.issued_per_pair,
        c.mean_per_block,
        c.max_per_block,
        c.blocks_at_cap,
        w.observation_rate,
        w.epochs_to_m_misses,
        c.fate_permille[0] / 10.0,
        c.fate_permille[1] / 10.0,
        c.fate_permille[2] / 10.0,
        c.fate_permille[3] / 10.0,
        c.attempts_per_draw,
        c.max_attempts,
        c.last_attempt_draws,
    )
}

/// Render one cell's row alone, for progress while the set runs.
///
/// # Errors
///
/// The sink's.
pub fn render_cell(out: &mut impl std::fmt::Write, c: &Cell) -> std::fmt::Result {
    render_row(out, c)
}

/// Render the human-readable table into `out`. `main` performs the write.
///
/// # Errors
///
/// The sink's.
pub fn render_summary(out: &mut impl std::fmt::Write, report: &Report) -> std::fmt::Result {
    render_header(out)?;
    // One section per pair count, ascending, whatever order the cells are
    // in.
    let pair_counts: std::collections::BTreeSet<u32> =
        report.cells.iter().map(|c| c.spec.pairs).collect();
    for pairs in pair_counts {
        for c in report.cells.iter().filter(|c| c.spec.pairs == pairs) {
            render_row(out, c)?;
        }
    }
    writeln!(
        out,
        "columns: M = margin in blocks; lat = inclusion latency, uniform on the range; R = reorg \
         depth; p_re = p_reorg; drn/pr, iss/pr = draws per pair made, issued; cap sum = blocks \
         where the cap bound (D*H + SEB*u > {CAPM}*D*H, production's draw_target), summed over the \
         cell's {SEEDS} seeds: divide by {SEEDS} for blocks per epoch; obs = 1 - short; epochs = epochs to m misses for a pair \
         that never serves; adm/never/late/lost = where the blocks' bundles went; att/dr, max, \
         last = select_draw attempts per draw, the most, and draws that reached attempt \
         {DRAW_ATTEMPTS}",
        CAPM = shekyl_archival_retention::archival_params().count_cap_base_multiple(),
    )?;
    writeln!(
        out,
        "model: the cells run on common random numbers (the same {SEEDS} seeds drive dropout, \
         lag, latency and loss in every cell), so they are not independent samples and share one \
         realised dropout; p_reorg loses each bundle on its own roll, where a real reorg loses \
         every bundle in a run of blocks together; p_reorg cannot act at M = {HONEST_MARGIN_BLOCKS} \
         only because R = {DEFAULT_REORG_DEPTH} and the latency is at most {} blocks; the section \
         budget is not modelled",
        DEFAULT_LATENCY.1
    )?;
    out.write_str(&window_lines())?;
    // One line per bar timing the report ran. A report that ran neither
    // says so at the bar's own timing.
    let graded: Vec<(Timing, bool)> = bar_timings()
        .into_iter()
        .filter_map(|timing| bar_holds(&report.cells, timing).map(|holds| (timing, holds)))
        .collect();
    let line = |out: &mut dyn std::fmt::Write, timing: Timing, verdict: &str| {
        writeln!(
            out,
            "bar (max over seeds <= {:.1} % short at {} % dropout, D = {}, {}): {verdict}",
            SHORT_BAR_PERMILLE / 10.0,
            BAR_DROPOUT_PERMILLE / 10,
            EVIDENCE_PAIRS[EVIDENCE_PAIRS.len() - 1],
            bar_timing_phrase(timing),
        )
    };
    if graded.is_empty() {
        return line(out, bar_timing(), "not run");
    }
    for (timing, holds) in graded {
        line(out, timing, if holds { "HOLDS" } else { "FAILS" })?;
    }
    Ok(())
}

/// The machine-readable evidence set (`main` writes it).
#[must_use]
pub fn evidence_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("Report is serializable")
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_archival_retention::{draw_count, draw_horizon};

    use crate::secret_draw::clearing_read_failure;

    const D: u32 = 512;
    const SEB: u64 = SETTLEMENT_EPOCH_BLOCKS;
    const W2: u64 = CHALLENGE_RESPONSE_BLOCKS;

    /// One block of a run, kept.
    struct Kept {
        seed: [u8; 32],
        block_hash: BlockHash,
        visible: Vec<u16>,
        shortfall: u64,
        in_flight: u64,
        carry_in: u32,
        carry_out: u32,
        draws: Vec<u32>,
        fate: Fate,
    }

    fn traced(
        pairs: u32,
        dropout_permille: u32,
        timing: Timing,
        seed: u64,
    ) -> (ProductionRun, Vec<Kept>) {
        let mut kept = Vec::new();
        let run = run_epoch_observed(pairs, dropout_permille, timing, seed, &mut |b| {
            assert_eq!(b.h, kept.len() as u64, "blocks arrive in order");
            kept.push(Kept {
                seed: *b.seed,
                block_hash: *b.block_hash,
                visible: b.visible.to_vec(),
                shortfall: b.shortfall,
                in_flight: b.in_flight,
                carry_in: b.carry_in,
                carry_out: b.carry_out,
                draws: b.draws.to_vec(),
                fate: b.fate,
            });
        });
        (run, kept)
    }

    fn rolls(lag: u64, latency: u64, loss: u32) -> Rolls {
        Rolls {
            dropout: 999,
            lag,
            latency,
            loss,
        }
    }

    /// Bites against: passing the raw shortfall to `draw_count` (the third
    /// step would carry 2^31), dropping the carry (the second step would
    /// give 0), a horizon that is not production's, a missing cap.
    /// Does NOT cover: whether the run feeds this function the right
    /// shortfall and in-flight; `the_run_is_production_s_count_and_selection_block_by_block`
    /// does.
    #[test]
    fn the_count_is_production_s_on_a_hand_checked_sequence() {
        // The arithmetic below is done by hand at these two values.
        assert_eq!((SEB, W2), (10_000, 500));
        let half = 1u32 << 31;
        // 5,000 pairs, nothing short, h = 6,900: H = max(200, 100) = 200,
        // t = 5000/10000 = 1/2. Half a draw carries.
        assert_eq!(count_at(5_000, 0, 0, 6_900, 0), (0, half));
        // The carried half and another half are one draw.
        assert_eq!(count_at(5_000, 0, 0, 6_900, half), (1, 0));
        // h = 0: H = 7,000. Shortfall 7,000 with 3,500 in flight is
        // u = 3,500: t = 1/2 + 3500/7000 = 1.
        assert_eq!(count_at(5_000, 7_000, 3_500, 0, 0), (1, 0));
        // More in flight than short: u = 0, the base alone.
        assert_eq!(count_at(5_000, 3_500, 7_000, 0, 0), (0, half));
        // 10,000 pairs, u = 1,750, H = 7,000: t = 1 + 1/4.
        assert_eq!(count_at(10_000, 1_750, 0, 0, 0), (1, 1 << 30));
        // u = 30,000 over H = 200 is 150 a block: capped at 9 x D/SEB.
        assert_eq!(count_at(10_000, 30_000, 0, 6_900, 0), (9, 0));
        assert!(capped_at(10_000, 30_000, 0, 6_900));
        assert!(!capped_at(10_000, 1_750, 0, 0));
        // At H = 200 the two sides of the cap meet at u = 1,600
        // (2,000,000 + 10,000 u against 18,000,000). The count is nine on
        // both sides of it; only above it was anything held down. In flight
        // comes off first: 2,000 short with 400 in flight is u = 1,600.
        assert_eq!(count_at(10_000, 1_600, 0, 6_900, 0), (9, 0));
        assert_eq!(count_at(10_000, 1_601, 0, 6_900, 0), (9, 0));
        assert!(!capped_at(10_000, 1_600, 0, 6_900));
        assert!(capped_at(10_000, 1_601, 0, 6_900));
        assert!(!capped_at(10_000, 2_000, 400, 6_900));
        assert!(capped_at(10_000, 2_001, 400, 6_900));
        // The function is production's, argument for argument.
        assert_eq!(
            count_at(4_096, 9_000, 1_234, 4_321, 77),
            draw_count(
                4_096,
                9_000 - 1_234,
                draw_horizon(4_321, SEB, W2, shekyl_archival_retention::archival_params()),
                SEB,
                77,
                shekyl_archival_retention::archival_params()
            )
            .expect("H and SEB")
        );
    }

    /// Two epochs. The first epoch's counts are the one-epoch run's. The
    /// opening block of the second starts from a full shortfall, an empty
    /// flight and no carry — a draw of the epoch before does not enter it.
    /// Red edit: leave the carry or the in-flight total running across
    /// `h_open`.
    #[test]
    fn a_later_epoch_starts_from_a_full_shortfall_and_an_empty_flight() {
        let timing = Timing::bundle(0, Lag::Honest, 0);
        let (_one, first) = traced(D, 300, timing, 7);
        let mut second = Vec::new();
        run_epochs_observed(2, D, 300, timing, 7, None, &mut |b| {
            second.push((b.h, b.shortfall, b.in_flight, b.carry_in, b.draws.len()));
        });
        assert_eq!(second.len() as u64, 2 * SEB);
        for (h, block) in first.iter().enumerate() {
            assert_eq!(
                second[h],
                (
                    h as u64,
                    block.shortfall,
                    block.in_flight,
                    block.carry_in,
                    block.draws.len()
                ),
                "epoch 0 block {h}"
            );
        }
        let open = SEB as usize;
        let full = u64::from(D) * u64::from(COUNTED_DRAWS);
        assert_eq!(second[open].0, SEB);
        assert_eq!(
            second[open].1, full,
            "the visible shortfall is counted afresh"
        );
        assert_eq!(
            second[open].2, 0,
            "nothing from the epoch before is in flight"
        );
        assert_eq!(second[open].3, 0, "the carry resets");
        let (count, _) = count_at(D, full, 0, 0, 0);
        assert_eq!(second[open].4 as u64, count);
    }

    /// A bundle drawn in the epoch before can be admitted on the open or
    /// after it. That admission does not reduce the new epoch's shortfall:
    /// the draws were against the epoch that closed. The run still counts
    /// them as issued (`run_epochs_observed` asserts that). Red edit:
    /// `visible.issue` on every landing, including one from the epoch before.
    #[test]
    fn a_late_admission_from_the_epoch_before_does_not_shrink_the_new_shortfall() {
        let timing = Timing::bundle(0, Lag::Honest, 0);
        let mut rows = Vec::new();
        run_epochs_observed(2, D, 0, timing, 11, None, &mut |b| {
            rows.push((b.h, b.shortfall, b.fate, b.draws.to_vec()));
        });
        // Only a block within `W₂` of the open can still be admitted after
        // it, and the base rate still draws there. The last block of the
        // epoch is not that block for every seed: its carry may be short
        // of a draw. Any earlier crossing bundle with a draw is the case.
        let crossing: Vec<_> = rows
            .iter()
            .filter(|(h, _, fate, draws)| {
                *h < SEB && matches!(fate, Fate::Admitted { at } if *at >= SEB) && !draws.is_empty()
            })
            .collect();
        assert!(
            !crossing.is_empty(),
            "seed 11 admits a drawn bundle of the epoch before on or after the open"
        );
        let see = crossing
            .iter()
            .map(|(_, _, fate, _)| match fate {
                Fate::Admitted { at } => *at + 1,
                _ => unreachable!("the filter kept admitted fates"),
            })
            .max()
            .expect("the crossing set is not empty");
        let full = u64::from(D) * u64::from(COUNTED_DRAWS);
        let mut expected = full;
        for h in SEB..=see {
            for (bh, _, bf, draws) in &rows {
                if let Fate::Admitted { at: admitted } = *bf {
                    if admitted + 1 == h && *bh >= SEB {
                        expected -= draws.len() as u64;
                    }
                }
            }
            let (_, shortfall, _, _) = rows
                .iter()
                .find(|(bh, _, _, _)| *bh == h)
                .expect("the block was traced");
            assert_eq!(
                *shortfall, expected,
                "block {h}: an admission of the epoch before is not in this shortfall"
            );
        }
    }

    /// Recomputes a whole epoch from outside the run: the visible counts,
    /// the shortfall and the in-flight total by their definitions, the
    /// count by `draw_count`, and every draw by `select_draw`.
    ///
    /// Bites against: a selection that is not `select_draw` (any other
    /// pick, a wrong `j`, a `short` that reads counts newer than `h`), a
    /// count that is not `draw_count`'s, a carry not threaded block to
    /// block, an in-flight range that is not `[h − W₂, h − 1]` or that
    /// forgets a block whose bundle never lands, and a draw made visible
    /// from a bundle that was not admitted, or before the block after its
    /// admission.
    /// Does NOT cover: `select_draw` and `draw_count` themselves; their
    /// vectors are in `shekyl-archival-retention`.
    #[test]
    fn the_run_is_production_s_count_and_selection_block_by_block() {
        // M = 0 at 30 % dropout with a certain loss in the last three
        // blocks: all four fates occur.
        let timing = Timing::bundle(0, Lag::Honest, 1000);
        let (run, kept) = traced(D, 300, timing, 7);
        assert!(run.blocks_by_fate.iter().all(|n| *n > 0), "{run:?}");
        assert_eq!(kept.len() as u64, SEB);

        let mut carry = 0u32;
        let mut selected = 0u64;
        for (h, block) in kept.iter().enumerate() {
            let h64 = h as u64;
            // Visible at h: the draws of every earlier block whose bundle
            // was admitted below h. Recomputed from scratch on a sample of
            // blocks; the full scan is quadratic.
            if h % 97 == 0 || h + 1 == kept.len() {
                let mut expected = vec![0u16; D as usize];
                for earlier in &kept[..h] {
                    if earlier.fate.admitted_below(h64) {
                        for &pair in &earlier.draws {
                            expected[pair as usize] += 1;
                        }
                    }
                }
                assert_eq!(block.visible, expected, "visible counts at {h}");
            }
            let shortfall: u64 = block
                .visible
                .iter()
                .map(|c| u64::from(u16::from(COUNTED_DRAWS).saturating_sub(*c)))
                .sum();
            assert_eq!(block.shortfall, shortfall, "shortfall at {h}");
            let from = h.saturating_sub(W2 as usize);
            let in_flight: u64 = kept[from..h]
                .iter()
                .filter(|earlier| !earlier.fate.admitted_below(h64))
                .map(|earlier| earlier.draws.len() as u64)
                .sum();
            assert_eq!(block.in_flight, in_flight, "in flight at {h}");

            assert_eq!(block.carry_in, carry, "carry into {h}");
            let (count, next) = draw_count(
                u64::from(D),
                shortfall.saturating_sub(in_flight),
                draw_horizon(h64, SEB, W2, shekyl_archival_retention::archival_params()),
                SEB,
                carry,
                shekyl_archival_retention::archival_params(),
            )
            .expect("H and SEB");
            assert_eq!(
                (block.draws.len() as u64, block.carry_out),
                (count, next),
                "count at {h}"
            );
            carry = next;

            for (j, &pair) in block.draws.iter().enumerate() {
                let Ok(direct) = select_draw(
                    &block.seed,
                    &block.block_hash,
                    j as u32,
                    u64::from(D),
                    |i| Ok::<_, Infallible>(block.visible[i as usize] < u16::from(COUNTED_DRAWS)),
                );
                let direct = direct.expect("the set is not empty");
                assert_eq!(u64::from(pair), direct.index, "draw {j} at {h}");
                selected += 1;
            }
        }
        assert_eq!(selected, run.drawn);
        assert!(selected > u64::from(D), "the epoch drew");
    }

    /// Bites against: admitting a bundle the reorg took (push a `Lost`
    /// block to `landing`, or return `Admitted` from the loss arm of
    /// `fate`), and any path that makes one of its draws visible.
    /// Does NOT cover: a bundle that is visible for a while and then
    /// reorganised away; the model has no such state.
    #[test]
    fn a_lost_bundle_issues_nothing_and_leaves_no_draw_to_miss() {
        // Lazy at the minimal margin: every bundle lands in the last three
        // blocks of its window. A certain reorg loses all of them.
        let all_lost = Timing::bundle(MINIMAL_MARGIN_BLOCKS, Lag::Lazy, 1000);
        let run = run_epoch(D, 0, all_lost, 1);
        assert_eq!(run.blocks_by_fate, [0, 0, 0, SEB]);
        assert!(run.drawn > 0, "the count is public; the blocks still draw");
        assert_eq!(run.drawn_by_fate, [0, 0, 0, run.drawn]);
        assert_eq!(run.issued, 0);
        assert_eq!(run.issued_hist, [D, 0, 0, 0]);
        assert_eq!(run.unpaid_reads, 0, "no pair answered an issued draw");

        // The same producers with no reorg: every bundle is admitted and
        // the same blocks issue everything.
        let none_lost = Timing::bundle(MINIMAL_MARGIN_BLOCKS, Lag::Lazy, 0);
        let run = run_epoch(D, 0, none_lost, 1);
        assert_eq!(run.blocks_by_fate, [SEB, 0, 0, 0]);
        assert_eq!(run.issued, run.drawn);

        // Mixed: what is issued is the admitted blocks' draws exactly, and
        // the pairs' counts hold no draw of a lost block.
        let some_lost = Timing::bundle(MINIMAL_MARGIN_BLOCKS, Lag::Lazy, 400);
        let (run, kept) = traced(D, 0, some_lost, 1);
        assert!(run.blocks_by_fate[0] > 0 && run.blocks_by_fate[3] > 0);
        let mut counts = vec![0u32; D as usize];
        let mut lost_draws = 0u64;
        for block in &kept {
            match block.fate {
                Fate::Admitted { .. } => {
                    for &pair in &block.draws {
                        counts[pair as usize] += 1;
                    }
                }
                _ => lost_draws += block.draws.len() as u64,
            }
        }
        assert_eq!(run.issued + lost_draws, run.drawn);
        let mut hist = [0u32; 4];
        for seen in counts {
            hist[seen.min(u32::from(COUNTED_DRAWS)) as usize] += 1;
        }
        assert_eq!(run.issued_hist, hist);
    }

    /// Bites against: a filing rule that lets a bundle be late or exposed
    /// at `M = 30`, a latency-0 bundle included in its own block (the
    /// run's own assert), an issuance that skips a filed block.
    /// Does NOT cover: `M = 0` or a nonzero latency; the fate arithmetic
    /// test does.
    #[test]
    fn with_the_margin_and_no_reorg_every_filed_block_s_draws_are_issued() {
        let timing = Timing {
            latency: (0, 0),
            ..Timing::bundle(HONEST_MARGIN_BLOCKS, Lag::Honest, 0)
        };
        for dropout in [0, 100, 300] {
            let run = run_epoch(D, dropout, timing, 2);
            assert_eq!(run.blocks_by_fate[2], 0, "none late at dropout {dropout}");
            assert_eq!(run.blocks_by_fate[3], 0, "none lost at dropout {dropout}");
            let never_filed = run.drawn_by_fate[1];
            assert_eq!(run.issued + never_filed, run.drawn, "dropout {dropout}");
            assert_eq!(
                run.blocks_by_fate[0] + run.blocks_by_fate[1],
                SEB,
                "dropout {dropout}"
            );
            if dropout == 0 {
                assert_eq!(run.issued, run.drawn);
            } else {
                assert!(never_filed > 0 && run.issued > 0);
            }
            // The pairs' counts hold every issued draw.
            assert!(run.issued >= run.unpaid_reads + 3 * u64::from(run.issued_hist[3]));
            assert_eq!(run.issued_hist.iter().sum::<u32>(), D);
        }
    }

    /// Bites against: any state that outlives a run or any input besides
    /// the seed (a thread-order dependence in `cell`, a clock).
    #[test]
    fn a_run_is_a_function_of_its_seed() {
        let timing = bar_timing();
        let a = run_epoch(D, 100, timing, 3);
        assert_eq!(a, run_epoch(D, 100, timing, 3));
        let c = run_epoch(D, 100, timing, 4);
        assert_ne!(
            (a.issued_hist, a.drawn),
            (c.issued_hist, c.drawn),
            "a different seed is a different epoch"
        );
        // A cell runs its seeds on threads and reports them in seed order.
        let spec = CellSpec {
            group: Group::Grid,
            pairs: D,
            dropout_permille: 100,
            timing,
        };
        let cell = cell(spec);
        assert_eq!(cell.runs.len() as u64, SEEDS);
        assert_eq!(cell.runs[2], a);
        assert_eq!(cell.runs[3], c);
    }

    /// Bites against: a reorg zone that is not the last `R` blocks at or
    /// below `h + W₂`, a window bound off by one, a lazy lag that is not
    /// `W₂ − M`, and a bundle included in its own block.
    #[test]
    fn a_bundle_s_fate_is_its_inclusion_height_against_the_window() {
        let h = 4_000;
        let honest = |margin, p| Timing::bundle(margin, Lag::Honest, p);
        let lazy = |margin, p| Timing::bundle(margin, Lag::Lazy, p);
        // A producer that drops out never files, whatever else it rolled.
        let dropped = Rolls {
            dropout: 99,
            ..rolls(0, 1, 0)
        };
        assert_eq!(fate(h, 100, &honest(30, 0), dropped), Fate::NeverFiled);
        assert_ne!(
            fate(
                h,
                100,
                &honest(30, 0),
                Rolls {
                    dropout: 100,
                    ..dropped
                }
            ),
            Fate::NeverFiled
        );
        // Inclusion at h + lag + latency.
        assert_eq!(
            fate(h, 0, &honest(30, 0), rolls(0, 1, 0)),
            Fate::Admitted { at: h + 1 }
        );
        assert_eq!(
            fate(h, 0, &honest(30, 0), rolls(470, 3, 0)),
            Fate::Admitted { at: h + 473 }
        );
        // The last block of the window is in time; the next is late.
        assert_eq!(
            fate(h, 0, &honest(0, 0), rolls(499, 1, 0)),
            Fate::Admitted { at: h + W2 }
        );
        assert_eq!(fate(h, 0, &honest(0, 0), rolls(500, 1, 0)), Fate::Late);
        // The last R = 3 blocks are exposed: 498, 499, 500 above h, and
        // not 497. A loss roll below p_reorg loses the bundle.
        for offset in [498, 499, 500] {
            assert_eq!(
                fate(h, 0, &honest(0, 100), rolls(offset - 1, 1, 99)),
                Fate::Lost,
                "offset {offset}"
            );
            assert_eq!(
                fate(h, 0, &honest(0, 100), rolls(offset - 1, 1, 100)),
                Fate::Admitted { at: h + offset },
                "offset {offset}"
            );
        }
        assert_eq!(
            fate(h, 0, &honest(0, 1000), rolls(496, 1, 0)),
            Fate::Admitted { at: h + 497 }
        );
        // Late is late before it is lost.
        assert_eq!(fate(h, 0, &honest(0, 1000), rolls(500, 1, 0)), Fate::Late);
        // A lazy producer files at W₂ − M whatever its lag roll.
        assert_eq!(
            fate(h, 0, &lazy(30, 1000), rolls(0, 3, 0)),
            Fate::Admitted { at: h + 473 }
        );
        assert_eq!(
            fate(h, 0, &lazy(3, 0), rolls(0, 1, 0)),
            Fate::Admitted { at: h + 498 }
        );
        assert_eq!(fate(h, 0, &lazy(3, 1000), rolls(0, 1, 0)), Fate::Lost);
        assert_eq!(fate(h, 0, &lazy(0, 0), rolls(0, 1, 0)), Fate::Late);
        // No latency and no lag is the next block, never the block itself.
        assert_eq!(
            fate(h, 0, &Timing::esr11(), rolls(0, 0, 0)),
            Fate::Admitted { at: h + 1 }
        );
        assert_eq!(
            fate(h, 0, &Timing::esr11(), rolls(500, 0, 0)),
            Fate::Admitted { at: h + W2 }
        );
    }

    /// Bites against: a reorg term that reaches a bundle outside the last
    /// `R` blocks, and rolls that are taken only when used (the cells
    /// would then read different streams).
    #[test]
    fn the_reorg_term_cannot_reach_a_bundle_filed_with_the_margin() {
        let at = |p| {
            run_epoch(
                D,
                100,
                Timing::bundle(HONEST_MARGIN_BLOCKS, Lag::Honest, p),
                5,
            )
        };
        let base = at(0);
        for p in [10, 100, 1000] {
            let run = at(p);
            assert_eq!(run.timing.reorg_permille, p);
            let same = ProductionRun {
                timing: base.timing,
                ..run
            };
            assert_eq!(same, base, "p_reorg = {p} per-mille");
        }
        // Without the margin the same rolls lose bundles.
        let exposed = run_epoch(D, 100, Timing::bundle(0, Lag::Honest, 1000), 5);
        assert!(exposed.blocks_by_fate[3] > 0);
        assert!(exposed.blocks_by_fate[2] > 0, "and some are late");
    }

    /// Bites against: a lazy producer with no margin being admitted.
    #[test]
    fn a_lazy_producer_with_no_margin_is_always_late() {
        let run = run_epoch(D, 0, Timing::bundle(0, Lag::Lazy, 0), 1);
        assert_eq!(run.blocks_by_fate, [0, 0, SEB, 0]);
        assert_eq!(run.issued_hist, [D, 0, 0, 0]);
        assert!((run.short_permille() - 1000.0).abs() < f64::EPSILON);
        // Nothing is ever visible, so every pair is short and every draw
        // is taken on its first candidate.
        assert_eq!(run.max_attempts, 1);
        assert!(run.blocks_at_cap > 0);
    }

    /// Bites against: restating any `(m, n)` line here, with any number in
    /// it, and against a figure that reads a cell.
    /// Does NOT cover: the figures' values; ESR-11's tests do.
    #[test]
    fn the_window_figures_are_esr11_s_lines_and_read_no_run() {
        let lines = window_lines();
        assert!(lines.starts_with("(m, n) = ("), "{lines}");
        assert!(lines.contains("false slash over the bond's life"));
        assert!(lines.contains(&format!("<= {:.4}", clearing_read_failure())));
        assert!(!lines.contains("bar ("));
        assert!(lines.lines().count() >= 10, "the retry table is included");
    }

    /// Bites against: a cell missing from the set, or the bar read from a
    /// cell other than `(maturity, 10 %, M = 30, p_reorg = 0, honest)`.
    #[test]
    fn the_evidence_set_is_thirty_cells_and_the_bar_reads_its_own() {
        let specs = evidence_specs(D);
        assert_eq!(specs.len(), 30);
        let count = |g| specs.iter().filter(|s| s.group == g).count();
        assert_eq!(
            (
                count(Group::Esr11Timing),
                count(Group::Grid),
                count(Group::Lazy)
            ),
            (3, 18, 9)
        );
        let mut seen = Vec::new();
        for spec in &specs {
            assert!(!seen.contains(spec), "a cell is listed twice: {spec:?}");
            seen.push(*spec);
        }

        let maturity = EVIDENCE_PAIRS[EVIDENCE_PAIRS.len() - 1];
        // The verdict reads a cell's parameters and its largest short
        // share, so one small cell is relabelled rather than five run.
        let template = cell(CellSpec {
            group: Group::Grid,
            pairs: 16,
            dropout_permille: 0,
            timing: bar_timing(),
        });
        let with_max = |pairs, dropout_permille, timing, max| Cell {
            spec: CellSpec {
                group: Group::Grid,
                pairs,
                dropout_permille,
                timing,
            },
            short_permille: [0.0, 0.0, max],
            ..template.clone()
        };
        let over = SHORT_BAR_PERMILLE + 1.0;
        let under = SHORT_BAR_PERMILLE;
        let bar = BAR_DROPOUT_PERMILLE;
        assert_eq!(bar_holds(&[], bar_timing()), None);
        // Other cells over the bar do not fail it.
        let others = [
            with_max(D, bar, bar_timing(), over),
            with_max(maturity, 300, bar_timing(), over),
            with_max(maturity, bar, Timing::bundle(0, Lag::Honest, 0), over),
            with_max(maturity, bar, Timing::esr11(), over),
        ];
        assert_eq!(bar_holds(&others, bar_timing()), None);
        // The same cells grade ESR-11's timing: its maturity cell is over.
        assert_eq!(bar_holds(&others, Timing::esr11()), Some(false));
        let mut cells = others.to_vec();
        cells.push(with_max(maturity, bar, bar_timing(), under));
        assert_eq!(bar_holds(&cells, bar_timing()), Some(true));
        cells.pop();
        cells.push(with_max(maturity, bar, bar_timing(), over));
        assert_eq!(bar_holds(&cells, bar_timing()), Some(false));
    }

    /// Bites against: a row dropped from the table, a row printed without
    /// its own latency and reorg depth, and a header that states a timing
    /// some row does not have.
    /// Does NOT cover: any figure in it.
    #[test]
    fn the_table_prints_each_arm_with_its_own_timing() {
        let unusual = Timing {
            latency: (2, 5),
            reorg_depth: 7,
            ..Timing::bundle(HONEST_MARGIN_BLOCKS, Lag::Honest, 100)
        };
        let specs = [
            CellSpec {
                group: Group::Esr11Timing,
                pairs: D,
                dropout_permille: 100,
                timing: Timing::esr11(),
            },
            CellSpec {
                group: Group::Lazy,
                pairs: D,
                dropout_permille: 100,
                timing: Timing::bundle(HONEST_MARGIN_BLOCKS, Lag::Lazy, 100),
            },
            CellSpec {
                group: Group::Grid,
                pairs: D,
                dropout_permille: 100,
                timing: unusual,
            },
        ];
        let report = Report {
            cells: specs.into_iter().map(cell).collect(),
        };
        let mut out = String::new();
        render_summary(&mut out, &report).expect("String sink is infallible");
        for needle in [
            "ESR-13",
            "ESR-11 timing",
            "bundle, lazy",
            "(m, n) = (",
            "): not run",
        ] {
            assert!(out.contains(needle), "missing {needle:?} in:\n{out}");
        }
        let row_of = |c: &Cell| {
            let mut row = String::new();
            render_cell(&mut row, c).expect("String sink is infallible");
            row
        };
        // Columns after the dropout: M, latency, R, p_reorg.
        let rows: Vec<String> = report.cells.iter().map(row_of).collect();
        assert!(rows[0].contains("10%   0  0..=0  3  0.00 |"), "{}", rows[0]);
        assert!(rows[1].contains("10%  30  1..=3  3  0.10 |"), "{}", rows[1]);
        assert!(rows[2].contains("10%  30  2..=5  7  0.10 |"), "{}", rows[2]);
        for row in &rows {
            assert_eq!(out.matches(row.as_str()).count(), 1, "{row}");
        }
        // The cap column names its unit, in the label and in the legend.
        let labels = out.lines().nth(1).expect("the column labels");
        assert!(labels.contains(" cap sum |"), "{labels}");
        assert!(!labels.contains("capped"), "{labels}");
        assert!(out.contains(&format!(
            "summed over the cell's {SEEDS} seeds: divide by {SEEDS} for blocks per epoch"
        )));
        // The cell's figure is the sum of its runs', and that is what the
        // row prints.
        let summed: u64 = report.cells[1].runs.iter().map(|r| r.blocks_at_cap).sum();
        assert_eq!(report.cells[1].blocks_at_cap, summed);
        // The model's limits are on the output, not only in the document.
        for needle in [
            "common random numbers",
            "every bundle in a run of blocks together",
            "the section budget is not modelled",
        ] {
            assert!(out.contains(needle), "missing {needle:?}");
        }
        // The first line says only what holds for every row.
        let first = out.lines().next().expect("a header");
        assert!(
            !first.contains("latency=") && !first.contains("R="),
            "{first}"
        );
        assert!(!first.contains("1..=3"), "{first}");
    }

    /// Bites against: sections found by `dedup` on the cells' order (the
    /// interleaved report below would print each pair count's section
    /// twice), and a pair count dropped.
    /// Does NOT cover: any figure in a row.
    #[test]
    fn each_pair_count_is_one_section_whatever_order_the_cells_are_in() {
        let spec = |pairs, dropout_permille| CellSpec {
            group: Group::Grid,
            pairs,
            dropout_permille,
            timing: bar_timing(),
        };
        // 64, 16, 64, 16: no two neighbours share a pair count.
        let report = Report {
            cells: [spec(64, 0), spec(16, 0), spec(64, 300), spec(16, 300)]
                .into_iter()
                .map(cell)
                .collect(),
        };
        let mut out = String::new();
        render_summary(&mut out, &report).expect("String sink is infallible");
        // The table's rows: after the two header lines, up to the legend.
        let pairs_column: Vec<u32> = out
            .lines()
            .skip(2)
            .take_while(|line| !line.starts_with("columns:"))
            .map(|line| {
                line.split_whitespace()
                    .next()
                    .and_then(|d| d.parse().ok())
                    .unwrap_or_else(|| panic!("a row starts with its pair count: {line}"))
            })
            .collect();
        // One section each, ascending.
        assert_eq!(pairs_column, [16, 16, 64, 64], "{out}");
        let rows: Vec<&str> = out.lines().skip(2).take(4).collect();
        for row in &rows {
            assert_eq!(out.matches(row).count(), 1, "printed once: {row}");
        }
        // Within a section the cells keep the order they were given in.
        assert!(
            rows[0].contains("  0%") && rows[1].contains(" 30%"),
            "{out}"
        );
        assert!(
            rows[2].contains("  0%") && rows[3].contains(" 30%"),
            "{out}"
        );
    }

    /// Bites against: an epoch of no pairs, which is not an epoch, being
    /// run.
    #[test]
    #[should_panic(expected = "at least one pair")]
    fn zero_pairs_is_refused() {
        let _ = run_epoch(0, 0, Timing::esr11(), 1);
    }

    /// Bites against: the short share not rising with dropout at ESR-11's
    /// timing, the monotonicity ESR-11's loop was held to.
    #[test]
    fn more_dropout_leaves_more_pairs_short() {
        let short = |dropout_permille| {
            cell(CellSpec {
                group: Group::Esr11Timing,
                pairs: D,
                dropout_permille,
                timing: Timing::esr11(),
            })
            .short_permille[0]
        };
        let (none, some, many) = (short(0), short(100), short(300));
        assert!(none < some && some < many, "{none} {some} {many}");
    }

    /// ESR-11's experiment at full size on this loop: the six
    /// `(D, dropout)` cells at ESR-11's timing, eight seeds each, every
    /// draw a production `select_draw`. The nightly lane runs it.
    #[test]
    #[ignore = "6 cells x 8 seeds at ESR-11's timing, ~1.3M draws per maturity cell, each a production select_draw; run with --release --ignored; nightly economics-sim-ignored"]
    fn the_esr11_timing_set_runs_and_the_table_renders() {
        let report = Report {
            cells: esr11_timing_specs().into_iter().map(cell).collect(),
        };
        assert_eq!(report.cells.len(), 6);
        let mut out = String::new();
        render_summary(&mut out, &report).expect("String sink is infallible");
        assert_eq!(out.matches("ESR-11 timing): ").count(), 1, "{out}");
        assert!(
            !out.contains("not run"),
            "the bar is graded at ESR-11's timing: {out}"
        );
        assert!(out.contains("(m, n) = ("));
    }

    /// The two numbers the settled arm states instead of importing are the
    /// producer's own: the read ceiling (behind its `fetch` feature) and the
    /// filing margin the bar's honest lag is graded at.
    #[test]
    fn the_settled_arm_s_constants_are_the_producer_s() {
        assert_eq!(
            READ_CEILING_BLOCKS,
            shekyl_bundle_producer::read::READ_CEILING_BLOCKS.to_raw()
        );
        assert_eq!(HONEST_MARGIN_BLOCKS, FILING_MARGIN.to_raw());
        assert!(READ_CEILING_BLOCKS < shekyl_bundle_producer::READ_SPACING.to_raw());
    }

    /// The settled lag against plans drawn by hand from the same stream:
    /// the first height or the last, plus the read time, capped at the
    /// last tip that still files.
    #[test]
    fn a_block_files_when_its_last_draw_settles() {
        let h = 7_000;
        let plans = |seed: u64| {
            let mut rng = RandStream::seeded(seed);
            (0..5)
                .map(|_| {
                    ReadPlan::draw(&mut rng, BlockHeight::from_raw(h), BlockCount::from_raw(W2))
                        .heights()
                        .iter()
                        .map(|at| at.to_raw() - h)
                        .collect::<Vec<_>>()
                })
                .collect::<Vec<_>>()
        };
        let by_hand = plans(3);
        assert!(by_hand.iter().all(|p| p.len() == 3));
        let first = by_hand.iter().map(|p| p[0]).max().unwrap();
        let last = by_hand.iter().map(|p| p[2]).max().unwrap();
        assert!(first <= W2 - 30 - 2 * 30 && last <= W2 - 30);
        for (reads, read_blocks, want) in [
            (Reads::First, 0, first),
            (
                Reads::First,
                READ_CEILING_BLOCKS,
                first + READ_CEILING_BLOCKS,
            ),
            (Reads::Every, 0, last),
            (
                Reads::Every,
                READ_CEILING_BLOCKS,
                last + READ_CEILING_BLOCKS,
            ),
        ] {
            let mut rng = RandStream::seeded(3);
            assert_eq!(settled_lag(&mut rng, h, 5, reads, read_blocks), want);
        }
        // No draws: nothing to wait for. A read that would outlast the
        // window files at the last tip that can still include it.
        assert_eq!(
            settled_lag(&mut RandStream::seeded(3), h, 0, Reads::Every, 0),
            0
        );
        assert_eq!(
            settled_lag(&mut RandStream::seeded(3), h, 5, Reads::First, W2),
            W2 - 1
        );
    }

    /// §5.55 check 6: one block with two draws, from its read plans to the
    /// pairs' pay, replayed by hand beside the run.
    #[test]
    fn one_block_with_two_draws_from_plan_to_payment() {
        // About 1.4 draws a block, so the count rule draws one or two.
        const PAIRS: u32 = 4_000;
        let seed = 5;
        let timing = Timing::settled(Reads::First, 0);
        let (run, kept) = traced(PAIRS, 0, timing, seed);
        let pick = kept
            .iter()
            .position(|b| b.draws.len() == 2)
            .expect("some block draws exactly two");
        // Replay the plan stream: every block before it drew its own.
        let mut rng = RandStream::seeded(seed ^ PLAN_STREAM);
        let h = pick as u64;
        for (i, block) in kept[..pick].iter().enumerate() {
            for _ in 0..block.draws.len() {
                let _ = ReadPlan::draw(
                    &mut rng,
                    BlockHeight::from_raw(i as u64),
                    BlockCount::from_raw(W2),
                );
            }
        }
        let first_reads: Vec<u64> = (0..2)
            .map(|_| {
                ReadPlan::draw(&mut rng, BlockHeight::from_raw(h), BlockCount::from_raw(W2))
                    .heights()[0]
                    .to_raw()
            })
            .collect();
        let lag = first_reads.iter().max().unwrap() - h;
        let Fate::Admitted { at } = kept[pick].fate else {
            panic!("no dropout, no loss: the bundle is admitted");
        };
        // Included 1..=3 blocks after its filing, never before its last
        // draw settled.
        assert!((1..=3).contains(&(at - h - lag)), "lag {lag} at {at}");
        // Visible from the block after its inclusion, both draws at once.
        let pairs = &kept[pick].draws;
        let before = &kept[at as usize].visible;
        let after = &kept[at as usize + 1].visible;
        for &pair in pairs {
            let twice = u16::from(pairs[0] == pairs[1]);
            assert!(after[pair as usize] >= before[pair as usize] + 1 + twice);
        }
        // Pay: each pair's final count is its admitted draws; three or
        // more is a served row, fewer is no pay.
        let mut count = vec![0usize; PAIRS as usize];
        for block in kept
            .iter()
            .filter(|b| matches!(b.fate, Fate::Admitted { .. }))
        {
            for &pair in &block.draws {
                count[pair as usize] += 1;
            }
        }
        let mut hist = [0u32; 4];
        for &n in &count {
            hist[n.min(3)] += 1;
        }
        assert_eq!(hist, run.issued_hist);
        // The block §5.55 works by hand: the first block, first reads
        // planned 129 and 112 blocks up, filed at 129, included at 132,
        // both pairs on three draws by the epoch's end.
        assert_eq!(
            (h, first_reads.as_slice(), lag, at),
            (0, &[129, 112][..], 129, 132)
        );
        assert_eq!(pairs.as_slice(), [3_108, 3_314]);
        assert_eq!(
            pairs.iter().map(|&p| count[p as usize]).collect::<Vec<_>>(),
            [3, 3]
        );
        assert_eq!(hist, [0, 9, 12, 3_979]);
        for &pair in pairs {
            let n = count[pair as usize];
            let paid = shekyl_types::archival::SettlementRow::settle(if n >= 3 { 3 } else { 0 }, n)
                .unwrap()
                .outcome()
                == shekyl_types::archival::SettlementOutcome::Served;
            assert_eq!(paid, n >= 3);
        }
    }

    /// §5.55 checks 3 and 4 on the settled arm: draws conserved, the
    /// buckets add to the population, every wait inside the window, and
    /// each corner's filing where its reads put it.
    #[test]
    fn the_settled_arm_conserves_draws_and_keeps_every_wait_in_the_window() {
        for (reads, read_blocks) in [
            (Reads::First, 0),
            (Reads::First, READ_CEILING_BLOCKS),
            (Reads::Every, 0),
            (Reads::Every, READ_CEILING_BLOCKS),
        ] {
            let (run, waits) = run_epochs_traced(
                1,
                D,
                0,
                Timing::settled(reads, read_blocks),
                9,
                None,
                &mut |_| {},
            );
            let [_, never, late, lost] = run.drawn_by_fate;
            assert_eq!(run.issued, run.drawn - never - late - lost);
            assert_eq!(run.issued_hist.iter().sum::<u32>(), D);
            assert_eq!(waits.admitted, SEB);
            assert!(waits.min >= 1 && waits.max <= W2);
            assert_eq!(waits.filed_at_last_chance, 0);
            let first_max = W2 - 30 - 2 * 30;
            match reads {
                Reads::First => {
                    assert!(waits.max <= first_max + read_blocks + 3);
                    assert_eq!(waits.filed_at_deadline + waits.filed_past_deadline, 0);
                }
                Reads::Every => assert!(waits.max > first_max + read_blocks + 3),
            }
            assert_eq!(
                waits.short_without_draw + waits.short_by_last_draw_tenth.iter().sum::<u32>(),
                run.short_pairs()
            );
        }
    }
}
