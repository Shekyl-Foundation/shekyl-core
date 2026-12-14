// Copyright (c) 2026, The Shekyl Foundation
// SPDX-License-Identifier: BSD-3-Clause

//! The count phase (`SO-D12` increment 3).
//!
//! The last phase of the archival transition. Every connecting height
//! records one [`BlockDraws`]: how many draws this block's producer makes,
//! the fraction carried to the next block, and the visible shortfall the
//! count was computed from. `issued_short` stays zero. It is the reduction
//! this block's own admissions take, and admission (increment 4) writes it
//! in this block's batch; the next block reads `shortfall − issued_short`.
//! `revealed` stays false until a later block admits this height's seed.
//!
//! When the response window reaches the previous epoch, that epoch's
//! drawable set is filed into the memo as well. Admission reads the memo
//! and does not rebuild, so a cold memo at the start of an epoch still
//! has to hold every epoch a bundle in the window can name.
//!
//! The row is written at every height, including a schedule with no
//! response window, which draws nothing. A failure here is [`Corrupt`]:
//! the writer halts, and the block is not refused.

use shekyl_archival_retention::{
    draw_count, draw_horizon, DrawableEpoch, DrawableSizes, PastBondable, SettlementSchedule,
};
use shekyl_types::archival::{BlockDraws, SupportCarryAfter, SupportRow, COUNTED_DRAWS};
use shekyl_types::{BlockCount, BlockHash, BlockHeight, SettlementEpoch};

use crate::census::CenRow;
use crate::coverage::RuleCoverage;
use crate::epoch_floor::{BlockDrawsFloor, EpochFloor, ReleaseJournalFloor};
use crate::fault::{Corrupt, DrawCountFault, DrawableEpochFault, ViewRead};
use crate::rules::Rule;
use crate::view::{AtHeight, ChainView};

use super::drawable;
use super::memo::DrawableMemo;
use super::{support_step, SupportStepFault, WindowClosed};

/// CEN-L17: the count. One row per connected height, derived here and
/// written by the store. A windowless schedule records a zero row; every
/// other failure is a [`Corrupt`] that halts the writer.
pub(crate) struct L17;

impl Rule for L17 {
    const ROW: CenRow = CenRow::L17;
}

/// The opening block's hash and the memo keyed by it.
///
/// One value: the transition takes the pair the count reads together,
/// rather than two arguments beside the five the transition already holds.
pub(crate) struct CountMemo<'a> {
    /// The connecting block's hash. At an epoch's open the memo stores
    /// the post-state set under it.
    pub open_hash: BlockHash,
    /// The connect loop's memo. [`None`] rebuilds on every miss.
    pub memo: Option<&'a mut DrawableMemo>,
}

/// The row stores the count in a `u32`. A count that does not fit is the
/// width fault, not a wrapped value. Production's cap keeps a count far
/// below this; the fault is what a target past it becomes.
fn narrow_count(count: u64) -> Result<u32, DrawCountFault> {
    u32::try_from(count).map_err(|_| DrawCountFault::CountPastWidth { count })
}

/// `COUNTED_DRAWS · |D|`, the visible shortfall an epoch opens at.
fn opening_shortfall(set_size: u64) -> Result<u64, DrawCountFault> {
    u64::try_from(COUNTED_DRAWS)
        .ok()
        .and_then(|counted| counted.checked_mul(set_size))
        .ok_or(DrawCountFault::ShortfallOverflow)
}

fn fault<VF>(height: BlockHeight, why: DrawCountFault) -> ViewRead<VF> {
    ViewRead::Corrupt(Corrupt::DrawCount { height, why })
}

impl super::Transition {
    /// The count of the block this transition is connecting.
    ///
    /// `opened` is the post-state drawable set when the block is
    /// `h_open(E)`, and [`None`] at every other height. At the open the
    /// count reads that set and does not consult the memo.
    ///
    /// # Errors
    ///
    /// [`ViewRead::View`] for the view's own fault. [`ViewRead::Corrupt`] when
    /// the prior row is missing, an admission issued more than the shortfall,
    /// the count does not fit `u32`, the horizon arithmetic has no target, or
    /// the drawable set cannot be read — the same class a settlement compare
    /// already raises for a drifted or missing set.
    pub(super) fn block_draws<'id, V: ChainView<'id>>(
        &self,
        view: &V,
        opened: Option<&DrawableEpoch>,
        count_memo: &mut CountMemo<'_>,
        coverage: &mut RuleCoverage,
    ) -> Result<(BlockDraws, SupportRow), ViewRead<V::Fault>> {
        let connecting = self.connecting;
        let schedule = self.schedule;
        let epoch = self.epoch;
        // The same fact `bundle_section::inside_window` reads. A schedule
        // with no window has nothing a bundle can land inside, so no count
        // is computed and the row chain is not consulted: there is no prior
        // read and `draw_horizon` is not called. A stand-in window is not a
        // window. The row is still written, a zero, so a connected height
        // has a row for the boundary to retire. The support schedule spreads
        // its seats over `SEB − W₂`, so with no window it seats nobody, and
        // that empty row is written too (SI-40).
        let Some(window) = schedule.challenge_response_blocks() else {
            coverage.insert(L17::ROW);
            return Ok((BlockDraws::ZERO, SupportRow::EMPTY));
        };

        let open = BlockHeight::from_raw(schedule.open_height(epoch.to_raw()));
        let at_open = connecting == open;
        let floor = BlockDrawsFloor::in_force(connecting, schedule);
        // `|D|` and the block's support seats read one snapshot: the epoch's
        // members are filed with `D` (`SO-D12` S1).
        //
        // The row is one step of the carry (`support_step`, the switch's
        // C5): a seat whose block's bundle was not admitted by its window's
        // close is owed, and re-seated at a later block of the same epoch.
        // The carry before this block is the one the row at `h − 1` left;
        // at an open it is empty, because no carry crosses an epoch
        // (`SO-D12r`).
        let before = if at_open {
            SupportCarryAfter::EMPTY
        } else {
            let prior = connecting
                .checked_sub_count(BlockCount::ONE)
                .expect("height 0 opens its epoch");
            view.support_row(prior, floor)
                .map_err(ViewRead::View)?
                .ok_or_else(|| fault(connecting, DrawCountFault::MissingSeats { at: prior }))?
                .carry_after
        };
        // The block whose window closes here, `h − W₂ − 1`: its seats, and
        // whether its bundle was admitted by the close. Read only when it
        // is in this epoch; one in the epoch before belongs to that
        // epoch's carry, where it lapsed.
        let closed = match connecting
            .checked_sub_count(BlockCount::from_raw(window.get().saturating_add(1)))
            .filter(|at| *at >= open)
        {
            None => None,
            Some(at) => {
                let row = view
                    .support_row(at, floor)
                    .map_err(ViewRead::View)?
                    .ok_or_else(|| fault(connecting, DrawCountFault::MissingSeats { at }))?;
                let filed = require_row(view, at, floor, connecting)?.revealed;
                Some((row.seats, filed))
            }
        };
        let (set_size, stepped) = self.resolve(view, at_open, opened, count_memo, |drawable| {
            let closed = closed.as_ref().map(|(seats, filed)| WindowClosed {
                seats,
                filed: *filed,
            });
            (
                drawable.len(),
                support_step(drawable, connecting, schedule, &before, closed),
            )
        })?;
        let support_row = stepped.map_err(|why| match why {
            SupportStepFault::PastCap { count, .. } => {
                fault(connecting, DrawCountFault::SupportCountPastCap { count })
            }
            SupportStepFault::Corrupt(corrupt) => ViewRead::Corrupt(corrupt),
        })?;
        let (visible, carry_in) = if at_open {
            // The block before a later open wrote a row. Its numbers belong
            // to the epoch that closed; this epoch counts `D` afresh. The
            // read is the hole: every height whose count is computed wrote
            // one. Height 0 is the first open and has no predecessor.
            if let Some(prior) = connecting.checked_sub_count(BlockCount::ONE) {
                require_row(view, prior, floor, connecting)?;
            }
            let visible = opening_shortfall(set_size).map_err(|why| fault(connecting, why))?;
            (visible, 0)
        } else {
            // Height 0 opens epoch 0, so a block inside an epoch has a
            // predecessor. The prior row's shortfall, less what its
            // admissions issued, is this block's visible shortfall.
            let prior_height = connecting
                .checked_sub_count(BlockCount::ONE)
                .expect("height 0 opens its epoch");
            let prior = require_row(view, prior_height, floor, connecting)?;
            let issued = u64::from(prior.issued_short);
            if issued > prior.shortfall {
                return Err(fault(
                    connecting,
                    DrawCountFault::IssuedExceedsShortfall {
                        issued: prior.issued_short,
                        shortfall: prior.shortfall,
                    },
                ));
            }
            (prior.shortfall - issued, prior.carry)
        };

        let in_flight = in_flight(
            view,
            connecting,
            open,
            BlockCount::from_raw(window.get()),
            floor,
        )?;
        let unsettled = visible.saturating_sub(in_flight);
        let relative = connecting
            .checked_sub(open)
            .expect("a block is at or after its epoch's open");
        let horizon = draw_horizon(
            relative.to_raw(),
            schedule.blocks().get(),
            window.get(),
            shekyl_archival_retention::archival_params(),
        );
        let Some((count, draw_carry)) = draw_count(
            set_size,
            unsettled,
            horizon,
            schedule.blocks().get(),
            carry_in,
            shekyl_archival_retention::archival_params(),
        ) else {
            return Err(fault(connecting, DrawCountFault::NoTarget));
        };
        let count = narrow_count(count).map_err(|why| fault(connecting, why))?;
        coverage.insert(L17::ROW);
        Ok((
            BlockDraws {
                count,
                carry: draw_carry,
                shortfall: visible,
                ..BlockDraws::ZERO
            },
            support_row,
        ))
    }

    /// `read` over this block's epoch snapshot: `|D|` for the count and the
    /// support members for the seats.
    ///
    /// At `h_open` that is the post-state set the transition just built, and
    /// the memo learns it under the opening hash. Later heights read the memo
    /// and, on a miss, rebuild from the view and keep the rebuild only when
    /// it matches the recorded digest.
    fn resolve<'id, V: ChainView<'id>, R>(
        &self,
        view: &V,
        at_open: bool,
        opened: Option<&DrawableEpoch>,
        count_memo: &mut CountMemo<'_>,
        read: impl FnOnce(&DrawableEpoch) -> R,
    ) -> Result<R, ViewRead<V::Fault>> {
        let connecting = self.connecting;
        let schedule = self.schedule;
        let epoch = self.epoch;
        let open_hash = count_memo.open_hash;
        if at_open {
            let drawable =
                opened.ok_or_else(|| fault(connecting, DrawCountFault::OpenUnrecorded))?;
            if let Some(memo) = count_memo.memo.as_mut() {
                memo.evict(connecting, schedule);
                memo.insert(epoch, open_hash, drawable.clone());
            }
            return Ok(read(drawable));
        }

        let Some(memo) = count_memo.memo.as_mut() else {
            // A height with no opening block is OpenUnrecorded. The rebuild's
            // Unopened must not replace it when the memo is cold.
            self.opening_hash(view, epoch)?;
            return Ok(read(&self.rebuilt_epoch(view, epoch)?));
        };
        memo.evict(connecting, schedule);
        self.remember_epoch(view, epoch, memo, read)
    }

    /// The hash of the block that opened `epoch`. Above the tip the epoch
    /// was not opened, which is [`DrawCountFault::OpenUnrecorded`] rather
    /// than a digest the rebuild can fail as unopened.
    fn opening_hash<'id, V: ChainView<'id>>(
        &self,
        view: &V,
        epoch: SettlementEpoch,
    ) -> Result<BlockHash, ViewRead<V::Fault>> {
        let h_open = BlockHeight::from_raw(self.schedule.open_height(epoch.to_raw()));
        match view.header_at(h_open).map_err(ViewRead::View)? {
            AtHeight::Recorded(header) => Ok(header.hash),
            AtHeight::AboveTip => Err(fault(self.connecting, DrawCountFault::OpenUnrecorded)),
        }
    }

    /// `read` over the snapshot of `epoch` under its opening hash. A memo
    /// hit is read as held. A miss rebuilds, keeps the rebuild only when it
    /// matches the recorded digest, and reads the rebuild. The caller
    /// evicts; this function does not.
    pub(super) fn remember_epoch<'id, V: ChainView<'id>, R>(
        &self,
        view: &V,
        epoch: SettlementEpoch,
        memo: &mut DrawableMemo,
        read: impl FnOnce(&DrawableEpoch) -> R,
    ) -> Result<R, ViewRead<V::Fault>> {
        let recorded = self.opening_hash(view, epoch)?;
        if let Some(cached) = memo.get(epoch, &recorded) {
            return Ok(read(cached));
        }
        let rebuilt = self.rebuilt_epoch(view, epoch)?;
        let answer = read(&rebuilt);
        memo.insert(epoch, recorded, rebuilt);
        Ok(answer)
    }

    /// The drawable set of `epoch` on `view`, kept only when the walk
    /// matches the digest the open recorded.
    fn rebuilt_epoch<'id, V: ChainView<'id>>(
        &self,
        view: &V,
        epoch: SettlementEpoch,
    ) -> Result<DrawableEpoch, ViewRead<V::Fault>> {
        let schedule = self.schedule;
        let h_open = BlockHeight::from_raw(schedule.open_height(epoch.to_raw()));
        let journal =
            ReleaseJournalFloor::of(EpochFloor::under(self.connecting, schedule), schedule);
        let rebuilt = super::drawable_epoch_walked_back(
            view,
            epoch,
            schedule,
            self.reorg_cap,
            journal,
            self.slash_floor,
        )?;
        let written = view
            .drawable_digest(epoch, EpochFloor::under(self.connecting, schedule))
            .map_err(ViewRead::View)?;
        drawable::compare_recorded_digest(epoch, h_open, written, rebuilt.as_ref())
            .map_err(ViewRead::Corrupt)?;
        rebuilt.ok_or_else(|| {
            ViewRead::Corrupt(Corrupt::DrawableEpoch {
                epoch,
                why: DrawableEpochFault::Unopened { h_open },
            })
        })
    }
}

/// File into `memo` the drawable set of every epoch a bundle admitted at
/// `h_incl` can name: the epochs of `[h_incl − W₂, h_incl)`, at most two.
///
/// The count fills the memo as it connects each block, so a warm memo
/// already holds these, and a hit costs one header read. A cold one —
/// the connector after a restart, before any block has connected — is
/// filled the way the count fills it: rebuilt from the view, and kept
/// only when it matches the digest the open recorded. The bundle queue
/// calls this before it judges against the tip, because the store's
/// bundle view does not rebuild a miss (SI-35).
///
/// A schedule with no response window has no epoch to file.
///
/// # Errors
///
/// [`ViewRead::View`] for the view's own fault; [`ViewRead::Corrupt`]
/// when the set cannot be rebuilt or drifted from its digest, as the
/// count raises it.
pub fn remember_window_epochs<'id, V: ChainView<'id>>(
    view: &V,
    h_incl: BlockHeight,
    rule_set: &crate::rule_set::RuleSet,
    memo: &mut DrawableMemo,
) -> Result<(), ViewRead<V::Fault>> {
    let schedule = rule_set.settlement_schedule();
    let Some(window) = schedule.challenge_response_blocks() else {
        return Ok(());
    };
    let Some(last) = h_incl.checked_sub_count(BlockCount::ONE) else {
        return Ok(());
    };
    let first = h_incl.saturating_sub_count(BlockCount::from_raw(window.get()));
    let transition = super::Transition::new(h_incl, schedule, rule_set.reorg_cap());
    let mut epochs = [schedule.epoch_at(first), schedule.epoch_at(last)].to_vec();
    epochs.dedup();
    for epoch in epochs {
        transition.remember_epoch(view, epoch, memo, |_| ())?;
    }
    Ok(())
}

/// Including blocks `first..=last`: the blocks whose sections a byte cap
/// has to cover (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5).
///
/// `last` is the highest block. An inverted pair is not a value of this
/// type. Empty sizes are a real answer — a span that names no block — and
/// a cap taken from them closes every honest peer, so a caller that
/// swapped the ends must not be able to ask for them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct IncludingBlocks {
    first: BlockHeight,
    last: BlockHeight,
}

impl IncludingBlocks {
    /// The blocks from `first` through `last`.
    ///
    /// `None` when `first` is above `last`.
    #[must_use]
    pub fn new(first: BlockHeight, last: BlockHeight) -> Option<Self> {
        (first <= last).then_some(Self { first, last })
    }

    /// One including block.
    #[must_use]
    pub fn one(height: BlockHeight) -> Self {
        Self {
            first: height,
            last: height,
        }
    }

    /// The lowest block.
    #[must_use]
    pub const fn first(self) -> BlockHeight {
        self.first
    }

    /// The highest block.
    #[must_use]
    pub const fn last(self) -> BlockHeight {
        self.last
    }
}

/// The epochs of `[first − W₂, last)`: every epoch a section of `blocks`
/// can name (`SO-D12u`).
///
/// `None` when the schedule admits no reference, and when the highest
/// block is genesis, which names no block below it. Both are the sizes of
/// no section. One range, so a span and a branch cannot drift apart on
/// where the window starts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct SectionEpochs {
    first: SettlementEpoch,
    last: SettlementEpoch,
}

impl SectionEpochs {
    /// `first` through `last`, inclusive.
    pub(super) fn each(self) -> impl Iterator<Item = SettlementEpoch> {
        (self.first.to_raw()..=self.last.to_raw()).map(SettlementEpoch::from_raw)
    }

    /// Whether every epoch of `needed` is an epoch of `self`.
    fn covers(self, needed: Self) -> bool {
        self.first <= needed.first && needed.last <= self.last
    }
}

/// [`SectionEpochs`] of `blocks` under `schedule`.
pub(super) fn section_epochs(
    blocks: IncludingBlocks,
    schedule: SettlementSchedule,
) -> Option<SectionEpochs> {
    let window = schedule.challenge_response_blocks()?;
    let newest = blocks.last().checked_sub_count(BlockCount::ONE)?;
    let oldest = blocks
        .first()
        .saturating_sub_count(BlockCount::from_raw(window.get()));
    Some(SectionEpochs {
        first: schedule.epoch_at(oldest),
        last: schedule.epoch_at(newest),
    })
}

/// The including blocks whose sections [`tip_section_sizes`] reads: from
/// `tip + 1 − L` through `tip + 1`, where `L` is the reorg cap.
fn tip_blocks(tip: BlockHeight, reorg_cap: BlockCount) -> IncludingBlocks {
    let above = tip.saturating_add(BlockCount::ONE);
    let oldest = above.saturating_sub_count(reorg_cap);
    IncludingBlocks::new(oldest, above)
        .expect("winding the block above the tip back by the reorg cap stays at or below it")
}

/// The transition a size read rebuilds through: the block that would
/// connect next on `view`, which is the horizon the snapshot retains.
///
/// A span's last block can be a later opening. Building the transition
/// there sets the Release-journal floor at that opening, and a cold
/// rebuild then refuses an epoch the tip still holds (`SO-D12u`). The
/// floors are the snapshot's, the same ones [`remember_window_epochs`]
/// uses for a block at the tip. An empty chain has no next block; height
/// zero names no retired row.
pub(super) fn snapshot_transition<'id, V: ChainView<'id>>(
    view: &V,
    rule_set: &crate::rule_set::RuleSet,
) -> Result<super::Transition, ViewRead<V::Fault>> {
    let next = view
        .tip()
        .map_err(ViewRead::View)?
        .map_or(BlockHeight::ZERO, |tip| {
            tip.height.saturating_add(BlockCount::ONE)
        });
    Ok(super::Transition::new(
        next,
        rule_set.settlement_schedule(),
        rule_set.reorg_cap(),
    ))
}

/// The drawable sizes every section an including block of `blocks` can
/// name: the largest `D` and support roster over [`section_epochs`]
/// (`SO-D12u`, `ARCHIVAL_SETTLEMENT_WRITER.md` §18.5). A section byte
/// bound taken at these sizes holds every legal section of those blocks.
///
/// Each epoch is filed into `memo` the way [`remember_window_epochs`] files
/// it, so a caller that keeps one memo across calls pays a header read per
/// epoch, and a cold memo rebuilds once and is checked against the recorded
/// digest. The memo is first evicted at the span's first block: no section
/// of the span names an epoch that eviction drops, since a section names
/// back `W₂` and an epoch is kept through `W₂` past its close. A caller that
/// keeps one memo for its life holds the epochs its last span named, not
/// every epoch it ever read. A later, lower span misses on the epochs an
/// earlier one dropped and rebuilds them. The rebuild reads at the snapshot's next block
/// ([`snapshot_transition`]), not at the span's end. Every epoch named must
/// be opened on `view` and inside that horizon: a caller asks only for
/// blocks whose windows the chain `view` holds (the chain-sync clip
/// guarantees it for a body span).
///
/// A schedule with no response window admits no reference, and a span whose
/// highest block is genesis names no block below it. Both are the sizes of
/// no section: zero pairs and zero members, which is a real answer.
///
/// # Errors
///
/// As [`remember_window_epochs`]: [`ViewRead::View`] for the view's own
/// fault, [`ViewRead::Corrupt`] when a set cannot be rebuilt or drifted from
/// its digest. A miss is an error and never zero sizes: a cap from zero
/// sizes would close every peer that relays a legal section. An epoch the
/// span names and the snapshot's horizon has dropped is that miss.
pub fn span_section_sizes<'id, V: ChainView<'id>>(
    view: &V,
    blocks: IncludingBlocks,
    rule_set: &crate::rule_set::RuleSet,
    memo: &mut DrawableMemo,
) -> Result<DrawableSizes, ViewRead<V::Fault>> {
    let schedule = rule_set.settlement_schedule();
    memo.evict(blocks.first(), schedule);
    let Some(epochs) = section_epochs(blocks, schedule) else {
        return Ok(DrawableSizes::ZERO);
    };
    let transition = snapshot_transition(view, rule_set)?;
    let mut sizes = DrawableSizes::ZERO;
    for epoch in epochs.each() {
        sizes = sizes.covering(recorded_sizes(&transition, view, epoch, memo)?);
    }
    Ok(sizes)
}

/// `D` and the support roster's length of a recorded epoch's drawable set,
/// rebuilt through `memo`. A count past what bonds can lock is the store's:
/// its records contradict consensus ([`DrawableEpochFault::PastBondable`]).
pub(super) fn recorded_sizes<'id, V: ChainView<'id>>(
    transition: &super::Transition,
    view: &V,
    epoch: SettlementEpoch,
    memo: &mut DrawableMemo,
) -> Result<DrawableSizes, ViewRead<V::Fault>> {
    transition
        .remember_epoch(view, epoch, memo, epoch_sizes)?
        .map_err(|past| {
            ViewRead::Corrupt(Corrupt::DrawableEpoch {
                epoch,
                why: DrawableEpochFault::PastBondable(past),
            })
        })
}

/// `D` and the support roster's length of one epoch's drawable set, held
/// to the shipped set's bondable maximum.
fn epoch_sizes(drawable: &DrawableEpoch) -> Result<DrawableSizes, PastBondable> {
    let members = drawable
        .support_roster()
        .map_or(0, |roster| roster.members().len());
    // The roster is keys this process holds. Its length fits `u64` on every
    // target the workspace builds; it is not a size we invent.
    let members =
        u64::try_from(members).expect("a support roster held in memory has a length that fits u64");
    DrawableSizes::new(drawable.len(), members)
}

/// The drawable sizes every section a block relayed to a node at `tip` can
/// name (`SO-D12u`, §18.5): [`span_section_sizes`] over [`tip_blocks`].
///
/// The block above the tip is included. When `tip` is an epoch opening,
/// that block is the first whose section names the new epoch, and the
/// tip's own window does not. Peers also relay blocks this node already
/// holds — the tip it connected from another peer, a competing block in a
/// fork race — up to `L` below the tip, and a block lower than that cannot
/// become this node's chain. A cap set from these sizes therefore holds
/// every relay an honest peer sends across an epoch rollover, where `D`
/// or the roster can fall, and across an opening, where they can rise.
///
/// # Errors
///
/// As [`span_section_sizes`].
pub fn tip_section_sizes<'id, V: ChainView<'id>>(
    view: &V,
    tip: BlockHeight,
    rule_set: &crate::rule_set::RuleSet,
    memo: &mut DrawableMemo,
) -> Result<DrawableSizes, ViewRead<V::Fault>> {
    span_section_sizes(view, tip_blocks(tip, rule_set.reorg_cap()), rule_set, memo)
}

/// Whose section a relay carries (`SO-D12u` §18.5).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SectionOf {
    /// The block at this height. Its section names the blocks below it.
    Block(BlockHeight),
    /// The bundle the block at this height drew. Its sizes are that
    /// block's epoch.
    Bundle(BlockHeight),
}

impl SectionOf {
    /// The epochs this section names, or `None` when it names none: a
    /// windowless schedule, or the genesis block, whose section has no
    /// block below it.
    fn epochs(self, schedule: SettlementSchedule) -> Option<SectionEpochs> {
        match self {
            Self::Block(height) => section_epochs(IncludingBlocks::one(height), schedule),
            Self::Bundle(height) => {
                schedule.challenge_response_blocks()?;
                let epoch = schedule.epoch_at(height);
                Some(SectionEpochs {
                    first: epoch,
                    last: epoch,
                })
            }
        }
    }
}

/// Whether a node at `tip` holds, in the window [`tip_section_sizes`]
/// reads, every epoch `section` names (`SO-D12u` §18.5).
///
/// A peer behind inside that window still holds the epochs, so a run of
/// blocks mined faster than a timed sync reaches it. A peer whose tip has
/// moved past the window has dropped an epoch the section names. Sizes can
/// fall at the rollover the window was keeping, and the section can then
/// exceed the cap that peer would set. A section that names no epoch is
/// covered at every tip.
#[must_use]
pub fn tip_covers_section(
    tip: BlockHeight,
    section: SectionOf,
    rule_set: &crate::rule_set::RuleSet,
) -> bool {
    let schedule = rule_set.settlement_schedule();
    let Some(needed) = section.epochs(schedule) else {
        return true;
    };
    section_epochs(tip_blocks(tip, rule_set.reorg_cap()), schedule)
        .is_some_and(|held| held.covers(needed))
}

fn require_row<'id, V: ChainView<'id>>(
    view: &V,
    height: BlockHeight,
    floor: BlockDrawsFloor,
    reporting: BlockHeight,
) -> Result<BlockDraws, ViewRead<V::Fault>> {
    match view.block_draws(height, floor).map_err(ViewRead::View)? {
        Some(row) => Ok(row),
        None => Err(fault(
            reporting,
            DrawCountFault::MissingPrior { prior: height },
        )),
    }
}

/// The draws still in flight: the `count` of every unrevealed row in
/// `[max(connecting − window, open), connecting)`.
fn in_flight<'id, V: ChainView<'id>>(
    view: &V,
    connecting: BlockHeight,
    open: BlockHeight,
    window: BlockCount,
    floor: BlockDrawsFloor,
) -> Result<u64, ViewRead<V::Fault>> {
    let mut at = connecting.saturating_sub_count(window);
    if at < open {
        at = open;
    }
    let mut sum = 0u64;
    while at < connecting {
        let row = require_row(view, at, floor, connecting)?;
        if !row.revealed {
            sum = sum
                .checked_add(u64::from(row.count))
                .ok_or_else(|| fault(connecting, DrawCountFault::InFlightOverflow))?;
        }
        // `at` is below `connecting`, so the successor fits.
        at = at
            .checked_add(BlockCount::ONE)
            .expect("a height below the connecting block has a successor");
    }
    Ok(sum)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::harness::fixture::chain_of;
    use crate::view::{AtHeight, HeaderView};
    use crate::RuleSet;
    use shekyl_archival_retention::{draw_count, draw_horizon, DrawablePair};
    use shekyl_crypto_pq::fn_dsa_hybrid::HybridEd25519FnDsa;
    use shekyl_types::archival::SettlementEpochBlocks;
    use shekyl_types::{BlockCount, PCanonicalId, SettlementEpoch, ShardId};

    fn one_pair(epoch: SettlementEpoch) -> DrawableEpoch {
        let persona = PCanonicalId::from_bytes([0x10; 32]);
        let key = HybridEd25519FnDsa::keypair_from_seeds(&[1; 32], &[101; 32])
            .expect("keygen")
            .0
            .to_receipt_sign_pk();
        DrawableEpoch::new(
            epoch,
            std::num::NonZeroU64::new(2).map(shekyl_archival_retention::SupportRoster::empty),
            [(persona, key)],
            [DrawablePair {
                persona,
                shard: ShardId::from_raw(1),
            }],
        )
        .expect("one pair, one key")
    }

    /// The count is stored in a `u32`. A chain's cap never reaches the next
    /// value; the narrowing is the fault that would. Red edit: `as u32`.
    #[test]
    fn a_count_past_u32_does_not_narrow() {
        assert_eq!(
            narrow_count(u64::from(u32::MAX)).expect("the width"),
            u32::MAX
        );
        assert_eq!(
            narrow_count(u64::from(u32::MAX) + 1),
            Err(DrawCountFault::CountPastWidth {
                count: u64::from(u32::MAX) + 1
            })
        );
    }

    /// A schedule with no window draws nothing, and the row is still
    /// written. Height 0 with no post-state set would be `OpenUnrecorded`
    /// if the count were computed. Red edit: pass `0` to `draw_horizon`,
    /// or skip the row.
    #[test]
    fn a_windowless_schedule_records_a_zero_row_without_a_set() {
        let blocks = SettlementEpochBlocks::new(2).expect("non-zero");
        let paired = crate::CappedEpoch::new(blocks, BlockCount::from_raw(1))
            .expect("the cap is inside the epoch");
        let rules = RuleSet::GENESIS.with_levers(None, paired);
        let chain = chain_of(1);
        chain.with_view(|view| {
            let mut coverage = RuleCoverage::EMPTY;
            let transition = super::super::Transition::new(
                BlockHeight::ZERO,
                rules.settlement_schedule(),
                rules.reorg_cap(),
            );
            let mut count_memo = CountMemo {
                open_hash: BlockHash::NULL,
                memo: None,
            };
            let (row, support) = transition
                .block_draws(&view, None, &mut count_memo, &mut coverage)
                .expect("a windowless count does not read the chain");
            assert_eq!(row, BlockDraws::ZERO);
            assert_eq!(
                support,
                SupportRow::EMPTY,
                "a windowless schedule seats nobody and carries nothing"
            );
            assert!(coverage.contains(CenRow::L17));
        });
    }

    /// The memo answers `|D|` only for the opening block's own hash. A
    /// different hash misses, the walk rebuilds this chain's empty set, and
    /// that rebuild matches the digest an open with no bonds records. The
    /// prior row on this view is [`BlockDraws::ZERO`], so both shortfalls
    /// are zero and the carry is what tells the sets apart. Red edit: key
    /// the memo by the epoch alone — the miss reads the other fork's pair.
    #[test]
    fn the_count_reads_the_set_stored_under_the_opening_hash() {
        let rules = RuleSet::GENESIS;
        let schedule = rules.settlement_schedule();
        let seb = schedule.blocks().get();
        let window = schedule
            .challenge_response_blocks()
            .expect("genesis has a window")
            .get();
        let chain = chain_of(2);
        chain.with_view(|view| {
            let open = match view.header_at(BlockHeight::ZERO).expect("header") {
                AtHeight::Recorded(header) => header.hash,
                AtHeight::AboveTip => panic!("height 0 is on the chain"),
            };
            let epoch = SettlementEpoch::from_raw(0);
            let mut memo = DrawableMemo::new();
            memo.insert(epoch, open, one_pair(epoch));
            let connecting = BlockHeight::from_raw(1);
            let transition = super::super::Transition::new(connecting, schedule, rules.reorg_cap());
            let mut coverage = RuleCoverage::EMPTY;
            let mut count_memo = CountMemo {
                open_hash: open,
                memo: Some(&mut memo),
            };
            let hit = transition
                .block_draws(&view, None, &mut count_memo, &mut coverage)
                .expect("the opening hash hits")
                .0;
            let horizon =
                draw_horizon(1, seb, window, shekyl_archival_retention::archival_params());
            let (count, carry) = draw_count(
                1,
                0,
                horizon,
                seb,
                0,
                shekyl_archival_retention::archival_params(),
            )
            .expect("the horizon fits");
            assert_ne!(carry, 0, "one pair leaves a fraction");
            assert_eq!(
                hit,
                BlockDraws {
                    count: u32::try_from(count).expect("the count fits"),
                    carry,
                    ..BlockDraws::ZERO
                }
            );
            assert!(coverage.contains(CenRow::L17));

            let other_hash = BlockHash::from_bytes([0xff; 32]);
            let mut other = DrawableMemo::new();
            other.insert(epoch, other_hash, one_pair(epoch));
            let mut miss_coverage = RuleCoverage::EMPTY;
            let mut miss_memo = CountMemo {
                open_hash: open,
                memo: Some(&mut other),
            };
            let miss = transition
                .block_draws(&view, None, &mut miss_memo, &mut miss_coverage)
                .expect("the miss rebuilds the empty set")
                .0;
            let (empty_count, empty_carry) = draw_count(
                0,
                0,
                horizon,
                seb,
                0,
                shekyl_archival_retention::archival_params(),
            )
            .expect("the horizon fits");
            assert_eq!((empty_count, empty_carry), (0, 0));
            assert_eq!(miss, BlockDraws::ZERO);
            assert_ne!(hit.carry, miss.carry);
            assert_eq!(
                other.get(epoch, &open).expect("the rebuild is kept").len(),
                0
            );
            assert_eq!(
                other
                    .get(epoch, &other_hash)
                    .expect("the other fork stays")
                    .len(),
                1
            );
            assert!(miss_coverage.contains(CenRow::L17));
        });
    }

    /// Red edit: `IncludingBlocks::new` returns `Some` when `first` is
    /// above `last`. That pair would be the sizes of no section, and a
    /// cap taken from them closes every honest peer.
    #[test]
    fn an_inverted_span_is_not_a_span() {
        assert!(IncludingBlocks::new(BlockHeight::from_raw(5), BlockHeight::from_raw(4)).is_none());
        let one = IncludingBlocks::one(BlockHeight::from_raw(3));
        assert_eq!(IncludingBlocks::new(one.first(), one.last()), Some(one));
    }
}
