// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain M's admission controller (`CHAIN_FORGE.md` `CF-7`): which held
//! bundles a block of the measured epoch admits.
//!
//! The controller holds no model of the count rule. Which pairs a block
//! draws follows the block's hash (`select_pairs`), so no count is known
//! before its block exists. Every number it reads is one production
//! computed on the chain as it stands: each held bundle's charge is its
//! block's count, and the state it prints on a failure is the store's.
//!
//! At each block it searches the held bundles still inside their windows
//! for a section at the target, exactly: every subset is tried. Among the
//! subsets that reach the target it takes the one whose heights, in order,
//! come first, so the oldest bundles, the first to lapse, go first. With no
//! section, it admits the held bundle whose window closes at the block, so
//! the shortfall keeps falling while bundles are held.
//!
//! After each block it checks the sections left are still reachable, and
//! names the block at which they are not ([`Unreachable`]). A block not yet
//! mined has no count, so the check reads none for it: a later block's
//! bundle could carry any charge. So what it can refuse is what no count
//! changes: each section is admitted by a block of its own, so more
//! sections left than blocks left in the drawn epoch is unreachable; and
//! at the epoch's last block no bundle not yet drawn can join, so a
//! section is unreachable there when no subset of the bundles held reaches
//! the target.

use std::fmt;

use shekyl_types::BlockHeight;

/// The most held bundles the exact search tries: a window holds one
/// bundle a block, and every subset of them is tried.
const SEARCHED_AT_MOST: usize = 20;

/// A bundle the forging holds: the block that drew it and its charge, the
/// draws its block's count issued.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Held {
    /// The block whose draws the bundle answers.
    pub h: BlockHeight,
    /// The block's count.
    pub charge: u64,
}

/// Who chooses what a block of the measured epoch admits.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Admission {
    /// The controller ([`Controller::admit`]).
    #[default]
    Controlled,
    /// Every held bundle inside its window, at every block: the negative
    /// control the ruling holds the forging's test to (it must go red).
    Everything,
}

/// What a block of the measured epoch admits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Admit {
    /// A section at the target: the held bundles of these blocks, in
    /// height order.
    Section(Vec<BlockHeight>),
    /// The held bundle whose window closes at the block, alone.
    Closing(BlockHeight),
    /// Every held bundle inside its window ([`Admission::Everything`]).
    Every(Vec<BlockHeight>),
    /// Nothing.
    Nothing,
}

/// The block after which the next section can no longer be formed, and the
/// chain's state there.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unreachable {
    /// The block just connected.
    pub at: BlockHeight,
    /// The sections not yet admitted.
    pub left: u32,
    /// Its count.
    pub count: u64,
    /// The drawn epoch's shortfall the block's count was computed from.
    pub shortfall: u64,
    /// The bundles held after it, each with the last block its window
    /// reaches.
    pub held: Vec<(Held, BlockHeight)>,
    /// The section's target.
    pub target: u64,
    /// The drawn epoch's last block.
    pub last: BlockHeight,
}

impl fmt::Display for Unreachable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "after block {} (count {}, shortfall {}) {} section(s) of {} cannot be formed by \
             block {}: {} block(s) left, each section admitted by a block of its own, and at the \
             last no later block's bundle can join one; held:",
            self.at,
            self.count,
            self.shortfall,
            self.left,
            self.target,
            self.last,
            self.last.to_raw().saturating_sub(self.at.to_raw())
        )?;
        if self.held.is_empty() {
            write!(f, " none")?;
        }
        for (held, closes) in &self.held {
            write!(
                f,
                " block {} charge {} window to {closes};",
                held.h, held.charge
            )?;
        }
        Ok(())
    }
}

/// The controller's refusals.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ControlFault {
    /// More held bundles than the exact search tries.
    TooManyHeld {
        /// The block.
        at: BlockHeight,
        /// The bundles inside their windows there.
        held: usize,
    },
}

impl fmt::Display for ControlFault {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyHeld { at, held } => write!(
                f,
                "block {at} holds {held} bundles inside their windows; the exact search tries at \
                 most {SEARCHED_AT_MOST}"
            ),
        }
    }
}

/// The controller for one measured epoch: the section's target and the
/// response window a bundle is admitted within.
#[derive(Clone, Copy, Debug)]
pub struct Controller {
    target: u64,
    window: u64,
}

impl Controller {
    /// Sections of `target` draws; a bundle drawn at `h` is admitted by
    /// `h + window`.
    #[must_use]
    pub const fn new(target: u64, window: u64) -> Self {
        Self { target, window }
    }

    /// The last block whose window holds a bundle drawn at `h`.
    #[must_use]
    pub fn closes(&self, h: BlockHeight) -> BlockHeight {
        BlockHeight::from_raw(h.to_raw() + self.window)
    }

    /// The bundles of `held` still inside their windows at `at`.
    fn inside(&self, at: BlockHeight, held: &[Held]) -> Vec<Held> {
        let mut inside: Vec<Held> = held
            .iter()
            .copied()
            .filter(|bundle| bundle.h < at && self.closes(bundle.h) >= at)
            .collect();
        inside.sort_by_key(|bundle| bundle.h);
        inside
    }

    /// The heights of the bundles of `held` inside their windows at `at`,
    /// in order.
    #[must_use]
    pub fn inside_heights(&self, at: BlockHeight, held: &[Held]) -> Vec<BlockHeight> {
        self.inside(at, held)
            .into_iter()
            .map(|bundle| bundle.h)
            .collect()
    }

    /// The section a block at `at` admits from `held`: every subset of the
    /// bundles inside their windows is tried, and of those reaching the
    /// target the one whose heights come first in order is taken.
    ///
    /// # Errors
    ///
    /// [`ControlFault::TooManyHeld`].
    pub fn section(
        &self,
        at: BlockHeight,
        held: &[Held],
    ) -> Result<Option<Vec<BlockHeight>>, ControlFault> {
        let inside = self.inside(at, held);
        if inside.len() > SEARCHED_AT_MOST {
            return Err(ControlFault::TooManyHeld {
                at,
                held: inside.len(),
            });
        }
        let mut best: Option<Vec<BlockHeight>> = None;
        for mask in 1u32..(1u32 << inside.len()) {
            let chosen: Vec<&Held> = inside
                .iter()
                .enumerate()
                .filter(|(i, _)| mask >> i & 1 == 1)
                .map(|(_, bundle)| bundle)
                .collect();
            if chosen.iter().map(|bundle| bundle.charge).sum::<u64>() != self.target {
                continue;
            }
            let heights: Vec<BlockHeight> = chosen.iter().map(|bundle| bundle.h).collect();
            if best.as_ref().is_none_or(|kept| heights < *kept) {
                best = Some(heights);
            }
        }
        Ok(best)
    }

    /// What a block at `at` admits from `held`.
    ///
    /// # Errors
    ///
    /// [`ControlFault::TooManyHeld`].
    pub fn admit(&self, at: BlockHeight, held: &[Held]) -> Result<Admit, ControlFault> {
        if let Some(section) = self.section(at, held)? {
            return Ok(Admit::Section(section));
        }
        Ok(self
            .inside(at, held)
            .iter()
            .find(|bundle| self.closes(bundle.h) == at)
            .map_or(Admit::Nothing, |bundle| Admit::Closing(bundle.h)))
    }

    /// Whether the `left` sections not yet admitted can still be formed
    /// after the block `at`, whose count is `count` at `shortfall`, with
    /// `held` held after it and `last` the drawn epoch's last block.
    ///
    /// # Errors
    ///
    /// [`Unreachable`] with the state, or [`ControlFault`] through it as
    /// the search's refusal.
    #[allow(
        clippy::too_many_arguments,
        reason = "the block's numbers, what is held, and what is left"
    )]
    pub fn check(
        &self,
        at: BlockHeight,
        count: u64,
        shortfall: u64,
        held: &[Held],
        last: BlockHeight,
        left: u32,
    ) -> Result<(), Checked> {
        let next = BlockHeight::from_raw(at.to_raw() + 1);
        let blocks_left = last.to_raw().saturating_sub(at.to_raw());
        let reachable = if u64::from(left) > blocks_left {
            false
        } else if next < last {
            // A block after the next one remains: the next block's bundle,
            // whose charge is not known until it is mined, can still join
            // a section admitted then.
            true
        } else {
            self.section(next, held).map_err(Checked::Fault)?.is_some()
        };
        if reachable {
            return Ok(());
        }
        Err(Checked::Unreachable(Unreachable {
            at,
            left,
            count,
            shortfall,
            held: self
                .inside(next, held)
                .into_iter()
                .map(|bundle| (bundle, self.closes(bundle.h)))
                .collect(),
            target: self.target,
            last,
        }))
    }
}

/// Why [`Controller::check`] stopped the forging.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Checked {
    /// The next section cannot be formed.
    Unreachable(Unreachable),
    /// The search refused.
    Fault(ControlFault),
}

impl fmt::Display for Checked {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreachable(unreachable) => unreachable.fmt(f),
            Self::Fault(fault) => fault.fmt(f),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: u64) -> BlockHeight {
        BlockHeight::from_raw(h)
    }

    fn held(rows: &[(u64, u64)]) -> Vec<Held> {
        rows.iter()
            .map(|&(h, charge)| Held { h: at(h), charge })
            .collect()
    }

    /// The exact search finds a section only at the target, only from
    /// bundles inside their windows and drawn before the block, and of
    /// several takes the one whose heights come first.
    #[test]
    fn the_search_is_exact_and_takes_the_oldest() {
        let control = Controller::new(10, 4);
        // At 15 the window reaches back to 11: 10's bundle, alone at the
        // target, has lapsed. Four pairs inside reach 10; the oldest wins.
        let bundles = held(&[(10, 10), (11, 4), (12, 6), (13, 6), (14, 4)]);
        assert_eq!(
            control.section(at(15), &bundles),
            Ok(Some(vec![at(11), at(12)]))
        );
        // At 14 the lapsing bundle is inside and alone reaches the target,
        // and its heights come first.
        assert_eq!(control.section(at(14), &bundles), Ok(Some(vec![at(10)])));
        // A bundle is never admitted at or before its own block.
        assert_eq!(control.section(at(11), &bundles), Ok(Some(vec![at(10)])));
        assert_eq!(control.section(at(10), &bundles), Ok(None));
        // The four inside sum to 20: no subset reaches 31.
        assert_eq!(Controller::new(31, 4).section(at(15), &bundles), Ok(None));
    }

    /// With no section the bundle whose window closes at the block is
    /// admitted alone, and with none closing nothing is.
    #[test]
    fn without_a_section_the_closing_bundle_is_admitted() {
        let control = Controller::new(100, 3);
        let bundles = held(&[(10, 5), (11, 4)]);
        assert_eq!(control.admit(at(13), &bundles), Ok(Admit::Closing(at(10))));
        assert_eq!(control.admit(at(12), &bundles), Ok(Admit::Nothing));
    }

    /// The check passes while a later block remains, fails at the last
    /// block that leaves none, and names the state.
    #[test]
    fn the_check_fails_at_the_block_that_leaves_no_later_bundle() {
        let control = Controller::new(100, 3);
        let bundles = held(&[(17, 30), (18, 31)]);
        let last = at(20);
        assert_eq!(control.check(at(18), 31, 900, &bundles, last, 1), Ok(()));
        // Two sections left and two blocks: each admitted by its own.
        assert_eq!(control.check(at(18), 31, 900, &bundles, last, 2), Ok(()));
        let failed = control
            .check(
                at(19),
                29,
                880,
                &held(&[(17, 30), (18, 31), (19, 29)]),
                last,
                1,
            )
            .expect_err("no later bundle can reach 100");
        let Checked::Unreachable(state) = &failed else {
            panic!("{failed}");
        };
        assert_eq!(state.at, at(19));
        assert_eq!(state.left, 1);
        assert_eq!(state.count, 29);
        assert_eq!(state.shortfall, 880);
        assert_eq!(
            state.held,
            vec![
                (
                    Held {
                        h: at(17),
                        charge: 30
                    },
                    at(20)
                ),
                (
                    Held {
                        h: at(18),
                        charge: 31
                    },
                    at(21)
                ),
                (
                    Held {
                        h: at(19),
                        charge: 29
                    },
                    at(22)
                ),
            ]
        );
        let text = failed.to_string();
        assert!(
            text.contains("after block 19 (count 29, shortfall 880)"),
            "{text}"
        );
        assert!(text.contains("block 17 charge 30 window to 20"), "{text}");
        // The same held set reaches the target at the last block: no fault.
        assert_eq!(
            Controller::new(90, 3).check(
                at(19),
                29,
                880,
                &held(&[(17, 30), (18, 31), (19, 29)]),
                last,
                1,
            ),
            Ok(())
        );
    }

    /// Each section is admitted by a block of its own: more sections left
    /// than blocks left fails at once, whatever is held, with no count
    /// read for a block not yet mined.
    #[test]
    fn more_sections_than_blocks_left_fails_at_once() {
        let control = Controller::new(100, 3);
        let bundles = held(&[(15, 100), (16, 100)]);
        let last = at(20);
        assert_eq!(control.check(at(16), 100, 700, &bundles, last, 4), Ok(()));
        let failed = control
            .check(at(17), 100, 600, &bundles, last, 4)
            .expect_err("three blocks cannot admit four sections");
        let Checked::Unreachable(state) = &failed else {
            panic!("{failed}");
        };
        assert_eq!((state.at, state.left), (at(17), 4));
        assert!(failed.to_string().contains("3 block(s) left"), "{failed}");
    }
}
