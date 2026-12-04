// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A spend whose fee depends on how many inputs it selects, converged to a
//! selection that covers its own fee.
//!
//! The ordinary send and the `P`-lane drain payment both select for a target
//! that includes the fee, and the fee is priced on the count the selection
//! takes. [`converge_selection`] is that loop for both. It returns a
//! [`Converged`] selection only when the selection covers the target at the
//! fee it returns, so no caller restates the check and none can forget it.

use shekyl_units::AtomicUnits;

/// What [`converge_selection`] reads off a selection.
pub(crate) trait Selection {
    /// How many inputs the selection spends: the count its fee is priced on.
    fn input_count(&self) -> usize;
    /// The sum of the selected inputs' amounts.
    fn covered(&self) -> AtomicUnits;
}

/// A selection that covers what its spend owes at its own fee.
#[derive(Debug)]
pub(crate) struct Converged<S> {
    /// The selection.
    pub(crate) selection: S,
    /// The spend's fee on the selection's own input count.
    pub(crate) fee: AtomicUnits,
    /// What the selection must cover at that fee. It covers at least this.
    pub(crate) target: AtomicUnits,
}

/// Select, price the count selected, and select again while the fee rises.
///
/// `fee_for(n)` is the spend's fee with `n` inputs, `target_for(fee)` is what
/// a selection must cover at that fee, and `select(target)` selects for it or
/// refuses. Start at one input's fee. Each pass selects at the current fee and
/// prices the count it took. When that price does not exceed the fee the pass
/// selected at, the selection covers its own fee and the loop ends. Otherwise
/// the next pass selects at the higher fee.
///
/// The loop ends. Each further pass raises the fee to `fee_for` of a count
/// `select` returned, and `select` takes at most every candidate, so the fee
/// can rise only a finite number of times.
///
/// The final coverage check is the guarantee callers rely on, not an
/// assumption about `select`: a selection short of `target_for(fee)` at the
/// returned fee is refused with `short(target)`, whose error is the caller's
/// own insufficiency.
///
/// # Errors
///
/// Whatever `fee_for`, `target_for` or `select` returns, and `short`'s error
/// when the final selection does not cover its target.
pub(crate) fn converge_selection<S: Selection, E>(
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
    target_for: impl Fn(AtomicUnits) -> Result<AtomicUnits, E>,
    mut select: impl FnMut(AtomicUnits) -> Result<S, E>,
    short: impl FnOnce(AtomicUnits) -> E,
) -> Result<Converged<S>, E> {
    let mut selected_at = fee_for(1)?;
    loop {
        let selection = select(target_for(selected_at)?)?;
        let fee = fee_for(selection.input_count())?;
        if fee <= selected_at {
            let target = target_for(fee)?;
            if selection.covered() < target {
                return Err(short(target));
            }
            return Ok(Converged {
                selection,
                fee,
                target,
            });
        }
        selected_at = fee;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A selection of `count` inputs of `each` units apiece.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Picked {
        count: usize,
        each: u64,
    }

    impl Selection for Picked {
        fn input_count(&self) -> usize {
            self.count
        }
        fn covered(&self) -> AtomicUnits {
            AtomicUnits::from_raw(self.count as u64 * self.each)
        }
    }

    /// Outputs of `each` units, as many as the target needs, at most `limit`.
    fn greedy(each: u64, limit: usize) -> impl FnMut(AtomicUnits) -> Result<Picked, &'static str> {
        move |target| {
            let count = usize::try_from(target.to_raw().div_ceil(each)).expect("small");
            if count > limit {
                return Err("unaffordable");
            }
            Ok(Picked { count, each })
        }
    }

    fn units(n: u64) -> AtomicUnits {
        AtomicUnits::from_raw(n)
    }

    /// Outputs of 110 against a fee of 100 an input: each input nets 10, so
    /// every pass adds an input until ten cover a payment of 100 and their
    /// own fee of 1,000. The converged selection covers its target at the
    /// fee it returns.
    #[test]
    fn a_fee_that_keeps_rising_converges_to_a_covered_selection() {
        let payment = 100;
        let converged = converge_selection(
            |n| Ok(units(100 * n as u64)),
            |fee| Ok(units(payment + fee.to_raw())),
            greedy(110, 16),
            |_| "short",
        )
        .expect("affordable");
        assert_eq!(converged.selection.count, 10);
        assert_eq!(converged.fee, units(1_000));
        assert_eq!(converged.target, units(payment + 1_000));
        assert!(converged.selection.covered() >= converged.target);
    }

    /// The loop as it stood selected twice: one input's fee, then the first
    /// count's. On the operands above its second selection is three inputs
    /// (330), whose own fee is 300, so it returned a fee of 300 its inputs
    /// did not cover (400 owed). Pins that the operands above exercise a
    /// rise past the second selection.
    #[test]
    fn two_selections_would_have_returned_an_uncovered_fee() {
        let payment = 100;
        let fee_for = |n: usize| 100 * n as u64;
        let mut select = greedy(110, 16);
        let first = select(units(payment + fee_for(1))).expect("affordable");
        let second = select(units(payment + fee_for(first.count))).expect("affordable");
        let returned = fee_for(second.count);
        assert_eq!((first.count, second.count, returned), (2, 3, 300));
        assert!(second.covered() < units(payment + returned));
    }

    /// A fee that does not rise ends the loop at the first selection.
    #[test]
    fn a_fee_that_does_not_rise_takes_the_first_selection() {
        let converged = converge_selection(
            |_| Ok(units(10)),
            |fee| Ok(units(1_000 + fee.to_raw())),
            greedy(2_000, 16),
            |_| "short",
        )
        .expect("affordable");
        assert_eq!(converged.selection.count, 1);
        assert_eq!(converged.fee, units(10));
    }

    /// A selection that does not cover its target at the returned fee is
    /// refused with the caller's own error, whatever `select` claimed.
    #[test]
    fn a_selection_short_of_its_target_is_refused() {
        let refused = converge_selection(
            |_| Ok(units(10)),
            |fee| Ok(units(1_000 + fee.to_raw())),
            |_| Ok(Picked { count: 1, each: 5 }),
            |target| {
                assert_eq!(target, units(1_010));
                "short"
            },
        );
        assert_eq!(refused.err(), Some("short"));
    }

    /// `select`'s refusal is returned as it is.
    #[test]
    fn a_refused_selection_is_returned() {
        let refused = converge_selection(
            |n| Ok(units(100 * n as u64)),
            |fee| Ok(units(10_000 + fee.to_raw())),
            greedy(140, 4),
            |_| "short",
        );
        assert_eq!(refused.err(), Some("unaffordable"));
    }
}
