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
//!
//! The send path's change floor is [`converge_transfer`]: the same loop, then
//! one more input when the change is under one input's marginal fee at the
//! rung the send pays and that input lifts the change to the floor. The
//! drain does not use it.

use shekyl_rpc_client::FeeRate;
use shekyl_units::AtomicUnits;

use super::error::{OutputSelectorError, SendError};
use super::fee_variant::{change_left, selection_target};
use super::output_selector::{OutputCandidate, OutputSelector, SelectedInputs, SelectedOutputs};
use super::tx_fee_model::{input_marginal_fee, GroupSize, InputCount, OutputCount, ProofLayers};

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

/// The change floor a transfer applies.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DustRules {
    /// A change worth less than this takes one more input when that input
    /// lifts the change to at least this. It is one input's marginal fee at
    /// the rung the send pays.
    floor: u64,
}

impl DustRules {
    /// The floor at an already-quoted marginal fee. The replay measures it.
    #[cfg(test)]
    pub(crate) fn at(floor: u64) -> Self {
        Self { floor }
    }

    /// The floor for a transfer paying `paid`.
    ///
    /// The threshold is [`input_marginal_fee`] of the second input against
    /// the first, at this send's with-change output count and depth: the
    /// cost of one more input beside a single one. `None` when a quote does
    /// not fit in `u64`.
    #[must_use]
    pub(crate) fn for_transfer(
        paid: &FeeRate,
        outputs: OutputCount,
        layers: ProofLayers,
        group_payees: &[GroupSize],
    ) -> Option<Self> {
        Some(Self {
            floor: input_marginal_fee(paid, InputCount::clamped(1), outputs, layers, group_payees)?,
        })
    }
}

/// Why [`converge_transfer`] returned no cover. The caller maps this into its
/// own error and diagnostic; the convergence does not know them.
#[derive(Debug)]
pub(crate) enum TransferFault<E> {
    /// The convergence's `fee_for` refused this input count. The change floor
    /// keeps a cover that already converged when the quote for one more input
    /// fails: that input is optional.
    Fee(E),
    /// The selector refused `target`, or returned an index outside the
    /// candidates it was given.
    Selector {
        /// The selector's refusal.
        error: OutputSelectorError,
        /// The target the refusal was for.
        target: AtomicUnits,
    },
    /// The selection does not cover this target at the fee it was priced at.
    Short(AtomicUnits),
    /// The payments and the fee do not fit in one target.
    Target(SendError),
}

/// The output the change floor adds: the larger amount, then the lower index.
/// That is [`WalletGreedyOutputSelector`](super::output_selector::WalletGreedyOutputSelector)'s order.
fn prefer_larger_output(left: &OutputCandidate, right: &OutputCandidate) -> std::cmp::Ordering {
    left.amount
        .cmp(&right.amount)
        .then(right.index.cmp(&left.index))
}

/// Select for a transfer and apply the change floor, above [`OutputSelector`].
///
/// `fee_for(n)` is the spend's fee with `n` inputs. `selector` covers a
/// target from the candidates it is given. An index outside that slice is
/// [`TransferFault::Selector`].
///
/// The change floor runs once, on the converged cover. A change under one
/// input's marginal fee at the rung the send pays takes the largest remaining
/// output, when that output lifts the change to the floor. The largest
/// remaining output leaves the most change, so a smaller one is not tried.
/// The added input is recorded on the cover, not applied inside the selector,
/// where the next pass would treat it as outside the cover. No remaining
/// output, an extra input the quote cannot price, a target the payments and
/// that fee do not fit, or a new change still under the floor, keeps the
/// cover. The floor never fails a send the cover already built.
///
/// # Errors
///
/// [`TransferFault::Fee`] when the convergence's own `fee_for` fails,
/// [`TransferFault::Target`] when the convergence's payments and fee do not
/// fit, [`TransferFault::Selector`] when the selector refuses or returns an
/// index outside the slice it was given, and [`TransferFault::Short`] when a
/// selection does not cover the target it was priced at. The floor's quote
/// for one more input does not abort a cover that already converged.
pub(crate) fn converge_transfer<E, S: OutputSelector>(
    candidates: &[OutputCandidate],
    payments: AtomicUnits,
    max_inputs: usize,
    rules: DustRules,
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
    selector: &S,
) -> Result<Converged<SelectedOutputs>, TransferFault<E>> {
    let converged = converge_selection(
        |count| fee_for(count).map_err(TransferFault::Fee),
        |fee| selection_target(payments, fee).map_err(TransferFault::Target),
        |target| {
            let outputs = selector
                .select_outputs(candidates, target, max_inputs)
                .map_err(|err| TransferFault::Selector {
                    error: err.into(),
                    target,
                })?;
            if let Some(offending_index) = index_outside(&outputs, candidates) {
                return Err(TransferFault::Selector {
                    error: OutputSelectorError::ReturnedIndicesNotSubset { offending_index },
                    target,
                });
            }
            Ok(outputs)
        },
        TransferFault::Short,
    )?;
    Ok(apply_change_floor(
        converged,
        candidates,
        payments,
        max_inputs,
        rules.floor,
        fee_for,
    ))
}

/// The first returned index that `slice` does not carry.
fn index_outside(outputs: &SelectedOutputs, slice: &[OutputCandidate]) -> Option<usize> {
    outputs
        .indices
        .as_slice()
        .iter()
        .copied()
        .find(|index| slice.iter().all(|candidate| candidate.index != *index))
}

fn apply_change_floor<E>(
    converged: Converged<SelectedOutputs>,
    candidates: &[OutputCandidate],
    payments: AtomicUnits,
    max_inputs: usize,
    floor: u64,
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
) -> Converged<SelectedOutputs> {
    // `converge_selection` only returns a cover of at least `selection_target`,
    // which is the payments, the fee and `MIN_CHANGE`. A missing change here
    // means that guarantee failed.
    let change = change_left(converged.selection.covered(), payments, converged.fee)
        .expect("a converged cover reaches the payments and the fee");
    if change >= floor {
        return converged;
    }
    let taken: Vec<usize> = converged.selection.indices.as_slice().to_vec();
    let extra = candidates
        .iter()
        .filter(|candidate| !taken.contains(&candidate.index))
        .max_by(|left, right| prefer_larger_output(left, right));
    let Some(extra) = extra.copied() else {
        return converged;
    };
    let count = converged.selection.input_count().saturating_add(1);
    if count > max_inputs {
        return converged;
    }
    // The extra input is optional. A quote that cannot price it, or a target
    // the payments and that fee do not fit, leaves the cover that converged.
    let Ok(fee) = fee_for(count) else {
        return converged;
    };
    // The sum of two owned outputs does not fit in `u64`. The extra input
    // cannot be represented, so the cover that already converged stands.
    let Some(covered) = converged.selection.covered().checked_add(extra.amount) else {
        return converged;
    };
    let Ok(target) = selection_target(payments, fee) else {
        return converged;
    };
    if covered < target {
        return converged;
    }
    // Reaching `selection_target` only keeps the change positive. The floor
    // takes the input when the new change reaches the floor. The largest
    // remainder leaves the most change, so a smaller one cannot pass if
    // this one does not.
    let Some(new_change) = change_left(covered, payments, fee) else {
        return converged;
    };
    if new_change < floor {
        return converged;
    }
    let mut indices = taken;
    indices.push(extra.index);
    indices.sort_unstable();
    let indices = SelectedInputs::within_limit(indices, max_inputs)
        .expect("the added input was checked against the cap");
    Converged {
        selection: SelectedOutputs {
            indices,
            total_covered: covered,
        },
        fee,
        target,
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

    use super::super::output_selector::{OutputCandidate, WalletGreedyOutputSelector};
    use super::super::tx_fee_model::{converge_fee, input_marginal_fee, InputCount, OutputCount};
    use shekyl_rpc_client::FeeRate;
    use shekyl_tx_weight::ProofLayers;

    const SKL: u64 = 1_000_000_000;
    const RATE: u64 = 92_757;

    fn fee_at(per_weight: u64, n_in: usize) -> u64 {
        converge_fee(
            &FeeRate::new(per_weight).expect("non-zero"),
            InputCount::clamped(n_in),
            OutputCount::clamped(2),
            ProofLayers::known(4),
            &[],
            0,
        )
        .expect("the fee fits")
    }

    fn candidate(index: usize, amount: u64) -> OutputCandidate {
        OutputCandidate {
            index,
            amount: AtomicUnits::from_raw(amount),
        }
    }

    /// One input's marginal fee at `per_weight`, from [`input_marginal_fee`].
    fn marginal_at(per_weight: u64, inputs: usize) -> u64 {
        input_marginal_fee(
            &FeeRate::new(per_weight).expect("non-zero"),
            InputCount::clamped(inputs),
            OutputCount::clamped(2),
            ProofLayers::known(4),
            &[],
        )
        .expect("the marginal fee fits")
    }

    fn paid_floor() -> DustRules {
        DustRules::at(marginal_at(RATE, 1))
    }

    fn transfer(
        amounts: &[(usize, u64)],
        payments: u64,
        rules: DustRules,
    ) -> Result<Converged<SelectedOutputs>, TransferFault<&'static str>> {
        let candidates: Vec<OutputCandidate> = amounts
            .iter()
            .map(|&(index, amount)| candidate(index, amount))
            .collect();
        converge_transfer(
            &candidates,
            AtomicUnits::from_raw(payments),
            22,
            rules,
            |n_in| -> Result<AtomicUnits, &'static str> {
                Ok(AtomicUnits::from_raw(fee_at(RATE, n_in)))
            },
            &WalletGreedyOutputSelector,
        )
    }

    /// A remainder that keeps a positive change, and leaves it under the
    /// rung the send pays, is not taken. Red: drop the new-change check in
    /// `apply_change_floor`, and the dust is taken.
    #[test]
    fn a_remainder_that_cannot_reach_the_floor_is_not_taken() {
        let dust = 300_000_000;
        let floor = marginal_at(RATE, 1);
        let one = fee_at(RATE, 1);
        let second = fee_at(RATE, 2);
        assert!(dust <= floor, "the dust does not pay for itself");
        let change = 500_000_000;
        assert!(change < floor, "the cover's change is under the floor");
        let new_change = change + dust - (second - one);
        assert!(
            new_change >= 1 && new_change < floor,
            "the dust keeps a change and does not reach the floor"
        );
        let large = 10 * SKL;
        let payments = large - one - change;
        let built = transfer(&[(0, large), (1, dust)], payments, paid_floor()).expect("covered");
        assert_eq!(built.selection.indices.as_slice(), &[0]);
    }

    /// A quote that cannot price one more input leaves the cover that
    /// already converged. Red: return that quote's error.
    #[test]
    fn a_quote_that_cannot_price_one_more_input_keeps_the_cover() {
        let one = fee_at(RATE, 1);
        let large = 10 * SKL;
        let payments = large - one - 1_000;
        let candidates = [candidate(0, large), candidate(1, 8 * SKL)];
        let built = converge_transfer(
            &candidates,
            AtomicUnits::from_raw(payments),
            22,
            paid_floor(),
            |n_in| {
                if n_in <= 1 {
                    Ok(AtomicUnits::from_raw(one))
                } else {
                    Err("unpriced")
                }
            },
            &WalletGreedyOutputSelector,
        )
        .expect("the cover stands");
        assert_eq!(built.selection.indices.as_slice(), &[0]);
    }

    /// A change under the rung the send pays takes the largest remaining
    /// output when that output lifts the change to the floor. The rules are
    /// [`DustRules::for_transfer`]. Red: drop the new-change check's
    /// acceptance, and a remainder under the floor is taken by the other test.
    #[test]
    fn a_change_under_the_paid_rung_takes_one_more_input() {
        let one = fee_at(RATE, 1);
        let floor = marginal_at(RATE, 1);
        let change = 1_000;
        assert!(change < floor, "the change is under the rung the send pays");
        let extra = floor.saturating_mul(2);
        let large = extra + SKL;
        let payments = large - one - change;
        let rules = DustRules::for_transfer(
            &FeeRate::new(RATE).expect("non-zero"),
            OutputCount::clamped(2),
            ProofLayers::known(4),
            &[],
        )
        .expect("the rung quotes");
        let built = transfer(&[(0, large), (1, extra)], payments, rules).expect("covered");
        assert_eq!(built.selection.indices.as_slice(), &[0, 1]);
        let left = change_left(
            built.selection.covered(),
            AtomicUnits::from_raw(payments),
            built.fee,
        )
        .expect("the cover reaches the payments and the fee");
        assert!(left >= floor, "the added input reaches the floor");
    }

    /// An index the candidates do not hold is the selector's contract.
    #[test]
    fn an_index_outside_the_candidates_is_refused() {
        struct ForeignIndex;
        impl OutputSelector for ForeignIndex {
            type Error = OutputSelectorError;
            fn select_outputs(
                &self,
                _candidates: &[OutputCandidate],
                _target: AtomicUnits,
                max_inputs: usize,
            ) -> Result<SelectedOutputs, Self::Error> {
                Ok(SelectedOutputs {
                    indices: SelectedInputs::within_limit(vec![7], max_inputs)
                        .expect("one index fits"),
                    total_covered: AtomicUnits::from_raw(10 * SKL),
                })
            }
        }
        let large = 10 * SKL;
        let payments = large - fee_at(RATE, 1) - 1_000;
        let refused = converge_transfer(
            &[candidate(0, large)],
            AtomicUnits::from_raw(payments),
            22,
            paid_floor(),
            |n_in| -> Result<AtomicUnits, &'static str> {
                Ok(AtomicUnits::from_raw(fee_at(RATE, n_in)))
            },
            &ForeignIndex,
        );
        match refused {
            Err(TransferFault::Selector {
                error: OutputSelectorError::ReturnedIndicesNotSubset { offending_index },
                ..
            }) => assert_eq!(offending_index, 7),
            other => panic!("the foreign index was accepted: {other:?}"),
        }
    }

    /// The cover already pays. One more input that the quote cannot price,
    /// or whose fee does not fit beside the payments, is not taken.
    #[test]
    fn an_extra_input_that_cannot_be_priced_keeps_the_cover() {
        let one = fee_at(RATE, 1);
        let large = 10 * SKL;
        let other = 8 * SKL;
        let payments = large - one - 1_000;
        let candidates = [candidate(0, large), candidate(1, other)];
        let quote = |refuse_the_second| {
            move |n_in: usize| -> Result<AtomicUnits, &'static str> {
                if n_in == 1 {
                    Ok(AtomicUnits::from_raw(one))
                } else if refuse_the_second {
                    Err("one more input is not priced")
                } else {
                    Ok(AtomicUnits::from_raw(u64::MAX))
                }
            }
        };
        for refuse_the_second in [true, false] {
            let built = converge_transfer(
                &candidates,
                AtomicUnits::from_raw(payments),
                22,
                paid_floor(),
                quote(refuse_the_second),
                &WalletGreedyOutputSelector,
            )
            .expect("the cover stands");
            assert_eq!(built.selection.indices.as_slice(), &[0]);
            assert_eq!(built.fee.to_raw(), one);
        }
    }
}
