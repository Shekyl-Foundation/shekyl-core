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
//! The send path's two dust rules are [`converge_transfer`]: the same loop,
//! tried first on the outputs worth more than one input's marginal fee, then
//! on every output, and then the change floor. The drain does not use them.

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

/// Which of the two dust rules a transfer applies. Both are on for a send.
/// The replay turns each off on its own, to measure it.
#[derive(Clone, Copy, Debug)]
pub(crate) struct DustRules {
    /// An output worth no more than this, at the rung the send pays, is not
    /// a candidate. `None` keeps every output.
    marginal_paid: Option<u64>,
    /// A change worth less than this, one input's marginal fee at the high
    /// rung, takes one more input. `None` keeps the cover.
    marginal_high: Option<u64>,
}

impl DustRules {
    /// Both rules, at the two rungs.
    #[must_use]
    pub(crate) fn both(marginal_paid: u64, marginal_high: u64) -> Self {
        Self {
            marginal_paid: Some(marginal_paid),
            marginal_high: Some(marginal_high),
        }
    }

    /// The economic filter alone. The replay measures it; a send applies both.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn filter_only(marginal_paid: u64) -> Self {
        Self {
            marginal_paid: Some(marginal_paid),
            marginal_high: None,
        }
    }

    /// The change floor alone. The replay measures it; a send applies both.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn floor_only(marginal_high: u64) -> Self {
        Self {
            marginal_paid: None,
            marginal_high: Some(marginal_high),
        }
    }

    /// Both rules for a transfer paying `paid`, judged against the high rung.
    ///
    /// The threshold is [`input_marginal_fee`] of the second input against
    /// the first, at this send's with-change output count and depth: the
    /// cost of one more input beside a single one. `None` when a quote does
    /// not fit in `u64`.
    #[must_use]
    pub(crate) fn for_transfer(
        paid: &FeeRate,
        high: &FeeRate,
        outputs: OutputCount,
        layers: ProofLayers,
        group_payees: &[GroupSize],
    ) -> Option<Self> {
        let fewer = InputCount::clamped(1);
        Some(Self::both(
            input_marginal_fee(paid, fewer, outputs, layers, group_payees)?,
            input_marginal_fee(high, fewer, outputs, layers, group_payees)?,
        ))
    }
}

/// The high rung beside a single served rate, for the replay.
///
/// A live send reads the high rung off the daemon's snapshot. The replay has
/// one rate, the rung its sends pay, and scales it by the shipped ladder's
/// high/standard at the neutral heritage state (10 SKL reward, the median at
/// the zone, unity correction), which the ladder test pins at 66_666/1_332.
#[cfg(test)]
pub(crate) fn high_rung_per_weight(served: u64) -> u64 {
    let params = shekyl_economics::economic_params();
    let ladder = shekyl_economics::corrected_fee_ladder(
        10_000_000_000,
        params.full_reward_zone,
        shekyl_economics::relay_policy().ref_tx_weight,
        shekyl_economics::FeeCorrection::UNITY,
        params,
        shekyl_economics::relay_policy(),
    );
    u64::try_from(u128::from(served) * u128::from(ladder.high) / u128::from(ladder.standard))
        .expect("the scaled rung fits")
}

/// Why [`converge_transfer`] returned no cover. The caller maps this into its
/// own error and diagnostic; the convergence does not know them.
#[derive(Debug)]
pub(crate) enum TransferFault<E> {
    /// The convergence's `fee_for` refused this input count. The change floor
    /// keeps a cover that already converged when the quote for one more input
    /// fails: that input is optional.
    Fee(E),
    /// The selector refused `target`. A coverage refusal has already been
    /// retried on every output; this is that retry's refusal, or a contract
    /// breach, which is not retried.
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

/// Which outputs a cover was drawn from. The change floor adds its input
/// from this set, so a cover that avoided an uneconomic output cannot take
/// one back.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CandidateSet {
    /// Worth more than `marginal_paid`, one input's marginal fee at the rung
    /// the send pays.
    Economic { marginal_paid: u64 },
    /// Every output. The economic set could not cover the target.
    All,
}

/// A cover and the candidate set it was drawn from.
struct SelectedCover {
    outputs: SelectedOutputs,
    from: CandidateSet,
}

impl Selection for SelectedCover {
    fn input_count(&self) -> usize {
        self.outputs.input_count()
    }

    fn covered(&self) -> AtomicUnits {
        self.outputs.covered()
    }
}

/// A coverage refusal can fall back to every output. A contract violation
/// cannot: retrying it would report the same breach twice.
fn coverage_refusal(err: &OutputSelectorError) -> bool {
    match err {
        OutputSelectorError::InsufficientFunds { .. }
        | OutputSelectorError::NoEligibleOutputs
        | OutputSelectorError::TooManyInputs { .. } => true,
        OutputSelectorError::ReturnedIndicesNotSubset { .. } => false,
    }
}

/// `candidate` belongs to `set`.
fn in_candidate_set(candidate: &OutputCandidate, set: CandidateSet) -> bool {
    match set {
        CandidateSet::All => true,
        CandidateSet::Economic { marginal_paid } => candidate.amount.to_raw() > marginal_paid,
    }
}

/// The output the change floor adds: the larger amount, then the lower index.
/// That is [`WalletGreedyOutputSelector`](super::output_selector::WalletGreedyOutputSelector)'s order.
fn prefer_larger_output(left: &OutputCandidate, right: &OutputCandidate) -> std::cmp::Ordering {
    left.amount
        .cmp(&right.amount)
        .then(right.index.cmp(&left.index))
}

/// Select for a transfer with the two dust rules, above [`OutputSelector`].
///
/// `fee_for(n)` is the spend's fee with `n` inputs. `selector` covers a
/// target from the slice it is given. The economic set is built once, before
/// [`converge_selection`], and each pass tries that slice. When it cannot
/// cover and it is a smaller set, the same selector runs over every output,
/// so the filter never refuses a send the selector would build from the full
/// set. The two slices are one set when the filter removes nothing, and that
/// pass selects once. A contract breach, including an index outside the slice
/// that was passed, is [`TransferFault::Selector`] and is not retried.
///
/// The change floor runs once, on the converged cover. A change under one
/// input's marginal fee at the high rung takes the largest remaining output
/// of the set that covered, when that output lifts the change to the floor.
/// The largest remaining output leaves the most change, so a smaller one is
/// not tried. The added input is recorded on the cover, not applied inside
/// the selector, where the next pass would treat it as outside the cover.
/// No remaining output, an extra input the quote cannot price, a target the
/// payments and that fee do not fit, or a new change still under the floor,
/// keeps the cover. The floor never fails a send the cover already built.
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
    let economic = rules.marginal_paid.map(|marginal_paid| {
        let set = CandidateSet::Economic { marginal_paid };
        let outputs: Vec<OutputCandidate> = candidates
            .iter()
            .copied()
            .filter(|candidate| in_candidate_set(candidate, set))
            .collect();
        (marginal_paid, outputs)
    });
    let converged = converge_selection(
        |count| fee_for(count).map_err(TransferFault::Fee),
        |fee| selection_target(payments, fee).map_err(TransferFault::Target),
        |target| {
            select_cover(
                candidates,
                economic
                    .as_ref()
                    .map(|(marginal_paid, outputs)| (*marginal_paid, outputs.as_slice())),
                target,
                max_inputs,
                selector,
            )
        },
        TransferFault::Short,
    )?;
    Ok(apply_change_floor(
        converged,
        candidates,
        payments,
        max_inputs,
        rules.marginal_high,
        fee_for,
    ))
}

/// The cover of `target`, remembering which set produced it.
///
/// `economic` is the filtered slice and the threshold that built it. A
/// shorter slice is tried first; its coverage refusal falls through to every
/// output. The same length is the full set, so the pass selects once. Any
/// other refusal, and an index outside the slice that was passed, is returned.
fn select_cover<E, S: OutputSelector>(
    candidates: &[OutputCandidate],
    economic: Option<(u64, &[OutputCandidate])>,
    target: AtomicUnits,
    max_inputs: usize,
    selector: &S,
) -> Result<SelectedCover, TransferFault<E>> {
    if let Some((marginal_paid, economic)) = economic {
        let set = CandidateSet::Economic { marginal_paid };
        if economic.len() == candidates.len() {
            return accepted(
                selector.select_outputs(economic, target, max_inputs),
                economic,
                set,
                target,
            );
        }
        match selector.select_outputs(economic, target, max_inputs) {
            Ok(outputs) => return drawn_from(outputs, economic, set, target),
            Err(err) => {
                let error = err.into();
                if !coverage_refusal(&error) {
                    return Err(TransferFault::Selector { error, target });
                }
            }
        }
    }
    accepted(
        selector.select_outputs(candidates, target, max_inputs),
        candidates,
        CandidateSet::All,
        target,
    )
}

/// A selector result drawn from `slice`, or the refusal it returned.
fn accepted<E, Err: Into<OutputSelectorError>>(
    selected: Result<SelectedOutputs, Err>,
    slice: &[OutputCandidate],
    from: CandidateSet,
    target: AtomicUnits,
) -> Result<SelectedCover, TransferFault<E>> {
    let outputs = selected.map_err(|err| TransferFault::Selector {
        error: err.into(),
        target,
    })?;
    drawn_from(outputs, slice, from, target)
}

/// `outputs` drawn from `slice`, or the first index `slice` does not carry.
fn drawn_from<E>(
    outputs: SelectedOutputs,
    slice: &[OutputCandidate],
    from: CandidateSet,
    target: AtomicUnits,
) -> Result<SelectedCover, TransferFault<E>> {
    if let Some(offending_index) = index_outside(&outputs, slice) {
        return Err(TransferFault::Selector {
            error: OutputSelectorError::ReturnedIndicesNotSubset { offending_index },
            target,
        });
    }
    Ok(SelectedCover { outputs, from })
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

fn kept(cover: SelectedCover, fee: AtomicUnits, target: AtomicUnits) -> Converged<SelectedOutputs> {
    Converged {
        selection: cover.outputs,
        fee,
        target,
    }
}

fn apply_change_floor<E>(
    converged: Converged<SelectedCover>,
    candidates: &[OutputCandidate],
    payments: AtomicUnits,
    max_inputs: usize,
    marginal_high: Option<u64>,
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
) -> Converged<SelectedOutputs> {
    let Some(floor) = marginal_high else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    // `converge_selection` only returns a cover of at least `selection_target`,
    // which is the payments, the fee and `MIN_CHANGE`. A missing change here
    // means that guarantee failed.
    let change = change_left(converged.selection.covered(), payments, converged.fee)
        .expect("a converged cover reaches the payments and the fee");
    if change >= floor {
        return kept(converged.selection, converged.fee, converged.target);
    }
    let from = converged.selection.from;
    let taken: Vec<usize> = converged.selection.outputs.indices.as_slice().to_vec();
    let extra = candidates
        .iter()
        .filter(|candidate| in_candidate_set(candidate, from) && !taken.contains(&candidate.index))
        .max_by(|left, right| prefer_larger_output(left, right));
    let Some(extra) = extra.copied() else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    let count = converged.selection.input_count().saturating_add(1);
    if count > max_inputs {
        return kept(converged.selection, converged.fee, converged.target);
    }
    // The extra input is optional. A quote that cannot price it, or a target
    // the payments and that fee do not fit, leaves the cover that converged.
    let Ok(fee) = fee_for(count) else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    // The sum of two owned outputs does not fit in `u64`. The extra input
    // cannot be represented, so the cover that already converged stands.
    let Some(covered) = converged.selection.covered().checked_add(extra.amount) else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    let Ok(target) = selection_target(payments, fee) else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    if covered < target {
        return kept(converged.selection, converged.fee, converged.target);
    }
    // Reaching `selection_target` only keeps the change positive. The floor
    // takes the input when the new change reaches the floor. The largest
    // remainder leaves the most change, so a smaller one cannot pass if
    // this one does not.
    let Some(new_change) = change_left(covered, payments, fee) else {
        return kept(converged.selection, converged.fee, converged.target);
    };
    if new_change < floor {
        return kept(converged.selection, converged.fee, converged.target);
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

    fn rules_at(kind: fn(u64, u64) -> DustRules) -> DustRules {
        kind(
            marginal_at(RATE, 1),
            marginal_at(super::high_rung_per_weight(RATE), 1),
        )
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

    /// An output worth no more than one input's marginal fee is not taken
    /// while a larger output covers the send. The floor does not take it
    /// either: adding it leaves the change under the high rung. Red: drop
    /// the new-change check in `apply_change_floor`, and the floor-only arm
    /// takes the dust.
    #[test]
    fn an_uneconomic_output_is_not_selected_when_the_rest_can_pay() {
        let dust = 300_000_000;
        let one = fee_at(RATE, 1);
        let paid_marginal = marginal_at(RATE, 1);
        assert!(dust <= paid_marginal, "the dust does not pay for itself");
        let large = 10 * SKL;
        // The change covers the dust's own fee and stays under the high rung,
        // so the old floor check would have taken the dust.
        let payments = large - one - 500_000_000;
        let high = marginal_at(super::high_rung_per_weight(RATE), 1);
        assert!(500_000_000 < high, "the change is under the high rung");
        let built = transfer(
            &[(0, large), (1, dust)],
            payments,
            rules_at(DustRules::both),
        )
        .expect("covered");
        assert_eq!(built.selection.indices.as_slice(), &[0]);
        let without_filter = transfer(
            &[(0, large), (1, dust)],
            payments,
            DustRules::floor_only(high),
        )
        .expect("covered");
        assert_eq!(
            without_filter.selection.indices.as_slice(),
            &[0],
            "the dust cannot lift the change to the floor"
        );
    }

    /// The economic outputs miss the target, so the cover is every output.
    /// The change is still under the floor, and the largest output left
    /// cannot lift it there. The cover stands. Red: drop the new-change
    /// check in `apply_change_floor`, and the remainder is taken.
    #[test]
    fn a_fallback_whose_largest_remainder_cannot_reach_the_floor_keeps_the_cover() {
        let marginal = marginal_at(RATE, 1);
        let fourth = marginal_at(RATE, 3);
        let fifth = marginal_at(RATE, 4);
        let high = marginal_at(super::high_rung_per_weight(RATE), 1);
        let filler = fourth + 50_000_000;
        assert!(filler < marginal, "the filler is not a candidate");
        let large = 2 * SKL;
        let payments = 3 * large - fee_at(RATE, 3) + 1;
        let change = filler - 1 - fourth;
        assert!(change < high, "the cover's change is under the floor");
        let remainder = fifth - change + 100_000;
        assert!(
            remainder < filler,
            "the cover takes the filler, and the remainder is what is left"
        );
        let new_change = change + remainder - fifth;
        assert!(
            new_change >= 1 && new_change < high,
            "the remainder keeps a change and does not reach the floor"
        );
        let built = transfer(
            &[
                (0, large),
                (1, large),
                (2, large),
                (3, filler),
                (4, remainder),
            ],
            payments,
            DustRules::both(marginal, high),
        )
        .expect("the fallback covers");
        assert_eq!(built.selection.indices.as_slice(), &[0, 1, 2, 3]);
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
            rules_at(DustRules::both),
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

    /// A change above the paid rung and under the high rung takes the largest
    /// remaining output when that output lifts the change to the high rung.
    /// The rules are [`DustRules::for_transfer`]. Red: leave the floor off,
    /// and the send stays one input. A floor judged at the paid rung also
    /// stays one input, because the change is already past that rung.
    #[test]
    fn a_change_under_the_high_rung_takes_one_more_input() {
        let one = fee_at(RATE, 1);
        let paid_marginal = marginal_at(RATE, 1);
        let high = marginal_at(super::high_rung_per_weight(RATE), 1);
        let change = paid_marginal.saturating_mul(2);
        assert!(
            paid_marginal < change && change < high,
            "the change is past the paid rung and under the high rung"
        );
        let extra = high + paid_marginal;
        let large = extra + SKL;
        let payments = large - one - change;
        let rules = DustRules::for_transfer(
            &FeeRate::new(RATE).expect("non-zero"),
            &FeeRate::new(super::high_rung_per_weight(RATE)).expect("non-zero"),
            OutputCount::clamped(2),
            ProofLayers::known(4),
            &[],
        )
        .expect("the rungs quote");
        let built = transfer(&[(0, large), (1, extra)], payments, rules).expect("covered");
        assert_eq!(built.selection.indices.as_slice(), &[0, 1]);
        let left = change_left(
            built.selection.covered(),
            AtomicUnits::from_raw(payments),
            built.fee,
        )
        .expect("the cover reaches the payments and the fee");
        assert!(left >= high, "the added input reaches the high rung");
        let paid_floor = transfer(
            &[(0, large), (1, extra)],
            payments,
            DustRules::floor_only(paid_marginal),
        )
        .expect("covered");
        assert_eq!(paid_floor.selection.indices.as_slice(), &[0]);
        let no_floor = transfer(
            &[(0, large), (1, extra)],
            payments,
            DustRules::filter_only(paid_marginal),
        )
        .expect("covered");
        assert_eq!(no_floor.selection.indices.as_slice(), &[0]);
    }

    /// The economic outputs miss the payment and the filler is under the
    /// filter, but it pays for a later, cheaper input, so the send falls
    /// back to every output and builds. Red: return the filtered refusal.
    #[test]
    fn outputs_the_filter_cannot_cover_fall_back_to_every_output() {
        let filler = 600_000_000;
        let marginal = marginal_at(RATE, 1);
        let fourth = marginal_at(RATE, 3);
        assert!(filler < marginal && filler > fourth);
        let large = 2 * SKL;
        let payments = 3 * large - fee_at(RATE, 3) + 1;
        let built = transfer(
            &[(0, large), (1, large), (2, large), (3, filler)],
            payments,
            DustRules::filter_only(marginal),
        )
        .expect("the fallback covers");
        assert_eq!(built.selection.indices.as_slice(), &[0, 1, 2, 3]);
    }

    /// The filter removed nothing, so the pass has one slice. Red: select
    /// again on the same outputs after the first refusal.
    #[test]
    fn a_filter_that_keeps_every_output_selects_once() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct Calls(AtomicUsize);
        impl OutputSelector for Calls {
            type Error = OutputSelectorError;
            fn select_outputs(
                &self,
                candidates: &[OutputCandidate],
                target: AtomicUnits,
                max_inputs: usize,
            ) -> Result<SelectedOutputs, Self::Error> {
                self.0.fetch_add(1, Ordering::Relaxed);
                WalletGreedyOutputSelector.select_outputs(candidates, target, max_inputs)
            }
        }
        let calls = Calls(AtomicUsize::new(0));
        let marginal = marginal_at(RATE, 1);
        let amount = marginal + 1;
        let candidates = [candidate(0, amount), candidate(1, amount)];
        let refused = converge_transfer(
            &candidates,
            AtomicUnits::from_raw(amount.saturating_mul(3)),
            22,
            DustRules::filter_only(marginal),
            |n_in| -> Result<AtomicUnits, &'static str> {
                Ok(AtomicUnits::from_raw(fee_at(RATE, n_in)))
            },
            &calls,
        );
        assert!(refused.is_err(), "two outputs cannot cover three");
        assert_eq!(
            calls.0.load(Ordering::Relaxed),
            1,
            "the filtered slice is the full set"
        );
    }

    /// An index the economic slice does not hold is the selector's contract,
    /// and the full set is not a second chance. Red: fall back, and the
    /// honest cover of every output is returned.
    #[test]
    fn an_index_outside_the_filtered_slice_is_not_retried() {
        struct OmitsTheDust;
        impl OutputSelector for OmitsTheDust {
            type Error = OutputSelectorError;
            fn select_outputs(
                &self,
                candidates: &[OutputCandidate],
                target: AtomicUnits,
                max_inputs: usize,
            ) -> Result<SelectedOutputs, Self::Error> {
                if candidates.iter().any(|candidate| candidate.index == 7) {
                    return WalletGreedyOutputSelector
                        .select_outputs(candidates, target, max_inputs);
                }
                Ok(SelectedOutputs {
                    indices: SelectedInputs::within_limit(vec![7], max_inputs)
                        .expect("one index fits"),
                    total_covered: AtomicUnits::from_raw(10 * SKL),
                })
            }
        }
        let dust = 300_000_000;
        let marginal = marginal_at(RATE, 1);
        assert!(dust <= marginal, "the dust is outside the economic slice");
        let large = 10 * SKL;
        let payments = large - fee_at(RATE, 1) - 500_000_000;
        let refused = converge_transfer(
            &[candidate(0, large), candidate(7, dust)],
            AtomicUnits::from_raw(payments),
            22,
            DustRules::filter_only(marginal),
            |n_in| -> Result<AtomicUnits, &'static str> {
                Ok(AtomicUnits::from_raw(fee_at(RATE, n_in)))
            },
            &OmitsTheDust,
        );
        match refused {
            Err(TransferFault::Selector {
                error: OutputSelectorError::ReturnedIndicesNotSubset { offending_index },
                ..
            }) => assert_eq!(offending_index, 7),
            other => panic!("the breach was retried or lost: {other:?}"),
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
                rules_at(DustRules::both),
                quote(refuse_the_second),
                &WalletGreedyOutputSelector,
            )
            .expect("the cover stands");
            assert_eq!(built.selection.indices.as_slice(), &[0]);
            assert_eq!(built.fee.to_raw(), one);
        }
    }
}
