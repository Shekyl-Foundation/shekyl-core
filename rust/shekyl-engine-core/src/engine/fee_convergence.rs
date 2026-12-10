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

use shekyl_rpc_client::FeeRate;
use shekyl_units::AtomicUnits;

use super::error::{OutputSelectorError, SendError};
use super::fee_variant::{change_left, selection_target};
use super::output_selector::{OutputCandidate, SelectedInputs, SelectedOutputs};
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

/// Select for a transfer with the two dust rules, above [`OutputSelector`].
///
/// The economic filter drops outputs worth no more than one input's marginal
/// fee at the rung the send pays, and covers largest-first from the rest
/// through `select`. When those outputs cannot cover, the same `select` runs
/// over every output, so the filter never refuses a send today's selector
/// would build.
///
/// The change floor runs once, on the converged cover. A change under one
/// input's marginal fee at the high rung takes the largest remaining output
/// of the set that covered, when one is left and the selection still covers
/// [`selection_target`] at the new fee. The added input is part of that
/// cover: it is not applied inside `select`, where the next pass would treat
/// it as outside the cover. No remaining output, or one that would not leave
/// the change positive, keeps the cover.
///
/// # Errors
///
/// Whatever `fee_for`, `select` or `short` returns, and `reject` for a target
/// that does not fit in `u64`.
// The closures are the caller's error policy. Folding them into a struct
// would not name fewer decisions; it would name the same nine in a literal.
#[allow(clippy::too_many_arguments)]
pub(crate) fn converge_transfer<E>(
    candidates: &[OutputCandidate],
    payments: AtomicUnits,
    max_inputs: usize,
    rules: DustRules,
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
    mut select: impl FnMut(
        &[OutputCandidate],
        AtomicUnits,
    ) -> Result<SelectedOutputs, OutputSelectorError>,
    mut map_err: impl FnMut(OutputSelectorError, AtomicUnits) -> E,
    short: impl Fn(AtomicUnits) -> E,
    reject: impl Fn(SendError) -> E,
) -> Result<Converged<SelectedOutputs>, E> {
    let mut covered_from = candidates.to_vec();
    let converged = converge_selection(
        &fee_for,
        |fee| selection_target(payments, fee).map_err(&reject),
        |target| {
            let (selection, pool) = select_pool(
                candidates,
                target,
                rules.marginal_paid,
                &mut select,
                &mut map_err,
            )?;
            covered_from = pool;
            Ok(selection)
        },
        &short,
    )?;
    apply_change_floor(
        converged,
        &covered_from,
        payments,
        max_inputs,
        rules.marginal_high,
        &fee_for,
        &reject,
    )
}

/// The cover of `target`, and the outputs it was drawn from.
///
/// With a marginal fee, the economic outputs are tried first. Their refusal
/// for coverage falls through to every output; any other refusal is returned.
fn select_pool<E>(
    candidates: &[OutputCandidate],
    target: AtomicUnits,
    marginal_paid: Option<u64>,
    select: &mut impl FnMut(
        &[OutputCandidate],
        AtomicUnits,
    ) -> Result<SelectedOutputs, OutputSelectorError>,
    map_err: &mut impl FnMut(OutputSelectorError, AtomicUnits) -> E,
) -> Result<(SelectedOutputs, Vec<OutputCandidate>), E> {
    if let Some(marginal) = marginal_paid {
        let economic: Vec<OutputCandidate> = candidates
            .iter()
            .copied()
            .filter(|candidate| candidate.amount.to_raw() > marginal)
            .collect();
        match select(&economic, target) {
            Ok(selection) => return Ok((selection, economic)),
            Err(err) if coverage_refusal(&err) => {}
            Err(err) => return Err(map_err(err, target)),
        }
    }
    select(candidates, target)
        .map(|selection| (selection, candidates.to_vec()))
        .map_err(|err| map_err(err, target))
}

fn apply_change_floor<E>(
    converged: Converged<SelectedOutputs>,
    pool: &[OutputCandidate],
    payments: AtomicUnits,
    max_inputs: usize,
    marginal_high: Option<u64>,
    fee_for: impl Fn(usize) -> Result<AtomicUnits, E>,
    reject: impl Fn(SendError) -> E,
) -> Result<Converged<SelectedOutputs>, E> {
    let Some(floor) = marginal_high else {
        return Ok(converged);
    };
    let Some(change) = change_left(converged.selection.covered(), payments, converged.fee) else {
        return Ok(converged);
    };
    if change >= floor {
        return Ok(converged);
    }
    let taken: Vec<usize> = converged.selection.indices.as_slice().to_vec();
    let extra = pool
        .iter()
        .filter(|candidate| !taken.contains(&candidate.index))
        .max_by(|left, right| {
            left.amount
                .cmp(&right.amount)
                .then(right.index.cmp(&left.index))
        });
    let Some(extra) = extra else {
        return Ok(converged);
    };
    let count = converged.selection.input_count().saturating_add(1);
    if count > max_inputs {
        return Ok(converged);
    }
    let fee = fee_for(count)?;
    let Some(covered) = converged.selection.covered().checked_add(extra.amount) else {
        return Ok(converged);
    };
    let target = selection_target(payments, fee).map_err(reject)?;
    if covered < target {
        return Ok(converged);
    }
    let mut indices = taken;
    indices.push(extra.index);
    indices.sort_unstable();
    let indices = SelectedInputs::within_limit(indices, max_inputs)
        .expect("the added input was checked against the cap");
    Ok(Converged {
        selection: SelectedOutputs {
            indices,
            total_covered: covered,
        },
        fee,
        target,
    })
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

    use super::super::output_selector::{
        OutputCandidate, OutputSelector, WalletGreedyOutputSelector,
    };
    use super::super::tx_fee_model::{converge_fee, InputCount, OutputCount};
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

    fn rules_at(kind: fn(u64, u64) -> DustRules) -> DustRules {
        let paid = fee_at(RATE, 2) - fee_at(RATE, 1);
        let high = fee_at(super::high_rung_per_weight(RATE), 2)
            - fee_at(super::high_rung_per_weight(RATE), 1);
        kind(paid, high)
    }

    fn transfer(
        amounts: &[(usize, u64)],
        payments: u64,
        rules: DustRules,
    ) -> Result<Converged<SelectedOutputs>, &'static str> {
        let candidates: Vec<OutputCandidate> = amounts
            .iter()
            .map(|&(index, amount)| candidate(index, amount))
            .collect();
        converge_transfer(
            &candidates,
            AtomicUnits::from_raw(payments),
            22,
            rules,
            |n_in| Ok(AtomicUnits::from_raw(fee_at(RATE, n_in))),
            |pool, target| WalletGreedyOutputSelector.select_outputs(pool, target, 22),
            |err, _| match err {
                OutputSelectorError::TooManyInputs { .. } => "over cap",
                _ => "short",
            },
            |_| "short",
            |_| "overflow",
        )
    }

    /// An output worth no more than one input's marginal fee is not taken
    /// while a larger output covers the send, even though the change is under
    /// the high rung and the floor would otherwise take whatever is left.
    /// Red: stop filtering, and the dust output is the one input added.
    #[test]
    fn an_uneconomic_output_is_not_selected_when_the_rest_can_pay() {
        let dust = 300_000_000;
        let one = fee_at(RATE, 1);
        assert!(
            dust <= fee_at(RATE, 2) - one,
            "the dust does not pay for itself"
        );
        let large = 10 * SKL;
        // Enough change that the dust still covers the second input's fee, so
        // a floor with no filter would take it, and under the high rung.
        let payments = large - one - 500_000_000;
        let high = fee_at(super::high_rung_per_weight(RATE), 2)
            - fee_at(super::high_rung_per_weight(RATE), 1);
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
            &[0, 1],
            "removing the filter lets the floor take the dust"
        );
    }

    /// A change under the high rung takes the largest remaining output.
    /// Red: leave the floor off, and the send stays one input.
    #[test]
    fn a_change_under_the_high_rung_takes_one_more_input() {
        let one = fee_at(RATE, 1);
        let large = 10 * SKL;
        let payments = large - one - 1_000;
        let built = transfer(
            &[(0, large), (1, 8 * SKL)],
            payments,
            rules_at(DustRules::both),
        )
        .expect("covered");
        assert_eq!(built.selection.indices.as_slice(), &[0, 1]);
        assert!(built.selection.covered().to_raw() > payments + built.fee.to_raw());
        let no_floor = transfer(
            &[(0, large), (1, 8 * SKL)],
            payments,
            DustRules::filter_only(fee_at(RATE, 2) - one),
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
        let marginal = fee_at(RATE, 2) - fee_at(RATE, 1);
        let fourth = fee_at(RATE, 4) - fee_at(RATE, 3);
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
}
