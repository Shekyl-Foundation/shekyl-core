// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Selector replay: an experiment. It changes no wallet default.
//!
//! The wallet selects largest-first ([`WalletGreedyOutputSelector`]). Here
//! that selector is the baseline, and one candidate is replayed beside it on
//! the send path's own parts: [`converge_selection`], [`selection_target`],
//! [`transfer_input_limit`] and the fee quote
//! ([`converge_fee`], which is what `DaemonFeeEstimator` returns).
//!
//! The candidate ([`select_gated`]) is the coin-selection research's
//! `SDA_OPP`:
//!
//! 1. An output worth less than the fee of one more input is not a candidate.
//! 2. The rest are covered largest-first, as today.
//! 3. While the wallet holds more than [`CleanupLimits::tail_above`] such
//!    outputs and the served rate is below a reference, a payment also takes
//!    up to [`CleanupLimits::extra_inputs`] of the smallest ones.
//! 4. A change under [`CleanupLimits::change_floor_marginals`] marginal fees
//!    takes one more large input.
//!
//! Every choice is a sort and a prefix, so the selection is deterministic.
//! The change stays positive: the candidate runs through
//! [`converge_selection`], whose target carries `MIN_CHANGE`. The fee is the
//! quote's, on the ladder, for the count selected.
//!
//! The baseline stays available. A step the candidate cannot cover falls back
//! to largest-first over every output, and a send whose candidate convergence
//! refuses is converged again on the baseline alone ([`build_send`]).
//!
//! The reference rate, the limits and the change floor are replay
//! parameters. None of them is ruled, and no code outside this module reads
//! them. The module is `cfg(test)`: [`fleet`] is the replay and prints the
//! report.

use std::cell::RefCell;
use std::collections::HashMap;

use shekyl_rpc_client::FeeRate;
use shekyl_tx_weight::SpendLayers;
use shekyl_units::AtomicUnits;

use super::error::OutputSelectorError;
use super::fee_convergence::{converge_selection, Converged};
use super::fee_variant::selection_target;
use super::output_selector::{
    cover_largest_first, transfer_input_limit, OutputCandidate, OutputSelector, SelectedInputs,
    SelectedOutputs, WalletGreedyOutputSelector,
};
use super::tx_fee_model::{converge_fee, InputCount, OutputCount};

mod fleet;

/// The send path's fee quote at one rate and one tree depth.
struct Quote {
    rate: FeeRate,
    layers: SpendLayers,
    memo: RefCell<HashMap<(usize, usize), u64>>,
}

impl Quote {
    fn new(per_weight: u64, layers: SpendLayers) -> Self {
        Self {
            rate: FeeRate::new(per_weight).expect("a non-zero rate"),
            layers,
            memo: RefCell::new(HashMap::new()),
        }
    }

    /// The fee of `n_in` inputs and `n_out` outputs, change included in
    /// `n_out`: the value the build's `estimate` closure returns.
    fn fee(&self, n_in: usize, n_out: usize) -> u64 {
        let (inputs, outputs) = (InputCount::clamped(n_in), OutputCount::clamped(n_out));
        assert_eq!(
            (inputs.get(), outputs.get()),
            (n_in, n_out),
            "a shape outside the fee model"
        );
        *self
            .memo
            .borrow_mut()
            .entry((n_in, n_out))
            .or_insert_with(|| {
                converge_fee(&self.rate, inputs, outputs, self.layers.as_proof(), &[], 0)
                    .expect("the fee fits in u64")
            })
    }

    /// What input `n_in + 1` adds to the fee: the difference of two quoted
    /// fees for the same outputs.
    fn marginal(&self, n_in: usize, n_out: usize) -> u64 {
        self.fee(n_in + 1, n_out) - self.fee(n_in, n_out)
    }

    /// The most inputs a transfer to `recipients` selects at this depth.
    fn derived_cap(&self, recipients: usize) -> usize {
        transfer_input_limit(recipients, Some(self.layers))
    }
}

/// The candidate's limits. Replay parameters, not ruled values.
#[derive(Clone, Copy, Debug)]
struct CleanupLimits {
    /// The most small inputs one payment adds.
    extra_inputs: usize,
    /// Cleanup runs only while the wallet holds more economic outputs than
    /// this.
    tail_above: usize,
    /// A change below this many marginal input fees takes one more large
    /// input.
    change_floor_marginals: u64,
}

impl CleanupLimits {
    /// The research's `SDA_OPP`.
    const RESEARCH: Self = Self {
        extra_inputs: 2,
        tail_above: 24,
        change_floor_marginals: 2,
    };
}

/// What the candidate reads about the send it selects for. The baseline
/// reads none of it.
struct SendContext<'a> {
    /// The sum of the payments.
    payments: u64,
    /// The with-change fee at an input count.
    fee_for: &'a dyn Fn(usize) -> u64,
    /// The served rate is below the reference.
    cleanup_open: bool,
    limits: CleanupLimits,
}

impl SendContext<'_> {
    /// The fee of one more input beside `n_in`, inside `1..max_inputs`.
    fn marginal(&self, n_in: usize, max_inputs: usize) -> u64 {
        let n_in = n_in.clamp(1, max_inputs.saturating_sub(1).max(1));
        (self.fee_for)(n_in + 1).saturating_sub((self.fee_for)(n_in))
    }
}

/// The candidate selector. A step its economic outputs cannot cover is
/// largest-first over every candidate, so its refusals are the baseline's.
fn select_gated(
    candidates: &[OutputCandidate],
    target: AtomicUnits,
    max_inputs: usize,
    context: &SendContext<'_>,
) -> Result<SelectedOutputs, OutputSelectorError> {
    match select_economic(candidates, target, max_inputs, context) {
        Some(selected) => Ok(selected),
        None => WalletGreedyOutputSelector.select_outputs(candidates, target, max_inputs),
    }
}

/// Steps 1 to 4 of the module's description. `None` when the economic
/// outputs cannot cover `target` within `max_inputs`.
fn select_economic(
    candidates: &[OutputCandidate],
    target: AtomicUnits,
    max_inputs: usize,
    context: &SendContext<'_>,
) -> Option<SelectedOutputs> {
    let floor = context.marginal(2, max_inputs);
    let mut economic: Vec<&OutputCandidate> = candidates
        .iter()
        .filter(|candidate| candidate.amount.to_raw() >= floor)
        .collect();
    economic.sort_by(|a, b| b.amount.cmp(&a.amount).then(a.index.cmp(&b.index)));

    let cover = cover_largest_first(
        economic.iter().copied(),
        |candidate| candidate.amount,
        target,
        max_inputs,
    )
    .ok()?;
    let covering = cover.chosen.len();
    let mut chosen = cover.chosen;
    let mut total = cover.total.to_raw();

    // The cover is a prefix of the ranking, so what is left is its tail.
    let mut smallest_first: Vec<&OutputCandidate> = economic[covering..].to_vec();
    smallest_first.sort_by(|a, b| a.amount.cmp(&b.amount).then(a.index.cmp(&b.index)));
    let extras = if context.cleanup_open && economic.len() > context.limits.tail_above {
        context.limits.extra_inputs
    } else {
        0
    };
    let mut added = 0;
    for candidate in &smallest_first {
        if added >= extras || chosen.len() >= max_inputs {
            break;
        }
        if candidate.amount.to_raw() < context.marginal(chosen.len(), max_inputs) {
            continue;
        }
        chosen.push(*candidate);
        total = total.checked_add(candidate.amount.to_raw())?;
        added += 1;
    }

    let owed = context
        .payments
        .saturating_add((context.fee_for)(chosen.len().max(1)));
    let change_floor = context
        .limits
        .change_floor_marginals
        .saturating_mul(context.marginal(chosen.len(), max_inputs));
    if total.saturating_sub(owed) < change_floor && chosen.len() < max_inputs {
        let largest_left = economic[covering..]
            .iter()
            .find(|candidate| chosen.iter().all(|taken| taken.index != candidate.index))
            .copied();
        if let Some(candidate) = largest_left {
            chosen.push(candidate);
            total = total.checked_add(candidate.amount.to_raw())?;
        }
    }

    let mut indices: Vec<usize> = chosen.iter().map(|candidate| candidate.index).collect();
    indices.sort_unstable();
    Some(SelectedOutputs {
        indices: SelectedInputs::within_limit(indices, max_inputs).ok()?,
        total_covered: AtomicUnits::from_raw(total),
    })
}

/// Which selector a replay runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strategy {
    /// Largest-first, as the wallet ships it.
    Baseline,
    /// [`select_gated`], with the baseline behind it.
    Candidate,
}

/// Why a send was not built. Both are the baseline's refusals.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Refusal {
    /// The outputs do not cover the payments and their fee.
    Short,
    /// The shortest cover is longer than one transaction.
    OverCap,
}

impl From<OutputSelectorError> for Refusal {
    fn from(err: OutputSelectorError) -> Self {
        match err {
            OutputSelectorError::TooManyInputs { .. } => Self::OverCap,
            _ => Self::Short,
        }
    }
}

/// One send to build.
struct SendRequest<'a> {
    /// The wallet's free outputs, by index.
    amounts: &'a [u64],
    /// The sum of the payments.
    payments: u64,
    /// How many outputs the payments take. The change is one more.
    recipients: usize,
    /// The input limit of this send.
    cap: usize,
    /// The served rate is below the reference.
    cleanup_open: bool,
}

/// A converged selection.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Built {
    /// Indices into [`SendRequest::amounts`], ascending.
    indices: Vec<usize>,
    /// The fee of this input count.
    fee: u64,
    /// The sum of the selected amounts.
    covered: u64,
    /// The candidate's convergence refused and the baseline's built this.
    rescued: bool,
}

/// The send path's selection for `request` at `quote`, by `strategy`.
fn build_send(
    strategy: Strategy,
    request: &SendRequest<'_>,
    quote: &Quote,
    limits: CleanupLimits,
) -> Result<Built, Refusal> {
    let n_out = request.recipients + 1;
    let candidates: Vec<OutputCandidate> = request
        .amounts
        .iter()
        .enumerate()
        .map(|(index, &amount)| OutputCandidate {
            index,
            amount: AtomicUnits::from_raw(amount),
        })
        .collect();
    let fee_for = |n_in: usize| quote.fee(n_in.max(1), n_out);
    let converge = |select: &dyn Fn(
        AtomicUnits,
    ) -> Result<SelectedOutputs, OutputSelectorError>|
     -> Result<Converged<SelectedOutputs>, Refusal> {
        converge_selection(
            |n_in| Ok(AtomicUnits::from_raw(fee_for(n_in))),
            |fee| {
                selection_target(AtomicUnits::from_raw(request.payments), fee)
                    .map_err(|_| Refusal::Short)
            },
            |target| select(target).map_err(Refusal::from),
            |_| Refusal::Short,
        )
    };
    let built = |converged: Converged<SelectedOutputs>, rescued: bool| Built {
        indices: converged.selection.indices.as_slice().to_vec(),
        fee: converged.fee.to_raw(),
        covered: converged.selection.total_covered.to_raw(),
        rescued,
    };
    let baseline = |target: AtomicUnits| {
        WalletGreedyOutputSelector.select_outputs(&candidates, target, request.cap)
    };
    match strategy {
        Strategy::Baseline => converge(&baseline).map(|converged| built(converged, false)),
        Strategy::Candidate => {
            let context = SendContext {
                payments: request.payments,
                fee_for: &fee_for,
                cleanup_open: request.cleanup_open,
                limits,
            };
            let gated =
                |target: AtomicUnits| select_gated(&candidates, target, request.cap, &context);
            match converge(&gated) {
                Ok(converged) => Ok(built(converged, false)),
                Err(_) => converge(&baseline).map(|converged| built(converged, true)),
            }
        }
    }
}

/// SplitMix64: the replay's only randomness, so a seed names a run.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// A value in `lo..=hi`.
    fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.next() % (hi - lo + 1)
    }

    /// An index below `len`.
    fn index(&mut self, len: usize) -> usize {
        usize::try_from(self.next() % (len as u64)).expect("below a usize")
    }

    /// True `numerator` times in `denominator`.
    fn chance(&mut self, numerator: u64, denominator: u64) -> bool {
        self.next() % denominator < numerator
    }

    /// A value in the open interval (0, 1).
    fn unit(&mut self) -> f64 {
        let high = u32::try_from(self.next() >> 32).expect("32 bits");
        (f64::from(high) + 0.5) / 4_294_967_296.0
    }

    /// A standard normal draw (Box-Muller).
    fn normal(&mut self) -> f64 {
        let (u, v) = (self.unit(), self.unit());
        (-2.0 * u.ln()).sqrt() * (std::f64::consts::TAU * v).cos()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SKL: u64 = 1_000_000_000;
    /// The rate the research fitted to the stress network's fees.
    const RATE: u64 = 92_757;

    fn depth4() -> Quote {
        Quote::new(RATE, SpendLayers::known(4))
    }

    fn request(amounts: &[u64], payments: u64, cap: usize, cleanup_open: bool) -> SendRequest<'_> {
        SendRequest {
            amounts,
            payments,
            recipients: 1,
            cap,
            cleanup_open,
        }
    }

    fn build(
        strategy: Strategy,
        amounts: &[u64],
        payments: u64,
        cleanup_open: bool,
    ) -> Result<Built, Refusal> {
        let quote = depth4();
        build_send(
            strategy,
            &request(amounts, payments, quote.derived_cap(1), cleanup_open),
            &quote,
            CleanupLimits::RESEARCH,
        )
    }

    /// The replay prices with the send path's quote. The research priced
    /// with a table of weights dumped at a fee of zero, so its one-input fee
    /// is 1_322_252_000: the send path's fee also pays for the four bytes
    /// more its own encoding takes. Every input count's fee here is that
    /// much above the research's, so the marginal fees of inputs two to
    /// eight at depth 4 are the research's.
    #[test]
    fn the_quote_is_the_send_paths_and_its_marginals_are_the_researchs() {
        let quote = depth4();
        assert_eq!(quote.fee(1, 2), 1_322_623_000);
        let marginals: Vec<u64> = (1..8).map(|n_in| quote.marginal(n_in, 2)).collect();
        assert_eq!(
            marginals,
            [
                687_143_000,
                627_780_000,
                556_542_000,
                568_415_000,
                645_588_000,
                520_924_000,
                621_843_000
            ]
        );
        assert_eq!(quote.derived_cap(1), 22);
    }

    /// A wallet of thirty 5 SKL outputs and three small ones.
    fn tail_wallet() -> Vec<u64> {
        let mut amounts = vec![5 * SKL; 30];
        amounts.extend([SKL, 900_000_000, 300_000_000]);
        amounts
    }

    /// With the rate at or above the reference the candidate adds no small
    /// input. Where the change is over the floor as well, it selects what
    /// largest-first selects.
    #[test]
    fn a_closed_gate_selects_the_baseline() {
        let amounts = tail_wallet();
        let baseline = build(Strategy::Baseline, &amounts, SKL, false).expect("covered");
        let candidate = build(Strategy::Candidate, &amounts, SKL, false).expect("covered");
        assert_eq!(candidate, baseline);
        assert_eq!(baseline.indices.len(), 1);
    }

    /// With the gate open and a tail over the limit, a payment takes the two
    /// smallest outputs that pay for themselves. The 0.3 SKL output is worth
    /// less than one more input and is never taken.
    #[test]
    fn an_open_gate_adds_the_two_smallest_economic_outputs() {
        let amounts = tail_wallet();
        let built = build(Strategy::Candidate, &amounts, SKL, true).expect("covered");
        assert_eq!(built.indices, [0, 30, 31]);
        assert!(!built.rescued);
        let quote = depth4();
        assert_eq!(built.fee, quote.fee(3, 2));
        assert!(built.covered > SKL + built.fee, "a change output");
    }

    /// A finding, pinned. The cleanup inputs do not count toward the cover.
    /// Paying 3 SKL, the first pass takes one 5 SKL output and the two small
    /// ones, which cover the payment at their own three-input fee. The loop
    /// selects again at that fee, the cover of the higher target is two
    /// 5 SKL outputs, and the two small ones are added to those: four inputs
    /// where three were enough.
    #[test]
    fn cleanup_inputs_do_not_count_toward_the_cover() {
        let amounts = tail_wallet();
        let quote = depth4();
        let three = 5 * SKL + SKL + 900_000_000;
        assert!(three > 3 * SKL + quote.fee(3, 2), "three inputs cover");
        let built = build(Strategy::Candidate, &amounts, 3 * SKL, true).expect("covered");
        assert_eq!(built.indices, [0, 1, 30, 31]);
        assert_eq!(built.fee, quote.fee(4, 2));
    }

    /// A tail at the limit is not over it: no cleanup.
    #[test]
    fn a_tail_at_the_limit_is_left_alone() {
        let mut amounts = vec![5 * SKL; 22];
        amounts.extend([SKL, 900_000_000]);
        assert_eq!(amounts.len(), CleanupLimits::RESEARCH.tail_above);
        let built = build(Strategy::Candidate, &amounts, SKL, true).expect("covered");
        assert_eq!(built.indices.len(), 1);
    }

    /// A cover that would leave a change under two marginal fees takes the
    /// next largest output as well.
    #[test]
    fn a_small_change_takes_one_more_large_input() {
        let quote = depth4();
        let amounts = [10 * SKL, 8 * SKL, 6 * SKL];
        let payments = 10 * SKL - quote.fee(1, 2) - 1_000;
        let baseline = build(Strategy::Baseline, &amounts, payments, false).expect("covered");
        assert_eq!(baseline.indices, [0]);
        let candidate = build(Strategy::Candidate, &amounts, payments, false).expect("covered");
        assert_eq!(candidate.indices, [0, 1]);
    }

    /// The order the outputs are listed in does not change the selection.
    #[test]
    fn the_selection_does_not_depend_on_the_listing_order() {
        let mut rng = Rng(7);
        let amounts: Vec<u64> = (0..60).map(|_| rng.range(SKL / 10, 6 * SKL)).collect();
        let reversed: Vec<u64> = amounts.iter().rev().copied().collect();
        let picked = |listed: &[u64]| {
            let built = build(Strategy::Candidate, listed, 9 * SKL, true).expect("covered");
            let mut values: Vec<u64> = built.indices.iter().map(|&index| listed[index]).collect();
            values.sort_unstable();
            (values, built.fee)
        };
        assert_eq!(picked(&amounts), picked(&reversed));
    }

    /// Over wallets of every mix of sizes, with the gate open and closed and
    /// at the legacy and the derived cap: every send the baseline builds, the
    /// candidate builds, inside the cap, from distinct outputs of the wallet,
    /// at the quote's fee for its count, with a change of at least one unit.
    /// A send neither builds is refused for the baseline's reason.
    #[test]
    fn the_candidate_builds_every_send_the_baseline_builds() {
        let quote = depth4();
        let mut rng = Rng(0x00C0_FFEE);
        let (mut both, mut differ, mut refused) = (0u32, 0u32, 0u32);
        for case in 0..4_000u32 {
            let outputs = rng.index(70) + 1;
            let ceiling = [SKL / 2, 2 * SKL, 20 * SKL][rng.index(3)];
            let amounts: Vec<u64> = (0..outputs).map(|_| rng.range(1, ceiling)).collect();
            let payments = rng.range(1_000_000, 30 * SKL);
            let cap = if case % 2 == 0 {
                8
            } else {
                quote.derived_cap(1)
            };
            let open = rng.chance(1, 2);
            let request = request(&amounts, payments, cap, open);
            let limits = CleanupLimits::RESEARCH;
            let baseline = build_send(Strategy::Baseline, &request, &quote, limits);
            let candidate = build_send(Strategy::Candidate, &request, &quote, limits);
            match (baseline, candidate) {
                (Ok(baseline), Ok(candidate)) => {
                    both += 1;
                    differ += u32::from(candidate.indices != baseline.indices);
                    assert!(candidate.indices.len() <= cap, "case {case}");
                    assert!(
                        candidate.indices.windows(2).all(|pair| pair[0] < pair[1]),
                        "case {case}: distinct outputs"
                    );
                    let sum: u64 = candidate.indices.iter().map(|&index| amounts[index]).sum();
                    assert_eq!(sum, candidate.covered, "case {case}");
                    assert_eq!(
                        candidate.fee,
                        quote.fee(candidate.indices.len(), 2),
                        "case {case}"
                    );
                    assert!(sum > payments + candidate.fee, "case {case}: no change");
                }
                (Err(baseline), Err(candidate)) => {
                    refused += 1;
                    assert_eq!(baseline, candidate, "case {case}");
                }
                (baseline, candidate) => {
                    panic!("case {case}: baseline {baseline:?}, candidate {candidate:?}")
                }
            }
        }
        // The sweep reached each of its subjects.
        assert!(
            both > 500 && differ > 100 && refused > 100,
            "{both} {differ} {refused}"
        );
    }
}
