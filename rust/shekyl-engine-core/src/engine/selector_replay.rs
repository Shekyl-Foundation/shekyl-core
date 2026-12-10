// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Selector replay: largest-first against the two dust rules the send path
//! ships ([`converge_transfer`]).
//!
//! The baseline is [`WalletGreedyOutputSelector`] through
//! [`converge_selection`], which is how the wallet selected before the rules.
//! The rules are the filter alone, the change floor alone, and both, each
//! through [`converge_transfer`] and [`input_marginal_fee`]. The rate-triggered
//! cleanup (a gate, a public fee reference, up to two smallest inputs, a
//! 24-output trigger) is not here: it was rejected.
//!
//! [`fleet`] runs the four and prints the report. The module is `cfg(test)`.

use std::cell::RefCell;
use std::collections::HashMap;

use shekyl_rpc_client::FeeRate;
use shekyl_tx_weight::SpendLayers;
use shekyl_units::AtomicUnits;

use super::error::OutputSelectorError;
use super::fee_convergence::{
    converge_selection, converge_transfer, high_rung_per_weight, Converged, DustRules,
    TransferFault,
};
use super::fee_variant::selection_target;
use super::output_selector::{
    transfer_input_limit, OutputCandidate, OutputSelector, SelectedOutputs,
    WalletGreedyOutputSelector,
};
use super::tx_fee_model::{converge_fee, input_marginal_fee, InputCount, OutputCount};

mod fleet;

/// The send path's fee quote at one served rate, its high rung, and one depth.
struct Quote {
    rate: FeeRate,
    /// The high rung beside [`Self::rate`], from [`high_rung_per_weight`].
    high: FeeRate,
    layers: SpendLayers,
    memo: RefCell<HashMap<(usize, usize), u64>>,
}

impl Quote {
    fn new(per_weight: u64, layers: SpendLayers) -> Self {
        Self {
            rate: FeeRate::new(per_weight).expect("a non-zero rate"),
            high: FeeRate::new(high_rung_per_weight(per_weight)).expect("a non-zero high rung"),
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

    /// What input `n_in + 1` adds to the fee, through [`input_marginal_fee`].
    fn marginal(&self, n_in: usize, n_out: usize) -> u64 {
        input_marginal_fee(
            &self.rate,
            InputCount::clamped(n_in),
            OutputCount::clamped(n_out),
            self.layers.as_proof(),
            &[],
        )
        .expect("the fee fits in u64")
    }

    /// One input's marginal fee at the rung the send pays, and at the high rung.
    fn thresholds(&self, n_out: usize) -> (u64, u64) {
        let at = |rate: &FeeRate| {
            input_marginal_fee(
                rate,
                InputCount::clamped(1),
                OutputCount::clamped(n_out),
                self.layers.as_proof(),
                &[],
            )
            .expect("the fee fits in u64")
        };
        (at(&self.rate), at(&self.high))
    }

    /// The most inputs a transfer to `recipients` selects at this depth.
    fn derived_cap(&self, recipients: usize) -> usize {
        transfer_input_limit(recipients, Some(self.layers), &[])
    }
}

/// Which selector a replay runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Strategy {
    /// Largest-first, as the wallet selected before the two rules.
    Baseline,
    /// The economic filter, with no change floor.
    Filter,
    /// The change floor, with no filter.
    Floor,
    /// Both rules, as a send applies them.
    Both,
}

impl Strategy {
    fn rules(self, paid: u64, high: u64) -> Option<DustRules> {
        match self {
            Self::Baseline => None,
            Self::Filter => Some(DustRules::filter_only(paid)),
            Self::Floor => Some(DustRules::floor_only(high)),
            Self::Both => Some(DustRules::both(paid, high)),
        }
    }
}

/// Why a send was not built.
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
}

/// The send path's selection for `request` at `quote`, by `strategy`.
fn build_send(
    strategy: Strategy,
    request: &SendRequest<'_>,
    quote: &Quote,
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
    let built = |converged: Converged<SelectedOutputs>| Built {
        indices: converged.selection.indices.as_slice().to_vec(),
        fee: converged.fee.to_raw(),
        covered: converged.selection.total_covered.to_raw(),
    };
    let select = |pool: &[OutputCandidate], target: AtomicUnits| {
        WalletGreedyOutputSelector.select_outputs(pool, target, request.cap)
    };
    let (paid, high) = quote.thresholds(n_out);
    let converged = match strategy.rules(paid, high) {
        None => converge_selection(
            |n_in| Ok(AtomicUnits::from_raw(fee_for(n_in))),
            |fee| {
                selection_target(AtomicUnits::from_raw(request.payments), fee)
                    .map_err(|_| Refusal::Short)
            },
            |target| select(&candidates, target).map_err(Refusal::from),
            |_| Refusal::Short,
        ),
        Some(rules) => converge_transfer(
            &candidates,
            AtomicUnits::from_raw(request.payments),
            request.cap,
            rules,
            |n_in| -> Result<AtomicUnits, Refusal> { Ok(AtomicUnits::from_raw(fee_for(n_in))) },
            &WalletGreedyOutputSelector,
        )
        .map_err(|fault| match fault {
            TransferFault::Selector { error, .. } => Refusal::from(error),
            TransferFault::Short(_) => Refusal::Short,
            // The quote is `converge_fee`, which fits, and the target is the
            // payments plus that fee. Neither overflows for a replayed send.
            TransferFault::Fee(_) | TransferFault::Target(_) => {
                unreachable!("the replay's fee and target fit in u64")
            }
        }),
    }?;
    Ok(built(converged))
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

    fn request(amounts: &[u64], payments: u64, cap: usize) -> SendRequest<'_> {
        SendRequest {
            amounts,
            payments,
            recipients: 1,
            cap,
        }
    }

    fn build(strategy: Strategy, amounts: &[u64], payments: u64) -> Result<Built, Refusal> {
        let quote = depth4();
        build_send(
            strategy,
            &request(amounts, payments, quote.derived_cap(1)),
            &quote,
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

    /// A change under the high rung takes one more large input when that
    /// input lifts the change to the floor, and the fee is the quote for
    /// that count. Red: the floor off, and the send stays the one input
    /// largest-first takes.
    #[test]
    fn a_small_change_takes_one_more_large_input() {
        let quote = depth4();
        let (_paid, high) = quote.thresholds(2);
        let extra = high + quote.marginal(1, 2);
        let large = extra + SKL;
        let amounts = [large, extra, extra / 2];
        let payments = large - quote.fee(1, 2) - 1_000;
        let baseline = build(Strategy::Baseline, &amounts, payments).expect("covered");
        assert_eq!(baseline.indices, [0]);
        let both = build(Strategy::Both, &amounts, payments).expect("covered");
        assert_eq!(both.indices, [0, 1]);
        assert_eq!(both.fee, quote.fee(2, 2));
    }

    /// The order the outputs are listed in does not change the selection.
    #[test]
    fn the_selection_does_not_depend_on_the_listing_order() {
        let mut rng = Rng(7);
        let amounts: Vec<u64> = (0..60).map(|_| rng.range(SKL / 10, 6 * SKL)).collect();
        let reversed: Vec<u64> = amounts.iter().rev().copied().collect();
        let picked = |listed: &[u64]| {
            let built = build(Strategy::Both, listed, 9 * SKL).expect("covered");
            let mut values: Vec<u64> = built.indices.iter().map(|&index| listed[index]).collect();
            values.sort_unstable();
            (values, built.fee)
        };
        assert_eq!(picked(&amounts), picked(&reversed));
    }

    /// Over 4,000 wallets, at the legacy and the derived cap: the filter, the
    /// floor and both build every send largest-first builds from the same
    /// outputs, inside the cap, at the quote's fee, with a positive change.
    /// A send none of them builds is refused for the baseline's reason.
    #[test]
    fn the_shipped_rules_build_every_send_largest_first_builds() {
        let quote = depth4();
        let mut rng = Rng(0x00C0_FFEE);
        let mut covered = [0u32; 3];
        let mut differ = [0u32; 3];
        let mut refused = 0u32;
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
            let request = request(&amounts, payments, cap);
            let baseline = build_send(Strategy::Baseline, &request, &quote);
            for (slot, strategy) in [Strategy::Filter, Strategy::Floor, Strategy::Both]
                .into_iter()
                .enumerate()
            {
                let ruled = build_send(strategy, &request, &quote);
                match (&baseline, &ruled) {
                    (Ok(baseline), Ok(ruled)) => {
                        covered[slot] += 1;
                        differ[slot] += u32::from(ruled.indices != baseline.indices);
                        assert!(ruled.indices.len() <= cap, "case {case} {strategy:?}");
                        assert!(
                            ruled.indices.windows(2).all(|pair| pair[0] < pair[1]),
                            "case {case} {strategy:?}: distinct outputs"
                        );
                        let sum: u64 = ruled.indices.iter().map(|&index| amounts[index]).sum();
                        assert_eq!(sum, ruled.covered, "case {case} {strategy:?}");
                        assert_eq!(
                            ruled.fee,
                            quote.fee(ruled.indices.len(), 2),
                            "case {case} {strategy:?}"
                        );
                        assert!(sum > payments + ruled.fee, "case {case}: no change");
                    }
                    (Err(baseline), Err(ruled)) => {
                        refused += u32::from(slot == 0);
                        assert_eq!(baseline, ruled, "case {case} {strategy:?}");
                    }
                    (baseline, ruled) => {
                        panic!("case {case} {strategy:?}: baseline {baseline:?}, rules {ruled:?}")
                    }
                }
            }
        }
        assert!(
            covered.iter().all(|n| *n > 500) && refused > 100 && differ[2] > 0,
            "covered {covered:?} differ {differ:?} refused {refused}"
        );
    }
}
