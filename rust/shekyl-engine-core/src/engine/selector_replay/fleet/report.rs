// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The fleet report, as markdown. The simulator owns the runs; this module
//! only lays their figures into the two tables of each section.
//!
//! A cell's name is four columns — workload, fees, held sends, input cap —
//! and each is its own field. One string with the separators inside it would
//! still fill the header, and a later separator in a label would shift every
//! column after it.

use std::collections::BTreeMap;
use std::fmt::Write as _;

use super::{
    count, rates_at, real, Cap, Cell, Fees, Held, Outcome, Row, Workload, FUND_AMOUNT,
    FUND_OUTPUTS, LEGACY_CAP, REFERENCE_RATE, RELEASE_AFTER_SLOTS, SEEDS, SKL, SLOTS_PER_WALLET,
    WALLETS,
};

/// Ten per-thousand sends are one percent, so dividing a per-thousand rate
/// by this splits it into whole percents and tenths: 25 is 2.5%.
const PER_THOUSAND_PER_PERCENT: u64 = 10;

/// The input count that covers this percentage of delivered sends.
const P95_PERCENT: u64 = 95;

/// The smallest input count whose cumulative sends reach `percent` of the
/// delivered sends, by the ceiling of that rank. A count that lands exactly
/// on the rank is the one that covers it.
fn input_count_covering(inputs: &BTreeMap<usize, u64>, percent: u64) -> usize {
    let sends: u64 = inputs.values().sum();
    if sends == 0 {
        return 0;
    }
    let rank = sends.saturating_mul(percent).saturating_add(PERCENT - 1) / PERCENT;
    let mut seen = 0;
    inputs
        .iter()
        .find_map(|(&count, &n)| {
            seen += n;
            (seen >= rank).then_some(count)
        })
        .unwrap_or(0)
}

/// One hundred, for a percentage.
const PERCENT: u64 = 100;

/// The four columns that name a cell, in the order both tables print them.
struct CellColumns {
    workload: &'static str,
    fees: &'static str,
    held: String,
    cap: String,
}

fn cell_columns(cell: Cell) -> CellColumns {
    let workload = match cell.workload {
        Workload::Driver => "driver",
        Workload::Payments => "payments",
    };
    let fees = match cell.fees {
        Fees::Flat => "flat",
        Fees::Alternating => "alternating",
        Fees::Low => "low",
    };
    let depth = cell.depth;
    let cap = match cell.cap {
        Cap::Legacy => format!("{LEGACY_CAP} at depth {depth}"),
        Cap::Derived => {
            let cap = rates_at(depth).reference.derived_cap(1);
            format!("{cap} at depth {depth}")
        }
    };
    CellColumns {
        workload,
        fees,
        held: held_column(cell.held),
        cap,
    }
}

fn held_column(held: Held) -> String {
    match held {
        Held::None => "none".to_owned(),
        Held::Forever(per_thousand) => format!("{} kept", per_thousand_as_percent(per_thousand)),
        Held::Released(per_thousand) => {
            format!("{} released", per_thousand_as_percent(per_thousand))
        }
    }
}

/// A per-thousand rate as a percentage to one decimal.
fn per_thousand_as_percent(per_thousand: u64) -> String {
    format!(
        "{}.{}%",
        per_thousand / PER_THOUSAND_PER_PERCENT,
        per_thousand % PER_THOUSAND_PER_PERCENT
    )
}

/// `part` as a percentage of `whole`. No delivered sends is an empty share,
/// and the table prints that as zero rather than leaving the cell blank.
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        (real(PERCENT) * real(part)) / real(whole)
    }
}

/// The whole report: the fleet's shape, the fee at each depth, then each
/// section's two tables.
pub(super) fn render(sections: &[(&'static str, Vec<Cell>)], rows: &[Row]) -> String {
    let mut out = String::new();
    write_preamble(&mut out);
    for (title, cells) in sections {
        write_section(&mut out, title, cells, rows);
    }
    out
}

fn write_preamble(out: &mut String) {
    let fund_skl = FUND_AMOUNT / SKL;
    writeln!(
        out,
        "# Selector replay\n\n\
         {WALLETS} wallets, {FUND_OUTPUTS} outputs of {fund_skl} SKL each, {SLOTS_PER_WALLET} \
         slots a wallet. A count is the mean of {SEEDS} seeds with its min and max beside it, \
         and an amount in SKL is the same. The one-input share and the entropy are per seed the \
         same way; the other input-count shares pool the seeds. The reference rate is \
         {REFERENCE_RATE} atomic units per weight \
         unit, and the high rung is that rate scaled by the shipped ladder's high over standard \
         at the neutral state. Scanner dust is the wallet's dust threshold. Under marginal is an \
         output worth no more than one more input's fee at the reference rate, which the send \
         filter does not offer. A released send holds its inputs for {RELEASE_AFTER_SLOTS} slots.\n"
    )
    .expect("a string");
    out.push_str(
        "| depth | 1-input, 2-output fee | marginal fee of input 2 | input cap, 1 recipient | 8 \
         recipients | 15 recipients |\n|---|---|---|---|---|---|\n",
    );
    for depth in [2, 4, 8, 14] {
        let quote = rates_at(depth).reference;
        writeln!(
            out,
            "| {depth} | {} | {} | {} | {} | {} |",
            quote.fee(1, 2),
            quote.marginal(1, 2),
            quote.derived_cap(1),
            quote.derived_cap(8),
            quote.derived_cap(15),
        )
        .expect("a string");
    }
}

/// The two tables of one section: what happened, and the input counts an
/// observer of the chain sees.
fn write_section(out: &mut String, title: &str, cells: &[Cell], rows: &[Row]) {
    writeln!(out, "\n## {title}\n").expect("a string");
    write_outcomes(out, cells, rows);
    write_input_counts(out, cells, rows);
}

fn write_outcomes(out: &mut String, cells: &[Cell], rows: &[Row]) {
    out.push_str(
        "| workload | fees | held sends | input cap | selector | completed | over cap | short \
         | unaffordable | unplanned | held | released | no large output | no send | outputs \
         | scanner dust | scanner dust SKL | under 1-input fee | under marginal | fees SKL \
         | fees vs baseline |\n\
         |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for cell in cells {
        let mut baseline_fees = None;
        for row in rows.iter().filter(|row| row.cell == *cell) {
            let fees = row.mean(|run| run.fees);
            let against = match baseline_fees {
                None => {
                    baseline_fees = Some(fees);
                    String::new()
                }
                Some(baseline) => {
                    format!("{:+.1}%", real(PERCENT) * (fees - baseline) / baseline)
                }
            };
            let CellColumns {
                workload,
                fees: fee_label,
                held,
                cap,
            } = cell_columns(*cell);
            writeln!(
                out,
                "| {workload} | {fee_label} | {held} | {cap} | {:?} | {} | {} | {} | {} | {} \
                 | {} | {} | {} | {} | {} | {} | {} | {} | {} | {} | {against} |",
                row.strategy,
                row.band(|run| run.completed),
                row.band(|run| run.over_cap),
                row.band(|run| run.short),
                row.band(|run| run.unaffordable),
                row.band(|run| run.unplanned),
                row.band(|run| run.held),
                row.band(|run| run.released),
                row.band(|run| run.no_large_output),
                row.band(|run| run.no_send),
                row.band(|run| run.outputs),
                row.band(|run| run.dust),
                skl_band(row, |run| run.dust_value),
                row.band(|run| run.below_send_fee),
                row.band(|run| run.under_marginal),
                skl_band(row, |run| run.fees),
            )
            .expect("a string");
        }
    }
}

fn write_input_counts(out: &mut String, cells: &[Cell], rows: &[Row]) {
    out.push_str(
        "\n| workload | fees | held sends | input cap | selector | mean inputs | p95 | max \
         | modal | 1 input | 2 | 3 | 4 | 5 to 8 | 9 or more | entropy bits |\n\
         |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
    );
    for row in rows.iter().filter(|row| cells.contains(&row.cell)) {
        let inputs = row.inputs();
        let sends: u64 = inputs.values().sum();
        let within = |low: usize, high: usize| {
            percent(inputs.range(low..=high).map(|(_, &n)| n).sum(), sends)
        };
        let weighted: u64 = inputs.iter().map(|(&k, &n)| count(k) * n).sum();
        let p95 = input_count_covering(&inputs, P95_PERCENT);
        let modal = inputs
            .iter()
            .max_by_key(|&(&k, &n)| (n, std::cmp::Reverse(k)))
            .map_or(0, |(&k, _)| k);
        let one_inputs: Vec<f64> = row.runs.iter().map(one_input_share).collect();
        let entropies: Vec<f64> = row.runs.iter().map(entropy_bits).collect();
        let entropy = entropy_of(inputs.values().copied(), sends);
        let CellColumns {
            workload,
            fees,
            held,
            cap,
        } = cell_columns(row.cell);
        writeln!(
            out,
            "| {workload} | {fees} | {held} | {cap} | {:?} | {:.2} | {p95} | {} | {modal} | {}% \
             | {:.1}% | {:.1}% | {:.1}% | {:.1}% | {:.1}% | {entropy:.2} ({}) |",
            row.strategy,
            real(weighted) / real(sends.max(1)),
            inputs.keys().next_back().copied().unwrap_or(0),
            spread(&one_inputs),
            within(2, 2),
            within(3, 3),
            within(4, 4),
            within(5, 8),
            within(9, usize::MAX),
            spread(&entropies),
        )
        .expect("a string");
    }
}

/// `mean (min–max)` of an atomic-unit figure, in whole SKL.
fn skl_band(row: &Row, figure: impl Fn(&Outcome) -> u64) -> String {
    let (mean, low, high) = row.spread(figure);
    format!(
        "{:.0} ({:.0}–{:.0})",
        mean / real(SKL),
        real(low) / real(SKL),
        real(high) / real(SKL),
    )
}

/// The share of a run's delivered sends that spend one input.
fn one_input_share(run: &Outcome) -> f64 {
    let total: u64 = run.inputs.values().sum();
    percent(run.inputs.get(&1).copied().unwrap_or(0), total)
}

/// Shannon entropy of a run's input-count distribution, in bits.
fn entropy_bits(run: &Outcome) -> f64 {
    let total: u64 = run.inputs.values().sum();
    entropy_of(run.inputs.values().copied(), total)
}

fn entropy_of(counts: impl IntoIterator<Item = u64>, total: u64) -> f64 {
    counts
        .into_iter()
        .map(|n| real(n) / real(total.max(1)))
        .filter(|&share| share > 0.0)
        .map(|share| -share * share.log2())
        .sum()
}

/// `mean (min–max)` of the per-seed figures.
#[test]
fn the_95th_send_is_the_count_that_covers_it() {
    assert_eq!(
        input_count_covering(&BTreeMap::from([(1, 19), (2, 1)]), 95),
        1
    );
    assert_eq!(
        input_count_covering(&BTreeMap::from([(1, 95), (2, 5)]), 95),
        1
    );
    assert_eq!(
        input_count_covering(&BTreeMap::from([(1, 94), (2, 6)]), 95),
        2
    );
}

fn spread(values: &[f64]) -> String {
    let mean = values.iter().sum::<f64>() / real(count(values.len()).max(1));
    let low = values.iter().copied().fold(f64::MAX, f64::min);
    let high = values.iter().copied().fold(0.0, f64::max);
    format!("{mean:.1} ({low:.1}–{high:.1})")
}
