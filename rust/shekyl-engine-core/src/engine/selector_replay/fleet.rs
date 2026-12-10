// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The fleet replay: a closed system of wallets sending to each other, each
//! send selected by the strategy under test through [`build_send`].
//!
//! It is the coin-selection research's model, ported so that both selectors
//! run on the wallet's own code: 24 wallets, each funded with 24 outputs of
//! 70 SKL, 260 send slots a wallet.
//!
//! - **Workloads.** [`Workload::Driver`] is the stress driver's planner as it
//!   was when the wallets it drove ran dry: it plans from the outputs worth a
//!   one-input send's fee, splits a wallet under 8 of them and consolidates
//!   one over 40. [`Workload::Payments`] is log-normal payments with a median
//!   of four one-input fees, which do not depend on what the wallet holds.
//! - **Fees.** [`Fees::Flat`] serves the reference rate. [`Fees::Alternating`]
//!   serves half and double the reference in turns of 130 slots.
//!   [`Fees::Low`] serves half the reference throughout. The high rung of
//!   each is that rate scaled by the shipped ladder.
//! - **Held sends.** A held send was built and never landed: its inputs
//!   leave the wallet and nothing is delivered. [`Held::Forever`] keeps them,
//!   as a wallet that never ends a send does. [`Held::Released`] returns them
//!   after [`RELEASE_AFTER_SLOTS`], as a wallet that ends a send once it has
//!   scanned past the send's reference window does.
//! - **Caps.** [`Cap::Legacy`] is the constant 8. [`Cap::Derived`] is
//!   [`transfer_input_limit`](super::transfer_input_limit) at the cell's tree
//!   depth, which also sets the fee of every shape.
//!
//! The requests and the held slots are drawn from streams that do not depend
//! on the strategy, so the two selectors are compared on the same slots.
//! [`replay`] asserts that no value is created or lost.

use std::collections::{BTreeMap, VecDeque};
use std::fmt::Write as _;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

use shekyl_rpc_client::tx_fee::dust_threshold;
use shekyl_tx_weight::{marginal_input_weight_at_d_ref, SpendLayers};

use super::{build_send, Quote, Refusal, Rng, SendRequest, Strategy};

const SKL: u64 = 1_000_000_000;
/// The rate the research fitted to the stress network's fees.
const REFERENCE_RATE: u64 = 92_757;
const WALLETS: usize = 24;
const SLOTS_PER_WALLET: usize = 260;
const FUND_OUTPUTS: usize = 24;
const FUND_AMOUNT: u64 = 70 * SKL;
/// The driver's smallest payment.
const MIN_PIECE: u64 = 1_000_000;
/// The driver splits below the first and consolidates above the second.
const BAND: (usize, usize) = (8, 40);
/// How many slots the alternating rate holds each value for.
const RATE_TURN: usize = 130;
/// The constant input cap the selection had before it was derived.
const LEGACY_CAP: usize = 8;
/// How long a released send holds its inputs. An assumption: the wallet ends
/// a send about 104 blocks after it was built, and the fleet this models
/// sent about three times a block.
const RELEASE_AFTER_SLOTS: usize = 312;
const SEEDS: u64 = 8;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Workload {
    Driver,
    Payments,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Fees {
    Flat,
    Alternating,
    Low,
}

/// The rate is in sends per thousand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Held {
    None,
    Forever(u64),
    Released(u64),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cap {
    Legacy,
    Derived,
}

/// One replay condition.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Cell {
    workload: Workload,
    fees: Fees,
    held: Held,
    cap: Cap,
    depth: u8,
}

/// What one replay counted.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Outcome {
    /// Sends built and delivered.
    completed: u64,
    /// Sends refused because the shortest cover is over the input cap.
    over_cap: u64,
    /// Sends refused because the outputs do not cover the fee of the inputs
    /// it takes, though they cover the one-input fee.
    short: u64,
    /// Requests the wallet's whole balance does not cover.
    unaffordable: u64,
    /// Slots the driver's planner found no send for.
    unplanned: u64,
    /// Sends built and held.
    held: u64,
    /// Held sends whose inputs came back.
    released: u64,
    /// At the end: wallets with no output worth a one-input send's fee.
    no_large_output: u64,
    /// At the end: wallets from which largest-first cannot build the
    /// smallest payment.
    no_send: u64,
    /// At the end: outputs held, those under the wallet's dust threshold and
    /// their value, and those under a one-input send's fee.
    outputs: u64,
    dust: u64,
    dust_value: u64,
    below_send_fee: u64,
    /// Fees paid by delivered sends.
    fees: u64,
    /// Delivered sends by input count.
    inputs: BTreeMap<usize, u64>,
}

struct HeldSend {
    wallet: usize,
    inputs: Vec<u64>,
    since: usize,
}

/// The three rates a cell can serve, at its depth.
struct Rates {
    reference: Quote,
    half: Quote,
    double: Quote,
}

struct Fleet<'a> {
    cell: Cell,
    strategy: Strategy,
    rates: &'a Rates,
    /// A one-input, two-output send's fee at the reference rate.
    send_fee: u64,
    wallets: Vec<Vec<u64>>,
    held: VecDeque<HeldSend>,
    outcome: Outcome,
}

fn real(count: u64) -> f64 {
    #[expect(
        clippy::cast_precision_loss,
        reason = "report figures: every count is far below 2^53"
    )]
    let real = count as f64;
    real
}

fn count(len: usize) -> u64 {
    u64::try_from(len).expect("a count fits in u64")
}

impl<'a> Fleet<'a> {
    /// The quote served at `slot`.
    fn served(&self, slot: usize) -> &'a Quote {
        let rates = self.rates;
        match self.cell.fees {
            Fees::Flat => &rates.reference,
            Fees::Low => &rates.half,
            Fees::Alternating => {
                if (slot / RATE_TURN).is_multiple_of(2) {
                    &rates.half
                } else {
                    &rates.double
                }
            }
        }
    }

    fn cap(&self, quote: &Quote, recipients: usize) -> usize {
        let derived = quote.derived_cap(recipients);
        match self.cell.cap {
            Cap::Legacy => derived.min(LEGACY_CAP),
            Cap::Derived => derived,
        }
    }

    fn release_due(&mut self, slot: usize) {
        if !matches!(self.cell.held, Held::Released(_)) {
            return;
        }
        while self
            .held
            .front()
            .is_some_and(|send| send.since + RELEASE_AFTER_SLOTS <= slot)
        {
            let send = self.held.pop_front().expect("a front");
            self.wallets[send.wallet].extend(send.inputs);
            self.outcome.released += 1;
        }
    }

    /// One send from `me`: `payments` are (wallet, amount).
    fn send(&mut self, slot: usize, me: usize, payments: &[(usize, u64)], hold: bool) {
        let quote = self.served(slot);
        let total: u64 = payments.iter().map(|payment| payment.1).sum();
        let recipients = payments.len();
        let balance: u64 = self.wallets[me].iter().sum();
        if balance < total + quote.fee(1, recipients + 1) + 1 {
            self.outcome.unaffordable += 1;
            return;
        }
        let request = SendRequest {
            amounts: &self.wallets[me],
            payments: total,
            recipients,
            cap: self.cap(quote, recipients),
        };
        let built = match build_send(self.strategy, &request, quote) {
            Ok(built) => built,
            Err(Refusal::OverCap) => {
                self.outcome.over_cap += 1;
                return;
            }
            Err(Refusal::Short) => {
                self.outcome.short += 1;
                return;
            }
        };
        let mut inputs = Vec::with_capacity(built.indices.len());
        for &index in built.indices.iter().rev() {
            inputs.push(self.wallets[me].swap_remove(index));
        }
        if hold {
            self.outcome.held += 1;
            self.held.push_back(HeldSend {
                wallet: me,
                inputs,
                since: slot,
            });
            return;
        }
        for &(wallet, amount) in payments {
            self.wallets[wallet].push(amount);
        }
        self.wallets[me].push(built.covered - total - built.fee);
        self.outcome.completed += 1;
        self.outcome.fees += built.fee;
        *self.outcome.inputs.entry(built.indices.len()).or_default() += 1;
    }

    fn close(mut self) -> Outcome {
        let dust_limit =
            dust_threshold(&self.rates.reference.rate, marginal_input_weight_at_d_ref());
        for wallet in &self.wallets {
            self.outcome.outputs += count(wallet.len());
            for &amount in wallet {
                if amount < dust_limit {
                    self.outcome.dust += 1;
                    self.outcome.dust_value += amount;
                }
                self.outcome.below_send_fee += u64::from(amount < self.send_fee);
            }
            self.outcome.no_large_output +=
                u64::from(!wallet.iter().any(|&amount| amount >= self.send_fee));
            let smallest = SendRequest {
                amounts: wallet,
                payments: MIN_PIECE,
                recipients: 1,
                cap: self.cap(&self.rates.reference, 1),
            };
            let built = build_send(Strategy::Baseline, &smallest, &self.rates.reference);
            self.outcome.no_send += u64::from(built.is_err());
        }
        let in_wallets: u64 = self.wallets.iter().flatten().sum();
        let in_held: u64 = self.held.iter().flat_map(|send| &send.inputs).sum();
        assert_eq!(
            in_wallets + in_held + self.outcome.fees,
            count(WALLETS * FUND_OUTPUTS) * FUND_AMOUNT,
            "the replay created or lost value"
        );
        self.outcome
    }
}

/// The driver's planner as it was before it priced a send's actual shape.
struct Driver<'a> {
    quote: &'a Quote,
    /// The wallet's outputs worth a one-input send's fee, largest first.
    large: Vec<u64>,
    cap: usize,
}

/// What the workload asked for at a slot.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Kind {
    Payment,
    MultiOutput,
    Consolidation,
}

impl Driver<'_> {
    /// The most a send of the `k` largest outputs can pay, leaving a change
    /// of at least half of what the smallest of them adds.
    fn amount_for_inputs(&self, k: usize, n_out: usize) -> Option<u64> {
        if k < 1 || k > self.large.len() || k > self.quote.derived_cap(n_out - 1) {
            return None;
        }
        let fee = self.quote.fee(k, n_out);
        let sum: u64 = self.large[..k].iter().sum();
        if k == 1 {
            let room = sum.checked_sub(fee + MIN_PIECE)?;
            return (room > MIN_PIECE).then_some(room);
        }
        let marginal = fee - self.quote.fee(k - 1, n_out);
        let slack = self.large[k - 1].checked_sub(marginal)?;
        if slack <= 2 * MIN_PIECE {
            return None;
        }
        let amount = sum.checked_sub(fee + MIN_PIECE.max(slack / 2))?;
        (amount > MIN_PIECE).then_some(amount)
    }

    fn plan(&self, kind: Kind, me: usize, rng: &mut Rng) -> Option<Vec<(usize, u64)>> {
        let held = self.large.len();
        if held == 0 {
            return None;
        }
        if held > BAND.1 || (kind == Kind::Consolidation && held >= 3) {
            let consolidated = (2..=self.cap.min(held))
                .rev()
                .find_map(|k| self.amount_for_inputs(k, 2));
            if let Some(amount) = consolidated {
                return Some(vec![(me, amount)]);
            }
        }
        if held < BAND.0 {
            let pieces = (BAND.1 - held).clamp(2, 15);
            let piece =
                self.large[0].saturating_sub(self.quote.fee(1, pieces + 1)) / (count(pieces) + 1);
            if piece > 10 * MIN_PIECE {
                return Some(vec![(me, piece); pieces]);
            }
        }
        let recipients = if kind == Kind::MultiOutput {
            usize::try_from(rng.range(3, 8)).expect("at most 8")
        } else {
            1
        };
        let floor = count(recipients) * MIN_PIECE;
        let mut k = 1;
        while k < self.cap && rng.chance(6, 10) {
            k += 1;
        }
        let (k, mut total) = (1..=k.min(held)).rev().find_map(|k| {
            let total = self.amount_for_inputs(k, recipients + 1)?;
            (total >= floor).then_some((k, total))
        })?;
        if k == 1 {
            total = rng.range(floor, total);
        }
        let payees = sample_others(rng, me, recipients);
        let amounts = split(rng, total, recipients);
        Some(payees.into_iter().zip(amounts).collect())
    }
}

/// `take` distinct wallets other than `me`.
fn sample_others(rng: &mut Rng, me: usize, take: usize) -> Vec<usize> {
    let mut others: Vec<usize> = (0..WALLETS).filter(|&wallet| wallet != me).collect();
    for slot in 0..take {
        let pick = slot + rng.index(others.len() - slot);
        others.swap(slot, pick);
    }
    others.truncate(take);
    others
}

/// `total` cut into `pieces` at random points, each at least the smallest
/// payment.
fn split(rng: &mut Rng, total: u64, pieces: usize) -> Vec<u64> {
    if pieces <= 1 {
        return vec![total];
    }
    let mut cuts: Vec<u64> = (1..pieces)
        .map(|_| rng.range(1, (total - 1).max(1)))
        .collect();
    cuts.sort_unstable();
    cuts.push(total);
    let mut from = 0;
    cuts.into_iter()
        .map(|cut| {
            let piece = (cut - from).max(MIN_PIECE);
            from = cut;
            piece
        })
        .collect()
}

/// A log-normal payment with a median of four one-input fees, inside
/// 0.05..=400 SKL.
fn log_normal_payment(rng: &mut Rng, send_fee: u64) -> u64 {
    let drawn = (real(4 * send_fee).ln() + rng.normal()).exp();
    #[expect(
        clippy::cast_possible_truncation,
        clippy::cast_sign_loss,
        reason = "clamped to 0.05..=400 SKL, which is positive and inside u64"
    )]
    let amount = drawn.clamp(real(SKL / 20), real(400 * SKL)) as u64;
    amount
}

fn rates_at(depth: u8) -> Rates {
    let layers = SpendLayers::known(depth);
    Rates {
        reference: Quote::new(REFERENCE_RATE, layers),
        half: Quote::new(REFERENCE_RATE / 2, layers),
        double: Quote::new(REFERENCE_RATE * 2, layers),
    }
}

/// One replay of `cell` by `strategy`. `seed` names the requests and the
/// held slots, whatever the strategy.
fn replay(cell: Cell, strategy: Strategy, seed: u64) -> Outcome {
    let rates = rates_at(cell.depth);
    let mut fleet = Fleet {
        cell,
        strategy,
        send_fee: rates.reference.fee(1, 2),
        rates: &rates,
        wallets: vec![vec![FUND_AMOUNT; FUND_OUTPUTS]; WALLETS],
        held: VecDeque::new(),
        outcome: Outcome::default(),
    };
    let workload = match cell.workload {
        Workload::Driver => 1,
        Workload::Payments => 2,
    };
    let mut requests = Rng(0x5EED_0000 + seed * 16 + workload);
    let mut holds = Rng(0x4E1D_0000 + seed);
    let held_per_thousand = match cell.held {
        Held::None => 0,
        Held::Forever(rate) | Held::Released(rate) => rate,
    };
    for slot in 1..=WALLETS * SLOTS_PER_WALLET {
        fleet.release_due(slot);
        let me = requests.index(WALLETS);
        let kind = match requests.range(0, 94) {
            0..70 => Kind::Payment,
            70..85 => Kind::MultiOutput,
            _ => Kind::Consolidation,
        };
        let hold = holds.chance(held_per_thousand, 1_000);
        let payments = match cell.workload {
            Workload::Driver => {
                let quote = fleet.served(slot);
                let mut large: Vec<u64> = fleet.wallets[me]
                    .iter()
                    .copied()
                    .filter(|&amount| amount >= fleet.send_fee)
                    .collect();
                large.sort_unstable_by(|a, b| b.cmp(a));
                let driver = Driver {
                    quote,
                    large,
                    cap: fleet.cap(quote, 1),
                };
                driver.plan(kind, me, &mut requests)
            }
            Workload::Payments => {
                let recipients = if kind == Kind::MultiOutput {
                    usize::try_from(requests.range(3, 8)).expect("at most 8")
                } else {
                    1
                };
                let payees = sample_others(&mut requests, me, recipients);
                Some(
                    payees
                        .into_iter()
                        .map(|payee| (payee, log_normal_payment(&mut requests, fleet.send_fee)))
                        .collect(),
                )
            }
        };
        match payments {
            Some(payments) => fleet.send(slot, me, &payments, hold),
            None => fleet.outcome.unplanned += 1,
        }
    }
    fleet.close()
}

/// The mean of a cell's seeds, by strategy.
struct Row {
    cell: Cell,
    strategy: Strategy,
    runs: Vec<Outcome>,
}

impl Row {
    fn mean(&self, figure: impl Fn(&Outcome) -> u64) -> f64 {
        real(self.runs.iter().map(figure).sum()) / real(count(self.runs.len()))
    }

    /// The mean and the spread across the seeds: `mean (min–max)`.
    fn band(&self, figure: impl Fn(&Outcome) -> u64) -> String {
        let values: Vec<u64> = self.runs.iter().map(figure).collect();
        let sum: u64 = values.iter().copied().sum();
        let low = values.iter().copied().min().unwrap_or(0);
        let high = values.iter().copied().max().unwrap_or(0);
        format!(
            "{:.1} ({low}–{high})",
            real(sum) / real(count(values.len()).max(1))
        )
    }

    /// Delivered sends by input count, over every seed.
    fn inputs(&self) -> BTreeMap<usize, u64> {
        let mut pooled = BTreeMap::new();
        for run in &self.runs {
            for (&inputs, &sends) in &run.inputs {
                *pooled.entry(inputs).or_default() += sends;
            }
        }
        pooled
    }
}

/// Every (cell, strategy, seed) replayed, on every core.
fn replay_all(cells: &[Cell]) -> Vec<Row> {
    let jobs: Vec<(usize, Strategy, u64)> = (0..cells.len())
        .flat_map(|cell| {
            [
                Strategy::Baseline,
                Strategy::Filter,
                Strategy::Floor,
                Strategy::Both,
            ]
            .into_iter()
            .flat_map(move |strategy| (0..SEEDS).map(move |seed| (cell, strategy, seed)))
        })
        .collect();
    let next = AtomicUsize::new(0);
    let done = Mutex::new(Vec::with_capacity(jobs.len()));
    let workers = std::thread::available_parallelism().map_or(1, std::num::NonZero::get);
    std::thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let job = next.fetch_add(1, Ordering::Relaxed);
                let Some(&(cell, strategy, seed)) = jobs.get(job) else {
                    break;
                };
                let outcome = replay(cells[cell], strategy, seed);
                done.lock()
                    .expect("no worker panicked")
                    .push((job, outcome));
            });
        }
    });
    let mut done = done.into_inner().expect("no worker panicked");
    done.sort_by_key(|&(job, _)| job);
    assert_eq!(done.len(), jobs.len(), "every replay ran");
    let mut rows: Vec<Row> = Vec::new();
    for (job, outcome) in done {
        let (cell, strategy, _) = jobs[job];
        match rows.last_mut() {
            Some(row) if row.cell == cells[cell] && row.strategy == strategy => {
                row.runs.push(outcome);
            }
            _ => rows.push(Row {
                cell: cells[cell],
                strategy,
                runs: vec![outcome],
            }),
        }
    }
    rows
}

fn label(cell: Cell) -> String {
    let workload = match cell.workload {
        Workload::Driver => "driver",
        Workload::Payments => "payments",
    };
    let fees = match cell.fees {
        Fees::Flat => "flat",
        Fees::Alternating => "alternating",
        Fees::Low => "low",
    };
    let held = match cell.held {
        Held::None => "none".to_owned(),
        Held::Forever(rate) => format!("{}.{}% kept", rate / 10, rate % 10),
        Held::Released(rate) => format!("{}.{}% released", rate / 10, rate % 10),
    };
    let cap = match cell.cap {
        Cap::Legacy => format!("8 at depth {}", cell.depth),
        Cap::Derived => format!(
            "{} at depth {}",
            rates_at(cell.depth).reference.derived_cap(1),
            cell.depth
        ),
    };
    format!("{workload} | {fees} | {held} | {cap}")
}

/// The share of `part` in `whole`, as a percentage.
fn percent(part: u64, whole: u64) -> f64 {
    if whole == 0 {
        0.0
    } else {
        100.0 * real(part) / real(whole)
    }
}

/// The two tables of one section: what happened, and the input counts an
/// observer of the chain sees.
fn section(out: &mut String, title: &str, cells: &[Cell], rows: &[Row]) {
    let skl = |atomic: f64| atomic / real(SKL);
    writeln!(out, "\n## {title}\n").expect("a string");
    out.push_str(
        "| workload | fees | held sends | input cap | selector | completed | over cap | short \
         | unaffordable | unplanned | held | released | no large output | no send | outputs \
         | dust | dust SKL | under 1-input fee | fees SKL | fees vs baseline |\n\
         |---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|\n",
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
                Some(baseline) => format!("{:+.1}%", 100.0 * (fees - baseline) / baseline),
            };
            writeln!(
                out,
                "| {} | {:?} | {} | {} | {} | {} | {} | {} | {} | {} \
                 | {} | {} | {} | {:.0} | {:.0} | {:.0} | {against} |",
                label(*cell),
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
                skl(row.mean(|run| run.dust_value)),
                row.mean(|run| run.below_send_fee),
                skl(fees),
            )
            .expect("a string");
        }
    }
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
        let mut seen = 0;
        let p95 = inputs
            .iter()
            .find_map(|(&k, &n)| {
                seen += n;
                (seen > sends * 95 / 100).then_some(k)
            })
            .unwrap_or(0);
        let modal = inputs
            .iter()
            .max_by_key(|&(&k, &n)| (n, std::cmp::Reverse(k)))
            .map_or(0, |(&k, _)| k);
        let entropy_of = |run: &Outcome| -> f64 {
            let total: u64 = run.inputs.values().sum();
            run.inputs
                .values()
                .map(|&n| real(n) / real(total.max(1)))
                .filter(|&share| share > 0.0)
                .map(|share| -share * share.log2())
                .sum()
        };
        let one_of = |run: &Outcome| -> f64 {
            let total: u64 = run.inputs.values().sum();
            percent(run.inputs.get(&1).copied().unwrap_or(0), total)
        };
        let spread = |values: &[f64]| -> String {
            let mean = values.iter().sum::<f64>() / real(count(values.len()).max(1));
            let low = values.iter().copied().fold(f64::MAX, f64::min);
            let high = values.iter().copied().fold(0.0, f64::max);
            format!("{mean:.1} ({low:.1}–{high:.1})")
        };
        let one_inputs: Vec<f64> = row.runs.iter().map(one_of).collect();
        let entropies: Vec<f64> = row.runs.iter().map(entropy_of).collect();
        let entropy: f64 = inputs
            .values()
            .map(|&n| real(n) / real(sends.max(1)))
            .filter(|&share| share > 0.0)
            .map(|share| -share * share.log2())
            .sum();
        writeln!(
            out,
            "| {} | {:?} | {:.2} | {p95} | {} | {modal} | {}% | {:.1}% | {:.1}% | {:.1}% \
             | {:.1}% | {:.1}% | {entropy:.2} ({}) |",
            label(row.cell),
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

fn cell(workload: Workload, fees: Fees, held: Held, cap: Cap, depth: u8) -> Cell {
    Cell {
        workload,
        fees,
        held,
        cap,
        depth,
    }
}

/// The report's sections: a title and the cells under it.
fn sections() -> Vec<(&'static str, Vec<Cell>)> {
    use Cap::{Derived, Legacy};
    use Fees::{Alternating, Flat, Low};
    use Held::{Forever, Released};
    use Workload::{Driver, Payments};
    let mut research = Vec::new();
    for (workload, fees) in [(Driver, Flat), (Payments, Flat), (Payments, Alternating)] {
        for held in [Held::None, Forever(4), Forever(25)] {
            research.push(cell(workload, fees, held, Legacy, 4));
        }
    }
    let mut depths = Vec::new();
    for (workload, fees) in [(Driver, Flat), (Payments, Flat), (Payments, Alternating)] {
        for depth in [2, 4, 8, 14] {
            for held in [Held::None, Forever(4)] {
                depths.push(cell(workload, fees, held, Derived, depth));
            }
        }
    }
    let mut released = Vec::new();
    for (workload, fees) in [(Driver, Flat), (Payments, Alternating)] {
        for cap in [Legacy, Derived] {
            for rate in [4, 25] {
                released.push(cell(workload, fees, Forever(rate), cap, 4));
                released.push(cell(workload, fees, Released(rate), cap, 4));
            }
        }
    }
    let mut open = Vec::new();
    for workload in [Driver, Payments] {
        for cap in [Legacy, Derived] {
            for held in [Held::None, Forever(4)] {
                open.push(cell(workload, Low, held, cap, 4));
            }
        }
    }
    let mut driver_alternating = Vec::new();
    for cap in [Legacy, Derived] {
        for held in [Held::None, Forever(4)] {
            driver_alternating.push(cell(Driver, Alternating, held, cap, 4));
        }
    }
    vec![
        ("The legacy cap of 8 at depth 4", research),
        ("The derived cap, by tree depth", depths),
        ("Held sends kept and released, at depth 4", released),
        ("The rate below the reference throughout, at depth 4", open),
        (
            "The driver's planner under an alternating rate, at depth 4",
            driver_alternating,
        ),
    ]
}

/// The whole report, as markdown.
fn report() -> String {
    let sections = sections();
    let mut cells: Vec<Cell> = Vec::new();
    for (_, section) in &sections {
        for cell in section {
            if !cells.contains(cell) {
                cells.push(*cell);
            }
        }
    }
    let rows = replay_all(&cells);
    let mut out = String::new();
    writeln!(
        out,
        "# Selector replay\n\n\
         {WALLETS} wallets, {FUND_OUTPUTS} outputs of {} SKL each, {SLOTS_PER_WALLET} slots a \
         wallet. A count is the mean of {SEEDS} seeds with its min and max beside it. The \
         one-input share and the entropy are per seed the same way; the other input-count \
         shares pool the seeds. The reference rate is {REFERENCE_RATE} atomic units per weight \
         unit, and the high rung is that rate scaled by the shipped ladder's high over standard \
         at the neutral state. A released send holds its inputs for {RELEASE_AFTER_SLOTS} slots.\n",
        FUND_AMOUNT / SKL
    )
    .expect("a string");
    out.push_str("| depth | 1-input, 2-output fee | marginal fee of input 2 | input cap, 1 recipient | 8 recipients | 15 recipients |\n|---|---|---|---|---|---|\n");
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
    for (title, section_cells) in &sections {
        section(&mut out, title, section_cells, &rows);
    }
    out
}

/// Prints the report. Minutes of CPU: run it by name, with `--ignored
/// --nocapture`.
#[test]
#[ignore = "the replay's report, not a gate"]
fn print_the_report() {
    println!("{}", report());
}

/// One seed of the cell the research reports its headline from: the replay
/// runs, sends, refuses over the legacy cap, and is the same run twice. The
/// candidate, on the same requests, pays for cleanup inputs. [`replay`]
/// itself asserts that value is conserved.
#[test]
fn a_replay_is_reproducible_and_reaches_its_subjects() {
    let cell = cell(
        Workload::Payments,
        Fees::Alternating,
        Held::Released(25),
        Cap::Legacy,
        4,
    );
    let baseline = replay(cell, Strategy::Baseline, 0);
    assert_eq!(baseline, replay(cell, Strategy::Baseline, 0));
    assert!(baseline.completed > 5_000, "{baseline:?}");
    assert!(baseline.over_cap > 0, "{baseline:?}");
    assert!(baseline.held > 50 && baseline.released > 50, "{baseline:?}");

    let both = replay(cell, Strategy::Both, 0);
    assert_eq!(both, replay(cell, Strategy::Both, 0));
    assert!(both.completed > 5_000, "{both:?}");
    let sends =
        |outcome: &Outcome, inputs: usize| outcome.inputs.get(&inputs).copied().unwrap_or(0);
    assert!(
        sends(&both, 1) <= sends(&baseline, 1),
        "the floor adds an input or leaves the selection"
    );
}

/// The driver's planner plans, splits and consolidates, and its slots are
/// counted when it finds no send.
#[test]
fn the_driver_workload_reaches_its_subjects() {
    let cell = cell(
        Workload::Driver,
        Fees::Flat,
        Held::Forever(25),
        Cap::Legacy,
        4,
    );
    let outcome = replay(cell, Strategy::Baseline, 0);
    assert!(outcome.completed > 1_000, "{outcome:?}");
    assert!(outcome.unplanned > 0, "{outcome:?}");
    assert!(outcome.held > 0 && outcome.released == 0, "{outcome:?}");
    assert!(outcome.dust > 0, "{outcome:?}");
}
