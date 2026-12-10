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
//! on the strategy, so the two selectors are compared on the same slots. A
//! driver slot draws its plan from a stream seeded by one unconditional
//! draw, so a plan that looks at what the wallet holds cannot move the next
//! slot's sender or its kind. [`replay`] asserts that no value is created or
//! lost. [`report`] prints the tables.

#![cfg(test)]

use std::collections::{BTreeMap, VecDeque};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;

mod report;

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

/// The alternating schedule serves the half rate on even turns. `slot`
/// counts from 1, so the first turn is slots 1 through [`RATE_TURN`] and
/// the fleet's slot count, a multiple of that turn, does not end mid-turn.
fn half_turn(slot: usize) -> bool {
    ((slot - 1) / RATE_TURN).is_multiple_of(2)
}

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
    /// At the end: outputs held. `dust` is the scanner's threshold.
    /// `below_send_fee` is a one-input send's fee.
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
                if half_turn(slot) {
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
        let marginal = self.quote.marginal(k - 1, n_out);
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

/// One driver slot's plan. The seed is drawn from `requests` whether or not
/// the plan then draws, so two strategies that hold different outputs still
/// see the same later slots.
fn plan_driver(
    requests: &mut Rng,
    driver: &Driver<'_>,
    kind: Kind,
    me: usize,
) -> Option<Vec<(usize, u64)>> {
    let mut planner = Rng(requests.next());
    driver.plan(kind, me, &mut planner)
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

/// `total` cut into `pieces` that sum to `total`, each at least [`MIN_PIECE`].
///
/// Each piece takes its minimum first. The random cuts divide only what
/// remains, so a short gap cannot raise the sum above the planned payment.
fn split(rng: &mut Rng, total: u64, pieces: usize) -> Vec<u64> {
    if pieces <= 1 {
        return vec![total];
    }
    let piece_count = count(pieces);
    let reserved = MIN_PIECE
        .checked_mul(piece_count)
        .expect("the driver's piece count fits");
    assert!(
        total >= reserved,
        "a planned payment of {total} cannot fund {pieces} pieces of {MIN_PIECE}"
    );
    let rest = total - reserved;
    let mut cuts: Vec<u64> = (1..pieces).map(|_| rng.range(0, rest)).collect();
    cuts.sort_unstable();
    cuts.push(rest);
    let mut from = 0;
    cuts.into_iter()
        .map(|cut| {
            let share = cut - from;
            from = cut;
            MIN_PIECE + share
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
                plan_driver(&mut requests, &driver, kind, me)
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

    /// The mean, the lowest seed, and the highest seed of `figure`.
    fn spread(&self, figure: impl Fn(&Outcome) -> u64) -> (f64, u64, u64) {
        let values: Vec<u64> = self.runs.iter().map(figure).collect();
        let sum: u64 = values.iter().copied().sum();
        let low = values.iter().copied().min().unwrap_or(0);
        let high = values.iter().copied().max().unwrap_or(0);
        let mean = real(sum) / real(count(values.len()).max(1));
        (mean, low, high)
    }

    /// The mean and the spread across the seeds: `mean (min–max)`.
    fn band(&self, figure: impl Fn(&Outcome) -> u64) -> String {
        let (mean, low, high) = self.spread(figure);
        format!("{mean:.1} ({low}–{high})")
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
            [Strategy::Baseline, Strategy::Floor]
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

/// The whole report, as markdown. The cells are replayed once each; a cell
/// that appears in two sections is not run twice.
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
    report::render(&sections, &replay_all(&cells))
}

/// The first turn is slots 1 through 130 at the half rate, and the next
/// turn is the double rate. Slot 130 divided by the turn length is the
/// off-by-one this refuses: that slot is still the first turn.
#[test]
fn an_alternating_turn_holds_one_rate_for_rate_turn_slots() {
    assert!((1..=RATE_TURN).all(half_turn));
    assert!((RATE_TURN + 1..=2 * RATE_TURN).all(|slot| !half_turn(slot)));
    let slots = WALLETS * SLOTS_PER_WALLET;
    assert_eq!(slots % RATE_TURN, 0, "the fleet does not end mid-turn");
}

/// Prints the report. Minutes of CPU: run it by name, with `--ignored
/// --nocapture`.
#[test]
#[ignore = "the replay's report, not a gate"]
fn print_the_report() {
    println!("{}", report());
}

/// One seed of the cell the research reports its headline from. The replay
/// runs, sends, refuses over the legacy cap, and is the same run twice.
/// [`replay`] asserts that value is conserved. The floor's add-or-keep is
/// the 4,000-case test on one candidate list. The two runs here fund
/// different wallets, so their one-input counts do not compare.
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

    let floored = replay(cell, Strategy::Floor, 0);
    assert_eq!(floored, replay(cell, Strategy::Floor, 0));
    assert!(floored.completed > 5_000, "{floored:?}");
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

/// What a wallet holds changes the plan, not the request stream the next
/// slot reads. An empty wallet returns before it draws; a funded one draws
/// several values. Both consume one seed.
#[test]
fn a_drivers_plan_cannot_move_the_next_slots_request() {
    let rates = rates_at(4);
    let empty = Driver {
        quote: &rates.reference,
        large: Vec::new(),
        cap: LEGACY_CAP,
    };
    let full = Driver {
        quote: &rates.reference,
        large: vec![FUND_AMOUNT; FUND_OUTPUTS],
        cap: LEGACY_CAP,
    };
    let mut from_empty = Rng(0x5EED);
    let mut from_full = Rng(0x5EED);
    let unplanned = plan_driver(&mut from_empty, &empty, Kind::Payment, 0);
    let planned = plan_driver(&mut from_full, &full, Kind::MultiOutput, 3);
    assert!(
        unplanned.is_none(),
        "a wallet with nothing large plans no send"
    );
    assert!(planned.is_some(), "a funded wallet plans a send");
    assert_eq!(
        from_empty.0, from_full.0,
        "what the wallet holds changed the next slot's request stream"
    );
}

/// A planned payment is divided exactly. Each piece is at least
/// [`MIN_PIECE`], including when nothing remains above the minima and when
/// the cuts leave a remainder.
#[test]
fn a_split_sums_to_its_payment() {
    assert_eq!(split(&mut Rng(0), 8 * MIN_PIECE, 8), vec![MIN_PIECE; 8]);
    assert_eq!(split(&mut Rng(0), 5 * MIN_PIECE, 1), vec![5 * MIN_PIECE]);
    for seed in 0..32 {
        let total = 8 * MIN_PIECE + 123_456;
        let pieces = split(&mut Rng(seed), total, 8);
        assert_eq!(pieces.len(), 8, "seed {seed}");
        assert!(
            pieces.iter().all(|&piece| piece >= MIN_PIECE),
            "seed {seed}: {pieces:?}"
        );
        assert_eq!(pieces.iter().sum::<u64>(), total, "seed {seed}");
    }
}

/// Each name column is its own cell. A label that carried the separators
/// would put the whole name in the workload column and shift the rest.
#[test]
fn a_report_row_names_its_cell_in_four_columns() {
    let cell = cell(
        Workload::Payments,
        Fees::Flat,
        Held::Forever(25),
        Cap::Legacy,
        4,
    );
    let row = Row {
        cell,
        strategy: Strategy::Floor,
        runs: vec![Outcome {
            completed: 3,
            inputs: BTreeMap::from([(1, 2), (2, 1)]),
            ..Outcome::default()
        }],
    };
    let markdown = report::render(&[("Probe", vec![cell])], &[row]);
    let columns = |line: &str| -> Vec<String> {
        let mut line = line.trim();
        if let Some(rest) = line.strip_prefix('|') {
            line = rest;
        }
        if let Some(rest) = line.strip_suffix('|') {
            line = rest;
        }
        line.split('|').map(|cell| cell.trim().to_owned()).collect()
    };
    let headers: Vec<&str> = markdown
        .lines()
        .filter(|line| line.starts_with("| workload |"))
        .collect();
    let rows: Vec<&str> = markdown
        .lines()
        .filter(|line| line.starts_with("| payments |"))
        .collect();
    assert_eq!(headers.len(), 2, "{markdown}");
    assert_eq!(rows.len(), 2, "{markdown}");
    for (header, row) in headers.iter().zip(&rows) {
        let header = columns(header);
        let row = columns(row);
        assert_eq!(row.len(), header.len(), "{row:?}");
        assert_eq!(
            &row[..5],
            ["payments", "flat", "2.5% kept", "8 at depth 4", "Floor",].map(str::to_owned)
        );
    }
    assert!(markdown.contains("## Probe\n"), "{markdown}");
}
