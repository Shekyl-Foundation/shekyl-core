// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Fresh entry conditional on the priced population. No balances or
//! holdings flow back to the search or across years.
mod draw;
mod observation;
use super::*;
use crate::market_entry::{EntryPolicy, Timing};
use crate::metrics::N_BANDS;
pub use observation::{MarketObservation, Shard};
use shekyl_archival_retention::join_scarcity_micro;
use std::collections::BTreeMap;

fn join(count: u64, age: u64) -> u64 {
    join_scarcity_micro(count, age, archival_params())
}

struct Cohort {
    start: usize,
    end: usize,
    epochs: u64,
    milli: u64,
    band: usize,
}

fn cohorts(y: &Snapshot) -> Result<Vec<Cohort>, String> {
    let history = &y.closed_at_least_epochs_ago;
    let mut ages = Vec::new();
    let mut start = 0;
    for epochs in (2..history.len()).rev() {
        let end =
            u32::try_from(history[epochs]).map_err(|_| "placement shard index overflow")? as usize;
        if start < end {
            ages.push(Cohort {
                start,
                end,
                epochs: epochs as u64,
                milli: y.ordinal_age(start as u64, table().epoch_blocks),
                band: 0,
            });
            start = end;
        }
    }
    // Divide the actual span of eligible closure epochs. Never split
    // one closure cohort, including at an empty band.
    if let (Some(first), Some(last)) = (ages.first(), ages.last()) {
        let young = last.epochs;
        let span = first.epochs - young + 1;
        for a in &mut ages {
            a.band = ((a.epochs - young) * N_BANDS as u64 / span) as usize;
        }
    }
    Ok(ages)
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Accessibility,
    ClaimCapacity,
    WireMaximumControl,
}

#[derive(Serialize)]
struct Band {
    youngest_epochs: u64,
    oldest_epochs: u64,
    shards: u64,
    pairs: u64,
    minimum: u64,
    maximum: u64,
    below_floor: [u64; HOLDER_FLOOR as usize],
    balanced_below_floor: [u64; HOLDER_FLOOR as usize],
    balanced_minimum_in_band: u64,
}

impl Band {
    fn new(age: &Cohort, count: u64, balanced: u64) -> Self {
        Self {
            youngest_epochs: age.epochs,
            oldest_epochs: age.epochs,
            shards: 0,
            pairs: 0,
            minimum: count,
            maximum: count,
            below_floor: Default::default(),
            balanced_below_floor: Default::default(),
            balanced_minimum_in_band: balanced,
        }
    }
}

#[derive(Serialize)]
struct Coverage {
    policy: EntryPolicy,
    timing: Timing,
    minimum: u64,
    oldest_minimum_epochs: u64,
    margin_holders: i64,
    minimum_and_margin_loss: u64,
    below_floor: [u64; HOLDER_FLOOR as usize],
    below_floor_delta: [i64; HOLDER_FLOOR as usize],
    backstop_reliance_shards: u64,
    backstop_delta: i64,
    by_increasing_age: Vec<Band>,
    idle_bond: Option<Mask>,
}

#[derive(Serialize)]
struct Mask {
    shard: u64,
    age_epochs: u64,
    next_pick_probability: f64,
    before_close: f64,
    after_close: f64,
}

// At the end of the publication window, perturb the oldest shard at
// the minimum by one idle bond. Hold the honest entrants fixed and
// served. The first ticket of the next request has an exact probability.
fn mask(ages: &[Cohort], held: &[u64], witness: usize, policy: EntryPolicy) -> Mask {
    let age = ages.iter().find(|a| a.end > witness).unwrap();
    let mut total = 0;
    let mut short = 0;
    for a in ages {
        if held.is_empty() {
            let len = (a.end - a.start) as u64;
            total += len * join(0, a.milli);
            short += len * HOLDER_FLOOR;
            continue;
        }
        for &n in &held[a.start..a.end] {
            total += join(n, a.milli);
            short += HOLDER_FLOOR.saturating_sub(n);
        }
    }
    let n = if held.is_empty() { 0 } else { held[witness] };
    let probability = |idle: u64| {
        let missing =
            short - HOLDER_FLOOR.saturating_sub(n) + HOLDER_FLOOR.saturating_sub(n + idle);
        if policy == EntryPolicy::ShortfallFirst && missing > 0 {
            return HOLDER_FLOOR.saturating_sub(n + idle) as f64 / missing as f64;
        }
        let w = join(n + idle, age.milli);
        w as f64 / (total - join(n, age.milli) + w) as f64
    };
    Mask {
        shard: witness as u64,
        age_epochs: age.epochs,
        next_pick_probability: probability(0),
        before_close: probability(1),
        after_close: probability(u64::from(policy == EntryPolicy::Wallet)),
    }
}

struct Capture<'a> {
    snapshot: &'a Snapshot,
    role: Role,
    observe: &'a mut dyn FnMut(&MarketObservation),
}

fn measure(
    ages: &[Cohort],
    price: &Price,
    policy: EntryPolicy,
    timing: Timing,
    compare: bool,
    capture: Option<Capture<'_>>,
) -> Result<Coverage, String> {
    let mut picks = Vec::new();
    if capture.is_some() {
        let pairs =
            usize::try_from(price.book.pairs).map_err(|_| "pair count exceeds address space")?;
        picks
            .try_reserve_exact(pairs)
            .map_err(|_| "cannot allocate portfolio list")?;
    }
    let held = draw::place(
        ages,
        price,
        policy,
        timing,
        capture.as_ref().map(|_| &mut picks),
    )?;
    if let Some(Capture {
        snapshot,
        role,
        observe,
    }) = capture
    {
        observe(&MarketObservation::new(
            snapshot, role, price, ages, &held, picks,
        )?);
    }
    let b = price.book;
    let mut minimum = b.personas;
    let mut witness = 0;
    let mut bands: [Option<Band>; N_BANDS] = std::array::from_fn(|_| None);
    for a in ages {
        if b.personas == 0 {
            let band = bands[a.band].get_or_insert_with(|| Band::new(a, 0, 0));
            band.youngest_epochs = a.epochs;
            band.shards += (a.end - a.start) as u64;
            band.below_floor[0] = band.shards;
            band.balanced_below_floor[0] = band.shards;
            continue;
        }
        for (offset, &n) in held[a.start..a.end].iter().enumerate() {
            let id = a.start + offset;
            if n < minimum {
                minimum = n;
                witness = id;
            }
            let balanced = b.min + u64::from((id as u64) < b.extra);
            let band = bands[a.band].get_or_insert_with(|| Band::new(a, n, balanced));
            band.youngest_epochs = a.epochs;
            band.shards += 1;
            band.pairs += n;
            band.minimum = band.minimum.min(n);
            band.maximum = band.maximum.max(n);
            band.balanced_minimum_in_band = band.balanced_minimum_in_band.min(balanced);
            if n < HOLDER_FLOOR {
                band.below_floor[n as usize] += 1;
            }
            if balanced < HOLDER_FLOOR {
                band.balanced_below_floor[balanced as usize] += 1;
            }
        }
    }
    let by_increasing_age: Vec<_> = bands.into_iter().flatten().collect();
    assert_eq!(
        by_increasing_age.iter().map(|v| v.pairs).sum::<u64>(),
        b.pairs
    );
    let below_floor = std::array::from_fn(|i| {
        by_increasing_age
            .iter()
            .map(|v| v.below_floor[i])
            .sum::<u64>()
    });
    let below_floor_delta =
        std::array::from_fn(|i| below_floor[i] as i64 - b.below_floor[i] as i64);
    let backstop_reliance_shards = below_floor.iter().sum();
    Ok(Coverage {
        policy,
        timing,
        minimum,
        oldest_minimum_epochs: ages.iter().find(|a| a.end > witness).unwrap().epochs,
        margin_holders: minimum as i64 - HOLDER_FLOOR as i64,
        minimum_and_margin_loss: b.min - minimum,
        below_floor,
        below_floor_delta,
        backstop_reliance_shards,
        backstop_delta: below_floor_delta.iter().sum(),
        by_increasing_age,
        idle_bond: compare.then(|| mask(ages, &held, witness, policy)),
    })
}

#[derive(Serialize)]
pub struct PlacementYear {
    year: u64,
    scheduled_claim_epochs: usize,
    cells: Vec<Cell>,
    unavailable: Vec<Role>,
}

#[derive(Serialize)]
struct Cell {
    role: Role,
    #[serde(flatten)]
    price: Price,
    staggered: Coverage,
    same_block_stress: Coverage,
    sequential_control: Coverage,
    comparisons: Vec<Coverage>,
}

impl Cell {
    fn compare(&mut self, ages: &[Cohort]) -> Result<(), String> {
        for policy in [EntryPolicy::ServedPlusNew, EntryPolicy::ShortfallFirst] {
            self.comparisons.push(measure(
                ages,
                &self.price,
                policy,
                Timing::Staggered,
                true,
                None,
            )?);
        }
        Ok(())
    }
}

pub fn place_year<'a>(
    input: &MarketYear,
    readings: impl Iterator<Item = &'a Reading>,
    selected: impl Fn(Role) -> bool,
    mut observe: impl FnMut(&MarketObservation),
) -> Result<PlacementYear, String> {
    input.validate()?;
    let y = &input.snapshot;
    let ages = cohorts(y)?;
    let Policy::Scheduled { period } = KEYED else {
        unreachable!()
    };
    let mut out = PlacementYear {
        year: y.year,
        scheduled_claim_epochs: period,
        cells: vec![],
        unavailable: vec![],
    };
    let shards = y.closed_at_least_epochs_ago[2];
    let mut add = |role, reading: &Reading| -> Result<(), String> {
        let Reading::Priced(p) = reading else {
            out.unavailable.push(role);
            return Ok(());
        };
        assert_eq!(shards, p.eligible_pruned);
        let milestone = matches!(y.year, 1 | 10 | 30);
        let mut wallet = |timing| {
            measure(
                &ages,
                p,
                EntryPolicy::Wallet,
                timing,
                timing == Timing::Staggered,
                if timing == Timing::Staggered && p.cost_fraction == 0. {
                    Some(Capture {
                        snapshot: y,
                        role,
                        observe: &mut observe,
                    })
                } else {
                    None
                },
            )
        };
        let mut cell = Cell {
            role,
            price: p.clone(),
            staggered: wallet(Timing::Staggered)?,
            same_block_stress: wallet(Timing::Concurrent)?,
            sequential_control: wallet(Timing::Sequential)?,
            comparisons: vec![],
        };
        if milestone {
            cell.compare(&ages)?;
        }
        out.cells.push(cell);
        Ok(())
    };
    for reading in readings {
        let size = match reading {
            Reading::Priced(p) => p.size,
            Reading::Unavailable { size, .. } => *size,
        };
        let role = if size == SMALL {
            Role::Accessibility
        } else {
            Role::WireMaximumControl
        };
        if selected(role) {
            add(role, reading)?;
        }
    }
    // Capacity has its own search. Avoid pricing it at all when excluded.
    if !selected(Role::ClaimCapacity) {
        return Ok(out);
    }
    if let Some(size) = zone::capacity(experiment(y, shards, SEEDS[0]), period, false) {
        let mut rows = Vec::new();
        price_size(y, shards, size, &mut rows);
        for row in &rows {
            add(Role::ClaimCapacity, row)?;
        }
    } else {
        out.unavailable.push(Role::ClaimCapacity);
    }
    Ok(out)
}

#[derive(Serialize)]
struct First {
    role: Role,
    seed: u64,
    cost_fraction: f64,
    timing: Timing,
    first_below_three: Option<u64>,
    first_oldest_band_below_three: Option<u64>,
}

#[derive(Serialize)]
pub struct Placement {
    basis: &'static str,
    first_years: Option<Vec<First>>,
    years: Vec<PlacementYear>,
}

const BASIS: &str = "fresh_draw_each_year_market_only_exact_without_replacement";

/// A gap in the sampled years precludes both a first crossing and
/// comparisons triggered by that crossing. Milestone comparisons stay.
pub fn sample(years: Vec<PlacementYear>) -> Placement {
    Placement {
        basis: BASIS,
        first_years: None,
        years,
    }
}

pub fn history(inputs: &[&MarketYear], mut years: Vec<PlacementYear>) -> Result<Placement, String> {
    assert_eq!(inputs.len(), years.len());
    let mut firsts = BTreeMap::new();
    for (input, year) in inputs.iter().zip(&mut years) {
        assert_eq!(input.snapshot.year, year.year);
        let mut ages = None;
        for cell in &mut year.cells {
            let mut compare = false;
            for c in [
                &cell.staggered,
                &cell.same_block_stress,
                &cell.sequential_control,
            ] {
                let p = &cell.price;
                let f = firsts
                    .entry((
                        cell.role as u8,
                        p.seed,
                        p.cost_fraction.to_bits(),
                        c.timing as u8,
                    ))
                    .or_insert(First {
                        role: cell.role,
                        seed: p.seed,
                        cost_fraction: p.cost_fraction,
                        timing: c.timing,
                        first_below_three: None,
                        first_oldest_band_below_three: None,
                    });
                if c.minimum < HOLDER_FLOOR && f.first_below_three.is_none() {
                    f.first_below_three = Some(year.year);
                    compare |= c.timing == Timing::Staggered;
                }
                if c.by_increasing_age.last().unwrap().minimum < HOLDER_FLOOR {
                    f.first_oldest_band_below_three.get_or_insert(year.year);
                }
            }
            if compare && cell.comparisons.is_empty() {
                if ages.is_none() {
                    ages = Some(cohorts(&input.snapshot)?);
                }
                cell.compare(ages.as_ref().unwrap())?;
            }
        }
    }
    Ok(Placement {
        basis: BASIS,
        first_years: Some(firsts.into_values().collect()),
        years,
    })
}

#[cfg(test)]
mod tests;
