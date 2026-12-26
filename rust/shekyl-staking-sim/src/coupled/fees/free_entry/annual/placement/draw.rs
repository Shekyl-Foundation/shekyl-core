// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Exact weighted draws without replacement at a fixed portfolio size.
//! Every candidate gets the same rectangle of tickets. Keeping just its
//! first weight tickets makes the conditional distribution identical to
//! the linear wallet walk. An actor cannot buy the same shard twice.
use super::*;
use crate::market_entry::streams;
use crate::rng::SplitMix64;
use shekyl_standoff::{bounded_uniform, DEFAULT_ENTRY_GAP_WINDOW};

struct Shard {
    age: u64,
    visible: u64,
    weight: u64,
    selected: bool,
    // Inverse of the dense set of shards still short of the floor.
    short_index: usize,
}

impl Shard {
    fn publish(&mut self) {
        self.visible += 1;
        self.weight = join(self.visible, self.age);
    }
}

struct Pool {
    shards: Vec<Shard>,
    short: Vec<u32>,
    histogram: Vec<usize>,
    minimum: usize,
    oldest: u64,
    zero_weight: usize,
}

impl Pool {
    fn new(ages: &[Cohort], policy: EntryPolicy) -> Self {
        let mut shards = Vec::with_capacity(ages.last().unwrap().end);
        let mut short = Vec::new();
        for age in ages {
            let weight = join(0, age.milli);
            while shards.len() < age.end {
                let short_index = short.len();
                if policy == EntryPolicy::ShortfallFirst {
                    short.push(shards.len() as u32);
                }
                shards.push(Shard {
                    age: age.milli,
                    visible: 0,
                    weight,
                    selected: false,
                    short_index,
                });
            }
        }
        let histogram = vec![shards.len()];
        Self {
            shards,
            short,
            histogram,
            minimum: 0,
            zero_weight: 0,
            oldest: ages[0].milli,
        }
    }

    fn publish(&mut self, id: u32) {
        let s = &mut self.shards[id as usize];
        self.histogram[s.visible as usize] -= 1;
        let positive = s.weight > 0;
        s.publish();
        self.zero_weight += usize::from(positive && s.weight == 0);
        let n = s.visible as usize;
        if n == self.histogram.len() {
            self.histogram.push(0);
        }
        self.histogram[n] += 1;
        if self.histogram[self.minimum] == 0 {
            self.minimum += 1;
        }
        if n == HOLDER_FLOOR as usize && !self.short.is_empty() {
            let i = s.short_index;
            self.short.swap_remove(i);
            if let Some(&moved) = self.short.get(i) {
                self.shards[moved as usize].short_index = i;
            }
        }
    }

    // Only the published minimum can raise the largest ticket weight
    // above a bound computed at the mean. Use the actual minimum and
    // the oldest eligible age. Neither changes inside a request.
    fn ticket(&self, short: bool, ticket: u64, height: u64) -> Option<u32> {
        let i = (ticket / height) as usize;
        let id = if short { self.short[i] } else { i as u32 };
        let shard = &self.shards[id as usize];
        let weight = if short {
            HOLDER_FLOOR - shard.visible
        } else {
            shard.weight
        };
        debug_assert!(weight <= height);
        (!shard.selected && ticket % height < weight).then_some(id)
    }

    fn request(&mut self, picks: &mut [u32], rng: &mut SplitMix64) {
        let bound = join(self.minimum as u64, self.oldest);
        for (slot, pick) in picks.iter_mut().enumerate() {
            let short = slot < self.short.len();
            let (len, height) = if short {
                (self.short.len(), HOLDER_FLOOR)
            } else {
                (self.shards.len(), bound)
            };
            let range = len as u64 * height;
            loop {
                let t = bounded_uniform(rng, range - 1);
                if let Some(id) = self.ticket(short, t, height) {
                    self.shards[id as usize].selected = true;
                    *pick = id;
                    break;
                }
            }
        }
        for &id in picks.iter() {
            self.shards[id as usize].selected = false;
        }
    }
}

pub(super) fn place(
    ages: &[Cohort],
    price: &Price,
    policy: EntryPolicy,
    timing: Timing,
    mut portfolios: Option<&mut Vec<u32>>,
) -> Result<Vec<u64>, String> {
    let count = price.book.personas;
    let n = usize::try_from(count).map_err(|_| "population exceeds address space")?;
    let len = u32::try_from(price.eligible_pruned).map_err(|_| "placement shard index overflow")?;
    // The summary can count a vacant market directly from its cohorts.
    if n == 0 {
        return Ok(Vec::new());
    }
    let mut held = vec![0; len as usize];

    // No shard can have more visible holders than entrants, or than
    // there are pairs. Detect zero-weight exhaustion before drawing.
    let mut pool = Pool::new(ages, policy);
    let mut pending = vec![Vec::new(); DEFAULT_ENTRY_GAP_WINDOW as usize + 1];
    let mut next = 0;
    let mut picks = vec![0; price.size];
    let (mut rng, mut delay) = streams(price.seed);
    for i in 0..n {
        let (at, due) = timing.blocks(i, n, &mut delay);
        if timing == Timing::Staggered {
            while next <= at as usize {
                for id in std::mem::take(&mut pending[next]) {
                    pool.publish(id);
                }
                next += 1;
            }
        }
        if pool.shards.len() - pool.zero_weight < price.size {
            return Err("not enough positive wallet weights to fill a portfolio".into());
        }
        pool.request(&mut picks, &mut rng);
        if let Some(all) = &mut portfolios {
            all.extend_from_slice(&picks);
        }
        for &id in &picks {
            held[id as usize] += 1;
            if timing == Timing::Sequential {
                pool.publish(id);
            }
        }
        // Later publications still count in the final holdings. Only
        // publications another request can see need a queue slot.
        if timing == Timing::Staggered && due <= DEFAULT_ENTRY_GAP_WINDOW {
            pending[due as usize].extend_from_slice(&picks);
        }
    }
    Ok(held)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepted_integer_tickets_equal_direct_weights_after_each_removal() {
        // Exhaust the full ticket rectangle for every subset already
        // chosen. A busy market keeps the rectangle small for PR CI.
        let ages: Vec<_> = [1000, 500, 100]
            .into_iter()
            .enumerate()
            .map(|(i, milli)| Cohort {
                start: i,
                end: i + 1,
                epochs: 10 - i as u64,
                milli,
                band: 0,
            })
            .collect();
        let mut pool = Pool::new(&ages, EntryPolicy::Wallet);
        let mut counts = [1000, 1700, 1300];
        for (i, &n) in counts.iter().enumerate() {
            for _ in 0..n {
                pool.publish(i as u32);
            }
        }
        for post in 0..=1 {
            if post == 1 {
                pool.publish(0);
                counts[0] += 1;
            }
            let height = join(pool.minimum as u64, pool.oldest);
            for selected in 0..7 {
                let mut expected = [0; 3];
                for (i, s) in pool.shards.iter_mut().enumerate() {
                    s.selected = selected & (1 << i) != 0;
                    if !s.selected {
                        expected[i] =
                            join_scarcity_micro(counts[i], ages[i].milli, archival_params());
                    }
                }
                let mut actual = [0; 3];
                for t in 0..height * 3 {
                    if let Some(id) = pool.ticket(false, t, height) {
                        actual[id as usize] += 1;
                    }
                }
                assert_eq!(actual, expected);
            }
        }
    }

    #[test]
    fn shortfall_removes_full_shards_then_uses_scarcity_for_the_remaining_slots() {
        let ages = [Cohort {
            start: 0,
            end: 4,
            epochs: 2,
            milli: 500,
            band: 0,
        }];
        let mut pool = Pool::new(&ages, EntryPolicy::ShortfallFirst);
        for id in [0, 1, 2, 3, 1, 1, 2, 3, 3] {
            pool.publish(id);
        }
        let mut actual = [0; 4];
        for t in 0..pool.short.len() as u64 * HOLDER_FLOOR {
            if let Some(id) = pool.ticket(true, t, HOLDER_FLOOR) {
                actual[id as usize] += 1;
            }
        }
        assert_eq!(actual, [2, 0, 1, 0]);
        for seed in SEEDS {
            let mut picks = [0; 4];
            pool.request(&mut picks, &mut streams(seed).0);
            picks[..2].sort_unstable();
            assert_eq!(picks[..2], [0, 2]);
            picks.sort_unstable();
            assert_eq!(picks, [0, 1, 2, 3]);
        }
    }
}
