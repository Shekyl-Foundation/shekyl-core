// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! L. Equal-age purchases can price one representative of each bond
//! length. The last bond may be shorter. Continuous mining instead
//! waits for completion and keeps the ages of all constituent shards.
use serde::Serialize;
use shekyl_archival_retention::{credited_work_milli, reward_share_floor, work_milli_from_micro};
use shekyl_staking_sim::{BondQuote, FeePoint};
use shekyl_types::MAX_HOLDINGS_SHARDS;

pub(crate) const CONTROL: u64 = 4;

pub(crate) fn sizes(shards: u64) -> impl Iterator<Item = u64> {
    let max = shards.min(MAX_HOLDINGS_SHARDS as u64);
    std::iter::successors(Some(1), move |&n| (n < max).then(|| (2 * n).min(max)))
}

pub(crate) fn credit(micro: u64) -> u64 {
    credited_work_milli(work_milli_from_micro(micro), true)
}

#[derive(Clone, Copy)]
pub(crate) struct Grouping {
    pub shards: u64,
    pub size: u64,
}

impl Grouping {
    fn parts(self) -> impl Iterator<Item = (u64, u64)> {
        let tail = self.shards % self.size;
        [
            (self.size, self.shards / self.size),
            (tail, u64::from(tail != 0)),
        ]
        .into_iter()
        .filter(|&(_, n)| n > 0)
    }

    pub fn work(self, unit: u64) -> Work {
        let mut work = Work::default();
        for (size, n) in self.parts() {
            work.add(size * unit, n);
        }
        work
    }

    /// Only for mirrored holdings. With a single length each bond's
    /// share is w/(honest + holders*bonds*w). As holders rise, w and
    /// therefore also the floored share can only fall. With a tail,
    /// one length can lose work before the other. Check every count.
    pub fn crossing(self, bill: u128, income: impl Fn(u64) -> u128) -> Option<u64> {
        if bill == 0 {
            return None;
        }
        let fails = |h| income(h) < bill;
        let first = if self.shards.is_multiple_of(self.size) {
            let (mut lo, mut hi) = (0, 1);
            while !fails(hi) {
                lo = hi;
                hi *= 2;
            }
            while hi - lo > 1 {
                let mid = lo + (hi - lo) / 2;
                if fails(mid) {
                    hi = mid;
                } else {
                    lo = mid;
                }
            }
            hi
        } else {
            (1..)
                .find(|&h| fails(h))
                .expect("finite work rounds to zero")
        };
        assert!(fails(first) && (first == 1 || !fails(first - 1)));
        Some(first)
    }

    pub fn fees(self, point: FeePoint, unit: u64, reward: impl Fn(u64) -> u64) -> Fees {
        let mut total = Some(0);
        let mut quotes = Vec::new();
        for (size, count) in self.parts() {
            let q = point.quote(&vec![unit; size as usize], reward(credit(size * unit)));
            total = total
                .zip(q.window_fee_atomic)
                .map(|(sum, fee)| sum + count * (q.post_atomic + fee + q.release_atomic));
            quotes.push(q);
        }
        Fees {
            quotes,
            skl_per_shard: total
                .map(|t| t as f64 / self.shards as f64 / crate::burden::COIN as f64),
        }
    }
}

#[derive(Serialize)]
pub(crate) struct Fees {
    quotes: Vec<BondQuote>,
    skl_per_shard: Option<f64>,
}

#[derive(Default)]
pub(crate) struct Work {
    micro: u64,
    lots: Vec<(u64, u64)>,
    pub credited: u64,
}

#[derive(Clone, Copy, Default, Serialize)]
pub(crate) struct Credit {
    pub bonds: u64,
    zero_credit_bonds: u64,
    pooled_milli: u64,
    pub credited_milli: u64,
    loss_milli: u64,
}

impl Work {
    pub fn add(&mut self, micro: u64, count: u64) {
        let w = credit(micro);
        self.micro += micro * count;
        self.credited += w * count;
        self.lots.push((w, count));
    }

    pub fn summary(&self) -> Credit {
        let pooled_milli = credit(self.micro);
        assert!(pooled_milli >= self.credited);
        Credit {
            bonds: self.lots.iter().map(|&(_, n)| n).sum(),
            zero_credit_bonds: self
                .lots
                .iter()
                .filter(|&&(w, _)| w == 0)
                .map(|&(_, n)| n)
                .sum(),
            pooled_milli,
            credited_milli: self.credited,
            loss_milli: pooled_milli - self.credited,
        }
    }

    pub fn pay(&self, budget: u64, sigma: u64) -> u64 {
        self.lots
            .iter()
            .map(|&(w, n)| n * reward_share_floor(budget, w, sigma))
            .sum()
    }
}

/// Reconcile independent per-award remainders. Discarded work changes
/// the denominator and never counts toward this atomic-unit remainder.
#[derive(Clone, Copy, Default, Serialize)]
pub(crate) struct Split {
    pub attacker_atomic: u64,
    pub honest_atomic: u64,
    pub rounding_atomic: u64,
    pub unallocated_atomic: u64,
}

pub(crate) fn split(
    budget: u64,
    honest: u64,
    histogram: impl IntoIterator<Item = (u64, u64)>,
    attacker: &Work,
    responder: &Work,
    others: u64,
) -> Split {
    let sigma = honest + attacker.credited + others * responder.credited;
    if sigma == 0 {
        return Split {
            unallocated_atomic: budget,
            ..Split::default()
        };
    }
    let mut dust = 0;
    let mut award = |(w, n)| {
        dust += (u128::from(budget) * u128::from(w) % u128::from(sigma)) * u128::from(n);
        n * reward_share_floor(budget, w, sigma)
    };
    let attacker_atomic = attacker.lots.iter().copied().map(&mut award).sum::<u64>();
    let honest_atomic = histogram
        .into_iter()
        .chain(responder.lots.iter().map(|&(w, n)| (w, n * others)))
        .map(award)
        .sum::<u64>();
    assert_eq!(dust % u128::from(sigma), 0);
    let rounding_atomic = u64::try_from(dust / u128::from(sigma)).expect("bounded by purse");
    assert_eq!(attacker_atomic + honest_atomic + rounding_atomic, budget);
    Split {
        attacker_atomic,
        honest_atomic,
        rounding_atomic,
        unallocated_atomic: 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use shekyl_archival_retention::scarcity_micro;

    #[test]
    fn uneven_crossing_keeps_the_first_failure_before_a_rebound() {
        let g = Grouping { shards: 3, size: 2 };
        let income = |h| {
            let w = g.work(scarcity_micro(h, 0, 2000));
            u128::from(w.pay(2500, 1 + h * w.credited))
        };
        assert_eq!((income(68), income(69)), (35, 36));
        assert_eq!(g.crossing(36, income), Some(68));
        assert_eq!(sizes(5).collect::<Vec<_>>(), [1, 2, 4, 5]);
        assert_eq!(sizes(4).collect::<Vec<_>>(), [1, 2, 4]);
    }

    #[test]
    fn merges_and_crossings_agree_with_individual_bonds_and_plain_walk() {
        for shards in 1..=17 {
            let mut prior = 0;
            for size in sizes(shards) {
                let g = Grouping { shards, size };
                let work = g.work(750);
                let individual = vec![750u64; shards as usize];
                let expected = individual
                    .chunks(size as usize)
                    .map(|g| credit(g.iter().sum()))
                    .sum::<u64>();
                assert_eq!(work.credited, expected);
                assert!(work.credited >= prior && work.credited <= credit(shards * 750));
                prior = work.credited;
                for age in [0, 250, 999] {
                    let income = |h| {
                        let w = g.work(scarcity_micro(h, age, 2000));
                        u128::from(w.pay(113, 30 + h * w.credited))
                    };
                    assert_eq!(g.crossing(0, income), None);
                    for bill in 1..=114 {
                        assert_eq!(g.crossing(bill, income), (1..).find(|&h| income(h) < bill));
                    }
                }
            }
        }
    }

    #[test]
    fn two_singles_lose_both_remainders_but_one_pair_earns_credit() {
        let point = FeePoint {
            standard_rate_atomic: 1,
            spend_layers: 1,
            epoch: 1,
            shards: 3,
        };
        let fees = Grouping { shards: 3, size: 2 }.fees(point, 750, |w| w);
        let full = fees.quotes[0];
        let tail = fees.quotes[1];
        assert_eq!(tail.window_fee_atomic, Some(0));
        assert_eq!(tail.claims, 0);
        assert_eq!(serde_json::to_value(tail).unwrap()["window"], "zero_reward");
        let cost = full.post_atomic
            + full.release_atomic
            + full.window_fee_atomic.unwrap()
            + tail.post_atomic
            + tail.release_atomic;
        assert_eq!(
            fees.skl_per_shard,
            Some(cost as f64 / 3.0 / crate::burden::COIN as f64)
        );
        let g = Grouping { shards: 3, size: 1 };
        assert_eq!(g.work(750).summary().zero_credit_bonds, 3);
        let paired = Grouping { size: 2, ..g }.work(750).summary();
        assert_eq!(
            (
                paired.bonds,
                paired.zero_credit_bonds,
                paired.credited_milli,
                paired.loss_milli
            ),
            (2, 1, 1, 1)
        );
    }
}
