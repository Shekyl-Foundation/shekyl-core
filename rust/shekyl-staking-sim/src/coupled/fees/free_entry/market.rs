// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Equal exposure to each age stratum. Use an integer number of personas.
//! Place successive portfolios across the pruned archive in a cycle, so
//! the occupied prefix has one more holder. This is a balanced-placement
//! control for supportable replication, not a prediction of wallet overlap.
use super::*;
use crate::{reward::purse_atomic, rng::SplitMix64};
use shekyl_archival_retention::{
    emission_wire::ShardWorkEntry, reward_share_floor, scarcity_micro, work_milli_from_micro,
    HoldingsKind, ShardSet, ADMISSION_MIN_WORK_MILLI,
};

#[derive(Clone, Copy, Debug, Serialize)]
pub(super) struct Book {
    /// Even placement maximizes the minimum for a fixed number of pairs.
    /// Actual entry policies can concentrate those pairs on fewer shards.
    pub coverage_basis: &'static str,
    pub personas: u64,
    pub pairs: u64,
    pub min: u64,
    pub extra: u64,
    pub below_floor: [u64; HOLDER_FLOOR as usize],
    pub margin_holders: i64,
    pub backstop_reliance_shards: u64,
}

impl Book {
    pub fn new(shards: u64, size: usize, personas: u64) -> Self {
        let pairs = personas * size as u64;
        let min = pairs / shards;
        let extra = pairs % shards;
        let below_floor = std::array::from_fn(|r| {
            if min == r as u64 {
                shards - extra
            } else if min + 1 == r as u64 {
                extra
            } else {
                0
            }
        });
        Self {
            coverage_basis: "balanced_placement_upper_bound_on_minimum_and_margin",
            personas,
            pairs,
            min,
            extra,
            margin_holders: i64::try_from(min).expect("bounded by supply") - HOLDER_FLOOR as i64,
            backstop_reliance_shards: below_floor.iter().sum(),
            below_floor,
        }
    }
}

pub(super) struct Classes {
    pub groups: [(u64, u64); 3],
    pub sigma: u64,
}

pub(super) struct Basket {
    pub holdings: HoldingsDescriptor,
    ages: Vec<u64>,
}

impl Basket {
    pub fn new(y: &Snapshot, shards: u64, size: usize) -> Self {
        let holdings = Self::holdings(shards, size);
        let ages = holdings
            .shard_ids
            .iter()
            .map(|&id| y.ordinal_age(id, table().epoch_blocks))
            .collect();
        Self { holdings, ages }
    }

    pub fn holdings(shards: u64, size: usize) -> HoldingsDescriptor {
        assert!(size > 0 && size as u64 <= shards);
        // One midpoint per equal slice. Use real ids for the work and
        // holdings encodings, including the wider ids of older chains.
        let ids: Vec<_> = (0..size as u64)
            .map(|i| (2 * i + 1) * shards / (2 * size as u64))
            .collect();
        HoldingsDescriptor {
            kind: HoldingsKind::ShardSetCompact,
            shard_ids: ShardSet::new(ids).unwrap(),
        }
    }

    fn scarcity(&self, index: usize, r: u64) -> u64 {
        scarcity_micro(
            r,
            self.ages[index],
            archival_params().reward_age_weight_milli,
        )
    }

    pub fn size(&self) -> usize {
        self.ages.len()
    }

    /// Split the balanced book into portfolio classes. Preserve all
    /// occupied slots and floor each portfolio before summing its work.
    pub fn classes(&self, shards: u64, book: Book) -> Classes {
        let size = self.size() as u64;
        assert!(book.personas > 0 && book.pairs == book.personas * size);
        let overlap = book.extra.min(size);
        // Pool occupied slots within the two replication levels. Use
        // maximal overlap, one mixed remainder and uncrowded portfolios.
        let crowded = book.extra * (book.min + 1);
        let full = crowded / overlap.max(1);
        let rem = crowded % overlap.max(1);
        let ordinary = book.personas - full - u64::from(rem != 0);
        let groups = [(full, overlap), (u64::from(rem != 0), rem), (ordinary, 0)];
        assert_eq!(book.min * shards + book.extra, book.pairs);
        let sigma = groups
            .iter()
            .filter(|(n, _)| *n > 0)
            .map(|&(n, count)| {
                n * work_milli_from_micro(
                    (0..self.size())
                        .map(|i| self.scarcity(i, book.min + u64::from(self.crowded_at(i, count))))
                        .sum(),
                )
            })
            .sum();
        Classes { groups, sigma }
    }

    fn crowded_at(&self, i: usize, k: u64) -> bool {
        let size = self.size() as u64;
        ((i as u64 + 1) * k / size) > (i as u64 * k / size)
    }

    pub fn trace(
        &self,
        y: &Snapshot,
        book: Book,
        sigma: u64,
        overlap: u64,
        seed: u64,
        life: usize,
    ) -> Result<Persona, RefusalReason> {
        let mut entries: Vec<_> = self
            .holdings
            .shard_ids
            .iter()
            .enumerate()
            .map(|(i, &shard_id)| {
                let micro = self.scarcity(i, book.min + u64::from(self.crowded_at(i, overlap)));
                ShardWorkEntry {
                    shard_id,
                    scarcity_micro: u32::try_from(micro).unwrap(),
                }
            })
            .collect();
        entries.sort_unstable_by_key(|entry| entry.shard_id);
        let credited =
            work_milli_from_micro(entries.iter().map(|e| u64::from(e.scarcity_micro)).sum());
        if credited < ADMISSION_MIN_WORK_MILLI {
            return Err(RefusalReason::Admission);
        }
        let amount = reward_share_floor(purse_atomic(y.purse()), credited, sigma);
        if amount == 0 {
            return Err(RefusalReason::Dust);
        }
        let first = archival_params()
            .schedule()
            .epoch_at_height(y.reward_close_height);
        let mut rng = SplitMix64::new(seed);
        let key = rng.next_u64();
        let cover =
            shekyl_standoff::draw_cover_amount(&mut rng, archival_params().bond_floor_atomic);
        let mut availability = SplitMix64::new(key ^ u64::from_le_bytes(*b"claimOFF"));
        Ok(Persona {
            key,
            cover,
            size: self.size(),
            holdings: self.holdings.clone(),
            offline_draws: (0..life).map(|_| availability.unit()).collect(),
            operating: vec![],
            earned: (0..life)
                .map(|index| Earned {
                    index,
                    amount,
                    work: WorkEpochClaim {
                        epoch: first + index as u64,
                        shard_entries: entries.clone(),
                    },
                })
                .collect(),
        })
    }
}

#[derive(Clone, Copy, Debug, Serialize)]
#[serde(rename_all = "snake_case")]
pub(super) enum RefusalReason {
    Admission,
    Dust,
    Transaction(position::Refusal),
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn minimum_margin_and_backstop_count_move_only_at_the_floor_boundary() {
        for (seats, min, margin, below) in [
            (0, 0, -3, 10),
            (29, 2, -1, 1),
            (30, 3, 0, 0),
            (31, 3, 0, 0),
            (40, 4, 1, 0),
        ] {
            let b = Book::new(10, 1, seats);
            assert_eq!(
                (b.min, b.margin_holders, b.backstop_reliance_shards),
                (min, margin, below)
            );
        }
    }

    #[test]
    fn a_partial_round_preserves_the_worst_covered_counts() {
        for (n, counts) in [
            (0, [13, 0, 0]),
            (1, [3, 10, 0]),
            (3, [0, 0, 9]),
            (4, [0, 0, 0]),
        ] {
            let b = Book::new(13, 10, n);
            assert_eq!(b.below_floor, counts);
            assert_eq!(b.pairs, b.min * 13 + b.extra);
        }
    }
}
