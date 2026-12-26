// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One fresh yearly placement, one size, zero operating cost. Only the
//! staggered wallet enters here. Assume every market holder serves.
use super::*;
use shekyl_archival_retention::{
    credited_work_milli, scarcity_micro, work_milli_from_micro, WORK_MICRO_PER_MILLI,
};

/// Indexed by archive ordinal, including shards with no holder.
pub struct Shard {
    pub epochs: u64,
    pub holders: u64,
    pub work_micro_per_holder: u64,
}

/// In-process view of a single draw. The flat list uses four bytes per
/// pair even on large markets. Drop it before starting the next cell.
pub struct MarketObservation {
    pub year: u64,
    pub role: Role,
    pub seed: u64,
    pub size: usize,
    pub shards: Vec<Shard>,
    pub credited_milli: u64,
    pub pooled_milli: u64,
    pub rounding_bound_milli: u64,
    picks: Vec<u32>,
    work: Vec<u64>,
}

impl MarketObservation {
    /// One slice of shard ordinals and one linear credit per persona,
    /// in arrival order. Resolve ordinals through the final shard table.
    pub fn personas(&self) -> impl ExactSizeIterator<Item = (&[u32], u64)> {
        self.picks
            .chunks_exact(self.size)
            .zip(self.work.iter().copied())
    }

    pub(super) fn new(
        snapshot: &Snapshot,
        role: Role,
        price: &Price,
        ages: &[Cohort],
        held: &[u64],
        picks: Vec<u32>,
    ) -> Result<Self, String> {
        let book = price.book;
        if picks.len() as u64 != book.pairs
            || !picks.len().is_multiple_of(price.size)
            || (picks.len() / price.size) as u64 != book.personas
        {
            return Err("portfolio lengths disagree with the priced book".into());
        }
        // Rebuild the holder table from portfolios. Exact equality per
        // ordinal implies equality of every band count and extremum.
        let mut recount = vec![0u64; price.eligible_pruned as usize];
        for &id in &picks {
            recount[id as usize] += 1;
        }
        // Placement represents an empty book by an empty vector.
        if book.personas != 0 && recount != held {
            return Err("portfolio counts disagree with placement".into());
        }
        // Independently invert the cumulative closure history. The cohort
        // boundaries used to draw must cover every eligible ordinal once.
        let history = &snapshot.closed_at_least_epochs_ago;
        let mut shards = Vec::with_capacity(price.eligible_pruned as usize);
        let mut pooled_micro = 0;
        let mut pairs = 0;
        for cohort in ages {
            let e = cohort.epochs as usize;
            if cohort.start != shards.len()
                || history.get(e + 1).copied().unwrap_or_default() != cohort.start as u64
                || history[e] != cohort.end as u64
                || snapshot.ordinal_age(cohort.start as u64, table().epoch_blocks) != cohort.milli
            {
                return Err("placement age disagrees with closure history".into());
            }
            for &holders in &recount[cohort.start..cohort.end] {
                let unit = scarcity_micro(
                    holders,
                    cohort.milli,
                    archival_params().reward_age_weight_milli,
                );
                pairs += holders;
                pooled_micro += unit * holders;
                shards.push(Shard {
                    epochs: cohort.epochs,
                    holders,
                    work_micro_per_holder: unit,
                });
            }
        }
        if pairs != book.pairs || shards.len() as u64 != price.eligible_pruned {
            return Err("shard totals disagree with the priced book".into());
        }

        drop(recount);
        let mut work = Vec::with_capacity(picks.len() / price.size);
        let mut persona_micro = 0;
        for portfolio in picks.chunks_exact(price.size) {
            let mut micro = 0;
            for &id in portfolio {
                let id = id as usize;
                micro += shards[id].work_micro_per_holder;
            }
            persona_micro += micro;
            work.push(credited_work_milli(work_milli_from_micro(micro), true));
        }
        if persona_micro != pooled_micro {
            return Err("persona and shard observations disagree".into());
        }
        let credited_milli = work.iter().sum::<u64>();
        let pooled_milli = work_milli_from_micro(pooled_micro);
        // Each discarded remainder is at most one milli minus one micro.
        let rounding_bound_milli =
            work_milli_from_micro(book.personas * (WORK_MICRO_PER_MILLI - 1));
        if credited_milli > pooled_milli || pooled_milli - credited_milli > rounding_bound_milli {
            return Err("per-bond rounding exceeds its bound".into());
        }
        Ok(Self {
            year: snapshot.year,
            role,
            seed: price.seed,
            size: price.size,
            shards,
            credited_milli,
            pooled_milli,
            rounding_bound_milli,
            picks,
            work,
        })
    }
}
