// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Offered traffic. Re-key the projected copies independently instead of
//! multiplying a single wallet's offset by the archive scale factor.
use super::{
    claims::{Account, Ledger},
    cohort, Exit, Snapshot,
};
use crate::rng::SplitMix64;
use serde::Serialize;
use std::collections::BTreeMap;

#[derive(Serialize)]
pub(super) struct Traffic {
    projected_personas: f64,
    posts_per_epoch: f64,
    claims_per_epoch: f64,
    releases_per_epoch: f64,
    drains_per_epoch: f64,
    transactions_per_epoch: f64,
    weight_per_epoch: f64,
    incremental_listed_tx_per_block: f64,
    zone_fraction: f64,
    busiest_claim_close: Option<usize>,
    claims_at_close: u64,
    close_peak_weight: u64,
    close_peak_zones: f64,
    keyed_peak_weight: u64,
    keyed_peak_zones: f64,
    /// Claims per block -> number of blocks, including idle blocks.
    keyed_blocks_by_claim_count: BTreeMap<u64, u64>,
}

#[derive(Default)]
pub(super) struct Demand {
    releases: usize,
    drains: usize,
    weight: u64,
    by_epoch: Vec<Vec<(u64, u64)>>,
}

impl Demand {
    pub fn new(life: usize) -> Self {
        Self {
            by_epoch: vec![vec![]; life],
            ..Self::default()
        }
    }

    pub fn record(&mut self, a: &Account<'_>, ledger: &Ledger, exit: &Exit) {
        self.weight += a.post.weight;
        for &(i, tx) in &ledger.submissions {
            self.weight += tx.weight;
            self.by_epoch[i].push((a.person.key, tx.weight));
        }
        if !matches!(exit, Exit::ReleaseBlocked) {
            self.releases += 1;
            self.weight += a.release.weight;
            if matches!(exit, Exit::Returned(_)) {
                self.drains += 1;
                self.weight += a.drain.weight;
            }
        }
    }

    pub fn project(&self, y: &Snapshot, zone: u64, people: usize) -> Traffic {
        let blocks = super::table().epoch_blocks;
        let scale = cohort::project(y);
        let per_epoch = scale / self.by_epoch.len() as f64;
        let claims: usize = self.by_epoch.iter().map(Vec::len).sum();
        let transactions_per_epoch =
            (people + self.releases + self.drains + claims) as f64 * per_epoch;
        let weight_per_epoch = self.weight as f64 * per_epoch;
        let (close, busiest) = self
            .by_epoch
            .iter()
            .enumerate()
            .max_by_key(|(_, v)| v.iter().map(|row| row.1).sum::<u64>())
            .unwrap();
        let mut spread = vec![(0, 0); blocks as usize];
        for (i, &(key, weight)) in busiest.iter().enumerate() {
            let mut rng = SplitMix64::new(key ^ u64::from_le_bytes(*b"blockOFF"));
            let copies =
                ((i + 1) as f64 * scale).round() as u64 - (i as f64 * scale).round() as u64;
            for _ in 0..copies {
                let b = &mut spread[rng.below(blocks as usize)];
                b.0 += 1;
                b.1 += weight;
            }
        }
        let mut keyed_blocks_by_claim_count = BTreeMap::new();
        for &(count, _) in &spread {
            *keyed_blocks_by_claim_count.entry(count).or_default() += 1;
        }
        let close_peak_weight = spread.iter().map(|r| r.1).sum::<u64>();
        let keyed_peak_weight = spread.iter().map(|r| r.1).max().unwrap();
        Traffic {
            projected_personas: people as f64 * scale,
            posts_per_epoch: people as f64 * per_epoch,
            claims_per_epoch: claims as f64 * per_epoch,
            releases_per_epoch: self.releases as f64 * per_epoch,
            drains_per_epoch: self.drains as f64 * per_epoch,
            transactions_per_epoch,
            weight_per_epoch,
            incremental_listed_tx_per_block: transactions_per_epoch / blocks as f64,
            zone_fraction: weight_per_epoch / (blocks * zone) as f64,
            busiest_claim_close: (!busiest.is_empty()).then_some(close + 1),
            claims_at_close: spread.iter().map(|r| r.0).sum(),
            close_peak_weight,
            close_peak_zones: close_peak_weight as f64 / zone as f64,
            keyed_peak_weight,
            keyed_peak_zones: keyed_peak_weight as f64 / zone as f64,
            keyed_blocks_by_claim_count,
        }
    }
}
