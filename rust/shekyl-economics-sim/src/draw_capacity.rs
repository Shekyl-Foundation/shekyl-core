// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One source epoch of honest bundles at a fixed drawable population.
//! Only that epoch contributes to the drained tail. Each reference names
//! an all-pass body, so we can count bytes without forging signed records.

use serde::Serialize;
use shekyl_archival_retention::{
    bundle_charge, section_budget, section_byte_bound, support_slot, BundleKept, BundleRef,
    DrawableSizes, PassBitmap, SettlementSchedule, SUPPORT_DRAWS_PER_EPOCH,
};
use shekyl_types::{BlockHeight, PCanonicalId};

use crate::engine::SimParams;
use crate::rng::SplitMix64;
use crate::secret_draw_production::{run_packed_epoch, ProductionRun};

#[derive(Default, Serialize)]
struct Totals {
    nonempty_sections: u64,
    deferred_attempts: u64,
    peak_charge: u64,
    peak_market_issued: u64,
    peak_bytes: u64,
    reference_bytes: u64,
    body_bytes: u64,
    support_issued: u64,
}

pub(crate) struct Sections {
    support: Vec<u32>,
    budget: u64,
    charge: u64,
    market_issued: u64,
    bytes: u64,
    totals: Totals,
}

impl Sections {
    fn new(trees: u32, seed: u64, budget: u64, schedule: SettlementSchedule) -> Self {
        let blocks = schedule.blocks().get();
        let window = schedule
            .challenge_response_blocks()
            .expect("shipped response window");
        let mut support = vec![0; blocks as usize];
        // A separate stream keeps the market draw trace paired across rosters.
        let mut rng = SplitMix64::seeded(!seed);
        for _ in 0..trees {
            let id = PCanonicalId::from_bytes(rng.bytes32());
            for i in 0..SUPPORT_DRAWS_PER_EPOCH {
                let slot = support_slot(&id, i, blocks, window.get())
                    .expect("shipped schedule has a support window");
                support[slot as usize] += 1;
            }
        }
        Self {
            support,
            budget,
            charge: 0,
            market_issued: 0,
            bytes: 0,
            totals: Totals::default(),
        }
    }

    pub(crate) fn has_support(&self, source: usize) -> bool {
        self.support[source] != 0
    }

    pub(crate) fn begin_block(&mut self) {
        self.charge = 0;
        self.market_issued = 0;
        self.bytes = 0;
    }

    /// Single-epoch case of the template's oldest-first walk. An oversized
    /// arrival leaves room for a smaller one. No other epoch competes here.
    pub(crate) fn try_add(&mut self, source: u32, count: u32) -> bool {
        let totals = &mut self.totals;
        if self.charge + bundle_charge(count) > self.budget {
            totals.deferred_attempts += 1;
            return false;
        }
        let support = self.support[source as usize];
        let all = |n| PassBitmap::from_passes(n, 0..n).expect("all bits in range");
        let reference = BundleRef::new(
            BundleKept {
                h: BlockHeight::from_raw(u64::from(source)),
                seed: [0; 32],
                passes: all(count),
                support: all(support),
            },
            [0; 32],
        );
        let header = reference.encode().len() as u64;
        let body = reference.body_len();
        totals.nonempty_sections += u64::from(self.charge == 0);
        self.charge += reference.charge();
        self.market_issued += u64::from(count);
        totals.peak_market_issued = totals.peak_market_issued.max(self.market_issued);
        self.bytes += header + body;
        totals.peak_charge = totals.peak_charge.max(self.charge);
        totals.peak_bytes = totals.peak_bytes.max(self.bytes);
        totals.reference_bytes += header;
        totals.body_bytes += body;
        totals.support_issued += u64::from(support);
        true
    }
}

#[derive(Serialize)]
struct Report {
    market: ProductionRun,
    draws_per_block: f64,
    issued_per_pair: Option<f64>,
    short_pairs: u32,
    support_trees: u32,
    support_scheduled: u64,
    section_charge_budget: u64,
    section_byte_bound: u64,
    all_pass_bytes_per_source_block: f64,
    sections: Totals,
}

fn measure(params: &SimParams, pairs: u32, trees: u32, seed: u64) -> Result<Report, &'static str> {
    if !params.overrides().is_empty() {
        return Err("draw capacity uses the shipped draw rules only");
    }
    let sizes: DrawableSizes = DrawableSizes::new(pairs.into(), trees.into())
        .map_err(|_| "population exceeds the bondable maximum")?;
    let schedule = params.archival().schedule();
    let epoch = schedule.blocks();
    let budget = section_budget(params.archival(), pairs.into(), epoch).get();
    let bound = section_byte_bound(sizes, epoch).references_and_bodies();
    let mut packer = Sections::new(trees, seed, budget, schedule);
    let market = run_packed_epoch(pairs, seed, &mut packer);
    let sections = packer.totals;
    assert!(sections.peak_bytes <= bound);
    Ok(Report {
        draws_per_block: market.mean_per_block(),
        issued_per_pair: (pairs > 0).then(|| market.issued_per_pair()),
        short_pairs: market.short_pairs(),
        market,
        support_trees: trees,
        support_scheduled: u64::from(trees) * u64::from(SUPPORT_DRAWS_PER_EPOCH),
        section_charge_budget: budget,
        section_byte_bound: bound,
        all_pass_bytes_per_source_block: (sections.reference_bytes + sections.body_bytes) as f64
            / epoch.get() as f64,
        sections,
    })
}

pub(crate) fn report(params: &SimParams, args: &[String]) -> Result<String, &'static str> {
    const USAGE: &str = "expected --draw-capacity MARKET_PAIRS SUPPORT_TREES SEED";
    let [flag, pairs, trees, seed] = args else {
        return Err(USAGE);
    };
    if flag != "--draw-capacity" {
        return Err(USAGE);
    }
    let result = measure(
        params,
        pairs.parse().map_err(|_| USAGE)?,
        trees.parse().map_err(|_| USAGE)?,
        seed.parse().map_err(|_| USAGE)?,
    )?;
    Ok(serde_json::to_string(&result).expect("capacity report serializes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_bundles_share_one_budget_and_support_costs_bytes_only() {
        let mut s = Sections::new(0, 1, 4, SimParams::default().archival().schedule());
        s.support[1] = 2;
        s.support[2] = 1;
        assert!(s.try_add(0, 3));
        assert!(!s.try_add(1, 2));
        assert_eq!(s.totals.support_issued, 0);
        assert!(s.try_add(2, 0));
        assert_eq!(s.charge, 4);
        assert_eq!(s.totals.peak_market_issued, 3);
        assert_eq!(s.totals.nonempty_sections, 1);
        s.begin_block();
        assert!(s.try_add(1, 2));
        assert_eq!(s.charge, 2);
        assert_eq!(s.totals.support_issued, 3);
        assert_eq!(s.totals.nonempty_sections, 2);
    }

    #[test]
    fn a_bundle_still_waiting_at_expiry_leaves_flight_without_credit() {
        let mut blocked = Sections::new(0, 1, 0, SimParams::default().archival().schedule());
        let market = run_packed_epoch(4, 1, &mut blocked);
        assert!(market.drawn > 0);
        assert_eq!(market.issued_hist, [4, 0, 0, 0]);
        assert_eq!(market.drawn_by_fate, [0, 0, market.drawn, 0]);
        assert_eq!(blocked.totals.nonempty_sections, 0);
    }

    #[test]
    fn support_only_and_paired_market_runs_conserve_draws() {
        let params = SimParams::default();
        let idle = measure(&params, 0, 0, 7).unwrap();
        assert_eq!(idle.sections.nonempty_sections, 0);
        assert_eq!(idle.all_pass_bytes_per_source_block, 0.);
        let empty = measure(&params, 0, 6, 7).unwrap();
        assert_eq!(empty.issued_per_pair, None);
        assert_eq!(empty.market.issued, 0);
        assert_eq!(empty.sections.support_issued, empty.support_scheduled);
        assert!(empty.sections.nonempty_sections <= empty.support_scheduled);
        let pairs = params.archival().settlement_epoch_blocks as u32;
        let a = measure(&params, pairs, 0, 7).unwrap();
        let b = measure(&params, pairs, 6, 7).unwrap();
        assert_eq!(a.market, b.market);
        assert!(a.sections.body_bytes < b.sections.body_bytes);
        assert_eq!(
            b.sections.support_issued,
            6 * u64::from(SUPPORT_DRAWS_PER_EPOCH)
        );
        assert_eq!(b.market.issued_hist.iter().sum::<u32>(), pairs);
        assert!(b.sections.deferred_attempts > 0);
        assert_eq!(b.market.issued, b.market.drawn);
        assert_eq!(b.market.blocks_by_fate[0], u64::from(pairs));
    }
}
