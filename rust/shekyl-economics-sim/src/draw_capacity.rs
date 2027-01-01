// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One source epoch of honest bundles at a fixed drawable population.
//! Only that epoch contributes to the drained tail. Each reference names
//! an all-pass body, so we can count bytes without forging signed records.

use serde::Serialize;
use shekyl_archival_retention::{
    bundle_charge, section_budget, section_byte_bound, BundleKept, BundleRef, DrawableEpoch,
    DrawableSizes, PassBitmap, SettlementSchedule, SupportRoster, SUPPORT_DRAWS_PER_EPOCH,
};
use shekyl_chain_rules::{support_step, WindowClosed};
use shekyl_crypto_pq::fn_dsa_hybrid::HybridEd25519FnDsa;
use shekyl_types::archival::{ReceiptSignPk, SupportCarryAfter, SupportSeats};
use shekyl_types::{BlockHeight, PCanonicalId, SettlementEpoch};
use std::num::NonZeroU64;

use crate::engine::SimParams;
use crate::rng::SplitMix64;
use crate::secret_draw_production::{
    bar_timing, run_packed_epoch_timed, ProductionRun, Reads, Timing, Waits, READ_CEILING_BLOCKS,
};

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
    roster: DrawableEpoch,
    schedule: SettlementSchedule,
    support: Vec<SupportSeats>,
    carry: SupportCarryAfter,
    budget: u64,
    charge: u64,
    market_issued: u64,
    bytes: u64,
    totals: Totals,
}

impl Sections {
    fn new(trees: u32, seed: u64, budget: u64, schedule: SettlementSchedule) -> Self {
        // Only the support roster participates in support_step. Its seats
        // depend on persona IDs, never on archive width or receipt keys.
        // Supply one closed shard and a valid fixture key. Market pairs
        // stay in the existing production draw loop.
        let mut rng = SplitMix64::seeded(!seed);
        let members = if trees == 0 {
            SupportRoster::empty(NonZeroU64::MIN)
        } else {
            let key = HybridEd25519FnDsa::keypair_from_seeds(&[0x61; 32], &[0x62; 32])
                .expect("fixture receipt key")
                .0
                .to_receipt_sign_pk();
            let members = (0..trees).map(|_| (PCanonicalId::from_bytes(rng.bytes32()), &key));
            SupportRoster::new(NonZeroU64::MIN, members).expect("distinct synthetic trees")
        };
        let roster = DrawableEpoch::new::<ReceiptSignPk>(
            SettlementEpoch::from_raw(0),
            Some(members),
            [],
            [],
        )
        .expect("support-only snapshot");
        Self {
            roster,
            schedule,
            support: Vec::with_capacity(schedule.blocks().get() as usize),
            carry: SupportCarryAfter::EMPTY,
            budget,
            charge: 0,
            market_issued: 0,
            bytes: 0,
            totals: Totals::default(),
        }
    }

    /// Window closure precedes seating. Keep the actual personas so a
    /// carried seat that expires again is owed to the same tree. Returns
    /// the support draws seated at `h`.
    pub(crate) fn seat_support(&mut self, h: u64, closed: Option<(usize, bool)>) -> u64 {
        let closed = closed.map(|(source, filed)| WindowClosed {
            seats: &self.support[source],
            filed,
        });
        let row = support_step(
            &self.roster,
            BlockHeight::from_raw(h),
            self.schedule,
            &self.carry,
            closed,
        )
        .expect("one source epoch and its own carry");
        let seated = u64::try_from(row.seats.len()).expect("a seat count fits u64");
        self.support.push(row.seats);
        self.carry = row.carry_after;
        seated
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
        let support = u32::try_from(self.support[source as usize].len())
            .expect("at most one seat per input tree");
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
    /// The filing the run was asked for, and its bundles' waits (§5.55).
    /// Absent from the default report, which is §5.41's unchanged.
    #[serde(skip_serializing_if = "Option::is_none")]
    filing: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    waits: Option<Waits>,
}

/// How a block's bundle is filed: `--filing=KEY` (§5.55). `lag` is §5.18's
/// honest lag, the default; the four `settled` keys are production's
/// schedule at the corners of its two brackets, which heights of its plan
/// a draw reads at and how long one read takes.
const FILINGS: [(&str, Filing); 5] = [
    ("lag", Filing::Lag),
    ("settled-first-instant", Filing::Settled(Reads::First, 0)),
    (
        "settled-first-ceiling",
        Filing::Settled(Reads::First, READ_CEILING_BLOCKS),
    ),
    ("settled-every-instant", Filing::Settled(Reads::Every, 0)),
    (
        "settled-every-ceiling",
        Filing::Settled(Reads::Every, READ_CEILING_BLOCKS),
    ),
];

#[derive(Clone, Copy)]
enum Filing {
    Lag,
    Settled(Reads, u64),
}

impl Filing {
    const fn timing(self) -> Timing {
        match self {
            Self::Lag => bar_timing(),
            Self::Settled(reads, read_blocks) => Timing::settled(reads, read_blocks),
        }
    }
}

fn measure(
    params: &SimParams,
    pairs: u32,
    trees: u32,
    seed: u64,
    filing: Option<&'static str>,
) -> Result<Report, &'static str> {
    let timing = filing.map_or(Filing::Lag, |key| {
        FILINGS
            .iter()
            .find(|(k, _)| *k == key)
            .map(|&(_, f)| f)
            .expect("a filing key from the table")
    });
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
    let (market, waits) = run_packed_epoch_timed(pairs, seed, &mut packer, timing.timing());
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
        filing,
        waits: filing.map(|_| waits),
    })
}

pub(crate) fn report(params: &SimParams, args: &[String]) -> Result<String, &'static str> {
    const USAGE: &str = "expected --draw-capacity MARKET_PAIRS SUPPORT_TREES SEED \
                         [--filing=lag|settled-first-instant|settled-first-ceiling|\
                         settled-every-instant|settled-every-ceiling]";
    let (flag, pairs, trees, seed, filing) = match args {
        [flag, pairs, trees, seed] => (flag, pairs, trees, seed, None),
        [flag, pairs, trees, seed, filing] => {
            let key = filing.strip_prefix("--filing=").ok_or(USAGE)?;
            let known = FILINGS.iter().find(|(k, _)| *k == key).ok_or(USAGE)?;
            (flag, pairs, trees, seed, Some(known.0))
        }
        _ => return Err(USAGE),
    };
    if flag != "--draw-capacity" {
        return Err(USAGE);
    }
    let result = measure(
        params,
        pairs.parse().map_err(|_| USAGE)?,
        trees.parse().map_err(|_| USAGE)?,
        seed.parse().map_err(|_| USAGE)?,
        filing,
    )?;
    Ok(serde_json::to_string(&result).expect("capacity report serializes"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn whole_bundles_share_one_budget_and_support_costs_bytes_only() {
        let mut s = Sections::new(0, 1, 4, SimParams::default().archival().schedule());
        let a = PCanonicalId::from_bytes([1; 32]);
        let b = PCanonicalId::from_bytes([2; 32]);
        s.support = vec![
            SupportSeats::EMPTY,
            SupportSeats::new(vec![a, b]).unwrap(),
            SupportSeats::new(vec![a]).unwrap(),
        ];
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
        let (market, _) = run_packed_epoch_timed(4, 1, &mut blocked, bar_timing());
        assert!(market.drawn > 0);
        assert_eq!(market.issued_hist, [4, 0, 0, 0]);
        assert_eq!(market.drawn_by_fate, [0, 0, market.drawn, 0]);
        assert_eq!(blocked.totals.nonempty_sections, 0);
    }

    #[test]
    fn expired_support_seats_return_until_the_last_usable_block() {
        let schedule = SimParams::default().archival().schedule();
        let mut blocked = Sections::new(1, 7, 0, schedule);
        let (run, _) = run_packed_epoch_timed(0, 7, &mut blocked, bar_timing());
        let gap = schedule.challenge_response_blocks().unwrap().get() as usize + 1;
        let first = blocked.support.iter().position(|s| !s.is_empty()).unwrap();
        assert_eq!(blocked.support[first + gap], blocked.support[first]);
        assert!(run.blocks_by_fate[2] > u64::from(SUPPORT_DRAWS_PER_EPOCH));
        assert_eq!(blocked.totals.support_issued, 0);
        let span = blocked.support.len() - (gap - 1);
        assert!(blocked.support[span..].iter().all(SupportSeats::is_empty));
    }

    #[test]
    fn support_only_and_paired_market_runs_conserve_draws() {
        let params = SimParams::default();
        let idle = measure(&params, 0, 0, 7, None).unwrap();
        assert_eq!(idle.sections.nonempty_sections, 0);
        assert_eq!(idle.all_pass_bytes_per_source_block, 0.);
        let empty = measure(&params, 0, 6, 7, None).unwrap();
        assert_eq!(empty.issued_per_pair, None);
        assert_eq!(empty.market.issued, 0);
        assert_eq!(empty.sections.support_issued, empty.support_scheduled);
        assert!(empty.sections.nonempty_sections <= empty.support_scheduled);
        let pairs = params.archival().settlement_epoch_blocks as u32;
        let a = measure(&params, pairs, 0, 7, None).unwrap();
        let b = measure(&params, pairs, 6, 7, None).unwrap();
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

    /// `--filing=lag` is the default's run, with its waits added; the
    /// default report carries neither key (§5.55, check 2). An unknown
    /// filing is refused.
    #[test]
    fn the_filing_option_adds_waits_and_leaves_the_default_alone() {
        let params = SimParams::default();
        let pairs = 2_000;
        let default = measure(&params, pairs, 2, 7, None).unwrap();
        let lag = measure(&params, pairs, 2, 7, Some("lag")).unwrap();
        assert_eq!(default.market, lag.market);
        let text = serde_json::to_string(&default).unwrap();
        assert!(!text.contains("\"waits\"") && !text.contains("\"filing\""));
        let waits = lag.waits.unwrap();
        assert_eq!(waits.admitted, lag.market.blocks_by_fate[0]);
        // A settled block files once its first reads end: no later than
        // the latest first read, the read time and the latency.
        let settled = measure(&params, pairs, 2, 7, Some("settled-first-ceiling")).unwrap();
        let settled = settled.waits.unwrap();
        assert!(settled.max <= 410 + READ_CEILING_BLOCKS + 3);
        assert_eq!(settled.filed_at_deadline + settled.filed_past_deadline, 0);
        assert!(waits.max > settled.max);
        let args = |filing: &str| -> Vec<String> {
            ["--draw-capacity", "2000", "2", "7", filing]
                .map(String::from)
                .to_vec()
        };
        assert!(report(&params, &args("--filing=settled-every-instant")).is_ok());
        assert!(report(&params, &args("--filing=settled")).is_err());
        assert!(report(&params, &args("settled-every-instant")).is_err());
    }
}
