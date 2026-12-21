// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One opportunity per persona and close, with separate clocks for
//! eligibility, expiry, and the maximum number of rows in a transaction.
use super::{
    price::{Prices, Tx},
    Persona,
};
use serde::Serialize;
use shekyl_archival_retention::{archival_params, MAX_SETTLEMENT_EPOCHS_PER_EMISSION as CAP};
use std::collections::HashMap;

#[derive(Clone, Copy, Debug, Serialize, PartialEq)]
#[serde(rename_all = "snake_case")]
pub(super) enum Policy {
    Covered,
    Share10,
    Share25,
    Window { margin: usize },
    Scheduled { period: usize },
}

pub(super) const KEYED: Policy = Policy::Scheduled { period: 12 };

pub(super) const POLICIES: [Policy; 6] = [
    Policy::Covered,
    Policy::Share10,
    Policy::Share25,
    Policy::Window { margin: 0 },
    Policy::Window { margin: 2 },
    KEYED,
];

#[derive(Clone, Copy, Serialize)]
pub(super) struct Arm {
    pub policy: Policy,
    pub window: usize,
    pub offline_pct: u8,
}

pub(super) fn expired(earned: usize, now: usize, window: usize) -> bool {
    let mut params = *archival_params();
    params.max_claim_age_w = window as u64;
    shekyl_archival_retention::epoch_is_claim_expired(earned as u64, now as u64, &params)
}

impl Arm {
    pub fn due(self, now: usize, age: usize, key: u64) -> bool {
        match self.policy {
            Policy::Window { margin } => age + margin >= self.window,
            Policy::Scheduled { period } => now % period == (key % period as u64) as usize,
            _ => true,
        }
    }

    pub(super) fn accepts(self, gross: u64, tx: Tx) -> bool {
        let divisor = match self.policy {
            Policy::Share10 => 10,
            Policy::Share25 => 4,
            _ => 1,
        };
        tx.fee <= gross / divisor
    }
}

pub(super) struct Account<'a> {
    pub person: &'a Persona,
    prices: Prices,
    pub post: Tx,
    pub release: Tx,
    pub drain: Tx,
    pub slashed_drain: Tx,
    // Rows are sorted by earned epoch, contiguous in the list of
    // positive rewards even when some intervening epochs earned nothing.
    quotes: HashMap<(usize, usize), Option<Tx>>,
}

/// Eligibility comes from the slash pass. The epoch here is relative to
/// the post, including for the periodic policy.
pub(super) fn lag() -> usize {
    let schedule = archival_params().schedule();
    schedule.epoch_at_height(schedule.slash_deadline_height(0) + 1) as usize
}

#[derive(Default)]
pub(super) struct Ledger {
    pub earned: u64,
    pub claimed: u64,
    pub delayed: u64,
    pub expired: u64,
    pub fees: u64,
    pub refused_at_cap: bool,
    pub submissions: Vec<(usize, Tx)>,
    pub proceeds: Vec<u64>,
}

impl Ledger {
    pub fn pending(&self) -> u64 {
        self.earned - self.expired - self.claimed
    }
}

impl<'a> Account<'a> {
    pub fn new(person: &'a Persona, prices: Prices) -> Self {
        Self {
            person,
            prices,
            post: prices.post(&person.holdings, person.bond()),
            release: prices.release(person.bond()),
            drain: prices.drain(false),
            slashed_drain: prices.drain(true),
            quotes: HashMap::new(),
        }
    }

    fn quote(&mut self, start: usize, end: usize) -> (u64, Option<Tx>) {
        let rows = &self.person.earned[start..end];
        let gross = rows.iter().map(|r| r.amount).sum();
        let quoted = *self.quotes.entry((start, end)).or_insert_with(|| {
            let refs: Vec<_> = rows.iter().collect();
            self.prices.claim(&self.person.holdings, &refs, gross)
        });
        (gross, quoted)
    }

    /// Could any legal oldest-first batch on this trace pay its fee?
    /// Test shorter prefixes too. They can have smaller work vectors.
    pub fn ever_covered(&mut self, window: usize, life: usize) -> bool {
        let rows = &self.person.earned;
        for (i, first) in rows.iter().enumerate().take_while(|(_, e)| e.index < life) {
            for (j, last) in rows.iter().enumerate().skip(i).take(CAP) {
                if last.index >= life || expired(first.index, last.index + lag(), window) {
                    break;
                }
                if self.quote(i, j + 1).1.is_some() {
                    return true;
                }
            }
        }
        false
    }

    pub fn simulate(&mut self, arm: Arm, life: usize) -> Ledger {
        let p = self.person;
        let mut out = Ledger::default();
        let (mut start, mut end) = (0, 0);
        for i in 0..life {
            let now = i + lag();
            while start < end && expired(p.earned[start].index, now, arm.window) {
                out.expired += p.earned[start].amount;
                start += 1;
            }
            let added = p.earned.get(end).is_some_and(|e| e.index == i);
            if added {
                out.earned += p.earned[end].amount;
                end += 1;
            }
            if start < end
                && p.offline_draws[i] >= f64::from(arm.offline_pct) / 100.
                && arm.due(now, now - p.earned[start].index, p.key)
            {
                let upto = end.min(start + CAP);
                let (gross, quote) = self.quote(start, upto);
                if let Some(tx) = quote.filter(|&tx| arm.accepts(gross, tx)) {
                    out.claimed += gross;
                    out.fees += tx.fee;
                    out.submissions.push((i, tx));
                    start = upto;
                } else if upto - start == CAP {
                    out.refused_at_cap = true;
                }
            }
            // Count a delayed atomic unit only on first eligibility.
            if added && start < end {
                out.delayed += p.earned[end - 1].amount;
            }
            out.proceeds.push(out.claimed - out.fees);
        }
        assert_eq!(
            out.pending(),
            p.earned[start..end].iter().map(|e| e.amount).sum::<u64>()
        );
        out
    }
}
