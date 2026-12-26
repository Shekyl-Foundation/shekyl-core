// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A post and its settled reward sequence. The cash test and the
//! economic test deliberately see different balances.
use super::{
    position::{Exit, Position, Refusal},
    *,
};
use crate::coupled::fees::claims::{expired, lag};
use shekyl_archival_retention::{
    persona_shape::PERSONA_SPENDS, MAX_SETTLEMENT_EPOCHS_PER_EMISSION as CAP,
};
use shekyl_wire::transaction::TX_WEIGHT_LIMIT;

#[derive(Clone, Copy, Default, Serialize)]
pub(super) struct Terms {
    pub prefund_drain: bool,
    pub no_claims: bool,
    pub split: bool,
    #[cfg(test)]
    #[serde(skip)]
    pub claim_limit: Option<usize>,
}

#[derive(Serialize)]
pub(super) struct Trace {
    pub send: Tx,
    pub post: Tx,
    pub quoted_release: Tx,
    pub funding: u64,
    pub bond: u64,
    pub cover: u64,
    pub allowance: u64,
    pub gross: u64,
    pub paid: u64,
    pub expired: u64,
    pub pending: u64,
    pub claims: u64,
    pub claimed_epochs: usize,
    pub claim_fees: u64,
    pub claim_weight: u64,
    pub largest_batch: usize,
    pub last_refusal: Option<Refusal>,
    pub first_self_funded_exit: Option<usize>,
    pub first_payable_exit: Option<usize>,
    pub exit: Exit,
    pub slashed: Exit,
    pub higher_rates: [Exit; 2],
    pub fixed_fees: u64,
    pub tx_weight: u64,
    #[serde(skip)]
    pub net_before_cost: Vec<Option<f64>>,
}

impl Trace {
    pub fn margin(&self, seat_cost: f64, size: usize) -> Option<f64> {
        let n = self.net_before_cost.len();
        self.net_before_cost[n - 1].map(|net| net - n as f64 * size as f64 * seat_cost)
    }

    pub fn break_even(&self, seat_cost: f64, size: usize) -> Option<usize> {
        self.net_before_cost
            .iter()
            .enumerate()
            .find_map(|(i, net)| {
                let cost = (i + 1) as f64 * size as f64 * seat_cost;
                net.is_some_and(|v| v >= cost).then_some(i + 1)
            })
    }
}

/// Rows have identical work and amount in a frozen snapshot. Cache by
/// the epoch varint widths too so a width transition still gets repriced.
fn quote(
    person: &Persona,
    shape: Shape,
    prices: Prices,
    spends: usize,
    range: std::ops::Range<usize>,
    cache: &mut std::collections::HashMap<(usize, usize, usize), Option<Tx>>,
) -> Option<Tx> {
    let rows = &person.earned[range];
    let widths = rows
        .iter()
        .map(|row| shekyl_wire::varint::varint_len(row.work.epoch))
        .sum();
    *cache
        .entry((spends, rows.len(), widths))
        .or_insert_with(|| {
            let refs = rows.iter().collect::<Vec<_>>();
            prices.wallet_claim(shape, &person.holdings, &refs, spends)
        })
}

/// Both the lifetime and the A3 cadence probe take the longest legal
/// prefix before checking whether its gross covers the transaction.
pub(super) fn longest_prefix(
    available: usize,
    mut candidate: impl FnMut(usize) -> Option<Tx>,
) -> Option<(usize, Tx)> {
    (1..=available.min(CAP))
        .rev()
        .find_map(|len| candidate(len).map(|tx| (len, tx)))
}

pub(super) fn simulate(
    p: &Persona,
    y: &Snapshot,
    shape: Shape,
    arm: Arm,
    terms: Terms,
    carry: CapitalCarry,
) -> Result<Trace, Refusal> {
    let rate = y.standard_rate_atomic;
    let prices = Prices::new(y, rate);
    #[cfg(test)]
    let prices = prices.with_claim_limit(terms.claim_limit.unwrap_or(TX_WEIGHT_LIMIT));
    let bond = p.bond();
    let send = prices.ordinary(1);
    let post = prices.post(&p.holdings, bond);
    let quoted_release = prices.wallet_release(PERSONA_SPENDS, bond);
    let drain = prices.ordinary(PERSONA_SPENDS);
    if [send, post, quoted_release, drain]
        .iter()
        .any(|tx| tx.weight > TX_WEIGHT_LIMIT as u64)
    {
        return Err(Refusal::Weight);
    }
    let allowance = if terms.prefund_drain { drain.fee } else { 0 };
    let cash = quoted_release.fee + p.cover + allowance;
    let funding = bond + post.fee + cash;
    let mut pos = Position::new(shape, bond, cash);
    let limit = prices.fee_spend_limit(shape);
    let (mut start, mut paid, mut fees, mut claims, mut claim_weight, mut largest_batch) =
        (0, 0, 0, 0, 0, 0);
    let mut claimed_epochs = 0;
    let mut last_refusal = None;
    let mut first_self_funded_exit = None;
    let mut first_payable_exit = None;
    let mut net_before_cost = Vec::new();
    let mut expired_amount = 0;
    let mut cache = std::collections::HashMap::new();
    let life = p.earned.len();
    assert!(life > 0);
    assert!(p.earned.windows(2).all(|r| r[0].amount == r[1].amount));
    for i in 0..life {
        let now = i + lag();
        while start < i && expired(start, now, arm.window) {
            expired_amount += p.earned[start].amount;
            start += 1;
        }
        let due = arm.due(now, now - start, p.key);
        if due && !terms.no_claims && p.offline_draws[i] >= f64::from(arm.offline_pct) / 100. {
            while start <= i {
                // The sweep takes every eligible coin. Changing the
                // batch cannot reduce the number of fee inputs.
                if let Err(reason) = pos.check_inputs(limit) {
                    last_refusal = Some(reason);
                    break;
                }
                let Some((len, tx)) = longest_prefix(i + 1 - start, |len| {
                    quote(
                        p,
                        shape,
                        prices,
                        pos.spends(),
                        start..start + len,
                        &mut cache,
                    )
                }) else {
                    last_refusal = Some(Refusal::Weight);
                    break;
                };
                let gross = p.earned[start].amount * len as u64;
                if !arm.accepts(gross, tx) {
                    last_refusal = Some(Refusal::Value);
                    break;
                }
                if let Err(reason) = pos.claim(gross, tx, limit) {
                    last_refusal = Some(reason);
                    break;
                }
                largest_batch = largest_batch.max(len);
                claimed_epochs += len;
                start += len;
                paid += gross;
                fees += tx.fee;
                claims += 1;
                claim_weight += tx.weight;
                if !terms.split {
                    break;
                }
            }
        }
        let exit = pos.exit(prices, false);
        let release = exit.release.unwrap();
        let net_claims = paid - fees;
        if bond + net_claims >= release.fee + drain.fee {
            first_self_funded_exit.get_or_insert(i + 1);
        }
        if exit.blocked.is_none() {
            first_payable_exit.get_or_insert(i + 1);
        }
        let fixed = send.fee + post.fee + release.fee + drain.fee;
        let capital = skl(bond)
            * carry.rate()
            * (i + 1 + archival_params().release_cooldown_epochs as usize) as f64;
        net_before_cost.push(
            exit.blocked
                .is_none()
                .then(|| skl(net_claims) - skl(fixed) - capital),
        );
    }
    let exit = pos.exit(prices, false);
    let slashed = pos.exit(prices, true);
    let higher_rates = [rate * 3 / 2, rate * 2].map(|r| pos.exit(Prices::new(y, r), false));
    let release = exit.release.unwrap();
    let fixed_fees = send.fee + post.fee + release.fee + drain.fee;
    let gross = p.earned.iter().map(|e| e.amount).sum::<u64>();
    let pending = p.earned[start..].iter().map(|e| e.amount).sum::<u64>();
    assert_eq!(gross, paid + expired_amount + pending);
    assert_eq!(pos.liquid, cash + paid - fees);
    let tx_weight = send.weight + post.weight + claim_weight + release.weight + drain.weight;
    Ok(Trace {
        send,
        post,
        quoted_release,
        funding,
        bond,
        cover: p.cover,
        allowance,
        gross,
        paid,
        expired: expired_amount,
        pending,
        claims,
        claimed_epochs,
        claim_fees: fees,
        claim_weight,
        largest_batch,
        last_refusal,
        first_self_funded_exit,
        first_payable_exit,
        exit,
        slashed,
        higher_rates,
        fixed_fees,
        tx_weight,
        net_before_cost,
    })
}
