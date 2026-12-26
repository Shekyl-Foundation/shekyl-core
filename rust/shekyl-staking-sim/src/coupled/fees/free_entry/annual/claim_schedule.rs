// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Freeze the Standard quote at the free-entry basket. A3 varies the
//! credited reward around that quote, without repricing any market.
use super::super::position::Position;
use super::*;

#[derive(Clone, Copy, Debug, Serialize)]
pub struct ClaimBatch {
    pub epochs: u64,
    pub fee_atomic: u64,
}

#[derive(Serialize)]
pub struct ClaimSchedule {
    pub every_epoch: ClaimBatch,
    pub window: Vec<ClaimBatch>,
    pub scheduled_paid_epochs: usize,
    pub scheduled_expired_atomic: u64,
    pub scheduled_pending_atomic: u64,
    pub scheduled_reward_atomic: u64,
}

impl MarketYear {
    /// Quote the same first occupied class as Market::point. Its scheduled
    /// trace is the comparison for the two fixed A3 cadences. An empty
    /// market has no priced entrant and therefore no claim quote.
    pub fn claim_schedule(
        &self,
        market: &placement::MarketObservation,
    ) -> Result<Option<ClaimSchedule>, String> {
        let y = &self.snapshot;
        let shards = market.shards.len() as u64;
        if market.year != y.year || y.closed_at_least_epochs_ago.get(2) != Some(&shards) {
            return Err("claim quote belongs to a different market".into());
        }
        let count = market.personas().len() as u64;
        if count == 0 {
            return Ok(None);
        }
        let exp = experiment(y, shards, market.seed);
        let basket = Basket::new(y, shards, market.size);
        let book = Book::new(shards, market.size, count);
        let classes = basket.classes(shards, book);
        let (_, overlap) = classes
            .groups
            .into_iter()
            .find(|(n, _)| *n > 0)
            .expect("nonempty book");
        let person = basket
            .trace(
                y,
                book,
                classes.sigma,
                overlap,
                exp.seed,
                exp.arm.window.max(exp.life),
            )
            .map_err(|e| format!("priced claim basket refused: {e:?}"))?;
        let trace = exp
            .assess(&basket, book, classes.sigma, overlap)
            .map_err(|e| format!("priced lifetime refused: {e:?}"))?;
        let prices = Prices::new(y, y.standard_rate_atomic);
        let spends = Position::new(exp.shape, person.bond(), 0).spends();
        let quote = |rows: &[Earned]| {
            let (len, tx) = lifetime::longest_prefix(rows.len(), |len| {
                let batch = rows[..len].iter().collect::<Vec<_>>();
                prices.wallet_claim(exp.shape, &person.holdings, &batch, spends)
            })
            .ok_or("no feasible claim for a priced basket")?;
            Ok::<_, String>(ClaimBatch {
                epochs: len as u64,
                fee_atomic: tx.fee,
            })
        };
        let mut window = Vec::new();
        let mut rows = &person.earned[..exp.arm.window];
        while !rows.is_empty() {
            let batch = quote(rows)?;
            rows = &rows[batch.epochs as usize..];
            window.push(batch);
        }
        Ok(Some(ClaimSchedule {
            every_epoch: quote(&person.earned[..1])?,
            window,
            scheduled_paid_epochs: trace.claimed_epochs,
            scheduled_expired_atomic: trace.expired,
            scheduled_pending_atomic: trace.pending,
            scheduled_reward_atomic: person.earned[0].amount,
        }))
    }
}
