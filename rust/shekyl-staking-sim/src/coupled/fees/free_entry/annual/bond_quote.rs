// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! One frozen, fully served window. Quote wire capacity even when
//! the reward cannot cover the fee. No admission or cash test here.
use super::*;
use shekyl_archival_retention::{emission_wire::ShardWorkEntry, persona_shape::PERSONA_SPENDS};

#[derive(Clone, Copy)]
pub struct FeePoint {
    pub standard_rate_atomic: u64,
    pub spend_layers: u8,
    pub epoch: u64,
    pub shards: u64,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum Window {
    ZeroReward,
    DoesNotFit,
    SingleClaim,
    MultipleClaims,
}

#[derive(Clone, Copy, Serialize)]
pub struct BondQuote {
    pub shards: u64,
    pub post_atomic: u64,
    pub release_atomic: u64,
    pub window_epochs: u64,
    pub max_batch_epochs: u64,
    pub claims: u64,
    window: Window,
    /// Zero if there is no reward to claim. None if the full window
    /// cannot be encoded even across multiple transactions.
    pub window_fee_atomic: Option<u64>,
}

impl FeePoint {
    /// One entry per held shard, in basket order. A campaign can exceed
    /// the young archive, so allow at least the purchased set of ids.
    pub fn quote(self, micro: &[u64], reward_atomic: u64) -> BondQuote {
        let shards = micro.len() as u64;
        assert!((1..=MAX_HOLDINGS_SHARDS).contains(&micro.len()));
        let holdings = Basket::holdings(self.shards.max(shards), micro.len());
        let prices = Prices::at_depth(self.spend_layers, self.standard_rate_atomic);
        let bond = shards * archival_params().bond_floor_atomic;
        let window_epochs = archival_params().max_claim_age_w;
        let mut quote = BondQuote {
            shards,
            post_atomic: prices.post(&holdings, bond).fee,
            release_atomic: prices.wallet_release(PERSONA_SPENDS, bond).fee,
            window_epochs,
            max_batch_epochs: 0,
            claims: 0,
            window: Window::DoesNotFit,
            window_fee_atomic: None,
        };
        // The wire refuses a zero reward. No claim is sent, but
        // the post and release still cost their full quoted fees.
        if reward_atomic == 0 {
            quote.window = Window::ZeroReward;
            quote.window_fee_atomic = Some(0);
            return quote;
        }
        let entries: Vec<_> = holdings
            .shard_ids
            .iter()
            .zip(micro)
            .map(|(&shard_id, &work)| ShardWorkEntry {
                shard_id,
                serve_credit_bit: true,
                scarcity_micro: u32::try_from(work).expect("production scarcity"),
            })
            .collect();
        let rows: Vec<_> = (0..window_epochs)
            .map(|i| Earned {
                index: i as usize,
                amount: reward_atomic,
                work: WorkEpochClaim {
                    epoch: self.epoch + i,
                    shard_entries: entries.clone(),
                },
            })
            .collect();
        let mut total = 0;
        let mut pending = rows.as_slice();
        // Later epochs can only widen the epoch varints. A rejected
        // prefix cannot start fitting later in this frozen window.
        let mut limit = rows.len();
        while !pending.is_empty() {
            let Some((n, tx)) = lifetime::longest_prefix(pending.len().min(limit), |len| {
                let batch = pending[..len].iter().collect::<Vec<_>>();
                prices.wallet_claim(Shape::default(), &holdings, &batch, PERSONA_SPENDS)
            }) else {
                return quote;
            };
            limit = n;
            quote.claims += 1;
            quote.max_batch_epochs = quote.max_batch_epochs.max(n as u64);
            total += tx.fee;
            pending = &pending[n..];
        }
        quote.window = if quote.claims == 1 {
            Window::SingleClaim
        } else {
            Window::MultipleClaims
        };
        quote.window_fee_atomic = Some(total);
        quote
    }
}
