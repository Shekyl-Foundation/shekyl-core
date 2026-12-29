// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain M's joins (`CHAIN_FORGE.md` `CF-7`): every persona joins inside
//! one epoch, packed under the limit in force, each block filled with
//! ballast to the design load.

use shekyl_chain_ingest::emission_assembly::{pair_paid_by, PersonaPair};
use shekyl_chain_ingest::priced::{assert_priced, fee_at, SIZING_FEE};
use shekyl_chain_ingest::scenario_archival::shard_set;
use shekyl_chain_ingest::scenario_shard::{first_admissible_compact_join, ClosedShard};
use shekyl_chain_rules::CenRow;
use shekyl_harness_spender::{Persona, Recipient, Spender};
use shekyl_network::Network;
use shekyl_types::{BlockCount, ShardId};
use shekyl_wire::transaction::COINBASE_RESERVE;
use shekyl_wire::Transaction;

use super::ballast::no_ballast;
use super::{Built, BuiltKind, Forge, ForgeFault, JoinSpend, Joined, ENDPOINT};

impl Forge {
    /// [`Action::JoinAll`]: personas `0..personas` join `shards`, from the
    /// first height every held shard is admissible, as many to a block as
    /// fit under the limit in force, ballast filling each to the design
    /// load. Every join lands in one epoch, with the block after the last.
    ///
    /// Each join spends a kept coinbase, not a funding output: the pinned
    /// Chain M, whose prefix a resumed forging reads, is built so
    /// (`CHAIN_FORGE.md` `CF-R34`).
    ///
    /// [`Action::JoinAll`]: shekyl_chain_forge::Action::JoinAll
    pub(super) async fn join_all(
        &mut self,
        personas: u32,
        shards: &[u64],
    ) -> Result<Vec<ClosedShard>, ForgeFault> {
        let mut recorded = Vec::new();
        let closes: Vec<ClosedShard> = shards
            .iter()
            .map(|id| {
                self.closed
                    .iter()
                    .find(|closed| closed.shard == ShardId::from_raw(*id))
                    .copied()
                    .ok_or_else(|| ForgeFault::Plan(format!("shard {id} is not closed")))
            })
            .collect::<Result<_, _>>()?;
        let admissible = closes
            .iter()
            .map(|close| first_admissible_compact_join(&self.rules, *close))
            .max()
            .ok_or_else(|| ForgeFault::Plan("a compact join holds a closed shard".into()))?;
        while self.connecting() < admissible {
            recorded.extend(self.mine_ballasted(Vec::new()).await?);
        }
        let join_epoch = self.schedule.epoch_at(self.connecting());
        let params = shekyl_economics::economic_params();
        let mut next = 0u32;
        while next < personas {
            let connecting = self.connecting();
            if self.schedule.epoch_at(connecting + BlockCount::ONE) != join_epoch {
                return Err(ForgeFault::Plan(format!(
                    "{next} of {personas} personas joined before epoch {} ended",
                    join_epoch.to_raw()
                )));
            }
            let facts = self
                .scenario()
                .facts()
                .await
                .map_err(|fault| ForgeFault::Plan(format!("the connector's facts: {fault}")))?;
            let limit = facts.medians.limit(params).to_raw();
            let joins = self
                .build_joins(next, personas, shards, &closes, limit)
                .await?;
            let count = u32::try_from(joins.len()).expect("a count fits");
            let funded: Vec<(u32, PersonaPair)> = joins
                .iter()
                .zip(next..)
                .map(|(join, slot)| (slot, pair_paid_by(join)))
                .collect();
            recorded.extend(self.mine_ballasted(joins).await?);
            let block = self.last_mined();
            assert!(
                block.judged_by.contains(&CenRow::J15),
                "J15 judged block {connecting}'s joins"
            );
            for (slot, pair) in funded {
                let persona = self.plan_persona(slot);
                self.personas.insert(
                    slot,
                    Joined {
                        persona,
                        shards: closes.clone(),
                        join_epoch,
                        pair,
                        paid_at: connecting,
                        released: None,
                    },
                );
            }
            next += count;
        }
        self.report("join-all").await;
        Ok(recorded)
    }

    /// Persona `slot`, keyed from the plan's seed.
    fn plan_persona(&self, slot: u32) -> Persona {
        Persona::from_master(&self.seeds.persona_master(slot), Network::Regtest, slot)
            .with_signing_seed(&self.seeds.persona_signing(slot))
    }

    /// The joins of personas `next..` that fit one block under half the
    /// room `limit` leaves past the coinbase, the rest of it ballast.
    ///
    /// Sourced through the ballast's spender, brought up to the tip: a
    /// spender built over the whole chain for each join block would scan
    /// every ballast output again, which a chain at the design load makes
    /// most of the forging's time.
    async fn build_joins(
        &mut self,
        next: u32,
        personas: u32,
        shards: &[u64],
        closes: &[ClosedShard],
        limit: u64,
    ) -> Result<Vec<Transaction>, ForgeFault> {
        let mut ballast = self.ballast.take().ok_or_else(no_ballast)?;
        ballast.sync(&self.chain);
        let joins = self
            .joins_over(&ballast.spender, next, personas, shards, closes, limit)
            .await;
        self.ballast = Some(ballast);
        joins
    }

    /// [`Self::build_joins`] over `spender`, a spender at the tip.
    async fn joins_over(
        &mut self,
        spender: &Spender,
        next: u32,
        personas: u32,
        shards: &[u64],
        closes: &[ClosedShard],
        limit: u64,
    ) -> Result<Vec<Transaction>, ForgeFault> {
        let connecting = self.connecting();
        let rate = self.scenario().connecting_default_rate().await;
        let wallet = self.scenario().wallet();
        let holdings = shard_set(shards.to_vec());
        // Sized by the first persona's join over its own coinbase; every
        // join is one coinbase and one post of the same holdings, so each
        // weighs what it does.
        let first_coinbase = self.reserve(connecting)?;
        let first = self.plan_persona(next);
        let sizing = Persona::from_master(&self.seeds.persona_master(next), Network::Regtest, next);
        let sized = spender.spend_coinbase_to(
            wallet,
            first_coinbase,
            connecting,
            SIZING_FEE,
            Some(&sizing.join(holdings.clone(), ENDPOINT, spender.network())),
            &Recipient::persona(first.keys()),
        );
        let fee = fee_at(&sized, rate);
        let weight = u64::try_from(sized.weight()).expect("a weight fits");
        let reserve = u64::try_from(COINBASE_RESERVE).expect("the reserve fits");
        let room = limit.saturating_sub(reserve) / 2;
        let fit = u32::try_from((room / weight).max(1)).unwrap_or(u32::MAX);
        let take = fit.min(personas - next);
        let mut jobs = vec![(next, first_coinbase)];
        for slot in next + 1..next + take {
            jobs.push((slot, self.reserve(connecting)?));
        }
        let draws: Vec<_> = jobs
            .iter()
            .map(|_| {
                let spend = self.next_spend();
                self.seeds.spend(spend)
            })
            .collect();
        let seeds = &self.seeds;
        let joins: Vec<Transaction> = std::thread::scope(|scope| {
            let handles: Vec<_> = jobs
                .iter()
                .zip(draws)
                .map(|(&(slot, coinbase), spend_seeds)| {
                    let (sized, holdings) = (&sized, &holdings);
                    scope.spawn(move || {
                        let persona = Persona::from_master(
                            &seeds.persona_master(slot),
                            Network::Regtest,
                            slot,
                        )
                        .with_signing_seed(&seeds.persona_signing(slot));
                        let recipient = Recipient::persona(persona.keys());
                        let join = persona.join(holdings.clone(), ENDPOINT, spender.network());
                        let body = spender.drawing(spend_seeds).spend_coinbase_to(
                            wallet,
                            coinbase,
                            connecting,
                            fee,
                            Some(&join),
                            &recipient,
                        );
                        assert_priced(&body, sized, rate);
                        body
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a join builds"))
                .collect()
        });
        let held: Vec<u64> = closes.iter().map(|close| close.shard.to_raw()).collect();
        for (body, (slot, coinbase)) in joins.iter().zip(&jobs) {
            self.built.push(Built {
                body: body.clone(),
                connecting,
                kind: BuiltKind::Join {
                    spends: JoinSpend::Coinbase(*coinbase),
                    slot: *slot,
                    shards: held.clone(),
                },
            });
        }
        Ok(joins)
    }
}
