// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain M's ballast (`CHAIN_FORGE.md` `CF-7`): the fan-out, the blocks
//! that carry the design load, and the pool of watched outputs they spend.
//!
//! Nothing here is a weight written down. The design load is
//! [`DESIGN_LOAD_SPENDS`] spends of the design-load shape at the chain's
//! own layers, priced at the daemon's rate; the limits are the validator's.
//! A block-size re-derivation moves them and costs a re-forge.

use std::collections::VecDeque;

use shekyl_chain_ingest::priced::{assert_priced, fee_at, SIZING_FEE};
use shekyl_chain_ingest::scenario::Mined;
use shekyl_chain_ingest::scenario_shard::{closed_shards, maturity, ClosedShard};
use shekyl_harness_spender::{MinerWallet, Owner, Spender};
use shekyl_tx_weight::{
    predict_weight, InputCount, OutputCount, SpendLayers, DESIGN_LOAD_SPENDS,
    DESIGN_LOAD_SPEND_INPUTS, DESIGN_LOAD_SPEND_OUTPUTS, MAX_OUTPUTS,
};
use shekyl_types::{BlockHeight, SettlementEpoch, ShardId};
use shekyl_wire::transaction::COINBASE_RESERVE;
use shekyl_wire::{Ct, Transaction};

use super::{Built, BuiltKind, Forge, ForgeFault};

/// How many times the watched outputs a block of the design load spends
/// the fan-out pays a block. Each pool output carries ballast once a
/// maturity, losing a fee each time, and the measured blocks' spends join
/// many of them into two; the headroom keeps the pool ahead of both.
const FAN_OUT_HEADROOM: u64 = 2;

/// Ballast blocks between two of [`Forge::report`]'s lines.
const BALLAST_REPORT_EVERY: u64 = 100;

/// The ballast: the shape every block after [`Action::FanOut`] carries,
/// the watched outputs it spends, and a spender kept at the tip.
///
/// [`Action::FanOut`]: shekyl_chain_forge::Action::FanOut
pub(super) struct Ballast {
    /// Outputs each ballast spend pays.
    outputs: usize,
    /// The tree after every block of the chain up to [`Self::pushed`].
    pub(super) spender: Spender,
    /// Blocks of the chain pushed to [`Self::spender`].
    pushed: usize,
    /// Watched outputs not yet spent, oldest first.
    pub(super) pool: VecDeque<WatchedOutput>,
}

/// A watched output and the block that paid it.
#[derive(Clone, Copy)]
pub(super) struct WatchedOutput {
    pub(super) key: [u8; 32],
    paid_at: BlockHeight,
}

/// What one block's ballast is: its spends' price and shape at the
/// connecting height, and how many reach the design load.
pub(super) struct BallastBlock {
    /// Where the spends' inputs come from.
    inputs: Inputs,
    /// The spends the block lists.
    count: usize,
    /// Each spend's fee.
    fee: u64,
    /// The sized spend each built one is priced against.
    sized: Transaction,
    /// The daemon's rate for the block.
    rate: u64,
    /// The design load at the block's layers.
    design_load: u64,
    /// The limit in force for the block.
    limit: u64,
    /// The block lists fewer spends than the design load needs: the limit
    /// in force holds no more, or it is a fan-out block.
    short: bool,
}

/// Where a ballast block's inputs come from.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Inputs {
    /// Kept coinbases: the fan-out's blocks, before any watched output
    /// matures.
    Coinbases,
    /// The oldest matured watched outputs.
    Pool,
}

/// One ballast spend's input.
#[derive(Clone, Copy)]
enum Spent {
    /// A kept coinbase, by its height.
    Coinbase(BlockHeight),
    /// A watched output, by its key.
    Owned([u8; 32]),
}

/// A ballast step before the fan-out that starts the ballast.
pub(super) fn no_ballast() -> ForgeFault {
    ForgeFault::Plan("a fan-out step comes first: no ballast".into())
}

/// The weight of `block`'s coinbase, its miner transaction: production
/// weighs a block as that and its listed bodies (`block_weight`), so a
/// block this forging mined and one of a resumed forging's prefix read the
/// same.
fn coinbase_weight(block: &shekyl_wire::block::Block) -> u64 {
    u64::try_from(block.miner_transaction.weight()).expect("a weight fits")
}

/// [`coinbase_weight`] of a block this forging mined, held to the weight
/// its verdict derived less its listed bodies'.
fn mined_coinbase_weight(mined: &Mined) -> u64 {
    let listed: u64 = mined
        .template
        .transactions
        .iter()
        .map(|tx| u64::try_from(tx.weight()).expect("a weight fits"))
        .sum();
    let weight = coinbase_weight(&mined.template.block);
    assert_eq!(
        weight,
        mined.weights.weight.to_raw() - listed,
        "block {}'s verdict weighs its coinbase as production does",
        mined.height
    );
    weight
}

/// A spend's layers: one more than the depth its proof states.
pub(super) fn layers_of(spend: &Transaction) -> Result<u8, ForgeFault> {
    match &spend.ct {
        Ct::Fcmp {
            prunable: Some(prunable),
            ..
        } => u8::try_from(prunable.tree_depth + 1)
            .map_err(|_| ForgeFault::Plan("a proof's depth fits a layer count".into())),
        _ => Err(ForgeFault::Plan("a sized spend carries its proof".into())),
    }
}

/// The weight of [`DESIGN_LOAD_SPENDS`] design-load spends at `layers`,
/// each at `fee`, plus `coinbase`: the design load.
pub(super) fn design_load(layers: u8, fee: u64, coinbase: u64) -> Result<u64, ForgeFault> {
    let layers = SpendLayers::new(layers)
        .ok_or_else(|| ForgeFault::Plan(format!("{layers} is not a spend's layer count")))?;
    let spend = predict_weight(
        InputCount::clamped(DESIGN_LOAD_SPEND_INPUTS),
        OutputCount::clamped(DESIGN_LOAD_SPEND_OUTPUTS),
        layers.as_proof(),
        fee,
    );
    Ok(DESIGN_LOAD_SPENDS * u64::try_from(spend).expect("a weight fits") + coinbase)
}

impl Ballast {
    /// A ballast a resumed forging walks up from an empty chain: nothing
    /// pushed, an empty pool. The walk then applies [`Self::watch`],
    /// [`Self::watch_change`] and [`Self::take`] to the prefix.
    pub(super) fn started(outputs: usize, spender: Spender) -> Self {
        Self {
            outputs,
            spender,
            pushed: 0,
            pool: VecDeque::new(),
        }
    }

    /// Push every block of `chain` the spender has not seen.
    pub(super) fn sync(&mut self, chain: &[Mined]) {
        for block in &chain[self.pushed..] {
            self.spender.push(block);
        }
        self.pushed = chain.len();
    }

    /// Watch every output `spend` pays, paid at `paid_at`: a fan-out
    /// spend's, whose outputs share its coinbase equally, or a measured
    /// spend's.
    pub(super) fn watch(&mut self, spend: &Transaction, paid_at: BlockHeight) {
        for output in &spend.prefix.outputs {
            self.spender.own(output.key);
            self.pool.push_back(WatchedOutput {
                key: output.key,
                paid_at,
            });
        }
    }

    /// Watch one output, paid at `paid_at`: a pool spend's change. Its
    /// other outputs carry an atomic unit each and are not watched, so a
    /// watched output loses only a fee a use, where an equal split would
    /// leave each output too small to pay the next spend's fee.
    pub(super) fn watch_change(&mut self, key: [u8; 32], paid_at: BlockHeight) {
        self.spender.own(key);
        self.pool.push_back(WatchedOutput { key, paid_at });
    }

    /// The oldest watched outputs spendable at `connecting`, `count` of
    /// them, taken from the pool.
    pub(super) fn take(
        &mut self,
        count: usize,
        connecting: BlockHeight,
    ) -> Result<Vec<WatchedOutput>, ForgeFault> {
        let matured = self
            .pool
            .iter()
            .take_while(|watched| watched.paid_at.to_raw() + maturity() <= connecting.to_raw())
            .count();
        if matured < count {
            return Err(ForgeFault::Plan(format!(
                "the ballast holds {matured} spendable outputs at {connecting}; the block needs {count}"
            )));
        }
        Ok(self.pool.drain(..count).collect())
    }
}

impl Forge {
    /// The tip's coinbase weight: held to its verdict when this forging
    /// mined it.
    pub(super) fn tip_coinbase_weight(&self) -> u64 {
        self.chain
            .last()
            .map_or_else(|| coinbase_weight(self.tip_block()), mined_coinbase_weight)
    }

    /// The ballast, once [`Action::FanOut`] has started it.
    ///
    /// [`Action::FanOut`]: shekyl_chain_forge::Action::FanOut
    pub(super) fn ballast(&mut self) -> Result<&mut Ballast, ForgeFault> {
        self.ballast.as_mut().ok_or_else(no_ballast)
    }

    /// [`Action::FanOut`]: the ballast's first [`maturity`] blocks. Each
    /// spends kept coinbases to the miner in `outputs` equal outputs, every
    /// output watched: as many coinbases as, at `outputs` outputs a spend,
    /// feed [`FAN_OUT_HEADROOM`] times the spends a block of the design
    /// load lists once their outputs mature. Every later ballast spend
    /// keeps its input's value in one change output, the one watched. The first are spendable in the block after the fan-out's
    /// last, so from then on every block carries ballast at the design
    /// load.
    ///
    /// The fan-out is that small on purpose. It first mines empty blocks
    /// until its coinbases are spendable, and the long-term median is taken
    /// over every block of the window, so a long run of empty blocks keeps
    /// it at the zone. The effective median is at most the surge factor
    /// times the long-term one, so the design-load limit comes into force
    /// only once ballast blocks are most of the window.
    ///
    /// [`Action::FanOut`]: shekyl_chain_forge::Action::FanOut
    pub(super) async fn fan_out(&mut self, outputs: u32) -> Result<Vec<ClosedShard>, ForgeFault> {
        let mut closes = Vec::new();
        if self.ballast.is_some() {
            return Err(ForgeFault::Plan("the ballast is already fanned out".into()));
        }
        let outputs = usize::try_from(outputs).expect("a count fits");
        if !(2..=MAX_OUTPUTS).contains(&outputs) {
            return Err(ForgeFault::Plan(format!(
                "a ballast spend pays 2 to {MAX_OUTPUTS} outputs, not {outputs}"
            )));
        }
        // Size one spend from the next kept coinbase, once it is spendable.
        let first = self.next_kept();
        let first_spendable = BlockHeight::from_raw(first + maturity());
        while self.connecting() < first_spendable {
            let mined = self.scenario().mine(1).await;
            self.chain.extend(mined);
            closes.extend(self.note_closes().await?);
        }
        let connecting = self.connecting();
        let network = self.scenario().network_id();
        let spender = self.spender_on(network);
        let rate = self.scenario().connecting_default_rate().await;
        let wallet = self.scenario().wallet();
        let sized = spender.spend_coinbase_paying(
            wallet,
            BlockHeight::from_raw(first),
            connecting,
            SIZING_FEE,
            outputs,
        );
        let fee = fee_at(&sized, rate);
        let weight = u64::try_from(sized.weight()).expect("a weight fits");
        let coinbase = self.tip_coinbase_weight();
        let design_load = design_load(layers_of(&sized)?, fee, coinbase)?;
        let per_block = design_load.saturating_sub(coinbase).div_ceil(weight);
        let spends =
            (FAN_OUT_HEADROOM * per_block).div_ceil(u64::try_from(outputs).expect("a count fits"));
        let last = first + spends * maturity() - 1;
        while self.connecting() < BlockHeight::from_raw(last + maturity()) {
            let mined = self.scenario().mine(1).await;
            self.chain.extend(mined);
            closes.extend(self.note_closes().await?);
        }
        self.ballast = Some(Ballast {
            outputs,
            spender: self.spender_on(network),
            pushed: self.chain.len(),
            pool: VecDeque::new(),
        });
        for _ in 0..maturity() {
            let mut plan = self.ballast_block(0, Inputs::Coinbases).await?;
            plan.count = plan
                .count
                .min(usize::try_from(spends).expect("a count fits"));
            plan.short = true;
            let listed = self.build_ballast(&plan)?;
            let block = self
                .scenario()
                .mine_admitted(listed)
                .await
                .unwrap_or_else(|fault| panic!("a fan-out block connects: {fault}"));
            Self::held_to(&block, &plan)?;
            self.chain.push(block);
            closes.extend(self.note_closes().await?);
        }
        self.report("fan-out").await;
        Ok(closes)
    }

    /// Record the shards the block just connected closed, at its height:
    /// the connector's count moved past the plan's. Every block a ballast
    /// step connects calls it, since a ballast spend pays outputs and any
    /// block of them can close a shard.
    pub(super) async fn note_closes(&mut self) -> Result<Vec<ClosedShard>, ForgeFault> {
        let now = closed_shards(self.scenario()).await;
        let known = u64::try_from(self.closed.len()).expect("a count fits");
        if now < known {
            return Err(ForgeFault::Plan(format!(
                "{now} shards closed, the plan knows {known}"
            )));
        }
        let close_height = self.tip_height();
        let recorded: Vec<ClosedShard> = (known..now)
            .map(|shard| ClosedShard {
                shard: ShardId::from_raw(shard),
                close_height,
            })
            .collect();
        self.closed.extend(recorded.iter().copied());
        Ok(recorded)
    }

    /// One line on stderr: where a ballast step stands, so a long forging
    /// that stops says how far it got and what the limit was.
    pub(super) async fn report(&mut self, what: &str) {
        let height = self.tip_height();
        let pool = self
            .ballast
            .as_ref()
            .map_or(0, |ballast| ballast.pool.len());
        let closed = self.closed.len();
        match self.scenario().facts().await {
            Ok(facts) => eprintln!(
                "forge: {what}: block {height}, {closed} shards closed, pool {pool}, limit in \
                 force {}, effective median {}, long-term {}",
                facts
                    .medians
                    .limit(shekyl_economics::economic_params())
                    .to_raw(),
                facts.medians.effective_median.to_raw(),
                facts.medians.long_term_effective_median.to_raw()
            ),
            Err(fault) => eprintln!("forge: {what}: block {height}: no facts: {fault}"),
        }
    }

    /// The next kept coinbase [`Forge::reserve`] hands out.
    fn next_kept(&self) -> u64 {
        if self.reserved < super::FILL_FROM_COINBASE {
            self.reserved
        } else {
            self.above_fill
        }
    }

    /// The ballast a block at the connecting height lists beside `beside`,
    /// whose weight is `beside_weight`, its inputs from `inputs`: enough
    /// spends to weigh the design load, or as many as the limit in force
    /// holds while it is lower.
    pub(super) async fn ballast_block(
        &mut self,
        beside_weight: u64,
        inputs: Inputs,
    ) -> Result<BallastBlock, ForgeFault> {
        let connecting = self.connecting();
        let params = shekyl_economics::economic_params();
        let facts = self
            .scenario()
            .facts()
            .await
            .map_err(|fault| ForgeFault::Plan(format!("the connector's facts: {fault}")))?;
        let limit = facts.medians.limit(params).to_raw();
        let rate = self.scenario().connecting_default_rate().await;
        let coinbase = self.tip_coinbase_weight();
        let wallet = self.scenario().wallet();
        let next_kept = BlockHeight::from_raw(self.next_kept());
        let ballast = self.ballast.as_mut().ok_or_else(no_ballast)?;
        ballast.sync(&self.chain);
        let sized = match inputs {
            Inputs::Coinbases => ballast.spender.spend_coinbase_paying(
                wallet,
                next_kept,
                connecting,
                SIZING_FEE,
                ballast.outputs,
            ),
            Inputs::Pool => {
                let probe = *ballast.pool.front().ok_or_else(|| {
                    ForgeFault::Plan(
                        "the ballast's pool is empty: nothing to size a spend from".into(),
                    )
                })?;
                let owner = Owner::miner(wallet);
                ballast.spender.spend_owned_paying(
                    vec![ballast.spender.owned_input(&owner, probe.key, connecting)],
                    connecting,
                    SIZING_FEE,
                    wallet.recipient(),
                    ballast.outputs,
                )
            }
        };
        let fee = fee_at(&sized, rate);
        let weight = u64::try_from(sized.weight()).expect("a weight fits");
        let design_load = design_load(layers_of(&sized)?, fee, coinbase)?;
        let reserve = u64::try_from(COINBASE_RESERVE).expect("the reserve fits");
        let needed = design_load
            .saturating_sub(coinbase + beside_weight)
            .div_ceil(weight);
        let fits = limit.saturating_sub(reserve + beside_weight) / weight;
        Ok(BallastBlock {
            inputs,
            count: usize::try_from(needed.min(fits)).expect("a count fits"),
            fee,
            sized,
            rate,
            design_load,
            limit,
            short: needed > fits,
        })
    }

    /// Build `plan`'s ballast spends for the connecting height, from kept
    /// coinbases or the oldest watched outputs as `plan` says, and watch
    /// what they pay.
    pub(super) fn build_ballast(
        &mut self,
        plan: &BallastBlock,
    ) -> Result<Vec<Transaction>, ForgeFault> {
        let connecting = self.connecting();
        let spent: Vec<Spent> = match plan.inputs {
            Inputs::Coinbases => (0..plan.count)
                .map(|_| self.reserve(connecting).map(Spent::Coinbase))
                .collect::<Result<_, _>>()?,
            Inputs::Pool => self
                .ballast()?
                .take(plan.count, connecting)?
                .into_iter()
                .map(|watched| Spent::Owned(watched.key))
                .collect(),
        };
        let seeds: Vec<_> = spent
            .iter()
            .map(|_| {
                let spend = self.next_spend();
                self.seeds.spend(spend)
            })
            .collect();
        let wallet = MinerWallet::harness_regtest();
        let ballast = self.ballast.as_mut().ok_or_else(no_ballast)?;
        let (spender, outputs) = (&ballast.spender, ballast.outputs);
        let built: Vec<(Transaction, Option<[u8; 32]>)> = std::thread::scope(|scope| {
            let handles: Vec<_> = spent
                .iter()
                .zip(seeds)
                .map(|(&input, seeds)| {
                    scope.spawn(move || {
                        let drawn = spender.drawing(seeds);
                        let body = match input {
                            Spent::Coinbase(coinbase) => (
                                drawn.spend_coinbase_paying(
                                    wallet, coinbase, connecting, plan.fee, outputs,
                                ),
                                None,
                            ),
                            Spent::Owned(key) => {
                                let sourced =
                                    spender.owned_input(&Owner::miner(wallet), key, connecting);
                                // Each output carries at least one atomic unit.
                                let needs = plan
                                    .fee
                                    .saturating_add(u64::try_from(outputs).expect("small"));
                                let amount = sourced.input.amount.to_raw();
                                if amount < needs {
                                    return Err(ForgeFault::Plan(format!(
                                        "a ballast input carries {amount} at {connecting}; \
                                         its spend's fee and outputs need {needs}"
                                    )));
                                }
                                let (body, change) = drawn.spend_owned_with_change(
                                    vec![sourced],
                                    connecting,
                                    plan.fee,
                                    wallet.recipient(),
                                    outputs,
                                );
                                (body, Some(change))
                            }
                        };
                        assert_priced(&body.0, &plan.sized, plan.rate);
                        Ok(body)
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a ballast spend builds"))
                .collect::<Result<Vec<_>, ForgeFault>>()
        })?;
        let mut listed = Vec::with_capacity(built.len());
        for ((body, change), input) in built.into_iter().zip(&spent) {
            match change {
                Some(change) => ballast.watch_change(change, connecting),
                None => ballast.watch(&body, connecting),
            }
            self.built.push(Built {
                body: body.clone(),
                connecting,
                kind: match *input {
                    Spent::Coinbase(coinbase) => BuiltKind::Paying { coinbase },
                    Spent::Owned(output_key) => BuiltKind::Owned { output_key },
                },
            });
            listed.push(body);
        }
        Ok(listed)
    }

    /// Hold the block just mined to `plan`: within the limit in force, and
    /// at the design load or more unless the limit was lower.
    pub(super) fn held_to(block: &Mined, plan: &BallastBlock) -> Result<(), ForgeFault> {
        let weight = block.weights.weight.to_raw();
        if weight > plan.limit || (!plan.short && weight < plan.design_load) {
            return Err(ForgeFault::Plan(format!(
                "block {} weighs {weight}: design load {}, limit {}",
                block.height, plan.design_load, plan.limit
            )));
        }
        Ok(())
    }

    /// Mine one plain block of `beside` and ballast, through the pool.
    pub(super) async fn mine_ballasted(
        &mut self,
        beside: Vec<Transaction>,
    ) -> Result<Vec<ClosedShard>, ForgeFault> {
        let beside_weight = beside
            .iter()
            .map(|tx| u64::try_from(tx.weight()).expect("a weight fits"))
            .sum();
        let plan = self.ballast_block(beside_weight, Inputs::Pool).await?;
        let mut listed = beside;
        listed.extend(self.build_ballast(&plan)?);
        let block = self
            .scenario()
            .mine_admitted(listed)
            .await
            .unwrap_or_else(|fault| panic!("a ballast block connects: {fault}"));
        Self::held_to(&block, &plan)?;
        let height = block.height.to_raw();
        self.chain.push(block);
        let closes = self.note_closes().await?;
        if height % BALLAST_REPORT_EVERY == 0 {
            self.report("ballast").await;
        }
        Ok(closes)
    }

    /// [`Action::Ballast`]: ballast blocks until `shards` are closed. Each
    /// block records its closes ([`Self::note_closes`]).
    ///
    /// [`Action::Ballast`]: shekyl_chain_forge::Action::Ballast
    pub(super) async fn ballast_to(&mut self, shards: u64) -> Result<Vec<ClosedShard>, ForgeFault> {
        let closed = |forge: &Self| u64::try_from(forge.closed.len()).expect("a count fits");
        if closed(self) >= shards {
            return Err(ForgeFault::Plan(format!(
                "{} shards are closed; nothing to fill toward {shards}",
                closed(self)
            )));
        }
        let mut closes = Vec::new();
        while closed(self) < shards {
            closes.extend(self.mine_ballasted(Vec::new()).await?);
        }
        self.report("ballast step").await;
        Ok(closes)
    }
    /// The epoch after the joins', whose blocks draw: its open and its
    /// last block.
    pub(super) fn drawn_epoch(
        &self,
    ) -> Result<(SettlementEpoch, BlockHeight, BlockHeight), ForgeFault> {
        let join_epoch = self
            .personas
            .values()
            .map(|joined| joined.join_epoch)
            .max()
            .ok_or_else(|| ForgeFault::Plan("no persona has joined".into()))?;
        let drawn = SettlementEpoch::from_raw(join_epoch.to_raw() + 1);
        let seb = self.schedule.blocks().get();
        let open = BlockHeight::from_raw(drawn.to_raw() * seb);
        Ok((drawn, open, BlockHeight::from_raw(open.to_raw() + seb - 1)))
    }

    /// [`Action::BallastToDrawnEpoch`]: ballast blocks until the block
    /// before the drawn epoch opens, the checkpoint a resumed forging
    /// starts from.
    ///
    /// [`Action::BallastToDrawnEpoch`]: shekyl_chain_forge::Action::BallastToDrawnEpoch
    pub(super) async fn ballast_to_drawn_epoch(&mut self) -> Result<Vec<ClosedShard>, ForgeFault> {
        let (_, open, _) = self.drawn_epoch()?;
        if self.connecting() >= open {
            return Err(ForgeFault::Plan(format!(
                "block {} is past the drawn epoch's eve",
                self.tip_height()
            )));
        }
        let mut closes = Vec::new();
        while self.connecting() < open {
            closes.extend(self.mine_ballasted(Vec::new()).await?);
        }
        self.report("drawn epoch's eve").await;
        Ok(closes)
    }
}
