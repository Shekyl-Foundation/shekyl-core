// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain M's steps (`CHAIN_FORGE.md` `CF-7`, `CF-E35`): the max-bundle
//! chain.
//!
//! Chain M carries the block `PB-D1` times: the costliest shape to verify,
//! filled to the design-load limit, beside a bundle section at its full
//! budget. Four steps build it:
//!
//! - [`Action::FanOut`] mines the ballast's first blocks, whose inputs are
//!   kept coinbases, until the outputs they pay are spendable.
//! - [`Action::Ballast`] mines blocks of ballast until the shards are
//!   closed. Each block weighs the design load, or the limit in force while
//!   that is lower, so the chain's medians come to carry the design load
//!   and the limit in force comes to the design-load limit.
//! - [`Action::JoinAll`] joins the personas, packed into as few blocks as
//!   the limit holds, inside one epoch.
//! - [`Action::MaxBundle`] serves the epoch after the joins', every draw
//!   passing, holding some bundles back, and mines a measured block each
//!   time the held bundles inside the window sum to the section budget.
//!
//! Nothing here is a weight or a count written down. The design load is
//! [`DESIGN_LOAD_SPENDS`] spends of the design-load shape at the chain's
//! own layers, priced at the daemon's rate; the limits are the validator's
//! (`ChainFacts::medians`, `block_weight_limit`); the section budget is
//! `section_budget` at the plan's `D`, held equal to the mature network's
//! at the shipped epoch ([`MATURE_NETWORK_PAIRS`]). A block-size
//! re-derivation moves them and costs a re-forge, nothing more.

use std::collections::VecDeque;

use shekyl_archival_retention::bundle::section_budget;
use shekyl_archival_retention::{archival_params, MATURE_NETWORK_PAIRS};
use shekyl_chain_forge::{max_bundle_event, EventRecord, MeasuredShape};
use shekyl_chain_ingest::admitted_draws::{bundle_for, every_draw_passes, DrawnBundle};
use shekyl_chain_ingest::chain_drive::Driven;
use shekyl_chain_ingest::connector::{BundleOffered, OfferBundle};
use shekyl_chain_ingest::priced::{assert_priced, fee_at, SIZING_FEE};
use shekyl_chain_ingest::scenario::Mined;
use shekyl_chain_ingest::scenario_archival::shard_set;
use shekyl_chain_ingest::scenario_shard::{
    closed_shards, first_admissible_compact_join, maturity, ClosedShard,
};
use shekyl_chain_rules::{CenRow, SettlementEpochBlocks};
use shekyl_crypto_pq::held_key_image::HeldKeyImage;
use shekyl_harness_spender::{MinedBlock, MinerWallet, Owner, Persona, Recipient, Spender};
use shekyl_network::Network;
use shekyl_tx_weight::{
    predict_weight, InputCount, OutputCount, SpendLayers, DESIGN_LOAD_SPENDS,
    DESIGN_LOAD_SPEND_INPUTS, DESIGN_LOAD_SPEND_OUTPUTS, MAX_OUTPUTS,
};
use shekyl_types::{BlockCount, BlockHeight, SettlementEpoch, ShardId};
use shekyl_wire::transaction::COINBASE_RESERVE;
use shekyl_wire::{Ct, Transaction};

use super::{Built, BuiltKind, Forge, ForgeFault, Joined, ENDPOINT};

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
    spender: Spender,
    /// Blocks of the chain pushed to [`Self::spender`].
    pushed: usize,
    /// Watched outputs not yet spent, oldest first.
    pool: VecDeque<WatchedOutput>,
}

/// A watched output and the block that paid it.
#[derive(Clone, Copy)]
struct WatchedOutput {
    key: [u8; 32],
    paid_at: BlockHeight,
}

/// What one block's ballast is: its spends' price and shape at the
/// connecting height, and how many reach the design load.
struct BallastBlock {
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
enum Inputs {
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

/// A measured block's plan: the section and the spends.
struct Measured {
    /// The held bundles the block admits, in height order.
    section: Vec<DrawnBundle>,
    /// Spends of the measured shape.
    spends: Vec<Transaction>,
}

/// A ballast step before the fan-out that starts the ballast.
fn no_ballast() -> ForgeFault {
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
fn layers_of(spend: &Transaction) -> Result<u8, ForgeFault> {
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
fn design_load(layers: u8, fee: u64, coinbase: u64) -> Result<u64, ForgeFault> {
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

/// The section budget at `pairs` drawable pairs on `schedule`'s epoch,
/// held equal to the mature network's at the shipped epoch: the section
/// `PB-D1`'s shape 8 is pass/fail at.
///
/// # Errors
///
/// [`ForgeFault::Plan`] when the plan's `D` gives another budget.
pub fn plan_section_budget(pairs: u64, epoch_blocks: u64) -> Result<u64, ForgeFault> {
    let params = archival_params();
    let at = |d: u64, seb: u64| -> Result<u64, ForgeFault> {
        let seb = SettlementEpochBlocks::new(seb)
            .ok_or_else(|| ForgeFault::Plan(format!("{seb} is not an epoch length")))?;
        Ok(section_budget(params, d, seb).get())
    };
    let planned = at(pairs, epoch_blocks)?;
    let mature = at(
        u64::from(MATURE_NETWORK_PAIRS),
        params.settlement_epoch_blocks,
    )?;
    if planned == mature {
        Ok(planned)
    } else {
        Err(ForgeFault::Plan(format!(
            "{pairs} drawable pairs give a section budget of {planned} at {epoch_blocks} blocks an \
             epoch; the mature network's is {mature}"
        )))
    }
}

/// The held bundles, in height order, whose charges sum to `budget`: the
/// first such subset in the order of the bitmask over `held`. `None` when
/// no subset does.
fn exact_section(held: &[(BlockHeight, u64)], budget: u64) -> Option<Vec<BlockHeight>> {
    let n = held.len();
    if n == 0 || n >= u64::BITS as usize {
        return None;
    }
    (1u64..(1u64 << n)).find_map(|mask| {
        let chosen: Vec<&(BlockHeight, u64)> = held
            .iter()
            .enumerate()
            .filter(|(i, _)| mask >> i & 1 == 1)
            .map(|(_, held)| held)
            .collect();
        (chosen.iter().map(|(_, charge)| charge).sum::<u64>() == budget)
            .then(|| chosen.iter().map(|(h, _)| *h).collect())
    })
}

/// One measured block the plan's policy reaches: its height in the drawn
/// epoch and the charges of the bundles its section admits.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PlannedSection {
    /// Blocks past the drawn epoch's first.
    pub at: u64,
    /// Each admitted bundle's charge, in height order.
    pub charges: Vec<u64>,
}

/// The measured blocks [`Action::MaxBundle`]'s policy reaches in one drawn
/// epoch of `epoch_blocks`, at `pairs` drawable pairs, every draw passing,
/// over one selection of the draws seeded by `seed`: the plan builder's
/// check that the section it plans is one the count rule can produce
/// (`CHAIN_FORGE.md` `CF-7`). The plan builder runs it over many seeds.
///
/// The count is the production one (`draw_count` at `draw_horizon`), its
/// shortfall kept as `shekyl_chain_rules`' count keeps it: the epoch opens
/// at `COUNTED_DRAWS · D` visible, a block reads the prior shortfall less
/// what the prior block's admissions issued, and the draws of unadmitted
/// heights in its window are in flight. What an admission issues is
/// `shekyl_chain_rules::admission_plan`'s reduction: each pair counts at
/// most `COUNTED_DRAWS` draws, those already visible included. Selection
/// is with replacement, so a pair can be drawn past its counted draws, and
/// which pairs are drawn follows the block hashes, which the plan cannot
/// know. The model draws each block's pairs uniformly from a seeded
/// generator. The forging finds its sections on the chain itself and
/// refuses when it finds fewer; this is the plan-time answer.
///
/// [`Action::MaxBundle`]: shekyl_chain_forge::Action::MaxBundle
///
/// # Errors
///
/// [`ForgeFault::Plan`] for an epoch with no response window, or a count
/// the production functions refuse.
pub fn planned_sections(
    pairs: u64,
    epoch_blocks: u64,
    admit_first: u64,
    admit_after: u64,
    seed: u64,
) -> Result<Vec<PlannedSection>, ForgeFault> {
    use rand::{Rng as _, SeedableRng as _};
    use shekyl_archival_retention::{draw_count, draw_horizon};
    use shekyl_types::archival::COUNTED_DRAWS;
    let params = archival_params();
    let schedule = SettlementEpochBlocks::new(epoch_blocks)
        .ok_or_else(|| ForgeFault::Plan(format!("{epoch_blocks} is not an epoch length")))?;
    let window =
        usize::try_from(epoch_blocks / shekyl_archival_retention::constants::W2_EPOCH_DIVISOR)
            .expect("small");
    if window == 0 {
        return Err(ForgeFault::Plan(
            "the schedule has no response window".into(),
        ));
    }
    let budget = section_budget(params, pairs, schedule).get();
    let counted = u64::try_from(COUNTED_DRAWS).expect("a count fits");
    let mut rng = rand_chacha::ChaCha20Rng::seed_from_u64(seed);
    // Each pair's draws visible so far in the epoch.
    let mut visible_draws = vec![0u64; usize::try_from(pairs).expect("a count fits")];
    // What admitting the bundles of `heights` issues against the shortfall.
    let mut issue = |heights: &[usize], drawn: &[Vec<usize>]| -> u64 {
        let mut new: std::collections::BTreeMap<usize, u64> = std::collections::BTreeMap::new();
        for &h in heights {
            for &pair in &drawn[h] {
                *new.entry(pair).or_insert(0) += 1;
            }
        }
        new.into_iter()
            .map(|(pair, draws)| {
                let room = counted - visible_draws[pair].min(counted);
                visible_draws[pair] += draws;
                draws.min(room)
            })
            .sum()
    };
    let mut visible = counted * pairs;
    let mut carry = 0u32;
    let mut issued = 0u64;
    let mut counts: Vec<u64> = Vec::new();
    let mut drawn: Vec<Vec<usize>> = Vec::new();
    let mut revealed: Vec<bool> = Vec::new();
    let mut admit_until = admit_first;
    let mut filed: Option<usize> = None;
    let mut sections = Vec::new();
    for r in 0..epoch_blocks {
        let at = usize::try_from(r).expect("small");
        let lo = at.saturating_sub(window);
        // The count, on the parent's state: the prior shortfall less what
        // the prior block's admissions issued, and every unrevealed height
        // of the window in flight, this block's own admissions included.
        visible = visible.saturating_sub(issued);
        let in_flight: u64 = (lo..at).filter(|&h| !revealed[h]).map(|h| counts[h]).sum();
        let (count, next_carry) = draw_count(
            pairs,
            visible.saturating_sub(in_flight),
            draw_horizon(r, epoch_blocks, window as u64, params),
            epoch_blocks,
            carry,
            params,
        )
        .ok_or_else(|| ForgeFault::Plan(format!("no draw target at r {r}")))?;
        carry = next_carry;
        // This block's admissions, decided as the executor decides them:
        // the bundle filed after the block before it, or else a section of
        // held bundles whose charges reach the budget, or else the held
        // bundle whose window closes here.
        let admitted: Vec<usize> = if let Some(h) = filed.take() {
            vec![h]
        } else if r >= admit_until {
            let held: Vec<(BlockHeight, u64)> = (lo..at)
                .filter(|&h| !revealed[h])
                .map(|h| (BlockHeight::from_raw(h as u64), counts[h]))
                .collect();
            if let Some(heights) = exact_section(&held, budget) {
                let heights: Vec<usize> = heights
                    .iter()
                    .map(|h| usize::try_from(h.to_raw()).expect("small"))
                    .collect();
                sections.push(PlannedSection {
                    at: r,
                    charges: heights.iter().map(|&h| counts[h]).collect(),
                });
                admit_until = r + admit_after;
                heights
            } else {
                at.checked_sub(window)
                    .filter(|&closing| !revealed[closing])
                    .into_iter()
                    .collect()
            }
        } else {
            Vec::new()
        };
        for &h in &admitted {
            revealed[h] = true;
        }
        issued = issue(&admitted, &drawn);
        counts.push(count);
        drawn.push(
            (0..count)
                .map(|_| usize::try_from(rng.gen_range(0..pairs)).expect("a pair fits"))
                .collect(),
        );
        revealed.push(false);
        // This block's own bundle: filed now, or held.
        if r < admit_until && count > 0 {
            filed = Some(at);
        }
    }
    Ok(sections)
}

/// A join a resumed forging's prefix carries: the persona's slot, the block
/// that listed it, and the two outputs it paid the persona.
pub(super) struct WalkedJoin {
    pub(super) slot: u32,
    pub(super) height: BlockHeight,
    pub(super) backing_key: [u8; 32],
    pub(super) fee_key: [u8; 32],
}

/// One listed transaction of a prefix block, as the walk reads it.
enum Read<'a> {
    /// A spend of the kept coinbase at this height.
    Coinbase(u64, &'a Transaction),
    /// A spend of a watched output, by its key image.
    Owned([u8; 32], &'a Transaction),
}

impl Forge {
    /// Rebuild the ballast and the joins from a resumed forging's prefix
    /// (`CHAIN_FORGE.md` `CF-7`), each ballast spend paying `outputs`: the
    /// state a forging from genesis held at the checkpoint, derived from
    /// the chain the way the steps built it.
    ///
    /// Each block's spends are read by their inputs' key images. A spend of
    /// a kept coinbase takes the next one [`Forge::reserve`] hands out, as
    /// the step that built it did; one that pays the miner is a fan-out
    /// spend, every output watched, and one that pays a persona is a join,
    /// the slots in coinbase order. A spend of a watched output takes the
    /// oldest, as [`Ballast::take`] does, and its change, the one output
    /// above an atomic unit, is watched in the order the spends took the
    /// pool, not the block's listing order. Every listed body took one
    /// [`Forge::next_spend`]. The spender owns each block's new outputs
    /// before it scans the block, as a forging's does.
    pub(super) fn walk_prefix(&mut self, outputs: usize) -> Result<Vec<WalkedJoin>, ForgeFault> {
        let prefix = std::mem::take(&mut self.prefix);
        let walked = self.walk(&prefix, outputs);
        self.prefix = prefix;
        walked
    }

    fn walk(
        &mut self,
        prefix: &[super::PrefixBlock],
        outputs: usize,
    ) -> Result<Vec<WalkedJoin>, ForgeFault> {
        let network = self.scenario().network_id();
        let wallet = MinerWallet::harness_regtest();
        let owner = Owner::miner(wallet);
        let mut spender = Spender::on::<shekyl_harness_spender::Linked<'_>>(network, &[]);
        let mut pool: VecDeque<WatchedOutput> = VecDeque::new();
        let mut kept: std::collections::HashMap<[u8; 32], u64> = std::collections::HashMap::new();
        let mut joins: Vec<WalkedJoin> = Vec::new();
        for block in prefix {
            let linked = shekyl_harness_spender::Linked::new(&block.block, &block.listed);
            let h = MinedBlock::height(&linked);
            let read: Vec<Read<'_>> = block
                .listed
                .iter()
                .map(|tx| {
                    let images: Vec<[u8; 32]> = tx
                        .prefix
                        .inputs
                        .iter()
                        .filter_map(|input| match input {
                            shekyl_wire::Input::ToKey { key_image, .. } => Some(*key_image),
                            _ => None,
                        })
                        .collect();
                    match images.as_slice() {
                        [image] => Ok(kept
                            .get(image)
                            .map_or(Read::Owned(*image, tx), |&coinbase| {
                                Read::Coinbase(coinbase, tx)
                            })),
                        _ => Err(ForgeFault::Plan(format!(
                            "block {h} lists a spend of {} inputs; the resumed steps build one",
                            images.len()
                        ))),
                    }
                })
                .collect::<Result<_, _>>()?;
            let mut coinbases: Vec<(u64, &Transaction)> = read
                .iter()
                .filter_map(|read| match read {
                    Read::Coinbase(coinbase, tx) => Some((*coinbase, *tx)),
                    Read::Owned(..) => None,
                })
                .collect();
            coinbases.sort_by_key(|(coinbase, _)| *coinbase);
            let mut watched: Vec<[u8; 32]> = Vec::new();
            for (coinbase, tx) in coinbases {
                let reserved = self.reserve(h)?;
                if reserved.to_raw() != coinbase {
                    return Err(ForgeFault::Plan(format!(
                        "block {h} spends coinbase {coinbase}; the next kept is {reserved}"
                    )));
                }
                if Spender::scan_owned(&owner, tx, 0).is_some() {
                    for output in &tx.prefix.outputs {
                        watched.push(output.key);
                        pool.push_back(WatchedOutput {
                            key: output.key,
                            paid_at: h,
                        });
                    }
                } else {
                    let slot = u32::try_from(joins.len()).expect("a slot fits");
                    joins.push(WalkedJoin {
                        slot,
                        height: h,
                        backing_key: tx.prefix.outputs[0].key,
                        fee_key: tx.prefix.outputs[1].key,
                    });
                }
            }
            let owned: Vec<([u8; 32], &Transaction)> = read
                .iter()
                .filter_map(|read| match read {
                    Read::Owned(image, tx) => Some((*image, *tx)),
                    Read::Coinbase(..) => None,
                })
                .collect();
            if !owned.is_empty() {
                let matured = pool
                    .iter()
                    .take_while(|watched| watched.paid_at.to_raw() + maturity() <= h.to_raw())
                    .count();
                if matured < owned.len() {
                    return Err(ForgeFault::Plan(format!(
                        "block {h} spends {} watched outputs; {matured} are spendable",
                        owned.len()
                    )));
                }
                let front: Vec<[u8; 32]> = pool
                    .iter()
                    .take(owned.len())
                    .map(|watched| *spender.owned_key_image(&owner, watched.key).as_bytes())
                    .collect();
                let mut by_place: Vec<(usize, &Transaction)> = owned
                    .iter()
                    .map(|(image, tx)| {
                        front
                            .iter()
                            .position(|taken| taken == image)
                            .map(|place| (place, *tx))
                            .ok_or_else(|| {
                                ForgeFault::Plan(format!(
                                    "block {h} spends an output that is not among the {} oldest \
                                     watched",
                                    owned.len()
                                ))
                            })
                    })
                    .collect::<Result<_, _>>()?;
                by_place.sort_by_key(|(place, _)| *place);
                pool.drain(..owned.len());
                for (_, tx) in by_place {
                    let change: Vec<[u8; 32]> = tx
                        .prefix
                        .outputs
                        .iter()
                        .zip(0u64..)
                        .filter(|(_, index)| {
                            Spender::scan_owned(&owner, tx, *index)
                                .is_some_and(|(_, amount)| amount.to_raw() > 1)
                        })
                        .map(|(output, _)| output.key)
                        .collect();
                    let [change] = change.as_slice() else {
                        return Err(ForgeFault::Plan(format!(
                            "a ballast spend of block {h} pays {} outputs above an atomic unit; \
                             it pays its change in one",
                            change.len()
                        )));
                    };
                    watched.push(*change);
                    pool.push_back(WatchedOutput {
                        key: *change,
                        paid_at: h,
                    });
                }
            }
            for _ in &block.listed {
                self.next_spend();
            }
            for key in watched {
                spender.own(key);
            }
            spender.push(&linked);
            if let Ok(HeldKeyImage::Held(image)) = spender.coinbase_key_image(wallet, h) {
                kept.insert(*image.as_bytes(), h.to_raw());
            }
        }
        self.ballast = Some(Ballast {
            outputs,
            spender,
            pushed: 0,
            pool,
        });
        Ok(joins)
    }
}

impl Ballast {
    /// Push every block of `chain` the spender has not seen.
    fn sync(&mut self, chain: &[Mined]) {
        for block in &chain[self.pushed..] {
            self.spender.push(block);
        }
        self.pushed = chain.len();
    }

    /// Watch every output `spend` pays, paid at `paid_at`: a fan-out
    /// spend's, whose outputs share its coinbase equally, or a measured
    /// spend's.
    fn watch(&mut self, spend: &Transaction, paid_at: BlockHeight) {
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
    fn watch_change(&mut self, key: [u8; 32], paid_at: BlockHeight) {
        self.spender.own(key);
        self.pool.push_back(WatchedOutput { key, paid_at });
    }

    /// The oldest watched outputs spendable at `connecting`, `count` of
    /// them, taken from the pool.
    fn take(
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
    fn tip_coinbase_weight(&self) -> u64 {
        self.chain
            .last()
            .map_or_else(|| coinbase_weight(self.tip_block()), mined_coinbase_weight)
    }

    /// The ballast, once [`Action::FanOut`] has started it.
    ///
    /// [`Action::FanOut`]: shekyl_chain_forge::Action::FanOut
    fn ballast(&mut self) -> Result<&mut Ballast, ForgeFault> {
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
    pub(super) async fn fan_out(&mut self, outputs: u32) -> Result<(), ForgeFault> {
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
            self.note_closes().await?;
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
            self.note_closes().await?;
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
            self.note_closes().await?;
        }
        self.report("fan-out").await;
        Ok(())
    }

    /// Record the shards the block just connected closed, at its height:
    /// the connector's count moved past the plan's. Every block a ballast
    /// step connects calls it, since a ballast spend pays outputs and any
    /// block of them can close a shard.
    async fn note_closes(&mut self) -> Result<(), ForgeFault> {
        let now = closed_shards(self.scenario()).await;
        let known = u64::try_from(self.closed.len()).expect("a count fits");
        if now < known {
            return Err(ForgeFault::Plan(format!(
                "{now} shards closed, the plan knows {known}"
            )));
        }
        let close_height = self.tip_height();
        self.closed.extend((known..now).map(|shard| ClosedShard {
            shard: ShardId::from_raw(shard),
            close_height,
        }));
        Ok(())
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
    async fn ballast_block(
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
    fn build_ballast(&mut self, plan: &BallastBlock) -> Result<Vec<Transaction>, ForgeFault> {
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
    fn held_to(block: &Mined, plan: &BallastBlock) -> Result<(), ForgeFault> {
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
    async fn mine_ballasted(&mut self, beside: Vec<Transaction>) -> Result<(), ForgeFault> {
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
        self.note_closes().await?;
        if height % BALLAST_REPORT_EVERY == 0 {
            self.report("ballast").await;
        }
        Ok(())
    }

    /// [`Action::Ballast`]: ballast blocks until `shards` are closed. Each
    /// block records its closes ([`Self::note_closes`]).
    ///
    /// [`Action::Ballast`]: shekyl_chain_forge::Action::Ballast
    pub(super) async fn ballast_to(&mut self, shards: u64) -> Result<(), ForgeFault> {
        let closed = |forge: &Self| u64::try_from(forge.closed.len()).expect("a count fits");
        if closed(self) >= shards {
            return Err(ForgeFault::Plan(format!(
                "{} shards are closed; nothing to fill toward {shards}",
                closed(self)
            )));
        }
        while closed(self) < shards {
            self.mine_ballasted(Vec::new()).await?;
        }
        self.report("ballast step").await;
        Ok(())
    }

    /// [`Action::JoinAll`]: personas `0..personas` join `shards`, from the
    /// first height every held shard is admissible, as many to a block as
    /// fit under the limit in force, ballast filling each to the design
    /// load. Every join lands in one epoch, with the block after the last.
    ///
    /// [`Action::JoinAll`]: shekyl_chain_forge::Action::JoinAll
    pub(super) async fn join_all(
        &mut self,
        personas: u32,
        shards: &[u64],
    ) -> Result<(), ForgeFault> {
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
            self.mine_ballasted(Vec::new()).await?;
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
            let funded: Vec<(u32, [u8; 32], [u8; 32])> = joins
                .iter()
                .zip(next..)
                .map(|(join, slot)| (slot, join.prefix.outputs[0].key, join.prefix.outputs[1].key))
                .collect();
            self.mine_ballasted(joins).await?;
            let block = self.last_mined();
            assert!(
                block.judged_by.contains(&CenRow::J15),
                "J15 judged block {connecting}'s joins"
            );
            for (slot, backing_key, fee_key) in funded {
                let persona = self.plan_persona(slot);
                self.personas.insert(
                    slot,
                    Joined {
                        persona,
                        shards: closes.clone(),
                        join_epoch,
                        backing_key,
                        fee_key,
                        join_height: connecting,
                        released: None,
                    },
                );
            }
            next += count;
        }
        self.report("join-all").await;
        Ok(())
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
            Some(&sizing.join(holdings.clone(), ENDPOINT)),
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
                        let join = persona.join(holdings.clone(), ENDPOINT);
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
                    coinbase: *coinbase,
                    slot: *slot,
                    shards: held.clone(),
                },
            });
        }
        Ok(joins)
    }

    /// [`Action::MaxBundle`]: serve the epoch after the joins', ballast in
    /// every block, and mine `sections` measured blocks. Returns each
    /// measured block's event.
    ///
    /// [`Action::MaxBundle`]: shekyl_chain_forge::Action::MaxBundle
    pub(super) async fn max_bundle(
        &mut self,
        sections: u32,
        admit_first: u64,
        admit_after: u64,
        measured: &MeasuredShape,
    ) -> Result<Vec<(String, BlockHeight)>, ForgeFault> {
        let join_epoch = self
            .personas
            .values()
            .map(|joined| joined.join_epoch)
            .max()
            .ok_or_else(|| ForgeFault::Plan("no persona has joined".into()))?;
        let drawn = SettlementEpoch::from_raw(join_epoch.to_raw() + 1);
        let seb = self.schedule.blocks().get();
        let open = BlockHeight::from_raw(drawn.to_raw() * seb);
        let window = self
            .schedule
            .challenge_response_blocks()
            .ok_or_else(|| ForgeFault::Plan("the schedule has no response window".into()))?
            .get();
        let pairs: u64 = self
            .personas
            .values()
            .map(|joined| joined.shards.len() as u64)
            .sum();
        let budget = plan_section_budget(pairs, seb)?;
        // Ballast to the drawn epoch's open.
        while self.connecting() < open {
            self.mine_ballasted(Vec::new()).await?;
        }
        let witness = self.witness();
        let network = self.scenario().network_id();
        let mut held: Vec<DrawnBundle> = Vec::new();
        let mut filed: Option<BlockHeight> = None;
        let mut admit_until = BlockHeight::from_raw(open.to_raw() + admit_first);
        let mut events = Vec::new();
        while u32::try_from(events.len()).expect("small") < sections {
            let h = self.connecting();
            if self.schedule.epoch_at(h) != drawn {
                return Err(ForgeFault::Plan(format!(
                    "{} of {sections} measured blocks in epoch {}; the count rule gave no more",
                    events.len(),
                    drawn.to_raw()
                )));
            }
            // The held bundles still inside the window of a block at `h`.
            held.retain(|bundle| bundle.kept.h.to_raw() + window >= h.to_raw());
            let charges: Vec<(BlockHeight, u64)> = held
                .iter()
                .map(|bundle| (bundle.kept.h, bundle.kept.charge()))
                .collect();
            let section = if filed.is_none() && h >= admit_until {
                exact_section(&charges, budget)
            } else {
                None
            };
            // Without a section, the held bundle whose window closes here
            // is admitted alone, so the shortfall keeps falling while the
            // forging holds (`planned_sections`).
            let closing = (section.is_none() && filed.is_none() && h >= admit_until)
                .then(|| {
                    held.extract_if(.., |bundle| bundle.kept.h.to_raw() + window == h.to_raw())
                        .next()
                })
                .flatten();
            let held_charges: Vec<u64> = held.iter().map(|bundle| bundle.kept.charge()).collect();
            let (listed, plan, offered, admitted) = match section {
                Some(heights) => {
                    let section: Vec<DrawnBundle> = held
                        .extract_if(.., |bundle| heights.contains(&bundle.kept.h))
                        .collect();
                    let measured = self.measured_block(section, measured).await?;
                    let offered = measured.section.len();
                    for bundle in &measured.section {
                        self.offer(&witness, network, bundle).await;
                    }
                    Self::assert_section(&measured.section, budget, h)?;
                    let admitted = format!(
                        "section {:?}",
                        measured
                            .section
                            .iter()
                            .map(|bundle| bundle.kept.charge())
                            .collect::<Vec<_>>()
                    );
                    (measured.spends, None, offered, admitted)
                }
                None => {
                    let plan = self.ballast_block(0, Inputs::Pool).await?;
                    let listed = self.build_ballast(&plan)?;
                    let admitted = match (&closing, filed) {
                        (Some(bundle), _) => {
                            self.offer(&witness, network, bundle).await;
                            format!(
                                "closing {} of block {}",
                                bundle.kept.charge(),
                                bundle.kept.h
                            )
                        }
                        (None, Some(at)) => format!("filed of block {at}"),
                        (None, None) => "none".to_owned(),
                    };
                    let offered = usize::from(filed.is_some() || closing.is_some());
                    (listed, Some(plan), offered, admitted)
                }
            };
            let block = self.connect_serving(&witness, listed, offered).await?;
            if let Some(plan) = &plan {
                Self::held_to(&block, plan)?;
            } else {
                self.hold_measured(&block)?;
                events.push((
                    max_bundle_event(u32::try_from(events.len() + 1).expect("small")),
                    block.height,
                ));
                admit_until = BlockHeight::from_raw(block.height.to_raw() + admit_after);
            }
            filed = None;
            // The block's own draws: filed now, or held.
            let signers: Vec<&Persona> = self.personas.values().map(|j| &j.persona).collect();
            let drawn_bundle = bundle_for(
                self.scenario.as_ref().expect("home"),
                block.template.block.header.previous,
                &witness,
                &signers,
                &every_draw_passes,
                h,
                block.hash,
            )
            .await;
            eprintln!(
                "forge: max-bundle block {h}: count {}, admitted {admitted}, held {held_charges:?}",
                drawn_bundle
                    .as_ref()
                    .map_or(0, |bundle| bundle.kept.charge())
            );
            if let Some(bundle) = drawn_bundle {
                if bundle.kept.support.count() != 0 {
                    return Err(ForgeFault::Plan(format!(
                        "block {h} drew {} support seats; chain M holds no complete tree",
                        bundle.kept.support.count()
                    )));
                }
                if h < admit_until {
                    self.offer(&witness, network, &bundle).await;
                    filed = Some(h);
                } else {
                    held.push(bundle);
                }
            }
        }
        Ok(events)
    }

    /// Offer `bundle` to the queue, which must take it.
    async fn offer(
        &mut self,
        witness: &shekyl_chain_ingest::admitted_draws::DriverWitness,
        network: shekyl_network::NetworkId,
        bundle: &DrawnBundle,
    ) {
        let (reference, body) = witness.assemble(&network, bundle);
        let h = bundle.kept.h;
        let offered = self
            .scenario()
            .connector()
            .ask(OfferBundle { reference, body })
            .await
            .expect("the connector answers");
        assert!(
            matches!(offered, BundleOffered::Queued { h: queued, .. } if queued == h),
            "the bundle for block {h} is queued: {offered:?}"
        );
    }

    /// Every record of `section` is a pass, the charges sum to `budget`,
    /// and none carries a support record: a section at its full budget
    /// whose every draw is served (`CF-R22`).
    fn assert_section(
        section: &[DrawnBundle],
        budget: u64,
        h: BlockHeight,
    ) -> Result<(), ForgeFault> {
        let charge: u64 = section.iter().map(|bundle| bundle.kept.charge()).sum();
        let records: usize = section.iter().map(|bundle| bundle.records.len()).sum();
        let all_pass = section.iter().all(|bundle| {
            bundle.kept.passes.popcount() == bundle.kept.passes.count()
                && bundle.records.len()
                    == usize::try_from(bundle.kept.passes.count()).expect("a count fits")
        });
        if charge != budget || records as u64 != budget || !all_pass {
            return Err(ForgeFault::Plan(format!(
                "block {h}'s section: charge {charge}, records {records}, every draw served \
                 {all_pass}; the budget is {budget}"
            )));
        }
        Ok(())
    }

    /// A measured block's spends: the shape the plan reads at the chain's
    /// layers, as many as the design-load limit holds.
    async fn measured_block(
        &mut self,
        section: Vec<DrawnBundle>,
        shape: &MeasuredShape,
    ) -> Result<Measured, ForgeFault> {
        let connecting = self.connecting();
        let params = shekyl_economics::economic_params();
        let rate = self.scenario().connecting_default_rate().await;
        let coinbase = self.tip_coinbase_weight();
        let wallet = MinerWallet::harness_regtest();
        let outputs = usize::try_from(shape.outputs).expect("a count fits");
        // The layers, read off a sized ballast spend at this height.
        let ballast = self.ballast.as_mut().ok_or_else(no_ballast)?;
        ballast.sync(&self.chain);
        let probe = *ballast
            .pool
            .front()
            .ok_or_else(|| ForgeFault::Plan("the ballast's pool is empty".into()))?;
        let owner = Owner::miner(wallet);
        let probe_spend = ballast.spender.spend_owned(
            vec![ballast.spender.owned_input(&owner, probe.key, connecting)],
            connecting,
            SIZING_FEE,
            wallet.recipient(),
        );
        let layers = layers_of(&probe_spend)?;
        let inputs = usize::try_from(shape.inputs_at(layers).ok_or_else(|| {
            ForgeFault::Plan(format!("{} has no row for {layers} layers", shape.source))
        })?)
        .expect("a count fits");
        let first: Vec<_> = ballast
            .pool
            .iter()
            .take(inputs)
            .map(|watched| ballast.spender.owned_input(&owner, watched.key, connecting))
            .collect();
        let sized = ballast.spender.spend_owned_paying(
            first,
            connecting,
            SIZING_FEE,
            wallet.recipient(),
            outputs,
        );
        let fee = fee_at(&sized, rate);
        let weight = u64::try_from(sized.weight()).expect("a weight fits");
        let fee_probe = fee_at(&probe_spend, rate);
        let gated =
            shekyl_economics::block_weight_limit(design_load(layers, fee_probe, coinbase)?, params);
        let facts = self
            .scenario()
            .facts()
            .await
            .map_err(|fault| ForgeFault::Plan(format!("the connector's facts: {fault}")))?;
        let in_force = facts.medians.limit(params).to_raw();
        eprintln!(
            "forge: measured block {connecting}: {layers} layers, design-load limit {gated}, \
             limit in force {in_force}"
        );
        if in_force < gated {
            return Err(ForgeFault::Plan(format!(
                "measured block {connecting}: the limit in force {in_force} (effective median \
                 {}, long-term {}) is below the design-load limit {gated} at {layers} layers",
                facts.medians.effective_median.to_raw(),
                facts.medians.long_term_effective_median.to_raw()
            )));
        }
        let reserve = u64::try_from(COINBASE_RESERVE).expect("the reserve fits");
        let count = usize::try_from(gated.saturating_sub(reserve) / weight).expect("a count fits");
        let taken = self.ballast()?.take(count * inputs, connecting)?;
        let chunks: Vec<Vec<WatchedOutput>> = taken.chunks(inputs).map(<[_]>::to_vec).collect();
        let draws: Vec<_> = chunks
            .iter()
            .map(|_| {
                let spend = self.next_spend();
                self.seeds.spend(spend)
            })
            .collect();
        let ballast = self.ballast.as_mut().expect("checked above");
        let spender = &ballast.spender;
        let spends: Vec<Transaction> = std::thread::scope(|scope| {
            let handles: Vec<_> = chunks
                .iter()
                .zip(draws)
                .map(|(chunk, seeds)| {
                    let sized = &sized;
                    scope.spawn(move || {
                        let owner = Owner::miner(wallet);
                        let sourced = chunk
                            .iter()
                            .map(|watched| spender.owned_input(&owner, watched.key, connecting))
                            .collect();
                        let body = spender.drawing(seeds).spend_owned_paying(
                            sourced,
                            connecting,
                            fee,
                            wallet.recipient(),
                            outputs,
                        );
                        assert_priced(&body, sized, rate);
                        body
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|handle| handle.join().expect("a measured spend builds"))
                .collect()
        });
        for (body, chunk) in spends.iter().zip(&chunks) {
            ballast.watch(body, connecting);
            self.built.push(Built {
                body: body.clone(),
                connecting,
                kind: BuiltKind::OwnedMany {
                    output_keys: chunk.iter().map(|watched| watched.key).collect(),
                },
            });
        }
        self.measured_limit = Some((gated, weight));
        Ok(Measured { section, spends })
    }

    /// The measured block just mined is filled to the design-load limit:
    /// one more spend of its shape would cross it, and the limit in force
    /// holds it.
    fn hold_measured(&mut self, block: &Mined) -> Result<(), ForgeFault> {
        let (gated, spend) = self
            .measured_limit
            .take()
            .expect("a measured block was planned");
        let weight = block.weights.weight.to_raw();
        let in_force = block
            .weights
            .medians
            .limit(shekyl_economics::economic_params())
            .to_raw();
        if weight > gated || weight + spend <= gated || in_force < gated {
            return Err(ForgeFault::Plan(format!(
                "measured block {} weighs {weight}: design-load limit {gated}, limit in force \
                 {in_force}, spend {spend}",
                block.height
            )));
        }
        Ok(())
    }

    /// Mine the next block listing `listed`, committed to `witness`, through
    /// the pool, admitting the `admits` bundles the queue holds for it.
    async fn connect_serving(
        &mut self,
        witness: &shekyl_chain_ingest::admitted_draws::DriverWitness,
        listed: Vec<Transaction>,
        admits: usize,
    ) -> Result<Mined, ForgeFault> {
        let h = self.connecting();
        let mut drive = Driven::begin(
            self.scenario.take().expect("home"),
            std::mem::take(&mut self.chain),
        );
        drive.scenario.commit_next(witness.commitment(h));
        let connected = drive.connect_admitting_pooled(listed).await;
        let (scenario, chain) = drive.into_parts();
        self.scenario = Some(scenario);
        self.chain = chain;
        let (block, admitted) =
            connected.unwrap_or_else(|fault| panic!("block {h} connects: {fault}"));
        if admitted.len() != admits {
            return Err(ForgeFault::Plan(format!(
                "block {h} admitted {} bundles; {admits} were filed for it",
                admitted.len()
            )));
        }
        self.note_closes().await?;
        Ok(block)
    }

    /// The events a max-bundle step named, each at the record its block
    /// was written at.
    pub(super) fn measured_events(&self, named: Vec<(String, BlockHeight)>) -> Vec<EventRecord> {
        named
            .into_iter()
            .map(|(name, height)| {
                let (record, branch) =
                    self.record_at[usize::try_from(height.to_raw()).expect("a height fits")];
                EventRecord {
                    name,
                    height: height.to_raw(),
                    branch: branch.to_string(),
                    record,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(h: u64) -> BlockHeight {
        BlockHeight::from_raw(h)
    }

    #[test]
    fn an_exact_section_is_found_and_a_short_one_is_not() {
        let held = [(at(1), 118), (at(2), 60), (at(3), 117), (at(4), 349)];
        assert_eq!(exact_section(&held, 584), Some(vec![at(1), at(3), at(4)]));
        assert_eq!(exact_section(&held, 1_000), None);
        assert_eq!(exact_section(&[], 584), None);
    }
}
