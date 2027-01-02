// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Closing archival shards on a driven chain — the `close_shard()` step
//! (`CHAIN_RULES_SLICE_8.md` §5 row 6).
//!
//! A shard is `W` bytes of archival good — the prunable regions and
//! `pqc_auths` of a chain's listed transactions
//! ([`Transaction::archival_len`]; a coinbase adds nothing) — and shard
//! `k` closes in the block whose cumulative length reaches `(k + 1) · W`
//! ([`shekyl_types::shard_of`]). CEN-J15 admits a compact JoinMarket only
//! onto shards that are **closed, final and priced** at the parent, so a
//! scenario about a compact holding fills its shards first: the driver's
//! real coinbase spends, as many per block as the full-reward zone takes,
//! until the producer's `closed_shards` moves. Then it waits for the two
//! operands the rule reads after the close — `reorg_cap` blocks for
//! finality and an epoch close for the price — and joins.
//!
//! Nothing here is a lever. `W` is the production constant
//! ([`SHARD_LENGTH`]), every byte is a proof the validator verifies, and
//! the price is the epoch close's own `r_market` row for the shard
//! (`archival/close.rs`: every closed shard in the universe is priced at
//! every close, bonds or none). That is a few hundred real spends per
//! shard, built in parallel and listed [`SPENDS_PER_BLOCK`] at a time —
//! minutes, not seconds — so the scenarios that call this run in the live
//! lane (`cargo test -p shekyl-chain-ingest --features pipeline -- --ignored`).
//!
//! The supply is coinbases: one per block, each spendable [`maturity`]
//! blocks after its height (a wallet's spend of it anchors there).
//! Filling at [`SPENDS_PER_BLOCK`] a block therefore mines the supply
//! ahead first — empty blocks are cheap, proofs are not — sized from the
//! first spend's own archival length rather than a number written down.

use shekyl_archival_retention::{draw_count, draw_horizon};
use shekyl_chain_rules::{CappedEpoch, RuleSet, SettlementEpochBlocks, SettlementSchedule};
use shekyl_types::archival::COUNTED_DRAWS;
use shekyl_types::archival::SHARD_LENGTH;
use shekyl_types::{BlockCount, BlockHeight, ChainCount, ShardId};
use shekyl_wire::Transaction;

use crate::priced::{assert_priced, fee_at, SIZING_FEE};
use crate::scenario::{FreeHash, Mined, Scenario};
use crate::schedule::ChainRules;
use shekyl_harness_spender::{wallet_coinbase_maturity, SpendSeeds, Spender};

/// The levered settlement epoch, in blocks. The production epoch (10,000
/// blocks) never prices a shard inside what a test mines; under this one
/// a shard closed at `h` is priced by the close at the end of the epoch
/// after `h`'s, and eleven epochs of misses and the grace epoch — a slash
/// — are a few hundred blocks.
pub const EPOCH_BLOCKS: u64 = 20;

/// The levered reorg cap, in blocks. It sits inside [`EPOCH_BLOCKS`].
pub const REORG_CAP_BLOCKS: u64 = 10;

/// The levered schedule: [`EPOCH_BLOCKS`] and [`REORG_CAP_BLOCKS`].
pub fn levered_epoch() -> CappedEpoch {
    CappedEpoch::new(
        SettlementEpochBlocks::new(EPOCH_BLOCKS).expect("non-zero"),
        BlockCount::from_raw(REORG_CAP_BLOCKS),
    )
    .expect("the cap sits inside the epoch")
}

/// Regtest rules under the levered schedule: the pair every scenario that
/// closes a shard mines under.
pub fn levered_rules() -> ChainRules {
    ChainRules::harness_regtest(Some(std::num::NonZeroU128::MIN), levered_epoch())
}

/// The settlement schedule [`levered_rules`] runs.
pub fn levered_schedule() -> SettlementSchedule {
    SettlementSchedule::new(SettlementEpochBlocks::new(EPOCH_BLOCKS).expect("non-zero"))
}

/// The most drawable pairs a chain on the settled schedule draws in one
/// epoch: the levered slash chain's two shards.
pub const SETTLED_PAIRS: u64 = 2;

/// The settled epoch, in blocks: the shortest levered epoch in which the
/// count rule issues every pair of a set of up to [`SETTLED_PAIRS`] its
/// [`COUNTED_DRAWS`], when every drawing block's bundle is admitted by
/// the next block.
///
/// [`EPOCH_BLOCKS`] is too short for that. The count rule's horizon has a
/// floor (`draw_horizon_floor_blocks`, 200 blocks) far above a 20-block
/// epoch, so one pair is drawn about once an epoch there and never settles
/// Served or Missed. A chain whose settlement is fed by admitted draws runs
/// under this schedule instead. The rule itself is not touched: the epoch
/// is found by running it.
///
/// Derived, not written down. The search walks epochs that have a response
/// window, one window step at a time, and runs the count phase's own steps
/// ([`draw_horizon`], [`draw_count`]). At the open, `visible` is
/// `COUNTED_DRAWS · |D|` and `in_flight` is zero. Later, `visible` is what
/// the per-pair rooms still owe and `in_flight` is the previous block's
/// count: lag-1 admission leaves only that block unrevealed. `unsettled`
/// is `visible` less `in_flight`. A credit is one draw onto a pair that is
/// still short — selection's short preference, not a model of the attempt
/// that selects without asking — and a block that draws more than one is
/// refused. Admission can credit less than that count, and subtracting the
/// count would bless an epoch that leaves a pair short. The last block's
/// draw is issued into this epoch by the next epoch's open. The first
/// length that clears every pair, for every set size from one pair to
/// [`SETTLED_PAIRS`], is the answer. A chain that moves onto it still
/// reads its issued-draw index before it reads a settlement (rule 47):
/// the derivation is the reason to expect the pair to be full, and the
/// index is the evidence.
///
/// **No producer test belongs on this schedule.** Its `W₂` is `SEB / 20`,
/// 15 blocks at the derived 300, below the producer's `FILING_MARGIN`
/// (`M`, 30 blocks, `shekyl-bundle-producer`): no read may start after
/// `h + W₂ − M`, so the producer's read plan collapses to one read. A
/// chain on it drives admission with its own witness
/// (`chain_drive::mine_serving`); the producer's gate runs on its own
/// longer epoch (`bundle_producer_gate_tests`). The settled window test
/// holds the relation, so a longer derived epoch reopens this paragraph.
pub fn settled_epoch_blocks() -> u64 {
    static SETTLED: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *SETTLED.get_or_init(|| {
        (1u64..)
            .map(|step| step * shekyl_archival_retention::constants::W2_EPOCH_DIVISOR)
            .find(|&blocks| (1..=SETTLED_PAIRS).all(|pairs| issues_every_pair(blocks, pairs)))
            .expect("some epoch issues every pair its counted draws")
    })
}

/// How many of one pair's [`COUNTED_DRAWS`] are not yet visible.
///
/// The rooms together are the epoch's visible shortfall. A credit takes
/// one room, so the aggregate cannot get ahead of the pairs.
struct PairRooms {
    remaining_of: Vec<u32>,
}

impl PairRooms {
    fn opening(pairs: u64) -> Self {
        let room = u32::try_from(COUNTED_DRAWS).expect("counted draws fit a room");
        let pairs = usize::try_from(pairs).expect("a test set of pairs fits");
        Self {
            remaining_of: vec![room; pairs],
        }
    }

    /// Draws still owed across the set.
    fn remaining(&self) -> u64 {
        self.remaining_of.iter().map(|room| u64::from(*room)).sum()
    }

    fn all_clear(&self) -> bool {
        self.remaining() == 0
    }

    /// Credit one draw to the lowest-index pair that is still short.
    /// `false` when every pair is full: the draw is issued, and the
    /// shortfall does not move.
    fn take_one(&mut self) -> bool {
        let Some(room) = self.remaining_of.iter_mut().find(|room| **room > 0) else {
            return false;
        };
        *room -= 1;
        true
    }
}

/// What one admitted block takes off the visible shortfall.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ShortfallCredit {
    /// Nothing was drawn, or the one draw found every pair already full.
    None,
    /// One draw, onto a pair that was still short.
    One,
}

/// A block drew more than one. The per-pair room can credit less than
/// the count, so an epoch that produced it is not vouched for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct DrawsNotVouched;

/// `count` as a draw this derivation can vouch for: none, or one.
fn vouched_draw(count: u64) -> Result<u64, DrawsNotVouched> {
    match count {
        0 | 1 => Ok(count),
        _ => Err(DrawsNotVouched),
    }
}

/// Credit `count` against `rooms`, as admission's per-pair room would
/// when the block drew at most one and selection preferred a short pair.
///
/// `Err` when `count` is above one: two draws can land on one pair, the
/// second then finds no room, and the credit is not the count. A vouched
/// draw against full rooms credits [`ShortfallCredit::None`] and leaves
/// the rooms as they were.
fn credit_admitted(rooms: &mut PairRooms, count: u64) -> Result<ShortfallCredit, DrawsNotVouched> {
    let credit = match vouched_draw(count)? {
        0 => ShortfallCredit::None,
        _ => {
            if rooms.take_one() {
                ShortfallCredit::One
            } else {
                ShortfallCredit::None
            }
        }
    };
    Ok(credit)
}

/// Whether an epoch of `blocks` issues every one of `pairs` its counted
/// draws (see [`settled_epoch_blocks`]).
///
/// `false` when the schedule has no response window, or when a block's
/// count is more than one draw. The rooms are the visible shortfall, so
/// the credit and the number the next block counts from are one value.
fn issues_every_pair(blocks: u64, pairs: u64) -> bool {
    let schedule = SettlementSchedule::new(SettlementEpochBlocks::new(blocks).expect("non-zero"));
    let Some(window) = schedule.challenge_response_blocks() else {
        return false;
    };
    let params = shekyl_archival_retention::archival_params();
    let mut rooms = PairRooms::opening(pairs);
    // The previous block's count, still unrevealed, and the carry it
    // left. The open has neither: the window starts there, and the
    // carry is zero.
    let mut in_flight = 0u64;
    let mut carry = 0u32;
    for relative in 0..blocks {
        let visible = rooms.remaining();
        let unsettled = visible.saturating_sub(in_flight);
        let horizon = draw_horizon(relative, blocks, window.get(), params);
        let (count, carry_out) = draw_count(pairs, unsettled, horizon, blocks, carry, params)
            .expect("the levered schedule has a target");
        let Ok(count) = vouched_draw(count) else {
            return false;
        };
        // This block admits `in_flight`. That credit is its issued_short;
        // the next block's visible shortfall is what the rooms hold after.
        // The open admits the previous epoch, which is not in `in_flight`.
        credit_admitted(&mut rooms, in_flight).expect("only a vouched count is admitted");
        carry = carry_out;
        in_flight = count;
    }
    // The next epoch's open admits this epoch's last draw into this
    // epoch's index. No later block of this epoch reads that credit.
    credit_admitted(&mut rooms, in_flight).expect("only a vouched count is admitted");
    rooms.all_clear()
}

/// The settled schedule ([`settled_epoch_blocks`]), with the levered reorg
/// cap.
pub fn settled_epoch() -> CappedEpoch {
    CappedEpoch::new(
        SettlementEpochBlocks::new(settled_epoch_blocks()).expect("non-zero"),
        BlockCount::from_raw(REORG_CAP_BLOCKS),
    )
    .expect("the cap sits inside the settled epoch")
}

/// Regtest rules under the settled schedule ([`settled_epoch`]).
pub fn settled_rules() -> ChainRules {
    ChainRules::harness_regtest(Some(std::num::NonZeroU128::MIN), settled_epoch())
}

/// The settlement schedule [`settled_rules`] runs.
pub fn settled_schedule() -> SettlementSchedule {
    SettlementSchedule::new(SettlementEpochBlocks::new(settled_epoch_blocks()).expect("non-zero"))
}

/// Coinbases a shard fill spends from. Those below it stay for the posts
/// that ride the chain: the forge's plan spends and joins, and a scenario's
/// own posts on the forged shard-fill chain (`forged_fill`).
pub const FILL_FROM_COINBASE: u64 = 10;

/// Spends listed per fill block. One driven coinbase spend measures about
/// 13.2 KB of archival good and a little more on the wire; sixteen sit
/// near 230 KB, under the 300,000-byte full-reward zone with room for the
/// coinbase, so a fill block is never penalised and never near the
/// `2 × median` weight limit.
pub const SPENDS_PER_BLOCK: usize = 16;

/// Blocks after a coinbase's height before a wallet's spend of it can
/// connect ([`wallet_coinbase_maturity`]). The chains built here stand in
/// for ones wallets made, so every spend anchors where a wallet's does.
pub fn maturity() -> u64 {
    wallet_coinbase_maturity(&RuleSet::GENESIS).to_raw()
}

/// A shard the fill closed, and the block that closed it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedShard {
    pub shard: ShardId,
    /// The height whose fold first counted the shard closed: the block
    /// `closed_and_final` measures finality from.
    pub close_height: BlockHeight,
}

/// What a fill left behind.
#[derive(Debug)]
pub struct Filled {
    /// Every shard the fill closed, ascending.
    pub closed: Vec<ClosedShard>,
}

/// The shards the producer counts closed at the next connecting height.
pub async fn closed_shards(scenario: &Scenario<FreeHash>) -> u64 {
    scenario
        .facts()
        .await
        .expect("the connector answers")
        .closed_shards
        .get()
}

/// Mine empty blocks until the chain's next block connects at `height`.
pub async fn mine_to(
    scenario: &mut Scenario<FreeHash>,
    chain: &mut Vec<Mined>,
    height: BlockHeight,
) {
    while next_height(chain) < height {
        let block = scenario
            .mine_listing(Vec::new())
            .await
            .expect("empty blocks land");
        chain.push(block);
    }
}

/// The height the chain's next block connects at. A chain resumed from a
/// snapshot holds only the blocks mined since, so this reads the last one's
/// height rather than the length.
fn next_height(chain: &[Mined]) -> BlockHeight {
    chain
        .last()
        .map_or(ChainCount::from_raw(0).next_height(), |tip| {
            tip.height + BlockCount::ONE
        })
}

/// Fill the chain with real spends until `want` shards are closed, each
/// spend's randomness from `draw` (`CHAIN_FORGE.md` §5.2, S9): the forge's
/// fill. Spends coinbases from `first_coinbase` upward — the ones below it
/// are never touched, and the posts that ride the chain spend those — and
/// extends `chain` in place with every block mined. `draw` is called once
/// per listed spend on this thread, in the order the block lists them,
/// before the spend's thread starts, so which spend gets which seeds is the
/// fill's order and never the threads' (§5.3, seam T4). The sizing spends,
/// which are measured and never listed, draw from the OS.
///
/// Every spend pays what the daemon asks of it (§11.4): each fill block's
/// batch is priced at the rung a wallet pays by default for that block, over a
/// sizing spend of the batch's shape, and the block is mined only once the
/// daemon's pool has admitted every spend it lists.
///
/// # Panics
///
/// If the chain already has `want` shards closed: the caller asked for a
/// fill it did not need. If the pool refuses a spend, or a block does not
/// connect: the fill built a spend the daemon would not take.
pub async fn close_shards_drawing(
    scenario: &mut Scenario<FreeHash>,
    chain: &mut Vec<Mined>,
    first_coinbase: u64,
    want: u64,
    mut draw: impl FnMut() -> SpendSeeds,
) -> Filled {
    let have = closed_shards(scenario).await;
    assert!(
        have < want,
        "{have} shard(s) already closed; nothing to fill toward {want}"
    );
    let maturity = maturity();
    let w = SHARD_LENGTH.to_raw();

    // A sample spend of coinbase `first_coinbase`, matured, sizes the fill.
    // It is measured and dropped, not listed: the supply mined next ages
    // its reference past CEN-I11's window, and the first batch rebuilds it.
    mine_to(
        scenario,
        chain,
        BlockHeight::from_raw(first_coinbase + maturity),
    )
    .await;
    let mut spender = Spender::on(scenario.network_id(), chain).anchored_as_a_wallet();
    let per_spend = spender
        .spend_coinbase(
            scenario.wallet(),
            BlockHeight::from_raw(first_coinbase),
            next_height(chain),
            SIZING_FEE,
        )
        .archival_len()
        .to_raw();
    assert!(per_spend > 0, "a driven spend carries archival good");

    // The supply, mined ahead: enough coinbases that every fill block lists
    // a full batch. An upper bound — the bytes already folded are not
    // subtracted — so the fill never waits a block per spend; a surplus is
    // empty blocks, which cost a tenth of a second each.
    let spends_needed = ((want - have) * w).div_ceil(per_spend) + 1;
    let supply_through = first_coinbase + spends_needed + maturity;
    let before = chain.len();
    mine_to(scenario, chain, BlockHeight::from_raw(supply_through)).await;
    for block in &chain[before..] {
        spender.push(block);
    }

    let mut closed = Vec::new();
    let mut next_coinbase = first_coinbase;
    let mut pending: Vec<Transaction> = Vec::new();
    loop {
        let have_now = closed_shards(scenario).await;
        while closed.len() < usize::try_from(have_now - have).expect("small") {
            // The block just connected moved the count: the last block in
            // the chain closed shard `have + closed.len()`.
            closed.push(ClosedShard {
                shard: ShardId::from_raw(have + closed.len() as u64),
                close_height: chain.last().expect("a block connected").height,
            });
        }
        if have_now >= want {
            break;
        }
        let connecting = next_height(chain);
        // Coinbase `c` is spendable at `c + maturity`; the matured supply not
        // yet spent, bounded by the batch.
        let matured_through = connecting.to_raw().saturating_sub(maturity);
        let available = (matured_through + 1).saturating_sub(next_coinbase);
        let batch = usize::try_from(available)
            .expect("small")
            .min(SPENDS_PER_BLOCK - pending.len());
        if pending.is_empty() && batch == 0 {
            // The supply ran short of the bound: one empty block matures
            // one more coinbase.
            mine_to(scenario, chain, connecting + BlockCount::ONE).await;
            spender.push(chain.last().expect("mined"));
            continue;
        }
        let coinbases: Vec<u64> = (next_coinbase..next_coinbase + batch as u64).collect();
        next_coinbase += batch as u64;
        // The batch's price: one sizing spend of its shape, at the rate the
        // daemon serves for this block (§11.4). Every spend in the batch is
        // one coinbase against this block's reference, so one weighs what
        // another does.
        let rate = scenario.connecting_default_rate().await;
        let sized = spender.spend_coinbase(
            scenario.wallet(),
            BlockHeight::from_raw(coinbases[0]),
            connecting,
            SIZING_FEE,
        );
        let fee = fee_at(&sized, rate);
        // Every spend's seeds, in listing order, before any thread starts.
        let seeds: Vec<SpendSeeds> = coinbases.iter().map(|_| draw()).collect();
        // The proofs are the cost; build the batch across the cores.
        let built: Vec<Transaction> = std::thread::scope(|s| {
            let handles: Vec<_> = coinbases
                .iter()
                .zip(seeds)
                .map(|(&c, seeds)| {
                    let spender = &spender;
                    let sized = &sized;
                    let wallet = scenario.wallet();
                    s.spawn(move || {
                        let built = spender.drawing(seeds).spend_coinbase(
                            wallet,
                            BlockHeight::from_raw(c),
                            connecting,
                            fee,
                        );
                        assert_priced(&built, sized, rate);
                        built
                    })
                })
                .collect();
            handles
                .into_iter()
                .map(|h| h.join().expect("a spend builds"))
                .collect()
        });
        pending.extend(built);
        let listed = std::mem::take(&mut pending);
        let block = scenario
            .mine_admitted(listed)
            .await
            .unwrap_or_else(|fault| panic!("a fill block of real spends connects: {fault}"));
        spender.push(&block);
        chain.push(block);
    }
    Filled { closed }
}

/// Shard `shard`'s body as its holder serves it: the closed shard's
/// transactions, in chain order, as one `shard_frame` over their two
/// archival segments. What a persona serving the shard on the production
/// serve loop sends (the producer's gate test, the chain forge's producer
/// plan).
///
/// # Panics
///
/// If the shard is not closed, or a transaction of it is not on `chain`.
#[cfg(feature = "producer")]
pub fn shard_body(
    scenario: &Scenario<FreeHash>,
    chain: &[Mined],
    shard: ShardId,
) -> std::sync::Arc<[u8]> {
    use shekyl_archival_fetch_sched::{ShardFacts as _, ShardStanding};
    use shekyl_wire::shard_frame::{encode_frame, FrameTx};
    let facts = crate::shard_facts::StoreShardFacts::new(scenario.store(), scenario.rules());
    let ShardStanding::Closed(closed) = facts.shard(shard).expect("the facts read") else {
        panic!("shard {shard:?} is closed");
    };
    let mut segments = Vec::new();
    for row in closed.expected.txs() {
        let tx = chain
            .iter()
            .flat_map(|mined| mined.template.transactions.iter())
            .find(|tx| tx.txid_parts().hash == row.hash)
            .expect("every transaction of the shard was mined here");
        let shekyl_wire::Ct::Fcmp { pqc_auths, .. } = &tx.ct else {
            panic!("a fill transaction is an FCMP++ spend");
        };
        segments.push((
            u64::try_from(pqc_auths.len()).expect("fits"),
            tx.write_segments().expect("segments"),
        ));
    }
    let frame: Vec<FrameTx<'_>> = segments
        .iter()
        .map(|(count, segments)| FrameTx {
            pqc_auth_count: *count,
            pqc_auths: &segments.pqc_auths,
            prunable: &segments.prunable,
        })
        .collect();
    std::sync::Arc::from(encode_frame(&frame))
}

/// The first height at or after `from` such that it and the `following`
/// heights after it sit in one levered epoch and none of them is an epoch
/// close (the block at `last_block(E)`). A scenario whose join block and
/// the blocks after it must read posts, not a close, starts there. `None`
/// when `following + 1` heights cannot fit between two closes.
pub fn inside_one_epoch(from: BlockHeight, following: u64) -> Option<BlockHeight> {
    inside_one_epoch_of(levered_schedule(), from, following)
}

/// [`inside_one_epoch`] under `schedule`. An epoch of `b` blocks has
/// `b − 1` heights between its closes, so the window fits only when
/// `following + 2 <= b`; then the search ends inside one epoch.
pub fn inside_one_epoch_of(
    schedule: SettlementSchedule,
    from: BlockHeight,
    following: u64,
) -> Option<BlockHeight> {
    let blocks = schedule.blocks().get();
    if following.checked_add(2)? > blocks {
        return None;
    }
    let mut height = from.to_raw();
    while (0..=following).any(|k| (height + k + 1).is_multiple_of(blocks)) {
        height += 1;
    }
    Some(BlockHeight::from_raw(height))
}

/// The first settlement epoch whose emission gather prices `close`'s shard
/// under `rules` (`ARCHIVAL_SETTLEMENT_WRITER.md` `SO-D11f`):
/// [`first_pricing_epoch`](shekyl_archival_retention::first_pricing_epoch)
/// over the schedule and reorg cap in force at the close.
pub fn first_pricing_epoch(rules: &ChainRules, close: ClosedShard) -> u64 {
    let in_force = rules.in_force(close.close_height);
    shekyl_archival_retention::first_pricing_epoch(
        in_force.settlement_schedule(),
        in_force.reorg_cap(),
        close.close_height,
    )
    .to_raw()
}

/// The first height a compact JoinMarket onto `close`'s shard connects at
/// under `rules` (CEN-J15):
/// [`first_admissible_join`](shekyl_archival_retention::first_admissible_join)
/// over the schedule and reorg cap in force at the close. One block earlier
/// the post is refused on J15.
pub fn first_admissible_compact_join(rules: &ChainRules, close: ClosedShard) -> BlockHeight {
    let in_force = rules.in_force(close.close_height);
    shekyl_archival_retention::first_admissible_join(
        in_force.settlement_schedule(),
        in_force.reorg_cap(),
        close.close_height,
    )
}

#[cfg(test)]
mod settled_tests {
    use super::*;

    /// The window fits when `following + 1` heights sit between two closes
    /// and not otherwise: the search never runs without an end. Red edit:
    /// drop the fit check (the last assertion never returns).
    #[test]
    fn a_window_that_cannot_fit_in_an_epoch_is_refused_not_searched() {
        let schedule = settled_schedule();
        let blocks = schedule.blocks().get();
        let start = inside_one_epoch_of(schedule, BlockHeight::from_raw(1), blocks - 2)
            .expect("b - 1 heights fit between two closes");
        assert_eq!(
            start,
            BlockHeight::from_raw(blocks),
            "the first after a close"
        );
        assert_eq!(
            inside_one_epoch_of(schedule, BlockHeight::from_raw(1), blocks - 1),
            None
        );
    }

    /// The settled epoch is the shortest that issues every pair its counted
    /// draws, and the levered one does not. The derivation and this check
    /// share the arithmetic, so the moved chains' own index assertions
    /// (rule 47) are the evidence the arithmetic is right. Red edits: search
    /// past the first epoch that works (a longer epoch is returned); accept
    /// an epoch that leaves shortfall (the levered epoch then passes);
    /// drop the refusal of a block that draws more than one (a shorter
    /// epoch can then pass while a pair is still short).
    #[test]
    fn the_settled_epoch_is_the_shortest_that_issues_every_pair() {
        let blocks = settled_epoch_blocks();
        let step = shekyl_archival_retention::constants::W2_EPOCH_DIVISOR;
        assert!(
            (1..=SETTLED_PAIRS).all(|pairs| issues_every_pair(blocks, pairs)),
            "{blocks} blocks issue every pair"
        );
        assert!(
            !(1..=SETTLED_PAIRS).all(|pairs| issues_every_pair(blocks - step, pairs)),
            "{} blocks do not",
            blocks - step
        );
        assert!(
            !issues_every_pair(EPOCH_BLOCKS, 1),
            "the levered epoch is too short"
        );
        assert!(
            !issues_every_pair(step - 1, 1),
            "an epoch with no response window draws nothing"
        );
        let _ = settled_rules();
    }

    /// `W₂` on the settled schedule is below the producer's filing margin,
    /// so a producer read plan here collapses to one read and no producer
    /// test belongs on it. Red edit: lower the margin to the window (the
    /// assertion fails, and [`settled_epoch_blocks`]'s paragraph is stale).
    #[cfg(feature = "producer")]
    #[test]
    fn the_settled_window_is_shorter_than_the_filing_margin() {
        let blocks = settled_epoch_blocks();
        let window = settled_schedule()
            .challenge_response_blocks()
            .expect("the settled epoch has a response window");
        assert!(
            window.get() < shekyl_bundle_producer::FILING_MARGIN.to_raw(),
            "{blocks} blocks: W₂ reaches the filing margin; revisit settled_epoch_blocks' doc"
        );
    }

    fn counted_draws() -> u64 {
        u64::try_from(COUNTED_DRAWS).expect("counted draws fit")
    }

    /// Two pairs open owing [`COUNTED_DRAWS`] each.
    #[test]
    fn two_pairs_open_at_counted_draws_each() {
        let rooms = PairRooms::opening(SETTLED_PAIRS);
        assert_eq!(rooms.remaining(), counted_draws() * SETTLED_PAIRS);
        assert!(!rooms.all_clear());
    }

    /// A block that draws nothing takes nothing off the shortfall.
    #[test]
    fn a_block_that_draws_nothing_credits_nothing() {
        let mut rooms = PairRooms::opening(1);
        let owed = rooms.remaining();
        assert_eq!(credit_admitted(&mut rooms, 0), Ok(ShortfallCredit::None));
        assert_eq!(rooms.remaining(), owed);
    }

    /// One draw fills one room of the first pair that is still short.
    #[test]
    fn one_draw_credits_one_short_pair() {
        let mut rooms = PairRooms::opening(SETTLED_PAIRS);
        let owed = rooms.remaining();
        assert_eq!(credit_admitted(&mut rooms, 1), Ok(ShortfallCredit::One));
        assert_eq!(rooms.remaining(), owed - 1);
        assert_eq!(
            rooms.remaining_of[0],
            u32::try_from(COUNTED_DRAWS).expect("fits") - 1
        );
        assert_eq!(
            rooms.remaining_of[1],
            u32::try_from(COUNTED_DRAWS).expect("fits")
        );
    }

    /// A draw after every pair is full is issued and does not move the
    /// shortfall. Subtracting it would corrupt the next block's visible.
    #[test]
    fn a_draw_after_every_pair_is_full_credits_nothing() {
        let mut rooms = PairRooms::opening(1);
        let owed = rooms.remaining();
        for _ in 0..owed {
            assert_eq!(credit_admitted(&mut rooms, 1), Ok(ShortfallCredit::One));
        }
        assert!(rooms.all_clear());
        assert_eq!(credit_admitted(&mut rooms, 1), Ok(ShortfallCredit::None));
        assert!(rooms.all_clear());
    }

    /// Two draws in one block are not a credit, and the rooms do not move.
    /// Red edit: return [`ShortfallCredit::One`] (or subtract `count`).
    #[test]
    fn two_draws_in_one_block_are_not_vouched() {
        let mut rooms = PairRooms::opening(SETTLED_PAIRS);
        let owed = rooms.remaining();
        assert!(credit_admitted(&mut rooms, 2).is_err());
        assert_eq!(rooms.remaining(), owed);
        assert_eq!(credit_admitted(&mut rooms, 1), Ok(ShortfallCredit::One));
        assert_eq!(rooms.remaining(), owed - 1);
    }
}
