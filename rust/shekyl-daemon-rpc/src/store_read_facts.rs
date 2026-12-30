// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! [`ChainReadFacts`] over the chain store: a child of
//! [`store_facts`](super), so it shares the fault mapping and the tip read,
//! and holds to the same two rules — one snapshot per call, one source per
//! value.
//!
//! - The alt reads are the store's. Hashes come off the table in its key
//!   order. Chains are [`ReadSnapshot::alternate_chains`]: the same walk
//!   admission uses, so a stored chain that does not reach the main chain,
//!   or that links to itself, is this node's inconsistency.
//! - The tree after block `h` is the tree a block at `h + 1` is checked
//!   against: the store's `root_at(h + 1)` and `leaf_count_at(h + 1)`, the
//!   depth derived from the count (`ChainView::depth_at`, `CTW-Q4`). The
//!   tree after the tip and the tree after a named height are the same
//!   read, so `curve_show` answers the tip and a named height alike by
//!   construction.
//! - The emission of a range is the supply accumulator's growth across it
//!   (`coins_generated`, CEN-G12's paid reward); its fees are each listed
//!   body's `ct.fee`, read off the recorded transaction.
//! - The claim source is the claim verify's own citing gate and gather
//!   (`emission_epoch_facts`, CEN-J23) over every window epoch, and the
//!   record read the release verify reads (`release_last_served`, folded
//!   by `whole_record_last_served`). An epoch the gate does not admit is
//!   listed without a snapshot (`SO-D11g`).
//! - The coverage list is the shards a join can hold — closed and final,
//!   the byte-cut universe CEN-J15 judges (`ClosedUniverse::final_before`)
//!   — with the market's counts at the slash pass's watermark.
//! - The longhash is RandomX under the seed CEN-D3 names, over a cache
//!   the daemon's cache store already holds. `pow` never derives one.

use shekyl_archival_retention::{
    claim_window_floor, whole_record_last_served, ShardClose, ShardCoverageIn,
};
use shekyl_chain_rules::{
    final_from, persona_epoch_views, release_last_served, seed_height, shard_close, AtHeight,
    ChainView, Claimable, ClosedUniverse, EpochFloor, SettlementSchedule,
};
use shekyl_chain_store::store::{
    AltCannot, AltChain, ArchivalGood, AtIndex, ReadSnapshot, SnapshotView, StoreCannot, StoreError,
};
use shekyl_pow_randomx::Seedhash;
use shekyl_types::archival::Holdings;
use shekyl_types::{
    BlockHash, BlockHeight, PCanonicalId, PowHash, SettlementEpoch, ShardId, TxHash,
};
use shekyl_wire::{carries_archival_good, Transaction};

use super::{
    archival_cumulative_at, connecting, count_at, derivation_fault, held_draws, store_fault,
    tip_of, StoreFacts,
};
use crate::chain_facts::FactsFault;
use crate::read_facts::{
    AltChainFacts, BlockRead, BlocksAt, BodySource, ChainReadFacts, ClaimSource, ClaimantBond,
    CoinbaseRange, CoinbaseSum, CurveTreeFacts, ListedTx, PowAnswer, PowDecline, PowSeed,
    ShardCoverage, ShownSpends, SpentAt, TransactionsAt, UnfinalShard,
};
/// The tree after the block at `after`: the store's state at `after + 1`.
/// `None` when `after` is above the tip.
fn tree_after(
    snap: &ReadSnapshot<'_>,
    after: BlockHeight,
) -> Result<Option<CurveTreeFacts>, FactsFault> {
    let view = SnapshotView::new(snap);
    let Some(next) = after.to_raw().checked_add(1).map(BlockHeight::from_raw) else {
        return Ok(None);
    };
    let root = match view.root_at(next).map_err(store_fault)? {
        AtHeight::Recorded(root) => root,
        AtHeight::AboveTip => return Ok(None),
    };
    // The root, the count and the depth answer from one snapshot: a root
    // recorded at `next` with no count beside it is the store disagreeing
    // with itself.
    let leaf_count = match view.leaf_count_at(next).map_err(store_fault)? {
        AtHeight::Recorded(count) => count,
        AtHeight::AboveTip => return Err(FactsFault::Inconsistent),
    };
    let depth = match view.depth_at(next).map_err(store_fault)? {
        AtHeight::Recorded(depth) => depth,
        AtHeight::AboveTip => return Err(FactsFault::Inconsistent),
    };
    Ok(Some(CurveTreeFacts {
        after,
        root,
        depth,
        leaf_count,
    }))
}

/// The supply accumulator at `height`, a recorded block's.
fn coins_through(snap: &ReadSnapshot<'_>, height: BlockHeight) -> Result<u128, FactsFault> {
    match snap.block_info(height).map_err(store_fault)? {
        AtHeight::Recorded(info) => Ok(u128::from(info.coins_generated.to_raw())),
        AtHeight::AboveTip => Err(FactsFault::Inconsistent),
    }
}

/// The fees the block at `height` lists: each listed body's `ct.fee`, read
/// off the recorded pruned segment (the base carries the fee, so a pruned
/// transaction still has one). A listed hash the store cannot find is the
/// store disagreeing with itself.
fn fees_at(snap: &ReadSnapshot<'_>, height: BlockHeight) -> Result<u128, FactsFault> {
    let block = match snap.block(height).map_err(store_fault)? {
        AtHeight::Recorded(body) => body.block,
        AtHeight::AboveTip => return Err(FactsFault::Inconsistent),
    };
    let mut fees = 0u128;
    for hash in &block.transaction_hashes {
        let Some(record) = snap.tx_record(hash).map_err(store_fault)? else {
            tracing::error!(?hash, %height, "a listed transaction is not in the store");
            return Err(FactsFault::Inconsistent);
        };
        let tx = Transaction::read(&mut record.pruned.wire_bytes()).map_err(|error| {
            tracing::error!(%error, ?hash, "a recorded transaction's base does not parse");
            FactsFault::Inconsistent
        })?;
        // A listed body is an FCMP++ spend. The coinbase is the miner
        // transaction, not a hash in `transaction_hashes`, so a body with
        // no fee field is the block disagreeing with its own list.
        let Some(fee) = tx.fee() else {
            tracing::error!(?hash, "a listed transaction is not an FCMP++ spend");
            return Err(FactsFault::Inconsistent);
        };
        fees += u128::from(fee);
    }
    Ok(fees)
}

/// One stored chain as the facts layer reports it. Entries come back
/// ascending, just above the recorded root; the reply is tip-first, and
/// the parent is that root. A chain built from an alt tip with no entries
/// named a recorded block as the tip, which a listing of alt tips does
/// not.
fn alt_chain_facts(chain: &AltChain) -> Result<AltChainFacts, FactsFault> {
    let entries = chain.entries();
    let Some(tip) = entries.last() else {
        tracing::error!("an alternative chain built from a stored tip has no alt block");
        return Err(FactsFault::Inconsistent);
    };
    Ok(AltChainFacts {
        blocks: entries.iter().rev().map(|entry| entry.id).collect(),
        tip_height: tip.block.height(),
        cumulative_difficulty: tip.block.cumulative_difficulty().to_raw(),
        parent: chain.root().hash,
    })
}

/// The slash pass's gather at the watermark.
///
/// The pass writes `r_market`, `Σwork` and the watermark one grace epoch
/// after the epoch closes (`scan_slashes`, `SO-D11`). The coverage list's
/// profit hint is that gather. Before any pass the watermark cell is
/// absent: the wire epoch is [`SettlementEpoch::ZERO`] and no row is read.
///
/// `Σwork`, `budget` and `r_market` are read through the claimable floor
/// at the caller's connecting height ([`EpochFloor`]). The watermark is the
/// latest settled epoch, inside that window on a coherent chain. A row the
/// boundary has retired is a store fault (SI-32), not an absent gather.
#[derive(Clone, Copy)]
struct SlashGather {
    /// The epoch the pass wrote. `None` before any pass.
    written: Option<SettlementEpoch>,
    budget: Option<u64>,
    sigma_work_milli: Option<u64>,
    /// The claimable floor at the connecting height this gather was read
    /// for. [`Self::served`] reads `r_market` through it.
    claimable: EpochFloor<Claimable>,
}

impl SlashGather {
    fn read(
        view: &SnapshotView<'_>,
        connecting: BlockHeight,
        schedule: SettlementSchedule,
    ) -> Result<Self, FactsFault> {
        let claimable = EpochFloor::<Claimable>::under(connecting, schedule);
        let Some(epoch) = view.last_settled_slash_epoch().map_err(store_fault)? else {
            return Ok(Self {
                written: None,
                budget: None,
                sigma_work_milli: None,
                claimable,
            });
        };
        Ok(Self {
            written: Some(epoch),
            budget: view
                .budget(epoch, claimable)
                .map_err(store_fault)?
                .map(shekyl_units::AtomicUnits::to_raw),
            sigma_work_milli: view
                .sigma_work(epoch, claimable)
                .map_err(store_fault)?
                .map(shekyl_types::archival::SigmaWorkMilli::to_raw),
            claimable,
        })
    }

    /// `r_market` for `shard` at the written epoch, through the claimable
    /// floor captured at [`Self::read`]. `None` when there is no row: no
    /// pass has run, or the last one ran before the shard was final. The
    /// pass writes a row for every final shard, a zero one included, so an
    /// absent row is an unpriced shard and never a count of nobody.
    fn served(&self, view: &SnapshotView<'_>, shard: ShardId) -> Result<Option<u64>, FactsFault> {
        let Some(epoch) = self.written else {
            return Ok(None);
        };
        Ok(view
            .r_market(shard, epoch, self.claimable)
            .map_err(store_fault)?
            .map(shekyl_types::archival::RMarket::to_raw))
    }

    fn epoch(&self) -> SettlementEpoch {
        self.written.unwrap_or(SettlementEpoch::ZERO)
    }
}

/// A recorded transaction's body as `tx_list` carries it.
///
/// Held segments recompose. Segments absent on a record that
/// [carries good](carries_archival_good) are discarded, and
/// `shard_of_discarded` names the shard — called only then, so a block
/// reply hands the one fold it already built. Segments absent on a record
/// that carries none are [`crate::core::ArchivalGood::CarriesNone`]: the
/// pruned segment is the whole body. The store's `Discarded` is physical
/// absence, including a coinbase whose empty `txs_prunable` row the range
/// delete removed, and is not copied through as an empty retained good.
/// The carries bit is the record's own hash rows; nothing is read again.
fn chain_body(
    snap: &ReadSnapshot<'_>,
    hash: &TxHash,
    record: &shekyl_chain_store::store::TxRecord,
    shard_of_discarded: impl FnOnce() -> Result<ShardId, FactsFault>,
) -> Result<crate::core::TxBody, FactsFault> {
    let past_count = || {
        tracing::error!(?hash, "a recorded transaction's id is past the count");
        FactsFault::Inconsistent
    };
    let carries = carries_archival_good(record.pqc_auth_hash, record.prunable_hash);
    let good = match snap
        .tx_archival_good(record.location.id)
        .map_err(store_fault)?
    {
        AtIndex::Recorded(ArchivalGood::Retained {
            prunable,
            pqc_auths,
        }) => crate::core::ArchivalGood::Retained {
            pqc_auths: pqc_auths.map(shekyl_chain_store::store::SegmentBytes::into_wire_bytes),
            prunable: prunable.into_wire_bytes(),
        },
        AtIndex::Recorded(ArchivalGood::Discarded) if carries => {
            crate::core::ArchivalGood::Discarded {
                shard: shard_of_discarded()?,
            }
        }
        AtIndex::Recorded(ArchivalGood::Discarded) => crate::core::ArchivalGood::CarriesNone,
        AtIndex::BeyondCount => return Err(past_count()),
    };
    Ok(crate::core::TxBody {
        skeleton: record.skeleton_of(),
        good,
    })
}

/// A recorded transaction as `tx_list` carries it: its body,
/// where it sits, and its global output indices. `None` when the chain
/// does not hold it.
fn chain_slot(
    snap: &ReadSnapshot<'_>,
    hash: &TxHash,
) -> Result<Option<crate::core::TxSlot>, FactsFault> {
    let Some(record) = snap.tx_record(hash).map_err(store_fault)? else {
        return Ok(None);
    };
    let location = record.location;
    let id = location.id;
    let height = location.height;
    let body = chain_body(snap, hash, &record, || {
        snap.tx_shard(location).map_err(store_fault)
    })?;
    let output_indices = match snap.tx_output_indices(id).map_err(store_fault)? {
        AtIndex::Recorded(indices) => indices.0.iter().map(|index| index.to_raw()).collect(),
        AtIndex::BeyondCount => {
            tracing::error!(?hash, "a recorded transaction's id is past the count");
            return Err(FactsFault::Inconsistent);
        }
    };
    let AtHeight::Recorded(block) = SnapshotView::new(snap)
        .block_at(height)
        .map_err(|view| derivation_fault(view.into()))?
    else {
        tracing::error!(?hash, %height, "a recorded transaction's block is above the tip");
        return Err(FactsFault::Inconsistent);
    };
    Ok(Some(crate::core::TxSlot::Chain {
        body,
        block_height: height.to_raw(),
        block_timestamp: block.header.header.timestamp,
        output_indices,
    }))
}

/// A pool entry's body as `tx_list` carries it: the skeleton from
/// `txid_parts()` — the same three operands a connect would record — and
/// its good, always held. The Rust pool keeps no receive time (S7) and
/// holds no entry marked as a double spend (CEN-M7: the door refuses the
/// conflict).
fn pool_slot(body: &crate::store_facts::PoolBody) -> Result<crate::core::TxSlot, FactsFault> {
    let tx = Transaction::from_bytes(&body.tx).map_err(|_| {
        tracing::error!("a pool entry does not parse");
        FactsFault::Inconsistent
    })?;
    let segments = tx.write_segments().map_err(|_| FactsFault::Internal)?;
    let parts = tx.txid_parts();
    Ok(crate::core::TxSlot::Pool {
        body: crate::core::TxBody {
            skeleton: shekyl_wire::SkeletonTx {
                unprunable: segments.pruned,
                prunable_hash: parts.prunable_hash,
                pqc_auth_hash: parts.pqc_auth_hash,
                archival_len: parts.archival_len,
            },
            good: crate::core::ArchivalGood::Retained {
                pqc_auths: parts.pqc_auth_hash.map(|_| segments.pqc_auths),
                prunable: segments.prunable,
            },
        },
        double_spend_seen: false,
        relayed: body.shown,
        received_timestamp: None,
    })
}

impl ChainReadFacts for StoreFacts {
    fn transactions(&self, source: BodySource<'_>) -> Result<TransactionsAt, FactsFault> {
        // The pool was read before this snapshot is begun, when `source`
        // carries its answer: a transaction mined between the two is found
        // in the chain. [`BodySource::Chain`] has no pool answer.
        let ids = source.ids().to_vec();
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        let mut slots = Vec::with_capacity(ids.len());
        for (at, id) in ids.iter().enumerate() {
            let slot = match chain_slot(&snap, id)? {
                Some(slot) => slot,
                None => match source {
                    BodySource::Pooled(pooled) => {
                        match pooled.body_at(at).ok_or(FactsFault::Inconsistent)? {
                            Some(body) => pool_slot(body)?,
                            None => crate::core::TxSlot::Missed,
                        }
                    }
                    BodySource::Chain(_) => crate::core::TxSlot::Missed,
                },
            };
            slots.push(slot);
        }
        Ok(TransactionsAt {
            slots,
            chain_height: count_at(tip).to_raw(),
        })
    }

    /// Each height's block and its listed transactions as the store holds
    /// them, until the first height above the tip: that height, and only
    /// that, fails the request. A body this node discarded is its slot's
    /// state, read like any other (`SB-Q2`, `PDM-Q10`).
    fn blocks_by_height(
        &self,
        heights: &[BlockHeight],
        fill_section: bool,
    ) -> Result<BlocksAt, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        let mut blocks = Vec::with_capacity(heights.len());
        for &height in heights {
            let AtHeight::Recorded(blob) = snap.block_blob(height).map_err(store_fault)? else {
                return Ok(BlocksAt {
                    blocks,
                    failed: Some(height),
                });
            };
            let block = blob.into_wire_bytes();
            let parsed = shekyl_wire::Block::from_bytes(&block).map_err(|_| {
                tracing::error!(%height, "a recorded block does not parse");
                FactsFault::Inconsistent
            })?;
            // One checked fold for the block. A discarded spend reads its
            // shard from it; a corrupt earlier length row halts here rather
            // than naming a shard the cell does not support (SI-24).
            let fold = snap.block_archival_fold(height).map_err(store_fault)?;
            let mut txs = Vec::with_capacity(parsed.transaction_hashes.len());
            for hash in &parsed.transaction_hashes {
                let Some(record) = snap.tx_record(hash).map_err(store_fault)? else {
                    tracing::error!(?hash, "a listed transaction has no record");
                    return Err(FactsFault::Inconsistent);
                };
                let id = record.location.id;
                txs.push(ListedTx {
                    hash: *hash,
                    body: chain_body(&snap, hash, &record, || fold.shard(id).map_err(store_fault))?,
                });
            }
            // The section and the bodies this store holds for it, and
            // only when the read asked. A block within the undo retention
            // holds its own (`bundle_holders.rs`). Left unasked, neither
            // is read.
            let section = if fill_section {
                let references = match snap.bundle_references_at(height).map_err(store_fault)? {
                    AtHeight::Recorded(Some(section)) => Some(section),
                    AtHeight::Recorded(None) | AtHeight::AboveTip => None,
                };
                Some(super::held_section(&snap, references)?)
            } else {
                None
            };
            blocks.push(BlockRead {
                block,
                txs,
                section,
                draws: held_draws(&snap, tip, height, self.rules.as_ref())?,
                archival_cumulative: archival_cumulative_at(&snap, height)?,
            });
        }
        Ok(BlocksAt {
            blocks,
            failed: None,
        })
    }

    fn output_indices(&self, txid: &TxHash) -> Result<Option<Vec<u64>>, FactsFault> {
        let snap = self.snapshot()?;
        let Some(location) = snap.tx_location(txid).map_err(store_fault)? else {
            return Ok(None);
        };
        match snap.tx_output_indices(location.id).map_err(store_fault)? {
            AtIndex::Recorded(indices) => {
                Ok(Some(indices.0.iter().map(|index| index.to_raw()).collect()))
            }
            AtIndex::BeyondCount => {
                tracing::error!(?txid, "a located transaction's id is past the count");
                Err(FactsFault::Inconsistent)
            }
        }
    }

    /// The pool's shown entries were read first (`in_pool`), then the
    /// chain on a snapshot begun here, after: a block that connects between the two reads,
    /// and the reconcile that drops its spends from the pool, leave the
    /// image spent in the chain the snapshot sees. Read the other way, the
    /// image is in neither read and answers unspent, which a wallet acts
    /// on. A key image a block spent is spent in the chain whatever the
    /// pool holds.
    fn key_images_spent(&self, spends: &ShownSpends) -> Result<Vec<SpentAt>, FactsFault> {
        let snap = self.snapshot()?;
        let in_chain = spends
            .images()
            .iter()
            .map(|image| snap.has_key_image(image).map_err(store_fault))
            .collect::<Result<Vec<bool>, _>>()?;
        drop(snap);
        Ok(in_chain
            .into_iter()
            .zip(spends.in_pool().iter().copied())
            .map(|spent| match spent {
                (true, _) => SpentAt::Chain,
                (false, true) => SpentAt::Pool,
                (false, false) => SpentAt::Unspent,
            })
            .collect())
    }

    fn alt_block_hashes(&self) -> Result<Vec<BlockHash>, FactsFault> {
        let snap = self.snapshot()?;
        tip_of(&snap)?;
        Ok(snap
            .alt_blocks()
            .map_err(store_fault)?
            .into_iter()
            .map(|entry| entry.id)
            .collect())
    }

    fn alternate_chains(&self) -> Result<Vec<AltChainFacts>, FactsFault> {
        let snap = self.snapshot()?;
        tip_of(&snap)?;
        // The store walks. `Unlinked` on a chain the table already holds is
        // the invariant breaking: admission refuses that orphan, so a stored
        // one was written around it. It stays a cannot for an offer. Here,
        // where the rows are the store's own, it is this node's inconsistency.
        let chains = match snap.alternate_chains() {
            Ok(chains) => chains,
            Err(StoreError::Cannot(StoreCannot::Alt(AltCannot::Unlinked { at }))) => {
                tracing::error!(
                    hash = %at,
                    "a stored alternative chain does not reach the main chain"
                );
                return Err(FactsFault::Inconsistent);
            }
            Err(other) => return Err(store_fault(other)),
        };
        chains.iter().map(alt_chain_facts).collect()
    }

    fn curve_tree(&self) -> Result<CurveTreeFacts, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        // The tip's own successor state is the last row connect wrote.
        tree_after(&snap, tip)?.ok_or(FactsFault::Inconsistent)
    }

    fn curve_tree_after(&self, height: BlockHeight) -> Result<Option<CurveTreeFacts>, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        if height > tip {
            return Ok(None);
        }
        tree_after(&snap, height)?
            .map(Some)
            .ok_or(FactsFault::Inconsistent)
    }

    fn coinbase_sum(&self, start: BlockHeight, count: u64) -> Result<CoinbaseRange, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        let chain = count_at(tip).to_raw();
        // The C++ handler's bound, as it wrote it: a start at or past the
        // count, or a count larger than the chain. A range that starts
        // inside and runs past the tip is summed through the tip, as its
        // `for_blocks_range` stopped at the table's end.
        if start.to_raw() >= chain || count > chain {
            return Ok(CoinbaseRange::TooLarge);
        }
        let Some(last) = count.checked_sub(1) else {
            return Ok(CoinbaseRange::Summed(CoinbaseSum::default()));
        };
        let end = BlockHeight::from_raw(start.to_raw().saturating_add(last).min(tip.to_raw()));
        let before = match start.to_raw().checked_sub(1) {
            Some(parent) => coins_through(&snap, BlockHeight::from_raw(parent))?,
            None => 0,
        };
        let emission = coins_through(&snap, end)?
            .checked_sub(before)
            .ok_or(FactsFault::Inconsistent)?;
        let mut fees = 0u128;
        for height in start.to_raw()..=end.to_raw() {
            fees += fees_at(&snap, BlockHeight::from_raw(height))?;
        }
        Ok(CoinbaseRange::Summed(CoinbaseSum { emission, fees }))
    }

    fn pow(
        &self,
        seed: PowSeed,
        pow_blob: &[u8],
        pay: &mut dyn FnMut() -> bool,
    ) -> Result<PowAnswer, FactsFault> {
        let seed = match seed {
            PowSeed::Given(seed) => seed,
            PowSeed::AtHeight(height) => match seed_height(height) {
                // Genesis admission: no block 0 yet, the null seed (CEN-D3).
                None => BlockHash::NULL,
                Some(seed_height) => {
                    let snap = self.snapshot()?;
                    let (tip, _) = tip_of(&snap)?;
                    match snap.block_info(seed_height).map_err(store_fault)? {
                        AtHeight::Recorded(info) => info.hash,
                        AtHeight::AboveTip => {
                            return Ok(PowAnswer::Declined(PowDecline::SeedAboveTip {
                                seed_height,
                                tip,
                            }))
                        }
                    }
                }
            },
        };
        let not_warm = PowAnswer::Declined(PowDecline::SeedNotWarm { seed });
        // A warm loan or nothing: it builds no cache and waits for no
        // place. The seed may be the chain's own and still not warm. The
        // hash runs under one permit in `pow`'s class (`Class::CalcPow`):
        // below the chain's forms and chain sync's, above the miner's. The
        // wait for it blocks, so the RPC runs `pow` on its pow lane
        // (`crate::lane::Lanes::pow`), never on the blocking thread every
        // method shares: a syncing chain can hold every permit. That permit
        // is the hasher's, not the RPC hash budget: `pay` is that spend,
        // made inside the loan and before the hash.
        let lent = self.hasher.lend_warm(
            shekyl_hasher::Class::CalcPow,
            Seedhash::from_bytes(*seed.as_bytes()),
            &self.never_stops,
            |loan| {
                if !pay() {
                    return Ok(PowAnswer::Unpaid);
                }
                match loan.hash(pow_blob) {
                    Ok(hash) => Ok(PowAnswer::Hashed(PowHash::from_bytes(hash))),
                    // The seed left the list, or a job needs the place:
                    // the same answer as a seed that was never warm.
                    Err(shekyl_hasher::Unhashed::Cancelled) => {
                        Ok(PowAnswer::Declined(PowDecline::SeedNotWarm { seed }))
                    }
                    Err(shekyl_hasher::Unhashed::Stopped) => Err(FactsFault::NotReady),
                }
            },
        );
        match lent {
            Ok(answer) => answer,
            Err(shekyl_hasher::Declined::NotWarm) => Ok(not_warm),
            Err(shekyl_hasher::Declined::Stopped) => Err(FactsFault::NotReady),
        }
    }

    fn emission_claim_source(&self, persona: &PCanonicalId) -> Result<ClaimSource, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, tip_hash) = tip_of(&snap)?;
        let view = SnapshotView::new(&snap);
        let at = connecting(tip);
        let rule_set = self.rules.in_force(at);
        let schedule = rule_set.settlement_schedule();
        let settled = schedule.epoch_at(at);
        let bond = match view.bond_record(persona).map_err(store_fault)? {
            None => None,
            Some(record) => {
                let maxima =
                    release_last_served(&view, &rule_set, persona, &record).map_err(store_fault)?;
                Some(ClaimantBond {
                    join_settlement_epoch: record.join_settlement_epoch,
                    holdings_kind: record.holdings.kind(),
                    held_shards: match &record.holdings {
                        Holdings::ShardSet(held) => {
                            held.as_slice().iter().map(|h| h.shard).collect()
                        }
                        Holdings::CompleteTree => Vec::new(),
                    },
                    claimed_settlement_epochs: record.claimed_settlement_epochs.clone(),
                    bonded_total: record.bonded_total,
                    bad_interval_count: record.bad_intervals.len(),
                    last_served: whole_record_last_served(&maxima),
                    exit_outputs: record.exit_outputs,
                })
            }
        };
        let epochs = if let Some(record) = &bond {
            let oldest = claim_window_floor(
                settled.to_raw(),
                shekyl_archival_retention::archival_params(),
            );
            let unclaimed = (oldest..settled.to_raw())
                .map(SettlementEpoch::from_raw)
                .filter(|epoch| {
                    record
                        .claimed_settlement_epochs
                        .binary_search(epoch)
                        .is_err()
                })
                .collect();
            persona_epoch_views(
                &view,
                &rule_set,
                persona,
                &unclaimed,
                EpochFloor::under(at, schedule),
            )
            .map_err(derivation_fault)?
        } else {
            Vec::new()
        };
        Ok(ClaimSource {
            chain_height: count_at(tip),
            tip_hash,
            current_settled_epoch: settled,
            bond,
            epochs,
        })
    }

    fn shard_coverage(&self) -> Result<ShardCoverage, FactsFault> {
        let snap = self.snapshot()?;
        let (tip, _) = tip_of(&snap)?;
        let view = SnapshotView::new(&snap);
        let at = connecting(tip);
        let rule_set = self.rules.in_force(at);
        let universe = ClosedUniverse::final_before(&view, at, rule_set.reorg_cap())
            .map_err(derivation_fault)?;
        let count = universe.count().get();
        let gather = SlashGather::read(&view, at, rule_set.settlement_schedule())?;
        let mut bonded = vec![0u64; usize::try_from(count).map_err(|_| FactsFault::Internal)?];
        for (_, record) in view.bond_records().map_err(store_fault)? {
            if let Holdings::ShardSet(held) = &record.holdings {
                for h in held.as_slice() {
                    if let Some(slot) = usize::try_from(h.shard.to_raw())
                        .ok()
                        .and_then(|i| bonded.get_mut(i))
                    {
                        *slot += 1;
                    }
                }
            }
        }
        let mut shards = Vec::with_capacity(bonded.len());
        for (k, bonded_count) in (0..count).zip(bonded) {
            let shard = ShardId::from_raw(k);
            let ShardClose::ClosedAt(closed) =
                shard_close(&view, shard, &universe).map_err(derivation_fault)?
            else {
                tracing::error!(shard = k, "a shard below the closed count reads open");
                return Err(FactsFault::Inconsistent);
            };
            let served = gather.served(&view, shard)?;
            shards.push(ShardCoverageIn {
                shard_id: k,
                bonded_count,
                served_count: served,
                freeze_height: closed.to_raw(),
            });
        }
        // The closed shards past the final ones. A shard's close is found the
        // way the final rows' are, over the universe closed at the tip.
        let closed = ClosedUniverse::before(&view, at).map_err(derivation_fault)?;
        let mut unfinal = Vec::new();
        for k in count..closed.count().get() {
            let shard = ShardId::from_raw(k);
            let ShardClose::ClosedAt(closed_at) =
                shard_close(&view, shard, &closed).map_err(derivation_fault)?
            else {
                tracing::error!(shard = k, "a shard below the closed count reads open");
                return Err(FactsFault::Inconsistent);
            };
            let final_from =
                final_from(closed_at, rule_set.reorg_cap()).ok_or(FactsFault::Inconsistent)?;
            unfinal.push(UnfinalShard {
                shard,
                closed_at,
                final_from,
            });
        }
        let leaf_count = match view.leaf_count_at(at).map_err(store_fault)? {
            AtHeight::Recorded(n) => n,
            AtHeight::AboveTip => return Err(FactsFault::Inconsistent),
        };
        Ok(ShardCoverage {
            as_of: tip,
            leaf_count,
            settled_epoch: gather.epoch(),
            budget: gather.budget,
            sigma_work_milli: gather.sigma_work_milli,
            shards,
            unfinal,
        })
    }
}
