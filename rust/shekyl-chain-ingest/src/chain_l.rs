// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A scenario resumed on Chain L at a named event (`CHAIN_FORGE.md` §8,
//! `CF-4b`): the store a production replay left there, through
//! [`crate::chain_l_snapshot`], instead of connecting the prefix again.
//!
//! The driver's verdict fields ([`Mined`]) exist only for blocks it
//! connected itself, so a resumed chain's [`Mined`] list starts at the first
//! block mined after the snapshot. The prefix comes back as the bodies a
//! wallet-side [`Spender`](shekyl_harness_spender::Spender) scans.

// Test code: `lib.rs` declares the module under `cfg(test)`, and this says so
// in the file, where the debug-macro lint (`build.yml`) reads it.
#![cfg(test)]

use std::fs::File;
use std::io::BufReader;
use std::num::NonZeroU64;
use std::path::Path;

use shekyl_chain_forge::is_close_event;
use shekyl_harness_spender::Linked;
use shekyl_types::{BlockHeight, ShardId, Timestamp};
use shekyl_wire::block::Block;
use shekyl_wire::Transaction;

use crate::chain_l_snapshot::event as chain_l_event;
use crate::corpus::CorpusSource;
use crate::scenario::{FreeHash, Scenario};
use crate::scenario_shard::ClosedShard;
use crate::schedule::ChainRules;
use crate::source::{IngestEvent, SequenceNo, Source};

/// One block of a resumed chain's prefix.
pub struct PrefixBlock {
    /// The block.
    pub block: Block,
    /// Its listed bodies.
    pub listed: Vec<Transaction>,
}

impl PrefixBlock {
    /// This block as a spender scans it.
    #[must_use]
    pub fn linked(&self) -> Linked<'_> {
        Linked::new(&self.block, &self.listed)
    }
}

/// A scenario on Chain L at one event.
pub struct Resumed {
    /// The driver, its store the event's snapshot.
    pub scenario: Scenario<FreeHash>,
    /// The chain through the event, from block 0.
    pub prefix: Vec<PrefixBlock>,
    /// The rules the chain runs.
    pub rules: ChainRules,
    /// The shards closed at the event, as the manifest names them.
    pub closed: Vec<ClosedShard>,
}

/// The main chain through corpus record `last`: extends and rewinds as
/// written, and an offered branch taking over once it is the longer, which
/// at a fixed difficulty is the fork choice's switch.
fn main_chain_through(corpus: &Path, last: SequenceNo) -> Vec<PrefixBlock> {
    let mut source = CorpusSource::open(BufReader::new(
        File::open(corpus).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"));
    let mut main: Vec<PrefixBlock> = Vec::new();
    let mut branch: Vec<PrefixBlock> = Vec::new();
    let mut fork = 0usize;
    while let Some(next) = source
        .next()
        .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"))
    {
        match next.event {
            IngestEvent::Extend(candidate) => {
                let candidate = *candidate;
                main.push(PrefixBlock {
                    block: candidate.block,
                    listed: candidate.transactions,
                });
            }
            IngestEvent::Rewind { to } => {
                main.truncate(usize::try_from(to.to_raw()).expect("a height fits") + 1);
            }
            IngestEvent::Offer(candidate) => {
                let candidate = *candidate;
                let parent = candidate.block.header.previous;
                if branch.last().is_none_or(|tip| tip.block.hash() != parent) {
                    fork = main
                        .iter()
                        .position(|held| held.block.hash() == parent)
                        .expect("an offer's parent is on the chain");
                    branch.clear();
                }
                branch.push(PrefixBlock {
                    block: candidate.block,
                    listed: candidate.transactions,
                });
                if fork + 1 + branch.len() > main.len() {
                    main.truncate(fork + 1);
                    main.append(&mut branch);
                }
            }
        }
        if next.seq >= last {
            break;
        }
    }
    main
}

/// A scenario named `name` on Chain L at `event`.
///
/// # Panics
///
/// As [`chain_l_event`] and [`ChainLEvent::ensure`](crate::chain_l_snapshot::ChainLEvent::ensure), or if the snapshot is
/// refused on open.
pub async fn resume_at(name: &str, event: &str) -> Resumed {
    let at = chain_l_event(event);
    let dir = at.ensure().await.dir;
    let (fetched, manifest, record, rules) = (&at.fetched, &at.manifest, at.record, at.rules);
    let closed: Vec<ClosedShard> = manifest
        .events
        .iter()
        .filter(|named| is_close_event(&named.name) && named.record <= record.to_raw())
        .enumerate()
        .map(|(shard, named)| ClosedShard {
            shard: ShardId::from_raw(u64::try_from(shard).expect("a count fits")),
            close_height: BlockHeight::from_raw(named.height),
        })
        .collect();
    let epoch = rules.schedule();
    let corpus = fetched.corpus();
    let prefix = main_chain_through(&corpus, record);
    let tip = prefix.last().expect("the chain has a genesis");
    let tip_hash = tip.block.hash();
    let tip_timestamp = Timestamp::from_raw(tip.block.header.timestamp);
    let (mut scenario, _genesis) = Scenario::open_regtest_mined(name, FreeHash, epoch).await;
    let spacing = NonZeroU64::new(manifest.schedule.block_seconds)
        .expect("a manifest's spacing is at least 1");
    scenario.space_blocks(spacing);
    scenario
        .adopt_store(|path| at.open_copy(&dir, path), tip_timestamp)
        .await;
    // The walk reads the corpus and the store came from a replay of it: the
    // same chain, or the spender would scan another one.
    let stored = scenario
        .read_chain(|view, _| {
            shekyl_chain_rules::HeaderView::tip(view)
                .expect("the tip reads")
                .expect("the snapshot has a tip")
                .hash
        })
        .await;
    assert_eq!(stored, tip_hash, "the walked chain is the snapshot's");
    Resumed {
        scenario,
        prefix,
        rules,
        closed,
    }
}

/// `event`'s snapshot is in the cache and opens: built by a production
/// replay from genesis and held to the pinned trace at the event when the
/// cache does not hold it, then copied and held to that digest again.
///
/// Run over an empty cache, each test below is the nightly's rebuild from
/// genesis (`CHAIN_FORGE.md` §8); over a filled cache, it is the step before
/// a consumer that must not replay (the emission-claim bench row).
///
/// It prints how long the snapshot took to be ready, and how much of that
/// was spent waiting on the cache's lock: the scenario that resumes from
/// `shard-0-closed` runs beside its build in `chain-ingest-ignored`, so one
/// of the two replays and the other waits. The nightly's log is where the
/// build times are read (`CHAIN_FORGE.md` §8).
async fn built_and_opened(event: &str) {
    let started = std::time::Instant::now();
    let at = chain_l_event(event);
    let ready = at.ensure().await;
    eprintln!(
        "snapshot `{event}`: ready in {:.1} s ({}), {:.1} s of it waiting on the cache's lock",
        started.elapsed().as_secs_f64(),
        if ready.built {
            "replayed from genesis here"
        } else {
            "already in the cache"
        },
        ready.waited.as_secs_f64(),
    );
    let copy = tempfile::tempdir().expect("a directory for the copy");
    at.open_copy(&ready.dir, &copy.path().join(crate::snapshot::STORE_FILE));
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "chain-ingest-ignored: Chain L replayed from genesis to `shard-0-closed`, unless the cache holds it"]
async fn the_shard_0_closed_snapshot_builds_and_opens() {
    built_and_opened("shard-0-closed").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "chain-ingest-ignored: Chain L replayed from genesis to `body-fill-complete-tree`, unless the cache holds it"]
async fn the_body_fill_complete_tree_snapshot_builds_and_opens() {
    built_and_opened("body-fill-complete-tree").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "chain-ingest-ignored: Chain L replayed from genesis to `body-fill-market`, unless the cache holds it"]
async fn the_body_fill_market_snapshot_builds_and_opens() {
    built_and_opened("body-fill-market").await;
}

#[tokio::test(flavor = "multi_thread")]
#[ignore = "chain-ingest-ignored, bench-full: Chain L replayed from genesis to `first-settled-epoch`, unless the cache holds it"]
async fn the_first_settled_epoch_snapshot_builds_and_opens() {
    built_and_opened("first-settled-epoch").await;
}
