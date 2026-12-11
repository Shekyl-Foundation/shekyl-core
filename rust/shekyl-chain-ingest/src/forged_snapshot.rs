// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A hosted forged chain's snapshot at a named event (`CHAIN_FORGE.md` §8,
//! `CF-4b`): the one place that names the cache key, the pinned digest and
//! the rules an event's snapshot is built, found and opened under.
//!
//! Its readers: on Chain L, this crate's resumed scenarios (`chain_l`), the
//! emission-claim bench row, which must not replay, the wallet's body-fill
//! walks, which open the snapshot as a daemon's chain store before the daemon
//! starts, and the identity test (`chain_l_identity_tests`), which reads the
//! chain whole ([`whole`]) with no snapshot; on Chain M, the `PB-D1` row (`benches/pb_d1.rs`), which times the
//! measured blocks connecting from it. [`snapshot::ensure`](crate::snapshot::ensure) stays the only builder
//! and [`snapshot::open_copy`](crate::snapshot::open_copy) the only way in.
//! Both stay crate-private. A reader asks this module for a main-branch
//! event, a shard's close height, or a copy, and [`ForgedEvent::open`] holds
//! that copy to the seal and the pinned tables digest.
//!
//! The forge document stays here. A caller does not see the manifest, the
//! fetched files, or the cache key, so a workspace build that links a second
//! chain-forge copy never puts those types on this crate's public surface.

use std::fs::File;
use std::io::BufReader;
use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use shekyl_archival_retention::BundleBody;
use shekyl_chain_forge::hosted::{self, Fetched};
use shekyl_chain_forge::{close_shard, EventRecord, Manifest, MAIN_BRANCH};
use shekyl_chain_rules::Candidate;
use shekyl_types::archival::BundleReferences;
use shekyl_types::{BlockHeight, ShardId};
use shekyl_wire::block::Block;
use shekyl_wire::Transaction;

use crate::corpus::CorpusSource;
use crate::schedule::ChainRules;
use crate::snapshot::{
    cache_root, check_seal, ensure, forged_rules, open_copy, open_copy_sealed, sealed, ChainFiles,
    SnapshotKey,
};
use crate::source::{IngestEvent, SequenceNo, Source};
use crate::trace::Digest;

/// Chain L, the lifecycle chain (`CHAIN_FORGE.md` `CF-4b`), as it is hosted.
pub const CHAIN_L: &str = "chain-l";
/// Chain M, the max-bundle chain (`CHAIN_FORGE.md` `CF-7`), as it is hosted.
pub const CHAIN_M: &str = "chain-m";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// A block of a forged chain below a snapshot, as its corpus carries it.
pub struct PrefixBlock {
    /// The block.
    pub block: Block,
    /// Its listed bodies.
    pub listed: Vec<Transaction>,
    /// The bundle references it carried, `None` when it admitted none.
    pub bundle_references: Option<BundleReferences>,
    /// The body each reference names, in section order.
    pub bundle_bodies: Vec<BundleBody>,
}

impl PrefixBlock {
    fn of(candidate: Candidate) -> Self {
        Self {
            block: candidate.block,
            listed: candidate.transactions,
            bundle_references: candidate.bundle_references,
            bundle_bodies: candidate.bundle_bodies,
        }
    }
}

/// The main chain the corpus at `corpus` holds once record `last` is
/// applied, from block 0: an offer joins it when its branch outgrows the
/// main chain, as the fork choice switches.
///
/// # Panics
///
/// The corpus does not open or read, or an offer's parent is not on the
/// chain.
fn main_chain_through(corpus: &Path, last: SequenceNo) -> Vec<PrefixBlock> {
    main_chain_read(corpus, Some(last)).0
}

/// [`main_chain_through`] record `last`, or through the corpus's last
/// record when `last` is `None`, with the count of records read.
fn main_chain_read(corpus: &Path, last: Option<SequenceNo>) -> (Vec<PrefixBlock>, u64) {
    let mut source = CorpusSource::open(BufReader::new(
        File::open(corpus).expect("the fetched corpus opens"),
    ))
    .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"));
    let mut main: Vec<PrefixBlock> = Vec::new();
    let mut branch: Vec<PrefixBlock> = Vec::new();
    let mut fork = 0usize;
    let mut records = 0u64;
    while let Some(next) = source
        .next()
        .unwrap_or_else(|fault| panic!("the forged corpus: {fault}"))
    {
        match next.event {
            IngestEvent::Extend(candidate) => {
                main.push(PrefixBlock::of(*candidate));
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
                branch.push(PrefixBlock::of(candidate));
                if fork + 1 + branch.len() > main.len() {
                    main.truncate(fork + 1);
                    main.append(&mut branch);
                }
            }
        }
        records += 1;
        if last.is_some_and(|last| next.seq >= last) {
            break;
        }
    }
    (main, records)
}

/// A hosted forged chain read through its corpus's last record: what a test
/// of the chain's bodies reads, as the pin fetched them, with no snapshot.
pub struct WholeChain {
    /// The main chain after the last record, from block 0.
    pub main: Vec<PrefixBlock>,
    /// The corpus records read: every record the corpus holds.
    pub records: u64,
    /// The manifest's fixed difficulty. `None` is live LWMA.
    pub fixed_difficulty: Option<u64>,
    /// The rules the chain was forged under, from the manifest's schedule.
    pub rules: ChainRules,
}

/// The hosted chain `chain`, read whole.
///
/// # Panics
///
/// If the chain is not fetched or does not match its pin, or its corpus
/// does not read.
#[must_use]
pub fn whole(chain: &str) -> WholeChain {
    let fetched = hosted::open(chain).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let (main, records) = main_chain_read(&fetched.corpus(), None);
    WholeChain {
        main,
        records,
        fixed_difficulty: manifest.schedule.fixed_difficulty,
        rules: forged_rules(
            manifest.schedule.settlement_epoch_blocks,
            manifest.schedule.reorg_cap_blocks,
        ),
    }
}

/// One main-branch event: the corpus record that completed it, and the
/// height of the block that did.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MainEvent {
    /// The corpus record that completed it, counted from zero.
    pub record: SequenceNo,
    /// The height of the block that completed it.
    pub height: BlockHeight,
}

/// A shard closed at or before a snapshot, named by its close event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClosedAt {
    /// The shard the close event names (`shard-<k>-closed`).
    pub shard: ShardId,
    /// The height whose fold first counted the shard closed.
    pub close_height: BlockHeight,
}

/// A sealed snapshot in the cache. A store is opened only through a copy
/// ([`ForgedEvent::open`], or [`ForgedEvent::open_sealed`] on a floor
/// device); the directory is named so a build host can copy it, store and
/// seal, to one.
#[derive(Clone, Debug)]
pub struct CachedSnapshot {
    dir: PathBuf,
}

impl CachedSnapshot {
    /// The snapshot's directory in the cache: its store and its seal, what
    /// a build host copies to a floor device.
    #[must_use]
    pub fn dir(&self) -> &Path {
        &self.dir
    }
}

/// What [`ForgedEvent::ensure`] made ready: the sealed snapshot, whether
/// this call replayed it, and how long the cache's lock was waited.
#[derive(Clone, Debug)]
pub struct EnsuredSnapshot {
    cached: CachedSnapshot,
    waited: Duration,
    built: bool,
}

impl EnsuredSnapshot {
    /// The sealed snapshot this call made ready.
    #[must_use]
    pub fn cached(&self) -> &CachedSnapshot {
        &self.cached
    }

    /// How long this call waited on the cache's lock.
    #[must_use]
    pub fn waited(&self) -> Duration {
        self.waited
    }

    /// Whether this call replayed the snapshot. A warm cache did not.
    #[must_use]
    pub fn built(&self) -> bool {
        self.built
    }

    /// The line the nightly log is read for (`CHAIN_FORGE.md` §8): how long
    /// `event`'s snapshot took to be ready, and how much of that was the
    /// cache's lock. The caller prints it.
    #[must_use]
    pub fn readiness(&self, event: &str, elapsed: Duration) -> String {
        format!(
            "snapshot `{event}`: ready in {:.1} s ({}), {:.1} s of it waiting on the cache's lock",
            elapsed.as_secs_f64(),
            if self.built {
                "replayed from genesis here"
            } else {
                "already in the cache"
            },
            self.waited.as_secs_f64(),
        )
    }
}

/// One named event on a hosted chain, and what its snapshot is held to.
pub struct ForgedEvent {
    chain: String,
    name: String,
    fetched: Fetched,
    manifest: Manifest,
    record: SequenceNo,
    height: BlockHeight,
    rules: ChainRules,
    key: SnapshotKey,
    expected: Digest,
}

/// The one main-branch row named `name`.
///
/// # Panics
///
/// The manifest has no main-branch event of that name, or it has two.
fn main_row<'a>(chain: &str, manifest: &'a Manifest, name: &str) -> &'a EventRecord {
    let mut rows = manifest
        .events
        .iter()
        .filter(|named| named.name == name && named.branch == MAIN_BRANCH);
    let row = rows
        .next()
        .unwrap_or_else(|| panic!("{chain}'s manifest has no main-branch event `{name}`"));
    assert!(
        rows.next().is_none(),
        "{chain}'s manifest names `{name}` twice on {MAIN_BRANCH}"
    );
    row
}

fn main_event(chain: &str, manifest: &Manifest, name: &str) -> MainEvent {
    let row = main_row(chain, manifest, name);
    MainEvent {
        record: SequenceNo::from_raw(row.record),
        height: BlockHeight::from_raw(row.height),
    }
}

/// The hosted chain `chain`'s event `name`, on the main branch.
///
/// # Panics
///
/// If the chain is not fetched or does not match its pin, if its manifest
/// has no main-branch event of that name, or if the trace records no digest
/// for it.
#[must_use]
pub fn event(chain: &str, name: &str) -> ForgedEvent {
    let fetched = hosted::open(chain).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let MainEvent { record, height } = main_event(chain, &manifest, name);
    let rules = forged_rules(
        manifest.schedule.settlement_epoch_blocks,
        manifest.schedule.reorg_cap_blocks,
    );
    let key = SnapshotKey::at(&fetched.pin().digest, name, &repo_root())
        .unwrap_or_else(|fault| panic!("the snapshot key trees: {fault}"));
    let expected = {
        let (corpus, trace) = (fetched.corpus(), fetched.trace());
        ChainFiles {
            corpus: &corpus,
            trace: &trace,
            record,
            rules,
        }
        .expected_digest()
        .unwrap_or_else(|fault| panic!("the `{name}` snapshot: {fault}"))
    };
    ForgedEvent {
        chain: chain.to_owned(),
        name: name.to_owned(),
        fetched,
        manifest,
        record,
        height,
        rules,
        key,
        expected,
    }
}

impl ForgedEvent {
    /// The event's name in the manifest.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The event's corpus record: the snapshot holds the chain through it.
    #[must_use]
    pub fn record(&self) -> SequenceNo {
        self.record
    }

    /// The event's height: the snapshot's tip.
    #[must_use]
    pub fn height(&self) -> BlockHeight {
        self.height
    }

    /// The rules the snapshot was built under, from the manifest's schedule.
    #[must_use]
    pub fn rules(&self) -> ChainRules {
        self.rules
    }

    /// The fetched corpus. The walk and the bench read the chain from it.
    #[must_use]
    pub fn corpus(&self) -> PathBuf {
        self.fetched.corpus()
    }

    /// The main chain through the event, from block 0, read off the
    /// fetched corpus: what a reader resuming at the snapshot scans.
    #[must_use]
    pub fn prefix(&self) -> Vec<PrefixBlock> {
        main_chain_through(&self.fetched.corpus(), self.record)
    }

    /// The plan's fixed difficulty. `None` is live LWMA. The harness daemon
    /// holds this to 1; the rules the snapshot was built under are separate,
    /// and they are [`Self::rules`].
    #[must_use]
    pub fn fixed_difficulty(&self) -> Option<u64> {
        self.manifest.schedule.fixed_difficulty
    }

    /// Seconds between consecutive blocks' timestamps, as the plan fixed them.
    #[must_use]
    pub fn block_seconds(&self) -> u64 {
        self.manifest.schedule.block_seconds
    }

    /// Blocks per settlement epoch, as the snapshot's rules run.
    #[must_use]
    pub fn settlement_epoch_blocks(&self) -> u64 {
        self.rules.schedule().settlement().blocks().get()
    }

    /// The reorg cap, in blocks, as the snapshot's rules run.
    #[must_use]
    pub fn reorg_cap_blocks(&self) -> u64 {
        self.rules.schedule().reorg_cap().to_raw()
    }

    /// The cache key's name: the directory a missing snapshot is asked for.
    #[must_use]
    pub fn cache_name(&self) -> String {
        self.key.name()
    }

    /// The main-branch event `name` on this chain.
    ///
    /// # Panics
    ///
    /// The manifest has no main-branch event of that name, or it has two.
    #[must_use]
    pub fn main(&self, name: &str) -> MainEvent {
        main_event(&self.chain, &self.manifest, name)
    }

    /// The main-branch event `name` on this chain, when the manifest names
    /// it once: for a reader that walks a run of numbered events to its end.
    ///
    /// # Panics
    ///
    /// The manifest names it twice.
    #[must_use]
    pub fn find_main(&self, name: &str) -> Option<MainEvent> {
        let mut rows = self
            .manifest
            .events
            .iter()
            .filter(|named| named.name == name && named.branch == MAIN_BRANCH);
        let row = rows.next()?;
        assert!(
            rows.next().is_none(),
            "{}'s manifest names `{name}` twice on {MAIN_BRANCH}",
            self.chain
        );
        Some(MainEvent {
            record: SequenceNo::from_raw(row.record),
            height: BlockHeight::from_raw(row.height),
        })
    }

    /// The tables digest the pinned trace carries at the main-branch event
    /// `name`: what a store that connected the chain through it holds.
    ///
    /// # Panics
    ///
    /// The manifest has no main-branch event of that name, or the trace
    /// records no digest for it.
    #[must_use]
    pub fn digest_at(&self, name: &str) -> Digest {
        let trace = self.fetched.trace();
        ChainFiles {
            corpus: &self.fetched.corpus(),
            trace: &trace,
            record: self.main(name).record,
            rules: self.rules,
        }
        .expected_digest()
        .unwrap_or_else(|fault| panic!("the `{name}` digest on {}: {fault}", self.chain))
    }

    /// The trace's tables digest at this event: what [`Self::open`] holds
    /// a copy of its snapshot to.
    #[must_use]
    pub fn digest(&self) -> Digest {
        self.expected
    }

    /// The shards closed by the event, in the manifest's order, each id
    /// read from its close event's name.
    ///
    /// # Panics
    ///
    /// Two close events at or before this snapshot name the same shard.
    #[must_use]
    pub fn closed(&self) -> Vec<ClosedAt> {
        let mut closed = Vec::new();
        for named in &self.manifest.events {
            if named.record > self.record.to_raw() || named.branch != MAIN_BRANCH {
                continue;
            }
            let Some(shard) = close_shard(&named.name) else {
                continue;
            };
            let shard = ShardId::from_raw(shard);
            assert!(
                closed.iter().all(|held: &ClosedAt| held.shard != shard),
                "`{}` closes shard {} twice",
                self.name,
                shard.to_raw()
            );
            closed.push(ClosedAt {
                shard,
                close_height: BlockHeight::from_raw(named.height),
            });
        }
        closed
    }

    /// The height at which `shard` closed, when that close is at or before
    /// this snapshot.
    ///
    /// # Panics
    ///
    /// `shard` is not closed at this event.
    #[must_use]
    pub fn close_height(&self, shard: ShardId) -> BlockHeight {
        self.closed()
            .into_iter()
            .find(|closed| closed.shard == shard)
            .unwrap_or_else(|| panic!("shard {} is not closed at `{}`", shard.to_raw(), self.name))
            .close_height
    }

    /// The snapshot in the cache, replayed from genesis under the cache's
    /// lock when no process has sealed it.
    ///
    /// # Panics
    ///
    /// If the replay disagrees with the pinned trace, or the cache cannot be
    /// written.
    pub async fn ensure(&self) -> EnsuredSnapshot {
        let (corpus, trace) = (self.fetched.corpus(), self.fetched.trace());
        let files = ChainFiles {
            corpus: &corpus,
            trace: &trace,
            record: self.record,
            rules: self.rules,
        };
        let hashers = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        let ready = ensure(&cache_root(), files, &self.key, hashers)
            .await
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name));
        EnsuredSnapshot {
            cached: CachedSnapshot { dir: ready.dir },
            waited: ready.waited,
            built: ready.built,
        }
    }

    /// The sealed snapshot, when the cache holds one. For a reader that
    /// must not replay. This call does not time the cache.
    #[must_use]
    pub fn sealed(&self) -> Option<CachedSnapshot> {
        sealed(&cache_root(), &self.key).map(|dir| CachedSnapshot { dir })
    }

    /// Copy `cached` to the store file `to`, held to its seal and to the
    /// pinned tables digest.
    ///
    /// # Panics
    ///
    /// If the copy is refused.
    pub fn open(&self, cached: &CachedSnapshot, to: &Path) {
        open_copy(&cached.dir, &self.key, &self.expected, &self.rules, to)
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name));
    }

    /// Copy `cached` to the store file `to`, held to its seal alone: a
    /// floor device's copy of a snapshot built and held to the trace on a
    /// build host (`snapshot` module docs).
    ///
    /// # Panics
    ///
    /// If the copy is refused.
    pub fn open_sealed(&self, cached: &CachedSnapshot, to: &Path) {
        open_copy_sealed(&cached.dir, &self.key, to)
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name));
    }

    /// Hold `cached` to its seal: the key it names and its file's SHA-256.
    ///
    /// # Panics
    ///
    /// If the seal does not hold.
    pub fn check_seal(&self, cached: &CachedSnapshot) {
        check_seal(&cached.dir, &self.key)
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name));
    }
}
