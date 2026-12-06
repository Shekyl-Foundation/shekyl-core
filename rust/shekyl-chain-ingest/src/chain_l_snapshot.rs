// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Chain L's snapshot at a named event (`CHAIN_FORGE.md` §8, `CF-4b`): the
//! one place that names the cache key, the pinned digest and the rules an
//! event's snapshot is built, found and opened under.
//!
//! Three readers share it: this crate's resumed scenarios (`chain_l`), the
//! emission-claim bench row, which must not replay, and the wallet's body-fill
//! walks, which open the snapshot as a daemon's chain store before the daemon
//! starts. [`snapshot::ensure`](crate::snapshot::ensure) stays the only builder
//! and [`snapshot::open_copy`](crate::snapshot::open_copy) the only way in.
//! Both stay crate-private. A reader asks this module for a main-branch
//! event, a shard's close height, or a copy, and [`ChainLEvent::open`] holds
//! that copy to the seal and the pinned tables digest.
//!
//! The forge document stays here. A caller does not see the manifest, the
//! fetched files, or the cache key, so a workspace build that links a second
//! chain-forge copy never puts those types on this crate's public surface.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};
use std::time::Duration;

use shekyl_chain_forge::hosted::{self, Fetched};
use shekyl_chain_forge::{close_shard, EventRecord, Manifest, MAIN_BRANCH};
use shekyl_types::{BlockHeight, ShardId};

use crate::schedule::ChainRules;
use crate::snapshot::{
    cache_root, ensure, forged_rules, open_copy, sealed, ChainFiles, SnapshotKey,
};
use crate::source::SequenceNo;
use crate::trace::Digest;

/// The hosted chain's name.
pub const CHAIN: &str = "chain-l";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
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

/// A sealed snapshot in the cache. The directory stays private: the only
/// copy is [`ChainLEvent::open`].
#[derive(Clone, Debug)]
pub struct CachedSnapshot {
    dir: PathBuf,
}

/// What [`ChainLEvent::ensure`] made ready: the sealed snapshot, whether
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

/// One named event on Chain L, and what its snapshot is held to.
pub struct ChainLEvent {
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
fn main_row<'a>(manifest: &'a Manifest, name: &str) -> &'a EventRecord {
    let mut rows = manifest
        .events
        .iter()
        .filter(|named| named.name == name && named.branch == MAIN_BRANCH);
    let row = rows
        .next()
        .unwrap_or_else(|| panic!("Chain L's manifest has no main-branch event `{name}`"));
    assert!(
        rows.next().is_none(),
        "Chain L's manifest names `{name}` twice on {MAIN_BRANCH}"
    );
    row
}

fn main_event(manifest: &Manifest, name: &str) -> MainEvent {
    let row = main_row(manifest, name);
    MainEvent {
        record: SequenceNo::from_raw(row.record),
        height: BlockHeight::from_raw(row.height),
    }
}

/// Chain L's event `name`, on the main branch.
///
/// # Panics
///
/// If the chain is not fetched or does not match its pin, if its manifest
/// has no main-branch event of that name, or if the trace records no digest
/// for it.
#[must_use]
pub fn event(name: &str) -> ChainLEvent {
    let fetched = hosted::open(CHAIN).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let MainEvent { record, height } = main_event(&manifest, name);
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
    ChainLEvent {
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

impl ChainLEvent {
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
        main_event(&self.manifest, name)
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
}
