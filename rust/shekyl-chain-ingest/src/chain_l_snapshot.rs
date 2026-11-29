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
//! and [`snapshot::open_copy`](crate::snapshot::open_copy) the only way in, so
//! a reader cannot open a store the seal and the tables digest did not pass.
//!
//! It returns how long the cache's lock was waited on and whether this call
//! replayed. It prints nothing: the timing line belongs to each caller.

use std::num::NonZeroUsize;
use std::path::{Path, PathBuf};

use shekyl_chain_forge::hosted::{self, Fetched};
use shekyl_chain_forge::{is_close_event, Manifest};
use shekyl_types::{BlockHeight, ShardId};

use crate::schedule::ChainRules;
use crate::snapshot::{
    cache_root, ensure, forged_rules, open_copy, sealed, ChainFiles, Ready, SnapshotKey,
};
use crate::source::SequenceNo;
use crate::trace::Digest;

/// The hosted chain's name.
pub const CHAIN: &str = "chain-l";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// One named event on Chain L, and what its snapshot is held to.
pub struct ChainLEvent {
    /// The event's name in the manifest.
    pub name: String,
    /// The fetched chain, checked against its pin.
    pub fetched: Fetched,
    /// Its manifest.
    pub manifest: Manifest,
    /// The event's corpus record: the snapshot holds the chain through it.
    pub record: SequenceNo,
    /// The event's height: the snapshot's tip.
    pub height: BlockHeight,
    /// The rules the chain runs, from the manifest's schedule.
    pub rules: ChainRules,
    /// The snapshot's cache key.
    pub key: SnapshotKey,
    /// The tables digest the pinned trace records at the event.
    pub expected: Digest,
}

/// Chain L's event `name`.
///
/// # Panics
///
/// If the chain is not fetched or does not match its pin, if its manifest
/// names no such event, or if the trace records no digest for it.
#[must_use]
pub fn event(name: &str) -> ChainLEvent {
    let fetched = hosted::open(CHAIN).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let named = manifest
        .events
        .iter()
        .find(|named| named.name == name)
        .unwrap_or_else(|| panic!("Chain L's manifest records no `{name}`"));
    let (record, height) = (
        SequenceNo::from_raw(named.record),
        BlockHeight::from_raw(named.height),
    );
    let rules = forged_rules(
        manifest.schedule.settlement_epoch_blocks,
        manifest.schedule.reorg_cap_blocks,
    );
    let key = SnapshotKey::at(&fetched.pin().digest, name, &repo_root())
        .unwrap_or_else(|fault| panic!("the consensus trees: {fault}"));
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
    /// The snapshot in the cache, replayed from genesis under the cache's
    /// lock when no process has sealed it.
    ///
    /// # Panics
    ///
    /// If the replay disagrees with the pinned trace, or the cache cannot be
    /// written.
    pub async fn ensure(&self) -> Ready {
        let (corpus, trace) = (self.fetched.corpus(), self.fetched.trace());
        let files = ChainFiles {
            corpus: &corpus,
            trace: &trace,
            record: self.record,
            rules: self.rules,
        };
        let hashers = std::thread::available_parallelism().unwrap_or(NonZeroUsize::MIN);
        ensure(&cache_root(), files, &self.key, hashers)
            .await
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name))
    }

    /// The sealed snapshot's directory, when the cache holds one. For a
    /// reader that must not replay.
    #[must_use]
    pub fn sealed(&self) -> Option<PathBuf> {
        sealed(&cache_root(), &self.key)
    }

    /// The shards closed by the event, in close order, each with its close
    /// height, as the manifest's close events name them.
    #[must_use]
    pub fn closed(&self) -> Vec<(ShardId, BlockHeight)> {
        self.manifest
            .events
            .iter()
            .filter(|named| is_close_event(&named.name) && named.record <= self.record.to_raw())
            .enumerate()
            .map(|(shard, named)| {
                (
                    ShardId::from_raw(u64::try_from(shard).expect("a count fits")),
                    BlockHeight::from_raw(named.height),
                )
            })
            .collect()
    }

    /// Copy the snapshot in `dir` to the store file `to`, held to its seal
    /// and to the pinned tables digest.
    ///
    /// # Panics
    ///
    /// If the copy is refused.
    pub fn open_copy(&self, dir: &Path, to: &Path) {
        open_copy(dir, &self.key, &self.expected, &self.rules, to)
            .unwrap_or_else(|fault| panic!("the `{}` snapshot: {fault}", self.name));
    }
}
