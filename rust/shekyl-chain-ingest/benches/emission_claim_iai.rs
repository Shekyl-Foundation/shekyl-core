// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An emission claim's block connected (`BENCHMARK_ALIGNMENT.md` BA-T2's
//! emission-claim shape, counted as BA-T41's connect row counts a block).
//!
//! A claim's own verification, its backing proof and its two signatures, is
//! `validate`'s, not `form`'s, and it needs a store holding a settled epoch:
//! a chain through a closed shard, a join, a served epoch and its slash
//! pass. No committed fixture holds one. The row starts from Chain L's
//! `first-settled-epoch` snapshot (`CHAIN_FORGE.md` §8, `CF-4b`): the store a
//! production replay of the pinned chain left at height 1,799, opened as a
//! copy and refused if a byte moved. The subject is the block the corpus
//! writes next, Chain L's first emission claim, at height 1,800.
//!
//! Setup never replays. It opens the snapshot the cache already holds, which
//! `chain_l::the_first_settled_epoch_snapshot_builds_and_opens` (`shekyl-chain-ingest`,
//! ignored) builds; the capture script runs that step first. The drawable
//! memo starts empty, as a daemon's does when it opens its store: judging
//! the block once beforehand, so the count read a filled memo, moved it by
//! 0.03 % (2026-11-28), so the row does not.
//!
//! The nightly capture's (`NIGHTLY_BENCHES`): the snapshot is a 34 MB store
//! and Chain L is fetched by its pin, which a pull request's capture does
//! not do.

use gungraun::{library_benchmark, library_benchmark_group, main, LibraryBenchmarkConfig};
use shekyl_chain_ingest::bench_support::{BlockPath, Claimed};
use shekyl_chain_ingest::chain_l_snapshot;
use shekyl_chain_ingest::snapshot::extend_at;
use shekyl_chain_ingest::source::SequenceNo;
use shekyl_chain_rules::StructurallyValid;
use std::hint::black_box;

/// The snapshot the row starts from.
const SNAPSHOT_EVENT: &str = "first-settled-epoch";
/// The event the subject block carries.
const SUBJECT_EVENT: &str = "first-claim";

/// Chain L at its first settled epoch, and the claim's block formed.
fn before_connect_claim() -> (BlockPath, StructurallyValid, Claimed) {
    let at = chain_l_snapshot::event(SNAPSHOT_EVENT);
    let subject_at = SequenceNo::from_raw(
        at.manifest
            .events
            .iter()
            .find(|named| named.name == SUBJECT_EVENT)
            .unwrap_or_else(|| panic!("Chain L's manifest records no `{SUBJECT_EVENT}`"))
            .record,
    );
    assert_eq!(
        subject_at.to_raw(),
        at.record.to_raw() + 1,
        "the claim is the record after the snapshot"
    );
    let rules = at.rules;
    let corpus = at.fetched.corpus();
    let dir = at.sealed().unwrap_or_else(|| {
        panic!(
            "no `{}` snapshot in the cache: build it first with \
             `cargo test --release -p shekyl-chain-ingest --lib -- --ignored --exact \
             chain_l::the_first_settled_epoch_snapshot_builds_and_opens`",
            at.key.name()
        )
    });
    let mut chain = BlockPath::resumed(|to| at.open_copy(&dir, to), rules);
    let subject = extend_at(&corpus, subject_at);
    assert_eq!(
        subject.block.header.previous,
        *chain.hashes().last().expect("the snapshot holds a chain"),
        "the claim's block extends the snapshot's tip"
    );
    let claimed = chain.claims(&subject);
    let formed = chain.form(subject, &claimed);
    (chain, formed, claimed)
}

#[library_benchmark]
#[bench::first_claim(setup = before_connect_claim)]
fn crypto_bench_block_connect_emission_claim(
    (mut chain, formed, claimed): (BlockPath, StructurallyValid, Claimed),
) -> (BlockPath, Claimed) {
    chain.connect(black_box(formed), &claimed);
    (chain, claimed)
}

// The runner clears the environment; the cache's root is the one variable
// the setup reads, so a run that moved the cache finds it here too.
library_benchmark_group!(
    name = emission_claim_group;
    config = LibraryBenchmarkConfig::default().pass_through_env("SHEKYL_CHAIN_SNAPSHOTS");
    benchmarks = crypto_bench_block_connect_emission_claim
);

main!(library_benchmark_groups = emission_claim_group);
