// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `PB-D1` on Chain M (`DAEMON_REDB_STORE.md` §1.3a.3 and §1.3a.7, shape
//! 8; `CHAIN_FORGE.md` `CF-7`): each measured block's validate, connect and
//! commit, timed on the wall clock, and its section's share of it.
//!
//! Not an instruction count: a wall-clock row, read on the floor device
//! (rule 176) by `scripts/bench/pb_d1_floor.py`, which runs each pass
//! twice with the fsync probe beside it, and reads the probe's samples
//! over each timed block's wall-clock window (`from`, `to`). The pass is the one argument:
//!
//! - `whole`: each measured block's `form`, then its `validate_with_memo`,
//!   `WriteBatch::connect` and commit (`BlockPath::form`,
//!   `BlockPath::connect`). Their sum is the row.
//! - `section`: the same walk, with each measured block's section judged
//!   on its own before the connect (`BlockPath::connect_judging_section`):
//!   the section's share, reported separately (Rick, 2026-12-06).
//!
//! # The walk
//!
//! The store starts as the snapshot at the first measured block,
//! `max-bundle-1` (`forged_snapshot`, built by a production replay from
//! genesis and held to the pinned trace). The driver pops that block and
//! the one before it, then connects the one before untimed: its count
//! fills the memo a running node holds there, so the measured block meets
//! the memo it would meet on a node. Every block after is connected in
//! corpus order, untimed but for the measured ones, and each measured
//! block's store is held to the trace's digest at its event.
//!
//! # What the row leaves out
//!
//! `BlockPath` makes the connector's three calls on one thread, so the
//! row leaves out the block's proof-of-work hash (its own row,
//! `shekyl-pow-randomx` `benches/verify_header_iai.rs`), the actor's
//! mailbox and the tip's publication.
//!
//! The store is written under the temporary directory: on the floor
//! device that must be the device's storage, not a memory file system,
//! or the commit's flush costs nothing (the script sets it and records
//! the mount).

use std::time::{Instant, SystemTime, UNIX_EPOCH};

use shekyl_chain_forge::max_bundle_event;
use shekyl_chain_ingest::bench_support::{BlockPath, Extends};
use shekyl_chain_ingest::forged_snapshot::{self, CHAIN_M};
use shekyl_chain_ingest::source::SequenceNo;

/// The two passes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Pass {
    Whole,
    Section,
}

impl Pass {
    const fn name(self) -> &'static str {
        match self {
            Self::Whole => "whole",
            Self::Section => "section",
        }
    }
}

/// The wall clock, in seconds since the epoch: what the fsync probe's
/// samples are stamped with, so the runner reads the probe's window
/// around each timed block.
fn wall() -> f64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("the clock is after the epoch")
        .as_secs_f64()
}

/// Blocks popped below the snapshot's tip before the walk: the first
/// measured block and the one whose connect fills the memo.
const POPPED: u64 = 2;

fn pass() -> Pass {
    // `cargo bench` passes `--bench`; the pass is the one other argument.
    let named: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with("--"))
        .collect();
    match named.as_slice() {
        [one] if one == Pass::Whole.name() => Pass::Whole,
        [one] if one == Pass::Section.name() => Pass::Section,
        _ => panic!("pb_d1 takes one pass: `whole` or `section`, got {named:?}"),
    }
}

fn main() {
    let pass = pass();
    let first = max_bundle_event(1);
    let at = forged_snapshot::event(CHAIN_M, &first);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime for the snapshot's replay");
    let started = Instant::now();
    let ensured = runtime.block_on(at.ensure());
    eprintln!("{}", ensured.readiness(&first, started.elapsed()));
    drop(runtime);

    let mut chain = BlockPath::resumed(|to| at.open(ensured.cached(), to), at.rules());
    for _ in 0..POPPED {
        chain.pop();
    }
    let below = at
        .record()
        .to_raw()
        .checked_sub(POPPED)
        .expect("the first measured block is above the chain's first records");
    let mut walk = Extends::after(&at.corpus(), SequenceNo::from_raw(below));

    let mut k = 1u32;
    let mut measured = at.find_main(&max_bundle_event(k));
    while let Some(event) = measured {
        let (record, candidate) = walk
            .next()
            .unwrap_or_else(|| panic!("the corpus ends before `{}`", max_bundle_event(k)));
        let claimed = chain.claims(&candidate);
        if record != event.record {
            let formed = chain.form(candidate, &claimed);
            chain.connect(formed, &claimed);
            continue;
        }
        assert_eq!(
            claimed.height,
            event.height,
            "`{}` connects at its height",
            max_bundle_event(k)
        );
        let transactions = candidate.transactions.len();
        let inputs: usize = candidate
            .transactions
            .iter()
            .map(|tx| tx.prefix.inputs.len())
            .sum();
        match pass {
            Pass::Whole => {
                let from = wall();
                let started = Instant::now();
                let formed = chain.form(candidate, &claimed);
                let form_s = started.elapsed().as_secs_f64();
                let started = Instant::now();
                chain.connect(formed, &claimed);
                let connect_s = started.elapsed().as_secs_f64();
                let to = wall();
                println!(
                    "{{\"pass\":\"whole\",\"event\":\"{}\",\"height\":{},\"transactions\":{transactions},\"inputs\":{inputs},\"form_s\":{form_s:.6},\"connect_s\":{connect_s:.6},\"block_s\":{:.6},\"from\":{from:.3},\"to\":{to:.3}}}",
                    max_bundle_event(k),
                    claimed.height.to_raw(),
                    form_s + connect_s,
                );
            }
            Pass::Section => {
                let formed = chain.form(candidate, &claimed);
                let from = wall();
                let share = chain.connect_judging_section(formed, &claimed);
                let to = wall();
                let filing_s = share.filing.as_secs_f64();
                let judging_s = share.judging.as_secs_f64();
                println!(
                    "{{\"pass\":\"section\",\"event\":\"{}\",\"height\":{},\"bundles\":{},\"draws\":{},\"filing_s\":{filing_s:.6},\"judging_s\":{judging_s:.6},\"section_s\":{:.6},\"from\":{from:.3},\"to\":{to:.3}}}",
                    max_bundle_event(k),
                    claimed.height.to_raw(),
                    share.bundles,
                    share.draws,
                    filing_s + judging_s,
                );
            }
        }
        assert_eq!(
            chain.tables_digest(),
            at.digest_at(&max_bundle_event(k)),
            "the store at `{}` is the trace's",
            max_bundle_event(k)
        );
        k += 1;
        measured = at.find_main(&max_bundle_event(k));
    }
    assert!(k > 1, "Chain M's manifest names no measured block");
}
