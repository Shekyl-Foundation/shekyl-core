// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `PB-D1` on Chain M (`DAEMON_REDB_STORE.md` §1.3a.3 and §1.3a.7, shape
//! 8; `CHAIN_FORGE.md` `CF-7`): each measured block's validate, connect and
//! commit, timed on the wall clock, beside its control's, and its
//! section's share of it.
//!
//! Not an instruction count: a wall-clock row, read on the floor device
//! (rule 176) by `scripts/bench/pb_d1_floor.py`, which runs each pass
//! twice with the fsync probe beside it, and reads the probe's samples
//! over each timed block's wall-clock window (`from`, `to`). The pass is the one argument:
//!
//! - `whole`: each measured block's `form`, then its `validate_with_memo`,
//!   `WriteBatch::connect` and commit (`BlockPath::form`,
//!   `BlockPath::connect`), then its control's, the same block without the
//!   section, offered beside it at its height. The measured block's sum is
//!   the row; the difference from the control's is the section's share,
//!   read directly.
//! - `section`: each measured block, with its section judged on its own
//!   before the connect (`BlockPath::connect_judging_section`): the
//!   section's share as its two calls take it (Rick, 2026-12-06).
//!
//! # The walk
//!
//! Each measured block `max-bundle-<k>` is connected onto its parent's
//! snapshot, `max-bundle-<k>-eve` (`forged_snapshot`, built by a
//! production replay from genesis and held to the pinned trace), and its
//! control onto a second copy of the same snapshot, so no block is popped
//! and both meet the store the chain had. Before either is timed, the
//! response window's epochs are filed into the driver's memo, untimed
//! (`BlockPath::remember_window`), as the connect of the parent left them
//! on a running node. The measured block's store is held to the trace's
//! digest at its event.
//!
//! # What the row leaves out
//!
//! `BlockPath` makes the connector's three calls on one thread, so the
//! row leaves out the block's proof-of-work hash (its own row,
//! `shekyl-pow-randomx` `benches/verify_header_iai.rs`), the actor's
//! mailbox and the tip's publication. The hash is worked out before the
//! timed calls by the production hasher (`production_longhash`) and handed
//! to `form` (`BlockPath::form_hashed`), so the store records the block's
//! real hash, as the replay that wrote the trace did, and its digest is the
//! trace's.
//!
//! The store is written under the temporary directory: on the floor
//! device that must be the device's storage, not a memory file system,
//! or the commit's flush costs nothing (the script sets it and records
//! the mount).

use std::collections::BTreeSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use shekyl_chain_forge::{
    is_max_bundle_event, max_bundle_eve_event, max_bundle_event, Action, MAIN_BRANCH,
};
use shekyl_chain_ingest::bench_support::{extend_at, offer_at, production_longhash, BlockPath};
use shekyl_chain_ingest::forged_snapshot::{self, CHAIN_M};
use shekyl_chain_ingest::source::SequenceNo;
use shekyl_chain_ingest::{Metrics, ProductionPow};
use shekyl_chain_rules::Candidate;
use shekyl_hasher::Hasher;
use shekyl_processor_budget::Budget;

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

/// One timed block: `form`, then `validate_with_memo`, `connect` and the
/// commit, each on the wall clock.
struct Timed {
    form_s: f64,
    connect_s: f64,
    from: f64,
    to: f64,
}

fn whole(chain: &mut BlockPath, candidate: Candidate, pow: &ProductionPow) -> Timed {
    let claimed = chain.claims(&candidate);
    chain.remember_window(&claimed);
    let hashed = production_longhash(pow, &candidate, &claimed);
    let from = wall();
    let started = Instant::now();
    let formed = chain.form_hashed(candidate, &claimed, &hashed);
    let form_s = started.elapsed().as_secs_f64();
    let started = Instant::now();
    chain.connect(formed, &claimed);
    let connect_s = started.elapsed().as_secs_f64();
    Timed {
        form_s,
        connect_s,
        from,
        to: wall(),
    }
}

/// Every count of `candidate`'s transactions and inputs.
fn shape(candidate: &Candidate) -> (usize, usize) {
    let inputs = candidate
        .transactions
        .iter()
        .map(|tx| tx.prefix.inputs.len())
        .sum();
    (candidate.transactions.len(), inputs)
}

/// The complete measured block set, checked before opening any snapshot.
fn measured_on_main() -> Vec<(String, String)> {
    let fetched =
        shekyl_chain_forge::hosted::open(CHAIN_M).unwrap_or_else(|fault| panic!("{fault}"));
    let manifest = fetched.manifest().unwrap_or_else(|fault| panic!("{fault}"));
    let plan = manifest
        .plan
        .load()
        .unwrap_or_else(|fault| panic!("{fault}"));
    let mut targets = plan.steps.iter().filter_map(|step| match &step.action {
        Action::MaxBundle { sections, .. } => Some(*sections),
        _ => None,
    });
    let sections = targets
        .next()
        .expect("Chain M's plan has a measured block set");
    assert!(
        sections > 0 && targets.next().is_none(),
        "Chain M measures one nonempty set of blocks"
    );

    let mut named = BTreeSet::new();
    for event in manifest
        .events
        .iter()
        .filter(|event| event.branch == MAIN_BRANCH && is_max_bundle_event(&event.name))
    {
        assert!(
            named.insert(event.name.as_str()),
            "Chain M repeats event {:?}",
            event.name
        );
    }
    let blocks = (1..=sections)
        .map(|number| {
            let name = max_bundle_event(number);
            let eve = max_bundle_eve_event(number);
            assert!(named.remove(name.as_str()), "Chain M is missing {name:?}");
            assert!(named.remove(eve.as_str()), "Chain M is missing {eve:?}");
            (name, eve)
        })
        .collect();
    assert!(
        named.is_empty(),
        "Chain M has unplanned measured events: {named:?}"
    );
    blocks
}

fn main() {
    let pass = pass();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime for the snapshots' replays");
    // The measured blocks' own hashes, worked out before each timed call
    // (module docs): one hasher, the production one.
    let (hasher, owner) = Hasher::start(Budget::new(NonZeroUsize::MIN)).expect("the hasher starts");
    let pow = ProductionPow::new(hasher, Arc::new(Metrics::new()));
    for (name, eve) in measured_on_main() {
        let at = forged_snapshot::event(CHAIN_M, &eve);
        let measured = at.main(&name);
        assert_eq!(
            measured.record.to_raw(),
            at.record().to_raw() + 1,
            "`{name}` is the block after `{eve}`"
        );
        let started = Instant::now();
        let ensured = runtime.block_on(at.ensure());
        eprintln!("{}", ensured.readiness(&eve, started.elapsed()));
        let corpus = at.corpus();
        let candidate = extend_at(&corpus, measured.record);
        let (transactions, inputs) = shape(&candidate);
        let mut chain = BlockPath::resumed(|to| at.open(ensured.cached(), to), at.rules());
        match pass {
            Pass::Whole => {
                let control = offer_at(&corpus, SequenceNo::from_raw(measured.record.to_raw() + 1));
                assert_eq!(
                    control.block.header.previous, candidate.block.header.previous,
                    "`{name}`'s control is offered beside it, onto `{eve}`"
                );
                let timed = whole(&mut chain, candidate, &pow);
                println!(
                    "{{\"pass\":\"whole\",\"block\":\"measured\",\"event\":\"{name}\",\"height\":{},\"transactions\":{transactions},\"inputs\":{inputs},\"form_s\":{:.6},\"connect_s\":{:.6},\"block_s\":{:.6},\"from\":{:.3},\"to\":{:.3}}}",
                    measured.height.to_raw(),
                    timed.form_s,
                    timed.connect_s,
                    timed.form_s + timed.connect_s,
                    timed.from,
                    timed.to,
                );
                assert_eq!(
                    chain.tables_digest(),
                    at.digest_at(&name),
                    "the store at `{name}` is the trace's"
                );
                drop(chain);
                let (transactions, inputs) = shape(&control);
                let mut beside = BlockPath::resumed(|to| at.open(ensured.cached(), to), at.rules());
                let timed = whole(&mut beside, control, &pow);
                println!(
                    "{{\"pass\":\"whole\",\"block\":\"control\",\"event\":\"{name}\",\"height\":{},\"transactions\":{transactions},\"inputs\":{inputs},\"form_s\":{:.6},\"connect_s\":{:.6},\"block_s\":{:.6},\"from\":{:.3},\"to\":{:.3}}}",
                    measured.height.to_raw(),
                    timed.form_s,
                    timed.connect_s,
                    timed.form_s + timed.connect_s,
                    timed.from,
                    timed.to,
                );
            }
            Pass::Section => {
                let claimed = chain.claims(&candidate);
                chain.remember_window(&claimed);
                let hashed = production_longhash(&pow, &candidate, &claimed);
                let formed = chain.form_hashed(candidate, &claimed, &hashed);
                let from = wall();
                let share = chain.connect_judging_section(formed, &claimed);
                let to = wall();
                let filing_s = share.filing.as_secs_f64();
                let judging_s = share.judging.as_secs_f64();
                println!(
                    "{{\"pass\":\"section\",\"event\":\"{name}\",\"height\":{},\"bundles\":{},\"draws\":{},\"filing_s\":{filing_s:.6},\"judging_s\":{judging_s:.6},\"section_s\":{:.6},\"from\":{from:.3},\"to\":{to:.3}}}",
                    measured.height.to_raw(),
                    share.bundles,
                    share.draws,
                    filing_s + judging_s,
                );
                assert_eq!(
                    chain.tables_digest(),
                    at.digest_at(&name),
                    "the store at `{name}` is the trace's"
                );
            }
        }
    }
    owner.stop();
}
