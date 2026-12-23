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
//! over each timed block's wall-clock window (`from`, `to`). A run takes one
//! step, named by its argument. The two timed passes:
//!
//! - `whole`: each measured block's `form`, then its `validate_with_memo`,
//!   `WriteBatch::connect` and commit (`BlockPath::form`,
//!   `BlockPath::connect_phased`), and its control's, the same block without the
//!   section, offered beside it at its height. The measured block's sum is
//!   the row; the difference of the two medians is the section's share.
//!   Each row splits the write by phase (`ConnectPhases`: the write's
//!   opening, `validate_with_memo`, `WriteBatch::connect`, the commit).
//!   `connect_s` is that sum. The driver's record of the block's identity
//!   follows the commit and is outside it. `proofs_s` is the time `form`
//!   spends on the block's proofs, judged again after the timed region
//!   (`BlockPath::proofs_s`): `form` itself carries no timer, and a listed
//!   transaction whose proof was not judged refuses the row
//!   (Rick, 2026-12-11).
//! - `section`: each measured block, with its section judged on its own
//!   before the connect (`BlockPath::connect_judging_section`): the
//!   section's share as its two calls take it (Rick, 2026-12-06).
//!
//! Each pass makes `ROUNDS` rounds per measured block, every block on a
//! fresh copy of its snapshot. `ROUNDS` is even. In `whole` the measured
//! block and its control alternate which goes first, so each block is
//! timed equally often in each position. A constant cost of going first
//! then sits in both medians, and the section's share, the difference of
//! those medians, does not carry it. Each row carries its round and
//! position. The runner reads the positions per block: a bucket that
//! pooled the two blocks would report the section as an order effect
//! (Rick, 2026-12-11).
//!
//! Each row also carries the process's resident set over its timed region
//! alone (`rss_start_kB`, `rss_peak_kB`): the kernel's high-water mark is
//! reset as the region begins, so the untimed work around it, the
//! snapshot's copy and the store's digest after the connect, is not
//! reported as the connect's memory (Rick, 2026-12-11).
//!
//! The passes never build a snapshot: each opens a sealed one from the
//! cache, held to its seal (the key and the file's SHA-256), and refuses
//! to run without it. The snapshots are built on a build host or the forge
//! runner, never on a floor device, and copied to it with their seals
//! (Rick, 2026-12-11). The untimed steps:
//!
//! - `eves`: the measured set's snapshot events, one a line, checked as
//!   the passes check them.
//! - `snapshot <eve>...`: on a build host, each named snapshot made ready
//!   in the cache, built by its production replay (held to the pinned
//!   trace) when the cache lacks it, and one JSON row each. The script runs
//!   it once per snapshot, each in its own process, and records each
//!   build's time and peak memory: one process building several holds
//!   each build's freed pages (shekyl-dev
//!   `claude/chain-forge-logs-20261210/pb-d1-memory/`).
//! - `seals`: every measured snapshot held to its seal, one JSON row each:
//!   what a floor device checks before the timed passes.
//! - `verify <eve>...`: each named snapshot copied and held to its seal and
//!   to the trace's tables digest: the one-time check that a snapshot built
//!   on one architecture opens on another with the trace's state.
//! - `corpus <file>`: replay an extend-only block-path regtest fixture, then
//!   measure its last block at production durability. The delta of Linux
//!   process `write_bytes` covers only the phased connect. The denominator
//!   is the serialized block and listed transactions (no bundle sidecar in
//!   these fixtures). Replay and fixture decoding precede both readings.
//!
//! # The walk
//!
//! Each measured block `max-bundle-<k>` is connected onto its parent's
//! snapshot, `max-bundle-<k>-eve` (`forged_snapshot`, built by a
//! production replay from genesis and held to the pinned trace), and its
//! control onto another copy of the same snapshot, so no block is popped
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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use shekyl_archival_retention::bundle::BundleBody;
use shekyl_chain_forge::{
    is_max_bundle_event, max_bundle_eve_event, max_bundle_event, Action, MAIN_BRANCH,
};
use shekyl_chain_ingest::bench_support::{
    extend_at, offer_at, production_longhash, BlockPath, ConnectPhases,
};
use shekyl_chain_ingest::forged_snapshot::{self, CHAIN_M};
use shekyl_chain_ingest::source::SequenceNo;
use shekyl_chain_ingest::{Metrics, ProductionPow};
use shekyl_chain_rules::Candidate;
use shekyl_hasher::Hasher;
use shekyl_processor_budget::Budget;
use shekyl_wire::transaction::Transaction;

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

/// The rounds each pass makes per measured block, each on a fresh copy
/// of its snapshot. Even, so the alternation below times each block once
/// in each position for every pair of rounds. An odd count would put a
/// constant cost of going first into one block's median and leave it out
/// of the other's (Rick, 2026-12-11).
const ROUNDS: u32 = 2;

const _: () = assert!(
    ROUNDS.is_multiple_of(2),
    "an odd round count assigns a position penalty to one block"
);
const _: () = assert!(ROUNDS >= 2, "one round cannot time both orders");

/// The two blocks the `whole` pass times at each height.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Block {
    /// The measured block, its bundle section included.
    Measured,
    /// Its control: the same block without the section.
    Control,
}

impl Block {
    const fn name(self) -> &'static str {
        match self {
            Self::Measured => "measured",
            Self::Control => "control",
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

/// What one run of the bench does.
enum Step {
    Corpus(std::path::PathBuf),
    /// A timed pass over every measured block.
    Pass(Pass),
    /// The measured set's snapshot events, printed.
    Eves,
    /// The named snapshots made ready, untimed: a build host's step.
    Snapshot(Vec<String>),
    /// The measured snapshots held to their seals.
    Seals,
    /// The named snapshots held to their seals and the trace's digest.
    Verify(Vec<String>),
}

const EVES: &str = "eves";
const SNAPSHOT: &str = "snapshot";
const SEALS: &str = "seals";
const VERIFY: &str = "verify";

fn step() -> Step {
    // `cargo bench` passes `--bench`; the step is every other argument.
    let named: Vec<String> = std::env::args()
        .skip(1)
        .filter(|arg| !arg.starts_with("--"))
        .collect();
    match named.as_slice() {
        [first, path] if first == "corpus" => Step::Corpus(path.into()),
        [one] if one == Pass::Whole.name() => Step::Pass(Pass::Whole),
        [one] if one == Pass::Section.name() => Step::Pass(Pass::Section),
        [one] if one == EVES => Step::Eves,
        [one] if one == SEALS => Step::Seals,
        [first, eves @ ..] if first == SNAPSHOT && !eves.is_empty() => {
            Step::Snapshot(eves.to_vec())
        }
        [first, eves @ ..] if first == VERIFY && !eves.is_empty() => Step::Verify(eves.to_vec()),
        _ => panic!(
            "pb_d1 takes `corpus <file>`, `whole`, `section`, `{EVES}`, `{SEALS}`, or `{SNAPSHOT}` or \
             `{VERIFY}` and one or more snapshot events, got {named:?}"
        ),
    }
}

/// One timed block: `form`, then `validate_with_memo`, `connect` and the
/// commit, each on the wall clock.
struct Timed {
    write_bytes: u64,
    form_s: f64,
    connect_s: f64,
    phases: ConnectPhases,
    proofs_s: f64,
    from: f64,
    to: f64,
    resident: Resident,
}

/// The process's resident set over one timed region, in kB: what it held
/// when the region began, and its peak inside the region. The peak is the
/// kernel's high-water mark, reset to the resident set at the region's
/// start (`/proc/self/clear_refs`, `5`), so the untimed work around the
/// region (the copy, the store's digest after the connect) is not in it
/// (Rick, 2026-12-11). Pages the allocator kept from that work are in the
/// starting figure, which is recorded beside the peak.
///
/// The reset also lowers what the parent's `wait4` reads as the process's
/// peak, so the mark is folded into [`PROCESS_PEAK_KB`] before each reset
/// and the pass ends with that row: the whole process's peak, the untimed
/// work included.
#[derive(Clone, Copy)]
struct Resident {
    start_kb: u64,
    peak_kb: u64,
}

/// The whole process's resident high-water mark, in kB, across every
/// [`Resident::begin`]'s reset.
static PROCESS_PEAK_KB: AtomicU64 = AtomicU64::new(0);

/// The whole process's peak so far, the current mark included.
fn process_peak_kb() -> u64 {
    PROCESS_PEAK_KB
        .fetch_max(status_kb("VmHWM"), Ordering::Relaxed)
        .max(status_kb("VmHWM"))
}

impl Resident {
    /// The region begins: the high-water mark reset to the resident set.
    ///
    /// # Panics
    ///
    /// If the kernel does not take the reset (Linux before 4.0, or no
    /// `/proc`): a peak that was not reset would carry the untimed work.
    fn begin() -> u64 {
        process_peak_kb();
        std::fs::write("/proc/self/clear_refs", "5")
            .expect("the kernel resets the resident high-water mark (Linux 4.0+)");
        status_kb("VmRSS")
    }

    /// The region ends: its peak.
    fn end(start_kb: u64) -> Self {
        Self {
            start_kb,
            peak_kb: status_kb("VmHWM"),
        }
    }
}

/// `field` of `/proc/self/status`, in kB.
fn status_kb(field: &str) -> u64 {
    let status = std::fs::read_to_string("/proc/self/status").expect("/proc/self/status reads");
    status
        .lines()
        .find_map(|line| line.strip_prefix(field)?.strip_prefix(':'))
        .and_then(|rest| rest.trim().strip_suffix("kB"))
        .and_then(|kb| kb.trim().parse().ok())
        .unwrap_or_else(|| panic!("/proc/self/status has no `{field}` in kB"))
}

fn write_bytes() -> u64 {
    std::fs::read_to_string("/proc/self/io")
        .expect("Linux process I/O accounting is available")
        .lines()
        .find_map(|line| line.strip_prefix("write_bytes:"))
        .expect("the kernel reports write_bytes")
        .trim()
        .parse()
        .expect("write_bytes is an integer")
}

fn whole(chain: &mut BlockPath, candidate: Candidate, pow: Option<&ProductionPow>) -> Timed {
    let claimed = chain.claims(&candidate);
    chain.remember_window(&claimed);
    let hashed = pow.map(|p| production_longhash(p, &candidate, &claimed));
    let kept = candidate.clone();
    let start_kb = Resident::begin();
    let from = wall();
    let started = Instant::now();
    let formed = match hashed {
        Some(hash) => chain.form_hashed(candidate, &claimed, &hash),
        None => chain.form(candidate, &claimed),
    };
    let form_s = started.elapsed().as_secs_f64();
    let before = write_bytes();
    let phases = chain.connect_phased(formed, &claimed);
    let written = write_bytes()
        .checked_sub(before)
        .expect("write_bytes is cumulative");
    // The write, not the call: the driver's record of the block follows
    // the commit and is outside the phases.
    let connect_s = phases.begin_s + phases.validate_s + phases.connect_s + phases.commit_s;
    let to = wall();
    let resident = Resident::end(start_kb);
    // The proofs' share of `form`, judged again outside the timed region:
    // `form` carries no timer (Rick, 2026-12-11, the phase split).
    let proofs_s = chain.proofs_s(&kept, &claimed);
    Timed {
        write_bytes: written,
        form_s,
        connect_s,
        phases,
        proofs_s,
        from,
        to,
        resident,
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

/// Each of `names` made ready in the snapshot cache, in order, with one
/// row each: what the runner records beside the build's peak memory.
fn snapshots(names: &[String]) {
    measured_snapshots(names);
    let runtime = runtime();
    for name in names {
        let at = forged_snapshot::event(CHAIN_M, name);
        let started = Instant::now();
        let ensured = runtime.block_on(at.ensure());
        let elapsed = started.elapsed();
        eprintln!("{}", ensured.readiness(name, elapsed));
        println!(
            "{{\"snapshot\":\"{name}\",\"built\":{},\"seconds\":{:.3},\"lock_wait_s\":{:.3}}}",
            ensured.built(),
            elapsed.as_secs_f64(),
            ensured.waited().as_secs_f64(),
        );
    }
}

/// `names`, each checked to be one of Chain M's measured snapshots.
fn measured_snapshots(names: &[String]) {
    let eves: BTreeSet<String> = measured_on_main().into_iter().map(|(_, eve)| eve).collect();
    for name in names {
        assert!(
            eves.contains(name),
            "`{name}` is not one of Chain M's measured snapshots: {eves:?}"
        );
    }
}

/// `eve`'s sealed snapshot in the cache. A pass never builds one (module
/// docs).
///
/// # Panics
///
/// If the cache holds no sealed `eve`.
fn sealed(at: &forged_snapshot::ForgedEvent, eve: &str) -> forged_snapshot::CachedSnapshot {
    at.sealed().unwrap_or_else(|| {
        panic!(
            "the cache holds no sealed `{eve}`: build it on a build host (`{SNAPSHOT} {eve}`) \
             and copy it here with its seal"
        )
    })
}

/// Every measured snapshot held to its seal, one row each.
fn seals() {
    for (_, eve) in measured_on_main() {
        let at = forged_snapshot::event(CHAIN_M, &eve);
        let cached = sealed(&at, &eve);
        let started = Instant::now();
        at.check_seal(&cached);
        println!(
            "{{\"snapshot\":\"{eve}\",\"sealed\":true,\"key\":\"{}\",\"seconds\":{:.3}}}",
            at.cache_name(),
            started.elapsed().as_secs_f64(),
        );
    }
}

/// Each of `names` copied and held to its seal and the trace's tables
/// digest, one row each.
fn verify(names: &[String]) {
    measured_snapshots(names);
    for name in names {
        let at = forged_snapshot::event(CHAIN_M, name);
        let cached = sealed(&at, name);
        let to = tempfile::tempdir().expect("a directory for the copy");
        let started = Instant::now();
        at.open(&cached, &to.path().join("verify.redb"));
        println!(
            "{{\"snapshot\":\"{name}\",\"digest\":\"{}\",\"matches\":true,\"seconds\":{:.3}}}",
            at.digest()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect::<String>(),
            started.elapsed().as_secs_f64(),
        );
    }
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("a runtime for the snapshots' replays")
}

/// Check the process that will actually replay and measure the block. The
/// floor runner sets up its scope and temporary store before launching us.
fn require_floor_environment() {
    let membership = std::fs::read_to_string("/proc/self/cgroup").expect("read the bench cgroup");
    let group = membership
        .lines()
        .find_map(|line| line.strip_prefix("0::/"))
        .expect("the floor bench requires a cgroup v2 scope");
    let limit = std::path::Path::new("/sys/fs/cgroup")
        .join(group)
        .join("memory.max");
    let limit = std::fs::read_to_string(limit).expect("read the bench scope's memory.max");
    assert_eq!(
        limit.trim().parse::<u64>().ok(),
        Some(4 * 1024_u64.pow(3)),
        "run the timed bench in a scope with MemoryMax=4G (found {})",
        limit.trim()
    );

    let mount = std::process::Command::new("findmnt")
        .args(["-no", "FSTYPE", "-T"])
        .arg(tempfile::env::temp_dir())
        .output()
        .expect("identify the file system holding the temporary store");
    assert!(mount.status.success(), "findmnt could not identify TMPDIR");
    let fstype = std::str::from_utf8(&mount.stdout)
        .expect("file system type")
        .trim();
    assert!(
        !matches!(fstype, "" | "ramfs" | "tmpfs"),
        "set TMPDIR to a directory on the measured storage"
    );
}

fn main() {
    let step = step();
    if matches!(step, Step::Pass(_) | Step::Corpus(_)) {
        require_floor_environment();
    }
    let pass = match step {
        Step::Corpus(path) => {
            let corpus = std::fs::read(path).expect("an extend-only block-path corpus");
            let (mut chain, subject) = BlockPath::replayed(&corpus);
            drop(corpus);
            assert!(subject.bundle_references.is_none() && subject.bundle_bodies.is_empty());
            let (transactions, inputs) = shape(&subject);
            assert!(transactions > 0, "the subject carries listed transactions");
            let payload = subject.block.serialize().len()
                + subject
                    .transactions
                    .iter()
                    .map(Transaction::serialized_len)
                    .sum::<usize>();
            let weight = subject.block.miner_transaction.weight()
                + subject
                    .transactions
                    .iter()
                    .map(Transaction::weight)
                    .sum::<usize>();
            let timed = whole(&mut chain, subject, None);
            println!(
                "{{\"pass\":\"corpus\",\"transactions\":{transactions},\"inputs\":{inputs},\"weight\":{weight},\"payload_bytes\":{payload},\"write_bytes\":{},\"form_s\":{},\"validate_s\":{},\"batch_connect_s\":{},\"commit_s\":{},\"connect_s\":{},\"rss_peak_kB\":{}}}",
                timed.write_bytes, timed.form_s, timed.phases.validate_s, timed.phases.connect_s,
                timed.phases.commit_s, timed.connect_s, timed.resident.peak_kb,
            );
            return;
        }
        Step::Pass(pass) => pass,
        Step::Eves => {
            for (_, eve) in measured_on_main() {
                println!("{eve}");
            }
            return;
        }
        Step::Snapshot(names) => {
            snapshots(&names);
            return;
        }
        Step::Seals => {
            seals();
            return;
        }
        Step::Verify(names) => {
            verify(&names);
            return;
        }
    };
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
        let cached = sealed(&at, &eve);
        let corpus = at.corpus();
        let candidate = extend_at(&corpus, measured.record);
        let control = offer_at(&corpus, SequenceNo::from_raw(measured.record.to_raw() + 1));
        assert_eq!(
            control.block.header.previous, candidate.block.header.previous,
            "`{name}`'s control is offered beside it, onto `{eve}`"
        );
        let open = || BlockPath::resumed(|to| at.open_sealed(&cached, to), at.rules());
        for round in 1..=ROUNDS {
            match pass {
                Pass::Whole => {
                    // One round of each order across an even count, so each
                    // block occupies each position equally often. The
                    // runner reads those positions per block.
                    let order = if round % 2 == 1 {
                        [Block::Measured, Block::Control]
                    } else {
                        [Block::Control, Block::Measured]
                    };
                    for (position, block) in (1..).zip(order) {
                        let mut chain = open();
                        let one = match block {
                            Block::Measured => candidate.clone(),
                            Block::Control => control.clone(),
                        };
                        let (transactions, inputs) = shape(&one);
                        let timed = whole(&mut chain, one, Some(&pow));
                        println!(
                            "{{\"pass\":\"whole\",\"block\":\"{}\",\"event\":\"{name}\",\"round\":{round},\"position\":{position},\"height\":{},\"transactions\":{transactions},\"inputs\":{inputs},\"form_s\":{:.6},\"proofs_s\":{:.6},\"connect_s\":{:.6},\"begin_s\":{:.6},\"validate_s\":{:.6},\"batch_connect_s\":{:.6},\"commit_s\":{:.6},\"block_s\":{:.6},\"write_bytes\":{},\"from\":{:.3},\"to\":{:.3},\"rss_start_kB\":{},\"rss_peak_kB\":{}}}",
                            block.name(),
                            measured.height.to_raw(),
                            timed.form_s,
                            timed.proofs_s,
                            timed.connect_s,
                            timed.phases.begin_s,
                            timed.phases.validate_s,
                            timed.phases.connect_s,
                            timed.phases.commit_s,
                            timed.form_s + timed.connect_s,
                            timed.write_bytes,
                            timed.from,
                            timed.to,
                            timed.resident.start_kb,
                            timed.resident.peak_kb,
                        );
                        if block == Block::Measured {
                            assert_eq!(
                                chain.tables_digest(),
                                at.digest_at(&name),
                                "the store at `{name}` is the trace's"
                            );
                        }
                    }
                }
                Pass::Section => {
                    let mut chain = open();
                    let candidate = candidate.clone();
                    let receipts: usize = candidate
                        .bundle_bodies
                        .iter()
                        .map(BundleBody::record_count)
                        .sum();
                    let body_bytes: usize = candidate
                        .bundle_bodies
                        .iter()
                        .map(|body| body.as_bytes().len())
                        .sum();
                    let claimed = chain.claims(&candidate);
                    chain.remember_window(&claimed);
                    let hashed = production_longhash(&pow, &candidate, &claimed);
                    let formed = chain.form_hashed(candidate, &claimed, &hashed);
                    let start_kb = Resident::begin();
                    let from = wall();
                    let share = chain.connect_judging_section(formed, &claimed);
                    let to = wall();
                    let resident = Resident::end(start_kb);
                    let filing_s = share.filing.as_secs_f64();
                    let judging_s = share.judging.as_secs_f64();
                    println!(
                        "{{\"pass\":\"section\",\"event\":\"{name}\",\"round\":{round},\"height\":{},\"bundles\":{},\"draws\":{},\"receipts\":{receipts},\"body_bytes\":{body_bytes},\"filing_s\":{filing_s:.6},\"judging_s\":{judging_s:.6},\"section_s\":{:.6},\"from\":{from:.3},\"to\":{to:.3},\"rss_start_kB\":{},\"rss_peak_kB\":{}}}",
                        measured.height.to_raw(),
                        share.bundles,
                        share.draws,
                        filing_s + judging_s,
                        resident.start_kb,
                        resident.peak_kb,
                    );
                    assert_eq!(
                        chain.tables_digest(),
                        at.digest_at(&name),
                        "the store at `{name}` is the trace's"
                    );
                }
            }
        }
    }
    owner.stop();
    println!("{{\"process_peak_rss_kB\":{}}}", process_peak_kb());
}
