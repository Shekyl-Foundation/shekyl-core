// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! An open's progress ([`OpenProgress`]): what the writable open of an
//! existing file reports, and that it stops when the open returns.

use std::sync::{Arc, Mutex, PoisonError};

use shekyl_chain_rules::GenesisPin;

use super::connect_fixtures::connect_chain;
use super::store_tests::{production_horizons, EPOCH};
use super::{ChainStore, OpenProgress, OpenStep};
use crate::apply_policy::ApplyPolicy;
use crate::redb_recovery::read_only_open_is_repair_aborted;
use crate::test_paths::tmp;

/// Every step `progress` was told, in order.
fn recorder() -> (OpenProgress, Arc<Mutex<Vec<OpenStep>>>) {
    let seen = Arc::new(Mutex::new(Vec::new()));
    let into = Arc::clone(&seen);
    let progress = OpenProgress::to(move |step| {
        into.lock()
            .unwrap_or_else(PoisonError::into_inner)
            .push(step);
    });
    (progress, seen)
}

fn taken(seen: &Mutex<Vec<OpenStep>>) -> Vec<OpenStep> {
    std::mem::take(&mut *seen.lock().unwrap_or_else(PoisonError::into_inner))
}

/// The path [`child_leaves_its_store_unclosed`] records its store at.
const UNCLOSED_CHILD: &str = "SHEKYL_CHAIN_STORE_UNCLOSED_CHILD";

/// A store of a few blocks at `path`, closed.
fn recorded(path: &std::path::Path) {
    let store = ChainStore::create(path, EPOCH).expect("unanchored create");
    connect_chain(&store, &vec![Vec::new(); 8]);
}

/// A store of a few blocks at `path`, left as a process that ends without
/// closing it leaves it: the engine records its allocator state only at
/// the close, so the next writable open must repair the file. The store is
/// recorded by this test binary run again as a child, which exits with
/// the store still open.
fn recorded_unclosed(path: &std::path::Path) {
    let status = std::process::Command::new(std::env::current_exe().expect("this test binary"))
        .args([
            "store::progress_tests::child_leaves_its_store_unclosed",
            "--exact",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(UNCLOSED_CHILD, path)
        .status()
        .expect("the child runs");
    assert!(status.success(), "the child recorded the store: {status:?}");
}

/// The child of [`recorded_unclosed`]. Without the parent's path it does
/// nothing: it is not a test of its own.
#[test]
#[ignore = "the child process of the unclosed-store tests; run by its parent"]
fn child_leaves_its_store_unclosed() {
    let Some(path) = std::env::var_os(UNCLOSED_CHILD) else {
        return;
    };
    let store = ChainStore::create(&path, EPOCH).expect("unanchored create");
    connect_chain(&store, &vec![Vec::new(); 8]);
    // Ends the process with the store open: no destructor runs.
    std::process::exit(0);
}

fn reopen(path: &std::path::Path, progress: &OpenProgress) -> ChainStore {
    ChainStore::with_genesis(
        path,
        ApplyPolicy::Full,
        production_horizons(),
        &GenesisPin::for_tests(None),
        progress,
    )
    .expect("the store reopens")
}

/// The open of a file the last process did not close repairs it, and reports
/// the repair's marks in the engine's order, starting at none done, and
/// the reads and writes it makes of the file between them; once the open
/// has returned it reports nothing, though the store goes on writing the
/// file (its close records the engine's allocator state). Red edits: drop
/// the repair callback, and the marks are missing; open through the
/// engine's own file backend, and no read is reported; keep the gate armed
/// past the open, and the close is reported.
#[test]
fn a_repairing_open_reports_its_work_until_it_returns() {
    let path = tmp("progress-repair");
    recorded_unclosed(path.as_ref());
    assert!(
        read_only_open_is_repair_aborted(&path),
        "the file needs repair"
    );
    let (progress, seen) = recorder();

    let store = reopen(path.as_ref(), &progress);
    let steps = taken(&seen);
    let marks: Vec<f64> = steps
        .iter()
        .filter_map(|step| match step {
            OpenStep::Repair { done } => Some(*done),
            OpenStep::Io | OpenStep::CreateUnconfirmed(_) => None,
        })
        .collect();
    assert!(marks.len() >= 2, "the repair's marks: {marks:?}");
    assert!(
        marks.first().is_some_and(|first| *first <= 0.0),
        "the repair starts at none done: {marks:?}"
    );
    assert!(
        marks.windows(2).all(|pair| pair[0] < pair[1]) && marks.iter().all(|done| *done < 1.0),
        "the marks rise below the whole: {marks:?}"
    );
    let first_mark = steps
        .iter()
        .position(|step| matches!(step, OpenStep::Repair { .. }))
        .expect("a mark");
    assert!(
        steps[first_mark..]
            .iter()
            .any(|step| matches!(step, OpenStep::Io)),
        "the repair's reads are reported"
    );

    drop(store);
    assert!(
        !read_only_open_is_repair_aborted(&path),
        "the close was clean"
    );
    let after = taken(&seen);
    assert!(after.is_empty(), "once the open returned: {after:?}");
}

/// The open of a file a clean stop closed is no repair: it reports its
/// reads and writes, and no mark. Red edit: report a mark on every open,
/// and every start's log says the chain file is being repaired.
#[test]
fn a_clean_open_reports_its_io_and_no_repair() {
    let path = tmp("progress-clean");
    recorded(path.as_ref());
    let (progress, seen) = recorder();
    let store = reopen(path.as_ref(), &progress);
    let steps = taken(&seen);
    assert!(!steps.is_empty(), "the open's reads are reported");
    assert!(
        steps.iter().all(|step| matches!(step, OpenStep::Io)),
        "no repair: {steps:?}"
    );
    drop(store);
    let after = taken(&seen);
    assert!(after.is_empty(), "once the open returned: {after:?}");
}

/// A file emptied between the look and the writable open is refused, as
/// the engine's own open refuses it: the progress open hands the engine a
/// backend, whose open would otherwise make a new database in it. Red
/// edit: drop the empty-file refusal, and the open seals a fresh store
/// where a recorded chain was.
#[test]
fn an_emptied_file_is_refused_not_initialized() {
    let path = tmp("progress-emptied");
    recorded(path.as_ref());
    let builder = redb::Builder::new();
    std::fs::File::create(&path).expect("truncate");
    let (reports, _armed) = OpenProgress::none().gate();
    let Err(refused) = super::open::open_through(&builder, path.as_ref(), reports) else {
        panic!("an empty file was opened");
    };
    assert!(
        refused.to_string().contains("Database file is empty"),
        "{refused}"
    );
    assert_eq!(
        std::fs::metadata(&path).expect("stat").len(),
        0,
        "nothing written"
    );
}
