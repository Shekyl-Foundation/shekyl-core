// Copyright (c) 2027, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Nothing outside `stake_lifecycle` computes a lifecycle judgment (Rick,
//! 2027-01-01: the tick carries observations, not conclusions).
//!
//! The judgments are a plan's due, wait and age, a zero reading's depth,
//! and when a release may be tried again. This gate walks the crate's
//! sources outside this module and its defining files, and refuses a call
//! to any of their functions that the allowlist does not name. Each
//! allowlist entry must still exist, so the list only shrinks: the legacy
//! entries go with the deletions (item 4), and the list then holds only the
//! reference selection the rounds make and the regtest walks.
//!
//! A second gate holds retirement's one decider (Rick, 2027-01-01): a
//! persona's keys are wiped in one place, the stake engine's carry of the
//! ledger's answer to the owner's `Retire`.

use std::path::{Path, PathBuf};

/// The functions that make a lifecycle judgment.
const JUDGMENTS: &[&str] = &[
    "plan_due",
    "is_due",
    "past_max_wait",
    "canonical_reference",
    "slash_depth",
    "judge_zero",
    "release_wait_over",
    "release_cooldown_elapsed",
    "last_passes_recorded",
    "last_passes_recorded_from",
];

/// Where those functions are defined, with their own unit tests. Paths are
/// relative to `src/`.
const DEFINED_IN: &[&str] = &["engine/bond_plan.rs"];

/// The calls allowed outside the owner: `(file, function, why)`.
const ALLOWED: &[(&str, &str, &str)] = &[
    // Legacy, deleted at item 4 (SLO-3).
    ("engine/pscan/plan_tick.rs", "plan_due", "legacy sweep"),
    ("engine/pscan/plan_tick.rs", "is_due", "legacy sweep"),
    ("engine/pscan/plan_tick.rs", "past_max_wait", "legacy sweep"),
    (
        "engine/pscan/plan_tick.rs",
        "canonical_reference",
        "legacy sweep",
    ),
    ("engine/pscan/dispatch_select.rs", "is_due", "legacy select"),
    (
        "engine/pscan/dispatch_select.rs",
        "canonical_reference",
        "legacy select",
    ),
    (
        "engine/cadence/release.rs",
        "judge_zero",
        "legacy release leg",
    ),
    // The reference a round is anchored to (`D4`): the block a proof is made
    // at, not a judgment of the lifecycle.
    (
        "engine/owner_world/reference.rs",
        "canonical_reference",
        "a round's reference",
    ),
    (
        "engine/bond_due.rs",
        "canonical_reference",
        "a post's reference",
    ),
    (
        "engine/gf7_sealing_run.rs",
        "canonical_reference",
        "the gf7 run's reference",
    ),
    // The release round's own readiness check on the record it read (Rick,
    // 2027-01-01: the round runs `ensure_exit_ready`).
    (
        "engine/stake_engine/release.rs",
        "release_cooldown_elapsed",
        "the round's check",
    ),
    (
        "engine/stake_engine/release.rs",
        "last_passes_recorded",
        "the round's check",
    ),
    // The regtest walks compute the heights they drive the chain to.
    (
        "engine/regtest_e2e.rs",
        "canonical_reference",
        "a walk's expected height",
    ),
    (
        "engine/regtest_e2e.rs",
        "plan_due",
        "a walk's expected height",
    ),
    (
        "engine/regtest_e2e.rs",
        "last_passes_recorded_from",
        "a walk's expected height",
    ),
    (
        "engine/regtest_e2e_exit_drain.rs",
        "last_passes_recorded_from",
        "a walk's expected height",
    ),
];

fn src() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src")
}

fn sources(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in std::fs::read_dir(dir).expect("read the source tree") {
        let path = entry.expect("a directory entry").path();
        if path.is_dir() {
            sources(&path, out);
        } else if path.extension().is_some_and(|e| e == "rs") {
            out.push(path);
        }
    }
}

/// The judgment functions `text` calls, comments and definitions aside.
fn calls(text: &str) -> Vec<&'static str> {
    calls_of(text, JUDGMENTS)
}

/// Which of `names` `text` calls, comments and definitions aside.
fn calls_of(text: &str, names: &[&'static str]) -> Vec<&'static str> {
    let mut found = Vec::new();
    for line in text.lines() {
        let code = line.split("//").next().unwrap_or("");
        for name in names {
            let call = format!("{name}(");
            let mut rest = code;
            while let Some(at) = rest.find(&call) {
                let before = rest[..at].chars().next_back();
                let is_ident = before.is_some_and(|c| c.is_alphanumeric() || c == '_');
                let is_fn = rest[..at].trim_end().ends_with("fn");
                if !is_ident && !is_fn && !found.contains(name) {
                    found.push(*name);
                }
                rest = &rest[at + call.len()..];
            }
        }
    }
    found
}

/// Tests are not the wallet's judgments; the owner's module is the owner.
fn gated(relative: &str) -> bool {
    let name = relative.rsplit('/').next().unwrap_or(relative);
    !relative.starts_with("engine/stake_lifecycle/")
        && !DEFINED_IN.contains(&relative)
        && !name.ends_with("tests.rs")
}

/// Red edit: call `is_due` from a file outside the owner (say
/// `staking_outcomes.rs`), and the gate names it.
#[test]
fn nothing_outside_the_owner_computes_a_lifecycle_judgment() {
    let root = src();
    let mut files = Vec::new();
    sources(&root, &mut files);
    assert!(
        files.len() > 100,
        "the gate walks the crate ({})",
        files.len()
    );
    let mut found = Vec::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        if !gated(&relative) {
            continue;
        }
        let text = std::fs::read_to_string(&path).expect("read a source");
        for name in calls(&text) {
            found.push((relative.clone(), name));
        }
    }
    let refused: Vec<_> = found
        .iter()
        .filter(|(file, name)| !ALLOWED.iter().any(|(f, n, _)| f == file && n == name))
        .collect();
    assert!(
        refused.is_empty(),
        "a lifecycle judgment outside stake_lifecycle: {refused:?}"
    );
    let stale: Vec<_> = ALLOWED
        .iter()
        .filter(|(f, n, _)| !found.iter().any(|(file, name)| file == f && name == n))
        .collect();
    assert!(
        stale.is_empty(),
        "allowlist entries that no longer exist: {stale:?}"
    );
}

/// The two functions that wipe a bonded persona's keys mid-session.
const WIPES: &[&str] = &["wipe_retired", "wipe_bonded"];

/// Retirement has one decider, the owner, so nothing else can cause a key
/// wipe: `wipe_retired` is called in one place, the carry of the ledger's
/// answer to the owner's `Retire` (`D1`), and `wipe_bonded` only by it. No
/// message, scan path or facade reaches either. Tests are walked too: a
/// test that wiped by another way would show a path the wallet does not
/// have.
///
/// Red edit: call `wipe_retired` from another handler (say `EndServing`'s
/// in `stake_engine/persona.rs`), and the gate names it.
#[test]
fn only_the_carry_of_the_ledgers_retire_answer_wipes_a_personas_keys() {
    let root = src();
    let mut files = Vec::new();
    sources(&root, &mut files);
    let mut found = Vec::new();
    let mut carry = String::new();
    for path in files {
        let relative = path
            .strip_prefix(&root)
            .expect("under src")
            .to_string_lossy()
            .replace('\\', "/");
        let text = std::fs::read_to_string(&path).expect("read a source");
        // This file names both functions in its own list.
        if relative == "engine/stake_lifecycle/judgment_gate_tests.rs" {
            continue;
        }
        for name in calls_of(&text, WIPES) {
            found.push((relative.clone(), name));
        }
        if relative == "engine/stake_engine/owner_carry.rs" {
            carry = text;
        }
    }
    found.sort();
    assert_eq!(
        found,
        [
            ("engine/stake_engine/actor.rs".to_owned(), "wipe_bonded"),
            (
                "engine/stake_engine/owner_carry.rs".to_owned(),
                "wipe_retired"
            ),
        ],
        "the key wipe has one caller"
    );
    let arm = carry
        .split("LedgerAsk::Retire =>")
        .nth(1)
        .expect("the carry answers the ledger's retirement");
    let arm_end = arm.find("LedgerAsk::").unwrap_or(arm.len());
    assert!(
        arm[..arm_end].contains("self.wipe_retired(slot)"),
        "the wipe is in the carry of the ledger's retire answer"
    );
    assert_eq!(
        carry.matches("wipe_retired(").count(),
        1,
        "and nowhere else in the carry"
    );
}
