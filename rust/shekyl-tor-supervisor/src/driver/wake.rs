// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What one wait says about a sleep, and when the core hears it.
//!
//! The process clock leaves a sleep out, so a wait is not late by one.
//! [`slept`] is the wait's lateness. [`lead`] is the inputs that lateness
//! and the machine's sleep total become, the total first. [`hear_sleep`]
//! puts that total in the core before the pass answers, so a status ask
//! reads the same total the rest of the pass folds. `Slept` has no
//! actions; applying it here does not replace the step, and folding it
//! again with the pass changes nothing.

use std::time::Duration;

use shekyl_timing_engine::Asleep;
use shekyl_tor_control_client::control::{resume_lateness, Resume, RESUMED_AFTER};
use shekyl_tor_control_client::supervisor::{Core, Input};

/// The sleep totals in `lead` are stored before this pass answers. The
/// same inputs stay in `lead` and fold with the pass.
pub(super) fn hear_sleep(core: &mut Core, lead: &[Input], at: u64) {
    for input in lead {
        if let Input::Slept { total } = input {
            drop(core.on(Input::Slept { total: *total }, at));
        }
    }
}

/// What a wait that returned says about a sleep, in the order the core
/// folds it. The machine's sleep total moved from `before` to `total`: the
/// core hears the total ([`Input::Slept`]), however little it moved, so the
/// ages it keeps for others count it. Then the wake, once
/// ([`Input::Resumed`]), when the wait returned late (`late`, by
/// [`slept`]) or the machine slept more than `RESUMED_AFTER` in it. The
/// process clock leaves a sleep out, so a wait is not late by one: on
/// Linux and macOS, and across S3 on Windows, the sleep total is the only
/// thing that shows it. The wake is said with the longer of the two.
#[must_use]
pub fn lead(late: Option<Duration>, before: Asleep, total: Asleep) -> Vec<Input> {
    let mut lead = Vec::new();
    let slept_for = Duration::from_nanos(total.since(before));
    if total > before {
        lead.push(Input::Slept { total });
    }
    let woke = (slept_for > RESUMED_AFTER).then_some(slept_for);
    if let Some(late_by) = late.max(woke) {
        lead.push(Input::Resumed { late_by });
    }
    lead
}

/// How late a wait armed with `armed` at `entered` returned at `woke`, when
/// that is a sleep ([`resume_lateness`]). A deadline already past when the
/// wait began has no time left: a return more than `RESUMED_AFTER` later
/// is still a sleep. With no deadline armed nothing can be late. A host
/// that watches for a wake on its own loop reads it by this rule.
#[must_use]
pub fn slept(armed: Option<u64>, entered: u64, woke: u64) -> Option<Duration> {
    let due = armed?;
    let until_due = Duration::from_nanos(due.saturating_sub(entered));
    let waited = Duration::from_nanos(woke.saturating_sub(entered));
    match resume_lateness(until_due, waited) {
        Resume::Slept { late_by } => Some(late_by),
        Resume::Awake => None,
    }
}
