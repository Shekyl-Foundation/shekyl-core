// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What one wait says about a wake.
//!
//! The process clock leaves a sleep out, so a wait is not late by one.
//! [`slept`] is the wait's lateness. [`lead`] is the wake that lateness
//! and the machine's sleep total become, once. The total itself is not an
//! input: the driver stores it with
//! [`Core::hear_asleep`](shekyl_tor_control_client::supervisor::Core::hear_asleep)
//! before the pass answers, so a status ask and the fold read one total
//! and nothing is folded twice.

use std::time::Duration;

use shekyl_timing_engine::Asleep;
use shekyl_tor_control_client::control::{resume_lateness, Resume, RESUMED_AFTER};
use shekyl_tor_control_client::supervisor::Input;

/// The wake a wait that returned is, if it is one. The machine's sleep
/// total moved from `before` to `total`. The total is stored by the caller
/// ([`Core::hear_asleep`](shekyl_tor_control_client::supervisor::Core::hear_asleep)),
/// however little it moved, so the ages the core
/// keeps for others count it. This is the wake, once ([`Input::Resumed`]),
/// when the wait returned late (`late`, by [`slept`]) or the machine slept
/// more than `RESUMED_AFTER` in it. The process clock leaves a sleep out,
/// so a wait is not late by one: on Linux and macOS, and across S3 on
/// Windows, the sleep total is the only thing that shows it. The wake is
/// said with the longer of the two. A short move of the total is no wake.
#[must_use]
pub fn lead(late: Option<Duration>, before: Asleep, total: Asleep) -> Vec<Input> {
    let slept_for = Duration::from_nanos(total.since(before));
    let woke = (slept_for > RESUMED_AFTER).then_some(slept_for);
    late.max(woke)
        .map(|late_by| vec![Input::Resumed { late_by }])
        .unwrap_or_default()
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
