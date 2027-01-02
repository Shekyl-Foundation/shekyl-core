// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! `shekyl-stakerd` as a process: its data directory's checks, a run, its lock
//! and its stop, and the arena's refusal. The bodies are shared with the
//! other half (`shekyl-staking-shell/tests/support/half_process.rs`).

#![cfg(unix)]

use shekyl_stakerd::HALF;

#[path = "../../shekyl-staking-shell/tests/support/half_process.rs"]
mod half_process;

/// The child the run tests start: the half's `main`, marked.
const CHILD_TEST: &str = "the_half_as_a_child";

/// Not a test of its own: without its parent's mark it does nothing.
#[test]
fn the_half_as_a_child() {
    half_process::child_body(&HALF);
}

#[test]
fn the_data_directory_is_checked_and_never_made() {
    half_process::the_data_directory_is_checked_and_never_made(&HALF);
}

#[test]
fn the_key_switches_check_the_default_directory() {
    half_process::the_key_switches_check_the_default_directory(&HALF);
}

#[test]
fn a_run_holds_its_directory_and_stops_cleanly() {
    half_process::a_run_holds_its_directory_and_stops_cleanly(&HALF, CHILD_TEST);
}

#[test]
fn an_arena_it_cannot_lock_refuses_the_start() {
    half_process::an_arena_it_cannot_lock_refuses_the_start(&HALF, CHILD_TEST);
}
