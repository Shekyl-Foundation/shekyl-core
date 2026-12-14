// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! S6 at the wallet open (conformance build only): the session self-cert
//! the open runs while it prepares a staker's stake engine, before any store
//! opens or any actor exists. A `#[path]` child of `assemble.rs`, so the
//! function under test stays private to it.

use super::*;

use shekyl_standoff::draw::GapRng;

/// A source that draws the same value every time.
struct Stuck(u64);

impl GapRng for Stuck {
    fn next_u64(&mut self) -> u64 {
        self.0
    }
}

/// A source that fails the check refuses the open with the unit
/// `OpenError::StakeRngSelfCertFailed`. The open runs the check before the
/// body store opens and before any actor exists, so the refusal is a plain
/// return: no actor's start fails, and nothing reaches kameo's start-failure
/// log, which reads every failed start as a panic.
#[test]
fn a_failed_random_source_check_refuses_the_open() {
    let refused = certify_session_rng(&mut Stuck(0x42));
    assert!(
        matches!(refused, Err(OpenError::StakeRngSelfCertFailed)),
        "a stuck source must refuse the open, got {refused:?}"
    );
}

/// This computer's OS random source gives bytes and passes the check, so
/// the open goes on: the function the open calls, probe and grade. One real
/// grade per run keeps its one-in-a-million false alarm negligible.
#[test]
fn the_os_random_source_passes_the_check() {
    let graded = certify_os_rng();
    assert!(
        graded.is_ok(),
        "the production OsRng adapter must pass the session self-cert, got {graded:?}"
    );
}
