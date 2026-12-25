// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Shared helpers for the crate's in-tree live tests (`#[cfg(test)]` only).
//!
//! DELIBERATELY DUPLICATED in `shekyl-tor-control-client` and here. It is a
//! `pub(crate)` test fixture, so
//! a crate boundary is uncrossable for it: sharing it would mean promoting a
//! twelve-line env-var reader to public API on one crate so the others' tests
//! can call it, which is a worse trade than the duplicate. The boundary is the
//! justification, not convenience.

use std::path::PathBuf;

/// The test `tor` binary path — **any** tor works (these are lifecycle tests,
/// not the SP-T0c pin gate; the pinned-binary contract is
/// `SHEKYL_TEST_PINNED_TOR_BINARY` in the client crate's `binary.rs`).
/// **Hard-fail** (not skip) when a live test runs, so a missing binary is a
/// loud misconfiguration rather than a silent no-op. `var_os`: a non-UTF-8
/// path is still a valid path.
pub(crate) fn tor_binary() -> PathBuf {
    std::env::var_os("SHEKYL_TEST_TOR_BINARY")
        .map(PathBuf::from)
        .expect("SHEKYL_TEST_TOR_BINARY must point at a tor binary on the integration lane")
}

/// The test tor as a launch takes it. On a target whose disposition is the
/// system's tor (TB-14) this is the system check's own result, so the
/// lifecycle tests run a system launch there: no loader path, and the
/// running tor's version read back against the check's. Elsewhere it is the
/// forge, since any tor serves a lifecycle test. A tor that fails the system
/// check fails the test loudly, naming why.
pub(crate) fn launch_binary() -> shekyl_tor_control_client::binary::TorBinary {
    let path = tor_binary();
    match shekyl_tor_control_client::binary::CURRENT_DISPOSITION {
        shekyl_tor_control_client::binary::TorDisposition::System(_) => {
            shekyl_tor_control_client::binary::discover_and_verify_at(&path)
                .expect("SHEKYL_TEST_TOR_BINARY passes the system tor's check (TB-14)")
        }
        _ => shekyl_tor_control_client::binary::VerifiedTorBinary::unchecked_for_test(path).into(),
    }
}
