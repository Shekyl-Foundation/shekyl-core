// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Stamp `shekyl-chain-replay` with the checkout it was built from.
//!
//! the xtask's `SHEKYL_VERSION_FULL` reaches `shekyl-cli` and
//! `shekyl-wallet-rpc` only. This binary is cargo-built, so a capture that
//! trusted the daemon's sha alone could write a trace from a stale replay
//! binary and stamp it with the daemon's commit. The sha printed by
//! `--version` is what the capture holds to `HEAD`.
//!
//! The stamp is rebuilt when the commit moves. On an attached branch `HEAD`
//! stays `ref: refs/heads/<name>` and the branch ref is the file that
//! changes; a packed branch has no loose ref, so `packed-refs` is watched
//! too. `git rev-parse --git-path` resolves a worktree, whose `.git` is a
//! file.
//!
//! Only a file that exists is watched. Cargo reruns a script whose watched
//! file is missing on every build, and rebuilds every crate above this one;
//! a clone fetched at depth 1, as `actions/checkout` makes one, has no
//! `packed-refs`. When a branch is packed later, its loose ref goes
//! missing, and that reruns the script. A packed branch's ref is watched
//! through the nearest directory above it that exists, since the next
//! commit writes the loose ref there. A repository that keeps its refs in
//! `reftable` has that directory watched instead.

use std::path::Path;
use std::process::Command;

fn main() {
    let sha = git(&["rev-parse", "--short=9", "HEAD"])
        .filter(|sha| sha.len() == 9 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
        .unwrap_or_else(|| "unknown".to_owned());
    println!("cargo:rustc-env=SHEKYL_REPLAY_GIT_SHA={sha}");

    // Naming any path opts out of "rebuild when any file in the package
    // changes." The script itself stays on the list so editing it still
    // rebuilds.
    println!("cargo:rerun-if-changed=build.rs");
    for path in ["HEAD", "packed-refs", "reftable"] {
        watch(path);
    }
    if let Some(branch) = git(&["symbolic-ref", "--quiet", "HEAD"]) {
        watch_ref(&branch);
    }
}

/// Watch a git file by its `--git-path`, if it exists.
fn watch(path: &str) {
    if let Some(resolved) = git(&["rev-parse", "--git-path", path]) {
        if Path::new(&resolved).exists() {
            println!("cargo:rerun-if-changed={resolved}");
        }
    }
}

/// Watch a branch ref, or the nearest directory above it that exists.
///
/// A packed branch has no loose ref, and the next commit writes one without
/// changing `HEAD` or `packed-refs`. Cargo reruns a script when anything
/// under a watched directory changes, so the directory the ref will be
/// written into sees that commit. The walk ends at `refs`: above it the
/// whole git directory would be watched.
fn watch_ref(name: &str) {
    let mut at = Some(Path::new(name));
    while let Some(name) = at.filter(|name| !name.as_os_str().is_empty()) {
        if let Some(resolved) = name
            .to_str()
            .and_then(|name| git(&["rev-parse", "--git-path", name]))
        {
            if Path::new(&resolved).exists() {
                println!("cargo:rerun-if-changed={resolved}");
                return;
            }
        }
        at = name.parent();
    }
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let text = text.trim();
    if text.is_empty() {
        None
    } else {
        Some(text.to_owned())
    }
}
