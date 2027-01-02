// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Stamp the build's git revision into the binary.
//!
//! `WALLET_SIDE_STORE.md` §6.3.4 requires a **re-grade on a material
//! prover-pin change**, and the run record carries a `prover_pin` so a later
//! reader can tell whether an old record still applies. Without this the
//! revision field is `None` and the pin is decorative — it names the crate
//! version, which moves far more slowly than the prover does.
//!
//! ## Watching the right files, which is not `.git/HEAD`
//!
//! Two things make the obvious `rerun-if-changed=../../.git/HEAD` wrong here,
//! and the second makes it inert rather than merely weak:
//!
//! 1. **`HEAD` does not change when you commit on the branch it names.** It
//!    holds `ref: refs/heads/<branch>` while that ref's *target* moves, so a
//!    commit would leave a stale stamp behind.
//! 2. **In a git worktree `.git` is a FILE, not a directory** — and this
//!    project mandates worktrees ([rule 08](../../.cursor/rules/08-worktree-hygiene.mdc)).
//!    A relative `.git/HEAD` path therefore names nothing at all in the setup
//!    every lane uses.
//!
//! So the paths are resolved through `git rev-parse --git-path`, which is
//! worktree-aware, and both `HEAD` and the branch ref are watched — plus
//! `packed-refs`, since a packed branch has no loose ref file to watch.
//!
//! Only a file that exists is watched. Cargo reruns a script whose watched
//! file is missing on every build, and rebuilds every crate above this one;
//! a clone fetched at depth 1, as `actions/checkout` makes one, has no
//! `packed-refs`. When a branch is packed later, its loose ref goes
//! missing, and that reruns the script. A packed branch's ref is watched
//! through the nearest directory above it that exists, since the next
//! commit writes the loose ref there. A repository that keeps its refs in
//! `reftable` has that directory watched instead.
//!
//! ## This stamp is the FALLBACK, not the pin
//!
//! Even watching the right files, a build script cannot close the window:
//! Cargo exposes no rerun trigger for *"a dependency's sources changed"*, so
//! editing `shekyl-fcmp` after a clean build relinks the bench while leaving
//! this stamp untouched — a clean revision behind a dirty prover. The record's
//! revision is therefore captured at **run time**
//! (`report::ProverPin::capture`), and this stamp serves only the case runtime
//! capture cannot: a binary built elsewhere and copied to the rig without the
//! repo. `revision_source` in the record says which one a reader is holding.

use std::path::Path;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-env-changed=SHEKYL_GIT_REVISION");

    if std::env::var("SHEKYL_GIT_REVISION").is_ok() {
        // An explicit override wins: a reproducible build sets it, and this
        // script must not silently disagree with it.
        return;
    }

    // `--git-path` resolves against the real gitdir, so this is correct in a
    // worktree, a submodule, and a plain clone alike.
    for path in ["HEAD", "packed-refs", "reftable"] {
        watch(path);
    }
    if let Some(branch_ref) = git(&["symbolic-ref", "--quiet", "HEAD"]) {
        // The ref whose TARGET moves on every commit to this branch.
        watch_ref(&branch_ref);
    }

    let Some(rev) = git(&["rev-parse", "--short=9", "HEAD"]) else {
        // Absence of signal is first evidence the subject is absent (rule 47):
        // say the revision is unknown rather than leaving the record implying
        // a clean unnamed build.
        println!("cargo:rustc-env=SHEKYL_GIT_REVISION=unknown");
        return;
    };
    let dirty = git(&["status", "--porcelain"]).is_some_and(|s| !s.is_empty());
    let suffix = if dirty { "-dirty" } else { "" };
    println!("cargo:rustc-env=SHEKYL_GIT_REVISION={rev}{suffix}");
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
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    if s.is_empty() {
        return None;
    }
    Some(s)
}
