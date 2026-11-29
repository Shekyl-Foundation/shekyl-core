// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What the workspace's code logs under, read from its source: the check
//! that holds the subsystem map, and each binary's `log-category` keys, to
//! the code (Rick, 2026-11-28).
//!
//! A crate logs under its own name when a `tracing` event names no target,
//! and under the string an event's `target:` names. [`targets`] reads both
//! from a crate's `src/`, for one build's features ([`Enabled`]). The
//! workspace converse reads each package as a normal build of that package
//! (its `default` feature). A binary's keys are read from the features that
//! binary's own closure turns on. The two are the same walk: a feature is on
//! only when that build enables it, and `cfg(test)` is off in both.
//!
//! The dependencies are read from the manifests (`cargo metadata --no-deps
//! --offline`, and the same for each path package outside the workspace a
//! member depends on, the vendored `shekyl-oxide` crates): normal path edges
//! on every platform, an optional one where the build's features turn it on.
//! Those path packages' source is scanned like the members', so a line
//! upstream code brings into a vendored crate has to belong to a subsystem
//! too. Registry and git packages are not read, so the audit needs no
//! registry, no lock file entry and no network.
//!
//! The source is read through the one lexer the `WSS-20` gate also reads
//! through ([`lex`]), so every spelling of a macro call that gate pins (a
//! path, an alias, `r#info!`, the `{}` and `[]` forms) is an event here too.
//! What the scan does not read, by construction: spans and `#[instrument]`,
//! which open no line (the workspace's binaries open none); a wrapper macro
//! defined in a crate, whose expansion logs under that crate's name while
//! its call sites name no event macro; and a target that is not a string
//! literal, which is refused rather than guessed.
//!
//! Test support: built for a test of this crate, and for a crate that turns
//! on the `audit` feature in its dev-dependencies.

use std::collections::{BTreeMap, BTreeSet};

mod cfg;
mod lex;
mod manifest;
mod scan;

pub use cfg::Enabled;
pub use scan::{targets, Logged};

use crate::subsystem::Subsystem;

/// Every package the audit reads that logs, by package name, with what a
/// normal build of that package logs under: its `default` feature, and what
/// that enables. A `TEST_ONLY` feature is not part of that build, so a line
/// it alone compiles does not keep a subsystem key alive. A vendored crate's
/// line counts too.
///
/// # Errors
/// `cargo metadata` failing, a feature the build names that the package does
/// not have, or a crate the scan cannot read.
pub fn workspace_logging() -> Result<BTreeMap<String, Logged>, String> {
    let workspace = manifest::Workspace::read(None)?;
    let mut out = BTreeMap::new();
    for (name, member) in &workspace.members {
        let enabled = member.default_features(name)?;
        let logged = targets(&member.dir, &member.crate_name, &enabled)?;
        if logged.events > 0 {
            out.insert(name.clone(), logged);
        }
    }
    Ok(out)
}

/// The subsystems a binary logs under: every target its own crate and the
/// path packages it depends on, members and vendored crates alike (normal
/// edges, every platform, the features that build turns on), mapped to its
/// subsystem.
///
/// # Errors
/// `cargo metadata` failing, the binary not a member, a feature the build
/// names that the package does not have, a crate the scan cannot read,
/// nothing logged at all, or a target no subsystem covers.
pub fn subsystems_logged_by(binary: &str) -> Result<BTreeSet<Subsystem>, String> {
    let workspace = manifest::Workspace::read(None)?;
    let mut out = BTreeSet::new();
    let mut events = 0;
    for (name, enabled) in workspace.closure(binary)? {
        let member = workspace
            .members
            .get(&name)
            .ok_or_else(|| format!("{name} is in the closure and not in the manifests"))?;
        let logged = targets(&member.dir, &member.crate_name, &enabled)?;
        events += logged.events;
        for target in logged.targets {
            let subsystem = Subsystem::of_target(&target).ok_or_else(|| {
                format!("{name} logs under `{target}`, which no subsystem covers")
            })?;
            out.insert(subsystem);
        }
    }
    if events == 0 {
        return Err(format!("no event was read in {binary} or its dependencies"));
    }
    Ok(out)
}

/// Panics unless `keys` is exactly the set of subsystems `binary` logs
/// under, naming what is missing and what is extra. A binary's
/// `log-category` test calls this with its table's list.
///
/// # Panics
/// On any difference, or when the audit itself fails.
pub fn assert_keys_are_what_it_logs(binary: &str, keys: &[Subsystem]) {
    let logged = subsystems_logged_by(binary).unwrap_or_else(|e| panic!("{e}"));
    let named: BTreeSet<Subsystem> = keys.iter().copied().collect();
    assert_eq!(
        named.len(),
        keys.len(),
        "{binary}'s list names a subsystem twice"
    );
    let missing: Vec<&str> = logged.difference(&named).map(|s| s.name()).collect();
    let extra: Vec<&str> = named.difference(&logged).map(|s| s.name()).collect();
    assert!(
        missing.is_empty() && extra.is_empty(),
        "{binary}'s log-category keys differ from what it logs under: it logs under {missing:?} \
         and does not list them; it lists {extra:?} and logs nothing under them"
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The audit reads this crate's own tree: its subject exists.
    #[test]
    fn the_audit_reads_the_workspace() {
        let logging = workspace_logging().expect("audit");
        assert!(logging.len() > 10, "{:?}", logging.keys());
        assert!(logging.contains_key("shekyl-relay"), "{:?}", logging.keys());
    }
}
