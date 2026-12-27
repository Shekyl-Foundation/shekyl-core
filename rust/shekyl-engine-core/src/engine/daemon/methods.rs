// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Every daemon method the engine calls through [`super::DaemonClient`].
//!
//! A wallet that talks to a node over a bounded connection (the GUI's own
//! node holds the view listener's grants) can only use the engine if the
//! node admits each of these. The list is the engine's side of that check:
//! the GUI's grant-reach test holds every row here, and its own calls,
//! against the connection it opens. A test below holds the list to the
//! engine's code, so a new daemon call with no row fails here, in the PR
//! that adds it.

use shekyl_rpc_client::wire;
use shekyl_rpc_types::method::Row;

/// The daemon methods the engine's production code calls, directly
/// (`call::<M>`, `call_or_refusal::<M>`, the version handshake) or through `shekyl-rpc-client`'s
/// helpers (`get_height`, `get_block_hash`, `publish_transaction`).
pub const DAEMON_METHODS: &[Row] = &[
    // The identity handshake, before any other request (`VC-4`).
    Row::of::<wire::Version>(),
    // Health, the synced chain facts, the stake engine's tip.
    Row::of::<wire::DaemonStatus>(),
    // The scan's tip (`get_height`) and its blocks.
    Row::of::<wire::ChainHeight>(),
    Row::of::<wire::BlockShow>(),
    // A block's hash (`get_block_hash`): reorg checks, proof anchors.
    Row::of::<wire::BlockHeaderShow>(),
    // Fees and submission.
    Row::of::<wire::Fee>(),
    Row::of::<wire::TxSubmit>(),
    // Proofs: a transaction's record and a key image's state.
    Row::of::<wire::TxList>(),
    Row::of::<wire::ChainSpent>(),
    // The emission source's settled claims.
    Row::of::<wire::ArchivalClaimShow>(),
    // A market stake's choice of shards, and the handoff of one the node has
    // discarded (`call_or_refusal::<M>`).
    Row::of::<wire::ShardCoverage>(),
    Row::of::<wire::ShardShow>(),
];

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::{Path, PathBuf};

    use super::DAEMON_METHODS;
    use shekyl_rpc_client::{wire, RpcMethod};

    /// A module declaration: the paths it may load, and whether it is
    /// compiled only under test.
    type Declaration = (Vec<PathBuf>, bool);

    /// A `mod` line's name, and whether it opens an inline module (`mod x {`)
    /// rather than declaring one loaded from a file (`mod x;`).
    fn module_line(line: &str) -> Option<(&str, bool)> {
        let rest = line
            .strip_prefix("pub(crate) mod ")
            .or_else(|| line.strip_prefix("pub(super) mod "))
            .or_else(|| line.strip_prefix("pub mod "))
            .or_else(|| line.strip_prefix("mod "))?;
        if let Some(name) = rest.strip_suffix(';') {
            return Some((name.trim(), false));
        }
        rest.strip_suffix('{').map(|name| (name.trim(), true))
    }

    /// The attribute and doc lines directly above line `i`, nearest first.
    fn attributes_above<'a>(lines: &[&'a str], i: usize) -> Vec<&'a str> {
        lines[..i]
            .iter()
            .rev()
            .take_while(|l| l.starts_with("#[") || l.starts_with("///"))
            .copied()
            .collect()
    }

    /// Whether a `#[cfg(...test...)]` attribute is among `attrs`.
    fn test_only(attrs: &[&str]) -> bool {
        attrs
            .iter()
            .any(|l| l.starts_with("#[cfg(") && l.contains("test"))
    }

    /// `text` without its inline test module: everything from the first
    /// attribute line above the first `mod <name> {` that a test-only cfg
    /// stands on. A test-only declaration loaded from a file (`mod x;`) is
    /// not cut here: the skip set drops its file, and the text after it is
    /// production code.
    fn without_inline_test_module(text: &str) -> &str {
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let starts: Vec<usize> = std::iter::once(0)
            .chain(text.match_indices('\n').map(|(at, _)| at + 1))
            .collect();
        for (i, line) in lines.iter().enumerate() {
            let Some((_, true)) = module_line(line) else {
                continue;
            };
            let attrs = attributes_above(&lines, i);
            if test_only(&attrs) {
                return &text[..starts[i - attrs.len()]];
            }
        }
        text
    }

    /// A file's module declarations: each target path (a `#[path]` resolves
    /// against the file's own directory), and whether a `#[cfg(...test...)]`
    /// attribute stands on it.
    fn declarations(file: &Path) -> Vec<Declaration> {
        let text = std::fs::read_to_string(file).expect("a source file");
        let parent = file.parent().expect("a parent");
        let stem = file.file_stem().and_then(|s| s.to_str()).expect("a stem");
        let base = if matches!(stem, "mod" | "lib" | "main") {
            parent.to_path_buf()
        } else {
            parent.join(stem)
        };
        let lines: Vec<&str> = text.lines().map(str::trim).collect();
        let mut out = Vec::new();
        for (i, line) in lines.iter().enumerate() {
            let Some((name, false)) = module_line(line) else {
                continue;
            };
            let attrs = attributes_above(&lines, i);
            let test_only = test_only(&attrs);
            let targets = match attrs
                .iter()
                .find_map(|l| l.strip_prefix("#[path = \"")?.strip_suffix("\"]"))
            {
                Some(path) => vec![parent.join(path)],
                None => vec![base.join(format!("{name}.rs")), base.join(name)],
            };
            out.push((targets, test_only));
        }
        out
    }

    /// The source of every module of `dir` that is compiled outside test: a
    /// module declared under a `#[cfg(...test...)]` attribute is skipped,
    /// with every module it declares in turn, and so is the text of each
    /// file's own inline test module ([`without_inline_test_module`]).
    fn production_sources(dir: &Path) -> Vec<(PathBuf, String)> {
        let mut files = Vec::new();
        let mut stack = vec![dir.to_path_buf()];
        while let Some(d) = stack.pop() {
            for entry in std::fs::read_dir(&d).expect("a source directory") {
                let path = entry.expect("an entry").path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
                    files.push(path);
                }
            }
        }
        let declared: Vec<(PathBuf, Vec<Declaration>)> =
            files.iter().map(|f| (f.clone(), declarations(f))).collect();
        let skipped = |skip: &BTreeSet<PathBuf>, file: &Path| {
            skip.iter()
                .any(|s| file == s || (s.extension().is_none() && file.starts_with(s)))
        };
        let mut skip: BTreeSet<PathBuf> = declared
            .iter()
            .flat_map(|(_, decls)| decls.iter().filter(|(_, t)| *t))
            .flat_map(|(targets, _)| targets.iter().cloned())
            .collect();
        // Everything a skipped module declares is test-only too.
        loop {
            let before = skip.len();
            for (file, decls) in &declared {
                if skipped(&skip, file) {
                    skip.extend(decls.iter().flat_map(|(t, _)| t.iter().cloned()));
                }
            }
            if skip.len() == before {
                break;
            }
        }
        files
            .into_iter()
            .filter(|file| !skipped(&skip, file))
            .map(|file| {
                let text = std::fs::read_to_string(&file).expect("a source file");
                let production = without_inline_test_module(&text).to_owned();
                (file, production)
            })
            .collect()
    }

    /// The type named after `marker` in `text`, by its last path segment.
    fn named_after(text: &str, marker: &str, end: char) -> Vec<String> {
        text.match_indices(marker)
            .filter_map(|(at, _)| {
                let rest = &text[at + marker.len()..];
                let name = rest[..rest.find(end)?].rsplit("::").next()?.trim();
                let ident =
                    !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
                (ident && name != "M").then(|| name.to_owned())
            })
            .collect()
    }

    /// `shekyl-rpc-client`'s helpers, each with the method it calls and
    /// whether it reads the reply under a bound, read from that crate's
    /// source: every `fn` whose body makes one typed call.
    fn client_helpers() -> Vec<(String, String, bool)> {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("../shekyl-rpc-client/src/lib.rs");
        let text = std::fs::read_to_string(&path).expect("shekyl-rpc-client's source");
        let code: String = text
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        let mut helpers = Vec::new();
        let starts: Vec<usize> = code.match_indices("fn ").map(|(at, _)| at).collect();
        for (i, &at) in starts.iter().enumerate() {
            let body = &code[at..starts.get(i + 1).copied().unwrap_or(code.len())];
            let Some(name) = body[3..]
                .split(|c: char| !c.is_ascii_alphanumeric() && c != '_')
                .next()
            else {
                continue;
            };
            for (markers, bounded) in [
                (&BOUNDED_MARKERS[..], true),
                (&UNBOUNDED_MARKERS[..], false),
            ] {
                if let Some(method) = markers
                    .iter()
                    .find_map(|marker| named_after(body, marker, '>').into_iter().next())
                {
                    helpers.push((name.to_owned(), method, bounded));
                }
            }
        }
        helpers
    }

    /// The typed calls that read the reply under a bound: one the caller
    /// sizes from its request ([`shekyl_rpc_client::Rpc::call_bounded`]), or
    /// the one the reply's shape states
    /// ([`shekyl_rpc_client::Rpc::call_fixed`]).
    const BOUNDED_MARKERS: [&str; 4] = [
        "call_bounded::<",
        "call_or_refusal_bounded::<",
        "call_fixed::<",
        "call_or_refusal_fixed::<",
    ];

    /// The typed calls that read the reply whole.
    const UNBOUNDED_MARKERS: [&str; 2] = ["call::<", "call_or_refusal::<"];

    /// The reads whose reply grows with what they ask for, which the engine
    /// asks only under a bound (`super::super::reply_bounds`, rule 44).
    const READ_UNDER_A_BOUND: [&str; 5] = [
        "TxList",
        "ChainSpent",
        "ShardShow",
        "ShardCoverage",
        "BlockShow",
    ];

    /// The one read the engine makes without a bound: `archival_claim_show`,
    /// whose reply carries every holder of every shard the persona's claim
    /// names until the DRS lane's reshape states it over a persona-sized
    /// view (Rick, 2026-12-26; `docs/FOLLOWUPS.md`).
    const READ_WITHOUT_A_BOUND: [&str; 1] = ["ArchivalClaimShow"];

    /// Each method the engine's production code calls under `markers`, or
    /// through a client helper whose own call is one of them.
    fn called_with(markers: &[&str]) -> BTreeSet<String> {
        let bounded = markers == BOUNDED_MARKERS;
        let helpers = client_helpers();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        for (_, text) in production_sources(&src) {
            for marker in markers {
                found.extend(named_after(&text, marker, '>'));
            }
            for (helper, method, helper_bounded) in &helpers {
                if *helper_bounded == bounded && text.contains(&format!(".{helper}(")) {
                    found.insert(method.clone());
                }
            }
        }
        found
    }

    /// The engine reads nothing without a bound but the one named read
    /// (Rick, 2026-12-26): every typed call it makes, directly or through a
    /// client helper, is bounded, and a body it builds by hand goes out
    /// through `post_bounded`. The one plain `.post(` in its production
    /// code is the transport's forwarding impl, which the named read's
    /// `call` comes through. Red edits: `call::<wire::Fee>` in
    /// `DaemonClient::get_fee_estimates`; `inner.post(body)` in
    /// `fetch_version`; a helper in `shekyl-rpc-client` turned back to `call`.
    #[test]
    fn the_engine_reads_nothing_without_a_bound() {
        let whole = called_with(&UNBOUNDED_MARKERS);
        let expected: BTreeSet<String> = READ_WITHOUT_A_BOUND
            .iter()
            .map(|m| (*m).to_owned())
            .collect();
        assert_eq!(
            whole, expected,
            "the engine reads only {READ_WITHOUT_A_BOUND:?} without a bound; read the rest with call_fixed or call_bounded"
        );
        let bounded = called_with(&BOUNDED_MARKERS);
        assert!(
            bounded.len() >= READ_UNDER_A_BOUND.len(),
            "the scan found only {bounded:?} read under a bound"
        );
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let forwarder = src.join("engine/daemon/mod.rs");
        let mut posts = Vec::new();
        for (file, text) in production_sources(&src) {
            for (at, _) in text.match_indices(".post(") {
                let line = text[..at].lines().count();
                posts.push((
                    file.clone(),
                    line,
                    text[..at]
                        .rfind("fn ")
                        .map(|f| text[f..at].split('(').next().unwrap_or("").to_owned()),
                ));
            }
        }
        assert_eq!(
            posts.len(),
            1,
            "the engine posts a body whole outside the transport's forwarder: {posts:?}"
        );
        let (file, _, within) = &posts[0];
        assert!(
            *file == forwarder && within.as_deref() == Some("fn post"),
            "the one plain post is not the transport's forwarder: {posts:?}"
        );
    }

    /// A read whose reply grows is asked only under its bound: never by a
    /// typed call that reads the reply whole, and at least once bounded,
    /// so the scan has found the reads it guards. Red edit: a
    /// `call::<wire::TxList>` in a production module, or `TxListBatch::list`
    /// asking with `call` (`reply_bounds.rs`).
    #[test]
    fn the_reads_that_grow_are_read_under_a_bound() {
        let whole = called_with(&UNBOUNDED_MARKERS);
        let bounded = called_with(&BOUNDED_MARKERS);
        for method in READ_UNDER_A_BOUND {
            assert!(
                !whole.contains(method),
                "{method} is read whole somewhere in the engine; ask it with call_bounded"
            );
            assert!(
                bounded.contains(method),
                "{method} is never asked under a bound: the scan found no bounded call"
            );
        }
    }

    /// The methods the engine's production code calls, from its source.
    fn called_by_the_engine() -> BTreeSet<String> {
        let helpers = client_helpers();
        let src = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut found = BTreeSet::new();
        for (_, text) in production_sources(&src) {
            for marker in BOUNDED_MARKERS.iter().chain(&UNBOUNDED_MARKERS) {
                found.extend(named_after(&text, marker, '>'));
            }
            // `<wire::M as RpcMethod>::NAME`: a request built by hand, as the
            // version handshake is.
            for (at, _) in text.match_indices(" as RpcMethod>") {
                let head = &text[..at];
                let Some(open) = head.rfind('<') else {
                    continue;
                };
                let name = head[open + 1..].rsplit("::").next().unwrap_or("").trim();
                if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
                    found.insert(name.to_owned());
                }
            }
            for (helper, method, _) in &helpers {
                if text.contains(&format!(".{helper}(")) {
                    found.insert(method.clone());
                }
            }
        }
        found
    }

    /// The type name of each listed row, by its wire name.
    fn listed() -> BTreeSet<String> {
        let by_name: Vec<(&str, &str)> = vec![
            (<wire::Version as RpcMethod>::NAME, "Version"),
            (<wire::DaemonStatus as RpcMethod>::NAME, "DaemonStatus"),
            (<wire::ChainHeight as RpcMethod>::NAME, "ChainHeight"),
            (<wire::BlockShow as RpcMethod>::NAME, "BlockShow"),
            (
                <wire::BlockHeaderShow as RpcMethod>::NAME,
                "BlockHeaderShow",
            ),
            (<wire::Fee as RpcMethod>::NAME, "Fee"),
            (<wire::TxSubmit as RpcMethod>::NAME, "TxSubmit"),
            (<wire::TxList as RpcMethod>::NAME, "TxList"),
            (<wire::ChainSpent as RpcMethod>::NAME, "ChainSpent"),
            (
                <wire::ArchivalClaimShow as RpcMethod>::NAME,
                "ArchivalClaimShow",
            ),
            (<wire::ShardCoverage as RpcMethod>::NAME, "ShardCoverage"),
            (<wire::ShardShow as RpcMethod>::NAME, "ShardShow"),
        ];
        DAEMON_METHODS
            .iter()
            .map(|row| {
                by_name
                    .iter()
                    .find(|(name, _)| *name == row.name)
                    .unwrap_or_else(|| panic!("{} has no type name in this test", row.name))
                    .1
                    .to_owned()
            })
            .collect()
    }

    /// The list is the engine's daemon calls: a new call with no row fails,
    /// and so does a row whose last call is gone. Red edit: a
    /// `call::<wire::PeerConnections>` in a production module (`scan_floor.rs`),
    /// with no row; and one in `engine/mod.rs` just after its
    /// `#[cfg(test)] mod daemon_observability;` line. Dropping the row for
    /// `ShardShow` is red only while the scan reads `call_or_refusal`.
    #[test]
    fn the_list_is_the_engine_s_daemon_calls() {
        assert_eq!(
            called_by_the_engine(),
            listed(),
            "DAEMON_METHODS must name exactly the daemon methods the engine calls"
        );
    }

    /// The cut is the inline test module, never a test-only declaration: the
    /// text after `#[cfg(test)] mod x;` is production code and is read.
    #[test]
    fn a_test_only_declaration_does_not_end_the_scanned_text() {
        let text = "fn a() {}\n#[cfg(test)]\nmod observability;\nfn b() {}\n\n#[cfg(test)]\n#[path = \"t.rs\"]\nmod tests {\n    fn c() {}\n}\n";
        let kept = without_inline_test_module(text);
        assert!(kept.contains("fn b()"), "{kept}");
        assert!(
            !kept.contains("fn c()") && !kept.contains("#[path"),
            "{kept}"
        );
        assert_eq!(without_inline_test_module("fn a() {}\n"), "fn a() {}\n");
    }

    /// The scan reads the helpers it maps calls through, so a renamed helper
    /// is a failure, not a call that silently drops out.
    #[test]
    fn the_client_helpers_the_engine_uses_are_read() {
        let helpers = client_helpers();
        for name in ["get_height", "get_block_hash", "publish_transaction"] {
            assert!(
                helpers
                    .iter()
                    .any(|(helper, _, bounded)| helper == name && *bounded),
                "shekyl-rpc-client has no helper `{name}` making a bounded typed call: {helpers:?}"
            );
        }
    }
}
