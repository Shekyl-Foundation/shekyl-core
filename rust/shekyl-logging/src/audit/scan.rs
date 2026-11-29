// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! What one crate's source logs under, for one build's features.
//!
//! An event whose `cfg` [`Reach`] is [`Reach::Never`] is not part of that
//! build, and neither is a module file that attribute declares. An inner
//! `#![cfg(...)]` that is off takes what encloses it: its whole file, with
//! the module files below it, at the top of one (`mod pool;` beside a
//! `pool.rs` that opens `#![cfg(feature = "bench")]`), or the block it opens.
//! A predicate that is only sometimes true is read: some platform's build
//! compiles it.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};

use super::cfg::{cfg_attribute, inner_cfg_attribute, string_span, Enabled, Reach};
use super::lex::{lex, macro_sites, tokens, Lexed, Token, TokenKind};

/// The `tracing` event macros. A span opens no line, so the spans are not
/// read.
const EVENTS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "event"];

/// What one file's code logs under, for the build being read: the explicit
/// targets, whether any event names none, how many events there are, the
/// module files an attribute that is off declares (`mod name;` or
/// `mod name { ... }`), and whether an inner attribute that is off takes the
/// whole file.
#[derive(Debug, Default, PartialEq, Eq)]
struct FileScan {
    explicit: BTreeSet<String>,
    implicit: bool,
    events: usize,
    modules_off: Vec<String>,
    file_off: bool,
}

/// What a crate logs under.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Logged {
    /// The targets: the crate's own name when an event names none, and each
    /// explicit target.
    pub targets: BTreeSet<String>,
    /// How many events were read.
    pub events: usize,
}

/// The index of the token that closes the delimiter opened at `open`.
fn closing(toks: &[Token], open: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, tok) in toks.iter().enumerate().skip(open) {
        match tok.kind {
            TokenKind::Punct(b'(' | b'[' | b'{') => depth += 1,
            TokenKind::Punct(b')' | b']' | b'}') => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

/// The index after a visibility (`pub`, `pub(crate)`, `pub(in ...)`), or
/// `i` when there is none.
fn skip_visibility(lexed: &Lexed, toks: &[Token], i: usize) -> usize {
    if !toks.get(i).is_some_and(|t| t.is_ident(lexed, "pub")) {
        return i;
    }
    if toks.get(i + 1).is_some_and(|t| t.is_punct(b'(')) {
        return closing(toks, i + 1).map_or(toks.len(), |k| k + 1);
    }
    i + 1
}

/// The module item at `i`, when the item is `mod name;` or `mod name { ... }`
/// with an optional visibility. Its file children live in `name.rs` and
/// `name/`, whether or not the body is inline.
fn module_declared(lexed: &Lexed, toks: &[Token], i: usize) -> Option<String> {
    let i = skip_visibility(lexed, toks, i);
    let (module, name, sep) = (toks.get(i)?, toks.get(i + 1)?, toks.get(i + 2)?);
    if module.is_ident(lexed, "mod")
        && name.kind == TokenKind::Ident
        && (sep.is_punct(b';') || sep.is_punct(b'{'))
    {
        Some(name.text(lexed).to_owned())
    } else {
        None
    }
}

/// The `{` that opens the block enclosing the token at `i`, or `None` at the
/// top level of the file.
fn enclosing_brace(toks: &[Token], i: usize) -> Option<usize> {
    let mut depth = 0usize;
    for k in (0..i).rev() {
        match toks[k].kind {
            TokenKind::Punct(b')' | b']' | b'}') => depth += 1,
            TokenKind::Punct(b'(' | b'[') => depth = depth.saturating_sub(1),
            TokenKind::Punct(b'{') => {
                if depth == 0 {
                    return Some(k);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

/// The name of the inline module whose body opens at the `{` at `brace`.
fn inline_module(lexed: &Lexed, toks: &[Token], brace: usize) -> Option<String> {
    let name = toks.get(brace.checked_sub(1)?)?;
    let module = toks.get(brace.checked_sub(2)?)?;
    (module.is_ident(lexed, "mod") && name.kind == TokenKind::Ident)
        .then(|| name.text(lexed).to_owned())
}

/// The index after the item starting at `i`: past its `;`, or past its
/// braced body. Further attributes on the same item are part of it.
fn item_end(toks: &[Token], mut i: usize) -> usize {
    while toks.get(i).is_some_and(|t| t.is_punct(b'#')) {
        match closing(toks, i + 1) {
            Some(k) => i = k + 1,
            None => return toks.len(),
        }
    }
    while let Some(tok) = toks.get(i) {
        match tok.kind {
            TokenKind::Punct(b';') => return i + 1,
            TokenKind::Punct(b'{') => return closing(toks, i).map_or(toks.len(), |k| k + 1),
            TokenKind::Punct(b'(' | b'[') => i = closing(toks, i).map_or(toks.len(), |k| k + 1),
            _ => i += 1,
        }
    }
    i
}

/// The string `const name: &str = "..."` of this file names, if it names
/// one. Two such constants of one name with different strings are refused:
/// which one an event reads depends on its module.
fn string_const(
    src: &str,
    lexed: &Lexed,
    toks: &[Token],
    name: &str,
) -> Result<Option<(usize, usize)>, String> {
    let mut found: Option<(usize, usize)> = None;
    for (i, tok) in toks.iter().enumerate() {
        if !(tok.is_ident(lexed, "const")
            && toks.get(i + 1).is_some_and(|t| t.is_ident(lexed, name))
            && toks.get(i + 2).is_some_and(|t| t.is_punct(b':'))
            && toks.get(i + 3).is_some_and(|t| t.is_punct(b'&')))
        {
            continue;
        }
        // `&str` or `&'static str`.
        let mut k = i + 4;
        if toks.get(k).is_some_and(|t| t.is_punct(b'\'')) {
            k += 2;
        }
        if !(toks.get(k).is_some_and(|t| t.is_ident(lexed, "str"))
            && toks.get(k + 1).is_some_and(|t| t.is_punct(b'='))
            && toks.get(k + 2).is_some_and(|t| t.is_punct(b'"')))
        {
            continue;
        }
        let Some(span) = toks.get(k + 2).and_then(|q| string_span(lexed, q.end)) else {
            continue;
        };
        match found {
            Some(earlier) if src[earlier.0..earlier.1] != src[span.0..span.1] => {
                return Err(format!("two string constants named `{name}` differ"));
            }
            _ => found = Some(span),
        }
    }
    Ok(found)
}

fn scan_file(src: &str, enabled: &Enabled) -> Result<FileScan, String> {
    let lexed = lex(src);
    let toks = tokens(&lexed);
    let mut scan = FileScan::default();
    // The byte ranges of items this build does not compile.
    let mut off: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if let Some((reach, after)) = cfg_attribute(src, &lexed, &toks, i, enabled)? {
            if reach == Reach::Never {
                if let Some(module) = module_declared(&lexed, &toks, after) {
                    scan.modules_off.push(module);
                }
                let end = item_end(&toks, after);
                let last = toks.get(end.saturating_sub(1)).map_or(src.len(), |t| t.end);
                off.push(toks[i].start..last);
                i = end;
            } else {
                i = after;
            }
        } else if let Some((reach, after)) = inner_cfg_attribute(src, &lexed, &toks, i, enabled)? {
            if reach == Reach::Never {
                let Some(brace) = enclosing_brace(&toks, i) else {
                    // At the top of the file: the build compiles none of it.
                    return Ok(FileScan {
                        file_off: true,
                        ..FileScan::default()
                    });
                };
                if let Some(module) = inline_module(&lexed, &toks, brace) {
                    scan.modules_off.push(module);
                }
                let end = closing(&toks, brace).map_or(toks.len(), |k| k + 1);
                let last = toks.get(end.saturating_sub(1)).map_or(src.len(), |t| t.end);
                off.push(toks[brace].start..last);
                i = end;
            } else {
                i = after;
            }
        } else {
            i += 1;
        }
    }
    for site in macro_sites(&lexed) {
        if !EVENTS.contains(&site.name.as_str()) || off.iter().any(|r| r.contains(&site.body.0)) {
            continue;
        }
        scan.events += 1;
        let (start, end) = site.body;
        let body: Vec<&Token> = toks
            .iter()
            .filter(|t| t.start >= start && t.end <= end)
            .collect();
        let names_target = body.first().is_some_and(|t| t.is_ident(&lexed, "target"))
            && body.get(1).is_some_and(|t| t.is_punct(b':'))
            && !body.get(2).is_some_and(|t| t.is_punct(b':'));
        if !names_target {
            scan.implicit = true;
            continue;
        }
        // The target: a string literal, or a `const` of this file that is
        // one (`target: TARGET`, the named-constant spelling).
        let literal = match body.get(2) {
            Some(t) if t.is_punct(b'"') => string_span(&lexed, t.end),
            Some(t)
                if t.kind == TokenKind::Ident && body.get(3).is_some_and(|c| c.is_punct(b',')) =>
            {
                string_const(src, &lexed, &toks, t.text(&lexed))?
            }
            _ => None,
        };
        match literal {
            Some((s, e)) => {
                scan.explicit.insert(src[s..e].to_owned());
            }
            None => {
                return Err(format!(
                    "line {}: an event's target is neither a string literal nor a string \
                     `const` of this file, so it cannot be checked against the subsystems",
                    site.line
                ))
            }
        }
    }
    Ok(scan)
}

/// The `.rs` files under `dir`, sorted.
fn rust_files(dir: &Path, out: &mut Vec<PathBuf>) -> Result<(), String> {
    let entries = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut paths: Vec<PathBuf> = entries
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{}: {e}", dir.display()))?;
    paths.sort();
    for path in paths {
        if path.is_dir() {
            rust_files(&path, out)?;
        } else if path.extension().is_some_and(|x| x == "rs") {
            out.push(path);
        }
    }
    Ok(())
}

/// The directory a file's child modules live in: its own directory for a
/// crate root or a `mod.rs`, `dir/name/` for `dir/name.rs`.
fn child_dir(file: &Path) -> PathBuf {
    let parent = file.parent().unwrap_or(Path::new("."));
    match file.file_stem().and_then(|s| s.to_str()) {
        Some("lib" | "main" | "mod") | None => parent.to_path_buf(),
        Some(stem) => parent.join(stem),
    }
}

/// What the crate in `package_dir`, named `crate_name`, logs under when built
/// with `enabled`: every event in its `src/` that build compiles.
///
/// # Errors
/// A file that cannot be read, or source the scan does not understand.
pub fn targets(package_dir: &Path, crate_name: &str, enabled: &Enabled) -> Result<Logged, String> {
    let mut files = Vec::new();
    rust_files(&package_dir.join("src"), &mut files)?;
    let mut scans = BTreeMap::new();
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let scan = scan_file(&text, enabled).map_err(|e| format!("{}: {e}", file.display()))?;
        scans.insert(file.clone(), scan);
    }
    // A module this build does not compile, and everything below it.
    let mut dirs_off = Vec::new();
    let mut files_off = BTreeSet::new();
    for (file, scan) in &scans {
        let dir = child_dir(file);
        if scan.file_off {
            files_off.insert(file.clone());
            dirs_off.push(dir.clone());
        }
        for module in &scan.modules_off {
            files_off.insert(dir.join(format!("{module}.rs")));
            dirs_off.push(dir.join(module));
        }
    }
    let mut logged = Logged::default();
    for (file, scan) in scans {
        if files_off.contains(&file) || dirs_off.iter().any(|d| file.starts_with(d)) {
            continue;
        }
        logged.events += scan.events;
        if scan.implicit {
            logged.targets.insert(crate_name.to_owned());
        }
        logged.targets.extend(scan.explicit);
    }
    Ok(logged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scan(text: &str) -> FileScan {
        scan_with(text, &[])
    }

    fn scan_with(text: &str, features: &[&str]) -> FileScan {
        scan_file(text, &Enabled::from_names(features.iter().copied())).expect("scans")
    }

    #[test]
    fn an_event_without_a_target_logs_under_the_crate_and_one_with_a_target_under_it() {
        let s = scan(
            r#"fn f() {
                tracing::info!("one");
                warn!(target: "txpool", %e, "two");
                tracing::event!(target: "tor", Level::INFO, "three");
            }"#,
        );
        assert!(s.implicit);
        assert_eq!(s.events, 3);
        assert_eq!(
            s.explicit,
            ["tor".to_owned(), "txpool".to_owned()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn comments_strings_and_lookalikes_are_not_events() {
        let s = scan(
            r##"// tracing::info!("in a comment");
            /* debug!(target: "x", "block /* nested */ comment") */
            fn f() {
                let s = "info!(\"in a string\")";
                let r = r#"warn!("in a raw string")"#;
                let c = '"';
                let l: &'static str = s;
                debug_assert!(true);
                macro_rules! info { () => {} }
            }"##,
        );
        assert_eq!(s.events, 0, "{s:?}");
        assert!(!s.implicit);
    }

    /// `cfg(test)` and `all(..., test)` are off whichever side `test` sits
    /// on. `any(test, feature)` is on only when the feature is, and a
    /// feature that is off takes its module file with it. Red edit: decide
    /// test-only by `test` being the first token.
    #[test]
    fn items_this_build_does_not_compile_are_left_out() {
        let s = scan_with(
            r#"
            #[cfg(test)]
            mod tests { fn t() { tracing::info!(target: "test_only", "x"); } }
            #[cfg(all(feature = "conformance", test))]
            fn u() { tracing::info!("y"); }
            #[cfg(test)]
            mod more;
            #[cfg(any(test, feature = "h"))]
            fn h() { tracing::info!(target: "kept", "z"); }
            #[cfg(feature = "forge")]
            pub mod scenario;
            #[cfg(windows)]
            fn w() { tracing::info!(target: "win", "w"); }
            #[cfg(not(unix))]
            fn n() { tracing::info!(target: "not_unix", "n"); }
            "#,
            &["h"],
        );
        assert_eq!(
            s.explicit,
            ["kept".to_owned(), "not_unix".to_owned(), "win".to_owned()]
                .into_iter()
                .collect()
        );
        assert!(!s.implicit);
        assert_eq!(
            s.modules_off,
            vec!["tests".to_owned(), "more".to_owned(), "scenario".to_owned()]
        );
        let without = scan(
            r#"
            #[cfg(any(test, feature = "h"))]
            fn h() { tracing::info!(target: "kept", "z"); }
            "#,
        );
        assert!(without.explicit.is_empty(), "{without:?}");
    }

    /// An inner `#![cfg]` that is off takes its file at the top of one,
    /// after other inner attributes, and the inline module whose block it
    /// opens; one that is on, or open (`windows`), leaves them read. Red
    /// edit: drop the inner reader from `scan_file`.
    #[test]
    fn an_inner_cfg_that_is_off_takes_what_encloses_it() {
        let gated = r#"//! A bench-only pool.
            #![allow(dead_code)]
            #![cfg(any(test, feature = "bench"))]
            mod child;
            fn f() { tracing::info!(target: "gated", "x"); }
            "#;
        let off = scan(gated);
        assert!(off.file_off, "{off:?}");
        assert_eq!(off.events, 0);
        assert!(off.explicit.is_empty());
        let on = scan_with(gated, &["bench"]);
        assert!(!on.file_off);
        assert_eq!(on.explicit, ["gated".to_owned()].into_iter().collect());
        let windows = scan("#![cfg(windows)] fn f() { tracing::info!(target: \"win\", \"w\"); }");
        assert!(!windows.file_off);
        assert_eq!(windows.explicit, ["win".to_owned()].into_iter().collect());
        let inline = scan(
            r#"mod m {
                #![cfg(test)]
                fn f() { tracing::info!(target: "test_only", "x"); }
            }
            fn g() { tracing::info!(target: "kept", "k"); }
            "#,
        );
        assert!(!inline.file_off);
        assert_eq!(inline.explicit, ["kept".to_owned()].into_iter().collect());
        assert_eq!(inline.modules_off, vec!["m".to_owned()]);
    }

    /// A module file that gates itself, `mod pool;` beside a `pool.rs` that
    /// opens `#![cfg(feature = "bench")]`, is left out with the files below
    /// it unless the build enables the feature, as `shekyl-pow-randomx`'s
    /// `vm_pool.rs` does.
    #[test]
    fn a_module_file_that_gates_itself_is_read_only_when_its_build_compiles_it() {
        let dir = tempfile::tempdir().expect("crate dir");
        let src = dir.path().join("src");
        std::fs::create_dir_all(src.join("pool")).expect("src/pool");
        let write = |path: &str, text: &str| std::fs::write(src.join(path), text).expect(path);
        write(
            "lib.rs",
            "mod pool;\nfn f() { tracing::info!(target: \"always\", \"a\"); }\n",
        );
        write(
            "pool.rs",
            "#![cfg(feature = \"bench\")]\nmod deeper;\nfn g() { tracing::info!(target: \"gated\", \"g\"); }\n",
        );
        write(
            "pool/deeper.rs",
            "fn h() { tracing::info!(target: \"below\", \"h\"); }\n",
        );
        let off = targets(dir.path(), "demo", &Enabled::none()).expect("scan");
        assert_eq!(off.targets, ["always".to_owned()].into_iter().collect());
        assert_eq!(off.events, 1);
        let on = targets(dir.path(), "demo", &Enabled::from_names(["bench"])).expect("scan");
        assert_eq!(
            on.targets,
            ["always".to_owned(), "below".to_owned(), "gated".to_owned()]
                .into_iter()
                .collect()
        );
    }

    #[test]
    fn a_target_named_by_a_string_const_of_the_file_is_read() {
        let s = scan(
            r#"mod m {
                const TARGET: &str = "shekyl_clearnet::message_size";
                fn f() { tracing::info!(target: TARGET, bytes = 1, "x"); }
            }"#,
        );
        assert_eq!(
            s.explicit,
            ["shekyl_clearnet::message_size".to_owned()]
                .into_iter()
                .collect()
        );
        assert!(!s.implicit);
        assert!(scan_file(
            "const T: &str = \"a\"; mod n { const T: &'static str = \"b\"; } fn f() { info!(target: T, \"x\"); }",
            &Enabled::none()
        )
        .is_err());
    }

    #[test]
    fn a_computed_target_is_refused() {
        assert!(scan_file("fn f() { info!(target: TARGET, \"x\"); }", &Enabled::none()).is_err());
    }
}
