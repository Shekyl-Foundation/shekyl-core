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
//! from a crate's `src/`, leaving out code compiled for its tests alone.
//! [`subsystems_logged_by`] takes a binary's own crate and every workspace
//! crate it depends on, and maps each target to its [`Subsystem`]. The
//! dependencies are read from the workspace's own manifests (`cargo metadata
//! --no-deps --offline`, and the same for each path package outside the
//! workspace a member depends on, the vendored `shekyl-oxide` crates):
//! normal path edges on every platform, an optional one where the default
//! features turn it on. Those path packages' source is scanned like the
//! members', so a line upstream code brings into a vendored crate has to
//! belong to a subsystem too. Registry and git packages are not read, so
//! the audit needs no registry, no lock file entry and no network.
//!
//! The source is read through the one lexer the `WSS-20` gate also reads
//! through (`lex`), so every spelling of a macro call that gate pins (a
//! path, an alias, `r#info!`, the `{}` and `[]` forms) is an event here too.
//! What the scan does not read, by construction: spans and
//! `#[instrument]`, which open no line (the workspace's binaries open
//! none); a wrapper macro defined in a crate, whose expansion logs under
//! that crate's name while its call sites name no event macro; and a
//! target that is not a string literal, which is refused rather than
//! guessed.
//!
//! Test support: built for a test of this crate, and for a crate that turns
//! on the `audit` feature in its dev-dependencies.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::subsystem::Subsystem;

mod lex;

use lex::{lex, macro_sites, tokens, Lexed, Token, TokenKind};

/// The `tracing` event macros. A span opens no line, so the spans are not
/// read.
const EVENTS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "event"];

/// Whether the tokens at `i` open a `#[cfg(..)]` whose predicate holds only
/// under test: `cfg(test)` or `cfg(all(test, ..))`. `cfg(any(test, ..))` is
/// also compiled outside tests and is read. Returns the index of the token
/// after the attribute's `]`.
fn test_only_attribute(lexed: &Lexed, toks: &[Token], i: usize) -> Option<usize> {
    let ident = |k: usize, w: &str| toks.get(k).is_some_and(|t| t.is_ident(lexed, w));
    let punct = |k: usize, p: u8| toks.get(k).is_some_and(|t| t.is_punct(p));
    if !(punct(i, b'#') && punct(i + 1, b'[') && ident(i + 2, "cfg") && punct(i + 3, b'(')) {
        return None;
    }
    let test_only = ident(i + 4, "test") && punct(i + 5, b')')
        || ident(i + 4, "all") && punct(i + 5, b'(') && ident(i + 6, "test");
    if !test_only {
        return None;
    }
    closing(toks, i + 1).map(|k| k + 1)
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

/// The index after the item starting at `i`: past its `;`, or past its
/// braced body. A `mod name;` names a module file the tests own.
fn item_end(lexed: &Lexed, toks: &[Token], mut i: usize, modules: &mut Vec<String>) -> usize {
    // Further attributes on the same item.
    while toks.get(i).is_some_and(|t| t.is_punct(b'#')) {
        match closing(toks, i + 1) {
            Some(k) => i = k + 1,
            None => return toks.len(),
        }
    }
    if let (Some(m), Some(name), Some(semi)) = (toks.get(i), toks.get(i + 1), toks.get(i + 2)) {
        if m.is_ident(lexed, "mod") && name.kind == TokenKind::Ident && semi.is_punct(b';') {
            modules.push(name.text(lexed).to_owned());
            return i + 3;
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

/// What one file's code logs under, outside its test-only items: the
/// explicit targets, whether any event names none, how many events there
/// are, and the module files it declares test-only (`#[cfg(test)] mod x;`).
#[derive(Debug, Default, PartialEq, Eq)]
struct FileScan {
    explicit: BTreeSet<String>,
    implicit: bool,
    events: usize,
    test_modules: Vec<String>,
}

/// The string literal whose contents start at `start`: the byte span of its
/// contents.
fn string_at(lexed: &Lexed, start: usize) -> Option<(usize, usize)> {
    lexed
        .string_spans
        .iter()
        .find(|(s, _)| *s == start)
        .copied()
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
        let Some(span) = toks.get(k + 2).and_then(|q| string_at(lexed, q.end)) else {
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

fn scan_file(src: &str) -> Result<FileScan, String> {
    let lexed = lex(src);
    let toks = tokens(&lexed);
    let mut scan = FileScan::default();
    // The byte ranges of items compiled for tests alone.
    let mut test_only: Vec<Range<usize>> = Vec::new();
    let mut i = 0;
    while i < toks.len() {
        if let Some(after) = test_only_attribute(&lexed, &toks, i) {
            let end = item_end(&lexed, &toks, after, &mut scan.test_modules);
            let last = toks.get(end.saturating_sub(1)).map_or(src.len(), |t| t.end);
            test_only.push(toks[i].start..last);
            i = end;
        } else {
            i += 1;
        }
    }
    for site in macro_sites(&lexed) {
        if !EVENTS.contains(&site.name.as_str())
            || test_only.iter().any(|r| r.contains(&site.body.0))
        {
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
            Some(t) if t.is_punct(b'"') => string_at(&lexed, t.end),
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

/// What a crate logs under.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Logged {
    /// The targets: the crate's own name when an event names none, and each
    /// explicit target.
    pub targets: BTreeSet<String>,
    /// How many events were read.
    pub events: usize,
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

/// What the crate in `package_dir`, named `crate_name`, logs under: every
/// event in its `src/`, outside items and module files compiled for its
/// tests alone.
///
/// # Errors
/// A file that cannot be read, or source the scan does not understand.
pub fn targets(package_dir: &Path, crate_name: &str) -> Result<Logged, String> {
    let mut files = Vec::new();
    rust_files(&package_dir.join("src"), &mut files)?;
    let mut scans = BTreeMap::new();
    for file in &files {
        let text = std::fs::read_to_string(file).map_err(|e| format!("{}: {e}", file.display()))?;
        let scan = scan_file(&text).map_err(|e| format!("{}: {e}", file.display()))?;
        scans.insert(file.clone(), scan);
    }
    // A module declared test-only, and everything below it, is the tests'.
    let mut test_dirs = Vec::new();
    let mut test_files = BTreeSet::new();
    for (file, scan) in &scans {
        let dir = child_dir(file);
        for module in &scan.test_modules {
            test_files.insert(dir.join(format!("{module}.rs")));
            test_dirs.push(dir.join(module));
        }
    }
    let mut logged = Logged::default();
    for (file, scan) in scans {
        if test_files.contains(&file) || test_dirs.iter().any(|d| file.starts_with(d)) {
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

/// The workspace manifest, beside this crate.
fn workspace_manifest() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap_or(Path::new(".."))
        .join("Cargo.toml")
}

/// A package the audit reads, as its manifest declares it: a workspace
/// member, or a path package outside the workspace that a member depends
/// on (the vendored `shekyl-oxide` crates).
#[derive(Debug)]
struct Member {
    /// Its package directory.
    dir: PathBuf,
    /// The name its library compiles under, which is the target an event
    /// that names none logs under; the package name with `_` for `-` when
    /// it has no library.
    crate_name: String,
    /// Its feature table: each feature and what it turns on.
    features: BTreeMap<String, Vec<String>>,
    /// Its normal dependencies on other packages the audit reads.
    dependencies: Vec<Dependency>,
}

/// One normal dependency on another package the audit reads.
#[derive(Debug)]
struct Dependency {
    /// The package depended on, by name.
    member: String,
    /// The name the depending manifest's features use for it: its rename,
    /// or the package name.
    alias: String,
    /// Whether a feature must turn it on.
    optional: bool,
    /// Whether it asks for the package's default features.
    default: bool,
    /// The features it asks for.
    features: Vec<String>,
}

/// One normal path dependency as a manifest declares it, before the
/// package it names is known.
#[derive(Debug)]
struct PathEdge {
    dir: PathBuf,
    alias: String,
    optional: bool,
    default: bool,
    features: Vec<String>,
}

/// One package of a `cargo metadata --no-deps` document, before its path
/// dependencies are matched to packages.
#[derive(Debug)]
struct Declared {
    name: String,
    dir: PathBuf,
    crate_name: String,
    features: BTreeMap<String, Vec<String>>,
    edges: Vec<PathEdge>,
}

/// The packages the audit reads, by package name: the workspace's members
/// and the path packages outside it they depend on, read from the
/// manifests alone.
#[derive(Debug)]
struct Workspace {
    members: BTreeMap<String, Member>,
}

/// Runs `cargo metadata --no-deps --offline` on one manifest.
fn metadata(manifest: &Path, cargo_home: Option<&Path>) -> Result<String, String> {
    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let mut command = Command::new(cargo);
    command
        .arg("metadata")
        .arg("--manifest-path")
        .arg(manifest)
        .args(["--no-deps", "--offline", "--format-version", "1"]);
    if let Some(home) = cargo_home {
        command.env("CARGO_HOME", home);
    }
    let output = command
        .output()
        .map_err(|e| format!("cargo metadata could not start: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "cargo metadata {} failed: {}",
            manifest.display(),
            String::from_utf8_lossy(&output.stderr)
        ));
    }
    String::from_utf8(output.stdout).map_err(|e| format!("cargo metadata: {e}"))
}

/// The packages of one `cargo metadata --no-deps` document, each with its
/// normal path dependencies. A registry or git dependency is not read.
fn declared(json: &str) -> Result<Vec<Declared>, String> {
    let metadata: serde_json::Value =
        serde_json::from_str(json).map_err(|e| format!("cargo metadata: {e}"))?;
    let packages = metadata["packages"]
        .as_array()
        .ok_or("cargo metadata: no `packages` array")?;
    let text = |value: &serde_json::Value, key: &str| -> Result<String, String> {
        value[key]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("cargo metadata: no string `{key}` in {value}"))
    };
    let strings = |value: &serde_json::Value, what: &str| -> Result<Vec<String>, String> {
        value
            .as_array()
            .ok_or_else(|| format!("cargo metadata: {what} is no list"))?
            .iter()
            .map(|e| e.as_str().map(str::to_owned))
            .collect::<Option<Vec<_>>>()
            .ok_or_else(|| format!("cargo metadata: {what} holds a non-string"))
    };
    let mut out = Vec::new();
    for package in packages {
        let name = text(package, "name")?;
        let manifest = PathBuf::from(text(package, "manifest_path")?);
        let dir = manifest
            .parent()
            .ok_or_else(|| format!("{} has no directory", manifest.display()))?
            .to_path_buf();
        let crate_name = package["targets"]
            .as_array()
            .into_iter()
            .flatten()
            .find(|t| {
                t["kind"].as_array().is_some_and(|kinds| {
                    kinds
                        .iter()
                        .any(|k| matches!(k.as_str(), Some("lib" | "rlib" | "proc-macro")))
                })
            })
            .and_then(|t| t["name"].as_str())
            .map_or_else(|| name.replace('-', "_"), str::to_owned);
        let mut features = BTreeMap::new();
        for (feature, enables) in package["features"]
            .as_object()
            .ok_or_else(|| format!("cargo metadata: {name} has no feature table"))?
        {
            features.insert(
                feature.clone(),
                strings(enables, &format!("{name}'s `{feature}`"))?,
            );
        }
        let mut edges = Vec::new();
        for dependency in package["dependencies"]
            .as_array()
            .ok_or_else(|| format!("cargo metadata: {name} has no dependency list"))?
        {
            // A normal edge has no kind; `dev` and `build` edges are not
            // the binary's.
            if !dependency["kind"].is_null() {
                continue;
            }
            let Some(path) = dependency["path"].as_str() else {
                continue;
            };
            let alias = dependency["rename"]
                .as_str()
                .map_or_else(|| text(dependency, "name"), |r| Ok(r.to_owned()))?;
            let flag = |key: &str| {
                dependency[key]
                    .as_bool()
                    .ok_or_else(|| format!("cargo metadata: {name}'s {alias} has no `{key}`"))
            };
            edges.push(PathEdge {
                dir: PathBuf::from(path),
                optional: flag("optional")?,
                default: flag("uses_default_features")?,
                features: strings(&dependency["features"], &format!("{name}'s {alias}"))?,
                alias,
            });
        }
        out.push(Declared {
            name,
            dir,
            crate_name,
            features,
            edges,
        });
    }
    Ok(out)
}

impl Workspace {
    /// Reads `cargo metadata --no-deps --offline` for the workspace, then
    /// for each path package outside it that a package already read
    /// depends on, until every normal path dependency is read. Only
    /// manifests are read: no lock file entry, no registry and no network,
    /// so the audit runs with an empty cargo home on any platform.
    /// `cargo_home` replaces the cargo home `cargo` is given.
    fn read(cargo_home: Option<&Path>) -> Result<Self, String> {
        let mut documents = vec![metadata(&workspace_manifest(), cargo_home)?];
        let mut read_dirs: BTreeSet<PathBuf> = BTreeSet::new();
        loop {
            let packages = documents
                .iter()
                .map(|d| declared(d))
                .collect::<Result<Vec<_>, _>>()?;
            let known: BTreeSet<&Path> =
                packages.iter().flatten().map(|p| p.dir.as_path()).collect();
            let unread: BTreeSet<PathBuf> = packages
                .iter()
                .flatten()
                .flat_map(|p| p.edges.iter().map(|e| e.dir.clone()))
                .filter(|dir| !known.contains(dir.as_path()))
                .collect();
            if unread.is_empty() {
                break;
            }
            for dir in unread {
                if !read_dirs.insert(dir.clone()) {
                    return Err(format!("{} declares no package", dir.display()));
                }
                documents.push(metadata(&dir.join("Cargo.toml"), cargo_home)?);
            }
        }
        Self::parse(&documents)
    }

    /// The packages of `cargo metadata --no-deps` documents, the
    /// workspace's first, each with its normal path dependencies matched to
    /// the package in that directory. A path dependency no document
    /// declares is an error: every package a binary compiles from a path is
    /// read.
    fn parse<S: AsRef<str>>(documents: &[S]) -> Result<Self, String> {
        let mut packages = Vec::new();
        for document in documents {
            packages.extend(declared(document.as_ref())?);
        }
        let by_dir: BTreeMap<PathBuf, String> = packages
            .iter()
            .map(|p| (p.dir.clone(), p.name.clone()))
            .collect();
        let mut members = BTreeMap::new();
        for package in packages {
            let dependencies = package
                .edges
                .into_iter()
                .map(|edge| {
                    let member = by_dir.get(&edge.dir).cloned().ok_or_else(|| {
                        format!(
                            "{} depends on {}, which no manifest read declares",
                            package.name,
                            edge.dir.display()
                        )
                    })?;
                    Ok(Dependency {
                        member,
                        alias: edge.alias,
                        optional: edge.optional,
                        default: edge.default,
                        features: edge.features,
                    })
                })
                .collect::<Result<Vec<_>, String>>()?;
            let name = package.name;
            let member = Member {
                dir: package.dir,
                crate_name: package.crate_name,
                features: package.features,
                dependencies,
            };
            if let Some(other) = members.insert(name.clone(), member) {
                return Err(format!(
                    "two packages are named {name}, one in {}",
                    other.dir.display()
                ));
            }
        }
        if members.is_empty() {
            return Err("cargo metadata listed no workspace member".to_owned());
        }
        Ok(Self { members })
    }

    /// The packages a build of `root` with its default features compiles
    /// from a path: `root` and every package reached over normal edges on
    /// every platform, an optional dependency only where an enabled feature
    /// turns it on. Features unify as cargo unifies them, so the walk runs
    /// until nothing new is turned on.
    fn closure(&self, root: &str) -> Result<BTreeSet<&str>, String> {
        let (root, _) = self
            .members
            .get_key_value(root)
            .ok_or_else(|| format!("{root} is no package the audit reads"))?;
        let mut asked: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        asked.insert(root.as_str(), BTreeSet::from(["default"]));
        loop {
            let mut grew = false;
            let names: Vec<&str> = asked.keys().copied().collect();
            for name in names {
                let member = &self.members[name];
                let (active, wanted) = member.resolve(&asked[name]);
                for dependency in &member.dependencies {
                    let alias = dependency.alias.as_str();
                    if dependency.optional && !active.contains(alias) {
                        continue;
                    }
                    let mut features: BTreeSet<&str> =
                        dependency.features.iter().map(String::as_str).collect();
                    features.extend(wanted.get(alias).into_iter().flatten().copied());
                    if dependency.default {
                        features.insert("default");
                    }
                    let entry = asked.entry(dependency.member.as_str()).or_insert_with(|| {
                        grew = true;
                        BTreeSet::new()
                    });
                    for feature in features {
                        grew |= entry.insert(feature);
                    }
                }
            }
            if !grew {
                break;
            }
        }
        Ok(asked.into_keys().collect())
    }
}

impl Member {
    /// What the features `asked` turn on, through the feature table: the
    /// optional dependencies they activate, by alias, and the features they
    /// ask of each dependency. `dep:x` activates `x`; `x/f` activates `x`
    /// and asks it for `f`; `x?/f` asks `x` for `f` only if something else
    /// activates it; a feature named after an optional dependency, with no
    /// table entry, activates it.
    fn resolve<'a>(
        &'a self,
        asked: &BTreeSet<&'a str>,
    ) -> (BTreeSet<&'a str>, BTreeMap<&'a str, BTreeSet<&'a str>>) {
        let mut enabled = BTreeSet::new();
        let mut active = BTreeSet::new();
        let mut wanted: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut weak = Vec::new();
        let mut stack: Vec<&str> = asked.iter().copied().collect();
        while let Some(feature) = stack.pop() {
            if !enabled.insert(feature) {
                continue;
            }
            let Some(enables) = self.features.get(feature) else {
                // An implicit feature: the optional dependency of its name.
                active.insert(feature);
                continue;
            };
            for entry in enables {
                if let Some(dependency) = entry.strip_prefix("dep:") {
                    active.insert(dependency);
                } else if let Some((dependency, feature)) = entry.split_once("?/") {
                    weak.push((dependency, feature));
                } else if let Some((dependency, feature)) = entry.split_once('/') {
                    active.insert(dependency);
                    wanted.entry(dependency).or_default().insert(feature);
                } else {
                    stack.push(entry);
                }
            }
        }
        for (dependency, feature) in weak {
            if active.contains(dependency) {
                wanted.entry(dependency).or_default().insert(feature);
            }
        }
        (active, wanted)
    }
}

/// Every package the audit reads that logs, by package name, with what it
/// logs under: the workspace's members, and the path packages outside the
/// workspace they depend on, so a vendored crate's line also has to belong
/// to a subsystem.
///
/// # Errors
/// `cargo metadata` failing, or a crate the scan cannot read.
pub fn workspace_logging() -> Result<BTreeMap<String, Logged>, String> {
    let workspace = Workspace::read(None)?;
    let mut out = BTreeMap::new();
    for (name, member) in workspace.members {
        let logged = targets(&member.dir, &member.crate_name)?;
        if logged.events > 0 {
            out.insert(name, logged);
        }
    }
    Ok(out)
}

/// The subsystems a binary logs under: every target its own crate and the
/// path packages it depends on, members and vendored crates alike (normal
/// edges, every platform, its default features), log under, mapped to its
/// subsystem.
///
/// # Errors
/// `cargo metadata` failing, the binary not a member, a crate the scan
/// cannot read, nothing logged at all, or a target no subsystem covers.
pub fn subsystems_logged_by(binary: &str) -> Result<BTreeSet<Subsystem>, String> {
    let workspace = Workspace::read(None)?;
    let mut out = BTreeSet::new();
    let mut events = 0;
    for name in workspace.closure(binary)? {
        let member = &workspace.members[name];
        let logged = targets(&member.dir, &member.crate_name)?;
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

    fn scan(text: &str) -> FileScan {
        scan_file(text).expect("scans")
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

    #[test]
    fn test_only_items_and_module_files_are_left_out() {
        let s = scan(
            r#"
            #[cfg(test)]
            mod tests { fn t() { tracing::info!(target: "test_only", "x"); } }
            #[cfg(all(test, unix))]
            fn u() { tracing::info!("y"); }
            #[cfg(test)]
            mod more;
            #[cfg(any(test, feature = "h"))]
            fn h() { tracing::info!(target: "kept", "z"); }
            "#,
        );
        assert_eq!(s.explicit, ["kept".to_owned()].into_iter().collect());
        assert!(!s.implicit);
        assert_eq!(s.test_modules, vec!["more".to_owned()]);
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
            "const T: &str = \"a\"; mod n { const T: &'static str = \"b\"; } fn f() { info!(target: T, \"x\"); }"
        )
        .is_err());
    }

    #[test]
    fn a_computed_target_is_refused() {
        assert!(scan_file("fn f() { info!(target: TARGET, \"x\"); }").is_err());
    }

    /// A member of a made-up workspace, in `cargo metadata`'s shape.
    fn package(
        name: &str,
        features: &serde_json::Value,
        dependencies: &serde_json::Value,
    ) -> serde_json::Value {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
        serde_json::json!({
            "name": name,
            "manifest_path": dir.join("Cargo.toml").display().to_string(),
            "features": features,
            "dependencies": dependencies,
        })
    }

    /// A dependency on the made-up member `name`, or on a path outside the
    /// workspace when `name` is no member, in `cargo metadata`'s shape.
    fn on(name: &str, kind: Option<&str>, optional: bool) -> serde_json::Value {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(name);
        serde_json::json!({
            "name": name,
            "rename": null,
            "kind": kind,
            "optional": optional,
            "uses_default_features": true,
            "features": [],
            "path": dir.display().to_string(),
        })
    }

    /// The walk takes normal path edges, to members and to a path package
    /// outside the workspace alike, and leaves out dev and build edges,
    /// registry packages, and an optional dependency no enabled feature
    /// turns on. A feature turns one on by
    /// `dep:`, by `x/f` (through a rename too), and by an implicit feature;
    /// `x?/f` asks without turning on; and a feature a dependent asks for
    /// counts as the member's own.
    #[test]
    fn the_closure_follows_normal_edges_and_the_features_that_turn_them_on() {
        let mut renamed = on("lib-r", None, true);
        renamed["rename"] = "r".into();
        let mut registry = on("serde", None, false);
        registry["path"] = serde_json::Value::Null;
        let json = serde_json::json!({ "packages": [
            package(
                "bin",
                &serde_json::json!({
                    "default": ["dep:opt-on", "r/extra", "core/extra-core"],
                    "unused": ["dep:opt-off"],
                }),
                &serde_json::json!([
                    on("core", None, false),
                    on("opt-on", None, true),
                    on("opt-off", None, true),
                    renamed,
                    on("dev-only", Some("dev"), false),
                    on("build-only", Some("build"), false),
                    on("outside", None, false),
                    registry,
                ]),
            ),
            package(
                "core",
                &serde_json::json!({ "default": ["unseen?/x"], "extra-core": ["dep:deep"] }),
                &serde_json::json!([on("deep", None, true), on("unseen", None, true)]),
            ),
            package(
                "opt-on",
                &serde_json::json!({ "default": ["implicit"] }),
                &serde_json::json!([on("implicit", None, true)]),
            ),
            package(
                "lib-r",
                &serde_json::json!({ "extra": ["dep:through-rename"] }),
                &serde_json::json!([on("through-rename", None, true)]),
            ),
            package("opt-off", &serde_json::json!({}), &serde_json::json!([])),
            package("deep", &serde_json::json!({}), &serde_json::json!([])),
            package("unseen", &serde_json::json!({}), &serde_json::json!([])),
            package("implicit", &serde_json::json!({}), &serde_json::json!([])),
            package("through-rename", &serde_json::json!({}), &serde_json::json!([])),
            package("dev-only", &serde_json::json!({}), &serde_json::json!([])),
            package("build-only", &serde_json::json!({}), &serde_json::json!([])),
        ]});
        // `outside` is a path package outside the workspace, read from its
        // own manifest's document, as the vendored crates are.
        let outside = serde_json::json!({ "packages": [
            package("outside", &serde_json::json!({}), &serde_json::json!([])),
        ]});
        let documents = [json.to_string(), outside.to_string()];
        let workspace = Workspace::parse(&documents).expect("parse");
        let closure = workspace.closure("bin").expect("closure");
        assert_eq!(
            closure.into_iter().collect::<Vec<_>>(),
            [
                "bin",
                "core",
                "deep",
                "implicit",
                "lib-r",
                "opt-on",
                "outside",
                "through-rename"
            ]
        );
        assert_eq!(
            workspace.members["core"].dir,
            Path::new(env!("CARGO_MANIFEST_DIR")).join("core")
        );
        assert!(workspace.closure("serde").is_err());
        // A path dependency no document declares is refused, not skipped.
        let refusal = Workspace::parse(&documents[..1]).expect_err("outside unread");
        assert!(refusal.contains("outside"), "{refusal}");
    }

    /// The audit reads the workspace with an empty cargo home: it needs no
    /// registry, no lock file entry and no network, on any platform.
    #[test]
    fn the_audit_reads_the_workspace_with_an_empty_cargo_home() {
        let home = tempfile::tempdir().expect("cargo home");
        let workspace = Workspace::read(Some(home.path())).expect("cargo metadata");
        assert!(
            workspace.members.len() > 50,
            "{:?}",
            workspace.members.keys()
        );
        let closure = workspace.closure("shekyl-logging").expect("closure");
        assert!(closure.contains("shekyl-logging"), "{closure:?}");
        // The vendored crates outside the workspace are read too.
        assert!(
            workspace.members.contains_key("helioselene"),
            "{:?}",
            workspace.members.keys()
        );
    }

    /// The audit reads this crate's own tree: its subject exists.
    #[test]
    fn the_audit_reads_the_workspace() {
        let logging = workspace_logging().expect("audit");
        assert!(logging.len() > 10, "{:?}", logging.keys());
        assert!(logging.contains_key("shekyl-relay"), "{:?}", logging.keys());
    }
}
