// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Which features each package is built with, read from the manifests.
//!
//! `cargo metadata --no-deps --offline` lists a manifest's packages and their
//! normal dependencies without resolving a registry, a lock entry or a
//! network. The workspace is read first, then each path package outside it
//! that a package already read depends on (the vendored `shekyl-oxide`
//! crates), until every normal path dependency is read. Dev and build edges
//! are not the binary's. An optional edge is in a binary's closure only when
//! an enabled feature turns it on, and features unify as cargo unifies them,
//! so the walk runs until nothing new is turned on.
//!
//! A name that is not a feature of that package is refused. `default`, when
//! the package declares none, turns nothing on: cargo's own reading, and not
//! an optional dependency of that name.

use std::collections::btree_map::Entry;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use super::cfg::Enabled;

/// A package the audit reads, as its manifest declares it: a workspace
/// member, or a path package outside the workspace that a member depends on.
#[derive(Debug)]
pub(super) struct Member {
    /// Its package directory.
    pub(super) dir: PathBuf,
    /// The name its library compiles under, which is the target an event
    /// that names none logs under. The package name with `_` for `-` when
    /// it has no library.
    pub(super) crate_name: String,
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

/// What `asked` turns on for one package.
struct Activation {
    /// Feature names `cfg(feature = "...")` sees, including `default` when
    /// the package declares it and an implicit feature of an optional
    /// dependency when that dependency's own name was asked for.
    enabled: Enabled,
    /// Optional path dependencies turned on, by alias.
    active: BTreeSet<String>,
    /// Features asked of each path dependency, by alias. A `dep?/feat` ask
    /// is here only when something else turned the dependency on.
    wanted: BTreeMap<String, BTreeSet<String>>,
}

impl Member {
    /// The features a normal build of this package turns on: its `default`
    /// feature, and what that enables. A package that declares no `default`
    /// turns none on.
    pub(super) fn default_features(&self, package: &str) -> Result<Enabled, String> {
        let asked = BTreeSet::from(["default".to_owned()]);
        Ok(self.activate(package, &asked)?.enabled)
    }

    /// What the features `asked` turn on, through the feature table.
    ///
    /// `dep:x` turns the optional path dependency `x` on. `x/f` turns `x` on
    /// and asks it for `f`. `x?/f` asks `x` for `f` only when something else
    /// turns `x` on. A feature named after an optional path dependency, with
    /// no table entry, is that dependency's implicit feature and turns it on.
    /// A registry dependency is not a package this walk follows, so a form
    /// that names one is ignored here. Any other name is refused.
    fn activate(&self, package: &str, asked: &BTreeSet<String>) -> Result<Activation, String> {
        let mut enabled = BTreeSet::new();
        let mut active = BTreeSet::new();
        let mut wanted: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        let mut weak = Vec::new();
        let mut seen = BTreeSet::new();
        let mut stack: Vec<String> = asked.iter().cloned().collect();
        while let Some(feature) = stack.pop() {
            if !seen.insert(feature.clone()) {
                continue;
            }
            if !self.features.contains_key(&feature) {
                if feature == "default" {
                    continue;
                }
                if self.optional_alias(&feature) {
                    enabled.insert(feature.clone());
                    active.insert(feature);
                    continue;
                }
                return Err(format!("{package} has no feature `{feature}`"));
            }
            enabled.insert(feature.clone());
            for entry in &self.features[&feature] {
                if let Some(dependency) = entry.strip_prefix("dep:") {
                    if self.optional_alias(dependency) {
                        active.insert(dependency.to_owned());
                    }
                } else if let Some((dependency, feature)) = entry.split_once("?/") {
                    if self.path_alias(dependency) {
                        weak.push((dependency.to_owned(), feature.to_owned()));
                    }
                } else if let Some((dependency, feature)) = entry.split_once('/') {
                    if self.path_alias(dependency) {
                        active.insert(dependency.to_owned());
                        wanted
                            .entry(dependency.to_owned())
                            .or_default()
                            .insert(feature.to_owned());
                    }
                } else {
                    stack.push(entry.clone());
                }
            }
        }
        for (dependency, feature) in weak {
            if active.contains(&dependency) {
                wanted.entry(dependency).or_default().insert(feature);
            }
        }
        Ok(Activation {
            enabled: Enabled::from_names(enabled),
            active,
            wanted,
        })
    }

    fn optional_alias(&self, name: &str) -> bool {
        self.dependencies
            .iter()
            .any(|dep| dep.optional && dep.alias == name)
    }

    fn path_alias(&self, name: &str) -> bool {
        self.dependencies.iter().any(|dep| dep.alias == name)
    }
}

/// One normal path dependency as a manifest declares it, before the package
/// it names is known.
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

/// The packages the audit reads, by package name.
#[derive(Debug)]
pub(super) struct Workspace {
    pub(super) members: BTreeMap<String, Member>,
}

impl Workspace {
    /// The workspace manifest, beside this crate.
    fn manifest() -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap_or(Path::new(".."))
            .join("Cargo.toml")
    }

    /// Reads the workspace, then every path package outside it that a package
    /// already read depends on. Each manifest is read once. `cargo_home`
    /// replaces the cargo home `cargo` is given.
    ///
    /// # Errors
    /// `cargo metadata` failing, a path whose manifest declares no package
    /// at that directory, or two packages of one name.
    pub(super) fn read(cargo_home: Option<&Path>) -> Result<Self, String> {
        let mut packages = declared_at(&Self::manifest(), cargo_home)?;
        let mut known: BTreeSet<PathBuf> = packages.iter().map(|p| p.dir.clone()).collect();
        let mut queue: Vec<PathBuf> = packages
            .iter()
            .flat_map(|p| p.edges.iter().map(|e| e.dir.clone()))
            .filter(|dir| !known.contains(dir))
            .collect();
        queue.sort();
        queue.dedup();
        let mut queued: BTreeSet<PathBuf> = queue.iter().cloned().collect();
        while let Some(dir) = queue.pop() {
            // An earlier manifest already declared this directory: one path
            // workspace lists every member, and each edge was queued.
            if known.contains(&dir) {
                continue;
            }
            let found = declared_at(&dir.join("Cargo.toml"), cargo_home)?;
            if !found.iter().any(|p| p.dir == dir) {
                return Err(format!("{} declares no package", dir.display()));
            }
            let mut added = Vec::new();
            for package in found {
                if !known.insert(package.dir.clone()) {
                    continue;
                }
                added.push(package);
            }
            for package in &added {
                for edge in &package.edges {
                    if !known.contains(&edge.dir) && queued.insert(edge.dir.clone()) {
                        queue.push(edge.dir.clone());
                    }
                }
            }
            packages.extend(added);
        }
        Self::from_declared(packages)
    }

    /// The packages of `cargo metadata --no-deps` documents, the workspace's
    /// first. A path dependency no document declares is an error: every
    /// package a binary compiles from a path is read. The tests build those
    /// documents by hand; a real audit reads them through [`Self::read`].
    #[cfg(test)]
    fn parse<S: AsRef<str>>(documents: &[S]) -> Result<Self, String> {
        let mut packages = Vec::new();
        for document in documents {
            packages.extend(declared(document.as_ref())?);
        }
        Self::from_declared(packages)
    }

    fn from_declared(packages: Vec<Declared>) -> Result<Self, String> {
        let mut by_dir: BTreeMap<PathBuf, String> = BTreeMap::new();
        for package in &packages {
            if by_dir
                .insert(package.dir.clone(), package.name.clone())
                .is_some()
            {
                return Err(format!("two packages are in {}", package.dir.display()));
            }
        }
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
            return Err("cargo metadata listed no package".to_owned());
        }
        Ok(Self { members })
    }

    /// The packages a build of `root` with its default features compiles from
    /// a path, and the features that build turns on for each. `root` is
    /// included. An optional dependency is included only where an enabled
    /// feature turns it on.
    ///
    /// # Errors
    /// `root` is not a package the audit reads, or a feature it asks for is
    /// not one the package has.
    pub(super) fn closure(&self, root: &str) -> Result<BTreeMap<String, Enabled>, String> {
        if !self.members.contains_key(root) {
            return Err(format!("{root} is no package the audit reads"));
        }
        let mut asked: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
        asked.insert(root.to_owned(), BTreeSet::from(["default".to_owned()]));
        let mut enabled = BTreeMap::new();
        loop {
            let mut grew = false;
            let names: Vec<String> = asked.keys().cloned().collect();
            for name in names {
                let member = &self.members[&name];
                let turned = member.activate(&name, &asked[&name])?;
                for dependency in &member.dependencies {
                    if dependency.optional && !turned.active.contains(&dependency.alias) {
                        continue;
                    }
                    let mut features: BTreeSet<String> =
                        dependency.features.iter().cloned().collect();
                    if let Some(more) = turned.wanted.get(&dependency.alias) {
                        features.extend(more.iter().cloned());
                    }
                    if dependency.default {
                        features.insert("default".to_owned());
                    }
                    match asked.entry(dependency.member.clone()) {
                        Entry::Vacant(slot) => {
                            grew = true;
                            slot.insert(features);
                        }
                        Entry::Occupied(mut slot) => {
                            for feature in features {
                                grew |= slot.get_mut().insert(feature);
                            }
                        }
                    }
                }
                enabled.insert(name, turned.enabled);
            }
            if !grew {
                break;
            }
        }
        Ok(enabled)
    }
}

/// Runs `cargo metadata --no-deps --offline` on one manifest and reads its
/// packages.
fn declared_at(manifest: &Path, cargo_home: Option<&Path>) -> Result<Vec<Declared>, String> {
    declared(&metadata(manifest, cargo_home)?)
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

#[cfg(test)]
mod tests {
    use super::*;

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
    /// turns on. A feature turns one on by `dep:`, by `x/f` (through a
    /// rename too), and by an implicit feature; `x?/f` asks without turning
    /// on; and a feature a dependent asks for counts as the member's own.
    /// A package with no `default` feature does not turn an optional
    /// dependency on just because the edge asks for default features.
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
                    on("plain", None, false),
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
            package(
                "plain",
                &serde_json::json!({}),
                &serde_json::json!([on("lurking", None, true)]),
            ),
            package("opt-off", &serde_json::json!({}), &serde_json::json!([])),
            package("deep", &serde_json::json!({}), &serde_json::json!([])),
            package("unseen", &serde_json::json!({}), &serde_json::json!([])),
            package("implicit", &serde_json::json!({}), &serde_json::json!([])),
            package("through-rename", &serde_json::json!({}), &serde_json::json!([])),
            package("lurking", &serde_json::json!({}), &serde_json::json!([])),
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
            closure.keys().cloned().collect::<Vec<_>>(),
            [
                "bin",
                "core",
                "deep",
                "implicit",
                "lib-r",
                "opt-on",
                "outside",
                "plain",
                "through-rename"
            ]
        );
        assert!(closure["bin"].contains("default"), "bin declares default");
        assert!(
            !closure["plain"].contains("default"),
            "plain declares no default, so the name turns nothing on"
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

    /// A bare name that is neither a feature nor an optional dependency is
    /// refused. Red edit: treat the missing name as an optional dependency.
    #[test]
    fn a_feature_the_package_does_not_have_is_refused() {
        let json = serde_json::json!({ "packages": [
            package(
                "bin",
                &serde_json::json!({ "default": ["no-such"] }),
                &serde_json::json!([]),
            ),
        ]});
        let workspace = Workspace::parse(&[json.to_string()]).expect("parse");
        let refusal = workspace.closure("bin").expect_err("no such feature");
        assert!(refusal.contains("no-such"), "{refusal}");
        assert!(refusal.contains("bin"), "{refusal}");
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
        assert!(closure.contains_key("shekyl-logging"), "{closure:?}");
        // The vendored crates outside the workspace are read too.
        assert!(
            workspace
                .members
                .contains_key("full-chain-membership-proofs"),
            "{:?}",
            workspace.members.keys()
        );
    }
}
