// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! A forged chain's manifest, format 6 (`CHAIN_FORGE.md` §7.2).
//!
//! The manifest names the chain without its bytes: the plan and its hash,
//! the seed, the network and its genesis, the schedule the plan derived,
//! the corpus's and trace's hashes, and the event index a consumer asks by
//! name. It is committed beside `blocks.txt` and compared byte for byte
//! with a fresh forging, so it holds nothing that changes when the chain
//! does not: no commit id and no time. The commit a hosted chain was
//! forged at belongs to its publication (`CF-4a`'s pin file and the
//! artifact's release notes), not to the chain; a manifest that carried it
//! would differ at every commit and stop being a known answer.
//!
//! `switches` names each switch the replay's fork choice made on the
//! corpus's `offer` records (corpus layout 5): the record that tipped it,
//! the fork's height and the depth. The replay test holds a fresh replay's
//! switches to them, so a change in the fork choice is a red test, not a
//! changed record.

use std::io;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::plan::{Plan, PlanFault};

/// This manifest's format. Format 5 is the live capture's
/// (`regtest_e2e.rs`, `format_version` 5); a forged chain's is 6.
pub const MANIFEST_FORMAT_VERSION: u32 = 6;

/// The plan a chain was forged from.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlanRef {
    /// Its path in the tree, from the repository root.
    pub path: String,
    /// The SHA-256 of its bytes, hex.
    pub sha256: String,
}

/// Failure to load the exact plan named by a manifest.
#[derive(Debug, thiserror::Error)]
pub enum PlanRefFault {
    /// The plan path must stay inside this checkout.
    #[error("the hosted plan path {0:?} is not a repository-relative file")]
    Path(String),
    /// A plan or its repository root could not be resolved or read.
    #[error("the hosted plan path {path}: {source}")]
    Read {
        /// The path that failed.
        path: PathBuf,
        /// The filesystem error.
        source: io::Error,
    },
    /// The checkout has different plan bytes.
    #[error("the plan at {path} hashes to {found}; the manifest names {expected}")]
    Hash {
        /// The referenced file.
        path: String,
        /// The manifest's hash.
        expected: String,
        /// The actual hash.
        found: String,
    },
    /// A verified file is not a valid plan.
    #[error(transparent)]
    Plan(#[from] PlanFault),
}

impl PlanRef {
    /// Read the plan from this checkout and verify its bytes against the
    /// manifest before interpreting them.
    ///
    /// # Errors
    /// A path outside the checkout, an inaccessible file, a hash mismatch
    /// or an invalid plan.
    pub fn load(&self) -> Result<Plan, PlanRefFault> {
        self.load_in(&Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."))
    }

    fn load_in(&self, repository: &Path) -> Result<Plan, PlanRefFault> {
        // The manifest's path grammar is identical on Windows and Unix.
        if self.path.contains(['\\', ':'])
            || self
                .path
                .split('/')
                .any(|part| matches!(part, "" | "." | ".."))
        {
            return Err(PlanRefFault::Path(self.path.clone()));
        }
        let read_error = |path: &Path, source| PlanRefFault::Read {
            path: path.to_path_buf(),
            source,
        };
        let root = repository
            .canonicalize()
            .map_err(|error| read_error(repository, error))?;
        let joined = root.join(&self.path);
        let path = joined
            .canonicalize()
            .map_err(|error| read_error(&joined, error))?;
        if !path.starts_with(&root) {
            return Err(PlanRefFault::Path(self.path.clone()));
        }
        let text = std::fs::read_to_string(&path).map_err(|error| read_error(&path, error))?;
        let found = sha256_hex(text.as_bytes());
        if found != self.sha256 {
            return Err(PlanRefFault::Hash {
                path: self.path.clone(),
                expected: self.sha256.clone(),
                found,
            });
        }
        Ok(Plan::parse(&text)?)
    }
}

/// The schedule the chain ran, as the plan derived it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleRecord {
    /// Blocks per settlement epoch.
    pub settlement_epoch_blocks: u64,
    /// The reorg cap, in blocks.
    pub reorg_cap_blocks: u64,
    /// The fixed difficulty; `None` for live LWMA.
    pub fixed_difficulty: Option<u64>,
    /// Seconds between consecutive blocks' timestamps.
    pub block_seconds: u64,
}

/// One indexed event: where a consumer finds it by name.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EventRecord {
    /// The event's stable name.
    pub name: String,
    /// The height of the block that completed it.
    pub height: u64,
    /// `main`, or `alt:<n>` from `CF-3` on.
    pub branch: String,
    /// The corpus record that completed it, counted from zero.
    pub record: u64,
}

/// A switch the forge expects the replay's fork choice to make (`CF-3`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchRecord {
    /// The record after which the switch happens.
    pub at_record: u64,
    /// The fork's height.
    pub fork_height: u64,
    /// Blocks popped.
    pub depth: u64,
}

/// A forged chain's manifest.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    /// [`MANIFEST_FORMAT_VERSION`].
    pub format_version: u32,
    /// The chain's name (`L`, `B`, `P`, `W`, `M`, or a plan's own).
    pub chain: String,
    /// The plan.
    pub plan: PlanRef,
    /// The plan's seed, hex (also in the plan; repeated so the manifest
    /// alone names the chain).
    pub seed: String,
    /// Always `regtest` (`CHAIN_FORGE.md` §6).
    pub network: String,
    /// The network's table genesis, which block 0 is.
    pub genesis_hash: String,
    /// The schedule.
    pub schedule: ScheduleRecord,
    /// The corpus's binary layout (`CORPUS_FORMAT_VERSION`).
    pub corpus_format_version: u32,
    /// Lines in `blocks.txt`: every block the corpus writes, a rewound one
    /// included.
    pub blocks: u64,
    /// The chain's tip height.
    pub tip_height: u64,
    /// Transactions the corpus lists, coinbases excluded.
    pub transactions: u64,
    /// The corpus's SHA-256, hex.
    pub corpus_sha256: String,
    /// The trace's SHA-256, hex.
    pub trace_sha256: String,
    /// The event index.
    pub events: Vec<EventRecord>,
    /// The switches the replay's fork choice made, which the forge held to
    /// the ones its plan expects: one per reorg.
    pub switches: Vec<SwitchRecord>,
}

/// Why a manifest did not parse.
#[derive(Debug, thiserror::Error)]
pub enum ManifestFault {
    /// Not a manifest's JSON.
    #[error("manifest: {0}")]
    Json(#[from] serde_json::Error),
    /// Another format's manifest.
    #[error("manifest format {found}, this reader reads {MANIFEST_FORMAT_VERSION}")]
    Format {
        /// The format it names.
        found: u32,
    },
}

impl Manifest {
    /// The manifest's text: pretty JSON in the struct's field order, ending
    /// in a newline. One manifest, one text.
    ///
    /// # Panics
    ///
    /// Never: every field serializes.
    #[must_use]
    pub fn render(&self) -> String {
        let mut text = serde_json::to_string_pretty(self).expect("a manifest serializes");
        text.push('\n');
        text
    }

    /// Parse a manifest's text.
    ///
    /// # Errors
    ///
    /// [`ManifestFault`].
    pub fn parse(text: &str) -> Result<Self, ManifestFault> {
        let manifest: Self = serde_json::from_str(text)?;
        if manifest.format_version != MANIFEST_FORMAT_VERSION {
            return Err(ManifestFault::Format {
                found: manifest.format_version,
            });
        }
        Ok(manifest)
    }
}

/// SHA-256 of `bytes`, lower-case hex.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    hex::encode(sha2::Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_plan_reference_requires_a_repository_path_and_matching_bytes() {
        let repository = tempfile::tempdir().unwrap();
        let plan = include_str!("../plans/small.toml");
        std::fs::write(repository.path().join("small.toml"), plan).unwrap();
        let mut reference = PlanRef {
            path: "small.toml".into(),
            sha256: sha256_hex(plan.as_bytes()),
        };
        assert!(reference.load_in(repository.path()).is_ok());
        reference.sha256 = sha256_hex(b"different bytes");
        assert!(matches!(
            reference.load_in(repository.path()),
            Err(PlanRefFault::Hash { .. })
        ));
        for path in [
            "../small.toml",
            "/small.toml",
            r"..\small.toml",
            r"C:\small.toml",
            "a//small.toml",
        ] {
            reference.path = path.into();
            assert!(matches!(
                reference.load_in(repository.path()),
                Err(PlanRefFault::Path(_))
            ));
        }
    }

    fn sample() -> Manifest {
        Manifest {
            format_version: MANIFEST_FORMAT_VERSION,
            chain: "small".into(),
            plan: PlanRef {
                path: "rust/shekyl-chain-forge/plans/small.toml".into(),
                sha256: sha256_hex(b"plan"),
            },
            seed: "00".repeat(32),
            network: "regtest".into(),
            genesis_hash: "11".repeat(32),
            schedule: ScheduleRecord {
                settlement_epoch_blocks: 300,
                reorg_cap_blocks: 10,
                fixed_difficulty: Some(1),
                block_seconds: 1,
            },
            corpus_format_version: 4,
            blocks: 3,
            tip_height: 2,
            transactions: 1,
            corpus_sha256: sha256_hex(b"corpus"),
            trace_sha256: sha256_hex(b"trace"),
            events: vec![EventRecord {
                name: "first-spend".into(),
                height: 2,
                branch: crate::MAIN_BRANCH.into(),
                record: 2,
            }],
            switches: Vec::new(),
        }
    }

    #[test]
    fn a_manifest_round_trips_its_text() {
        let manifest = sample();
        let text = manifest.render();
        assert!(text.ends_with("}\n"));
        assert_eq!(Manifest::parse(&text).expect("parses"), manifest);
        assert_eq!(Manifest::parse(&text).expect("parses").render(), text);
    }

    #[test]
    fn another_format_and_an_unknown_field_are_refused() {
        let mut manifest = sample();
        manifest.format_version = 5;
        assert!(matches!(
            Manifest::parse(&manifest.render()),
            Err(ManifestFault::Format { found: 5 })
        ));
        let text = sample()
            .render()
            .replacen('{', "{\n  \"forged_at\": \"abc\",", 1);
        assert!(
            Manifest::parse(&text).is_err(),
            "no commit id rides the manifest"
        );
    }

    #[test]
    fn sha256_is_the_standard_digest() {
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
