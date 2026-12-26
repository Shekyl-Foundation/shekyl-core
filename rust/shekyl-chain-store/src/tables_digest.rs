// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The **tables digest**: one 32-byte commitment to every row a store
//! holds (`CHAIN_FORGE.md` §8).
//!
//! `logical_state_digest_v0` ([`crate::digest_v0`]) commits to the chain,
//! the spent key images and the curve root, and leaves the archival, output
//! and alternative-chain tables out by design. A forged chain's snapshot is
//! read by tests of exactly those tables, so the trace carries this digest
//! at each indexed event instead, and a snapshot opened at an event is
//! held to it: a stale or edited row is refused, whatever else agrees.
//!
//! The input is [`ReadSnapshot::table_rows`](crate::store::ReadSnapshot::table_rows):
//! every catalogued table present in the file, by name, each table's rows
//! as stored bytes in key order. The preimage is unambiguous: every name,
//! key and value is length-prefixed and every table carries its row count,
//! so two different sets of rows cannot encode to the same bytes.
//!
//! ```text
//! preimage = for each table with a digested row, in name order:
//!              name_len u64 ‖ name ‖ rows u64 ‖ (key_len u64 ‖ key ‖ value_len u64 ‖ value)*
//! digest   = cSHAKE256-32(TABLES_DIGEST_CUSTOMIZATION, preimage)
//! ```
//!
//! # Rows, not layout
//!
//! The digest commits to the rows a store holds and to nothing about its
//! layout, so a trace moves only when stored rows change. Two things in a
//! file are layout, and both are left out:
//!
//! - **A table with no rows** adds nothing: not its name, not a zero count.
//!   Every catalogued table is created when a store is sealed, so a new
//!   table is in every file from its first block; were its name absorbed,
//!   adding a table would move every pinned trace while no stored row moved.
//!   An absent table and an empty one digest alike.
//! - **The `schema_version` property** ([`SchemaVersionCell`]) is left out:
//!   it names the layout the rows are written under, and a layout bump
//!   moves it while no other row moves. Every other property is a row.
//!
//! The layout itself is pinned elsewhere, by the schema snapshot tests
//! (`schemas/tables.snap` and the codec snapshots), which a layout change
//! must move on purpose. A row added, changed or removed in any table, or
//! moved from one table to another, still moves the digest.
//!
//! [`TablesDigest`] absorbs the preimage as the store's rows are read
//! ([`ReadSnapshot::tables_digest_v2`](crate::store::ReadSnapshot::tables_digest_v2)),
//! so computing it holds one row at a time, not the store: a held preimage
//! grows with the store (805 MB at Chain M's fourth `max-bundle` event, on
//! top of the rows it was built from). [`tables_digest_v2`] is the same
//! digest over rows already in memory.
//!
//! Not a consensus value: no rule reads it. It is a comparison a replay
//! and a snapshot's reader make against a trace, under its own version in
//! the customization string, so a change to the encoding is a new string
//! and every trace that carries the old one is re-baselined.

use std::collections::BTreeMap;

use redb::TableHandle;
use shekyl_crypto_hash::Cshake256Stream;

use crate::codec::{PropertyCell, SchemaVersionCell};
use crate::store::RawRows;

/// The digest's domain (`docs/design/CRYPTO_DOMAIN_REGISTRY.tsv`).
pub const TABLES_DIGEST_CUSTOMIZATION: &[u8] = b"shekyl/chain-store/tables-digest/v2";

/// The key of the one row of `table` the digest leaves out, if `table`
/// has one: the layout version (module docs, *Rows, not layout*).
fn left_out(table: &str) -> Option<&'static [u8]> {
    (table == crate::schema::PROPERTIES.name()).then_some(SchemaVersionCell::KEY.as_bytes())
}

/// Whether the row at `key` of `table` is in the digest: every row but
/// the layout version of `properties` (module docs, *Rows, not layout*).
/// The streamed digest calls this only for that table. The in-memory
/// digest applies it to every table, and it keeps every row of every
/// other one.
#[must_use]
pub(crate) fn digests(table: &str, key: &[u8]) -> bool {
    left_out(table) != Some(key)
}

/// The tables digest of `tables` (module docs), rows already in memory.
#[must_use]
pub fn tables_digest_v2(tables: &BTreeMap<&'static str, RawRows>) -> [u8; 32] {
    let mut digest = TablesDigest::new();
    for (name, rows) in tables {
        let digested: Vec<_> = rows.iter().filter(|(key, _)| digests(name, key)).collect();
        digest.table(name, width(digested.len()));
        for (key, value) in digested {
            digest.row(key, value);
        }
    }
    digest.finish()
}

/// The tables digest absorbed as it is read (module docs). The caller
/// gives the tables in name order, each with its digested row count, then
/// that many rows in key order, each passing [`digests`]: the preimage is
/// the module docs' encoding of what it is given, in the order given.
pub struct TablesDigest {
    sponge: Cshake256Stream,
}

impl Default for TablesDigest {
    fn default() -> Self {
        Self::new()
    }
}

impl TablesDigest {
    /// An empty digest under [`TABLES_DIGEST_CUSTOMIZATION`].
    #[must_use]
    pub fn new() -> Self {
        Self {
            sponge: Cshake256Stream::new(TABLES_DIGEST_CUSTOMIZATION),
        }
    }

    /// The next table: its name and how many digested rows follow. A table
    /// with none absorbs nothing (module docs, *Rows, not layout*).
    pub fn table(&mut self, name: &str, rows: u64) {
        if rows == 0 {
            return;
        }
        self.bytes(name.as_bytes());
        self.sponge.update(&rows.to_le_bytes());
    }

    /// The table's next digested row, in key order.
    pub fn row(&mut self, key: &[u8], value: &[u8]) {
        self.bytes(key);
        self.bytes(value);
    }

    /// The digest of everything absorbed.
    #[must_use]
    pub fn finish(self) -> [u8; 32] {
        self.sponge.finalize_32()
    }

    /// `bytes`, length-prefixed.
    fn bytes(&mut self, bytes: &[u8]) {
        self.sponge.update(&width(bytes.len()).to_le_bytes());
        self.sponge.update(bytes);
    }
}

/// A length as the preimage writes it. Every length a process holds fits
/// `u64` on the targets the workspace builds.
fn width(len: usize) -> u64 {
    u64::try_from(len).expect("a length fits u64")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The digest as a held preimage, hashed once, written from the module
    /// docs apart from [`TablesDigest`]: the reference the streamed digest
    /// is held to.
    fn buffered(tables: &BTreeMap<&'static str, RawRows>) -> [u8; 32] {
        fn push_bytes(preimage: &mut Vec<u8>, bytes: &[u8]) {
            preimage.extend_from_slice(&width(bytes.len()).to_le_bytes());
            preimage.extend_from_slice(bytes);
        }
        let mut preimage = Vec::new();
        for (name, rows) in tables {
            let rows: Vec<_> = rows
                .iter()
                .filter(|(key, _)| !(*name == "properties" && key.as_slice() == b"schema_version"))
                .collect();
            if rows.is_empty() {
                continue;
            }
            push_bytes(&mut preimage, name.as_bytes());
            preimage.extend_from_slice(&width(rows.len()).to_le_bytes());
            for (key, value) in rows {
                push_bytes(&mut preimage, key);
                push_bytes(&mut preimage, value);
            }
        }
        shekyl_crypto_hash::cshake256_32(TABLES_DIGEST_CUSTOMIZATION, &preimage)
    }

    /// A table by name, its rows as (key, value) pairs.
    type Table<'a> = (&'static str, &'a [(&'a [u8], &'a [u8])]);

    fn tables(rows: &[Table<'_>]) -> BTreeMap<&'static str, RawRows> {
        rows.iter()
            .map(|(name, rows)| {
                (
                    *name,
                    rows.iter()
                        .map(|(key, value)| (key.to_vec(), value.to_vec()))
                        .collect(),
                )
            })
            .collect()
    }

    /// A store's worth of tables: rows in two tables, the layout version
    /// and one chain-state property.
    fn base() -> BTreeMap<&'static str, RawRows> {
        tables(&[
            ("alpha", &[(b"k1", b"v1"), (b"k2", b"v2")]),
            ("beta", &[(b"k", b"v")]),
            (
                "properties",
                &[
                    (b"schema_version", &[37, 0, 0, 0, 0, 0, 0, 0]),
                    (b"total_burned", &[7, 0, 0, 0, 0, 0, 0, 0]),
                ],
            ),
        ])
    }

    #[test]
    fn the_digest_is_its_known_answer() {
        // Pinned: a change to the encoding or the domain moves it, and is a
        // new domain version (module docs). Computed outside this code, by
        // `scripts/kat/stdlib_cshake.py`'s `cshake256(preimage, 32, b"",
        // TABLES_DIGEST_CUSTOMIZATION)` over the preimage the module docs
        // define for these tables: `alpha`'s two rows, nothing for the
        // empty `beta`, and `properties`' one row past `schema_version`
        // (the sponge shares nothing with the Rust).
        let digest = tables_digest_v2(&tables(&[
            ("alpha", &[(b"k1", b"v1"), (b"k2", b"")]),
            ("beta", &[]),
            (
                "properties",
                &[
                    (b"schema_version", &[37, 0, 0, 0, 0, 0, 0, 0]),
                    (b"total_burned", &[7, 0, 0, 0, 0, 0, 0, 0]),
                ],
            ),
        ]));
        let hex: String = digest.iter().map(|byte| format!("{byte:02x}")).collect();
        assert_eq!(
            hex, "4b699b27a192a6ea2cbaec0beb1d8d803201f912a10791b00b19d7b79dbcaacb",
            "the tables digest's known answer"
        );
    }

    /// Red if [`TablesDigest::table`] absorbs a table with no rows: the
    /// name of a new, empty table would move every trace.
    #[test]
    fn adding_an_empty_table_leaves_the_digest_unchanged() {
        let digest = tables_digest_v2(&base());
        let mut added = base();
        added.insert("gamma", Vec::new());
        assert_eq!(tables_digest_v2(&added), digest, "an empty table added");
        // An empty table and an absent one digest alike.
        let mut emptied = base();
        emptied.insert("beta", Vec::new());
        let mut absent = base();
        absent.remove("beta");
        assert_eq!(tables_digest_v2(&emptied), tables_digest_v2(&absent));
    }

    /// Red if [`digests`] keeps the `schema_version` row: a layout bump
    /// would move every trace.
    #[test]
    fn changing_schema_version_alone_leaves_the_digest_unchanged() {
        let digest = tables_digest_v2(&base());
        for version in [[38, 0, 0, 0, 0, 0, 0, 0], [0; 8]] {
            let mut bumped = base();
            bumped.get_mut("properties").expect("properties")[0].1 = version.to_vec();
            assert_eq!(tables_digest_v2(&bumped), digest, "{version:?}");
        }
        let mut removed = base();
        removed.get_mut("properties").expect("properties").remove(0);
        assert_eq!(tables_digest_v2(&removed), digest, "no schema_version row");
    }

    /// Red if [`digests`] leaves out more than the layout version, if a
    /// row's count, key or value leaves the preimage, or if a table whose
    /// only row is removed still absorbs its rows.
    #[test]
    fn adding_changing_or_removing_any_row_in_any_table_changes_the_digest() {
        let digest = tables_digest_v2(&base());
        let base_tables: Vec<&'static str> = base().keys().copied().collect();
        let mut moved = Vec::new();
        for name in &base_tables {
            let rows = base()[name].clone();
            for (index, (key, value)) in rows.iter().enumerate() {
                if !digests(name, key) {
                    continue;
                }
                let mut changed_value = base();
                changed_value.get_mut(name).expect("table")[index].1 =
                    [value.as_slice(), b"x"].concat();
                moved.push((format!("{name}: {key:?}'s value changed"), changed_value));
                let mut changed_key = base();
                changed_key.get_mut(name).expect("table")[index].0 =
                    [key.as_slice(), b"x"].concat();
                moved.push((format!("{name}: {key:?}'s key changed"), changed_key));
                let mut removed = base();
                removed.get_mut(name).expect("table").remove(index);
                moved.push((format!("{name}: {key:?} removed"), removed));
            }
            let mut added = base();
            added
                .get_mut(name)
                .expect("table")
                .push((b"zz".to_vec(), b"v".to_vec()));
            moved.push((format!("{name}: a row added"), added));
        }
        // A row in a table that had none, and a table's only row removed.
        let mut new_table = base();
        new_table.insert("gamma", vec![(b"k".to_vec(), b"v".to_vec())]);
        moved.push(("a row in a new table".into(), new_table));
        let mut only = base();
        only.get_mut("beta").expect("beta").clear();
        moved.push(("beta's only row removed".into(), only));
        // The boundary between a key and its value is in the preimage.
        let mut boundary = base();
        boundary.get_mut("alpha").expect("alpha")[0] = (b"k1v".to_vec(), b"1".to_vec());
        moved.push(("a key's last byte moved into its value".into(), boundary));
        // A property other than the layout version is a row.
        let mut burned = base();
        burned.get_mut("properties").expect("properties")[1].1 = vec![8, 0, 0, 0, 0, 0, 0, 0];
        moved.push(("total_burned changed".into(), burned));
        for (what, other) in &moved {
            assert_ne!(tables_digest_v2(other), digest, "{what}");
        }
        assert_eq!(tables_digest_v2(&base()), digest, "deterministic");
    }

    /// Red if a table's name leaves the preimage: the same row in two
    /// tables would be one fact.
    #[test]
    fn moving_a_row_from_one_table_to_another_changes_the_digest() {
        let digest = tables_digest_v2(&base());
        let mut moved = base();
        let row = moved.get_mut("alpha").expect("alpha").remove(0);
        moved.get_mut("beta").expect("beta").insert(0, row);
        assert_ne!(
            tables_digest_v2(&moved),
            digest,
            "a row moved alpha -> beta"
        );
        // Into a table that held none, and with no row count changing.
        let mut whole = base();
        let rows = whole.remove("beta").expect("beta");
        whole.insert("gamma", rows);
        assert_ne!(
            tables_digest_v2(&whole),
            digest,
            "beta's rows moved to gamma"
        );
    }

    #[test]
    fn the_streamed_digest_is_the_buffered_one() {
        let large: Vec<(Vec<u8>, Vec<u8>)> = (0..300u32)
            .map(|i| {
                (
                    i.to_be_bytes().to_vec(),
                    vec![u8::try_from(i % 256).expect("a byte"); 200],
                )
            })
            .collect();
        let cases = [
            BTreeMap::new(),
            base(),
            tables(&[("alpha", &[(b"k1", b"v1"), (b"k2", b"")]), ("beta", &[])]),
            tables(&[("alpha", &[(b"", b"")]), ("gamma", &[(b"k", b"v")])]),
            tables(&[("properties", &[(b"schema_version", b"x")])]),
            BTreeMap::from([("large", large.clone()), ("other", large)]),
        ];
        for case in &cases {
            assert_eq!(tables_digest_v2(case), buffered(case), "{:?}", case.keys());
        }
    }

    /// The store streams one table per catalogued target in name order, and
    /// `table_rows` keys its map by name: the two agree only if no name is
    /// catalogued twice.
    #[test]
    fn every_table_is_catalogued_once() {
        let mut names: Vec<&str> = crate::schema::undo_targets()
            .iter()
            .map(|target| target.name())
            .collect();
        let all = names.len();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all, "a table name is catalogued twice");
    }

    /// The row left out is the store's own layout cell, by its table's and
    /// its key's names: a rename of either cannot leave the version in,
    /// and no other table loses a row.
    #[test]
    fn the_row_left_out_is_the_layout_version() {
        let properties = crate::schema::PROPERTIES.name();
        assert!(!digests(properties, SchemaVersionCell::KEY.as_bytes()));
        for cell in crate::codec::PROPERTY_CELLS {
            assert_eq!(
                digests(properties, cell.key.as_bytes()),
                cell.key != SchemaVersionCell::KEY,
                "{}",
                cell.key
            );
        }
        for target in crate::schema::undo_targets() {
            if target.name() != properties {
                assert!(
                    digests(target.name(), SchemaVersionCell::KEY.as_bytes()),
                    "{}",
                    target.name()
                );
            }
        }
    }

    #[test]
    fn the_domain_is_its_own() {
        // Its own customization, not the store's other digest's.
        assert_ne!(
            TABLES_DIGEST_CUSTOMIZATION,
            crate::digest_v0::OUTER_CUSTOMIZATION
        );
    }
}
