// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CA-7 measurement (Rick, 2026-11-30): what holding every owned output's
//! capture records in memory, and reading all of them on every spend, would
//! cost, against the one-record read the wallet does today.
//!
//! The records are the capture table's (`captured_chunks`): one row per
//! closed chunk, keyed by the chunk's end leaf, holding per layer the chunk's
//! bytes: layer 0 is `SELENE_CHUNK_WIDTH` sibling identities of
//! `CAPTURED_IDENTITY_BYTES` (96) each; layer `L >= 1` is `chunk_width(L)`
//! children of 32 bytes. A spend's path reads, for each layer `0 .. depth-1`,
//! the chunk covering its position.
//!
//! - **Memory:** the distinct `(layer, chunk)` records a set of owned
//!   positions needs, counting a chunk two owned outputs share once.
//! - **All-records read:** a constant-time pass over every held record of
//!   each layer, selecting the spent output's chunk into a buffer with
//!   `subtle` (no early exit, no index by the position).
//! - **Today:** one redb read per layer, of the row at the covering chunk's
//!   end leaf, from a table of the same rows.
//!
//! Positions are synthetic, uniform over the tree's leaves (outputs received
//! over time land anywhere in the chain's leaves), from a fixed seed. Nothing
//! here proves or verifies; the bytes are filler of the real sizes.
//!
//! `cargo run --release -p shekyl-curve-tree --example ca7_capture_read -- <leaves> <owned>...`

use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

use redb::{Database, ReadableDatabase, TableDefinition};
use shekyl_fcmp::tree::{chunk_width, layer_count_for_leaves, SELENE_CHUNK_WIDTH};
use subtle::{ConditionallySelectable, ConstantTimeEq};

const IDENTITY_BYTES: usize = 96;
const CHILD_BYTES: usize = 32;
const TABLE: TableDefinition<u64, &[u8]> = TableDefinition::new("captured_chunks");

/// One layer's held records: the layer, and its `(end leaf, body)` pairs.
type LayerRecords = (u8, Vec<(u64, Vec<u8>)>);

fn body_len(layer: u8) -> usize {
    if layer == 0 {
        SELENE_CHUNK_WIDTH * IDENTITY_BYTES
    } else {
        chunk_width(layer) * CHILD_BYTES
    }
}

/// Leaves spanned by one layer-`layer` chunk.
fn span(layer: u8) -> u64 {
    (0..=layer).map(|l| chunk_width(l) as u64).product()
}

fn end_leaf(position: u64, layer: u8) -> u64 {
    let s = span(layer);
    (position / s) * s + s - 1
}

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn main() {
    let args: Vec<u64> = std::env::args()
        .skip(1)
        .map(|a| a.parse().expect("a number"))
        .collect();
    let (leaves, owned_counts) = args.split_first().expect("usage: <leaves> <owned>...");
    let leaves = *leaves;
    let depth = layer_count_for_leaves(leaves);
    let path_layers: Vec<u8> = (0..depth.saturating_sub(1)).collect();
    let per_path: usize = path_layers.iter().map(|&l| body_len(l)).sum();
    println!(
        "leaves={leaves} depth={depth} path layers={path_layers:?} bytes per unshared path={per_path}"
    );
    println!("owned,worst_bytes,distinct_records,shared_bytes,allread_us_median,allread_us_p90,today_us_median,today_us_p90");

    for &owned in owned_counts {
        let mut rng = Rng(0x5eed_ca70_0000 ^ owned);
        let positions: Vec<u64> = (0..owned).map(|_| rng.next() % leaves).collect();

        // Memory: the distinct records, per layer.
        let mut held: BTreeMap<u8, BTreeSet<u64>> = BTreeMap::new();
        for &p in &positions {
            for &l in &path_layers {
                held.entry(l).or_default().insert(end_leaf(p, l));
            }
        }
        let distinct: usize = held.values().map(BTreeSet::len).sum();
        let shared_bytes: usize = held.iter().map(|(l, s)| s.len() * body_len(*l)).sum();
        let worst_bytes = per_path * usize::try_from(owned).expect("a count fits usize");

        // The in-memory form: per layer, (key, body) pairs.
        let memory: Vec<LayerRecords> = held
            .iter()
            .map(|(l, keys)| {
                let rows = keys
                    .iter()
                    .map(|k| (*k, vec![k.to_le_bytes()[0] ^ *l; body_len(*l)]))
                    .collect();
                (*l, rows)
            })
            .collect();

        // All-records read: constant-time select over every held record.
        let spends = 51;
        let mut allread = Vec::with_capacity(spends);
        let mut sink = 0u8;
        for s in 0..spends {
            let target = positions[(s * 7919) % positions.len()];
            let t0 = Instant::now();
            for (l, rows) in &memory {
                let want = end_leaf(target, *l);
                let mut out = vec![0u8; body_len(*l)];
                for (key, body) in rows {
                    let hit = key.ct_eq(&want);
                    for (o, b) in out.iter_mut().zip(body) {
                        o.conditional_assign(b, hit);
                    }
                }
                sink ^= out[0];
            }
            allread.push(t0.elapsed().as_secs_f64() * 1e6);
        }

        // Today: one redb read per layer from a table of the same rows.
        let dir = tempfile::tempdir().expect("a temp dir");
        let db = Database::create(dir.path().join("c.redb")).expect("the db");
        {
            let txn = db.begin_write().expect("a write");
            {
                let mut table = txn.open_table(TABLE).expect("the table");
                // One row per end leaf, holding every layer's chunk ending there
                // (the capture table merges layers into one row).
                let mut rows: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
                for (l, keys) in &held {
                    for k in keys {
                        rows.entry(*k).or_default().extend(vec![*l; body_len(*l)]);
                    }
                }
                for (k, v) in &rows {
                    table.insert(k, v.as_slice()).expect("an insert");
                }
            }
            txn.commit().expect("the commit");
        }
        let mut today = Vec::with_capacity(spends);
        for s in 0..spends {
            let target = positions[(s * 104_729) % positions.len()];
            let t0 = Instant::now();
            let txn = db.begin_read().expect("a read");
            let table = txn.open_table(TABLE).expect("the table");
            for &l in &path_layers {
                let v = table
                    .get(end_leaf(target, l))
                    .expect("a get")
                    .expect("the row");
                sink ^= v.value()[0];
            }
            today.push(t0.elapsed().as_secs_f64() * 1e6);
        }

        let p90 = |v: &Vec<f64>| {
            let mut w = v.clone();
            w.sort_by(|a, b| a.partial_cmp(b).unwrap());
            w[w.len() * 9 / 10]
        };
        println!(
            "{owned},{worst_bytes},{distinct},{shared_bytes},{:.0},{:.0},{:.1},{:.1}",
            median(allread.clone()),
            p90(&allread),
            median(today.clone()),
            p90(&today)
        );
        std::hint::black_box(sink);
    }
}
