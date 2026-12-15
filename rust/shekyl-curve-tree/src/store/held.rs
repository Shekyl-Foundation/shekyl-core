// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! The capture table, held in memory and read whole at spend (`CA-7`).
//!
//! A keyed read's time follows the key: where it sits in the table's B-tree,
//! and whether the row is there at all. At spend the key is the spent
//! output's chunk, so a keyed read of the capture table leaks the output's
//! position (the 2026-12-04 sub-step diagnostic put 12.9 of the newest
//! edge's 13.3 µs in the keyed reads, and a 1.4 µs difference between two
//! runs of present rows at opposite ends of the tree). Rick ruled the fix on
//! 2026-12-04: hold every row spend-time assembly reads, and read all of them
//! on every spend by a fixed pattern.
//!
//! [`HeldCaptures`] is that copy. The store owns it beside the table and
//! changes it only after a write to the table commits, in the same store
//! method, so no writer can change one without the other; it is loaded from
//! the table when the store opens. The spend reads it with
//! [`HeldCaptures::select`]: one pass per layer per batch over every held
//! record, each compared with every input's key.

use subtle::{Choice, ConditionallySelectable, ConstantTimeEq};

use super::redb_backend::{CapturedChunk, StoreError};
use crate::client::{CAPTURED_IDENTITY_BYTES, NODE_CHILD_BYTES};
use shekyl_fcmp::tree::chunk_width;
use shekyl_fcmp::MAX_TREE_DEPTH;

/// The bytes a captured body at `layer` holds: a layer-0 body is one full
/// leaf chunk of identities (`O ‖ C ‖ CM.x` per leaf), a body at layer 1 and
/// above one full node chunk of children. Every body is this width, whatever
/// the chunk's fill: the store refuses any other before it writes.
pub(crate) fn captured_body_width(layer: u8) -> usize {
    if layer == 0 {
        chunk_width(0) * CAPTURED_IDENTITY_BYTES
    } else {
        chunk_width(layer) * NODE_CHILD_BYTES
    }
}

/// One layer's held bodies: `end_leafs` ascending, and `bodies` holding the
/// body for `end_leafs[i]` at `i * width`, all contiguous so the spend's pass
/// streams them once.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct HeldLayer {
    end_leafs: Vec<u64>,
    bodies: Vec<u8>,
}

/// What [`HeldCaptures::select`] gives one input at one layer: the body held
/// at its key, all zeros when none is, and whether one is.
#[derive(Clone, Debug)]
pub(crate) struct HeldBody {
    /// One full body width ([`captured_body_width`]).
    pub(crate) body: Vec<u8>,
    /// Whether the layer holds a body at the input's key.
    pub(crate) held: Choice,
}

/// Every captured body, by layer, as the capture table holds them.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct HeldCaptures {
    /// Indexed by layer.
    layers: Vec<HeldLayer>,
}

impl HeldCaptures {
    /// The held set for these table rows, each `(end_leaf, chunks)`.
    ///
    /// # Errors
    ///
    /// [`StoreError::CorruptMeta`] when a stored body is not its layer's
    /// width, or its layer is not below [`MAX_TREE_DEPTH`]: the store writes
    /// no such row.
    pub(crate) fn from_rows<I>(rows: I) -> Result<Self, StoreError>
    where
        I: IntoIterator<Item = (u64, Vec<CapturedChunk>)>,
    {
        let mut held = Self::default();
        for (end_leaf, chunks) in rows {
            for chunk in &chunks {
                if chunk.layer >= MAX_TREE_DEPTH {
                    return Err(StoreError::CorruptMeta(
                        "a stored capture is above the tree's deepest layer",
                    ));
                }
                if chunk.bytes.len() != captured_body_width(chunk.layer) {
                    return Err(StoreError::CorruptMeta(
                        "a stored capture body is not its layer's width",
                    ));
                }
            }
            held.merge(end_leaf, &chunks);
        }
        Ok(held)
    }

    /// Add `chunks` at `end_leaf`, as the table's merge just did: a layer
    /// already held there is kept (the merge refused different bytes before
    /// it committed, so they are the same bytes).
    ///
    /// The caller has checked each body's width
    /// ([`check_capture_widths`]).
    pub(crate) fn merge(&mut self, end_leaf: u64, chunks: &[CapturedChunk]) {
        for chunk in chunks {
            let width = captured_body_width(chunk.layer);
            debug_assert_eq!(chunk.bytes.len(), width, "the caller checked the width");
            let layer = usize::from(chunk.layer);
            if self.layers.len() <= layer {
                self.layers.resize_with(layer + 1, HeldLayer::default);
            }
            let held = &mut self.layers[layer];
            match held.end_leafs.binary_search(&end_leaf) {
                Ok(at) => debug_assert_eq!(
                    &held.bodies[at * width..(at + 1) * width],
                    chunk.bytes.as_slice(),
                    "the table's merge refuses different bytes"
                ),
                Err(at) => {
                    held.end_leafs.insert(at, end_leaf);
                    let tail = held.bodies.split_off(at * width);
                    held.bodies.extend_from_slice(&chunk.bytes);
                    held.bodies.extend_from_slice(&tail);
                }
            }
        }
    }

    /// Drop the bodies at `end_leaf` in each of `layers`, as the table's
    /// release just did. A layer that holds nothing there is left alone.
    pub(crate) fn remove_layers(&mut self, end_leaf: u64, layers: &[u8]) {
        for layer in layers {
            let width = captured_body_width(*layer);
            let Some(held) = self.layers.get_mut(usize::from(*layer)) else {
                continue;
            };
            if let Ok(at) = held.end_leafs.binary_search(&end_leaf) {
                held.end_leafs.remove(at);
                held.bodies.drain(at * width..(at + 1) * width);
            }
        }
    }

    /// Drop every layer's body at `end_leaf`, as the test writers that
    /// delete or replace a whole row just did.
    #[cfg(test)]
    pub(crate) fn remove_row(&mut self, end_leaf: u64) {
        let layers: Vec<u8> = (0..self.layers.len())
            .map(|layer| u8::try_from(layer).expect("a layer fits u8"))
            .collect();
        self.remove_layers(end_leaf, &layers);
    }

    /// Drop every body whose `end_leaf` is at or above `pos`, as the
    /// table's truncation just did.
    pub(crate) fn truncate_from(&mut self, pos: u64) {
        for layer in 0..self.layers.len() {
            let width = captured_body_width(u8::try_from(layer).expect("a layer fits u8"));
            let held = &mut self.layers[layer];
            let keep = held.end_leafs.partition_point(|end_leaf| *end_leaf < pos);
            held.end_leafs.truncate(keep);
            held.bodies.truncate(keep * width);
        }
    }

    /// Drop everything, as the table's clear just did.
    pub(crate) fn clear(&mut self) {
        self.layers.clear();
    }

    /// The body at each target's key at `layer`, by a fixed pattern.
    ///
    /// One pass over every body held at `layer`, in key order, whatever the
    /// targets. Each body is compared with every target, and folded into
    /// that target's output under a mask, across its full width. There is no
    /// early exit and nothing is indexed by a target. So the work is the
    /// number of held bodies times the number of targets, which is the
    /// wallet's state and the batch's size, never where the spent outputs
    /// sit (Rick, 2026-12-04: one pass per batch, not one per input; each
    /// body is read from memory once and stays in cache for the targets).
    pub(crate) fn select(&self, layer: u8, targets: &[u64]) -> Vec<HeldBody> {
        let width = captured_body_width(layer);
        let mut out: Vec<HeldBody> = targets
            .iter()
            .map(|_| HeldBody {
                body: vec![0u8; width],
                held: Choice::from(0),
            })
            .collect();
        // Whether a layer holds anything is the wallet's state, the same for
        // every target.
        let Some(held) = self.layers.get(usize::from(layer)) else {
            return out;
        };
        for (end_leaf, body) in held.end_leafs.iter().zip(held.bodies.chunks_exact(width)) {
            for (target, slot) in targets.iter().zip(out.iter_mut()) {
                let hit = end_leaf.ct_eq(target);
                let mask = u8::conditional_select(&0, &u8::MAX, hit);
                for (kept, offered) in slot.body.iter_mut().zip(body) {
                    *kept ^= mask & (*kept ^ *offered);
                }
                slot.held |= hit;
            }
        }
        out
    }

    /// Every `(end_leaf, layer)` held, without its body: what the sweep
    /// compares with what the wallet's outputs are due.
    pub(crate) fn keys(&self) -> Vec<(u64, u8)> {
        let mut keys = Vec::new();
        for (layer, held) in self.layers.iter().enumerate() {
            let layer = u8::try_from(layer).expect("a layer fits u8");
            keys.extend(held.end_leafs.iter().map(|end_leaf| (*end_leaf, layer)));
        }
        keys
    }

    /// The held set as table rows, `(end_leaf, chunks)` in key order with
    /// each row's chunks in layer order, as the table holds them: the
    /// mirror tests compare the two.
    #[cfg(test)]
    pub(crate) fn rows(&self) -> Vec<(u64, Vec<CapturedChunk>)> {
        let mut rows: std::collections::BTreeMap<u64, Vec<CapturedChunk>> =
            std::collections::BTreeMap::new();
        for (layer, held) in self.layers.iter().enumerate() {
            let layer = u8::try_from(layer).expect("a layer fits u8");
            let width = captured_body_width(layer);
            for (end_leaf, body) in held.end_leafs.iter().zip(held.bodies.chunks_exact(width)) {
                rows.entry(*end_leaf).or_default().push(CapturedChunk {
                    layer,
                    bytes: body.to_vec(),
                });
            }
        }
        rows.into_iter().collect()
    }
}

/// Refuse a capture offered at a width its layer does not hold, before
/// anything is written: the held set and the spend's pass take every body at
/// its layer's full width.
///
/// # Errors
///
/// [`StoreError::CaptureNotFullWidth`] naming the first such chunk.
pub(crate) fn check_capture_widths(
    end_leaf: u64,
    chunks: &[CapturedChunk],
) -> Result<(), StoreError> {
    for chunk in chunks {
        if chunk.bytes.len() != captured_body_width(chunk.layer) {
            return Err(StoreError::CaptureNotFullWidth {
                end_leaf,
                layer: chunk.layer,
                len: chunk.bytes.len(),
            });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(layer: u8, fill: u8) -> CapturedChunk {
        CapturedChunk {
            layer,
            bytes: vec![fill; captured_body_width(layer)],
        }
    }

    /// Each target gets the body at its key, zeros and not-held when there
    /// is none, whichever order the targets come in and however many share
    /// a key.
    #[test]
    fn select_gives_each_target_its_own_body() {
        let mut held = HeldCaptures::default();
        held.merge(37, &[body(0, 1)]);
        held.merge(75, &[body(0, 2), body(1, 3)]);
        held.merge(113, &[body(0, 4)]);

        let got = held.select(0, &[113, 50, 37, 113]);
        let width = captured_body_width(0);
        let expect = [
            (vec![4u8; width], true),
            (vec![0u8; width], false),
            (vec![1u8; width], true),
            (vec![4u8; width], true),
        ];
        for (slot, (body, is_held)) in got.iter().zip(expect) {
            assert_eq!(slot.body, body);
            assert_eq!(bool::from(slot.held), is_held);
        }

        let layer_one = held.select(1, &[75, 37]);
        assert_eq!(layer_one[0].body, vec![3u8; captured_body_width(1)]);
        assert!(bool::from(layer_one[0].held));
        assert!(!bool::from(layer_one[1].held));
        assert_eq!(layer_one[1].body, vec![0u8; captured_body_width(1)]);

        let empty_layer = held.select(2, &[75]);
        assert!(!bool::from(empty_layer[0].held));
        assert_eq!(empty_layer[0].body, vec![0u8; captured_body_width(2)]);
    }

    /// Removing a row, truncating and clearing leave exactly what the table
    /// keeps, and an insert between held keys keeps the bodies beside their
    /// keys.
    #[test]
    fn the_held_set_follows_each_write() {
        let mut held = HeldCaptures::default();
        held.merge(113, &[body(0, 4)]);
        held.merge(37, &[body(0, 1)]);
        held.merge(75, &[body(0, 2), body(1, 3)]);
        assert_eq!(
            held.rows(),
            vec![
                (37, vec![body(0, 1)]),
                (75, vec![body(0, 2), body(1, 3)]),
                (113, vec![body(0, 4)]),
            ]
        );

        held.remove_row(75);
        assert_eq!(
            held.rows(),
            vec![(37, vec![body(0, 1)]), (113, vec![body(0, 4)])]
        );

        held.merge(75, &[body(1, 3)]);
        held.truncate_from(76);
        assert_eq!(
            held.rows(),
            vec![(37, vec![body(0, 1)]), (75, vec![body(1, 3)])]
        );

        held.truncate_from(75);
        assert_eq!(held.rows(), vec![(37, vec![body(0, 1)])]);

        held.clear();
        assert!(held.rows().is_empty());
    }

    /// A body at any width but its layer's is refused before a write, and
    /// a stored one fails the load.
    #[test]
    fn a_body_not_at_its_layers_width_is_refused() {
        let short = CapturedChunk {
            layer: 1,
            bytes: vec![0u8; captured_body_width(1) - 1],
        };
        match check_capture_widths(683, std::slice::from_ref(&short)) {
            Err(StoreError::CaptureNotFullWidth {
                end_leaf,
                layer,
                len,
            }) => {
                assert_eq!((end_leaf, layer, len), (683, 1, captured_body_width(1) - 1));
            }
            other => panic!("expected CaptureNotFullWidth, got {other:?}"),
        }
        assert!(check_capture_widths(683, &[body(0, 0), body(1, 0)]).is_ok());
        assert!(matches!(
            HeldCaptures::from_rows([(683, vec![short])]),
            Err(StoreError::CorruptMeta(_))
        ));
        assert!(matches!(
            HeldCaptures::from_rows([(683, vec![body(MAX_TREE_DEPTH, 0)])]),
            Err(StoreError::CorruptMeta(_))
        ));
    }

    /// CA-7's spend-read cost (`CA7_STORAGE_FIX_DESIGN_2026-12-04.md` §8):
    /// the time of one spend's pass over a held set, one input against a
    /// batch, at a wallet's size. Not a timing-leak session: [`select`] does
    /// the same work for any targets, so the figure is a cost, run in the
    /// registered sessions at the fix (shekyl-dev
    /// `claude/CA7_TIMING_REGISTRATION_FIX_<date>.md`):
    ///
    /// ```text
    /// CA7_LEAVES=L CA7_OWNED=N CA7_BATCH=K CA7_SPENDS=S CA7_SEED=X CA7_OUT=DIR \
    ///   cargo test --release --locked -p shekyl-curve-tree --lib \
    ///   ca7_spend_read_cost -- --ignored --nocapture --test-threads=1
    /// ```
    ///
    /// `N` owned positions, uniform over `L` leaves from seed `X`, give the
    /// held set: one full-width body per distinct closed chunk on their
    /// paths, counting a shared chunk once, at the bytes the store holds
    /// (the bytes are filler; [`select`]'s work does not follow them). Each
    /// spend selects at every layer `0 .. layer_count_for_leaves(L)`, as
    /// the assembler does, for one input and for `K` inputs, alternating,
    /// `S` spends each.
    ///
    /// [`select`]: HeldCaptures::select
    #[test]
    #[ignore = "a CA-7 cost measurement only (shekyl-dev claude/CA7_TIMING_REGISTRATION_FIX_<date>.md)"]
    fn ca7_spend_read_cost() {
        use std::collections::BTreeMap;
        use std::time::Instant;

        use rand_chacha::{
            rand_core::{RngCore, SeedableRng},
            ChaCha20Rng,
        };
        use shekyl_fcmp::tree::{chunk_width, layer_count_for_leaves};

        let var = |name: &str| -> u64 {
            std::env::var(name)
                .unwrap_or_else(|_| panic!("{name} is required"))
                .parse()
                .unwrap_or_else(|_| panic!("{name} is a number"))
        };
        let leaves = var("CA7_LEAVES");
        let owned = var("CA7_OWNED");
        let batch = usize::try_from(var("CA7_BATCH")).expect("a batch fits usize");
        let spends = usize::try_from(var("CA7_SPENDS")).expect("a count fits usize");
        let seed = var("CA7_SEED");
        let out = std::path::PathBuf::from(std::env::var("CA7_OUT").expect("CA7_OUT is required"));
        assert!(leaves > 0 && owned > 0 && batch > 0 && spends > 0);
        std::fs::create_dir_all(&out).expect("the output directory");

        let depth = layer_count_for_leaves(leaves);
        let span = |layer: u8| -> u64 {
            (0..=layer)
                .map(|l| u64::try_from(chunk_width(l)).expect("a width fits u64"))
                .product()
        };
        let end_leaf = |position: u64, layer: u8| {
            let s = span(layer);
            (position / s) * s + s - 1
        };

        let mut rng = ChaCha20Rng::seed_from_u64(seed);
        let positions: Vec<u64> = (0..owned).map(|_| rng.next_u64() % leaves).collect();
        // Rows in ascending end leaf, so each body lands at its layer's end.
        let mut rows: BTreeMap<u64, Vec<CapturedChunk>> = BTreeMap::new();
        for &position in &positions {
            for layer in 0..depth {
                let end = end_leaf(position, layer);
                // A chunk past the drained leaves is open: never captured.
                if end >= leaves {
                    continue;
                }
                let row = rows.entry(end).or_default();
                if row.iter().all(|c| c.layer != layer) {
                    row.push(body(layer, end.to_le_bytes()[0] ^ layer));
                }
            }
        }
        let started = Instant::now();
        let held = HeldCaptures::from_rows(rows).expect("full-width bodies");
        let built = started.elapsed().as_secs_f64();
        let records: Vec<usize> = held.layers.iter().map(|l| l.end_leafs.len()).collect();
        let bytes: usize = held.layers.iter().map(|l| l.bodies.len()).sum();

        let pick = |rng: &mut ChaCha20Rng, k: usize| -> Vec<Vec<u64>> {
            let chosen: Vec<u64> = (0..k)
                .map(|_| {
                    let at = usize::try_from(rng.next_u64() % owned).expect("an index fits usize");
                    positions[at]
                })
                .collect();
            (0..depth)
                .map(|layer| chosen.iter().map(|p| end_leaf(*p, layer)).collect())
                .collect()
        };
        let mut one = Vec::with_capacity(spends);
        let mut many = Vec::with_capacity(spends);
        let mut csv = String::from("spend,inputs,seconds\n");
        for s in 0..2 * spends {
            let k = if s % 2 == 0 { 1 } else { batch };
            let targets = pick(&mut rng, k);
            let t0 = Instant::now();
            for (layer, layer_targets) in (0..depth).zip(&targets) {
                std::hint::black_box(held.select(layer, layer_targets));
            }
            let took = t0.elapsed().as_secs_f64();
            csv.push_str(&format!("{},{k},{took:.9}\n", s / 2));
            if s % 2 == 0 {
                one.push(took);
            } else {
                many.push(took);
            }
        }
        let quantile = |v: &mut Vec<f64>, q: usize| -> f64 {
            v.sort_by(f64::total_cmp);
            v[(v.len() - 1) * q / 100]
        };
        let line = |label: &str, v: &mut Vec<f64>| {
            format!(
                "{label:<10} spends={} median_ms={:.3} p10_ms={:.3} p90_ms={:.3}\n",
                v.len(),
                quantile(v, 50) * 1e3,
                quantile(v, 10) * 1e3,
                quantile(v, 90) * 1e3,
            )
        };
        let mut report = format!(
            "spend read: leaves {leaves}; layers selected 0..{depth}; owned {owned}; seed {seed}; \
             held records per layer {records:?}; held bytes {bytes}; built in {built:.1} s\n"
        );
        report.push_str(&line("1 input", &mut one));
        report.push_str(&line(&format!("{batch} inputs"), &mut many));
        report.push_str(&format!(
            "batch / one (medians): {:.2}\n",
            quantile(&mut many, 50) / quantile(&mut one, 50)
        ));
        print!("{report}");
        std::fs::write(out.join("spend_read_cost.txt"), report).expect("the report");
        std::fs::write(out.join("spend_read_cost.csv"), csv).expect("the samples");
    }
}
