// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CA-7: does the time the wallet takes to assemble a spend's membership
//! path depend on where the spent output sits, or on how full its chunks
//! are? (`docs/design/CRYPTO_AUDIT.md` §7.)
//!
//! An ignored test, run only for a registered session (shekyl-dev
//! `claude/CA7_TIMING_REGISTRATION_<date>.md`; the 2026-12-04 registration
//! is the first with every leaf owned and class `R`):
//!
//! ```text
//! CA7_SAMPLES=N CA7_SEED=S CA7_SPIN_NS=NS CA7_OUT=DIR \
//!   cargo test --release --locked -p shekyl-curve-tree --lib \
//!   ca7_assembly_timing -- --ignored --nocapture --test-threads=1
//! ```
//!
//! # What is timed
//!
//! [`CurveTreeClient::assemble_paths`] for one input, from the capture table
//! and the frontier snapshot: the spent output's lookup among the owned
//! positions, every layer's source read and selected and its members
//! converted, the leaf chunk's row slots, each slot's key-image generator.
//! Each call is timed alone. Every leaf is owned, as a wallet holding many
//! outputs, so the lookup scans 9,615 positions.
//!
//! # The tree and the classes
//!
//! 9,615 leaves, all coinbase, so drain order is gindex order: 253 full leaf
//! chunks and a one-leaf newest chunk, depth 3. Layer-1 nodes 0 to 13 (18
//! leaf chunks each) have closed; layer-1 node 14 is open.
//! - `A`: position 0 (first leaf of a full, closed chunk under a closed node);
//! - `M`: position 18;
//! - `B`: position 37 (last leaf of that chunk);
//! - `P`: position 9,614, the one-leaf newest chunk, open at layers 0 and 1;
//! - `R`: position 9,575, the last leaf under the last closed layer-1 node,
//!   so its path is closed at every layer like `A`'s, and it is the 9,576th
//!   of the wallet's outputs by position where `A` is the first. The tree is
//!   that size so a lookup that stopped at the spent output would show.
//!
//! Lines as the prover's harness (`shekyl-fcmp/examples/ca7_position_timing.rs`):
//! pass `A-vs-B`, `A-vs-P` and `A-vs-R`, information `A-vs-M`, null `A-vs-A`, positive
//! control `A-vs-A+spin`; Welch's t raw and with each class's slowest 1 %
//! cropped, threshold 4.5.

#![allow(clippy::cast_precision_loss)]

use std::time::{Duration, Instant};

use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use shekyl_types::BlockCount;

use super::super::test_fixtures::{ingest_outputs_at, raw_outputs_at};
use super::super::{BlockLeaves, TxLeafInputs};
use super::{lock_count, reference_at};
use crate::types::{AssembleInput, BlockHeight};
use crate::CurveTreeClient;
use shekyl_fcmp::tree::{HELIOS_CHUNK_WIDTH, SELENE_CHUNK_WIDTH};

const DUDECT_T_THRESHOLD: f64 = 4.5;
const TAIL_CROP_PERCENT: usize = 1;

/// The layer-1 nodes that have closed.
const CLOSED_NODES: usize = 14;

/// `CLOSED_NODES` full layer-1 nodes, one full leaf chunk more, and one leaf.
const LEAVES: usize = (CLOSED_NODES * HELIOS_CHUNK_WIDTH + 1) * SELENE_CHUNK_WIDTH + 1;

fn env(name: &str) -> u64 {
    std::env::var(name)
        .unwrap_or_else(|_| panic!("{name} is required"))
        .parse()
        .unwrap_or_else(|_| panic!("{name} is a number"))
}

/// The tree, every leaf drained, and the tip it drained at.
fn tree() -> (CurveTreeClient, BlockHeight) {
    let mut client = CurveTreeClient::new();
    let per_block = SELENE_CHUNK_WIDTH - 1;
    let mut counts = vec![per_block; LEAVES / per_block];
    if !LEAVES.is_multiple_of(per_block) {
        counts.push(LEAVES % per_block);
    }
    for (height, n) in counts.iter().enumerate() {
        let height = u64::try_from(height).expect("a height fits u64");
        ingest_outputs_at(&mut client, height, &raw_outputs_at(height, *n));
    }
    let last = BlockHeight::from_raw(u64::try_from(counts.len() - 1).expect("fits u64"));
    let tip = last + lock_count() + BlockCount::ONE;
    let empty: Vec<TxLeafInputs<'_>> = Vec::new();
    for height in (last + BlockCount::ONE).ordinals_until(tip + BlockCount::ONE) {
        client
            .ingest_block(BlockLeaves {
                height,
                txs: &empty,
            })
            .expect("an empty block ingests");
    }
    assert_eq!(
        client.drained_leaf_count(tip),
        LEAVES,
        "every leaf has drained"
    );
    (client, tip)
}

/// Every drained leaf as an input, in position order.
fn inputs_at(client: &CurveTreeClient, tip: BlockHeight) -> Vec<AssembleInput> {
    crate::recon::drained_sorted(&client.entries, tip - BlockCount::ONE)
        .into_iter()
        .map(|e| AssembleInput {
            gindex: e.gindex,
            output_key: e.identity.output_key,
            commitment: e
                .identity
                .commitment
                .expect("a drained leaf carries a commitment"),
        })
        .collect()
}

/// `classes` class indexes, each exactly `per_class` times, in an order
/// drawn by `rng`: every class gets its full count, and the interleaving
/// stays random. A Fisher-Yates shuffle with an unbiased draw.
fn balanced_schedule(rng: &mut ChaCha20Rng, classes: usize, per_class: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..classes)
        .flat_map(|c| std::iter::repeat_n(c, per_class))
        .collect();
    for i in (1..order.len()).rev() {
        order.swap(i, below(rng, i + 1));
    }
    order
}

/// A draw uniform on `0..n`, `n > 0`: a value in the top partial block of
/// `u64` is drawn again, so no index is favoured.
fn below(rng: &mut ChaCha20Rng, n: usize) -> usize {
    let n = n as u64;
    let zone = u64::MAX - u64::MAX % n;
    loop {
        let v = rng.next_u64();
        if v < zone {
            return usize::try_from(v % n).expect("an index below n fits usize");
        }
    }
}

fn spin(ns: u64) {
    let until = Instant::now() + Duration::from_nanos(ns);
    while Instant::now() < until {
        std::hint::spin_loop();
    }
}

fn welch_t(a: &[f64], b: &[f64]) -> f64 {
    let mean = |v: &[f64]| v.iter().sum::<f64>() / v.len() as f64;
    let var =
        |v: &[f64], m: f64| v.iter().map(|x| (x - m).powi(2)).sum::<f64>() / (v.len() - 1) as f64;
    let (ma, mb) = (mean(a), mean(b));
    (ma - mb) / (var(a, ma) / a.len() as f64 + var(b, mb) / b.len() as f64).sqrt()
}

fn cropped(v: &[f64]) -> Vec<f64> {
    let mut s = v.to_vec();
    s.sort_by(|x, y| x.partial_cmp(y).expect("no NaN"));
    let keep = s.len() - s.len() * TAIL_CROP_PERCENT / 100;
    s.truncate(keep.max(3));
    s
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|x, y| x.partial_cmp(y).expect("no NaN"));
    s[s.len() / 2]
}

#[test]
#[ignore = "a registered CA-7 timing session only (shekyl-dev claude/CA7_TIMING_REGISTRATION_<date>.md)"]
fn ca7_assembly_timing() {
    let samples = usize::try_from(env("CA7_SAMPLES")).expect("fits usize");
    assert!(
        samples >= 3,
        "CA7_SAMPLES must be at least 3: each line's t takes two samples a side"
    );
    let seed = env("CA7_SEED");
    let spin_ns = env("CA7_SPIN_NS");
    let out = std::path::PathBuf::from(std::env::var("CA7_OUT").expect("CA7_OUT is required"));
    std::fs::create_dir_all(&out).expect("the output directory");

    let (mut client, tip) = tree();
    let positions = [
        ("A", 0usize),
        ("M", SELENE_CHUNK_WIDTH / 2 - 1),
        ("B", SELENE_CHUNK_WIDTH - 1),
        ("P", LEAVES - 1),
        (
            "R",
            CLOSED_NODES * HELIOS_CHUNK_WIDTH * SELENE_CHUNK_WIDTH - 1,
        ),
        ("A+spin", 0),
    ];
    let all = inputs_at(&client, tip);
    let inputs: Vec<AssembleInput> = positions.iter().map(|(_, p)| all[*p]).collect();
    for input in &all {
        client
            .register_owned(input.gindex, input.output_key)
            .expect("a live client registers");
    }
    client.reconcile_captures().expect("reconciliation runs");
    let reference = reference_at(&client, tip);
    for ((name, _), input) in positions.iter().zip(&inputs) {
        let paths = client
            .assemble_paths(std::slice::from_ref(input), &reference)
            .unwrap_or_else(|e| panic!("class {name} does not assemble: {e:?}"));
        paths
            .diagnose()
            .unwrap_or_else(|e| panic!("class {name}'s path does not fold: {e:?}"));
    }

    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let order = balanced_schedule(&mut rng, positions.len(), samples);
    let mut times: Vec<Vec<f64>> = vec![Vec::new(); positions.len()];
    let started = Instant::now();
    for &c in &order {
        let t0 = Instant::now();
        let r = client.assemble_paths(std::slice::from_ref(&inputs[c]), &reference);
        if c == positions.len() - 1 {
            spin(spin_ns);
        }
        let dt = t0.elapsed();
        std::hint::black_box(r.is_ok());
        times[c].push(dt.as_nanos() as f64);
    }
    let wall = started.elapsed();

    let mut csv = String::from("class,ns\n");
    for (c, ts) in times.iter().enumerate() {
        for t in ts {
            csv.push_str(&format!("{},{t:.0}\n", positions[c].0));
        }
    }
    std::fs::write(out.join("assembly_samples.csv"), csv).expect("samples");

    let mut coin = ChaCha20Rng::seed_from_u64(seed ^ 0x5A5A_5A5A);
    let (mut a1, mut a2) = (Vec::new(), Vec::new());
    for t in &times[0] {
        if coin.next_u32() & 1 == 0 {
            a1.push(*t);
        } else {
            a2.push(*t);
        }
    }
    assert!(
        a1.len() >= 2 && a2.len() >= 2,
        "the null's split left a half with fewer than two samples; raise the sample count"
    );
    let mut report = String::new();
    let mut line = |name: &str, kind: &str, a: &[f64], b: &[f64]| {
        let raw = welch_t(a, b);
        let crop = welch_t(&cropped(a), &cropped(b));
        let verdict = if raw.abs().max(crop.abs()) > DUDECT_T_THRESHOLD {
            "CROSSES"
        } else {
            "flat"
        };
        let row = format!(
            "{kind:<12} {name:<12} n={}/{} median_ns={:.0}/{:.0} t_raw={raw:.2} t_crop1={crop:.2} -> {verdict}\n",
            a.len(),
            b.len(),
            median(a),
            median(b)
        );
        print!("{row}");
        report.push_str(&row);
    };
    line("A-vs-B", "pass", &times[0], &times[2]);
    line("A-vs-P", "pass", &times[0], &times[3]);
    line("A-vs-R", "pass", &times[0], &times[4]);
    line("A-vs-M", "information", &times[0], &times[1]);
    line("A-vs-A", "null", &a1, &a2);
    line("A-vs-A+spin", "control", &times[0], &times[5]);
    let tail = format!(
        "assembly: samples per class {samples}; seed {seed}; spin_ns {spin_ns}; wall {:.1} s; threshold |t| > {DUDECT_T_THRESHOLD}; crop {TAIL_CROP_PERCENT}%\n",
        wall.as_secs_f64()
    );
    print!("{tail}");
    report.push_str(&tail);
    std::fs::write(out.join("assembly_report.txt"), report).expect("report");
}
