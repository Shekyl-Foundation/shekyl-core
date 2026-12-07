// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! CA-7: does the time to build a spend's membership proof depend on where
//! the spent output sits in its leaf chunk, or on how full that chunk is?
//! (`docs/design/CRYPTO_AUDIT.md` §7.)
//!
//! # What is timed
//!
//! The production prover, [`shekyl_fcmp::proof::prove`], spending one output
//! from a depth-1 tree (its leaf chunk is the root): the leaf-chunk assembly,
//! the scan that finds the spent output in its chunk, the flattening of the
//! chunk, and the proof. Each call is timed alone, with its randomness drawn
//! from the OS as in production.
//!
//! # Classes (every input prepared before the loop)
//!
//! - `A`: a full chunk (38 leaves), the spent output at position 0.
//! - `M`: a full chunk, the spent output at position 18.
//! - `B`: a full chunk, the spent output at position 37.
//! - `P`: a partial chunk (one leaf), the spent output its only leaf: the
//!   tree's newest edge.
//!
//! Each class is one fixed tree and one fixed spend; the classes differ only
//! in the chunk around the spent output. Before the loop each class is
//! listed exactly `--samples` times and the list shuffled by a seeded
//! generator; the loop reads sample `i`, times the call and
//! stores the time; nothing is checked until the loop is over.
//!
//! # Lines (registered in shekyl-dev `claude/CA7_TIMING_REGISTRATION_*.md`)
//!
//! - **Pass lines:** `A-vs-B` (position within a full chunk) and `A-vs-P`
//!   (a full chunk against the newest edge's partial one).
//! - **Information:** `A-vs-M`.
//! - **Null:** `A-vs-A`, class `A`'s samples split by a second seeded coin.
//! - **Positive control:** `A-vs-A+spin`, class `A` against class `A` with a
//!   fixed busy-wait added inside the timed region; it must cross, or the
//!   session cannot see a difference of that size and reads nothing.
//!
//! Each line is Welch's t on the raw samples and on the samples with each
//! class's slowest 1 % cropped (dudect's statistic and threshold, 4.5, as
//! `docs/formal/checkct/dynamic`).
//!
//! Usage: `ca7_position_timing --samples N --seed S --spin-ns NS --out DIR`

// Sample counts and nanosecond timings become `f64` for the statistics; a
// count or a duration past 2^52 is far outside any run this program makes.
#![allow(clippy::cast_precision_loss)]

use std::{
    fs,
    io::Write as _,
    path::PathBuf,
    time::{Duration, Instant},
};

use rand_chacha::{
    rand_core::{RngCore, SeedableRng},
    ChaCha20Rng,
};
use shekyl_ciphersuite::group::{ff::PrimeField, Group, GroupEncoding};
use shekyl_curve_generators::{PQC_LEAF_COMMITMENT_G_K, PQC_LEAF_COMMITMENT_J, T};
use shekyl_ed25519::{EdwardsPoint, Scalar};
use shekyl_fcmp::{
    proof::{prove, ProveInput},
    tree::{
        ed25519_point_to_selene_scalar, hash_grow_selene, selene_hash_init, SELENE_CHUNK_WIDTH,
    },
    wide_path::{LeafSlot, WidePath},
};
use shekyl_types::{CurveTreeRoot, TxSignableHash};

/// dudect's decision threshold on `|t|`.
const DUDECT_T_THRESHOLD: f64 = 4.5;
/// The share of each class's slowest samples dropped before the second t, in percent.
const TAIL_CROP_PERCENT: usize = 1;

/// One prepared spend: the tree's root and the prover's input.
struct Spend {
    root: CurveTreeRoot,
    input: ProveInput,
}

#[allow(non_snake_case)]
fn random_point(rng: &mut ChaCha20Rng) -> EdwardsPoint {
    EdwardsPoint::random(&mut *rng)
}

/// A depth-1 tree whose chunk holds `fill` leaves, the spent output at
/// `position`, and the input that spends it.
#[allow(non_snake_case)]
fn spend(rng: &mut ChaCha20Rng, fill: usize, position: usize) -> Spend {
    assert!(position < fill && fill <= SELENE_CHUNK_WIDTH);
    let x = Scalar::random(&mut *rng);
    let y = Scalar::random(&mut *rng);
    let O = (EdwardsPoint::generator() * x) + (EdwardsPoint(*T) * y);
    let I = random_point(rng);
    let C = random_point(rng);
    let k = Scalar::random(&mut *rng);
    let r = Scalar::random(&mut *rng);
    let cm =
        (EdwardsPoint(*PQC_LEAF_COMMITMENT_G_K) * k) + (EdwardsPoint(*PQC_LEAF_COMMITMENT_J) * r);
    let spent = (O.to_bytes(), I.to_bytes(), C.to_bytes());
    let spent_cm_x = ed25519_point_to_selene_scalar(&cm.to_bytes()).expect("a valid point");

    let mut outputs = Vec::with_capacity(fill);
    let mut cm_xs = Vec::with_capacity(fill);
    for j in 0..fill {
        if j == position {
            outputs.push(spent);
            cm_xs.push(spent_cm_x);
        } else {
            let leaf = (
                random_point(rng).to_bytes(),
                random_point(rng).to_bytes(),
                random_point(rng).to_bytes(),
            );
            let cm_x = ed25519_point_to_selene_scalar(&random_point(rng).to_bytes())
                .expect("a valid point");
            outputs.push(leaf);
            cm_xs.push(cm_x);
        }
    }
    let mut scalars = Vec::with_capacity(fill * 4);
    for ((o, i, c), cm_x) in outputs.iter().zip(&cm_xs) {
        for p in [o, i, c] {
            scalars.push(ed25519_point_to_selene_scalar(p).expect("a valid point"));
        }
        scalars.push(*cm_x);
    }
    let root = hash_grow_selene(&selene_hash_init(), 0, &[0u8; 32], &scalars).expect("hashes");
    let leaves: Vec<LeafSlot> = outputs
        .iter()
        .zip(&cm_xs)
        .map(
            |(&(output_key, key_image_gen, commitment), &cm_x)| LeafSlot {
                output_key,
                key_image_gen,
                commitment,
                cm_x,
            },
        )
        .collect();
    Spend {
        root: CurveTreeRoot::from_bytes(root),
        input: ProveInput {
            output_key: spent.0,
            key_image_gen: spent.1,
            commitment: spent.2,
            pqc_leaf_commitment: cm.to_bytes(),
            pqc_leaf_blind: r.to_repr(),
            spend_key_x: x.to_repr(),
            spend_key_y: y.to_repr(),
            commitment_mask: Scalar::random(&mut *rng).to_repr(),
            pseudo_out_blind: Scalar::random(&mut *rng).to_repr(),
            path: WidePath::from_narrow(&leaves, &[], &[]).expect("a chunk's fill fits its width"),
        },
    }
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
    // Each class's slowest 1 % (`TAIL_CROP_PERCENT`), in whole samples.
    let keep = s.len() - s.len() * TAIL_CROP_PERCENT / 100;
    s.truncate(keep.max(3));
    s
}

fn median(v: &[f64]) -> f64 {
    let mut s = v.to_vec();
    s.sort_by(|x, y| x.partial_cmp(y).expect("no NaN"));
    s[s.len() / 2]
}

fn main() {
    let mut samples = 0usize;
    let mut seed = 0u64;
    let mut spin_ns = 0u64;
    let mut out = PathBuf::new();
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut i = 0;
    while i < args.len() {
        let value = args.get(i + 1).expect("every flag takes a value");
        match args[i].as_str() {
            "--samples" => samples = value.parse().expect("--samples N"),
            "--seed" => seed = value.parse().expect("--seed S"),
            "--spin-ns" => spin_ns = value.parse().expect("--spin-ns NS"),
            "--out" => out = PathBuf::from(value),
            other => panic!("unknown flag {other}"),
        }
        i += 2;
    }
    assert!(
        samples >= 3 && spin_ns > 0 && !out.as_os_str().is_empty(),
        "usage: --samples N --seed S --spin-ns NS --out DIR"
    );
    fs::create_dir_all(&out).expect("the output directory");

    let mut rng = ChaCha20Rng::seed_from_u64(seed);
    let classes = vec![
        ("A", spend(&mut rng, SELENE_CHUNK_WIDTH, 0)),
        (
            "M",
            spend(&mut rng, SELENE_CHUNK_WIDTH, SELENE_CHUNK_WIDTH / 2 - 1),
        ),
        (
            "B",
            spend(&mut rng, SELENE_CHUNK_WIDTH, SELENE_CHUNK_WIDTH - 1),
        ),
        ("P", spend(&mut rng, 1, 0)),
        (
            "A+spin",
            spend_clone_of_a(&mut ChaCha20Rng::seed_from_u64(seed)),
        ),
    ];
    let hash = TxSignableHash::from_bytes([0xAB; 32]);

    // Every spend proves before the loop, so a broken input is found first.
    for (name, s) in &classes {
        prove(std::slice::from_ref(&s.input), &s.root, 1, hash)
            .unwrap_or_else(|e| panic!("class {name} does not prove: {e:?}"));
    }

    let order = balanced_schedule(&mut rng, classes.len(), samples);
    let mut times: Vec<Vec<f64>> = vec![Vec::new(); classes.len()];
    let started = Instant::now();
    for &c in &order {
        let s = &classes[c].1;
        let is_spin = c == classes.len() - 1;
        let t0 = Instant::now();
        let r = prove(std::slice::from_ref(&s.input), &s.root, 1, hash);
        if is_spin {
            spin(spin_ns);
        }
        let dt = t0.elapsed();
        std::hint::black_box(r.is_ok());
        times[c].push(dt.as_nanos() as f64);
    }
    let wall = started.elapsed();

    let mut csv = fs::File::create(out.join("samples.csv")).expect("samples.csv");
    writeln!(csv, "class,ns").expect("write");
    for (c, ts) in times.iter().enumerate() {
        for t in ts {
            writeln!(csv, "{},{t:.0}", classes[c].0).expect("write");
        }
    }

    // The null: class A split in two by a second seeded coin.
    let mut coin = ChaCha20Rng::seed_from_u64(seed ^ 0x5A5A_5A5A);
    let (mut a1, mut a2) = (Vec::new(), Vec::new());
    for t in &times[0] {
        if coin.next_u32() & 1 == 0 {
            a1.push(*t)
        } else {
            a2.push(*t)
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
        let worst = raw.abs().max(crop.abs());
        let verdict = if worst > DUDECT_T_THRESHOLD {
            "CROSSES"
        } else {
            "flat"
        };
        let row = format!(
            "{kind:<12} {name:<12} n={}/{} median_ns={:.0}/{:.0} t_raw={raw:.2} t_crop1={crop:.2} -> {verdict}\n",
            a.len(), b.len(), median(a), median(b)
        );
        print!("{row}");
        report.push_str(&row);
    };
    line("A-vs-B", "pass", &times[0], &times[2]);
    line("A-vs-P", "pass", &times[0], &times[3]);
    line("A-vs-M", "information", &times[0], &times[1]);
    line("A-vs-A", "null", &a1, &a2);
    line("A-vs-A+spin", "control", &times[0], &times[4]);
    let tail = format!(
        "samples per class {samples}; seed {seed}; spin_ns {spin_ns}; wall {:.1} s; threshold |t| > {DUDECT_T_THRESHOLD}; crop {}%\n",
        wall.as_secs_f64(),
        TAIL_CROP_PERCENT
    );
    print!("{tail}");
    report.push_str(&tail);
    fs::write(out.join("report.txt"), report).expect("report.txt");
}

/// Class `A` again, built from the same seed so it is the same tree and the
/// same spend as `A`: the positive control adds only its busy-wait.
fn spend_clone_of_a(rng: &mut ChaCha20Rng) -> Spend {
    spend(rng, SELENE_CHUNK_WIDTH, 0)
}
