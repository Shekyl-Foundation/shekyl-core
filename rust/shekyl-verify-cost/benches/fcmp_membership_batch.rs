// Copyright (c) 2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! PROTOTYPE, not for merge: BA-T10's batching measurement (Rick,
//! 2026-11-29). How much of a block's FCMP++ membership cost a shared batch
//! saves, measured before any per-block verification-cost formula is written.
//!
//! Today every listed transaction's membership proof is verified on its own
//! (`shekyl_fcmp::proof::verify`, one batch per transaction), and only the
//! range proofs are folded into one batch per block. This bench times, per
//! shape and depth:
//!
//! - `lone/N`: N transactions' proofs, each verified on its own, as today;
//! - `batched/N`: the same N proofs queued into one `MembershipBatch` and
//!   checked once;
//! - `queue/N` and `finish/N`: the two halves of `batched/N`, so the shared
//!   part (the final multiexps) is read off directly;
//! - `mixed`: one 1-input and one cap-input proof in one batch;
//! - `zone`: as many proofs of the shape as fill a 600 000-byte zone, lone
//!   and batched.
//!
//! Every cell's proofs are verified before the cell is timed, and lone and
//! batched cells of one N run back to back in one process, so their ratio
//! survives load. The proofs within a cell are distinct where the fixture
//! budget allows (`SHEKYL_BATCH_DISTINCT`, default 16); the zone cell cycles
//! through them.
//!
//! **Not a floor measurement on a development machine** (rule 176): read it
//! for the ratio, then run it on the floor device.
//!
//! Environment:
//! - `SHEKYL_BATCH_SHAPES`: `depth:inputs` pairs (`2:1,2:19,7:16,14:10`); a
//!   pair `d:cap` takes the cap at that depth. Default `2:1,2:19,2:cap`.
//! - `SHEKYL_BATCH_N`: the batch sizes, default `1,2,4,16`.
//! - `SHEKYL_BATCH_DISTINCT`: how many distinct proofs a shape builds.

use criterion::{criterion_group, criterion_main, BatchSize, BenchmarkId, Criterion, Throughput};
use rand_core::OsRng;
use shekyl_curve_generators::SpendLayers;
use shekyl_fcmp::proof::MembershipBatch;
use shekyl_verify_cost::relay::{
    build_fixture, membership_queue, membership_verify, membership_verify_batch, AdmissionFixture,
    ChunkLayout,
};
use shekyl_verify_cost::sweep::sweep_weight;
use shekyl_wire::transaction::weight::{max_inputs_at, NonCoinbaseOutputs};

/// The shapes are two-output spends, the sweep's.
const OUTPUTS: usize = 2;

/// The zone a block fills at the long-term median's floor.
const ZONE_BYTES: usize = 600_000;

fn env_list(var: &str, default: &str) -> Vec<String> {
    std::env::var(var)
        .unwrap_or_else(|_| default.to_owned())
        .split(',')
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
        .collect()
}

fn shapes() -> Vec<(SpendLayers, usize)> {
    env_list("SHEKYL_BATCH_SHAPES", "2:1,2:19,2:cap")
        .into_iter()
        .map(|pair| {
            let (depth, n_in) = pair.split_once(':').expect("depth:inputs");
            let layers = SpendLayers::new(depth.parse().expect("a depth")).expect("a spend depth");
            let n_in = if n_in == "cap" {
                max_inputs_at(NonCoinbaseOutputs::FEWEST, layers)
            } else {
                n_in.parse().expect("an input count")
            };
            (layers, n_in)
        })
        .collect()
}

fn batch_sizes() -> Vec<usize> {
    env_list("SHEKYL_BATCH_N", "1,2,4,16")
        .into_iter()
        .map(|n| n.parse().expect("a batch size"))
        .collect()
}

fn distinct() -> usize {
    std::env::var("SHEKYL_BATCH_DISTINCT")
        .ok()
        .map_or(16, |n| n.parse().expect("a count"))
}

/// `count` proofs of the shape, cycling through `pool`.
fn take(pool: &[AdmissionFixture], count: usize) -> Vec<&AdmissionFixture> {
    pool.iter().cycle().take(count).collect()
}

fn build_pool(layers: SpendLayers, n_in: usize, count: usize) -> Vec<AdmissionFixture> {
    (0..count)
        .map(|_| {
            let f = build_fixture(&mut OsRng, n_in, OUTPUTS, layers.get(), ChunkLayout::Spread);
            assert!(
                matches!(membership_verify(&f), Ok(true)),
                "fixture verifies"
            );
            f
        })
        .collect()
}

fn queue_all(fs: &[&AdmissionFixture]) -> MembershipBatch {
    fs.iter().fold(MembershipBatch::new(), |batch, f| {
        membership_queue(batch, f).expect("a fixture queues")
    })
}

fn bench_batches(c: &mut Criterion) {
    let sizes = batch_sizes();
    let most = sizes.iter().copied().max().unwrap_or(1);
    let mut group = c.benchmark_group("fcmp_membership_batch");
    group.sample_size(10);
    for (layers, n_in) in shapes() {
        let depth = layers.get();
        let weight = sweep_weight(n_in, layers);
        let pool = build_pool(layers, n_in, distinct().min(most).max(1));
        let shape = format!("d{depth}_in{n_in}_w{weight}");
        let zone_n = (ZONE_BYTES / weight).max(1);
        let mut cells: Vec<(String, usize)> = sizes.iter().map(|&n| (format!("N{n}"), n)).collect();
        cells.push((format!("zone_N{zone_n}"), zone_n));
        for (label, n) in cells {
            let fs = take(&pool, n);
            assert!(
                membership_verify_batch(&fs).is_ok(),
                "{shape} {label} verifies batched"
            );
            group.throughput(Throughput::Elements(n as u64));
            group.bench_with_input(
                BenchmarkId::new(format!("lone/{shape}"), &label),
                &fs,
                |b, fs| {
                    b.iter(|| {
                        for f in fs {
                            assert!(matches!(membership_verify(f), Ok(true)));
                        }
                    })
                },
            );
            group.bench_with_input(
                BenchmarkId::new(format!("batched/{shape}"), &label),
                &fs,
                |b, fs| b.iter(|| assert!(membership_verify_batch(fs).is_ok())),
            );
            group.bench_with_input(
                BenchmarkId::new(format!("queue/{shape}"), &label),
                &fs,
                |b, fs| b.iter(|| std::hint::black_box(queue_all(fs))),
            );
            group.bench_with_input(
                BenchmarkId::new(format!("finish/{shape}"), &label),
                &fs,
                |b, fs| {
                    b.iter_batched(
                        || queue_all(fs),
                        |batch| assert!(batch.finish().is_ok()),
                        BatchSize::PerIteration,
                    )
                },
            );
        }
    }
    group.finish();
}

/// One 1-input and one cap-input proof in one batch, at each depth the
/// shapes name: a block mixes shapes, and the batch's generator multiexps
/// are sized by its largest member.
fn bench_mixed(c: &mut Criterion) {
    let mut depths: Vec<SpendLayers> = shapes().into_iter().map(|(layers, _)| layers).collect();
    depths.sort_by_key(|l| l.get());
    depths.dedup();
    let mut group = c.benchmark_group("fcmp_membership_batch_mixed");
    group.sample_size(10);
    for layers in depths {
        let cap = max_inputs_at(NonCoinbaseOutputs::FEWEST, layers);
        let one = build_pool(layers, 1, 1);
        let full = build_pool(layers, cap, 1);
        let fs = [&one[0], &full[0]];
        assert!(membership_verify_batch(&fs).is_ok(), "mixed batch verifies");
        let label = format!("d{}_in1+in{cap}", layers.get());
        group.bench_with_input(BenchmarkId::new("lone", &label), &fs, |b, fs| {
            b.iter(|| {
                for f in fs {
                    assert!(matches!(membership_verify(f), Ok(true)));
                }
            })
        });
        group.bench_with_input(BenchmarkId::new("batched", &label), &fs, |b, fs| {
            b.iter(|| assert!(membership_verify_batch(fs).is_ok()))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_batches, bench_mixed);
criterion_main!(benches);
