// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved.
// BSD-3-Clause

//! **Merge-path** benchmark (criterion / wall-clock): the handles of one
//! scan batch of freshly merged outputs.
//!
//! # What this measures (and what it is evidence for)
//!
//! Both halves of the work a scan batch's handles cost. The key owner
//! derives each detected output's handle (`derive_output_handle`, a
//! cSHAKE256 PRF over the view secret) in the loop its handle message
//! runs (`output_handles_under`, `engine/local_keys.rs`). The ledger
//! owner's post-pass, `populate_engine_handle_fields`
//! (`engine/merge.rs`), then writes each handle and a clone of the
//! output's hybrid ciphertext onto its merged row, by a `HashMap` lookup
//! in the detection residue. This bench drives both over a synthetic
//! batch of `MERGE_BENCH_OUTPUT_COUNT` unpopulated transfers. The mailbox
//! round-trip between them is not in it.
//!
//! The per-output cost is the evidence for doing this work at merge time
//! and not at first spend (`docs/completed/STAGE_2_KEY_ENGINE_ACTOR.md`
//! §8.1): while it is negligible against a refresh's other work, the
//! merge writes the handle; a surprise here reopens that choice.
//!
//! # gungraun sibling
//!
//! Both halves are **synchronous and runtime-free**, so the workload has
//! a deterministic instruction count and a paired gungraun sibling
//! (`engine_trait_bench_key_merge_projection_iai.rs`), per the
//! criterion+gungraun discipline (`docs/design/STAGE_0_HARNESS.md`).
//!
//! # Threshold class / naming
//!
//! `engine_trait_bench_key_merge_projection` routes (via the
//! `engine_trait_bench_` prefix in `compare.py`) into the bidirectional
//! `engine_trait_bench` class (±10% warn / ±25% fail). The frozen
//! baseline is captured at merge SHA (deferred → `PERFORMANCE_BASELINE.md`).
//!
//! # Measurement-region discipline
//!
//! The post-pass is **idempotent-once**: it only populates fields that
//! are `None`, so a second run over the same `LedgerBlock` writes nothing.
//! The bench therefore uses `iter_batched` with a fresh fixture per
//! measured invocation (`build_merge_projection_fixture` as the setup
//! closure), so every measured `run_projection` does the full
//! batch's work. Fixture build (256 transfers + residue map) is held
//! outside the measured region by `iter_batched`'s setup boundary.

use criterion::{black_box, criterion_group, criterion_main, BatchSize, Criterion};
use shekyl_engine_core::__bench_internals::build_merge_projection_fixture;

fn engine_trait_bench_key_merge_projection(c: &mut Criterion) {
    c.bench_function("engine_trait_bench_key_merge_projection", |b| {
        b.iter_batched(
            build_merge_projection_fixture,
            |mut fixture| {
                fixture.run_projection();
                black_box(fixture.populated_count())
            },
            BatchSize::SmallInput,
        );
    });
}

criterion_group!(benches, engine_trait_bench_key_merge_projection);
criterion_main!(benches);
