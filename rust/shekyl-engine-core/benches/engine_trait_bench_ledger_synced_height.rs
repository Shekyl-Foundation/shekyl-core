// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved.
// BSD-3-Clause

//! Criterion bench for `Engine::synced_height`: one read of the wallet's
//! synced height, asked of the ledger owner.
//!
//! See `docs/design/STAGE_0_HARNESS.md` §4.1 and §4.2 for the bench
//! family, and `docs/design/OWNERSHIP_ROUND.md` (OW-R2) for why a read is
//! a message.
//!
//! # What this measures
//!
//! The whole round trip: the message to the ledger owner's thread, the
//! owner's step (a field read, `ledger.ledger.height()`), and the reply.
//! The workload does not scale with the wallet's transfer count, so the
//! figure is the cost of asking the owner anything.
//!
//! # Pair
//!
//! - This file is the wall-clock half. A message that crosses threads
//!   has no deterministic instruction count, so the round trip is
//!   measured here only, as the key-dispatch bench's actor paths are
//!   (`PERFORMANCE_BASELINE.md`, key dispatch).
//! - `engine_trait_bench_ledger_synced_height_iai.rs` counts the
//!   owner's step alone; that count is the one the CI gate reads.
//!
//! # Measurement-region discipline
//!
//! Engine construction ([`common::engine_fixture::build_engine_fixture`]:
//! Argon2id KDF, ML-KEM keygen, envelope encryption, filesystem layout)
//! is setup, held outside `b.iter`. Only the ask and its answer are
//! measured.

use criterion::{black_box, criterion_group, criterion_main, Criterion};

mod common;

use common::engine_fixture::build_engine_fixture;

fn engine_trait_bench_ledger_synced_height(c: &mut Criterion) {
    let (engine, _tmp) = build_engine_fixture();
    // The owner runs on its own thread; this runtime only drives the
    // caller's side of the ask.
    let caller = tokio::runtime::Builder::new_current_thread()
        .build()
        .expect("build the caller's runtime");

    c.bench_function("engine_trait_bench_ledger_synced_height", |b| {
        b.iter(|| {
            caller.block_on(async {
                black_box(engine.synced_height().await.expect("the owner runs"))
            })
        });
    });
}

criterion_group!(benches, engine_trait_bench_ledger_synced_height);
criterion_main!(benches);
