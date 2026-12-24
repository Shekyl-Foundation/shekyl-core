// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved.
// BSD-3-Clause

//! Stage 1 PR 2 frozen-baseline criterion bench for the ledger's
//! balance walk on a state-populated fixture.
//!
//! Companion to `engine_trait_bench_ledger_balance_iai.rs`. See
//! `docs/PERFORMANCE_BASELINE.md`'s `engine_trait_bench_ledger_balance`
//! section for the harness integration this bench plugs into.
//!
//! # What this measures
//!
//! The ledger owner's balance step
//! (`__bench_internals::ledger_balance_for_bench`, the walk the owner
//! runs on its own thread for each balance question) over a ledger
//! of [`BENCH_BALANCE_TRANSFER_COUNT`] = 1024 `TransferDetails`
//! entries: `shekyl_scanner::BalanceSummary::compute` walks the
//! transfer slice once per call. A balance is a message to the owner,
//! and the walk is the owner's work per message. Workload class: **state-dependent
//! compute** — per-call cost scales linearly with the populated
//! transfer count, so criterion's `median_ns` cleanly approximates
//! per-call cost.
//!
//! # Pair, threshold class, frozen baseline
//!
//! - Pair: this file (criterion / wall-clock) and
//!   `engine_trait_bench_ledger_balance_iai.rs` (gungraun /
//!   instructions). The CI gate (`ci/benchmarks` workflow) routes
//!   through gungraun for the pass/fail signal; this file is
//!   the Tier-2 informational column.
//! - Threshold class: `engine_trait_bench_*` — bidirectional ±10%
//!   slowdown / ±25% speedup per `docs/MID_REWIRE_HARDENING.md` §3.3
//!   and `docs/design/STAGE_0_HARNESS.md` §4.3.
//!
//! # Measurement-region discipline
//!
//! Per §4.2: building the 1024-transfer ledger in
//! [`build_ledger_fixture_with_balance`] is **setup**, held outside
//! `b.iter`. Only the balance walk is measured.

use criterion::{black_box, criterion_group, criterion_main, Criterion};
use shekyl_engine_core::__bench_internals::ledger_balance_for_bench;

mod common;

use common::engine_fixture::{build_ledger_fixture_with_balance, BENCH_BALANCE_TRANSFER_COUNT};

fn engine_trait_bench_ledger_balance(c: &mut Criterion) {
    // Setup is outside `b.iter` — building the ledger is excluded
    // from the measured region per §4.2 measurement-region discipline.
    let ledger = build_ledger_fixture_with_balance(BENCH_BALANCE_TRANSFER_COUNT);

    c.bench_function("engine_trait_bench_ledger_balance", |b| {
        b.iter(|| black_box(ledger_balance_for_bench(&ledger)));
    });
}

criterion_group!(benches, engine_trait_bench_ledger_balance);
criterion_main!(benches);
