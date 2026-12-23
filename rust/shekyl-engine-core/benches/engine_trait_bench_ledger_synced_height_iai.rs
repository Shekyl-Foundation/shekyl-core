// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved.
// BSD-3-Clause

//! gungraun companion to
//! `engine_trait_bench_ledger_synced_height.rs`.
//!
//! The ledger owner's step for a synced-height read (a field read,
//! `ledger.ledger.height()`), over a ledger held outside the measured
//! region, counted with Valgrind's Callgrind. The message round trip
//! around it crosses threads and has no deterministic instruction
//! count, so it is measured by the criterion half only, as the
//! key-dispatch bench's actor paths are. This count is the one the CI
//! gate (`ci/benchmarks`) reads, under the `engine_trait_bench_*`
//! threshold class (±10% slowdown / ±25% speedup).
//!
//! Requires `cargo install gungraun-runner` and a working Valgrind
//! install. See `docs/design/STAGE_0_HARNESS.md` §3.
//!
//! # Expected post-fixture instructions
//!
//! Per `docs/design/STAGE_0_HARNESS.md` §4.4's static check: a few
//! tens of instructions. The step is a field read returning an
//! `Option<BlockHeight>`, wrapped in `black_box`, plus the boundary
//! cost of one `Box` pointer in and out.
//!
//! ## Investigation order per §4.4's static check
//!
//! Numbers in §4.4's warning territory (50–300 instructions):
//!
//! 1. **Boundary-rule violation**: a fixture component larger than 64
//!    bytes crossing the bench function's boundary by value. The
//!    fixture is a `Box<WalletLedger>`; keep it boxed.
//! 2. **Setup or teardown leakage**: the fixture build or its `Drop`
//!    inside the measured function. `setup =` and `teardown =` keep
//!    them out; the function returns the box it took.
//! 3. **The step grew**: the owner's handler does more than the field
//!    read. Tighten the model and say so in the PR description.
//!
//! # Naming alignment
//!
//! The function name (`engine_trait_bench_ledger_synced_height`) is
//! what `compare.py`'s `classify()` routes on for the threshold class;
//! the file's `_iai` suffix and the group's `_group` suffix are
//! convention.

use std::hint::black_box;

use gungraun::{library_benchmark, library_benchmark_group, main};
use shekyl_engine_state::WalletLedger;

mod common;

use common::engine_fixture::{build_synced_ledger_fixture, drop_synced_ledger_fixture};

#[library_benchmark]
#[bench::owner_step(
    setup = build_synced_ledger_fixture,
    teardown = drop_synced_ledger_fixture
)]
fn engine_trait_bench_ledger_synced_height(ledger: Box<WalletLedger>) -> Box<WalletLedger> {
    let _ = black_box(ledger.ledger.height());
    ledger
}

library_benchmark_group!(
    name = engine_trait_bench_ledger_synced_height_group;
    benchmarks = engine_trait_bench_ledger_synced_height,
);

main!(library_benchmark_groups = engine_trait_bench_ledger_synced_height_group);
