// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Hardening-pass commit 2 (§3.2): `BalanceSummary::compute` over N transfers.
//!
//! Direct counterpart to `tests/wallet_bench/bench_wallet2.cpp::BM_balance_compute`.
//! Measures the linear-in-N walk that classifies each `TransferDetails`
//! once (spent / unspendable / in flight / incoming / spendable) and sums
//! the balance's legs. This is the wallet UI's refresh cost after
//! every block; a drift from O(n) to O(n log n) lands here first.
//!
//! The canonical balance implementation lives in `shekyl-scanner`; the
//! bench is hosted here (in `shekyl-engine-state`) because the
//! `TransferDetails` fixture builder is already in this crate and
//! duplicating it in `shekyl-scanner/benches/` would split the fixture
//! source of truth. `shekyl-scanner` is a dev-dep.
//!
//! Naming convention (see `docs/MID_REWIRE_HARDENING.md` §3.2):
//! `hot_path_bench_*` — slowdown-only threshold.

use std::hint::black_box;

use criterion::{criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};
use curve25519_dalek::Scalar;

use shekyl_curve_primitives::Commitment;
use shekyl_engine_state::{transfer::SPENDABLE_AGE, TransferDetails};
use shekyl_scanner::BalanceSummary;

fn synthetic_transfer(seed: u64, height: u64) -> TransferDetails {
    let mut tx_hash = [0u8; 32];
    tx_hash[..8].copy_from_slice(&seed.to_le_bytes());
    let mut key_bytes = [0u8; 32];
    key_bytes[..8].copy_from_slice(&seed.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    let key = &Scalar::from_bytes_mod_order(key_bytes)
        * curve25519_dalek::constants::ED25519_BASEPOINT_TABLE;

    TransferDetails {
        tx_hash: shekyl_types::TxHash::from_bytes(tx_hash),
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(seed & 0xff),
        global_output_index: shekyl_types::GlobalOutputIndex::from_raw(seed),
        block_height: shekyl_types::BlockHeight::from_raw(height),
        key,
        commitment: shekyl_engine_state::OutputCommitment::of(&Commitment::new(
            Scalar::ONE,
            1_000 + seed,
        )),
        payment_id: None,
        spent: (seed & 0x7) == 0,
        spent_height: None,
        key_image: None,
        spending_tx_hash: None,
        source_ciphertext: None,
        output_handle: None,
        eligible_height: shekyl_types::BlockHeight::from_raw(height) + SPENDABLE_AGE,
        unspendable: None,
        record_differs: false,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

fn build_transfers(n: usize) -> Vec<TransferDetails> {
    (0..n as u64)
        .map(|seed| synthetic_transfer(seed, 1_000 + seed))
        .collect()
}

/// Sizes mirroring `BM_balance_compute` in the C++ harness so the
/// cross-stack delta is directly comparable.
const SIZES: &[usize] = &[100, 1_000, 10_000];

fn hot_path_bench_balance_compute(c: &mut Criterion) {
    let mut group = c.benchmark_group("hot_path_bench_balance_compute");
    for &n in SIZES {
        let transfers = build_transfers(n);
        // `current_height` chosen so ~50% of timelocks are satisfied,
        // matching the C++ fixture's "balanced" classification spread.
        let current_height = 1_000 + (n as u64) / 2;
        group.throughput(Throughput::Elements(n as u64));
        group.bench_with_input(
            BenchmarkId::from_parameter(n),
            &transfers,
            |b, transfers| {
                // An empty journal: nothing in flight, the
                // baseline-comparable workload; the per-row cost is the
                // classifier (A17) at one horizon.
                let journal = shekyl_engine_state::SendJournalBlock::empty();
                let horizon = shekyl_engine_state::SpendHorizon::at_tip(
                    shekyl_types::BlockHeight::from_raw(current_height),
                    shekyl_engine_state::MIN_REORG_DEPTH,
                );
                b.iter(|| {
                    black_box(BalanceSummary::compute_all_served(
                        black_box(transfers),
                        horizon,
                        black_box(&journal),
                    ))
                });
            },
        );
    }
    group.finish();
}

criterion_group!(benches, hot_path_bench_balance_compute);
criterion_main!(benches);
