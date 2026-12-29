// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved. BSD-3-Clause

//! Snapshot-clone regression benchmark for `Engine::refresh`.
//!
//! Phase 2a's snapshot strategy is **clone-not-Arc**: every retry of
//! the snapshot-merge loop pulls a fresh [`LedgerSnapshot`] by copying
//! `synced_height` (`u64`) and the bounded
//! `reorg_blocks: ReorgBlocks` (the production window is the finality
//! hash window; this bench's fixture is 11 entries of 40 bytes each).
//! The wallet's `transfers` vec is deliberately **not**
//! snapshotted — the producer collects every spend-side key image
//! unfiltered and `apply_scan_result_to_state` does the actual
//! matching against the live (post-lock) state.
//!
//! This benchmark exists to regression-gate that decision: it
//! constructs a [`LedgerBlock`] populated with `{1_000, 10_000,
//! 50_000}` transfers and measures `LedgerSnapshot::from_ledger(...)`
//! followed by `.clone()`. If any future refactor accidentally pulls
//! `transfers` (or another size-`O(wallet)` field) into the snapshot,
//! this benchmark surfaces the dependency: the curve over `N` will
//! tilt instead of staying flat.
//!
//! # Pass / fail signal
//!
//! The "phase 2a target" the plan named is a sub-millisecond median
//! at every size. Criterion does not enforce hard thresholds itself;
//! review the printed `time:` line on each bench. The intent is to
//! flag any run whose median exceeds 1ms — that is the threshold
//! beyond which `RefreshHandle`'s per-retry cost would start to
//! dominate the producer's actual scan work, and the strategy would
//! need to flip to `Arc<LedgerSnapshot>` per the FOLLOWUP item already
//! pinned in `LedgerSnapshot`'s docstring.

use criterion::{black_box, criterion_group, criterion_main, BenchmarkId, Criterion, Throughput};

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use shekyl_crypto_pq::handle::derive_output_handle;
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_curve_primitives::Commitment;
use shekyl_engine_core::__bench_internals::LedgerSnapshot;
use shekyl_engine_state::{
    payment_id::PaymentId,
    transfer::{TransferDetails, SPENDABLE_AGE},
    BlockchainTip, LedgerBlock, ReorgBlocks,
};
use shekyl_types::{BlockHash, BlockHeight, TxHash};

/// Mirrors `shekyl-engine-state::ledger_block::tests::sample_transfer`
/// — the canonical "lightweight transfer for tests" shape. Reproduced
/// here because the test helper is `cfg(test)` inside a different
/// crate. Keep this in lockstep with `engine_fixture::sample_transfer`
/// (and the engine-state test helper) if the source shape grows new
/// fields: drift between bench and test would let snapshot-cost
/// regressions hide behind shape mismatches.
///
/// Post-M3d (per `STAGE_1_PR_3_M3D_PREFLIGHT.md` §3.3): the
/// per-output secret-bearing fields were removed; the bench fixture
/// now populates the M3b deterministic-handle pathway memos
/// (`source_ciphertext` ≈ 1088-byte ML-KEM ciphertext + 32-byte
/// X25519 share; `output_handle` = 16-byte cSHAKE256 derivative)
/// so the bench reflects realistic post-M3d transfer payload sizes.
fn sample_transfer(seed: u64) -> TransferDetails {
    let lo = (seed & 0xff) as u8;
    let tx_hash = [lo; 32];
    let internal_output_index = seed;
    TransferDetails {
        // keep the raw `[u8; 32]` local for the `derive_output_handle` call
        // below (crypto takes `&[u8; 32]`); wrap only at the typed field.
        tx_hash: shekyl_types::TxHash::from_bytes(tx_hash),
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(internal_output_index),
        global_output_index: shekyl_types::GlobalOutputIndex::from_raw(1_000 + seed),
        block_height: shekyl_types::BlockHeight::from_raw(100),
        key: ED25519_BASEPOINT_POINT,
        commitment: shekyl_engine_state::OutputCommitment::of(&Commitment::new(
            Scalar::ONE,
            1_000_000 + seed,
        )),
        payment_id: Some(PaymentId([lo; 8])),
        spent: false,
        spent_height: None,
        key_image: Some(shekyl_crypto_pq::key_image::KeyImage::from_canonical_bytes(
            [lo ^ 0xFF; 32],
        )),
        spending_tx_hash: None,
        source_ciphertext: Some(HybridCiphertext {
            x25519: [lo.wrapping_add(1); 32],
            ml_kem: vec![lo.wrapping_add(2); 1088],
        }),
        output_handle: Some(derive_output_handle(
            &[lo.wrapping_add(3); 32],
            &TxHash::from_bytes(tx_hash),
            internal_output_index,
        )),
        eligible_height: shekyl_types::BlockHeight::from_raw(100) + SPENDABLE_AGE,
        leaf_mark: shekyl_engine_state::LeafMark::Spendable,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

/// Build a [`LedgerBlock`] with `n` transfers, an 11-entry reorg
/// window, and an arbitrary tip. The window is a bench fixture, not
/// the production finality hash window; the transfer count varies to
/// demonstrate the clone-cost decoupling.
fn build_ledger(n: usize) -> LedgerBlock {
    let mut transfers = Vec::with_capacity(n);
    for i in 0..n {
        transfers.push(sample_transfer(i as u64));
    }
    let tip = BlockchainTip::new(
        BlockHeight::from_raw(1_000_000),
        BlockHash::from_bytes([0xAA; 32]),
    );
    let reorg_blocks = ReorgBlocks {
        blocks: (999_990..=1_000_000)
            .map(|h| {
                (
                    BlockHeight::from_raw(h),
                    BlockHash::from_bytes([(h & 0xff) as u8; 32]),
                )
            })
            .collect(),
    };
    LedgerBlock::new(transfers, Some(tip), reorg_blocks)
}

fn bench_snapshot_clone(c: &mut Criterion) {
    let mut group = c.benchmark_group("refresh_snapshot_clone");
    for &n in &[1_000usize, 10_000, 50_000] {
        let ledger = build_ledger(n);
        let snapshot = LedgerSnapshot::from_ledger_for_bench(&ledger);
        group.throughput(Throughput::Elements(1));
        group.bench_with_input(BenchmarkId::new("clone", n), &snapshot, |b, snap| {
            b.iter(|| {
                let cloned = black_box(snap.clone());
                black_box(cloned)
            })
        });
    }
    group.finish();
}

fn bench_snapshot_from_ledger(c: &mut Criterion) {
    let mut group = c.benchmark_group("refresh_snapshot_from_ledger");
    for &n in &[1_000usize, 10_000, 50_000] {
        let ledger = build_ledger(n);
        group.throughput(Throughput::Elements(1));
        group.bench_with_input(BenchmarkId::new("from_ledger", n), &ledger, |b, ledger| {
            b.iter(|| {
                let snap = black_box(LedgerSnapshot::from_ledger_for_bench(ledger));
                black_box(snap)
            })
        });
    }
    group.finish();
}

criterion_group!(benches, bench_snapshot_clone, bench_snapshot_from_ledger);
criterion_main!(benches);
