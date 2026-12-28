// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! gungraun companion to `benches/ledger.rs`.
//!
//! Same workload (build a `WalletLedger` with N synthetic transfers,
//! round-trip through postcard) measured via Valgrind's Callgrind for
//! deterministic instruction-count metrics. This is the Tier-1 metric
//! the CI gate in `docs/MID_REWIRE_HARDENING.md` §3.3 will enforce.
//!
//! Requires `cargo install gungraun-runner` and a working Valgrind
//! install. The criterion sibling bench (`ledger.rs`) is the
//! wall-clock story; this file is the "same machine, two runs,
//! agree to the instruction" story.
//!
//! Collection is driven by Callgrind client requests, not gungraun's
//! default `--toggle-collect=*::__gungraun_wrapper_mod::*` entry
//! point. The default toggle records `instructions=0` when that
//! wrapper is inlined or otherwise unmatched — these six postcard
//! cells are one-liners under `#[benches::with_setup]`, the shape
//! that flakes. Client requests are magic instruction sequences, so
//! they still fire if the wrapper disappears. Setup (`build_ledger` /
//! `build_bytes`) stays uninstrumented via `--instr-atstart=no` +
//! `EntryPoint::None`; `start_instrumentation` / `stop_instrumentation`
//! bound the measured region. See
//! `docs/investigation/2026-05-09-bench-baseline-flake.md`.

// Bench fns receive their fixture by value per gungraun's
// `#[benches::with_setup]` contract, and the by-value drop is part of the
// measured hot path — taking `&[T]` / `&[u8]` would change the instruction
// count and break baseline comparability. `gungraun-macros` does not
// auto-suppress `needless_pass_by_value` the way `iai-callgrind-macros` did,
// so allow it explicitly.
#![allow(clippy::needless_pass_by_value)]

use curve25519_dalek::Scalar;
// Valgrind client requests exist only where the Callgrind benches
// measure (the crate's `cfg(target_os = "linux")` dev-dependency).
#[cfg(target_os = "linux")]
use gungraun::client_requests::callgrind as callgrind_cr;
use gungraun::{
    library_benchmark, library_benchmark_group, main, Callgrind, EntryPoint, LibraryBenchmarkConfig,
};
use std::hint::black_box;

use shekyl_curve_primitives::Commitment;
use shekyl_engine_state::{
    transfer::SPENDABLE_AGE, BlockchainTip, LedgerBlock, TransferDetails, WalletLedger,
};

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
        spent: false,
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

fn build_ledger(n: usize) -> WalletLedger {
    let mut w = WalletLedger::empty();
    let transfers: Vec<TransferDetails> = (0..n as u64)
        .map(|seed| synthetic_transfer(seed, 1_000 + seed))
        .collect();
    // See `benches/ledger.rs::build_ledger` for the I-1 invariant
    // rationale. The criterion sibling and this gungraun harness
    // share the same tip-pinning requirement; the deserialize bench
    // below would otherwise panic out of Valgrind with the same
    // `tip-height-not-below-transfer` shape.
    let tip_height = transfers
        .iter()
        .map(|t| t.block_height.to_raw())
        .max()
        .unwrap_or(0);
    w.ledger = LedgerBlock {
        exit_transfers: Vec::new(),
        block_version: w.ledger.block_version,
        transfers,
        tip: Some(BlockchainTip::new(
            shekyl_types::BlockHeight::from_raw(tip_height),
            shekyl_types::BlockHash::from_bytes([0xAB; 32]),
        )),
        reorg_blocks: w.ledger.reorg_blocks.clone(),
    };
    w
}

fn build_bytes(n: usize) -> Vec<u8> {
    build_ledger(n).to_postcard_bytes().expect("serialize")
}

/// Run `f` between Callgrind `start`/`stop_instrumentation` so the
/// count is the closure body, not setup. Works if inlined: the
/// client-request sequences are position-based.
fn measure<T>(f: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "linux")]
    callgrind_cr::start_instrumentation();
    let out = f();
    #[cfg(target_os = "linux")]
    callgrind_cr::stop_instrumentation();
    out
}

#[library_benchmark]
#[benches::with_setup(args = [100, 1_000, 10_000], setup = build_ledger)]
fn hot_path_bench_ledger_postcard_serialize(ledger: WalletLedger) -> Vec<u8> {
    measure(|| black_box(ledger.to_postcard_bytes().expect("serialize")))
}

#[library_benchmark]
#[benches::with_setup(args = [100, 1_000, 10_000], setup = build_bytes)]
fn hot_path_bench_ledger_postcard_deserialize(bytes: Vec<u8>) -> WalletLedger {
    measure(|| black_box(WalletLedger::from_postcard_bytes(&bytes).expect("deserialize")))
}

library_benchmark_group!(
    name = ledger;
    config = LibraryBenchmarkConfig::default()
        .tool(Callgrind::with_args(["--instr-atstart=no"])
            .entry_point(EntryPoint::None)
        );
    benchmarks =
        hot_path_bench_ledger_postcard_serialize,
        hot_path_bench_ledger_postcard_deserialize,
);

main!(library_benchmark_groups = ledger);
