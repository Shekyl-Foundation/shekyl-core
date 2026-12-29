// Copyright (c) 2025-2026, The Shekyl Foundation
// All rights reserved.
// BSD-3-Clause

//! Bench-support surface for the merge-path handle bench
//! (`engine_trait_bench_key_merge_projection{,_iai}`).
//!
//! The whole module is gated behind the `bench-internals` feature and
//! re-exported through [`crate::__bench_internals`]. It exists so the
//! external Criterion / gungraun bench targets can measure the per-output
//! cost of a scan batch's handles without the crate's `pub(crate)` merge
//! and key machinery leaking into the public API: the fixture is the single
//! `pub` surface and owns that machinery as private fields.
//!
//! # What it measures
//!
//! Both halves of the handles of one scan batch of
//! [`MERGE_BENCH_OUTPUT_COUNT`] detected outputs:
//!
//! - the derivation, by the loop the key owner runs in its handle step
//!   ([`output_handles_under`], the body of
//!   [`DeriveOutputHandles`](crate::engine::key_actor::DeriveOutputHandles));
//! - the ledger owner's post-pass that writes the handles and ciphertexts
//!   onto the merged rows ([`populate_engine_handle_fields`]).
//!
//! The mailbox round-trip between them is not measured: an `ask` is a
//! cross-thread async round-trip, and under Callgrind (Valgrind serializes
//! all threads onto one simulated core) its instruction count folds in
//! runtime scheduling. The key owner's step at its largest batch is
//! measured on the floor device by wall clock instead
//! (`key_actor`'s `the_largest_handle_batch_on_this_machine`).

use std::collections::HashMap;

use curve25519_dalek::{constants::ED25519_BASEPOINT_POINT, Scalar};
use shekyl_crypto_pq::kem::HybridCiphertext;
use shekyl_curve_primitives::Commitment;
use shekyl_engine_state::{
    payment_id::PaymentId,
    transfer::{TransferDetails, SPENDABLE_AGE},
    BlockchainTip, LedgerBlock, ReorgBlocks,
};
use shekyl_types::{BlockHash, BlockHeight, TxHash};

use crate::engine::local_keys::output_handles_under;
use crate::engine::merge::{populate_engine_handle_fields, DetectedOutput, DetectionResidue};
use crate::engine::traits::key::OutputPosition;

/// View secret keying the deterministic `OutputHandle` derivation. Any
/// fixed 32-byte value drives `derive_output_handle` (cSHAKE256 PRF); the
/// cost is independent of its content.
const MERGE_BENCH_VIEW_SECRET: [u8; 32] = [0x6Du8; 32];

/// Batch size for the merge-path fixture: the number of freshly-merged
/// outputs whose handles one scan batch derives and writes.
///
/// `256` is a meaningful single-refresh wallet-output batch (large
/// enough that the per-output projection work dominates fixture
/// addressing overhead, small enough that the gungraun Valgrind run
/// completes within the §4.4 dynamic-check budget). The frozen baseline
/// pins to this workload at the merge SHA; a future
/// workload-characterization PR that needs a different N adds a sibling
/// builder rather than mutating this constant.
pub const MERGE_BENCH_OUTPUT_COUNT: usize = 256;

/// Fixture for the merge-path handle bench. Holds a `LedgerBlock`
/// pre-populated with `n` transfers whose engine-derived fields
/// (`source_ciphertext`, `output_handle`) are `None`, their on-chain
/// positions, a matching detection-residue map, and the flat
/// inserted-index list — the shape
/// [`Engine::apply_scan_result`](super::Engine::apply_scan_result) asks the
/// key owner about and hands the ledger owner.
///
/// [`run_projection`](MergeProjectionBenchFixture::run_projection) drives
/// the real derivation and the real post-pass over the batch; the
/// per-output cost is a `derive_output_handle` cSHAKE256, two `HashMap`
/// lookups and a ciphertext clone. Both are synchronous and runtime-free,
/// so this bench is gungraun-friendly (deterministic instruction count).
pub struct MergeProjectionBenchFixture {
    ledger: LedgerBlock,
    view_secret: [u8; 32],
    positions: Vec<OutputPosition>,
    residue: DetectionResidue,
    inserted: Vec<usize>,
}

/// Build one transfer with `source_ciphertext`/`output_handle` unset, so
/// the post-pass does full per-output work. Mirrors the canonical
/// `sample_transfer` shape in `benches/common/engine_fixture.rs`; kept in
/// lockstep with it (and with `TransferDetails`) if the struct grows
/// fields — a shape mismatch would let the bench measure the wrong thing.
fn unpopulated_transfer(seed: u64) -> TransferDetails {
    let lo = (seed & 0xff) as u8;
    let tx_hash = TxHash::from_bytes([lo; 32]);
    TransferDetails {
        tx_hash,
        internal_output_index: shekyl_types::OutputIndexInTx::from_raw(seed),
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
        key_image: None,
        spending_tx_hash: None,
        // The post-pass populates these from `None`; that is the measured work.
        source_ciphertext: None,
        output_handle: None,
        eligible_height: shekyl_types::BlockHeight::from_raw(100) + SPENDABLE_AGE,
        leaf_mark: shekyl_engine_state::LeafMark::Spendable,
        fcmp_precomputed_path: None,
        receive_attribution: shekyl_engine_state::ReceiveAttribution::default(),
    }
}

impl MergeProjectionBenchFixture {
    /// Build the fixture with `n` unpopulated transfers and a residue map
    /// matching all of them.
    pub fn new(n: usize) -> Self {
        let mut transfers = Vec::with_capacity(n);
        let mut positions = Vec::with_capacity(n);
        let mut residue = HashMap::with_capacity(n);
        for i in 0..n {
            let seed = i as u64;
            let td = unpopulated_transfer(seed);
            let key = (td.tx_hash, td.internal_output_index);
            positions.push(key);
            // A realistically-sized on-chain hybrid ciphertext (~1088-byte
            // ML-KEM + 32-byte X25519), so the per-output `clone()` in the
            // post-pass reflects production memcpy cost.
            residue.insert(
                key,
                DetectedOutput {
                    ciphertext: HybridCiphertext {
                        x25519: [(seed & 0xff) as u8; 32],
                        ml_kem: vec![(seed.wrapping_add(1) & 0xff) as u8; 1088],
                    },
                    // Derived again in the measured region
                    // (`run_projection`), from the same secret.
                    handle: output_handles_under(&MERGE_BENCH_VIEW_SECRET, &[key])[0],
                },
            );
            transfers.push(td);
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
        let ledger = LedgerBlock::new(transfers, Some(tip), reorg_blocks);
        let inserted = (0..n).collect();

        Self {
            ledger,
            view_secret: MERGE_BENCH_VIEW_SECRET,
            positions,
            residue,
            inserted,
        }
    }

    /// The measured work over the batch, both halves: each detected
    /// output's handle derived from the view secret by the key owner's
    /// loop and placed in the residue, then the ledger owner's post-pass
    /// that writes the handles and ciphertexts onto the merged rows.
    pub fn run_projection(&mut self) {
        let handles = output_handles_under(&self.view_secret, &self.positions);
        for (position, handle) in self.positions.iter().zip(handles) {
            if let Some(detected) = self.residue.get_mut(position) {
                detected.handle = handle;
            }
        }
        populate_engine_handle_fields(&mut self.ledger, &self.residue, &self.inserted);
    }

    /// Number of transfers whose `output_handle` is populated — a
    /// `black_box`-able witness that the projection ran (and a guard
    /// against the optimizer eliding the work).
    pub fn populated_count(&self) -> usize {
        self.inserted
            .iter()
            .filter(|&&i| self.ledger.transfers[i].output_handle.is_some())
            .count()
    }
}

/// No-arg, boxed builder for the merge-path fixture.
///
/// Boxed per the gungraun boundary rule
/// (`docs/design/STAGE_0_HARNESS.md` §4.2): the fixture carries a
/// `LedgerBlock` of [`MERGE_BENCH_OUTPUT_COUNT`] transfers (far above the
/// 64-byte cutoff), so passing it across the bench-function boundary by
/// value would dominate the measurement with memcpy. The `Box` moves
/// only an 8-byte pointer. The no-arg shape suits gungraun's
/// `#[bench::name(setup = …)]` attribute (resolved at macro-expansion
/// time, prefers a fully-applied function path) and criterion's
/// `iter_batched` setup closure (fresh fixture per measured invocation,
/// so the idempotent post-pass does full work every time).
pub fn build_merge_projection_fixture() -> Box<MergeProjectionBenchFixture> {
    Box::new(MergeProjectionBenchFixture::new(MERGE_BENCH_OUTPUT_COUNT))
}

/// Teardown for gungraun's `teardown = …`: taking ownership
/// schedules `Drop` outside the measured region (the symmetry rule,
/// §4.2). The criterion sibling does not need it (`iter_batched`
/// amortizes / excludes drop).
pub fn drop_merge_projection_fixture(_fixture: Box<MergeProjectionBenchFixture>) {}
