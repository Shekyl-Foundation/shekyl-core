// Copyright (c) 2025-2026, The Shekyl Foundation
//
// All rights reserved.
// BSD-3-Clause

//! Hand-written `extern "C"` bindings for the `external/randomx-v2`
//! C reference. Consumed exclusively by `shekyl-randomx-differential`
//! (the Phase 2g Rust/C differential test harness, and the Phase 3a
//! full-dataset parity harness and miner-shaped known-answer tool).
//!
//! See
//! [`docs/design/RANDOMX_V2_PHASE2G_PLAN.md`](../../../docs/design/RANDOMX_V2_PHASE2G_PLAN.md)
//! §1.4, §1.7, §3.5 (R1-D2 close), §3.16 R4-D4 (signature pin),
//! §5.2, and §5.7 (drift-prevention discipline).
//!
//! # Why this crate exists
//!
//! Per R1-D2 option (c) close, the harness consumes the C reference
//! through a dedicated `*-sys`-shaped sub-crate that owns the
//! `extern "C"` declarations and (at C3 per §8.1 / §5.2.2) the
//! linker directives. Three reasons:
//!
//! 1. **Audit boundary.** The light build declares the seven cache and
//!    VM symbols. The `full-dataset` feature adds the five miner
//!    symbols (`randomx_get_flags` and the four dataset functions).
//!    Both live in this one source file, audit-bounded against
//!    [`external/randomx-v2/src/randomx.h`](../../../external/randomx-v2/src/randomx.h)
//!    at the pinned fork commit (`aaafe71...`). Comparison against
//!    the C header is mechanical and one-time per fork-pin advance.
//!    Bindgen-generated declarations were rejected on auditability
//!    grounds per R1-D2 substrate-anchored rationale (generated code
//!    varies per bindgen version; for this surface the audit
//!    cost of hand-written declarations is one-time per fork-pin
//!    versus per-bindgen-version).
//! 2. **Sole-consumer discipline.** The Phase 2F crate-invariant
//!    grep gate
//!    ([`scripts/ci/check_randomx_crate_invariants.sh`](../../../scripts/ci/check_randomx_crate_invariants.sh))
//!    treats `extern "C"` declarations as a precedent-violation
//!    pattern in `shekyl-pow-randomx`. Localizing the FFI surface
//!    to this sub-crate keeps the verifier crate's Pattern C
//!    invariant intact while making the unsafe surface explicit
//!    here. T14 (§6.6) asserts this crate has exactly one consumer
//!    via `cargo metadata`.
//! 3. **Build-system isolation.** The `build.rs` (lands at C3 per
//!    §8.1; not yet present at C1) will emit
//!    `cargo:rustc-link-search` + `cargo:rustc-link-lib=static=randomx`
//!    directives gated on the `RANDOMX_V2_INSTALL_DIR` environment
//!    variable per R4-D3. The verifier crate gains no link surface.
//!
//! # Fork-pin coupling
//!
//! The light surface and the `full-dataset` surface are pinned against
//! `external/randomx-v2/src/randomx.h` at fork commit
//! `aaafe71322df6602c21a5c72937ac284724ae561`. The
//! `[package.metadata.shekyl]` `fork-pin-coupled = true` +
//! `fork-pin-sha = "aaafe71..."` markers in `Cargo.toml` are the
//! audit-trail anchors; T15 (§6.7) asserts the metadata SHA
//! matches the current HEAD of `external/randomx-v2` at per-PR
//! cadence. Any advance of the fork pin requires re-verifying both
//! surfaces against the new pin's `randomx.h` (R1-D2
//! reopening criterion).
//!
//! # Safety
//!
//! All declared functions are implicitly `unsafe` to call (Rust
//! 2021 edition treats functions inside an `extern` block as
//! `unsafe fn`). Callers must observe the lifetime + null-pointer
//! contracts in
//! [`external/randomx-v2/src/randomx.h`](../../../external/randomx-v2/src/randomx.h):
//!
//! - [`randomx_alloc_cache`] and [`randomx_create_vm`] return NULL
//!   on allocation failure; callers must check before use.
//! - The pointer returned by [`randomx_get_cache_memory`] is owned
//!   by the cache; callers must NOT free it, and must not retain it
//!   past the matching [`randomx_release_cache`] call.
//! - [`randomx_destroy_vm`] does NOT release the cache; callers
//!   must release the cache separately via [`randomx_release_cache`].
//! - Light-mode VM construction (R4-D5 disposition): pass a non-NULL
//!   `cache` and a NULL `dataset` to [`randomx_create_vm`]. The light
//!   build does not enable `full-dataset`, so it cannot name
//!   `randomx_get_flags`, `RANDOMX_FLAG_FULL_MEM`, or the dataset
//!   functions. Those exist for the Hole-1 parity bins, which are the
//!   feature's one consumer. The timing bench's further surface
//!   (`randomx_vm_set_cache`, large pages) is not part of this feature.
//!
//! This crate does not wrap the FFI in safe abstractions; consumers
//! (`shekyl-randomx-differential`'s `c_oracle.rs` per §5.1.8) are
//! responsible for the safe wrappers.

#![deny(unsafe_code)]
#![deny(missing_docs)]

#[cfg(feature = "full-dataset")]
use std::os::raw::c_ulong;
use std::os::raw::{c_int, c_void};

/// Opaque handle to a `randomx_cache` allocated by
/// [`randomx_alloc_cache`]. Zero-sized `_opaque: [u8; 0]` body
/// matches the established Shekyl FFI pattern (see
/// `rust/shekyl-daemon-rpc/src/ffi.rs` `CoreRpcHandle`) and avoids
/// implying a concrete size for an incomplete C type. Never
/// constructed or dereferenced by Rust code; only used through
/// `*mut RandomxCache` pointers returned by the C library.
#[repr(C)]
pub struct RandomxCache {
    _opaque: [u8; 0],
}

/// Opaque handle to a `randomx_vm` allocated by
/// [`randomx_create_vm`]. Zero-sized `_opaque: [u8; 0]` body
/// matches the established Shekyl FFI pattern (see
/// `rust/shekyl-daemon-rpc/src/ffi.rs` `CoreRpcHandle`) and avoids
/// implying a concrete size for an incomplete C type. Never
/// constructed or dereferenced by Rust code; only used through
/// `*mut RandomxVm` pointers returned by the C library.
#[repr(C)]
pub struct RandomxVm {
    _opaque: [u8; 0],
}

/// The dataset handle when `full-dataset` is off.
///
/// The enum has no variants, so a dataset value cannot be constructed.
/// [`randomx_create_vm`] still takes `*mut RandomxDataset`, and light
/// mode passes null. The `full-dataset` feature replaces this enum
/// with the opaque struct the miner symbols return.
#[cfg(not(feature = "full-dataset"))]
pub enum RandomxDataset {}

/// Opaque handle to a `randomx_dataset` allocated by
/// [`randomx_alloc_dataset`].
///
/// The full dataset is about 2 080 MiB. Same zero-sized opaque shape as
/// [`RandomxCache`]. Rust never constructs or dereferences a value; the
/// miner symbols return `*mut RandomxDataset`. The light build leaves
/// `full-dataset` off, and this struct is an empty enum there.
#[cfg(feature = "full-dataset")]
#[repr(C)]
pub struct RandomxDataset {
    _opaque: [u8; 0],
}

/// `randomx_flags` is a C `enum` with compiler-chosen integer
/// width; the type alias to [`c_int`] matches the C99 default of
/// `int`-sized enums on every platform the harness targets. The
/// harness uses [`RANDOMX_FLAG_DEFAULT`] for cache allocation and
/// [`RANDOMX_FLAG_V2`] for VM creation; see each constant's doc
/// for the per-call-site rationale.
pub type RandomxFlags = c_int;

/// `RANDOMX_FLAG_DEFAULT = 0` per
/// [`external/randomx-v2/src/randomx.h`](../../../external/randomx-v2/src/randomx.h)'s
/// `randomx_flags` enum. Software-only execution: no JIT, no
/// large-pages, no AES-NI. Slowest path but deterministic across
/// platforms — required for the harness's byte-equality assertions
/// on heterogeneous runners (per R4-D5 cache-flag choice
/// rationale).
pub const RANDOMX_FLAG_DEFAULT: RandomxFlags = 0;

/// `RANDOMX_FLAG_V2 = 128` per
/// [`external/randomx-v2/src/randomx.h`](../../../external/randomx-v2/src/randomx.h)'s
/// `randomx_flags` enum. Selects the v2 algorithm at VM execution
/// time: `external/randomx-v2/src/program.hpp:57` reads
/// `(flags & RANDOMX_FLAG_V2) ? RANDOMX_PROGRAM_SIZE_V2
/// : RANDOMX_PROGRAM_SIZE_V1`, switching the per-block program
/// size from v1's 256 to v2's 384. The VM constructor stores the
/// flag in `vmFlags` (per `external/randomx-v2/src/virtual_machine.hpp:63`)
/// and the `randomx::v2_changes` / `executeBytecode` paths
/// branch on `(vmFlags & RANDOMX_FLAG_V2)` at runtime.
///
/// **Pass to [`randomx_create_vm`], not [`randomx_alloc_cache`].**
/// `randomx_alloc_cache` masks its `flags` argument to
/// `(RANDOMX_FLAG_JIT | RANDOMX_FLAG_LARGE_PAGES)` only
/// (`external/randomx-v2/src/randomx.cpp:79`); the V2 bit is
/// silently ignored at cache-allocation time. The cache memory
/// layout is identical for v1 and v2, so a single `randomx_cache`
/// instance can back either VM flavor — the distinction is
/// runtime-only and lives entirely in the VM. This matches the
/// upstream test pattern at
/// `external/randomx-v2/src/tests/tests.cpp:1032`
/// (`randomx_create_vm(RANDOMX_FLAG_V2, cache, nullptr)`).
///
/// **Provenance.** The D1 substrate triage at
/// [`rust/shekyl-randomx-differential/tests/divergence_triage.rs`](../../../rust/shekyl-randomx-differential/tests/divergence_triage.rs)
/// localized the "RandomX v2 verifier divergence on T1/T2 large
/// random data" FOLLOWUP (V3.0 pre-genesis queue) to the harness
/// silently constructing v1 VMs against Rust-v2 subjects, by
/// observing that the t16 fixture
/// (`rust/shekyl-pow-randomx/tests/vectors/reference/vm/t16_vm_compute_hash_real.meta.txt`
/// line 21: `vm flags = RANDOMX_FLAG_V2`) agreed with Rust but
/// disagreed with the harness's `randomx_calculate_hash` output.
/// Exposing the constant here is the substrate change that lets
/// `c_oracle.rs` and `gen_canonical_outputs.rs` fix the
/// misconfiguration in their respective `randomx_create_vm`
/// call sites.
pub const RANDOMX_FLAG_V2: RandomxFlags = 128;

/// `RANDOMX_FLAG_FULL_MEM = 4` per
/// [`external/randomx-v2/src/randomx.h`](../../../external/randomx-v2/src/randomx.h)'s
/// `randomx_flags` enum. Fast mode: the VM reads a full dataset
/// instead of computing dataset items from the cache. Pass to
/// [`randomx_create_vm`] with a non-NULL `dataset` and a NULL
/// `cache`. The Hole-1 bins OR it with [`randomx_get_flags`]'s result
/// and [`RANDOMX_FLAG_V2`]. The light build does not enable
/// `full-dataset`, so it cannot name this constant.
#[cfg(feature = "full-dataset")]
pub const RANDOMX_FLAG_FULL_MEM: RandomxFlags = 4;

extern "C" {
    /// Allocate a `randomx_cache` instance. Returns NULL on
    /// allocation failure; callers must check before use. Caller
    /// releases via [`randomx_release_cache`].
    pub fn randomx_alloc_cache(flags: RandomxFlags) -> *mut RandomxCache;

    /// Initialize the cache from a seed (the RandomX "key"). `key`
    /// is a pointer to `key_size` bytes; the cache is filled from
    /// the seed via Argon2d-512 per `specs.md` §7.1. Must be called
    /// after [`randomx_alloc_cache`] and before
    /// [`randomx_create_vm`] with this cache.
    pub fn randomx_init_cache(cache: *mut RandomxCache, key: *const c_void, key_size: usize);

    /// Return a pointer to the cache's internal memory (the 256-MiB
    /// Argon2d-fill buffer). Used by §5.1.7 + R1-D14 for the
    /// SHA-256 cache-equivalence precondition: the harness streams
    /// `RANDOMX_CACHE_SIZE` bytes through a `Sha256` hasher and
    /// compares against the Rust subject's cache fingerprint
    /// computed via `shekyl_pow_randomx::PreparedCache::cache_block_bytes_for_testing`
    /// (gated on the `test-internals` feature per R5-D1). The
    /// pointer is owned by the cache; do not free, and do not
    /// retain past the matching [`randomx_release_cache`] call.
    pub fn randomx_get_cache_memory(cache: *mut RandomxCache) -> *mut c_void;

    /// Release a cache allocated via [`randomx_alloc_cache`].
    pub fn randomx_release_cache(cache: *mut RandomxCache);

    /// Create a VM. Light mode (R4-D5): a non-NULL `cache` and a NULL
    /// `dataset`. Fast mode (`full-dataset`, `RANDOMX_FLAG_FULL_MEM`):
    /// a NULL `cache` and a non-NULL `dataset`. Returns NULL on
    /// allocation failure; callers must check before use.
    pub fn randomx_create_vm(
        flags: RandomxFlags,
        cache: *mut RandomxCache,
        dataset: *mut RandomxDataset,
    ) -> *mut RandomxVm;

    /// Destroy a VM created via [`randomx_create_vm`]. Does NOT
    /// release the cache; callers must release the cache separately
    /// via [`randomx_release_cache`].
    pub fn randomx_destroy_vm(machine: *mut RandomxVm);

    /// Compute one RandomX hash. `input` is a pointer to
    /// `input_size` bytes; `output` is a pointer to a 32-byte
    /// buffer that receives the hash. Equivalent at the byte level
    /// to `RandomxHash::calculate(rxvm, input).bytes` in the Rust
    /// port (the byte-equality assertion is the harness's
    /// correctness gate per T1 / T2).
    pub fn randomx_calculate_hash(
        machine: *mut RandomxVm,
        input: *const c_void,
        input_size: usize,
        output: *mut c_void,
    );
}

#[cfg(feature = "full-dataset")]
extern "C" {
    /// The flags the C library recommends for this CPU (JIT, hardware
    /// AES, the Argon2 SIMD variant): what a miner passes. The result
    /// does not include full-mem, large pages, or the secure flag.
    /// The light differential harness does not enable `full-dataset`;
    /// it pins [`RANDOMX_FLAG_DEFAULT`] for cross-runner determinism.
    pub fn randomx_get_flags() -> RandomxFlags;

    /// Allocate a full dataset (about 2 080 MiB). Returns NULL on
    /// allocation failure; callers must check before use. The allocator
    /// honors large pages only, and this crate does not request them.
    /// Caller releases via [`randomx_release_dataset`].
    pub fn randomx_alloc_dataset(flags: RandomxFlags) -> *mut RandomxDataset;

    /// The number of items in a full dataset.
    pub fn randomx_dataset_item_count() -> c_ulong;

    /// Compute `item_count` dataset items from `start_item` out of an
    /// initialized cache. The C function requires `start_item` below the
    /// dataset size and `start_item + item_count` within it. Disjoint
    /// ranges may be filled from several threads at once (the library's
    /// own benchmark does this); the cache must outlive every call.
    pub fn randomx_init_dataset(
        dataset: *mut RandomxDataset,
        cache: *mut RandomxCache,
        start_item: c_ulong,
        item_count: c_ulong,
    );

    /// Release a dataset allocated via [`randomx_alloc_dataset`].
    pub fn randomx_release_dataset(dataset: *mut RandomxDataset);
}
