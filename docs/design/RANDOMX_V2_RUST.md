# RandomX v2 — Rust verifier + C miner

**Status:** LIVING CONTRACT (last-verified 2026-09-16). Phase 0
deliverable for the RandomX v2 Rust port. Companion:
[`RANDOMX_V1_FALLBACK.md`](./RANDOMX_V1_FALLBACK.md). Phase 0
discharged by Phase 1 landing PR #54 merge
`c0c4a11e59145a304690589d0856827907b5985b` (2026-05-19); the
"must pass the Phase 0 review cycle before any code lands" gate
is discharged at that SHA. Phase 4 deletion of `IPowSchema` /
`pow_registry` landed 2026-09-15.

**Scope.** Shekyl's target proof-of-work is RandomX v2 from the
Shekyl-Foundation RandomX fork. Verification is a Rust pure-software
interpreter; mining keeps the fork's C/JIT implementation as a
miner-only artifact. No backward compatibility is preserved: no
CryptoNight, no RandomX v1 dispatch, and no `RX_BLOCK_VERSION` gate.

---

## 1. Why RandomX v2

### 1.1 The fork relationship

RandomX v2 is an **upstream tevador algorithm**, not a Shekyl-only
variant. The bulk v2 change landed in upstream
[`tevador/RandomX` PR #317](https://github.com/tevador/RandomX/pull/317)
(merge commit `bb6ed2c`). Subsequent commits are tweaks, RISC-V vector
support, ARM64 JIT fixes, and the `v2.0.1` release-prep commit at
`aaafe71` (2026-05-10).

Shekyl vendors v2 through the `Shekyl-Foundation/RandomX` fork at
<https://github.com/Shekyl-Foundation/RandomX>. As of Phase 0 the fork
tracks upstream `master` without divergence — its commit log matches
upstream PR-numbered history (`#329`, `#326`, `#324`, …). The fork
exists as a **pin-and-audit-trail** so that Shekyl can:

- Pin a known commit independent of upstream history rewrites or
  branch deletions.
- Apply targeted hardening or backport security fixes if upstream
  becomes unresponsive.
- Carry Shekyl-specific build or packaging changes that upstream
  would not accept.

**Non-divergence is a load-bearing strategic posture, not an
accident.** Staying non-divergent is what lets Shekyl inherit Monero's
production v2 deployment experience and the Monero-funded v2 audit
(see §1.4) by simply repointing the pin. Any Shekyl-specific patch on
top of upstream would forfeit that inheritance — upstream fixes would
no longer apply cleanly, and audit findings would need re-verification
against the patched code. The fork therefore stays vanilla until
there is a specific named reason to diverge, and that reason has to
clear the same review bar as any other consensus change.

This is the "disposable fork" disposition from
`110-shekyl-first.mdc` — useful for control, deletable when the cost
exceeds the value.

### 1.2 Pinned source

- **Pinned fork commit:** `aaafe71` (`Prepare v2.0.1 release (#329)`,
  2026-05-10) on `Shekyl-Foundation/RandomX` `master`.
- **v2 algorithm-introducing commit:** `bb6ed2c` (upstream PR #317,
  `RandomX v2`) — reachable from the pinned commit.
- **Phase 0 reference clone:** during Phase 0, contributors may keep a
  sibling clone of `Shekyl-Foundation/RandomX` (alongside `shekyl-core/`)
  at the same pin for reading audits, specs, and design rationale
  without round-tripping through the submodule. The location is
  contributor-local convention, not part of the build. The build-time
  artifact is the submodule Phase 1 adds at `external/randomx-v2`,
  pinned to the same commit (`aaafe71`). Contributors who prefer not to
  keep a sibling clone can browse the fork at
  https://github.com/Shekyl-Foundation/RandomX at the pinned commit.
- **Current `external/randomx` submodule (v1-era):** pinned at
  `102f8acf` (`bump benchmark version to 1.2.1`), reachable from the
  pre-PR-#317 history of the same fork. Unlinked from consensus in
  Phase 3c (PR #235). Phase 4 (`IPowSchema` deletion) **landed 2026-09-15**.

### 1.3 What v2 changes vs v1 (concretely)

From `doc/design_v2.md` in the fork at the pinned commit:

1. **CFROUND throttling.** v1's CFROUND changed the FP rounding mode
   every main-loop iteration, costing up to 10% of hashrate on Ryzen
   CPUs because x86 was not designed for that frequency of rounding-
   mode flips. v2 throttles CFROUND to roughly every 16th execution.
2. **AES tweak.** v2 mixes the F and E registers with AES instead of
   XOR (spec §4.6.2 step 10). This roughly doubles AES per hash
   (using a previously-idle gap), puts AES inside the main loop so a
   specialized scratchpad-only AES circuit no longer suffices, and
   improves scratchpad entropy.
3. **Program size 256 → 384 instructions.** Since v1 shipped in 2019,
   CPU clocks and IPC have improved much faster than DRAM latency.
   Larger programs give the CPU more useful work to do while waiting
   on memory.
4. **Two-iteration dataset prefetch lookahead** (the `mp` register,
   defined alongside `ma` in `doc/specs.md`). Complements the program-
   size increase by hiding more DRAM latency.

The reported net effect on Zen 3 / Zen 4 / Zen 5 CPUs is roughly
98 %–110 % of v1 hashrate but **~130 %–165 % of "VM+AES work per
Joule"**. v2 is ~1.5× heavier per program, so similar wall-time
hashrate translates to more useful computation per watt.

None of these changes touch the underlying cryptographic primitives
(Argon2d cache derivation, Blake2b finalization, AES-NI). They are
VM-instruction-mix and prefetch tweaks. That bounds the Phase 0
algorithm-review scope: review the v1→v2 delta, not RandomX from
scratch.

### 1.4 Algorithm-review status and release-time gating

#### Inherited v1 audits

The fork's `audits/` directory carries the four 2019 audits of
RandomX v1:

- Trail of Bits
- X41 D-SEC
- Kudelski Security
- Quarkslab

These cover v1 and are not invalidated by the v2 delta because v2 does
not change primitives. They are **not** an audit of v2. v2 needs its
own independent review of the v1→v2 delta:

- Does CFROUND throttling preserve the randomness-uniformity argument?
- Does the F/E AES-mix change the ASIC-resistance argument in either
  direction?
- Does the prefetch-lookahead change introduce a side-channel that v1
  did not have?

#### Monero is the parallel deployer and audit funder

The two questions earlier rounds left open ("who else deploys v2?"
and "who funds the delta review?") both resolve to **Monero**:

- **Deployment.** Monero is in the process of deploying upstream
  RandomX v2 (PR #317). Their production rollout — including miner
  ecosystem adaptation, pool software updates, and real-world
  hashrate behavior — runs in parallel with Shekyl's implementation
  work.
- **Audit.** Monero is funding the v1→v2 delta audit. Because Shekyl
  is non-divergent from upstream (§1.1), that audit's scope covers
  Shekyl's pinned code byte-for-byte. Shekyl inherits the result
  without paying for or coordinating the audit.

#### Shekyl's parallel-build, release-gate posture

Shekyl is **not waiting** on Monero. Implementation work proceeds in
parallel:

- **Phase 0** (design docs) — independent of Monero.
- **Phase 1** (submodule, build flag) — independent of Monero.
- **Phase 2** (Rust verifier crate) — independent of Monero, because
  the spec at the pinned commit is stable and v2's primitives are
  unchanged. The verifier can be implemented, tested against spec
  vectors, and differentially compared to the C reference without
  any Monero-side action.
- **Phase 3 / Phase 4** (FFI cutover, legacy deletion) — independent
  of Monero, gated only by the Track B wallet-V3.2 prerequisite.

The dependency on Monero is **release-time**, not
implementation-time. Before Shekyl's mainnet release:

1. Monero's v2 production deployment must have had meaningful
   exposure (specific duration recorded in the release checklist;
   target: at least one full epoch transition cycle plus a
   conservative observation window for incident detection).
2. The Monero-funded v1→v2 delta audit must have completed without
   findings that contraindicate v2 for genesis under
   `00-mission.mdc` commitment #1.

If either condition fails — Monero finds a v2 issue in production, or
the audit surfaces a delta-specific weakness — Shekyl's recovery is
**not** an unpin-and-revert of a v1 submodule SHA. Phase 3c deleted
the v1 C path; Phase 4 deleted `IPowSchema` / `pow_registry`. The
fallback is: re-add a CMake target that links a v1 verifier, plus the
v1 `#[cfg]` in `shekyl-pow-randomx`, per
[`RANDOMX_V1_FALLBACK.md`](./RANDOMX_V1_FALLBACK.md). That is a
deliberate re-introduction of a deleted path, not a SHA flip.

This is what the non-divergence posture still buys: the v1 algorithm
is reconstructible from the same spec. It is **not** a one-line
submodule revert.

#### What this means for the Phase 2 gate

The previous draft listed an algorithm-review gate **before Phase 2**
("external v2 algorithm review must complete and conclude fit-for-
production"). That gate is **removed**. It was the wrong place to gate
because:

- Phase 2 produces a Rust verifier whose correctness is established
  against the spec and the C reference; it does not assume v2 is
  cryptographically sound, it just faithfully implements v2.
- Gating Phase 2 on Monero's audit completion would either (a) delay
  Shekyl's implementation behind external work Shekyl does not
  control, or (b) force Shekyl to commission its own audit ahead of
  Monero's, duplicating effort for no security gain given the
  non-divergence posture.

The gate moves to **release** (Phase 5+, before mainnet), where it
becomes the explicit release-checklist item described above. Phase 4
deletion of `IPowSchema`/`pow_registry` **landed 2026-09-15**. Switching
to v1 fallback would re-add a CMake target, not restore dispatch
scaffolding: v1-only shipping is still a single-algorithm deployment.

## 2. Permanent C/Rust Split

The split is permanent:

- **C/JIT stays miner-only.**
- **Rust interpreter owns daemon verification.**

The JIT is not a good Rust migration target. Any JIT is structurally
unsafe: it allocates executable memory, emits raw instruction bytes,
manages W^X transitions, and trusts an encoder. Rust would not remove
that risk; it would wrap it in large `unsafe` regions while replacing a
production-exposed C emitter with new code.

Cranelift is also the wrong abstraction. RandomX's ASIC-resistance
properties depend on the generated instruction mix. An optimizing IR can
change the shape the algorithm relies on. The miner wants a near-1:1
bytecode-to-native emitter, which is what the fork's C implementation
already provides.

The mining ecosystem also consumes the C ABI. Forcing miners to adopt a
Rust crate would raise the integration bar for hobbyist miners, which
cuts against the accessibility goal RandomX is supposed to serve.

The daemon verification path does not need a JIT. It verifies one hash
per block, not millions of hashes per second. The C JIT is retained for
mining throughput and structurally isolated from daemon verification by
CI (§7).

## 3. Spec Is the Source of Truth

The Rust verifier is implemented from the v2 spec, not from the C
implementation. The C reference is a cross-check. If the spec and C
reference disagree, the spec wins and the C fork receives a bug report.
Since the fork tracks upstream `tevador/RandomX`, the spec-vs-C bug
report flows upstream (with a CC to the Shekyl-Foundation fork
maintainer).

The spec at the pinned fork commit (§1.2) lives in three files:

- `doc/specs.md` — the canonical algorithm spec, with v1+v2 deltas
  marked inline (e.g. "RandomX v2: `mp` is a name alias for `ma`",
  "RandomX v2: `f0 = AES encrypt of f0 with e0 as key`, …").
- `doc/design_v2.md` — the v2-specific rationale (CFROUND throttling,
  F/E AES mix, program size, prefetch lookahead, performance tables).
- `doc/configuration.md` — the parameter table showing v1 vs v2 values
  (e.g. `RANDOMX_PROGRAM_SIZE: v1=256, v2=384`).

These three files are the Rust port's normative reference. The Rust
port cites them by §number; review must verify those citations are
stable at the pinned commit before Phase 2.

This avoids the failure mode where the Rust port matches the C library
while both diverge from the specification.

Phase 2 test hierarchy:

- Spec vectors are required for every primitive and opcode family.
- Differential tests compare Rust and C over a corpus of
  `(seedhash, data)` inputs.
- Differential success is necessary but not sufficient; spec-vector
  success remains the canonical correctness condition.

Test-vector provenance is recorded per primitive in Phase 2:

- If the v2 spec ships canonical vectors, those are the vectors checked
  in and committed under `rust/shekyl-pow-randomx/tests/vectors/spec/`.
  Each vector file records the spec section it derives from.
- If the spec defines a primitive but ships no vectors, vectors are
  generated from the C reference at the pinned fork commit, checked in
  under `rust/shekyl-pow-randomx/tests/vectors/reference/`, and labelled
  as derived. A derived vector that disagrees with a later spec update
  is treated as a C-reference bug, not a Rust-port bug.
- The differential corpus in
  `rust/shekyl-pow-randomx-difftest/` is generated, not checked in, so
  its inputs are reproducible from a fixed RNG seed.

This split keeps the "spec wins over C" rule mechanical: spec vectors
fail loudly if the Rust port matches the C reference but diverges from
the spec.

## 4. Derived-First Design

Per [`118-type-placement.mdc`](../../.cursor/rules/118-type-placement.mdc),
RandomX verification values are transform-shaped:

- `Cache::derive(seedhash) -> Cache`
- `Dataset::derive(cache) -> Dataset` (miner-only)
- `Vm::new(cache)` and `Vm::compute(data) -> Hash`
- `compute_hash(cache, data) -> Hash`

The canonical definition is the function. Storing the result is a memo,
not protocol state.

The inherited C code uses process-global caches, thread-local VMs, and
an async cache-rebuild state machine. That shape is appropriate for a
miner trying to sustain high throughput, but it is not the architecture
Shekyl wants on the verifier path. Per
[`16-architectural-inheritance.mdc`](../../.cursor/rules/16-architectural-inheritance.mdc),
inheriting code is not inheriting architecture.

The Rust verifier crate, `shekyl-pow-randomx`, therefore exposes pure
derivations and opt-in memoization helpers. It does not instantiate
module-level mutable state.

## 5. FFI Surface

> **Superseded (2026-11-14).** The export this section specifies, and the process-global `CacheStore` behind it, are no longer in the tree: the workspace has no C ABI (rule 125), and `CacheStore` is deleted. One crate, `shekyl-hasher`, owns every RandomX cache the daemon holds, and every hash is a job on it ([`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md)). The text below is the contract as it stood while a C++ caller linked the export.

The hashing export is one function. The daemon does not call it: since
the DRS-X flip the Rust ingest owns the chain and hashes through the
node's one hasher (§6). Callers are the C++ parity gates
(`tests/unit_tests/mining_parity.cpp`, `tests/randomx_v2_parity`).

```c
int32_t shekyl_pow_randomx_v2_hash(
    const uint8_t (*seedhash)[32],
    const uint8_t* data,
    size_t data_len,
    uint8_t (*out_hash)[32]);
```

The pointer-to-array form is the ABI (`RANDOMX_V2_PHASE3_PLAN.md` §2.7
#1). A decayed `const uint8_t*` re-admits the wrong-sized-buffer bug
the typed pointer was added to prevent.

Semantics:

- `seedhash` points to exactly 32 bytes (`const uint8_t[32]`);
  `out_hash` receives exactly 32 bytes on success.
- `data` / `data_len` (§17): `data == NULL` is valid iff `data_len == 0`;
  `data == NULL && data_len > 0` returns `ERR_NULL_PTR`; `data_len`
  above the 2 MiB hashing-blob bound returns `ERR_DATA_TOO_LARGE`. On
  any non-zero return `*out_hash` is untouched.
- The export memoizes in its own process-global `CacheStore` and derives
  on the first use of a seed. That store is not the node's.
  *Records-was (Phase 3 until the DRS-X flip):* `shekyl_pow_randomx_v2_set_canonical`
  eagerly derived the seedhash's 256 MiB cache and sticky-pinned it,
  called by the C++ chain at tip advance, on the premise that only C++
  block-handling code knew the canonical seedhash. The ingest's pin does
  both now (§6), and the export is deleted.
- Return codes follow `RULE_40_FFI_DISCIPLINE.md`: `SHEKYL_POW_RANDOMX_V2_OK`
  (`0`) on success; negatives for distinct failure modes
  (`ERR_NULL_PTR -1`, `ERR_DATA_TOO_LARGE -2`,
  `ERR_CACHE_DERIVE_FAILED -3`, `ERR_INTERNAL -4`; the last two are
  reserved and never returned under `panic = "abort"`, kept for §17
  taxonomy parity).
- `shekyl-pow-randomx` holds no module-level state. The memo lives in
  `shekyl-ffi`.

The seed-epoch schedule is four pure exports. Each returns the value.
The daemon reads the epoch length from
`shekyl_pow_randomx_v2_seed_epoch_blocks`. *Records-was:* the original
§5 left `shekyl_pow_randomx_v2_seedheight(height, out_seedheight) -> i32`
discretionary and unshipped; PR #235 landed the schedule as `u64` and
`bool` returns (`RANDOMX_V2_PHASE3_PLAN.md`).

```c
uint64_t shekyl_pow_randomx_v2_seedheight(uint64_t height);
uint64_t shekyl_pow_randomx_v2_next_seedheight(uint64_t height);
uint64_t shekyl_pow_randomx_v2_seed_epoch_blocks(void);
bool shekyl_pow_randomx_v2_seed_epoch_overridden(void);
```

Explicitly not exported:

- `prewarm`
- `set_canonical` — **deleted at the DRS-X flip**. The Rust ingest pins
  the canonical seed itself (§6), so no C++ signal exists to carry.
- `set_main_seedhash` — the inherited asynchronous dataset-init state
  machine (background threads, reorg scheduling, lifecycle calls).
  Deleted, not ported. Its purpose, pinning the canonical cache, is the
  ingest's synchronous pin (§6). *Records-was:* from Phase 3 until the
  DRS-X flip that pin was `…_set_canonical`. See §4 of
  `RANDOMX_V2_PHASE3_PLAN.md`.
- `set_miner_thread`
- `get_miner_thread`
- `allocate_state`
- `free_state`

Those names manage inherited state the derived-first verifier does not
have.

## 6. No Prewarm

Prewarm is not an export, and a hash does not fill a cache on its own.

One crate owns every cache in the daemon: `shekyl-hasher`, above this
one ([`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md)). This crate
derives a cache and hashes under one; it keeps none.

- A hash is a job on its seed (`Hasher::run`, `Hasher::lend`). The
  hasher builds that seed's cache for the job when it is not warm, on
  its one builder thread and under a permit, inside a cap of three.
- The ingest ranks the seeds the node needs: the window's one or two,
  and the seed of the most-work chain the window does not cover. A
  window seed is named once its block is on the chain, 64 blocks before
  its first use, and the hasher builds it then. That is the Decision #6
  mitigation (`RANDOMX_V2_PLAN.md`; `RANDOMX_V2_PHASE2C_PLAN.md`
  §5.11.7).
- The miner and the RPC's `pow` borrow only a cache that is already
  warm (`Hasher::lend_warm`) and build none.

A job's substrate hashes under the job's seed and no other: a longhash
asked for another seed is `SubstrateFault::SeedNotLent` and builds
nothing. Gated in `shekyl-chain-ingest` by
`a_longhash_for_another_seed_faults_and_builds_nothing`,
`a_ranked_seed_is_built_once`, and
`the_follower_waits_for_the_new_epochs_seed_and_the_miner_mines_its_first_block`.

One derivation per epoch, paid when the window first names the seed:

- `SEEDHASH_EPOCH_BLOCKS = 2048`
- `DIFFICULTY_TARGET_V2 = 120` seconds
- One derivation per epoch is about once every 2.84 days.
- 150-200 ms is an acceptable cost for that one-off.
- During a 600k-block initial sync, about 293 epoch transitions add
  roughly 44 seconds of cache-derivation overhead.

That overhead is noise relative to per-hash verification time. The
inherited async cache-rebuild state machine would add scheduling, reorg
edge cases, background threads, and lifecycle calls for a cost below
the user-visible threshold. It is not ported.

There is no supported fake-prewarm. The store holds two caches, so a
fill that is neither the pin nor the branch preparation can be evicted
before use, and on the ingest path a hash fills nothing. A design that
needs prewarm proposes a new design doc that revisits this decision.

## 7. Isolation Invariants

Two invariants are load-bearing.

### 7.1 C library absent from daemon verification

Daemon binaries built with `BUILD_RANDOMX_V2_MINER_LIB=OFF` must contain
zero symbols from the C v2 library:

- `randomx_alloc_cache`
- `randomx_alloc_dataset`
- `randomx_create_vm`
- `randomx_init_cache`
- `randomx_init_dataset`
- `randomx_destroy_vm`
- `randomx_vm_set_cache`
- `randomx_calculate_hash`
- `randomx_dataset_item_count`
- `randomx_get_flags`

Linux/macOS CI uses `nm` against that explicit list. Windows CI uses the
equivalent `dumpbin /symbols` check. The check must not become a broad
`randomx_*` grep because Rust-internal symbol names may contain
`randomx` without linking the C library.

### 7.2 `shekyl-pow-randomx` has no C ABI

All C ABI lives in `shekyl-ffi` and uses the
`shekyl_pow_randomx_v2_*` prefix. The verifier crate never defines
`#[no_mangle]`, `#[unsafe(no_mangle)]`, `#[export_name = "..."]`,
`#[unsafe(export_name = "...")]`, or exported `extern "C" fn` Rust
functions. The CI grep in
[`RANDOMX_V2_PLAN.md`](./RANDOMX_V2_PLAN.md) Phase 2f enforces this
mechanically; the design-doc surface and the CI surface name the same
patterns so a future contributor cannot weaken one without touching
the other.

The verifier crate also forbids module-level runtime-mutable state.
Immutable tables are allowed; `static mut`, `Mutex`, `RwLock`, `OnceCell`,
`OnceLock`, `Lazy`, and atomics at module scope are not.

### 7.3 `shekyld` binary checks (`check_randomx_symbol_isolation.sh`)

The script in `scripts/ci/check_randomx_symbol_isolation.sh` is the
binary half of §7.1. It reads `nm` / `nm --demangle` of a linked
`shekyld` (per-PR on the Ubuntu 24.04 artifact in `build.yml`; also the
differential cron). Six checks, exact names, never a `randomx_*` glob:

1. The ten §7.1 C-ABI entry points are absent.
2. Deleted CryptoNote DAA (`cryptonote::next_difficulty` family) is absent.
3. `shekyl_pow_randomx_v2_hash` is present (the daemon still embeds the
   Rust verifier).
4. `aes`-crate internals are present, per the Phase 2b disposition: a
   function symbol whose demangled path starts at the crate root
   (`aes::…`, or a receiver `<aes::…`). `aes::` deeper in a path (drop
   glue over an `aes` type, a foreign type's impl of an `aes` trait) or
   on a data symbol does not count. The check reads the demangled path
   because rustc 1.97 mangles as v0 (`_R…`), not legacy (`_ZN…`).
5. `cn_slow_hash` / unprefixed `slow_hash_{allocate,free}_state` are
   absent (Phase 4 deleted CryptoNight).
6. `cryptonote::set_pow_hash_override_for_tests` is absent (gc-sections
   dropped the CEN-D2 setter), and the deleted schema-level names
   (`IPowSchema`, `set_pow_schema_override_for_tests`,
   `get_pow_for_height`) stay deleted. The former presence anchors
   (`cryptonote::hash_pow_randomx`, `s_pow_hash_override_for_tests`)
   left with the C++ PoW at the DRS-X flip; checks 3 and 4 (the Rust
   verifier's symbols) are the anchors that keep this absence from
   passing vacuously. Source counterpart: `check_pow_test_seam.sh`,
   anchored on `shekyl_pow_randomx::compute_hash` and the ingest's call
   to it. A new setter is a new name, added here and in the source gate
   together — this check does not glob.

## 8. Performance Targets

**Withdrawn 2026-11-29 (Rick).** This section's absolute figures are
withdrawn: the C light-VM-JIT baseline, the 200 ms cache-derivation
target, and the 36 ms per-hash ceiling with the four hours of sync it
implies. They were set against a C path that no longer exists, and the
measured costs are many times them
([`RANDOMX_ROUNDING_DECISION.md`](RANDOMX_ROUNDING_DECISION.md) §7).
No new target is stated here. The gate that holds is the ratio:
`LATENCY_RATIO_BUDGET` = 4.0 in
`rust/shekyl-randomx-differential/src/mode_latency.rs` (re-derived
from 3.0 on 2026-12-13; the derivation is on the constant), the Rust
verifier's median hash time against the C reference's interpreter on
the same hardware. Restated targets are Rick's ruling
([`docs/FOLLOWUPS.md`](../FOLLOWUPS.md)).

The C baseline is the current light-VM-JIT path described by
`src/crypto/rx-slow-hash.c` comments: roughly 10-15 ms per hash.

Phase 2 targets (WITHDRAWN 2026-11-29 — the figures below are that
withdrawn wording; the live gate is the 4.0 ratio above):

- Rust interpreter median per-hash latency must be at most 3.0x the C
  light-VM-JIT median on the same hardware.
- Cache derivation must be at most 200 ms.
- Per-call `Vm` allocation must be at most 100 us. If it exceeds that,
  Phase 2 adds an opt-in `VmPool` type; the pool is caller-owned and
  not module-level state.

At the 3.0x ratio (WITHDRAWN 2026-11-29 Phase 0 wording), a 600k-block sync adds about four hours of PoW
verification time over the C light-VM-JIT baseline:

- C baseline midpoint: 12 ms/hash.
- Rust target ceiling: 36 ms/hash.
- Delta: 24 ms/hash.
- 600,000 blocks x 24 ms ~= 4 hours.

That four-hour delta is the Phase 0 review question. If review rejects
it, the target tightens before Phase 2 starts.

Per-PR CI uses a synthetic benchmark of 1024 hashes at fixed seedhashes
and fixed inputs, checking the median Rust/C ratio. Full 600k-block sync
timing is a release-gate test, not per-PR CI.

Pre-genesis, the 600k-block release-gate test cannot run against a real
Shekyl chain because that chain does not yet exist. Phase 0 records the
substitute used until genesis:

- A synthetic chain harness deterministically generates 600,000 block
  headers with valid seedhash transitions every 2048 blocks, fixed
  hashing-blob sizes, and a fixed RNG seed.
- The harness lives under `tests/release_gates/randomx_v2_sync/` and
  reuses the same FFI entry point the daemon uses.
- The harness replaces the real chain for the release-gate metric;
  once a Shekyl stressnet or mainnet of comparable length exists, the
  release-gate switches to that and the synthetic harness becomes a
  regression test only.

The release-gate threshold is wall-time-over-baseline, not absolute
wall time, so the synthetic harness comparison stays valid across
hardware changes.

## 9. Environment and Consensus Constants

No Monero-era RandomX env vars carry forward.

- `MONERO_RANDOMX_UMASK` becomes an explicit verifier configuration
  parameter if needed; no env var.
- `MONERO_RANDOMX_FULL_MEM` is miner-only; verifier code does not use
  the full 2 GiB dataset **today** — a measure-first staging, not a
  foreclosure: `Dataset::derive(cache)` is a planned transform (§4) and
  the verifier-side dataset mode is revisited on the measurement
  [`RANDOMX_V2_MINING_ASYMMETRY.md`](RANDOMX_V2_MINING_ASYMMETRY.md)
  option (a) names (clarified 2026-09-19 after E2's pre-flight read this
  line as a ruling; `DRS_E2_REPLAY_DRIVER.md` RD-F11 — the replay pipeline
  emits that measurement).
- `SEEDHASH_EPOCH_BLOCKS` becomes a typed constant.
- `SEEDHASH_EPOCH_LAG` becomes a typed constant.

Operator overrides of consensus-critical constants are deleted, not
renamed to `SHEKYL_*`. That follows `60-no-monero-legacy.mdc` and the
system-autonomy rule: consensus defaults must be documented and stable,
not controlled by local environment variables.

## 10. Grover Bound and V4

RandomX output is 256 bits. Quantum Grover search gives a square-root
speedup for unstructured preimage search. For a target threshold `T`,
classical expected work is approximately `2^256 / T`; Grover reduces
the exponent by half for the same threshold search.

For any realistic Shekyl difficulty target, the target remains far below
the point where Grover changes network economics during the V3/V4
planning horizon. The relevant V4 risk is not that RandomX's 256-bit
output collapses; it is whether quantum miners become economically
available and materially shift mining centralization. That is monitored
as an economics/deployment question, not a reason to reject RandomX v2
from genesis.

Phase 0 review must fill this section with the concrete target-range
calculation used by the release checklist.

## 11. `cncrypto` PUBLIC Link Survey

Current `src/crypto/CMakeLists.txt` links `randomx` as a `PUBLIC`
dependency of `cncrypto`. The currently-linked `external/randomx`
submodule is pinned at `102f8acf` (v1-era, per §1.2). Downstream
consumers can receive `randomx_*` symbols transitively from that v1
library today.

Known direct `cncrypto` consumers from the Phase 0 survey (each
`target_link_libraries(... cncrypto)` call site verified at the
pinned tree state; targets that obtain `cncrypto` transitively
through `common` are **not** in this list):

Production `src/` targets:

- `src/common/CMakeLists.txt` (`common`, PUBLIC) — **load-bearing**:
  `common` sits below most subsystems, so any subsystem that links
  `common` transitively receives `cncrypto`'s exports including any
  `randomx_*` symbols re-exported through the `randomx` PUBLIC link.
- `src/blockchain_db/CMakeLists.txt` (`blockchain_db`, PUBLIC)
- `src/checkpoints/CMakeLists.txt` (`checkpoints`, PUBLIC)
- `src/cryptonote_basic/CMakeLists.txt` (`cryptonote_format_utils_basic`
  PUBLIC, and `cryptonote_basic` PUBLIC)
- `src/cryptonote_core/CMakeLists.txt` (`cryptonote_core` PUBLIC)
- `src/daemon/CMakeLists.txt` (`daemon`)
- `src/device/CMakeLists.txt` (`device`, PUBLIC)
- ~~`src/device_trezor/CMakeLists.txt` (`device_trezor` PUBLIC)~~ —
  deleted in the Phase-5 wallet2 cutover (Trezor backend removed, no
  PQC firmware support); not part of the link-drop checklist.
- `src/fcmp/CMakeLists.txt` (two targets PUBLIC: `fcmp_basic` and
  `fcmp`)
- `src/crypto/wallet/CMakeLists.txt` (`wallet-crypto`)
- ~~`src/wallet/CMakeLists.txt` (`wallet_rpc_server`)~~ — the executable
  is deleted (its name and install slot went to the Rust
  `shekyl-wallet-rpc`); the `wallet` library itself remains until Phase 5.

Test targets:

- `tests/CMakeLists.txt` (`shekyl-wallet-crypto-bench`)
- ~~`tests/wallet_bench/CMakeLists.txt` (`shekyl-wallet-bench`)~~ —
  deleted in the Phase-5 wallet2 cutover with the C++ baseline harness;
  not part of the link-drop checklist.
- `tests/daemon_tests/CMakeLists.txt`
- ~~`tests/functional_tests/CMakeLists.txt` (`functional_tests`,
  `make_test_signature`)~~ — deleted outright in Phase 2 of the
  Electrum-words removal (PR #58); not part of the Phase 3
  link-drop checklist.
- `tests/hash/CMakeLists.txt` (`hash-tests`)
- `tests/performance_tests/CMakeLists.txt` (`performance_tests`)

Note that `tests/crypto/CMakeLists.txt`'s `cncrypto-tests` target does
**not** itself link `cncrypto` directly; it links `common`, which
transitively pulls in `cncrypto`. The test name is historical; it
exercises the `cncrypto` interface through the transitive link. Other
test executables in the tree that don't appear above (e.g.,
`tests/difficulty`, `tests/fuzz/*`, `tests/net_load_tests`,
`tests/trezor`) also pick up `cncrypto` transitively rather than
directly and are out of the Phase 3 link-drop *direct* surface.

This list is the Phase 3 link-drop checklist. Each consumer must be
verified to either (a) not use any `randomx_*` symbol directly, or (b)
be rewired to the new FFI path, before the `randomx` PUBLIC link can be
dropped from `cncrypto`. The breadth of the list — particularly
`common` — explains why Phase 3 must finalize the consumer-by-consumer
audit before Phase 3c's link drop, not assume zero direct consumers.
Phase 3 re-runs the survey (`rg target_link_libraries.*cncrypto
--type cmake` plus manual reading of multi-line `target_link_libraries`
calls) immediately before Phase 3c lands so any consumer added in
the interim is caught.

Phase 1 adds `external/randomx-v2` at `aaafe71` as a **new** submodule
alongside the existing `external/randomx`; it does not repoint the
existing one. Keeping the two submodules visible during the cutover
makes the v1→v2 swap a single reviewable commit later, and protects
against accidental v1-vs-v2 cross-linking during Phase 3.

Phase 3c may drop the C `randomx` link from `cncrypto` (and delete
the `external/randomx` submodule entirely) only after these consumers
are confirmed not to use `randomx_*` directly or are rewired to the
new FFI path. The v2 miner library at `external/randomx-v2` is gated
behind `BUILD_RANDOMX_V2_MINER_LIB=ON` and is never linked into
`cncrypto`; daemon verification reaches RandomX only through the
`shekyl-ffi` C ABI.

## 12. What Stays State

The irreducible state is narrow and owned by its semantic owner:

- `shekyl-hasher` owns every RandomX cache the daemon holds (§6): at
  most three, each lent to jobs and freed when nothing needs it.
- The chain owns which seedhash a height verifies under. The ingest
  ranks the seeds its window names, and the hasher keeps those warm.
- `SEEDHASH_EPOCH_BLOCKS` and `SEEDHASH_EPOCH_LAG` are protocol constants
  in `shekyl-difficulty::seed_epoch`. The FFI schedule exports read the
  latched pair.

Everything else is transform-shaped and derived on demand.

## 13. Explicit Non-Goals

- No RandomX v1 compatibility.
- No CryptoNight fallback.
- No `RX_BLOCK_VERSION`.
- No `major_version` or `hf_version` dispatch in PoW selection.
- No runtime env-var overrides of consensus constants.
- No Rust JIT.
- No `prewarm` FFI, and no inherited *async* cache-rebuild / dataset-init
  state machine. The synchronous canonical pin is the ingest's `pin_seed`
  (§6), and it is the ratified DoS mitigation, not a prewarm in this
  rejected sense (`RANDOMX_V2_PHASE3_PLAN.md` §4). *Records-was:* from
  Phase 3 until the DRS-X flip that pin was
  `shekyl_pow_randomx_v2_set_canonical`.
- No C ABI exports from `shekyl-pow-randomx`.
- No module-level runtime-mutable state in `shekyl-pow-randomx`.

## 14. Wallet V3.2 Gate

Track B starts only after wallet V3.2 (`wallet_rpc_server` Rust cutover)
has landed on `dev` and the FFI mega-header has been quiet for one to
two weeks. Phase 0 and Phase 1 can proceed in parallel with wallet work;
Phase 3 cannot.

## 15. RPC Payments Disposition — Delete

**Phase 0 decision: delete the RPC-payments feature in its entirety.**
This is recorded as a deliberate Shekyl-choice, not deferred to Phase 4
implementation discretion.

### 15.1 What RPC payments was

Monero's RPC-payments feature (shipped ~0.17, 2020-2021) allowed a
daemon operator to require RPC clients to submit RandomX work as
"payment" before serving requests. The intended use case was making
public-node operation economically rational: instead of free-riders
DDoS'ing public daemons, clients would pay via PoW, with credits
tracked per-client per-session. Wallets calling a payment-enabled
remote daemon had to compute RandomX themselves to pay for their
queries, which is why `src/wallet/wallet_rpc_payments.cpp` imports the
PoW machinery into the wallet tree.

### 15.2 Evidence the wallet-tree PoW touchpoint was unique — LANDED

**Records-was** at the RPC-payment deletion (wallet2 cutover). A
targeted grep across `src/wallet/` for `rx_*`, `randomx_*`,
`cn_slow_hash`, `rx_slow_hash`, and `RX_BLOCK_VERSION` then returned
exactly one file, `src/wallet/wallet_rpc_payments.cpp` (lines 156/158/163
at that pin: `RX_BLOCK_VERSION` gate, `rx_slow_hash`, `cn_slow_hash`).
The file is deleted; the grep now returns empty. That is the Track B
gate check's expected empty result.

### 15.3 Why delete (rather than rewrite)

1. **Pre-genesis, there are no users.** Per `60-no-monero-legacy.mdc`
   the default is delete and there is no transitional concern.
2. **The feature shipped and saw essentially zero production adoption
   in Monero.** Reasons that carry forward to Shekyl: most users run
   their own daemon and never hit the payment path; public-node
   operators who want monetization prefer other mechanisms (Tor hidden
   services with donations, rate limiting, or accepting load); client-
   side friction is real (PoW capability now required) while the
   client benefit is zero (work done for the operator's privilege of
   serving); light and mobile wallets struggle to support it; credits
   don't survive session boundaries cleanly; the threat model — "I
   want to charge non-mining clients" — conflicts with the audience
   most likely to be running a privacy-preserving public node.
3. **If Shekyl ever wants a public-RPC monetization story, it is
   better designed fresh than inherited.** The space has changed since
   2020 — Lightning-style payment channels, Tor hidden services with
   built-in rate limiting, OAuth-style API keys, and pay-per-call HTTP
   services all exist now. Carrying a barely-used 2020 design forward
   forecloses better options without buying anything.

### 15.4 Concrete deletion surface

Phase 4 inherits this checklist. Files that exist solely to support
RPC payments and are deleted whole:

- `src/rpc/rpc_payment.h`
- `src/rpc/rpc_payment.cpp`
- `src/rpc/rpc_payment_signature.h`
- `src/rpc/rpc_payment_signature.cpp`
- `src/rpc/rpc_payment_costs.h`
- `src/wallet/wallet_rpc_payments.cpp` (the wallet PoW touchpoint)
- ~~`tests/functional_tests/rpc_payment.py`~~ — already gone:
  `tests/functional_tests/` was deleted outright in Phase 2 of
  the Electrum-words removal (PR #58); the rpc_payment Python
  test went with it.

Files that touch RPC payments but stay; surgical edits remove the
payment hooks, types, RPC endpoints, CLI commands, and config fields:

- `src/rpc/CMakeLists.txt` — drop the `rpc_payment*` translation units.
- `src/rpc/core_rpc_server.{h,cpp}` — remove `GET_RPC_PAYMENT_*` /
  `RPC_ACCESS_*` endpoints and their dispatch entries.
- `src/rpc/core_rpc_ffi.cpp` — drop the JSON-RPC dispatch entries
  that register `rpc_access_info`, `rpc_access_submit_nonce`,
  `rpc_access_pay`, `rpc_access_tracking`, `rpc_access_data`, and
  `rpc_access_account` (the `DJRPC_WE("rpc_access_*", ...)` lines).
- `src/rpc/core_rpc_server_commands_defs.h` — delete the
  `COMMAND_RPC_ACCESS_*` request/response struct definitions that
  back those dispatch entries.
- `src/rpc/bootstrap_daemon.{h,cpp}` — drop client-side payment
  handling for upstream bootstrap daemons.
- `src/cryptonote_config.h` — drop RPC-payment-related constants.
- `src/daemon/rpc_command_executor.{h,cpp}`,
  `src/daemon/command_parser_executor.{h,cpp}`,
  `src/daemon/command_server.cpp` — remove `rpc_payments`,
  `change_rpc_pay`, and related daemon CLI commands.
- `src/wallet/CMakeLists.txt` — drop `wallet_rpc_payments.cpp` from
  the wallet library.
- `src/wallet/wallet2.{h,cpp}`, `src/wallet/wallet_args.{h,cpp}`,
  `src/wallet/wallet_errors.h`,
  `src/wallet/wallet_rpc_helpers.h`,
  `src/wallet/wallet_rpc_server.cpp`,
  `src/wallet/node_rpc_proxy.{h,cpp}` — remove client-id /
  payment-secret fields, `--rpc-payment-*` CLI flags, payment error
  types, and the proxy's payment-credit accounting.

Test runner surface:

- ~~`tests/functional_tests/functional_tests_rpc.py` — remove
  `'rpc_payment'` from `DEFAULT_TESTS`~~ — moot: the entire
  `tests/functional_tests/` directory was deleted in Phase 2 of
  the Electrum-words removal (PR #58). No test-runner edit is
  needed; the runner does not exist.

Phase 0 review confirms this list against the tree before Phase 4
begins; new daemon or wallet code merged in the interim is added here.

### 15.5 Phase 4 scope implication

The original "rewrite or delete" framing left Phase 4 with the larger
scope (rewrite the file to call the v2 verifier, update its tests,
maintain a feature with no users). The delete decision tightens Phase
4 to: drop the files above, drop the dispatch entries, drop the CLI
flags, done. No v2 verifier wiring is needed for the wallet tree;
Phase 3's FFI export is consumed by daemon-side block verification
only.

A future RPC-monetization design — if Shekyl ever wants one — gets
its own design doc and is reviewed on its own merits, against 2026+
options rather than 2020 ones.

## 16. Genesis-Block Seedhash Handling

Inherited C `rx_seedheight(height)` returns `0` for any
`height <= SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG` (≤ 2112 at
defaults `2048 + 64`); the C++ caller then resolves seed_height 0 to
`block_hash(0)`, the genesis block hash. The verifier does not see a
"genesis special case"; it sees a 32-byte seedhash that happens to be
the genesis block hash for the first 2113 blocks.

This means:

- The FFI contract is unchanged. `shekyl_pow_randomx_v2_hash` accepts
  any 32 bytes as seedhash. Early-block correctness is the caller's
  responsibility.
- `shekyl_pow_randomx_v2_seedheight` (§5) reproduces the early-block
  branch exactly:

  ```rust
  pub fn seedheight(height: u64) -> u64 {
      if height <= SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG {
          0
      } else {
          (height - SEEDHASH_EPOCH_LAG - 1) & !(SEEDHASH_EPOCH_BLOCKS - 1)
      }
  }
  ```

  A spec-vector test for `seedheight` is required across the
  boundaries `0`, `SEEDHASH_EPOCH_BLOCKS`,
  `SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG`,
  `SEEDHASH_EPOCH_BLOCKS + SEEDHASH_EPOCH_LAG + 1`, and the first two
  epoch transitions after the early-block window closes. Off-by-one
  errors in this function are consensus errors.

- The bitwise-mask form `& !(SEEDHASH_EPOCH_BLOCKS - 1)` silently
  produces the wrong answer if `SEEDHASH_EPOCH_BLOCKS` is ever set to
  a non-power-of-2 value. At 2048 the constant is a power of 2; a
  future change to a non-power-of-2 would be a consensus fork without
  a compiler error. The constant declaration therefore carries a
  compile-time assertion next to it:

  ```rust
  pub const SEEDHASH_EPOCH_BLOCKS: u64 = 2048;
  pub const SEEDHASH_EPOCH_LAG: u64 = 64;

  const _: () = assert!(
      SEEDHASH_EPOCH_BLOCKS.is_power_of_two(),
      "SEEDHASH_EPOCH_BLOCKS must be a power of 2 — the bitwise-mask \
       form in seedheight() depends on it. Changing this constant to \
       a non-power-of-2 value silently changes consensus."
  );
  ```

  The assertion is a `const _` rather than a runtime `assert!` so the
  build breaks at compile time if a future contributor changes the
  constant without revisiting the formula.

- If the C++ caller is deleted in a future migration (call-site moves
  to Rust), the early-block branch above is the only correct mapping.
  The helper is not a "convenience"; it is the protocol rule.

`SEEDHASH_EPOCH_BLOCKS` and `SEEDHASH_EPOCH_LAG` are typed constants in
`shekyl-pow-randomx::consensus`. They are not env-var-overridable per
§9.

## 17. FFI Error-Code Taxonomy

`shekyl_pow_randomx_v2_hash` returns `i32`. Codes are stable across
versions; new codes append, existing codes never re-mean.

```c
#define SHEKYL_POW_RANDOMX_V2_OK                      0
#define SHEKYL_POW_RANDOMX_V2_ERR_NULL_PTR           -1
#define SHEKYL_POW_RANDOMX_V2_ERR_DATA_TOO_LARGE     -2
#define SHEKYL_POW_RANDOMX_V2_ERR_CACHE_DERIVE_FAILED -3
#define SHEKYL_POW_RANDOMX_V2_ERR_INTERNAL           -4
```

Semantics:

- `OK (0)`: `out_hash32` was written; caller must use it.
- `ERR_NULL_PTR (-1)`: any of `seedhash32`, `data` (when `data_len > 0`),
  or `out_hash32` is null. `out_hash32` is **not** written.
- `ERR_DATA_TOO_LARGE (-2)`: `data_len` exceeds the verifier's
  hashing-blob bound. `out_hash32` is **not** written.

The `data` / `data_len` pairing is defined explicitly to avoid
ambiguity at the boundary:

- `data == NULL && data_len == 0` is **valid** (treated as an empty
  input). Returns `OK` if `seedhash32` and `out_hash32` are non-null.
- `data == NULL && data_len > 0` is **invalid**. Returns `ERR_NULL_PTR`.
- `data != NULL && data_len == 0` is **valid** (the pointer is
  ignored; treated as empty input).
- `data != NULL && data_len > 0` is the normal case. The bytes
  `[data, data + data_len)` must be readable by the callee.

Continuing the error-code semantics:

- `ERR_CACHE_DERIVE_FAILED (-3)`: cache derivation could not complete
  due to a **VM-level failure during the Argon2d / SuperScalarHash
  derivation pass** (e.g., a `debug_assert` that fires only in
  debug builds and is caught by the FFI shim, or an internal
  pre-condition the verifier declines to silently paper over).
  `out_hash32` is **not** written. This code does **not** cover Rust
  panics — those are uniformly mapped to `ERR_INTERNAL (-4)` per the
  next bullet — and does **not** cover allocation failure, because
  the cache-derivation allocation path uses infallible allocation
  APIs (`Box::new_zeroed_slice`, `vec![0u8; N].into_boxed_slice()`)
  per the Phase 2e plan, which call `handle_alloc_error` and abort
  the process on OOM rather than return an error. A daemon that
  cannot allocate 256 MB for the cache cannot continue regardless of
  which RandomX path runs; mapping OOM to a return code would be
  dishonest because the FFI shim never sees the return-from-allocator
  that would let it construct one. If a future caller needs
  OOM-recoverable cache derivation (e.g., a wallet-side cold path
  that wants to surface the failure), the disposition is V3.x work:
  rewrite cache derivation to use `Box::try_new_zeroed_slice` /
  `Vec::try_reserve_exact`, add an `ERR_CACHE_ALLOC_FAILED (-5)`
  taxonomy entry, and tighten this code's semantics accordingly.
- `ERR_INTERNAL (-4)`: a Rust panic crossed the FFI boundary and was
  caught (`std::panic::catch_unwind` at the shim). `out_hash32` is
  **not** written. This is the single stable code for "the Rust
  side panicked"; `ERR_CACHE_DERIVE_FAILED` covers structured
  failure paths the Rust code returned deliberately, while
  `ERR_INTERNAL` covers the unstructured panic-unwind path. The
  two are disjoint at the FFI shim by construction. This code is a
  CI failure signal during development; in release it returns the
  code and logs via the standard FFI logging hook.

Failure discipline:

- All failure paths run in time independent of `seedhash32` and `data`
  contents.
- On any non-zero return, `out_hash32` is untouched; callers must not
  use it (in particular, must not treat zeroed memory as the hash).
- No error code maps to "fall back to a different algorithm." There is
  no other algorithm.

The constants are emitted alongside the function prototype in
`src/shekyl/shekyl_ffi.h`. Adding a code is a Phase-3-or-later change
that requires a doc update here.

## 18. Thread-Safety Contract

> **Superseded (2026-11-14).** The export and the `CacheStore` in `shekyl-ffi` this section binds are no longer in the tree (§5's note). What a concurrent hash may rely on now is the hasher's contract: a job borrows its seed's cache, and one builder thread derives, so two jobs on one seed never derive twice ([`RANDOMX_CACHE_ACTOR.md`](RANDOMX_CACHE_ACTOR.md) §5). The text below is the contract as it stood.

`shekyl_pow_randomx_v2_hash` is callable concurrently from multiple
threads. The contract is:

- The function is reentrant. Two concurrent calls with disjoint
  `out_hash32` buffers and disjoint `data` buffers must produce the
  same results they would produce serially.
- Concurrent calls must not race on internal caches. The internal
  `CacheStore` in `shekyl-ffi` is `Send + Sync` and synchronizes
  access; a concurrent cache miss for the same seedhash deduplicates
  to a single derivation under lock.
- Callers must not pass overlapping `data` and `out_hash32`. Passing
  the same `out_hash32` from two threads is undefined.
- The function does not block on I/O, does not take Rust async
  futures, and does not call back into C++ during execution.

Consequence for the daemon caller: block-verification threads may call
the function in parallel without external locking. The first call on a
new seedhash pays the derivation cost; subsequent concurrent calls on
the same seedhash wait briefly behind the in-flight derivation and
then proceed.

`shekyl-pow-randomx` itself is trivially `Sync` because it has no
module-level state (§7.2). Thread-safety lives at the `shekyl-ffi`
boundary where the memo lives.

## 19. `block.major_version` After PoW Dispatch Deletion

Deleting `IPowSchema`/`pow_registry` removes `block.major_version`
from the PoW dispatch path, but the field itself stays — it is the
consensus hard-fork version and is used by non-PoW subsystems.

Survey of `block.major_version` consumers as of Phase 0:

- Block-header serialization and difficulty selection.
- Consensus-rule selection in `Blockchain::validate_block` and
  transaction-version checks.
- RPC responses that surface the active hard-fork version.

None of these is a PoW dispatch. The Phase 4 deletion is narrow:

- Delete every read of `block.major_version` that selects between
  CryptoNight, RandomX v1, and RandomX v2 paths.
- Delete every read that gates on `RX_BLOCK_VERSION`.
- Keep every read that participates in hard-fork rule selection.

Phase 3b's deleted-call audit
(`docs/design/RANDOMX_V2_PHASE_3B_DELETED_CALL_AUDIT.md`, created in Phase 3b)
records each `block.major_version` reference as either "kept (hard-fork
rule)" or "deleted (PoW dispatch)" with the file and line.

The field is not renamed in this work. A `block.major_version` →
`block.hf_version` rename is a separate scope-limited PR if the
working group wants it.

## 20. License and Attribution

`shekyl-pow-randomx` is licensed BSD-3-Clause, matching the
workspace-wide license decision for Shekyl-authored Rust crates. The
crate-level `//!` doc header records:

- Copyright notice per `92-copyright-header.mdc`.
- A short paragraph naming the RandomX v2 fork the code derives its
  algorithm from and the commit pinned in Phase 1.
- A pointer to `docs/design/RANDOMX_V2_RUST.md` and the v2 spec.

The Rust code is an independent re-implementation, not a translation of
the C source, so it carries Shekyl copyright. The Phase 0 review checks
this section for accuracy against the fork's actual license before any
code lands.

If the v2 fork's license is incompatible with BSD-3-Clause distribution
of a clean-room re-implementation (no copied code, only algorithm),
Phase 0 review flags it and the plan returns to algorithm-review gate
before Phase 2 begins.

## 21. MSRV

`rust/Cargo.toml` currently declares no `rust-version`, and the
repository has no `rust-toolchain.toml`. Before Phase 2 begins, the
workspace pins an MSRV in one of those two locations.

Phase 0 proposal:

- Pin MSRV to the version that lets the symbol-isolation CI grep be
  written against `#[unsafe(no_mangle)]` rather than the older
  `#[no_mangle]` form, so the grep cannot be defeated by renaming the
  attribute syntax.
- Track the workspace edition decision. If the workspace upgrades
  from edition 2021 to edition 2024 before Phase 2,
  `shekyl-pow-randomx` adopts edition 2024 in the same PR so that
  `unsafe(no_mangle)` is enforced rather than merely linted.

The MSRV bump itself is a separate workspace-scoped PR per
`06-branching.mdc`; this design doc does not perform it. The §7.2
invariant grep must cover both `#[no_mangle]` and `#[unsafe(no_mangle)]`
forms until the MSRV bump lands.

## 22. Guix Reproducible-Build Impact

There is no `contrib/guix/` manifest in the repository today, and no
file matching `*guix*` exists in the tree. Reproducible-build via Guix
is not present-day infrastructure; it is forward work.

When Guix infrastructure lands, the v2 work creates these obligations:

- `external/randomx-v2` needs a pinned source hash in the Guix manifest
  alongside its commit pin.
- The `BUILD_RANDOMX_V2_MINER_LIB` flag becomes a reproducible build
  variant — daemon-only builds and miner-bundle builds are separate
  reproducible artifacts.
- `shekyl-pow-randomx` Rust dependencies are vendored or pinned in the
  same manifest, with no network access at build time.

The Guix-integration design doc is the right place to encode this; this
section exists so the v2 plan does not silently break a future Guix
integration. If Guix integration lands during the lifetime of Track A
or Track B, this section is rewritten to point at the actual manifest.

## 23. Reviewer Discipline Under Solo-Architect Reality

This section acknowledges the project's review reality. Shekyl pre-launch
operates with a small core team. No workspace rule today codifies an
"at least one reviewer who is not the author" requirement —
`06-branching.mdc` governs branch flow and release operations but does
not define a reviewer-count rule, and `.cursor/rules/` has no
`24-reviewer-discipline.mdc` yet (its promotion is tracked as a V3.1
follow-up in [`FOLLOWUPS.md`](../FOLLOWUPS.md)). The
"non-author reviewer" requirement is therefore an **aspirational
project convention** that this design doc names explicitly so the
audit trail records when the convention was satisfied and when it
was waived to self-review, rather than relying on a rule that does
not yet exist.

Discipline applied to this work:

- Phase 0 review rounds may be self-review when an external reviewer
  is unavailable. Self-review rounds use a written, dated review note
  in `docs/design/RANDOMX_V2_REVIEW_LOG.md` and a minimum 24-hour
  sleep-on-it gap between the review note and the resulting edits.
- The **release-time** v2 algorithm-review gate (see §1.4) is **not**
  waivable to self-review. External cryptographic review of the v1→v2
  delta is a hard precondition for genesis release per `00-mission.mdc`
  commitment #1. The gate is satisfied by the Monero-funded delta
  audit because Shekyl is non-divergent from upstream (§1.1); Shekyl
  inherits the audit result without performing it. If the audit
  surfaces a contraindicating finding, Shekyl re-adds a CMake v1
  verifier target (gitlink at `102f8acf` stays; this is not a SHA
  unpin) and ships v1 per `RANDOMX_V1_FALLBACK.md`.
- Phase 2 (Rust verifier implementation) has **no external-review
  gate** because it is faithful implementation against a stable spec,
  not an algorithm-soundness decision. Spec-vector and differential
  testing make the implementation's correctness mechanically
  verifiable.
- The differential-test harness gate before Phase 3 requires an
  external reviewer for the test design itself, because a
  self-reviewed differential harness against a self-implemented
  verifier reduces to a self-consistency check.
- Phase 4 (legacy deletion) requires an external reviewer because the
  deletion is irreversible at branch level and touches consensus
  surface.
- The release-time gate from §1.4 — Monero deployment-experience
  observation window plus completed delta audit — is the final
  external-review checkpoint before genesis.

The review log records which rounds had external reviewers and which
did not, so the audit trail is honest rather than performative. It
also tracks which gates are satisfied by inherited external review
(via non-divergence) versus by Shekyl-direct external review.

### 23.1 Pattern-promotion follow-up

The pattern in this section — explicit per-gate calibration of
"waivable to self-review" vs "not waivable," combined with the
inherited-vs-direct external-review distinction in the release-time
gate — is reusable. If it survives Phase 0 review here, the
disposition is to promote it to a workspace-wide rule (probable home:
`.cursor/rules/24-reviewer-discipline.mdc`) so other consensus-
critical work inherits the same calibration instead of re-inventing
it under each plan. A FOLLOWUPS entry in the V3.1 rules-queue tracks
this promotion; the rule artifact itself is the rules-queue PR's
deliverable, not Phase 0's.
