# shekyl_rust_v0 — Rust benchmark manifest

**Status.** Pinned prose specification for the Rust criterion +
iai-callgrind benchmarks introduced by hardening-pass commit 2 (see
`docs/MID_REWIRE_HARDENING.md` §3.2). The five harnesses in this
manifest mirror the Five hot paths captured — or scoped — on the C++
side by `wallet2_baseline_v0.manifest.md`. This file is load-bearing:
the bench-comparison script (commit 3.3) emits both manifests side by
side in PR comments against every regression signal, and the
"apples-to-oranges" discipline in `docs/MID_REWIRE_HARDENING.md` §4.3
refuses to compute a delta when the two sides measure meaningfully
different work.

**Scope.** All five hot paths ship with live measurement on the Rust
side. Three are Rust-only by design (`scan_block_K`,
`transfer_e2e_1in_2out`, and `open_cold` while the C++ regression
stands); one (`balance_compute`) has a directly comparable C++
baseline today; one (`ledger_postcard_roundtrip`) is the canonical
canary for the format-layer regression the C++ `BM_cache_roundtrip`
was designed to catch before it was skipped.

**V3 engine trait spec extension (Stage 0 PR-2 onward).** This
manifest is also the prose specification for the
`engine_trait_bench_*` class — a separate, Rust-only measurement
gate from the V3 engine trait spec (see
`docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §3.3.1, with the harness
design pinned in `docs/design/STAGE_0_HARNESS.md`). The
`engine_trait_bench_*` benches measure the cost of the Engine
read paths that Stage 1's per-trait extraction will route through
`DaemonEngine`, `LedgerEngine`, `KeyEngine`, and `EconomicsEngine`
trait dispatch. They are evaluated against **per-bench frozen
baselines**, not the rolling `bench-baseline` branch (see
`STAGE_0_HARNESS.md` §3 for the freeze-vs-rolling reconciliation).
Stage 0 PR-2 ships one populated section in this class
(`engine_trait_bench_ledger_synced_height`); the other four are
documented as placeholder sections below and are populated by
their respective Stage 1 per-trait PRs.

**Relay admission drift gate (`docs/design/DAEMON_RELAY_PRIVACY.md`
§72.6).** §11 extends the `crypto_bench_*` class with the relay
pool-admission verification gate — the first **iai-only** row in
`capture_rust_baseline.sh`. Its wall-clock sibling is a 64-cell
two-machine sweep (reference x86 + Raspberry Pi 4) feeding the `hop`
constant, deliberately not a per-PR job; only the instruction-count
arm is registered and gated.

**Schema version.** `shekyl_rust_v0`. A schema bump is required
whenever any benchmark's operation list, argument set, or measurement
boundary changes; whenever a KAT profile (e.g. the iai-callgrind
Argon2 profile in `crypto_bench_wallet_open_cold`) is adjusted;
whenever a new bench is added or an existing one is removed. The
schema version is present in every JSON envelope emitted by
`scripts/bench/capture_rust_baseline.sh` and is checked by the
bench-comparison script before any delta is computed.

**Tool split (recap from `MID_REWIRE_HARDENING.md` §3.2).** Every hot
path ships *two* benchmark binaries:

- A `criterion` harness (`<name>.rs`) for wall-clock metrics. Non-
  deterministic on shared runners; used locally and for future
  Tier-2 CI enforcement on a dedicated runner.
- An `iai-callgrind` harness (`<name>_iai.rs`) for instruction-count
  and cache-miss metrics. Deterministic (±0 variance under Valgrind);
  this is the Tier-1 metric the CI gate in commit 3 enforces.

Naming convention:

- `crypto_bench_*` — bidirectional threshold (±5% warn, ±15% fail).
  A speedup is as suspicious as a slowdown because it usually means a
  constant-time property drifted.
- `hot_path_bench_*` — slowdown-only threshold (+5% warn, +15% fail).
  Speedups are unambiguously good.
- `engine_trait_bench_*` — bidirectional threshold (±10% warn,
  ±25% fail). V3 engine trait spec read paths
  (`V3_ENGINE_TRAIT_BOUNDARIES.md` §3.3.1). Bidirectional because
  a large negative delta against the monolithic-engine baseline
  likely indicates the bench fixture broke or measured the wrong
  call path, not a real speed-up on a read-path that's already a
  few field accesses. Looser thresholds than `crypto_bench_*`
  because trait-dispatch overhead is allowed more headroom than
  crypto control flow. Per-bench frozen baseline rather than the
  rolling `bench-baseline` (per `STAGE_0_HARNESS.md` §3).

## 1. `hot_path_bench_ledger_postcard_roundtrip`

**Crate.** `shekyl-engine-state`.
**Binaries.** `benches/ledger.rs` (criterion), `benches/ledger_iai.rs`
(gungraun / Callgrind). `ledger_iai` bounds the measured region with
Callgrind client requests (`EntryPoint::None`, `--instr-atstart=no`)
so collection does not depend on gungraun's default wrapper-symbol
toggle (see `docs/investigation/2026-05-09-bench-baseline-flake.md`).

**What it measures.** Serialize + deserialize round-trip of
`WalletLedger` through `to_postcard_bytes` and `from_postcard_bytes`
over `N ∈ {100, 1000, 10000}` synthetic transfers. The two bench
entries (`serialize/N` and `deserialize/N`) are split so a regression
in one direction is obvious at a glance; both are tagged with
`Throughput::Elements(N)` so the `ns/transfer` rate counter is
directly comparable across N.

**Operation list — every step exercised in the measured region.**

- `serialize/N`:
  - Build a fresh `postcard::to_allocvec` payload for the entire
    `WalletLedger` (all four blocks: Ledger, Bookkeeping, TxMeta,
    SyncState).
  - Inside Ledger, iterate `transfers` and emit each `TransferDetails`
    field-by-field (postcard varint + tagged enum framing).
  - Emit the terminal `crc32c` suffix that `WalletLedger` carries for
    integrity.
- `deserialize/N`:
  - `postcard::from_bytes` over the entire buffer.
  - Version-tag gate: reject payloads whose `block_version` is not in
    the supported set.
  - Per-block CRC verification before handing the block to the typed
    deserializer.

**Fixture shape.** Deterministic synthetic transfers via
`synthetic_transfer(seed, height)`:

- `N` generated as `seed ∈ [0, N)`, `height = 1_000 + seed`.
- `tx_hash[0..8]` carries `seed.to_le_bytes()`; the rest is zero.
- `key` is `seed · 0x9E37_79B9_7F4A_7C15 mod L` multiplied against the
  Ed25519 basepoint table. Golden-ratio-derived stride so adjacent
  seeds do not alias.
- `commitment = Commitment::new(Scalar::ONE, 1_000 + seed)`.
- All remaining optional fields (`source_ciphertext`,
  `output_handle`, `fcmp_precomputed_path`, `subaddress`,
  `payment_id`, `spent_height`, `key_image`) are `None`. The
  legacy `Zeroizing`/HKDF fields (`combined_shared_secret`,
  `ho`, `y`, `z`, `k_amount`) were removed from the
  `TransferDetails` schema at M3d (per
  `STAGE_1_PR_3_MIGRATION_AUDIT.md` §2.1 row 1); the engine
  re-derives them from `(view_secret, source_ciphertext)` at
  signing time. See **Known gaps** §1 below for the post-M3d
  reasoning and the delta-against-C++ implication.
- `spent = false`, `staked = (seed & 0b11) == 0`,
  `stake_tier = (seed & 0x3) as u8`,
  `stake_lock_until = height + 100`,
  `eligible_height = height + SPENDABLE_AGE`.

**Measurement boundary.** The criterion inner closure wraps each
full round-trip half in `black_box(...)` to prevent dead-code
elimination of both the serialize buffer and the deserialized
`WalletLedger`. The iai-callgrind sibling uses `#[library_benchmark]`
with `setup = build_ledger(N)` / `build_bytes(N)`; setup is excluded
from the measured region as iai-callgrind pins the counter start at
the annotated function boundary.

**Counters.**

- criterion: `ns/transfer = time / N` via `Throughput::Elements(N)`.
- iai-callgrind: `instructions`, `l1_hits`, `ll_hits`, `ram_hits`,
  `total_read+write`, `estimated_cycles`. Per-transfer rate is
  computed downstream by the bench-comparison script from the N
  encoded in the `with_setup_K:build_ledger(N)` label.

**Apples-to-oranges against C++.** No direct C++ counterpart ships on
this tree: `BM_cache_roundtrip` in the C++ harness is `SkipWithError`
-gated behind the pre-existing `wallet2::generate`/`load` regression
(see `wallet2_baseline_v0.manifest.md` §`BM_cache_roundtrip`). Once
that regression is fixed (commits `2l` / `2m-cache`) the Rust
postcard round-trip and the C++ Boost serialization round-trip become
comparable at the per-transfer cost level. The Rust path additionally
runs a `crc32c` over each block; the C++ path does not — this is
documented work that the Rust side does and the C++ side did not, and
the bench-comparison script surfaces it in the PR comment whenever a
cross-stack delta is attempted.

## 2. `hot_path_bench_balance_compute`

**Crate.** `shekyl-engine-state` (criterion + iai), with
`shekyl-scanner` as a dev-dep.
**Binaries.** `benches/balance.rs`, `benches/balance_iai.rs`.

**What it measures.** `BalanceSummary::compute(&transfers, horizon,
&journal)` over `N ∈ {100, 1000, 10000}`, with an empty journal (nothing
in flight). The canonical
balance implementation lives in `shekyl-scanner`; the bench is hosted
in `shekyl-engine-state` because the `TransferDetails` fixture
builder is already there and duplicating it would split the
source-of-truth for the synthetic transfer shape.

**Operation list — every step exercised in the hot loop.**

- Iterate `&[TransferDetails]`.
- For each transfer, classify into exactly one state with the one
  classifier (`TransferDetails::state`, A17): `spent` | `unspendable` |
  `in flight` | `incoming` | `spendable`.
- The spend rule is resolved once per walk, not per row
  (`SpendHorizon::rule`, through `with_spend_rule`): the bench's default
  reorg depth is within the tree's wait, so it runs the tree-only walk
  (`TreeOnly`); a session that raised its depth past that runs the
  tree-and-depth walk (`TreeAndDepth`). Each is one body generic over
  `Rule`, compiled per rule and not inlined into `compute`, so its loop
  keeps the legs in registers.
- Predicate evaluation per transfer, in that precedence:
  - `td.spent`, `td.unspendable` and the in-flight lock lookup
    short-circuit.
  - the spend rule (`Rule::ready`): the leaf in the horizon's
    one reference block's tree, `td.eligible_height < reference`
    (`in_tree_at_reference`); under the tree-and-depth rule also the
    block the session's reorg depth deep
    (`td.block_height + reorg_depth <= tip`; Rick, 2026-12-26).
- Accumulate per-class running totals in locals, and keep the soonest
  incoming output (`Rule::sooner`): the least eligible height under
  the tree-only rule, the least first ready tip
  (`SpendHorizon::ready_at`) under the tree-and-depth rule.
- After the walk: the wait to that soonest output, once
  (`Rule::incoming_wait`), and the in-flight sends' outgoing and
  change. With a send in flight, one more pass first finds
  the in-flight inputs a scan has spent; the empty journal skips it.
- Return the summary.

**Fixture shape.** Same `synthetic_transfer(seed, height)` builder as
§1, with the following differences:

- `spent = (seed & 0x7) == 0` — forces ~12.5% of entries through the
  spent short-circuit.
- `current_height = 1_000 + N/2` so roughly half of `eligible_height`
  comparisons fall on either side of the cutoff. This mirrors the
  "balanced classification spread" that `BM_balance_compute` in the
  C++ harness uses (`wallet2_baseline_v0.manifest.md`
  §`BM_balance_compute`).

**The reorg depth's operations (#2078) and the resolved rule.** The
depth made the rule per row: the depth comparison on each row in the
tree and the ready tip on each incoming row, then a per-row test of
whether the depth binds, which took 10,000 rows from 168,515
instructions to 264,764. The rule is now resolved once per walk into
the tree-only or the tree-and-depth walk, and the tree's test is one
comparison. Instructions at N = 100 / 1,000 / 10,000: 1,946 / 15,508 /
151,067 at the default depth, from 3,023 / 26,829 / 264,764. With the
bench's depth raised to 25 blocks, which binds (measured, not a gated
row): 2,854 / 23,508 / 229,941, from 3,614 / 31,360 / 308,667; the
depth's comparison and ready tip are paid only there.

**Measurement boundary.** The inner closure is
`BalanceSummary::compute(black_box(transfers), horizon, black_box(&journal))`
with the return value swallowed by `black_box(...)`. For iai-callgrind,
`build_transfers(N)` is the annotated `setup` and the measured region
is `compute(&transfers, horizon, &journal)` only; the setup's
allocations and key-scalar multiplications do not count toward the
reported instruction counts.

**Counters.** Same as §1 — `Throughput::Elements(N)` plus the
iai-callgrind six-metric block.

**Apples-to-oranges against C++.** Direct counterpart:
`BM_balance_compute` in the C++ harness. Both measure an O(N) walk
over the same logical transfer shape. **Documented asymmetries:**

- The Rust path evaluates a richer classification (six-way;
  `spendable`/`incoming`/`in flight`/`unspendable`/`spent`). The C++ path
  evaluates a narrower spent/frozen/unlocked split. The Rust
  per-transfer cost is therefore expected to be modestly higher at
  equal `N`.
- The Rust path has `#[inline]` hints on the predicate helpers; the
  C++ path relies on the compiler. This typically nets out in the
  wall-clock metric and is invisible in the instruction-count metric.
- The Rust fixture includes a per-transfer `Scalar` key derived via
  multiplication against the basepoint table *inside* the setup, not
  the measured region — same as the C++ fixture's
  `DoNotOptimize`-fenced accumulator. No apples-to-oranges drift.

## 3. `crypto_bench_wallet_open_cold`

**Crate.** `shekyl-engine-file`.
**Binaries.** `benches/open.rs` (criterion, production KDF),
`benches/open_iai.rs` (iai-callgrind, KAT KDF).

**What it measures.** `WalletFile::open(base_path, password,
network, SafetyOverrides::none())` of a freshly created wallet pair.
This is the UI-visible wait the user experiences between "clicked
Open" and "ledger is ready": Argon2id password wrap → keys-file AEAD
decrypt → capability decode → state-file AEAD decrypt → postcard
deserialization of the empty `WalletLedger` → version-tag gate →
advisory-lock reacquire.

**Operation list — every step exercised in the measured region.**

- Read `<base>.keys` from disk, parse the envelope framing.
- Argon2id(`password`, `salt`, `m_log2`, `t`, `p`) → 32-byte master
  key. See **Fixture shape** for the profile split.
- Unwrap the keys-file payload through ChaCha20-Poly1305
  (`aead::Aead::decrypt`).
- Parse the v1 `CapabilityContent::ViewOnly` structure.
- Read `<base>` from disk, parse the envelope framing.
- Unwrap the state-file payload through ChaCha20-Poly1305.
- `WalletLedger::from_postcard_bytes` over the inner payload.
- Re-acquire the advisory lock on `<base>` (fcntl-level; no kernel
  round-trip on re-entry in this bench because `prepared_wallet`
  drops its handle before the measured region).

**Fixture shape.** `prepared_wallet(kdf: KdfParams)` builds a wallet
in a `tempfile::tempdir()` with:

- `base = <dir>/bench.wallet`.
- `capability = ViewOnly { view_sk = [0x11; 32],
                            ml_kem_dk = [0x22; ML_KEM_768_DK_LEN],
                            spend_pk = [0x33; 32] }`.
- `expected_classical_address = [0x01, 0, 0, ...]`
  (`EXPECTED_CLASSICAL_ADDRESS_BYTES` long; only the first byte is
  set so the bench is not accidentally benchmarking a decode of the
  zero-address edge case).
- `creation_timestamp = 0x6000_0000`, `restore_height_hint = 0`.
- `initial_ledger = WalletLedger::empty()` — no transfers. The
  ledger-walk cost is already covered by §1 / §2; `open_cold` is
  specifically the "what does the user see before any ledger state is
  present" metric.
- `password = b"correct horse battery staple"`.
- `network = Network::Testnet`.

The fixture builder creates, drops the handle (releasing the
advisory lock), and hands `(TempDir, base_path)` to the bench
closure. The `TempDir` is held alive through the measured region so
the filesystem does not yank the files mid-bench; criterion's
`iter_batched(.., BatchSize::PerIteration)` guarantees a fresh pair
per iteration.

**KDF profile split.**

- **criterion (`open.rs`) — `KdfParams::default()`**: `m_log2 = 0x10`
  (64 MiB), `t = 3`, `p = 1`. Production cost. The criterion group is
  configured with `sample_size(10)` and
  `measurement_time(30s)` to stay tractable.
- **iai-callgrind (`open_iai.rs`) — KAT profile**: `m_log2 = 0x08`
  (256 KiB), `t = 1`, `p = 1`. Valgrind's ~10× instruction overhead
  makes the production profile run for tens of minutes per iteration.
  The instruction-count metric scales linearly with Argon2id's
  `m · t · p` so the KAT numbers are a faithful proxy; the bench
  label (`kat_kdf:prepared_wallet()`) encodes the profile so
  bench-comparison cannot accidentally compare KAT numbers against a
  production-profile baseline on the same machine.

**Measurement boundary.** Criterion wraps `WalletFile::open(..)`
in `black_box(..)` at both the argument and return-value boundary.
iai-callgrind's `#[library_benchmark]` has the annotated function
body contain the `::open` call only; `prepared_wallet(kdf)` is the
`setup` and is excluded.

**Apples-to-oranges against C++.** Direct counterpart is
`BM_open_cold` in the C++ harness, currently `SkipWithError`-gated
(see `wallet2_baseline_v0.manifest.md` §`BM_open_cold`). The Rust
harness is therefore the authoritative "open stayed snappy" gate for
this tree; the C++ un-skip criterion (commits `2l` / `2m-keys` /
`2m-cache`) is tracked in the C++ manifest. **Documented
asymmetries** to emit in the PR comment once the C++ side un-skips:

- Rust runs a second postcard parse (the `WalletLedger`) against a
  freshly AEAD-decrypted payload; C++ runs a Boost binary-archive
  parse against `m_transfers`. Both have per-byte, non-crypto cost
  only.
- Rust goes through two envelope framings (`.keys` + `.wallet`); C++
  goes through one monolithic file. The Rust path therefore has an
  additional file `open` + read + header-parse that the C++ path
  does not; this is intentional (see `docs/WALLET_FILE_FORMAT_V1.md`)
  and the expected delta is in the tens-of-µs range, not the
  Argon2id-dominated ms range.

## 4. `hot_path_bench_scan_block`

**Crate.** `shekyl-scanner`.
**Binaries.** `benches/scan_block.rs`, `benches/scan_block_iai.rs`.

**What it measures.**
`LedgerIndexes::process_scanned_outputs(&mut LedgerBlock,
block_height, block_hash, outputs)` for `K ∈ {0, 5, 50}` owned
`RecoveredWalletOutput`s per block. This is the non-crypto
bookkeeping half of the scanner pipeline (the bench operates on a
fresh `(LedgerBlock, LedgerIndexes)` pair). The cryptographic half —
`scan_output_recover` (X25519 view-tag pre-filter, ML-KEM-768 decap,
HKDF, leaf-hash rederivation) — lives in
`shekyl-crypto-pq/benches/pqc_rederivation.rs` and is **explicitly
out of scope** for this bench. The two together span the "owned
output lands in wallet state" pipeline; splitting them lets a
regression in one half be attributed correctly.

**Operation list — every step exercised in the measured region.**

- Update `ledger.tip` (height + hash) to the new block.
- For each `RecoveredWalletOutput` in the input `Timelocked`:
  - Consume the wrapper, extract the inner `WalletOutput` and its
    `eligible_height`.
  - Convert the `WalletOutput` into a `TransferDetails` via
    `TransferDetailsExt::from_wallet_output`.
  - Burning-bug guard: skip if `pub_keys` already maps the output
    public key.
  - Push into `ledger.transfers`; update `indexes.pub_keys` (and
    `indexes.key_images` when the transfer carries one).
  - Update the per-subaddress running totals in
    `ledger.bookkeeping`.
- Append `(block_height, block_hash)` to `ledger.reorg_blocks`.

**Fixture shape.** `build_owned_outputs(K)` synthesizes:

- One common `tx_hash = [0x42; 32]` for all outputs in the block
  (mirrors a single-tx multi-output layout, the common fan-out case).
- For each `i ∈ [0, K)`:
  - `WalletOutput::new_for_test(tx_hash, i, global_index = 1_000+i,
    key = unique_point(1_000+i),
    commitment = &Commitment::new(ONE, 1_000+i), subaddress = None)`.
  - `RecoveredWalletOutput::new_for_test(wo, eligible_height =
    1_000+i)`.
- `unique_point(seed)` is `seed · G` (Ed25519 basepoint) with `seed`
  placed in the low 8 bytes of a 32-byte buffer; distinct seeds yield
  distinct curve points.

The `new_for_test` helpers are behind the `shekyl-scanner`
`test-utils` feature, activated for this crate's benches via a
self-referential dev-dep (`shekyl-scanner = { path = ".", features =
["test-utils"] }`). They populate the PQC secret fields with
deterministic zeros; the measured path does not depend on the values.

**Measurement boundary.** Criterion wraps `process_scanned_outputs(..)`
in `black_box(..)` and swallows the return value. The inputs
(`(LedgerBlock::empty(), LedgerIndexes::empty())` + `build_owned_outputs(K)`)
are built per-iteration via `iter_batched(.., BatchSize::SmallInput)`.
iai-callgrind sets the same call as the annotated region with
`with_setup_K:build_state_and_outputs(K)` as the setup label.

**K = 0 case.** Deliberately included because the
"block-arrived-no-owned-outputs" path is the overwhelmingly common
case in wallet scanning (most blocks are not for us). The iai-
callgrind K=0 number (~545 instructions on the baseline host) is the
per-block overhead floor; any regression here is almost certainly an
accidental O(1) → O(log N) lookup on an inner map.

**Counters.**

- criterion: `Throughput::Elements(K.max(1))`. K=0 is reported at
  N=1 for the rate counter because criterion rejects Elements(0);
  downstream the bench-comparison script reads the
  `value_str`/`param` axis for the real K.
- iai-callgrind: six-metric block per K.

**Apples-to-oranges against C++.** No C++ counterpart. The C++
scanner path (`wallet2::scan`) is daemon-coupled: the C++ harness
cannot synthesize a single-block ingestion without running a
real daemon (see `docs/MID_REWIRE_HARDENING.md` §3.1 "Why
`scan_block_K` is Rust-only"). This bench is unilaterally the
"scanner stayed fast across the rewire" gate.

## 5. `crypto_bench_transfer_e2e_1in_2out`

**Crate.** `shekyl-tx-builder`.
**Binaries.** `benches/transfer_e2e.rs`, `benches/transfer_e2e_iai.rs`.

**What it measures.** The two cryptographic components of a 1-input /
2-output transfer that can be exercised hermetically on this tree:

- `bulletproofs_plus_2_outputs`: `Bulletproof::prove_plus(rng,
  commitments)` over two random Pedersen commitments.
- `hybrid_sign_1_input`: `HybridEd25519MlDsa.sign(&sk, &message)`
  against a pre-generated hybrid secret key.

Both entries live under the same criterion `benchmark_group` so the
bench-comparison script can read them as a single "1-in/2-out
transfer crypto cost" line when summing for the PR comment.

**Operation list — every step exercised in the measured region.**

- `bulletproofs_plus_2_outputs`:
  - `Bulletproof::prove_plus(rng, [c0, c1])`:
    - Inner-product argument over two commitments (rangeproof
      size fixed to `log2(64) + log2(2) = 7` rounds).
    - Fiat-Shamir transcript operations (Blake2b).
    - Final proof serialization.
- `hybrid_sign_1_input` (nested combiner v2, PR-SA-2 — SA-R-1/2/5):
  - `preimage = cSHAKE256-64(customization = SCHEME_DOMAIN_PQC_AUTH_TX,
    input = scheme_id ‖ message)` over the 32-byte sighash-shaped buffer.
  - ML-DSA-65 post-quantum sign over the 64-byte preimage (PQ-inner).
  - Ed25519 classical sign over `preimage ‖ σ_pq` (3,373 bytes,
    classical-outer).
  - Secret-key validation + component key parsing (inside the shared
    `sign_nested` body).
  - Serialize the combined hybrid signature.

**Fixture shape.**

- `fresh_2out_commitments()`:
  - `recipient = Commitment::new(Scalar::random(OsRng),
    OsRng.next_u64())`.
  - `change = Commitment::new(Scalar::random(OsRng),
    OsRng.next_u64())`.
  - Fresh blindings per iteration so the bench cannot cheat by
    reusing a proof transcript. `iter_batched(.., SmallInput)`.
- `fresh_hybrid_secret_key()` (hoisted out of the measured region):
  - One Ed25519 keypair + one ML-DSA-65 keypair.
  - Pre-generated once at `benchmark_group` setup time; keygen cost
    is not on the per-transfer hot path.
- Message under sign: `[0xA5; 32]`. Fixed-length random-ish buffer
  keeping the ML-DSA-65 input shape realistic without coupling this
  bench to the tx-sighash construction. Real sigs are over the
  32-byte sighash of the tx; ML-DSA-65 is not input-content-sensitive
  at the instruction-count level.

**Measurement boundary.** Criterion wraps the proof/signature output
in `black_box(..)` to prevent elimination. iai-callgrind annotates
each `#[library_benchmark]` with `setup = fresh_2out_commitments()`
or `seeded_signing_state()` respectively; keygen and commitment
generation are excluded from the measured region.

**Determinism deviation (iai-callgrind only).** The iai bench calls
`HybridEd25519MlDsa::sign_with_ml_dsa_seed` — since PR-SA-2 it no
longer inlines the construction: the seeded variant shares the
production `preimage` and nesting order through the single
`sign_nested` body, so the bench cannot drift from production. The
only deviation from `sign` is the PQ half's randomness source:

- Ed25519 is deterministic by construction either way (RFC 8032
  §5.1.6 derives the nonce from SHA-512 of the secret key + message,
  no RNG draw).
- ML-DSA-65 uses `try_sign_with_seed(&BENCH_SEED, ..)` instead of
  `try_sign(..)` (which draws from `OsRng` for the rejection-sampling
  loop). Without this, observed instruction-count variance across
  back-to-back runs was ~16%, violating the §3.2 exit criterion
  ("two runs agree to the instruction").
- ML-DSA-65 keygen uses `try_keygen_with_rng(&mut seeded)` so the
  `s1, s2` secret vectors — which influence the rejection-sampling
  trajectory — are also pinned. Without this, instruction-count
  variance remained ~66% even with a seeded sign RNG.
- BP+ `prove_plus` also uses the seeded `StdRng` (defense in depth;
  BP+ is not rejection-sampling so variance was already near zero).

The criterion sibling keeps the production path (`scheme.sign(..)`,
`keypair_generate()`, `OsRng` for BP+) because wall-clock averaging
absorbs the rejection-sampling variance at the per-iteration level;
only the instruction-count metric needs determinism. Both halves of
the split are documented in §18 (Known gaps) because neither fully
exercises the production hedged-randomized sign path in a stable
way — the criterion half measures it but with variance, the iai
half measures a fips204-compliant deterministic variant.

**Expected structural shift (PR-SA-2, 2026-08-10): v1 parallel →
v2 nested combiner.** The signed construction changed by ratified
design (`SIGNATURE_ALIGNMENT.md` SA-R-1/2/5): the baseline captured
the v1 parallel bench (ML-DSA and Ed25519 each signing the raw
32-byte message); the PR measures the v2 nested combiner above. The
one-time gated delta was **−40.64%** (12,071,736 → 7,166,280
instructions). The magnitude is a fixture artifact, not a production
performance property: the same `BENCH_SEED` now drives the ML-DSA
rejection-sampling loop over *different signed bytes* (the 64-byte
domain-separated preimage instead of the raw message), so the loop
terminates after a different number of rejection rounds — per-round
work is essentially unchanged, and the production hedged path draws
fresh randomness per signature either way. The delta is absorbed
into the rolling baseline on the next `dev` push that touches a
benched path; comparisons across the v1/v2 boundary are not
meaningful at finer grain than "the construction changed".

**Known gap: FCMP++ membership proof.** A full `sign_transaction`
additionally runs a **full-chain membership proof** over the
consensus curve tree — proving the spent output is a leaf of the
tree whose root the daemon published. Shipping a checked-in
curve-tree fixture is its own scope of work (the tree root is
chain-dependent; synthesizing a valid fixture from scratch requires
either a snapshot from the live daemon or a deterministic regtest
chain of useful depth, neither of which is cheap). It is tracked as
**§18 (Known gaps) below**. In the interim, a delta in this bench is
interpretable as a regression in **Bulletproofs+ or ML-DSA-65 only**;
membership-proof cost is tracked separately once the fixture lands.

**Apples-to-oranges against C++.** No C++ counterpart. The C++
`wallet2::transfer_selected` path is daemon-coupled on input
selection (asks a running daemon for decoy outputs and block heights
for the ring). See `docs/MID_REWIRE_HARDENING.md` §3.1 for the full
rationale. This bench is unilaterally the "transfer crypto stayed
fast across the rewire" gate — FCMP++ excluded, with both directions
of the bidirectional `crypto_bench_*` threshold enforced once the CI
wiring lands in commit 3.

## 6. `engine_trait_bench_ledger_synced_height`

**Crate.** `shekyl-engine-core`.
**Binary.** `benches/engine_trait_bench_ledger_synced_height.rs`
(criterion). Shared fixture in `benches/common/engine_fixture.rs`.

**Class.** None. The bench has no gungraun row, so nothing routes it
to a threshold, and `capture_rust_baseline.sh` does not run it. It is
run by hand.

**Threshold disposition.** **Retired from the gate** (`OW-R5`
package 1, 2026-12-23). The row counted the owner's step alone, a
field read, which gates nothing; the round trip around it crosses
threads and has no deterministic instruction count. The row's record
up to its retirement is in `docs/PERFORMANCE_BASELINE.md`.

**What it measures.** The ledger has one owner, reached by
message (`OW-R5` package 1, `docs/design/OWNERSHIP_ROUND.md`). The
bench times one call to `Engine::synced_height()` whole, on an
`Engine<SoloSigner>` constructed via `Engine::create` (Path A of
`STAGE_0_HARNESS.md` §4.2): the ask to the ledger owner, the
owner's step on its own thread, and the answer.

**Operation list — every step exercised in the measured region.**
The caller sends `SyncedHeight` to the owner's bounded inbox and
waits for the answer; the owner reads `self.ledger.ledger.height()`,
a `u64` field of the tip, and answers.

**Fixture shape.** A real `Engine<SoloSigner>` constructed via
`Engine::create`, using `EngineCreateParams::for_test_full`'s
body **intentionally duplicated** in
`benches/common/engine_fixture.rs` (`build_engine_fixture`)
rather than widening `#[cfg(test)]` visibility (Path A's
visibility-expansion principle, `STAGE_0_HARNESS.md` §4.2).
The fixture allocates a `tempfile::TempDir` for filesystem
state (returned as a guard so it lives through the bench),
constructs a `DaemonClient` against an unreachable URL
(`http://127.0.0.1:1`) so no network egress occurs, generates
a `SoloSigner` from a deterministic test seed (KDF and keygen
are setup, outside the measured region), and calls
`Engine::create`, which starts the ledger owner. A
current-thread runtime drives the caller's side of the ask.

**Measurement boundary.** The criterion inner closure blocks on
`engine.synced_height().await` and wraps the answer in
`black_box(...)`.

**Counters.** ns/op (single call; no `Throughput::Elements`
scaling because the workload is constant-size).

**Known gaps.** Nothing gates the round trip to the ledger owner.
It is wall clock, and a wall-clock gate needs a quiet host.

**Apples-to-oranges against C++.** N/A. The V3 engine trait
spec (`V3_ENGINE_TRAIT_BOUNDARIES.md` §3.3.1) is a Rust-only
post-extraction measurement gate; there is no C++ wallet2
counterpart in the cross-stack manifest discipline.

## 7. `engine_trait_bench_ledger_balance`

**Crate.** `shekyl-engine-core`.
**Binaries.** `benches/engine_trait_bench_ledger_balance.rs`
(criterion), `benches/engine_trait_bench_ledger_balance_iai.rs`
(iai-callgrind). Both need the `bench-internals` feature. Shared
fixture in `benches/common/engine_fixture.rs`.
**Class.** `engine_trait_bench_*` (bidirectional ±10% / ±25%).

**Threshold disposition.** Per-bench frozen baseline, captured at
Stage 1 PR 2's merge SHA; the numbers live in
`docs/PERFORMANCE_BASELINE.md`.

**What it measures.** The ledger owner's balance step,
`__bench_internals::ledger_balance_for_bench`, over a ledger of
`BENCH_BALANCE_TRANSFER_COUNT` (1024) transfers, without the round
trip to the owner: the walk `BalanceSummary::compute` makes over
the transfers.

**Fixture shape.** `build_ledger_fixture_with_balance(1024)`, a
`Box<WalletLedger>` holding 1024 synthetic `TransferDetails`
(`sample_transfer`), built outside the measured region.

**Measurement boundary.** criterion wraps the step in
`black_box(...)` inside `b.iter`; the iai-callgrind sibling takes
the fixture from `setup =` and drops it in `teardown =`, both
outside the measured region.

**Counters.**

- criterion: ns/op (single call; no `Throughput::Elements` scaling).
- iai-callgrind: `instructions`, `l1_hits`, `ll_hits`, `ram_hits`,
  `total_read+write`, `estimated_cycles`. The frozen baseline pins
  `instructions`; the others are retained for human triage of a
  tripped gate.

**Known gaps.** The gate does not count the round trip to the
ledger owner or the curve-tree serve check the owner adds to a
balance answer.

**The reorg depth's operations (#2078) and the resolved rule.** The
walk gained §2's depth comparison and ready tip: 13,534 instructions
before, 18,629 after (+37.6 %; 30,946 with a wait taken per incoming
row). With §2's rule resolved once per walk and the tree's one
comparison, the walk is 13,565, from the rolling baseline's 15,574.

## 8. `engine_trait_bench_key_account_public_address` *(deferred to Stage 1 KeyEngine PR)*

**Crate.** `shekyl-engine-core` (planned).
**Binaries.** `benches/engine_trait_bench_key_account_public_address.rs`,
`benches/engine_trait_bench_key_account_public_address_iai.rs` (planned).
**Class.** `engine_trait_bench_*` (bidirectional ±10% / ±25%).

**Disposition.** **Deferred** to the **Stage 1 KeyEngine PR**
(per `STAGE_0_HARNESS.md` §4.6's per-bench deferred assignment).
The workload has **no today-equivalent call path** — no Rust
function in the V3.0 codebase derives a wallet's primary account
public address from key material as a single operation. Per
`STAGE_0_HARNESS.md` §4.1, the workload first exists as a
measurable unit when the `KeyEngine` trait method is introduced;
the per-trait PR introduces both the trait method and this bench,
freezing the baseline at that PR's merge SHA.

**Section status.** Placeholder. The introducing PR replaces
this section's body with the populated content following the §7
template above.

## 9. `engine_trait_bench_economics_current_emission` *(deferred to Stage 1 EconomicsEngine PR)*

**Crate.** `shekyl-engine-core` (planned).
**Binaries.** `benches/engine_trait_bench_economics_current_emission.rs`,
`benches/engine_trait_bench_economics_current_emission_iai.rs` (planned).
**Class.** `engine_trait_bench_*` (bidirectional ±10% / ±25%).

**Disposition.** **Deferred** to the **Stage 1 EconomicsEngine PR**
(per `STAGE_0_HARNESS.md` §4.6's per-bench deferred assignment).
The workload has **no today-equivalent call path** — its
components live in `shekyl-economics` (`calc_release_multiplier`,
`split_block_emission`, `apply_release_multiplier`,
`calc_effective_emission_share`) but no aggregating "emission at
height H" function exists. Per `STAGE_0_HARNESS.md` §4.1, the
workload first exists as a measurable unit when the
`EconomicsEngine::current_emission` trait method is introduced;
the per-trait PR introduces both the trait method and this bench,
freezing the baseline at that PR's merge SHA.

**Section status.** Placeholder. The introducing PR replaces
this section's body with the populated content following the §7
template above.

## 10. `engine_trait_bench_economics_parameters_snapshot` *(deferred to Stage 1 EconomicsEngine PR)*

**Crate.** `shekyl-engine-core` (planned).
**Binaries.** `benches/engine_trait_bench_economics_parameters_snapshot.rs`,
`benches/engine_trait_bench_economics_parameters_snapshot_iai.rs` (planned).
**Class.** `engine_trait_bench_*` (bidirectional ±10% / ±25%).

**Disposition.** **Deferred** to the **Stage 1 EconomicsEngine PR**
(per `STAGE_0_HARNESS.md` §4.6's per-bench deferred assignment).
The workload has **no today-equivalent call path** — the
`EconomicParams` struct exists but no snapshot-constructor
operation does. Per `STAGE_0_HARNESS.md` §4.1, the workload first
exists as a measurable unit when the
`EconomicsEngine::parameters_snapshot` trait method is introduced.
The EconomicsEngine PR introduces both
`current_emission` and `parameters_snapshot` trait methods and
both their benches together, freezing each bench's baseline at
that PR's merge SHA.

**Section status.** Placeholder. The introducing PR replaces
this section's body with the populated content following the §7
template above.

## 11. `crypto_bench_relay_admission_verify`

**Crate.** `shekyl-verify-cost`.
**Binaries.** `benches/relay_admission_verify.rs` (criterion — NOT
registered in the rolling baseline, see below),
`benches/relay_admission_verify_iai.rs` (gungraun, registered
as an iai-only row in `capture_rust_baseline.sh`).
**Class.** `crypto_bench_*` (bidirectional ±5% / ±15%).

**What it measures (BA-T1).** The pool door's verification sequence
(`judge_slot_stateless` at `TxSlot::Lone`), **in its order**:
CEN-H17's `shekyl_ct_balance::check_commitment_masks` over the
output commitments, CEN-I18's `verify_pqc_auth` over the one input's
hybrid Ed25519+ML-DSA-65 signature, CEN-I15's
`shekyl_fcmp::proof::verify` over the FCMP++ proof, and CEN-H19's
`verify_batch` over the range proof as a batch of one. Those are the
three terms of each `SPEC_VERIFY_COST` cell (BA-Q9,
`DAEMON_RELAY_PRIVACY.md` §72.2). Pinned to the admission path
rather than to a primitive so the gate cannot drift from what
admission actually costs when the calling code changes
(`DAEMON_RELAY_PRIVACY.md` §72.6, §70.3). Not in the count:
CEN-I17's keccak derivation of the signing hash, since the fixture
has no finished transaction to hash, and `tx_form`'s other rows,
which verify nothing. A multisig input pays M signatures; the gate's
input is single-signer, the modal form.

**Fixture shape.** One fixed cell: `1-in / 2-out`, tree depth 2,
`ChunkLayout::Shared` — the modal transaction shape and the
cheapest cell, so the gate is sensitive to the per-transaction
floor rather than to a tail cell. The fixture is
`shekyl_verify_cost::door::DoorFixture`, built by
`build_door_fixture_with` so the draw order has one owner: the
masks and the proof from `relay::build_fixture` (the wall-clock
sweep's fixture) first, from the pinned seed, then the signature,
then the range proof, on that same stream. The signature is
`sign_pqc_auth_for_output_with_ml_dsa_seed`: the wallet signer's
key assembly, with the ML-DSA nonce seeded, because a hedged
signature differs every run. That function is `shekyl-crypto-pq`'s
`test-utils` surface. The fixture is **asserted to VERIFY before
it is timed**, all four checks; without that self-witness a broken
fixture would time the early-return reject path and present as a
large speed-up. `tests/door_pins.rs` pins the status from both
sides, and that the builder asks for one signature per input in
order.

**Measurement boundary.** `prove` (fixture construction) is
`setup`, excluded from the measured region. The fixture is returned
from the measured function rather than dropped inside it, so its
heap deallocations are not charged to the gate (same artifact
`balance_iai.rs` documents).

**Class rationale.** `crypto_bench_*` and not slowdown-only
`hot_path_bench_*` because the threshold must be **bidirectional**:
the known failure mode (a fixture that stops verifying) manifests
as a dramatic instruction-count *drop*, which a slowdown-only class
would classify as an unambiguous improvement.

**Registration split.** The criterion sibling is the `hop` input —
hardware-dependent on purpose, run on the reference machine and on
the Pi, multi-hour at full sweep — so it is deliberately absent
from the per-PR rolling baseline. The iai row is the CI drift gate:
a change to any of the door's verifications moves this count, which
is the signal that `hop` (and the embargo derived from it) is owed a
re-derivation.

**Apples-to-oranges against C++.** No C++ counterpart; admission is
Rust end to end.

## 12. `crypto_bench_serve_*` — the archival serve path (`BA-T3`)

**Crate.** `shekyl-p-serve`.
**Binary.** `benches/serve_response_iai.rs` (gungraun, registered as an
iai-only row in `capture_rust_baseline.sh` with the `bench-internals`
feature). No criterion sibling: wall clock on this path is the floor
device's measurement (`BENCHMARK_ALIGNMENT.md` `BA-T5`).
**Class.** `crypto_bench_*` (bidirectional ±5% / ±15%), all five
functions.

**What it measures.** Five functions on the single-pass serve (`SF-D8`,
PR #974; the `SF-D8` amendment of PR #1015 removed the frame header and
split the signature's cost into its own cell):

| Function | Cells | What is inside the count |
| --- | --- | --- |
| `crypto_bench_serve_response` | one leaf, an eighth of a segment, a full segment | One whole response to `GET /shard/{id}`: parse, anchor gate, open, the key's pre-flight, the head, every chunk read and folded into the delivery digest, the call for the countersignature (answered by a pinned envelope — see *Fixture shape*), the bytes written |
| `crypto_bench_serve_sign` | one pinned transcript | The receipt alone: the seeded receipt key's hybrid sign (Ed25519 + FN-DSA-1024, from the SO-D12 4b switch's C7; Ed25519 + ML-DSA-65 before it) over a fixed transcript, with FN-DSA's signing stream seeded, so the cost of signing is gated on a trajectory nothing on the wire can move |
| `crypto_bench_serve_prehead` | one leaf, a full segment | The same request up to the 200 head being ready to write. No body byte is read |
| `crypto_bench_serve_read_and_fold` | all three | Open the shard, then read it at the serve loop's chunk size and fold each chunk into the delivery digest |
| `crypto_bench_serve_digest_alone` | all three | `pass_delivery_digest` in one call over the same body bytes |

The whole-response cells are pinned to the endpoint's steps, not to the
digest or the signer, so that a change in how many times the body is read
or hashed moves the count. The two pre-head cells are read against each
other: the invariant the single pass exists for is that `P` does no work
that scales with the shard before the requester has received anything
(`BA-Q3`), so the two must stay level. The last two functions exist for
their difference, which is what chunking adds to the digest.

**Counts when the gate was built** (x86 dev, deterministic over two
runs; the rolling baseline is the live reference, these are the record
of what the first reading said):

| Function | one leaf | eighth segment | full segment |
| --- | ---: | ---: | ---: |
| `serve_response` | 12,357,069 | 26,972,550 | 191,334,665 |
| `serve_prehead` | 13,527 | — | 13,579 |
| `serve_read_and_fold` | 26,864 | 19,395,051 | 154,999,150 |
| `serve_digest_alone` | 25,786 | 18,973,074 | 151,641,265 |

**Counts after the `SF-D8` amendment and the signature split** (PR
#1015, x86 dev, 2026-10-09; the one-time shift is explained under
*Fixture shape*):

| Function | one leaf | eighth segment | full segment |
| --- | ---: | ---: | ---: |
| `serve_response` | 35,608 | 19,820,875 | 158,342,675 |
| `serve_sign` (pinned transcript) | 7,155,885 | — | — |
| `serve_prehead` | 12,747 | — | 12,773 |
| `serve_read_and_fold` | 26,654 | 19,395,759 | 155,005,869 |
| `serve_digest_alone` | 25,806 | 18,973,094 | 151,641,285 |

Three readings. At the first table the fixed part of a response was the
hybrid signature, about 12.3 M instructions on the trajectory the bench's
seed happened to select; at the second the serve cells carry the serve
alone and the signature has its own cell. Work before the head is flat
across a 25,992-fold change in shard size (12,747 against 12,773; the 26
are the longer `content-length`) and is 0.008 % of a full
response. Read-and-fold is 2.2 % above the one-shot digest at both larger
sizes, so interleaving the hash with the chunked read costs almost
nothing in instructions: the 19 ms per response that the floor run of
2026-10-06 measured inside the stream and could not attribute
(`sfd8_serve_cost_floor_device_20261005.md`, run 3) is not in this loop's
instruction count. Instruction counts are not floor time.

**Fixture shape.** The store is in memory (`ShardBody::flat`): store I/O
is the floor device's cost, and an on-disk store would put the store's
read path inside the count. The signer is the bench's own: a persona key
and an ML-DSA signing nonce fixed by one seed, in the byte layout the
test signer uses. The shard bytes come from the same seed.

*The signature's cost is the signer's, and it is gated on its own.*
ML-DSA signs by rejection sampling: it loops until a candidate passes
its norm checks, each round about two million instructions, and the
number of rounds is a function of the key, the nonce **and the
message**. A fresh key or a hedged signature moves the count by tens of
millions between runs of one input (measured: 14 M against 45 M for one
leaf). As first built, this section said the gate "pins one trajectory
so that what moves the count is the serve" — **premise refuted
2026-10-09**: the message the serve signs is the pass transcript, which
carries the delivery digest of the body, so a change to the bytes on the
wire re-rolls the trajectory under the same seed. The `SF-D8` amendment
(PR #1015) that removed the frame header did exactly that: ML-DSA's
`sign_internal` went 10.75 M → 7.31 M for one leaf and 31.4 M → 9.0 M
for a full segment, the serve's own work stayed within 0.7 %, and the
gate read a −27.9 % / −11.7 % serve regression (the same shape as
PR-SA-2's −40.64 % in §5). Since then the serve cells are handed a
**pinned envelope**: the seeded key signs one fixed transcript in
`setup`, and the signer the serve calls answers every `sign_pass` with
that envelope — the call is still made, the response is still a 200
closed by a well-formed envelope from the right key, and the serve is
what the cell counts. `crypto_bench_serve_sign` measures the seeded key
signing that same fixed transcript, so the hybrid sign's cost is gated
on a trajectory no wire change can move. The transcript is not a fill of
the wire length. When the stream byte made that length 113, filling
`[0x3c; 113]` took one fewer ML-DSA rejection round than the 112-byte
fill the rolling baseline holds (7.16 M → 5.43 M instructions). The last
byte is `0x0a`, which keeps the 113-byte transcript on that round count.
`SIGN_TRAJECTORY_LEN` is 113, and a longer transcript does not compile
until that constant and the tail are chosen again. The one-time drop in the serve
cells at that commit (12.36 M → 35.6 K for one leaf) is the signature
leaving them, absorbed by the rolling baseline on the next `dev`
rotation. At the SO-D12 4b switch's C7 the bench key became a receipt
key (Ed25519 + FN-DSA-1024, FN-DSA's signing stream seeded), the serve's
only scheme from then on: `crypto_bench_serve_sign` moves with the
scheme, and the serve cells' envelope is 1,356 bytes where it was 3,385.

**Measurement boundary.** Building the shard and the key, and a
self-witness serve (asserting a `200` closed by a signature, so the gate
cannot count a refusal; and that the read-and-fold arm reaches the
one-shot digest) are `setup`. The response buffer is pre-sized to the
witness's length so that its growth is not measured. The fixture is
returned from each measured function so that freeing it is not charged.

**On one thread, into a buffer.** The endpoint runs its steps on tokio's
blocking pool, and Callgrind keeps one collection state per thread. A
first cut toggled collection on the pool threads; the pool's own idle
work then drifted the per-thread totals by up to 14 % between runs of
one input, which no ±5 % threshold survives. So the measured functions
are `serve_one_in_memory`, `prehead_in_memory` and
`read_and_fold_in_memory` (`bench-internals` feature): the endpoint's own
steps — `gate_and_open`, `response_head`, `read_and_fold`,
`sign_envelope` — composed in the endpoint's order on the calling thread,
with no runtime and no socket. They are not second serve paths.
`serve_bench_seam_tests.rs` holds each to the live endpoint for a served
response, five refusals and the late-refusal trailer: the same bytes,
and the same number of shard opens, chunk reads and signatures, since a
serve that read or signed twice would put the same bytes on the wire.
What the count leaves out, by construction: the socket writes, the
blocking-pool hand-offs (one per chunk, 51 for a full segment) and the
requester's reads, which are the floor's wall clock (`BA-T5`).

**What it cannot assert.** Callgrind's counts are not visible to the
process being counted, so the bench cannot fail when the two pre-head
cells diverge. The seam tests assert the cause (one open, no chunk read,
nothing signed, at both sizes), and each cell is gated against its own
baseline, so a pre-head cell that starts to grow fails on its own.

**Class rationale.** Bidirectional because the failure modes — a serve
that stops hashing, or a hybrid sign that got cheaper — present as a
large instruction-count *drop*, in `serve_response` / `read_and_fold`
and in `serve_sign` respectively. A serve that stops *calling* the signer
is not this gate's to catch (the pinned envelope costs almost nothing
either way): `serve_bench_seam_tests.rs` counts one signature per served
response against the live endpoint, and that is the gate for it.

**Apples-to-oranges against C++.** None; the serve path is Rust only.

## 13. `crypto_bench_fn_dsa_hybrid_*` — hybrid scheme 3 (`BA-T33`)

**Crate.** `shekyl-crypto-pq`.
**Binary.** `benches/fn_dsa_hybrid_iai.rs` (gungraun), with the criterion
sibling `benches/fn_dsa_hybrid.rs`.
**Class.** `crypto_bench_*` (bidirectional ±5% / ±15%), every function.

**What it measures.** One nested sign and one nested verify under
Ed25519 + FN-DSA-1024 (`docs/design/FN_DSA_HYBRID.md`), over a 128-byte
message and the receipt scheme domain:

| Function | What is inside the count |
| --- | --- |
| `crypto_bench_fn_dsa_hybrid_sign` | The combiner's preimage, decoding the FN-DSA signing key, one FN-DSA-1024 signature, one Ed25519 signature |
| `crypto_bench_fn_dsa_hybrid_sign_held` (added 2026-10-12) | The same signature through `FnDsaHybridSigner`, which decoded the FN-DSA signing key in its setup: the preimage, one FN-DSA-1024 signature, one Ed25519 signature. No decode, and the key's wipe on drop is outside the count. Same message, domain and draw as the arm above, so the two emit the same bytes and their difference is the per-signature decode (`FN_DSA_HYBRID.md` `FND-4`) |
| `crypto_bench_fn_dsa_hybrid_verify` | The preimage, decoding the FN-DSA verifying key, one FN-DSA-1024 verification, one Ed25519 verification |

**Determinism.** FN-DSA signing is rejection sampling. The pinned signer
draws one 40-byte seed from its RNG per signature, replaces it with
`SHAKE256(hashed signing key ‖ message representative ‖ seed)`, and drives
every attempt of the rejection loop from that derived seed and a counter;
the RNG is not consulted again. The gated sign arm enters through
`sign_with_rng_seed`, which shares the nested body with the production
`sign` and replaces only the source of that draw with a fixed ChaCha20
stream, so the count repeats exactly. The criterion sign arm uses the
production entry and its OS-seeded draw.

**What it does not measure.** The cost on the floor device. FN-DSA signing
is floating-point: the pinned crate uses hardware `f64` and dispatches to
AVX2 at run time on x86_64, so an x86 count is a count of code the floor
device does not run. It is a drift signal for the x86 path and nothing
else; `BA-T33`'s T3 arm is the floor figure
(`ba_t33_fn_dsa_floor_device_20261015.md`, 2026-10-15).

**First counts** (x86_64 development host, gungraun-runner 0.19.3, two
runs identical): sign 6,675,212 instructions; verify 891,246. Criterion on
the same host: sign 457 µs, verify 58 µs, seeded key generation 6.2 ms.

**Counts with the held-key arm** (2026-10-12, x86_64 development host,
gungraun-runner 0.19.3, two runs identical): sign 6,675,435 instructions;
sign through the held key 6,010,472 (−9.96 %); verify 891,438. Criterion
on the same host: sign 442 µs, sign through the held key 411 µs (−7.0 %),
decoding and holding a key once 52 µs.

**Criterion only, not gated:** `fn_dsa_hybrid_persona_slot_derivation`
(added 2026-10-15), one persona slot's whole `derive_archival_p_keys`, the
unit engine assembly pays per held slot; beside the key-generation arm it
gives the receipt key's share of a slot (`FN_DSA_HYBRID.md` `FND-12`).

---

## 14. `crypto_bench_block_form` — a block's stateless verification (`BA-T2`)

**Crate.** `shekyl-chain-ingest`.
**Binary.** `benches/block_path_iai.rs` (gungraun), built with
`--features bench-internals,harness`. Count-only: `PB-D1`'s seconds are
read at a release cut on the two devices, and `shekyl-verify-cost`'s
`block_connect_verify` stays the wall-clock instrument a device runs.
**Class.** `crypto_bench_*` (bidirectional ±5% / ±15%).

**What it measures.** `shekyl_chain_rules::form` on one block: the header
and coinbase rows, then for every listed transaction its form (`tx_form`),
its signatures (CEN-I17, CEN-I18) and its membership proof (CEN-I15), then
the block's range proofs folded into one batch (CEN-H19). It is the
stateless stage every connected block pays, whether or not its
transactions came through the pool, and the verifier's term of `PB-D1`
(`DAEMON_REDB_STORE.md` §1.3a).

| Cell | The block | Instructions (2026-11-12) |
| --- | --- | --- |
| `spend_1in_2out` | four 1-in/2-out spends, block weight 54,165 | 1,825,906,454 |
| `spend_8in_2out` | four spends at the input cap (`MAX_FCMP_INPUTS`), block weight 236,501 | 4,934,399,305 |
| `spend_1in_16out` | four spends at the output cap (`MAX_OUTPUTS`), block weight 139,725 | 2,188,084,731 |
| `bond_post` | four coinbase spends each carrying a complete-tree join by its own persona, block weight 99,373 | 1,848,299,171 |

The counts are a development workstation's, recorded to show the rows'
scale. The gate compares a pull request with the baseline the runner
captured, never with these.

**The fixture.** `benches/fixtures/block_path_<shape>_unit.corpus`: a
chain the scenario driver mined under regtest at fixed difficulty one,
coinbase-only up to the first height at which the spent coinbases have
matured, then the subject block. Every spend is the harness spender's,
signed by the production signer and admitted by the validator when the
fixture was written. `bench_support::BlockPath::replayed` connects the
history into a fresh store in `setup`, outside the count, in one write;
the subject's claims (the seed, the target, the reference claims) are
read there too.

**What it does not measure.** The block's proof-of-work: the fixture chain
runs under the harness longhash, and one header's RandomX verification is
§16. The view-bound stage, which is §15. A block at the weight limit:
`benches/block_path_full_iai.rs` counts the same call on
`block_path_<shape>_full.corpus` (45, 10, 17 and 24 transactions), and is the
nightly capture's (`nightly.yml`, `bench-full`, compared with the night
before by `bench-full-drift`), because forming the 45 spends of the smallest shape is
17,141,243,472 instructions and about twenty minutes of callgrind a row.
`form` judges each listed transaction on its own, so the four carry every
term the 45 do; what the full block adds is the count.

**Shapes not here.** The set is `DAEMON_REDB_STORE.md` §1.3a.7's. An
emission claim's own verification (its backing proof and its two
signatures) is `validate`'s, not `form`'s, so its row needs a store
holding a settled epoch, which no fixture here carries: it is §15's
emission-claim row, on Chain L's snapshot. A bench that needs a closed
shard, a settled epoch, a claim, a slash or a discard starts from a
Chain L snapshot the same way (`CHAIN_FORGE.md` §8). The
multisig container needs a builder of a scheme-2 spend, which the harness
does not have (`docs/FOLLOWUPS.md`).

**Staleness.** `every_block_path_fixture_replays`
(`src/bench_fixture_tests.rs`, default lane) replays each fixture and runs
`form`, `connect` and `pop` on its subject, so a consensus change that
refuses a fixture fails there by fixture name. The driver panics on a
refusal, so a stale fixture fails the bench in setup and cannot count a
refusal path. `regenerate_block_path_fixtures` rewrites them.

## 15. `crypto_bench_block_connect`, `_pop`, `crypto_bench_store_read_*` — the store's share (`BA-T41`)

**Crate, binary, class.** As §14.

**What it measures.** On the blocks of §14:

| Function | What is inside the count |
| --- | --- |
| `crypto_bench_block_connect` | `validate_with_memo` over the write batch's view (the view-bound rows: key images, references, the weight medians, the emission), `WriteBatch::connect`, and the commit at production durability: the connector's `Apply` for one block. `PB-D1s`, the connect and the commit with verification excluded (`DAEMON_REDB_STORE.md` §1.3a), is inside the count, beside the view-bound verification: `connect` takes only a block validated on the same batch's view (`ChainValid<'id, BatchView>`), so no count holds the two without it |
| `crypto_bench_block_pop` | one pop of that block and its commit: the connector's rewind for one block |
| `crypto_bench_store_read_block` | a read snapshot, and the tip block by height: the blob read, parsed, and hashed against its recorded identity |
| `crypto_bench_store_read_header_range` | a read snapshot, and the 64 header records below the tip |
| `crypto_bench_store_read_tree_leaves` | a read snapshot, and the first 8 curve-tree leaves |

| Function | `spend_1in_2out` | `spend_8in_2out` | `spend_1in_16out` | `bond_post` |
| --- | --- | --- | --- | --- |
| `crypto_bench_block_connect` | 24,703,181 | 44,035,378 | 34,943,887 | 30,505,662 |
| `crypto_bench_block_pop` | 28,679,225 | 76,536,312 | 35,947,387 | 31,979,949 |

The three reads, on the output-cap fixture: the block 149,147, the header
run 504,140, the leaf run 22,044. The block read is of the connected
subject; the two range reads are over the fixture's history, so their
setup does not form the subject.

**Repeatability.** Captures of one build on one machine agreed to 0.002 %
on the form rows and to within 1 % on the store rows (the block read:
149,007, 148,838, 149,492, 149,147; the header run 499,796 and 504,140).
The store rows are not bit-exact from run to run; the difference is well
inside the class's ±5 % warning.

**Cost of the capture.** Twelve functions of this binary (before the
bond-post cells, which add three) took 31 minutes of callgrind on a
16-core development workstation (2026-11-12), about two and a half
minutes a function. Most of each is setup: the
fixture's history, seventy to a hundred coinbase-only blocks, validated
and connected under callgrind before the measured call. The history is
connected in one write, since a commit per block was slower still.

**What it does not measure.** The time a commit takes. An instruction
count does not see the `fsync`, which is most of a commit's wall time on a
real disk. `PB-D1s`' seconds are the floor record's, `WriteBatch::connect` and the commit timed apart from `validate_with_memo` (`benches/pb_d1.rs`, `DAEMON_REDB_STORE.md` §1.3a.9). The reads are
against a chain of about seventy blocks: they count the read's code, not
a tree of production depth.

**The emission claim's block** (`benches/emission_claim_iai.rs`,
`crypto_bench_block_connect_emission_claim`; `BA-T2`'s emission-claim
shape, counted as the connect row above counts a block). The chain is
Chain L (`CHAIN_FORGE.md` §3, §4, `CF-4b`), fetched by its pin, and the
store is its `first-settled-epoch` snapshot (§8 there): what a
production replay of the pinned chain left at height 1,799, the
persona's first drawn epoch settled, opened as a copy and refused if a
byte moved. `BlockPath::resumed` reads the identities and the header
ledger's window off the store, as the connector answers the ingest
driver. The subject is the block the corpus writes next, height 1,800,
which lists Chain L's first emission claim; setup forms it. The count is
`validate_with_memo` with the claim's backing proof and two signatures,
`WriteBatch::connect` and the commit: **401,097,182** instructions
(2026-11-28, on a 16-vCPU build host, through the capture script). The
drawable memo starts empty, as a daemon's does when it opens its store;
judging the block once in an aborted batch beforehand, so the count read
a filled memo, moved it by 0.03 %, so the row does not. Setup never
replays: the snapshot must be sealed in the cache, which the capture
script builds before its gungraun runs whenever the row is selected. It
is a nightly row for that reason.

## 16. `crypto_bench_randomx_verify_header` — one header's proof-of-work (`BA-T42`)

**Crate.** `shekyl-pow-randomx`.
**Binary.** `benches/verify_header_iai.rs` (gungraun). Count-only.
**Class.** `crypto_bench_*` (bidirectional ±5% / ±15%).

**What it measures.** `compute_hash` over a prepared cache on a 136-byte
blob, the shortest proof-of-work preimage and a header's: scratchpad
allocation and fill, the eight program chains in light mode, and the
final hash. It is the call `ProductionSubstrate::longhash` makes for
every block a node connects. 1,695,916,524 instructions (2026-11-12, a
development workstation).

**What it does not measure.** The cache's derivation, which is done in
`setup`: a cache lasts an epoch of 2,048 blocks, and `benches/cache_derive.rs`
is its instrument. The floor device's figure, which is `BA-T40`'s. The
Rust-to-C ratio, which is `BA-T27`'s. The count is the x86 runner's, where
the verifier uses the instruction set it finds.

## 17. The network and sync path (`BA-T24`, `BA-T43` to `BA-T47`)

Six subjects, in five gungraun targets and one function added to
`block_path_iai`. All are count-only and `crypto_bench_*` class
(bidirectional ±5% / ±15%). Counts are a 16-core development
workstation's (2026-11-12); two passes of each row agreed to the figure
shown or within the spread named.

**One ingest step (`BA-T43`).** `crypto_bench_ingest_route`, in
`shekyl-chain-ingest` `benches/block_path_iai.rs`: `router::place` and
`router::claim_run` for one arriving block, each on its own snapshot as
the service takes them. The placement reads the tip; the claim reads the
difficulty window's headers and the references off the store.
10,161,246 instructions (the second pass 10,161,567). It does not
measure `form`, `validate` or `connect`, which are §14 and §15, or the
sync model's handling of a body response before the arrival is offered.

**A peer's block request (`BA-T44`).** `crypto_bench_sync_serve_bodies`,
in `shekyl-chain-ingest` `benches/serve_bodies_iai.rs`:
`shekyl_chain_sync_runtime::serve::serve_bodies`, the call the sync owner
makes for command 2013, over a request for the last eight blocks of the
smallest-spend fixture chain (seven coinbase-only blocks and the subject
with its four spends). 1,566,007 instructions (the first pass
1,568,684, 0.17 % apart). Every body is held and inside the response's
byte budget, so the deferred and missed paths are not counted. The serve
is what any peer can ask of a node, so a rise here is a rise in what a
stranger's request costs.

**One inbound body response (`BA-T45`).** In `shekyl-chain-ingest`
`benches/bodies_decode_iai.rs`, over that response's payload (command
2014): `crypto_bench_levin_bodies_decode` (`ResponseBodies::decode` and
`check_form`, 1,022,813 instructions). Record decryption is not in it; it
is the record rows below. `crypto_bench_levin_frame_read`
(`BucketReader::feed` and `next_message`, 130,871 instructions as last
captured) is retired 2026-12-25 with the bucket reader it timed, and the
row `levin_bodies_iai`, which held both functions, is retired from the
set with it. The decode is the row `bodies_decode_iai`; its baseline is
seeded at that row's first merge.
`replaced_by`: `BA-T59`, the CPU test of many small cells that `WSZ-1`
owes (`WIRE_SIZE_SYSTEM.md`; run at `WSZ-8` step 5).

**A block template (`BA-T46`).** `crypto_bench_block_template_build`, in
`shekyl-chain-ingest` `benches/block_template_iai.rs`:
`shekyl_block_template::build` over the design load's transaction
(`DAEMON_REDB_STORE.md` §1.3a: 2-in/2-out), 28 of them. 52,608,231
instructions (the second pass 52,603,891; the miner's KEM keys are drawn
in setup). The design load names 30 a block. A 2-in/2-out spend weighs
21,184, the listing's budget at the genesis median is 598,614, and 28
fit; `build` refuses a listing past the limit, so the fixture
(`block_path_spend_2in_2out_design.corpus`) lists the 28 and its replay
test holds it to "30, or full". The row does not measure the pool's
selection of the listing or the tip follower's reads that compose the
context.

**A wallet's block read (`BA-T47`).** `crypto_bench_rpc_block_list`, in
`shekyl-chain-ingest` `benches/wallet_block_read_iai.rs`:
`shekyl_daemon_rpc::reads::block_list` over the production `StoreFacts`
for the same eight heights, unpruned, from a bounded caller, and the
reply serialized (`serde_json::to_value`, as the handler's `framed`, then
to bytes). 5,368,418 instructions (the second pass 5,350,796, 0.33 %
apart). It does not measure the request's parse, the channel's records
or the HTTP layer.

**The transport's handshake and records (`BA-T24`).** In
`shekyl-p2p-transport` `benches/c5_iai.rs`, the cells `benches/c5.rs`
times, each call on its own:

| Function | Cell | Instructions |
| --- | --- | ---: |
| `crypto_bench_noise_handshake_message1` | the initiator's message 1 | 1,084,709 |
| `crypto_bench_noise_handshake_message2` | the responder's read and message 2 | 2,060,382 |
| `crypto_bench_noise_handshake_finish` | the initiator's read of message 2 | 2,002,172 |
| `crypto_bench_noise_record_seal` | 1,024-byte body | 22,356 |
| | 65,535-byte body | 641,871 |
| `crypto_bench_noise_record_open` | 1,024-byte body | 21,713 |
| | 65,535-byte body | 575,750 |
| `crypto_bench_noise_window_seal` | 256 / 512 / 1,024 / 1,400 / 2,048 | 9,133 / 11,106 / 15,014 / 18,549 / 22,846 |
| | 4,096 / 8,192 / 16,384 / 65,535 | 38,505 / 69,833 / 147,315 / 568,886 |
| `crypto_bench_noise_window_open` | 256 / 512 / 1,024 / 1,400 / 2,048 | 9,298 / 11,248 / 15,156 / 18,751 / 23,066 |
| | 4,096 / 8,192 / 16,384 / 65,535 | 38,730 / 77,487 / 147,576 / 569,276 |
| `crypto_bench_noise_rekey` | one HKDF | 21,822 |

A record is the interim framer's: an encrypted length and an encrypted
body, two AEAD operations a call. A window is one AEAD operation on the
raw direction, as a fixed-window record is. The window size is not ruled
(`P2P_TRANSPORT_LAYER.md` D14 item 4), so the sizes are step 7's nine
candidates. The handshake rows draw keys inside the measured call: the
two passes differed by at most 0.023 %. The record and window rows
repeated exactly within a build; a session's keys moved a record row by
four instructions between two builds. `c5.rs` stays the instrument a
floor run times with.

**Setup cost.** The serve, frame and wallet-read rows start from a store
with the subject block connected, and connecting it verifies its four
spends in setup, under callgrind: five to eight minutes of wall time a
target on a loaded workstation, for a measured call of a few million
instructions. The capture's scope keeps that off a pull request that
cannot reach the rows.

## 18. Known gaps

The v0 baseline is explicit about what it does not measure:

1. **FCMP++ membership proof.** `crypto_bench_transfer_e2e_1in_2out`
   covers BP+ and hybrid-sign only. Expected median-cost contribution
   of the membership proof on a 1-input tx is large (the proof
   dominates `sign_transaction` wall-clock). The un-gap work:
   check in a deterministic curve-tree path fixture under
   `rust/shekyl-tx-builder/benches/fixtures/` keyed to a synthetic
   tree of realistic depth, add a third sub-bench
   `fcmp_plus_plus_membership_proof`, bump the manifest to
   `shekyl_rust_v1`. Not blocking the hardening pass; tracked as a
   follow-up in the commit-2 changelog entry.
2. **Post-M3d handle-pathway shape in the ledger postcard.**
   `hot_path_bench_ledger_postcard_roundtrip` sets the optional
   `source_ciphertext` / `output_handle` / `fcmp_precomputed_path`
   fields to `None`, so the measured cost is the "cold-sync
   transfer" shape (newly scanned, handle pathway not yet
   populated by the engine post-pass). The "fully-populated
   transfer" shape (`source_ciphertext = Some(HybridCiphertext)`
   adds ~1120 bytes/transfer of ML-KEM ciphertext + X25519 share +
   handle bytes; `output_handle = Some(OutputHandle)` adds 16 bytes)
   reflects what a v4-store transfer actually carries post-M3d,
   and the matching postcard cost grows accordingly. Deferring
   the fully-populated-shape bench to a follow-up is acceptable
   because the cold-sync shape is what dominates wallet startup,
   and the post-M3d
   `engine-core/benches/refresh_snapshot.rs::sample_transfer`
   already pins the fully-populated shape for the
   refresh-snapshot benchmark (which is the load-bearing path
   for that workload). The legacy `combined_shared_secret` / `ho`
   / `y` / `z` / `k_amount` shape this gap originally referred to
   was removed from `TransferDetails` at M3d (per
   `STAGE_1_PR_3_MIGRATION_AUDIT.md` §2.1 row 1).
3. **ML-DSA-65 hedged-randomized production sign path.** The iai-
   callgrind half of `crypto_bench_transfer_e2e_1in_2out` measures
   the FIPS 204 `try_sign_with_seed` + `try_keygen_with_rng`
   deterministic variants rather than the production
   `HybridEd25519MlDsa::sign` path, which draws from `OsRng` inside
   both keygen and the rejection-sampling loop. This was necessary
   to meet the §3.2 exit criterion ("two runs agree to the
   instruction"); back-to-back variance in the production path was
   ~16% on instruction count, ~66% once keygen randomness was also
   accounted for. The deterministic variant is FIPS-204-compliant
   and exercises the identical signing primitives (same NTT, same
   rejection predicates, same packing) — the only differences are
   (a) the `rho_prime` input to expand-A/expand-s1/s2 comes from a
   seed rather than `OsRng`, and (b) the nonce for the signing loop
   comes from a seed rather than `OsRng`. Neither affects
   instruction-count semantics. The criterion sibling preserves the
   production randomized path so the human-facing wall-clock number
   is honest; the bench-comparison script (commit 3) treats a
   regression in either the criterion or iai half as the same
   alert.
4. **Argon2id production profile under iai-callgrind.**
   `crypto_bench_wallet_open_cold`'s iai-callgrind sibling uses the
   KAT profile (`m_log2 = 0x08`, `t = 1`, `p = 1`). Valgrind
   instruction-count overhead on the production profile
   (`m_log2 = 0x10`, `t = 3`, `p = 1`) is tens of minutes per
   iteration; the KAT numbers are a faithful linear proxy and are
   sufficient for the constant-time-property-drift signal that
   `crypto_bench_*` actually gates on. The criterion sibling runs
   the production profile so the human-facing wall-clock number is
   preserved.
5. **`scan_output_recover` (PQC-side of scanning).** Out of scope
   for `hot_path_bench_scan_block` by design — covered by
   `shekyl-crypto-pq/benches/pqc_rederivation.rs`. The bench-
   comparison script treats the two as paired siblings when
   reporting a "scanner regressed" signal.
6. **AEAD framing in isolation.** Out of scope for
   `hot_path_bench_ledger_postcard_roundtrip` by design — covered
   by `crypto_bench_wallet_open_cold`. An AEAD-only regression
   surfaces under `open_cold`; a postcard-only regression surfaces
   under the ledger round-trip.

Because the three C++-missing paths (`open_cold`, `scan_block_K`,
`transfer_e2e`) are all covered on the Rust side, and
`balance_compute` and `ledger_postcard_roundtrip` have live numbers
here, the overall
hardening pass produces a complete Five-path baseline. The coverage
lives asymmetrically between the two stacks — this is the
apples-to-oranges manifest discipline the hardening document
prescribes (`docs/MID_REWIRE_HARDENING.md` §4.3).

## 19. Cross-references

- `docs/MID_REWIRE_HARDENING.md` §3.1 — C++ scope, Five-path list,
  daemon-coupling rationale.
- `docs/MID_REWIRE_HARDENING.md` §3.2 — Rust scope, tool split,
  naming conventions, exit criteria (this commit).
- `docs/MID_REWIRE_HARDENING.md` §3.3 — CI integration, threshold
  table, rolling baseline, profile-on-fail (upcoming commit 3).
- `docs/MID_REWIRE_HARDENING.md` §4.3 — apples-to-oranges manifest
  discipline.
- `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §3.3.1 — V3 engine trait
  spec measurement gate (the spec contract for the
  `engine_trait_bench_*` class).
- `docs/design/STAGE_0_HARNESS.md` — harness design doc for the
  `engine_trait_bench_*` class. §3 freeze-vs-rolling
  reconciliation; §4.2 fixture / measurement-region discipline;
  §4.3 threshold class definition; §4.4 sanity-check
  expectations; §4.6 per-bench deferred assignment to Stage 1
  per-trait PRs.
- `docs/PERFORMANCE_BASELINE.md` — frozen-baseline numbers for
  `engine_trait_bench_*` (one populated row per merged
  introducing PR).
- `docs/design/DAEMON_RELAY_PRIVACY.md` §72 — measurement design
  for the relay admission surface (§11); §72.6 pins the
  instruction-count / wall-clock instrument split.
- `docs/benchmarks/wallet2_baseline_v0.manifest.md` — C++ sibling
  manifest.
- `scripts/bench/capture_rust_baseline.sh` — authoritative local
  runner. Emits `shekyl_rust_v0.json` and
  `shekyl_rust_v0.iai.snapshot` into this directory.

## 20. Change log for this manifest

- `v0` (commit 2 of the mid-rewire hardening pass, a.k.a.
  `bench(wallet-state)`): initial Rust baseline. Live measurements:
  all five hot paths (`ledger_postcard_roundtrip`, `balance_compute`,
  `wallet_open_cold`, `scan_block`, `transfer_e2e_1in_2out`). Known
  gaps documented in §18, Known gaps (§12 when this entry was written;
  renumbered since, as the entries below record) (FCMP++ membership proof, hot-spend ledger
  shape, Argon2id production profile under Valgrind).
- Stage 0 PR-2 of the V3 engine trait spec measurement gate (see
  `docs/V3_ENGINE_TRAIT_BOUNDARIES.md` §3.3.1 and
  `docs/design/STAGE_0_HARNESS.md`): introduced the
  `engine_trait_bench_*` class and added §6
  (`engine_trait_bench_ledger_synced_height`, populated) plus
  four placeholder sections (§§7–10) for the deferred per-trait
  benches. Schema version unchanged (`shekyl_rust_v0`); the new
  class is additive routing in `compare.py` over the same JSON
  envelope. Sections previously numbered §6–§8 (Known gaps,
  Cross-references, Change log) renumbered to §§11–13.
- Relay verification surface PR (`docs/design/DAEMON_RELAY_PRIVACY.md`
  §72): added §11 (`crypto_bench_relay_admission_verify`), the
  §72.6 relay admission drift gate and the first iai-only row in
  `capture_rust_baseline.sh`. Schema version unchanged
  (`shekyl_rust_v0`); the function name routes into the existing
  `crypto_bench_*` class, no new routing in `compare.py`. Sections
  previously numbered §§11–13 (Known gaps, Cross-references,
  Change log) renumbered to §§12–14.
- PR-SA-2 (`docs/design/SIGNATURE_ALIGNMENT.md` SA-R-1/2/5):
  `crypto_bench_hybrid_sign_1_input` now measures the v2 **nested**
  hybrid combiner through the production-shared
  `sign_with_ml_dsa_seed` body (cSHAKE256-64 domain-separated
  preimage, PQ-inner / Ed25519-outer) instead of an inlined v1
  parallel construction. §5's operation list, determinism-deviation
  note, and the recorded one-time −40.64% structural shift updated
  accordingly. Schema version unchanged (`shekyl_rust_v0`): same
  bench name, same `crypto_bench_*` class, same instruction counter,
  same fixture shape — what moved is the *measured construction
  itself*, by ratified consensus design, which the rolling baseline
  absorbs on the next `dev` rotation.
- `BA-T3` (`docs/design/BENCHMARK_ALIGNMENT.md`): added §12, the
  serve-path drift gate on `shekyl-p-serve`, four `crypto_bench_serve_*`
  functions over eleven cells, registered as an iai-only row with the
  `bench-internals` feature. Built on the single-pass serve of PR #974.
  Schema version unchanged (`shekyl_rust_v0`); the function names route
  into the existing `crypto_bench_*` class. Sections previously numbered
  §§12–14 (Known gaps, Cross-references, Change log) renumbered to
  §§13–15.
- The per-chunk fold of the delivery digest moves into the blocking-pool
  hop with the read (`read_and_fold`), so the endpoint no longer hashes a
  shard's bytes on an executor thread. Starting the digest over the frame
  header and finalizing it stay on the connection's task, a fixed few
  Keccak permutations whatever the shard's size. §12's compositions call
  the same function. The work is the same
  and only the thread differs, which an instruction count on one thread
  cannot see; what it does see is the digest state now travelling into
  and out of each hop by value, about 270 instructions per chunk. x86
  dev: `serve_response` 12,357,813 / 26,974,704 / 191,348,047 (a full
  segment +0.007 %); `serve_read_and_fold` 27,397 / 19,397,222 /
  155,013,333 (one leaf +2.0 %, on a base of 27 K; a full segment
  +0.009 %); `serve_prehead` and `serve_digest_alone` unchanged. Whether
  the move is worth anything is the floor's to say (`BA-T5`). Schema
  version unchanged.
- `BA-T33` (`docs/design/BENCHMARK_ALIGNMENT.md`): added §13, hybrid
  scheme 3's sign and verify on `shekyl-crypto-pq`, two
  `crypto_bench_fn_dsa_hybrid_*` functions with a criterion sibling.
  Schema version unchanged (`shekyl_rust_v0`); the function names route
  into the existing `crypto_bench_*` class. Sections previously numbered
  §§13–15 (Known gaps, Cross-references, Change log) renumbered to
  §§14–16. The same change moves the existing scheme's sign onto the
  shared combiner body: `crypto_bench_hybrid_sign_1_input` 7,163,792 →
  7,161,994 on an x86 development host (−0.025 %).
- PR #1015 (`SF-D8` amendment; `SHARD_VIEW_FETCH.md`): the serve streams
  the body unframed, and the frame header leaves the digested bytes. That
  changed the transcript the bench's seeded key signs and re-rolled
  ML-DSA's rejection-sampling trajectory (10.75 M → 7.31 M for one leaf,
  31.4 M → 9.0 M for a full segment), which the gate read as a −27.9 %
  serve regression while the serve's own work moved by under 0.7 %. §12's
  "pins one trajectory" premise is refuted and rewritten. The serve cells
  now sign with a pinned envelope and the signature has its own cell,
  `crypto_bench_serve_sign`, over a fixed transcript: five functions over
  twelve cells. Second counts table added. One-time gated drop in the
  three `serve_response` cells (the signature leaving them) and one
  `added` cell, absorbed by the rolling baseline on the next `dev`
  rotation. Schema version unchanged (`shekyl_rust_v0`): same class, same
  counter, same envelope.
- FN-DSA increment 4 (`docs/design/FN_DSA_HYBRID.md`, the signing
  capability): §13 gains `crypto_bench_fn_dsa_hybrid_sign_held`, the
  scheme-3 signature through a key decoded once and held
  (`FnDsaHybridSigner`), and the criterion sibling gains
  `fn_dsa_hybrid_sign_held` and `fn_dsa_hybrid_hold_key`. One `added`
  cell, absorbed by the rolling baseline on the next `dev` rotation; the
  two existing cells are untouched. Schema version unchanged
  (`shekyl_rust_v0`): same class, same counter.
- `BA-T33` floor arm (2026-10-15): §13's criterion sibling gains
  `fn_dsa_hybrid_persona_slot_derivation`, criterion only. No gated
  function is added or changed, and no count moves. Schema version
  unchanged (`shekyl_rust_v0`).
- `BA-T1` (2026-11-09, BA-Q9): §11's gate times the pool door's whole
  sequence, not the masks-and-proof pair alone. The fixture keeps the
  pair's operands (drawn first from the same seed) and adds the one
  input's hybrid signature, under a seeded ML-DSA nonce, and the lone
  range proof. On an x86 development host
  `crypto_bench_relay_admission_verify` moves 359,022,427 →
  384,147,874 (+7.00 %, inside the warn band). Measured term by term on
  the same fixture: the pair 359,001,180, the signature 3,453,086, the
  range proof 21,676,240. One-time gated rise, absorbed by the rolling
  baseline on the next `dev` rotation. Function name, class and schema
  version (`shekyl_rust_v0`) unchanged.
- Brief D, PR D1 (2026-11-12): added §14 (`crypto_bench_block_form`,
  `BA-T2`), §15 (the store's connect, pop and reads, `BA-T41`) and §16
  (`crypto_bench_randomx_verify_header`, `BA-T42`), the first gated rows
  on the daemon's block path. Sections previously numbered §§14–16 (Known
  gaps, Cross-references, Change log) renumbered to §§17–19.
- Brief D, PR D2 (2026-11-12): added §17, the network and sync path: one
  ingest step (`BA-T43`), a peer's block request served (`BA-T44`), one
  inbound Levin frame read and decoded (`BA-T45`), a block template built
  (`BA-T46`), a wallet's block read (`BA-T47`) and the transport's C5
  cells as counts (`BA-T24`). A new fixture,
  `block_path_spend_2in_2out_design.corpus`, is the design-load listing
  for the block-template row: the 28 2-in/2-out spends one block admits.
  No existing fixture moved. Sections previously numbered §§17–19 (Known
  gaps, Cross-references, Change log) renumbered to §§18–20.
- 2026-11-13 SO-D12 4b (the switch, regenesis): the block-path fixtures
  of §§14–15 are mined again. The switch moves the replay corpus to
  format 4 and the block to a bundle section committed by the header's
  `section_root`, with no coinbase attestation, so the corpora D1 wrote
  no longer read (`every_block_path_fixture_replays` refused every
  one). The shapes, sizes and history rule are unchanged. Function
  names, classes and schema version (`shekyl_rust_v0`) unchanged; the
  counts §§14–15 record stay the 2026-11-12 capture's. The per-PR
  capture on the new fixtures (#1327 at `d55c49327`, against the
  rolling baseline at `ddba96485`), in instructions: `form` 1,827,705,951 /
  4,934,858,936 / 2,187,558,889 / 1,849,492,351 for `spend_1in_2out`
  / `spend_8in_2out` / `spend_1in_16out` / `bond_post` (each within
  0.11 %); `connect` 24,326,535 / 43,587,835 / 34,489,119 / 30,249,301
  and `pop` 28,491,573 / 76,344,773 / 35,702,337 / 31,776,977 (each
  within 0.9 %); the block read 146,461 (−0.73 %). The two range reads
  run over the re-mined history and move past the ±5 % warning, inside
  the fail band: the header run 478,081 → 450,907 (−5.68 %) and the
  leaf run 21,399 → 20,312 (−5.08 %). The capture compares the switch's
  code on the new history with `dev`'s on the old, so it does not say
  which of the two moved the reads. One-time, absorbed by the rolling
  baseline on the next `dev` rotation.
- 2026-11-13: the design-load fixture is mined again onto corpus format 4.
  D2 wrote `block_path_spend_2in_2out_design.corpus` as format 3, which
  the switch's reader refuses. The listing is still the 28 2-in/2-out
  spends one block admits. §17's template count stays the format-3
  capture; the row's next capture counts this corpus.
- 2026-11-27: §15 gains the emission claim's block
  (`benches/emission_claim_iai.rs`), connected on Chain L's
  first-settled-epoch snapshot (`CHAIN_FORGE.md` `CF-4b`), in the
  nightly capture; §14's "Shapes not here" points to it.
- 2026-12-19: the two bond-post fixtures (`block_path_bond_post_unit.corpus`
  and `block_path_bond_post_full.corpus`) are mined again. A complete-tree
  bond is the fixed 100 SKL (ABS-D1), so the posts in the old ones are
  refused by CEN-J14. The shape, the sizes and the history rule are
  unchanged, and the other fixtures replay as they are. §14's and §15's
  recorded counts stay the 2026-11-12 capture's; the `bond_post` rows'
  next capture counts the new blocks.
- 2026-12-28: the two bond-post fixtures are mined again. A persona's id
  is now framed under the network's name (`archival-p-id-v2`), so the
  joins in the old ones are refused by CEN-J11. The shape, the sizes and
  the history rule are unchanged, and the other fixtures replay as they
  are. The `bond_post` rows' next capture counts the new blocks.
- 2026-12-29: the nine block-path fixtures are mined again. The harness
  miner is now the regtest account of the public harness seed
  (`MinerWallet::harness`, `CHAIN_FORGE.md` `CF-R15`; Rick, 2026-12-29),
  so every coinbase pays, and every spend is made from, another wallet.
  The old fixtures still replay: the payee is not a consensus fact. The
  shapes, the sizes and the history rule are unchanged. Each spend
  transaction is 33 bytes longer than in the 2026-11-13 fixtures (13,233
  weight units for a 1-in/2-out spend); a fixture mined on `dev` before
  this change is the same length, so the growth is the format changes
  since then, not the miner. On the pull request's capture every
  `block_path_iai` row and the design listing's `block_template_iai`
  row read within 0.5 % of the baseline, in instructions: `form`
  1,643,501,945 / 4,500,188,436 / 2,003,589,653 / 1,664,507,358 for
  `spend_1in_2out` / `spend_8in_2out` / `spend_1in_16out` / `bond_post`;
  `connect` 22,981,198 / 42,435,627 / 33,219,789 / 28,930,268; `pop`
  26,549,676 / 71,192,073 / 33,628,037 / 29,860,470; the ingest route
  9,391,162; the block read 143,284; the leaf run 17,326; the header run
  351,389; and the block template 52,507,790. The full-block rows' next
  nightly capture counts the new full fixtures.
- 2026-12-29: the two bond-post fixtures are mined again, after the
  nine above, by the same harness miner. A JoinMarket now carries the
  32-byte hash of its release's outputs (`REGISTERED_EXIT_OUTPUTS.md`
  REO-D1), so the joins in the old ones no longer decode. The shape, the
  sizes and the history rule are unchanged, and the other fixtures
  replay as they are. The `bond_post` rows' next capture counts the new
  blocks.
