# Benchmark alignment — inventory, gaps, proposed tracked set, rulings needed

**Status: OPEN — round 0, assessment (2026-10-05).** Ruled so far: BA-Q1,
BA-Q3, BA-Q8, BA-Q21 and BA-Q23, and BA-Q9's hop half; BA-Q2 is done (§6). Everything else is unruled: every other
disposition in §2 and row of §5 is a *proposal*. No workflow, baseline or
threshold changes with this document. One tracked benchmark has been built
since: BA-T3, the serve-path gate (§5, 2026-10-06). BA-T33's T1 arm, added
with its row on 2026-10-09, is built; its floor arm is owed. BA-T1, the
admission gate over the door's whole sequence, is built (§5, 2026-11-09). BA-T2,
BA-T41 and BA-T42, the block path's first gated rows (form, the store's
connect, pop and reads, one header's proof-of-work), are built (§5,
2026-11-12). BA-T43 to BA-T47 and BA-T24's per-PR arm, the network and
sync path (an ingest step, a peer's block request, a body response's decode, a block
template, a wallet's block read, the transport's handshake and records),
are built (§5, 2026-11-12).

**Pins.** `shekyl-core`: verified at `dev` `63e456fb95`. `shekyl-gui-wallet`:
branch `dev` at `447908f` (the working branch; `main` is `319517a`,
2026-09-11). Every `path:line` below is at those pins. GUI paths are written
`gui:<path>:<line>` and are not links. A row written after the pin
cites names, not lines.

**Identifier families** (registered in
[`IMPLEMENTATION_INDEX.md`](IMPLEMENTATION_INDEX.md) §2): `BA-I` inventory
rows, `BA-D` defects (the design or a document says A, the code does B),
`BA-G` gaps, `BA-T` proposed tracked benchmarks, `BA-Q` rulings needed.

## 0. What this document answers

Which measurements does a decision rest on, which of them are tracked, and
which tracked measurements does no decision rest on. A benchmark earns a row
in §5 only if a ruled constant, a capacity figure, a floor-device budget or a
user-facing latency rests on its number.

The floor device is the Raspberry Pi 4 Model B
([`176-device-provisioning-floor`](../../.cursor/rules/176-device-provisioning-floor.mdc)).
Devices are named by role throughout: **floor** (Pi 4, USB3 SSD), **x86 dev**
(a developer laptop or workstation), **CI runner** (GitHub-hosted
`ubuntu-latest`).

### 0.1 Dispositions

Each inventory row carries exactly one proposed disposition.

| Disposition | Meaning |
| --- | --- |
| **Keep, gated** | Instruction-count or deterministic metric that fails a PR on regression |
| **Keep, tracked** | Wall-clock or device metric recorded on a schedule or per release, compared but not gating |
| **Rewrite** | Measures something that matters, but the wrong path, fixture or device |
| **Retire** | No consumer, dead path, Monero-lineage code, or superseded; deletion with its reason ([`15-deletion-and-debt`](../../.cursor/rules/15-deletion-and-debt.mdc)) |
| **Add** | A gap from §3 |

### 0.2 Tiers

| Tier | What | Where | Verdict |
| --- | --- | --- | --- |
| **T1** | Instruction counts (gungraun) | CI runner, per PR | Gates |
| **T2** | Criterion wall-clock | CI runner, per PR or per merge | Trended, never gates |
| **T3** | Floor-device run with a recorded protocol: alternating arms, cache state stated, `n` stated | floor, per release and on any PR touching the path | Compared against the ruled constant's stated margin; a breach reopens the constant |

Two wall-clock checks gate in CI today and fit none of these tiers: the
shard-render smoke (BA-I32) and the RandomX Rust-to-C ratio bounds (BA-I33).
BA-Q22 asks whether they stay gated as named exceptions.

## 1. The CI gate at the pin

One workflow gates performance: `ci/benchmarks`
(`.github/workflows/benchmarks.yml`). Its input is the `BENCHES` array at
`scripts/bench/capture_rust_baseline.sh:87`, ten rows over six crates. On a
pull request it captures the PR head and compares gungraun `instructions`
against `baseline.json` on the `bench-baseline` branch; on a push to `dev` it
refreshes that file. The baseline's tip was captured from `cd51261ab2` on
2026-10-05, on a CI runner.

| Fact | Value at the pin | Source |
| --- | --- | --- |
| Gated rows | 10 (`BENCHES`), 6 crates: engine-state, engine-file, scanner, tx-builder, engine-core, ffi | `scripts/bench/capture_rust_baseline.sh:87` |
| Gated entries | 20 gungraun entries; 21 criterion entries ride along ungated | `bench-baseline:baseline.json` at `e688a5984d` |
| Thresholds | `crypto_bench_*` ±5 % warn, ±15 % fail; `hot_path_bench_*` +5 % / +15 %; `engine_trait_bench_*` ±10 % / ±25 % | `scripts/bench/compare.py:124`, `scripts/bench/compare.py:129` |
| A gated entry absent from the PR | fails the job | `scripts/bench/compare.py:245`, `scripts/bench/compare.py:348` |
| Merge-block | live: the warning-window sentinel `docs/benchmarks/MID_REWIRE_WARNING_WINDOW.active` does not exist | `.github/workflows/benchmarks.yml:318` |
| Trigger | PR or push to `dev` touching one of seven crate directories, the Cargo manifests, `scripts/bench/**` or the workflow | `.github/workflows/benchmarks.yml:61` |
| Device | CI runner only. Nothing in the gate runs on the floor | `.github/workflows/benchmarks.yml:121` |

**What the capture costs (2026-11-13 and 2026-11-14, after this section's
pin).** The capture job's own time on the CI runner, queue excluded. Every
row, as of the block-path rows (BA-T2, BA-T41, BA-T42): 62 min 48 s on a
pull request (run 43360223481) and 62 min on the push to `dev` (run
43357162994). Every row, with the network and sync rows (BA-T43 to BA-T47,
BA-T24's arm): 73 min 0 s and 75 min 28 s (runs 43368858900, 43530910488).
A capture scoped to four engine-core rows: 9 min 51 s (run 43361888340).
No pull request has yet been scoped to the block-path rows alone. Both
capture jobs' timeouts are 150 minutes, about twice the every-row figure.

What the gate covers by subject: wallet ledger postcard round-trip (6
entries), wallet balance compute (3), wallet file open at a KAT KDF (1),
scanner bookkeeping after scan (3), Bulletproofs+ 2-output prove and hybrid
sign for one input (2), four wallet engine-trait read paths (4), and pool
admission verify at the modal 1-in/2-out shape (1). Nineteen of the twenty
entries are wallet-side. Nothing in the gate measures archival serving or
fetch, block connect, the chain store, P2P transport, PoW, or anything on the
floor device.

### 1.1 Defects — the design or a document says A, the code does B

These are reported as defects. None is fixed here; §6 holds the ruling
that fixes or retires each.

| Id | A (stated) | B (at the pin) |
| --- | --- | --- |
| **BA-D1** | `relay_admission_verify_iai` is the drift gate for pool-admission cost: "a change to FCMP++ verification moves this count" (`scripts/bench/capture_rust_baseline.sh:106`) | The workflow's path filter (`.github/workflows/benchmarks.yml:61`) lists `shekyl-oxide` and `shekyl-crypto-pq` but not `rust/shekyl-ffi/**`, `rust/shekyl-fcmp/**` or `rust/shekyl-fcmp-proofs/**`, which the bench calls directly (`rust/shekyl-ffi/benches/relay_admission_fixture.rs`). A PR touching only those crates runs neither the comparison nor the baseline refresh. The next PR that does trigger the gate is then compared against a baseline that predates the change, and carries its delta |
| **BA-D2** | `docs/benchmarks/README.md:66` and `:70`: the capture runs "the five criterion harnesses" and "the five iai-callgrind sibling harnesses" | `BENCHES` holds ten rows; one (`shekyl-ffi::relay_admission_verify_iai`) has no criterion arm (`scripts/bench/capture_rust_baseline.sh:108`) |
| **BA-D3** | Seven gungraun targets are registered for `shekyl-engine-core` (`rust/shekyl-engine-core/Cargo.toml:420`, `:434`, `:454`, `:471`, `:481`, `:501`, `:516`) and two for `shekyl-scanner` (`rust/shekyl-scanner/Cargo.toml:85`, `:102`); `docs/PERFORMANCE_BASELINE.md` frames each `engine_trait_bench_*` as a measurement gate | Four are not in `BENCHES` and so are never captured or compared: `engine_trait_bench_key_account_public_address_iai`, `engine_trait_bench_economics_base_emission_at_iai`, `engine_trait_bench_economics_parameters_snapshot_iai`, `scan_transaction_iai`. They compile; nothing runs them |
| **BA-D4** | `docs/benchmarks/README.md:277` cross-references `tests/wallet_bench/README.md` | That directory was deleted with `wallet2`; the same README says so at `:38` |
| **BA-D5** | `docs/benchmarks/shekyl_rust_v0.json` is described as "frozen numbers" for the Rust baseline (`docs/benchmarks/README.md:13`) | Captured at `a2bf417e4b` on an x86 dev laptop with `iai_callgrind_runner` v0.16.1; six entries name the crate `shekyl-wallet-state`, which no longer exists under `rust/` (`docs/benchmarks/shekyl_rust_v0.json:206`). It holds 15 gungraun entries against the gate's 20. The gate does not read it (`docs/benchmarks/README.md:180`) |
| **BA-D6** | `docs/benchmarks/README.md:84`: the committed baseline is provisional "until a reference machine is provisioned", after which a re-capture replaces it | No document names the reference machine that sentence waits for, and the rolling baseline is captured on whichever CI runner the job lands on |
| **BA-D7** | [`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §72.2: on pool admission "No ML-DSA verification occurs"; the relay bench header repeats it (`rust/shekyl-ffi/benches/relay_admission_verify.rs` at `ac3836de90` (line 26)) | Pool admission calls `check_tx_inputs` (`src/cryptonote_core/tx_pool.cpp`), which verifies one hybrid Ed25519 + ML-DSA-65 signature per single-signer input, M per M-of-N multisig input (`src/cryptonote_core/blockchain.cpp`, `tx_pqc_verify.cpp:148` at its era — both deleted with the C++ chain in DRS-X; the Rust verifier is `verify_pqc_auth_slot` in `rust/shekyl-daemon-rpc/src/submit/verifier.rs`), after a Bulletproofs+ verify (`src/cryptonote_core/tx_pool.cpp`). Both relay benches and the gated count time commitment masks and FCMP++ verify only. Size, from the floor capture `gap7_block_verify_pi4_rust_20260905T181144Z.txt`: 0.97 ms per signature against 126 ms for the admission pair at 1-in/2-out |
| **BA-D8** | The merge path says claims are re-routed through `KeyEngine::try_claim_output` at M3c+ (`rust/shekyl-engine-core/src/engine/merge.rs:252`, `:1090`), and the send and subaddress designs build on that claim path (`docs/design/PHASE_2A_SEND_PATH.md:759`, `docs/design/SUBADDRESS_UNDER_PQC.md:149`) | The re-route has no carrier. `try_claim_output` has no production caller at the pin (every call site outside its definitions, `rust/shekyl-engine-core/src/engine/local_keys.rs` and `rust/shekyl-engine-core/src/engine/key_actor.rs` at `63e456fb95` (lines 365 and 542), is a test or the bench harness), and no `docs/FOLLOWUPS.md` row names M3c+ (`grep -n M3c docs/FOLLOWUPS.md` returns nothing). The gated bench (BA-I8) is not the defect: it holds the cost of the designed path until the caller lands. The defect is a staged step with nothing that says when it lands ([`22-no-lazy-deferral`](../../.cursor/rules/22-no-lazy-deferral.mdc)). **Closed 2026-12-24:** the re-route is ruled out of the design (BA-Q6); `try_claim_output` and its bench are deleted, and the merge's handles come from one key-owner message for a scan batch (`OWNERSHIP_ROUND.md` `OW-F6`) |
| **BA-D9** | The three ungated `engine_trait_bench_*_iai` files each say "This is the bench whose `instructions` value the CI gate … uses" (`rust/shekyl-engine-core/benches/engine_trait_bench_economics_base_emission_at_iai.rs:17`); `docs/PERFORMANCE_BASELINE.md:97` says their numbers arrive "via CI" | No `BENCHES` row exists for them (BA-D3), so CI has never produced a number |
| **BA-D10** | `scripts/bench/capture_rust_baseline.sh:14`: "This script is run by humans, not CI" | It is the capture step of both CI jobs (`.github/workflows/benchmarks.yml:168`, `:452`) |
| **BA-D11** | `rust/shekyl-engine-file/benches/open.rs:22`: the bidirectional threshold catches a "silent `m_log2` demotion" of the Argon2id default | The gated sibling pins the KAT profile `m_log2 = 0x08` itself (`rust/shekyl-engine-file/benches/open_iai.rs:9`) and never runs `KdfParams::default()`. A change to the default cost moves no gated count |
| **BA-D12** | `scripts/bench/gap7_pi4_gate.sh` and `scripts/bench/fa6_pi4_gate.sh` are named gates | Neither enforces a performance threshold. The GAP-7 script checks build provenance and that the measurement ran (`scripts/bench/gap7_pi4_gate.sh` at `63e456fb95` (lines 123 and 135)). The FA-6 script runs a binary that prints a classification; its recorded outcome is `fail` and FA-6 shipped (`docs/PERFORMANCE_BASELINE.md:808`). The FA-6 script recommends `-C target-cpu=cortex-a72` (`scripts/bench/fa6_pi4_gate.sh:20`), which the GAP-7 script forbids because it crashes RandomX on the floor board (`scripts/bench/gap7_pi4_gate.sh:34`). The GAP-7 script cites "PERFORMANCE_BASELINE.md §8.2" (`scripts/bench/gap7_pi4_gate.sh:9`); that file has no §8.2 |
| **BA-D13** | [`MID_REWIRE_HARDENING.md`](../MID_REWIRE_HARDENING.md) §3.3 defers the Tier-2 criterion gate to §6 "and its deadline" (`docs/MID_REWIRE_HARDENING.md:382`) | §6.1 (`docs/MID_REWIRE_HARDENING.md:1220`) states triggers and no deadline, and no `docs/FOLLOWUPS.md` row carries the deferral (`grep -n -e 'Tier-2' -e 'Tier 2' docs/FOLLOWUPS.md` returns only an unrelated row). Under [`22-no-lazy-deferral`](../../.cursor/rules/22-no-lazy-deferral.mdc) it has no carrier |
| **BA-D14** | [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) "Verification Time": FCMP++ proof ~35 ms per input, PQC auth ~18 ms per input (`docs/FCMP_PLUS_PLUS.md:952`, `:954`); no source or device given | Measured on the floor ([`CHAIN_RULES_SLICE_6.md`](../completed/CHAIN_RULES_SLICE_6.md) §5.4, 2026-09-24, depth 3): the proof verifies in 130.6 ms at one input and 191.9 ms at two, a marginal 63.9 ms per added input; the hybrid signature is about 1.0 ms per input (0.97 ms in GAP-7, 2026-09-05); Bulletproofs+ is a fixed 34.9 ms; a one-input transaction verifies in 166.7 ms and a two-input one in 229.1 ms |
| **BA-D15** | `rust/shekyl-p-serve/src/serve.rs:119`: "The W₂ rig derives the real value" of `MAX_INFLIGHT` on floor hardware | The W₂ runs are finished and read ([`ARCHIVAL_SHARD_T_DERIVATION.md`](../completed/ARCHIVAL_SHARD_T_DERIVATION.md) §10); none varied or derived the serve-side cap. `MAX_INFLIGHT = 64` is still the placeholder the same comment declares it to be (`rust/shekyl-p-serve/src/serve.rs:112`, `:122`) |
| **BA-D16** | `scripts/bench/test_compare.py` is the regression suite for the comparator that decides the gate | No workflow runs it (`grep -rn test_compare .github/workflows` returns nothing). `scripts/bench/test_drs_bench.py`, its sibling, is run (`.github/workflows/docs-gates.yml:313`) |

## 2. Inventory

One row per benchmark, gate script, CI job, baseline file and dated capture.
"Last run" is the most recent run with evidence in the tree or on the
`bench-baseline` branch; "none recorded" means no number from the target
exists in either. "Consumer" is what cites the number: a ruled constant, a
threshold, a design decision. Where none was found the row says how that was
checked. Rows that are not measurements (an index, a functional run record)
are listed so the directory is covered, and carry `n/a`.

Every gated row's last run is the baseline refresh of 2026-10-05 from
`cd51261ab2`, on a CI runner.

### 2.1 Gated rows (`BENCHES`, T1 today)

| Id | Target and path | Measures | Production path? | Consumer | Proposed |
| --- | --- | --- | --- | --- | --- |
| **BA-I1** | `shekyl-engine-state::ledger` / `ledger_iai` — `rust/shekyl-engine-state/benches/ledger_iai.rs` | `WalletLedger` postcard serialize and deserialize at 100 / 1 000 / 10 000 transfers | Yes: `rust/shekyl-engine-file/src/handle.rs:637`, `:537` | Wallet save and open. No stated latency found (searched `docs/` for the bench ids and `postcard`) | **Rewrite** — the fixture leaves each transfer's ciphertext and handle empty (`rust/shekyl-engine-state/benches/ledger.rs:38`); a real transfer carries about 1.1 KiB of them (`rust/shekyl-engine-core/benches/refresh_snapshot.rs:60`) |
| **BA-I2** | `shekyl-engine-state::balance` / `balance_iai` | `BalanceSummary::compute` at 100 / 1 000 / 10 000 transfers | Yes: `rust/shekyl-scanner/src/ledger_ext.rs:208` | The body `LedgerEngine::balance` runs, which the trait spec names as a hot path under measurement (BA-I7). 23 µs at 10 000 transfers on the CI runner | **Keep, gated** |
| **BA-I3** | `shekyl-engine-file::open` / `open_iai` | Cold `WalletFile::open` of an empty ledger; the gated arm at the KAT KDF profile, the criterion arm at the default | Yes: `rust/shekyl-engine-core/src/engine/lifecycle/open.rs:137` | The Argon2id default's target, "under ~500 ms on a commodity desktop" (`rust/shekyl-crypto-pq/src/wallet_envelope.rs:132`). Never measured on the floor | **Rewrite** — BA-D11; the gated arm cannot see the default cost, and the wall-clock arm has no floor run |
| **BA-I4** | `shekyl-scanner::scan_block` / `scan_block_iai` | `process_scanned_outputs` bookkeeping for 0 / 5 / 50 owned outputs; no cryptography | Yes: `rust/shekyl-engine-core/src/engine/merge.rs:674` | Sync rate, indirectly. No stated budget | **Rewrite** — the unit a user waits on is a scanned block: scan plus merge. This times the bookkeeping part alone while the cryptographic part (BA-I15) is ungated |
| **BA-I5** | `shekyl-tx-builder::transfer_e2e` / `transfer_e2e_iai` | Bulletproofs+ prove for 2 outputs and one hybrid signature. Not `sign_transaction`; the gated arm signs through a bench-only entry (`rust/shekyl-crypto-pq/src/signature.rs:479`) | Components only | Send latency. No stated budget | **Rewrite** — named end-to-end, measures two components. FCMP++ proving, 6.05 s on the floor for a 2-input spend (`docs/benchmarks/wss-q1b/spend_edge_20260927T195848Z.txt`), is absent |
| **BA-I6** | `shekyl-engine-core::engine_trait_bench_ledger_synced_height` (criterion; its `_iai` sibling is deleted) | `Engine::synced_height`, a round trip to the ledger owner | Yes: the round trip is the production read | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md) §3.3.1 names `LedgerEngine::synced_height` among the hot paths under measurement (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:3086`) | **Keep the criterion bench, by hand; the gated row is retired** (Rick, 2026-12-23, with `OW-R5` package 1): the row counted the owner's step alone, a field read that gates nothing, and a message across threads has no deterministic count. The seal's encode is gated by BA-I1's `hot_path_bench_ledger_postcard_serialize` |
| **BA-I7** | `shekyl-engine-core::engine_trait_bench_ledger_balance` (+ `_iai`) | The ledger owner's balance step, `BalanceSummary::compute` over 1 024 transfers, through a bench-only shim (`ledger_balance_for_bench`, `rust/shekyl-engine-core/src/engine/bench_support.rs`), without the round trip | Body yes (BA-I2); the entry is a bench-only shim | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md) §3.3.1 names `LedgerEngine::balance` (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:3129`) | **Keep, gated** |
| **BA-I8** | `shekyl-engine-core::engine_trait_bench_key_dispatch` / `_baseline_iai` (both deleted) | `try_claim_output` on `LocalKeys` and through the key actor, one synthetic output | No: the method never had a production caller, and is deleted (BA-D8) | None: the B9 dispatch ratio ≤ 1.05 went with the method. Its captured figures are the record in [`PERFORMANCE_BASELINE.md`](../PERFORMANCE_BASELINE.md), key-dispatch sections | **Retire** (Rick, 2026-12-23; built 2026-12-24, BA-Q6): the re-route through `try_claim_output` is ruled out. The scanner claims outputs, and the merge's handles come from one key-owner message for a scan batch, whose per-output cost BA-I9 gates and whose size is bounded (`rust/shekyl-engine-core/src/engine/traits/key.rs`, `MAX_OUTPUT_POSITIONS`) |
| **BA-I9** | `shekyl-engine-core::engine_trait_bench_key_merge_projection` (+ `_iai`) | A scan batch's handles over 256 outputs: the key owner's derivation loop (`output_handles_under`), then `populate_engine_handle_fields` | Yes: `Engine::apply_scan_result` (`rust/shekyl-engine-core/src/engine/merge.rs`) asks the key owner, and the ledger owner's merge runs the post-pass | Evidence for keeping eager projection at merge (`docs/PERFORMANCE_BASELINE.md:577`) | **Keep, gated** |
| **BA-I10** | `shekyl-ffi::relay_admission_verify_iai` — `rust/shekyl-ffi/benches/relay_admission_verify_iai.rs` | `shekyl_check_commitment_masks` + `shekyl_fcmp_verify` at 1-in/2-out, depth 2 | Yes: `src/cryptonote_core/blockchain.cpp`, `:4224` | The hop term and the embargo derived from it (`rust/shekyl-relay-privacy/src/verify_cost.rs:349`) | **Keep, gated** — after BA-D1 (trigger) and BA-D7 (omitted terms) are ruled |
| **BA-I105** | `shekyl-crypto-pq::fn_dsa_hybrid` / `fn_dsa_hybrid_iai` — `rust/shekyl-crypto-pq/benches/fn_dsa_hybrid_iai.rs`. Added 2026-10-09, after the baseline refresh this section is dated at | One nested sign and one nested verify under hybrid scheme 3 (Ed25519 + FN-DSA-1024); the gated sign arm pins the signer's draw, the criterion arm does not | Not yet: the scheme has no caller until the receipt moves onto it ([`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) §6) | None yet. The receipt's per-response signing cost on the serve path, and the witness's verification of it, once those are built | **Keep, gated** as a drift signal for the x86 path only; the figure a budget would rest on is BA-T33's floor arm |
| **BA-I114** | `shekyl-chain-ingest::block_path_iai` — `rust/shekyl-chain-ingest/benches/block_path_iai.rs`. Added 2026-11-12 | `form`, `validate` with `connect` and the commit, and one pop, each on a committed block of four real spends at three shapes; three store reads | Yes: the three calls the connector's `Apply` and rewind make (`rust/shekyl-chain-ingest/src/connector.rs`), driven on one thread by `bench_support.rs` behind `bench-internals` | `PB-D1` and `PB-D1s` ([`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §1.3a) | **Keep, gated** — BA-T2, BA-T41 |
| **BA-I115** | `shekyl-pow-randomx::verify_header_iai` — `rust/shekyl-pow-randomx/benches/verify_header_iai.rs`. Added 2026-11-12 | `compute_hash` over a prepared cache on a 136-byte blob | Yes: `ProductionSubstrate::longhash` (`rust/shekyl-chain-ingest/src/substrate.rs`) | The proof-of-work term of `PB-D1` and `PB-D2` | **Keep, gated** — BA-T42 |
| **BA-I116** | `shekyl-chain-ingest::serve_bodies_iai` — `rust/shekyl-chain-ingest/benches/serve_bodies_iai.rs`. Added 2026-11-12 | `serve_bodies` for a request of eight blocks, from the block-path driver's store | Yes: the sync owner's answer to command 2013 (`rust/shekyl-chain-sync-runtime/src/owner.rs`) | What a peer's body request costs the node it asks | **Keep, gated** — BA-T44 |
| **BA-I117** | `shekyl-chain-ingest::bodies_decode_iai` — `rust/shekyl-chain-ingest/benches/bodies_decode_iai.rs`. Added 2026-11-12 as the row `levin_bodies_iai`, which is retired from the set (2026-12-25) with its frame-read function | One body response's payload decoded and checked against the request (`crypto_bench_levin_bodies_decode`). `crypto_bench_levin_frame_read` is retired (2026-12-25) with the bucket reader it timed; `replaced_by`: `BA-T59`, the CPU test of many small cells that `WSZ-1` owes (run at `WSZ-8` step 5), since no session reads a frame | Yes, `rust/shekyl-chain-sync/src/runs/bodies.rs` | The decode share of a sync step | **Keep, gated** — BA-T45 |
| **BA-I118** | `shekyl-chain-ingest::block_template_iai` — `rust/shekyl-chain-ingest/benches/block_template_iai.rs`. Added 2026-11-12 | `shekyl_block_template::build` over 28 2-in/2-out spends | Yes: the tip follower's template (`rust/shekyl-chain-ingest/src/template.rs`) | A miner's template at the design load's transaction | **Keep, gated** — BA-T46 |
| **BA-I119** | `shekyl-chain-ingest::wallet_block_read_iai` — `rust/shekyl-chain-ingest/benches/wallet_block_read_iai.rs`. Added 2026-11-12 | `block_list` over the store facts for eight heights, and the reply serialized | Yes: the RPC's `block_list` handler (`rust/shekyl-daemon-rpc/src/handlers/rpc.rs`) | A wallet's sync read | **Keep, gated** — BA-T47 |
| **BA-I120** | `shekyl-p2p-transport::c5_iai` — `rust/shekyl-p2p-transport/benches/c5_iai.rs`. Added 2026-11-12 | BA-I22's cells as instruction counts: the handshake's three steps, one record and one window sealed and opened, one rekey | Yes, as BA-I22 | The per-PR arm BA-T24 named and did not have | **Keep, gated** — BA-T24 |

### 2.2 Registered Rust bench targets outside the gate

None of these is run by any workflow. The comparator routes gungraun
function names by prefix (`scripts/bench/compare.py:149`); criterion
results are informational. Of the targets below with a gungraun arm,
BA-I11 to BA-I13 already carry a routed prefix, and BA-I15's two functions
carry none, so `scripts/bench/compare.py:155` would class them `unrouted`
if a `BENCHES` row were added without a rename. The rest are
criterion-only and have no instruction count to gate.

| Id | Target and path | Measures | Production path? | Last run | Consumer | Proposed |
| --- | --- | --- | --- | --- | --- | --- |
| **BA-I11** | `engine_trait_bench_key_account_public_address` (+ `_iai`), `shekyl-engine-core` | `LocalKeys::account_public_address` | No: production reads the address through the actor handle (`rust/shekyl-engine-core/src/engine/mod.rs:1018`) | none recorded (`docs/PERFORMANCE_BASELINE.md:451`) | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md) §3.3.1 names `KeyEngine::account_public_address` (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:3128`) | **Rewrite** — time the actor handle, which is the path production reads, and add the `BENCHES` row (BA-D3, BA-D9) |
| **BA-I12** | `engine_trait_bench_economics_base_emission_at` (+ `_iai`) | `base_emission_at` at height 262 800 through a bench shim | Not yet in the wallet: only a `cfg(test)` differential and the shim call it (`rust/shekyl-engine-core/src/engine/bench_support.rs:128`) | none recorded | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md) §3.3.1 names `EconomicsEngine::base_emission_at` (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:3130`) | **Keep, gated** — add the `BENCHES` row it has never had (BA-D3, BA-D9) |
| **BA-I13** | `engine_trait_bench_economics_parameters_snapshot` (+ `_iai`) | `parameters_snapshot` through a bench shim | As BA-I12 (`rust/shekyl-engine-core/src/engine/bench_support.rs:160`) | none recorded | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md) §3.3.1 names `EconomicsEngine::parameters_snapshot` (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:3131`); the stake and archival engines are designed to read it (`docs/V3_ENGINE_TRAIT_BOUNDARIES.md:2316`) | **Keep, gated** — add the `BENCHES` row it has never had (BA-D3, BA-D9) |
| **BA-I14** | `shekyl-engine-core::refresh_snapshot` | `LedgerSnapshot::from_ledger` and clone at 1 000 / 10 000 / 50 000 production-shaped transfers | Yes, through a shim: `rust/shekyl-engine-core/src/engine/refresh/types.rs:90` | none recorded | The per-scan cost that [`PERF_MERGE_INSERTION_INDICES_PREFLIGHT.md`](PERF_MERGE_INSERTION_INDICES_PREFLIGHT.md) investigates | **Keep, tracked** (T2) |
| **BA-I15** | `shekyl-scanner::scan_transaction` (+ `_iai`) | `Scanner::scan` over 1 / 4 / 8 / 16 outputs, worst case and view-tag-filtered, warm and cold | Yes: `rust/shekyl-engine-core/src/engine/local_refresh.rs:907` | 2026-05-20, x86 dev: 12.95 ms cold p99 (`docs/completed/STAGE_1_PR_4_REFRESH_ENGINE.md:4773`) | The per-output safe-point decision in that plan; sync rate | **Keep, gated** — needs a routing prefix and a `BENCHES` row (BA-D3) |
| **BA-I16** | `shekyl-multisig::multisig_v31` | Intent hash, envelope encode and decode, 1 KiB payload encrypt and decrypt, a 16-input fingerprint | Not yet: no caller outside the crate's own tests | none recorded | The multisig engine design ([`V3_1_MULTISIG_RUST_ENGINE.md`](V3_1_MULTISIG_RUST_ENGINE.md)); no latency budget is stated | **Keep, tracked** (T2) — a designed path not yet wired |
| **BA-I17** | `shekyl-crypto-pq::fa6_decap_prefilter`, with the classifier `rust/shekyl-crypto-pq/examples/fa6_decap_prefilter_gate.rs` | `ml_kem_decap_prefilter_with_parsed_dk`, reject path, per output | Yes: `rust/shekyl-scanner/src/scan.rs:670` | 2026-06-08, floor: 266 684 ns per output, outcome `fail` (BA-I72) | The FA-6 budgets, 45 s per app open and 20 min for a restore (`rust/shekyl-crypto-pq/examples/fa6_decap_prefilter_gate.rs:42`) | **Keep, tracked** (T3) |
| **BA-I18** | `shekyl-crypto-pq::pqc_rederivation` | Hybrid decapsulation (id says `ml_kem_768_decapsulate`), leaf derivation, key scalar, and their sum | Mixed: the decapsulate entry is not on the wallet scan path | none recorded | The "PQC Rederivation Benchmark" section of [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md), which quotes no number | **Rewrite** — mislabelled id, and the composition is not the one scan runs |
| **BA-I19** | `shekyl-timing-engine::wake_hints` | `Engine::arm` / `clear` / `poll` at 1 to 262 144 armed deadlines | Yes: `rust/shekyl-timing-engine/src/service/mod.rs:652` | 2026-09-26, floor (BA-I90) | The engine-thread budget, which is not yet written (`docs/design/P2P_TIMING_ENGINE.md:204`) | **Keep, tracked** (T3) |
| **BA-I20** | `shekyl-ffi::block_connect_verify`, with `block_connect_fixture.rs` and the fixture pins `rust/shekyl-ffi/tests/block_connect_pins.rs` | Per-transaction verify terms through the FFI exports (admission pair, hybrid signature, a Rust Bulletproofs+ stand-in, parse), a block-budget fill, and one RandomX hash | The exports are what C++ block connect calls today (`src/cryptonote_core/blockchain.cpp`, `:4283`). The Bulletproofs+ term is a Rust proxy for the shipped C++ verifier | 2026-09-05, floor (BA-I77) | The surge factor `S = 4` and the 300 000-byte zone (`config/consensus_constants.json:16`, `:17`) | **Rewrite** — it composes pre-cutover FFI terms; the Rust validator the cutover makes consensus verifies no proof yet (`rust/shekyl-chain-rules/src/rules/tx_against.rs:325`), and the capture predates `PL-D3` (BA-G4) |
| **BA-I21** | `shekyl-ffi::relay_admission_verify` | The BA-I10 pair over 64 cells: depth and layout by 1 to 8 inputs | Yes, as BA-I10 | 2026-08-05, floor; the result grids are not in the tree (`rust/shekyl-relay-privacy/src/verify_cost.rs:46`) | `SPEC_VERIFY_COST`, whose own comment says the floor re-measurement is owed (`rust/shekyl-relay-privacy/src/verify_cost.rs:347`) | **Keep, tracked** (T3) |
| **BA-I22** | `shekyl-p2p-transport::c5` | Noise handshake initiator and responder, seal/open at four sizes, rekey | Yes: `rust/shekyl-clearnet/src/handshake.rs:321`, `:368`. Never compiled in CI: its `c5-bench` feature is enabled nowhere | 2026-09-26, floor (BA-I79) | The clearnet accept-rate bound, which is not yet written (`docs/design/P2P_TRANSPORT_LAYER.md:1522`) | **Keep, tracked** (T3) |
| **BA-I23** | `shekyl-pow-randomx::cache_derive` | `PreparedCache::derive` for one seed | Yes: `PreparedCache::derive` in `rust/shekyl-pow-randomx/src/prepared_cache.rs`, called by the hasher's `build_loop` (`rust/shekyl-hasher/src/lib.rs`) | 2026-05-22, x86 dev: 341 ms (`rust/shekyl-pow-randomx/BENCH_RESULTS.md:32`) | The 150–200 ms cache-miss budget (`docs/design/RANDOMX_V2_RUST.md:398`) | **Keep, tracked** — and a floor run is a gap (BA-G9) |
| **BA-I24** | `shekyl-pow-randomx::compute_hash_alloc` | `compute_hash` under two names, and a pooled variant that never ships | `compute_hash` yes: `rust/shekyl-ffi/src/pow_randomx_ffi.rs` at `63e456fb95` (line 228) | 2026-05-22, x86 dev: 296 ms per hash. Its record sets that against the ≤ 100 µs target, which bounds VM allocation and not a hash (`rust/shekyl-pow-randomx/BENCH_RESULTS.md:262`) | Per-block PoW verify cost; no per-hash budget is stated | **Rewrite** — two arms time one function, and there is no per-hash budget for it to report against |
| **BA-I25** | `shekyl-pow-randomx::per_call_alloc` | Mirrors of the VM's two allocations, through `std` directly | No: it does not call the crate's functions | 2026-05-24, x86 dev: 47.75 µs. Never on the floor | The per-call allocation target of ≤ 100 µs, which decides whether a VM pool is added (`docs/design/RANDOMX_V2_RUST.md:500`) | **Retire** — the target is met and the pooling decision is made |
| **BA-I26** | `shekyl-helioselene` — `rust/shekyl-helioselene/benches/helioselene.rs` | Selene point add and field operations, printed from a hand-rolled timer | Indirect, through FCMP++ | none recorded | None found (`grep -rn benches/helioselene docs` finds one audit-trail note) | `n/a` — the bench moved with the crate when it became first-party (2026-11-29). It is still the inherited hand-rolled timer. Whether it becomes a tracked row belongs to the benchmark round; this move does not propose one |

### 2.3 Bench-like code outside `benches/`

| Id | Path | Measures | Device, last run | Consumer | Proposed |
| --- | --- | --- | --- | --- | --- |
| **BA-I27** | `rust/shekyl-chain-ingest/src/slash_wave_bench_tests.rs` (`#[ignore]`, nightly `chain-ingest-ignored`) | Rust `validate` plus store `connect` per block on Chain L's slash wave (`CHAIN_FORGE.md` `CF-E38`): the ordinary blocks of the wave's epoch, each hashed under production RandomX, against the deadline block that demotes the wave's 52 complete trees | Moved 2026-12-28 (Rick) from the store's chain of planted draws (x86 dev, 2026-09-30, 2 runs). Never on the floor | The slash-scan placement ruling ([`DRS_E4_ARCHIVAL_WRITER.md`](../completed/DRS_E4_ARCHIVAL_WRITER.md) §3.1) | **Keep, tracked** (T3) — it is the only timing of the post-cutover connect path |
| **BA-I28** | `rust/shekyl-chain-store/src/store/weights_read_bench_tests.rs` (`#[ignore]`) | Two read shapes for the weight window over 100 000 blocks; the cursor arm is a copy of the function that later landed (`rust/shekyl-chain-store/src/store/read.rs:279`) | floor, 2026-09-27, n = 1: 36.6 ms against 598 ms | The read-shape ruling ([`CHAIN_RULES_SLICE_7.md`](../completed/CHAIN_RULES_SLICE_7.md)); ruled with about ten times headroom | **Retire** — decision made, and the arm no longer times production code |
| **BA-I29** | `rust/shekyl-levin/tests/inbound_cost_bench.rs` (`#[ignore]`) | RSS, high-water RSS and descriptors of a real daemon at 0 to 128 inbound peers | x86 dev and floor; no capture in `docs/benchmarks/` | The inbound ceiling, where a measurement was owed. **Closed 2026-10-14:** that FOLLOWUPS row ("`--in-peers` resolves to `UINT32_MAX` at the shipped default") was resolved when `--in-peers` was deleted (`INPUT_GRAMMAR.md` IG-Q40), leaving the descriptor bound `InboundCeiling` as the only inbound bound; the row open on this rig is "The inbound-cost rig has an unexplained ceiling at 119 of 128 requested peers" | **Keep, tracked** (T3) |
| **BA-I30** | `rust/shekyl-wire/tests/input_cap_cost.rs` (`#[ignore]`) | Prove and verify for real 1 / 2 / 4 / 8-input spends | x86 dev and floor, 2026-09-24, n = 1 each: on the floor 166.7 ms to verify one input, and 64.9 ms for each added input | The input cap of 8, whose derivation was owed. **Closed 2026-11-30:** the FOLLOWUPS row "CEN-I4's input cap (8) is inherited and unjustified" is closed; the cap is now derived, 22 (`MAX_FCMP_INPUTS` in `rust/shekyl-wire/src/transaction.rs`; [`CEN_I4_INPUT_CAP_DERIVATION.md`](CEN_I4_INPUT_CAP_DERIVATION.md)) | **Keep, tracked** (T3) |
| **BA-I31** | deleted 2026-10-10 with the public urn (`challenge_assignment.rs`) | Full-epoch challenge replay on reorg, 972 000 draws | none recorded | Not traced | **Retire** — the subject was deleted with the urn; the secret draw's producer is a later measurement |
| **BA-I32** | `rust/shekyl-shard-visual/examples/budget_matrix.rs` | Shard render latency, 36 cells; an x86 smoke profile and the floor targets | CI runner per PR (smoke); floor 2026-09-06 (BA-I89) | `FLOOR_TARGETS` (`rust/shekyl-shard-visual/examples/budget_matrix.rs:34`) | **Keep, gated** for the smoke; the floor arm is T3 |
| **BA-I33** | `rust/shekyl-randomx-differential/src/mode_latency.rs`, `rust/shekyl-randomx-differential/tests/worst_case_ratio.rs` | Rust-to-C RandomX latency ratio, typical and adversarial | CI runner, daily and weekly cron | The ratio bounds 3.0 and 5.0 (`rust/shekyl-randomx-differential/src/mode_latency.rs:127`) | **Keep, gated** — no aarch64 leg (BA-G9) |
| **BA-I34** | `rust/shekyl-wss-q1b-bench` (four binaries) | Wallet proving-state edges: spend-time replay against proving, open-time refetch, root read, path assembly | floor and others (BA-I96 to BA-I103) | The spend-edge and open-edge thresholds (`docs/design/WALLET_SIDE_STORE.md:815`, `:816`) | **Keep, tracked** (T3) |
| **BA-I35** | `rust/shekyl-sp-t3-spike` binaries `pd-f2-measure`, `pd-f2-u1b`, `serve-only` | Whole-shard fetch over Tor against the production serve endpoint and fetch client; content verification is stubbed to accept (`rust/shekyl-sp-t3-spike/src/harness.rs:460`) | internal node and floor (BA-I91 to BA-I95) | `W`, `L`, the retry budget, `p_attempt`, and the per-epoch read capacity (§4) | **Rewrite** — every archival latency constant rests on a crate that calls itself disposable, with a verify step that verifies nothing |
| **BA-I36** | `rust/shekyl-tor-transit-spike` (the RPC-transport probe crate `shekyl-rt-p2-spike` was deleted in RT-W8, its subject superseded) | Tor transit probe | none recorded in `docs/benchmarks/` | Not traced | **Keep, tracked** — pending BA-Q12 |

### 2.4 Scripts

| Id | Path | Does | Runs where | Proposed |
| --- | --- | --- | --- | --- |
| **BA-I37** | `scripts/bench/capture_rust_baseline.sh` | Runs each `BENCHES` row and writes the envelope | CI, both jobs (BA-D10) | **Keep, gated** |
| **BA-I38** | `scripts/bench/compare.py` | Routes each gungraun entry through its threshold | CI | **Keep, gated** |
| **BA-I39** | `scripts/bench/post_comment.py` | Renders and upserts the PR comment | CI | **Keep, gated** |
| **BA-I40** | `scripts/bench/test_compare.py` | Tests the comparator | Nowhere (BA-D16) | **Keep, gated** — wire it into CI |
| **BA-I41** | `scripts/bench/fa6_pi4_gate.sh` | Runs the FA-6 classifier on the floor and archives its output | By hand, floor | **Rewrite** — BA-D12 |
| **BA-I42** | `scripts/bench/gap7_pi4_gate.sh` | Runs the block-connect bench, its pins and the C++ Bulletproofs+ timer on the floor | By hand, floor | **Rewrite** — BA-D12 |
| **BA-I43** | `scripts/bench/drs_bench.py`, `scripts/bench/drs_artifact.py` | Two-daemon IBD wall time, CPU, RSS and disk; refuses a comparison across differing conditions | By hand, x86 dev | **Keep, tracked** — the redb arm it exists for could not run at the pin. **Closed 2026-10-29:** that FOLLOWUPS row ("DRS-BENCH redb arm: add when a redb-backed `shekyld` build target exists") went with the store flip, which left no LMDB arm to compare (BA-G6); the suite's own row, "DRS-BENCH — resource/privacy/IBD/pop suite", stays open |
| **BA-I44** | `scripts/bench/test_drs_bench.py` | Tests the DRS comparator against the committed artifacts | CI (`.github/workflows/docs-gates.yml:313`) | **Keep, gated** |
| **BA-I45** | `scripts/bench/wss_q1b_regtest_open_edge.sh` | Mines coinbase-only blocks and runs the open-edge binary; "not a grading instrument" by its own header | By hand | **Keep, tracked** |
| **BA-I46** | `scripts/remote-bench.sh` | Runs a `cargo bench` on a remote host without truncating its output | By hand | **Keep, tracked** — it is the transport the T3 runs use |
| **BA-I47** | `scripts/ci/check_bench_not_a_dependency.py` | Refuses a production dependency on a measurement crate (`shekyl-wss-q1b-bench`, `shekyl-verify-cost`) | CI (`.github/workflows/docs-gates.yml:624`) | **Keep, gated** |

### 2.5 CI jobs

| Id | Workflow and job | Runs | Gates? | Proposed |
| --- | --- | --- | --- | --- |
| **BA-I48** | `benchmarks.yml` `capture-pr` and `compare` | BA-I37 to BA-I39 on the PR head | Yes, per PR, on the path filter | **Keep, gated** — BA-D1 |
| **BA-I49** | `benchmarks.yml` `profile-on-fail` | Re-runs the tripped bench's criterion sibling under a sampler | No | **Keep, tracked** |
| **BA-I50** | `benchmarks.yml` `update-baseline` | Refreshes `bench-baseline` on push to `dev` | Feeds the gate | **Keep, gated** — BA-D1 applies to it equally |
| **BA-I51** | `rust-audit-test.yml`, step `shard-visual-x86-smoke` (`.github/workflows/rust-audit-test.yml:467`) | BA-I32, smoke profile | Yes, per PR; it cannot bound the floor | **Keep, gated** |
| **BA-I52** | `randomx-v2-differential.yml`, latency mode (`.github/workflows/randomx-v2-differential.yml:552`) | BA-I33, typical ratio | Yes, daily cron | **Keep, gated** |
| **BA-I53** | `randomx-v2-adversarial-ratio.yml` (`.github/workflows/randomx-v2-adversarial-ratio.yml:215`) | BA-I33, adversarial ratio | Yes, weekly cron | **Keep, gated** |
| **BA-I54** | `docs-gates.yml` | BA-I44 and BA-I47 | Yes; harness structure, not timings | **Keep, gated** |
| **BA-I55** | `build.yml` ctest (`.github/workflows/build.yml:479`) | `wallet-crypto-bench` (BA-I57), correctness only | Yes, on a mismatch | follows BA-I57 |

### 2.6 C++

| Id | Path | Measures | State | Consumer | Proposed |
| --- | --- | --- | --- | --- | --- |
| **BA-I56** | `tests/performance_tests/` | Monero-lineage primitives: hash checks, ed25519 group and scalar operations, the CryptoNote signature, key derivation and key image, Bulletproofs+ prove and verify, multiexp | Built (`tests/CMakeLists.txt:74`) and never run: no `add_test`, no workflow. The signature, key-derivation, key-image and Bos-Coster subjects have no caller under `src/` (`tests/performance_tests/main.cpp` at `ac3836de90` (lines 112, 119 and 178)). `range_proof.h` is an unreferenced stub | None. A deletion-or-adoption audit was open from 2026-07-03. **Closed 2026-11-07:** the C++ removal deleted `tests/performance_tests/`, and its FOLLOWUPS row ("`tests/performance_tests/` — rule-15 deletion-or-adoption audit") with it | **Retire** — [`60-no-monero-legacy`](../../.cursor/rules/60-no-monero-legacy.mdc). The one live consensus subject, the shipped Bulletproofs+ verifier, is timed by BA-I58 |
| **BA-I57** | `tests/benchmark.cpp` (`shekyl-wallet-crypto-bench`) | `generate_key_derivation` across two library builds | Runs in every PR's ctest (`tests/CMakeLists.txt:213`) with no timing threshold; its subject has no caller under `src/` | None | **Retire** — rule 60 |
| **BA-I58** | `tests/unit_tests/gap7_bp_bench.cpp` (`tests/unit_tests/gap7_bp_bench.cpp` at `ac3836de90` (line 71)) | The shipped C++ Bulletproofs+ verifier, single and batched | Disabled in ctest; run by BA-I42 on the floor, 2026-09-05 | The Bulletproofs+ term in the `S = 4` composition | **Keep, tracked** (T3) until the cutover retires the C++ verifier |

### 2.7 Baselines, manifests and records

| Id | Path | Is | Read by | Proposed |
| --- | --- | --- | --- | --- |
| **BA-I59** | `bench-baseline:baseline.json`, `baseline.iai.snapshot`, `README.md` | The rolling baseline | The gate | **Keep, gated** |
| **BA-I60** | `docs/benchmarks/shekyl_rust_v0.json`, `shekyl_rust_v0.iai.snapshot` | A 2026-05-03 x86 dev capture | Nothing: the scripts write these paths and CI uploads fresh copies, but no reader opens the committed content | **Retire** — BA-D5 |
| **BA-I61** | `docs/benchmarks/shekyl_rust_v0.manifest.md` | Per-bench operation lists | Bench headers and the README link to it | **Rewrite** — it names a renamed bench, calls shipped benches deferred, and has no section for four gated rows |
| **BA-I62** | `docs/benchmarks/wallet2_baseline_v0.manifest.md` | The retired C++ harness's specification; no numbers | The Rust manifest cross-references it | **Retire** — its harness is deleted; git history is the archive |
| **BA-I63** | `docs/benchmarks/reference-captures/` (`README.md`, `stage-0-pr-2-c4c-shekyl_rust_v0.json`) | The CI-runner capture behind the frozen Stage-0 numbers | [`PERFORMANCE_BASELINE.md`](../PERFORMANCE_BASELINE.md) | follows BA-I64 |
| **BA-I64** | `docs/PERFORMANCE_BASELINE.md` | Frozen Stage 0–2 wallet numbers and the FA-6 table | [`V3_ENGINE_TRAIT_BOUNDARIES.md`](../V3_ENGINE_TRAIT_BOUNDARIES.md); the FOLLOWUPS row "Stage 1 performance baseline measurement before Stage 1 PRs land", closed 2026-11-13 | **Rewrite** — it frames eight wallet benches, three of which have never produced a number, and holds no figure for anything outside the wallet but FA-6 |
| **BA-I65** | `docs/benchmarks/README.md` | The directory's index and the gate's description | — | **Rewrite** — BA-D2, BA-D4, BA-D5, BA-D6 |
| **BA-I66** | `rust/shekyl-pow-randomx/BENCH_RESULTS.md` | The 2026-05-22 x86 dev RandomX record | The RandomX plans | **Rewrite** with BA-I24; it links two plan docs at paths they have left |
| **BA-I67** | `docs/investigation/2026-05-09-bench-baseline-flake.md` | The root-cause record for a capture anomaly | The capture script and workflow cite it | `n/a` |
| **BA-I68** | `docs/benchmarks/D5_TOR_STEM_RUNBOOK.md` | The command sequence for the Tor stem-hop run, with one run recorded (n = 1) | The FOLLOWUPS row "Measure the anonymity hop on the floor, and split the node-local term" | **Keep, tracked** — it is the protocol for BA-T9 |

### 2.8 Dated captures in `docs/benchmarks/`

No script, workflow or schedule re-runs any measurement in this table. Where
a "reopen if p99 exceeds X" rule exists it is prose; nothing evaluates it.
Devices are as each file, or the document that summarises it, records them.

Landed after the pin and so not rows here: the 2026-10-05 serve-cost record
and its two observation files (BA-G1). They are the first evidence for
BA-T5.

| Id | File | Measures (n) | Device | Consumer | Proposed |
| --- | --- | --- | --- | --- | --- |
| **BA-I69** | `drs_bench_ibd_lmdb_h2000_x86_64_20260913T192136Z.json` | IBD to height 2 001, LMDB, coinbase-only, one peer: 226.8 s wall | x86 dev, NVMe | The first LMDB baseline for the IBD floor ([`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §7.4) | **Keep, tracked** |
| **BA-I70** | `drs_bench_ibd_lmdb_h2000_x86_64_20260913T192638Z.json` | The same run repeated: 215.6 s | x86 dev | as BA-I69 | **Keep, tracked** |
| **BA-I71** | `drs_bench_ibd_lmdb_h200_x86_64_20260913T193129Z.json` | IBD to height 201: 22.4 s | x86 dev | as BA-I69 | **Keep, tracked** |
| **BA-I72** | `fa6_decap_prefilter_pi4_fa6_b_20260608T220614Z.txt` | FA-6 pre-filter, restore scenario: 266 684 ns per output over 525 960 000 outputs, outcome `fail` | floor, with `-C target-cpu=cortex-a72` | The decision to ship FA-6 over its budget (`docs/PERFORMANCE_BASELINE.md:808`) | **Rewrite** — captured under `RUSTFLAGS` that are not the shipping configuration (BA-D12), and before `PL-D3` |
| **BA-I73** | `gap7_block_verify_pi4_cpp_20260905T053148Z.txt` | Shipped C++ Bulletproofs+ verify: 13.6 ms at 2 outputs, 1.75 ms per proof batched (21 runs) | floor | The C++ row of the C2-R2 Q3 composition, beside the shipped verifier's BA-I110 | **Keep, tracked** |
| **BA-I74** | `gap7_block_verify_pi4_pins_20260905T032729Z.txt` | Fixture pins, no timing | floor, non-shipping flags | None by name | **Retire** — superseded by BA-I75 |
| **BA-I75** | `gap7_block_verify_pi4_pins_20260905T175137Z.txt` | Fixture pins, no timing | floor | Provenance for BA-I77 | **Keep, tracked** |
| **BA-I76** | `gap7_block_verify_pi4_rust_20260905T034720Z.txt` | Verify terms under non-shipping flags; ends in an illegal-instruction crash | floor | The bench header still quotes its 128.97 ms figure beside the canonical 126.05 ms | **Retire** — superseded by BA-I77 |
| **BA-I77** | `gap7_block_verify_pi4_rust_20260905T181144Z.txt` | Verify terms and block-budget fill: admission pair 126.05 ms at 1-in/2-out, one RandomX hash 1.2845 s (10 samples per point) | floor, at `8af70a60a` | `block_weight_short_term_surge_factor = 3` and the 300 000-byte zone (`config/consensus_constants.json:16`, `:17`); the read-shape rule in BA-I28 | **Rewrite** — pre-`PL-D3` (BA-G4) |
| **BA-I78** | `lv3_950_clearnet_pair_20261004.md` | A one-hour functional run of two clearnet nodes; not a timing distribution | not recorded | None found (`grep -rn lv3_950 docs rust src scripts`) | `n/a` |
| **BA-I79** | `p2p_c5_pi4_20260926T005507Z.txt` | Transport handshake and AEAD: responder 685 µs, initiator 928 µs (10 samples) | floor | The clearnet accept-rate bound, not yet written at the pin. **Closed 2026-10-31:** its FOLLOWUPS row ("Build the clearnet accept-rate bound D10.3 rules, before any cryptographic work") is closed; the bound is built and its rates are Assumptions (`CLEARNET_CONNECTOR_RATE` and `CLEARNET_HOST_RATE` in `rust/shekyl-transport-layer/src/accept_rate.rs`) | **Keep, tracked** |
| **BA-I80** | `p2p_clearnet_lan_floor_initiator_run1_20260930.tsv` | Clearnet dial and handshake spans, LAN (100) | floor dialer, x86 responder | Input to the node-local residual; does not bind | **Keep, tracked** |
| **BA-I81** | `p2p_clearnet_lan_floor_initiator_run2_20260930.tsv` | As BA-I80 with pre-write spans (100) | as BA-I80 | as BA-I80 | **Keep, tracked** |
| **BA-I82** | `p2p_clearnet_lan_floor_responder_20260930.tsv` | Responder-side spans (100) | x86 dialer, floor responder | as BA-I80 | **Keep, tracked** |
| **BA-I83** | `p2p_clearnet_nyc_floor_initiator_20260930.tsv` | Clearnet dial to a datacenter peer: residual 7.2 ms (100) | floor dialer | Clearnet dial 1.415 s and gap 1.430 s (`CLEARNET_DIAL_WITHIN_NANOS`, `CLEARNET_GAP_WITHIN_NANOS` in `rust/shekyl-transport-layer/src/spans.rs`) | **Keep, tracked** |
| **BA-I84** | `p2p_clearnet_wan_floor_initiator_20260930.tsv` | Clearnet dial over a 170 ms path: handshake residual 12.6 ms (100) | floor dialer | Clearnet handshake 1.426 s (`CLEARNET_HANDSHAKE_WITHIN_NANOS` in `rust/shekyl-transport-layer/src/spans.rs`) | **Keep, tracked** |
| **BA-I85** | `p2p_cutover_crossbuild_20260929.md` | The summaries and derivations for BA-I80 to BA-I88 | per section | Cited from the constants' own comment (the module comment of `rust/shekyl-transport-layer/src/spans.rs`) | **Keep, tracked** |
| **BA-I86** | `p2p_tor_dial_floor_20260929.tsv` | Tor dial: p99 4.54 s; gap p99 1.26 s (100) | floor dialer, off-site peer | None since 2026-10-14: the Tor spans are derived from BA-I107 and BA-I108 | **Retire** — superseded by BA-I107 and BA-I108 |
| **BA-I106** | `p2p_tor_gap_cold_20261014.md` | The summaries and derivation for BA-I107 to BA-I109: cold first contact, the three fixes, the rerun with the Tor spans lifted to 120 s | per section | Tor dial and shutdown 120 s, Tor gap 37.4 s, RustPath (`TOR_DIAL_WITHIN_NANOS`, `TOR_GAP_WITHIN_NANOS`, `SHUTDOWN_TIMEOUT_NANOS`, with `TOR_SPANS_BASIS` for RustPath, in `rust/shekyl-transport-layer/src/spans.rs`), cited from that file's module comment | **Keep, tracked** |
| **BA-I107** | `p2p_tor_gap_cold_20261014_rerunA.tsv` | Cold first contact over Tor, measurement build, spans lifted to 120 s (100 starts) | measurement-host responder | Pooled with BA-I108 for the Tor dial and gap | **Keep, tracked** |
| **BA-I108** | `p2p_tor_gap_cold_20261014_rerunB.tsv` | The same against the floor device (100 starts); pooled with BA-I107, 189 sessions: outbound gap p99 18.69 s, Tor dial p99 112.66 s, censored at 120 s | floor responder | Tor dial 120 s, Tor gap 37.4 s (BA-I106) | **Keep, tracked** |
| **BA-I109** | `p2p_tor_gap_cold_20261014_runA.tsv` | The first cold run, before the three fixes (100 starts) | measurement-host responder | None: its responder-side series carry the logging stalls BA-I106 records | **Retire** — superseded by BA-I107 |
| **BA-I87** | `p2p_tor_inbound_floor_20260930.tsv` | Tor inbound, both circuit ends on one device (67) | floor | None: its summary marks it superseded and unused | **Retire** — superseded by BA-I88 |
| **BA-I88** | `p2p_tor_inbound_floor_distant_20260930.tsv` | Tor inbound from a distant dialer: gap p99 1.22 s (110) | floor responder | The smaller of the two Tor gaps; does not bind | **Keep, tracked** |
| **BA-I89** | `shard_visual_budget_matrix_pi4_20260906T090000Z.txt` | Shard render, 36 cells, median of 5: worst 12.44 s at 1 024 px | floor | `FLOOR_TARGETS` (BA-I32); a standing manual re-run trigger (the FOLLOWUPS row "Shard-visual floor re-run trigger") | **Keep, tracked** |
| **BA-I90** | `timing_engine_wake_hints_pi4_20260926T003745Z.txt` | Timer arm and poll, 1 to 262 144 deadlines (10 samples) | floor | The engine-thread budget, not yet written | **Keep, tracked** |
| **BA-I91** | `u1b_control_20261002.tsv` | Whole-shard fetch over Tor, control arm (1 904) | internal node, not the floor | The `U1b` reading ([`ARCHIVAL_SHARD_T_DERIVATION.md`](../completed/ARCHIVAL_SHARD_T_DERIVATION.md) §10.8) | **Rewrite** — measured on the pre-#954 serve path (BA-G3) |
| **BA-I92** | `u1b_floor_device_20261002.tsv` | The same with reader and server on one device (1 846): 1.95 % missed; 18 229 pairs per epoch | floor | `W` stands; the read-capacity figure (the FOLLOWUPS row "Gate 4/5 participation floor") | **Rewrite** — BA-G3 |
| **BA-I93** | `w2_ladder_interleaved_pow_off_20261001.tsv` | Fetch-time ladder by object size (955) | internal node | The `W` derivation | **Rewrite** — BA-G3; not a floor run |
| **BA-I94** | `w2_ladder_interleaved_pow_on_20261001.tsv` | The governing arm (955): 13 of 319 missed at 1× | internal node | `W = 3 000 000` and `p_attempt = 0.30` | **Rewrite** — BA-G3 |
| **BA-I95** | `w2_ladder_soak_pow_off_20260930.tsv` | Soak (1 466) | internal node | `L = 4` and the two-retry budget | **Rewrite** — BA-G3 |
| **BA-I96** | `wss-q1b/assemble_edge_20261002T052942Z.json` | Path assembly: 103 to 169 s per call (6 per arm) | an x86 virtual machine; the revision stamp is known stale (the FOLLOWUPS row "Stamp the revision when cross-building a bench binary for a remote rig") | [`CT6_PROVING_STATE.md`](CT6_PROVING_STATE.md) | **Rewrite** — wrong device |
| **BA-I97** | `wss-q1b/assemble_edge_20261002T052942Z.txt` | Summary of BA-I96 | — | None by name | follows BA-I96 |
| **BA-I98** | `wss-q1b/spend_edge_20260927T195848Z.json` | Spend-time replay 388.8 s (5, not converged) against proving 6.05 s (10) | floor | The spend-edge threshold; ungraded (the FOLLOWUPS row "`WSS-Q1`(b) row 2 is ungraded and row 3 is unrun") | **Keep, tracked** |
| **BA-I99** | `wss-q1b/spend_edge_20260927T195848Z.txt` | Summary of BA-I98 | floor | as BA-I98 | follows BA-I98 |
| **BA-I100** | `wss-q1b/spend_edge_20260929T133841Z.json` | The same off the rig, from a dirty tree: proving 1.09 s | x86 dev | [`CT6_PROVING_STATE.md`](CT6_PROVING_STATE.md) | **Keep, tracked** |
| **BA-I101** | `wss-q1b/verify_edge_20260927T195848Z.txt` | Root read, worst case: 393.9 s unfrozen, 8.8 s frozen | not recorded in the file | [`WSS_Q1B_BENCH_SPEC.md`](WSS_Q1B_BENCH_SPEC.md) §7.3 | **Keep, tracked** |
| **BA-I102** | `wss-q1b/verify_nominal_20260927T235515Z.json` | Root read, nominal density: 53.7 s unfrozen, 0.6 s frozen | floor | as BA-I101 | **Keep, tracked** |
| **BA-I103** | `wss-q1b/verify_nominal_20260927T235515Z.txt` | Summary of BA-I102 | — | as BA-I101 | follows BA-I102 |
| **BA-I113** | `ba_t33_fn_dsa_floor_device_20261015.md`, with its four sessions' `_env.tsv`, `_s2_env.tsv`, `_s3_env.tsv` and `_s4_env.tsv` | Hybrid scheme 3 on the floor: per-call sign 2.243 ms, held sign 1.698 ms, verify 568 µs, seeded key generation 45.68 ms, one persona slot's derivation 466 ms (criterion, n = 100 each); the stack each operation needs, by ladder; the scheme's vectors on the device | floor, shipping codegen, 1.8 GHz throughout | [`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) `FND-9`, `FND-12` | **Keep, tracked** (BA-T33's T3 arm) |
| **BA-I110** | `gap7_block_verify_pi4_rust_20261108T232442Z.txt` | Shipped Bulletproofs+ verify with `Â` folded into the batch (#1319): 18.838 ms lone at 1-in/2-out, 18.882 ms at 8-in/2-out, 107.3 ms at 16 outputs, 3.659 ms per proof in a batch of 46 (criterion, 10 samples per point) | floor, flagless, at `78de6a14e2`, beside the resident daemon | `SPEC_VERIFY_COST`'s range-proof operands and the surge factor's Bp+ term (`DAEMON_RELAY_PRIVACY.md` §72.2; `block_connect_verify.rs`, FLOOR RESULTS) | **Keep, tracked** |
| **BA-I111** | `gap7_block_verify_pi4_rust_eager_20261108T231752Z.txt` | The same cells on the pre-fold verifier, the control for BA-I110: 34.80 ms lone, 196.3 ms at 16 outputs, 19.63 ms per proof batched; within 1.5 % of BA-I77's lone cells | floor, flagless, same session as BA-I110 | The fold's measured saving and the batched figure's decomposition (`block_connect_verify.rs`, FLOOR RESULTS) | **Keep, tracked** |
| **BA-I112** | `gap7_block_verify_pi4_rust_dalek32_20261108T234742Z.txt` | The BA-I110 cells under `curve25519-dalek`'s 32-bit field backend: 16.26 ms lone, 94.42 ms at 16 outputs, 3.238 ms per proof batched, 11 to 14 % under the shipped 64-bit backend | floor, flagless, same session as BA-I110 | None: **a candidate backend, reported only**. Nothing ships it; adopting a backend is its own decision | **Keep, tracked** |

### 2.9 `shekyl-gui-wallet`

| Id | Subject | State at `447908f` | Proposed |
| --- | --- | --- | --- |
| **BA-I104** | Benchmarks, timing harnesses, performance CI | None. Checked by: `git ls-files` filtered on `bench`, `perf`, `lighthouse`, `profil`, `timing` (no file); `package.json` scripts (`test` is `vitest run`; no bench script and no bench, lighthouse, playwright or webdriver dependency); `git grep` for `vitest bench`, `bench(`, `criterion`, `performance.now`, `performance.mark`, `console.time` (no hit in source); the five workflows under `.github/workflows/` (none mentions a benchmark); `src-tauri/Cargo.toml` (no `[[bench]]`). No document in the repository states a latency budget | **Add** — BA-G14 |

## 3. Gaps

A gap is a measurement that a ruled constant, a capacity figure or a
floor-device budget rests on, with no tracked benchmark behind it. Each row
names the decision and the code path. A constant derived from a single
capture counts as a gap until a tracked T3 run reproduces it.

| Id | What is not measured | The decision it feeds | Code path | State of the evidence |
| --- | --- | --- | --- | --- |
| **BA-G1** | Serve cost per response on the v3 path: CPU and wall-clock, by shard size and by responses in flight | Serve-side `MAX_INFLIGHT` (`rust/shekyl-p-serve/src/serve.rs:122`); the read capacity one device sustains per epoch (the FOLLOWUPS row "Gate 4/5 participation floor"); the inputs to `W` and `L` | `digest_body`, `resolve_body`, `write_response` (`rust/shekyl-p-serve/src/serve.rs:505`, `:542`, `:642`) | Two floor runs on 2026-10-05, recorded in [`sfd8_serve_cost_floor_device_20261005.md`](../benchmarks/sfd8_serve_cost_floor_device_20261005.md) (landed after this document's pin, by PR #968). One full segment over loopback from an on-disk store, warm cache, arms alternating: median per response 24.8 ms before #954 and 104.2 ms after, 103.1 ms after #961; CPU per response 30–36 ms against 110–113 ms; at 8 in flight, 74–84 responses per second against 37–38. The digest alone is 23.9 ms per pass and runs twice; the other 30 ms or so, the second read among it, is not separately timed. Not covered: a cold cache, Tor, a daemon alongside, other shard sizes, more than 8 in flight. No bench of the serve path exists in `rust/shekyl-p-serve`, `shekyl-p-fetch` or `shekyl-p-host`; the probe was built on the device and is quoted in that record, not committed as a target. `ci/benchmarks` ran on #954's head and passed. At the pin every production response pays this cost and is then refused: the persona key is not yet wired (BA-Q3) |
| **BA-G2** | Client verify cost per fetched shard: the delivery digest, the hybrid countersignature check, and content verification | Fetch-side `MAX_INFLIGHT = 8` (`rust/shekyl-p-fetch/src/client.rs:60`); the cost every witness pays per assigned pair | `rust/shekyl-p-fetch/src/client.rs:297`, `:298`, `:308`; the `ContentVerify` trait (`rust/shekyl-p-fetch/src/target.rs:96`) | Never measured. No production `ContentVerify` exists; the only implementation accepts everything (`rust/shekyl-sp-t3-spike/src/harness.rs:460`), so no archival latency figure includes it. The digest pass is new in #954. The cap's memory argument compares against the floor by arithmetic (`rust/shekyl-p-fetch/src/client.rs:45`), and its design has since changed to a streaming verify that is not built (`docs/design/ARCHIVAL_SHARD_FETCH.md:850`) |
| **BA-G3** | Whole-shard fetch time and miss rate over Tor on the v3 serve path | `archival_shard_length_bytes = 3 000 000` and `archival_attestation_anchor_lag_blocks = 4` (`config/consensus_constants.json:40`, `:37`); the two-retry budget (`docs/completed/ARCHIVAL_SHARD_T_DERIVATION.md:2110`); `p_attempt = 0.30`; the 18 229-pair capacity | BA-G1's serve path and `PFetchClient::fetch` (`rust/shekyl-p-fetch/src/client.rs:225`) | BA-I91 to BA-I95, all before #954. The ladder ran on an internal node, not the floor. The 2026-10-05 record (BA-G1) sets the 78 ms that #954 added beside the same device's Tor reads of the same object (median 14.8 s): 0.5 % of a read, so the fetch-time inputs to `W` and `L` are unlikely to have moved, while serve throughput at 8 in flight halved. Neither was re-measured over Tor. A re-measurement "at the gate" is named as a reopen condition (`docs/design/CLIENT_VERSION_CONSTANTS_VALIDATION.md:947`) with no date, rig or owner |
| **BA-G4** | Transaction and block verify cost on the floor after `PL-D3` | The surge factor 3 (an Assumption, C2-R2 Q3 re-signed 2026-11-08) and the 300 000-byte zone (`config/consensus_constants.json:16`, `:17`); `SPEC_VERIFY_COST`, the hop and the embargo (`rust/shekyl-relay-privacy/src/verify_cost.rs:349`); the input cap (`src/cryptonote_config.h` at `ac3836de90` (line 160)) | `shekyl_fcmp_verify` (`rust/shekyl-ffi/src/legacy_fcmp.rs` at `ac3836de90` (line 390)), called at `src/cryptonote_core/blockchain.cpp` | BA-I77 was captured at `8af70a60a`, 2026-09-05; `PL-D3` (`20738bf714`, 2026-09-14) is not an ancestor of it and "moved every shape" (`rust/shekyl-relay-privacy/src/verify_cost.rs:346`). The depth-24 cost `S = 4` is signed on is composed from per-layer slopes, not measured. Carriers already open: the FOLLOWUPS rows "Measure the anonymity hop on the floor, and split the node-local term", "Relay: the embargo timer follows the transaction's shape" (at the pin "Relay: populate the 48-cell Pi verification surface, then consume it per shape"; the surface was populated 2026-11-27) and "Re-derive initial-sync verification cost at the Pi-4 floor" |
| **BA-G5** | The validation path the cutover makes consensus: Rust `validate` and store `connect`, with proof verification in it | The cutover itself; its only performance acceptance is the DRS-BENCH suite ([`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §8.1, the DRS-BENCH box) | `rust/shekyl-chain-rules/src/validate.rs:355`, `:558`, `:622`; `rust/shekyl-chain-store/src/store/connect.rs:170` | The FCMP++ and Bulletproofs+ rows are still pending in the Rust validator (`rust/shekyl-chain-rules/src/census.rs:445`, `:476`). The Rust batch verifier it would use has never run on the floor. BA-I27 and BA-I28 are the only timings, on a fixture with no proofs |
| **BA-G6** | Chain store on redb: write and read per block, IBD rate | The IBD floor, redb ≤ 1.25× LMDB (`DAEMON_REDB_STORE.md` §1.3, its "Floor (relative)" row), which gated the flip and has no LMDB arm left to run; the absolute budget is §1.3a | `rust/shekyl-chain-store/src/store/connect.rs:170` | BA-I69 to BA-I71: LMDB only, x86 dev, coinbase-only. At the pin the redb arm waited on a build target; that FOLLOWUPS row ("DRS-BENCH redb arm: add when a redb-backed `shekyld` build target exists") was closed 2026-10-29 with the store flip. The floor is specified on x86 by design (`DAEMON_REDB_STORE.md` §1.3, its "Hardware class" row); no floor-device IBD figure exists. Reorg cost has no threshold, deliberately (`DAEMON_REDB_STORE.md` §1.3, "No pop/reorg threshold is pre-registered") |
| **BA-G7** | The P2P deadline distributions, re-measured | Clearnet dial, handshake and gap; Tor dial, gap and shutdown (the `CLEARNET_*_WITHIN_NANOS` and `TOR_*_WITHIN_NANOS` constants and `SHUTDOWN_TIMEOUT_NANOS` in `rust/shekyl-transport-layer/src/spans.rs`) | `dial_one` in `rust/shekyl-clearnet/src/drive.rs:207` and `rust/shekyl-tor/src/drive.rs:157` | BA-I80 to BA-I88: one capture each, n ≈ 100, floor. Each carries a reopen rule that nothing evaluates. The proxied clearnet dial is unmeasured (the FOLLOWUPS row "Measure a proxied clearnet dial and replace the borrowed Tor dial clock") |
| **BA-G8** | The Tor stem hop: transit and node-local time as a distribution | `ANON_ZONE_TRANSIT_ASSUMPTION_MS = 1 625` and `ADOPTED_TRANSIT_ASSUMPTION_MS = 50` (both in `rust/shekyl-relay-privacy/src/verify_cost.rs`), and through them every embargo timer and the daemon's overdue budget (`rust/shekyl-relay/src/graph/timers.rs`) | The Tor-edge embargo (the test `a_tor_stem_records_the_tor_embargo` in `rust/shekyl-relay/src/graph/edge.rs`) | One stem, n = 1 (BA-I68). Carrier open: the FOLLOWUPS row "Measure the anonymity hop on the floor, and split the node-local term" |
| **BA-G9** | RandomX on the floor: per-hash verify and cache derivation | The floor's per-block PoW verify budget and its tip-advance stall at an epoch boundary (`rust/shekyl-difficulty/src/seed_epoch.rs:37`); the dataset-mode decision | `compute_hash` (`rust/shekyl-ffi/src/pow_randomx_ffi.rs` at `63e456fb95` (line 228)); `PreparedCache::derive` in `rust/shekyl-pow-randomx/src/prepared_cache.rs`, called by the hasher's `build_loop` (`rust/shekyl-hasher/src/lib.rs`) | One floor figure, 1.2845 s per hash, a by-product of BA-I77. Cache derivation has never run on the floor; on x86 dev it is 341 ms against a 150–200 ms budget. No budget is stated for the floor, and the ratio gates (BA-I33) run on x86 only |
| **BA-G10** | Thread budgets under load | `workers = 2`, `blocking = 1` (`WORKERS`, `BLOCKING` in `rust/shekyl-transport-layer/src/spans.rs`), described in place as a structural floor | The transport pool and the timing-engine service | Unmeasured. Carrier open: the FOLLOWUPS row "Run the D5 thread-budget legs once the conditions are pinned" |
| **BA-G11** | Inbound connection cost and accept rate | The inbound ceiling and the clearnet accept-rate bound, neither a number at the pin; the clearnet rates are Assumptions since 2026-10-31 (BA-I79) | BA-I29's subject; the handshake in BA-I22 | Both carriers the pin named are closed: the accept-rate row on 2026-10-31 (BA-I79), and the row that owed the inbound ceiling's measurement on 2026-10-14 (BA-I29). Open: "The inbound-cost rig has an unexplained ceiling at 119 of 128 requested peers" and "A Windows node's inbound connections are bounded by rate only, not by count" |
| **BA-G12** | Wallet open on the floor at the default KDF | The Argon2id default (`rust/shekyl-crypto-pq/src/wallet_envelope.rs:135`), sized for a commodity desktop | `WalletFile::open` (`rust/shekyl-engine-core/src/engine/lifecycle/open.rs:137`) | No floor figure. The gated arm cannot see the default (BA-D11) |
| **BA-G13** | Transfer build end to end, on the floor | Send latency; [`FCMP_PLUS_PLUS.md`](../FCMP_PLUS_PLUS.md) states "~2-5 seconds" with no source | `sign_transaction` and the proof inside it (`rust/shekyl-tx-builder/src/sign.rs:57`, `:171`) | The stake funding's whole build, saves and submit, through `shekyl-wallet-rpc`, on a Pi 4 (8 GB, SD card, Ubuntu 24.04.5, kernel 6.8.0-1068, `ondemand`), 2026-12-23: one input 4.25, 4.29 and 4.29 s (build 3.8 s; 71 to 74 °C at 1.8 GHz); the input cap, 22 inputs, 80.8 and 81.2 s (build 78.5 and 79.3 s; 80 to 82 °C at the build's end, cpufreq at 1.8 GHz, the firmware's throttle state not readable). The server's `info` line gives the parts; `the_funding_step_on_this_host` and `the_funding_step_at_the_most_inputs_on_this_host` (`regtest_e2e_funding_time.rs`, ignored, run by hand on the device) re-run it. An ordinary send's build is not yet measured apart; the 6.05 s two-input proof of BA-I98 stands beside these |
| **BA-G14** | GUI wallet: startup to usable, sync-progress overhead, send flow, shard render | User-facing latency; no budget is stated for any of them | `gui:src-tauri/src/lifecycle.rs:153` (`open_wallet`), `gui:src-tauri/src/wallet_care.rs:42` (`refresh`), `gui:src-tauri/src/send.rs:265` and `:297` (`build_pending_tx`, `submit_pending_tx`), `gui:src-tauri/src/shard_coverage.rs:74` (`get_shard_render`) | Nothing measured (BA-I104) |
| **BA-G15** | Wallet scan rate on the floor at the shipping configuration | The FA-6 budgets (BA-I17) | `rust/shekyl-scanner/src/scan.rs:670` | BA-I72: one capture, June 2026, non-shipping flags, outcome `fail`. The quick-sync scenario is quoted only in [`PERFORMANCE_BASELINE.md`](../PERFORMANCE_BASELINE.md) |
| **BA-G16** | Per-block admission cost of a block's bundle section: each admitted bundle's witness signature and the receipts of its records, verified on connect | `MAX_SECTION_REFERENCES = 500` (`rust/shekyl-types/src/archival/mod.rs:241`), bounded by the window `W₂` (CEN-J31), not by a cost | `admit` (`rust/shekyl-chain-rules/src/rules/bundle_admission.rs`), called from `validate` | No measurement found |

## 4. Constants justified by a cost or a latency

Each row is covered by a tracked measurement, by a gap, or by a stated reason
it needs neither. "Tracked today" means a run that would notice the cost
moving; at the pin only the first row has one.

| Constant | Defined | Rests on | Measured where | Tracked today | Covered by |
| --- | --- | --- | --- | --- | --- |
| Hop term, clearnet 175 ms; embargo | `rust/shekyl-relay-privacy/src/verify_cost.rs:349` | Modal admission verify, 124.5 ms | floor, 2026-08-05, pre-`PL-D3` | BA-I10, instruction counts on a CI runner; the floor figure is not | BA-G4, BA-T1, BA-T10 |
| `block_weight_short_term_surge_factor = 2` | `config/consensus_constants.json:16` | Worst cold-block verify within a third of the block time at the deepest legal tree; 2 is the integer below the conservative depth-14 `surge_max` 2.02, an Assumption (C2-R2 Q3, re-signed 2026-11-28) | floor, 2026-11-28 (`gap7_block_verify_pi4_rust_20261128T062911Z.txt`) | No | BA-G4, BA-T2, BA-T10 |
| `block_weight_full_reward_zone_bytes = 300 000` | `config/consensus_constants.json:17` | The zone-point worst cold block (zone fill plus RandomX) verifies in 7.37 s at depth 2 and 20.54 s at depth 14, 6.1 % and 17.1 % of T, at CEN-I4's shapes. The 7.23 s it was ratified on was depth 2 at the cap-8 shapes. Whether 17 % of T at the deepest legal tree is comfortable is the zone's question (EUP-5 G, ICD-F22) | floor, 2026-11-29 (`gap7_zone_recheck_pi4_rust_20261129T061205Z.txt`), on a merge of #1543 and #1575 that no branch holds; the ledger row stays stale until a capture at a commit that holds both | No | BA-G4, BA-T10 |
| `MAX_FCMP_INPUTS`, derived | `rust/shekyl-wire/src/transaction.rs` at `507aff764b` (line 152) | Replaces the C++ `FCMP_MAX_INPUTS_PER_TX = 8`: the most inputs `TX_WEIGHT_LIMIT` admits at the lightest legal shape over every legal depth (`ICD-R1`), so it moves with the limit | floor, when the cap was 22: 2026-11-27, the embargo table's verify cell at every legal count over its tiers, depths 2 to 7 (`CEN_I4_INPUT_CAP_DERIVATION.md` §8.1); 2026-11-28, block verify at every padding step up to the most inputs each depth admits, at every legal depth, 2 to 14 (§8.2, `gap7_block_verify_pi4_rust_20261128T062911Z.txt`) | No | BA-G4, BA-T10 |
| `MAX_TREE_DEPTH = 14` | `rust/shekyl-curve-generators/src/lib.rs` at `507aff764b` (line 149) | Derived from the chain's write budget and the generator count (`ICD-R3`, ruled 14 in `ICD-R9`); proving cost and proof size | floor, 2026-11-28 and 2026-11-29: block verify at depth 14 (the two zone rows above) | No | BA-G4 |
| IBD floor, redb ≤ 1.25× LMDB | `scripts/bench/drs_artifact.py:29` | Slower IBD means fewer full nodes | x86 dev, LMDB arm only | No | BA-G6, BA-T13 |
| Read shape for the weight window | ruled in [`CHAIN_RULES_SLICE_7.md`](../completed/CHAIN_RULES_SLICE_7.md) | ≤ 5 % of zone-point verify; measured 0.5 % | floor, 2026-09-27, n = 1 | No | None needed: about ten times headroom, and the denominator is BA-G4's |
| Slash-scan placement | ruled in [`DRS_E4_ARCHIVAL_WRITER.md`](../completed/DRS_E4_ARCHIVAL_WRITER.md) | About 10 ms once per epoch | x86 dev only | No | BA-T12 |
| RandomX cache derivation ≤ 200 ms; cache-miss budget 150–200 ms | `docs/design/RANDOMX_V2_RUST.md:499`, `:398` | One-off stall at an epoch boundary | x86 dev: 341 ms | No | BA-G9, BA-T14 |
| RandomX per-call VM allocation ≤ 100 µs | `docs/design/RANDOMX_V2_RUST.md:500` | Whether to add a VM pool | x86 dev: 47.75 µs | No | None needed on x86: met with about twice the headroom. Not measured on the floor (BA-G9) |
| RandomX ratio bounds 3.0 and 5.0 | `rust/shekyl-randomx-differential/src/mode_latency.rs:127` | Verification-DoS bound against the C reference | CI runner, cron | Yes, x86 only | BA-I33, BA-G9 |
| FA-6 budgets: 45 s, 20 min, margin 0.20 | `rust/shekyl-crypto-pq/examples/fa6_decap_prefilter_gate.rs:42` | User-facing sync time | floor, 2026-06-08, outcome `fail` | No | BA-G15, BA-T16 |
| Argon2id default: 64 MiB, t = 3 | `rust/shekyl-crypto-pq/src/wallet_envelope.rs:135` | "under ~500 ms on a commodity desktop" | Not on the floor | No | BA-G12, BA-T17 |
| Spend edge ≤ max(2 s, 15 % of proving); open edge ≤ 5 s | `docs/design/WALLET_SIDE_STORE.md:815`, `:816` | Maintainer judgment, stated as such | floor, 2026-09-27, ungraded | No | The FOLLOWUPS row "`WSS-Q1`(b) row 2 is ungraded and row 3 is unrun", BA-T19 |
| Serve-side `MAX_INFLIGHT = 64` | `rust/shekyl-p-serve/src/serve.rs:122` | Nothing: a declared placeholder | Did not bind at ≤ 32 readers on x86 hosts, on the spike's serve loop; on the floor device at N = 64 exactly, one refusal in 6,144 for a requester that reconnects as its last stream closes (`BA-T5` session 2, 2026-10-09) | No | BA-G1, BA-T5, BA-Q4 |
| Fetch-side `MAX_INFLIGHT = 8` | `rust/shekyl-p-fetch/src/client.rs:60` | Largest non-churning width, and floor memory by arithmetic | 2026-09-16; device not recorded; pre-#954 | No | BA-G2, BA-T6 |
| `archival_shard_length_bytes = 3 000 000` | `config/consensus_constants.json:40` | Fetch time and miss rate by size | internal node and floor, pre-#954 | No | BA-G3, BA-T7 |
| `archival_attestation_anchor_lag_blocks = 4` | `config/consensus_constants.json:37` | Fetch span plus skew | internal node, pre-#954 | No | BA-G3, BA-T7 |
| Retry budget, 2 retries; `p_attempt = 0.30` | `docs/completed/ARCHIVAL_SHARD_T_DERIVATION.md:2110`; `rust/shekyl-economics-sim/src/mn_feasibility.rs:410` | The same ladder | internal node, pre-#954 | No | BA-G3, BA-T7 |
| Read capacity, 18 229 pairs per device per epoch | The FOLLOWUPS row "Gate 4/5 participation floor" | One read in flight | floor, 2026-10-03, pre-#954 | No | BA-G1, BA-T5 |
| `CHALLENGE_RESPONSE_BLOCKS = 500` | `rust/shekyl-archival-retention/src/constants.rs:180` | A latency argument | — | No | None needed: ruled as not resting on a measurement (`rust/shekyl-archival-retention/src/constants.rs:137`) |
| Clearnet dial 1.415 s, handshake 1.426 s, gap 1.430 s | `CLEARNET_DIAL_WITHIN_NANOS`, `CLEARNET_HANDSHAKE_WITHIN_NANOS`, `CLEARNET_GAP_WITHIN_NANOS` in `rust/shekyl-transport-layer/src/spans.rs` | Twice a 700 ms path ceiling plus the node-local residual | floor, 2026-09-30, n = 100 | No | BA-G7, BA-T8 |
| Tor dial and shutdown 120 s; Tor gap 37.4 s | `TOR_DIAL_WITHIN_NANOS`, `TOR_GAP_WITHIN_NANOS`, `SHUTDOWN_TIMEOUT_NANOS` in `rust/shekyl-transport-layer/src/spans.rs` | The dial: Tor's own SOCKS timeout. The gap: twice the pooled p99 | measurement host and floor responders, 2026-10-14, n = 189 | No | BA-G7, BA-T8 |
| `workers = 2`, `blocking = 1` | `WORKERS`, `BLOCKING` in `rust/shekyl-transport-layer/src/spans.rs` | A structural floor, pending measurement | Not measured | No | BA-G10, BA-T11 |
| Anonymity-zone transit 1 625 ms; clearnet transit 50 ms | `ANON_ZONE_TRANSIT_ASSUMPTION_MS` and `ADOPTED_TRANSIT_ASSUMPTION_MS` in `rust/shekyl-relay-privacy/src/verify_cost.rs` | Assumptions, declared as such | One stem, n = 1 | No | BA-G8, BA-T9 |
| `ADOPTED_LANE_WAIT = 10 ms`, a term of every relay hop | `ADOPTED_LANE_WAIT` in `rust/shekyl-relay-privacy/src/verify_cost.rs` | The relayed lane's per-offer wait at design-rate arrivals under the processor budget: 9.7 ms at most, rounded up | floor, 2027-01-02, 84 offers per condition ([`rv_q1_floor_pi4_20270101.md`](../benchmarks/rv_q1_floor_pi4_20270101.md)) | No | None needed until the design load or the proof-worker count moves: a test holds both to the reading (`the_lane_wait_names_the_load_and_workers_it_was_read_at`) |
| `CARRIER_WINDOW_WAIT = 2 593 ms`, a term of a clearnet hop the carrier takes | `CARRIER_WINDOW_WAIT` in `rust/shekyl-relay-privacy/src/verify_cost.rs`, from `MEAN_STEM_WINDOW_WAIT_MS` in `rust/shekyl-relay-privacy/src/params/carrier.rs` | A stem's mean wait for the next window, derived from the carrier's cadence; an assumption | Not measured | No | The carrier's test, by shape (`docs/FOLLOWUPS.md`, the row on the embargo's carrier term) |
| `fluff_return_ms = 3 250` | `FLUFF_RETURN` in `rust/shekyl-relay-privacy/src/params.rs` | A simulation on an earlier graph | Simulated | No | BA-G8 |
| `PI4_AES_BYTES_PER_SEC` | `PI4_AES_BYTES_PER_SEC` in `rust/shekyl-relay-privacy/src/verify_cost.rs` | Floor AES throughput | floor, 2026-11-29 (`ba_t10_aes_pi4_20261129T222517Z.txt`); the 2026-08-21 reading is within 0.003 % | No | BA-T10 |
| `P2P_ANON_FAILED_ADDR_FORGET_SECONDS = 240`; `P2P_DEFAULT_SOCKS_CONNECT_TIMEOUT = 45` | `src/cryptonote_config.h` at `63e456fb95` (lines 257 and 196) | Measured recovery and connect behaviour of Tor hidden services (n = 20 and n = 60) | An isolated fleet; inline in [`Q12_D6A_PEER_DISCOVERY_RUN.md`](Q12_D6A_PEER_DISCOVERY_RUN.md) | No | None proposed: they time Tor's protocol, not device work; a Tor version change is the trigger (BA-Q13) |
| Shard-render `FLOOR_TARGETS` | `rust/shekyl-shard-visual/examples/budget_matrix.rs:34` | Twice the worst floor median | floor, 2026-09-06 | x86 smoke only | BA-I32, BA-T18 |
| Write-stall deadline | design only (`docs/design/LV3_CONNECTION_OBJECT.md:30`) | A distribution that does not exist yet | — | No | The design defers the number until samples exist; BA-T8 collects them |
| Clearnet accept-rate bound; inbound ceiling | design only at the pin; the clearnet rates are Assumptions since 2026-10-31 (BA-I79) | Handshake cost per connection; memory and descriptors per peer | floor, 2026-09-26 (handshake) | No | BA-G11; both FOLLOWUPS rows the pin cited are closed (BA-G11) |

**`config/consensus_constants.json`, the remaining keys.** Four of its 28
keys appear above. Of the other 24, two — `archival_failure_window_m` and
`archival_failure_window_n` — are provisional until re-pinned against a
measured outage-duration distribution at the Round-2 testnet gate; that is
an observation of the network, not a cost a benchmark can produce, and none
is proposed. The remaining 22 carry no cost or latency rationale in their
comment field: `fcmp_reference_block_min_age`,
`fcmp_reference_block_max_age`, `ct_type_fcmp_plus_plus_pqc`,
`daa_window_n`, `daa_target_seconds`, `daa_ftl_seconds`, `daa_mtp_window`,
`daa_genesis_difficulty`, `block_weight_long_term_window_blocks`,
`block_weight_short_term_window_blocks`, `archival_bond_floor_atomic`,
`settlement_epoch_blocks`, `max_settlement_epochs_per_emission`,
`max_claim_age_w`, `retention_horizon_blocks`,
`archival_reorg_depth_blocks`, `release_cooldown_epochs`,
`archival_max_holdings_shards`, `bond_duration_base_epochs`,
`bond_duration_age_scale`, `archival_reward_age_weight_milli`,
`segment_leaf_count`. Their owning documents were not each re-read for a
cost argument made outside the comment field (§7).

**Economics and staking simulators.** No document states that a
simulator's turnaround blocks a ruling, and neither crate holds timing code
(`grep -rln 'Instant::now' rust/shekyl-economics-sim rust/shekyl-staking-sim`
returns nothing). No benchmark is proposed.

## 5. Proposed tracked set

What would exist after alignment, if §6 is ruled at its defaults. Owner lanes
are named by subject. Device roles are as §0.

**Protocol common to every T3 row.** A release build whose revision is
stamped in the capture; shipping `RUSTFLAGS` (unset); governor and thermal
state recorded; miner state stated; cache state stated (cold means the page
cache dropped before each arm); `n` stated per cell; where two revisions are
compared, the arms alternate (A, B, A, B) inside one session. The capture
lands under `docs/benchmarks/` with the device named by role, and its
headline figures are appended to one ledger file so that a release can be
compared with the last (BA-Q11).

**Privacy.** Every row runs against synthetic fixtures on a dedicated rig or
over loopback. None adds logging to a node that carries real traffic, and
none records request contents, persona identifiers or per-request timing on
a live node.

| Id | Benchmark | Tier and device | Protocol beyond the common one | Replaces or extends | Owner lane |
| --- | --- | --- | --- | --- | --- |
| **BA-T1** | Pool-admission verify at the modal shape: the door's whole sequence, masks and proof, the hybrid signatures and the lone range proof (BA-Q9; its own PR after #1319, before the cut). **Built 2026-11-09**: `shekyl-verify-cost` `benches/relay_admission_verify_iai.rs`, `crypto_bench_relay_admission_verify` over `door::door_verify` (manifest §11). The signature is `sign_pqc_auth_for_output_with_ml_dsa_seed`, the wallet signer's assembly with a seeded ML-DSA nonce, and `build_door_fixture_with` owns the draw order. CEN-I17's hash derivation is outside the count, since the fixture has no finished transaction | T1, CI runner | gungraun | BA-I10 | relay privacy |
| **BA-T2** | Block-connect verify: `shekyl_chain_rules::form` on a whole block, which is each listed transaction's form, its signatures and its membership proof, then the block's range proofs as one batch. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/block_path_iai.rs`, `crypto_bench_block_form` at four of the shapes of [`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §1.3a.7 (the smallest spend, the input cap, the output cap, bond posts), each block a committed corpus of real spends the validator admitted (manifest §14). The verifier's term of `PB-D1`. The emission-claim shape, whose verification is `validate`'s and needs a store holding a settled epoch, is built by the chain forge (`CF-4b`): `benches/emission_claim_iai.rs` connects the first claim's block on Chain L's first-settled-epoch snapshot, nightly (manifest §15). Owed: the multisig container, which no builder makes yet (`docs/FOLLOWUPS.md`) | T1, CI runner | gungraun over committed blocks: four transactions a block on a pull request whose change reaches the row, and the block at the weight limit (`benches/block_path_full_iai.rs`) every night, compared with the night before | new; subject of BA-I20, whose `block_connect_verify` stays the wall-clock instrument a device runs | chain rules |
| **BA-T3** | Serve one response at three shard sizes from an in-memory store; the work before the first byte at two; the chunked read-and-fold loop beside the one-shot digest at three. **Built 2026-10-06** on the single-pass serve: `shekyl-p-serve` `benches/serve_response_iai.rs`, five `crypto_bench_serve_*` functions (manifest §12; the receipt's FN-DSA hybrid sign in its own cell, `crypto_bench_serve_sign`, so a wire change cannot re-roll the signature's trajectory under the serve cells) | T1, CI runner | gungraun | built (BA-G1) | archival serve |
| **BA-T4** | Verify one fetched shard: delivery digest, hybrid check, content verification once it exists | T1, CI runner | gungraun | new (BA-G2) | archival fetch |
| **BA-T5** | Serve cost per response, **split by phase: read, hash, sign**; CPU and wall-clock by shard size (smallest, `W`, heaviest) and by responses in flight (1, 8, 32, 64). **First run 2026-10-07** on the floor device, daemon resident, two arms: [`ba_t5_serve_floor_device_20261007.md`](../benchmarks/ba_t5_serve_floor_device_20261007.md). Pre-registered pass lines for "can the floor device serve". All four hold on the frames production serves, which are full segments. The fourth (CPU per abandoned request under 5 ms) failed as registered, against a one-leaf frame that production cannot serve; that figure, 8.4 ms, is a projection for any future design that serves short frames. **Session 2, 2026-10-09**, a discovery run by ruling (no pass lines; predictions recorded against measurements): [`ba_t5_serve_floor_device_20261009.md`](../benchmarks/ba_t5_serve_floor_device_20261009.md). N in {8, 16, 32, 64} with the daemon idle, syncing the chain beside the probe, and syncing with the probe at nice 19; time to first byte at one in flight. Serving under sync runs at 70 % of idle throughput with the daemon keeping about a third (31 to 37 %) of its no-serve sync rate; nice 19 gives the daemon 90 to 97 % back at a seventh to a fifth of the serving throughput; throughput flat from N = 16, p99 lateness rising steeply with N (× 2 to × 3 across each of the first two doublings, × 1.1 to × 1.4 across the last); TTFB 0.19 ms p50 idle; one refusal in 6,144 at N = 64. Five of seven predictions held | T3, floor | Loopback, on-disk store, no Tor and no daemon; cold and warm; n ≥ 100 per cell. Two arms in one session, alternating: the two-pass path at `b5e7dbfed5` and option S (BA-Q3). Extends the 2026-10-05 runs (BA-G1), which have no S arm, no phase split beyond the digest, one shard size and at most 8 in flight. Falsifier for S: it recovers under 24 ms of the 78 ms #954 added | new (BA-G1) | archival serve |
| **BA-T6** | Client verify per shard, by shard size | T3, floor | n ≥ 100 per size | new (BA-G2) | archival fetch |
| **BA-T7** | Whole-shard fetch over Tor on the production serve and fetch path: time and miss rate by object size, with and without mining | T3, floor serving and an internal node reading | The size-ladder and one-device protocols already written in [`ARCHIVAL_SHARD_T_DERIVATION.md`](../completed/ARCHIVAL_SHARD_T_DERIVATION.md) §10 | BA-I35, BA-I91 to BA-I95 | archival serve |
| **BA-T8** | P2P span distributions: clearnet dial, handshake, gap on a LAN and a long path; Tor dial; Tor inbound; write-stall samples | T3, floor | n = 100 per leg; each reopen rule evaluated and its verdict recorded | BA-I80 to BA-I88, BA-I106 to BA-I109 | P2P transport |
| **BA-T9** | Tor stem hop: transit and node-local time | T3, floor | The runbook BA-I68; n ≥ 100; each sample mapped to a verify-cost cell | BA-I68 | relay privacy |
| **BA-T10** | The floor verify surface: admission pair by input count and depth, hybrid signature, shipped Bulletproofs+ single and batched, parse, block-budget fill, AES throughput | T3, floor | Criterion, 10 samples per point; includes the depth sweep, so the admission pair's depth cells are measured, not projected (ruled 2026-11-08) | BA-I20, BA-I21, BA-I30, BA-I42, BA-I58, BA-I73, BA-I75, BA-I77 | chain rules, relay privacy |
| **BA-T11** | Timer arm and poll cost, and the thread-budget legs: the smallest worker, blocking and executor counts that meet each duty | T3, floor | Per the FOLLOWUPS row "Run the D5 thread-budget legs once the conditions are pinned"; criterion, 10 samples, for the timer | BA-I19, BA-I90; new (BA-G10) | P2P transport |
| **BA-T12** | Rust `validate` plus store `connect` per block, ordinary and deadline block; with proof verification once it lands | T1 on a CI runner; T3 on the floor | Fixture as BA-I27; the proof-bearing fixture when it exists | BA-I27, BA-I28 | chain rules, daemon store |
| **BA-T13** | IBD wall time, CPU, RSS and disk, LMDB against redb | T3; x86 dev as the design specifies, floor per BA-Q14 | `scripts/bench/drs_bench.py`, conditions-first | BA-I43, BA-I69 to BA-I71 | daemon store |
| **BA-T14** | RandomX per-hash verify and cache derivation | T2 on a CI runner; T3 on the floor | Light mode; 100 samples | BA-I23, BA-I24 | PoW |
| **BA-T15** | Scan one block: `Scanner::scan` plus merge, typical and worst case | T1, CI runner | gungraun | BA-I4, BA-I15, BA-I18 | wallet engine |
| **BA-T16** | Scan rate: the FA-6 incremental and restore scenarios | T3, floor | Shipping flags; the scenarios of [`FA-6_VIEW_TAG_ML_KEM.md`](FA-6_VIEW_TAG_ML_KEM.md) §8 | BA-I17, BA-I41, BA-I72 | wallet engine |
| **BA-T17** | Wallet open: the KAT profile under gungraun with the default parameters pinned by assertion; the default profile timed | T1 on a CI runner; T3 on the floor | A populated, production-shaped ledger | BA-I3 | wallet engine |
| **BA-T18** | Shard render matrix | T3, floor; the x86 smoke stays in CI | The matrix of BA-I32; triggered as the FOLLOWUPS row "Shard-visual floor re-run trigger" states | BA-I32, BA-I51, BA-I89 | shard visual |
| **BA-T19** | Wallet proving-state edges: spend-time replay against proving, open-time refetch | T3, floor | [`WSS_Q1B_BENCH_SPEC.md`](WSS_Q1B_BENCH_SPEC.md) | BA-I34, BA-I45, BA-I96 to BA-I103 | wallet-side store |
| **BA-T20** | Transfer build: Bulletproofs+ prove, hybrid sign through the production entry, FCMP++ prove at 1 and 2 inputs; `sign_transaction` end to end | T1 on a CI runner for the components; T3 on the floor end to end | Seeded fixtures | BA-I5 | wallet engine |
| **BA-T21** | Wallet ledger round-trip at 100 / 1 000 / 10 000 production-shaped transfers | T1, CI runner | gungraun | BA-I1 | wallet engine |
| **BA-T22** | Merge-time handle projection | T1, CI runner | as today | BA-I9 | wallet engine |
| **BA-T23** | GUI wallet: startup to usable, send flow from confirm to submitted, sync-progress overhead, shard render | T3, an x86 desktop until BA-Q15 rules the device | Cold and warm start, n ≥ 10 each, a synthetic wallet against a local regtest daemon; report only, no threshold | new (BA-G14) | GUI wallet |
| **BA-T24** | Transport handshake and AEAD. **Per-PR arm built 2026-11-12**: `shekyl-p2p-transport` `benches/c5_iai.rs`, eight `crypto_bench_noise_*` functions (manifest §17): the handshake a step a row, one record of the interim framer and one window on the raw direction sealed and opened, one rekey. The window size is not ruled, so the window rows are step 7's nine candidates | T1 on a CI runner, which also compiles the `c5-bench` seam there; T3 on the floor | gungraun on a pull request whose change reaches the row; criterion (`benches/c5.rs`) on the floor | BA-I22, BA-I79, BA-I120 | P2P transport |
| **BA-T25** | Inbound connection cost: RSS and descriptors per peer, startup peak | T3, floor | The FOLLOWUPS row it followed ("`--in-peers` resolves to `UINT32_MAX` at the shipped default") was closed 2026-10-14 (BA-I29); the open row on this rig is "The inbound-cost rig has an unexplained ceiling at 119 of 128 requested peers" | BA-I29 | P2P transport |
| **BA-T26** | Per-refresh ledger snapshot at 1 000 / 10 000 / 50 000 transfers | T2, CI runner | Criterion | BA-I14 | wallet engine |
| **BA-T27** | RandomX Rust-to-C latency ratio, typical and adversarial | Gated on a CI runner by exception (BA-Q22); daily and weekly cron | As `rust/shekyl-randomx-differential` runs it today | BA-I33, BA-I52, BA-I53 | PoW |
| **BA-T28** | The engine-trait hot paths the trait spec names: `balance` and its body (`synced_height`'s row is retired, BA-I6), `account_public_address` through the actor handle, `base_emission_at`, `parameters_snapshot` (key dispatch's row is retired, BA-I8) | T1, CI runner | gungraun; the thresholds `scripts/bench/compare.py` already routes | BA-I2, BA-I7, BA-I11, BA-I12, BA-I13 | wallet engine |
| **BA-T29** | Multisig intent and envelope operations | T2, CI runner | Criterion | BA-I16 | wallet engine |
| **BA-T30** | A block producer's reader: completing one won block's challenge reads inside `W₂` — about 117 whole-shard reads at the sim's mean, 156 at 30 % dropout — and the sustained rate at a hashrate share (about 290 KB/s at a tenth) | T3 protocol on a **mining-class box**, not the floor: the load is a producer's, and the floor device essentially never produces. Measured, not gated (`SCS-P10`, ruled 2026-10-07) | Readers against real serving personas over Tor, the reads spread at random across `W₂`; completion share and time per won block at 1, 5 and 50 won blocks per window; `n` stated. The count rule it would inform is provisional | none yet: the reader is built (`SO-D12` increment 4c, [`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.11), and no run has measured it | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §12) |
| **BA-T31** | The share of challenge draws left unread after the witness's three reads at hour-scale spacing (`x`), with the first-read failure (`p`) and the conditional rate `c = x / p`. The failure window `(11, 13)` clears the per-archiver false-slash budget when `x ≤ 0.2076`; at `p = 0.30` that is `c ≤ 0.692`. `c` is not the mixture weight `ρ` of the specification's table: `ρ = (c − p²) / (1 − p²)` | T3 protocol, against serving personas over Tor, the requester on any always-on box; the serving side on the floor device | Each sample is three whole reads of one shard through the shared fetch path as `SF-D3` rules it (fresh SOCKS credentials per read, so a rendezvous circuit per read; no isolation flags), each read with a fresh nonce, a later read made only when the one before ended stall-class. Every read is on a new circuit through the same entry guard, which is the dependence `ρ` stands for. One arm per spacing between consecutive reads: seconds (the control the one-read calibration rests on), 1 h, 4 h, 8 h. A multi-day series that includes a bad day. Reported per arm: `p`, `x`, `c`, each with its interval and `n`; and failures **per serving host as well as per read**, since one persona serves all its shards from one host and the per-archiver figure assumes they fail independently. Two additions for `SF-D3` as ruled 2026-10-07: (a) confirm the onion descriptor cache is shared across SOCKS credentials, so a read with new credentials does not refetch the descriptor — confirmed for Tor 0.4.9.11 on 2026-10-07, six runs, no descriptor fetch under new credentials ([`sfd3_read_isolation_20261007.md`](../benchmarks/sfd3_read_isolation_20261007.md)); the first read of a persona is not covered; (b) a run against a proof-of-work-enabled onion under load, recording the cost per read (circuit setup time, effort paid) and the failure rate | none: the W₂ size ladder measured single reads, never a re-read at this spacing | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §5, §12; `ESR-11`, sim plan §5.15) |
| **BA-T32** | The settlement walk of one epoch: for every pair with an issued draw, read its list, hash each draw into the integrity digest, select the three counted draws and write the row; with the re-walk of `D`. All in the one block that settles the epoch | T3 on the **floor device**: it runs inside connect on every node | Wall time at maturity (324,000 pairs, the sim's draws per block) at 0, 10 and 30 % producer dropout; against the block interval | none: no settlement writer is wired. The urn's full-epoch replay, 1.09 s for 972,000 draws on a development host, is the nearest figure and is not this one | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.3, §9.5) |
| **BA-T33** | One nested sign and one nested verify under hybrid scheme 3, Ed25519 + FN-DSA-1024, with seeded key generation beside them. **T1 arm built 2026-10-09**: `shekyl-crypto-pq` `benches/fn_dsa_hybrid_iai.rs`, two `crypto_bench_fn_dsa_hybrid_*` functions (manifest §13); a third, `crypto_bench_fn_dsa_hybrid_sign_held`, added 2026-10-12 for the key held across signatures ([`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) `FND-4`). **T3 arm run 2026-10-15** on the floor device (BA-I113), with `examples/fn_dsa_stack_ladder.rs` for the stack and a persona-slot arm in the criterion bench | T1 on a CI runner, as a drift signal for the x86 path. T3 on the **floor device** for the figures: signing is hardware floating point, and x86 dispatches to AVX2 code the floor never runs | Criterion `fn_dsa_hybrid` on the floor: sign through the production entry (rejection sampling, so the distribution and not a point), verify, key generation. The stack a sign needs on the device, by the ladder that found 256 KiB for an optimized build on x86_64 ([`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md) `FND-4`) | none: the scheme is new (BA-I105) | archival serve credit ([`FN_DSA_HYBRID.md`](FN_DSA_HYBRID.md)) |
| **BA-T34** | The walk back that rebuilds one epoch's drawable set from tip: every bond record, the Release journal and the slash log above `h_open(E)`, each event undone, the set emitted and digested (`drawable_epoch_walked_back`, `DrawableEpoch::digest`). It runs at every settlement and, from `SO-D12` increment 3, on a cache rebuild after a restart or a reorg across `h_open(E)` | T3 on the **floor device**: the settlement's runs inside connect on every node | Wall time against the records at maturity (324,000 pairs) and against churn: 0, 1 and 10 % of the bonds releasing or slashed between the open and the settlement. Measured, not gated (`ARCHIVAL_SETTLEMENT_SO_D8_PROPOSAL.md` §7.4, "Cost") | none: built 2026-10-17 (`ARCHIVAL_SETTLEMENT_WRITER.md` §16.10) with no figure; BA-T32 times the settlement block that contains it | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §9.5) |
| **BA-T35** | The `0x0C` commitment drawn inside the block-template writer: one hybrid scheme-3 witness key and a seed generated per template, kept in the producer's witness ring in the Rust node (`SO-D12` increment 4c) and by nothing on the C++ template's FFI path (increment 1) | T3 on the **floor device**: a miner pays it per template | Time per call, and per template at the 2 to 11 calls a template makes; against the template interval. Measured, not gated | BA-I113's seeded key generation on the floor, 45.7 ms a call, is the nearest figure: 91 to 503 ms a template at 2 to 11 calls, before the seed and the commitment. About 6 ms a call on a development host, not recorded as a dated run | the block template ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.8) |
| **BA-T36** | The RPC channel's `hybridXK` handshake: each step on each side, a stranger's message 1, and one record sealed and opened at each response class (RT-P6, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §9). From 2026-10-20 a stranger's message 1 is measured with mac1 in place: honest, a broken tag under a valid mac1, and no bundle. `rust/shekyl-rpc-channel/examples/rt_p6_handshake_cost.rs` | T3 on the **floor device**, one core pinned | Registered before each run; wall and thread-CPU clocks; nearest-rank percentiles (`scripts/bench/rt_p6_summary.py`). Measured 2026-10-19 ([`rt_p6_handshake_cost_20261018.md`](../benchmarks/rt_p6_handshake_cost_20261018.md)); the stranger re-measured with mac1 on 2026-10-20 in [`rt_p6_mac1_stranger_20261020.md`](../benchmarks/rt_p6_mac1_stranger_20261020.md): 34.1 µs at the 99th percentile without the bundle, and the daemon's handshake 2,163.8 µs. Read again at rustc 1.97.1 on 2026-12-24, on RT-P10's claim and a second floor device ([`rt_p10_tunnel_pool_load_20261211.md`](../benchmarks/rt_p10_tunnel_pool_load_20261211.md), Results): 2,418.3 µs, which `HANDSHAKE_DAEMON_CPU_NANOS` carries | new | RPC channel |
| **BA-T37** | The RPC channel's `hybridXK` handshake on a real network leg: one TCP connection per sample from the development workstation to a daemon role on the floor device, through Tor to a temporary onion service (a circuit per connection) and directly over the LAN, each message stamped on both sides, the daemon's clock from `accept` (RT-P9, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §9). `rust/shekyl-rpc-channel/examples/rt_p9_handshake_round_trips.rs` | T3 on the **floor device** as the daemon; the client off the device | Registered before the run ([`rt_p9_handshake_round_trips_20261020.md`](../benchmarks/rt_p9_handshake_round_trips_20261020.md)); 300 connections a leg; nearest-rank percentiles; each deadline is twice the onion leg's 99th percentile from `accept`, rounded up to a whole second. Run 2026-10-20, attempt 2: onion p99 from `accept` 1,803.4 ms to message 1 and 5,231.9 ms to the first record opened, hence `MESSAGE1_DEADLINE` 4 s and `HANDSHAKE_DEADLINE` 11 s; LAN 0.7 and 8.6 ms. Attempt 1 void: the client looped on the LAN without pause and the budget dropped part of it | new | RPC channel |
| **BA-T38** | The count's per-block reads: up to `W₂` `archival_block_draws` rows on every connect, and a drawable-set rebuild when the memo misses (a restart, or a third fork of the opening block). The rebuild at maturity is BA-T34's subject; this row is the row reads | T3 on the **floor device**: both run inside connect on every node | Wall time of `W₂` draw-row reads at genesis `W₂` (500) and of one memo miss at maturity (324,000 pairs), beside a connect that hits. Measured, not gated | none yet (`SO-D12` increment 3). BA-T34 owns the walk's maturity figure | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §4.3) |
| **BA-T39** | The bundle producer's per-block cost in the daemon: the ring's match of the blocks near the tip (one recorded block's read and its `0x0C` parse per height, `CANDIDATE_DEPTH` + 1 heights a wake), the selection of a mined block's draws (`draw_targets` on the connector), and the read plan (`SO-D12` increment 4c) | T3 on the **floor device**: a mining node pays it every block, and the floor device is the stated minimum (rule 176) even if it rarely mines | Wall time per wake with an empty ring and with `MAX_CANDIDATES`; the derivation at `count(h)` 1, 10 and the count cap; the plan per draw. Measured, not gated; the reads themselves are BA-T30's | none yet: built 2026-10-25 ([`ARCHIVAL_SETTLEMENT_WRITER.md`](ARCHIVAL_SETTLEMENT_WRITER.md) §16.11) with no figure | archival serve credit ([`ARCHIVAL_SERVE_CREDIT_SPEC.md`](ARCHIVAL_SERVE_CREDIT_SPEC.md) §5.3) |
| **BA-T40** | What one bounded RPC hash costs on the floor device, and whether a longer hashing blob is a second hash (RT-W10, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §6.3). `rust/shekyl-pow-randomx/examples/rt_w10_request_cost.rs` times `compute_hash` at 136 bytes and at 33,000,128 bytes; the coinbase and pruned-parse series are recorded and do not set a span | T3 on the **floor device**, one core pinned, the standing daemon left up | Registered before the run ([`rt_w10_request_cost_20261102.md`](../benchmarks/rt_w10_request_cost_20261102.md)); thread-CPU nearest-rank 99th percentile; n = 100. Run 2026-11-03 at `3d0bf6844c`: header 1,290,885,199 ns, the 33 MB blob 1.089 times that, so one hashing blob is one hash. Re-run 2026-11-29 on the floor of record at `4c495163aa`, with the RandomX rounding fix, both builds compiled on the device: header 1,337,826,433 ns, 14.2 % above the same session's 1,171,661,242 ns before the fix ([`rt_w10_hash_series_20261129.md`](../benchmarks/rt_w10_hash_series_20261129.md)); cross-built, the same source costs +3.8 % there. Re-run 2026-12-05 on the floor of record at `c4f05e4be0`, rustc 1.97.1: header 1,334,831,554 ns compiled on the device (−0.2 % from 1.94.0), 1,316,699,272 ns cross-built ([`rt_w10_hash_series_20261205.md`](../benchmarks/rt_w10_hash_series_20261205.md)). `HASH_CPU_NANOS` carries the on-device header figure. A 1.5 GHz test device, not the floor, read 1,526,655,460 ns at `2d5f7e1367` the day before, 3.1 % above its 1,480,596,442 ns ([`rt_w10_hash_series_20261128.md`](../benchmarks/rt_w10_hash_series_20261128.md)) | new | RPC channel |
| **BA-T41** | The store's share of a block: `validate` over the write batch's view with `connect` and the commit, at production durability; one pop and its commit; and three reads a wallet or a syncing peer issues (one block by height, a run of 64 header records, a run of 8 curve-tree leaves). **Built 2026-11-12**: `shekyl-chain-ingest` `benches/block_path_iai.rs`, `crypto_bench_block_connect`, `crypto_bench_block_pop` and three `crypto_bench_store_read_*` functions, over the same committed blocks as BA-T2 (manifest §15). `PB-D1s` ([`DAEMON_REDB_STORE.md`](DAEMON_REDB_STORE.md) §1.3a: the connect and the commit, verification excluded) is inside the connect row's count, beside the view-bound verification it cannot be counted without | T1, CI runner. `PB-D1s`' milliseconds are a release cut's, on the two devices | gungraun; blocks of four real spends on a pull request whose change reaches the row, and the blocks at the weight limit (`benches/block_path_full_iai.rs`) every night, compared with the night before | new: no store path had a gated row | daemon store |
| **BA-T42** | One block header's proof-of-work verification: `compute_hash` over a prepared cache on a header-sized blob, the call the production substrate's `longhash` makes for every connected block. **Built 2026-11-12**: `shekyl-pow-randomx` `benches/verify_header_iai.rs`, `crypto_bench_randomx_verify_header` (manifest §16). The proof-of-work term of `PB-D1` and `PB-D2` | T1, CI runner, as a drift signal for the x86 path. The floor's figure is BA-T40's and the Rust-to-C ratio BA-T27's | gungraun; the cache is derived outside the count | BA-I52 and BA-I53 time the Rust-to-C ratio on a cron; neither is a per-PR count of the hash | PoW |
| **BA-T43** | One ingest step before `form`: the router's placement of an arriving block and the claims `form` is handed for it, read off the store. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/block_path_iai.rs`, `crypto_bench_ingest_route` (manifest §17) | T1, CI runner | gungraun; the block-path driver's store and fixture | new | daemon store |
| **BA-T44** | A peer's block request served: `serve_bodies` for eight blocks, the sync owner's answer to command 2013. Any peer can ask it, so the row is a denial-of-service surface's cost. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/serve_bodies_iai.rs`, `crypto_bench_sync_serve_bodies` (manifest §17) | T1, CI runner | gungraun; every body held and inside the byte budget | new | chain sync |
| **BA-T45** | One inbound body response: its payload decoded and checked against the request. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/bodies_decode_iai.rs`, `crypto_bench_levin_bodies_decode` (manifest §17), whose setup builds the payload directly. The frame-read function is retired with the bucket reader (2026-12-25; `replaced_by`: the CPU test of many small cells that `WSZ-1` owes, run at `WSZ-8` step 5) | T1, CI runner | gungraun; the frame is the one BA-T44's serve produces | new: `shekyl-levin` had no bench | P2P wire |
| **BA-T46** | One block template built over the design load's transaction. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/block_template_iai.rs`, `crypto_bench_block_template_build` (manifest §17), over the 28 2-in/2-out spends one block admits at the genesis median (the design load names 30) | T1, CI runner | gungraun; a committed listing | BA-T35 is the `0x0C` commitment's floor cost, not the template's | block producer |
| **BA-T47** | A wallet's block read: the RPC's `block_list` over the store facts for eight heights, read and serialized into the reply. **Built 2026-11-12**: `shekyl-chain-ingest` `benches/wallet_block_read_iai.rs`, `crypto_bench_rpc_block_list` (manifest §17) | T1, CI runner | gungraun; the block-path driver's store | new | daemon RPC |
| **BA-T48** | The pool owner's relayed lane at the design load: the committed design-load block's 2-in/2-out spends offered at once by as many peers, each answer timed; the last one's wait is the lane's (`POOL_OWNER_ROUND.md` A6, the term `RV-Q1`'s derivation takes), at each proof-worker count from two to the device's cores, with the block pipeline idle and busy. **Harness 2026-11-30**: `shekyl-chain-ingest` `src/pool_owner_floor_tests.rs` (`#[ignore]`d) | T3 on the **floor device**: the relayed lane's wait and the proof worker count are work times (rule 176) | wall time per answer, one burst a cell; the owner's threads by name for the A7 table | `PROOF_WORKERS` is chosen from these figures | pool owner |
| **BA-T49** | The maximum block weight's link input (December 7 ruling). Rick named the floor on 2026-12-21: ordinary home broadband, Tor-only. The economics sim lane derives the smallest of the burst, sustained, catch-up and storage bounds. The run is registered in [the floor run sheet §14](../benchmarks/FLOOR_RUN_SHEET.md#14-the-floor-link-ba-t49) and awaits capture | T3 on the **floor device** on its residential line | at least three days at spread hours, three or more onion peers, each block size cold and compact with 1% and 10% missing. Record both directions, rate distributions, per-hop time and observed time to switch peers | new: CS-Q11 timed body responses on a different link | economics sim |
| **BA-T50** | The managed Tor after a wake (`TSR-M17`, `TOR_SUPERVISOR.md` §10; the wake rule of 2026-12-05): from the wake to the first `HS_DESC UPLOAD` of a round Tor begins by itself, with the onion published and reachable before the sleep, after a short sleep and after one longer than the descriptor's lifetime (3 h), where the consensus is stale and the introduction points are new. Sets `Policy::wake_floor` (`tor_wake_floor_ns`), twice the worst time, the wait the overdue check gives Tor before it publishes again. **Run 2026-12-11 as a freeze** (Rick, 2026-12-10: the floor device offers no sleep state, so the daemon and its Tor are stopped and the node's link is taken down for the sleep's length): 75.646 s after 11,400 s, one wake; the short leg gave no reading (`docs/benchmarks/tor_wake_floor_20261211.md`) | T3 on the **floor device** | seconds from the wake to the round's first upload, n ≥ 5 wakes a leg (short sleep, sleep past the lifetime), the worst of each | new: no wake was timed before | Tor |
| **BA-T51** | The tunnel's pool under load (RT-P10, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §8, §13): open-loop requests through `shekyl-rpc-tunnel` on a client host to a regtest daemon on the floor device, one loopback connection per request, at stepped rates to the knee, with a two-key arm, a churn series, bursts, and held strangers with an enrolled probe; each session the tunnel opens is counted by a forwarder between it and the daemon. `rust/shekyl-rpc-tunnel/examples/rt_p10_tunnel_load.rs` | T3 on the **floor device** as the daemon; the tunnels and the driver on a build VM | Registered before the run ([`rt_p10_tunnel_pool_load_20261211.md`](../benchmarks/rt_p10_tunnel_pool_load_20261211.md)); nearest-rank percentiles and five ruled pass lines (`scripts/bench/rt_p10_summary.py`) on `SESSIONS_PER_CLIENT` and `EXTRA_SESSION_IDLE`; the stranger step's memory and descriptors were the input, and the default was derived from them (`RPC_CHANNEL.md` §6.3). **Registered 2026-12-11; run 2026-12-24**, results in the record | new | RPC channel |
| **BA-T52** | The link layer's deadlines ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §5, "Clocks"; `WSZ-8` step 5): the time from a message's first cell to its second and to its last, by declared length, on sessions that carry cells, over the managed Tor and over clearnet. Open messages take byte-fair turns on a link (`WSZ-7`), and a link carries at most N = K + R at once, so the run keeps N open: the K commands a peer may start and R replies. Sets `DEADLINE_ALLOWANCE`; both deadlines are derived from it, `LINK_FLOOR_RATE` and N (amended 2026-12-22). `LINK_FLOOR_RATE`, the link's rate, is not set here: one reading of the "after" run sets it (`BA-T58`; Rick, 2026-12-25). The run checks R, `REQUEST_TABLE_CAPACITY`, against what the owners keep awaiting. The condition is Rick's, 2026-12-06: an honest Tor peer passes. **Registered 2026-12-21, not built**; it waits for the session on cells (`WSZ-8` step 3) | T3 on the **floor device**, with the platform tests | seconds to a message's second cell and to its last, with N messages open, over Tor and clearnet | CS-Q11 timed whole responses, each alone on its stream; `CBS-E1`'s floor rate is what an idle link carries, not what one can | link layer |
| **BA-T53** | How long a healthy onion leg delivers nothing (RT-P11, [`RPC_CHANNEL.md`](RPC_CHANNEL.md) §10, `RT-O38`): a node role on the floor device behind a temporary onion service seals one progress record each `PROGRESS_INTERVAL` while it holds a call, and each of four client hosts stamps every arrival below its record stream; calls held for the longest limit a method has, and the first silence for a submission and for the largest ordinary request. `rust/shekyl-rpc-stream/examples/rt_p11_progress_gaps.rs` | T3 on the **floor device** as the node role; the clients on a build VM and three hosts on other continents | Registered before the run ([`rt_p11_progress_gaps_20261221.md`](../benchmarks/rt_p11_progress_gaps_20261221.md)); `PROGRESS_MISSED` is the longer of the longest first silence and the longest later gap, plus one `PROGRESS_INTERVAL`, by the rule §10 fixed before the run (`scripts/bench/rt_p11_summary.py`); an arm with fewer than 90 % of its samples answered voids the attempt. **Run 2026-12-23: void by its own gate, two of the gaps arm's sixteen samples having lost their Tor circuits; the maintainer accepted the run and kept `PROGRESS_MISSED` at 90 s with no third attempt (Rick, 2026-12-23). The answered samples' longest silence was 47.7 s, a first silence; the rule would have given 78 s** | new | RPC channel |
| **BA-T54** | The serve target's room ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §2, `SH-11`): how long a sender with a 64 KiB send buffer waits for room while its peer reads 5,000 bytes a second, over a Unix stream socket and over TCP loopback, and how many bytes the peer reads between one report of room and the next; and whether the pinned Tor takes a Unix socket as an `ADD_ONION` target and carries a fetch to it. `docs/benchmarks/serve_target_room_20261224_captures/sndroom3.py`, `onion_unix_target.py`, `onion_unix_target_win.py` | A design probe, not a tier: a build VM and the development box (Linux), the estate's Mac, a Windows 11 development machine | Not registered before the run and no gate: nothing is derived from it, and the stall rule's constants are unchanged ([`serve_target_room_20261224.md`](../benchmarks/serve_target_room_20261224.md)). **Run 2026-12-24: over the Unix socket the longest wait was 26.2 s on Linux, 11.9 s on macOS and 13.2 s on Windows, against the 30 s stall bound; over TCP loopback 25.7 s on Linux, 104.6 s on macOS and 213.8 s on Windows. Tor 0.4.9.18 answered `250` and carried the fetch on Linux and macOS; the Windows Tor answered `250` to the port line, uploaded the descriptor, and did not connect to the socket ("unsupported on this platform. Ignoring it."), so the fetch failed** | new | Serving host |
| **BA-T55** | The Windows serve target's peer ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §4.2, `SH-14`): whether a loopback TCP listener learns at accept which process owns the other end (`GetExtendedTcpTable`), without elevation, for a child it launched, a process it did not, a closed or dead client, and a connection from the pinned Tor to a TCP onion target; and one lookup's time. `docs/benchmarks/serve_target_windows_owner_20261224_captures/tcp_owner.py`, `run_owner.ps1` | A design probe, not a tier: a Windows 11 development machine, a user account; and an estate Windows host, the built-in service account `LocalService` | Not registered before the run and no gate: no constant is derived from it ([`serve_target_windows_owner_20261224.md`](../benchmarks/serve_target_windows_owner_20261224.md)). **Run 2026-12-24: the owning process is the child's 200 times in 200, another process is told apart, a dead client has no row, and the pinned Tor's connection to the target is owned by the launched `tor.exe` three times in three; one lookup took 0.958 ms at the median and 1.924 ms at most. Run 2026-12-25 under `LocalService`, not elevated: the same, a process of another account told apart, and the pinned Tor's connection owned by the launched `tor.exe` three times in three; one lookup 1.403 ms at the median and 10.741 ms at most. `SH-14` closed on it (Rick, 2026-12-25). Not run: the staking service's own account, which its Windows install test runs once it is named** | new | Serving host |
| **BA-T56** | The serve target's close ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §5.3; [`REQUESTER_PROGRESS.md`](REQUESTER_PROGRESS.md) §3.10): how much of a response the requester gets when the server closes with unread bytes, or bytes arrive after its close, over TCP loopback and a Unix stream socket, with the two ends alone and through the pinned Tor, and on FreeBSD through its packaged Tor; and the room probe of BA-T54 on FreeBSD. `docs/benchmarks/serve_target_close_20261224_captures/unix_close.py`, `unix_close_wait.py`, `unix_close_hold.py` | A design probe, not a tier: a build VM (Linux x86_64), the estate's Mac (arm64) and the estate's FreeBSD host | Not registered before the run and no gate: no constant is derived from it ([`serve_target_close_20261224.md`](../benchmarks/serve_target_close_20261224.md), [`serve_target_freebsd_tor_20261225.md`](../benchmarks/serve_target_freebsd_tor_20261225.md)). **Run 2026-12-24: behind the pinned Tor a Unix target closed with unread bytes lost the end of the response in 10 requests of 10 (1,120 bytes) and 5 of 10 (1 MiB), and with a 2 s drain in none; bytes the requester sent after the stream had ended cost it the end of the body (0 of 10 whole with 262,144 bytes unread, on either transport, even with the server reading on), and a stream kept open until those bytes were read lost nothing (10 of 10). On macOS, through its pinned Tor, the Unix target lost nothing in any case and neither did the late bytes: both losses are Linux's. With the two ends alone the Unix socket lost nothing on any of the three. FreeBSD's longest wait for room was 0.9 s over the Unix socket. Run 2026-12-25 on FreeBSD through its packaged Tor 0.4.9.13: the tor connected to the Unix-socket target and carried the fetch, every request that sent nothing after its request was whole (10 of 10 in each arm), a close with unread bytes lost nothing on either target, and bytes sent after the stream had ended cost the end of the body once in 10 (Unix target, plain close, 262,144 bytes unread)** | new | Serving host |
| **BA-T57** | The daemon's resident memory with the pool at its limit (Rick, 2026-12-24: the relay's memory is measured, not set). The node-wide sum: the relay's held bytes, one copy of each relayed transaction ([`DAEMON_RELAY_PRIVACY.md`](DAEMON_RELAY_PRIVACY.md) §12.12); the pool's parsed transactions, to its weight limit (`shekyl_mempool::Limits::of_block_limit`); and each session's send bound and receive share ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §8, `WSZ-4`) across the session ceiling. **Registered 2026-12-24, not built** | T3 on the **floor device**, under a 4 GiB memory limit (rule 176, item 5), the limit recorded beside the figure | a daemon at the session ceiling with its pool filled to the limit by relayed transactions; resident and high-water resident memory, at the genesis block weight limit and at the maximum | `BA-I29` reads resident memory by inbound peer count with an empty pool | link layer |
| **BA-T58** | The send scheduler's figures ([`LINK_LAYER_LAYOUT.md`](LINK_LAYER_LAYOUT.md) §8; `WSZ-7`, amended 2026-12-24): the texture run repeated on the new wire (`WSZ-8` step 6), a watcher's own-against-other test per connector at 0.1 s, 1 s and 10 s (`CBS-E5`), with the cost of one cell length on the floor device from the CPU and platform tests (`WSZ-8` step 5). Judges `SEND_CELL_LEN`, `START_RATE` and `DOUBLING`; `A_MAX` is derived from them. One reading of the run sets `LINK_FLOOR_RATE` (Rick, 2026-12-25): sustained per-session throughput on onion sessions, from the cell walker's record. Read from the receiving node's lines, on the no-pace build, while the sender has a backlog: a paced or idle session reads this node's own pace, not the circuit. Several cells from one socket read carry nearly the same time, so the rate is taken over many reads (Rick, 2026-12-25). The figure is set from that reading or confirmed at 8 KiB/s. Its list also carries a reading on encrypted clearnet with the stem carrier off, and block propagation time, read beside the watcher's figures at each starting rate tried, one of them no pace at all; the goal is no more than about 2 % of the block time across the network for a full block's announcement (Rick, 2026-12-24). The floor device is one of the run's senders, so shape is shown not to depend on hardware (Rick, 2026-12-24). Registered 2026-12-24. **Amended 2026-12-28** (Rick's cover brief of 2026-12-27, Part 3): narrowed to one 48-hour stagenet run of two builds of one `dev` commit, `paced` and `unpaced` (same-size cells and turns, no pace), swapped at 24 hours on four measuring nodes in the default setup, read on Tor's connections to its guards and on clearnet; registered in [`ba_t58_cover_reading_20261228.md`](../benchmarks/ba_t58_cover_reading_20261228.md). **Run, read and ruled:** run 2026-12-30 to 2027-01-01 and read in that record. **Ruled 2027-01-01 (Rick):** the send pace is removed on every connector, and `START_RATE`, `DOUBLING` and `A_MAX` with it; `SEND_CELL_LEN` is left to `BA-T59`. **Ruled 2027-01-02 (Rick):** `LINK_FLOOR_RATE` is confirmed at 8 KiB/s on this run's reading: the lowest run read 14,191 B/s, on healthy links between two hosts. `BA-T52` still tests slow links. The stem carrier was off in both builds, so this run did not judge it; it is not deleted, and its test on nodes with Tor off is registered on its own (`COVER_BY_SHAPE.md` `CBS-E5`) | T3 on the **floor device** and the fleet | the watcher's separation of sends from other traffic at each window; seconds a hop for a block announcement; bytes a second one onion session sustains | `CBS-E1`'s "before" reading on the earlier wire ([`cbs_e1_link_texture_20261120.md`](../benchmarks/cbs_e1_link_texture_20261120.md)) | link layer |
| **BA-T59** | The cost of many small cells (`WSZ-1`, provisional until it; [`WIRE_SIZE_SYSTEM.md`](WIRE_SIZE_SYSTEM.md); run at `WSZ-8` step 5; Rick, 2026-12-25): the CPU a node spends cutting a stream of messages into cells and reading it back, header and record per cell, at the cell lengths the texture run suggests, `SEND_CELL_LEN` among them, on clearnet's Noise records and on Tor. It clears `WSZ-1`'s provisional mark, and gives `BA-T58` the cost of one cell length. **Registered 2026-12-25, not built**; it waits for the built layer (`WSZ-8` step 5) | T3 on the **floor device** | CPU time per megabyte sent and per megabyte received at each cell length, cells and records together | Replaces `crypto_bench_levin_frame_read`, retired 2026-12-25 with the bucket reader it timed (`BA-I117`): no session reads a frame | link layer |
| **BA-T60** | The Windows holder's slow fetches ([`REQUESTER_PROGRESS.md`](REQUESTER_PROGRESS.md) §8 item 1, the gate for `RQP-Q3`; Rick, 2026-12-26): whole-shard fetches through real Tor from a build VM against a Windows holder, at paces of 5,000, 10,000, 20,000 and 70,000 bytes a second and unthrottled; for each pace the holder's `stall_cuts` and `whole_response_cuts` before and after, and what the requester saw (whole or cut, at what byte and time). `rust/shekyl-p-loopback/tests/serve_pace/` (`serve_pace_holder`: production's `PersonaServingHost` launching the pinned Tor, a full-size shard of 300 transactions and `W` bytes of good in a real body store, the ephemeral test signer, a fixed daemon tip; `serve_pace_requester`: production's `PFetchClient` at `Timeouts::DEFAULT`; the pace is a loopback relay in front of the requester's Tor that waits one step after each response write, ten steps a second, and does not bank a silence, with a 16,384-byte receive buffer asked on its socket to Tor; `longest_gap` starts at the first response byte, after the SOCKS replies) | A design probe, not a tier: the estate's Windows host as the holder (its node running and untouched), a build VM as the requester, each Tor the pinned one | Registered before the run (2026-12-26). The arms run one after another, the control first; each is 12 fetches, three at a time, each on its own circuit. The totals are read before an arm and again at least 35 s after its last fetch ends, and the holder is one process for the whole run. A fetch is **whole** (the client verified the shard), **cut at the holder** (the arm's `stall_cuts` or `whole_response_cuts` moved for it) or **lost in transit** (the client failed and neither total moved). An arm stands when at least ten of its fetches are whole or cut at the holder; a lost fetch is run again, never counted. The control is all whole with neither total moving, or the harness is fixed and the run starts again. Expected: a response body is 3,002,859 bytes (a 3,001,503-byte frame and the 1,356-byte envelope), so 5,000 bytes a second cannot finish it inside 600 s, and that arm is cut whichever rule ends it first; 70,000 sits on the derived edge (2,097,152 bytes in 30 s, 69,905 bytes a second), so a split there is a result, not a fault ([`serve_pace_windows_20261226.md`](../benchmarks/serve_pace_windows_20261226.md)). **Run 2026-12-26 at #2087 `bf14fa3b6d`, every arm stood: whole 12, 12, 10, 5 and 2 of 12 unthrottled and at 70,000, 20,000, 10,000 and 5,000 bytes a second; the rest cut at the holder by the stall rule (`stall_cuts` 0, 0, 2, 7, 10), `whole_response_cuts` 0 throughout, none lost in transit; one 20,000 cut was a circuit that stopped moving. The holder wrote about 2.9 MB into Tor in a fetch's first 20 s, its next write found no room for 30 s, and the rule ended it 37 to 62 s in; the requester went on reading what Tor held for minutes and lost only the tail (at most 184,811 bytes), so the shard. The cut follows how long Tor holds the stream closed to the holder, not the requester's pace. The rows at `bf14fa3b6d` used the cumulative deadline, so a silence was spent later as a burst and the recorded gap is the dial. The Linux holder's run and the slow-circuit runs are BA-T61's; `RQP-Q3` RULED on both (Rick, 2026-12-26)** | new | Serving host |
| **BA-T61** | The Linux holder's slow fetches and the slow circuit on both holders ([`REQUESTER_PROGRESS.md`](REQUESTER_PROGRESS.md) §8 item 1, read with BA-T60 for `RQP-Q3`; Rick, 2026-12-26). Two parts. **(a) The Linux holder:** BA-T60's paces (unthrottled, 70,000, 20,000, 10,000 and 5,000 bytes a second; 12 fetches an arm, three at a time) against a Linux holder, with the probe as #2087 merges it: its relay waits one step after each write and banks no silence, where BA-T60's rows used the cumulative deadline. Arms first run on that deadline, before the probe changed, are not counted. **(c) The Windows holder again at BA-T60's paces, on the step relay**, after its slow-circuit arms, so that (a) compares Linux with Windows on one reader; its requester Tor is a fourth, unshaped, like (a)'s. **(b) The slow circuit, on the Linux holder and on the Windows holder:** the reader unthrottled (`SERVE_PACE_RATE=none`) and the requester's link shaped to 5,000, 10,000 and 20,000 bytes a second, 12 fetches an arm, plus an unshaped control. The requester's link is a veth pair into a network namespace of its own, routed out through the requester's host, with a rate limit on each end's egress (a token bucket at the arm's rate, burst 3,000 bytes, with a 10,000,000-byte queue that drops nothing, so Tor's own congestion control, not the link, decides what waits on it; the bucket cuts an offloaded 64 KiB packet into wire packets, so the rate holds packet by packet. Three shapers failed the check first and were replaced before any arm: the same bucket with a 32,768-byte tail-drop queue, at 20,000 bytes a second, delivered 15,564 to 17,390 with gaps to 6.84 s; an HTB class with fq_codel passed at 20,000 and 10,000 but at 5,000 delivered 4,486 to 4,557 with gaps to 5.95 s, its 5 ms target shorter than one packet's 0.3 s on that link; an HTB class with a FIFO dropped nothing but sent each offloaded 64 KiB packet whole, a 6.81 s silence every 65,536 bytes at 10,000): the namespace's Tor and the requester run inside it, so nothing else on the host is shaped. Three namespaces for each holder, each with its own pinned Tor, one fetch at a time in each, so three fetches run at once and the two holders' arms never share a link; each Tor bootstraps before its link is shaped. Each requester Tor records the XOFF and XON it sends (control-port `STREAM` events, and its edge info log with the bytes held at each XOFF), so a fetch's holds are read directly; the holder's Tor is production's launch, which logs at notice and has no control port, so the holds are read at the requester's Tor, which sends both cells | A design probe, not a tier: a build VM as the Linux holder, the estate's Windows host as the Windows holder (its node running and untouched), a second build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-26). The arms of each holder run one after another, its controls first; the totals are read before an arm and at least 35 s after its last fetch ends, and each holder is one process for its whole run. A fetch is **whole** (the client verified the shard), **cut at the holder** (`stall_cuts` or `whole_response_cuts` moved for it, joined by time to the holder's log), **ended by the requester's own bound** (the client's body bounds, 30 s without a byte or 600 s in all, with neither total moving for it) or **not reached** (the dial or the head failed: no body byte). A fetch not reached is run again and not counted; an arm stands when at least ten of its fetches are counted. Each control is all whole with neither total moving, or the harness is fixed and the arm starts again. Before the arms, each shaped link moves a 3,000,000-byte plain transfer from its host side at its rate within 10 % with no gap of 5 s, or the shaper is fixed. The realised payload rate of each slow-circuit fetch is read from the requester's relay row. Expected, from the pinned Tor's source (the Tor lane, 2026-12-26, recorded in §8 item 1): (a) is BA-T60 again, because the hold is the requester Tor's, whatever the holder's system: a reader steadily slower than about 8,100 bytes a second holds the holder's socket shut 30 s or more in every XOFF cycle. In (b) the reader leaves nothing in its Tor's buffer, so no XOFF is sent and the holder's Tor stops only on a full congestion window or cell queue and restarts on each circuit SENDME: at 10,000 and 20,000 the fetches are whole and `stall_cuts` does not move. At 5,000 the 3,002,957 bytes through the requester's Tor cannot reach the reader inside the client's 600 s once cell and TLS overhead are paid, so that arm ends at a 600 s bound, the requester's or the holder's; `stall_cuts` is expected not to move there either. A stall cut in any arm of (b) answers `RQP-Q3`: the rule cuts an honest requester on a slow circuit ([`serve_pace_linux_slow_circuit_20261226.md`](../benchmarks/serve_pace_linux_slow_circuit_20261226.md)). **Run 2026-12-26, every counted arm stood. (a) Linux: whole 12, 12, 10, 5 and 0 of 12 unthrottled down to 5,000 bytes a second; the rest cut by the stall rule (0, 0, 2, 7, 8) but for four at 5,000 that the client's 600 s bound ended, no response being whole inside it on the step relay; each cut can be given a fetch of its own on which the requester's Tor began an XOFF 27 to 31 s before it, on both holders; the per-fetch join is not unique, so the record gives per-arm counts and figures that hold for any attribution. (c) Windows on the step relay: whole 12, 12, 10, 6 and 0 of 12, the rest cut by the stall rule (0, 0, 2, 6, 10) but for two at 5,000 ended by the client's bound. (b) No requester Tor sent an XOFF. Linux: whole 12, 12, 12 and 0 of 12 at control, 20,000, 10,000 and 5,000, with 10 stall cuts, 1 whole-response cut and 1 circuit destroyed at 5,000. Windows: whole 12, 11, 7 and 0; at 20,000 one ended by the client's bound on a circuit that stopped, at 10,000 3 stall cuts and 2 circuits destroyed, two cuts on the link that carried least and the third on a circuit later destroyed, at 5,000 9 stall cuts, 2 whole-response cuts and 1 circuit destroyed. A circuit destroyed was not a registered class; every arm stands with it counted or not. So stall cuts came in (b), at 5,000 on both holders and at 10,000 on Windows. One fetch sampled on the Linux holder at 5,000 (not counted) found the hold on the loopback socket between the holder and its own Tor: Tor read its side in 32-cell bursts up to 15 s apart, and the holder's socket was acknowledged in steps of 94,336 bytes about 20 s apart, each found at the holder's next probe of a closed window. `RQP-Q3` RULED on this and BA-T60 (Rick, 2026-12-26): requester progress does not gate alpha.14. The working floor through Tor is BA-T62's** | new | Serving host |
| **BA-T62** | The stall rule's working floor through Tor: the slow circuit at 7,000 bytes a second ([`REQUESTER_PROGRESS.md`](REQUESTER_PROGRESS.md) §8 item 1; Rick, 2026-12-26). BA-T61's part (b) at one more rate: the reader unthrottled (`SERVE_PACE_RATE=none`), the requester's link shaped to 7,000 bytes a second, on the Linux holder and on the Windows holder, 12 fetches each, plus an unshaped control on each. BA-T61's harness unchanged: three network namespaces for each holder, each with its own pinned Tor bootstrapped before its link is shaped, one fetch at a time in each; the same token bucket on both ends of each veth pair (burst 3,000 bytes, a 10,000,000-byte queue that drops nothing); each requester Tor records the XOFF and XON it sends. Added: each link's queue statistics are sampled every 10 s with their UTC time, so the bytes a link carried in any window are read, not judged. The probe is #2087's, built at #2095 `2f119b515e` for all three programs | A design probe, not a tier: a build VM as the Linux holder, the estate's Windows host as the Windows holder (its node running and untouched), a second build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-26). The two holders run at the same time on their own namespaces, so their links never meet; on each, the control first, then the 7,000 arm. Each holder is one process for its whole run, and its totals are read before an arm and at least 35 s after the arm's last fetch ends. Classes are BA-T61's: **whole**, **cut at the holder**, **ended by the requester's own bound**, **ended in transit** (the requester's Tor closed the stream with `REASON=DESTROY`, no total moving), and **not reached** (no body byte: run again, not counted). A fetch ended in transit is run again too, and is reported but not counted, so that the floor rests on circuits that stayed up. An arm stands when at least ten of its fetches are counted. Each control is all whole with neither total moving, or the harness is fixed and the arm starts again. Before the arms, each of the six links moves a 3,000,000-byte plain transfer from its host side at 7,000 bytes a second within 10 % with no gap of 5 s, or the shaper is fixed. The first check, run minutes after the six Tors bootstrapped, moved 6,289 to 6,410 bytes a second with gaps to 2.30 s: one link missed the bar by 11 bytes a second while its queue counted 3,342,305 bytes sent in 477.1 s, 7,007 a second on the wire. The links carry their own Tor's traffic as well, 120 to 200 bytes a second each when idle, measured, and the packet headers. Run again once the Tors' directory caches were complete, every link passed: 6,300 to 6,408 bytes a second, gaps to 2.11 s, each queue 3,290,161 to 3,336,375 bytes sent. **Could finish inside 600 s**, decided for each fetch from its own relay row, so that a circuit slower than its link is not read as the link: the response's 3,002,957 bytes at the payload rate the fetch realised (its relay bytes over the time from its first byte to its last) take less than 600 s less the time to its first body byte. The link's carried rate over the same window is given beside it. **The floor, stated from the arm on each holder:** if no counted fetch that could finish inside 600 s and was not ended in transit is cut at the holder, the stall rule's working floor through Tor on that holder is at most 7,000 bytes a second of link, given with the payload rate the fetches realised; if one is, the floor lies above 7,000, and BA-T61's 10,000 arm bounds it from above as Rick read it (no circuit at 10,000 bytes a second or above that stayed up on a full link was cut). Each link's carried rate is given beside it, as in BA-T61. Expected: no requester Tor sends an XOFF, the reader taking every byte. BA-T61's diagnostic fetch puts 7,000 near the edge: the holder's loopback socket to its Tor was acknowledged in steps of 94,336 bytes, about 14 s of payload at 7,000 bytes a second, and each step was found at the holder's next zero-window probe, which had backed off to about 13 s apart, so the longest wait for room is expected near 27 s, under the 30 s bound; a cut here is a result, not a fault ([`serve_pace_slow_circuit_7000_20261226.md`](../benchmarks/serve_pace_slow_circuit_7000_20261226.md)). **Run 2026-12-26, 22:52Z to 23:30Z, both arms stood, every fetch counted: controls whole 12 of 12 on each holder; at 7,000 whole 10 of 12 on each, `whole_response_cuts` 0, no requester Tor sent an XOFF or an XON, no circuit destroyed, none run again. The two cuts on each holder join uniquely. The floor stands on one stall cut on each holder of a fetch that stayed up and could finish inside 600 s, on a link carrying 6,982 bytes a second (Linux) and 6,459 (Windows). A second Linux cut is a stall cut by the join: the circuit stopped delivering 4.2 s before the holder's cut and the client's own 30 s bound closed it, and the floor does not rest on it. The fourth cut's circuit moved 4,961 bytes a second of payload, which would take 608.9 s. The record is [`serve_pace_slow_circuit_7000_20261226.md`](../benchmarks/serve_pace_slow_circuit_7000_20261226.md). The stall rule's working floor through Tor is above 7,000 bytes a second of link on both holders, and, as Rick read BA-T61's 10,000 arm, at or below 10,000: no circuit that stayed up on a full link was cut there** | new | Serving host |
| **BA-T63** | The Unix-socket diagnostic ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §10 item 2; Rick, 2026-12-26, its form ruled 2026-12-27): whether a holder whose onion points at a Unix socket still waits for room near the 30 s stall bound through Tor, as BA-T61's diagnostic fetch found over TCP loopback. Run first, before the cutover's first production commit; the cutover runs its 7,000 bytes-a-second arm again on its own build as its acceptance. The endpoint cannot bind a Unix socket before the cutover, so the probe's socket holder (`rust/shekyl-p-loopback/tests/serve_pace/socket_holder.rs`, `serve_pace_socket_holder`, a test-only Unix listener) accepts the socket and runs the endpoint's connection handler (`serve_accepted`: `read_head`, `write_response`, `close_gracefully`, generic over the stream) and records every write that handler attempts. The send buffer is what `SH-Q4` rules, 65,536 bytes effective, half asked on Linux, set on each accepted socket before its first write and read back from a connection on that same listener. Its Tor is the pinned binary, checked with `discover_and_verify_at` and run as its own child, because the managed launch's owning control connection cannot name a `unix:` target yet; the environment, the files tor would otherwise discover, safe logging and the platform proof-of-work hash are the managed launch's, and the `ADD_ONION` flags are the serving host's (`Flags=MaxStreamsCloseCircuit,DiscardPK`, `MaxStreams=8`, `PoWDefensesEnabled=1`) on `NEW:ED25519-V3`. The control is the same holder with its onion on a TCP loopback port, the same handler and buffer, at the same time, so only the socket differs. The requester is BA-T62's (`serve_pace_requester`, the reader unthrottled, `SERVE_PACE_RATE=none`) on BA-T62's harness: three network namespaces for each holder, each with its own pinned Tor bootstrapped before its link is shaped, one fetch at a time in each, the same token bucket on both ends of each veth pair, each link's counters sampled every 10 s | A design probe, not a tier: a build VM as the two holders, a second build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-27). The two holders run at the same time, each its own process with its own Tor, the Unix holder on three namespaces and the TCP holder on the other three. On each, one after another: an unshaped control of 12 fetches, then 12 with the link at 7,000 bytes a second, then 12 at 5,000; three at a time. Each holder is one process for its whole run, and its totals are read before an arm and at least 35 s after the arm's last fetch ends. Classes are BA-T62's (**whole**, **cut at the holder**, **ended by the requester's own bound**, **ended in transit**, **not reached**); a fetch not reached or ended in transit is run again and not counted, and an arm stands when at least ten of its fetches are counted. Each control is all whole with no cut, or the harness is fixed and the arm starts again. Before each shaped rate's arms, each of the six links moves a 3,000,000-byte plain transfer from its host side at that rate within 10 % with no gap of 5 s, or the shaper is fixed. **Reported for each arm on each holder:** the holder's longest wait for room, how many waits were 15, 20 and 25 s or more, the stall cuts, and the fetches whole, each connection joined by time to the requester's row. No bar is set for "approaches 30 s": the waits are the result, stated against the stall bound. Expected: over TCP loopback the holder hears of room only at its next probe of a closed window (BA-T61), so waits near 30 s come back at both rates; over the Unix socket there is no window to probe, so the holder hears of room when its Tor next reads, and its longest wait follows the longest gap in those reads, which BA-T61 put at up to 15 s. At 5,000 bytes a second the 3,002,957 bytes through the requester's Tor cannot reach the reader inside the client's 600 s, so that arm ends at a 600 s bound and its result is the waits before it. A wait near 30 s over the Unix socket is a result, not a fault. **Run 2026-12-27, 14:47Z to 17:04Z, at `4280bbdcea`, produced by the probe's own writer (a copy of the rule), before the holder called the endpoint's handler; every arm stood, 12 fetches counted in each. Controls whole 12 of 12 on both holders, longest wait 0.8 s (Unix) and 1.1 s (TCP); every send buffer read back 65,536. At 7,000: Unix whole 12 of 12, no cut, longest wait 28.9 s, waits of 15, 20 and 25 s or more on 12, 10 and 2 fetches; TCP whole 7, five stall cuts, waits to 30 s. At 5,000: Unix six stall cuts and six cut at the 600 s bound, waits to 30 s, 25 s or more on 11 fetches; TCP twelve stall cuts. No requester Tor sent an XOFF or an XON. One Unix fetch was ended in transit and three not reached, each run again. The shaper's 5,000 check passed on five links with their Tors running and on the sixth only with its Tor stopped, and the two 5,000 arms ran one after the other, not together. Over the Unix socket waits approach 30 s at both rates, and the expectation that they follow Tor's read gaps was not met: each wait is Tor reading a whole 65,536-byte piece, because Linux reports room on a Unix stream socket only when a quarter of the send buffer or less is still unread, and frees each skb's charge only once it is read whole. Over TCP the window-probe hold cut 5 of 12 at 7,000; over the Unix socket none were cut. The record is [`serve_pace_unix_socket_20261227.md`](../benchmarks/serve_pace_unix_socket_20261227.md)** | new | Serving host |
| **BA-T64** | The Unix socket at smaller send buffers ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §10 item 2; Rick, 2026-12-27, on BA-T63's result): BA-T63's arms over the Unix socket again at effective send buffers of 32 KiB and 16 KiB, so the cutover can take the size that keeps the holder's waits for room clear of the 30 s stall bound through Tor. Run before the cutover's first production commit; the size it selects is `SH-Q4`'s effective buffer, and the cutover's acceptance is set on it (at 7,000 bytes a second no stall cut and no wait for room over 15 s; at 5,000 no stall cut and every fetch ended by the 600 s rule; unshaped all whole, median time no worse than today's). The probe is BA-T63's socket holder as Rick's 38c8e1e7b9 left it, running the endpoint's connection handler (`serve_accepted`) on the accepted Unix socket, with one test-only addition: `SERVE_PACE_SEND_BUFFER` names an effective size; the socket is sized by `EffectiveSendBuffer::apply`, which divides that size by `SEND_BUFFER_KERNEL_SCALE` (half on Linux) and passes the result to `SO_SNDBUF`. The run at `aba70e8f57` computed the same ask as the ratio of the endpoint's two sizes, set on each accepted socket before its first write and read back from a connection on that same listener. The requester and harness are BA-T63's: `serve_pace_requester` with the reader unthrottled, six network namespaces each with its own pinned Tor bootstrapped before its link is shaped, one fetch at a time in each, the same token bucket on both ends of each veth pair, each link's counters sampled every 10 s | A design probe, not a tier: a build VM as the holders, a second build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-27). Three holders, each its own process with its own pinned Tor and its onion on a Unix socket: 65,536, 32,768 and 16,384 bytes effective. **Unshaped:** 12 fetches against each of the three, interleaved: each of the six namespaces fetches from the three holders in turn, twice, in an order rotated by namespace, so that each size's fetches share the same minutes of Tor. The 65,536 holder serves the unshaped arm only: it is the baseline the unshaped times are read against, on the same handler, build and hour (BA-T63's unshaped fetches were made by the earlier writer). **Shaped:** the 32 KiB holder on three namespaces and the 16 KiB holder on the other three, at the same time, 12 fetches at 7,000 bytes a second of link, then 12 at 5,000, three at a time. Each holder is one process for its whole run, and its totals are read before an arm and at least 35 s after the arm's last fetch ends. Classes are BA-T62's (**whole**, **cut at the holder** by the stall bound or by the 600 s whole-response bound, **ended by the requester's own bound**, **ended in transit**, **not reached**); a fetch not reached or ended in transit is run again and not counted, and an arm stands when at least ten of its fetches are counted. The unshaped arm is all whole with no cut on each holder, or the harness is fixed and the arm starts again. Before each shaped rate's arms, each of the six links moves a 3,000,000-byte plain transfer from its host side at that rate within 10 % with no gap of 5 s; at 5,000 with that namespace's Tor stopped, because its own traffic takes the margin the headers leave (BA-T63), and the Tor is started and bootstrapped again, unshaped, before the arm. **Reported for each size and arm:** the holder's longest wait for room, how many waits were 15, 20 and 25 s or more, the stall cuts and the whole-response cuts, the fetches whole, each connection joined to the requester's row by bytes then time as BA-T63's record joined them, and for the unshaped arm each fetch's time and the median against 65,536's. No size is selected here: the result is set against the acceptance's bar, and the selection is Rick's. Expected, from BA-T63's mechanism (Linux reports room on a Unix stream socket when a quarter of the send buffer or less is still unread, and an skb holds at most half the buffer less 64 bytes): each wait is the holder's Tor reading about one send buffer, so waits scale with the buffer, about half of BA-T63's at 32 KiB, whose longest at 7,000 was 28.9 s, and a quarter at 16 KiB, unless the Tor's own pauses in reading are longer; and smaller pieces cost more wakeups on the unshaped path, which the interleaved arm measures. **Run 2026-12-27, 19:05Z to 21:31Z, at `aba70e8f57`; every arm stood, with 12 fetches counted in each but two, which stand with 11 (one fetch ended in transit in each, not run again). Every send buffer read back the size named. Unshaped: all whole on all three; medians 10.2 s (65,536), 9.6 s (32,768) and 9.7 s (16,384), and 8.2, 9.55 and 9.75 s without six ns3 fetches that were run again three at a time; longest waits 10.4, 1.2 and 0.7 s. At 7,000: 32,768 whole 9, three stall cuts, a wait of 15 s or more on every fetch; 16,384 whole 11 of 11 counted, and one stall cut at the holder on the fetch ended in transit, a wait of 15 s or more on 9 of 12 connections. At 5,000: 32,768 two stall cuts and ten at 600 s; 16,384 every counted fetch (11) cut at 600 s, no stall cut. The median long wait shrank with the buffer (at 7,000, 5.8 s at 32,768 and 4.8 s at 16,384; BA-T63 measured 10.3 s at 65,536, with the earlier writer, at another hour) and the longest did not: at both sizes the holder found no room for up to 30 s. In three of the four stall cuts at 7,000, delivery to the requester had stopped 10 to 22 s before the cut, with bytes written that never arrived; in the fourth and in both at 5,000, the requester went on receiving after the cut and had every byte written. No requester Tor sent an XOFF or an XON. Against the acceptance bar: no size meets the 7,000 bar; 16,384 meets the 5,000 bar and 32,768 does not; twelve unshaped fetches do not separate the sizes. The record is [`serve_pace_unix_sndbuf_20261227.md`](../benchmarks/serve_pace_unix_sndbuf_20261227.md)** | new | Serving host |
| **BA-T65** | The pause measurement ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §5.5 and §10 item 2; Rick, 2026-12-27, on BA-T64's result): how long an honest circuit leaves the holder's socket with no bytes accepted, so that `SH-15`'s pause bound `P` is derived from measured pauses, not picked. The probe is BA-T64's socket holder over the Unix socket at an effective send buffer of 16,384 bytes, the cutover's, with two test-only switches: `SERVE_PACE_STALL_BOUND=off` serves each connection through the endpoint's own handler with the stall rule off (`StallBound::Off`), so a write waits for room as long as the circuit takes and only the 600 s whole-response rule bounds it; and `SERVE_PACE_CLIENT_STALL=off` raises the requester client's own 30 s gap bound to the whole body's, so a pause the holder no longer cuts is not cut by the client either. The requester and harness are BA-T64's: `serve_pace_requester` with the reader unthrottled, six network namespaces each with its own pinned Tor bootstrapped before its link is shaped, one fetch at a time in each, the same token bucket on both ends of each veth pair. What changes is the queue: each bucket holds its burst of 3,000 bytes and one second of its link, 10,000 bytes at 7,000 bytes a second and 13,000 at 10,000, and drops what does not fit, where BA-T63 and BA-T64 queued up to 10 MB. Each link's queue (bytes sent, drops, backlog) is sampled every second on both ends; BA-T64's sampler read the requester-side queue with a `tc` not on its path, so that run has no samples of it | A design probe, not a tier: a build VM as the holder, a second build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-27). One holder process for the whole run, its stall rule off. Three namespaces at 7,000 bytes a second of link and the other three at 10,000, at the same time; each namespace fetches one at a time, on its own, until at least 24 fetches at its rate have finished whole, and makes at most 12 fetches. Before the arms, each link moves a 3,000,000-byte plain transfer from its host side at its rate, through the shallow queue, with that namespace's Tor stopped, and its rate, its longest gap and the queue's drops are recorded; a link stands within 10 % of its rate with no gap of 5 s, and a link that does not stand is reported and not used. Classes are BA-T62's (**whole**, **cut at the holder** by the 600 s whole-response rule, **ended by the requester's own bound**, **ended in transit**, **not reached**); with both stall bounds off, a cut at the holder or at the requester can only be the whole-body bound. A fetch not reached or ended in transit is run again and not counted. **Reported for each rate:** every whole fetch's longest pause (the holder's longest wait for room), their median, 90th percentile and longest, and how many reached 15, 20, 25 and 30 s; the fetches of every other class, with their longest pause; each connection joined to the requester's row as BA-T64 joined them, each connection joined once; for each whole fetch the bytes accepted over time and the smallest start allowance `A` that keeps it ahead of `SH-15`'s line; the drops on each link. From these the record proposes `P`, the longest pause of a whole fetch plus a stated margin, and `A`, with the time a fetch at 3,000 and at 4,000 bytes a second is cut; Rick rules before anything is built. Expected: unknown. If the 10 MB queue made BA-T64's long pauses, the pauses here are short; if they are the circuit's own, they are as long. **Run 2026-12-28, 02:15Z to 03:31Z, at `186ccc1ba9`; both rates stood, 26 fetches each, every one whole, every connection joined once; the holder made no cut. Each link passed its check (6,688 bytes a second at 7,000 and 9,546 at 10,000, gaps under 2.4 s). Longest pause of a whole fetch: at 7,000, median 6.40 s, 90th percentile 24.82 s, longest 81.57 s, with 4, 4, 3 and 1 reaching 15, 20, 25 and 30 s; at 10,000, median 4.97 s, 90th percentile 6.49 s, longest 78.85 s, 1 reaching each mark. 46 of 52 paused no more than 8.32 s; four at 7,000 paused 14 to 27 s; the two longest are one event, from the same second on two circuits, upstream of the test links (both links idle with empty queues, the other open circuits writing). The clients' longest gaps were 63.5 s and 36.9 s on those two fetches, so the shipped 30 s client bound would have cut both. Every whole fetch stayed ahead of `SH-15`'s line with no allowance; replayed at `A` = `P` = 82, 90 and 120 s, nothing is cut. The shallow queue did not end the pauses of 14 s and more at 7,000; no deep-queue arm ran in the same session. The record is [`serve_pace_pause_20261228.md`](../benchmarks/serve_pace_pause_20261228.md)** | new | Serving host |
| **BA-T66** | Windows over TCP at two send buffers ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §4.2 and §10 item 2; Rick, 2026-12-27): the Windows holder serves over TCP loopback, as `SH-5` rules, and its buffer is the same constant the cutover sets, so the 16,384 bytes of `SH-Q4` reach Windows too. It measures, at effective send buffers of 16,384 and 65,536, the waits for room, the cuts by each rule, and how many bytes the kernel accepts past the size asked, which §4.2 found reaching 2 MB at 65,536 against a lab peer. The probe is the socket holder over TCP on Windows (the Unix parts compiled out; its Tor's control on a loopback port with cookie authentication), running the endpoint's connection handler with the shipped stall rule, the send buffer set with `EffectiveSendBuffer::apply` on each accepted socket and read back; Windows keeps the size asked, so the size asked is the effective size. The requesters and links are BA-T65's: six namespaces on the requester VM, each with its pinned Tor, the client's own bounds as shipped, each link's bucket holding its burst and one second and dropping the rest, sampled every second. BA-T62 has the deep-queue Windows figures at 65,536 | A design probe, not a tier: the estate's Windows host as the holders, a build VM as the requester; each Tor the pinned one | Registered before the run (2026-12-27). Two holders on the Windows host, each its own process with its own pinned Tor, at 16,384 and 65,536 effective, the stall rule ruled. **Unshaped:** 12 fetches against each, interleaved as BA-T64's were. **Shaped:** the 16,384 holder on three namespaces and the 65,536 holder on the other three, at the same time, 12 fetches at 7,000 bytes a second of link, then 12 at 5,000. Before each shaped rate, each link passes BA-T65's check at that rate through its queue (5,000 with a queue of 8,000). Classes are BA-T62's; a fetch not reached or ended in transit is run again and not counted, and an arm stands with ten counted. The unshaped arm is all whole with no cut on each holder, or the harness is fixed and the arm starts again. **Reported for each size and arm:** the longest wait for room and how many reached 15, 20, 25 and 30 s; the stall cuts and the whole-response cuts; the fetches whole; each connection joined to the requester's row once; and the bytes the kernel accepted past the size asked: the first fill (bytes accepted before the first wait for room) and each refill (bytes accepted between two waits of 100 ms or more), each less the size asked, as a median and a largest; and at each cut, the bytes written and not delivered. Expected, from §4.2: at 65,536 the refills run to megabytes and the waits run long, as over TCP on Windows before; at 16,384, unknown. **Run 2026-12-28, 03:31Z to 05:09Z, the holders at `c57ac570e1`, the host mining throughout; every arm stood, every fetch dialled joined once, every send buffer read back the size named. Each link passed its check (6,688 to 6,689 bytes a second at 7,000, 4,777 to 4,778 at 5,000, gaps under 2.4 s). No stall cut on either holder in any arm. Unshaped: all whole on both; medians 10.5 s (16,384) and 9.6 s (65,536); longest waits 1.01 and 0.89 s. At 7,000: 16,384 whole 12 of 12, longest wait 16.23 s; 65,536 whole 11, one ended in transit (circuit destroyed, not run again), longest wait 14.78 s. At 5,000: every fetch ended at the client's 600 s body bound with 2.65 to 2.68 MB received; the 16,384 holder finished writing all 12 (575.8 to 590.3 s) and the 65,536 holder 10, cutting 2 at 600 s; longest waits 22.53 and 23.09 s, none reaching 25 s; written and not delivered at each end 315,153 to 347,025 bytes at 16,384 and 326,607 to 502,964 at 65,536. Past the ask: the first fill was the head and two 65,536-byte pieces on every connection (114,772 past 16,384, 65,620 past 65,536); on a shaped link each refill was one piece, at most two (largest 114,688 past 16,384 and 65,536 past 65,536); unshaped, up to 835,584 and 589,824. The expectation does not hold: through Tor the refills stayed at one or two pieces and the waits under 25 s, where §4.2's lab peer saw 2 MB and 213.8 s. The record is [`serve_pace_windows_tcp_sndbuf_20261228.md`](../benchmarks/serve_pace_windows_tcp_sndbuf_20261228.md)** | new | Serving host |
| **BA-T67** | The cutover's acceptance ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §10 item 3; Rick, 2026-12-27, the bar amended 2026-12-28): BA-T63's arms run again on the cutover's build, at its 16,384-byte send buffer, through the pinned Tor. Two holders, both at the cutover's build: the production holder (`serve_pace_holder`: `PersonaServingHost::start`, its socket in the account's session directory, its Tor the managed launch's), whose stall cuts the bar reads; and the probe's socket holder (`serve_pace_socket_holder`, `SERVE_PACE_TARGET=unix`, `SERVE_PACE_SEND_BUFFER=16384`, the endpoint's connection handler with the stall rule as shipped), which also records every write and its wait for room. A third, the production holder built at `dev` before the cutover (its onion on a TCP loopback port at 65,536 bytes), is today's, and serves the unshaped arm only. The requester is BA-T64's (`serve_pace_requester`, the reader unthrottled, the client's own bounds as shipped) on BA-T64's harness: six network namespaces on the requester VM, each with its own pinned Tor bootstrapped before its link is shaped, one fetch at a time in each, the same token bucket on both ends of each veth pair, each link's counters sampled every 10 s. One addition: `SERVE_PACE_TIMELINE` has each fetch's relay write the response's arrival, read by read (milliseconds since the first response byte and the response bytes received so far), then its end; nothing per request is added to either holder | A design probe, not a tier: a build VM as the three holders, a second build VM as the requester; each Tor the pinned one; both VMs shared with other lanes, and what else ran on them is recorded | Registered before the run (2026-12-28). Linger is on for the holder VM's account, so the session directory holding the production holder's socket outlives a logout. Each holder is one process for its whole run, and its totals are read before an arm and at least 35 s after the arm's last fetch ends. **Unshaped:** 12 fetches against each of the three holders, interleaved as BA-T64's were: each of the six namespaces fetches from the three in turn, twice, in an order rotated by namespace. **Shaped:** the production holder on three namespaces and the socket holder on the other three, at the same time, at 7,000 bytes a second of link, then at 5,000; each namespace fetches one at a time until each holder has 12 fetches counted in the arm. Before each shaped rate, each link moves a 3,000,000-byte plain transfer from its host side at that rate within 10 % with no gap of 5 s, with that namespace's Tor stopped, and its Tor is started and bootstrapped again, unshaped, before the arm. Classes are BA-T62's (**whole**, **cut at the holder** by the stall rule or by the 600 s whole-response rule, **ended by the requester's own bound**, **ended in transit**, **not reached**); a fetch not reached or ended in transit is run again and not counted, until 12 are counted in each arm on each holder. **The bar (Rick, 2026-12-27 and 2026-12-28), on both cutover holders:** unshaped, every fetch whole, and each holder's median time no worse than today's holder's median in the same interleaved minutes; at 7,000, no stall cut that counts, where a stall cut counts when the response bytes the requester had received were below `SH-15`'s pace line at the cut, `3,000,000 × (t − 120) / 480` bytes at `t` seconds, `t` counted from the first response byte the requester received and the cut being the relay's end (the requester's clock starts later than the holder's first write by the circuit's one-way delay, so the line it reads is lower by about 6,250 bytes a second of that delay); at 5,000, no stall cut. **Reported for each holder and arm:** the fetches whole and of each class; every stall cut with its replay (the bytes received at the cut, the line at the cut, and the difference); the whole-response cuts; the holders' totals before and after; the unshaped medians against today's; for the socket holder, the longest wait for room and how many waits reached 15, 20, 25 and 30 s, beside BA-T64's at 16,384; what else ran on each VM. The waits are recorded and are not part of the bar. Expected, from BA-T64 at 16,384 (deep queue, the endpoint's handler): at 7,000 whole on every counted fetch with waits of 15 s or more on most, and a stall cut possible where the circuit pauses for 30 s; at 5,000 no stall cut, every fetch ended by a 600 s rule; unshaped no slower than 65,536. **Run 2026-12-28, 16:47Z to 19:22Z, the cutover at `63a8e0491a` and today's holder at `0de9c2be3e`; every arm stood, at least 12 fetches counted in each arm on each cutover holder. Each link passed its check (6,674 to 6,687 bytes a second at 7,000 and 4,767 to 4,773 at 5,000, gaps under 1.6 s, one 5,000 link after a second check alone: its first had a 5.88 s gap). Unshaped: all whole on the three; medians 12.17 s (today's), 7.69 s (production) and 23.78 s (socket holder), the socket holder's five slowest at 110 to 145 s, overlapping in the arm's first two minutes, the holder waiting on its own Tor to read. At 7,000: production 15 fetched, whole 12, one ended by the requester's 30 s gap limit, two ended in transit when their circuits were torn down and so not counted (13 counted), no cut; socket holder whole 13 and two stall cuts, both above the pace line at the cut (646,520 bytes above at 291.7 s; the other at 50.3 s, inside the allowance). At 5,000: on each holder 14 cut at 600 s and one stall cut; the production holder's at 108 s, inside the allowance, the socket holder's at 474 s, 331,328 bytes below the line. Socket holder's waits for room at 7,000 and 5,000: 15 s or more on 10 of 15 and 12 of 15 connections, 30 s on 2 and 1 (the stall cuts); unshaped, longest 13.1 s (BA-T64: 0.7 s). The holder VM ran at load 13 at the start, with other lanes' daemons, tests and a chain forge. Against the bar: unshaped all whole met on both and the median met on the production holder and missed on the socket holder; 7,000 met on both; 5,000 missed on both, by one stall cut each, and the cutover is accepted on that result, not run again: no fetch at 5,000 finishes, and `SH-15`'s rule replaces the 30 s stall rule before alpha.14 (Rick, 2026-12-28). **Unshaped arm run again, 2026-12-28, 20:40Z to 20:47Z** (cutover at `7add1d3861`): in the interleaved minutes, today's 12 of 12 whole, median 13.53 s; the socket holder 12 of 12 whole, median 15.18 s, longest 22.86 s; the production holder 7 whole, all it was reached by, median 33.30 s, with 5 fetches not reached (no circuit to its onion within 60 s) and 2 more not reached when run again. The median line is withdrawn from the bar, since it measures the Tor network, not the code; every fetch that reaches its holder must be whole, and was (Rick, 2026-12-28). **Reachability, 2026-12-28, 22:56Z to 23:08Z:** two production holders started fresh together, at `63a8e0491a` and `7add1d3861`, beside today's: every one of 36 fetches in two interleaved rounds (60 s and 10 min after publishing) reached its holder and was whole, dial 1.3 to 6.8 s, with no circuit failure in either holder Tor's notice log. The seven are recorded as unexplained and do not block the cutover; no further acceptance runs (Rick, 2026-12-28). The record is [`serve_target_acceptance_20261228.md`](../benchmarks/serve_target_acceptance_20261228.md)** | new | Serving host |
| **BA-T68** | `SH-15`'s acceptance ([`SERVE_TARGET_SOCKET.md`](SERVE_TARGET_SOCKET.md) §10 item 5; its arms and bar Rick, 2027-01-01): the pace line and the pause limit live on `dev` at `950d1c88fb`, through the pinned Tor, on a Linux holder over the Unix socket and a Windows holder over TCP loopback, both `serve_pace_socket_holder` at the 16,384-byte send buffer. Arms: unshaped; a stopped reader (unshaped, the requester stops after 262,144 bytes and keeps the connection open, four fetches a holder); 7,000 and 5,000 bytes a second of link; 12 fetches a holder in each arm but the stopped reader. The bar: unshaped and at 7,000 every fetch that reaches the holder whole, with no pause or slow cut while its circuit stays up; at 5,000 no pause cut and every cut slow or overrun, Windows recorded and not judged; each stopped reader one pause cut 120 s after the last accepted byte, give or take 2 s, with the bytes accepted recorded | A design probe, not a tier: a build VM as the Linux holder, the estate's Windows host as the Windows holder (its node running and untouched, mining), a second build VM as the requester; each Tor the pinned one; the host loads recorded | BA-T65's harness: `serve_pace_requester` with the client's bounds as shipped and `SERVE_PACE_TIMELINE` on, six network namespaces each with its pinned Tor, a token bucket on both ends of each veth pair with a burst of 3,000 bytes and a shallow queue that drops (10,000 bytes at 7,000, 8,000 at 5,000). A fetch that never reached its holder is run again and not judged. **Numbered after the run**, when it was written up. **Run 2027-01-01 22:41Z to 2027-01-02 00:45Z. Unshaped: 12 whole on each holder. Stopped reader: all eight one pause cut, 120.001 to 120.010 s after the last accepted byte, with 2,441,172 to 2,949,204 bytes accepted when the requester had read 262,144. 7,000: Windows 12 whole; Linux 11 whole and one cut slow at 599.0 s, its circuit up, its requester receiving 4,686 bytes a second of response on a link that dropped 2,967 packets. 5,000: Linux 12 slow cuts at 333.6 to 497.4 s; Windows 2 slow, 1 overrun and 9 whole at the holder while no requester finished. No pause cut outside the stopped reader. Accepted, no rerun, its alpha.14 gate closed (Rick, 2027-01-01); the Linux 7,000 line is recorded as missed and accepted, not met: that requester was below the 5,000 bytes a second a whole shard in 600 s needs, and its longest wait for room, 9.2 s, is no evidence on `P`. For later runs the 7,000 line reads: no pause cut, and no slow cut of a fetch whose requester was receiving at least 5,000 bytes a second of response. The record is [`serve_sh15_acceptance_20270101.md`](../benchmarks/serve_sh15_acceptance_20270101.md)** | new | Serving host |

The gate's machinery (BA-I37 to BA-I40, BA-I44, BA-I46 to BA-I50, BA-I54,
BA-I59) persists with the tiers it serves and has no row of its own. The
documents marked **Rewrite** (BA-I61, BA-I64, BA-I65, BA-I66) are rewritten
under BA-Q17, and BA-I31 and BA-I36 wait on BA-Q12. A dated
capture kept in §2.8 is the evidence for a constant until the first run of
the T3 row that replaces it; it is then superseded by that run's capture.

**What happens to the gate's coverage.** The gate holds 20 entries today.
At the defaults none leaves: 12 are re-fixtured in place (BA-I1: 6; BA-I3:
1; BA-I4: 3; BA-I5: 2) and 8 stay as they are (BA-I2: 3; BA-I6 to BA-I10: 1
each). BA-T28 adds the three trait paths that were registered and never
captured. The T1 rows BA-T2, BA-T3, BA-T4, BA-T12, BA-T15 and BA-T20 add
subjects the gate has none of today: block connect, archival serve,
archival fetch, the Rust validator, scan cryptography and proving.

## 6. Rulings needed

Each open question has a default, and a ruled one says so in its heading.
Nothing above depends on a default being taken: every disposition in §2
and every row in §5 is conditional on the ruling named here.

**BA-Q1 — RULED 2026-10-05: the three tiers of §0.2 are the meaning of
"tracked", and §5 is the target set.** T1 gates per PR; T2 is trended and
never gates; T3 runs per release and on any PR that touches the path, and a
breach of a ruled constant's margin reopens that constant. Each **Rewrite**
in §2 is carried out by the §5 row that names it. Ruled by the maintainer
on review of PR #964.

**BA-Q2 — DONE 2026-10-05: the serve-cost runs are landed as a dated
capture.** PR #968 merged a record and two observation files,
[`sfd8_serve_cost_floor_device_20261005.md`](../benchmarks/sfd8_serve_cost_floor_device_20261005.md),
and pointed the read-capacity row in `docs/FOLLOWUPS.md` at the result.
Nothing is left to rule.

**BA-Q3 — RULED 2026-10-05: one pass, signed last, as an abuse mitigation.**
The order of read, digest and sign on the serve path. As ruled
on 2026-10-04 (`SF-D8`, `docs/design/ARCHIVAL_SHARD_FETCH.md:1292`), the
persona reads the shard once to compute the delivery digest `D`, signs, then
reads it again to send, holding no more than a chunk. Neither the ruling nor
the documents that record it state what the second read and the digest cost.

*What the digest provides,* since any change is judged against it:

1. `D` cannot be precomputed for a shard, published, or lifted from one read
   into another: the requester's nonce leads a hash over the whole framed
   body (`docs/design/ARCHIVAL_SHARD_FETCH.md:1101`).
2. The signature binds the bytes delivered. The requester recomputes `D`
   from what it received and never reads it back from the response.
3. A refusal is the shared 404 and never a truncated 200, because the
   persona signs before the first byte goes out
   (`rust/shekyl-p-serve/src/serve.rs:529`).
4. No pass holds more than a chunk of the shard.
5. *Audit, which follows from 1 and is stated nowhere.* A pass record
   carries the nonce and `D`, so anyone who later holds the shard can
   recompute `D` and check a historical pass. A pass signed for bytes that
   were not the shard is permanent evidence against its signer. This holds
   while the body is a function of the shard, which it is by construction
   since 2026-10-08: the serve loop writes the provider's bytes with no
   frame or padding of its own (~~the write-zero padding rule of
   `served_frame.rs:162`~~, deleted); a padding scheme, if one is ever
   ruled, keeps it only if the padded body stays recomputable.

`D` does not show that the persona stores the shard; that is unchanged in
every option below.

*Option T, a digest over a root of chunk hashes — withdrawn by its proposer,
2026-10-05.* With `D = H(nonce ‖ root)`, a persona that has discarded a shard
and kept its 32-byte root can stream junk and sign a `D` that is consistent
with the real shard. An honest requester still catches the bytes (property
2), but a witness that skips the check, by collusion or by modified
software, files a pass that audits clean forever, where under the flat hash
it is provably fraudulent to anyone holding the shard. T loses property 5.
It is also not what was ruled: a salted digest of a digest is not a
nonce-salted digest of the whole response.

*Option S, the candidate: hash while streaming, sign at the end.* The
signature is already the last bytes on the wire. The persona runs the anchor
gate before touching the store, as now; confirms before the head goes out
that it can sign; streams the body once, folding exactly the bytes it writes
into the same flat salted digest; then signs and appends the signature.

- **Unchanged:** `D`'s definition, byte for byte. No wire, consensus or
  domain-registry change. Properties 1, 2, 4 and 5 hold.
- **Gained:** one read and one hash per response where there are two of
  each. The signature covers the bytes on the wire by construction, so the
  second fold and its comparison (PR #961) are not needed.
- **Cost 1, property 3 weakens.** A signer that fails after the body has
  streamed produces a truncated 200, a class the serve loop names as a
  probe surface that must not widen for ordinary misses
  (`rust/shekyl-p-serve/src/serve.rs:404`). The exposure: holdings are
  public through the bond, so a 404 on a bonded shard already means "store
  fault or signer refusal"; S would let any requester tell those two apart.
  If the key can be absent while the store serves, signer state becomes an
  oracle for whatever makes it absent.
- **The mitigation is a pre-flight check, and it is a new trait method.**
  `PassKey` has one operation today, `sign_pass`
  (`rust/shekyl-p-serve/src/countersign.rs:81`). S needs a second that
  answers "can this key sign" before the head, costs the same whichever way
  it answers, and turns key absence into the shared 404. A refusal after
  the body is then a cryptographic fault only: rare, counted, and of the
  same class as a store fault mid-body, which truncates today.
- **Cost 2, a store fault mid-body is signed, not truncated.** Today the
  signature is released only when the sent fold equals the signed one, so a
  shard that changes between the reads is cut short and counted
  (`rust/shekyl-p-serve/src/serve.rs:413`). Under S there is one fold, and
  the persona signs what it read. Detection moves to the requester's
  content verification, which has no production implementation (BA-G2). An
  honest witness still refuses to file, and a dishonest one now holds
  signed evidence, which strengthens property 5; but the operator's own
  signal is gone.

*The prerequisite: can the key be absent while the store serves?* Read at
the pin:

- **Production binds the persona's receipt key** (`ResidentReceiptKey`,
  `rust/shekyl-engine-core/src/engine/stake_engine/serving/receipt_key.rs`);
  no placeholder key exists. The pre-flight is what turns a stopped actor
  into a 503 before the read.
- **The design intends residency for as long as the host serves**
  (`docs/design/ARCHIVAL_SHARD_FETCH.md:945`), and the key bundles are
  derived when the wallet opens and held for the session
  ([`ARCHIVAL_BOND_CONSTRUCTION.md`](ARCHIVAL_BOND_CONSTRUCTION.md) §10.2).
  The engine has no locked-while-open state at the pin.
- **The contract still allows absence at sign time**: "key not resident,
  signer offline, or a host-side policy refusal"
  (`rust/shekyl-p-serve/src/countersign.rs:74`). Whether the signing
  capability can go away while the listener stays up was the unwired
  remainder of `SH-2`. **Settled 2026-10-06**
  ([`SH2_RESIDENT_KEY_AUDIT.md`](../completed/SH2_RESIDENT_KEY_AUDIT.md) §3 Q2): the
  serving task's life is a subset of the stake actor's by *teardown
  order* (`tasks.shutdown()` before `drop(engine)`, pinned by test), and
  the key holds a **weak** actor handle, so the one case the order cannot
  cover — the actor fail-stopping under a live listener — is observed by
  `PassKey::ready` as a refusal, not prevented. The capability can go
  away; when it does, the pre-flight is what answers 503 before the read.

So the pre-flight is mandatory under S: `SH-2` made the serving task's
life a subset of the key's by construction for the ordinary path, and
chose observe-not-prevent for the fail-stop, which is exactly the case
the pre-flight exists for.

*What S is expected to buy.* The floor runs (BA-G1) put the cost #954 added
at 78 ms per response, of which the digest is 23.9 ms per pass, twice: 48
ms, about three fifths. The other 30 ms or so was not separately timed and
includes the second read. S drops one digest pass and the second read, so
it should recover between 24 ms and something over 50 ms of the 78. That
range is a prediction until BA-T5 times read, hash and sign apart with S as
an arm. A faster digest (TurboSHAKE or KangarooTwelve) is a separate change
to the wire and the domain registry and is not part of S.

*The ruling (maintainer, 2026-10-05).* S, framed as an abuse mitigation,
which gives it a rule that can be tested: **`P` does no work that scales
with shard size until the requester has received the bytes that work is
for.** Before the 200 head `P` does constant work only: parsing, the
anchor gate, opening the shard, and the key's pre-flight. Each read, hash
and write after the head is paid for by the requester receiving the
bytes, and the signature comes last. T is not an option.

The same day's rulings on what a held shard may answer replace property 3
above. There is no shared 404: an invalid request is a bare 400, a shard
that is not held is the 404, a fault on `P`'s own side (store, tip or key)
is a bare 503, and a signer that fails after the body closes the response
with a refusal trailer where the signature goes, so the response is its
full declared length and says in `P`'s own bytes that it did not sign.
Cost 1 above is therefore not a truncated 200. PR #974 built the order
and the five answers and amended `SF-D8`
([`ARCHIVAL_SHARD_FETCH.md`](ARCHIVAL_SHARD_FETCH.md)); PR #982 added the
tests that hold the invariant, made the pre-flight a required method
(`PassKey::ready`), and counted the late refusal apart.

*Costs the ruling accepts.* A signing fault after the body spends a whole
shard on a response nobody can use; it is counted on its own. A store
that changes a shard under a response is signed for the bytes sent, not
withheld (cost 2), which moves detection to content verification and
raises BA-G2's priority. *Not covered, and left to BA-Q4:* a slow reader
holding an in-flight permit to the stall timeout, which costs `P` a
permit and no CPU, so it is not an amplification.

*What was predicted, and what was measured.* The section above predicted
that S would recover "between 24 ms and something over 50 ms of the 78".
A sharper prediction was made on 2026-10-06 before the floor result was
read: about 50 ms per response at one in flight, band 40 to 60, being the
pre-#954 arm (24.8 ms) plus one digest pass (23.9 ms). Run 3 on the floor
device measured the single-pass tree the same day
([`sfd8_serve_cost_floor_device_20261005.md`](../benchmarks/sfd8_serve_cost_floor_device_20261005.md)):

| Quantity | Predicted | Measured | Verdict |
| --- | --- | --- | --- |
| Median per response, one in flight | 40 to 60 ms | 67.2 ms | **falsified** |
| Digest cost inside the stream | 23.9 ms, its cost alone | 43 ms (67.2 − 24.6) | 19 ms unexplained |
| Responses per second, eight in flight | 37 to 60 | 49.7, median of six blocks (`BA-T5`, 2026-10-07) | **held** |
| Work before the first byte | under 1 ms | 0.19 ms p50 time to first byte at one in flight, daemon idle, a bound from above on the whole pre-head step (`BA-T5` session 2, 2026-10-09); 1.85 ms p50 beside a syncing daemon | **held** |

The prediction assumed the digest costs the same inside the stream as
alone. It does not. BA-T3 narrows where the difference can be: on x86 the
chunked read-and-fold loop is 2.2 % above the one-shot digest in
instructions, at an eighth of a segment and at a full one, so the 19 ms
is not instructions spent interleaving the hash with the read. What the
instruction count leaves out is what remains to suspect: the on-disk
store's read path, the blocking-pool hand-off per chunk (51 for a full
segment), and cache behaviour on the floor device. BA-T5's split by phase
is the measurement that says which.

BA-T3 also puts a first number on the abuse figure. Work before the head
is 13,527 instructions for one leaf and 13,579 for a full segment, flat
across a 25,992-fold change in size, and 0.007 % of a full response. By
that share of the measured 67.2 ms it is about 5 µs on the floor; the
store is in memory in the gate, so a cold shard open is not in the figure
and the estimate keeps its ceiling of 1 ms until the floor measures it.

The predictions are in the measurement ledger. Two are retired
estimates, each beside the floor capture that settled it and with a
verdict the check computes: the per-response figure (falsified by run 3)
and throughput at eight in flight (held, by the first run of `BA-T5`,
2026-10-07). The third, work before the first byte, was an open estimate
after that run, which bounded it from above at 2.2 ms with one chunk read
and hashed inside the figure; `BA-T5` session 2 (2026-10-09) measured
time to first byte at one in flight at 0.19 ms p50 with the daemon idle,
a bound from above inside the band, and the estimate is a measured
constant on that capture (`serve_prehead_work_floor`).
The run's record also explains run 3's two disagreeing blocks
(the executor-side hash made throughput bimodal) and puts the digest
alone at 23.9 ms of a 57.7 ms response.

*Carried.* The invariant is general, and a rules-queue row in
`docs/FOLLOWUPS.md` asks the same of daemon RPC, Levin object and
transaction requests, and the fetch client's handling of large responses.

**BA-Q4 — Derive serve-side `MAX_INFLIGHT`.** Default: derive it from BA-T5
on the floor, as the constant's own comment promises (BA-D15), and state
which resource bound. The serving device class is itself open (the
FOLLOWUPS row "The Pi 4 is the conservative interim baseline for
everything"); the default keeps the floor as the conservative interim.

*Inputs from the first `BA-T5` run (2026-10-07).* The floor device is
ruled the serving floor, and it serves today's shards at 41 to 56 per
second at eight in flight. The cost an unpaid request can impose is about
4 ms of CPU today and about 8 ms at a frame small enough to be buffered
whole. The control over how many such requests one rendezvous circuit can
make is the serving onion's stream cap, 8 per circuit with the circuit
closed past it (`SERVING_MAX_STREAMS`), a carried placeholder: its value
is part of this question, beside `MAX_INFLIGHT`.

*Inputs from `BA-T5` session 2 (2026-10-09, a discovery run by the ruling
of 2026-10-08; it sets nothing).* The sweep N in {8, 16, 32, 64} on the
floor device, daemon idle and syncing
([`ba_t5_serve_floor_device_20261009.md`](../benchmarks/ba_t5_serve_floor_device_20261009.md)):
throughput is flat from N = 16 in every state (idle 51 → 55 → 57 → 55
responses/s; under sync 37 → 41 → 41 → 40), so beyond 16 the cap buys
no throughput on this device; p99 executor wake lateness rises steeply
with N (idle 5.5 → 11.7 → 35.8 → 51.6 ms; sync 7.2 → 14.3 → 45.0 →
60.0 ms: × 2 to × 3 across each of the first two doublings, × 1.3 to
× 1.4 across the last), so each doubling costs latency; CPU per response is 66
to 72 ms at every N. At N = 64 = `MAX_INFLIGHT`, a requester that opens
its next connections the instant its last stream closes was refused once
in 6,144 under sync and never with the daemon idle: the in-flight permit
is dropped after the stream, so for such a requester the cap is N − ε.
Whether the permit should outlive the stream, and what resource the
constant bounds (on this device, latency, not throughput or CPU), are
this question's to rule. N = 128 was not run: no test-only override of
the constant exists, and none was added.

**BA-Q5 — Re-measure `W`, `L`, the retry budget and the read capacity on the
v3 path.** Default: BA-T7 runs before the Round-2 gate re-pins them, with an
owner and a date entered beside the reopen condition in
[`CLIENT_VERSION_CONSTANTS_VALIDATION.md`](CLIENT_VERSION_CONSTANTS_VALIDATION.md).

*An input the `W` derivation must take (2026-10-07).* The floor device's
serve verdict holds because a shard of `W` bytes is far larger than what
can be buffered between the persona and the requester. If `W` falls to
that amount, every abandoned request costs the persona a whole response
and a signature
([`ba_t5_serve_floor_device_20261007.md`](../benchmarks/ba_t5_serve_floor_device_20261007.md),
"How far this verdict reaches"). The amount is tor's stream window plus
the kernel's socket buffers, about 250 KB by the specification and not
yet measured through an onion; BA-T7 measures it. The ledger row
`serve_floor_verdict_frame` fails when `W` changes, until the verdict is
re-graded.

**BA-Q6 — The key-dispatch gate and the re-route it waits on (BA-D8).**
The design routes claims through `KeyEngine::try_claim_output`; the caller
is not written. Default: BA-I8 stays gated, since a gate on a designed path
keeps its cost from drifting before the caller lands, and the M3c+ re-route
gets a carrier: a `docs/FOLLOWUPS.md` row owned by the engine-trait
contract. The bench is retired only if the re-route is ruled out of the
design.
**RULED 2026-11-27** (closes BA-D8): the re-route's carrier is the
`docs/FOLLOWUPS.md` row "The claim reroute through the key owner has no
production caller", owned by the ownership round's prepared-scan-batches
package, which wires `try_claim_output` in or deletes it. `KeyEngine` and
its reply type `OutputClaimResult` carry `#[expect(dead_code)]` whose reason
names that row, so the code goes red the day a caller lands. BA-I8 stays gated until then.
**RULED 2026-12-23** (Rick; built 2026-12-24): the re-route is ruled out of
the design. The merge's handles come from one key-owner message for a scan
batch, `try_claim_output` and its actor message are deleted, and BA-I8 is
retired with them.

**BA-Q7 — Retire what is superseded or dead.** Captures superseded by a
later capture of the same subject: BA-I74, BA-I76, BA-I87. Benches whose
decision is made and whose arm no longer times production code: BA-I25,
BA-I28. Default: retire these five. A row that only lacks a production
caller is not on this list; a designed path keeps its bench.

**BA-Q8 — RULED 2026-10-05: the workflow triggers on `rust/**`,
`scripts/bench/**` and itself, for both the PR and the push job** (closes
BA-D1). The alternative, a path list derived from each bench's dependency
closure, would need a gate of its own to stay true. Ruled by the maintainer
on review of PR #964; the change lands in its own PR.

**BA-Q9 — Scope of the pool-admission bench (BA-D7).** Default: correct
§72.2 to what admission runs, add the hybrid-signature and Bulletproofs+
terms to BA-T1, and re-derive the hop from BA-T10's floor figures.
**RULED 2026-11-08.** BA-T1 takes the signature and range-proof terms in
its own PR, after #1319 and before the cut. Built 2026-11-09 (§5).
§72.2 is amended to the Rust door's sequence. Each `SPEC_VERIFY_COST` cell
is that sequence on the floor device: §85.3's masks-and-proof term, plus
`n_in` hybrid signatures (971.86 µs per single-signer input at 1 input,
972.28 µs at 8, from `docs/benchmarks/gap7_block_verify_pi4_rust_20260905T181144Z.txt`)
and the lone range proof at 2 outputs (18.838 ms, 18.882 ms, from
`docs/benchmarks/gap7_block_verify_pi4_rust_20261108T232442Z.txt`)
(`DAEMON_RELAY_PRIVACY.md` §72.2's table). The modal cell is 144.31 ms,
the clearnet hop 195 ms, the Tor hop 1770 ms; the embargo draws' means
194 s and 511 s; the wallet wait 2409 s, floor included
(`DAEMON_RELAY_PRIVACY.md` §100). Every value derived from the cells moved
with them, through the production derivation (`DAEMON_RELAY_PRIVACY.md`
§97's register). The masks-and-proof term stays at §85.3's figures until
BA-T10's floor run, which re-times the door's sequence after `PL-D3` and
includes the depth sweep. The overdue budget for a node's own
transaction follows the derivation; no literal holds it. **The door's
sequence was re-timed on the floor on 2026-11-27, again on 2026-12-07
after #1632's Field25519, on 2026-12-14 after fips204 0.5.1, and on
2026-12-23 after fips204 0.5.2,** at every
legal shape, depths 2 to 7 (`CEN_I4_INPUT_CAP_DERIVATION.md` §8.1): the
modal cell is 141.00 ms, the clearnet hop 192 ms, the Tor hop 1767 ms, the
embargo draws' means 193 s and 511 s, the wallet wait 2407 s. **BA-T10's block-verify depth sweep ran on
2026-11-28** (`gap7_block_verify_pi4_rust_20261128T062911Z.txt`): every
candidate shape at depths 2 to 14, the terms, RandomX and a zone fill at
depths 2, 7 and 14, on which S was re-signed 2 (C2-R2 Q3). **The zone row's re-check ran on 2026-11-29**
(`gap7_zone_recheck_pi4_rust_20261129T061205Z.txt`). It ran on the floor
device with #1575's RandomX change merged in, and repeated the fill at the
same shapes. The zone fill moved +0.45 to +0.62 % against 2026-11-28, and
RandomX moved +5.6 % (1.3519 s). The zone-point worst cold block reads
7.37 s at depth 2 and 20.54 s at depth 14. On the lone bracket, recomposed
from 2026-11-28's slot cells with this session's terms, `surge_max` at
depth 14 is 2.012, or 2.002 if the cells carry the fills' drift. **The
floor AES throughput was re-measured on 2026-11-29**
(`ba_t10_aes_pi4_20261129T222517Z.txt`): software AES-128-CTR at the 8 KB
block, 138 998 050 B/s, within 0.003 % of the 2026-08-21 reading the
constant held; `PI4_AES_BYTES_PER_SEC` takes the new figure. The zone is
EUP-5 G's question.

**Why the Rust range proof read 2.56× C++, and what it reads now
(ruled 2026-11-08, landed in #1319).** The verifier evaluated `Â` with a
multiscalar multiplication of its own, `2·mn + 2` points (258 at 2
outputs), over the same `G_i`/`H_i` the batch's final multiexp sums again:
a lone proof paid two large multiexps where one is enough, and a batch
shared only the second, amortising to 0.56 of a lone proof where C++
amortised to 0.13. That second multiexp is the 2.56× (34.80 ms against
C++'s 13.59 ms, lone, 2 outputs, on the floor device). The verifier now
adds `Â`'s terms into the batch, verdict for verdict the same (a
differential test holds it to the eager path), and the floor device reads,
flagless: a lone 2-output proof 18.84 ms, **1.39×** C++; a 16-output proof
107.3 ms; a batch of 46 two-output proofs 3.659 ms per proof, **2.10×**
C++'s 1.745 ms. The run sat beside the floor device's resident daemon,
which held about two of its four cores; the same session's eager control
reproduced the September lone cells within 1.5 %. The control's own
decomposition explains the batched figure: per proof, about 2.9 ms of
residue a batch cannot share and about 0.7 ms of the shared multiexp at
46 proofs. The multiexp is a larger share of the lone cost on the floor
device than on x86, so the fold amortises more there (0.19 of a lone
proof batched, against 0.31 on x86). Part of the remaining gap to C++ is
`curve25519-dalek`'s field backend on the Cortex-A72: under its 32-bit
backend the same cells read 16.26 ms lone (1.20×) and 3.238 ms batched
(1.86×) (BA-I112, a candidate, reported only; choosing a backend is a
separate decision).

**BA-Q10 — Re-measure verify cost on the floor after `PL-D3`.** Default: one
BA-T10 run serves the surge factor, the zone, the hop surface and the input
cap; the signed values stand unless the run breaches a stated margin.

**BA-Q11 — Cadence, authority and record for T3.** Default: T3 is an item on
the release checklist, run by the release lane under the shared-estate claim
protocol; each run appends its headline figures to one ledger file under
`docs/benchmarks/`; the two floor scripts are renamed captures, not gates,
and lose their stale flags and citations (BA-D12).

**BA-Q12 — Bench-like code with no traced consumer** (BA-I31, BA-I36).
Default: its owning lane names the decision it feeds, or it is deleted at
next touch under [`15-deletion-and-debt`](../../.cursor/rules/15-deletion-and-debt.mdc).

**BA-Q13 — Constants that time Tor's protocol and not the device.** Default:
no tracked benchmark; a Tor version change is the re-measurement trigger,
recorded beside each constant.

**BA-Q14 — Chain store and cutover acceptance.** Default: BA-T12 on the
floor, with proof verification in the path, joins the DRS-BENCH suite as a
cutover acceptance item; BA-T13 gains a floor arm beside its x86 one.

**BA-Q15 — GUI wallet budgets and device.** No latency budget and no minimum
device is stated for the GUI wallet. Default: measure the four paths of
BA-G14 once on an x86 desktop and report; rule budgets from that report;
no gate before a budget exists.

**BA-Q16 — `tests/performance_tests/` and `wallet-crypto-bench`** (BA-I56,
BA-I57). Default: delete both, which discharges the FOLLOWUPS row
"`tests/performance_tests/` — rule-15 deletion-or-adoption audit"; the
shipped Bulletproofs+ verifier keeps BA-I58 until the cutover. **Closed
2026-11-07:** the C++ removal deleted `tests/performance_tests/`, and that
row with it.

**BA-Q17 — The frozen baseline files and the contract documents**
(BA-I60 to BA-I66). Default: delete BA-I60 and BA-I62;
[`PERFORMANCE_BASELINE.md`](../PERFORMANCE_BASELINE.md) becomes the contract
of record for the tracked set, holding each row's threshold and protocol;
`docs/benchmarks/README.md`, the manifest and the RandomX record are
rewritten against it; this document is archived when that lands.

**BA-Q18 — Wall-clock on CI (BA-D13).** Default: T2 is trended on shared
runners and never gates; the dedicated-runner upgrade is rejected with a
reopening criterion, or gets a `docs/FOLLOWUPS.md` row with a named blocker.

**BA-Q19 — RandomX budgets on the floor.** Three targets are stated, all on
x86: the latency ratio (gated), cache derivation ≤ 200 ms (341 ms measured,
unmet), and per-call allocation ≤ 100 µs (47.75 µs measured, met). None is
stated for the floor, and no per-hash budget exists on any device. Default:
state a per-hash and a cache-derivation budget for the floor from BA-T14's
run, and either re-rule the 200 ms cache target or record the x86 figure as
a standing breach. The allocation target stands.

**BA-Q20 — Figures in documents that no measurement supports** (BA-D14).
Default: replace them with floor-measured values that cite their capture.

**BA-Q21 — RULED 2026-10-05: `scripts/bench/test_compare.py` runs in the
workflow that runs `scripts/bench/test_drs_bench.py`** (closes BA-D16).
Ruled by the maintainer on review of PR #964; the change lands with BA-Q8's.

**BA-Q22 — Wall-clock checks that gate today** (BA-I32 with BA-I51; BA-I33
with BA-I52 and BA-I53). Under BA-Q1 wall-clock never gates. The shard
smoke gates on absolute x86 thresholds per PR; the RandomX bounds gate on a
same-machine ratio on a schedule. Default: both stay gated as named
exceptions, the ratio because both arms share a machine and the smoke
because its thresholds sit far above the measured figures; any further
wall-clock gate needs its own ruling.

**BA-Q23 — RULED 2026-10-05: a machine-readable measurement ledger and a
staleness check.** The failure behind most of §3 is one pattern: a constant
is derived from a capture at one revision, the code under it changes later,
and nothing notices, because the link between constant, capture and code
path is prose. Each cost-justified constant gets a ledger row naming where
the constant is defined, the §5 row that measures it, the capture and its
revision, and the code paths whose cost it budgets. One deterministic CI
check asks of every row whether any commit touching those paths is newer
than the capture, and names the commit when one is. A declared path that no
longer exists fails the check. Staleness is cleared in the ledger itself:
by a newer capture, by a reviewed note that the change is cost-neutral, or
by marking the row stale with the carrier of its re-measurement. The check
needs no hardware and no timing data. Seeded from §4. Ruled by the
maintainer on review of PR #964; it lands in its own PR.

## 7. What this round examined, and what it did not

Nothing in this document was measured for it. No benchmark was run; "last
run" is read from records.

**Examined and found to hold no benchmark or timing code:**
`rust/shekyl-chain-rules`, `rust/shekyl-economics-sim`,
`rust/shekyl-staking-sim` (no `Instant::now`); `rust/shekyl-p-serve`,
`rust/shekyl-p-fetch`, `rust/shekyl-p-host` (no `benches/`, no criterion
dependency); `shekyl-gui-wallet` at `447908f` (BA-I104).

**Examined, with citations spot-checked against the pin:** every `benches/`
directory under `rust/`; `scripts/bench/`; `tests/performance_tests/`;
`.github/workflows/`; every file under `docs/benchmarks/`;
`config/consensus_constants.json`; the constants in the archival, P2P, Tor,
relay-privacy, consensus, PoW, crypto and wallet crates whose comments cite
a measurement.

**Not examined, or examined only in part:**

- `tests/stressnet/` and `tests/randomx_v2_parity/xmrig_ceiling/` were
  listed and not read.
- The consumers of BA-I31 and BA-I36 were not traced (BA-Q12).
- Several operations in `tests/performance_tests/` were not traced to a
  production caller one by one; the row's disposition rests on the subjects
  that were.
- `docs/FOLLOWUPS.md` rows that mention a measurement were read at their
  heading and first lines.
- Whether BA-I10 tripped when `PL-D3` merged, or the baseline simply
  absorbed the change, cannot be told from the tree.
- Whether `PL-D3` moved wallet scan cost is not established; BA-G15 does not
  depend on it.
- `shekyl-mobile-wallet` and `shekyl-web` are outside this round.
- The owning documents of the 22 `consensus_constants.json` keys listed in
  §4 were not each re-read for a cost argument outside the comment field.
- `config/economics_params.json` holds no entry justified by a cost or a
  latency; its entries were not traced to their derivations.
