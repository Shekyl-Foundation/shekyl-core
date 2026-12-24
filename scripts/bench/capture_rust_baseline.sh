#!/usr/bin/env bash
# Copyright (c) 2025-2026, The Shekyl Foundation
#
# All rights reserved.
#
# Capture the Rust wallet-state benchmark baseline on the current machine.
# Intended to run on a reference machine with consistent toolchain, quiet
# background workload, and stable CPU frequency scaling.
#
# Outputs (all overwritten atomically at the end):
#   docs/benchmarks/shekyl_rust_v0.json           structured envelope
#   docs/benchmarks/shekyl_rust_v0.iai.snapshot   raw gungraun stdout
#
# This script is run by humans, not CI. The CI workflow (commit 3.3)
# runs a similar capture path optimized for per-PR comparison; this
# one is the authoritative rolling-baseline source and is the sibling
# of `capture_cpp_baseline.sh`.
#
# Requires:
#   - rustup-managed toolchain (see rust-toolchain.toml)
#   - valgrind (>= 3.22 recommended) on PATH
#   - gungraun-runner on PATH (cargo install gungraun-runner)
#   - python3 (for JSON assembly; jq-only would be painful given the
#     gungraun stdout parse)

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
RUST_ROOT="${REPO_ROOT}/rust"

OUT_JSON="${OUT_JSON:-${REPO_ROOT}/docs/benchmarks/shekyl_rust_v0.json}"
OUT_IAI_SNAP="${OUT_IAI_SNAP:-${REPO_ROOT}/docs/benchmarks/shekyl_rust_v0.iai.snapshot}"

echo "[capture_rust_baseline] repo root    : ${REPO_ROOT}"
echo "[capture_rust_baseline] rust root    : ${RUST_ROOT}"
echo "[capture_rust_baseline] json output  : ${OUT_JSON}"
echo "[capture_rust_baseline] iai snapshot : ${OUT_IAI_SNAP}"

# ---- preflight -------------------------------------------------------------

need() {
  if ! command -v "$1" >/dev/null 2>&1; then
    echo "[capture_rust_baseline] ERROR: missing required tool: $1" >&2
    exit 1
  fi
}
need cargo
need valgrind
need gungraun-runner
need python3

# ---- benches: crate : criterion-target : gungraun-target [: features] -
#
# Row format is `:`-delimited:
#
#   <crate> : <criterion-bench> : <iai-bench> [ : <cargo-features> ]
#
# The optional fourth field is a comma-separated list of cargo
# features to enable for both `cargo bench` invocations of that row;
# leave it empty (or omit the trailing colon) when no features are
# required. This lets bench targets gated on `required-features` (e.g.
# `bench-internals`-only fixtures that need access to otherwise
# `pub(crate)` state-injection helpers) participate in the rolling
# baseline without expanding production visibility.
#
# The criterion field may be EMPTY (`<crate>::<iai-bench>`), which
# runs the gungraun arm alone. That is not a convenience: a wall-clock
# target whose run costs hours does not belong in a per-PR job, while
# its instruction-count sibling still has to gate. `relay_admission_verify`
# is the case that forced it — 64 cells, each building an FCMP++ proof,
# measured on the reference machine AND on the Pi (`DAEMON_RELAY_PRIVACY.md`
# §72.6). Registering that pair whole would have put a multi-hour sweep on
# every PR; registering neither would have left the drift gate the bench
# documents as enforced running nowhere.
#
# Order matters only for human readability in the JSON envelope and
# the iai snapshot; the script treats each row as self-contained.
#
# The first five rows are the original mid-rewire-hardening pass
# (`docs/MID_REWIRE_HARDENING.md` §3.2 / §3.3); the trailing
# `engine_trait_bench_*` rows are the V3 engine trait spec §3.3.1
# measurement gate, added by Stage 0 PR-2 per
# `docs/design/STAGE_0_HARNESS.md` §4.6. Stage 1 per-trait PRs append
# their own rows here as each deferred bench is introduced.

BENCHES=(
  "shekyl-engine-state:ledger:ledger_iai"
  "shekyl-engine-state:balance:balance_iai"
  "shekyl-engine-file:open:open_iai"
  "shekyl-scanner:scan_block:scan_block_iai"
  "shekyl-tx-builder:transfer_e2e:transfer_e2e_iai"
  "shekyl-engine-core:engine_trait_bench_ledger_balance:engine_trait_bench_ledger_balance_iai:bench-internals"
  # The merge-path row: the handles of one scan batch, derived by the key
  # owner's loop and written by the ledger owner's post-pass. A full
  # criterion+iai pair (both halves are synchronous + runtime-free).
  "shekyl-engine-core:engine_trait_bench_key_merge_projection:engine_trait_bench_key_merge_projection_iai:bench-internals"
  # §72.6's drift gate (BA-T1): what pool admission costs, at the modal
  # 1-in/2-out shape: the door's masks, signature, proof and range proof.
  # iai-only by design — see the empty-criterion-field note above. A change
  # to any of those verifications moves this count, which is the signal
  # that `hop` (and the embargo derived from it) is owed a re-derivation.
  "shekyl-verify-cost::relay_admission_verify_iai"
  # BA-T3: the archival serve path. Four functions: one whole response at
  # three shard sizes, the work before the first byte at two, and the
  # read-and-fold loop beside the one-shot digest at three. iai-only: wall
  # clock on this path is the floor device's (BA-T5). Needs the in-memory
  # compositions, which are not on the shipped graph, so the feature rides
  # the row.
  "shekyl-p-serve::serve_response_iai:bench-internals"
  # BA-T33's T1 arm: one nested sign and one nested verify under hybrid
  # scheme 3 (Ed25519 + FN-DSA-1024). The iai arm pins FN-DSA's signing
  # draw, so the rejection-sampling path is the same on every run; the
  # criterion arm signs through the production entry and reports the
  # distribution. The floor-device figures are BA-T33's T3 arm.
  "shekyl-crypto-pq:fn_dsa_hybrid:fn_dsa_hybrid_iai"
  # The hashing actor's rebuild bound (RANDOMX_CACHE_ACTOR.md §5.8): one
  # PreparedCache::derive. Every forced rebuild the actor's wargame counts
  # (§5.9, §9) is this work, so a dearer derive moves those bounds. The
  # criterion arm is wall clock on this host; the floor device's figure is
  # docs/benchmarks/cache_derive_pi4_20261110.txt.
  "shekyl-pow-randomx:cache_derive:cache_derive_iai"
  # BA-T2 and BA-T41: the block path. `form` (the verifier's share of
  # PB-D1), `validate` with `connect` and the commit (the store's share,
  # PB-D1s), pop, and three store reads, over committed blocks of four
  # real spends at three shapes. iai-only: PB-D1's seconds are a release
  # cut's on the two devices. The driver is behind `bench-internals` and
  # needs `harness` for the fixture chain's unpinned regtest rules, which
  # no feature may enable (check_test_only_features.py), so both ride the
  # row. The blocks at the weight limit are `block_path_full_iai`: twenty
  # minutes of callgrind a row, so in the nightly set below.
  "shekyl-chain-ingest::block_path_iai:bench-internals,harness"
  # BA-T42: one header's proof-of-work verification, `compute_hash` over
  # a cache derived outside the measured region. iai-only: the floor
  # figure is BA-T40's and the Rust-to-C ratio BA-T27's.
  "shekyl-pow-randomx::verify_header_iai"
  # BA-T44: one body response built from the store, the sync owner's
  # `serve_bodies` for a peer's request of eight blocks. iai-only. The
  # store is the block-path driver's, so the bench is chain-ingest's and
  # rides the same two features.
  "shekyl-chain-ingest::serve_bodies_iai:bench-internals,harness"
  # BA-T45: that response as one inbound Levin frame, read off the
  # session's bytes and decoded into its bodies. iai-only.
  "shekyl-chain-ingest::levin_bodies_iai:bench-internals,harness"
  # BA-T46: one block template built over the design load's listing.
  # The design load names 30 transactions a block; 28 2-in/2-out spends
  # are what one block admits at the genesis median. iai-only.
  "shekyl-chain-ingest::block_template_iai:bench-internals,harness"
  # BA-T47: a wallet's block read, the RPC's `block_list` over the store
  # facts for eight heights, and the reply serialized. iai-only.
  "shekyl-chain-ingest::wallet_block_read_iai:bench-internals,harness"
  # BA-T24's per-PR arm: C5's cells as counts. The handshake's three
  # steps, one record and one window sealed and opened, one rekey. The
  # criterion `c5` target stays a floor run's instrument and is not
  # captured here: it has no `crypto_bench_*` routing and its samples
  # are sessions, not calls.
  "shekyl-p2p-transport::c5_iai:c5-bench"
)

# The nightly set: rows too long for a pull request. Same row format.
NIGHTLY_BENCHES=(
  # BA-T2 and BA-T41 on blocks at the weight limit: the three block rows
  # of `block_path_iai` over 45, 10 and 17 real spends. Forming the 45 is
  # 17.1 billion instructions and about twenty minutes of callgrind, and
  # the connect and pop rows each pay a form in setup. nightly.yml's
  # bench-full job captures it and compares it with the night before.
  "shekyl-chain-ingest::block_path_full_iai:bench-internals,harness"
  # BA-T2's emission-claim shape, counted as BA-T41 counts a connect: the
  # claim's block on Chain L's first-settled-epoch snapshot. Its setup
  # opens a sealed snapshot and never replays, so the capture fetches the
  # pinned chain and builds the snapshot before the gungraun runs
  # (prepare_chain_l below).
  "shekyl-chain-ingest::emission_claim_iai:bench-internals,harness,forged-snapshot"
)

# ---- which rows this run captures --------------------------------------
#
# BENCH_SET   `pr` (the default: BENCHES) or `nightly` (NIGHTLY_BENCHES).
# BENCH_ROWS  `all` (the default) or the rows to capture, space-separated,
#             each `<crate>::<gungraun-target>` as the measurement ledger's
#             `[[gated_row]]` spells it. A pull request's capture passes
#             the rows whose path sets its change can reach
#             (`scripts/ci/change_scope.py`, `bench_rows`); the push to
#             `dev` passes `all`, and the envelope then names every row of
#             the set. A row that is no longer in the set is not in that
#             list, so compare treats it as out of scope rather than as a
#             measurement the run dropped.
#
# A name that is not a row of the set is an error, not a row skipped: a
# typo would otherwise capture nothing and compare clean. So is a
# selection that leaves no row; the caller skips the job when the scope is
# `none`.
BENCH_SET="${BENCH_SET:-pr}"
BENCH_ROWS="${BENCH_ROWS:-all}"
case "${BENCH_SET}" in
  pr)      SET_ROWS=("${BENCHES[@]}") ;;
  nightly) SET_ROWS=("${NIGHTLY_BENCHES[@]}") ;;
  *)
    echo "[capture_rust_baseline] ERROR: BENCH_SET must be 'pr' or 'nightly', got '${BENCH_SET}'" >&2
    exit 2
    ;;
esac
row_id() {
  local crate crit iai features
  IFS=':' read -r crate crit iai features <<<"$1"
  printf '%s::%s' "${crate}" "${iai}"
}
SELECTED=()
if [[ "${BENCH_ROWS}" == "all" ]]; then
  SELECTED=("${SET_ROWS[@]}")
  # Name the rows this run selected. The token `all` would tell compare
  # that every baseline row was attempted, so retiring a row from the set
  # would read as a dropped measurement.
  CAPTURED_ROWS=""
  for row in "${SELECTED[@]}"; do
    CAPTURED_ROWS="${CAPTURED_ROWS:+${CAPTURED_ROWS} }$(row_id "${row}")"
  done
else
  CAPTURED_ROWS=""
  for want in ${BENCH_ROWS}; do
    found=""
    for row in "${SET_ROWS[@]}"; do
      if [[ "$(row_id "${row}")" == "${want}" ]]; then
        found="${row}"
        break
      fi
    done
    if [[ -z "${found}" ]]; then
      echo "[capture_rust_baseline] ERROR: BENCH_ROWS names '${want}', which is not a row of the '${BENCH_SET}' set" >&2
      exit 2
    fi
    SELECTED+=("${found}")
    CAPTURED_ROWS="${CAPTURED_ROWS:+${CAPTURED_ROWS} }${want}"
  done
fi
if (( ${#SELECTED[@]} == 0 )); then
  echo "[capture_rust_baseline] ERROR: BENCH_ROWS selects no row" >&2
  exit 2
fi
echo "[capture_rust_baseline] set          : ${BENCH_SET}"
echo "[capture_rust_baseline] rows         : ${CAPTURED_ROWS}"

# Clean criterion output so the envelope reflects this run only.
# gungraun output is regenerated on every run; no cleanup needed.
rm -rf "${RUST_ROOT}/target/criterion"

# ---- criterion runs (wall-clock, Tier-2) -----------------------------------

for row in "${SELECTED[@]}"; do
  IFS=':' read -r CRATE CRIT_BENCH IAI_BENCH FEATURES <<<"${row}"
  if [[ -z "${CRIT_BENCH}" ]]; then
    echo
    echo "[capture_rust_baseline] criterion : ${CRATE} -- none registered (iai-only row)"
    continue
  fi
  FEATURE_ARGS=()
  if [[ -n "${FEATURES:-}" ]]; then
    FEATURE_ARGS=(--features "${FEATURES}")
  fi
  echo
  echo "[capture_rust_baseline] criterion : ${CRATE}::${CRIT_BENCH}${FEATURES:+ (features=${FEATURES})}"
  (
    cd "${RUST_ROOT}"
    cargo bench -p "${CRATE}" "${FEATURE_ARGS[@]}" --bench "${CRIT_BENCH}" -- --noplot
  )
done

# ---- what a row's setup opens -------------------------------------------
#
# The emission-claim row starts from Chain L's first-settled-epoch snapshot
# (CHAIN_FORGE.md §8). Here, in the tree under test, rather than in the
# workflow: the copy of the workflow that runs a capture need not be the
# tested tree's own (a dispatch with `ref` runs one branch's file over
# another's tree), so a step written there could be missing from the run
# that first carries the row. The chain is fetched by its pin and checked layer by
# layer, and the snapshot built by a production replay from genesis and
# held to the pinned trace. Rule 47: the step names one test and holds the
# run to one pass. Rule 46: the log is written, the exit kept, then shown.
prepare_chain_l() {
  local log status=0
  log="$(mktemp)"
  python3 "${REPO_ROOT}/scripts/ci/fetch_test_chain.py" chain-l
  (
    cd "${RUST_ROOT}"
    cargo test --locked --release -p shekyl-chain-ingest --features pipeline --lib -- \
      --ignored --exact chain_l::the_first_settled_epoch_snapshot_builds_and_opens
  ) > "${log}" 2>&1 || status=$?
  cat "${log}"
  if (( status != 0 )); then
    echo "[capture_rust_baseline] ERROR: the first-settled-epoch snapshot did not build" >&2
    rm -f "${log}"
    exit "${status}"
  fi
  if ! grep -q '^test result: ok\. 1 passed' "${log}"; then
    echo "[capture_rust_baseline] ERROR: the snapshot step ran no test: its name no longer matches" >&2
    rm -f "${log}"
    exit 1
  fi
  rm -f "${log}"
}
for row in "${SELECTED[@]}"; do
  if [[ "$(row_id "${row}")" == "shekyl-chain-ingest::emission_claim_iai" ]]; then
    echo
    echo "[capture_rust_baseline] setup     : Chain L's first-settled-epoch snapshot"
    prepare_chain_l
  fi
done

# ---- gungraun runs (instruction counts, Tier-1) -----------------------

IAI_STDOUT_TMP="$(mktemp)"
PER_BENCH_TMP="$(mktemp)"
trap 'rm -f "${IAI_STDOUT_TMP}" "${PER_BENCH_TMP}"' EXIT

# Per-bench retry budget for the transient `instructions=0` capture anomaly
# (`docs/investigation/2026-05-09-bench-baseline-flake.md`): a zero is a
# measurement-layer flake a re-run almost always clears (the doc's own "rerun
# the workflow typically succeeds"). Retry is *per bench* so a flake on one
# entry re-runs only that entry, not the whole sweep. Bounded so a
# *persistent* zero — a genuine regression to an empty measured region — still
# surfaces via the producer guard below instead of looping forever. Override
# with the env var (CI may raise it).
GUNGRAUN_CAPTURE_ATTEMPTS="${GUNGRAUN_CAPTURE_ATTEMPTS:-3}"
# Fail fast on misconfiguration: a non-integer or 0 would either break the
# `(( attempt >= … ))` arithmetic or silently disable the retry that exists to
# absorb the capture flake. Require a positive integer (>= 1).
if ! [[ "${GUNGRAUN_CAPTURE_ATTEMPTS}" =~ ^[1-9][0-9]*$ ]]; then
  echo "[capture_rust_baseline] ERROR: GUNGRAUN_CAPTURE_ATTEMPTS must be a positive integer (>= 1), got '${GUNGRAUN_CAPTURE_ATTEMPTS}'" >&2
  exit 1
fi

# A leading `Instructions:  0|` metric line is the anomaly signal: a real
# bench never measures exactly zero (even the field-access `synced_height`
# bench is ~10 instructions), so a 0 means collection never fired around the
# function on that run.
capture_reported_zero() {
  grep -Eq '^[[:space:]]+Instructions:[[:space:]]+0\|' "$1"
}

for row in "${SELECTED[@]}"; do
  IFS=':' read -r CRATE CRIT_BENCH IAI_BENCH FEATURES <<<"${row}"
  FEATURE_ARGS=()
  if [[ -n "${FEATURES:-}" ]]; then
    FEATURE_ARGS=(--features "${FEATURES}")
  fi
  echo
  echo "[capture_rust_baseline] gungraun  : ${CRATE}::${IAI_BENCH}${FEATURES:+ (features=${FEATURES})}"
  attempt=1
  while :; do
    # `tee` (overwrite) streams the run's stdout live to the console and
    # captures it to the per-bench scratch file for the zero-check; only the
    # final accepted attempt is appended to the snapshot below. stdout-only
    # (matching the historical capture) keeps cargo's stderr build chatter out
    # of the snapshot — gungraun writes its metric lines to stdout.
    {
      printf '\n==== %s::%s ====\n' "${CRATE}" "${IAI_BENCH}"
      (
        cd "${RUST_ROOT}"
        # gungraun colors its output. Disabling via env keeps the
        # snapshot and the parser input plain-text. `GUNGRAUN_COLOR` is
        # the current knob; `IAI_CALLGRIND_COLOR` is set too so a stale
        # iai-callgrind-era runner on PATH is also kept plain-text.
        GUNGRAUN_COLOR=never \
        IAI_CALLGRIND_COLOR=never \
          cargo bench -p "${CRATE}" "${FEATURE_ARGS[@]}" --bench "${IAI_BENCH}"
      )
    } | tee "${PER_BENCH_TMP}"

    if ! capture_reported_zero "${PER_BENCH_TMP}"; then
      break
    fi
    if (( attempt >= GUNGRAUN_CAPTURE_ATTEMPTS )); then
      echo "[capture_rust_baseline] WARNING: ${CRATE}::${IAI_BENCH} reported instructions=0 on all ${attempt} attempt(s); leaving it for the producer guard to reject" >&2
      break
    fi
    echo "[capture_rust_baseline] NOTE: ${CRATE}::${IAI_BENCH} reported instructions=0 (attempt ${attempt}/${GUNGRAUN_CAPTURE_ATTEMPTS}); re-running — transient capture anomaly" >&2
    attempt=$(( attempt + 1 ))
  done
  cat "${PER_BENCH_TMP}" >>"${IAI_STDOUT_TMP}"
done

# ---- host manifest ---------------------------------------------------------

GIT_REV="$(git -C "${REPO_ROOT}" rev-parse HEAD 2>/dev/null || echo 'unknown')"
GIT_DIRTY="$(git -C "${REPO_ROOT}" diff --quiet 2>/dev/null && echo 'clean' || echo 'dirty')"
KERNEL="$(uname -srvmo)"
CPU_MODEL="$(awk -F': ' '/^model name/ {print $2; exit}' /proc/cpuinfo 2>/dev/null || echo 'unknown')"
RUSTC_VER="$(rustc --version 2>/dev/null || echo 'unknown')"
CARGO_VER="$(cargo --version 2>/dev/null || echo 'unknown')"
VALGRIND_VER="$(valgrind --version 2>/dev/null || echo 'unknown')"
# `gungraun-runner --version` exits 1 when the lib-side version is
# not embedded as a protocol handshake (see gungraun CLI entry), so
# we use `cargo install --list` as the authoritative source for the
# installed runner version. Fall back to the runner's own error line
# (which does spell out its version) and finally to "unknown".
GUNGRAUN_RUNNER_VER="$(cargo install --list 2>/dev/null \
    | awk '/^gungraun-runner / {sub(/:$/, "", $2); print $2; exit}')"
if [[ -z "${GUNGRAUN_RUNNER_VER}" ]]; then
    GUNGRAUN_RUNNER_VER="$(gungraun-runner --version 2>&1 \
        | sed -n 's/.*gungraun-runner (\([^)]*\)).*/\1/p' \
        | head -n1)"
fi
GUNGRAUN_RUNNER_VER="${GUNGRAUN_RUNNER_VER:-unknown}"

# Commit the raw iai snapshot before JSON assembly so a downstream
# failure still leaves a useful text artifact on disk.
mkdir -p "$(dirname "${OUT_IAI_SNAP}")"
cp "${IAI_STDOUT_TMP}" "${OUT_IAI_SNAP}"
echo
echo "[capture_rust_baseline] wrote ${OUT_IAI_SNAP}"

# ---- JSON envelope (python3) -----------------------------------------------

# Every row this run captures, so the parse can refuse a selected row
# that left no entry. Not BENCH_ROWS: that is the selection input.
PARSE_ROWS="$(printf '%s\n' "${SELECTED[@]}")"
BENCH_SCRIPTS="${REPO_ROOT}/scripts/bench"

export RUST_ROOT IAI_STDOUT_TMP OUT_JSON CAPTURED_ROWS BENCH_SET \
  PARSE_ROWS BENCH_SCRIPTS \
  GIT_REV GIT_DIRTY KERNEL CPU_MODEL \
  RUSTC_VER CARGO_VER VALGRIND_VER GUNGRAUN_RUNNER_VER

python3 - <<'PY'
import json
import os
import pathlib
import re
import sys

rust_root = pathlib.Path(os.environ["RUST_ROOT"])
iai_stdout_path = pathlib.Path(os.environ["IAI_STDOUT_TMP"])
out_json = pathlib.Path(os.environ["OUT_JSON"])
_rows = os.environ["CAPTURED_ROWS"]
captured_rows = "all" if _rows == "all" else _rows.split()

# ── 1. Collect criterion estimates from target/criterion/ ──────────────────
#
# Structure (for grouped benches): target/criterion/<group>/<params>/new/
#                                  ├─ benchmark.json   # group_id, value_str, throughput
#                                  └─ estimates.json   # mean/median/std_dev
# For ungrouped benches with a function_id and no value_str, the path is
# target/criterion/<group>/<function_id>/new/ etc.

criterion_root = rust_root / "target" / "criterion"
criterion_entries = []
if criterion_root.exists():
    for benchmark_json in sorted(criterion_root.rglob("new/benchmark.json")):
        estimates_json = benchmark_json.with_name("estimates.json")
        if not estimates_json.exists():
            continue
        try:
            meta = json.loads(benchmark_json.read_text())
            est = json.loads(estimates_json.read_text())
        except json.JSONDecodeError as exc:
            print(f"[capture_rust_baseline] warning: skipping "
                  f"{benchmark_json}: {exc}", file=sys.stderr)
            continue
        entry = {
            "group_id": meta.get("group_id"),
            "function_id": meta.get("function_id"),
            "value_str": meta.get("value_str"),
            "full_id": meta.get("full_id"),
            "throughput": meta.get("throughput"),
            "mean_ns": est.get("mean", {}).get("point_estimate"),
            "median_ns": est.get("median", {}).get("point_estimate"),
            "std_dev_ns": est.get("std_dev", {}).get("point_estimate"),
            "median_abs_dev_ns":
                est.get("median_abs_dev", {}).get("point_estimate"),
        }
        criterion_entries.append(entry)

# ── 2. Parse gungraun stdout ─────────────────────────────────────────
#
# `iai_parse.py` reads each captured row's section and refuses, rather
# than drops, what it cannot read: a function header with no run id, a
# row whose section yields no entry, a row with no section (rule 50: a
# measurement the envelope never holds is a gate that cannot fail). No
# envelope is written on a refusal; the raw snapshot above is kept.

sys.path.insert(0, os.environ["BENCH_SCRIPTS"])
import iai_parse  # noqa: E402

iai_text = iai_stdout_path.read_text(errors="replace")
rows = iai_parse.rows_from_benches(os.environ["PARSE_ROWS"].splitlines())
try:
    iai_entries = iai_parse.parse(iai_text, rows)
except iai_parse.CaptureError as refused:
    for problem in refused.problems:
        print(f"[capture_rust_baseline] REFUSED: {problem}", file=sys.stderr)
    print(f"[capture_rust_baseline] canonical {out_json.name} NOT written",
          file=sys.stderr)
    sys.exit(3)

# ── 3. Producer-side capture guard ────────────────────────────────────────
#
# Reject captures with `instructions == 0` rows before they are
# written to the canonical `shekyl_rust_v0.json` path. Such rows have
# been observed (2026-05-09; see
# `docs/investigation/2026-05-09-bench-baseline-flake.md`) on
# GitHub-hosted ubuntu-latest runners with no causal code change and
# gungraun's own run summary reporting "N without regressions".
# Root cause is unknown; what is known is that committing the
# resulting envelope to the `bench-baseline` branch persists the
# corruption across every subsequent PR's compare run, and that
# rerunning the workflow typically succeeds.
#
# The guard runs after `iai_entries` is fully assembled and BEFORE
# the canonical OUT_JSON is written, so a flaked capture leaves the
# previous (good) bench-baseline content untouched. The raw stdout
# snapshot at OUT_IAI_SNAP was already written above and is
# preserved as evidence regardless.
#
# A diagnostic side-file is written at OUT_JSON + ".flake.json" so
# investigators can `git fetch` the artifact / inspect locally
# without re-running the harness. The flake side-file is
# deliberately not the canonical OUT_JSON path because the rest of
# the pipeline (artifact upload, bench-baseline push, compare.py)
# treats OUT_JSON as authoritative; emitting the bad data there
# would defeat the guard.
#
# Bypass: set `SHEKYL_BENCH_ALLOW_ZERO=1` to skip the check (intended
# only for local debugging of the capture-zero phenomenon itself).
# CI workflows must not set this.

zero_entries = [
    e for e in iai_entries
    if e.get("metrics", {}).get("instructions", -1) == 0
]
allow_zero = os.environ.get("SHEKYL_BENCH_ALLOW_ZERO", "") == "1"

if zero_entries and not allow_zero:
    flake_path = pathlib.Path(str(out_json) + ".flake.json")
    flake_envelope = {
        "schema_version": "shekyl_rust_v0",
        # The `<crate>::<gungraun-target>` rows this run selected.
        # `compare.py` reads it: a baseline row outside that list is out of
        # scope, not a measurement the run dropped.
        "bench_set": os.environ["BENCH_SET"],
        "captured_rows": captured_rows,
        "captured_on": {
            "git_rev": os.environ["GIT_REV"],
            "git_dirty": os.environ["GIT_DIRTY"],
            "kernel": os.environ["KERNEL"],
            "cpu_model": os.environ["CPU_MODEL"],
            "rustc_version": os.environ["RUSTC_VER"],
            "cargo_version": os.environ["CARGO_VER"],
            "valgrind_version": os.environ["VALGRIND_VER"],
            "gungraun_runner_version": os.environ["GUNGRAUN_RUNNER_VER"],
        },
        "criterion": criterion_entries,
        "iai_callgrind": iai_entries,
        "flake": {
            "kind": "instructions_zero",
            "zero_count": len(zero_entries),
            "zero_entries": [
                {
                    "crate": e.get("crate"),
                    "bench_target": e.get("bench_target"),
                    "group": e.get("group"),
                    "function": e.get("function"),
                    "run_id": e.get("run_id"),
                }
                for e in zero_entries
            ],
        },
    }
    flake_path.parent.mkdir(parents=True, exist_ok=True)
    flake_path.write_text(json.dumps(flake_envelope, indent=2) + "\n",
                          encoding="utf-8")

    print(
        f"[capture_rust_baseline] REJECTED: {len(zero_entries)} of "
        f"{len(iai_entries)} iai entries reported instructions=0",
        file=sys.stderr,
    )
    for e in zero_entries:
        print(
            f"[capture_rust_baseline]   zero: "
            f"{e.get('crate')}/{e.get('bench_target')}/"
            f"{e.get('group')}/{e.get('function')}/{e.get('run_id')}",
            file=sys.stderr,
        )
    print(
        f"[capture_rust_baseline] canonical {out_json.name} NOT written; "
        f"diagnostic envelope at {flake_path}",
        file=sys.stderr,
    )
    print(
        "[capture_rust_baseline] this is a known transient capture "
        "anomaly; rerun the workflow to retry. Investigation: "
        "docs/investigation/2026-05-09-bench-baseline-flake.md",
        file=sys.stderr,
    )
    sys.exit(2)

if zero_entries and allow_zero:
    print(
        f"[capture_rust_baseline] WARNING: {len(zero_entries)} iai "
        f"entries reported instructions=0; SHEKYL_BENCH_ALLOW_ZERO=1 "
        f"is set, proceeding anyway (CI must not set this)",
        file=sys.stderr,
    )

# ── 4. Envelope ───────────────────────────────────────────────────────────

envelope = {
    "schema_version": "shekyl_rust_v0",
    # The `<crate>::<gungraun-target>` rows this run selected.
    # `compare.py` reads it: a baseline row outside that list is out of
    # scope, not a measurement the run dropped.
    "bench_set": os.environ["BENCH_SET"],
    "captured_rows": captured_rows,
    "captured_on": {
        "git_rev": os.environ["GIT_REV"],
        "git_dirty": os.environ["GIT_DIRTY"],
        "kernel": os.environ["KERNEL"],
        "cpu_model": os.environ["CPU_MODEL"],
        "rustc_version": os.environ["RUSTC_VER"],
        "cargo_version": os.environ["CARGO_VER"],
        "valgrind_version": os.environ["VALGRIND_VER"],
        "gungraun_runner_version": os.environ["GUNGRAUN_RUNNER_VER"],
    },
    "criterion": criterion_entries,
    "iai_callgrind": iai_entries,
}

out_json.parent.mkdir(parents=True, exist_ok=True)
out_json.write_text(json.dumps(envelope, indent=2) + "\n",
                    encoding="utf-8")
print(f"[capture_rust_baseline] wrote {out_json}")
print(f"[capture_rust_baseline]   criterion entries: {len(criterion_entries)}")
print(f"[capture_rust_baseline]   iai entries      : {len(iai_entries)}")
PY

echo
echo "[capture_rust_baseline] done. Review the numbers, then commit the"
echo "[capture_rust_baseline] JSON + snapshot as a follow-up to the harness"
echo "[capture_rust_baseline] commit. Do not commit baselines captured on"
echo "[capture_rust_baseline] a laptop running other workloads; they are"
echo "[capture_rust_baseline] misleading."
